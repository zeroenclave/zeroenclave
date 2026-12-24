import CryptoKit
import Foundation
import Testing
import UIKit
import UniformTypeIdentifiers
import ZeroEnclaveCore

@testable import ZeroEnclave

/// Files that are only kept: imported in pieces, handed back byte for byte.
@MainActor
struct FileTests {
    private let defaults = UserDefaults(suiteName: "ze-test-\(UUID().uuidString)")!
    private let base = FileManager.default.temporaryDirectory
        .appending(path: "ze-test-\(UUID().uuidString)", directoryHint: .isDirectory)
    private var root: URL { base.appending(path: "Vault", directoryHint: .isDirectory) }

    private func unlocked() async throws -> (VaultService, VaultHandle, LibraryStore) {
        let service = VaultService(root: root, defaults: defaults, calibrate: { kdfDefault() })
        service.beginOnboarding()
        _ = await service.createVault(password: "synthetic test passphrase")
        service.acknowledgeRecoveryKey()
        service.finishOnboarding()
        guard case .unlocked(let handle) = service.state else { throw CocoaError(.fileReadUnknown) }
        return (service, handle, LibraryStore(vault: service))
    }

    private func file(_ name: String, _ data: Data) throws -> URL {
        let dir = base.appending(path: "in", directoryHint: .isDirectory)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let url = dir.appending(path: name)
        try data.write(to: url)
        return url
    }

    private func random(_ count: Int) -> Data {
        var generator = SystemRandomNumberGenerator()
        var data = Data(capacity: count + 8)
        while data.count < count { withUnsafeBytes(of: generator.next()) { data.append(contentsOf: $0) } }
        return data.prefix(count)
    }

    /// Objects and unfinished temporary files in the pool, without the journal.
    private func poolFiles() -> [URL] {
        let objects = root.appending(path: "objects")
        let all = FileManager.default.enumerator(at: objects, includingPropertiesForKeys: [.isRegularFileKey])
        return (all?.allObjects as? [URL] ?? []).filter {
            guard let head = try? FileHandle(forReadingFrom: $0).read(upToCount: 7), head.count == 7 else {
                return (try? $0.resourceValues(forKeys: [.isRegularFileKey]).isRegularFile) == true
            }
            return head[6] == 1
        }
    }

    @Test func aFileComesBackByteForByte() async throws {
        let (_, handle, store) = try await unlocked()
        let pipeline = ImportPipeline(handle: handle)
        let mib = 1 << 20
        // Around the limits of the encrypted pieces (1 MiB) and of the exported ones (4 MiB).
        for size in [0, 1, mib - 1, mib, mib + 1, 4 * mib, 4 * mib + 1, 21 * mib + 12_345] {
            let data = random(size)
            let url = try file("Archiv \(size).zip", data)
            let id = try await pipeline.importItem(DocumentFileSource(url: url))
            await store.reload()
            let item = try #require(store.items.first { $0.id == id })
            #expect(item.isFile && item.isDocument && !item.isNote && item.smallID == nil)
            #expect(item.documentTitle == "Archiv \(size).zip")
            #expect(item.meta.size == UInt64(size) && item.meta.mime == "application/zip")
            let out = try await store.exportFile(for: item)
            #expect(out.lastPathComponent == "Archiv \(size).zip")
            let back = try Data(contentsOf: out)
            #expect(SHA256.hash(data: back) == SHA256.hash(data: data), "\(size) bytes")
            TemporaryFiles.remove(out)
            #expect(!FileManager.default.fileExists(atPath: out.deletingLastPathComponent().path))
            // The original in the Files app stays.
            #expect(FileManager.default.fileExists(atPath: url.path))
        }
    }

    @Test func everyTypeIsKeptAndOnlyAReadablePDFGetsAPreview() async throws {
        let (_, handle, store) = try await unlocked()
        let pipeline = ImportPipeline(handle: handle)
        let pdf = try #require(
            DocumentPDF.make(pages: [UIGraphicsImageRenderer(size: CGSize(width: 50, height: 70)).image { _ in }]))
        let png = try #require(
            UIGraphicsImageRenderer(size: CGSize(width: 8, height: 8)).image { _ in }.pngData())
        let files: [(String, Data)] = [
            ("a.pdf", pdf), ("kaputt.pdf", random(500)), ("Bild.png", png), ("Text.txt", Data("Hallo".utf8)),
            ("Protokoll.log", Data("x".utf8)), ("tresor.dmg", random(600)), ("daten.bin", random(600)),
            ("OhneEndung", random(10)), ("x.unbekannt9", random(10)),
        ]
        for (name, data) in files {
            _ = try await pipeline.importItem(DocumentFileSource(url: try file(name, data)))
        }
        await store.reload()
        #expect(store.documents.count == files.count && store.photos.isEmpty)
        for (name, data) in files {
            let title = name == "a.pdf" ? "a" : name
            let item = try #require(store.documents.first { $0.documentTitle == title }, "\(name)")
            #expect(item.isFile == (name != "a.pdf"), "\(name)")
            #expect((item.smallID != nil) == (name == "a.pdf"), "\(name)")
            #expect(!item.isNote && item.meta.mime?.hasPrefix("text/plain") == false, "\(name)")
            #expect(await store.noteText(for: item) == nil)
            let out = try await store.exportFile(for: item)
            #expect(out.lastPathComponent == name)
            #expect(try Data(contentsOf: out) == data, "\(name)")
            TemporaryFiles.remove(out)
        }
    }

    @Test func packagesAreRefused() async throws {
        let (_, handle, _) = try await unlocked()
        let folder = base.appending(path: "Paket.bundle", directoryHint: .isDirectory)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        await #expect(throws: ImportError.self) {
            try await ImportPipeline(handle: handle).importItem(DocumentFileSource(url: folder))
        }
    }

    @Test func renamingKeepsTheExtension() async throws {
        let (_, handle, store) = try await unlocked()
        let id = try await ImportPipeline(handle: handle)
            .importItem(DocumentFileSource(url: try file("alt.dmg", random(9))))
        await store.reload()
        #expect(store.items.first?.renameTitle == "alt")
        #expect(await store.renameDocument(id: id, to: "neu"))
        #expect(store.items.first?.documentTitle == "neu.dmg")
        #expect(await store.renameDocument(id: id, to: "neuer.DMG"))
        #expect(store.items.first?.documentTitle == "neuer.DMG")
        // 2026.12.3 and 2026.12.4 add `.pdf` to every name.
        for (name, want) in [("fremd.pdf", "fremd.dmg"), ("fremd.dmg.pdf", "fremd.dmg")] {
            try handle.setMeta(itemId: id, field: "filename", value: .text(value: name))
            await store.reload()
            let item = try #require(store.items.first)
            #expect(item.documentTitle == want && ItemExport.fileName(for: item) == want)
        }
    }

    @Test func aBrokenPDFKeepsItsName() async throws {
        let (_, handle, store) = try await unlocked()
        _ = try await ImportPipeline(handle: handle)
            .importItem(DocumentFileSource(url: try file("Rechnung v1.2.pdf", random(90))))
        await store.reload()
        let item = try #require(store.items.first)
        #expect(item.isFile && item.documentTitle == "Rechnung v1.2.pdf")
    }

    @Test func symbolsAndTypes() {
        #expect(StoredFile.symbol(for: "a.ZIP") == "doc.zipper" && StoredFile.symbol(for: "a.tar.gz") == "doc.zipper")
        #expect(StoredFile.symbol(for: "a.dmg") == "externaldrive" && StoredFile.symbol(for: "a") == "doc")
        for name in ["doc.zipper", "externaldrive", "doc"] { #expect(UIImage(systemName: name) != nil, "\(name)") }
        #expect(StoredFile.typeName(for: "a") == nil && StoredFile.typeName(for: "a.bin") == "BIN")
        #expect(StoredFile.typeName(for: "a.unbekannt9") == "UNBEKANNT9")
        #expect(StoredFile.typeName(for: "a.zip")?.isEmpty == false)
        #expect(StoredFile.mime(for: .plainText) == StoredFile.unknown)
        #expect(StoredFile.mime(for: .pdf) == StoredFile.unknown && StoredFile.mime(for: .data) == StoredFile.unknown)
    }

    @Test func withoutRoomNothingIsLeftBehind() async throws {
        let (_, handle, store) = try await unlocked()
        let url = try file("gross.zip", random(5 << 20))
        // Refused before the first byte.
        var pipeline = ImportPipeline(handle: handle)
        pipeline.available = { 1 << 20 }
        await #expect { try await pipeline.importItem(DocumentFileSource(url: url)) } throws: {
            if case ImportError.noSpace = $0 { true } else { false }
        }
        await store.reload()
        #expect(store.items.isEmpty && poolFiles().isEmpty)

        let id = try await ImportPipeline(handle: handle).importItem(DocumentFileSource(url: url))
        await store.reload()
        let object = try #require(store.items.first { $0.id == id }?.originalID)
        await #expect {
            try await ItemExport.writeTemporary(
                from: handle, objectID: object, name: "a", available: { 1 << 20 })
        } throws: {
            ItemExport.message(for: $0) == String(localized: "Not enough storage space.")
        }
    }

    /// 64 GB as iOS shows it; encrypted with header and one tag per piece it stays below the
    /// 64 GiB that other devices and the server accept.
    @Test func largestFileStaysBelowTheObjectLimit() {
        let largest = ImportPipeline.largestFile
        #expect(largest == 64_000_000_000)
        let pieces = (largest + UInt64(ImportPipeline.blockSize) - 1) / UInt64(ImportPipeline.blockSize)
        #expect(111 + largest + pieces * 16 < 64 << 30)
    }

    @Test func aFileOverTheLimitIsRefusedBeforeReading() async throws {
        let (_, handle, store) = try await unlocked()
        let size = 3 << 20
        let url = try file("gross.bin", random(size))
        var pipeline = ImportPipeline(handle: handle)
        pipeline.largestFile = UInt64(size) - 1
        await #expect {
            try await pipeline.importItem(DocumentFileSource(url: url))
        } throws: {
            if case ImportError.tooLarge = $0 { true } else { false }
        }
        await store.reload()
        #expect(store.items.isEmpty && poolFiles().isEmpty)

        pipeline.largestFile = UInt64(size)
        _ = try await pipeline.importItem(DocumentFileSource(url: url))
        await store.reload()
        #expect(store.items.count == 1)
    }

    /// A refused file is reported once, not also as a failure; the other files go on.
    @Test func refusedFilesAreReportedApart() async throws {
        let (service, _, store) = try await unlocked()
        let importer = ImportCoordinator(vault: service, store: store)
        importer.largestFile = 2 << 20
        importer.start([DocumentFileSource(url: try file("gross.bin", random(3 << 20)))])
        for _ in 0..<3000 where importer.isRunning { try await Task.sleep(for: .milliseconds(20)) }
        #expect(importer.summary == ImportCoordinator.Summary(fromFiles: true, tooLarge: 1))

        importer.start([
            DocumentFileSource(url: try file("klein.bin", random(1 << 20))),
            DocumentFileSource(url: try file("gross2.bin", random(3 << 20))),
            DocumentFileSource(url: URL(filePath: "/missing.bin")),
        ])
        for _ in 0..<3000 where importer.isRunning { try await Task.sleep(for: .milliseconds(20)) }
        let summary = try #require(importer.summary)
        #expect(summary.imported == 1 && summary.failed == 1 && summary.tooLarge == 1 && !summary.noSpace)
    }

    @Test func cancellingLeavesNothingBehind() async throws {
        let (service, handle, store) = try await unlocked()
        let url = try file("gross.zip", random(40 << 20))
        let cancel = OSAllocatedTask()
        let task = Task.detached {
            try await ImportPipeline(handle: handle).importItem(DocumentFileSource(url: url)) {
                if $0 > 0.2 { cancel.cancel() }
            }
        }
        cancel.set { task.cancel() }
        await #expect(throws: CancellationError.self) { try await task.value }
        await store.reload()
        #expect(store.items.isEmpty && poolFiles().isEmpty)

        // The vault locks while an import runs: the same.
        let importer = ImportCoordinator(vault: service, store: store)
        importer.start([DocumentFileSource(url: url)])
        for _ in 0..<500 where importer.progress == 0 { try await Task.sleep(for: .milliseconds(2)) }
        #expect(importer.progress < 1 && UIApplication.shared.isIdleTimerDisabled)
        service.lock()
        for _ in 0..<500 where importer.isRunning { try await Task.sleep(for: .milliseconds(10)) }
        #expect(!importer.isRunning && poolFiles().isEmpty)
        #expect(await service.unlock(password: "synthetic test passphrase") == .unlocked)
        await store.reload()
        #expect(store.items.isEmpty)
    }

    @Test func exportIsCancelledAndALockRemovesTheFile() async throws {
        let (service, handle, store) = try await unlocked()
        let id = try await ImportPipeline(handle: handle)
            .importItem(DocumentFileSource(url: try file("gross.zip", random(60 << 20))))
        await store.reload()
        let item = try #require(store.items.first { $0.id == id })

        let exporter = ItemExporter()
        var results = 0
        exporter.start(item, store: store, onFile: { _ in results += 1 }, onFailure: { _ in results += 1 })
        #expect(exporter.isRunning && exporter.showsProgress)
        exporter.cancel()
        #expect(!exporter.isRunning)
        try await Task.sleep(for: .milliseconds(300))
        #expect(results == 0)

        let out = try await store.exportFile(for: item)
        #expect(FileManager.default.fileExists(atPath: out.path))
        service.lock()
        #expect(!FileManager.default.fileExists(atPath: out.deletingLastPathComponent().path))
        await #expect(throws: (any Error).self) { try await store.exportFile(for: item) }
    }
}

/// Lets a progress closure cancel the task it belongs to.
private final class OSAllocatedTask: @unchecked Sendable {
    private let lock = NSLock()
    private var action: (() -> Void)?
    private var wanted = false

    func set(_ action: @escaping () -> Void) {
        let now = lock.withLock {
            self.action = action
            return wanted
        }
        if now { action() }
    }

    func cancel() {
        let action = lock.withLock {
            wanted = true
            return self.action
        }
        action?()
    }
}

/// Time and memory for large files. Off by default; for example
/// `TEST_RUNNER_ZE_SIZES_MB=500,2000 xcodebuild test … -only-testing:ZeroEnclaveTests/FileSizeTests`.
/// Needs twice the largest size as free space.
@MainActor
struct FileSizeTests {
    nonisolated private static let sizes = (ProcessInfo.processInfo.environment["ZE_SIZES_MB"] ?? "")
        .split(separator: ",").compactMap { UInt64($0) }

    @Test(.enabled(if: !sizes.isEmpty), arguments: sizes)
    func importAndExport(megabytes: UInt64) async throws {
        let base = FileManager.default.temporaryDirectory.appending(path: "ze-size-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: base) }
        let service = VaultService(
            root: base.appending(path: "Vault"), defaults: UserDefaults(suiteName: "ze-size-\(UUID().uuidString)")!,
            calibrate: { kdfDefault() })
        service.beginOnboarding()
        _ = await service.createVault(password: "synthetic test passphrase")
        service.acknowledgeRecoveryKey()
        service.finishOnboarding()
        let store = LibraryStore(vault: service)

        // Mostly a hole, so the source takes no space; a marker every 64 MB makes the hash count.
        let size = megabytes * 1_000_000
        let source = base.appending(path: "gross.dmg")
        FileManager.default.createFile(atPath: source.path, contents: nil)
        let file = try FileHandle(forWritingTo: source)
        try file.truncate(atOffset: size)
        for offset in stride(from: UInt64(0), to: size - 32, by: 64_000_000) {
            try file.seek(toOffset: offset)
            try file.write(contentsOf: Data(SHA256.hash(data: Data("\(offset)".utf8))))
        }
        try file.close()
        let want = try Self.hash(source)

        let clock = ContinuousClock()
        let memory = PeakMemory()
        memory.start()
        let importer = ImportCoordinator(vault: service, store: store)
        let importTime = try await clock.measure {
            importer.start([DocumentFileSource(url: source)], reportSuccess: false)
            while importer.isRunning {
                // As if the owner touched the screen: the auto-lock is not what is measured.
                service.noteActivity()
                try await Task.sleep(for: .milliseconds(20))
            }
        }
        let importPeak = memory.stop()
        #expect(importer.summary == nil)
        let item = try #require(store.documents.first)
        #expect(item.meta.size == size)

        memory.start()
        var out: URL?
        let exportTime = try await clock.measure { out = try await store.exportFile(for: item) }
        let exportPeak = memory.stop()
        let url = try #require(out)
        #expect(try Self.hash(url) == want)
        TemporaryFiles.remove(url)
        service.lock()
        print(
            "ZESIZE \(megabytes) MB | import \(importTime) +\(importPeak) MB | export \(exportTime) +\(exportPeak) MB")
    }

    nonisolated private static func hash(_ url: URL) throws -> SHA256.Digest {
        var hash = SHA256()
        let file = try FileHandle(forReadingFrom: url)
        defer { try? file.close() }
        while try autoreleasepool(invoking: {
            guard let block = try file.read(upToCount: 4 << 20), !block.isEmpty else { return false }
            hash.update(data: block)
            return true
        }) {}
        return hash.finalize()
    }
}

/// Highest memory footprint (the number iOS ends an app by) over the one at the start, in MB.
private final class PeakMemory: @unchecked Sendable {
    private let lock = NSLock()
    private var first: UInt64 = 0
    private var peak: UInt64 = 0
    private var timer: DispatchSourceTimer?

    func start() {
        lock.withLock {
            first = Self.footprint()
            peak = first
        }
        let timer = DispatchSource.makeTimerSource(queue: .global(qos: .userInteractive))
        timer.schedule(deadline: .now(), repeating: .milliseconds(5))
        timer.setEventHandler { [weak self] in
            guard let self else { return }
            let now = Self.footprint()
            lock.withLock { peak = max(peak, now) }
        }
        timer.resume()
        self.timer = timer
    }

    func stop() -> UInt64 {
        timer?.cancel()
        timer = nil
        return lock.withLock { (peak - first) / 1_000_000 }
    }

    private static func footprint() -> UInt64 {
        var info = task_vm_info_data_t()
        var count = mach_msg_type_number_t(MemoryLayout<task_vm_info_data_t>.size / MemoryLayout<integer_t>.size)
        let result = withUnsafeMutablePointer(to: &info) {
            $0.withMemoryRebound(to: integer_t.self, capacity: Int(count)) {
                task_info(mach_task_self_, task_flavor_t(TASK_VM_INFO), $0, &count)
            }
        }
        return result == KERN_SUCCESS ? info.phys_footprint : 0
    }
}
