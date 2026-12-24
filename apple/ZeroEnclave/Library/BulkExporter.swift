import Foundation
import Observation

/// Saves several items one after another: photos and videos into the Photos app, documents into a
/// folder picked in the Files app. One item that fails does not stop the others; a lock or the app
/// going to the background ends the run between two items, so no half file is left anywhere.
@MainActor
@Observable
final class BulkExporter {
    enum Destination: Equatable {
        case photos
        case folder(URL)
    }

    /// One item is free, from two on it is Premium.
    nonisolated static func needsPremium(_ count: Int) -> Bool { count > 1 }

    /// This many items open the Premium page instead of an export.
    static func isLocked(_ count: Int, for entitlements: Entitlements) -> Bool {
        needsPremium(count) && !entitlements.isUnlocked(.bulkExport)
    }

    private(set) var isRunning = false
    private(set) var progress = 0.0
    /// What happened, for an alert; nil while nothing is to report.
    var message: String?
    /// Documents that wait for a folder from the Files app.
    var awaitingFolder: [LibraryItem]?

    /// Decrypts one item into a temporary file.
    @ObservationIgnored var exportFile: (LibraryItem, @escaping @Sendable (Double) -> Void) async throws -> URL
    /// Brings an original here that Enclave Link has not loaded yet.
    @ObservationIgnored var load: (LibraryItem) async -> Void = { _ in }
    @ObservationIgnored var available: @Sendable () -> UInt64? = FreeSpace.available
    @ObservationIgnored var mayAddToPhotos: () async -> Bool = ItemExport.mayAddToPhotos
    @ObservationIgnored var addToPhotos: (URL, LibraryItem) async throws -> Void = ItemExport.saveFileToPhotos
    /// False once the vault is locked.
    @ObservationIgnored var isOpen: () -> Bool
    /// A run that a lock ended reports here, the lock screen shows it.
    @ObservationIgnored var reportAfterLock: (String) -> Void = { _ in }
    @ObservationIgnored private var task: Task<Void, Never>?

    init(store: LibraryStore, vault: VaultService) {
        exportFile = { item, progress in try await store.exportFile(for: item, progress: progress) }
        isOpen = { vault.isUnlocked }
        reportAfterLock = { vault.noteExportEndedByLock($0) }
    }

    func start(_ items: [LibraryItem], to destination: Destination) {
        guard !isRunning, !items.isEmpty else { return }
        let size = items.reduce(UInt64(0)) { $0 &+ ($1.meta.size ?? 0) }
        guard FreeSpace.fits(size, in: available()) else {
            message = String(localized: "Not enough storage space.")
            return
        }
        isRunning = true
        progress = 0
        KeepAwake.begin()
        task = Task { await run(items, to: destination) }
    }

    /// Stops after the item in work; what is saved stays saved.
    func cancel() {
        task?.cancel()
    }

    /// Waits for the running export; for tests.
    func finished() async {
        await task?.value
    }

    private func run(_ items: [LibraryItem], to destination: Destination) async {
        defer {
            KeepAwake.end()
            isRunning = false
            task = nil
        }
        if destination == .photos, !(await mayAddToPhotos()) {
            message = String(localized: "No permission to add photos.")
            return
        }
        var saved = 0
        var failed = 0
        for (index, item) in items.enumerated() {
            guard !Task.isCancelled, isOpen() else { break }
            let base = Double(index)
            let total = Double(items.count)
            await load(item)
            var file: URL?
            do {
                let url = try await exportFile(item) { fraction in
                    Task { @MainActor [weak self] in self?.progress = (base + fraction) / total }
                }
                file = url
                switch destination {
                case .photos: try await addToPhotos(url, item)
                case .folder(let folder): try Self.copy(url, into: folder)
                }
                saved += 1
            } catch {
                // A lock or a cancel ends the run; the item in work does not count as failed.
                if !Task.isCancelled, isOpen() { failed += 1 }
            }
            TemporaryFiles.remove(file)
            progress = (base + 1) / total
        }
        let text = Self.summary(saved: saved, failed: failed, toPhotos: destination == .photos)
        guard let text else { return }
        if isOpen() { message = text } else { reportAfterLock(text) }
    }

    nonisolated static func summary(saved: Int, failed: Int, toPhotos: Bool) -> String? {
        let done =
            toPhotos
            ? String(localized: "\(saved) items saved to Photos.")
            : String(localized: "\(saved) items exported.")
        let lost = String(localized: "\(failed) items could not be exported.")
        switch (saved, failed) {
        case (0, 0): return nil
        case (0, _): return lost
        case (_, 0): return done
        default: return done + "\n" + lost
        }
    }

    /// Copies a finished file into the picked folder under a name that is still free there.
    nonisolated static func copy(_ url: URL, into folder: URL) throws {
        let scoped = folder.startAccessingSecurityScopedResource()
        defer { if scoped { folder.stopAccessingSecurityScopedResource() } }
        let target = freeName(for: url.lastPathComponent, in: folder)
        do {
            try FileManager.default.copyItem(at: url, to: target)
        } catch {
            try? FileManager.default.removeItem(at: target)
            throw error
        }
    }

    /// "Name.pdf", then "Name 2.pdf", "Name 3.pdf" …
    nonisolated static func freeName(for name: String, in folder: URL) -> URL {
        let stem = (name as NSString).deletingPathExtension
        let ext = (name as NSString).pathExtension
        var candidate = folder.appending(path: name, directoryHint: .notDirectory)
        var number = 2
        while FileManager.default.fileExists(atPath: candidate.path) {
            let next = ext.isEmpty ? "\(stem) \(number)" : "\(stem) \(number).\(ext)"
            candidate = folder.appending(path: next, directoryHint: .notDirectory)
            number += 1
        }
        return candidate
    }
}
