import Foundation
import Testing
import ZeroEnclaveCore

@testable import ZeroEnclave

/// Several items at once: Premium from two on, room checked first, failures and stops counted.
@MainActor
struct BulkExportTests {
    private let defaults = UserDefaults(suiteName: "ze-test-\(UUID().uuidString)")!
    private let base = FileManager.default.temporaryDirectory
        .appending(path: "ze-test-\(UUID().uuidString)", directoryHint: .isDirectory)

    /// A vault with three kept files and an empty target folder.
    private func vaultWithFiles() async throws -> (VaultService, LibraryStore, [LibraryItem], URL) {
        let service = VaultService(
            root: base.appending(path: "Vault", directoryHint: .isDirectory), defaults: defaults,
            calibrate: { kdfDefault() })
        service.beginOnboarding()
        _ = await service.createVault(password: "synthetic test passphrase")
        service.acknowledgeRecoveryKey()
        service.finishOnboarding()
        guard case .unlocked(let handle) = service.state else { throw CocoaError(.fileReadUnknown) }
        let input = base.appending(path: "in", directoryHint: .isDirectory)
        try FileManager.default.createDirectory(at: input, withIntermediateDirectories: true)
        for name in ["a.bin", "b.bin", "c.bin"] {
            let url = input.appending(path: name)
            try Data(repeating: UInt8(name.utf8.first!), count: 200_000).write(to: url)
            _ = try await ImportPipeline(handle: handle).importItem(DocumentFileSource(url: url))
        }
        let store = LibraryStore(vault: service)
        await store.reload()
        let items = store.items.sorted { $0.storedFileName < $1.storedFileName }
        let folder = base.appending(path: "out", directoryHint: .isDirectory)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        return (service, store, items, folder)
    }

    private func names(in folder: URL) throws -> [String] {
        try FileManager.default.contentsOfDirectory(atPath: folder.path).sorted()
    }

    @Test func oneItemIsFreeTwoNeedPremium() {
        #expect(!BulkExporter.needsPremium(1))
        #expect(BulkExporter.needsPremium(2))
        #expect(BulkExporter.needsPremium(100))
    }

    /// Decides between the question before saving and the Premium page.
    @Test func onlySeveralItemsWithoutPremiumOpenThePremiumPage() {
        let entitlements = Entitlements(defaults: defaults, trialStore: MemoryTrialStore(), extraSources: [])
        #expect(!BulkExporter.isLocked(1, for: entitlements))
        #expect(BulkExporter.isLocked(2, for: entitlements))
        entitlements.activatePreRelease()
        #expect(!BulkExporter.isLocked(1, for: entitlements))
        #expect(!BulkExporter.isLocked(2, for: entitlements))
    }

    /// The question before saving, in every language and number.
    @Test(arguments: [
        ("en", "Save 1 item to Photos?", "Save 3 items to Photos?"),
        ("de", "1 Objekt in Fotos sichern?", "3 Objekte in Fotos sichern?"),
        ("es", "¿Guardar 1 elemento en Fotos?", "¿Guardar 3 elementos en Fotos?"),
        ("fr", "Enregistrer 1 élément dans Photos\u{202F}?", "Enregistrer 3 éléments dans Photos\u{202F}?"),
    ])
    func questionBeforeSaving(language: String, one: String, several: String) throws {
        let path = try #require(Bundle.main.path(forResource: language, ofType: "lproj"))
        let bundle = try #require(Bundle(path: path))
        let format = bundle.localizedString(forKey: "Save %lld items to Photos?", value: nil, table: nil)
        let locale = Locale(identifier: language)
        #expect(String(format: format, locale: locale, 1) == one)
        #expect(String(format: format, locale: locale, 3) == several)
    }

    /// The lock from two items on stays, but the Premium page does not list it as a feature of its own.
    @Test func thePremiumPageDoesNotListBulkExport() {
        #expect(!PremiumView.available.contains(.bulkExport))
        #expect(!PremiumView.upcoming.contains(.bulkExport))
        #expect(Feature.allCases.contains(.bulkExport))
    }

    @Test func allItemsGoIntoTheFolderByteForByte() async throws {
        let (service, store, items, folder) = try await vaultWithFiles()
        let exporter = BulkExporter(store: store, vault: service)
        exporter.start(items, to: .folder(folder))
        await exporter.finished()
        #expect(try names(in: folder) == ["a.bin", "b.bin", "c.bin"])
        #expect(try Data(contentsOf: folder.appending(path: "b.bin")) == Data(repeating: UInt8(ascii: "b"), count: 200_000))
        #expect(exporter.message == String(localized: "\(3) items exported."))

        // A second run keeps the first files and picks free names.
        exporter.start([items[0]], to: .folder(folder))
        await exporter.finished()
        #expect(try names(in: folder) == ["a 2.bin", "a.bin", "b.bin", "c.bin"])
    }

    @Test func withoutRoomForAllNothingIsExported() async throws {
        let (service, store, items, folder) = try await vaultWithFiles()
        let exporter = BulkExporter(store: store, vault: service)
        // Room for two of the three files.
        exporter.available = { 400_000 }
        exporter.start(items, to: .folder(folder))
        await exporter.finished()
        #expect(!exporter.isRunning)
        #expect(exporter.message == String(localized: "Not enough storage space."))
        #expect(try names(in: folder).isEmpty)
    }

    @Test func oneFailureDoesNotStopTheOthers() async throws {
        let (service, store, items, folder) = try await vaultWithFiles()
        let exporter = BulkExporter(store: store, vault: service)
        let real = exporter.exportFile
        exporter.exportFile = { item, progress in
            if item.id == items[1].id { throw ItemExport.Failure.unreadable }
            return try await real(item, progress)
        }
        exporter.start(items, to: .folder(folder))
        await exporter.finished()
        #expect(try names(in: folder) == ["a.bin", "c.bin"])
        #expect(
            exporter.message
                == String(localized: "\(2) items exported.") + "\n" + String(localized: "\(1) items could not be exported."))
        #expect(BulkExporter.summary(saved: 0, failed: 2, toPhotos: true) == String(localized: "\(2) items could not be exported."))
        #expect(BulkExporter.summary(saved: 0, failed: 0, toPhotos: true) == nil)
    }

    @Test func cancellingStopsAfterTheItemInWork() async throws {
        let (service, store, items, folder) = try await vaultWithFiles()
        let exporter = BulkExporter(store: store, vault: service)
        let real = exporter.exportFile
        exporter.exportFile = { [weak exporter] item, progress in
            let url = try await real(item, progress)
            if item.id == items[0].id { exporter?.cancel() }
            return url
        }
        exporter.start(items, to: .folder(folder))
        await exporter.finished()
        // The first file was finished before the stop; nothing after it, nothing half.
        #expect(try names(in: folder) == ["a.bin"])
        #expect(exporter.message == String(localized: "\(1) items exported."))
    }

    @Test func aLockEndsTheRunAndTheLockScreenSaysHowFar() async throws {
        let (service, store, items, folder) = try await vaultWithFiles()
        let exporter = BulkExporter(store: store, vault: service)
        let real = exporter.exportFile
        exporter.exportFile = { item, progress in
            let url = try await real(item, progress)
            if item.id == items[0].id { service.lock() }
            return url
        }
        exporter.start(items, to: .folder(folder))
        await exporter.finished()
        #expect(try names(in: folder).count <= 1)
        #expect(exporter.message == nil)
        let saved = try names(in: folder).count
        #expect(service.lockNotice == BulkExporter.summary(saved: saved, failed: 0, toPhotos: false))
    }

    @Test func noPhotosPermissionExportsNothing() async throws {
        let (service, store, items, _) = try await vaultWithFiles()
        let exporter = BulkExporter(store: store, vault: service)
        exporter.mayAddToPhotos = { false }
        var added = 0
        exporter.addToPhotos = { _, _ in added += 1 }
        exporter.start(items, to: .photos)
        await exporter.finished()
        #expect(added == 0)
        #expect(exporter.message == String(localized: "No permission to add photos."))

        exporter.mayAddToPhotos = { true }
        exporter.start(items, to: .photos)
        await exporter.finished()
        #expect(added == 3)
        #expect(exporter.message == String(localized: "\(3) items saved to Photos."))
    }
}
