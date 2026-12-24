import Foundation
import Testing
import UIKit
import UniformTypeIdentifiers
import ZeroEnclaveCore

@testable import ZeroEnclave

/// A picked item from memory; fails the test if a file is asked for too early.
private struct PickedStub: PreviewableSource {
    let image: UIImage
    var isVideo = false
    var suggestedName: String? { "stub" }
    var assetIdentifier: String? { nil }

    func preview(maxPixel: Int) async -> UIImage? { isVideo ? nil : image }

    func withFile<T: Sendable>(
        _ body: @escaping @Sendable (URL, UTType) async throws -> T
    ) async throws -> T {
        try await CameraImportSource(.photo(image)).withFile(body)
    }
}

@MainActor
struct FirstRunTests {
    private static let password = "synthetic test passphrase"
    private let defaults = UserDefaults(suiteName: "ze-test-\(UUID().uuidString)")!
    private let root = FileManager.default.temporaryDirectory
        .appending(path: "ze-test-\(UUID().uuidString)", directoryHint: .isDirectory)
        .appending(path: "Vault", directoryHint: .isDirectory)

    private func makeService() -> VaultService {
        VaultService(root: root, defaults: defaults, calibrate: { kdfDefault() })
    }

    private func image() -> UIImage {
        UIGraphicsImageRenderer(size: CGSize(width: 40, height: 30)).image { context in
            UIColor.systemTeal.setFill()
            context.fill(CGRect(x: 0, y: 0, width: 40, height: 30))
        }
    }

    private func lockedWithPassword() async -> VaultService {
        let service = makeService()
        service.beginOnboarding()
        #expect(await service.createVault(password: Self.password) == nil)
        return service
    }

    @Test func abandoningForgetsTheSelectionAndWritesNothing() async throws {
        let service = makeService()
        let firstRun = FirstRun()
        firstRun.select([PickedStub(image: image()), PickedStub(image: image(), isVideo: true)])
        service.beginOnboarding()
        for _ in 0..<100 where firstRun.previews.isEmpty { try await Task.sleep(for: .milliseconds(20)) }
        #expect(firstRun.previews.keys.sorted() == [0])

        firstRun.discardSelection()
        service.cancelOnboarding()
        #expect(firstRun.selection.isEmpty && firstRun.previews.isEmpty)
        #expect(!FileManager.default.fileExists(atPath: root.path))
        guard case .noVault = service.state else {
            Issue.record("expected noVault")
            return
        }
    }

    @Test func selectionIsImportedOnceAfterLocking() async throws {
        let firstRun = FirstRun()
        firstRun.select((0..<6).map { _ in PickedStub(image: image()) })
        let service = await lockedWithPassword()
        service.acknowledgeRecoveryKey()
        service.finishOnboarding()

        let store = LibraryStore(vault: service)
        let importer = ImportCoordinator(vault: service, store: store)
        importer.start(firstRun.finish(), isFirstRun: true)
        #expect(firstRun.finish().isEmpty)
        for _ in 0..<3000 where importer.isRunning { try await Task.sleep(for: .milliseconds(20)) }
        #expect(importer.summary?.imported == 6)
        #expect(store.photos.count == 6)
        // The first photos are no reason to ask for a rating, the next ones are.
        #expect(importer.cleanImports == 0)
        importer.start([PickedStub(image: image())])
        for _ in 0..<3000 where importer.isRunning { try await Task.sleep(for: .milliseconds(20)) }
        #expect(importer.cleanImports == 1)
        importer.start([PickedStub(image: image()), DocumentFileSource(url: URL(filePath: "/missing.pdf"))])
        for _ in 0..<3000 where importer.isRunning { try await Task.sleep(for: .milliseconds(20)) }
        #expect(importer.summary?.failed == 1 && importer.cleanImports == 1)
        importer.start((0..<6).map { _ in PickedStub(image: image()) })
        importer.cancel()
        for _ in 0..<3000 where importer.isRunning { try await Task.sleep(for: .milliseconds(20)) }
        #expect(importer.cleanImports == 1)
    }

    private func dayAfter(_ date: Date, _ days: Int = 1) -> Date {
        Calendar.current.date(byAdding: .day, value: days, to: date)!
    }

    /// The first run has no step for the key: it comes after an import, at most once a day.
    @Test func laterBringsTheKeyBackOnALaterDay() async throws {
        let service = await lockedWithPassword()
        service.deferRecoveryKey()
        service.finishOnboarding()
        let today = Date.now
        #expect(service.isRecoveryKeySheetDue(now: today))
        // The Enclave Link card waits for the sheet.
        #expect(service.holdsBackLinkCard(now: today))

        service.recoveryKeySheetShown(now: today)
        // Closed or "Remind me later": not again today, but on the next day.
        #expect(!service.isRecoveryKeySheetDue(now: today))
        #expect(service.holdsBackLinkCard(now: today))
        #expect(service.isRecoveryKeySheetDue(now: dayAfter(today)))
        #expect(!service.holdsBackLinkCard(now: dayAfter(today)))
        // Also after locking and unlocking.
        service.lock()
        #expect(await service.unlock(password: Self.password) == .unlocked)
        #expect(!service.isRecoveryKeySheetDue(now: today))
        #expect(service.isRecoveryKeySheetDue(now: dayAfter(today, 3)))
    }

    @Test func dontAskAgainEndsTheSheetButNotTheKeyInSettings() async throws {
        let service = await lockedWithPassword()
        service.deferRecoveryKey()
        service.finishOnboarding()
        service.recoveryKeySheetShown()
        service.declineRecoveryKeySheet()
        #expect(!service.isRecoveryKeySheetDue(now: dayAfter(.now, 5)))
        #expect(!service.holdsBackLinkCard())
        service.lock()
        #expect(await service.unlock(password: Self.password) == .unlocked)
        #expect(!service.isRecoveryKeySheetDue(now: dayAfter(.now, 5)))
        // Settings still issues it.
        #expect(service.recoveryKeyReminder)
        _ = try await service.rotateRecoveryKey(password: Self.password).get()
        service.recoveryKeySaved()
        #expect(!service.recoveryKeyReminder)
    }

    @Test func showingTheKeyEndsTheSheet() async throws {
        let service = await lockedWithPassword()
        service.deferRecoveryKey()
        service.finishOnboarding()
        service.recoveryKeySheetShown()
        _ = try await service.rotateRecoveryKey(password: Self.password).get()
        service.recoveryKeySaved()
        #expect(!service.isRecoveryKeySheetDue(now: dayAfter(.now)))
        #expect(!service.holdsBackLinkCard(now: dayAfter(.now)))
    }

    /// Any import that brought something in counts, also one with an error.
    @Test func importsWithItemsAreCounted() async throws {
        let service = await lockedWithPassword()
        service.acknowledgeRecoveryKey()
        service.finishOnboarding()
        let store = LibraryStore(vault: service)
        let importer = ImportCoordinator(vault: service, store: store)
        importer.start([PickedStub(image: image()), DocumentFileSource(url: URL(filePath: "/missing.pdf"))])
        for _ in 0..<3000 where importer.isRunning { try await Task.sleep(for: .milliseconds(20)) }
        #expect(importer.importsWithItems == 1)
        importer.start([DocumentFileSource(url: URL(filePath: "/missing.pdf"))])
        for _ in 0..<3000 where importer.isRunning { try await Task.sleep(for: .milliseconds(20)) }
        #expect(importer.importsWithItems == 1)
    }

    @Test func remindMeLaterDropsTheKeyAndRemindsUntilOneIsSaved() async throws {
        let service = await lockedWithPassword()
        let skipped = try #require(service.pendingRecoveryKey)
        service.deferRecoveryKey()
        #expect(service.pendingRecoveryKey == nil)
        service.finishOnboarding()
        #expect(service.isUnlocked)
        #expect(service.recoveryKeyReminder)
        // Only the fact is stored, never the key.
        for value in defaults.dictionaryRepresentation().values {
            #expect((value as? String)?.contains(skipped) != true)
        }

        // Unlocking goes straight into the vault and still reminds.
        service.lock()
        #expect(await service.unlock(password: Self.password) == .unlocked)
        #expect(service.isUnlocked)
        #expect(service.recoveryKeyReminder)

        // Issued but not confirmed yet: the reminder stays.
        let fresh = try await service.rotateRecoveryKey(password: Self.password).get()
        #expect(fresh != skipped)
        #expect(service.recoveryKeyReminder)
        service.recoveryKeySaved()
        #expect(!service.recoveryKeyReminder)

        service.lock()
        #expect(await service.checkRecoveryKey(skipped) != .valid(isMain: true))
        #expect(await service.checkRecoveryKey(fresh) == .valid(isMain: true))
    }

    @Test func savingTheKeyRightAwayShowsNoReminder() async {
        let service = await lockedWithPassword()
        service.acknowledgeRecoveryKey()
        service.finishOnboarding()
        #expect(service.isUnlocked)
        #expect(!service.recoveryKeyReminder)
    }
}
