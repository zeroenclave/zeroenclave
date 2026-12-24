import Foundation
import Testing
import UIKit
import ZeroEnclaveCore

@testable import ZeroEnclave

@MainActor
struct IntruderTests {
    private static let password = "synthetic test passphrase"

    private let defaults = UserDefaults(suiteName: "ze-test-\(UUID().uuidString)")!

    private func jpeg() -> Data {
        UIGraphicsImageRenderer(size: CGSize(width: 72, height: 96)).image { context in
            UIColor.orange.setFill()
            context.fill(CGRect(x: 0, y: 0, width: 72, height: 96))
        }.jpegData(compressionQuality: 0.8)!
    }

    @Test func attemptNamesMatchTheVaultFormat() {
        for attempt in [IntruderAttempt.password, .recovery, .pin, .biometric] {
            #expect(IntruderAttempt(coreName: attempt.coreName) == attempt)
        }
        #expect(IntruderAttempt(coreName: "duress") == nil)
    }

    @Test func sealedPhotoIsKeptAndReportedAfterUnlock() async throws {
        let root = FileManager.default.temporaryDirectory
            .appending(path: "ze-test-\(UUID().uuidString)", directoryHint: .isDirectory)
            .appending(path: "Vault", directoryHint: .isDirectory)
        let service = VaultService(root: root, defaults: defaults, calibrate: { kdfDefault() })
        service.beginOnboarding()
        _ = await service.createVault(password: Self.password)
        service.acknowledgeRecoveryKey()
        service.finishOnboarding()
        #expect(await service.setIntruderPhotos(true))
        #expect(service.intruderEnabled)
        service.lock()

        // What the camera path does after a failed attempt, without the camera.
        #expect(try vaultCaptureIntruder(root: root.path, atMs: 1_797_249_600_000, attempt: .pin, jpeg: jpeg()))
        #expect(await service.unlock(password: Self.password) == .unlocked)
        for _ in 0..<50 where service.intruderReport == nil {
            try await Task.sleep(for: .milliseconds(100))
        }
        let report = try #require(service.intruderReport)
        #expect(report.entries.map(\.attempt) == [.pin])
        #expect(report.entries.first?.image != nil)

        let store = LibraryStore(vault: service)
        await store.reload()
        #expect(store.intruders.map(\.id) == report.entries.map(\.id))
        #expect(store.intruders.first?.intruderAttempt == .pin)
        #expect(store.photos.isEmpty)

        // Sealed files are gone after keeping; a second unlock reports nothing new.
        service.lock()
        service.intruderReport = nil
        #expect(await service.unlock(password: Self.password) == .unlocked)
        try await Task.sleep(for: .milliseconds(300))
        #expect(service.intruderReport == nil)
    }
}
