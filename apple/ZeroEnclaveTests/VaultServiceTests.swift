import Foundation
import Testing
import ZeroEnclaveCore

@testable import ZeroEnclave

@MainActor
struct VaultServiceTests {
    private static let password = "synthetic test passphrase"

    private let defaults = UserDefaults(suiteName: "ze-test-\(UUID().uuidString)")!

    private func makeRoot() -> URL {
        FileManager.default.temporaryDirectory
            .appending(path: "ze-test-\(UUID().uuidString)", directoryHint: .isDirectory)
            .appending(path: "Vault", directoryHint: .isDirectory)
    }

    private func makeService(
        root: URL, timeout: Duration = VaultService.defaultInactivityTimeout
    ) -> VaultService {
        VaultService(
            root: root, defaults: defaults, inactivityTimeout: timeout, calibrate: { kdfDefault() })
    }

    /// Runs onboarding to completion and returns the recovery key.
    @discardableResult
    private func onboard(_ service: VaultService) async -> String {
        service.beginOnboarding()
        let error = await service.createVault(password: Self.password)
        #expect(error == nil)
        let key = service.pendingRecoveryKey ?? ""
        service.acknowledgeRecoveryKey()
        service.finishOnboarding()
        return key
    }

    @Test func startsWithoutVault() {
        let service = makeService(root: makeRoot())
        guard case .noVault = service.state else {
            Issue.record("expected noVault")
            return
        }
    }

    @Test func existingVaultStartsLocked() async {
        let root = makeRoot()
        await onboard(makeService(root: root))
        let service = makeService(root: root)
        guard case .locked = service.state else {
            Issue.record("expected locked")
            return
        }
    }

    @Test func onboardingCreatesVaultAndUnlocks() async throws {
        let root = makeRoot()
        let service = makeService(root: root)
        service.beginOnboarding()
        guard case .onboarding = service.state else {
            Issue.record("expected onboarding")
            return
        }

        #expect(await service.createVault(password: Self.password) == nil)
        #expect(VaultService.vaultExists(at: root))
        let key = try #require(service.pendingRecoveryKey)
        #expect(key.split(separator: "-").count == 14)
        // The vault stays in onboarding until the key is acknowledged.
        service.finishOnboarding()
        guard case .onboarding = service.state else {
            Issue.record("left onboarding early")
            return
        }

        service.acknowledgeRecoveryKey()
        #expect(service.pendingRecoveryKey == nil)
        service.finishOnboarding()
        #expect(service.isUnlocked)
    }

    @Test func lockAndUnlockWithPassword() async {
        let service = makeService(root: makeRoot())
        await onboard(service)
        service.lock()
        guard case .locked = service.state else {
            Issue.record("expected locked")
            return
        }

        #expect(await service.unlock(password: "wrong password") == .wrongPassword)
        #expect(!service.isUnlocked)
        #expect(await service.unlock(password: Self.password) == .unlocked)
        #expect(service.isUnlocked)
    }

    @Test func lockDropsKeysInHandle() async throws {
        let service = makeService(root: makeRoot())
        await onboard(service)
        guard case .unlocked(let handle) = service.state else {
            Issue.record("not open")
            return
        }
        service.lock()
        #expect(handle.isLocked())
    }

    /// Opens nothing: "Forgot password?" is the only use of the key.
    private func isValid(_ key: String, at root: URL) -> Bool {
        (try? vaultCheckRecovery(root: root.path, recoveryKey: key)) != nil
    }

    @Test func recoveryKeySetsANewPassword() async throws {
        let root = makeRoot()
        let service = makeService(root: root)
        let key = await onboard(service)
        service.lock()

        guard case .failed = await service.checkRecoveryKey("not a key") else {
            Issue.record("expected failure")
            return
        }
        // Checking opens and changes nothing.
        #expect(await service.checkRecoveryKey(key) == .valid(isMain: true))
        guard case .locked = service.state else {
            Issue.record("the key opened the vault")
            return
        }
        #expect(await service.unlock(password: Self.password) == .unlocked)
        service.lock()

        #expect(await service.resetPassword(recoveryKey: key, new: "") != nil)
        #expect(isValid(key, at: root))
        #expect(await service.resetPassword(recoveryKey: key, new: "synthetic new passphrase") == nil)
        // The new key comes first, the vault after it.
        guard case .recoveryKeyReview = service.state else {
            Issue.record("expected recoveryKeyReview")
            return
        }
        #expect(service.keyReplacesOld && service.pendingKeyIsMain)
        let newKey = try #require(service.pendingRecoveryKey)
        service.acknowledgeRecoveryKey()
        service.finishOnboarding()
        #expect(service.isUnlocked && !service.keyReplacesOld)

        service.lock()
        #expect(!isValid(key, at: root))
        #expect(isValid(newKey, at: root))
        #expect(await service.unlock(password: Self.password) == .wrongPassword)
        #expect(await service.unlock(password: "synthetic new passphrase") == .unlocked)
        #expect(!service.recoveryKeyReminder)
    }

    @Test func closingBeforeTheNewKeyIsSavedIssuesAnother() async throws {
        let root = makeRoot()
        let first = makeService(root: root)
        let key = await onboard(first)
        first.lock()
        #expect(await first.resetPassword(recoveryKey: key, new: "synthetic new passphrase") == nil)
        let unsaved = try #require(first.pendingRecoveryKey)

        let service = makeService(root: root)
        #expect(await service.unlock(password: "synthetic new passphrase") == .unlocked)
        let shown = try #require(service.pendingRecoveryKey)
        #expect(shown != unsaved)
        service.deferRecoveryKey()
        service.finishOnboarding()
        #expect(service.recoveryKeyReminder)
    }

    @Test func innerEnclaveKeyResetsOnlyTheInnerEnclave() async throws {
        let root = makeRoot()
        let service = makeService(root: root)
        let mainKey = await onboard(service)
        let innerKey = try await service.createInnerEnclave(
            password: Self.password, innerPassword: "synthetic inner passphrase").get()
        service.lock()

        #expect(await service.checkRecoveryKey(innerKey) == .valid(isMain: false))
        // A password in use elsewhere is refused without saying where.
        #expect(
            await service.resetPassword(recoveryKey: innerKey, new: Self.password)
                == VaultService.message(for: ZeError.PasswordInUse))
        #expect(await service.resetPassword(recoveryKey: innerKey, new: "synthetic other passphrase") == nil)
        #expect(!service.pendingKeyIsMain)
        // Nothing to put off here, and the main vault's key counts as saved as before.
        service.deferRecoveryKey()
        #expect(service.pendingRecoveryKey != nil)
        service.acknowledgeRecoveryKey()
        service.finishOnboarding()
        #expect(!service.isMainVault)
        #expect(defaults.bool(forKey: VaultService.recoveryConfirmedKey))

        service.lock()
        #expect(isValid(mainKey, at: root))
        #expect(await service.unlock(password: Self.password) == .unlocked)
        #expect(service.isMainVault && !service.recoveryKeyReminder)
    }

    @Test func forgotPasswordNeedsThePrivacyCover() async {
        let service = makeService(root: makeRoot())
        await onboard(service)
        service.lock()
        #expect(!service.needsPrivacyCover)
        service.isResettingPassword = true
        #expect(service.needsPrivacyCover)
        service.isResettingPassword = false
        #expect(!service.needsPrivacyCover)
    }

    @Test func duressPasswordLooksLikeNormalUnlock() async throws {
        let service = makeService(root: makeRoot())
        await onboard(service)
        guard case .unlocked(let handle) = service.state else {
            Issue.record("not open")
            return
        }
        try handle.setDuress(password: Self.password, duressPassword: "synthetic duress passphrase")
        service.lock()
        #expect(await service.unlock(password: "synthetic duress passphrase") == .unlocked)
        #expect(service.isUnlocked)
    }

    @Test func autoLockSkippedWhileRecoveryKeyIsShown() async {
        let service = makeService(root: makeRoot())
        service.beginOnboarding()
        _ = await service.createVault(password: Self.password)
        service.lockIfNeeded()
        guard case .onboarding = service.state else {
            Issue.record("locked too early")
            return
        }
        #expect(service.pendingRecoveryKey != nil)

        service.acknowledgeRecoveryKey()
        service.lockIfNeeded()
        guard case .locked = service.state else {
            Issue.record("expected locked")
            return
        }
    }

    @Test func lockIfNeededLocksUnlockedVault() async {
        let service = makeService(root: makeRoot())
        await onboard(service)
        service.lockIfNeeded()
        guard case .locked = service.state else {
            Issue.record("expected locked")
            return
        }
    }

    @Test func inactivityTimeoutLocks() async throws {
        let service = makeService(root: makeRoot(), timeout: .milliseconds(150))
        await onboard(service)
        #expect(service.isUnlocked)
        try await Task.sleep(for: .milliseconds(700))
        guard case .locked = service.state else {
            Issue.record("expected locked")
            return
        }
    }

    @Test func rootIsCreatedWithCompleteProtection() throws {
        let root = makeRoot()
        try VaultService.prepareRoot(root)
        var isDir: ObjCBool = false
        #expect(FileManager.default.fileExists(atPath: root.path, isDirectory: &isDir) && isDir.boolValue)
        try VaultService.prepareRoot(root)
    }

    @Test func errorsMapToMessages() {
        #expect(VaultService.message(for: ZeError.WrongRecoveryKey).contains("recovery key"))
        #expect(VaultService.message(for: ZeError.HeaderTampered).contains("verified"))
        #expect(!VaultService.message(for: ZeError.Crypto).isEmpty)
    }

    @Test func interruptedOnboardingRotatesAndReviewsRecoveryKey() async throws {
        let root = makeRoot()
        let first = makeService(root: root)
        first.beginOnboarding()
        #expect(await first.createVault(password: Self.password) == nil)
        let oldKey = try #require(first.pendingRecoveryKey)
        #expect(defaults.bool(forKey: VaultService.recoveryConfirmedKey) == false)

        // Simulates a restart before the key was confirmed.
        let service = makeService(root: root)
        guard case .locked = service.state else {
            Issue.record("expected locked")
            return
        }
        #expect(await service.unlock(password: Self.password) == .unlocked)
        guard case .recoveryKeyReview = service.state else {
            Issue.record("expected recoveryKeyReview")
            return
        }
        let newKey = try #require(service.pendingRecoveryKey)
        #expect(newKey != oldKey)

        service.lockIfNeeded()
        guard case .recoveryKeyReview = service.state else {
            Issue.record("locked during key review")
            return
        }

        service.acknowledgeRecoveryKey()
        service.finishOnboarding()
        #expect(service.isUnlocked)
        #expect(defaults.bool(forKey: VaultService.recoveryConfirmedKey))

        service.lock()
        #expect(!isValid(oldKey, at: root))
        #expect(isValid(newKey, at: root))
    }
}
