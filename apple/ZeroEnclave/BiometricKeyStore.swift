import Foundation
import LocalAuthentication
import Security

enum BiometricKeyError: Error, Equatable {
    case unavailable
    /// The system or the app dismissed the Face ID prompt.
    case cancelled
    /// The user dismissed the prompt; counts as a failed attempt (usually follows a non-match).
    case userCancelled
    /// The face did not match (or biometrics are locked out after repeated mismatches).
    case mismatch
    /// iOS locked biometrics after too many attempts; the device passcode re-enables them.
    case lockout
    /// No face is enrolled on this device.
    case notEnrolled
    /// The secret is gone (e.g. a new face was enrolled).
    case invalidated
    case failed
}

/// State of the biometric hardware as reported by the system.
enum BiometricAvailability: Equatable, Sendable {
    case available, lockedOut, notEnrolled, unavailable
}

/// Holds the device-bound `bio_key` (crypto §12).
/// Abstracted so tests can run without Face ID.
protocol BiometricKeyStore: Sendable {
    /// True if the key material exists in the keychain.
    var hasKey: Bool { get }
    /// True if biometrics can be used on this device.
    var isAvailable: Bool { get }
    /// Detailed state from `canEvaluatePolicy`; no prompt is shown.
    var availability: BiometricAvailability { get }
    /// Replaces any existing key and returns a fresh 32-byte `bio_key`; the caller wipes it.
    func createKey() throws -> Data
    /// Returns the `bio_key` after the biometric prompt; the caller wipes it.
    func loadKey(reason: String) throws -> Data
    /// Deletes the secret.
    func deleteKey()
}

extension Data {
    /// Overwrites the bytes in place.
    mutating func wipe() { resetBytes(in: 0..<count) }
}

/// Real implementation: a this-device-only keychain item that iOS hands out to the enrolled faces
/// only (`.biometryCurrentSet`, no passcode fallback).
struct KeychainBiometricStore: BiometricKeyStore {
    nonisolated static let identifier = "com.zeroenclave.app.biometric"
    private static let legacyAccount = "bio-key"

    private let item = LockedKeychainItem(
        service: identifier, account: "bio-secret", condition: .biometryCurrentSet)
    private let legacyKey = LegacyEnclaveKey(tag: identifier)

    private var legacyQuery: [String: Any] {
        LockedKeychainItem.query(service: Self.identifier, account: Self.legacyAccount)
    }

    private var legacyCiphertext: Data? {
        var query = legacyQuery
        query[kSecReturnData as String] = true
        var ref: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &ref) == errSecSuccess else { return nil }
        return ref as? Data
    }

    var hasKey: Bool { item.exists || legacyCiphertext != nil }

    var isAvailable: Bool {
        var error: NSError?
        return LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error)
    }

    var availability: BiometricAvailability {
        var error: NSError?
        if LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error) {
            return .available
        }
        switch (error?.code).flatMap(LAError.Code.init(rawValue:)) {
        case .biometryLockout: return .lockedOut
        case .biometryNotEnrolled: return .notEnrolled
        default: return .unavailable
        }
    }

    func createKey() throws -> Data {
        guard isAvailable else { throw BiometricKeyError.unavailable }
        deleteKey()
        guard var secret = LockedKeychainItem.randomSecret() else { throw BiometricKeyError.failed }
        guard item.store(secret) == errSecSuccess else {
            secret.wipe()
            throw BiometricKeyError.failed
        }
        return secret
    }

    func loadKey(reason: String) throws -> Data {
        let context = LAContext()
        context.localizedReason = reason
        // An empty title hides the "Enter Password" fallback.
        context.localizedFallbackTitle = ""
        if !item.exists, let legacyCiphertext {
            return try loadLegacy(legacyCiphertext, context: context)
        }
        guard item.exists, let access = item.access else { throw BiometricKeyError.invalidated }
        // The prompt on its own says what went wrong; the keychain alone would not.
        try Self.evaluate(access, context: context, reason: reason)
        let (status, secret) = item.load(context: context)
        switch status {
        case errSecSuccess:
            guard let secret, secret.count == 32 else { throw BiometricKeyError.invalidated }
            deleteLegacy()
            return secret
        // The face was right, but not enrolled when the item was made.
        case errSecAuthFailed: throw BiometricKeyError.invalidated
        default: throw Self.classify(status)
        }
    }

    /// Waits for the prompt; called off the main thread.
    private static func evaluate(_ access: SecAccessControl, context: LAContext, reason: String) throws {
        final class Answer: @unchecked Sendable { var code: Int? }
        let (answer, done) = (Answer(), DispatchSemaphore(value: 0))
        context.evaluateAccessControl(access, operation: .useItem, localizedReason: reason) { ok, error in
            answer.code = ok ? nil : (error as NSError?)?.code ?? Int(errSecInternalError)
            done.signal()
        }
        done.wait()
        if let code = answer.code { throw classify(OSStatus(code)) }
    }

    /// Opens what 2026.12.3 has stored and moves it over; stays as it is if that fails.
    private func loadLegacy(_ ciphertext: Data, context: LAContext) throws -> Data {
        let (status, secret) = legacyKey.decrypt(ciphertext, context: context)
        guard status == errSecSuccess else { throw Self.classify(status) }
        guard let secret, secret.count == 32 else { throw BiometricKeyError.invalidated }
        if item.store(secret) == errSecSuccess { deleteLegacy() }
        return secret
    }

    private func deleteLegacy() {
        SecItemDelete(legacyQuery as CFDictionary)
        legacyKey.delete()
    }

    func deleteKey() {
        item.delete()
        deleteLegacy()
    }

    private static func classify(_ status: OSStatus) -> BiometricKeyError {
        switch status {
        case errSecItemNotFound: .invalidated
        case OSStatus(LAError.biometryLockout.rawValue): .lockout
        case OSStatus(LAError.biometryNotEnrolled.rawValue): .notEnrolled
        case OSStatus(LAError.biometryNotAvailable.rawValue): .unavailable
        case errSecAuthFailed, OSStatus(LAError.authenticationFailed.rawValue): .mismatch
        case errSecUserCanceled, OSStatus(LAError.userCancel.rawValue): .userCancelled
        case OSStatus(LAError.systemCancel.rawValue), OSStatus(LAError.appCancel.rawValue): .cancelled
        // The app was not in the foreground yet (e.g. the prompt raced the launch): retryable.
        case errSecInteractionNotAllowed, OSStatus(LAError.notInteractive.rawValue): .cancelled
        default: .failed
        }
    }
}

/// Persistent count of failed Face ID evaluations; survives app restarts.
protocol BiometricFailureCounter: Sendable {
    /// Failed attempts since the last successful unlock.
    var count: Int { get }
    /// Adds one failure and returns the new count.
    @discardableResult func recordFailure() -> Int
    /// Deletes the stored counter.
    func reset()
}

/// Keychain-backed counter: this-device-only, not synced, never in UserDefaults.
struct KeychainBiometricFailureCounter: BiometricFailureCounter {
    nonisolated static let identifier = "com.zeroenclave.app.biometric-failures"
    private static let account = "failures"

    private var query: [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Self.identifier,
            kSecAttrAccount as String: Self.account,
            kSecUseDataProtectionKeychain as String: true,
        ]
    }

    var count: Int {
        var request = query
        request[kSecReturnData as String] = true
        var ref: CFTypeRef?
        let status = SecItemCopyMatching(request as CFDictionary, &ref)
        if status == errSecItemNotFound { return 0 }
        // Fail closed: an unreadable or malformed counter blocks Face ID.
        guard status == errSecSuccess, let data = ref as? Data,
            let text = String(data: data, encoding: .utf8), let value = Int(text), value >= 0
        else { return Int.max }
        return value
    }

    @discardableResult
    func recordFailure() -> Int {
        let current = count
        guard current < Int.max else { return current }
        let next = current + 1
        let data = Data(String(next).utf8)
        let status = SecItemUpdate(query as CFDictionary, [kSecValueData as String: data] as CFDictionary)
        if status == errSecItemNotFound {
            var item = query
            item[kSecValueData as String] = data
            item[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
            item[kSecAttrSynchronizable as String] = false
            SecItemAdd(item as CFDictionary, nil)
        }
        return next
    }

    func reset() {
        SecItemDelete(query as CFDictionary)
    }
}

/// Kernel boot time and wall clock in Unix seconds, as the core expects them.
enum SystemClock {
    static func bootTime() -> UInt64 {
        var mib = [CTL_KERN, KERN_BOOTTIME]
        var value = timeval()
        var size = MemoryLayout<timeval>.stride
        guard sysctl(&mib, 2, &value, &size, nil, 0) == 0, value.tv_sec > 0 else { return 0 }
        return UInt64(value.tv_sec)
    }

    static func now() -> UInt64 {
        UInt64(max(0, Date().timeIntervalSince1970))
    }
}
