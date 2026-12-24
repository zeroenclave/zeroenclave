import Foundation
import LocalAuthentication
import Security

enum PinKeyError: Error, Equatable {
    case unavailable
    /// iOS rejected the PIN.
    case wrongPin
    /// The secret is gone, or PIN unlock is paused.
    case invalidated
    case failed
}

/// Holds the device-bound `se_secret` for PIN unlock (crypto §12), which iOS hands out only for
/// the PIN. Abstracted so tests can run without a device passcode.
protocol PinKeyStore: Sendable {
    /// True if the key material exists in the keychain, active or paused.
    var hasKey: Bool { get }
    /// True if PIN unlock waits for the master password.
    var isPaused: Bool { get }
    /// Replaces any existing key and returns a fresh 32-byte `se_secret`; the caller wipes it.
    /// `password` is what the core derives from the PIN (`PinEntry.keychainPassword`), never the PIN.
    func createKey(password: String) throws -> Data
    /// Returns the `se_secret` for this PIN; the caller wipes it. One attempt: PIN unlock is
    /// paused before the PIN is tried and made active again only if it was right.
    /// `pin` itself only opens what 2026.12.3 has stored.
    func loadKey(password: String, pin: String) throws -> Data
    /// Pauses PIN unlock until `resume`, e.g. on a manual lock.
    func pause()
    /// After a password or recovery unlock: the same PIN works again.
    func resume()
    /// Deletes the secret.
    func deleteKey()
}

/// A secret that opens with the password derived from the PIN only. The simulator hands keychain items out for any PIN, so
/// the tests bring their own there.
protocol PinLockedSecret: Sendable {
    var exists: Bool { get }
    func store(_ secret: Data, password: String) -> Bool
    /// `errSecItemNotFound` if it is gone, any other failure is a wrong PIN.
    func load(password: String) -> (OSStatus, Data?)
    func delete()
}

/// The keychain item with the derived password as application password. The keychain refuses a
/// wrong one before anything else runs; deriving it costs an Argon2id run per guess.
struct PinLockedItem: PinLockedSecret {
    private let item: LockedKeychainItem

    init(service: String) {
        item = LockedKeychainItem(service: service, account: "pin-secret", condition: .applicationPassword)
    }

    var exists: Bool { item.exists }

    func store(_ secret: Data, password: String) -> Bool {
        item.store(secret, context: Self.context(password)) == errSecSuccess
    }

    func load(password: String) -> (OSStatus, Data?) { item.load(context: Self.context(password)) }

    func delete() { item.delete() }

    /// Context that hands the password to the keychain without any system UI.
    static func context(_ password: String) -> LAContext {
        let context = LAContext()
        context.interactionNotAllowed = true
        context.setCredential(Data(password.utf8), type: .applicationPassword)
        return context
    }
}

/// Real implementation: a this-device-only keychain item with the password derived from the PIN
/// as application password.
///
/// One attempt per entry: a second item without content, the permit, says that the PIN may be
/// tried. Every attempt deletes it before the PIN reaches the keychain, and deleting succeeds for
/// one caller only. It comes back after the right PIN or the master password. No permit, for
/// whatever reason, means paused.
struct KeychainPinStore: PinKeyStore {
    nonisolated static let defaultService = "com.zeroenclave.app.pin"
    private static let legacyAccount = "se-secret"
    private static let legacyPausedAccount = "se-secret-paused"

    private let service: String
    private let item: any PinLockedSecret
    private let legacyKey: LegacyEnclaveKey

    init(service: String = defaultService, item: (any PinLockedSecret)? = nil) {
        self.service = service
        self.item = item ?? PinLockedItem(service: service)
        legacyKey = LegacyEnclaveKey(tag: service)
    }

    private var permit: [String: Any] { query("pin-permit") }
    private var legacy: [String: Any] { query(Self.legacyAccount) }
    private var legacyPaused: [String: Any] { query(Self.legacyPausedAccount) }

    private func query(_ account: String) -> [String: Any] {
        LockedKeychainItem.query(service: service, account: account)
    }

    var hasKey: Bool { item.exists || exists(legacy) || exists(legacyPaused) }

    var isPaused: Bool {
        item.exists ? !exists(permit) : !exists(legacy) && exists(legacyPaused)
    }

    func pause() {
        SecItemDelete(permit as CFDictionary)
        move(from: legacy, to: legacyPaused)
    }

    func resume() {
        if item.exists { store(Data([1]), in: permit) }
        move(from: legacyPaused, to: legacy)
    }

    func createKey(password: String) throws -> Data {
        deleteKey()
        guard var secret = LockedKeychainItem.randomSecret() else { throw PinKeyError.failed }
        guard keep(secret, password: password) else {
            deleteKey()
            secret.wipe()
            throw PinKeyError.unavailable
        }
        return secret
    }

    private func keep(_ secret: Data, password: String) -> Bool {
        item.store(secret, password: password) && store(Data([1]), in: permit)
    }

    func loadKey(password: String, pin: String) throws -> Data {
        guard item.exists else { return try loadLegacy(pin: pin, password: password) }
        // Use up the attempt first: killing the app from here on leaves PIN unlock paused.
        guard SecItemDelete(permit as CFDictionary) == errSecSuccess else { throw PinKeyError.invalidated }
        let (status, secret) = item.load(password: password)
        if status == errSecItemNotFound { throw PinKeyError.invalidated }
        guard let secret, secret.count == 32 else { throw PinKeyError.wrongPin }
        guard store(Data([1]), in: permit) else { throw PinKeyError.failed }
        deleteLegacy()
        return secret
    }

    /// Opens what 2026.12.3 has stored (its key knows the PIN itself), with its own single attempt,
    /// and moves it over under `password`; stays as it is if that fails.
    private func loadLegacy(pin: String, password: String) throws -> Data {
        guard let ciphertext = read(legacy) else { throw PinKeyError.invalidated }
        guard move(from: legacy, to: legacyPaused) else { throw PinKeyError.failed }
        let (status, secret) = legacyKey.decrypt(ciphertext, context: PinLockedItem.context(pin))
        if status == errSecItemNotFound { throw PinKeyError.invalidated }
        guard let secret, secret.count == 32 else { throw PinKeyError.wrongPin }
        if keep(secret, password: password) {
            deleteLegacy()
        } else {
            item.delete()
            guard move(from: legacyPaused, to: legacy) else { throw PinKeyError.failed }
        }
        return secret
    }

    private func deleteLegacy() {
        SecItemDelete(legacy as CFDictionary)
        SecItemDelete(legacyPaused as CFDictionary)
        legacyKey.delete()
    }

    func deleteKey() {
        SecItemDelete(permit as CFDictionary)
        item.delete()
        deleteLegacy()
    }

    // MARK: Plain items

    private func exists(_ base: [String: Any]) -> Bool {
        SecItemCopyMatching(base as CFDictionary, nil) == errSecSuccess
    }

    private func read(_ base: [String: Any]) -> Data? {
        var query = base
        query[kSecReturnData as String] = true
        var ref: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &ref) == errSecSuccess else { return nil }
        return ref as? Data
    }

    /// Copies the content to `to`, then deletes `from`; the copy comes first so it is never lost.
    @discardableResult
    private func move(from: [String: Any], to: [String: Any]) -> Bool {
        guard let data = read(from) else { return false }
        guard store(data, in: to) else { return false }
        return SecItemDelete(from as CFDictionary) == errSecSuccess
    }

    @discardableResult
    private func store(_ data: Data, in base: [String: Any]) -> Bool {
        SecItemDelete(base as CFDictionary)
        var item = base
        item[kSecValueData as String] = data
        item[kSecAttrAccessible as String] = kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly
        item[kSecAttrSynchronizable as String] = false
        return SecItemAdd(item as CFDictionary, nil) == errSecSuccess
    }
}

/// The six digits of an unlock PIN.
enum UnlockPin {
    static let length = 6

    static func sanitized(_ text: String) -> String {
        String(text.filter(\.isASCII).filter(\.isNumber).prefix(length))
    }

    static func isValid(_ pin: String) -> Bool {
        pin.count == length && sanitized(pin) == pin
    }
}
