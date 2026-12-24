import Foundation
import LocalAuthentication
import Security

/// A secret in the keychain of this device that iOS hands out only after a condition is met: the
/// enrolled face, or a PIN. Symmetric throughout; the Secure Enclave holds the key to the item.
struct LockedKeychainItem {
    let service: String
    let account: String
    let condition: SecAccessControlCreateFlags

    private var query: [String: Any] { Self.query(service: service, account: account) }

    static func query(service: String, account: String) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecUseDataProtectionKeychain as String: true,
        ]
    }

    /// Only with a device passcode, never in a backup, never on another device.
    var access: SecAccessControl? {
        SecAccessControlCreateWithFlags(
            nil, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly, condition, nil)
    }

    /// Asks for attributes only, so the condition is not evaluated.
    var exists: Bool {
        let context = LAContext()
        context.interactionNotAllowed = true
        var request = query
        request[kSecReturnAttributes as String] = true
        request[kSecUseAuthenticationContext as String] = context
        // Any other answer, e.g. from a locked device, says nothing about the item. Taking it for gone
        // would turn Face ID or the PIN off.
        return SecItemCopyMatching(request as CFDictionary, nil) != errSecItemNotFound
    }

    /// Replaces the item. `context` carries the PIN, if that is the condition.
    func store(_ secret: Data, context: LAContext? = nil) -> OSStatus {
        guard let access else { return errSecParam }
        delete()
        var item = query
        item[kSecValueData as String] = secret
        item[kSecAttrAccessControl as String] = access
        item[kSecAttrSynchronizable as String] = false
        if let context { item[kSecUseAuthenticationContext as String] = context }
        return SecItemAdd(item as CFDictionary, nil)
    }

    func load(context: LAContext) -> (OSStatus, Data?) {
        var request = query
        request[kSecReturnData as String] = true
        request[kSecUseAuthenticationContext as String] = context
        var ref: CFTypeRef?
        let status = SecItemCopyMatching(request as CFDictionary, &ref)
        return (status, ref as? Data)
    }

    func delete() {
        SecItemDelete(query as CFDictionary)
    }

    static func randomSecret() -> Data? {
        var bytes = Data(count: 32)
        let status = bytes.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, $0.count, $0.baseAddress!) }
        return status == errSecSuccess ? bytes : nil
    }
}

/// Until 2026.12.3 both secrets were encrypted to a P-256 key in the Secure Enclave. Only opens
/// what is there; the next successful unlock moves it to a `LockedKeychainItem`.
struct LegacyEnclaveKey {
    let tag: String

    private var query: [String: Any] {
        [
            kSecClass as String: kSecClassKey,
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrApplicationTag as String: Data(tag.utf8),
        ]
    }

    /// Status of the key lookup or the code of the failed decryption.
    func decrypt(_ ciphertext: Data, context: LAContext) -> (OSStatus, Data?) {
        var request = query
        request[kSecReturnRef as String] = true
        request[kSecUseAuthenticationContext as String] = context
        var keyRef: CFTypeRef?
        let status = SecItemCopyMatching(request as CFDictionary, &keyRef)
        guard status == errSecSuccess, let keyRef else { return (status, nil) }
        var error: Unmanaged<CFError>?
        let plain = SecKeyCreateDecryptedData(
            keyRef as! SecKey, .eciesEncryptionCofactorVariableIVX963SHA256AESGCM,
            ciphertext as CFData, &error) as Data?
        let code = (error?.takeRetainedValue()).map { OSStatus(CFErrorGetCode($0)) } ?? errSecDecode
        return plain == nil ? (code, nil) : (errSecSuccess, plain)
    }

    func delete() {
        SecItemDelete(query as CFDictionary)
    }
}
