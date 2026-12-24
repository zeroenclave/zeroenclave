import Foundation
import Security
import ZeroEnclaveCore

/// Per-device key for the link state MAC (crypto §6.8.3): 32 random bytes in the keychain, this
/// device only, not in backups. A file in the app container cannot switch Link on without it.
enum LinkDeviceKey {
    private static let service = "com.zeroenclave.link-device-key"

    /// Reads the key or creates it on first use, then hands it to the core. A keychain that is
    /// not available yet (before the first unlock after a reboot) leaves Link off for now.
    static func install() {
        guard let key = load() else { return }
        try? linkSetDeviceKey(key: key)
    }

    private static func load() -> Data? {
        var result: CFTypeRef?
        let query = base.merging([
            kSecReturnData as String: true, kSecMatchLimit as String: kSecMatchLimitOne,
        ]) { $1 }
        switch SecItemCopyMatching(query as CFDictionary, &result) {
        case errSecSuccess:
            guard let data = result as? Data, data.count == 32 else { return nil }
            return data
        case errSecItemNotFound:
            var bytes = [UInt8](repeating: 0, count: 32)
            guard SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes) == errSecSuccess else { return nil }
            let data = Data(bytes)
            let add = base.merging([
                kSecValueData as String: data,
                kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
            ]) { $1 }
            return SecItemAdd(add as CFDictionary, nil) == errSecSuccess ? data : nil
        default:
            return nil
        }
    }

    private static var base: [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: "device",
        ]
    }
}
