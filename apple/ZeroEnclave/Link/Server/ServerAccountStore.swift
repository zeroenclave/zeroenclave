import Foundation
import Security
import ZeroEnclaveCore

#if ZE_LINK

/// The server this device syncs with: its identity and addresses, this device's key and the link
/// key (crypto §6.9.1, §6.9.4). One keychain item, this device only, not in backups; readable
/// after the first unlock, so a pass can finish on the lock screen.
enum ServerAccountStore {
    private static let service = "com.zeroenclave.link-server"

    enum Item: String {
        case server
        /// A server this device still has to sign off from; without the link key.
        case leaving
        /// The server of a vault destroyed by the panic password, until the server knows.
        case purging
    }

    private struct Stored: Codable {
        var v = 1
        let serverKey: Data
        let addresses: [String]
        let pins: [Data]
        let deviceSecret: Data
        let linkKey: Data
    }

    static func load(_ item: Item = .server) -> ServerAccount? {
        var result: CFTypeRef?
        let query = base(item).merging([
            kSecReturnData as String: true, kSecMatchLimit as String: kSecMatchLimitOne,
        ]) { $1 }
        guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess, let data = result as? Data,
            let s = try? PropertyListDecoder().decode(Stored.self, from: data), s.v == 1
        else { return nil }
        return ServerAccount(
            serverKey: s.serverKey, addresses: s.addresses, pins: s.pins, deviceSecret: s.deviceSecret,
            linkKey: s.linkKey)
    }

    @discardableResult
    static func save(_ a: ServerAccount, as item: Item = .server) -> Bool {
        let stored = Stored(
            serverKey: a.serverKey, addresses: a.addresses, pins: a.pins, deviceSecret: a.deviceSecret,
            linkKey: a.linkKey)
        guard let data = try? PropertyListEncoder().encode(stored) else { return false }
        let update = SecItemUpdate(base(item) as CFDictionary, [kSecValueData as String: data] as CFDictionary)
        guard update == errSecItemNotFound else { return update == errSecSuccess }
        let add = base(item).merging([
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
        ]) { $1 }
        return SecItemAdd(add as CFDictionary, nil) == errSecSuccess
    }

    static func delete(_ item: Item = .server) {
        SecItemDelete(base(item) as CFDictionary)
    }

    static func move(_ from: Item, to: Item) {
        guard let account = load(from), save(account, as: to) else { return }
        delete(from)
    }

    private static func base(_ item: Item) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: item.rawValue,
        ]
    }
}

#endif
