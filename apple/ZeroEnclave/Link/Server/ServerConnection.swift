import Foundation
import ZeroEnclaveCore

#if ZE_LINK

/// How this device gets to a server: the scanned code, or address and code typed in.
enum ServerCode: Sendable {
    case scanned(String)
    case typed(address: String, code: String)

    var addresses: [String] {
        switch self {
        case .scanned(let text): serverParsePairing(text: text)?.addresses ?? []
        case .typed(let address, _): [address]
        }
    }
}

/// The user's own server as storage for Enclave Link: the core's server object and the transport
/// it uses.
final class ServerConnection: InterruptibleRemote, Sendable {
    /// "Sync over mobile data"; off by default, every change costs at least 8 MB.
    static let cellularKey = "linkServerCellular"

    let link: ServerLink
    let transport: PinnedTransport

    private init(link: ServerLink, transport: PinnedTransport) {
        self.link = link
        self.transport = transport
    }

    private static var allowsCellular: Bool { UserDefaults.standard.bool(forKey: cellularKey) }

    /// Pieces of objects on their way; ciphertext, deleted at every start.
    private static func partsDirectory() -> String {
        URL.cachesDirectory.appending(path: "link-parts-\(UUID().uuidString)", directoryHint: .isDirectory).path
    }

    static func cleanUp() {
        let fm = FileManager.default
        for url in (try? fm.contentsOfDirectory(at: .cachesDirectory, includingPropertiesForKeys: nil)) ?? []
        where url.lastPathComponent.hasPrefix("link-parts-") {
            try? fm.removeItem(at: url)
        }
    }

    private static func device(_ model: String, _ name: String?) -> ServerDevice {
        let app = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String
        return ServerDevice(model: DeviceModel.name ?? model, name: name, app: app ?? "")
    }

    /// Introduces this device with a pairing code. Also while setting up over mobile data: the
    /// user has just asked for it.
    static func pair(code: String, model: String, name: String?) async throws -> ServerConnection {
        try await pair(.scanned(code), model: model, name: name)
    }

    static func pair(_ code: ServerCode, model: String, name: String?) async throws -> ServerConnection {
        let device = device(model, name)
        guard case .scanned(let code) = code else { return try await pairTyped(code, device) }
        guard let pairing = serverParsePairing(text: code) else { throw ServerFailure.NotACode }
        let transport = PinnedTransport(pins: pairing.pins)
        return try await Task.detached(priority: .userInitiated) {
            let link = try ServerLink.pair(
                code: code, transport: transport, device: device, parts: partsDirectory())
            return ServerConnection(link: link, transport: transport)
        }.value
    }

    private static func pairTyped(_ code: ServerCode, _ device: ServerDevice) async throws -> ServerConnection {
        guard case .typed(let address, let code) = code else { throw ServerFailure.NotACode }
        let transport = PinnedTransport(pins: [], acceptsAnyCertificate: true)
        return try await Task.detached(priority: .userInitiated) {
            let link = try ServerLink.pairTyped(
                address: address, code: code, transport: transport, device: device, parts: partsDirectory())
            // Its certificates, from inside the tunnel.
            _ = try link.info()
            transport.setPins(link.pins())
            return ServerConnection(link: link, transport: transport)
        }.value
    }

    static func restore(
        _ account: ServerAccount, model: String, name: String?, anyNetwork: Bool = false
    ) -> ServerConnection? {
        let transport = PinnedTransport(pins: account.pins, allowsCellular: anyNetwork || allowsCellular)
        guard let link = try? ServerLink.restore(
            account: account, transport: transport, device: device(model, name), parts: partsDirectory())
        else { return nil }
        return ServerConnection(link: link, transport: transport)
    }

    func setInterrupted(_ value: Bool) {
        transport.setInterrupted(value)
    }

    /// This device goes off the server's list, now or, without a connection, at a later start.
    /// The link key is forgotten at once. `remembers` false leaves no trace on the device.
    func leave(remembers: Bool = true) {
        if remembers, var account = link.account() {
            account.linkKey = Data(count: 32)
            ServerAccountStore.save(account, as: .leaving)
        }
        Task.detached(priority: .utility) { [self] in
            transport.setInterrupted(false)
            if Self.signOff(link) { ServerAccountStore.delete(.leaving) }
        }
    }

    /// Makes up for a sign-off that did not get through.
    static func finishLeaving() {
        guard let account = ServerAccountStore.load(.leaving) else { return }
        // Connected to it again meanwhile with the same key: nothing to sign off.
        if ServerAccountStore.load()?.deviceSecret == account.deviceSecret {
            ServerAccountStore.delete(.leaving)
            return
        }
        Task.detached(priority: .utility) {
            guard let connection = restore(account, model: "", name: nil), signOff(connection.link) else { return }
            ServerAccountStore.delete(.leaving)
        }
    }

    /// The panic password (crypto §7.1): the server destroys the vault and tells its devices. Over
    /// any network. False without a connection.
    nonisolated static func purge(_ account: ServerAccount, order: Data) async -> Bool {
        await Task.detached(priority: .userInitiated) {
            guard let connection = restore(account, model: "", name: nil, anyNetwork: true) else { return true }
            guard connection.link.purge(order: order) else { return false }
            connection.leave()
            return true
        }.value
    }

    /// True once the server does not know this device any more.
    private static func signOff(_ link: ServerLink) -> Bool {
        do {
            try link.leave()
            return true
        } catch {
            return error as? ServerFailure == .Refused
        }
    }

    /// After "Sync over mobile data" was switched.
    func followSettings() {
        transport.setAllowsCellular(Self.allowsCellular)
    }

    /// Asks the server how it is, and keeps new addresses and certificates it names.
    func refresh() async -> ServerInfo? {
        await Task.detached(priority: .utility) { [link, transport] in
            guard let info = try? link.info() else { return nil }
            if let account = link.account() { transport.setPins(account.pins) }
            return info
        }.value
    }
}

#endif
