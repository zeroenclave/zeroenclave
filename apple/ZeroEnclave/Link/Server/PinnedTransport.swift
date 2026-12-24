import CryptoKit
import Foundation
import Network
import Security
import ZeroEnclaveCore

#if ZE_LINK

/// HTTPS to the user's own Enclave Link Server (crypto §6.9.5). Carries sealed frames and knows
/// nothing of their content: the server proves who it is inside the tunnel, with its own key.
/// TLS is the outer layer and accepts a valid certificate or a pinned self-signed one.
///
/// Built on Network.framework because App Transport Security refuses self-signed certificates
/// behind a domain, pinned or not, and switching it off for the whole app is no option.
final class PinnedTransport: ServerTransport, @unchecked Sendable {
    /// Why the last request got no answer.
    enum Failure: Equatable, Sendable {
        case unreachable(String)
        /// The connection broke off or stood still.
        case interrupted
        case certificate
        /// Switched off under Settings → Privacy & Security → Local Network.
        case localNetworkDenied
        /// Something else than the server answered.
        case unexpectedAnswer
    }

    /// Largest answer of a correct server: an 8 MiB slot in its frame.
    private static let maxBody = 8 * 1024 * 1024 + 128 * 1024

    private struct Address: Hashable {
        let host: String
        let port: UInt16

        init?(_ url: URL) {
            guard url.scheme == "https", let host = url.host(percentEncoded: false), !host.isEmpty else { return nil }
            self.host = host.trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
            port = UInt16(clamping: url.port ?? 443)
        }

        var isLiteral: Bool { IPv4Address(host) != nil || IPv6Address(host) != nil }

        var header: String {
            let name = host.contains(":") ? "[\(host)]" : host
            return port == 443 ? name : "\(name):\(port)"
        }
    }

    private let lock = NSLock()
    private var pins: Set<Data>
    private var idle: [Address: Connection] = [:]
    private var failure: Failure?
    private var allowsCellular: Bool
    private var interrupted = false
    private var active: [ObjectIdentifier: Connection] = [:]
    private var acceptsAnyCertificate: Bool
    private let resolve: @Sendable (String) -> String

    /// - Parameters:
    ///   - acceptsAnyCertificate: only for a server with a typed address, until `setPins`. The tunnel
    ///     checks who it is: only the server that made the typed code can answer to it.
    ///   - resolve: for tests: another place for a host name. Certificate checks keep the name.
    init(
        pins: [Data], allowsCellular: Bool = true, acceptsAnyCertificate: Bool = false,
        resolve: @escaping @Sendable (String) -> String = { $0 }
    ) {
        self.pins = Set(pins)
        self.allowsCellular = allowsCellular
        self.acceptsAnyCertificate = acceptsAnyCertificate
        self.resolve = resolve
    }

    deinit {
        idle.values.forEach { $0.cancel() }
    }

    /// The server has named its certificates inside the tunnel: from here on only those count.
    func setPins(_ new: [Data]) {
        lock.withLock {
            pins = Set(new)
            acceptsAnyCertificate = false
        }
    }

    var lastFailure: Failure? { lock.withLock { failure } }

    func setAllowsCellular(_ value: Bool) {
        let old = lock.withLock { () -> [Connection] in
            guard allowsCellular != value else { return [] }
            allowsCellular = value
            defer { idle.removeAll() }
            return Array(idle.values)
        }
        old.forEach { $0.cancel() }
    }

    /// While set, every request fails at once, also one that is under way.
    func setInterrupted(_ value: Bool) {
        let running = lock.withLock { () -> [Connection] in
            interrupted = value
            return value ? Array(active.values) : []
        }
        running.forEach { $0.cancel() }
    }

    /// After the app was suspended: a request never waits for a connection from before.
    func dropConnections() {
        let old = lock.withLock { () -> [Connection] in
            defer { idle.removeAll() }
            return Array(idle.values) + Array(active.values)
        }
        old.forEach { $0.cancel() }
    }

    // MARK: Requests, on the thread of the caller

    func post(url: String, body: Data, timeoutMs: UInt64) -> HttpReply? {
        request("POST", url, body, timeoutMs)
    }

    func get(url: String, timeoutMs: UInt64) -> HttpReply? {
        request("GET", url, nil, timeoutMs)
    }

    /// `timeoutMs` limits standing still, not the whole transfer: 8 MiB on a weak connection may
    /// take minutes as long as they move.
    private func request(_ method: String, _ url: String, _ body: Data?, _ timeoutMs: UInt64) -> HttpReply? {
        guard let url = URL(string: url), let address = Address(url) else { return nil }
        let timeout = DispatchTimeInterval.milliseconds(Int(clamping: timeoutMs))
        var head = "\(method) \(url.path(percentEncoded: true)) HTTP/1.1\r\nHost: \(address.header)\r\n"
        if let body { head += "Content-Type: application/octet-stream\r\nContent-Length: \(body.count)\r\n" }
        // Proxies on the way need not learn which app this is.
        head += "User-Agent: Mozilla/5.0\r\nAccept: */*\r\n\r\n"
        let message = Data(head.utf8) + (body ?? Data())

        guard lock.withLock({ () -> Bool in
            failure = interrupted ? .interrupted : nil
            return !interrupted
        }) else { return nil }
        if let kept = lock.withLock({ idle.removeValue(forKey: address) }) {
            var untouched = false
            if let reply = exchange(message, on: kept, address, timeout, untouched: &untouched) { return reply }
            // The server closes idle connections; then it has not seen this request. If it has
            // after all, the tunnel refuses the repeated frame.
            guard untouched else { return nil }
        }
        switch open(address, timeout) {
        case .success(let connection):
            var untouched = false
            return exchange(message, on: connection, address, timeout, untouched: &untouched)
        case .failure(let reason):
            lock.withLock { failure = reason.failure }
            return nil
        }
    }

    private func exchange(
        _ message: Data, on connection: Connection, _ address: Address, _ timeout: DispatchTimeInterval,
        untouched: inout Bool
    ) -> HttpReply? {
        // false: interrupted between connecting and here
        let id = ObjectIdentifier(connection)
        guard lock.withLock({ () -> Bool in
            if !interrupted { active[id] = connection }
            return !interrupted
        }) else {
            connection.cancel()
            return nil
        }
        defer { lock.withLock { _ = active.removeValue(forKey: id) } }
        var response = HTTPResponse(maxBody: Self.maxBody)
        var progress = HTTPResponse.Progress.more
        untouched = false
        var alive = connection.send(message, timeout: timeout)
        // An answer may come before the whole request is sent (413, 429).
        while progress == .more {
            let piece = connection.receive(timeout: timeout)
            if let data = piece.data { progress = response.append(data) }
            if progress == .more, piece.isEnd {
                alive = false
                untouched = response.isUntouched && !piece.timedOut
                if piece.isClean, response.finish() { progress = .complete }
                break
            }
        }
        guard progress == .complete else {
            connection.cancel()
            lock.withLock { failure = progress == .invalid ? .unexpectedAnswer : .interrupted }
            return nil
        }
        if alive, response.keepsAlive {
            let old = lock.withLock { idle.updateValue(connection, forKey: address) }
            old?.cancel()
        } else {
            connection.cancel()
        }
        return HttpReply(status: UInt16(clamping: response.status), body: response.body)
    }

    // MARK: Connecting

    private struct OpenError: Error { let failure: Failure }

    private func open(_ address: Address, _ timeout: DispatchTimeInterval) -> Result<Connection, OpenError> {
        let rejected = Flag()
        let tls = NWProtocolTLS.Options()
        let options = tls.securityProtocolOptions
        sec_protocol_options_set_min_tls_protocol_version(options, .TLSv12)
        sec_protocol_options_add_tls_application_protocol(options, "http/1.1")
        if !address.isLiteral { sec_protocol_options_set_tls_server_name(options, address.host) }
        let queue = DispatchQueue(label: "link-server")
        sec_protocol_options_set_verify_block(
            options,
            { [weak self] _, trust, complete in
                let trust = sec_trust_copy_ref(trust).takeRetainedValue()
                let accepted = self?.accepts(trust, host: address.host) ?? false
                if !accepted { rejected.set() }
                complete(accepted)
            }, queue)

        let tcp = NWProtocolTCP.Options()
        tcp.noDelay = true
        // Notices a dead line without waiting for the whole timeout.
        tcp.enableKeepalive = true
        tcp.keepaliveIdle = 10
        tcp.keepaliveInterval = 5
        tcp.keepaliveCount = 4
        let parameters = NWParameters(tls: tls, tcp: tcp)
        if !lock.withLock({ allowsCellular }) { parameters.prohibitedInterfaceTypes = [.cellular] }

        guard let port = NWEndpoint.Port(rawValue: address.port) else {
            return .failure(OpenError(failure: .unreachable("port")))
        }
        let connection = Connection(
            NWConnection(host: NWEndpoint.Host(resolve(address.host)), port: port, using: parameters), queue)
        let state = connection.open(timeout: timeout)
        if state == .ready { return .success(connection) }
        connection.cancel()
        if rejected.isSet { return .failure(OpenError(failure: .certificate)) }
        switch state {
        case .localNetworkDenied: return .failure(OpenError(failure: .localNetworkDenied))
        case .failed(let text): return .failure(OpenError(failure: .unreachable(text)))
        default: return .failure(OpenError(failure: .unreachable("timeout")))
        }
    }

    private func accepts(_ trust: SecTrust, host: String) -> Bool {
        if lock.withLock({ acceptsAnyCertificate }) { return true }
        SecTrustSetPolicies(trust, SecPolicyCreateSSL(true, host as CFString))
        if SecTrustEvaluateWithError(trust, nil) { return true }
        guard let key = Self.keyFingerprint(of: trust) else { return false }
        return lock.withLock { pins.contains(key) }
    }

    /// SHA-256 of the leaf's SubjectPublicKeyInfo. Self-signed certificates of the server have a
    /// P-256 key; any other key has no pin.
    private static func keyFingerprint(of trust: SecTrust) -> Data? {
        guard let chain = SecTrustCopyCertificateChain(trust) as? [SecCertificate], let leaf = chain.first,
            let key = SecCertificateCopyKey(leaf),
            let raw = SecKeyCopyExternalRepresentation(key, nil) as Data?,
            let p256 = try? P256.Signing.PublicKey(x963Representation: raw)
        else { return nil }
        return Data(SHA256.hash(data: p256.derRepresentation))
    }
}

private final class Flag: @unchecked Sendable {
    private let lock = NSLock()
    private var value = false
    func set() { lock.withLock { value = true } }
    var isSet: Bool { lock.withLock { value } }
}

/// One TLS connection with blocking calls, for the core's own thread. Each call waits at most
/// `timeout` for the next bit of progress.
private final class Connection: @unchecked Sendable {
    enum State: Equatable { case ready, timeout, localNetworkDenied, failed(String) }

    struct Piece {
        var data: Data?
        var isEnd = false
        /// Closed by the other end, not broken off.
        var isClean = false
        var timedOut = false
    }

    /// Hands one result from the connection's queue to the waiting thread.
    private final class Slot<T>: @unchecked Sendable {
        private let lock = NSLock()
        private let ready = DispatchSemaphore(value: 0)
        private var value: T?

        func put(_ new: T) {
            lock.withLock { if value == nil { value = new } }
            ready.signal()
        }

        func take(_ timeout: DispatchTimeInterval) -> T? {
            _ = ready.wait(timeout: .now() + timeout)
            return lock.withLock { value }
        }
    }

    private static let sendSize = 64 * 1024
    private let connection: NWConnection
    private let queue: DispatchQueue

    init(_ connection: NWConnection, _ queue: DispatchQueue) {
        self.connection = connection
        self.queue = queue
    }

    func cancel() { connection.cancel() }

    func open(timeout: DispatchTimeInterval) -> State {
        let slot = Slot<State>()
        let denied = Flag()
        connection.stateUpdateHandler = { [weak connection] state in
            switch state {
            case .ready: slot.put(.ready)
            case .failed(let error): slot.put(.failed(error.debugDescription))
            case .waiting(let error):
                // The system may be asking for the local network right now: an answer within the
                // timeout lets the connection go on.
                if connection?.currentPath?.unsatisfiedReason == .localNetworkDenied {
                    denied.set()
                } else {
                    slot.put(.failed(error.debugDescription))
                }
            default: break
            }
        }
        connection.start(queue: queue)
        return slot.take(timeout) ?? (denied.isSet ? .localNetworkDenied : .timeout)
    }

    /// False if the other end stopped taking data.
    func send(_ data: Data, timeout: DispatchTimeInterval) -> Bool {
        var rest = data[...]
        while !rest.isEmpty {
            let slot = Slot<Bool>()
            connection.send(
                content: Data(rest.prefix(Self.sendSize)),
                completion: .contentProcessed { slot.put($0 == nil) })
            guard slot.take(timeout) == true else { return false }
            rest = rest.dropFirst(Self.sendSize)
        }
        return true
    }

    func receive(timeout: DispatchTimeInterval) -> Piece {
        let slot = Slot<Piece>()
        connection.receive(minimumIncompleteLength: 1, maximumLength: 256 * 1024) { data, _, isComplete, error in
            slot.put(Piece(data: data, isEnd: isComplete || error != nil, isClean: isComplete && error == nil))
        }
        return slot.take(timeout) ?? Piece(isEnd: true, timedOut: true)
    }
}

#endif
