import Foundation
import Testing
import ZeroEnclaveCore

@testable import ZeroEnclave

/// Against a real Enclave Link Server; runs only with a fresh pairing code:
/// `TEST_RUNNER_ELS_CODE=ZELP1:… xcodebuild test …`
@Suite(.enabled(if: ProcessInfo.processInfo.environment["ELS_CODE"] != nil), .serialized)
struct PinnedTransportTests {
    private let code = ProcessInfo.processInfo.environment["ELS_CODE"] ?? ""

    private func status(_ transport: PinnedTransport, _ address: String) async -> UInt16? {
        await Task.detached { transport.get(url: address + "/v1/hello", timeoutMs: 5000)?.status }.value
    }

    @Test func onlyThePinnedCertificateIsAccepted() async throws {
        let pairing = try #require(serverParsePairing(text: code))
        let address = try #require(pairing.addresses.first)
        let pinned = PinnedTransport(pins: pairing.pins)
        #expect(await status(pinned, address) == 200, "\(String(describing: pinned.lastFailure))")
        // behind a domain the same: App Transport Security would refuse this
        let parts = try #require(URLComponents(string: address))
        let ip = try #require(parts.host)
        let domain = address.replacing(ip, with: "link.example.org")
        let away = PinnedTransport(pins: pairing.pins, resolve: { _ in ip })
        #expect(await status(away, domain) == 200, "\(String(describing: away.lastFailure))")
        let spoofed = PinnedTransport(pins: [], resolve: { _ in ip })
        #expect(await status(spoofed, domain) == nil)
        #expect(spoofed.lastFailure == .certificate)

        for pins in [[], [Data(repeating: 1, count: 32)]] {
            let stranger = PinnedTransport(pins: pins)
            #expect(await status(stranger, address) == nil)
            #expect(stranger.lastFailure == .certificate)
        }
        let lookup = PinnedTransport(pins: [], acceptsAnyCertificate: true)
        #expect(await status(lookup, address) == 200)
        #expect(await status(pinned, "https://127.0.0.1:1") == nil)
        #expect(await status(pinned, "http://example.org") == nil)
    }
}
