import Foundation
import Testing
import ZeroEnclaveCore

@testable import ZeroEnclave

/// The whole way on a real Enclave Link Server, as the user goes it; runs only with a pairing
/// code of an empty vault: `TEST_RUNNER_ELS_CODE=ZELP1:… xcodebuild test …`
@MainActor
@Suite(.enabled(if: ProcessInfo.processInfo.environment["ELS_CODE"] != nil), .serialized)
struct ServerSyncTests {
    private let defaults = UserDefaults(suiteName: "ze-server-\(UUID().uuidString)")!

    private func makeRoot() -> URL {
        FileManager.default.temporaryDirectory
            .appending(path: "ze-server-\(UUID().uuidString)", directoryHint: .isDirectory)
            .appending(path: "Vault", directoryHint: .isDirectory)
    }

    private func photo(_ seed: UInt8, _ size: Int) -> Data {
        Data((0..<size).map { UInt8(truncatingIfNeeded: ($0 &* 31) >> 3) ^ seed })
    }

    private func add(_ bytes: Data, to handle: VaultHandle) throws {
        let session = try handle.beginImport(
            kind: .photo, meta: ItemMeta(filename: "a.jpg", created: nil, imported: 1, mime: "image/jpeg",
                width: 1, height: 1, duration: nil, size: UInt64(bytes.count), pages: nil))
        let writer = try session.addObject(role: .original)
        try writer.write(data: bytes)
        try writer.finish()
        _ = try session.commit()
    }

    private func originals(_ handle: VaultHandle) throws -> Set<Data> {
        Set(
            try handle.items().compactMap { item in
                guard let object = item.objects.first(where: { $0.role == .original }) else { return nil }
                return try handle.openObject(objectId: object.objectId).readAll()
            })
    }

    /// Every phone has a keychain of its own; here they take turns with one.
    private func services(_ root: URL, password: String?, sameKeychain: Bool = false, iCloud: MemoryRemoteStore? = nil) async throws
        -> (VaultService, LinkService)
    {
        if !sameKeychain { ServerAccountStore.delete() }
        let vault = VaultService(root: root, defaults: defaults, calibrate: { kdfDefault() })
        if let password {
            vault.beginOnboarding()
            #expect(await vault.createVault(password: password) == nil)
            vault.acknowledgeRecoveryKey()
            vault.finishOnboarding()
        }
        let purchases = LinkPurchases(defaults: defaults)
        purchases.grantForTesting()
        let link = LinkService(root: root, vault: vault, purchases: purchases, remote: iCloud ?? MemoryRemoteStore())
        return (vault, link)
    }

    @Test func setUpAddDevicesMergeAndTurnOff() async throws {
        ServerAccountStore.delete()
        defer { ServerAccountStore.delete() }
        let first = photo(1, 20_000_000), second = photo(2, 300_000), third = photo(3, 9_000_000)
        let (passwordA, passwordC) = ("password of phone a", "password of phone c")

        // Phone A syncs with iCloud and switches to the empty server.
        let iCloudA = MemoryRemoteStore()
        let (vaultA, a) = try await services(makeRoot(), password: passwordA, iCloud: iCloudA)
        try add(first, to: try #require(vaultA.linkHandle))
        try await a.enable()
        #expect(a.storage == .iCloud && a.isActive && !iCloudA.isEmpty)
        let code = try #require(ProcessInfo.processInfo.environment["ELS_CODE"])
        if let digits = ProcessInfo.processInfo.environment["ELS_DIGITS"] {
            print("probe: pairing by hand")
            // Without a camera: address and code.
            let full = try #require(serverParsePairing(text: code)?.addresses.first)
            let address = full.replacing("https://", with: " ")
            await #expect(throws: ServerFailure.NotAnAddress) {
                _ = try await a.connectServer(.typed(address: "not an address", code: digits))
            }
            await #expect(throws: ServerFailure.NotACode) {
                _ = try await a.connectServer(.typed(address: address, code: "12345678"))
            }
            await #expect(throws: ServerFailure.Refused) {
                _ = try await a.connectServer(.typed(address: address, code: "00000-00000-00000-00000"))
            }
            let typed = ServerCode.typed(address: address, code: digits.lowercased())
            #expect(try await a.connectServer(typed).hasVault == false)
            #expect(a.server?.link.pins().isEmpty == false)
        } else {
            #expect(try await a.connectServer(code: code).hasVault == false)
        }
        #expect(a.storage == .iCloud && a.isOn, "still in use while the server is looked at")
        try await a.switchStorage()
        await a.sync()
        #expect(a.storage == .server && a.isActive && a.percent == 100)
        #expect(a.hasOldICloudVault && !iCloudA.isEmpty)
        try await a.removeOldICloudVault()
        #expect(!a.hasOldICloudVault && iCloudA.isEmpty)

        // Phone B is new: a code from A, the password, and everything is there.
        let toB = try await a.invite()
        let (vaultB, b) = try await services(makeRoot(), password: nil)
        #expect(try await b.connectServer(code: toB.code).hasVault)
        await #expect(throws: ServerFailure.WrongPassword) { try await b.openServerVault(password: "wrong") }
        try await b.openServerVault(password: passwordA)
        try await b.useServer()
        try await b.join()
        vaultB.vaultAppeared()
        #expect(await vaultB.unlock(password: passwordA) == .unlocked)
        await b.sync()
        #expect(b.isActive && b.percent == 100)
        #expect(try originals(try #require(vaultB.linkHandle)) == [first])
        #expect(await a.serverDeviceCount() == 2)
        await #expect(throws: ServerFailure.Refused) { _ = try await b.connectServer(code: toB.code) }

        // Both ways; B is cut off in the middle of an upload and goes on later.
        try add(second, to: try #require(vaultA.linkHandle))
        await a.sync()
        let again = try #require(ServerAccountStore.load())
        let relaunched = try #require(ServerConnection.restore(again, model: "iPhone", name: nil))
        let engineB = try LinkEngine(
            root: b.root.path, remote: try relaunched.link.remote(), model: "iPhone", name: nil)
        let handleB = try #require(vaultB.linkHandle)
        try add(third, to: handleB)
        let cut = Task.detached { try? engineB.sync(vault: handleB, nowMs: LinkService.nowMs(), progress: nil) }
        try await Task.sleep(for: .milliseconds(150))
        relaunched.setInterrupted(true)
        let report = await cut.value
        relaunched.setInterrupted(false)
        print("probe: interrupted pass ended", String(describing: report?.status))
        let after = try await Task.detached {
            try engineB.sync(vault: handleB, nowMs: LinkService.nowMs(), progress: nil)
        }.value
        #expect(after.percent == 100)
        await a.sync()
        #expect(try originals(try #require(vaultA.linkHandle)) == [first, second, third])
        #expect(try originals(handleB) == [first, second, third])

        // Phone C has a vault of its own and merges.
        let toC = try await a.invite()
        let rootC = makeRoot()
        let (vaultC, c) = try await services(rootC, password: passwordC)
        let own = photo(9, 1_000_000)
        try add(own, to: try #require(vaultC.linkHandle))
        #expect(try await c.connectServer(code: toC.code).hasVault)
        await #expect(throws: ServerFailure.WrongPassword) { try await c.openServerVault(password: passwordC) }
        try await c.openServerVault(password: passwordA)
        try await c.useServer()
        await #expect(throws: ZeError.RemoteOccupied) { try await c.enable() }
        try await c.adopt(localPassword: passwordC, linkPassword: passwordA)
        guard case .locked = vaultC.state else { Issue.record("expected locked"); return }

        // C starts again: the keychain leads back to the server.
        let (vaultC2, c2) = try await services(rootC, password: nil, sameKeychain: true)
        #expect(c2.storage == .server && c2.isOn)
        #expect(await vaultC2.unlock(password: passwordA) == .unlocked)
        await c2.sync()
        #expect(c2.isActive)
        await a.sync()
        #expect(try originals(try #require(vaultA.linkHandle)) == [first, second, third, own])

        // A phone whose Link was turned off without telling the server signs off at the next start.
        let toD = try await c2.invite()
        let lost = try await ServerConnection.pair(code: toD.code, model: "iPhone", name: nil)
        try await Task.detached { try lost.link.openVault(password: passwordA) }.value
        let mine = try #require(ServerAccountStore.load() ?? c2.server?.link.account())
        #expect(ServerAccountStore.save(try #require(lost.link.account())))
        #expect(await c2.serverDeviceCount() == 4)
        let (_, d) = try await services(makeRoot(), password: nil, sameKeychain: true)
        #expect(!d.isOn && ServerAccountStore.load() == nil)
        for _ in 0..<50 where await c2.serverDeviceCount() != 3 { try await Task.sleep(for: .milliseconds(100)) }
        #expect(await c2.serverDeviceCount() == 3)
        #expect(ServerAccountStore.load(.leaving) == nil)
        #expect(ServerAccountStore.save(mine))

        // Phone B switches to iCloud; the others stay with the server.
        let iCloudB = MemoryRemoteStore()
        #expect(ServerAccountStore.save(again))
        let (vaultB2, b2) = try await services(b.root, password: nil, sameKeychain: true, iCloud: iCloudB)
        #expect(b2.storage == .server)
        #expect(await vaultB2.unlock(password: passwordA) == .unlocked)
        await b2.sync()
        try await b2.switchStorage()
        await b2.sync()
        #expect(b2.storage == .iCloud && b2.isActive && b2.percent == 100 && !iCloudB.isEmpty)
        #expect(ServerAccountStore.load() == nil)
        for _ in 0..<50 where await c2.serverDeviceCount() != 2 { try await Task.sleep(for: .milliseconds(100)) }
        #expect(await c2.serverDeviceCount() == 2)

        // A switch to the server that was cut off in the middle: iCloud stays in use.
        let toHalf = try await c2.invite()
        let half = try await ServerConnection.pair(code: toHalf.code, model: "iPhone", name: nil)
        try await Task.detached { try half.link.openVault(password: passwordA) }.value
        #expect(ServerAccountStore.save(try #require(half.link.account())))
        let (_, b3) = try await services(b.root, password: nil, sameKeychain: true, iCloud: iCloudB)
        #expect(b3.storage == .iCloud && b3.isOn && ServerAccountStore.load() == nil)
        for _ in 0..<50 where await c2.serverDeviceCount() != 2 { try await Task.sleep(for: .milliseconds(100)) }
        #expect(await c2.serverDeviceCount() == 2)
        #expect(ServerAccountStore.save(mine))

        // Off everywhere: the server is empty, the vaults stay, the keys are gone.
        try await a.disable(everywhere: true)
        #expect(!a.isOn && a.storage == .iCloud)
        #expect(ServerAccountStore.load() == nil)
        // A is off the list; C notices with its next pass.
        for _ in 0..<50 where await c2.serverDeviceCount() != 1 { try await Task.sleep(for: .milliseconds(100)) }
        #expect(await c2.serverDeviceCount() == 1)
        #expect(try originals(try #require(vaultA.linkHandle)).count == 4)
        // Phone E comes before the last device leaves, which ends open invitations.
        let toE = try await c2.invite()
        let (passwordE, panic) = ("password of phone e", "panic password of phone e")
        let rootE = makeRoot()
        let (vaultE, e) = try await services(rootE, password: passwordE)
        vaultE.vaultDestroyed = { [weak e] in e?.vaultDestroyed() }
        try add(second, to: try #require(vaultE.linkHandle))
        #expect(await vaultE.setDuress(masterPassword: passwordE, duress: panic) == nil)
        #expect(vaultE.duressEverywhere)
        #expect(try await e.connectServer(code: toE.code).hasVault == false)
        await c2.sync()
        #expect(!c2.isOn)
        #expect(c2.notices == [.endedElsewhere])

        // The panic password on phone E destroys the vault on the server and on phone F.
        try await e.useServer()
        try await e.enable()
        let toF = try await e.invite()
        let accountE = try #require(ServerAccountStore.load())
        let (vaultF, f) = try await services(makeRoot(), password: nil)
        _ = try await f.connectServer(code: toF.code)
        try await f.openServerVault(password: passwordE)
        try await f.useServer()
        try await f.join()
        vaultF.vaultAppeared()
        #expect(await vaultF.unlock(password: passwordE) == .unlocked)
        await f.sync()
        #expect(f.isActive && vaultF.duressEverywhere)
        let toG = try await f.invite()

        #expect(ServerAccountStore.save(accountE))
        vaultE.lock()
        // Phone F is open and has nothing to sync.
        f.start()
        try await Task.sleep(for: .seconds(2))
        let entered = ContinuousClock.now
        #expect(await vaultE.unlock(password: panic) == .unlocked)
        #expect(try vaultE.linkHandle?.items().isEmpty == true)
        #expect(!e.isOn && e.storage == .iCloud && ServerAccountStore.load() == nil)
        for _ in 0..<100 where linkPendingPurge(root: rootE.path) != nil {
            try await Task.sleep(for: .milliseconds(100))
        }
        #expect(linkPendingPurge(root: rootE.path) == nil)
        #expect(ServerAccountStore.load(.purging) == nil)

        while VaultService.vaultExists(at: f.root), .now - entered < .seconds(20) {
            try await Task.sleep(for: .milliseconds(100))
        }
        print("probe: phone F purged after", ContinuousClock.now - entered)
        #expect(.now - entered < .seconds(10))
        while f.isSyncing { try await Task.sleep(for: .milliseconds(50)) }
        f.stop()
        guard case .noVault = vaultF.state else { Issue.record("expected no vault"); return }
        #expect(!f.isOn)
        #expect(!VaultService.vaultExists(at: f.root))
        await #expect(throws: ServerFailure.Refused) {
            _ = try await ServerConnection.pair(code: toG.code, model: "iPhone", name: nil)
        }
    }
}
