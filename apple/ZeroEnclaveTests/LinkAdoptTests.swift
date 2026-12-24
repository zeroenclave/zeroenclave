import CryptoKit
import Foundation
import Testing
import ZeroEnclaveCore

@testable import ZeroEnclave

/// In-memory stand-in for the iCloud container; `failUploads` keeps objects from arriving.
/// `stallDownloads` makes every download wait, as iCloud does, until it is interrupted.
final class MemoryRemoteStore: RemoteStore, InterruptibleRemote, @unchecked Sendable {
    private let lock = NSLock()
    private var headerBytes: Data?
    private var objects: [String: Data] = [:]
    private var markerBytes: Data?
    var failUploads = false
    var stallDownloads = false
    /// No room on this device, or too little in the storage (which says so after the upload).
    var deviceIsFull = false
    var isOverQuota = false
    private var interrupted = false
    private var waiting = false

    var isWaiting: Bool { lock.withLock { waiting } }
    var isEmpty: Bool { lock.withLock { objects.isEmpty } }
    func setInterrupted(_ value: Bool) { lock.withLock { interrupted = value } }

    func account() throws -> Data { Data("account".utf8) }

    func header() throws -> RemoteHeaderFile? {
        lock.withLock { headerBytes.map { RemoteHeaderFile(bytes: $0, version: Self.version($0), conflicts: []) } }
    }

    func putHeader(bytes: Data, expected: String?) throws -> PutHeaderResult {
        lock.withLock {
            guard headerBytes.map(Self.version) == expected else { return .stale }
            headerBytes = bytes
            return .done(version: Self.version(bytes))
        }
    }

    func deleteHeader() throws { lock.withLock { headerBytes = nil } }

    func list() throws -> [RemoteObjectInfo] {
        lock.withLock { objects.map { RemoteObjectInfo(id: $0.key, size: UInt64($0.value.count), modifiedMs: 1) } }
    }

    func prefetch(ids: [String]) throws {}

    func download(id: String, dest: String) throws {
        while stallDownloads {
            lock.withLock { waiting = true }
            if lock.withLock({ interrupted }) { throw RemoteStoreError.Failed }
            Thread.sleep(forTimeInterval: 0.01)
        }
        if deviceIsFull { throw RemoteStoreError.DeviceFull }
        guard let data = lock.withLock({ objects[id] }) else { throw RemoteStoreError.NotFound }
        try data.write(to: URL(filePath: dest))
    }

    func upload(id: String, src: String) throws {
        if failUploads { throw RemoteStoreError.Failed }
        let data = try Data(contentsOf: URL(filePath: src))
        lock.withLock { if objects[id] == nil { objects[id] = data } }
    }

    func delete(id: String) throws {
        guard lock.withLock({ objects.removeValue(forKey: id) }) != nil else { throw RemoteStoreError.NotFound }
    }

    func finish() throws { if isOverQuota { throw RemoteStoreError.QuotaExceeded } }

    func marker() throws -> Data? { lock.withLock { markerBytes } }
    func putMarker(bytes: Data) throws { lock.withLock { markerBytes = bytes } }
    func clear() throws { lock.withLock { headerBytes = nil; objects = [:]; markerBytes = nil } }

    private static func version(_ data: Data) -> String {
        SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }
}

/// "Merge both" (sync.md §8.3): the local vault goes only once everything is in iCloud,
/// and a crash between erase and move never loses the vault.
@MainActor
struct LinkAdoptTests {
    private static let localPassword = "local password 1"
    private static let linkPassword = "link password 1"
    private let defaults = UserDefaults(suiteName: "ze-adopt-\(UUID().uuidString)")!

    private func makeRoot() -> URL {
        FileManager.default.temporaryDirectory
            .appending(path: "ze-adopt-\(UUID().uuidString)", directoryHint: .isDirectory)
            .appending(path: "Vault", directoryHint: .isDirectory)
    }

    private func addItem(_ bytes: Data, to handle: VaultHandle) throws {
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

    /// A Link vault with one photo in `remote`, set up from another device.
    private func remoteVault(_ remote: MemoryRemoteStore) throws {
        let other = makeRoot()
        try VaultService.prepareRoot(other)
        let handle = try vaultCreate(root: other.path, password: Self.linkPassword, params: kdfDefault()).handle
        try addItem(Data("from iCloud".utf8), to: handle)
        let engine = try LinkEngine(root: other.path, remote: remote, model: "iPhone", name: nil)
        try engine.enable(vault: handle, replace: false)
        _ = try engine.sync(vault: handle, nowMs: 1, progress: nil)
    }

    /// This device: an unlocked local vault with one photo and Link bought.
    private func device(_ remote: MemoryRemoteStore, root: URL) async throws -> (VaultService, LinkService) {
        let vault = VaultService(root: root, defaults: defaults, calibrate: { kdfDefault() })
        vault.beginOnboarding()
        #expect(await vault.createVault(password: Self.localPassword) == nil)
        vault.acknowledgeRecoveryKey()
        vault.finishOnboarding()
        try addItem(Data("from this device".utf8), to: try #require(vault.linkHandle))
        let purchases = LinkPurchases(defaults: defaults)
        purchases.grantForTesting()
        let link = LinkService(root: root, vault: vault, purchases: purchases, remote: remote)
        return (vault, link)
    }

    @Test func aFullDeviceKeepsTheLocalVaultAndSaysWhy() async throws {
        let remote = MemoryRemoteStore()
        try remoteVault(remote)
        let root = makeRoot()
        let (vault, link) = try await device(remote, root: root)
        remote.deviceIsFull = true
        await #expect(throws: ZeError.DeviceFull) {
            try await link.adopt(localPassword: Self.localPassword, linkPassword: Self.linkPassword)
        }
        #expect(try originals(try #require(vault.linkHandle)) == [Data("from this device".utf8)])
        #expect(!FileManager.default.fileExists(atPath: VaultService.linkStagingRoot(for: root).path))
    }

    @Test func fullDeviceAndFullICloudShowDifferentCardsAndEnd() async throws {
        let remote = MemoryRemoteStore()
        let root = makeRoot()
        let (vault, link) = try await device(remote, root: root)
        let handle = try #require(vault.linkHandle)
        let engine = try LinkEngine(root: root.path, remote: remote, model: "iPhone", name: nil)
        try engine.enable(vault: handle, replace: false)
        let purchases = LinkPurchases(defaults: defaults)
        purchases.grantForTesting()
        func cards() -> [LinkAttention] { LinkAttention.current(link: link, purchases: purchases) }
        link.start()
        defer { link.stop() }
        await settled(link)
        #expect(link.status == .active && cards().isEmpty)

        remote.isOverQuota = true
        await settled(link)
        #expect(link.pauseReason == .quotaExceeded && cards() == [.quotaExceeded])
        remote.isOverQuota = false
        await settled(link)
        #expect(cards().isEmpty)

        // Another device brings a photo that has no room here.
        let other = makeRoot()
        try VaultService.prepareRoot(other)
        let second = try LinkEngine(root: other.path, remote: remote, model: "iPad", name: nil)
        try second.join()
        guard case .open(let there) = try vaultUnlock(
            root: other.path, password: Self.localPassword, bootTime: 1, now: 2)
        else { Issue.record("expected open"); return }
        _ = try second.sync(vault: there, nowMs: LinkService.nowMs(), progress: nil)
        try addItem(Data("from the iPad".utf8), to: there)
        _ = try second.sync(vault: there, nowMs: LinkService.nowMs(), progress: nil)
        remote.deviceIsFull = true
        await settled(link)
        #expect(link.pauseReason == .deviceFull && cards() == [.deviceFull])
        remote.deviceIsFull = false
        await settled(link)
        #expect(cards().isEmpty)
        #expect(try originals(handle).count == 2)
    }

    /// One whole pass that starts now; one that is running already may have seen older data.
    private func settled(_ link: LinkService) async {
        while link.isSyncing { try? await Task.sleep(for: .milliseconds(10)) }
        await link.sync()
        while link.isSyncing { try? await Task.sleep(for: .milliseconds(10)) }
    }

    @Test func adoptMovesBothIntoTheLinkVault() async throws {
        let remote = MemoryRemoteStore()
        try remoteVault(remote)
        let root = makeRoot()
        let (vault, link) = try await device(remote, root: root)
        try await link.adopt(localPassword: Self.localPassword, linkPassword: Self.linkPassword)
        #expect(!FileManager.default.fileExists(atPath: VaultService.linkStagingRoot(for: root).path))
        guard case .locked = vault.state else { Issue.record("expected locked"); return }
        guard case .open(let handle) = try vaultUnlock(root: root.path, password: Self.linkPassword, bootTime: 1, now: 2)
        else { Issue.record("expected open"); return }
        #expect(try originals(handle) == [Data("from iCloud".utf8), Data("from this device".utf8)])
    }

    @Test func adoptKeepsTheLocalVaultWhenUploadsFail() async throws {
        let remote = MemoryRemoteStore()
        try remoteVault(remote)
        let root = makeRoot()
        let (vault, link) = try await device(remote, root: root)
        remote.failUploads = true
        link.uploadPatience = .seconds(1)
        await #expect(throws: (any Error).self) {
            try await link.adopt(localPassword: Self.localPassword, linkPassword: Self.linkPassword)
        }
        #expect(vault.isUnlocked)
        #expect(try originals(try #require(vault.linkHandle)) == [Data("from this device".utf8)])
        #expect(!FileManager.default.fileExists(atPath: VaultService.linkStagingRoot(for: root).path))
    }

    /// Loading can take long on a slow connection: it can be stopped, and nothing here is lost.
    @Test func mergingCanBeStoppedWhileICloudLoads() async throws {
        let remote = MemoryRemoteStore()
        try remoteVault(remote)
        let root = makeRoot()
        let (vault, link) = try await device(remote, root: root)
        remote.stallDownloads = true
        let run = Task { try await link.adopt(localPassword: Self.localPassword, linkPassword: Self.linkPassword) }
        for _ in 0..<500 where !remote.isWaiting { try await Task.sleep(for: .milliseconds(20)) }
        #expect(remote.isWaiting)
        guard case .loading = link.adoptPhase else { Issue.record("expected loading"); return }
        link.cancelAdopt()
        await #expect(throws: CancellationError.self) { try await run.value }
        #expect(link.adoptPhase == nil)
        #expect(vault.isUnlocked)
        #expect(try originals(try #require(vault.linkHandle)) == [Data("from this device".utf8)])
        #expect(!FileManager.default.fileExists(atPath: VaultService.linkStagingRoot(for: root).path))
    }

    @Test func replaceKeepsTheLocalVaultWhenICloudHasNone() async throws {
        let remote = MemoryRemoteStore()
        let root = makeRoot()
        let (vault, link) = try await device(remote, root: root)
        await #expect(throws: (any Error).self) { try await link.replaceLocal(password: Self.localPassword) }
        #expect(vault.isUnlocked)
        #expect(try originals(try #require(vault.linkHandle)) == [Data("from this device".utf8)])
        #expect(!FileManager.default.fileExists(atPath: VaultService.linkStagingRoot(for: root).path))
    }

    @Test func replaceMovesTheICloudVaultIn() async throws {
        let remote = MemoryRemoteStore()
        try remoteVault(remote)
        let root = makeRoot()
        let (vault, link) = try await device(remote, root: root)
        try await link.replaceLocal(password: Self.localPassword)
        guard case .locked = vault.state else { Issue.record("expected locked"); return }
        #expect(link.status == .joining)
        #expect(!FileManager.default.fileExists(atPath: VaultService.linkStagingRoot(for: root).path))
        guard case .open(let handle) = try vaultUnlock(root: root.path, password: Self.linkPassword, bootTime: 1, now: 2)
        else { Issue.record("expected open"); return }
        // Only the header came with the join; the first pass brings the photos.
        let engine = try LinkEngine(root: root.path, remote: remote, model: "iPhone", name: nil)
        _ = try engine.sync(vault: handle, nowMs: 2, progress: nil)
        #expect(try originals(handle) == [Data("from iCloud".utf8)])
    }

    @Test func backWhileJoiningKeepsWhatOnlyThisDeviceHas() async throws {
        let remote = MemoryRemoteStore()
        try remoteVault(remote)
        let root = makeRoot()
        let vault = VaultService(root: root, defaults: defaults, calibrate: { kdfDefault() })
        let purchases = LinkPurchases(defaults: defaults)
        purchases.grantForTesting()
        let link = LinkService(root: root, vault: vault, purchases: purchases, remote: remote)
        try await link.join()
        #expect(link.status == .joining)
        // An object iCloud does not have: Back refuses and deletes nothing.
        remote.failUploads = true
        let id = String(repeating: "ab", count: 16)
        let shard = root.appending(path: "objects/ab", directoryHint: .isDirectory)
        try FileManager.default.createDirectory(at: shard, withIntermediateDirectories: true)
        try Data("only here".utf8).write(to: shard.appending(path: "\(id).zeo"))
        await #expect(throws: (any Error).self) { try await link.cancelJoin() }
        #expect(VaultService.vaultExists(at: root))
        // Only copies from iCloud: Back clears the device.
        try FileManager.default.removeItem(at: shard.appending(path: "\(id).zeo"))
        try await link.cancelJoin()
        #expect(!VaultService.vaultExists(at: root))
        #expect(link.status == .off)
    }

    /// iCloud is slow: every file is waited for. Back must not wait for the vault to arrive.
    @Test(.timeLimit(.minutes(1))) func backWhileJoiningDoesNotWaitForDownloads() async throws {
        let remote = MemoryRemoteStore()
        try remoteVault(remote)
        remote.stallDownloads = true
        let root = makeRoot()
        let vault = VaultService(root: root, defaults: defaults, calibrate: { kdfDefault() })
        let purchases = LinkPurchases(defaults: defaults)
        purchases.grantForTesting()
        let link = LinkService(root: root, vault: vault, purchases: purchases, remote: remote)
        try await link.join()
        vault.vaultAppeared()
        link.trigger()
        while !remote.isWaiting { try await Task.sleep(for: .milliseconds(10)) }

        let start = ContinuousClock.now
        try await link.cancelJoin()
        #expect(ContinuousClock.now - start < .seconds(5))
        #expect(!VaultService.vaultExists(at: root))
        #expect(link.status == .off)
        guard case .noVault = vault.state else { Issue.record("expected the welcome screen"); return }
        #expect(!remote.isEmpty)
    }

    @Test func aCrashBetweenEraseAndMoveIsResumedAtLaunch() throws {
        let root = makeRoot()
        let staging = VaultService.linkStagingRoot(for: root)
        try VaultService.prepareRoot(staging)
        let handle = try vaultCreate(root: staging.path, password: Self.linkPassword, params: kdfDefault()).handle
        try addItem(Data("staged".utf8), to: handle)
        handle.lock()
        // Erased root, staging complete: the move finishes.
        #expect(LinkService.resumeInterruptedAdopt(root: root))
        #expect(VaultService.vaultExists(at: root))
        #expect(!FileManager.default.fileExists(atPath: staging.path))
        guard case .open(let opened) = try vaultUnlock(root: root.path, password: Self.linkPassword, bootTime: 1, now: 2)
        else { Issue.record("expected open"); return }
        #expect(try originals(opened) == [Data("staged".utf8)])
        // A staging copy next to an existing vault is from before the erase and goes.
        try VaultService.prepareRoot(staging)
        #expect(!LinkService.resumeInterruptedAdopt(root: root))
        #expect(!FileManager.default.fileExists(atPath: staging.path))
    }
}
