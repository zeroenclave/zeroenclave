import Foundation
import Network
import UIKit
import ZeroEnclaveCore

#if ZE_LINK

/// Enclave Link on this device: runs sync passes of the core engine (sync.md §5) and keeps the
/// state the UI shows. The engine is blocking; passes run off the main actor, one at a time.
@MainActor
@Observable
final class LinkService {
    /// Seconds between passes while the app is open.
    nonisolated static let interval: Duration = .seconds(60)
    /// Next pass while files are still on their way.
    nonisolated static let followUp: Duration = .seconds(3)
    /// Between passes the own server is asked this often whether the vault was purged.
    nonisolated static let purgeCheck: Duration = .seconds(5)
    /// iOS ends background time after about half a minute; connections do not outlive it.
    nonisolated static let connectionsLast: Duration = .seconds(25)

    private(set) var status: LinkStatus = .off
    private(set) var percent: UInt8 = 100
    /// What the UI shows: drops at once, then climbs to `percent` over a second or two, so a
    /// pass that finished at once is still visible as progress.
    private(set) var shownPercent: UInt8 = 100
    @ObservationIgnored private var easing: Task<Void, Never>?
    private(set) var lastSynced: Date?
    private(set) var isSyncing = false
    /// A header conflict waits for the vault that can resolve it.
    private(set) var conflict = false
    /// Shown once, then cleared with `dismissNotice`.
    private(set) var notices: [LinkNotice] = []
    /// Bumped when a pass changed the open vault's library.
    private(set) var revision = 0
    /// Nil until checked; for the welcome screen.
    private(set) var remoteHasVault: Bool?
    /// iCloud holds this device's own vault (e.g. after a restore): one tap reconnects.
    private(set) var remoteMatchesLocal = false
    /// What merging with the vault in iCloud is doing, with its percentage; nil while not running.
    enum AdoptPhase: Equatable {
        case loading(Int), merging(Int), uploading(Int)

        fileprivate var order: Int {
            switch self {
            case .loading: 0
            case .merging: 1
            case .uploading: 2
            }
        }
    }

    private(set) var adoptPhase: AdoptPhase?
    @ObservationIgnored private var adoptTask: Task<Void, Error>?
    @ObservationIgnored private var connectionLost = false

    /// Where the vault syncs; one place at a time.
    enum Storage { case iCloud, server }
    private(set) var storage = Storage.iCloud
    /// The server's container cannot grow any more.
    private(set) var serverAlmostFull = false
    /// iOS keeps the app out of the local network.
    private(set) var localNetworkDenied = false
    /// Address of the server in use, for the Link page.
    private(set) var serverAddress: String?
    /// As the server's admin page shows this device and itself.
    private(set) var deviceFingerprint: String?
    private(set) var serverFingerprint: String?
    private var onCellular = false
    /// The link key was changed and the open main vault does not open the new one.
    private(set) var keyRenewalFailed = false

    @ObservationIgnored let root: URL
    @ObservationIgnored private var engine: LinkEngine?
    @ObservationIgnored private var remote: any RemoteStore
    @ObservationIgnored private let iCloud: any RemoteStore
    /// The server in use, or the one being set up.
    @ObservationIgnored private(set) var server: ServerConnection?
    /// Between scanning the code and Link being on.
    @ObservationIgnored private var settingUpServer = false
    @ObservationIgnored private var serverAsked: ContinuousClock.Instant?
    @ObservationIgnored private var debounce: Task<Void, Never>?
    @ObservationIgnored private var backgroundTask = UIBackgroundTaskIdentifier.invalid
    @ObservationIgnored private let model: String
    /// What other devices and the own server call this one.
    @ObservationIgnored let deviceName: String?
    @ObservationIgnored private weak var vault: VaultService?
    @ObservationIgnored private let purchases: LinkPurchases
    @ObservationIgnored private var timer: Task<Void, Never>?
    @ObservationIgnored private var passQueued = false
    @ObservationIgnored private var inBackgroundSince: ContinuousClock.Instant?
    @ObservationIgnored private var isDeliveringPurge = false
    @ObservationIgnored private var query: NSMetadataQuery?
    @ObservationIgnored private var queryObserver: NSObjectProtocol?
    @ObservationIgnored private var queryDebounce: Task<Void, Never>?

    init(
        root: URL = VaultService.defaultRoot(),
        vault: VaultService,
        purchases: LinkPurchases,
        containerID: String = ICloudRemote.defaultContainerID,
        remote: (any RemoteStore)? = nil
    ) {
        // Before any Link use or unlock reads `link.zes`.
        LinkDeviceKey.install()
        self.root = root
        self.vault = vault
        self.purchases = purchases
        iCloud = remote ?? ICloudRemote(containerID: containerID)
        self.remote = iCloud
        // A move from an interrupted "add its contents" finishes before anything else.
        if Self.resumeInterruptedAdopt(root: root) { vault.vaultAppeared() }
        model = Self.deviceModel
        deviceName = Self.userAssignedName ?? DeviceModel.name
        ServerConnection.cleanUp()
        engine = try? LinkEngine(root: root.path, remote: self.remote, model: model, name: deviceName)
        status = engine?.status() ?? .off
        restoreServer()
        Self.excludeFromBackup(root: root)
    }

    var isOn: Bool { status != .off }

    /// From the hardware: the app is iPhone-only, so on an iPad the idiom is the phone's.
    nonisolated static var deviceModel: String {
        var info = utsname()
        uname(&info)
        var machine = withUnsafeBytes(of: &info.machine) { String(decoding: $0.prefix { $0 != 0 }, as: UTF8.self) }
        if let simulated = ProcessInfo.processInfo.environment["SIMULATOR_MODEL_IDENTIFIER"] { machine = simulated }
        return machine.hasPrefix("iPad") ? "iPad" : "iPhone"
    }

    /// The name the user gave the device. iOS hands it out only with the user-assigned device
    /// name entitlement; without it the name is the generic model, which is not sent.
    static var userAssignedName: String? {
        let name = UIDevice.current.name.trimmingCharacters(in: .whitespacesAndNewlines)
        let generic: Set<String> = [UIDevice.current.model, UIDevice.current.localizedModel, "iPhone", "iPad"]
        return name.isEmpty || generic.contains(name) ? nil : name
    }

    /// A valid purchase. Without one Link does nothing with iCloud: no pass, no download, no
    /// set-up; only turning it off stays possible. Nothing is deleted.
    var isEntitled: Bool { purchases.hasLink }

    private func requirePurchase() throws {
        guard purchases.hasLink else {
            throw VaultFailure(String(localized: "Enclave Link is not purchased with this Apple Account."))
        }
    }

    var isActive: Bool {
        if case .active = status { return true }
        return false
    }

    var pauseReason: LinkPause? {
        if case .paused(let reason) = status { return reason }
        return nil
    }

    // MARK: Passes

    /// Starts periodic passes while the app is in the foreground.
    func start() {
        // The keychain may have been locked at launch (before the first unlock after a reboot).
        LinkDeviceKey.install()
        status = engine?.status() ?? .off
        restoreServer()
        ServerConnection.finishLeaving()
        renewConnections()
        timer?.cancel()
        timer = Task { [weak self] in
            while !Task.isCancelled {
                await self?.deliverPurge()
                await self?.sync()
                // Work left (files still on their way): look again soon, else once a minute.
                let busy = (self?.percent ?? 100) < 100 && (self?.isOn ?? false)
                await self?.waitForNextPass(busy ? Self.followUp : Self.interval)
            }
        }
        watchContainer()
    }

    /// Back after a longer time: what was connected is dead, and waiting for its answer could take
    /// a minute. A pass that hangs there starts over.
    private func renewConnections() {
        defer { inBackgroundSince = nil }
        guard let since = inBackgroundSince, .now - since > Self.connectionsLast, let server else { return }
        if isSyncing { passQueued = true }
        server.transport.dropConnections()
    }

    /// Ends early when the panic password was entered on another device, or when an order of this
    /// one still has to reach the storage.
    private func waitForNextPass(_ time: Duration) async {
        let end = ContinuousClock.now + time
        var asks = true
        while !Task.isCancelled, .now < end {
            let isPending = linkPendingPurge(root: root.path) != nil
            guard isPending || asks && storage == .server && isActive && purchases.hasLink else {
                try? await Task.sleep(until: end)
                return
            }
            try? await Task.sleep(until: min(end, .now + Self.purgeCheck))
            if isPending { return }
            guard !Task.isCancelled, !isSyncing else { continue }
            switch await Self.asksForPurge(remote) {
            case true?: return
            case false?: break
            // No connection: the next pass finds out why.
            case nil: asks = false
            }
        }
    }

    /// One small request. The pass that follows checks the order; nil without an answer.
    nonisolated static func asksForPurge(_ remote: any RemoteStore) async -> Bool? {
        await Task.detached(priority: .utility) {
            do { return try remote.marker() != nil } catch { return nil }
        }.value
    }

    /// The app goes to the background: one more pass in the time iOS grants. The vault is
    /// locked by then, so the pass only moves ciphertext; iCloud finishes the uploads on its own.
    func finishInBackground() {
        stop()
        inBackgroundSince = .now
        guard isOn, purchases.hasLink, backgroundTask == .invalid else { return }
        backgroundTask = UIApplication.shared.beginBackgroundTask(withName: "Enclave Link") { [weak self] in
            MainActor.assumeIsolated { self?.endBackgroundTask() }
        }
        Task { [weak self] in
            await self?.sync()
            // A running pass takes this one over (queued); wait for both.
            while self?.isSyncing == true {
                try? await Task.sleep(for: .milliseconds(200))
            }
            self?.endBackgroundTask()
        }
    }

    private func endBackgroundTask() {
        guard backgroundTask != .invalid else { return }
        UIApplication.shared.endBackgroundTask(backgroundTask)
        backgroundTask = .invalid
    }

    func stop() {
        timer?.cancel()
        timer = nil
        query?.stop()
        query = nil
        if let observer = queryObserver { NotificationCenter.default.removeObserver(observer) }
        queryObserver = nil
    }

    /// Runs a pass when iCloud brings new or changed files into the container (sync.md §5).
    private func watchContainer() {
        guard query == nil, isOn, storage == .iCloud else { return }
        let q = NSMetadataQuery()
        q.searchScopes = [NSMetadataQueryUbiquitousDataScope]
        q.predicate = NSPredicate(format: "%K LIKE %@", NSMetadataItemFSNameKey, "*")
        queryObserver = NotificationCenter.default.addObserver(
            forName: .NSMetadataQueryDidUpdate, object: q, queue: .main
        ) { [weak self] _ in
            Task { @MainActor in self?.containerChanged() }
        }
        q.start()
        query = q
    }

    /// Several changes arrive in bursts; one pass two seconds after the last.
    private func containerChanged() {
        queryDebounce?.cancel()
        queryDebounce = Task { [weak self] in
            try? await Task.sleep(for: .seconds(2))
            guard !Task.isCancelled else { return }
            await self?.sync()
        }
    }

    /// A pass soon: after commits, unlocks and container changes. Coalesces.
    func trigger() {
        guard storage == .server else {
            Task { await sync() }
            return
        }
        // Every commit writes whole packs of 8 MB: wait for more to come.
        debounce?.cancel()
        debounce = Task { [weak self] in
            try? await Task.sleep(for: .seconds(8))
            guard !Task.isCancelled else { return }
            await self?.sync()
        }
    }

    /// One pass with the open vault, if any. A pass that is requested while one runs is run
    /// once more afterwards.
    func sync() async {
        guard let engine, isOn else {
            status = engine?.status() ?? .off
            forgetServerIfOff()
            return
        }
        guard purchases.hasLink else { return }
        if isSyncing {
            passQueued = true
            return
        }
        isSyncing = true
        defer { isSyncing = false }
        repeat {
            passQueued = false
            // Another engine after the storage was changed or the link key renewed.
            let engine = self.engine ?? engine
            let handle = vault?.linkHandle
            if storage == .server {
                let cellular = await Self.isOnCellular()
                try? server?.link.setTidies(on: !cellular)
            }
            let meter = PassProgress { [weak self] percent in
                Task { @MainActor in self?.setPercent(percent) }
            }
            let report: LinkReport? = await Task.detached(priority: .utility) {
                try? engine.sync(vault: handle, nowMs: Self.nowMs(), progress: meter)
            }.value
            guard let report else {
                status = engine.status()
                // A pass that stopped because the vault locked runs again without it.
                if passQueued { continue }
                return
            }
            apply(report, passHandle: handle)
            if await renewServerKey() { passQueued = true }
        } while passQueued
        await askServer()
        forgetServerIfOff()
        Self.excludeFromBackup(root: root)
    }

    private func apply(_ report: LinkReport, passHandle: VaultHandle?) {
        status = report.status
        setPercent(report.percent)
        conflict = report.conflict
        if case .active = report.status { lastSynced = Date() }
        if report.notices.contains(.purged) {
            notices.removeAll()
            vault?.vaultPurged()
            return
        }
        let sameVault = take(report.notices, passHandle: passHandle)
        if sameVault, report.notices.contains(.vaultDeleted) {
            // The core already dropped the keys of the vault that was deleted elsewhere.
            vault?.lock()
        }
        if report.changed {
            revision += 1
            // The panic password may have been set or turned off elsewhere.
            vault?.refreshHandleState()
        }
    }

    /// Notices of a pass count only while the vault it ran with is still the open one, so a
    /// notice from an Inner Enclave never shows in the main vault (threat model §4.13).
    @discardableResult
    func take(_ new: [LinkNotice], passHandle: VaultHandle?) -> Bool {
        guard passHandle === vault?.linkHandle else { return false }
        for notice in new where !notices.contains(notice) {
            notices.append(notice)
        }
        return true
    }

    /// Locking ends the notices of the vault that was open.
    func vaultLocked() {
        notices.removeAll()
    }

    private func setPercent(_ value: UInt8) {
        percent = value
        if value < shownPercent { shownPercent = value }
        guard easing == nil, shownPercent < percent else { return }
        easing = Task { @MainActor [weak self] in
            while let self, self.shownPercent < self.percent {
                try? await Task.sleep(for: .milliseconds(50))
                // About 30 steps for the remaining way, at least one point per step.
                let gap = Int(self.percent) - Int(self.shownPercent)
                self.shownPercent = UInt8(min(Int(self.percent), Int(self.shownPercent) + max(1, gap / 30)))
            }
            self?.easing = nil
        }
    }

    func dismissNotice(_ notice: LinkNotice) {
        notices.removeAll { $0 == notice }
    }

    nonisolated static func nowMs() -> UInt64 {
        UInt64(Date().timeIntervalSince1970 * 1000)
    }

    // MARK: Own server (sync.md §12)

    private func use(_ store: any RemoteStore, storage new: Storage) {
        remote = store
        storage = new
        engine = try? LinkEngine(root: root.path, remote: store, model: model, name: deviceName)
        deviceFingerprint = new == .server ? server?.link.deviceFingerprint() : nil
        serverFingerprint = new == .server ? server?.link.serverFingerprint() : nil
        status = engine?.status() ?? .off
    }

    /// At launch: the server from the keychain, if Link is on. Without Link the item is a
    /// leftover, e.g. of a deleted app.
    private func restoreServer() {
        holdPurge()
        guard storage == .iCloud, server == nil else { return }
        guard let account = ServerAccountStore.load() else { return }
        guard isOn else {
            // Off only because its state cannot be read yet (before the first unlock after a
            // reboot)? Then nothing is given up.
            let state = root.appending(path: "local/link.zes", directoryHint: .notDirectory)
            guard !FileManager.default.fileExists(atPath: state.path) else { return }
            // Deleted app, or Link turned off by a version without the server.
            ServerConnection.restore(account, model: model, name: nil)?.leave()
            ServerAccountStore.delete()
            return
        }
        guard let connection = ServerConnection.restore(account, model: model, name: deviceName),
            let store = try? connection.link.remote()
        else { return }
        // A switch to this server that was cut off before Link was on there: iCloud stays in use.
        let test = try? LinkEngine(root: root.path, remote: store, model: model, name: deviceName)
        guard test?.isForThisStorage() != false else {
            connection.leave()
            ServerAccountStore.delete()
            return
        }
        server = connection
        use(store, storage: .server)
    }

    /// First step of the setup: introduces this device with the scanned code, and says what is
    /// there.
    func connectServer(code: String) async throws -> ServerFacts {
        try await connectServer(.scanned(code))
    }

    func connectServer(_ code: ServerCode) async throws -> ServerFacts {
        try requirePurchase()
        let addresses = code.addresses
        let start = ContinuousClock.now
        let connection = try await ServerConnection.pair(code, model: model, name: deviceName)
        let took = (ContinuousClock.now - start) / .milliseconds(1)
        let info = try await Task.detached(priority: .userInitiated) { try connection.link.info() }.value
        // A code scanned before in the same setup.
        server?.leave()
        server = connection
        settingUpServer = true
        serverAddress = info.address
        return ServerFacts(
            addresses: addresses, address: info.address ?? addresses.first ?? "", version: info.version,
            milliseconds: max(1, Int(took)), hasVault: info.hasVault, device: connection.link.deviceFingerprint())
    }

    /// The vault on the server, opened with its master password. The password is checked here;
    /// before it is right nothing is loaded.
    func openServerVault(password: String) async throws {
        guard let server else { throw ServerFailure.Failed }
        try await Task.detached(priority: .userInitiated) { try server.link.openVault(password: password) }.value
    }

    /// Makes the connected server the storage, for `enable`, `adopt`, `replaceLocal` or `join`.
    /// The keychain comes first: from here on a crash must not lose the link key.
    func useServer() async throws {
        guard let server else { throw ServerFailure.Failed }
        if let handle = vault?.linkHandle, handle.isMainVault() {
            try await Task.detached(priority: .userInitiated) { try server.link.prepare(vault: handle) }.value
        }
        guard let account = server.link.account(), ServerAccountStore.save(account) else {
            throw ServerFailure.Failed
        }
        use(try server.link.remote(), storage: .server)
        server.followSettings()
    }

    /// The setup was left before Link was on.
    func leaveServerSetup() {
        settingUpServer = false
        // On with iCloud: this was a switch.
        guard !isOn || storage == .iCloud else { return }
        forgetServerIfOff()
        server?.leave()
        server = nil
        serverAddress = nil
    }

    // MARK: Panic password (crypto §7.1)

    /// While an order waits, the server of the destroyed vault is kept apart from a new one.
    private func holdPurge() {
        guard !isOn, linkPendingPurge(root: root.path) != nil else { return }
        ServerAccountStore.move(.server, to: .purging)
    }

    /// The panic password was entered. The vault here is gone already; nothing of this waits for
    /// the network or shows on the screen.
    func vaultDestroyed() {
        status = engine?.status() ?? .off
        notices.removeAll()
        interruptible?.setInterrupted(true)
        if linkPendingPurge(root: root.path) != nil {
            holdPurge()
            // Not signed off yet: the server takes the order from a device it knows.
            server = nil
            serverAddress = nil
            use(iCloud, storage: .iCloud)
        } else {
            ServerAccountStore.delete()
            interruptible?.setInterrupted(false)
            forgetServerIfOff()
        }
        let task = UIApplication.shared.beginBackgroundTask(withName: "Enclave Link")
        Task {
            await deliverPurge()
            UIApplication.shared.endBackgroundTask(task)
        }
    }

    /// Takes the order to the server or iCloud; tried again at every pass until it is there.
    private func deliverPurge() async {
        guard !isDeliveringPurge, let order = linkPendingPurge(root: root.path) else { return }
        isDeliveringPurge = true
        defer { isDeliveringPurge = false }
        // A pass of the old vault may still be uploading.
        while isSyncing { try? await Task.sleep(for: .milliseconds(50)) }
        var done = true
        let account = ServerAccountStore.load(.purging)
        if let account { done = await ServerConnection.purge(account, order: order) }
        // Also what a switch to the server has left there.
        if account == nil || hasOldICloudVault {
            let iCloud = iCloud
            (iCloud as? InterruptibleRemote)?.setInterrupted(false)
            let gone = await Task.detached(priority: .userInitiated) {
                (try? linkPurge(remote: iCloud, order: order)) != nil
            }.value
            if gone { hasOldICloudVault = false }
            done = done && gone
        }
        guard done else { return }
        ServerAccountStore.delete(.purging)
        try? linkPurgeDelivered(root: root.path)
    }

    // MARK: Another storage

    private static let oldICloudKey = "linkOldICloud"

    /// The vault is still in iCloud after a switch to the own server.
    private(set) var hasOldICloudVault = UserDefaults.standard.bool(forKey: LinkService.oldICloudKey) {
        didSet { UserDefaults.standard.set(hasOldICloudVault, forKey: Self.oldICloudKey) }
    }

    /// Link goes on with the other storage; for the server it is connected and its vault opened
    /// by now. Whatever fails, the storage of before stays in use. The vault stays there too.
    func switchStorage() async throws {
        try requirePurchase()
        guard isOn, let handle = vault?.linkHandle, handle.isMainVault() else { throw ZeError.MainVaultOnly }
        // What only the old storage has would be lost.
        await sync()
        while isSyncing { try? await Task.sleep(for: .milliseconds(50)) }
        guard isActive, percent == 100 else {
            throw VaultFailure(String(localized: "Switching is possible once everything is synced."))
        }
        stop()
        defer { start() }
        let (oldRemote, oldStorage) = (remote, storage)
        do {
            if oldStorage == .iCloud { try await useServer() } else { use(iCloud, storage: .iCloud) }
            guard let engine else { throw ZeError.RemoteUnavailable }
            try await Task.detached(priority: .userInitiated) {
                try engine.enable(vault: handle, replace: false)
            }.value
        } catch {
            if oldStorage == .iCloud {
                server?.leave()
                server = nil
                serverAddress = nil
                ServerAccountStore.delete()
            }
            use(oldRemote, storage: oldStorage)
            settingUpServer = false
            throw error
        }
        settingUpServer = false
        hasOldICloudVault = oldStorage == .iCloud
        if oldStorage == .server {
            server?.leave()
            server = nil
            serverAddress = nil
            serverAlmostFull = false
            localNetworkDenied = false
            ServerAccountStore.delete()
        }
        status = engine?.status() ?? .off
    }

    /// After a switch to the server: deletes the vault from iCloud.
    func removeOldICloudVault() async throws {
        guard let handle = vault?.linkHandle, handle.isMainVault(), storage == .server else {
            throw ZeError.MainVaultOnly
        }
        let old = try LinkEngine(root: root.path, remote: iCloud, model: model, name: deviceName)
        do {
            try await Task.detached(priority: .userInitiated) {
                try old.removeFromStorage(vault: handle, nowMs: Self.nowMs())
            }.value
        } catch ZeError.RemoteOccupied {
            // Another vault is there now: this one is gone already.
        }
        hasOldICloudVault = false
    }

    /// Link is off on this device, also after the vault was erased: keys and address go too.
    private func forgetServerIfOff() {
        guard storage == .server, !isOn, adoptPhase == nil, !settingUpServer else { return }
        // The panic password has deleted the item already: then nothing is kept.
        server?.leave(remembers: ServerAccountStore.load() != nil)
        ServerAccountStore.delete()
        server = nil
        serverAddress = nil
        serverAlmostFull = false
        localNetworkDenied = false
        use(iCloud, storage: .iCloud)
    }

    /// Another device has changed the link key: the open main vault finds the new one.
    private func renewServerKey() async -> Bool {
        guard storage == .server, pauseReason == .keyChanged, let server, let handle = vault?.linkHandle,
            handle.isMainVault()
        else { return false }
        let renewed = await Task.detached(priority: .utility) {
            try? server.link.renewKey(vault: handle)
        }.value
        keyRenewalFailed = renewed == false
        guard renewed == true, let account = server.link.account(), ServerAccountStore.save(account),
            let store = try? server.link.remote()
        else { return false }
        use(store, storage: .server)
        return true
    }

    nonisolated private static func isOnCellular() async -> Bool {
        let monitor = NWPathMonitor()
        defer { monitor.cancel() }
        for await path in monitor { return path.usesInterfaceType(.cellular) }
        return false
    }

    /// Now and then: new addresses, and whether there is room left.
    private func askServer() async {
        guard storage == .server, let server else { return }
        localNetworkDenied = server.transport.lastFailure == .localNetworkDenied
        onCellular = await Self.isOnCellular()
        guard isActive, serverAsked.map({ .now - $0 > .seconds(600) }) ?? true else { return }
        guard let info = await server.refresh() else { return }
        serverAsked = .now
        serverAddress = info.address
        serverAlmostFull = info.room == false
        if let account = server.link.account() { ServerAccountStore.save(account) }
    }

    // MARK: More devices

    func invite() async throws -> ServerInvitation {
        guard let server else { throw ServerFailure.Failed }
        return try await Task.detached(priority: .userInitiated) { try server.link.invite() }.value
    }

    func cancelInvitation() {
        guard let server else { return }
        Task.detached(priority: .utility) { try? server.link.cancelInvite() }
    }

    /// Devices the server lets in; nil if it cannot be asked.
    func serverDeviceCount() async -> Int? {
        guard let server else { return nil }
        return await Task.detached(priority: .utility) { (try? server.link.deviceCount()).map(Int.init) }.value
    }

    /// Out of the house, and mobile data is off for the server.
    var waitsForWiFi: Bool {
        storage == .server && pauseReason == .unavailable && onCellular
            && !UserDefaults.standard.bool(forKey: ServerConnection.cellularKey)
    }

    /// "Sync over mobile data" was switched.
    func serverSettingsChanged() {
        server?.followSettings()
        Task { await sync() }
    }

    // MARK: Lifecycle

    /// Turns Link on from the open main vault; `replace` clears a remote with another vault.
    func enable(replace: Bool = false) async throws {
        try requirePurchase()
        guard let engine, let handle = vault?.linkHandle else { throw ZeError.Locked }
        try await Task.detached(priority: .userInitiated) {
            try engine.enable(vault: handle, replace: replace)
        }.value
        status = engine.status()
        settingUpServer = false
        watchContainer()
        await sync()
    }

    /// Checks whether iCloud holds a vault this device can open (welcome screen).
    func checkRemote() async {
        guard let engine else {
            remoteHasVault = false
            return
        }
        let (has, same) = await Task.detached(priority: .utility) {
            ((try? engine.remoteHasVault()) ?? false, (try? engine.remoteMatchesLocal()) ?? false)
        }.value
        remoteHasVault = has
        remoteMatchesLocal = same
    }

    /// New device without a vault: takes the header from iCloud. The user then unlocks as usual.
    func join() async throws {
        try requirePurchase()
        guard let engine else { throw ZeError.RemoteUnavailable }
        try VaultService.prepareRoot(root)
        try await Task.detached(priority: .userInitiated) { try engine.join() }.value
        Self.excludeFromBackup(root: root)
        status = engine.status()
        settingUpServer = false
        watchContainer()
    }

    /// Back from the lock screen after joining: this device never opened the vault, so its
    /// files are only copies from iCloud. iCloud stays as it is.
    func cancelJoin() async throws {
        guard let engine, status == .joining else { return }
        // A running pass may be loading the whole vault, with a long wait for every file: end it.
        stop()
        let interruptible = interruptible
        interruptible?.setInterrupted(true)
        defer { interruptible?.setInterrupted(false) }
        while isSyncing { try? await Task.sleep(for: .milliseconds(50)) }
        // Only copies from iCloud may go. Something added here after an unlock goes up first;
        // the second pass sends the segment the first one wrote.
        var localOnly = await localOnlyCount(engine)
        if let count = localOnly, count > 0 {
            interruptible?.setInterrupted(false)
            await sync()
            await sync()
            localOnly = await localOnlyCount(engine)
        }
        guard localOnly == 0 else {
            start()
            if localOnly == nil { throw ZeError.RemoteUnavailable }
            throw notUploadedYet
        }
        let root = root
        try await Task.detached(priority: .userInitiated) {
            try engine.disable(vault: nil, everywhere: false, nowMs: Self.nowMs())
            let fm = FileManager.default
            for name in (try? fm.contentsOfDirectory(atPath: root.path)) ?? [] {
                try fm.removeItem(at: root.appending(path: name))
            }
        }.value
        status = engine.status()
        notices.removeAll()
        forgetServerIfOff()
        vault?.joinedVaultRemoved()
    }

    /// Objects that exist only on this device; nil if iCloud cannot be listed.
    private func localOnlyCount(_ engine: LinkEngine) async -> UInt64? {
        await Task.detached(priority: .userInitiated) { try? engine.localOnlyCount() }.value
    }

    /// Off on this device, or everywhere (main vault; deletes the copy in iCloud).
    func disable(everywhere: Bool) async throws {
        guard let engine else { return }
        let handle = vault?.linkHandle
        try await Task.detached(priority: .userInitiated) {
            try engine.disable(vault: handle, everywhere: everywhere, nowMs: Self.nowMs())
        }.value
        status = engine.status()
        notices.removeAll()
        forgetServerIfOff()
    }

    /// "Upload again" after the data in iCloud went missing.
    func uploadAgain() async {
        guard purchases.hasLink else { return }
        guard let engine else { return }
        try? await Task.detached(priority: .userInitiated) { try engine.uploadAgain() }.value
        status = engine.status()
        await sync()
    }

    /// "Keep this vault" after the vault in iCloud was replaced: Link off here.
    func keepLocalVault() async {
        try? await disable(everywhere: false)
    }

    /// Files of the open vault in iCloud, for "What the cloud sees".
    func cloudFiles() async -> [CloudFile] {
        guard let engine, let handle = vault?.linkHandle else { return [] }
        return await Task.detached(priority: .userInitiated) {
            (try? engine.cloudFiles(vault: handle)) ?? []
        }.value
    }

    /// Items of the open vault whose original is in iCloud: photos (Live Photos included),
    /// videos and documents, without the trash. Other vaults are never counted.
    struct Counts: Equatable {
        var photos = 0
        var videos = 0
        var documents = 0
    }

    func syncedCounts() async -> Counts? {
        guard let engine, let handle = vault?.linkHandle else { return nil }
        return await Task.detached(priority: .utility) { () -> Counts? in
            guard let files = try? engine.cloudFiles(vault: handle), let items = try? handle.items() else {
                return nil
            }
            let inCloud = Set(files.map(\.id))
            var counts = Counts()
            for item in items where item.trashedAt == nil {
                guard let original = item.objects.first(where: { $0.role == .original })?.objectId,
                    inCloud.contains(original)
                else { continue }
                switch item.kind {
                case .photo, .live: counts.photos += 1
                case .video: counts.videos += 1
                case .document: counts.documents += 1
                default: break
                }
            }
            return counts
        }.value
    }

    /// Ends waiting for files, whatever the storage is.
    private var interruptible: (any InterruptibleRemote)? {
        storage == .server ? server : remote as? InterruptibleRemote
    }

    /// For the list: a device that was set up again has a new entry. The old one, with the same name
    /// and silent for two days, is left out; a device in use reports every day.
    nonisolated static func listed(_ devices: [LinkDeviceInfo], nowMs: UInt64 = nowMs()) -> [LinkDeviceInfo] {
        let silentBefore = nowMs - min(nowMs, 2 * 24 * 60 * 60 * 1000)
        return devices.enumerated().filter { index, device in
            guard !device.thisDevice, let name = device.name, device.lastActiveMs < silentBefore else { return true }
            return !devices.enumerated().contains { other, newer in
                other != index && newer.name == name && newer.model == device.model
                    && (newer.thisDevice || newer.lastActiveMs > device.lastActiveMs
                        || newer.lastActiveMs == device.lastActiveMs && other < index)
            }
        }.map(\.element)
    }

    func devices() async -> [LinkDeviceInfo] {
        guard let engine, let handle = vault?.linkHandle else { return [] }
        return await Task.detached(priority: .userInitiated) {
            (try? engine.devices(vault: handle)) ?? []
        }.value
    }

    /// True if the object is on this device; false while Link still has to load it.
    func isLocal(_ objectID: String) -> Bool {
        guard objectID.count == 32 else { return true }
        let path = root.appending(path: "objects/\(objectID.prefix(2))/\(objectID).zeo", directoryHint: .notDirectory)
        return FileManager.default.fileExists(atPath: path.path)
    }

    /// Loads one object ahead of the pass (a photo being opened); true once it is here.
    func fetch(_ objectID: String) async -> Bool {
        guard let engine, isOn, purchases.hasLink else { return false }
        return await Task.detached(priority: .userInitiated) {
            (try? engine.fetch(objectId: objectID)) ?? false
        }.value
    }

    /// Brings the original of an item here if it is still only in the storage.
    func loadOriginal(of item: LibraryItem) async {
        guard isOn, let id = item.originalID, !isLocal(id) else { return }
        _ = await fetch(id)
    }

    /// Operations whose result the user must keep (new recovery key, new Inner Enclave) need
    /// a reachable iCloud while Link is on (sync.md §8.4).
    func requireConnection() async throws {
        guard isOn, purchases.hasLink else { return }
        await sync()
        if pauseReason == .unavailable { throw ZeError.RemoteUnavailable }
    }

    /// Why a pass did not get through, as an error to show. A full device says so itself.
    nonisolated private static func failure(_ status: LinkStatus, otherwise: any Error) -> any Error {
        status == .paused(reason: .deviceFull) ? ZeError.DeviceFull : otherwise
    }

    // MARK: Merge both (sync.md §8.3)

    /// Moves the local main vault into the vault in iCloud: both are unlocked, every item is
    /// re-encrypted, then the local vault is erased and the joined one takes its place.
    func adopt(localPassword: String, linkPassword: String) async throws {
        try requirePurchase()
        guard let vault, let localHandle = vault.linkHandle, localHandle.isMainVault() else {
            throw ZeError.MainVaultOnly
        }
        let staging = VaultService.linkStagingRoot(for: root)
        let remote = remote
        let model = model
        let name = deviceName
        let patience = uploadPatience
        let notYet = notUploadedYet
        adoptPhase = .loading(0)
        let interruptible = interruptible
        let watch = remote is ICloudRemote ? watchConnection() : nil
        defer {
            adoptPhase = nil
            adoptTask = nil
            watch?.cancel()
            interruptible?.setInterrupted(false)
        }
        // Reports arrive late and out of turn: never back to an earlier phase, never after the end.
        connectionLost = false
        let report: @Sendable (AdoptPhase) -> Void = { [weak self] phase in
            Task { @MainActor in
                guard let self, let current = self.adoptPhase, phase.order >= current.order else { return }
                self.adoptPhase = phase
            }
        }
        let progress = AdoptProgress { done, total in
            report(.merging(total == 0 ? 100 : Int(done * 100 / total)))
        }
        vault.linkStagingInUse = true
        defer { vault.linkStagingInUse = false }
        let task = Task.detached(priority: .userInitiated) {
            let fm = FileManager.default
            // A fresh join every time: a header left from an earlier attempt may be outdated.
            try? fm.removeItem(at: staging)
            do {
                try VaultService.prepareRoot(staging)
                Self.excludeDirectoryFromBackup(staging)
                let stagedEngine = try LinkEngine(root: staging.path, remote: remote, model: model, name: name)
                try stagedEngine.join()
                let (boot, now) = (SystemClock.bootTime(), SystemClock.now())
                guard case .open(let target) = try vaultUnlock(
                    root: staging.path, password: linkPassword, bootTime: boot, now: now)
                else { throw ZeError.WrongPassword }
                defer { target.lock() }
                // Load the vault first, so new items land next to the existing ones.
                try Task.checkCancellation()
                let loaded = try stagedEngine.sync(
                    vault: target, nowMs: Self.nowMs(), progress: PassProgress { report(.loading(Int($0))) })
                try Task.checkCancellation()
                guard case .active = loaded.status else {
                    throw Self.failure(loaded.status, otherwise: ZeError.RemoteUnavailable)
                }
                report(.merging(0))
                try localHandle.linkAdoptInto(target: target, progress: progress)
                report(.uploading(0))
                // The local vault may go only once everything is in iCloud. iCloud uploads on its
                // own after a pass, so look again as long as it gets on.
                var best = -1
                var lastMove = ContinuousClock.now
                while true {
                    try Task.checkCancellation()
                    let pass = try stagedEngine.sync(vault: target, nowMs: Self.nowMs(), progress: nil)
                    guard case .active = pass.status else { throw Self.failure(pass.status, otherwise: notYet) }
                    let percent = Int(pass.percent)
                    report(.uploading(percent))
                    if percent == 100 { break }
                    if percent > best { (best, lastMove) = (percent, .now) }
                    guard ContinuousClock.now - lastMove < patience else { throw notYet }
                    try await Task.sleep(for: .seconds(2))
                }
            } catch {
                try? fm.removeItem(at: staging)
                throw error
            }
        }
        adoptTask = task
        do {
            try await task.value
        } catch {
            // A stopped run ends with whatever the interrupted step reports.
            if connectionLost { throw ZeError.RemoteUnavailable }
            if task.isCancelled { throw CancellationError() }
            throw error
        }
        // The local vault goes; the joined one takes its place.
        if let message = await vault.eraseVault(password: localPassword) {
            try? FileManager.default.removeItem(at: staging)
            throw VaultFailure(message)
        }
        try await Task.detached(priority: .userInitiated) {
            try Self.moveVault(from: staging, to: self.root)
        }.value
        settingUpServer = false
        vault.vaultAppeared()
        status = engine?.status() ?? .off
    }

    /// How long an upload may stand still; shorter in tests.
    @ObservationIgnored var uploadPatience: Duration = .seconds(600)

    private var notUploadedYet: VaultFailure {
        storage == .server
            ? VaultFailure(String(localized: "Not everything is on the server yet. This vault stays on this device. Try again later."))
            : VaultFailure(String(localized: "Not everything is in iCloud yet. This vault stays on this device. Try again later."))
    }

    /// Stops merging before the local vault is touched; `adopt` then throws `CancellationError`.
    func cancelAdopt() {
        guard let adoptTask else { return }
        adoptTask.cancel()
        // A file on its way would otherwise be waited for.
        interruptible?.setInterrupted(true)
    }

    /// Without a connection iCloud waits silently; after about 15 seconds the run ends instead.
    private func watchConnection() -> Task<Void, Never> {
        Task { [weak self] in
            let monitor = NWPathMonitor()
            monitor.start(queue: .global(qos: .utility))
            defer { monitor.cancel() }
            var misses = 0
            while !Task.isCancelled {
                do { try await Task.sleep(for: .seconds(5)) } catch { return }
                misses = monitor.currentPath.status == .satisfied ? 0 : misses + 1
                if misses == 3 {
                    self?.connectionLost = true
                    self?.cancelAdopt()
                    return
                }
            }
        }
    }

    /// After a crash between erasing the local vault and moving the joined one in, the only
    /// copy is in the staging directory: finish the move. A staging copy next to a vault is
    /// from an attempt that stopped before the erase and goes. True if a vault was moved in.
    nonisolated static func resumeInterruptedAdopt(root: URL) -> Bool {
        let fm = FileManager.default
        let staging = VaultService.linkStagingRoot(for: root)
        guard fm.fileExists(atPath: staging.path) else { return false }
        if !VaultService.vaultExists(at: root), VaultService.vaultExists(at: staging) {
            try? moveVault(from: staging, to: root)
            return VaultService.vaultExists(at: root)
        }
        try? fm.removeItem(at: staging)
        return false
    }

    /// "Use the vault from iCloud": joins the vault in iCloud into a staging directory first; only
    /// once that worked is the local vault erased and the joined one moved in.
    func replaceLocal(password: String) async throws {
        try requirePurchase()
        guard let vault else { return }
        let staging = VaultService.linkStagingRoot(for: root)
        let remote = remote
        let (model, name) = (model, deviceName)
        vault.linkStagingInUse = true
        defer { vault.linkStagingInUse = false }
        try await Task.detached(priority: .userInitiated) {
            let fm = FileManager.default
            try? fm.removeItem(at: staging)
            do {
                try VaultService.prepareRoot(staging)
                Self.excludeDirectoryFromBackup(staging)
                try LinkEngine(root: staging.path, remote: remote, model: model, name: name).join()
            } catch {
                try? fm.removeItem(at: staging)
                throw error
            }
        }.value
        if let message = await vault.eraseVault(password: password) {
            try? FileManager.default.removeItem(at: staging)
            throw VaultFailure(message)
        }
        try await Task.detached(priority: .userInitiated) {
            try Self.moveVault(from: staging, to: self.root)
        }.value
        status = engine?.status() ?? .off
        settingUpServer = false
        watchContainer()
        vault.vaultAppeared()
    }

    /// Moves every top-level entry with one rename each, the header last: until the header is
    /// in place a restart resumes the move (`resumeInterruptedAdopt`), and entries already moved
    /// are no longer in the staging directory.
    nonisolated private static func moveVault(from staging: URL, to root: URL) throws {
        let fm = FileManager.default
        try VaultService.prepareRoot(root)
        let names = try fm.contentsOfDirectory(atPath: staging.path)
        let ordered = names.filter { $0 != VaultService.vaultFileName } + names.filter { $0 == VaultService.vaultFileName }
        for name in ordered {
            let dest = root.appending(path: name)
            if fm.fileExists(atPath: dest.path) { try fm.removeItem(at: dest) }
            try fm.moveItem(at: staging.appending(path: name), to: dest)
        }
        try fm.removeItem(at: staging)
        excludeFromBackup(root: root)
    }

    /// The staging directory holds ciphertext only; it stays out of device backups.
    nonisolated private static func excludeDirectoryFromBackup(_ url: URL) {
        var url = url
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try? url.setResourceValues(values)
    }

    // MARK: Device identity (sync.md §9)

    /// A device restored from a backup must not reuse this device's journal id or link state.
    nonisolated static func excludeFromBackup(root: URL) {
        for name in ["local/device.id", "local/link.zes"] {
            var url = root.appending(path: name, directoryHint: .notDirectory)
            guard FileManager.default.fileExists(atPath: url.path) else { continue }
            var values = URLResourceValues()
            values.isExcludedFromBackup = true
            try? url.setResourceValues(values)
        }
    }
}

/// Live percentage of a pass from the core.
private final class PassProgress: LinkProgress, @unchecked Sendable {
    let report: @Sendable (UInt8) -> Void
    init(_ report: @escaping @Sendable (UInt8) -> Void) { self.report = report }
    func progress(percent: UInt8) { report(percent) }
}

/// Progress of "add its contents" from the core.
private final class AdoptProgress: ProgressCallback, @unchecked Sendable {
    let report: @Sendable (UInt64, UInt64) -> Void
    init(_ report: @escaping @Sendable (UInt64, UInt64) -> Void) { self.report = report }
    func progress(done: UInt64, total: UInt64) { report(done, total) }
}

#endif
