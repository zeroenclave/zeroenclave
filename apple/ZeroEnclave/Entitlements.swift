import Foundation
import Observation
import StoreKit

/// Features that can sit behind the premium purchase.
enum Feature: CaseIterable {
    case duressPassword, biometricUnlock, albums, documentFolders, backupExport, bulkExport, multipleVaults,
        intruderAlert, themes, sync, trashRestore
}

/// One way to obtain premium; `Entitlements` unlocks a feature if any source grants it.
protocol EntitlementSource {
    func grants(_ feature: Feature) -> Bool
}

/// Early Bird trial: premium for six months from the App Store download, once per Apple ID.
/// The window comes from Apple's signed `AppTransaction` (production only), so a reinstall or a
/// new device does not restart it. TestFlight and Xcode builds have no meaningful download date;
/// there the window starts when the user activates the trial. The activation and the latest
/// date seen live in the keychain, so a reinstall, edited defaults or a device date set back
/// do not restart or revive the trial.
struct PreReleaseSource: EntitlementSource {
    /// Legacy flag from builds with lifetime Early Bird; migrated to a start date.
    nonisolated static let defaultsKey = "preReleasePremium"
    nonisolated static let startKey = "preReleasePremiumStart"
    nonisolated static let trialDays = 183
    /// Early Bird ends with 13 December 2026, anywhere on earth (UTC-12, 2026-12-14 12:00 UTC):
    /// App Store downloads up to then get the trial, later downloads buy Premium.
    nonisolated static let earlyBirdCutoff = Date(timeIntervalSince1970: 1_797_249_600)
    /// "13 December 2026" in the user's language, for texts about the end of Early Bird.
    static var earlyBirdLastDay: String {
        DateComponents(calendar: .current, year: 2026, month: 12, day: 13).date?
            .formatted(date: .long, time: .omitted) ?? "13.12.2026"
    }

    let defaults: UserDefaults
    let store: TrialStore
    var now: () -> Date = { Date() }

    /// Device time, never earlier than the latest time seen before (device date set back).
    var effectiveNow: Date {
        let current = now()
        guard let seen = store.date(.lastSeen), seen > current else {
            store.recordLastSeen(current)
            return current
        }
        return seen
    }

    /// When the user activated the trial; nil if never. The keychain copy survives a reinstall.
    var start: Date? {
        if let date = store.date(.start) { return date }
        let legacy =
            (defaults.object(forKey: Self.startKey) as? Double).map(Date.init(timeIntervalSince1970:))
            // Testers of the lifetime builds get six months from this update.
            ?? (defaults.bool(forKey: Self.defaultsKey) ? effectiveNow : nil)
        if let legacy { store.set(legacy, for: .start) }
        return legacy
    }

    /// First App Store download of this Apple ID, verified by Apple; nil outside the App Store.
    var downloadDate: Date? { store.date(.download) }

    var expiry: Date? {
        guard let from = downloadDate ?? start else { return nil }
        return Calendar.current.date(byAdding: .day, value: Self.trialDays, to: from) ?? from
    }

    var isActive: Bool {
        guard start != nil, let expiry else { return false }
        return effectiveNow < expiry
    }

    /// The window is over (activated or not); it cannot be started again.
    var isExpired: Bool {
        guard let expiry, start != nil || downloadDate != nil else { return false }
        return effectiveNow >= expiry
    }

    func activate() {
        guard start == nil, !isExpired else { return }
        let date = effectiveNow
        store.set(date, for: .start)
        defaults.set(date.timeIntervalSince1970, forKey: Self.startKey)
        defaults.set(true, forKey: Self.defaultsKey)
    }

    func grants(_ feature: Feature) -> Bool { isActive }

    /// Whether this Apple ID is an Early Bird. App Store installs decide by the signed download
    /// date; before the cutoff every download counts, even while that date is not loaded yet.
    /// TestFlight and Xcode builds have no download date: testers get the trial unless the build
    /// sells Premium (then they test the purchase, which is free there).
    static func isEarlyBird(download: Date?, now: Date, cutoff: Date, testBuild: Bool, sellsPremium: Bool) -> Bool {
        if let download { return download < cutoff }
        if testBuild { return !sellsPremium }
        return now < cutoff
    }

    /// Loads the signed download date. Only the production App Store counts; the result is
    /// kept in the keychain so it is known at the next launch before StoreKit answers.
    /// Returns whether the app runs outside the App Store (TestFlight, Xcode); nil if unknown.
    static func loadDownloadDate(into store: TrialStore) async -> Bool? {
        guard case .verified(let app) = try? await AppTransaction.shared else { return nil }
        guard app.environment == .production else { return true }
        store.set(app.originalPurchaseDate, for: .download)
        return false
    }
}

enum TrialStoreKey: String {
    case start, download, lastSeen
}

/// Dates for the Early Bird trial that must survive a reinstall and must not be editable
/// through app defaults or an iOS backup.
protocol TrialStore: AnyObject {
    func date(_ key: TrialStoreKey) -> Date?
    func set(_ date: Date, for key: TrialStoreKey)
}

extension TrialStore {
    /// Moves `lastSeen` forward; writes at most once a minute.
    func recordLastSeen(_ current: Date) {
        if let seen = date(.lastSeen), current.timeIntervalSince(seen) < 60 { return }
        set(current, for: .lastSeen)
    }
}

/// Keychain-backed store: this device only, not in iOS backups, kept across reinstalls.
final class KeychainTrialStore: TrialStore, @unchecked Sendable {
    nonisolated static let defaultService = "com.zeroenclave.app.trial"

    private let service: String
    fileprivate let lock = NSLock()
    fileprivate var cache: [TrialStoreKey: Date] = [:]

    init(service: String = KeychainTrialStore.defaultService) {
        self.service = service
    }

    func date(_ key: TrialStoreKey) -> Date? {
        lock.withLock {
            if let cached = cache[key] { return cached }
            var result: CFTypeRef?
            let query = base(key).merging([
                kSecReturnData as String: true, kSecMatchLimit as String: kSecMatchLimitOne,
            ]) { $1 }
            guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess,
                let data = result as? Data, data.count == 8
            else { return nil }
            let date = Date(timeIntervalSince1970: data.withUnsafeBytes { $0.loadUnaligned(as: Double.self) })
            cache[key] = date
            return date
        }
    }

    func set(_ date: Date, for key: TrialStoreKey) {
        lock.withLock {
            var value = date.timeIntervalSince1970
            let data = Data(bytes: &value, count: 8)
            let update = [kSecValueData as String: data]
            if SecItemUpdate(base(key) as CFDictionary, update as CFDictionary) == errSecItemNotFound {
                let add = base(key).merging([
                    kSecValueData as String: data,
                    kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
                ]) { $1 }
                SecItemAdd(add as CFDictionary, nil)
            }
            cache[key] = date
        }
    }

    private func base(_ key: TrialStoreKey) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: key.rawValue,
        ]
    }
}

/// In-memory store for tests and previews.
final class MemoryTrialStore: TrialStore, @unchecked Sendable {
    private let lock = NSLock()
    private var values: [TrialStoreKey: Date] = [:]

    func date(_ key: TrialStoreKey) -> Date? { lock.withLock { values[key] } }
    func set(_ date: Date, for key: TrialStoreKey) { lock.withLock { values[key] = date } }
}

/// StoreKit 2 one-time purchase (non-consumable). The product ID follows the bundle ID, so the
/// dev app sells its own product and the store app `com.zeroenclave.app.premium`. Only verified,
/// non-revoked transactions count; StoreKit keeps them signed on the device, so this works offline.
final class StoreSource: EntitlementSource, @unchecked Sendable {
    nonisolated static var productID: String {
        (Bundle.main.bundleIdentifier ?? "com.zeroenclave.app") + ".premium"
    }

    enum ProductState {
        case loading, available(Product), unavailable
    }

    private(set) var hasPremium = false
    /// When Premium was bought; nil without a purchase.
    private(set) var purchaseDate: Date?
    private(set) var productState = ProductState.loading
    /// Why the product is unavailable; shown in dev builds to diagnose the store setup.
    private(set) var loadFailure: String?

    func grants(_ feature: Feature) -> Bool { hasPremium }

    /// Dev and debug builds: a switch hides an existing purchase, also until it is bought or
    /// restored again, because a sandbox or TestFlight purchase cannot be undone on the device.
    nonisolated static let ignorePurchaseKey = "devIgnorePurchase"
    var ignoresPurchase = false

    func refresh() async {
        let purchased = await Self.premiumPurchaseDate()
        hasPremium = purchased != nil && !ignoresPurchase
        purchaseDate = hasPremium ? purchased : nil
    }

    /// A verified purchase from `purchase()` counts at once; `currentEntitlements` can lag behind.
    func record(_ transaction: Transaction) {
        guard transaction.productID == Self.productID, transaction.revocationDate == nil else { return }
        hasPremium = true
        purchaseDate = transaction.originalPurchaseDate
    }

    func loadProduct() async {
        if case .available = productState { return }
        productState = .loading
        do {
            if let product = try await Product.products(for: [Self.productID]).first {
                productState = .available(product)
                loadFailure = nil
            } else {
                productState = .unavailable
                loadFailure = "No product \(Self.productID) in this storefront"
            }
        } catch {
            productState = .unavailable
            loadFailure = "\(Self.productID): \(error)"
        }
    }

    /// Date of the verified, non-revoked premium purchase in `Transaction.currentEntitlements`.
    static func premiumPurchaseDate() async -> Date? {
        for await result in Transaction.currentEntitlements {
            if case .verified(let transaction) = result,
                transaction.productID == productID, transaction.revocationDate == nil
            {
                return transaction.originalPurchaseDate
            }
        }
        return nil
    }
}

enum PurchaseOutcome {
    case purchased, pending, cancelled
}

enum PurchaseError: LocalizedError {
    case unverified

    var errorDescription: String? {
        String(localized: "The App Store could not confirm the purchase.")
    }
}

/// Single place that decides which features are available.
@Observable
final class Entitlements {
    @ObservationIgnored fileprivate let preRelease: PreReleaseSource
    @ObservationIgnored fileprivate let trialStore: TrialStore
    @ObservationIgnored private let sources: [EntitlementSource]
    @ObservationIgnored private let store: StoreSource?
    /// Purchases replace the free activation of the trial (see `canActivatePreRelease`).
    let sellsPremium: Bool
    /// TestFlight or Xcode build, from the signed `AppTransaction`; debug builds always.
    @ObservationIgnored private var testBuild: Bool = {
        #if DEBUG
            true
        #else
            false
        #endif
    }()
    /// Bumped on every change so views re-read the sources.
    fileprivate var revision = 0

    init(
        defaults: UserDefaults = .standard, trialStore: TrialStore = KeychainTrialStore(),
        extraSources: [EntitlementSource] = [StoreSource()], now: @escaping () -> Date = { Date() }
    ) {
        self.trialStore = trialStore
        preRelease = PreReleaseSource(defaults: defaults, store: trialStore, now: now)
        sources = [preRelease] + extraSources
        store = extraSources.lazy.compactMap { $0 as? StoreSource }.first
        #if ZE_PURCHASES
            sellsPremium = store != nil
        #else
            sellsPremium = false
        #endif
        #if DEBUG || ZE_DEV
            store?.ignoresPurchase = defaults.devSwitches.bool(forKey: StoreSource.ignorePurchaseKey)
        #endif
    }

    func isUnlocked(_ feature: Feature) -> Bool {
        _ = revision
        return sources.contains { $0.grants(feature) }
    }

    /// Premium is one purchase: albums stand for every premium feature (Enclave Link is separate).
    var hasPremium: Bool { isUnlocked(.albums) }

    /// Whether the Early Bird trial is running.
    var preReleaseActive: Bool {
        _ = revision
        return preRelease.isActive
    }

    /// End of the Early Bird trial; nil before activation.
    var preReleaseExpiry: Date? {
        _ = revision
        return preRelease.expiry
    }

    /// The trial ran out; it cannot be started again.
    var preReleaseExpired: Bool {
        _ = revision
        return preRelease.isExpired
    }

    /// Whether the free six-month activation is offered: always before purchases exist, afterwards
    /// only for App Store downloads before the cutoff.
    var canActivatePreRelease: Bool {
        _ = revision
        guard preRelease.start == nil, !preRelease.isExpired else { return false }
        return isEarlyBird
    }

    /// Downloaded up to the Early Bird cutoff (see `PreReleaseSource.isEarlyBird`).
    var isEarlyBird: Bool {
        _ = revision
        return PreReleaseSource.isEarlyBird(
            download: preRelease.downloadDate, now: preRelease.effectiveNow, cutoff: PreReleaseSource.earlyBirdCutoff,
            testBuild: testBuild, sellsPremium: sellsPremium)
    }

    /// Starts the six-month trial; does nothing if it was started before or is not offered.
    func activatePreRelease() {
        guard canActivatePreRelease else { return }
        preRelease.activate()
        revision += 1
    }

    // MARK: Purchase

    /// Premium was bought (or shared by the family), independent of the trial.
    var hasPurchase: Bool {
        _ = revision
        return store?.hasPremium ?? false
    }

    /// When Premium was bought; nil without a purchase.
    var purchaseDate: Date? {
        _ = revision
        return store?.purchaseDate
    }

    var premiumProduct: StoreSource.ProductState {
        _ = revision
        return store?.productState ?? .unavailable
    }

    var productLoadFailure: String? {
        _ = revision
        return store?.loadFailure
    }

    func loadProduct() async {
        await store?.loadProduct()
        revision += 1
    }

    func refreshPurchases() async {
        await store?.refresh()
        revision += 1
    }

    /// Runs for the app's lifetime: purchases on other devices, family sharing, refunds and
    /// approved Ask to Buy requests arrive here.
    func observeTransactions() async {
        guard sellsPremium else { return }
        await refreshPurchases()
        for await update in Transaction.updates {
            if case .verified(let transaction) = update {
                await refreshPurchases()
                await transaction.finish()
            }
        }
    }

    /// Unlocks after a purchase; the transaction is finished only once premium is granted.
    func complete(_ result: Product.PurchaseResult) async throws -> PurchaseOutcome {
        switch result {
        case .success(.verified(let transaction)):
            showPurchaseAgain()
            await refreshPurchases()
            store?.record(transaction)
            revision += 1
            await transaction.finish()
            return .purchased
        case .success(.unverified):
            throw PurchaseError.unverified
        case .pending:
            return .pending
        case .userCancelled:
            return .cancelled
        @unknown default:
            return .cancelled
        }
    }

    /// Dev and debug builds: a new purchase or restore turns "Ignore Premium purchase" off.
    private func showPurchaseAgain() {
        #if DEBUG || ZE_DEV
            store?.ignoresPurchase = false
            preRelease.defaults.devSwitches.removeObject(forKey: StoreSource.ignorePurchaseKey)
        #endif
    }

    /// "Restore purchases": syncs with the App Store, which may ask the user to sign in.
    func restorePurchases() async throws {
        try await AppStore.sync()
        showPurchaseAgain()
        await refreshPurchases()
    }

    /// Re-reads the sources, e.g. after the app defaults were reset.
    func reload() { revision += 1 }

    /// Fetches the signed App Store download date that bounds the Early Bird window.
    func refreshDownloadDate() async {
        if let outsideStore = await PreReleaseSource.loadDownloadDate(into: trialStore), outsideStore {
            testBuild = true
        }
        revision += 1
    }
}

/// View-model of the "Premium required" sheet: runs an action only for unlocked features.
@Observable
final class PremiumGate {
    var isPresentingRequired = false
    /// The feature that asked for premium; the sheet highlights it.
    var requested: Feature?

    func require(_ feature: Feature) {
        requested = feature
        isPresentingRequired = true
    }

    /// Runs `action` if `feature` is unlocked; otherwise presents the sheet. Returns whether it ran.
    @discardableResult
    func perform(_ feature: Feature, entitlements: Entitlements, action: () -> Void) -> Bool {
        guard entitlements.isUnlocked(feature) else {
            require(feature)
            return false
        }
        action()
        return true
    }
}

#if DEBUG || ZE_DEV
    extension PreReleaseSource {
        /// Debug builds only: `-ZEResetTrial` clears the trial so the free state can be tested
        /// on a device. Not compiled into release builds.
        static func resetIfRequested(defaults: UserDefaults = .standard) {
            guard ProcessInfo.processInfo.arguments.contains("-ZEResetTrial") else { return }
            reset(defaults: defaults)
        }

        static func reset(defaults: UserDefaults) {
            SecItemDelete(
                [
                    kSecClass as String: kSecClassGenericPassword,
                    kSecAttrService as String: KeychainTrialStore.defaultService,
                ] as CFDictionary)
            defaults.removeObject(forKey: startKey)
            defaults.removeObject(forKey: defaultsKey)
        }
    }

    extension KeychainTrialStore {
        /// Forgets the cached dates after the keychain items were deleted.
        func clearCache() {
            lock.withLock { cache.removeAll() }
        }
    }

    extension Entitlements {
        /// Demo mode: starts the trial even where purchases replace the free activation.
        func activatePreReleaseForTesting() {
            preRelease.activate()
            revision += 1
        }

        /// "Ignore Premium purchase" in the dev app.
        var ignoresPurchase: Bool {
            _ = revision
            return store?.ignoresPurchase ?? false
        }

        /// On is the free state, so an Early Bird trial ends as well. Off: the purchase counts again.
        func setIgnoresPurchase(_ on: Bool) async {
            preRelease.defaults.devSwitches.set(on, forKey: StoreSource.ignorePurchaseKey)
            store?.ignoresPurchase = on
            if on {
                PreReleaseSource.reset(defaults: preRelease.defaults)
                (trialStore as? KeychainTrialStore)?.clearCache()
            }
            revision += 1
            await refreshPurchases()
        }
    }
#endif
