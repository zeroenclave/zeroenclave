import Foundation
import StoreKit

#if ZE_LINK

/// Enclave Link purchases (concept §10): a subscription (monthly or yearly) or a one-time
/// lifetime purchase, all three unlocking the same. Separate from Premium.
@Observable
final class LinkPurchases {
    enum Plan: String, CaseIterable, Identifiable {
        case yearly, monthly, lifetime
        var id: String { rawValue }
    }

    enum LoadState {
        case loading, loaded, unavailable
    }

    nonisolated static func productID(_ plan: Plan) -> String {
        (Bundle.main.bundleIdentifier ?? "com.zeroenclave.app") + ".link." + plan.rawValue
    }

    nonisolated static var productIDs: [String] { Plan.allCases.map(productID) }

    /// Last day of the lifetime launch price; the App Store Connect price schedule switches
    /// to the regular price on the following day.
    nonisolated static let lifetimeLaunchPriceLastDay = DateComponents(year: 2027, month: 1, day: 1)

    /// The last launch-price day while it lasts, in the device's calendar.
    nonisolated static func lifetimeLaunchPriceUntil(now: Date = .now, calendar: Calendar = .current) -> Date? {
        guard let last = calendar.date(from: lifetimeLaunchPriceLastDay),
              let end = calendar.date(byAdding: .day, value: 1, to: last), now < end else { return nil }
        return last
    }

    private(set) var products: [Plan: Product] = [:]
    private(set) var loadState = LoadState.loading
    /// Why products are missing; shown in dev builds to diagnose the store setup.
    private(set) var loadFailure: String?
    /// A verified, unrevoked lifetime purchase or a running subscription.
    private(set) var hasPurchase = false
    /// False until the purchases of this Apple Account were read once; `hasPurchase` says nothing yet.
    private(set) var isPurchaseKnown = false
    private(set) var activePlan: Plan?
    /// Subscriptions: end of the current period.
    private(set) var periodEnd: Date?
    /// Subscriptions: renews at `periodEnd` (else it ends then).
    private(set) var willRenew = false
    /// Subscriptions: a plan change that starts at `periodEnd` (yearly to monthly).
    private(set) var nextPlan: Plan?
    /// Subscriptions: in the billing grace period or billing retry.
    private(set) var billingIssue = false
    /// A lifetime purchase while a subscription still renews (concept §10.4).
    private(set) var subscriptionAfterLifetime = false
    /// Free trial of the yearly plan, only while this Apple Account can still get it.
    private(set) var yearlyTrial: SubscriptionTrial?
    /// Subscriptions: the current period is the free trial; it ends at `periodEnd`.
    private(set) var inTrial = false

    /// Dev builds: a switch hides an existing purchase, also until it is bought or restored
    /// again, because a sandbox or TestFlight purchase cannot be undone on the device.
    nonisolated static let ignorePurchaseKey = "devIgnoreLinkPurchase"
    @ObservationIgnored private let defaults: UserDefaults
    private(set) var ignoresPurchase = false
    /// A purchase was seen on this device once; tells an ended subscription from no purchase.
    nonisolated static let everPurchasedKey = "linkEverPurchased"
    private(set) var everPurchased = false

    init(defaults: UserDefaults = .standard) {
        self.defaults = defaults
        everPurchased = defaults.bool(forKey: Self.everPurchasedKey)
        #if ZE_DEV || DEBUG
            ignoresPurchase = defaults.devSwitches.bool(forKey: Self.ignorePurchaseKey)
        #endif
    }

    /// What unlocks Enclave Link.
    var hasLink: Bool { hasPurchase }

    #if ZE_DEV || DEBUG
        /// "Ignore Enclave Link purchase" in the dev app: on is the state before any purchase.
        func setIgnoresPurchase(_ on: Bool) async {
            ignoresPurchase = on
            defaults.devSwitches.set(on, forKey: Self.ignorePurchaseKey)
            if on {
                everPurchased = false
                defaults.removeObject(forKey: Self.everPurchasedKey)
            }
            await refresh()
        }
    #endif

    #if DEBUG
        /// Tests: Link as if bought, without StoreKit.
        func grantForTesting() {
            hasPurchase = true
        }
    #endif

    /// A new purchase or restore turns "Ignore Enclave Link purchase" off.
    private func showPurchaseAgain() {
        #if ZE_DEV || DEBUG
            ignoresPurchase = false
            defaults.devSwitches.removeObject(forKey: Self.ignorePurchaseKey)
        #endif
    }

    func load() async {
        if loadState == .loaded, products.count == Plan.allCases.count { return }
        loadState = .loading
        do {
            let found = try await Product.products(for: Self.productIDs)
            var byPlan: [Plan: Product] = [:]
            for plan in Plan.allCases {
                byPlan[plan] = found.first { $0.id == Self.productID(plan) }
            }
            products = byPlan
            loadState = byPlan.count == Plan.allCases.count ? .loaded : .unavailable
            await updateTrial()
            loadFailure = loadState == .loaded ? nil : "Missing products: \(Self.productIDs.filter { id in !found.contains { $0.id == id } })"
        } catch {
            loadState = .unavailable
            loadFailure = "\(error)"
        }
    }

    /// Yearly against twelve months, rounded down; nil without both prices.
    var yearlySavingsPercent: Int? {
        guard let monthly = products[.monthly]?.price, let yearly = products[.yearly]?.price else { return nil }
        return SubscriptionTrial.savingsPercent(monthly: monthly, yearly: yearly)
    }

    /// Eligibility ends with the first subscription in the group, also a cancelled trial.
    private func updateTrial() async {
        guard let info = products[.yearly]?.subscription, let trial = SubscriptionTrial(info.introductoryOffer) else {
            yearlyTrial = nil
            return
        }
        yearlyTrial = await info.isEligibleForIntroOffer ? trial : nil
    }

    /// Re-reads `Transaction.currentEntitlements` and the subscription status.
    func refresh() async {
        var lifetime = false
        var subscription: Transaction?
        for await result in Transaction.currentEntitlements {
            guard case .verified(let t) = result, t.revocationDate == nil else { continue }
            if t.productID == Self.productID(.lifetime) {
                lifetime = true
            } else if t.productID == Self.productID(.yearly) || t.productID == Self.productID(.monthly) {
                if (t.expirationDate ?? .distantFuture) > Date() { subscription = t }
            }
        }
        if ignoresPurchase {
            lifetime = false
            subscription = nil
        }
        hasPurchase = lifetime || subscription != nil
        isPurchaseKnown = true
        if hasPurchase, !everPurchased {
            everPurchased = true
            defaults.set(true, forKey: Self.everPurchasedKey)
        }
        periodEnd = subscription?.expirationDate
        inTrial = SubscriptionTrial.isFreeTrial(subscription?.offer)
        activePlan = lifetime ? .lifetime : subscription.flatMap { t in
            Plan.allCases.first { Self.productID($0) == t.productID }
        }
        willRenew = false
        billingIssue = false
        nextPlan = nil
        if let subscription, let product = products[.yearly] ?? products[.monthly],
            let statuses = try? await product.subscription?.status
        {
            for status in statuses {
                guard case .verified(let renewal) = status.renewalInfo,
                    case .verified(let t) = status.transaction, t.originalID == subscription.originalID
                else { continue }
                willRenew = renewal.willAutoRenew
                if renewal.willAutoRenew, let next = renewal.autoRenewPreference, next != subscription.productID {
                    nextPlan = Plan.allCases.first { Self.productID($0) == next }
                }
                billingIssue = status.state == .inBillingRetryPeriod || status.state == .inGracePeriod
            }
        }
        subscriptionAfterLifetime = lifetime && subscription != nil && willRenew
        await updateTrial()
    }

    func purchase(_ plan: Plan) async throws -> PurchaseOutcome {
        guard let product = products[plan] else { return .cancelled }
        switch try await product.purchase() {
        case .success(.verified(let transaction)):
            await transaction.finish()
            showPurchaseAgain()
            await refresh()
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

    func restore() async throws {
        try await AppStore.sync()
        showPurchaseAgain()
        await refresh()
    }

    /// Runs for the app's lifetime: renewals, refunds and purchases on other devices.
    func observeTransactions() async {
        await refresh()
        for await update in Transaction.updates {
            guard case .verified(let transaction) = update,
                Self.productIDs.contains(transaction.productID)
            else { continue }
            await refresh()
            await transaction.finish()
        }
    }

    /// Runs for the app's lifetime: a cancellation or plan change only changes the renewal info,
    /// without a new transaction.
    func observeSubscriptionStatus() async {
        for await _ in Product.SubscriptionInfo.Status.updates {
            await refresh()
        }
    }
}

#endif
