import Foundation
import StoreKit
import StoreKitTest
import Testing

@testable import ZeroEnclave

/// StoreKit test sessions are shared by the process: suites that use one run one after another.
@Suite(.serialized) enum StoreKitTests {}

extension StoreKitTests {
    /// One-time premium purchase against the local StoreKit configuration (`Premium.storekit`).
    @Suite(.serialized) struct PurchaseTests {
        private func entitlements() -> Entitlements {
            let defaults = UserDefaults(suiteName: "ze-purchase-\(UUID().uuidString)")!
            return Entitlements(defaults: defaults, trialStore: MemoryTrialStore(), extraSources: [StoreSource()])
        }

        private func session() throws -> SKTestSession {
            let session = try SKTestSession(configurationFileNamed: "Premium")
            session.disableDialogs = true
            session.clearTransactions()
            return session
        }

        /// StoreKit testing updates `currentEntitlements` shortly after a purchase or refund.
        private func refresh(_ entitlements: Entitlements, until expected: Bool) async {
            for _ in 0..<30 {
                await entitlements.refreshPurchases()
                if entitlements.hasPurchase == expected { return }
                try? await Task.sleep(for: .milliseconds(100))
            }
        }

        @Test func earlyBirdIsDecidedByTheDownloadDate() {
            let cutoff = PreReleaseSource.earlyBirdCutoff
            let before = cutoff.addingTimeInterval(-1)
            let after = cutoff.addingTimeInterval(86_400)
            func early(_ download: Date?, now: Date, test: Bool = false, sells: Bool = false) -> Bool {
                PreReleaseSource.isEarlyBird(download: download, now: now, cutoff: cutoff, testBuild: test, sellsPremium: sells)
            }
            // App Store: the signed download date decides, also long after the cutoff.
            #expect(early(before, now: after))
            #expect(!early(cutoff, now: after))
            #expect(!early(after, now: after, sells: true))
            // Download date not loaded yet: every download before the cutoff counts.
            #expect(early(nil, now: before))
            #expect(!early(nil, now: after))
            // Store app that sells Premium, offline before the cutoff: still an Early Bird.
            #expect(early(nil, now: before, sells: true))
            #expect(!early(nil, now: after, sells: true))
            // The dev app sells Premium: no trial, also before the cutoff.
            #expect(!early(nil, now: before, test: true, sells: true))
            // TestFlight/Xcode after the cutoff: trial for testers unless the build sells Premium.
            #expect(early(nil, now: after, test: true))
            #expect(!early(nil, now: after, test: true, sells: true))
        }

        @Test func cutoffIsTheEndOfThirteenDecemberEverywhere() {
            var utc = Calendar(identifier: .gregorian)
            utc.timeZone = TimeZone(identifier: "UTC")!
            let parts = utc.dateComponents([.year, .month, .day, .hour], from: PreReleaseSource.earlyBirdCutoff)
            #expect(parts.year == 2026 && parts.month == 12 && parts.day == 14 && parts.hour == 12)
        }

        /// The dev app's switches: kept over a relaunch, and not in the app defaults, which are
        /// emptied when the vault is erased.
        @Test func devSwitchesStayAndAreSeparateFromTheAppDefaults() async {
            let defaults = UserDefaults(suiteName: "ze-switch-\(UUID().uuidString)")!
            func launch() -> Entitlements {
                Entitlements(defaults: defaults, trialStore: MemoryTrialStore(), extraSources: [StoreSource()])
            }
            let first = launch()
            #expect(!first.ignoresPurchase)
            await first.setIgnoresPurchase(true)
            #expect(first.ignoresPurchase && launch().ignoresPurchase)
            await first.setIgnoresPurchase(false)
            #expect(!first.ignoresPurchase && !launch().ignoresPurchase)

            let key = "test-\(UUID().uuidString)"
            let switches = UserDefaults.standard.devSwitches
            switches.set(true, forKey: key)
            #expect(UserDefaults.standard.object(forKey: key) == nil)
            #expect(UserDefaults.standard.devSwitches.bool(forKey: key))
            #expect(UserDefaults.devSwitchesSuite != Bundle.main.bundleIdentifier)
            switches.removeObject(forKey: key)
        }

        @Test func purchaseBuildsDoNotOfferTheFreeActivation() {
            let entitlements = entitlements()
            // The test target does not see the app's compilation conditions; ask the app instead.
            if entitlements.sellsPremium {
                #expect(!entitlements.canActivatePreRelease)
                entitlements.activatePreRelease()
                #expect(!entitlements.hasPremium)
            } else {
                #expect(entitlements.canActivatePreRelease)
            }
        }

        @Test(.disabled("StoreKit testing in the simulator signs transactions that fail verification; the purchase is tested in the sandbox on a device"))
        func purchaseUnlocksAndRefundLocksAgain() async throws {
            let session = try session()
            let entitlements = entitlements()
            await entitlements.loadProduct()
            guard case .available(let product) = entitlements.premiumProduct else {
                Issue.record("product not loaded")
                return
            }
            #expect(product.id == StoreSource.productID && product.type == .nonConsumable)
            #expect(!entitlements.hasPremium)

            // Same path as the buy button: the verified result unlocks at once.
            let result = try await product.purchase()
            #expect(try await entitlements.complete(result) == .purchased)
            guard case .success(.verified(let transaction)) = result else { return }
            #expect(entitlements.hasPurchase && entitlements.hasPremium)
            for feature in Feature.allCases { #expect(entitlements.isUnlocked(feature)) }

            try session.refundTransaction(identifier: UInt(transaction.id))
            await refresh(entitlements, until: false)
            #expect(!entitlements.hasPurchase && !entitlements.hasPremium)
        }

        @Test(.disabled("StoreKit testing in the simulator signs transactions that fail verification; the purchase is tested in the sandbox on a device"))
        func purchaseSurvivesARelaunch() async throws {
            let session = try session()
            _ = try await session.buyProduct(identifier: StoreSource.productID)
            let relaunched = entitlements()
            #expect(!relaunched.hasPurchase)
            await refresh(relaunched, until: true)
            #expect(relaunched.hasPurchase)
        }
    }
}
