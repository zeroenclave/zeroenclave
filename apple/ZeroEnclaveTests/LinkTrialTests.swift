import Foundation
import StoreKit
import StoreKitTest
import Testing

@testable import ZeroEnclave

extension StoreKitTests {
    /// Free trial of the yearly Enclave Link plan against the local StoreKit configuration
    /// (`Premium.storekit`, dev product IDs).
    @Suite(.serialized) struct LinkTrialTests {
        private static let yearly = "com.zeroenclave.app.dev.link.yearly"
        private static let monthly = "com.zeroenclave.app.dev.link.monthly"
        private static let lifetime = "com.zeroenclave.app.dev.link.lifetime"

        private func session() throws -> SKTestSession {
            let session = try SKTestSession(configurationFileNamed: "Premium")
            session.disableDialogs = true
            session.clearTransactions()
            session.resetToDefaultState()
            return session
        }

        /// On the CI runners (iOS 26.5 simulator) StoreKit testing refuses every purchase as "not
        /// entitled", whatever the app is signed with. The test is then reported as cancelled.
        private func buy(_ id: String, in session: SKTestSession) async throws -> Transaction {
            do {
                return try await session.buyProduct(identifier: id)
            } catch StoreKitError.notEntitled {
                if #available(iOS 27, *) { throw StoreKitError.notEntitled }
                try Test.cancel("StoreKit testing does not allow purchases in this simulator")
            }
        }

        private func product(_ id: String) async throws -> Product {
            let found = try await Product.products(for: [id])
            return try #require(found.first)
        }

        /// Some languages put a non-breaking space between number and unit.
        private func plain(_ text: String) -> String {
            text.replacingOccurrences(of: "\u{00A0}", with: " ").replacingOccurrences(of: "\u{202F}", with: " ")
        }

        @Test func weeksAreShownAsDays() {
            let trial = SubscriptionTrial(unit: .week, value: 2, periods: 1)
            #expect(trial.length == DateComponents(day: 14))
            #expect(plain(trial.formatted(locale: Locale(identifier: "en_US"))) == "14 days")
            #expect(plain(trial.formatted(locale: Locale(identifier: "de_AT"))) == "14 Tage")
            #expect(plain(trial.formatted(locale: Locale(identifier: "es_ES"))) == "14 días")
            #expect(plain(trial.formatted(locale: Locale(identifier: "fr_FR"))) == "14 jours")
            #expect(SubscriptionTrial(unit: .day, value: 3, periods: 1).length == DateComponents(day: 3))
            #expect(SubscriptionTrial(unit: .month, value: 1, periods: 1).formatted(locale: Locale(identifier: "en_US")) == "1 month")
            #expect(SubscriptionTrial(unit: .year, value: 1, periods: 1).length == DateComponents(year: 1))
        }

        @Test func yearlySavingsAreRoundedDown() {
            #expect(SubscriptionTrial.savingsPercent(monthly: Decimal(string: "0.99")!, yearly: Decimal(string: "9.99")!) == 15)
            #expect(SubscriptionTrial.savingsPercent(monthly: Decimal(string: "1.99")!, yearly: Decimal(string: "19.99")!) == 16)
            #expect(SubscriptionTrial.savingsPercent(monthly: 1, yearly: 12) == nil)
            #expect(SubscriptionTrial.savingsPercent(monthly: 0, yearly: 10) == nil)
        }

        @Test func newAccountsGetTwoWeeksFreeOnTheYearlyPlanOnly() async throws {
            _ = try session()
            let yearly = try #require(try await product(Self.yearly).subscription)
            #expect(SubscriptionTrial(yearly.introductoryOffer)?.length == DateComponents(day: 14))
            #expect(await yearly.isEligibleForIntroOffer)
            let monthly = try #require(try await product(Self.monthly).subscription)
            #expect(SubscriptionTrial(monthly.introductoryOffer) == nil)
            #expect(try await product(Self.lifetime).subscription == nil)
        }

        @Test func buyingStartsTheTrialAndEndsEligibility() async throws {
            let session = try session()
            let start = Date()
            let transaction = try await buy(Self.yearly, in: session)
            #expect(SubscriptionTrial.isFreeTrial(transaction.offer))
            let end = try #require(transaction.expirationDate)
            let days = end.timeIntervalSince(start) / 86_400
            #expect(days > 13.9 && days < 14.1)
            let yearly = try #require(try await product(Self.yearly).subscription)
            #expect(!(await yearly.isEligibleForIntroOffer))
        }

        @Test func noSecondTrialAfterTheFirstEnded() async throws {
            let session = try session()
            _ = try await buy(Self.yearly, in: session)
            try session.expireSubscription(productIdentifier: Self.yearly)
            let yearly = try #require(try await product(Self.yearly).subscription)
            // Whether StoreKit testing reports the expiry in time varies between runs; the
            // eligibility is what the app relies on.
            #expect(!(await yearly.isEligibleForIntroOffer))
        }

        @Test func monthlyHasNoTrial() async throws {
            let session = try session()
            let transaction = try await buy(Self.monthly, in: session)
            #expect(!SubscriptionTrial.isFreeTrial(transaction.offer))
        }
    }
}

/// The lifetime launch price ends with its last day in the device's time zone.
struct LinkLaunchPriceTests {
    private func calendar(_ zone: String) throws -> Calendar {
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = try #require(TimeZone(identifier: zone))
        return calendar
    }

    private func date(_ calendar: Calendar, _ y: Int, _ m: Int, _ d: Int, _ h: Int = 0) throws -> Date {
        try #require(calendar.date(from: DateComponents(year: y, month: m, day: d, hour: h)))
    }

    @Test func showsTheLastDayWhileItLasts() throws {
        let cal = try calendar("Europe/Vienna")
        let last = try date(cal, 2027, 1, 1)
        #expect(LinkPurchases.lifetimeLaunchPriceUntil(now: try date(cal, 2026, 12, 5), calendar: cal) == last)
        #expect(LinkPurchases.lifetimeLaunchPriceUntil(now: try date(cal, 2027, 1, 1, 23), calendar: cal) == last)
    }

    @Test func endsAtTheNextDay() throws {
        let cal = try calendar("America/Los_Angeles")
        #expect(LinkPurchases.lifetimeLaunchPriceUntil(now: try date(cal, 2027, 1, 2), calendar: cal) == nil)
    }
}
