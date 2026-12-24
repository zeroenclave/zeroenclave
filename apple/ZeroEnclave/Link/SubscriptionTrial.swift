import Foundation
import StoreKit

/// Free trial of a subscription as StoreKit reports it. Weeks are shown as days ("14 days"),
/// longer trials in months or years. Outside `ZE_LINK` so the tests can reach it.
struct SubscriptionTrial: Equatable {
    let length: DateComponents

    init(unit: Product.SubscriptionPeriod.Unit, value: Int, periods: Int) {
        let count = value * max(periods, 1)
        switch unit {
        case .day: length = DateComponents(day: count)
        case .week: length = DateComponents(day: count * 7)
        case .month: length = DateComponents(month: count)
        case .year: length = DateComponents(year: count)
        @unknown default: length = DateComponents(day: count)
        }
    }

    /// Only a free trial; other introductory offers (pay as you go, pay up front) are not shown.
    init?(_ offer: Product.SubscriptionOffer?) {
        guard let offer, offer.paymentMode == .freeTrial else { return nil }
        self.init(unit: offer.period.unit, value: offer.period.value, periods: offer.periodCount)
    }

    /// The transaction's period is a free trial (not a code or another offer).
    static func isFreeTrial(_ offer: Transaction.Offer?) -> Bool {
        offer?.type == .introductory && offer?.paymentMode == .freeTrial
    }

    /// Yearly against twelve months, rounded down; nil if there is no saving.
    /// `NSDecimalNumber.intValue` is wrong for long mantissas (11.88 → 15.909…), so it rounds first.
    static func savingsPercent(monthly: Decimal, yearly: Decimal) -> Int? {
        guard monthly > 0 else { return nil }
        let twelve = monthly * 12
        var saved = (twelve - yearly) / twelve * 100
        var floored = Decimal()
        NSDecimalRound(&floored, &saved, 0, .down)
        let value = NSDecimalNumber(decimal: floored).intValue
        return value > 0 ? value : nil
    }

    /// "14 days", in the app's language.
    func formatted(locale: Locale = .current) -> String {
        var calendar = Calendar(identifier: .gregorian)
        calendar.locale = locale
        let formatter = DateComponentsFormatter()
        formatter.calendar = calendar
        formatter.unitsStyle = .full
        formatter.allowedUnits = [.day, .month, .year]
        formatter.maximumUnitCount = 1
        return formatter.string(from: length) ?? ""
    }
}
