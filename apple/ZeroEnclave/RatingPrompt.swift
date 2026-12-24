import Foundation
import Observation

/// Decides when to show Apple's own rating request. The counters stay on this device, in the app
/// defaults, and go with the vault when it is erased. Only the main vault counts, so nothing here
/// says that an Inner Enclave was opened. The card for Enclave Link uses the same count of days.
@MainActor
@Observable
final class RatingPrompt {
    nonisolated static let minimumDays = 3
    nonisolated static let minimumOpenDays = 3
    nonisolated static let minimumItems = 10
    /// From the finished import, back in the overview, to the request.
    nonisolated static let delay: Duration = .seconds(2)

    nonisolated static let firstLockedKey = "ratingFirstLocked"
    nonisolated static let openDaysKey = "ratingOpenDays"
    nonisolated static let lastOpenDayKey = "ratingLastOpenDay"
    nonisolated static let askedVersionKey = "ratingAskedVersion"
    nonisolated static let pausedDayKey = "ratingPausedDay"
    nonisolated static let linkCardMinimumOpenDays = 2
    nonisolated static let linkCardClosedKey = "linkCardClosed"
    nonisolated static let linkCardFirstDayKey = "linkCardFirstDay"

    @ObservationIgnored private let defaults: UserDefaults
    @ObservationIgnored private let version: String
    @ObservationIgnored private let calendar: Calendar
    @ObservationIgnored private let now: () -> Date
    /// Something happened that a request must not follow; ends with the next unlock.
    @ObservationIgnored private var isHeldBack = false
    /// Set on the lock screen: the session after a photographed attempt stays quiet.
    @ObservationIgnored private var holdsBackNextSession = false
    /// The card for Enclave Link was closed, for good.
    private(set) var isLinkCardClosed = false

    init(
        defaults: UserDefaults = .standard,
        version: String = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "",
        calendar: Calendar = .current, now: @escaping () -> Date = { Date() }
    ) {
        self.defaults = defaults
        self.version = version
        self.calendar = calendar
        self.now = now
        isLinkCardClosed = defaults.bool(forKey: Self.linkCardClosedKey)
    }

    // MARK: What happens in the vault

    /// A new vault was locked with its first password.
    func vaultCreated() {
        defaults.set(now(), forKey: Self.firstLockedKey)
        defaults.removeObject(forKey: Self.openDaysKey)
        defaults.removeObject(forKey: Self.lastOpenDayKey)
        defaults.removeObject(forKey: Self.linkCardClosedKey)
        defaults.removeObject(forKey: Self.linkCardFirstDayKey)
        isLinkCardClosed = false
    }

    /// The vault was opened. `created` stands in for vaults older than these counters.
    func vaultOpened(isMain: Bool, created: Date?) {
        isHeldBack = holdsBackNextSession
        holdsBackNextSession = false
        guard isMain else { return }
        // Erasing a vault empties the app defaults.
        isLinkCardClosed = defaults.bool(forKey: Self.linkCardClosedKey)
        if defaults.object(forKey: Self.firstLockedKey) == nil {
            defaults.set(min(created ?? now(), now()), forKey: Self.firstLockedKey)
        }
        let today = calendar.startOfDay(for: now())
        guard defaults.object(forKey: Self.lastOpenDayKey) as? Date != today else { return }
        defaults.set(today, forKey: Self.lastOpenDayKey)
        let days = defaults.integer(forKey: Self.openDaysKey)
        // Counts no further than it needs to.
        if days < Self.minimumOpenDays { defaults.set(days + 1, forKey: Self.openDaysKey) }
    }

    /// The panic password replaced the vault: the counters look like those of the new one, and
    /// this session stays quiet. Call before `vaultOpened`.
    func vaultReplacedByPanicPassword() {
        vaultCreated()
        defaults.removeObject(forKey: Self.pausedDayKey)
        holdsBackNextSession = true
    }

    /// No request until the next unlock: Premium page left without buying, intruder photos or
    /// panic password on screen, originals that could not be deleted.
    func holdBack() { isHeldBack = true }

    /// Enclave Link plans closed without buying: quiet for the rest of the day, also after another
    /// unlock or launch. The next day everything is as before.
    func pauseForToday() {
        holdBack()
        defaults.set(calendar.startOfDay(for: now()), forKey: Self.pausedDayKey)
    }

    /// A failed unlock was photographed.
    func holdBackNextSession() { holdsBackNextSession = true }

    // MARK: Card for Enclave Link

    /// What else decides about the card. `isPurchaseKnown`: false until the purchases were read, so
    /// that it never flashes up for buyers.
    struct LinkCardState {
        var isMainVault: Bool
        var items: Int
        var isPurchaseKnown: Bool
        var hasLink: Bool
        var isLinkOn: Bool
        /// Recovery key, intruder photos or a message of Enclave Link come first.
        var hasOtherNotice: Bool
    }

    /// Whether All Photos shows the card: for someone who uses the vault and does not have Link.
    func showsLinkCard(_ state: LinkCardState) -> Bool {
        state.isMainVault && state.items > 0 && state.isPurchaseKnown && !state.hasLink && !state.isLinkOn
            && !state.hasOtherNotice && !isLinkCardClosed
            && defaults.integer(forKey: Self.openDaysKey) >= Self.linkCardMinimumOpenDays
    }

    /// The card is on screen. Its first day stays without a rating request, later ones do not:
    /// someone who never closes it is asked as well.
    func linkCardShown() {
        guard defaults.object(forKey: Self.linkCardFirstDayKey) == nil else { return }
        defaults.set(calendar.startOfDay(for: now()), forKey: Self.linkCardFirstDayKey)
    }

    func closeLinkCard() {
        isLinkCardClosed = true
        defaults.set(true, forKey: Self.linkCardClosedKey)
    }

    // MARK: Asking

    /// Whether to ask now, after an import without errors.
    func shouldAsk(isMainVault: Bool, items: Int, purchased: Date?) -> Bool {
        guard isMainVault, !isHeldBack, defaults.string(forKey: Self.askedVersionKey) != version else { return false }
        guard defaults.object(forKey: Self.pausedDayKey) as? Date != calendar.startOfDay(for: now()) else { return false }
        guard defaults.object(forKey: Self.linkCardFirstDayKey) as? Date != calendar.startOfDay(for: now()) else {
            return false
        }
        if let purchased {
            // Buyers: any later day than that of the purchase.
            return calendar.startOfDay(for: now()) > calendar.startOfDay(for: purchased)
        }
        guard items >= Self.minimumItems, defaults.integer(forKey: Self.openDaysKey) >= Self.minimumOpenDays,
            let first = defaults.object(forKey: Self.firstLockedKey) as? Date,
            let due = calendar.date(byAdding: .day, value: Self.minimumDays, to: first)
        else { return false }
        return now() >= due
    }

    /// Once per version, whether or not iOS decides to show the request.
    func markAsked() { defaults.set(version, forKey: Self.askedVersionKey) }
}
