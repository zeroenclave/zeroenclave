import Foundation
import Testing
import ZeroEnclaveCore

@testable import ZeroEnclave

@MainActor
struct RatingPromptTests {
    private static let password = "synthetic test passphrase"
    private let defaults = UserDefaults(suiteName: "ze-rating-\(UUID().uuidString)")!
    private let clock = TrialClock()

    private var utc: Calendar {
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = TimeZone(identifier: "UTC")!
        return calendar
    }

    private func prompt(version: String = "2026.12.4") -> RatingPrompt {
        RatingPrompt(defaults: defaults, version: version, calendar: utc, now: { clock.now })
    }

    private func asks(_ rating: RatingPrompt, isMain: Bool = true, items: Int = 10, purchased: Date? = nil) -> Bool {
        rating.shouldAsk(isMainVault: isMain, items: items, purchased: purchased)
    }

    /// Opened on the day of the first lock and on the three days after it.
    private func regularUser(_ rating: RatingPrompt) {
        rating.vaultCreated()
        rating.vaultOpened(isMain: true, created: nil)
        for _ in 0..<3 {
            clock.advance(days: 1)
            rating.vaultOpened(isMain: true, created: nil)
        }
    }

    @Test func asksOnceEverythingHolds() {
        let rating = prompt()
        regularUser(rating)
        #expect(asks(rating))
        #expect(!asks(rating, items: 9))
        #expect(!asks(rating, isMain: false))
    }

    @Test func needsThreeDaysSinceTheFirstLock() {
        let rating = prompt()
        rating.vaultCreated()
        for day in 0..<3 {
            rating.vaultOpened(isMain: true, created: nil)
            #expect(!asks(rating), "day \(day)")
            clock.advance(days: 1)
        }
        // Three days later to the minute, opened on three days before.
        #expect(asks(rating))
    }

    @Test func needsThreeDifferentDays() {
        let rating = prompt()
        rating.vaultCreated()
        for _ in 0..<5 { rating.vaultOpened(isMain: true, created: nil) }
        clock.advance(days: 30)
        #expect(!asks(rating))
        for _ in 0..<5 { rating.vaultOpened(isMain: true, created: nil) }
        #expect(!asks(rating))
        clock.advance(days: 1)
        rating.vaultOpened(isMain: true, created: nil)
        #expect(asks(rating))
    }

    @Test func innerEnclaveLeavesNoTrace() {
        let rating = prompt()
        for _ in 0..<5 {
            rating.vaultOpened(isMain: false, created: nil)
            clock.advance(days: 1)
        }
        for key in [RatingPrompt.firstLockedKey, RatingPrompt.openDaysKey, RatingPrompt.lastOpenDayKey] {
            #expect(defaults.object(forKey: key) == nil)
        }
    }

    @Test func asksOncePerVersion() {
        let rating = prompt()
        regularUser(rating)
        rating.markAsked()
        #expect(!asks(rating))
        #expect(!asks(rating, purchased: .distantPast))
        #expect(asks(prompt(version: "2027.1.1")))
    }

    @Test func buyersAreAskedFromTheNextDayOn() {
        let rating = prompt()
        rating.vaultCreated()
        rating.vaultOpened(isMain: true, created: nil)
        let purchased = clock.now
        #expect(!asks(rating, items: 1, purchased: purchased))
        clock.advance(days: 1)
        #expect(asks(rating, items: 1, purchased: purchased))
        #expect(!asks(rating, isMain: false, items: 1, purchased: purchased))
        // The day of the purchase is out even for a regular user.
        regularUser(rating)
        #expect(!asks(rating, purchased: clock.now))
    }

    @Test func staysQuietUntilTheNextUnlock() {
        let rating = prompt()
        regularUser(rating)
        rating.holdBack()
        #expect(!asks(rating))
        #expect(!asks(rating, purchased: .distantPast))
        rating.vaultOpened(isMain: true, created: nil)
        #expect(asks(rating))

        // A photographed attempt on the lock screen silences the session that follows.
        rating.holdBackNextSession()
        rating.vaultOpened(isMain: true, created: nil)
        #expect(!asks(rating))
        rating.vaultOpened(isMain: true, created: nil)
        #expect(asks(rating))
    }

    @Test func olderVaultsCountFromTheirCreation() {
        let rating = prompt()
        let created = clock.now.addingTimeInterval(-100 * 86_400)
        for _ in 0..<3 {
            rating.vaultOpened(isMain: true, created: created)
            clock.advance(days: 1)
        }
        #expect(asks(rating))
        // A date in the future is not believed.
        let other = UserDefaults(suiteName: "ze-rating-\(UUID().uuidString)")!
        RatingPrompt(defaults: other, version: "1", calendar: utc, now: { clock.now })
            .vaultOpened(isMain: true, created: .distantFuture)
        #expect(other.object(forKey: RatingPrompt.firstLockedKey) as? Date == clock.now)
    }

    @Test func panicPasswordLeavesCountersOfANewVault() async {
        let rating = prompt()
        let root = FileManager.default.temporaryDirectory.appending(path: "ze-test-\(UUID().uuidString)/Vault")
        let service = VaultService(root: root, defaults: defaults, rating: rating, calibrate: { kdfDefault() })
        service.beginOnboarding()
        #expect(await service.createVault(password: Self.password) == nil)
        service.acknowledgeRecoveryKey()
        service.finishOnboarding()
        #expect(await service.setDuress(masterPassword: Self.password, duress: "synthetic duress passphrase") == nil)
        for _ in 0..<4 {
            service.lock()
            clock.advance(days: 1)
            #expect(await service.unlock(password: Self.password) == .unlocked)
        }
        #expect(asks(rating))
        service.lock()
        #expect(await service.unlock(password: "synthetic duress passphrase") == .unlocked)
        #expect(!asks(rating) && !asks(rating, purchased: .distantPast))
        #expect(defaults.object(forKey: RatingPrompt.firstLockedKey) as? Date == clock.now)
        #expect(defaults.integer(forKey: RatingPrompt.openDaysKey) == 1)
    }

    @Test func linkPlansClosedWithoutBuyingPauseUntilTheNextDay() {
        let rating = prompt()
        regularUser(rating)
        #expect(asks(rating))
        rating.pauseForToday()
        #expect(!asks(rating))
        #expect(!asks(rating, purchased: .distantPast))
        // Another unlock or a relaunch on the same day changes nothing.
        rating.vaultOpened(isMain: true, created: nil)
        #expect(!asks(rating))
        let relaunched = prompt()
        relaunched.vaultOpened(isMain: true, created: nil)
        #expect(!asks(relaunched))
        clock.advance(days: 1)
        relaunched.vaultOpened(isMain: true, created: nil)
        #expect(asks(relaunched))
    }

    // MARK: Card for Enclave Link

    private func card(
        _ rating: RatingPrompt, isMain: Bool = true, items: Int = 1, known: Bool = true, hasLink: Bool = false,
        isOn: Bool = false, other: Bool = false
    ) -> Bool {
        rating.showsLinkCard(
            .init(
                isMainVault: isMain, items: items, isPurchaseKnown: known, hasLink: hasLink, isLinkOn: isOn,
                hasOtherNotice: other))
    }

    @Test func linkCardComesOnTheSecondDayWithEverythingElseFulfilled() {
        let rating = prompt()
        rating.vaultCreated()
        for _ in 0..<3 { rating.vaultOpened(isMain: true, created: nil) }
        #expect(!card(rating))
        clock.advance(days: 1)
        rating.vaultOpened(isMain: true, created: nil)
        #expect(card(rating))
        #expect(!card(rating, isMain: false))
        #expect(!card(rating, items: 0))
        #expect(!card(rating, known: false))
        #expect(!card(rating, hasLink: true))
        #expect(!card(rating, isOn: true))
        #expect(!card(rating, other: true))
    }

    @Test func closedLinkCardStaysClosed() {
        let rating = prompt()
        regularUser(rating)
        #expect(card(rating))
        rating.closeLinkCard()
        #expect(!card(rating))
        let relaunched = prompt(version: "2027.1.1")
        #expect(!card(relaunched))
        clock.advance(days: 30)
        relaunched.vaultOpened(isMain: true, created: nil)
        #expect(!card(relaunched))
        // Another vault starts over.
        relaunched.vaultCreated()
        regularUser(relaunched)
        #expect(card(relaunched))
    }

    @Test func linkCardHoldsTheRatingBackOnItsFirstDayOnly() {
        let rating = prompt()
        regularUser(rating)
        #expect(asks(rating))
        rating.linkCardShown()
        #expect(!asks(rating) && !asks(rating, purchased: .distantPast))
        #expect(!asks(prompt()))
        clock.advance(days: 1)
        rating.vaultOpened(isMain: true, created: nil)
        rating.linkCardShown()
        #expect(card(rating) && asks(rating))
    }

    @Test func innerEnclaveNeitherCountsNorShowsTheLinkCard() {
        let rating = prompt()
        for _ in 0..<5 {
            rating.vaultOpened(isMain: false, created: nil)
            clock.advance(days: 1)
        }
        #expect(!card(rating) && !card(rating, isMain: false))
        #expect(defaults.object(forKey: RatingPrompt.linkCardFirstDayKey) == nil)
    }

    /// Everything about the card is as after creating a vault, also if the old one had it closed.
    @Test(arguments: [true, false])
    func panicPasswordResetsTheLinkCard(closed: Bool) async {
        let rating = prompt()
        let root = FileManager.default.temporaryDirectory.appending(path: "ze-test-\(UUID().uuidString)/Vault")
        let service = VaultService(root: root, defaults: defaults, rating: rating, calibrate: { kdfDefault() })
        service.beginOnboarding()
        #expect(await service.createVault(password: Self.password) == nil)
        service.acknowledgeRecoveryKey()
        service.finishOnboarding()
        #expect(await service.setDuress(masterPassword: Self.password, duress: "synthetic duress passphrase") == nil)
        service.lock()
        clock.advance(days: 1)
        #expect(await service.unlock(password: Self.password) == .unlocked)
        #expect(card(rating))
        rating.linkCardShown()
        if closed { rating.closeLinkCard() }
        service.lock()
        #expect(await service.unlock(password: "synthetic duress passphrase") == .unlocked)
        #expect(!card(rating) && !rating.isLinkCardClosed)
        for key in [RatingPrompt.linkCardClosedKey, RatingPrompt.linkCardFirstDayKey] {
            #expect(defaults.object(forKey: key) == nil)
        }
        // From here on like any new vault.
        service.lock()
        clock.advance(days: 1)
        #expect(await service.unlock(password: "synthetic duress passphrase") == .unlocked)
        #expect(card(rating))
    }

    @Test func erasingTheVaultResetsTheLinkCard() {
        let rating = prompt()
        regularUser(rating)
        rating.closeLinkCard()
        // What erasing does to the app defaults; the next vault may come from a backup or from Link.
        for key in defaults.dictionaryRepresentation().keys { defaults.removeObject(forKey: key) }
        rating.vaultOpened(isMain: true, created: nil)
        #expect(!rating.isLinkCardClosed && !card(rating))
        clock.advance(days: 1)
        rating.vaultOpened(isMain: true, created: nil)
        #expect(card(rating))
    }
}
