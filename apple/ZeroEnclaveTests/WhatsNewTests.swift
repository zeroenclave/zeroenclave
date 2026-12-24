import SwiftUI
import Testing

@testable import ZeroEnclave

@MainActor
struct WhatsNewTests {
    /// The sheet belongs to this release: forgetting it would leave updaters without news.
    @Test func newsAreOfThisRelease() {
        #expect(Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String == WhatsNew.version)
    }

    @Test func shownOnceAndAgainForANewRelease() throws {
        let name = "whats-new-\(UUID().uuidString)"
        let defaults = try #require(UserDefaults(suiteName: name))
        defer { defaults.removePersistentDomain(forName: name) }
        defaults.set("2026.12.3", forKey: WhatsNew.key)
        #expect(WhatsNew.shouldShow(defaults))
        WhatsNew.markSeen(defaults)
        #expect(!WhatsNew.shouldShow(defaults))
    }

    @Test func earlyBirdOnlyWhileItCanBeActivated() {
        #expect(WhatsNewSheet.pages(canActivatePreRelease: false) == [.server, .documents, .encryption])
        #expect(WhatsNewSheet.pages(canActivatePreRelease: true).last == .earlyBird)
    }
}
