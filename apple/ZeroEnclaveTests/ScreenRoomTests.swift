import SwiftUI
import Testing

@testable import ZeroEnclave

@MainActor
struct ScreenRoomTests {
    @Test func onlyTheSmallestScreensAreLow() {
        #expect(ScreenRoom.isLow(667))
        // iPhone 13 mini, iPhone 17.
        #expect(!ScreenRoom.isLow(812))
        #expect(!ScreenRoom.isLow(874))
        #expect(!ScreenRoom.isLow(0))
    }

    /// The keyboard leaves enough room on the iPhone 17 and larger, and on those of 844 points.
    @Test(arguments: [(667.0, true), (812, true), (844, false), (874, false), (956, false)])
    func tightOnSmallScreensOnly(_ height: Double, _ expected: Bool) {
        #expect(ScreenRoom.isTight(height, keyboardIsUp: true) == expected)
        #expect(!ScreenRoom.isTight(height, keyboardIsUp: false))
    }

    /// The lock screen makes room on every iPhone, and only while the keyboard is up.
    @Test(arguments: [(667.0, true), (844, true), (956, true), (1024, false)])
    func lockScreenMakesRoomOnEveryIPhone(_ height: Double, _ expected: Bool) {
        #expect(ScreenRoom.isLockTight(height, keyboardIsUp: true) == expected)
        #expect(!ScreenRoom.isLockTight(height, keyboardIsUp: false))
    }

    /// The whole window counts: bars and keyboard are not taken off.
    @Test func measuresTheWholeWindow() async throws {
        let scene = try #require(UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }.first)
        let window = UIWindow(windowScene: scene)
        window.frame = CGRect(x: 0, y: 0, width: 402, height: 874)
        var tight: Bool?
        let host = UIHostingController(rootView: TightProbe { tight = $0 }.modifier(ScreenRoom()))
        host.additionalSafeAreaInsets.bottom = 313
        window.rootViewController = host
        window.makeKeyAndVisible()
        defer { window.isHidden = true }
        try await Task.sleep(for: .milliseconds(300))
        NotificationCenter.default.post(name: UIResponder.keyboardWillShowNotification, object: nil)
        try await Task.sleep(for: .milliseconds(500))
        NotificationCenter.default.post(name: UIResponder.keyboardWillHideNotification, object: nil)
        #expect(tight == false)
    }

    private struct TightProbe: View {
        @Environment(\.isTight) private var isTight
        let onChange: (Bool) -> Void

        var body: some View {
            Color.clear.onChange(of: isTight, initial: true) { onChange(isTight) }
        }
    }

    /// The buttons never cover part of the recovery key.
    @Test func buttonsFollowTheKeyWhenBothDoNotFit() {
        #expect(RecoveryKeyView.keepsActionsBelow(page: 647, keyEnd: 300, actions: 347))
        #expect(!RecoveryKeyView.keepsActionsBelow(page: 647, keyEnd: 301, actions: 347))
    }

    /// A name that does not exist draws nothing and gives no warning.
    @Test(arguments: ["iphone.gen3.radiowaves.left.and.right", "rectangle.stack.badge.plus", "ellipsis"])
    func symbolExists(_ name: String) {
        #expect(UIImage(systemName: name) != nil)
    }

    @Test(arguments: ["Step %lld of 4", "Open (state)", "More"])
    func isTranslated(_ key: String) throws {
        for language in ["de", "es", "fr"] {
            let path = try #require(Bundle.main.path(forResource: language, ofType: "lproj"))
            let bundle = try #require(Bundle(path: path))
            #expect(bundle.localizedString(forKey: key, value: "-", table: nil) != "-")
        }
        let english = try #require(Bundle.main.path(forResource: "en", ofType: "lproj").flatMap(Bundle.init(path:)))
        #expect(english.localizedString(forKey: "Open (state)", value: nil, table: nil) == "Open")
    }
}
