import SwiftUI
import Testing
import UIKit

@testable import ZeroEnclave

/// The app draws the visible password itself. The real field must still get the touches, or the long
/// press for "Paste" does nothing: iOS passes none on to a nearly transparent view.
@MainActor
struct PassphraseFieldTouchTests {
    private struct Host: View {
        @State var text: String
        @State var isVisible: Bool
        @FocusState private var focused: Bool

        var body: some View {
            PassphraseField(
                text: $text, isVisible: $isVisible, contentType: .oneTimeCode, focus: $focused, onSubmit: {})
                .padding(24)
        }
    }

    private func all<V: UIView>(_ type: V.Type, in view: UIView) -> [V] {
        ((view as? V).map { [$0] } ?? []) + view.subviews.flatMap { all(type, in: $0) }
    }

    private func show(_ text: String, isVisible: Bool) async throws -> UIWindow {
        let scene = try #require(UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }.first)
        let window = UIWindow(windowScene: scene)
        window.rootViewController = UIHostingController(rootView: Host(text: text, isVisible: isVisible))
        window.isHidden = false
        for _ in 0..<100 where all(UITextField.self, in: window).isEmpty {
            try await Task.sleep(for: .milliseconds(50))
        }
        window.layoutIfNeeded()
        return window
    }

    @Test(arguments: [true, false])
    func fieldTakesTouchesAndHidesItsOwnText(isVisible: Bool) async throws {
        let window = try await show("abend garten wolke silber treppe", isVisible: isVisible)
        defer { window.isHidden = true }
        let field = try #require(all(UITextField.self, in: window).first)
        #expect(field.isSecureTextEntry)
        let frame = field.convert(field.bounds, to: window)
        let hit = window.hitTest(CGPoint(x: frame.midX, y: frame.midY), with: nil)
        #expect(hit === field || hit?.isDescendant(of: field) == true)
        #expect(field.textColor?.cgColor.alpha == (isVisible ? 0 : 1))
        if isVisible { #expect(frame.height >= 40) }
        // Only for an empty field.
        #expect(all(UIPasteControl.self, in: window).isEmpty)
    }

    @Test func emptyFieldOffersPasteWithoutAsking() async throws {
        let window = try await show("", isVisible: true)
        defer { window.isHidden = true }
        let paste = try #require(all(UIPasteControl.self, in: window).first)
        #expect(paste.bounds.width >= 44 && paste.bounds.height >= 44, "\(paste.bounds)")
    }

    /// What the copy button of the suggestion writes arrives unchanged in the next step.
    @Test func copiedSuggestionCanBePasted() async throws {
        let pasteboard = try #require(UIPasteboard(name: .init("ze-test-\(UUID().uuidString)"), create: true))
        defer { UIPasteboard.remove(withName: pasteboard.name) }
        let phrase = PassphraseGenerator.current.suggestion()
        RecoveryKeyView.copyToClipboard(phrase, pasteboard: pasteboard)
        // Long press and "Paste" read this.
        #expect(pasteboard.hasStrings && pasteboard.string == phrase)
        // The paste button is enabled and gets it.
        let receiver = PasteIconButton.Receiver()
        let providers = pasteboard.itemProviders
        try #require(receiver.canPaste(providers))
        let pasted = await withCheckedContinuation { done in
            receiver.onPaste = { done.resume(returning: $0) }
            receiver.paste(itemProviders: providers)
        }
        #expect(PassphraseField.pasted(pasted) == phrase)
        #expect(PasswordPolicy(relaxed: false).canContinue(password: phrase, confirmation: PassphraseField.pasted(pasted)))
    }

    @Test func pasteButtonHandsOverTheText() async {
        let receiver = PasteIconButton.Receiver()
        let text = await withCheckedContinuation { done in
            receiver.onPaste = { done.resume(returning: $0) }
            receiver.paste(itemProviders: [NSItemProvider(object: "abend garten\n" as NSString)])
        }
        #expect(PassphraseField.pasted(text) == "abend garten")
    }
}
