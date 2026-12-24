import SwiftUI
import UIKit

extension View {
    /// On a scroll view with a password field and a bar at the bottom: with the keyboard up, the end
    /// of the content (field and the hints below it) moves above the bar instead of under it.
    /// `value` changes when the hints can grow. Needs `keyboardScrollEnd()` at the end.
    func endsAboveKeyboard<Value: Equatable>(_ value: Value) -> some View {
        modifier(EndsAboveKeyboard(value: value))
    }

    func keyboardScrollEnd() -> some View {
        VStack(spacing: 0) {
            self
            Color.clear.frame(height: 1).id(keyboardEndID).accessibilityHidden(true)
        }
    }
}

private let keyboardEndID = "keyboard-scroll-end"

private struct EndsAboveKeyboard<Value: Equatable>: ViewModifier {
    let value: Value
    @State private var isUp = false

    func body(content: Content) -> some View {
        ScrollViewReader { proxy in
            content
                .onReceive(NotificationCenter.default.publisher(for: UIResponder.keyboardDidShowNotification)) { _ in
                    isUp = true
                    toEnd(proxy)
                }
                .onReceive(NotificationCenter.default.publisher(for: UIResponder.keyboardWillHideNotification)) { _ in
                    isUp = false
                }
                .onChange(of: value) { if isUp { toEnd(proxy) } }
        }
    }

    private func toEnd(_ proxy: ScrollViewProxy) {
        withAnimation(.smooth(duration: 0.25)) { proxy.scrollTo(keyboardEndID, anchor: .bottom) }
    }
}
