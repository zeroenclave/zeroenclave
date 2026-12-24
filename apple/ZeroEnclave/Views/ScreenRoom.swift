import SwiftUI
import UIKit

extension EnvironmentValues {
    /// A screen as low as that of the iPhone SE: pages leave out symbols and use smaller keys.
    @Entry var isLowScreen = false
    /// Keyboard up on a small iPhone (SE, 13 mini): only title, field and button have room.
    @Entry var isTight = false
    /// Keyboard up on any iPhone: the lock screen can carry an error, Face ID and the PIN at once,
    /// and "Forgot password?" must not end up under the keyboard.
    @Entry var isLockTight = false
}

/// Measures the whole window, bars and keyboard included, for the values above;
/// once at the root, sheets inherit them.
struct ScreenRoom: ViewModifier {
    @State private var height: CGFloat = 1000
    @State private var keyboardIsUp = false

    static func isLow(_ height: CGFloat) -> Bool { height > 0 && height < 700 }

    /// Between the iPhone 13 mini (812) and the next larger iPhones (844). Goes by the window, not
    /// by the room left: the keyboard's suggestion bar comes and goes and would switch the layout.
    static func isTight(_ height: CGFloat, keyboardIsUp: Bool) -> Bool { keyboardIsUp && height > 0 && height < 830 }

    /// Above the iPhone 17 Pro Max (956), which needs the room as well.
    static func isLockTight(_ height: CGFloat, keyboardIsUp: Bool) -> Bool {
        keyboardIsUp && height > 0 && height < 1000
    }

    func body(content: Content) -> some View {
        content
            .environment(\.isLowScreen, Self.isLow(height))
            .environment(\.isTight, Self.isTight(height, keyboardIsUp: keyboardIsUp))
            .environment(\.isLockTight, Self.isLockTight(height, keyboardIsUp: keyboardIsUp))
            .background {
                // Measured inside `ignoresSafeArea`; outside it, bars and keyboard are taken off.
                Color.clear
                    .onGeometryChange(for: CGFloat.self) { $0.size.height } action: { height = $0 }
                    .ignoresSafeArea()
                    .accessibilityHidden(true)
            }
            .onReceive(NotificationCenter.default.publisher(for: UIResponder.keyboardWillShowNotification)) { _ in
                withAnimation(.smooth(duration: 0.25)) { keyboardIsUp = true }
            }
            .onReceive(NotificationCenter.default.publisher(for: UIResponder.keyboardWillHideNotification)) { _ in
                withAnimation(.smooth(duration: 0.25)) { keyboardIsUp = false }
            }
    }
}

/// Fills the screen, so spacers work, and scrolls only when the content does not fit.
struct FittingScroll<Content: View>: View {
    @ViewBuilder let content: Content

    var body: some View {
        GeometryReader { proxy in
            ScrollView {
                content.frame(maxWidth: .infinity, minHeight: proxy.size.height)
            }
            .scrollBounceBehavior(.basedOnSize)
        }
    }
}

/// Symbol and title at the top of a sheet whose bar has room for the buttons only.
struct SheetTitle: View {
    let icon: String
    let title: LocalizedStringKey

    @ScaledMetric(relativeTo: .largeTitle) private var iconSize: CGFloat = 52
    @Environment(\.isTight) private var isTight

    var body: some View {
        VStack(spacing: 12) {
            if !isTight {
                Image(systemName: icon)
                    .font(.system(size: iconSize))
                    .foregroundStyle(Theme.mint)
                    .accessibilityHidden(true)
            }
            Text(title)
                .font(.title2.bold())
                // Not `.primary`, which list headers turn gray.
                .foregroundStyle(Theme.ink)
                .multilineTextAlignment(.center)
                .fixedSize(horizontal: false, vertical: true)
                .accessibilityAddTraits(.isHeader)
        }
        .frame(maxWidth: .infinity)
    }
}
