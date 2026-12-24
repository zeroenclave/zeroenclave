import SwiftUI

/// Symbols of the first run in one place, so they can be swapped together.
enum FirstRunSymbol {
    static let open = "lock.open.fill"
    static let locked = "lock.fill"
    static let recoveryKey = "key.2.on.ring.fill"
    static let reassurance = "checkmark.circle.fill"
    static let newSuggestion = "arrow.clockwise"
    static let typeOwn = "pencil"
    static let copy = "doc.on.doc"
    static let copied = "checkmark"
}

/// Movement of the first run: short, without bouncing. Screens that grow out of a button use the
/// system zoom, which follows Reduce Motion on its own.
enum FirstRunMotion {
    static let change = Animation.smooth(duration: 0.3)

    /// The next step comes a little from the right, the previous one goes to the left.
    static func step(_ edge: HorizontalEdge, reduceMotion: Bool) -> AnyTransition {
        reduceMotion ? .opacity : .offset(x: edge == .leading ? -60 : 60).combined(with: .opacity)
    }
}

/// Says plainly whether the vault is locked yet. Kept on screen while it changes, the padlock
/// closes and the color turns from open to safe.
struct VaultStatusPill: View {
    let isLocked: Bool
    /// Leads to the password step: a chevron says so.
    var isButton = false

    var body: some View {
        Label {
            HStack(spacing: 5) {
                if isLocked {
                    Text("Password protected")
                } else {
                    Text("No password yet")
                }
                if isButton {
                    Image(systemName: "chevron.right")
                        .font(.caption2.weight(.bold))
                        .foregroundStyle(.secondary)
                        .accessibilityHidden(true)
                }
            }
        } icon: {
            Image(systemName: isLocked ? FirstRunSymbol.locked : FirstRunSymbol.open)
                .foregroundStyle(isLocked ? Theme.mint : .orange)
                .contentTransition(.symbolEffect(.replace))
        }
        // Toolbars would show the icon alone.
        .labelStyle(.titleAndIcon)
        .font(.footnote.weight(.semibold))
        .foregroundStyle(.primary)
        .lineLimit(1)
        .minimumScaleFactor(0.7)
        // Sits in a bar next to buttons; grows no further than bar titles do.
        .dynamicTypeSize(...DynamicTypeSize.xLarge)
        .padding(.horizontal, 12)
        .padding(.vertical, 7)
        .background((isLocked ? Theme.mint : .orange).opacity(0.16), in: .capsule)
        .accessibilityElement(children: .combine)
    }
}

/// At least 44 points to tap for a button that is only text. Reaches beyond the text without
/// moving anything around it.
struct TapArea: Shape {
    static let minimum: CGFloat = 44

    nonisolated func path(in rect: CGRect) -> Path {
        Path(
            rect.insetBy(
                dx: min(0, (rect.width - Self.minimum) / 2), dy: min(0, (rect.height - Self.minimum) / 2)))
    }
}

/// Short reassurance with a check mark.
struct CheckRow: View {
    let text: LocalizedStringKey

    init(_ text: LocalizedStringKey) { self.text = text }

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 12) {
            Image(systemName: FirstRunSymbol.reassurance)
                .foregroundStyle(Theme.mint)
                .accessibilityHidden(true)
            Text(text).fixedSize(horizontal: false, vertical: true)
        }
    }
}

extension View {
    /// System photo picker before a vault exists. A selection goes to the lock step, which
    /// appears once the picker is fully dismissed; cancelling changes nothing.
    func firstPhotoPicker(isPresented: Binding<Bool>, vault: VaultService, firstRun: FirstRun) -> some View {
        modifier(FirstPhotoPicker(isPresented: isPresented, vault: vault, firstRun: firstRun))
    }
}

private struct FirstPhotoPicker: ViewModifier {
    @Binding var isPresented: Bool
    let vault: VaultService
    let firstRun: FirstRun

    @State private var picked: [PickerImportSource] = []

    func body(content: Content) -> some View {
        content.fullScreenCover(isPresented: $isPresented, onDismiss: proceed) {
            PhotoPicker { sources in
                picked = sources
                isPresented = false
            }
            .ignoresSafeArea()
            .privacyCover()
        }
    }

    private func proceed() {
        guard !picked.isEmpty else { return }
        firstRun.select(picked)
        picked = []
        vault.beginOnboarding()
    }
}
