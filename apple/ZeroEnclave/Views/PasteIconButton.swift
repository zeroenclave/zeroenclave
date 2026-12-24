import SwiftUI
import UIKit

/// The system's paste button, symbol only: iOS does not ask whether the app may read the clipboard.
/// SwiftUI's `PasteButton` is the same control but stays smaller than 44 points.
struct PasteIconButton: UIViewRepresentable {
    static let side: CGFloat = 44

    let onPaste: (String) -> Void

    func makeCoordinator() -> Receiver { Receiver() }

    func makeUIView(context: Context) -> UIPasteControl {
        let style = UIPasteControl.Configuration()
        style.displayMode = .iconOnly
        style.cornerStyle = .capsule
        style.baseBackgroundColor = UIColor(Theme.mint)
        style.baseForegroundColor = UIColor(Theme.onAccent)
        let control = UIPasteControl(configuration: style)
        control.target = context.coordinator
        return control
    }

    func updateUIView(_ control: UIPasteControl, context: Context) { context.coordinator.onPaste = onPaste }

    func sizeThatFits(_ proposal: ProposedViewSize, uiView: UIPasteControl, context: Context) -> CGSize? {
        CGSize(width: Self.side, height: Self.side)
    }

    /// Gets the text from the control. Never the first responder, so the keyboard stays.
    final class Receiver: UIResponder {
        var onPaste: (String) -> Void = { _ in }

        override init() {
            super.init()
            pasteConfiguration = UIPasteConfiguration(forAccepting: NSString.self)
        }

        override func paste(itemProviders: [NSItemProvider]) {
            guard let provider = itemProviders.first(where: { $0.canLoadObject(ofClass: NSString.self) }) else { return }
            _ = provider.loadObject(ofClass: NSString.self) { [weak self] object, _ in
                guard let text = object as? String else { return }
                Task { @MainActor in self?.onPaste(text) }
            }
        }
    }
}
