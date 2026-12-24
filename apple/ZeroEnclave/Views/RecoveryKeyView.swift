import SwiftUI
import UIKit
import UniformTypeIdentifiers

/// What the first run offers for the recovery key. Copying alone never counts as saved: the
/// clipboard is emptied after two minutes.
enum RecoveryKeyAction: Equatable {
    case save, copy, wroteDown, savedCopy, later

    /// Top to bottom; the prominent one is `main(copied:offersSaving:)`.
    static func offered(copied: Bool, offersSaving: Bool) -> [RecoveryKeyAction] {
        if copied { return [.copy, .savedCopy, .later] }
        return (offersSaving ? [.save] : []) + [.copy, .wroteDown, .later]
    }

    static func main(copied: Bool, offersSaving: Bool) -> RecoveryKeyAction {
        copied ? .savedCopy : offersSaving ? .save : .copy
    }

    /// Tapping it says that the key is kept somewhere.
    var confirms: Bool { self == .wroteDown || self == .savedCopy }
}

struct RecoveryKeyView: View {
    let recoveryKey: String
    /// After "Forgot password?": the key that was just used is void.
    var replacesOld = false
    /// Offers the password manager. Main vault only: a saved key of an Inner Enclave would
    /// replace the one of the main vault and show that there is another vault.
    var canSave = false
    /// Puts the key off. Nil where the key replaces an older one and has to be saved now.
    var onLater: (() -> Void)?
    let onConfirmed: () -> Void

    /// The copied key is removed from the clipboard after this time.
    static let clipboardLifetime: TimeInterval = 120

    @ScaledMetric(relativeTo: .largeTitle) private var iconSize: CGFloat = 40
    @Environment(\.dynamicTypeSize) private var typeSize
    @State private var saved = false
    @State private var copied = false
    @State private var isSaving = false
    @State private var saveFailed = false
    @Environment(\.isLowScreen) private var isLow
    /// Room for the page, end of the key on it and height of the buttons.
    @State private var pageHeight: CGFloat = 0
    @State private var keyEnd: CGFloat = 0
    @State private var actionsHeight: CGFloat = 0

    /// Only title, key and buttons first: a key that is cut off would look complete.
    private var isCompact: Bool { isLow || typeSize >= .xxLarge }

    static func keepsActionsBelow(page: CGFloat, keyEnd: CGFloat, actions: CGFloat) -> Bool {
        page == 0 || keyEnd + actions <= page
    }

    /// Nothing may cover the key: without room for both, the buttons follow it on the page.
    private var pinsActions: Bool {
        Self.keepsActionsBelow(page: pageHeight, keyEnd: keyEnd, actions: actionsHeight)
    }

    private var groups: [String] {
        recoveryKey.split(separator: "-").map(String.init)
    }

    private var offersSaving: Bool { canSave && PasswordSaving.isAvailable && !saveFailed }

    private static var title: String { String(localized: "Recovery key") }

    /// Soft hyphens where the language allows a break; they show only at the end of a line.
    nonisolated static func hyphenated(_ text: String, language: String = Bundle.main.preferredLocalizations.first ?? "en")
        -> String
    {
        let locale = Locale(identifier: language) as CFLocale
        guard CFStringIsHyphenationAvailableForLocale(locale) else { return text }
        let result = NSMutableString(string: text)
        let whole = CFRange(location: 0, length: (text as NSString).length)
        var index = whole.length
        while index > 0 {
            index = CFStringGetHyphenationLocationBeforeIndex(text as CFString, index, whole, 0, locale, nil)
            if index == kCFNotFound { break }
            result.insert("\u{AD}", at: index)
        }
        return result as String
    }

    /// Local only (no Universal Clipboard) and with an expiry, so the key does not linger.
    static func copyToClipboard(_ key: String, pasteboard: UIPasteboard = .general) {
        pasteboard.setItems(
            [[UTType.plainText.identifier: key]],
            options: [.localOnly: true, .expirationDate: Date().addingTimeInterval(clipboardLifetime)])
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: isCompact ? 16 : 20) {
                VStack(alignment: .leading, spacing: isCompact ? 16 : 20) {
                    VStack(alignment: .leading, spacing: 8) {
                        if !isCompact {
                            Image(systemName: FirstRunSymbol.recoveryKey)
                                .font(.system(size: iconSize))
                                .foregroundStyle(Theme.mint)
                                .padding(.bottom, 4)
                                .accessibilityHidden(true)
                        }
                        // One line: long words like „Wiederherstellungsschlüssel“ shrink instead of breaking.
                        // In the accessibility sizes they would get cut off: two lines, with hyphenation.
                        Text(verbatim: typeSize.isAccessibilitySize ? Self.hyphenated(Self.title) : Self.title)
                            .font(.title.weight(.bold))
                            .lineLimit(typeSize.isAccessibilitySize ? 2 : 1)
                            .minimumScaleFactor(0.6)
                            .accessibilityLabel(Text(verbatim: Self.title))
                            .accessibilityAddTraits(.isHeader)
                        if !isCompact { explanation }
                    }
                    keyCard
                }
                .onGeometryChange(for: CGFloat.self) { $0.size.height } action: { keyEnd = $0 + 2 * pagePadding }
                if isCompact { explanation }

                if saveFailed {
                    Text("The key could not be saved.")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }
                if copied {
                    Text("The clipboard is cleared after 2 minutes.")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }
                if !pinsActions { actions }
            }
            .padding(.horizontal, 24)
            .padding(.vertical, pagePadding)
        }
        .scrollBounceBehavior(.basedOnSize)
        .safeAreaInset(edge: .bottom, spacing: 0) {
            if pinsActions { actions.padding(.horizontal, 24).background(Theme.canvas) }
        }
        .background {
            Color.clear.onGeometryChange(for: CGFloat.self) { $0.size.height } action: { pageHeight = $0 }
        }
        .animation(.snappy, value: copied)
    }

    private var pagePadding: CGFloat { isCompact ? 8 : 24 }

    @ViewBuilder private var explanation: some View {
        Group {
            if replacesOld {
                Text("The old key no longer works.")
            } else if onLater != nil {
                Text("It resets the master password. Without the password and the key, the data cannot be recovered.")
            } else if canSave {
                Text("It resets the master password. The key is shown only once.")
            } else {
                // Inner Enclave: it has a password of its own.
                Text("Used to reset the password. The key is shown only once.")
            }
        }
        .foregroundStyle(.secondary)
    }

    private var keyCard: some View {
        LazyVGrid(
            columns: Array(repeating: GridItem(.flexible()), count: typeSize.isAccessibilitySize ? 2 : 4),
            spacing: isCompact ? 6 : 12
        ) {
            ForEach(Array(groups.enumerated()), id: \.offset) { _, group in
                Text(group)
                    .font(.system(.body, design: .monospaced).weight(.semibold))
                    .lineLimit(1)
                    .minimumScaleFactor(0.6)
                    .padding(.vertical, 4)
                    .frame(maxWidth: .infinity)
            }
        }
        .padding(16)
        .frame(maxWidth: .infinity)
        .background(Theme.mint.opacity(0.12), in: .rect(cornerRadius: 20))
        .textSelection(.disabled)
        .privacySensitive()
        .accessibilityElement(children: .combine)
    }

    private var actions: some View {
        VStack(spacing: isCompact ? 8 : 12) {
            if let onLater { firstRunActions(onLater) } else { confirmedActions }
        }
        .controlSize(.large)
        .padding(.vertical, isCompact ? 8 : 12)
        .onGeometryChange(for: CGFloat.self) { $0.size.height } action: { actionsHeight = $0 }
    }

    /// One prominent button at a time: save (or copy), and after copying, the confirmation.
    @ViewBuilder
    private func firstRunActions(_ onLater: @escaping () -> Void) -> some View {
        let offered = RecoveryKeyAction.offered(copied: copied, offersSaving: offersSaving)
        let main = RecoveryKeyAction.main(copied: copied, offersSaving: offersSaving)
        if offered.contains(.save) { saveButton.buttonStyle(.glassProminent).foregroundStyle(Theme.onAccent) }
        if main == .copy {
            copyButton.buttonStyle(.glassProminent).foregroundStyle(Theme.onAccent)
        } else {
            copyButton.buttonStyle(.glass)
        }
        if offered.contains(.savedCopy) { prominent("I have saved it", action: onConfirmed) }
        ViewThatFits(in: .horizontal) {
            HStack(spacing: 28) { quietActions(offered, onLater) }
            VStack(spacing: 16) { quietActions(offered, onLater) }
        }
        .font(.subheadline.weight(.semibold))
        .foregroundStyle(Theme.mint)
        .controlSize(.regular)
        .padding(.vertical, 6)
    }

    @ViewBuilder
    private func quietActions(_ offered: [RecoveryKeyAction], _ onLater: @escaping () -> Void) -> some View {
        if offered.contains(.wroteDown) {
            Button(action: onConfirmed) { Text("I wrote it down").contentShape(TapArea()) }
        }
        Button(action: onLater) { Text("Remind me later").contentShape(TapArea()) }
    }

    /// The key replaced an older one: going on takes an explicit confirmation.
    @ViewBuilder private var confirmedActions: some View {
        if offersSaving { saveButton.buttonStyle(.glass) }
        copyButton.buttonStyle(.glass)
        Toggle("I have saved my recovery key", isOn: $saved)
            .font(.headline)
            .tint(Theme.mint)
            .padding(.vertical, 4)
        prominent("Continue", action: onConfirmed).disabled(!saved)
    }

    private var saveButton: some View {
        Button(action: save) {
            Group {
                if isSaving { ProgressView() } else { Text("Save to password manager") }
            }
            .frame(maxWidth: .infinity)
        }
        // Only this button waits for iOS; the other ways on stay open.
        .disabled(isSaving)
    }

    private var copyButton: some View {
        Button {
            Self.copyToClipboard(recoveryKey)
            // Stays visible; tapping again copies again.
            copied = true
        } label: {
            Label(copied ? "Copied" : "Copy", systemImage: copied ? FirstRunSymbol.copied : FirstRunSymbol.copy)
                .frame(maxWidth: .infinity)
        }
        .accessibilityLabel(copied ? "Copied" : "Copy recovery key")
    }

    private func prominent(_ title: LocalizedStringKey, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Text(title).frame(maxWidth: .infinity)
        }
        .buttonStyle(.glassProminent)
        .foregroundStyle(Theme.onAccent)
    }

    private func save() {
        isSaving = true
        Task {
            let outcome = await PasswordSaving.save(recoveryKey: recoveryKey)
            isSaving = false
            switch outcome {
            case .saved:
                // The first run goes straight on; elsewhere the confirmation is ticked.
                if onLater != nil { onConfirmed() } else { saved = true }
            case .failed: saveFailed = true
            case .cancelled: break
            }
        }
    }
}
