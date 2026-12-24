import SwiftUI

/// Choosing a master password: starts with a suggested passphrase, shown in full. Used for the
/// first lock and after "Forgot password?". `RepeatPasswordEntry` follows as the next step.
struct NewPasswordEntry: View {
    @Binding var password: String
    /// Typing an own password instead of taking the suggestion. Kept by the parent, so coming
    /// back from the next step shows the same.
    @Binding var typesOwn: Bool
    let isBusy: Bool
    let focus: FocusState<Bool>.Binding
    var placeholder: LocalizedStringKey = "Master password"
    var contentType: UITextContentType = .newPassword
    /// A suggestion or an own password was started; messages about the last try are outdated.
    var onChange: () -> Void = {}
    let onSubmit: () -> Void

    @State private var isVisible = true
    @State private var isCopied = false

    var body: some View {
        VStack(spacing: 12) {
            if !typesOwn {
                VStack(alignment: .leading, spacing: 8) {
                    Text("Suggestion")
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(.secondary)
                        .padding(.horizontal, 16)
                    SuggestionBox(phrase: password, isCopied: $isCopied, onNew: suggest)
                }
                if isCopied {
                    Text("The clipboard is cleared after 2 minutes.")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.center)
                }
            } else {
                #if ZE_DEV
                    DevPasswordBanner()
                #endif
                PassphraseField(
                    placeholder: placeholder, text: $password, isVisible: $isVisible, contentType: contentType,
                    focus: focus, onSubmit: onSubmit)
                    .task { await takeKeyboard() }
            }
            Text("The password is asked for in the next step.")
                .font(.footnote)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
            switchButton
        }
        .disabled(isBusy)
        .animation(FirstRunMotion.change, value: typesOwn)
        .animation(FirstRunMotion.change, value: isCopied)
        .onAppear { if password.isEmpty, !typesOwn { suggest() } }
    }

    /// From the suggestion to an own password and back; a second button below the field.
    private var switchButton: some View {
        Button {
            if typesOwn {
                suggest()
            } else {
                typesOwn = true
                password = ""
                isCopied = false
                onChange()
            }
        } label: {
            Group {
                if typesOwn {
                    Label("New suggestion", systemImage: FirstRunSymbol.newSuggestion)
                } else {
                    Label("Own password", systemImage: FirstRunSymbol.typeOwn)
                }
            }
            .frame(maxWidth: .infinity)
        }
        .buttonStyle(.glass)
        .controlSize(.large)
    }

    /// Tries again: right after a sheet has closed, iOS can drop the first request.
    private func takeKeyboard() async {
        for delay in [450, 300, 600] {
            do { try await Task.sleep(for: .milliseconds(delay)) } catch { return }
            if focus.wrappedValue { return }
            focus.wrappedValue = true
        }
    }

    private func suggest() {
        focus.wrappedValue = false
        isVisible = true
        typesOwn = false
        password = PassphraseGenerator.current.suggestion()
        onChange()
    }
}

/// A suggested passphrase, always readable: on one line, a little smaller if needed, and otherwise
/// wrapped between the words. Copied only with the button: a copy by hand would not expire and would
/// reach other devices through the shared clipboard.
private struct SuggestionBox: View {
    let phrase: String
    /// Copied since this phrase appeared; the caller says below when the clipboard is cleared.
    @Binding var isCopied: Bool
    let onNew: () -> Void

    @Environment(\.dynamicTypeSize) private var typeSize
    @State private var copies = 0
    @State private var showsCheck = false

    var body: some View {
        Group {
            if typeSize.isAccessibilitySize {
                // Large words need the whole width.
                VStack(spacing: 4) {
                    text.padding(.horizontal, 8).frame(maxWidth: .infinity)
                    HStack {
                        newButton
                        Spacer()
                        copyButton
                    }
                }
            } else {
                // One button on each side, so the text stays centered.
                HStack(spacing: 4) {
                    newButton
                    text.frame(maxWidth: .infinity)
                    copyButton
                }
            }
        }
        .padding(.horizontal, 8)
        .padding(.vertical, 12)
        .frame(maxWidth: .infinity, minHeight: 76)
        .background(.fill.tertiary, in: .rect(cornerRadius: 16))
        .animation(FirstRunMotion.change, value: phrase)
        .onChange(of: phrase) {
            showsCheck = false
            isCopied = false
        }
        // Starts over with every copy.
        .task(id: copies) {
            guard copies > 0 else { return }
            do { try await Task.sleep(for: .seconds(2)) } catch { return }
            showsCheck = false
        }
    }

    private var text: some View {
        ViewThatFits(in: .horizontal) {
            Text(verbatim: phrase).font(.title3.weight(.semibold)).lineLimit(1)
            Text(verbatim: phrase).font(.callout.weight(.semibold)).lineLimit(1)
            Text(verbatim: phrase).font(.title3.weight(.semibold)).multilineTextAlignment(.center)
        }
        // A new suggestion fades in over the old one.
        .id(phrase)
        .transition(.opacity)
        .privacySensitive()
    }

    private var newButton: some View {
        Button(action: onNew) {
            Image(systemName: FirstRunSymbol.newSuggestion)
                .font(.body)
                .foregroundStyle(.secondary)
                .frame(width: 44, height: 44)
                .contentShape(.rect)
        }
        .buttonStyle(.plain)
        .accessibilityLabel("New suggestion")
    }

    /// In the place of the eye in the field.
    private var copyButton: some View {
        Button {
            RecoveryKeyView.copyToClipboard(phrase)
            showsCheck = true
            isCopied = true
            copies += 1
        } label: {
            Image(systemName: showsCheck ? FirstRunSymbol.copied : FirstRunSymbol.copy)
                .contentTransition(.symbolEffect(.replace))
                .font(.body)
                .foregroundStyle(showsCheck ? Theme.mint : .secondary)
                .frame(width: 44, height: 44)
                .contentShape(.rect)
        }
        .buttonStyle(.plain)
        .accessibilityLabel(showsCheck ? "Copied" : "Copy password")
    }
}

/// Second step: the password once more, with the first one out of sight. Nobody gets past it with a
/// suggestion that was never noted or with a typing mistake.
struct RepeatPasswordEntry: View {
    @Binding var repeated: String
    let isBusy: Bool
    let focus: FocusState<Bool>.Binding
    var placeholder: LocalizedStringKey = "Master password"
    /// Back to the step that shows the password.
    let onShowPassword: () -> Void
    let onSubmit: () -> Void

    @State private var isVisible = true

    var body: some View {
        VStack(spacing: 16) {
            // Nothing saved fits here: iOS would offer the password or the key of an older vault.
            PassphraseField(
                placeholder: placeholder, text: $repeated, isVisible: $isVisible, contentType: .oneTimeCode, focus: focus,
                onSubmit: onSubmit)
                .autoFocus(focus)
            Button(action: onShowPassword) { Text("Back to the password").contentShape(TapArea()) }
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(Theme.mint)
        }
        .disabled(isBusy)
    }
}

/// What a typed password still needs, as progress; nothing once it is good enough.
struct PasswordHintText: View {
    let evaluation: PasswordPolicy.Evaluation

    var body: some View {
        Group {
            if evaluation.length == 0 {
                Text("At least \(PasswordPolicy.minLength) characters")
            } else if let hint = PasswordHint(evaluation) {
                switch hint {
                case .moreCharacters(let count): Text("\(count) more characters")
                case .anotherWord: Text("Easy to guess. Add another word.")
                }
            }
        }
        .font(.footnote.weight(.semibold))
        .foregroundStyle(.secondary)
    }
}

/// Typing a password. Always a secure field, so the keyboard neither suggests nor learns words and
/// other keyboards stay out. While visible, the app draws the text itself above it, wrapped between
/// the words, with the cursor at the end.
struct PassphraseField: View {
    var placeholder: LocalizedStringKey = "Master password"
    @Binding var text: String
    @Binding var isVisible: Bool
    var contentType: UITextContentType = .newPassword
    let focus: FocusState<Bool>.Binding
    let onSubmit: () -> Void

    private var showsText: Bool { isVisible && (focus.wrappedValue || !text.isEmpty) }

    var body: some View {
        HStack(spacing: 4) {
            // As wide as the eye button, so the text stays centered.
            Group {
                if text.isEmpty { pasteButton } else { Color.clear.accessibilityHidden(true) }
            }
            .frame(width: 44, height: 44)
            ZStack {
                if showsText {
                    visibleText
                        .multilineTextAlignment(.center)
                        .fixedSize(horizontal: false, vertical: true)
                        .allowsHitTesting(false)
                        .accessibilityHidden(text.isEmpty)
                        .privacySensitive()
                }
                // Clear colors instead of opacity: iOS passes no touches on to a nearly transparent
                // field, and the long press that brings up "Paste" would never reach it.
                SecureField(text: $text, prompt: Text(placeholder).foregroundStyle(showsText ? .clear : .secondary)) {
                    Text(placeholder)
                }
                    .onSubmit(onSubmit)
                    .masterPasswordStyle()
                    .textContentType(contentType)
                    .submitLabel(.go)
                    .focused(focus)
                    .onChange(of: text) { old, new in
                        if let typed = Self.undoingPeriodShortcut(from: old, to: new) { text = typed }
                    }
                    .frame(maxWidth: .infinity, minHeight: 44)
                    // The field is only as high as its line; larger while it is clear, so that a
                    // long press anywhere near the text reaches it.
                    .font(showsText ? .system(size: 36) : .title3.weight(.semibold))
                    .foregroundStyle(showsText ? .clear : .primary)
                    .tint(showsText ? .clear : Theme.mint)
            }
            .font(.title3.weight(.semibold))
            Button { isVisible.toggle() } label: {
                Image(systemName: isVisible ? "eye.slash" : "eye")
                    .foregroundStyle(.secondary)
                    .frame(width: 44, height: 44)
                    .contentShape(.rect)
            }
            .buttonStyle(.plain)
            .accessibilityLabel(isVisible ? "Hide password" : "Show password")
        }
        .padding(.horizontal, 8)
        .padding(.vertical, 12)
        .frame(minHeight: 76)
        .background(.fill.tertiary, in: .rect(cornerRadius: 16))
    }

    /// iOS can turn two spaces into a period and a space. In a password the spaces stay as typed;
    /// nil if that did not happen. No other single edit makes this change.
    static func undoingPeriodShortcut(from old: String, to new: String) -> String? {
        guard old.hasSuffix(" "), new == old.dropLast() + ". " else { return nil }
        return old + " "
    }

    private var pasteButton: some View {
        PasteIconButton { copied in
            let pasted = Self.pasted(copied)
            guard !pasted.isEmpty else { return }
            let wasTyping = focus.wrappedValue
            text = pasted
            if wasTyping { focus.wrappedValue = true }
        }
    }

    /// Copied text often ends with a line break, which no password has. Nothing else is changed.
    nonisolated static func pasted(_ text: String) -> String { text.trimmingCharacters(in: .newlines) }

    @ViewBuilder private var visibleText: some View {
        if focus.wrappedValue {
            TimelineView(.periodic(from: .now, by: 0.55)) { context in
                let on = Int(context.date.timeIntervalSinceReferenceDate / 0.55).isMultiple(of: 2)
                let cursor = Text(verbatim: "|").fontWeight(.light).foregroundStyle(on ? Theme.mint : .clear)
                Text("\(Text(verbatim: text))\(cursor)" as LocalizedStringKey)
                    .accessibilityLabel(Text(verbatim: text))
            }
        } else {
            Text(verbatim: text)
        }
    }
}

#if ZE_DEV
    /// Dev app only: reminds that any password works here. Not localized, never in store builds.
    private struct DevPasswordBanner: View {
        var body: some View {
            Text(verbatim: "DEV APP · min. 1 character")
                .font(.footnote.weight(.semibold))
                .foregroundStyle(.white)
                .frame(maxWidth: .infinity)
                .padding(.vertical, 8)
                .background(.red, in: .rect(cornerRadius: 10))
        }
    }
#endif
