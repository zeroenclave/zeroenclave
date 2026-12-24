import SwiftUI

/// Password entry in a rounded container with an optional show/hide button.
struct PasswordInput: View {
    let title: LocalizedStringKey
    @Binding var text: String
    var contentType: UITextContentType = .password
    /// Plain monospaced text field without the eye button, e.g. for recovery keys.
    var secure = true
    var onSubmit: (() -> Void)?
    var focus: FocusState<Bool>.Binding?

    @State private var isRevealed = false
    @FocusState private var ownFocus: Bool

    private var isFocused: FocusState<Bool>.Binding { focus ?? $ownFocus }

    var body: some View {
        HStack(spacing: 0) {
            // Mirrors the eye button so the centered text stays centered in the field.
            if secure { Color.clear.frame(width: 44, height: 44).accessibilityHidden(true) }
            field
                .focused(isFocused)
                .submitLabel(.go)
                .onSubmit { onSubmit?() }
            if secure {
                Button {
                    isRevealed.toggle()
                    isFocused.wrappedValue = true
                } label: {
                    Image(systemName: isRevealed ? "eye.slash" : "eye")
                        .foregroundStyle(.secondary)
                        .frame(width: 44, height: 44)
                        .contentShape(.rect)
                }
                .buttonStyle(.plain)
                .accessibilityLabel(isRevealed ? "Hide password" : "Show password")
            }
        }
        // The buttons bring their own room, so long placeholders fit between them.
        .padding(.horizontal, secure ? 8 : 16)
        .padding(.vertical, secure ? 0 : 12)
        .frame(minHeight: 52)
        .background(.fill.tertiary, in: .rect(cornerRadius: 16))
        .onDisappear { isRevealed = false }
    }

    @ViewBuilder
    private var field: some View {
        if !secure {
            // Wraps, so a long key can be checked as a whole.
            TextField(title, text: $text, axis: .vertical)
                .lineLimit(1...4)
                .onChange(of: text) { _, new in
                    // The return key of a wrapping field types a line break.
                    guard new.last?.isNewline == true else { return }
                    text = new.trimmingCharacters(in: .whitespacesAndNewlines)
                    onSubmit?()
                }
                // Lets a password manager fill in the key.
                .textContentType(contentType)
                .font(.system(.body, design: .monospaced))
                .textInputAutocapitalization(.characters)
                .multilineTextAlignment(.center)
                .autocorrectionDisabled()
                .privacySensitive()
        } else if isRevealed {
            TextField(title, text: $text)
                .masterPasswordStyle()
                .textContentType(contentType)
        } else {
            SecureField(title, text: $text)
                .masterPasswordStyle()
                .textContentType(contentType)
        }
    }
}
