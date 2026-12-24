import SwiftUI

/// New recovery key in steps, like the PIN setup: confirm with the master password, then
/// show the key and have it confirmed as saved.
struct RotateRecoveryFlow: View {
    let vault: VaultService
    /// After "Remind me later": nobody holds the old key, so there is nothing to warn about.
    var isFirstKey = false
    /// Came by itself after an import: says first what it is about, and every way out but the key
    /// itself is "later".
    var asksFirst = false
    /// "Don't ask again", in the first step of `asksFirst`.
    var onDecline: (() -> Void)?
    let onDone: () -> Void

    @State private var isAsking: Bool
    @State private var newKey: String?
    @State private var password = ""
    @State private var confirmRotate = false
    @State private var message: String?
    @FocusState private var focused: Bool
    @Environment(\.isTight) private var isTight

    init(
        vault: VaultService, isFirstKey: Bool = false, asksFirst: Bool = false, onDecline: (() -> Void)? = nil,
        onDone: @escaping () -> Void
    ) {
        self.vault = vault
        self.isFirstKey = isFirstKey
        self.asksFirst = asksFirst
        self.onDecline = onDecline
        self.onDone = onDone
        _isAsking = State(initialValue: asksFirst)
    }

    var body: some View {
        NavigationStack {
            Group {
                if let newKey {
                    RecoveryKeyView(recoveryKey: newKey, canSave: vault.isMainVault, onLater: asksFirst ? onDone : nil) {
                        vault.recoveryKeySaved()
                        onDone()
                    }
                        .transition(.move(edge: .trailing).combined(with: .opacity))
                } else if isAsking {
                    askStep
                        .transition(.move(edge: .leading).combined(with: .opacity))
                } else {
                    passwordStep
                        .transition(.move(edge: .leading).combined(with: .opacity))
                }
            }
            .animation(.snappy, value: newKey != nil)
            .animation(.snappy, value: isAsking)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    if newKey == nil, asksFirst, !isAsking {
                        // Back to the three ways, "Remind me later" among them.
                        Button("Back", systemImage: "chevron.backward") {
                            password = ""
                            message = nil
                            focused = false
                            isAsking = true
                        }
                        .disabled(vault.isWorking)
                    } else if newKey == nil {
                        Button("Cancel", systemImage: "xmark", action: onDone)
                            .disabled(vault.isWorking)
                    }
                }
            }
        }
        // The new key must be confirmed as saved; the old one no longer works. Without an old one,
        // as after an import, closing it means later.
        .interactiveDismissDisabled(vault.isWorking || (newKey != nil && !asksFirst))
    }

    private var askStep: some View {
        ScrollView {
            VStack(spacing: 0) {
                FlowHeader(
                    icon: FirstRunSymbol.recoveryKey, title: Text("Recovery key"),
                    subtitle: String(localized: "No recovery key has been saved yet.") + "\n\n"
                        + String(
                            localized:
                                "The recovery key lets you set a new master password if you forget the current one. Without the password and the key, the data cannot be recovered."
                        ))
                VStack(spacing: 16) {
                    Button { isAsking = false } label: {
                        Text("Show recovery key").frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.glassProminent)
                    .foregroundStyle(Theme.onAccent)
                    .controlSize(.large)
                    Button(action: onDone) { Text("Remind me later").frame(maxWidth: .infinity) }
                        .buttonStyle(.glass)
                        .controlSize(.large)
                    Button {
                        onDecline?()
                        onDone()
                    } label: {
                        Text("Don’t ask again").contentShape(TapArea())
                    }
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(Theme.mint)
                }
                .padding(.horizontal, 24)
                .padding(.top, 32)
            }
            .padding(.vertical, 24)
            .frame(maxWidth: .infinity)
        }
        .scrollBounceBehavior(.basedOnSize)
    }

    private var passwordStep: some View {
        ScrollView {
            VStack(spacing: 0) {
                FlowHeader(
                    icon: FirstRunSymbol.recoveryKey, step: Text("Step 1 of 2"),
                    title: Text("Confirm with master password"),
                    subtitle: message
                        ?? (isFirstKey
                            ? String(localized: "The recovery key is shown next.")
                            : String(localized: "The current recovery key stops working immediately.")),
                    isError: message != nil)
                VStack(spacing: 16) {
                    PasswordInput(
                        title: "Master password", text: $password, onSubmit: proceed,
                        focus: $focused)
                    Button(action: proceed) {
                        Group {
                            if vault.isWorking {
                                ProgressView()
                            } else {
                                Text(isFirstKey ? "Show recovery key" : "Create new key")
                            }
                        }
                        .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.glassProminent)
                    .foregroundStyle(Theme.onAccent)
                    .controlSize(.large)
                    .disabled(password.isEmpty || vault.isWorking)
                }
                .padding(.horizontal, 24)
                .padding(.top, isTight ? 16 : 32)
            }
            .padding(.vertical, isTight ? 8 : 24)
            .frame(maxWidth: .infinity)
            .keyboardScrollEnd()
        }
        .endsAboveKeyboard([password, message ?? ""])
        .scrollBounceBehavior(.basedOnSize)
        .scrollDismissesKeyboard(.interactively)
        .autoFocus($focused)
        .confirmSheet(
            isPresented: $confirmRotate, systemImage: "exclamationmark.triangle.fill",
            title: "Replace the recovery key?",
            message: "The old key no longer works.",
            actions: [ConfirmAction(title: "Replace", role: .destructive, action: rotate)])
    }

    private func proceed() {
        if isFirstKey { rotate() } else { confirmRotate = true }
    }

    private func rotate() {
        guard !password.isEmpty, !vault.isWorking else { return }
        let value = password
        password = ""
        message = nil
        Task {
            switch await vault.rotateRecoveryKey(password: value) {
            case .success(let key):
                focused = false
                newKey = key
            case .failure(let failure):
                message = failure.message
                focused = true
            }
        }
    }
}
