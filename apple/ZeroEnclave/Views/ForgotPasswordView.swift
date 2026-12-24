import SwiftUI

/// "Forgot password?" on the lock screen: enter the recovery key, then set a new password. The
/// key opens nothing by itself. Until the new password is set nothing has changed and the key
/// still works; afterwards the root view shows the new key and opens the vault.
struct ForgotPasswordView: View {
    let vault: VaultService
    let onCancel: () -> Void

    private enum Step: Equatable {
        case key
        /// The checked key belongs to the main vault or to an Inner Enclave.
        case password(isMain: Bool)
        case repeated(isMain: Bool)
    }

    @Environment(\.scenePhase) private var scenePhase
    @State private var step = Step.key
    @State private var recoveryKey = ""
    @State private var password = ""
    @State private var typesOwn = false
    @State private var repeated = ""
    @State private var message: String?
    @FocusState private var focused: Bool

    private let policy = PasswordPolicy()

    var body: some View {
        ScrollView {
            VStack(spacing: 24) {
                header
                switch step {
                case .key:
                    PasswordInput(
                        title: "Recovery key", text: $recoveryKey, secure: false, onSubmit: checkKey,
                        focus: $focused)
                case .password:
                    NewPasswordEntry(
                        password: $password, typesOwn: $typesOwn, isBusy: vault.isWorking, focus: $focused,
                        onChange: { message = nil }, onSubmit: toRepeat)
                case .repeated:
                    RepeatPasswordEntry(
                        repeated: $repeated, isBusy: vault.isWorking, focus: $focused, onShowPassword: back,
                        onSubmit: setPassword)
                }
            }
            .padding(.horizontal, 24)
            .padding(.vertical, 16)
            .frame(maxWidth: .infinity)
            .keyboardScrollEnd()
        }
        .endsAboveKeyboard([recoveryKey, password, repeated, message ?? ""])
        .scrollBounceBehavior(.basedOnSize)
        .scrollDismissesKeyboard(.interactively)
        .safeAreaInset(edge: .bottom) { actions.background(Theme.canvas) }
        .safeAreaInset(edge: .top, spacing: 0) {
            HStack {
                Button("Back", systemImage: "chevron.backward", action: back)
                    .labelStyle(.iconOnly)
                    .font(.title3)
                    .frame(width: 44, height: 44)
                    .contentShape(.rect)
                    .disabled(vault.isWorking)
                Spacer()
            }
            .padding(.horizontal, 12)
            .background(Theme.canvas)
        }
        .animation(.snappy, value: step)
        .task(id: step) {
            guard step == .key else { return }
            try? await Task.sleep(for: .milliseconds(450))
            focused = true
        }
        .onChange(of: recoveryKey) { message = nil }
        .onChange(of: repeated) { message = nil }
        // Looking at the password again keeps what was typed; only another password starts over.
        .onChange(of: password) { repeated = "" }
        .onAppear { vault.isResettingPassword = true }
        .onDisappear { vault.isResettingPassword = false }
        // Leaving the app locks: a checked key must not wait there for someone else.
        .onChange(of: scenePhase) { _, phase in if phase == .background, !vault.isWorking { restart() } }
    }

    private var header: some View {
        VStack(spacing: 12) {
            Image(systemName: step == .key ? FirstRunSymbol.recoveryKey : FirstRunSymbol.locked)
                .font(.system(size: 40))
                .foregroundStyle(Theme.mint)
                .contentTransition(.symbolEffect(.replace))
                .accessibilityHidden(true)
            Text(title)
                .font(.title.weight(.bold))
                .minimumScaleFactor(0.7)
                .accessibilityAddTraits(.isHeader)
            if let subtitle {
                Text(subtitle)
                    .foregroundStyle(.secondary)
            }
        }
        .multilineTextAlignment(.center)
    }

    private var title: LocalizedStringKey {
        switch step {
        case .key: "Enter recovery key"
        case .password: "Set new password"
        case .repeated: "Repeat password"
        }
    }

    private var subtitle: LocalizedStringKey? {
        switch step {
        case .key: "Used to reset the password."
        case .password, .repeated: nil
        }
    }

    private var actions: some View {
        VStack(spacing: 10) {
            if let message {
                Notice(verbatim: message)
            } else if case .password = step, !vault.isWorking {
                PasswordHintText(evaluation: policy.evaluate(password))
            }
            Button {
                switch step {
                case .key: checkKey()
                case .password: toRepeat()
                case .repeated: setPassword()
                }
            } label: {
                Group {
                    if vault.isWorking {
                        ProgressView()
                    } else {
                        if case .repeated = step { Text("Set new password") } else { Text("Continue") }
                    }
                }
                .frame(maxWidth: .infinity)
            }
            .buttonStyle(.glassProminent)
            .foregroundStyle(Theme.onAccent)
            .controlSize(.large)
            .disabled(vault.isWorking || !canContinue)
        }
        .padding(.horizontal, 24)
        .padding(.vertical, 12)
    }

    private var canContinue: Bool {
        switch step {
        case .key: !trimmedKey.isEmpty
        case .password: policy.evaluate(password).isAcceptable
        case .repeated: !repeated.isEmpty
        }
    }

    private var trimmedKey: String { recoveryKey.trimmingCharacters(in: .whitespacesAndNewlines) }

    private func back() {
        switch step {
        case .key: onCancel()
        case .password: restart()
        case .repeated(let isMain):
            message = nil
            step = .password(isMain: isMain)
        }
    }

    /// To the first step, with nothing kept.
    private func restart() {
        step = .key
        recoveryKey = ""
        password = ""
        typesOwn = false
        repeated = ""
        message = nil
    }

    private func toRepeat() {
        guard case .password(let isMain) = step, canContinue else { return }
        focused = false
        message = nil
        step = .repeated(isMain: isMain)
    }

    private func checkKey() {
        guard canContinue, !vault.isWorking else { return }
        message = nil
        Task {
            switch await vault.checkRecoveryKey(trimmedKey) {
            case .valid(let isMain):
                focused = false
                // The app may have gone to the background meanwhile.
                if scenePhase != .background { step = .password(isMain: isMain) } else { restart() }
            case .failed(let text):
                message = text
            }
        }
    }

    private func setPassword() {
        guard case .repeated(let isMain) = step, canContinue, !vault.isWorking else { return }
        guard policy.canContinue(password: password, confirmation: repeated) else {
            message = String(localized: "The passwords do not match.")
            return
        }
        focused = false
        message = nil
        let value = password
        Task {
            if let failure = await vault.resetPassword(recoveryKey: trimmedKey, new: value) {
                message = failure
                return
            }
            // Emptied before the screen goes, so iOS does not ask on its own.
            password = ""
            repeated = ""
            recoveryKey = ""
            // Updates the saved entry. Never for an Inner Enclave: it would replace the password
            // of the main vault and show that there is another one.
            if isMain, PasswordSaving.isAvailable {
                Task { await PasswordSaving.save(masterPassword: value) }
            }
        }
    }
}
