import SwiftUI

/// Sets up an Inner Enclave (crypto §6.7) in steps: choose and repeat the password, confirm with
/// the master password, then save its recovery key. What it does and its limits are on the Inner
/// Enclave page that opens this flow. The texts are the same whether or not an Inner Enclave
/// already exists, so they reveal nothing.
struct InnerEnclaveFlow: View {
    let vault: VaultService
    let onDone: () -> Void

    /// The raw value of the first three is the step number shown in the header.
    private enum Step: Int {
        case create = 1, confirm, master, key, done
    }

    @State private var step = Step.create
    @State private var password = ""
    @State private var repeated = ""
    @State private var master = ""
    @State private var recoveryKey: String?
    @State private var message: String?
    @FocusState private var focused: Bool
    @Environment(\.isTight) private var isTight

    private let policy = PasswordPolicy()

    var body: some View {
        NavigationStack {
            Group {
                if step == .key, let recoveryKey {
                    RecoveryKeyView(recoveryKey: recoveryKey) {
                        self.recoveryKey = nil
                        step = .done
                    }
                } else {
                    flow
                }
            }
            .animation(.snappy, value: step)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    if step.rawValue < Step.key.rawValue {
                        Button("Cancel", systemImage: "xmark", action: onDone)
                            .disabled(vault.isWorking)
                    }
                }
            }
        }
        // The new recovery key must be confirmed as saved.
        .interactiveDismissDisabled(vault.isWorking || step != .create && step != .done)
        .autoFocus($focused, id: step)
    }

    private var flow: some View {
        ScrollView {
            VStack(spacing: 0) {
                header
                content
                    .id(step)
                    .transition(
                        .asymmetric(
                            insertion: .move(edge: .trailing).combined(with: .opacity),
                            removal: .move(edge: .leading).combined(with: .opacity)))
                    .padding(.top, isTight ? 12 : 24)
            }
            .padding(.top, isTight ? 0 : 8)
            .padding(.bottom, 12)
            .frame(maxWidth: .infinity)
            .keyboardScrollEnd()
        }
        .endsAboveKeyboard([password, repeated, master, message ?? "", "\(step)"])
        .scrollBounceBehavior(.basedOnSize)
        .scrollDismissesKeyboard(.interactively)
        .safeAreaInset(edge: .bottom) { actions.background(Theme.canvas) }
    }

    private var header: some View {
        FlowHeader(
            icon: step == .done ? "checkmark.circle.fill" : "lock.rectangle.stack.fill",
            step: stepLabel, title: Text(title), subtitle: subtitle, isError: message != nil,
            bounce: step == .done)
    }

    private var stepLabel: Text? {
        switch step {
        case .create, .confirm, .master: Text("Step \(step.rawValue) of 3")
        default: nil
        }
    }

    private var title: LocalizedStringKey {
        switch step {
        case .create: "Password for the Inner Enclave"
        case .confirm: "Repeat the password"
        case .master, .key: "Confirm with master password"
        case .done: "The Inner Enclave is set up"
        }
    }

    /// Only where the title leaves something open.
    private var subtitle: String {
        if let message { return message }
        return switch step {
        case .create: String(localized: "At least 12 characters.")
        case .confirm, .master, .key: ""
        case .done:
            String(localized: "It opens when its password is entered on the unlock screen instead of the master password.")
        }
    }

    /// Fields scroll with the header; the buttons stay above the keyboard.
    private var content: some View {
        VStack(spacing: 16) {
            switch step {
            case .create:
                PasswordInput(
                    title: "Password", text: $password, contentType: .newPassword,
                    onSubmit: next, focus: $focused)
                StrengthMeter(evaluation: policy.evaluate(password))
            case .confirm:
                PasswordInput(
                    title: "Repeat password", text: $repeated, contentType: .newPassword,
                    onSubmit: next, focus: $focused)
            case .master:
                PasswordInput(title: "Master password", text: $master, onSubmit: submit, focus: $focused)
            case .key, .done:
                EmptyView()
            }
        }
        .padding(.horizontal, 24)
    }

    private var actions: some View {
        VStack(spacing: 12) {
            switch step {
            case .create:
                primary("Continue", disabled: !policy.evaluate(password).isAcceptable, action: next)
            case .confirm:
                primary("Continue", disabled: repeated.isEmpty, action: next)
            case .master:
                primary(
                    "Create Inner Enclave", disabled: master.isEmpty || vault.isWorking,
                    working: vault.isWorking, action: submit)
                Button("Choose another password", action: restart)
                    .foregroundStyle(Theme.mint)
                    .disabled(vault.isWorking)
            case .key:
                EmptyView()
            case .done:
                primary("Lock now", disabled: false) {
                    onDone()
                    vault.lockManually()
                }
                Button("Done", action: onDone)
                    .foregroundStyle(Theme.mint)
            }
        }
        .padding(.horizontal, 24)
        .padding(.vertical, 12)
    }

    private func primary(
        _ title: LocalizedStringKey, disabled: Bool, working: Bool = false, action: @escaping () -> Void
    ) -> some View {
        Button(action: action) {
            Group {
                if working { ProgressView() } else { Text(title) }
            }
            .frame(maxWidth: .infinity)
        }
        .buttonStyle(.glassProminent)
        .foregroundStyle(Theme.onAccent)
        .controlSize(.large)
        .disabled(disabled)
    }

    private func next() {
        message = nil
        switch step {
        case .create:
            guard policy.evaluate(password).isAcceptable else { return }
            step = .confirm
        case .confirm:
            guard !repeated.isEmpty else { return }
            if policy.canContinue(password: password, confirmation: repeated) {
                step = .master
            } else {
                password = ""
                repeated = ""
                message = String(localized: "The passwords do not match.")
                step = .create
            }
        default:
            break
        }
    }

    private func restart() {
        password = ""
        repeated = ""
        master = ""
        message = nil
        step = .create
    }

    private func submit() {
        guard !master.isEmpty, !vault.isWorking else { return }
        let (main, inner) = (master, password)
        master = ""
        message = nil
        Task {
            switch await vault.createInnerEnclave(password: main, innerPassword: inner) {
            case .success(let key):
                password = ""
                repeated = ""
                focused = false
                recoveryKey = key
                step = .key
            case .failure(let failure) where failure.isPasswordTaken:
                // Back to choosing; the message says why.
                password = ""
                repeated = ""
                step = .create
                message = failure.message
            case .failure(let failure):
                message = failure.message
                focused = true
            }
        }
    }
}
