import SwiftUI

/// Panic password in four steps: what it does, choose, repeat, confirm with the master password.
/// Turning it off is a single master password step.
struct DuressSetupFlow: View {
    enum Mode: Identifiable {
        case set, disable
        var id: Self { self }
    }

    let vault: VaultService
    let mode: Mode
    /// Enclave Link is on: the other devices and the storage are destroyed as well.
    let reachesEverything: Bool
    let onDone: () -> Void

    private enum Step: Int {
        case consequences, create, confirm, password, done
    }

    @State private var step: Step
    @State private var panic = ""
    @State private var typesOwn = true
    @State private var repeated = ""
    @State private var master = ""
    @State private var message: String?
    /// Whether a panic password existed when the flow started (set vs. change).
    @State private var wasEnabled: Bool
    @FocusState private var focused: Bool
    @Environment(\.isTight) private var isTight

    private let gate = DuressSetupGate()

    init(vault: VaultService, mode: Mode, reachesEverything: Bool, onDone: @escaping () -> Void) {
        self.vault = vault
        self.mode = mode
        self.reachesEverything = reachesEverything
        self.onDone = onDone
        _step = State(initialValue: mode == .set ? .consequences : .password)
        _wasEnabled = State(initialValue: vault.duressEnabled)
    }

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(spacing: 0) {
                    header
                    content
                        .id(step)
                        .transition(
                            .asymmetric(
                                insertion: .move(edge: .trailing).combined(with: .opacity),
                                removal: .move(edge: .leading).combined(with: .opacity)))
                        // The fullest step: with a title of two lines the symbol would be cut off.
                        .padding(.top, isTight ? 12 : step == .create ? 10 : 24)
                }
                .padding(.top, isTight ? 0 : 8)
                .padding(.bottom, !isTight && step == .create ? 4 : 12)
                .frame(maxWidth: .infinity)
                .keyboardScrollEnd()
            }
            .endsAboveKeyboard([panic, repeated, master, message ?? "", "\(step)"])
            .scrollBounceBehavior(.basedOnSize)
            .scrollDismissesKeyboard(.interactively)
            .safeAreaInset(edge: .bottom) { actions.background(Theme.canvas) }
            .animation(.snappy, value: step)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    if step != .done {
                        Button("Cancel", systemImage: "xmark", action: onDone)
                            .disabled(vault.isWorking)
                    }
                }
            }
        }
        .onChange(of: repeated) { message = nil }
        // Looking at the password again keeps what was typed; only another password starts over.
        .onChange(of: panic) { repeated = "" }
        .interactiveDismissDisabled(vault.isWorking || (step != .consequences && step != .done))
    }

    private var header: some View {
        FlowHeader(
            icon: step == .done ? "checkmark.circle.fill" : "flame.fill",
            step: step == .done || mode == .disable ? nil : Text("Step \(step.rawValue + 1) of 4"),
            title: Text(title), subtitle: subtitle, isError: message != nil, bounce: step == .done)
    }

    private var title: LocalizedStringKey {
        switch (mode, step) {
        case (.disable, .done): "Panic password is off"
        case (.disable, _): "Turn off panic password"
        case (_, .consequences): "Permanent destruction of all data"
        case (_, .create): "Choose a panic password"
        case (_, .confirm): "Repeat the panic password"
        case (_, .password): "Confirm with master password"
        case (_, .done): wasEnabled ? "Panic password changed" : "Panic password is on"
        }
    }

    private var subtitle: String {
        if let message { return message }
        return switch (mode, step) {
        case (.disable, .done): String(localized: "Entering it no longer destroys the vault.")
        case (_, .consequences): ""
        case (_, .create): String(localized: "It must differ from the master password.")
        case (_, .confirm): ""
        case (_, .password): String(localized: "Your master password confirms the change.")
        case (_, .done):
            reachesEverything
                ? String(localized: "Entered on the unlock screen, it destroys the vault on all devices.")
                : String(localized: "Entered on the unlock screen, it destroys the vault.")
        }
    }

    /// Fields scroll with the header; the buttons stay above the keyboard.
    private var content: some View {
        VStack(spacing: 16) {
            switch step {
            case .consequences:
                VStack(alignment: .leading, spacing: 20) {
                    if reachesEverything {
                        point("photo.on.rectangle.angled", "All photos, videos and documents are destroyed, on all devices.")
                    } else {
                        point("photo.on.rectangle.angled", "All photos, videos and documents are destroyed.")
                    }
                    point(FirstRunSymbol.recoveryKey, "The recovery key does not bring the vault back.")
                    point("lock.open.fill", "Entering it on the unlock screen starts the destruction immediately, without asking again.")
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            case .create:
                // Never offered to the password manager: an entry there would give it away.
                NewPasswordEntry(
                    password: $panic, typesOwn: $typesOwn, isBusy: false, focus: $focused,
                    placeholder: "Panic password", contentType: .oneTimeCode, onChange: { message = nil },
                    onSubmit: next)
            case .confirm:
                RepeatPasswordEntry(
                    repeated: $repeated, isBusy: false, focus: $focused, placeholder: "Panic password",
                    onShowPassword: {
                        message = nil
                        step = .create
                    }, onSubmit: next)
            case .password:
                PasswordInput(title: "Master password", text: $master, onSubmit: submit, focus: $focused)
                    .autoFocus($focused)
            case .done:
                EmptyView()
            }
        }
        .padding(.horizontal, 24)
    }

    private var actions: some View {
        VStack(spacing: 12) {
            switch step {
            case .consequences:
                primary("Continue", disabled: false, action: next)
            case .create:
                PasswordHintText(evaluation: gate.policy.evaluate(panic))
                primary("Continue", disabled: !gate.policy.evaluate(panic).isAcceptable, action: next)
            case .confirm:
                primary("Continue", disabled: repeated.isEmpty, action: next)
            case .password:
                primary(
                    mode == .disable ? "Turn off" : (wasEnabled ? "Change panic password" : "Turn on panic password"),
                    disabled: master.isEmpty || vault.isWorking, working: vault.isWorking,
                    destructive: mode == .disable, action: submit)
                if mode == .set {
                    Button("Choose another panic password", action: restart)
                        .foregroundStyle(Theme.mint)
                        .disabled(vault.isWorking)
                }
            case .done:
                primary("Done", disabled: false, action: onDone)
            }
        }
        .padding(.horizontal, 24)
        .padding(.vertical, 12)
    }

    private func primary(
        _ title: LocalizedStringKey, disabled: Bool, working: Bool = false, destructive: Bool = false,
        action: @escaping () -> Void
    ) -> some View {
        Button(action: action) {
            Group {
                if working { ProgressView() } else { Text(title) }
            }
            .frame(maxWidth: .infinity)
        }
        .buttonStyle(.glassProminent)
        .tint(destructive ? .red : Theme.mint)
        .foregroundStyle(destructive ? .white : Theme.onAccent)
        .controlSize(.large)
        .disabled(disabled)
    }

    private func next() {
        message = nil
        switch step {
        case .consequences:
            step = .create
        case .create:
            guard gate.policy.evaluate(panic).isAcceptable else { return }
            focused = false
            step = .confirm
        case .confirm:
            guard !repeated.isEmpty else { return }
            if gate.policy.canContinue(password: panic, confirmation: repeated) {
                focused = false
                step = .password
            } else {
                message = String(localized: "The passwords do not match.")
            }
        default:
            break
        }
    }

    private func point(_ symbol: String, _ text: LocalizedStringKey) -> some View {
        HStack(alignment: .top, spacing: 16) {
            Image(systemName: symbol)
                .font(.title2)
                .foregroundStyle(.red)
                .frame(width: 32)
                .accessibilityHidden(true)
            Text(text).fixedSize(horizontal: false, vertical: true)
        }
        .accessibilityElement(children: .combine)
    }

    private func restart() {
        panic = ""
        typesOwn = true
        repeated = ""
        master = ""
        message = nil
        step = .create
    }

    private func submit() {
        guard !master.isEmpty, !vault.isWorking else { return }
        let (password, duress) = (master, panic)
        master = ""
        message = nil
        Task {
            let failure =
                mode == .disable
                ? await vault.disableDuress(masterPassword: password)
                : await vault.setDuress(masterPassword: password, duress: duress)
            if let failure {
                message = failure
                focused = true
            } else {
                panic = ""
                repeated = ""
                step = .done
            }
        }
    }
}
