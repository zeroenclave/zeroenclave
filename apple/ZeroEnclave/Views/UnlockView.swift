import SwiftUI

struct UnlockView: View {
    let vault: VaultService

    @Environment(Entitlements.self) private var entitlements
    @Environment(\.scenePhase) private var scenePhase
    @State private var triedBiometrics = false
    #if ZE_LINK
        @Environment(LinkService.self) private var link
    #endif

    @State private var password = ""
    @State private var forgotPassword = false
    @State private var message: String?
    @FocusState private var fieldFocused: Bool
    @Environment(\.isLockTight) private var isTight
    @State private var usePin = false
    @State private var pin = ""
    @State private var pinFeedback = PinPad.Feedback.none
    @State private var pinShake = 0
    @State private var leavingJoin = false
    @State private var confirmLeave = false

    var body: some View {
        ZStack {
            if forgotPassword {
                ForgotPasswordView(vault: vault) {
                    forgotPassword = false
                    focusEntry()
                }
                .transition(.move(edge: .trailing).combined(with: .opacity))
            } else {
                lockScreen
            }
        }
        .animation(FirstRunMotion.change, value: forgotPassword)
    }

    private var lockScreen: some View {
        TimelineView(.periodic(from: .now, by: 1)) { context in
            let wait = vault.throttle.remaining(now: context.date)
            if usePin, showPin {
                pinEntry
            } else {
                passwordEntry(wait: wait)
            }
        }
        .task(id: scenePhase) {
            // Prompt once per appearance of the unlock screen, and only while the app is active:
            // a prompt during launch fails with "interaction not allowed".
            if scenePhase == .background { vault.releaseFaceIDPromptHold() }
            guard scenePhase == .active else { return }
            vault.refreshBiometricAvailability()
            guard showFaceID, vault.biometricAvailability == .available, !triedBiometrics,
                !vault.holdFaceIDPrompt
            else {
                // No Face ID prompt coming: PIN pad or keyboard right away. After the lock button
                // neither: the Face ID button waits for a tap.
                if vault.holdFaceIDPrompt { return }
                if !(showFaceID && vault.biometricAvailability == .available) { focusEntry() }
                return
            }
            triedBiometrics = true
            faceID()
        }
        #if ZE_LINK
            .overlay(alignment: .topLeading) {
                // Opened with Enclave Link but not unlocked yet: back to the welcome screen.
                if link.status == .joining {
                    Button { confirmLeave = true } label: {
                        HStack(spacing: 8) {
                            Label("Back", systemImage: "chevron.backward")
                            if leavingJoin { ProgressView() }
                        }
                    }
                        .disabled(leavingJoin || vault.isWorking)
                        .padding()
                        .confirmationDialog("Back to the start?", isPresented: $confirmLeave, titleVisibility: .visible) {
                            Button("Back", role: .destructive) { leaveJoin() }
                        } message: {
                            Text("The vault stays in iCloud.")
                        }
                }
            }
        #endif
    }

    #if ZE_LINK
        private func leaveJoin() {
            leavingJoin = true
            Task {
                defer { leavingJoin = false }
                do {
                    try await link.cancelJoin()
                } catch {
                    message = VaultService.message(for: error)
                }
            }
        }
    #endif

    /// Number pad; the attempt starts with the sixth digit.
    private var pinEntry: some View {
        VStack(spacing: 20) {
            Spacer(minLength: 12)
            AppMark(size: 56)
            Text("Enter PIN")
                .font(.title2.weight(.bold))
            PinPad(pin: $pin, isDisabled: vault.isWorking, shake: pinShake, feedback: pinFeedback) { _ in
                submitPin()
            }
            HStack(spacing: 24) {
                if showFaceID {
                    Button(Biometry.current.name, systemImage: Biometry.current.symbol, action: faceID)
                        .disabled(vault.isWorking)
                }
                Button("Use master password") {
                    usePin = false
                    pin = ""
                    fieldFocused = true
                }
                .disabled(vault.isWorking)
            }
            .foregroundStyle(Theme.mint)
            // Why the Face ID button does nothing (system lockout and the like).
            if showFaceID, let text = VaultService.message(for: vault.biometricAvailability) {
                Notice(verbatim: text, tone: .warning)
                    .multilineTextAlignment(.center)
            } else if let message {
                // E.g. a failed Face ID prompt that left the PIN pad in front.
                Notice(verbatim: message)
                    .multilineTextAlignment(.center)
            }
            Spacer(minLength: 12)
        }
        .padding(24)
    }

    private func passwordEntry(wait: TimeInterval) -> some View {
        FittingScroll {
            VStack(spacing: isTight ? 12 : 24) {
                Spacer(minLength: 0)
                if !isTight { AppMark() }
                Text("Unlock your vault")
                    .font(.title.weight(.bold))
                    .multilineTextAlignment(.center)
                    .lineLimit(isTight ? 1 : nil)
                    .minimumScaleFactor(0.7)

                PasswordInput(title: "Master password", text: $password, onSubmit: submit, focus: $fieldFocused)

                if let notice = vault.lockNotice {
                    Text(notice).font(.footnote).foregroundStyle(.secondary)
                }
                #if ZE_LINK
                    if link.status == .joining {
                        Text("Enter the master password of the vault in iCloud.")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                            .multilineTextAlignment(.center)
                    }
                #endif

                if wait > 0 {
                    Notice("Too many attempts. Try again in \(Int(wait.rounded(.up))) seconds.", tone: .warning)
                } else if let text = message ?? quickUnlockNotice {
                    Notice(verbatim: text)
                }

                Button(action: submit) {
                    Group {
                        if vault.isWorking {
                            ProgressView()
                        } else {
                            Text("Unlock")
                        }
                    }
                    .frame(maxWidth: .infinity)
                }
                .buttonStyle(.glassProminent)
                .foregroundStyle(Theme.onAccent)
                .controlSize(.large)
                .disabled(vault.isWorking || wait > 0 || password.isEmpty)

                if showFaceID, let text = VaultService.message(for: vault.biometricAvailability) {
                    Notice(verbatim: text, tone: .warning)
                        .multilineTextAlignment(.center)
                } else if showFaceID {
                    Button(action: faceID) {
                        Label("Unlock with \(Biometry.current.name)", systemImage: Biometry.current.symbol)
                            .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.glass)
                    .controlSize(.large)
                    .disabled(vault.isWorking)
                    .accessibilityLabel("Unlock with \(Biometry.current.name)")
                }

                if showPin {
                    Button("Use PIN") {
                        message = nil
                        usePin = true
                    }
                    .foregroundStyle(Theme.mint)
                    .disabled(vault.isWorking)
                }

                Spacer(minLength: 0)
                // Rarely needed: small and at the bottom.
                Button("Forgot password?") {
                    password = ""
                    message = nil
                    fieldFocused = false
                    withAnimation(.snappy) { forgotPassword = true }
                }
                .font(.footnote)
                .foregroundStyle(.secondary)
                .disabled(vault.isWorking)
            }
            .padding(.horizontal, 24)
            .padding(.vertical, isTight ? 12 : 24)
        }
    }

    private var showPin: Bool {
        vault.pinEnabled && entitlements.isUnlocked(.biometricUnlock) && !vault.pinPaused && !vault.pinExpired
    }

    /// PIN pad when PIN unlock is on, otherwise the password keyboard.
    private func focusEntry() {
        #if DEBUG
            // Store screenshots show the screen without the keyboard.
            if DemoMode.isRequested { return }
        #endif
        if showPin {
            usePin = true
        } else {
            fieldFocused = true
        }
    }

    private func submitPin() {
        guard UnlockPin.isValid(pin) else { return }
        // The dots stay full while the PIN is checked.
        let value = pin
        message = nil
        Task {
            let result = await vault.unlock(pin: value) {
                pinFeedback = .accepted
                try? await Task.sleep(for: .milliseconds(350))
            }
            if case .unlocked = result { return }
            pinShake += 1
            // Let the shake play before the password field takes over.
            try? await Task.sleep(for: .milliseconds(450))
            pin = ""
            // A wrong PIN turned PIN unlock off; the password is the way in now.
            usePin = false
            handle(result)
            fieldFocused = true
        }
    }

    private var showFaceID: Bool {
        vault.biometricEnabled && entitlements.isUnlocked(.biometricUnlock)
            && !vault.biometricBlocked && !vault.biometricExpired
    }

    static let pausedText: String.LocalizationValue = "\(Biometry.current.name) is temporarily off."

    /// Why Face ID or the PIN is not offered: blocked after failures, or expired. Both slots are
    /// renewed by the same password unlock, so they mostly expire together; then the Face ID text.
    private var quickUnlockNotice: String? {
        guard entitlements.isUnlocked(.biometricUnlock) else { return nil }
        if showFaceIDBlocked { return String(localized: Self.pausedText) }
        if vault.biometricEnabled && vault.biometricExpired { return VaultService.biometricExpiredMessage }
        if vault.pinEnabled && vault.pinExpired { return VaultService.pinExpiredMessage }
        return nil
    }

    private var showFaceIDBlocked: Bool {
        vault.biometricEnabled && entitlements.isUnlocked(.biometricUnlock) && vault.biometricBlocked
    }

    private func faceID() {
        message = nil
        Task {
            let result = await vault.unlockWithBiometrics()
            vault.refreshBiometricAvailability()
            // Availability problems (lockout, not enrolled, …) are already shown below the button.
            if case .unlocked = result { return }
            focusEntry()
            if case .failed(let text) = result, text == VaultService.message(for: vault.biometricAvailability) {
                return
            }
            handle(result)
        }
    }

    private func handle(_ result: UnlockAttempt) {
        switch result {
        case .unlocked, .cancelled: break
        case .wrongPassword: message = String(localized: "Wrong password.")
        case .failed(let text): message = text
        }
    }

    private func submit() {
        guard !password.isEmpty else { return }
        let value = password
        password = ""
        message = nil
        Task {
            let result = await vault.unlock(password: value)
            handle(result)
        }
    }
}
