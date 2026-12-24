import SwiftUI

/// The password steps of the first run: the picked photos with a suggested passphrase, then the
/// password once more. The vault is created after that; before it nothing is written.
struct LockVaultView: View {
    let vault: VaultService
    let firstRun: FirstRun
    /// Second step; the parent's back button returns to the first.
    @Binding var isRepeating: Bool
    let onLocked: () -> Void

    @State private var password = ""
    @State private var typesOwn = false
    @State private var repeated = ""
    @State private var message: String?
    /// The vault exists; iOS asks whether to save the password.
    @State private var isSaving = false
    @FocusState private var focused: Bool
    @Environment(\.isTight) private var isTight
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    private let policy = PasswordPolicy()

    private var isBusy: Bool { vault.isWorking || isSaving }

    var body: some View {
        ScrollView {
            ZStack(alignment: .top) {
                if isRepeating {
                    VStack(spacing: isTight ? 12 : 24) { repeatStep }
                        .transition(FirstRunMotion.step(.trailing, reduceMotion: reduceMotion))
                } else {
                    VStack(spacing: isTight ? 12 : 24) { chooseStep }
                        .transition(FirstRunMotion.step(.leading, reduceMotion: reduceMotion))
                }
            }
            .padding(.horizontal, 24)
            .padding(.vertical, isTight ? 8 : 16)
            .frame(maxWidth: .infinity)
            .keyboardScrollEnd()
        }
        .endsAboveKeyboard([password, repeated, message ?? ""])
        .scrollBounceBehavior(.basedOnSize)
        .scrollDismissesKeyboard(.interactively)
        .safeAreaInset(edge: .bottom) { actions.background(Theme.canvas) }
        .animation(FirstRunMotion.change, value: isRepeating)
        .onChange(of: isRepeating) { message = nil }
        // Looking at the password again keeps what was typed; only another password starts over.
        .onChange(of: password) { repeated = "" }
        .onChange(of: repeated) { message = nil }
    }

    @ViewBuilder private var chooseStep: some View {
        // While typing, the room belongs to the field and its hints.
        if !focused, !firstRun.selection.isEmpty {
            VStack(spacing: 8) {
                if firstRun.isLoadingPreviews || !firstRun.previews.isEmpty { SelectionTiles(firstRun: firstRun) }
                // Says as well that they are not in the vault yet: the originals must stay until then.
                Text("\(firstRun.selection.count) items will be imported after setup.")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
            }
        }
        VStack(spacing: 8) {
            Text("Set master password")
                .font(isTight ? .headline : .title.weight(.bold))
                .accessibilityAddTraits(.isHeader)
            if !isTight {
                Text("It unlocks the vault.")
                    .foregroundStyle(.secondary)
            }
        }
        .multilineTextAlignment(.center)
        NewPasswordEntry(
            password: $password, typesOwn: $typesOwn, isBusy: isBusy, focus: $focused, onChange: { message = nil },
            onSubmit: proceed)
        // Out of the way while typing; the keyboard would cut them off.
        if !focused {
            MasterPasswordInfoRow()
        }
    }

    @ViewBuilder private var repeatStep: some View {
        Text("Repeat password")
            .font(.title.weight(.bold))
            .multilineTextAlignment(.center)
            .accessibilityAddTraits(.isHeader)
            .padding(.top, isTight ? 0 : 24)
        RepeatPasswordEntry(
            repeated: $repeated, isBusy: isBusy, focus: $focused, onShowPassword: { isRepeating = false },
            onSubmit: proceed)
    }

    /// What is missing stands right above the button, so the keyboard never hides it.
    private var actions: some View {
        VStack(spacing: 10) {
            if let message {
                Notice(verbatim: message)
            } else if !isBusy, !isRepeating {
                PasswordHintText(evaluation: policy.evaluate(password))
            }
            continueButton
        }
        .padding(.horizontal, 24)
        .padding(.vertical, 12)
    }

    private var continueButton: some View {
        Button(action: proceed) {
            Group {
                if isBusy {
                    HStack(spacing: 8) {
                        ProgressView()
                        Text(vault.isCalibrating ? "Preparing…" : "Creating vault…")
                    }
                } else {
                    Text(isRepeating ? "Create vault" : "Continue")
                }
            }
            .frame(maxWidth: .infinity)
        }
        .buttonStyle(.glassProminent)
        .foregroundStyle(Theme.onAccent)
        .controlSize(.large)
        .disabled(!policy.evaluate(password).isAcceptable || isRepeating && repeated.isEmpty || isBusy)
    }

    private func proceed() {
        guard policy.evaluate(password).isAcceptable, !isBusy else { return }
        guard isRepeating else {
            focused = false
            isRepeating = true
            return
        }
        guard !repeated.isEmpty else { return }
        guard policy.canContinue(password: password, confirmation: repeated) else {
            message = String(localized: "The passwords do not match.")
            return
        }
        create()
    }

    private func create() {
        focused = false
        message = nil
        let value = password
        Task {
            if let failure = await vault.createVault(password: value) {
                message = failure
                return
            }
            // Emptied before the screen goes, so iOS does not ask a second time on its own.
            password = ""
            repeated = ""
            if PasswordSaving.isAvailable {
                isSaving = true
                await PasswordSaving.saveFirst(masterPassword: value)
            }
            onLocked()
        }
    }
}

/// The first picked photos in a row; the last tile counts the rest. Only real pictures: what cannot
/// be shown (videos, unreadable files) gets no tile, the line below counts it.
private struct SelectionTiles: View {
    let firstRun: FirstRun

    private var expected: Int { min(firstRun.selection.count, FirstRun.maxPreviews) }
    private var side: CGFloat { expected > 3 ? 72 : 92 }
    private var rest: Int { firstRun.isLoadingPreviews ? 0 : firstRun.selection.count - firstRun.previews.count }

    var body: some View {
        let shown = firstRun.previews.keys.sorted()
        HStack(spacing: 8) {
            ForEach(shown, id: \.self) { index in
                if let image = firstRun.previews[index] {
                    tile(image, rest: index == shown.last ? rest : 0)
                }
            }
        }
        // Keeps its place while the pictures are read.
        .frame(height: firstRun.isLoadingPreviews || !shown.isEmpty ? side : 0)
        .animation(FirstRunMotion.change, value: shown)
        .accessibilityHidden(true)
    }

    private func tile(_ image: UIImage, rest: Int) -> some View {
        Color.clear
            .frame(width: side, height: side)
            .overlay { Image(uiImage: image).resizable().scaledToFill() }
            .overlay {
                if rest > 0 {
                    ZStack {
                        Color.black.opacity(0.5)
                        Text(verbatim: "+\(rest)")
                            .font(.headline)
                            .foregroundStyle(.white)
                    }
                }
            }
            .clipShape(.rect(cornerRadius: 14))
            .privacySensitive()
            .transition(.opacity)
    }
}
