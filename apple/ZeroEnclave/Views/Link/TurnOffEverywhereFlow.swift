import SwiftUI
import ZeroEnclaveCore

#if ZE_LINK

/// Turning Link off on all devices deletes the vault in iCloud, so it needs the master password.
struct TurnOffEverywhereFlow: View {
    let vault: VaultService
    let onDone: () -> Void

    @Environment(LinkService.self) private var link
    @State private var password = ""
    @State private var busy = false
    @State private var message: String?
    @FocusState private var focused: Bool
    @Environment(\.isTight) private var isTight

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(spacing: isTight ? 14 : 24) {
                    FlowHeader(
                        icon: "exclamationmark.triangle.fill", title: Text("Turn off on all devices"),
                        subtitle: message
                            ?? String(localized: "The vault in iCloud is deleted. It stays on the devices."),
                        isError: message != nil)
                    PasswordInput(title: "Master password", text: $password, onSubmit: {}, focus: $focused)
                    Button(role: .destructive, action: turnOff) {
                        Group { if busy { ProgressView() } else { Text("Turn off and delete") } }
                            .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.glassProminent)
                    .foregroundStyle(Theme.onAccent)
                    .tint(.red)
                    .controlSize(.large)
                    .disabled(password.isEmpty || busy)
                }
                .padding(.horizontal, 24)
                .padding(.vertical, isTight ? 8 : 24)
                .frame(maxWidth: 520)
                .frame(maxWidth: .infinity)
                .keyboardScrollEnd()
            }
            .endsAboveKeyboard([password, message ?? ""])
            .scrollBounceBehavior(.basedOnSize)
            .autoFocus($focused)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel", systemImage: "xmark", action: onDone).disabled(busy)
                }
            }
        }
        .interactiveDismissDisabled(busy)
        .onDisappear { password = "" }
    }

    private func turnOff() {
        guard !password.isEmpty, !busy else { return }
        // Not kept while the vault in iCloud is deleted, nor after a wrong one.
        let value = password
        password = ""
        busy = true
        message = nil
        Task {
            defer { busy = false }
            guard await vault.verifyPassword(value) else {
                message = String(localized: "Wrong master password.")
                focused = true
                return
            }
            do {
                try await link.disable(everywhere: true)
                onDone()
            } catch {
                message = VaultService.message(for: error)
            }
        }
    }
}

#endif
