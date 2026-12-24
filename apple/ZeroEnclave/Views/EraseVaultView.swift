import SwiftUI
import ZeroEnclaveCore

/// Confirmation sheet for erasing the vault: master password plus the typed confirmation word.
/// In the Inner Enclave it erases only the Inner Enclave and says so.
struct EraseVaultView: View {
    let vault: VaultService
    let onErased: () -> Void
    let onCancel: () -> Void

    /// "ERASE" in English, "LÖSCHEN" in German.
    static var confirmationWord: String { String(localized: "ERASE", comment: "Word typed to confirm erasing") }

    /// The button stays disabled until both fields are filled in.
    static func canErase(password: String, word: String) -> Bool {
        !password.isEmpty && word == confirmationWord
    }

    @State private var password = ""
    @State private var word = ""
    @State private var message: String?
    @State private var confirming = false
    @FocusState private var passwordFocused: Bool
    #if ZE_LINK
        @Environment(LinkService.self) private var link
        /// Also delete the copy in iCloud (main vault with Enclave Link on).
        @State private var alsoICloud = false
    #endif

    /// Enclave Link is on for the main vault: the copy in iCloud is a choice of its own.
    private var linked: Bool {
        #if ZE_LINK
            isMain && link.isOn
        #else
            false
        #endif
    }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    ConsequenceList(items: consequences)
                }
                #if ZE_LINK
                    if linked {
                        Section {
                            Toggle("Also delete from iCloud", isOn: $alsoICloud)
                        } footer: {
                            Text("Other devices keep their vault. Enclave Link turns off there.")
                        }
                    }
                #endif
                Section {
                    SecureField(isMain ? "Master password" : "Inner Enclave password", text: $password)
                        .masterPasswordStyle()
                        .textContentType(.password)
                        .privacySensitive()
                        .focused($passwordFocused)
                    TextField("Type \(Self.confirmationWord) to confirm", text: $word)
                        .multilineTextAlignment(.center)
                        .textInputAutocapitalization(.characters)
                }
                if let message {
                    Section { Notice(verbatim: message) }
                }
                Section {
                    Button(title, role: .destructive) { confirming = true }
                        .disabled(!Self.canErase(password: password, word: word) || vault.isWorking)
                }
            }
            .autocorrectionDisabled()
            .confirmSheet(
                isPresented: $confirming, systemImage: "exclamationmark.triangle.fill",
                title: isMain ? "Are you sure?" : "Erase this Inner Enclave?",
                message: isMain
                    ? "All photos, videos and documents in this vault will be deleted for good."
                    : "All photos, videos and documents in the Inner Enclave will be deleted for good.",
                actions: [ConfirmAction(title: title, role: .destructive, action: erase)])
            .autoFocus($passwordFocused)
            .navigationTitle(title)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel", action: onCancel).disabled(vault.isWorking)
                }
            }
        }
        .interactiveDismissDisabled(vault.isWorking)
    }

    private var isMain: Bool { vault.isMainVault }

    private var title: LocalizedStringKey { isMain ? "Erase vault" : "Erase Inner Enclave" }

    private var consequences: [Consequence] {
        let undo = Consequence(
            systemImage: "arrow.uturn.backward.circle.fill", text: "Cannot be undone", tone: .warning)
        let key = Consequence(systemImage: "key.slash.fill", text: "The recovery key stops working")
        let backups = Consequence(
            systemImage: "checkmark.shield.fill", text: "Exported backups are kept", tone: .safe)
        #if ZE_LINK
            if linked {
                var items = [
                    Consequence(systemImage: "trash.fill", text: "All photos, videos and documents on this device are deleted"),
                    undo,
                ]
                if alsoICloud {
                    items.append(Consequence(
                        systemImage: "icloud.slash.fill", text: "The copy in iCloud is deleted too", tone: .warning))
                } else {
                    items.append(Consequence(systemImage: "lock.icloud.fill", text: "The copy in iCloud stays", tone: .safe))
                }
                items.append(Consequence(systemImage: "ipad.and.iphone", text: "Other devices keep their vault", tone: .safe))
                items.append(backups)
                return items
            }
        #endif
        guard !isMain else {
            return [
                Consequence(systemImage: "trash.fill", text: "All photos, videos and documents are deleted"),
                undo, key, backups,
            ]
        }
        return [
            Consequence(
                systemImage: "trash.fill", text: "All photos, videos and documents in the Inner Enclave are deleted"),
            undo, key,
            Consequence(systemImage: "lock.shield.fill", text: "The main vault stays as it is", tone: .safe),
            backups,
        ]
    }

    private func erase() {
        let value = password
        password = ""
        message = nil
        Task {
            #if ZE_LINK
                if linked, alsoICloud {
                    // The password first: a wrong one must not delete the copy in iCloud.
                    guard await vault.verifyPassword(value) else {
                        message = VaultService.message(for: ZeError.WrongPassword)
                        return
                    }
                    do {
                        try await link.disable(everywhere: true)
                    } catch {
                        message = VaultService.message(for: error)
                        return
                    }
                }
            #endif
            if let failure = await vault.eraseVault(password: value) {
                message = failure
            } else {
                onErased()
            }
        }
    }
}
