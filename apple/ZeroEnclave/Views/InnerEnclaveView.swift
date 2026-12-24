import SwiftUI

/// The Inner Enclave page in Security: what it is, the button that sets one up, its limits and the
/// way out after a forgotten password. Looks the same whether or not an Inner Enclave exists, so it
/// reveals nothing.
struct InnerEnclaveView: View {
    /// Follows Dynamic Type instead of a fixed point size.
    @ScaledMetric(relativeTo: .largeTitle) private var iconSize: CGFloat = 40
    @ScaledMetric(relativeTo: .title2) private var featureIconWidth: CGFloat = 32

    let vault: VaultService

    @Environment(Entitlements.self) private var entitlements
    @State private var premiumGate = PremiumGate()
    @State private var showSetup = false

    var body: some View {
        Form {
            Section {
                VStack(spacing: 8) {
                    Image(systemName: "lock.rectangle.stack.fill")
                        .font(.system(size: iconSize))
                        .foregroundStyle(.indigo)
                        .accessibilityHidden(true)
                    Text("A hidden vault only you know about.")
                        .font(.headline)
                        .multilineTextAlignment(.center)
                    PremiumBadge()
                }
                .frame(maxWidth: .infinity)
                .padding(.vertical, 8)
            }
            Section {
                feature(
                    "key.fill", "The password decides",
                    "The master password opens the main vault, the second password opens the Inner Enclave.")
                feature(
                    "eye.slash.fill", "Invisible to others",
                    "Its photos, albums and documents never appear in the main vault.")
                feature(
                    "lock.shield.fill", "Completely separate",
                    "Its own encryption, its own content, its own recovery key.")
            }
            Section {
                Button {
                    premiumGate.perform(.multipleVaults, entitlements: entitlements) { showSetup = true }
                } label: {
                    Text("Set up Inner Enclave").frame(maxWidth: .infinity)
                }
                .buttonStyle(.glassProminent)
                .foregroundStyle(Theme.onAccent)
                .controlSize(.large)
                .zoomSource("inner-setup")
                .listRowBackground(Color.clear)
                .disabled(vault.isWorking)
            }
            Section {
                NavigationLink(value: SettingsView.Route.innerEnclaveNotes) {
                    Text("Important to know")
                }
                NavigationLink(value: SettingsView.Route.innerEnclaveForgot) {
                    Text("Forgot password?")
                }
            }
        }
        .navigationTitle("Inner Enclave")
        .navigationBarTitleDisplayMode(.inline)
        .sheet(isPresented: $showSetup) {
            InnerEnclaveFlow(vault: vault) { showSetup = false }
                .privacyCover()
                .zooms(from: "inner-setup")
        }
        .sheet(isPresented: $premiumGate.isPresentingRequired) {
            PremiumRequiredSheet(feature: premiumGate.requested)
                .privacyCover()
        }
    }

    /// One property of the Inner Enclave; icons share a column so the texts align.
    private func feature(_ systemImage: String, _ title: LocalizedStringKey, _ detail: LocalizedStringKey) -> some View {
        HStack(alignment: .top, spacing: 14) {
            Image(systemName: systemImage)
                .font(.title2)
                .foregroundStyle(Theme.mint)
                .frame(width: featureIconWidth)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 3) {
                Text(title).font(.headline)
                Text(detail)
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .padding(.vertical, 4)
        .accessibilityElement(children: .combine)
    }
}

/// The limits of the Inner Enclave, one tap away from its page.
struct InnerEnclaveNotesView: View {
    @ScaledMetric(relativeTo: .body) private var iconWidth: CGFloat = 28

    var body: some View {
        List {
            note("flame.fill", "Erasing the vault, replacing it from a backup or entering the panic password also deletes every Inner Enclave.")
            note(Biometry.current.symbol, "\(Biometry.current.name), PIN and intruder photos work only in the main vault.")
            #if ZE_LINK
                note("arrow.triangle.2.circlepath", "Enclave Link transfers Inner Enclaves to all devices.")
            #endif
            note("square.stack.fill", "You can set up two Inner Enclaves, each with its own password.")
        }
        .navigationTitle("Important to know")
        .navigationBarTitleDisplayMode(.inline)
    }

    private func note(_ systemImage: String, _ text: LocalizedStringKey) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 12) {
            Image(systemName: systemImage)
                .foregroundStyle(.secondary)
                .frame(width: iconWidth)
                .accessibilityHidden(true)
            Text(text)
        }
    }
}

/// Lost Inner Enclave password: the recovery key is entered on the unlock screen, so this page only
/// says what is left when that is gone too, and leads to the page that deletes them all. Looks the
/// same whether or not an Inner Enclave exists.
struct InnerEnclaveForgotView: View {
    var body: some View {
        Form {
            Section {
                Text("Without the password and the recovery key there is no way to get the Inner Enclaves back.")
            }
            Section {
                NavigationLink(value: SettingsView.Route.innerEnclaveDeleteAll) {
                    Text("Delete all Inner Enclaves…").foregroundStyle(.red)
                }
            }
        }
        .navigationTitle("Forgot password?")
        .navigationBarTitleDisplayMode(.inline)
    }
}

/// Deletes every Inner Enclave from the main vault: consequences first, then the master password
/// and the confirmation word, as when erasing the vault. Works the same whether or not an Inner
/// Enclave exists.
struct InnerEnclaveDeleteAllView: View {
    let vault: VaultService

    @State private var password = ""
    @State private var word = ""
    @State private var message: String?
    @State private var confirming = false
    @State private var deleted = false

    private static let consequences = [
        Consequence(
            systemImage: "trash.fill", text: "All photos, videos and documents in the Inner Enclaves are deleted"),
        Consequence(systemImage: "arrow.uturn.backward.circle.fill", text: "Cannot be undone", tone: .warning),
        Consequence(systemImage: "lock.shield.fill", text: "The main vault stays as it is", tone: .safe),
    ]

    var body: some View {
        Form {
            Section {
                ConsequenceList(items: Self.consequences)
            }
            if deleted {
                Section {
                    Label {
                        Text("All Inner Enclaves were deleted.")
                    } icon: {
                        Image(systemName: "checkmark.circle.fill").foregroundStyle(Theme.mint)
                    }
                }
            } else {
                Section {
                    SecureField("Master password", text: $password)
                        .masterPasswordStyle()
                        .textContentType(.password)
                        .privacySensitive()
                    TextField("Type \(EraseVaultView.confirmationWord) to confirm", text: $word)
                        .multilineTextAlignment(.center)
                        .textInputAutocapitalization(.characters)
                }
                if let message {
                    Section { Notice(verbatim: message) }
                }
                Section {
                    Button("Delete all Inner Enclaves", role: .destructive) { confirming = true }
                        .disabled(!EraseVaultView.canErase(password: password, word: word) || vault.isWorking)
                }
            }
        }
        .autocorrectionDisabled()
        .confirmSheet(
            isPresented: $confirming, systemImage: "exclamationmark.triangle.fill",
            title: "Delete all Inner Enclaves?",
            message: "Every Inner Enclave on this device will be deleted for good.",
            actions: [ConfirmAction(title: "Delete all Inner Enclaves", role: .destructive, action: delete)])
        .navigationTitle("Delete all Inner Enclaves")
        .navigationBarTitleDisplayMode(.inline)
        .navigationBarBackButtonHidden(vault.isWorking)
    }

    private func delete() {
        // Not kept past this one check, also if it fails.
        let pw = password
        password = ""
        message = nil
        Task {
            if let error = await vault.deleteInnerEnclaves(password: pw) {
                message = error
            } else {
                word = ""
                deleted = true
            }
        }
    }
}
