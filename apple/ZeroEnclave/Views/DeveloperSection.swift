#if ZE_DEV
    import SwiftUI

    /// Dev app only: test switches at the end of Settings, with and without a vault. Never in
    /// store builds, so the texts stay English.
    struct DeveloperSection: View {
        let vault: VaultService
        /// What's New is shown after an unlock, so it needs a vault.
        let hasVault: Bool

        @Environment(Entitlements.self) private var entitlements
        #if ZE_LINK
            @Environment(LinkPurchases.self) private var linkPurchases
            @Environment(LinkService.self) private var link
        #endif
        @State private var confirmsPurge = false
        @State private var failure: String?

        var body: some View {
            Section {
                Toggle(isOn: Binding(
                    get: { entitlements.ignoresPurchase },
                    set: { on in Task { await entitlements.setIgnoresPurchase(on) } }
                )) { Text(verbatim: "Ignore Premium purchase") }
                #if ZE_LINK
                    Toggle(isOn: Binding(
                        get: { linkPurchases.ignoresPurchase },
                        set: { on in Task { await linkPurchases.setIgnoresPurchase(on) } }
                    )) { Text(verbatim: "Ignore Enclave Link purchase") }
                #endif
                if hasVault {
                    Button { UserDefaults.standard.removeObject(forKey: WhatsNew.key) } label: {
                        Text(verbatim: "Show What's New again")
                    }
                }
                Button(role: .destructive) { confirmsPurge = true } label: {
                    Text(verbatim: "Purge vault (dev)")
                }
                .disabled(!hasVault || vault.isWorking)
                .confirmationDialog(
                    Text(verbatim: "Purge all vaults on this iPhone?"), isPresented: $confirmsPurge,
                    titleVisibility: .visible
                ) {
                    Button(role: .destructive, action: purge) { Text(verbatim: "Purge") }
                }
                if let failure { Text(verbatim: failure).font(.footnote).foregroundStyle(.red) }
            } header: {
                Text(verbatim: "Developer")
            } footer: {
                Text(verbatim: "Kept when the vault is erased. Buying or restoring turns a switch off.")
            }
        }

        private func purge() {
            failure = nil
            Task {
                #if ZE_LINK
                    // Off on this device first, so the copy in iCloud stays as it is.
                    if link.isOn {
                        do { try await link.disable(everywhere: false) } catch {
                            failure = "Enclave Link could not be turned off. Nothing was deleted."
                            return
                        }
                    }
                #endif
                if await vault.purgeForTesting() {
                    entitlements.reload()
                } else {
                    failure = "The vault could not be deleted."
                }
            }
        }
    }
#endif
