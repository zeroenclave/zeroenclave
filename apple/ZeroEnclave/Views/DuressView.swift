import SwiftUI

/// Gate for the panic password: it becomes the master password of the empty vault, so it must pass
/// the same rule as onboarding and password change.
struct DuressSetupGate {
    var policy = PasswordPolicy()

    func canSet(password: String, confirmation: String, isWorking: Bool, entitled: Bool) -> Bool {
        !isWorking && entitled && policy.canContinue(password: password, confirmation: confirmation)
    }
}

/// Panic password: what it does, what it reaches on this setup, and its state.
struct DuressView: View {
    let vault: VaultService
    /// Opened from the notice on the Enclave Link page, which also shows before Enclave Link is on.
    var fromLink = false

    static var outdatedText: String {
        String(localized: "The current panic password destroys only the vault on this device.")
    }

    /// Follows Dynamic Type instead of a fixed point size.
    @ScaledMetric(relativeTo: .largeTitle) private var iconSize: CGFloat = 40
    @Environment(Entitlements.self) private var entitlements
    #if ZE_LINK
        @Environment(LinkService.self) private var link
        @State private var hasOtherDevices = false
    #endif
    @State private var premiumGate = PremiumGate()
    @State private var flow: DuressSetupFlow.Mode?

    private var isEntitled: Bool { entitlements.isUnlocked(.duressPassword) }

    private var isLinked: Bool {
        #if ZE_LINK
            link.isOn
        #else
            false
        #endif
    }

    /// Set by a version that reached this device only (crypto §7.1).
    private var isOutdated: Bool { (isLinked || fromLink) && vault.duressIsOutdated }

    var body: some View {
        Form {
            Section {
                VStack(spacing: 8) {
                    Image(systemName: "flame.fill")
                        .font(.system(size: iconSize))
                        .foregroundStyle(.red)
                        .accessibilityHidden(true)
                    Text("A password that destroys the entire vault.")
                        .font(.title3.weight(.semibold))
                    Text("Entered on the unlock screen, it opens an empty vault.")
                        .foregroundStyle(.secondary)
                    PremiumBadge()
                }
                .multilineTextAlignment(.center)
                .frame(maxWidth: .infinity)
                .padding(.vertical, 8)
            }
            if isOutdated {
                Section {
                    Notice(verbatim: Self.outdatedText, tone: .warning)
                    Button("Set up again") { flow = .set }
                        .disabled(vault.isWorking || !isEntitled)
                }
            }
            Section {
                target("This device", "Immediately")
                #if ZE_LINK
                    if isLinked, !isOutdated {
                        if link.storage == .iCloud || link.hasOldICloudVault {
                            target(verbatim: "iCloud", "In the background")
                        }
                        if link.storage == .server {
                            target(verbatim: "Enclave Link Server", "In the background")
                        }
                        if hasOtherDevices { target("Other devices", "At the next sync") }
                    }
                #endif
            } header: {
                Text("Is destroyed")
            } footer: {
                Text("Exported backups and device backups are kept.")
            }
            if !isEntitled {
                Section {
                    prominent("Set up with Premium") { premiumGate.require(.duressPassword) }
                }
            } else if !vault.duressEnabled {
                Section {
                    prominent("Set up panic password") { flow = .set }
                        .zoomSource("duress-set")
                        .disabled(vault.isWorking)
                }
            }
            if vault.duressEnabled {
                Section {
                    LabeledContent("Panic password") { Text("On") }
                    Button("Change panic password") { flow = .set }
                        .disabled(vault.isWorking || !isEntitled)
                    Button("Turn off", role: .destructive) { flow = .disable }
                        .disabled(vault.isWorking || !isEntitled)
                }
            }
        }
        .onAppear { vault.rating.holdBack() }
        #if ZE_LINK
            .task(id: link.lastSynced) { hasOtherDevices = await link.devices().contains { !$0.thisDevice } }
        #endif
        .navigationTitle("Panic password")
        .navigationBarTitleDisplayMode(.inline)
        .sheet(item: $flow) { mode in
            DuressSetupFlow(vault: vault, mode: mode, reachesEverything: isLinked) { flow = nil }
                .privacyCover()
                .modifier(ZoomFromSetup(isOn: mode == .set && !vault.duressEnabled))
        }
        .sheet(isPresented: $premiumGate.isPresentingRequired) {
            PremiumRequiredSheet(feature: premiumGate.requested)
                .privacyCover()
        }
    }

    private func prominent(_ title: LocalizedStringKey, action: @escaping () -> Void) -> some View {
        Button(action: action) { Text(title).frame(maxWidth: .infinity) }
            .buttonStyle(.glassProminent)
            .foregroundStyle(Theme.onAccent)
            .controlSize(.large)
            .listRowBackground(Color.clear)
    }

    private func target(_ name: LocalizedStringKey, _ when: LocalizedStringKey) -> some View {
        LabeledContent { Text(when) } label: { Text(name) }
    }

    private func target(verbatim name: String, _ when: LocalizedStringKey) -> some View {
        LabeledContent { Text(when) } label: { Text(verbatim: name) }
    }
}

/// Only the prominent button opens the flow with a zoom; the rows of a list do not. Decided once:
/// setting the password must not change the screen that is open.
private struct ZoomFromSetup: ViewModifier {
    @State private var isOn: Bool

    init(isOn: Bool) { _isOn = State(initialValue: isOn) }

    func body(content: Content) -> some View {
        if isOn { content.zooms(from: "duress-set") } else { content }
    }
}
