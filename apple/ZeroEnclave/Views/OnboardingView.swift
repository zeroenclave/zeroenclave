import SwiftUI

/// First run after the welcome screen: the master password, twice. The vault opens right after
/// that; the recovery key follows after the first import.
struct OnboardingView: View {
    let vault: VaultService
    let firstRun: FirstRun
    @State private var isRepeating = false

    var body: some View {
        LockVaultView(vault: vault, firstRun: firstRun, isRepeating: $isRepeating) {
            // The recovery key follows in the vault, after the first import.
            vault.deferRecoveryKey()
            vault.finishOnboarding()
        }
        .safeAreaInset(edge: .top, spacing: 0) { statusBar.background(Theme.canvas) }
    }

    private var statusBar: some View {
        ZStack {
            // Keeps clear of the back button on both sides, so it stays centered.
            VaultStatusPill(isLocked: false).padding(.horizontal, 48)
            HStack {
                Button("Back", systemImage: "chevron.backward") {
                    if isRepeating {
                        isRepeating = false
                        return
                    }
                    firstRun.discardSelection()
                    vault.cancelOnboarding()
                }
                .labelStyle(.iconOnly)
                .font(.title3)
                .frame(width: 44, height: 44)
                .contentShape(.rect)
                .disabled(vault.isWorking || vault.isHoldingRecoveryKey)
                Spacer()
            }
        }
        .frame(minHeight: 44)
        .padding(.horizontal, 12)
    }
}
