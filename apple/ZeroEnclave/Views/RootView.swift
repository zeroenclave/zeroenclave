import SwiftUI
import UIKit

struct RootView: View {
    let vault: VaultService
    @Environment(\.scenePhase) private var scenePhase
    @State private var firstRun = FirstRun()
    @Namespace private var zoom
    #if ZE_LINK
        @Environment(LinkService.self) private var link
    #endif

    var body: some View {
        ZStack {
            Theme.canvas.ignoresSafeArea()
            content
                // Inside the privacy cover, which switches animations off.
                .animation(firstRun.changesSoftly ? FirstRunMotion.change : nil, value: stage)
        }
        // The password steps grow out of the button on the start screen.
        .fullScreenCover(
            isPresented: Binding(get: { vault.isOnboarding }, set: { if !$0 { vault.cancelOnboarding() } })
        ) {
            OnboardingView(vault: vault, firstRun: firstRun)
                .background(Theme.canvas.ignoresSafeArea())
                .privacyCover()
                .interactiveDismissDisabled()
                .navigationTransition(.zoom(sourceID: WelcomeView.openID, in: zoom))
        }
        .environment(\.zoom, zoom)
        .modifier(ScreenRoom())
        .privacyCover(isEnabled: vault.needsPrivacyCover)
        .tint(Theme.mint)
        .environment(vault.rating)
        .onChange(of: scenePhase) { _, phase in
            if phase == .background { vault.lockIfNeeded() }
            #if ZE_LINK
                // Passes run while the app is open, one more after it closes; iCloud finishes
                // uploads on its own.
                if phase == .active { link.start() } else if phase == .background { link.finishInBackground() }
            #endif
        }
        #if ZE_LINK
            .onChange(of: vault.isUnlocked) { _, unlocked in
                if !unlocked { link.vaultLocked() }
                link.trigger()
            }
            .task { link.start() }
        #endif
        .onReceive(
            NotificationCenter.default.publisher(for: UIApplication.didReceiveMemoryWarningNotification)
        ) { _ in
            vault.lockIfNeeded()
        }
    }

    /// The screen at the root. The password steps open above the welcome screen.
    private var stage: Int {
        switch vault.state {
        case .noVault, .onboarding: 0
        case .recoveryKeyReview: 1
        case .locked: 2
        case .unlocked: 3
        }
    }

    @ViewBuilder
    private var content: some View {
        switch vault.state {
        case .noVault, .onboarding:
            WelcomeView(vault: vault, firstRun: firstRun, zoom: zoom)
        case .recoveryKeyReview:
            RecoveryKeyView(
                recoveryKey: vault.pendingRecoveryKey ?? "", replacesOld: vault.keyReplacesOld,
                canSave: vault.pendingKeyIsMain,
                onLater: vault.pendingKeyIsMain
                    ? {
                        vault.deferRecoveryKey()
                        vault.finishOnboarding()
                    } : nil,
                onConfirmed: {
                    vault.acknowledgeRecoveryKey()
                    vault.finishOnboarding()
                })
        case .locked:
            UnlockView(vault: vault)
        case .unlocked:
            UnlockedView(vault: vault, firstRun: firstRun)
                .onAnyTouch { vault.noteActivity() }
        }
    }
}
