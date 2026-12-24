import SwiftUI

@main
struct ZeroEnclaveApp: App {
    @UIApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate
    @State private var vault: VaultService
    #if ZE_LINK
        @State private var linkPurchases: LinkPurchases
        @State private var link: LinkService
    #endif
    @State private var entitlements: Entitlements = {
        #if DEBUG
            PreReleaseSource.resetIfRequested()
        #endif
        return Entitlements()
    }()

    init() {
        let vault = VaultService()
        _vault = State(initialValue: vault)
        #if ZE_LINK
            let purchases = LinkPurchases()
            let link = LinkService(vault: vault, purchases: purchases)
            vault.libraryDidChange = { [weak link] in link?.trigger() }
            vault.beforeKeyChange = { [weak link] in try await link?.requireConnection() }
            vault.vaultDestroyed = { [weak link] in link?.vaultDestroyed() }
            _linkPurchases = State(initialValue: purchases)
            _link = State(initialValue: link)
        #endif
    }

    /// Intruder photos are Premium; the vault asks at every failed attempt.
    private func allowIntruderPhotos() {
        vault.intruderPhotosAllowed = { [entitlements] in entitlements.isUnlocked(.intruderAlert) }
    }

    var body: some Scene {
        WindowGroup {
            #if DEBUG
                if ProcessInfo.processInfo.arguments.contains("-ze-lab") {
                    SecureLabView()
                } else {
                    RootView(vault: vault)
                        .environment(entitlements)
                        #if ZE_LINK
                            .environment(link)
                            .environment(linkPurchases)
                            .task { await linkPurchases.observeTransactions() }
                            .task { await linkPurchases.observeSubscriptionStatus() }
                            .task { await linkPurchases.load() }
                        #endif
                        .task { await entitlements.observeTransactions() }
                        .task { allowIntruderPhotos() }
                        .task {
                            await entitlements.refreshDownloadDate()
                            if DemoMode.isRequested { await DemoMode.prepare(vault: vault, entitlements: entitlements) }
                        }
                }
            #else
                RootView(vault: vault)
                    .environment(entitlements)
                    #if ZE_LINK
                        .environment(link)
                        .environment(linkPurchases)
                        .task { await linkPurchases.observeTransactions() }
                        .task { await linkPurchases.observeSubscriptionStatus() }
                        .task { await linkPurchases.load() }
                    #endif
                    .task { await entitlements.refreshDownloadDate() }
                    .task { await entitlements.observeTransactions() }
                    .task { allowIntruderPhotos() }
            #endif
        }
    }
}
