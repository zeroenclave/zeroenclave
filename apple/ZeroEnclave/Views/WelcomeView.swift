import SwiftUI

struct WelcomeView: View {
    let vault: VaultService
    let firstRun: FirstRun
    let zoom: Namespace.ID

    /// The empty vault grows out of the button with this ID.
    static let openID = "open"

    @State private var showImporter = false
    @State private var importURL: URL?
    @Environment(\.isLowScreen) private var isLow
    #if ZE_LINK
        @Environment(LinkService.self) private var link
        @Environment(LinkPurchases.self) private var linkPurchases
        @State private var showPlans = false
        @State private var linkBusy = false
        @State private var linkMessage: String?
        /// After the plans: the server flow instead of iCloud.
        @State private var wantsServer = false
        @State private var showServer = false
    #endif

    var body: some View {
        #if ZE_LINK
            // Read here: the closure of the sheet alone would see the previous value.
            let wantsServer = wantsServer
        #endif
        // Scrolls only when the content does not fit (small screens, large text sizes).
        GeometryReader { proxy in
            ScrollView {
                content.frame(minHeight: proxy.size.height)
            }
            .scrollBounceBehavior(.basedOnSize)
        }
        #if ZE_LINK
        // Again after coming back from the password steps, which open above this screen.
        .task(id: vault.isOnboarding) { if !vault.isOnboarding { await link.checkRemote() } }
        .sheet(isPresented: $showPlans) {
            LinkPlanPicker(note: wantsServer ? "Opens a vault that is already on the Enclave Link Server." : nil) {
                if wantsServer { showServer = true } else { openWithLink() }
            }
                .zooms(from: wantsServer ? "welcome-server" : "welcome-link")
        }
        .sheet(isPresented: $showServer) {
            ServerJoinFlow(vault: vault) { showServer = false }
                .privacyCover()
                .zooms(from: "welcome-server")
        }
        #endif
        .onAppear { firstRun.changesSoftly = true }
        .fileImporter(isPresented: $showImporter, allowedContentTypes: [.zeroEnclaveBackup, .data]) {
            if case .success(let url) = $0 { importURL = url }
        }
        .sheet(isPresented: Binding(get: { importURL != nil }, set: { if !$0 { importURL = nil } })) {
            if let importURL {
                BackupImportView(vault: vault, url: importURL, mode: .restore) { self.importURL = nil }
                    .privacyCover()
            }
        }
    }

    private var content: some View {
        VStack(spacing: isLow ? 20 : 32) {
            Spacer(minLength: 0)
            AppMark(size: isLow ? 72 : 88)
            VStack(spacing: 8) {
                Text("Zero Enclave")
                    .font(.largeTitle.weight(.bold))
                // The claim stays English in every language.
                Text(verbatim: "Private by design.")
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(Theme.mint)
                    .padding(.bottom, 8)
                Text("Hide photos that are nobody else's business.")
                    .font(.title3)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
            }
            VStack(alignment: .leading, spacing: 16) {
                CheckRow("No account")
                CheckRow("Encrypted on your iPhone")
                CheckRow("Free, unlimited photos")
            }
            .font(.headline)
            Spacer(minLength: 0)
            #if ZE_LINK
                if link.remoteHasVault == true {
                    // A vault in iCloud comes first, so nobody starts a second one by mistake.
                    VStack(spacing: 12) {
                        Label("There is a vault in iCloud.", systemImage: "lock.icloud.fill")
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(.secondary)
                        openWithLinkButton
                        if let linkMessage { Notice(verbatim: linkMessage) }
                        openButton(prominent: false)
                    }
                } else {
                    openButton(prominent: true)
                }
            #else
                openButton(prominent: true)
            #endif
            VStack(spacing: 24) {
                Button { showImporter = true } label: { Text("Restore from backup").contentShape(TapArea()) }
                #if ZE_LINK
                    Button {
                        wantsServer = true
                        if linkPurchases.hasLink { showServer = true } else { showPlans = true }
                    } label: {
                        Text("Open from Enclave Link Server").contentShape(TapArea())
                    }
                    .zoomSource("welcome-server")
                #endif
            }
            .font(.subheadline)
            .foregroundStyle(.secondary)
        }
        .padding(.horizontal, 24)
        .padding(.vertical, isLow ? 16 : 24)
    }

    /// The one way in: the password first, then the vault.
    @ViewBuilder
    private func openButton(prominent: Bool) -> some View {
        let button = Button {
            vault.beginOnboarding()
        } label: {
            Text("Get started").frame(maxWidth: .infinity)
        }
        .controlSize(.large)
        Group {
            if prominent {
                button.buttonStyle(.glassProminent).foregroundStyle(Theme.onAccent)
            } else {
                button.buttonStyle(.glass)
            }
        }
        .matchedTransitionSource(id: Self.openID, in: zoom)
    }

    #if ZE_LINK
    private var openWithLinkButton: some View {
        Button {
            wantsServer = false
            if linkPurchases.hasLink { openWithLink() } else { showPlans = true }
        } label: {
            Group {
                if linkBusy {
                    ProgressView()
                } else {
                    Label("Open with Enclave Link", systemImage: "arrow.triangle.2.circlepath")
                }
            }
            .frame(maxWidth: .infinity)
        }
        .buttonStyle(.glassProminent)
        .foregroundStyle(Theme.onAccent)
        .controlSize(.large)
        .disabled(linkBusy)
        .zoomSource("welcome-link")
    }

    /// Takes the header from iCloud; the lock screen then asks for the master password.
    private func openWithLink() {
        guard !linkBusy else { return }
        linkBusy = true
        linkMessage = nil
        Task {
            defer { linkBusy = false }
            do {
                try await link.join()
                vault.vaultAppeared()
            } catch {
                linkMessage = VaultService.message(for: error)
            }
        }
    }
    #endif
}
