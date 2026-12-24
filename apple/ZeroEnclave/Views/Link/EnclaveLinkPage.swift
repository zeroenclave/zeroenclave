import StoreKit
import SwiftUI
import UIKit
import ZeroEnclaveCore

#if ZE_LINK

/// Enclave Link page of the Settings tab: sales page, setup and, once on, status and controls.
struct EnclaveLinkPage: View {
    let vault: VaultService
    /// Set before a vault exists: Link can be bought, but there is nothing to sync yet.
    var onNeedsVault: ((String?) -> Void)?
    var onOpenExisting: (() -> Void)?

    @Environment(LinkService.self) private var link
    @Environment(LinkPurchases.self) private var purchases
    @Environment(\.openURL) private var openURL
    @State private var flow = LinkPurchaseFlow()
    @State private var devices: [LinkDeviceInfo] = []
    @State private var showPlans = false
    @State private var showSetup = false
    @State private var showOpenNew = false
    @State private var showSwitch = false
    @State private var confirmOldICloud = false
    @State private var removingOld = false
    @State private var showRotate = false
    @State private var showAddDevice = false
    @State private var showTurnOffEverywhere = false
    @AppStorage(ServerConnection.cellularKey) private var syncsOverCellular = false
    @State private var showManage = false
    @State private var confirmTurnOff = false
    @State private var errorMessage: String?
    @State private var reconnecting = false
    @State private var counts: LinkService.Counts?

    var body: some View {
        Group {
            if link.isOn { activePage } else { salesPage }
        }
        .navigationTitle(Text(verbatim: "Enclave Link"))
        .navigationBarTitleDisplayMode(.inline)
        .toolbar(.hidden, for: .tabBar)
        .sheet(isPresented: $showPlans) {
            LinkPlanPicker {
                // Lifetime next to a running subscription: cancelling is one tap away.
                guard purchases.subscriptionAfterLifetime else { return }
                Task {
                    try? await Task.sleep(for: .milliseconds(600))
                    showManage = true
                }
            }
            .zooms(from: "link-plans")
        }
        .sheet(isPresented: $showSetup) {
            LinkSetupFlow(vault: vault, mode: .setup) { showSetup = false }
                .privacyCover()
                .zooms(from: "link-setup")
        }
        .sheet(isPresented: $showOpenNew) {
            LinkSetupFlow(vault: vault, mode: .openNew) { showOpenNew = false }
                .privacyCover()
        }
        .sheet(isPresented: $showSwitch) {
            LinkSetupFlow(vault: vault, mode: .switchStorage) { showSwitch = false }
                .privacyCover()
        }
        .confirmSheet(
            isPresented: $confirmOldICloud, systemImage: "exclamationmark.triangle.fill",
            title: "Delete the vault in iCloud",
            message: "Enclave Link is turned off on devices that still sync with iCloud. The vault stays on them.",
            actions: [ConfirmAction(title: "Delete the vault in iCloud", role: .destructive, action: removeOldICloud)]
        )
        .sheet(isPresented: $showRotate) {
            RotateRecoveryFlow(vault: vault) {
                showRotate = false
                link.dismissNotice(.recoveryKeyLost)
            }
            .privacyCover()
        }
        .sheet(isPresented: $showTurnOffEverywhere) {
            TurnOffEverywhereFlow(vault: vault) { showTurnOffEverywhere = false }
                .privacyCover()
        }
        .manageSubscriptionsSheet(isPresented: $showManage)
        .onChange(of: showManage) { _, shown in
            if !shown { Task { await purchases.refresh() } }
        }
        .confirmSheet(
            isPresented: $confirmTurnOff, systemImage: "exclamationmark.triangle.fill",
            title: "Turn off Enclave Link?", actions: turnOffActions
        )
        .alert(
            "Enclave Link",
            isPresented: Binding(get: { errorMessage != nil }, set: { if !$0 { errorMessage = nil } })
        ) {
            Button("OK") {}
        } message: {
            Text(errorMessage ?? "")
        }
        .task { await purchases.load() }
        .task { if !link.isOn { await link.checkRemote() } }
    }

    private func removeOldICloud() {
        removingOld = true
        Task {
            defer { removingOld = false }
            do { try await link.removeOldICloudVault() } catch { errorMessage = VaultService.message(for: error) }
        }
    }

    private func reconnect() {
        reconnecting = true
        Task {
            defer { reconnecting = false }
            do {
                try await link.enable()
            } catch {
                errorMessage = VaultService.message(for: error)
            }
        }
    }

    // MARK: Not on

    private var salesPage: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                hero
                LazyVGrid(columns: columns, spacing: 12) {
                    ForEach(Array(Self.features.enumerated()), id: \.element.icon) { index, f in
                        FeatureCard(icon: f.icon, title: f.title, detail: f.detail, tile: Theme.linkGradient)
                            .revealOnAppear(order: index + 1)
                    }
                }
                // Fifth card: the whole width, below the two columns. True for iCloud and the server
                // (crypto §7.1); the other devices follow at their next sync.
                panicCard.revealOnAppear(order: Self.features.count + 1)
                VStack(spacing: 0) {
                    infoLink("Storage locations compared", .linkCloud)
                    Divider().padding(.leading, 16)
                    serverGuideLink
                }
                .background(.background.secondary, in: .rect(cornerRadius: 16))
            }
            .padding()
            .frame(maxWidth: 520)
            .frame(maxWidth: .infinity)
        }
        .safeAreaInset(edge: .bottom) { callToAction }
    }

    /// A panic password from an earlier version reaches this device only: until it is set again,
    /// the card says so and leads to the page that does it.
    @ViewBuilder private var panicCard: some View {
        if vault.duressIsOutdated {
            NavigationLink(value: SettingsView.Route.linkDuress) {
                FeatureCard(
                    icon: "flame.fill", title: "Panic password",
                    detail: "The current panic password destroys only the vault on this device.",
                    isPremium: true, tile: Theme.linkGradient
                )
                // Beside the title; the corner belongs to the Premium badge.
                .overlay(alignment: .trailing) {
                    Image(systemName: "chevron.right")
                        .font(.footnote.weight(.semibold))
                        .foregroundStyle(.tertiary)
                        .padding(16)
                        .accessibilityHidden(true)
                }
                .contentShape(.rect)
            }
            .buttonStyle(.plain)
        } else {
            FeatureCard(
                icon: "flame.fill", title: "Panic password on all devices",
                detail: "Entered on the unlock screen, it destroys the vault on all devices.",
                isPremium: true, tile: Theme.linkGradient
            )
        }
    }

    private struct Feature {
        let icon: String
        let title: LocalizedStringResource
        let detail: LocalizedStringResource
    }

    private static let features: [Feature] = [
        Feature(
            icon: "eye.slash.fill", title: "Unreadable without the master password",
            detail: "Apple and Enclave Link Server receive all content only encrypted."),
        Feature(
            icon: "server.rack", title: "iCloud or your own server",
            detail: "You choose where the vault is stored."),
        Feature(
            icon: "ipad.and.iphone", title: "The same vault everywhere",
            detail: "Every device opens it with the master password."),
        Feature(
            icon: "person.crop.circle.badge.checkmark", title: "No extra account",
            detail: "No registration, no email address."),
    ]

    private let columns = [GridItem(.flexible(), spacing: 12), GridItem(.flexible(), spacing: 12)]

    /// Same hero as the Premium page: the app logo, here with the sync symbol on it.
    private var hero: some View {
        ShowcaseHero(
            gradient: Theme.linkGradient, title: Text(verbatim: "Enclave Link"),
            subtitle: Text("Your vault on all your devices."),
            badge: badge
        ) {
            LinkMark(size: 80)
        }
        .revealOnAppear()
    }

    /// "Active" while a subscription renews, "Trial until …" in the free trial, "Active until …"
    /// once it is cancelled, "Purchased" for Lifetime.
    private var badge: Label<Text, Image>? {
        guard purchases.hasPurchase, let plan = purchases.activePlan else { return nil }
        let text: Text
        if plan == .lifetime {
            text = Text("Purchased")
        } else if !purchases.willRenew, let end = purchases.periodEnd {
            text = Text("Active until \(end.formatted(date: .long, time: .omitted))")
        } else if purchases.inTrial, let end = purchases.periodEnd {
            text = Text("Trial until \(end.formatted(date: .long, time: .omitted))")
        } else {
            text = Text("Active")
        }
        return Label { text } icon: { Image(systemName: "checkmark.seal.fill") }
    }

    private func infoLink(_ title: LocalizedStringKey, _ route: SettingsView.Route) -> some View {
        NavigationLink(value: route) {
            HStack {
                Text(title).foregroundStyle(Theme.ink)
                Spacer()
                Image(systemName: "chevron.right")
                    .font(.footnote.weight(.semibold))
                    .foregroundStyle(.tertiary)
                    .accessibilityHidden(true)
            }
            .padding(16)
            .contentShape(.rect)
        }
        .buttonStyle(.plain)
    }

    /// The guide is on the website, in German or English.
    private static var serverGuide: URL {
        AboutView.Site.base.appending(path: "\(AboutView.Site.language)/link-server")
    }

    private var serverGuideLink: some View {
        Link(destination: Self.serverGuide) {
            HStack {
                Text("Guide: set up Enclave Link Server").foregroundStyle(Theme.ink)
                Spacer()
                Image(systemName: "arrow.up.forward")
                    .font(.footnote.weight(.semibold))
                    .foregroundStyle(.tertiary)
                    .accessibilityHidden(true)
            }
            .padding(16)
            .contentShape(.rect)
        }
        .buttonStyle(.plain)
    }

    /// Demo screenshots leave out the store diagnostics of the dev app and the sandbox prices,
    /// whose storefront does not follow the screenshot language.
    private static var hidesDevDiagnostics: Bool {
        #if DEBUG
            DemoMode.isRequested
        #else
            false
        #endif
    }

    private var callToAction: some View {
        VStack(spacing: 10) {
            if purchases.hasLink, link.remoteMatchesLocal {
                // Same vault in iCloud (e.g. after a restore): nothing to choose, one tap.
                Button(action: reconnect) {
                    Group {
                        if reconnecting { ProgressView() } else { Text("Reconnect Enclave Link") }
                    }
                    .frame(maxWidth: .infinity)
                }
                .buttonStyle(.glassProminent)
                .foregroundStyle(Theme.onAccent)
                .controlSize(.large)
                .disabled(reconnecting)
                Text("This vault is already in iCloud.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                Button("Choose other storage") { showSetup = true }
                    .font(.footnote)
                    .disabled(reconnecting)
            } else if purchases.hasLink, let onNeedsVault {
                // A vault in iCloud comes first, so nobody starts a second one by mistake.
                let inCloud = link.remoteHasVault == true
                Button {
                    if inCloud, let onOpenExisting { onOpenExisting() } else { onNeedsVault("link-new-vault") }
                } label: {
                    Text(inCloud ? "Open with Enclave Link" : "Set up vault").frame(maxWidth: .infinity)
                }
                .zoomSource("link-new-vault")
                .buttonStyle(.glassProminent)
                .foregroundStyle(Theme.onAccent)
                .controlSize(.large)
            } else if purchases.hasLink {
                Button { showSetup = true } label: {
                    Text("Set up Enclave Link").frame(maxWidth: .infinity)
                }
                .zoomSource("link-setup")
                .buttonStyle(.glassProminent)
                .foregroundStyle(Theme.onAccent)
                .controlSize(.large)
            } else {
                Button { showPlans = true } label: {
                    Group {
                        if let trial = purchases.yearlyTrial {
                            Text("Try \(trial.formatted()) for free")
                        } else {
                            Text("Buy Enclave Link")
                        }
                    }
                    .frame(maxWidth: .infinity)
                }
                .zoomSource("link-plans")
                .buttonStyle(.glassProminent)
                .foregroundStyle(Theme.onAccent)
                .controlSize(.large)
                if let monthly = purchases.products[.monthly], let lifetime = purchases.products[.lifetime],
                   !Self.hidesDevDiagnostics {
                    Text("From \(monthly.displayPrice) a month or \(lifetime.displayPrice) once")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.center)
                }
                #if ZE_DEV
                    if let failure = purchases.loadFailure, !Self.hidesDevDiagnostics {
                        Text(verbatim: failure)
                            .font(.caption2.monospaced())
                            .foregroundStyle(.secondary)
                            .multilineTextAlignment(.center)
                            .textSelection(.enabled)
                    }
                #endif
                if flow.pending {
                    Text("Waiting for approval.").font(.caption).multilineTextAlignment(.center)
                }
                if let message = flow.message {
                    Text(message).font(.caption).foregroundStyle(.red).multilineTextAlignment(.center)
                }
                Button("Restore purchases") { Task { _ = await flow.restore(purchases: purchases) } }
                    .font(.footnote)
                    .disabled(flow.busy)
            }
        }
        .padding(16)
        .frame(maxWidth: 520)
        .glassEffect(.regular, in: .rect(cornerRadius: 28))
        .padding(.horizontal)
        .padding(.bottom, 8)
    }

    // MARK: On

    private var attentions: [LinkAttention] {
        LinkAttention.current(link: link, purchases: purchases)
    }

    private var activePage: some View {
        Form {
            Section {
                hero
                    .listRowInsets(EdgeInsets())
                    .listRowBackground(Color.clear)
            }
            if link.pauseReason == .dataMissing {
                Section { card(onServer ? .serverDataMissing : .dataMissing) }
            } else {
                Section { statusCard } footer: {
                    Text(
                        onServer
                            ? "Zero Enclave syncs with the server while the app is open."
                            : "Zero Enclave syncs while the app is open. iCloud finishes uploads in the background.")
                }
            }
            ForEach(attentions.filter { $0 != .dataMissing && $0 != .serverDataMissing }) { item in
                Section { card(item) }
            }
            if vault.duressIsOutdated {
                Section {
                    NavigationLink(value: SettingsView.Route.linkDuress) {
                        Notice(verbatim: DuressView.outdatedText, tone: .warning)
                    }
                }
            }
            Section("Storage") {
                HStack(spacing: 14) {
                    Image(systemName: onServer ? "server.rack" : "icloud.fill")
                        .foregroundStyle(Theme.mint)
                        .frame(width: 28)
                        .accessibilityHidden(true)
                    if onServer {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(verbatim: "Enclave Link Server")
                            if let address = link.serverAddress, let host = URL(string: address)?.host() {
                                Text(verbatim: host).font(.subheadline).foregroundStyle(.secondary)
                            }
                        }
                    } else {
                        Text(verbatim: "iCloud")
                        Spacer()
                        Text("Active").foregroundStyle(.secondary)
                    }
                }
                .accessibilityElement(children: .combine)
                if onServer {
                    if let fingerprint = link.serverFingerprint {
                        LabeledContent("Server fingerprint") {
                            Text(verbatim: fingerprint).font(.footnote.monospaced()).textSelection(.enabled)
                        }
                    }
                    Toggle("Sync over mobile data", isOn: $syncsOverCellular)
                        .onChange(of: syncsOverCellular) { link.serverSettingsChanged() }
                }
                if vault.isMainVault, link.isEntitled, link.isActive {
                    Button(onServer ? "Switch to iCloud…" : "Switch to Enclave Link Server…") { showSwitch = true }
                        .disabled(link.percent < 100)
                }
            }
            if onServer, link.hasOldICloudVault, vault.isMainVault {
                Section {
                    Button("Delete the vault in iCloud…", role: .destructive) { confirmOldICloud = true }
                        .disabled(removingOld || !link.isActive || link.percent < 100)
                } footer: {
                    Text("The vault is still in iCloud. It can be deleted once everything is on the server.")
                }
            }
            if !devices.isEmpty {
                Section("Devices") {
                    ForEach(Array(devices.enumerated()), id: \.offset) { _, device in
                        deviceRow(device)
                    }
                    if onServer, vault.isMainVault, link.isEntitled {
                        Button("Add device") { showAddDevice = true }
                    }
                }
            }
            planSection
            Section {
                NavigationLink(value: SettingsView.Route.linkCloud) {
                    Text("Storage locations compared")
                }
            }
            Section {
                Button("Turn off Enclave Link…", role: .destructive) { confirmTurnOff = true }
            }
        }
        .task(id: link.lastSynced) {
            devices = LinkService.listed(await link.devices())
            let loaded = await link.syncedCounts()
            withAnimation { counts = loaded }
        }
        .sheet(isPresented: $showAddDevice) {
            AddDeviceView(vault: vault) { showAddDevice = false }
                .privacyCover()
        }
        // Only the open app uploads to a server: neither display nor vault may lock meanwhile.
        .task(id: uploadsToServer) {
            guard uploadsToServer else { return }
            UIApplication.shared.isIdleTimerDisabled = true
            defer { UIApplication.shared.isIdleTimerDisabled = false }
            while !Task.isCancelled {
                vault.noteActivity()
                try? await Task.sleep(for: .seconds(20))
            }
        }
    }

    private var onServer: Bool { link.storage == .server }
    private var uploadsToServer: Bool { onServer && link.isActive && link.isEntitled && link.percent < 100 }

    private func card(_ item: LinkAttention) -> some View {
        LinkAttentionCard(
            item: item, onAction: perform,
            onDismiss: item.notice.map { notice in { link.dismissNotice(notice) } })
    }

    private var statusCard: some View {
        let percent = Int(link.shownPercent)
        let syncing = link.isEntitled && (link.status == .joining || (link.isActive && percent < 100))
        return VStack(spacing: 8) {
            // Only the sync arrows turn; the checkmark stays still.
            Image(systemName: statusSymbol)
                .font(.system(size: 40))
                .foregroundStyle(Theme.mint)
                .symbolEffect(.rotate, isActive: syncing && statusSymbol == "arrow.triangle.2.circlepath")
                .id(statusSymbol)
                .accessibilityHidden(true)
            Text(statusTitle).font(.title3.bold()).multilineTextAlignment(.center)
            if let counts, link.isEntitled {
                HStack(spacing: 0) {
                    stat(counts.photos, "Photos")
                    stat(counts.videos, "Videos")
                    stat(counts.documents, "Documents")
                }
                .padding(.vertical, 4)
            }
            if let lastSynced = link.lastSynced {
                Text("Last synced \(lastSynced.formatted(.relative(presentation: .named, unitsStyle: .wide)))")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            }
            if syncing {
                ProgressView(value: Double(percent), total: 100)
                    .accessibilityLabel(statusTitle)
            }
        }
        .frame(maxWidth: .infinity)
        .padding(.vertical, 8)
        .accessibilityElement(children: .combine)
    }

    /// One figure of the open vault in iCloud: number above, kind below.
    private func stat(_ value: Int, _ label: LocalizedStringKey) -> some View {
        VStack(spacing: 2) {
            Text(value, format: .number)
                .font(.title2.weight(.semibold))
                .monospacedDigit()
                .contentTransition(.numericText())
            Text(label).font(.caption).foregroundStyle(.secondary)
        }
        .frame(maxWidth: .infinity)
    }

    private var statusSymbol: String {
        if !link.isEntitled { return "pause.circle.fill" }
        return switch link.status {
        case .active: link.shownPercent < 100 ? "arrow.triangle.2.circlepath" : "checkmark.circle.fill"
        case .joining: "arrow.triangle.2.circlepath"
        case .paused(.busy) where !onServer: "icloud.fill"
        case .paused(.unavailable) where onServer: "server.rack"
        default: "pause.circle.fill"
        }
    }

    private var statusTitle: LocalizedStringKey {
        let percent = Int(link.shownPercent)
        // Without a valid purchase nothing syncs, whatever the last state was.
        if !link.isEntitled { return "Paused" }
        switch link.status {
        case .active: return percent < 100 ? "Syncing… \(percent) %" : "Up to date"
        case .joining: return "Loading the vault… \(percent) %"
        case .paused(.busy): return onServer ? "Waiting for the server" : "Waiting for iCloud"
        case .paused(.unavailable) where onServer:
            return link.waitsForWiFi ? "Waiting for Wi-Fi" : "Waiting for the server"
        case .paused, .off: return "Paused"
        }
    }

    private func deviceRow(_ device: LinkDeviceInfo) -> some View {
        HStack(spacing: 14) {
            Image(systemName: device.model == "iPad" ? "ipad" : "iphone.gen3")
                .foregroundStyle(Theme.mint)
                .frame(width: 28)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                Text(verbatim: (device.thisDevice ? link.deviceName : nil) ?? device.name ?? device.model)
                if device.thisDevice {
                    Text("This device").font(.subheadline).foregroundStyle(.secondary)
                } else {
                    let date = Date(timeIntervalSince1970: Double(device.lastActiveMs) / 1000)
                    Text("Last active \(date.formatted(.relative(presentation: .named, unitsStyle: .wide)))")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                }
            }
            if device.thisDevice, let fingerprint = link.deviceFingerprint {
                Spacer(minLength: 8)
                Text(verbatim: fingerprint)
                    .font(.footnote.monospaced())
                    .foregroundStyle(.secondary)
                    .accessibilityLabel(Text("Fingerprint \(fingerprint)"))
            }
        }
        .accessibilityElement(children: .combine)
    }

    @ViewBuilder private var planSection: some View {
        if let plan = purchases.activePlan {
            Section {
                HStack {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Plan")
                        if plan != .lifetime, let end = purchases.periodEnd {
                            let date = end.formatted(date: .abbreviated, time: .omitted)
                            if purchases.willRenew, let next = purchases.nextPlan {
                                // Apple switches to the cheaper plan at the end of the period.
                                Text("Changes to \(Text(LinkPlanPicker.title(next))) on \(date)")
                                    .font(.subheadline).foregroundStyle(.secondary)
                            } else if purchases.willRenew, purchases.inTrial {
                                Text("Trial until \(date)").font(.subheadline).foregroundStyle(.secondary)
                            } else if purchases.willRenew {
                                Text("Renews on \(date)").font(.subheadline).foregroundStyle(.secondary)
                            } else {
                                Text("Ends on \(date)").font(.subheadline).foregroundStyle(.secondary)
                            }
                        }
                    }
                    Spacer()
                    Text(LinkPlanPicker.title(plan)).foregroundStyle(.secondary)
                }
                .accessibilityElement(children: .combine)
                if plan != .lifetime {
                    // Yearly and monthly switch within the subscription group; Lifetime is bought
                    // next to it and the subscription is cancelled in Settings.
                    Button("Change plan") { showPlans = true }
                    Button("Manage subscription") { showManage = true }
                }
            }
        }
    }

    // MARK: Actions

    private func perform(_ action: LinkAttention.Action) {
        switch action {
        case .uploadAgain: Task { await link.uploadAgain() }
        case .turnOff: confirmTurnOff = true
        case .openNewVault: showOpenNew = true
        case .keepVault: Task { await link.keepLocalVault() }
        case .createRecoveryKey: showRotate = true
        case .manageSubscription: showManage = true
        case .plans: showPlans = true
        case .systemSettings:
            if let url = URL(string: UIApplication.openSettingsURLString) { openURL(url) }
        }
    }

    private var turnOffActions: [ConfirmAction] {
        var actions = [
            ConfirmAction(
                title: onServer ? "Turn off Enclave Link" : "On this device only",
                detail: "The vault stays here. Other devices keep syncing."
            ) { turnOffHere() }
        ]
        // Deleting the copy in iCloud is the main vault's call; on the own server the admin page does it.
        if vault.isMainVault, !onServer {
            actions.append(
                ConfirmAction(
                    title: "On all devices", role: .destructive,
                    detail: "The vault in iCloud is deleted. It stays on the devices."
                ) { showTurnOffEverywhere = true })
        }
        return actions
    }

    private func turnOffHere() {
        Task {
            do {
                try await link.disable(everywhere: false)
            } catch {
                errorMessage = VaultService.message(for: error)
            }
        }
    }
}

#endif
