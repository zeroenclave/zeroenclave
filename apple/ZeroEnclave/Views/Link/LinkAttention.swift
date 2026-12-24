import SwiftUI
import ZeroEnclaveCore

#if ZE_LINK

/// Something Enclave Link tells the user: a pause reason, a notice from the engine or a
/// purchase state. Shown as cards on the Link page; the important ones also once as an alert.
enum LinkAttention: Hashable, Identifiable {
    case iCloudOff, accountChanged, quotaExceeded, deviceFull, dataMissing, replaced, endedElsewhere
    case passwordChanged, recoveryKeyLost
    case billingIssue, subscriptionAfterLifetime, subscriptionEnded, notPurchased
    case serverFull, serverAlmostFull, serverDataMissing, serverReplaced, serverRevoked, localNetworkOff

    enum Action: Hashable {
        case uploadAgain, turnOff, openNewVault, keepVault
        case createRecoveryKey, manageSubscription, plans, systemSettings
    }

    struct Button: Identifiable {
        let title: LocalizedStringKey
        let action: Action
        var id: Action { action }
    }

    var id: Self { self }

    var title: LocalizedStringKey {
        switch self {
        case .iCloudOff: "iCloud is off"
        case .accountChanged: "Signed in with another Apple Account"
        case .quotaExceeded: "iCloud storage is full"
        case .deviceFull: "Device storage is full"
        case .dataMissing: "The data in iCloud is missing"
        case .replaced: "The vault in iCloud was replaced."
        case .endedElsewhere: "Enclave Link was turned off on another device."
        case .passwordChanged: "The master password was changed on another device."
        case .recoveryKeyLost: "The recovery key was renewed on another device. The key shown here is not valid."
        case .billingIssue: "Payment problem"
        case .subscriptionAfterLifetime: "The subscription is still active."
        case .subscriptionEnded: "The subscription has ended."
        case .notPurchased: "Enclave Link is not purchased with this Apple Account."
        case .serverFull: "The server is full"
        case .serverAlmostFull: "The server is almost full"
        case .serverDataMissing: "The data on the server is missing"
        case .serverReplaced: "The vault on the server was replaced."
        case .serverRevoked: "This device was removed from the server."
        case .localNetworkOff: "No access to the local network"
        }
    }

    var message: LocalizedStringKey? {
        switch self {
        // No public deep link reaches the iCloud settings; the path is the way there.
        case .iCloudOff: "Nothing syncs without iCloud. Settings → your name → iCloud."
        case .accountChanged: "Enclave Link is paused. The vault on this device stays as it is."
        case .quotaExceeded, .deviceFull, .serverFull: "Sync continues once there is space."
        case .dataMissing, .serverDataMissing: "The vault on this device is complete."
        case .endedElsewhere, .serverRevoked: "The vault stays on this device."
        case .serverAlmostFull: "Its storage cannot grow any further."
        case .localNetworkOff: "The server at home cannot be reached without it."
        case .passwordChanged: "From the next unlock on, the new one applies."
        case .billingIssue: "Enclave Link keeps syncing for now."
        case .subscriptionEnded: "Syncing is paused. Every device keeps the complete vault."
        case .replaced, .recoveryKeyLost, .subscriptionAfterLifetime, .notPurchased, .serverReplaced: nil
        }
    }

    var buttons: [Button] {
        switch self {
        case .iCloudOff: []
        case .dataMissing, .serverDataMissing:
            [Button(title: "Upload again", action: .uploadAgain), Button(title: "Turn off Enclave Link", action: .turnOff)]
        case .replaced, .serverReplaced:
            [Button(title: "Open the new vault", action: .openNewVault), Button(title: "Keep this vault", action: .keepVault)]
        case .recoveryKeyLost: [Button(title: "Create new recovery key", action: .createRecoveryKey)]
        case .subscriptionAfterLifetime, .billingIssue: [Button(title: "Manage subscription", action: .manageSubscription)]
        case .subscriptionEnded: [Button(title: "Renew subscription", action: .plans)]
        case .notPurchased: [Button(title: "Buy Enclave Link", action: .plans)]
        case .serverRevoked: [Button(title: "Turn off Enclave Link", action: .turnOff)]
        case .localNetworkOff: [Button(title: "Open Settings", action: .systemSettings)]
        case .accountChanged, .quotaExceeded, .deviceFull, .endedElsewhere, .passwordChanged, .serverFull,
            .serverAlmostFull:
            []
        }
    }

    var symbol: String {
        switch self {
        case .iCloudOff: "icloud.slash.fill"
        case .passwordChanged, .recoveryKeyLost: "key.fill"
        case .endedElsewhere: "info.circle.fill"
        default: "exclamationmark.triangle.fill"
        }
    }

    var tint: Color {
        switch self {
        case .passwordChanged, .endedElsewhere: .secondary
        default: .orange
        }
    }

    /// Also shown once as an alert from the unlocked UI.
    var isImportant: Bool {
        switch self {
        case .accountChanged, .quotaExceeded, .deviceFull, .dataMissing, .replaced, .endedElsewhere,
            .passwordChanged, .recoveryKeyLost, .billingIssue, .subscriptionEnded, .serverFull, .serverDataMissing, .serverReplaced,
            .serverRevoked:
            true
        default: false
        }
    }

    /// The engine notice behind it; dismissing the card clears it.
    var notice: LinkNotice? {
        switch self {
        case .endedElsewhere: .endedElsewhere
        case .passwordChanged: .passwordChangedElsewhere
        case .recoveryKeyLost: .recoveryKeyLost
        default: nil
        }
    }

    /// Everything that applies now, most urgent first.
    @MainActor static func current(link: LinkService, purchases: LinkPurchases) -> [LinkAttention] {
        var items: [LinkAttention] = []
        let onServer = link.storage == .server
        switch link.pauseReason {
        // Out of reach is normal for a server at home; the status says so.
        case .unavailable: if !onServer { items.append(.iCloudOff) }
        case .accountChanged: items.append(.accountChanged)
        case .quotaExceeded: items.append(onServer ? .serverFull : .quotaExceeded)
        case .deviceFull: items.append(.deviceFull)
        case .dataMissing: items.append(onServer ? .serverDataMissing : .dataMissing)
        case .replaced: items.append(onServer ? .serverReplaced : .replaced)
        case .endedElsewhere: items.append(.endedElsewhere)
        // With the main vault open the new key is found without asking; if not, it is another vault.
        case .keyChanged: if link.keyRenewalFailed { items.append(.serverReplaced) }
        case .revoked: items.append(.serverRevoked)
        case .busy, nil: break
        }
        if onServer, link.localNetworkDenied { items.append(.localNetworkOff) }
        if onServer, link.serverAlmostFull, !items.contains(.serverFull) { items.append(.serverAlmostFull) }
        if link.notices.contains(.endedElsewhere), !items.contains(.endedElsewhere) { items.append(.endedElsewhere) }
        if link.notices.contains(.passwordChangedElsewhere) { items.append(.passwordChanged) }
        if link.notices.contains(.recoveryKeyLost) { items.append(.recoveryKeyLost) }
        if link.isOn {
            if !purchases.hasLink {
                items.append(purchases.everPurchased ? .subscriptionEnded : .notPurchased)
            } else if purchases.billingIssue {
                items.append(.billingIssue)
            }
        }
        if purchases.subscriptionAfterLifetime { items.append(.subscriptionAfterLifetime) }
        return items
    }
}

/// Card of one attention item with its buttons.
struct LinkAttentionCard: View {
    let item: LinkAttention
    let onAction: (LinkAttention.Action) -> Void
    var onDismiss: (() -> Void)?

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            Image(systemName: item.symbol)
                .font(.title3)
                .foregroundStyle(item.tint)
                .frame(width: 28)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 6) {
                Text(item.title).font(.headline)
                if let message = item.message {
                    Text(message).font(.subheadline).foregroundStyle(.secondary)
                }
                ForEach(item.buttons) { button in
                    Button { onAction(button.action) } label: { Text(button.title) }
                        .buttonStyle(.borderless)
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(Theme.mint)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            if let onDismiss {
                Button(action: onDismiss) {
                    Image(systemName: "xmark.circle.fill").foregroundStyle(.tertiary)
                }
                .buttonStyle(.borderless)
                .accessibilityLabel("Close")
            }
        }
        .padding(.vertical, 4)
    }
}

/// Shows each important item once per session as an alert; the Link page has the details.
struct LinkAlertModifier: ViewModifier {
    let onOpen: () -> Void

    @Environment(LinkService.self) private var link
    @Environment(LinkPurchases.self) private var purchases
    @State private var seen = Set<LinkAttention>()
    @State private var presented: LinkAttention?

    private var pending: LinkAttention? {
        LinkAttention.current(link: link, purchases: purchases).first { $0.isImportant && !seen.contains($0) }
    }

    func body(content: Content) -> some View {
        content
            .onChange(of: pending, initial: true) { _, next in
                guard presented == nil, let next else { return }
                seen.insert(next)
                presented = next
            }
            .alert(
                presented?.title ?? LocalizedStringKey(""),
                isPresented: Binding(get: { presented != nil }, set: { if !$0 { presented = nil } }),
                presenting: presented
            ) { _ in
                Button("OK", role: .cancel) {}
                Button(action: onOpen) { Text(verbatim: "Enclave Link") }
            } message: { item in
                if let message = item.message { Text(message) }
            }
    }
}

#endif
