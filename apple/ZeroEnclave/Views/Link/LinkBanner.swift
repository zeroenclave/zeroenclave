import SwiftUI

#if ZE_LINK

/// Enclave Link row at the top of Settings: graphite banner with the sync status.
struct LinkBanner: View {
    @Environment(LinkService.self) private var link

    private var subtitle: LocalizedStringKey {
        let percent = Int(link.shownPercent)
        if link.isOn, !link.isEntitled { return "Paused" }
        switch link.status {
        case .off: return "Encrypted on all your devices"
        case .active: return percent >= 100 ? "Up to date" : "Syncing… \(percent) %"
        case .joining: return "Loading the vault… \(percent) %"
        case .paused: return "Paused"
        }
    }

    var body: some View {
        Section {
            ZStack {
                NavigationLink(value: SettingsView.Route.link) { EmptyView() }.opacity(0)
                HStack(spacing: 12) {
                    Image(systemName: "arrow.triangle.2.circlepath")
                        .font(.title2)
                        .frame(width: SettingsView.bannerIconWidth)
                        .accessibilityHidden(true)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(verbatim: "Enclave Link").font(.headline)
                        Text(subtitle)
                            .font(.subheadline)
                            .opacity(0.85)
                    }
                    Spacer()
                    Image(systemName: "chevron.right")
                        .font(.footnote.weight(.semibold))
                        .opacity(0.7)
                        .accessibilityHidden(true)
                }
                .foregroundStyle(.white)
                .padding(.vertical, 6)
            }
            .accessibilityElement(children: .combine)
            .accessibilityAddTraits(.isButton)
            .listRowBackground(Theme.linkGradient)
        }
    }
}

/// Top of All Photos for someone who uses the vault and does not have Enclave Link. Stays until it is
/// closed; `RatingPrompt.showsLinkCard` decides.
struct LinkCard: View {
    static let zoomID = "link-card"

    let vault: VaultService
    /// Items in the vault, without trash and intruder photos.
    let items: Int
    /// Setting Link up must not run alongside an import.
    let isImporting: Bool

    @Environment(LinkService.self) private var link
    @Environment(LinkPurchases.self) private var purchases

    private var isShown: Bool {
        vault.rating.showsLinkCard(
            .init(
                isMainVault: vault.isMainVault, items: items, isPurchaseKnown: purchases.isPurchaseKnown,
                hasLink: purchases.hasLink, isLinkOn: link.isOn,
                hasOtherNotice: vault.holdsBackLinkCard() || vault.intruderReport != nil || !link.notices.isEmpty))
    }

    var body: some View {
        if isShown {
            NavigationLink(value: SettingsView.Route.link) {
                ReminderCard(
                    symbol: "arrow.triangle.2.circlepath", tint: Theme.mint, title: "The same security on all devices",
                    detail: "Enclave Link syncs the encrypted vault.", isClosable: true)
            }
            .buttonStyle(.plain)
            .disabled(isImporting)
            .accessibilityElement(children: .combine)
            .zoomSource(Self.zoomID)
            // Next to the card for VoiceOver, not a part of it.
            .overlay(alignment: .trailing) {
                Button { withAnimation { vault.rating.closeLinkCard() } } label: {
                    Image(systemName: "xmark")
                        .font(.footnote.weight(.semibold))
                        .foregroundStyle(.secondary)
                        .frame(width: 44, height: 44)
                        .contentShape(.rect)
                }
                .buttonStyle(.plain)
                .accessibilityLabel("Close")
            }
            .padding(.horizontal)
            .padding(.bottom, 8)
            .onAppear { vault.rating.linkCardShown() }
        }
    }
}

/// Top of All Photos while a joined vault loads: the gallery is usable, photos appear as they arrive.
struct LinkLoadingCard: View {
    @Environment(LinkService.self) private var link

    var body: some View {
        if link.status == .joining {
            let percent = Int(link.shownPercent)
            HStack(spacing: 12) {
                Image(systemName: "arrow.triangle.2.circlepath")
                    .font(.title3)
                    .foregroundStyle(Theme.mint)
                    .accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 6) {
                    Text("Loading the vault… \(percent) %").font(.subheadline.weight(.semibold))
                    Text("Photos appear as they arrive.").font(.caption).foregroundStyle(.secondary)
                    ProgressView(value: Double(percent), total: 100)
                }
            }
            .padding(14)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(.background.secondary, in: .rect(cornerRadius: 16))
            .padding(.horizontal)
            .padding(.bottom, 8)
            .accessibilityElement(children: .combine)
        }
    }
}

#endif
