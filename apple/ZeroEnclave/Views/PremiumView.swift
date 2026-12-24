import SwiftUI

/// Premium sales page: what is included, what is coming (preview builds only) and what stays free.
struct PremiumView: View {
    /// Feature that asked for premium; its card is emphasized.
    var highlight: Feature?

    @Environment(Entitlements.self) private var entitlements
    @Environment(RatingPrompt.self) private var rating: RatingPrompt?

    static let available: [Feature] = [
        .albums, .documentFolders, .biometricUnlock, .intruderAlert, .multipleVaults, .backupExport, .duressPassword,
        .trashRestore, .themes,
    ]
    static let upcoming: [Feature] = []
    private static let free: [LocalizedStringKey] = [
        "Unlimited encrypted photos, videos and documents",
        "Restore backups",
        "Export single photos and documents",
        "Import, camera and scanner",
        "No ads, no tracking",
    ]

    private let columns = [GridItem(.flexible(), spacing: 12), GridItem(.flexible(), spacing: 12)]

    var body: some View {
        ScrollViewReader { proxy in
            ScrollView {
                VStack(alignment: .leading, spacing: 24) {
                    hero
                    if let highlight {
                        Text("\"\(String(localized: highlight.title))\" is part of Premium.")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                            .frame(maxWidth: .infinity)
                            .multilineTextAlignment(.center)
                    }
                    section("Included", features: Self.available, soon: false)
                    #if ZE_PREVIEW
                    if !Self.upcoming.isEmpty {
                        section("Coming soon", features: Self.upcoming, soon: true)
                    }
                    #endif
                    freeSection
                }
                .padding()
                .frame(maxWidth: 520)
                .frame(maxWidth: .infinity)
            }
            .task {
                guard let highlight else { return }
                try? await Task.sleep(for: .milliseconds(300))
                withAnimation { proxy.scrollTo(highlight, anchor: .center) }
            }
        }
        // Left without buying: no moment to ask for a rating.
        .onDisappear { if !entitlements.hasPurchase { rating?.holdBack() } }
        .navigationTitle("Premium")
        .navigationBarTitleDisplayMode(.inline)
        .safeAreaInset(edge: .bottom) { callToAction }
        // A showcase page: the tab bar would crowd the call to action.
        .toolbar(.hidden, for: .tabBar)
    }

    private var hero: some View {
        ShowcaseHero(
            gradient: Theme.premiumGradient,
            title: Text(verbatim: "Zero Enclave Premium"),
            subtitle: subtitle,
            badge: Label {
                statusText
            } icon: {
                Image(systemName: entitlements.hasPremium ? "checkmark.seal.fill" : "gift.fill")
            }
        ) {
            AppMark(size: 80)
        }
        .revealOnAppear()
    }

    private func section(_ title: LocalizedStringKey, features: [Feature], soon: Bool) -> some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(title)
                .font(.title3.bold())
            LazyVGrid(columns: columns, spacing: 12) {
                ForEach(Array(features.enumerated()), id: \.element) { index, feature in
                    FeatureCard(feature: feature, soon: soon, highlighted: feature == highlight)
                        .id(feature)
                        .revealOnAppear(order: index + 1)
                }
            }
        }
    }

    private var freeSection: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Always free")
                .font(.title3.bold())
            VStack(alignment: .leading, spacing: 12) {
                ForEach(Self.free.indices, id: \.self) { index in
                    Label {
                        Text(Self.free[index])
                    } icon: {
                        Image(systemName: "checkmark.circle.fill").foregroundStyle(Theme.mint)
                    }
                    .font(.subheadline)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(16)
            .background(.fill.tertiary, in: .rect(cornerRadius: 20))
        }
    }

    /// Early Birds see until when Premium is free; everyone else the one-time purchase.
    private var subtitle: Text {
        if !entitlements.hasPurchase, entitlements.preReleaseActive, let end = entitlements.preReleaseExpiry {
            return Text(
                "Early Bird: Premium is free until \(end.formatted(date: .long, time: .omitted)). After that a one-time purchase, no subscription."
            )
        }
        return entitlements.canActivatePreRelease
            ? Text("Early Bird: Premium free for 6 months after download. No subscription.")
            : Text("One-time purchase, no subscription.")
    }

    /// "Purchased", "Active until …", "Trial ended", "One-time purchase" or "Early Bird".
    private var statusText: Text {
        if entitlements.hasPurchase { return Text("Purchased") }
        if entitlements.preReleaseActive, let end = entitlements.preReleaseExpiry {
            return Text("Active until \(end.formatted(date: .long, time: .omitted))")
        }
        if entitlements.preReleaseExpired { return Text("Trial ended") }
        return entitlements.canActivatePreRelease ? Text("Early Bird") : Text("One-time purchase")
    }

    /// Before activation: the end of the free window if Apple's download date is known.
    private var trialNote: Text {
        if let end = entitlements.preReleaseExpiry {
            return Text("Free until \(end.formatted(date: .long, time: .omitted)), without a subscription.")
        }
        return Text("Free and without a subscription: 6 months for Early Birds.")
    }

    private var callToAction: some View {
        VStack(spacing: 8) {
            if entitlements.hasPurchase {
                Label("Premium is active", systemImage: "checkmark.seal.fill")
                    .font(.headline)
                    .foregroundStyle(Theme.mint)
                    .padding(.vertical, 4)
                Text("Thank you for supporting the project.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
            } else if entitlements.preReleaseActive {
                Label("Premium is active", systemImage: "checkmark.seal.fill")
                    .font(.headline)
                    .foregroundStyle(Theme.mint)
                    .padding(.vertical, 4)
                statusText
                    .font(.caption)
                    .foregroundStyle(.secondary)
            } else if entitlements.canActivatePreRelease {
                Button {
                    entitlements.activatePreRelease()
                } label: {
                    Label("Activate Premium", systemImage: "sparkles")
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.glassProminent)
                .foregroundStyle(Theme.onAccent)
                .controlSize(.large)
                trialNote
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
            } else if entitlements.sellsPremium {
                PurchasePanel(trialEnded: entitlements.preReleaseExpired)
            } else if entitlements.preReleaseExpired {
                Label("Trial ended", systemImage: "clock.badge.checkmark")
                    .font(.headline)
                    .padding(.vertical, 4)
                Text("Premium features are off. Your albums, folders, photos and documents stay visible.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
            } else {
                // Downloaded after the Early Bird cutoff, before purchases exist.
                Label("Early Bird has ended", systemImage: "clock")
                    .font(.headline)
                    .padding(.vertical, 4)
                Text(
                    "Early Bird ended on \(PreReleaseSource.earlyBirdLastDay). Premium will soon be available as a one-time purchase, without a subscription."
                )
                .font(.caption)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
            }
        }
        .padding(16)
        .frame(maxWidth: 520)
        .glassEffect(.regular, in: .rect(cornerRadius: 28))
        .padding(.horizontal)
        .padding(.bottom, 8)
    }
}

extension Feature {
    /// Name on the premium page.
    var title: LocalizedStringResource {
        switch self {
        case .duressPassword: "Panic password"
        case .biometricUnlock: "\(Biometry.current.name) and PIN"
        case .albums: "Albums"
        case .documentFolders: "Document folders"
        case .backupExport: "Encrypted backup"
        case .bulkExport: "Bulk export"
        case .multipleVaults: "Inner Enclave"
        case .intruderAlert: "Intruder photo"
        case .themes: "Themes & icons"
        case .sync: "Sync"
        case .trashRestore: "Restore from Trash"
        }
    }

    /// One-line description on the premium page.
    var detail: LocalizedStringResource {
        switch self {
        case .duressPassword: "Wipes the vault if you are forced to unlock it."
        case .biometricUnlock: "Unlock without the master password."
        case .albums: "Organize and hide photos behind a code."
        case .documentFolders: "Sort documents into folders."
        case .backupExport: "The whole vault in one encrypted file."
        case .bulkExport: "Export many items at once."
        case .multipleVaults: "A hidden vault only you know about."
        case .intruderAlert: "A photo of whoever enters a wrong code."
        case .themes: "Alternative app icons."
        case .sync: "Keep your devices in sync."
        case .trashRestore: "Get back what you deleted."
        }
    }

    var icon: String {
        switch self {
        case .duressPassword: "flame"
        case .biometricUnlock: Biometry.current.symbol
        case .albums: "rectangle.stack"
        case .documentFolders: "folder"
        case .backupExport: "externaldrive.fill"
        case .bulkExport: "square.and.arrow.up.on.square"
        case .multipleVaults: "lock.rectangle.stack"
        case .intruderAlert: "exclamationmark.shield"
        case .themes: "paintpalette"
        case .sync: "arrow.triangle.2.circlepath"
        case .trashRestore: "arrow.uturn.backward.circle"
        }
    }
}
