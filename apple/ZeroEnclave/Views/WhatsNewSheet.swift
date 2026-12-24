import SwiftUI

/// Shown once after an update that brings something worth knowing. New users never see it:
/// onboarding marks the current release as seen.
enum WhatsNew {
    /// Release whose news the sheet shows.
    static let version = "2026.12.4"
    static let key = "whatsNewSeen"

    static func shouldShow(_ defaults: UserDefaults = .standard) -> Bool {
        #if DEBUG
            if DemoMode.isRequested { return false }
        #endif
        return defaults.string(forKey: key) != version
    }

    static func markSeen(_ defaults: UserDefaults = .standard) {
        defaults.set(version, forKey: key)
    }
}

/// Swipeable pages, one per feature: a large preview drawn from app elements (follows language
/// and appearance), a title, one sentence and one action.
struct WhatsNewSheet: View {
    let onLink: () -> Void
    let onEncryption: () -> Void
    let onPremium: () -> Void

    @Environment(Entitlements.self) private var entitlements
    @Environment(\.dismiss) private var dismiss
    @State private var page = 0

    enum Page: CaseIterable { case server, documents, encryption, earlyBird }

    static func pages(canActivatePreRelease: Bool) -> [Page] {
        Page.allCases.filter { $0 != .earlyBird || canActivatePreRelease }
    }

    private var pages: [Page] { Self.pages(canActivatePreRelease: entitlements.canActivatePreRelease) }

    var body: some View {
        VStack(spacing: 0) {
            TabView(selection: $page) {
                ForEach(Array(pages.enumerated()), id: \.offset) { index, item in
                    content(item).tag(index)
                }
            }
            .tabViewStyle(.page(indexDisplayMode: .never))

            HStack(spacing: 8) {
                ForEach(pages.indices, id: \.self) { index in
                    Capsule()
                        .fill(index == page ? Theme.mint : Color.secondary.opacity(0.3))
                        .frame(width: index == page ? 22 : 8, height: 8)
                }
            }
            .animation(.snappy, value: page)
            .padding(.bottom, 16)
            .accessibilityHidden(true)

            Button {
                if page < pages.count - 1 {
                    withAnimation { page += 1 }
                } else {
                    dismiss()
                }
            } label: {
                Text(page < pages.count - 1 ? "Next" : "Done").frame(maxWidth: .infinity)
            }
            .buttonStyle(.glassProminent)
            .foregroundStyle(Theme.onAccent)
            .controlSize(.large)
            .padding(.horizontal, 24)
            .padding(.bottom, 8)
        }
        .overlay(alignment: .topTrailing) {
            Button("Close", systemImage: "xmark") { dismiss() }
                .labelStyle(.iconOnly)
                .buttonStyle(.glass)
                .padding(16)
        }
        .presentationDragIndicator(.hidden)
        .onDisappear { WhatsNew.markSeen() }
    }

    @ViewBuilder
    private func content(_ item: Page) -> some View {
        switch item {
        case .server:
            FeaturePage(
                badge: "New", title: "Enclave Link Server",
                text: "Enclave Link now also syncs through a server you run yourself.",
                action: "Show Enclave Link",
                gradient: [Color(red: 0.12, green: 0.22, blue: 0.36), Color(red: 0.33, green: 0.54, blue: 0.74)],
                perform: { dismiss(); onLink() }
            ) { PreviewCard { StoragePreview() } }
        case .documents:
            FeaturePage(
                badge: "New", title: "Notes and files",
                text: "Documents now stores notes and files of every type.",
                action: nil,
                gradient: [Color(red: 0.42, green: 0.24, blue: 0.10), Color(red: 0.80, green: 0.52, blue: 0.24)],
                perform: {}
            ) { PreviewCard { DocumentsPreview() } }
        case .encryption:
            FeaturePage(
                badge: "New", title: "Encryption",
                text: "A diagram shows which key opens what.",
                action: "Show Encryption",
                gradient: [Color(red: 0.05, green: 0.25, blue: 0.20), Theme.mint],
                perform: { dismiss(); onEncryption() }
            ) { PreviewCard { KeySchema() } }
        case .earlyBird:
            FeaturePage(
                badge: "Early Bird", title: "Premium free for 6 months",
                text: "Early Bird can be activated only until \(PreReleaseSource.earlyBirdLastDay).",
                action: "Activate", gradient: [Color(red: 0.35, green: 0.12, blue: 0.45), .pink],
                perform: { dismiss(); onPremium() }
            ) { EarlyBirdPreview() }
        }
    }
}

private struct FeaturePage<Preview: View>: View {
    let badge: LocalizedStringKey
    let title: LocalizedStringKey
    let text: LocalizedStringKey
    let action: LocalizedStringKey?
    let gradient: [Color]
    let perform: () -> Void
    @ViewBuilder let preview: Preview

    @State private var shown = false
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        VStack(spacing: 22) {
            ZStack {
                LinearGradient(colors: gradient, startPoint: .topLeading, endPoint: .bottomTrailing)
                preview
                    .scaleEffect(shown || reduceMotion ? 1 : 0.92)
                    .offset(y: shown || reduceMotion ? 0 : 40)
                    .opacity(shown || reduceMotion ? 1 : 0)
            }
            .frame(maxHeight: .infinity)
            .clipShape(UnevenRoundedRectangle(bottomLeadingRadius: 36, bottomTrailingRadius: 36))
            .ignoresSafeArea(edges: .top)

            VStack(spacing: 10) {
                Text(badge)
                    .font(.footnote.weight(.semibold))
                    .foregroundStyle(gradient.last ?? Theme.mint)
                Text(title)
                    .font(.largeTitle.bold())
                    .multilineTextAlignment(.center)
                    .minimumScaleFactor(0.7)
                    .lineLimit(2)
                Text(text)
                    .font(.body)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                    .fixedSize(horizontal: false, vertical: true)
                if let action {
                    Button(action, action: perform)
                        .font(.body.weight(.semibold))
                        .foregroundStyle(Theme.mint)
                        .padding(.top, 4)
                }
            }
            .padding(.horizontal, 28)
            .padding(.bottom, 12)
        }
        .onAppear { withAnimation(.spring(duration: 0.6, bounce: 0.25)) { shown = true } }
    }
}

/// Part of a page of the app on a card, as large as the coloured area allows. Drawn, so it never
/// shows an old state of the app. A picture: it does not grow with the text and is not read out.
struct PreviewCard<Content: View>: View {
    @ViewBuilder let content: Content

    @State private var size = CGSize(width: Self.width, height: 360)

    private static var width: CGFloat { 362 }

    var body: some View {
        GeometryReader { area in
            // Room for the close button above and for the round corners below.
            let scale = min(1, (area.size.width - 48) / size.width, max(0.1, (area.size.height - 88) / size.height))
            content
                .padding(16)
                .frame(width: Self.width)
                .background {
                    // Shadow of the card only, not of what is on it.
                    RoundedRectangle(cornerRadius: 28)
                        .fill(Color(.systemBackground))
                        .shadow(color: .black.opacity(0.3), radius: 24, y: 14)
                }
                .onGeometryChange(for: CGSize.self) { $0.size } action: { size = $0 }
                .scaleEffect(scale)
                .position(x: area.size.width / 2, y: area.size.height / 2 + 16)
        }
        .dynamicTypeSize(.large)
        .allowsHitTesting(false)
        .accessibilityHidden(true)
    }
}

/// The choice of the storage from the setup of Enclave Link, with the own server picked.
struct StoragePreview: View {
    var body: some View {
        VStack(spacing: 10) {
            Image(systemName: "externaldrive.connected.to.line.below.fill")
                .font(.system(size: 44))
                .foregroundStyle(Theme.mint)
            Text("Choose storage").font(.title2.bold()).padding(.bottom, 6)
            OptionLabel(
                isSelected: false, title: Text(verbatim: "iCloud"),
                detail: "Uses the iCloud storage of your Apple Account.")
            OptionLabel(
                isSelected: true, title: Text(verbatim: "Enclave Link Server"),
                detail: "Your own hosted server for your photos and documents.")
        }
        .padding(.vertical, 8)
    }
}

/// Three rows as in Documents, with made-up names.
struct DocumentsPreview: View {
    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Documents").font(.title2.bold()).padding(.bottom, 4)
            row("note.text", Text("Shopping list"), Text(verbatim: Self.day(0)))
            Divider().padding(.leading, 56)
            row("doc.text", Text("Lease agreement"), Text("\(Self.day(2)) · \(4) pages"))
            Divider().padding(.leading, 56)
            row(
                StoredFile.symbol(for: "Backup.zip"), Text(verbatim: "Backup.zip"),
                Text(verbatim: "\(Self.day(5)) · \(UInt64(48_200_000).formatted(.byteCount(style: .file)))"))
        }
        .padding(.vertical, 4)
    }

    private static func day(_ ago: Double) -> String {
        Date(timeIntervalSinceNow: -ago * 86_400).formatted(date: .abbreviated, time: .omitted)
    }

    /// Looks like `DocumentRow`, which needs an item of an open vault.
    private func row(_ symbol: String, _ title: Text, _ detail: Text) -> some View {
        HStack(spacing: 12) {
            Image(systemName: symbol)
                .foregroundStyle(.secondary)
                .frame(width: 44, height: 58)
                .background(Color.secondary.opacity(0.12), in: .rect(cornerRadius: 6))
                .overlay { RoundedRectangle(cornerRadius: 6).stroke(.separator, lineWidth: 0.5) }
            VStack(alignment: .leading, spacing: 3) {
                title.font(.body)
                detail.font(.footnote).foregroundStyle(.secondary)
            }
            Spacer(minLength: 0)
        }
    }
}

private struct EarlyBirdPreview: View {
    var body: some View {
        VStack(spacing: 10) {
            Image(systemName: "gift.fill").font(.system(size: 64)).foregroundStyle(.white)
            Text("6").font(.system(size: 96, weight: .heavy, design: .rounded)).foregroundStyle(.white)
            Text("months of Premium").font(.title3.weight(.semibold)).foregroundStyle(.white.opacity(0.9))
        }
        .shadow(color: .black.opacity(0.25), radius: 16, y: 8)
    }
}
