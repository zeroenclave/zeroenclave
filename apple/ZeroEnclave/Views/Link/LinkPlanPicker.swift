import StoreKit
import SwiftUI

#if ZE_LINK

/// Progress and messages of buying or restoring Enclave Link; shared by the picker and the page.
@MainActor
@Observable
final class LinkPurchaseFlow {
    private(set) var busy = false
    private(set) var pending = false
    private(set) var message: String?

    /// True once the plan is bought.
    func buy(_ plan: LinkPurchases.Plan, purchases: LinkPurchases) async -> Bool {
        busy = true
        pending = false
        message = nil
        defer { busy = false }
        do {
            switch try await purchases.purchase(plan) {
            case .purchased: return true
            case .pending: pending = true
            case .cancelled: break
            }
        } catch {
            message = error.localizedDescription
        }
        return false
    }

    /// True if a purchase was found.
    func restore(purchases: LinkPurchases) async -> Bool {
        busy = true
        pending = false
        message = nil
        defer { busy = false }
        do {
            try await purchases.restore()
            if !purchases.hasPurchase {
                message = String(localized: "No purchase found for this Apple Account.")
            }
        } catch StoreKitError.userCancelled {
        } catch {
            message = error.localizedDescription
        }
        return purchases.hasPurchase
    }

    func clear() {
        pending = false
        message = nil
    }
}

/// The app logo with the sync symbol on it; Enclave Link page and plan picker.
struct LinkMark: View {
    var size: CGFloat

    var body: some View {
        let badge = size * 0.375
        AppMark(size: size)
            .overlay(alignment: .bottomTrailing) {
                Image(systemName: "arrow.triangle.2.circlepath")
                    .font(.system(size: badge / 2, weight: .bold))
                    .foregroundStyle(.white)
                    .frame(width: badge, height: badge)
                    .background(Theme.linkGradient, in: .circle)
                    .overlay(Circle().strokeBorder(.white.opacity(0.8), lineWidth: 1.5))
                    .offset(x: size * 0.075, y: size * 0.075)
            }
            .accessibilityHidden(true)
    }
}

/// Plan picker (App Review 3.1.2): prices and periods large, auto-renewal notice, terms,
/// privacy and restore below. Prices come from StoreKit only.
struct LinkPlanPicker: View {
    /// What the plan is needed for, when that is not plain from where the picker was opened.
    var note: LocalizedStringKey?
    /// Called after a purchase or a restore that found one; the sheet is dismissed first.
    var onPurchased: () -> Void = {}

    static let termsURL = URL(string: "https://www.apple.com/legal/internet-services/itunes/dev/stdeula/")!

    @Environment(LinkPurchases.self) private var purchases
    @Environment(LinkService.self) private var link
    @Environment(RatingPrompt.self) private var rating: RatingPrompt?
    @Environment(\.dismiss) private var dismiss
    @State private var selected = LinkPurchases.Plan.yearly
    @State private var flow = LinkPurchaseFlow()
    @State private var redeeming = false
    @Environment(\.isLowScreen) private var isLow

    /// The free trial applies to the selected plan.
    private var trialSelected: Bool { selected == .yearly && purchases.yearlyTrial != nil && current == nil }

    /// The plan already bought; the picker then changes the plan.
    private var current: LinkPurchases.Plan? { purchases.hasPurchase ? purchases.activePlan : nil }

    /// A subscription stays after buying Lifetime until the user cancels it (concept §10.4).
    private var lifetimeOverSubscription: Bool {
        selected == .lifetime && (current == .yearly || current == .monthly)
    }

    var body: some View {
        ScrollView {
            VStack(spacing: isLow ? 9 : 14) {
                LinkMark(size: isLow ? 44 : 64)
                    .padding(.top, isLow ? 12 : 16)
                Text(current == nil ? "Choose a plan" : "Change plan")
                    .font(.title3.bold())
                if let note {
                    Text(note)
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.center)
                }
                VStack(spacing: isLow ? 8 : 10) {
                    ForEach(LinkPurchases.Plan.allCases) { plan in row(plan) }
                }
                if purchases.loadState == .unavailable {
                    VStack(spacing: 6) {
                        Text("The App Store is not reachable right now.").font(.subheadline)
                        Button("Try again") { Task { await purchases.load() } }
                            .font(.subheadline.weight(.semibold))
                    }
                }
                if lifetimeOverSubscription {
                    Label(
                        "Your subscription keeps running until you cancel it. Apple does not refund the remaining time automatically.",
                        systemImage: "info.circle"
                    )
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity, alignment: .leading)
                }
                Button {
                    Task { if await flow.buy(selected, purchases: purchases) { finish() } }
                } label: {
                    Group {
                        if flow.busy {
                            ProgressView()
                        } else if trialSelected, let trial = purchases.yearlyTrial {
                            Text("Try \(trial.formatted()) for free")
                        } else {
                            Text("Continue")
                        }
                    }
                    .frame(maxWidth: .infinity)
                }
                .buttonStyle(.glassProminent)
                .foregroundStyle(Theme.onAccent)
                .controlSize(.large)
                .disabled(flow.busy || purchases.products[selected] == nil || selected == current)
                if flow.pending {
                    Text("Waiting for approval.").font(.caption).multilineTextAlignment(.center)
                }
                if let message = flow.message {
                    Text(message).font(.caption).foregroundStyle(.red).multilineTextAlignment(.center)
                }
                footer
            }
            .padding(.horizontal, 20)
            .padding(.bottom, isLow ? 8 : 20)
            .frame(maxWidth: 520)
            .frame(maxWidth: .infinity)
        }
        .scrollBounceBehavior(.basedOnSize)
        .presentationDetents([.large])
        .presentationDragIndicator(.visible)
        // Closed without buying: no rating request today.
        .onDisappear { if !purchases.hasPurchase { rating?.pauseForToday() } }
        .offerCodeRedemption(isPresented: $redeeming) { _ in
            // Subscription codes too ("1 year free"); Link resumes at once.
            Task {
                await purchases.refresh()
                guard purchases.hasPurchase else { return }
                link.trigger()
                finish()
            }
        }
        .task {
            await purchases.load()
            // Start on another plan than the current one.
            if let current, selected == current { selected = current == .monthly ? .yearly : .lifetime }
        }
    }

    private func finish() {
        dismiss()
        onPurchased()
    }

    private func row(_ plan: LinkPurchases.Plan) -> some View {
        let isSelected = selected == plan
        let price = purchases.products[plan]?.displayPrice
        return Button { selected = plan } label: {
            HStack(spacing: 12) {
                Image(systemName: isSelected ? "checkmark.circle.fill" : "circle")
                    .font(.title3)
                    .foregroundStyle(isSelected ? Theme.mint : .secondary)
                    .accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 4) {
                    Text(Self.title(plan)).font(.headline)
                    if plan == current {
                        Text("Current plan").font(.subheadline).foregroundStyle(.secondary)
                    } else {
                        subtitle(plan, price: price)
                    }
                }
                Spacer(minLength: 8)
                if plan != .lifetime { trailingPrice(plan, price: price) }
            }
            .padding(.horizontal, 14)
            .padding(.vertical, isLow ? 9 : 14)
            .frame(maxWidth: .infinity)
            .background(.background.secondary, in: .rect(cornerRadius: 16))
            .overlay {
                RoundedRectangle(cornerRadius: 16)
                    .strokeBorder(
                        isSelected ? AnyShapeStyle(Theme.mint) : AnyShapeStyle(.separator.opacity(0.6)),
                        lineWidth: isSelected ? 2 : 0.5)
            }
            .contentShape(.rect(cornerRadius: 16))
        }
        .buttonStyle(.plain)
        .accessibilityElement(children: .combine)
        .accessibilityAddTraits(isSelected ? [.isButton, .isSelected] : .isButton)
    }

    static func title(_ plan: LinkPurchases.Plan) -> LocalizedStringKey {
        switch plan {
        case .yearly: "Yearly"
        case .monthly: "Monthly"
        case .lifetime: "Lifetime"
        }
    }

    @ViewBuilder private func subtitle(_ plan: LinkPurchases.Plan, price: String?) -> some View {
        switch plan {
        case .yearly:
            if let percent = purchases.yearlySavingsPercent {
                Text("\(percent) % cheaper")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(Theme.mint)
                    .padding(.horizontal, 8)
                    .padding(.vertical, 2)
                    .background(Theme.mint.opacity(0.15), in: .capsule)
            }
            if current == nil, let trial = purchases.yearlyTrial {
                Text("\(trial.formatted()) free, then \(price ?? "–") per year")
                    .font(.subheadline.weight(.semibold))
            }
        case .monthly:
            Text("Cancel anytime").font(.subheadline).foregroundStyle(.secondary)
        case .lifetime:
            if let until = LinkPurchases.lifetimeLaunchPriceUntil() {
                Text("Launch price until \(until.formatted(.dateTime.day().month(.wide)))")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(Theme.mint)
                    .padding(.horizontal, 8)
                    .padding(.vertical, 2)
                    .background(Theme.mint.opacity(0.15), in: .capsule)
            }
            Text("\(price ?? "–") once, no subscription").font(.subheadline.weight(.semibold))
        }
    }

    @ViewBuilder private func trailingPrice(_ plan: LinkPurchases.Plan, price: String?) -> some View {
        let value = price ?? "–"
        if plan == .yearly {
            Text("\(value) per year").font(.headline)
        } else {
            Text("\(value) per month").font(.headline)
        }
    }

    private func legalLinks(separator: Bool) -> some View {
        let stack = separator ? AnyLayout(HStackLayout(spacing: 6)) : AnyLayout(VStackLayout(spacing: 6))
        return stack {
            Link("Terms of Use", destination: Self.termsURL)
            if separator { Text(verbatim: "·").foregroundStyle(.secondary) }
            Link("Privacy Policy", destination: AboutView.Site.privacy)
        }
        .font(.footnote)
    }

    private func storeButtons(horizontal: Bool) -> some View {
        let stack = horizontal ? AnyLayout(HStackLayout(spacing: 20)) : AnyLayout(VStackLayout(spacing: 6))
        return stack {
            Button("Restore purchases") {
                Task { if await flow.restore(purchases: purchases) { finish() } }
            }
            Button("Redeem code") { redeeming = true }
        }
        .font(.footnote)
        .disabled(flow.busy)
    }

    private var footer: some View {
        VStack(spacing: 8) {
            Group {
                if trialSelected, let price = purchases.products[.yearly]?.displayPrice {
                    Text("After the trial, renews automatically at \(price) per year. Cancel anytime in Settings.")
                } else if selected == .lifetime {
                    Text("One-time purchase, no subscription.")
                } else {
                    Text("Renews automatically. Cancel anytime in Settings.")
                }
            }
            .font(.caption)
            .foregroundStyle(.secondary)
            .multilineTextAlignment(.center)
            // Wraps below each other when the text size is large.
            ViewThatFits(in: .horizontal) {
                storeButtons(horizontal: true)
                storeButtons(horizontal: false)
            }
            ViewThatFits(in: .horizontal) {
                legalLinks(separator: true)
                legalLinks(separator: false)
            }
        }
        .padding(.top, 4)
    }
}

#endif
