import StoreKit
import SwiftUI

/// Buy, restore and redeem for the one-time premium purchase, at the bottom of the premium page.
struct PurchasePanel: View {
    /// The Early Bird trial ran out; said above the button.
    var trialEnded = false

    @Environment(Entitlements.self) private var entitlements
    @Environment(\.purchase) private var purchase
    @State private var busy = false
    @State private var pending = false
    @State private var message: String?
    @State private var redeeming = false
    #if ZE_LINK
        @Environment(LinkPurchases.self) private var linkPurchases
    #endif

    var body: some View {
        VStack(spacing: 10) {
            if trialEnded {
                Text("Your Early Bird trial has ended. Your albums, folders, photos and documents stay visible.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
            }
            buyButton
            if pending {
                Text("Waiting for approval.")
                    .font(.caption)
                    .multilineTextAlignment(.center)
            }
            if let message {
                Text(message)
                    .font(.caption)
                    .foregroundStyle(.red)
                    .multilineTextAlignment(.center)
            }
            HStack(spacing: 20) {
                Button("Restore purchases") { Task { await restore() } }
                Button("Redeem code") { redeeming = true }
            }
            .font(.footnote)
            .disabled(busy)
            Text("One-time purchase, no subscription.")
                .font(.caption2)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
        }
        .task { await entitlements.loadProduct() }
        .offerCodeRedemption(isPresented: $redeeming) { _ in
            Task {
                await entitlements.refreshPurchases()
                // The same sheet redeems Enclave Link codes.
                #if ZE_LINK
                    await linkPurchases.refresh()
                #endif
            }
        }
    }

    @ViewBuilder private var buyButton: some View {
        switch entitlements.premiumProduct {
        case .available(let product):
            Button {
                Task { await buy(product) }
            } label: {
                Group {
                    if busy {
                        ProgressView()
                    } else {
                        Label("Buy Premium · \(product.displayPrice)", systemImage: "sparkles")
                    }
                }
                .frame(maxWidth: .infinity)
            }
            .buttonStyle(.glassProminent)
            .foregroundStyle(Theme.onAccent)
            .controlSize(.large)
            .disabled(busy)
        case .loading:
            ProgressView()
                .frame(maxWidth: .infinity, minHeight: 44)
        case .unavailable:
            VStack(spacing: 6) {
                Text("The App Store is not reachable right now.")
                    .font(.subheadline)
                Button("Try again") { Task { await entitlements.loadProduct() } }
                    .font(.subheadline.weight(.semibold))
                #if ZE_DEV
                    if let failure = entitlements.productLoadFailure {
                        Text(verbatim: failure)
                            .font(.caption2.monospaced())
                            .foregroundStyle(.secondary)
                            .multilineTextAlignment(.center)
                            .textSelection(.enabled)
                    }
                #endif
            }
            .frame(maxWidth: .infinity, minHeight: 44)
        }
    }

    private func buy(_ product: Product) async {
        busy = true
        message = nil
        defer { busy = false }
        do {
            pending = try await entitlements.complete(try await purchase(product)) == .pending
        } catch {
            message = error.localizedDescription
        }
    }

    private func restore() async {
        busy = true
        message = nil
        defer { busy = false }
        do {
            try await entitlements.restorePurchases()
            if !entitlements.hasPurchase {
                message = String(localized: "No purchase found for this Apple Account.")
            }
        } catch StoreKitError.userCancelled {
        } catch {
            message = error.localizedDescription
        }
    }
}
