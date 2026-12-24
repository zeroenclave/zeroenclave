import SwiftUI

/// Export in a selection bar. From two items without Premium the symbol is grayed out with the
/// Premium badge next to it; a tap still runs `action`, which opens the Premium page.
struct BulkExportButton: View {
    let title: LocalizedStringKey
    let systemImage: String
    let accessibility: LocalizedStringKey
    let count: Int
    let action: () -> Void

    @Environment(Entitlements.self) private var entitlements

    private var needsPremium: Bool {
        BulkExporter.isLocked(count, for: entitlements)
    }

    var body: some View {
        Button(action: action) {
            if needsPremium {
                HStack(spacing: 6) {
                    Image(systemName: systemImage)
                        .foregroundStyle(.secondary)
                    PremiumBadge()
                }
            } else {
                Label(title, systemImage: systemImage)
            }
        }
        .accessibilityLabel(accessibility)
        .accessibilityValue(needsPremium ? Text("Premium feature") : Text(verbatim: ""))
    }
}
