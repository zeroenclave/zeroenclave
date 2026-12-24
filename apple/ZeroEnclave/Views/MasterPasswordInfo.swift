import SwiftUI

/// "About the master password": a row below the password that opens the explanation as a sheet.
struct MasterPasswordInfoRow: View {
    @State private var isPresented = false

    var body: some View {
        Button { isPresented = true } label: {
            HStack {
                Text("About the master password").multilineTextAlignment(.leading)
                Spacer(minLength: 8)
                Image(systemName: "chevron.right")
                    .font(.footnote.weight(.semibold))
                    .foregroundStyle(.secondary)
                    .accessibilityHidden(true)
            }
            .font(.subheadline)
            .foregroundStyle(.primary)
            .frame(minHeight: 44)
            .contentShape(.rect)
        }
        .buttonStyle(.plain)
        .sheet(isPresented: $isPresented) {
            MasterPasswordInfo()
                .privacyCover()
        }
    }
}

private struct MasterPasswordInfo: View {
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 24) {
                    block(
                        "Protection against attacks",
                        "Anyone with a copy of the vault, such as a backup, can try as many passwords as they like. A long password makes that hopeless."
                    )
                    block("Random words", "Five random words make a strong password and are easy to remember.")
                    block(
                        "Reset",
                        "The recovery key lets you set a new master password if you forget the current one. Without the password and the key, the data cannot be recovered.")
                }
                .padding(24)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            .scrollBounceBehavior(.basedOnSize)
            .navigationTitle("Master password")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") { dismiss() }
                }
            }
        }
        .presentationDetents([.medium, .large])
        // Opaque: the green button below would shine through the text.
        .presentationBackground(Theme.canvas)
    }

    private func block(_ title: LocalizedStringKey, _ text: LocalizedStringKey) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(title).font(.headline).accessibilityAddTraits(.isHeader)
            Text(text).font(.body)
        }
        .fixedSize(horizontal: false, vertical: true)
    }
}
