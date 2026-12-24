import SwiftUI

/// Shown after an import; offers to delete the originals from the photo library.
struct ImportResultSheet: View {
    let summary: ImportCoordinator.Summary
    /// The originals could not be deleted.
    var onFailure: () -> Void = {}
    let onDone: () -> Void

    @State private var deleteOriginals = false
    @State private var isWorking = false
    @State private var failedToDelete = false

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    if summary.noSpace {
                        Notice("Not enough storage space.", tone: .warning)
                    }
                    if summary.tooLarge > 0 {
                        Notice("Files larger than 64 GB cannot be imported.", tone: .warning)
                    }
                    // A single file that does not fit needs no counting.
                    if summary.imported > 0 || (!summary.noSpace && summary.tooLarge == 0) {
                        Text("Imported \(summary.imported) items.")
                    }
                    if summary.failed > (summary.noSpace ? 1 : 0) {
                        Notice("\(summary.failed) items could not be imported.", tone: .warning)
                    }
                }
                if !summary.assetIdentifiers.isEmpty {
                    Section {
                        Toggle("Delete originals after import", isOn: $deleteOriginals)
                    } footer: {
                        Text(
                            "Deleted photos stay in \"Recently Deleted\" in the Photos app for 30 days. Zero Enclave asks for photo library access only to do this."
                        )
                    }
                }
                if summary.fromFiles, summary.imported > 0 {
                    Section {
                        Text("The originals stay in the Files app.")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    }
                }
                if failedToDelete {
                    Notice("The originals could not be deleted.")
                }
            }
            .navigationTitle("Import finished")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done", action: finish).disabled(isWorking)
                }
            }
        }
        .interactiveDismissDisabled(isWorking)
        .presentationDetents([.medium])
    }

    private func finish() {
        guard deleteOriginals else {
            onDone()
            return
        }
        isWorking = true
        Task {
            let ok = await PhotoLibraryDeleter.delete(assetIdentifiers: summary.assetIdentifiers)
            isWorking = false
            if ok {
                onDone()
            } else {
                failedToDelete = true
                deleteOriginals = false
                onFailure()
            }
        }
    }
}
