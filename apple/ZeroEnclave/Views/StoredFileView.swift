import SwiftUI

/// Symbol, name, type and size of a file the app only keeps.
struct FileSummary: View {
    let item: LibraryItem
    @ScaledMetric(relativeTo: .largeTitle) private var iconSize: CGFloat = 64

    var body: some View {
        VStack(spacing: 12) {
            Image(systemName: item.fileSymbol)
                .font(.system(size: iconSize))
                .foregroundStyle(Theme.mint)
                .padding(.bottom, 8)
                .accessibilityHidden(true)
            Text(item.documentTitle)
                .font(.title3.weight(.semibold))
                .multilineTextAlignment(.center)
            Text([item.fileTypeName, item.sizeLabel].compactMap(\.self).joined(separator: " · "))
                .font(.subheadline)
                .foregroundStyle(.secondary)
        }
        .padding(.horizontal, 24)
        .accessibilityElement(children: .combine)
    }
}

/// Page of a file without preview. The content is never opened, only exported as it was imported.
struct StoredFileView: View {
    let store: LibraryStore
    let itemID: String

    @Environment(\.dismiss) private var dismiss
    @State private var exporter = ItemExporter()
    @State private var nameRequest: NameRequest?
    @State private var showFolders = false
    @State private var confirmDelete = false
    @State private var sharedFile: SharedFile?
    /// Kept apart from `sharedFile`, which is already nil when the sheet's dismiss handler runs.
    @State private var tempURL: URL?
    @State private var message: String?
    #if ZE_LINK
        @Environment(LinkService.self) private var link
    #endif

    private var item: LibraryItem? { store.items.first { $0.id == itemID } }

    var body: some View {
        NavigationStack {
            // Scrolls only when it does not fit (small screens, large text).
            GeometryReader { proxy in
                ScrollView {
                    VStack(spacing: 32) {
                        if let item { FileSummary(item: item) }
                        actions
                    }
                    .padding(.vertical, 24)
                    .frame(maxWidth: .infinity, minHeight: proxy.size.height)
                }
                .scrollBounceBehavior(.basedOnSize)
            }
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { toolbar }
        }
        .onChange(of: item == nil) { _, gone in if gone { dismiss() } }
        .onDisappear {
            exporter.cancel()
            removeSharedFile()
        }
        .sheet(item: $nameRequest) { NameSheet(request: $0) }
        .confirmSheet(
            isPresented: $confirmDelete, systemImage: "trash", title: "Delete this document?",
            message: "Deleted items stay in the Trash for 30 days.",
            actions: [
                ConfirmAction(title: "Delete", role: .destructive) {
                    Task { if await store.trash(ids: [itemID]) { dismiss() } }
                }
            ])
        .sheet(isPresented: $showFolders) {
            MoveToFolderSheet(store: store, itemIDs: [itemID]) {}
        }
        .sheet(item: $sharedFile, onDismiss: removeSharedFile) { file in
            ShareSheet(url: file.url, onDone: removeSharedFile)
                .privacyCover()
        }
        .alert("Export", isPresented: Binding(get: { message != nil }, set: { if !$0 { message = nil } })) {
            Button("OK") {}
        } message: {
            Text(message ?? "")
        }
    }

    @ViewBuilder
    private var actions: some View {
        if exporter.isRunning {
            VStack(spacing: 16) {
                if exporter.progress > 0 {
                    ProgressView(value: exporter.progress)
                        .accessibilityLabel("Export progress")
                } else {
                    ProgressView()
                }
                Button("Cancel", role: .cancel) { exporter.cancel() }
                    .buttonStyle(.glass)
            }
            .frame(maxWidth: 280)
            .padding(.horizontal, 24)
        } else {
            Button("Export", systemImage: "square.and.arrow.up", action: export)
                .buttonStyle(.glassProminent)
                .foregroundStyle(Theme.onAccent)
                .controlSize(.large)
                .disabled(item == nil)
        }
    }

    @ToolbarContentBuilder
    private var toolbar: some ToolbarContent {
        ToolbarItem(placement: .topBarLeading) {
            Button("Close", systemImage: "xmark") { dismiss() }
                .accessibilityLabel("Close document")
        }
        ToolbarItem(placement: .bottomBar) {
            Button("Rename", systemImage: "pencil") {
                guard let item else { return }
                nameRequest = NameRequest(
                    title: "Rename document", icon: "doc.text.fill", placeholder: "Name", confirm: "Rename",
                    initial: item.renameTitle
                ) { await store.renameDocument(id: itemID, to: $0) }
            }
            .disabled(item == nil)
        }
        ToolbarSpacer(.flexible, placement: .bottomBar)
        ToolbarItem(placement: .bottomBar) {
            Button("Move", systemImage: "folder") { showFolders = true }
                .disabled(item == nil)
        }
        ToolbarSpacer(.flexible, placement: .bottomBar)
        ToolbarItem(placement: .bottomBar) {
            Button("Delete", systemImage: "trash", role: .destructive) { confirmDelete = true }
                .disabled(item == nil)
        }
    }

    private func export() {
        guard let item else { return }
        exporter.start(
            item, store: store,
            load: {
                #if ZE_LINK
                    await link.loadOriginal(of: item)
                #endif
            },
            onFile: { url in
                tempURL = url
                sharedFile = SharedFile(url: url)
            },
            onFailure: { message = $0 })
    }

    private func removeSharedFile() {
        TemporaryFiles.remove(tempURL)
        tempURL = nil
        sharedFile = nil
    }
}
