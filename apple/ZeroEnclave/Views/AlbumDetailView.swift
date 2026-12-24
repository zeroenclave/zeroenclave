import SwiftUI

/// The photos of one album, with the same grid as the gallery.
struct AlbumDetailView: View {
    let store: LibraryStore
    let albumID: String
    let isImporting: Bool
    let isExporting: Bool
    let onImport: () -> Void
    let onCapture: () -> Void
    let onOpen: (LibraryItem) -> Void
    /// Returns whether the export started; without Premium the parent shows the Premium sheet.
    var onSaveToPhotos: ([LibraryItem]) -> Bool = { _ in false }

    @State private var isSelecting = false
    @State private var selection = Set<String>()
    @State private var showSettings = false
    @State private var confirmDelete = false
    @State private var confirmSave = false
    @Environment(\.dismiss) private var dismiss
    @Environment(\.zoom) private var zoom
    @Environment(Entitlements.self) private var entitlements

    /// Without premium an album can be viewed and deleted, not changed.
    private var canEdit: Bool { entitlements.hasPremium }

    private var album: LibraryAlbum? { store.albums.first { $0.id == albumID } }
    private var items: [LibraryItem] { store.items(in: albumID) }
    /// Open albums and unlocked locked albums show their content.
    private var isAccessible: Bool {
        guard let album else { return false }
        return !album.locked || store.albumLock.isOpen(albumID)
    }

    var body: some View {
        Group {
            if let album, !isAccessible {
                AlbumLockedView(store: store, album: album)
            } else if items.isEmpty {
                ContentUnavailableView {
                    Label("No photos in this album", systemImage: "photo.on.rectangle.angled")
                } description: {
                    Text("Photos in this album appear here.")
                } actions: {
                    if canEdit {
                        Menu("Import") { importActions }
                            .buttonStyle(.glassProminent)
                            .foregroundStyle(Theme.onAccent)
                            .disabled(isImporting)
                    }
                }
            } else {
                PhotoGrid(
                    store: store, items: items, zoomScope: albumID, isSelecting: isSelecting, selection: $selection,
                    onOpen: onOpen)
            }
        }
        .navigationTitle(isSelecting ? "" : album?.name ?? "")
        // Next to three buttons most names would be cut off, so the title has a line of its own.
        // It stays large while selecting, or it would come back folded into the bar.
        .navigationBarTitleDisplayMode(isAccessible ? .large : .inline)
        .navigationBarBackButtonHidden(isSelecting)
        // The actions for the selection take the place of the tabs.
        .toolbar(isSelecting ? .hidden : .visible, for: .tabBar)
        .onDisappear { store.albumLock.close(albumID) }
        .onChange(of: album == nil) { _, deleted in if deleted { dismiss() } }
        .confirmSheet(
            isPresented: $confirmDelete, systemImage: "trash", title: "\(selection.count) items selected",
            message: "Removing keeps the items in All Photos. Deleted items stay in the Trash for 30 days.",
            actions: (canEdit ? [ConfirmAction(title: "Remove from album", action: removeSelected)] : [])
                + [ConfirmAction(title: "Delete", role: .destructive, action: deleteSelected)]
        )
        .confirmSheet(
            isPresented: $confirmSave, systemImage: "photo.badge.plus",
            title: "Save \(selection.count) items to Photos?",
            actions: [ConfirmAction(title: "Save to Photos", action: saveSelected)]
        )
        .sheet(isPresented: $showSettings) {
            AlbumSettingsView(store: store, albumID: albumID).zooms(from: "album-settings")
        }
        .toolbar {
            // A locked album offers no actions until its code is entered.
            if isAccessible, isSelecting {
                ToolbarItem(placement: .topBarLeading) {
                    SelectAllButton(ids: items.map(\.id), selection: $selection)
                }
                ToolbarItem(placement: .topBarTrailing) {
                    Button("Done", action: endSelecting)
                }
                ToolbarItem(placement: .bottomBar) {
                    BulkExportButton(
                        title: "Save to Photos", systemImage: "photo.badge.plus",
                        accessibility: "Save selected items to Photos", count: selection.count
                    ) {
                        // Without Premium the page comes at once, there is nothing to confirm.
                        if BulkExporter.isLocked(selection.count, for: entitlements) {
                            saveSelected()
                        } else {
                            confirmSave = true
                        }
                    }
                    .disabled(selection.isEmpty || isExporting)
                }
                ToolbarSpacer(.flexible, placement: .bottomBar)
                ToolbarItem(placement: .bottomBar) {
                    Button("Delete", systemImage: "trash", role: .destructive) { confirmDelete = true }
                        .tint(.red)
                        .disabled(selection.isEmpty)
                        .accessibilityLabel("Delete selected items")
                }
            } else if isAccessible {
                ToolbarItem(placement: .primaryAction) {
                    Button("Select") { isSelecting = true }
                        .disabled(items.isEmpty)
                }
                if canEdit {
                    ToolbarItem(placement: .primaryAction) {
                        Menu("Import", systemImage: "plus") { importActions }
                            .disabled(isImporting)
                            .accessibilityLabel("Import photos and videos into this album")
                    }
                }
                ToolbarItem(placement: .primaryAction) {
                    Menu("More", systemImage: "ellipsis") {
                        Button("Settings", systemImage: "gearshape") { showSettings = true }
                    }
                }
                .zoomSource("album-settings", in: zoom)
            }
        }
    }

    @ViewBuilder
    private var importActions: some View {
        Button("Import from Photos", systemImage: "photo.on.rectangle", action: onImport)
        if CameraPicker.isAvailable {
            Button("Take Photo or Video", systemImage: "camera", action: onCapture)
        }
    }

    private func saveSelected() {
        if onSaveToPhotos(items.filter { selection.contains($0.id) }) { endSelecting() }
    }

    private func removeSelected() {
        let ids = selection
        Task {
            _ = await store.remove(ids: ids, from: albumID)
            endSelecting()
        }
    }

    private func deleteSelected() {
        let ids = selection
        Task {
            _ = await store.trash(ids: ids)
            endSelecting()
        }
    }

    private func endSelecting() {
        isSelecting = false
        selection = []
    }
}
