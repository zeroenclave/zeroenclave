import SwiftUI

/// Trash: browsing, restore and permanent delete are premium; items expire after 30 days.
struct TrashView: View {
    /// Follows Dynamic Type instead of a fixed point size.
    @ScaledMetric(relativeTo: .largeTitle) private var iconSize: CGFloat = 64

    let store: LibraryStore
    let gate: PremiumGate
    @Binding var isSelecting: Bool
    @Binding var selection: Set<String>
    let onOpen: (LibraryItem) -> Void

    @Environment(Entitlements.self) private var entitlements
    @State private var confirmDeleteSelected = false
    @State private var confirmEmpty = false
    @State private var chosenFolder: LibraryAlbum?

    private var isEmpty: Bool { store.trashed.isEmpty && store.trashedFolders.isEmpty }

    var body: some View {
        Group {
            if isEmpty {
                ContentUnavailableView(
                    "No deleted items", systemImage: "trash",
                    description: Text("Deleted items stay here for 30 days."))
            } else if !canBrowse {
                lockedState
            } else {
                PhotoGrid(
                    store: store, items: store.trashed, zoomScope: ViewerView.trashScope, isSelecting: isSelecting, selection: $selection,
                    onOpen: { item in if !item.hiddenInAll { onOpen(item) } },
                    header: store.trashedFolders.isEmpty || isSelecting ? nil : AnyView(folders))
                    .safeAreaInset(edge: .bottom) {
                        Text("Items are deleted permanently after 30 days.")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                            .padding(.vertical, 8)
                            .frame(maxWidth: .infinity)
                            .background(.bar)
                    }
            }
        }
        .toolbar { toolbar }
        .confirmSheet(
            item: $chosenFolder, systemImage: "folder", title: "\(chosenFolder?.name ?? "")",
            message: "The folder is restored with its subfolders and documents."
        ) { folder in
            [
                ConfirmAction(title: "Restore") {
                    gate.perform(.trashRestore, entitlements: entitlements) {
                        Task { _ = await store.restoreFolder(id: folder.id) }
                    }
                },
                ConfirmAction(title: "Delete permanently", role: .destructive) {
                    Task { _ = await store.deleteTrashedFolder(id: folder.id) }
                },
            ]
        }
        .confirmSheet(
            isPresented: $confirmDeleteSelected, systemImage: "trash",
            title: "Delete \(selection.count) items permanently?", message: "This cannot be undone.",
            actions: [
                ConfirmAction(title: "Delete permanently", role: .destructive) {
                    let ids = selection
                    Task {
                        _ = await store.deletePermanently(ids: ids)
                        endSelecting()
                    }
                }
            ]
        )
        .confirmSheet(
            isPresented: $confirmEmpty, systemImage: "trash",
            title: "Delete all items permanently?", message: "This cannot be undone.",
            actions: [
                ConfirmAction(title: "Delete permanently", role: .destructive) {
                    Task { _ = await store.emptyTrash() }
                }
            ]
        )
    }

    /// The whole trash is premium; without it items only expire.
    private var canBrowse: Bool { entitlements.isUnlocked(.trashRestore) }

    private var lockedState: some View {
        VStack(spacing: 20) {
            Image(systemName: "trash.circle.fill")
                .font(.system(size: iconSize))
                .symbolRenderingMode(.hierarchical)
                .foregroundStyle(Theme.mint)
                .accessibilityHidden(true)
            Text("\(store.trashed.count) items in the Trash")
                .font(.title2.weight(.bold))
                .multilineTextAlignment(.center)
            Text("The Trash is part of Premium. Items are deleted permanently after 30 days.")
                .font(.subheadline)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
            Button { gate.require(.trashRestore) } label: {
                Label("Restore with Premium", systemImage: "sparkles")
                    .lineLimit(2)
                    .multilineTextAlignment(.center)
                    .fixedSize(horizontal: false, vertical: true)
                    .frame(maxWidth: .infinity)
            }
            .buttonStyle(.glassProminent)
            .foregroundStyle(Theme.onAccent)
            .controlSize(.large)
        }
        .padding(24)
        .frame(maxWidth: 420)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    @ToolbarContentBuilder
    private var toolbar: some ToolbarContent {
        if isSelecting {
            ToolbarItem(placement: .topBarLeading) {
                SelectAllButton(ids: store.trashed.map(\.id), selection: $selection)
            }
            ToolbarItem(placement: .topBarTrailing) {
                Button("Done", action: endSelecting)
            }
            ToolbarItem(placement: .bottomBar) {
                Button("Restore", systemImage: "arrow.uturn.backward", action: restoreSelected)
                    .disabled(selection.isEmpty)
                    .accessibilityLabel("Restore selected items")
            }
            ToolbarSpacer(.flexible, placement: .bottomBar)
            ToolbarItem(placement: .bottomBar) {
                Button("Delete permanently", systemImage: "trash", role: .destructive) {
                    confirmDeleteSelected = true
                }
                .tint(.red)
                .disabled(selection.isEmpty)
                .accessibilityLabel("Delete selected items permanently")
            }
        } else {
            // Hidden rather than disabled: an empty trash has nothing to act on.
            if canBrowse, !isEmpty {
                ToolbarItem(placement: .primaryAction) {
                    Button("Select") { isSelecting = true }
                }
                ToolbarItem(placement: .primaryAction) {
                    Button("Empty", role: .destructive) { confirmEmpty = true }
                }
            }
        }
    }

    /// Trashed folders above the items; a tap asks to restore or delete for good.
    private var folders: some View {
        VStack(spacing: 0) {
            ForEach(Array(store.trashedFolders.enumerated()), id: \.element.id) { index, folder in
                Button {
                    chosenFolder = folder
                } label: {
                    HStack(spacing: 12) {
                        Image(systemName: "folder.fill")
                            .font(.title3)
                            .foregroundStyle(.secondary)
                            .frame(width: 30)
                        VStack(alignment: .leading, spacing: 2) {
                            Text(folder.name).foregroundStyle(.primary)
                            Text("\(store.documents(trashedWith: folder).count) documents")
                                .font(.footnote)
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        if let days = folder.daysLeftInTrash() {
                            Text("\(days) days").font(.footnote).foregroundStyle(.secondary)
                        }
                    }
                    .padding(.horizontal, 16)
                    .padding(.vertical, 12)
                    .contentShape(.rect)
                }
                .buttonStyle(.plain)
                if index < store.trashedFolders.count - 1 {
                    Divider().padding(.leading, 58)
                }
            }
        }
        .background(Color(.secondarySystemGroupedBackground), in: .rect(cornerRadius: 22))
        .padding(.horizontal, 12)
        .padding(.vertical, 12)
    }

    private func restoreSelected() {
        let ids = selection
        gate.perform(.trashRestore, entitlements: entitlements) {
            Task {
                _ = await store.restore(ids: ids)
                endSelecting()
            }
        }
    }

    private func endSelecting() {
        isSelecting = false
        selection = []
    }
}
