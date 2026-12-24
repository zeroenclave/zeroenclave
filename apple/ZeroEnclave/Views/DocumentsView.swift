import SwiftUI
import UniformTypeIdentifiers

/// Navigation value that opens a document folder.
struct FolderRoute: Hashable {
    let id: String
}

/// How the documents list is sorted.
enum DocumentSort: String, CaseIterable {
    case date, name

    var title: LocalizedStringKey {
        switch self {
        case .date: "Date"
        case .name: "Name"
        }
    }

    func sorted(_ items: [LibraryItem]) -> [LibraryItem] {
        switch self {
        case .date: items.sorted { $0.date > $1.date }
        case .name:
            items.sorted { $0.documentTitle.localizedStandardCompare($1.documentTitle) == .orderedAscending }
        }
    }
}

/// Actions of the long-press menu on a document.
struct DocumentActions {
    var share: (LibraryItem) -> Void
    var rename: (LibraryItem) -> Void
    var move: (LibraryItem) -> Void
    var delete: (LibraryItem) -> Void
}

/// What the root lists: every document, or only those not in a folder yet.
enum DocumentScope: String, CaseIterable {
    case all, unfiled

    var title: LocalizedStringKey {
        switch self {
        case .all: "All"
        case .unfiled: "Unsorted"
        }
    }
}

/// One level of the Documents tab: its folders stacked on top, its documents below.
/// The root (`folderID == nil`) lists every document; a folder lists its own documents and,
/// at the top level, its subfolders. Opening a folder pushes the next level. Documents can
/// be dragged onto a folder row.
struct DocumentsView: View {
    let store: LibraryStore
    var folderID: String?
    let isImporting: Bool
    /// Scan or import into the given folder (nil: no folder).
    let onScan: (String?) -> Void
    let onImportFiles: (String?) -> Void
    /// Writes a new note into the given folder (nil: no folder).
    let onNewNote: (String?) -> Void
    let onOpen: (LibraryItem) -> Void
    let actions: DocumentActions
    /// Jumps back to a level of the path: nil for the root, else a folder id.
    let onNavigate: (String?) -> Void
    /// Opens a folder one level deeper.
    let onOpenFolder: (String) -> Void
    @Binding var isSelecting: Bool
    @Binding var selection: Set<String>

    @Environment(Entitlements.self) private var entitlements
    @Environment(\.dismiss) private var dismiss
    @AppStorage("documentScope") private var scope = DocumentScope.all
    @State private var gate = PremiumGate()
    @State private var search = ""
    @AppStorage("documentSort") private var sort = DocumentSort.date
    @State private var nameRequest: NameRequest?
    @State private var deletingFolder: LibraryAlbum?
    @State private var dropTarget: String?
    @State private var failed = false

    private var folder: LibraryAlbum? { folderID.flatMap { id in store.folders.first { $0.id == id } } }

    /// Subfolders are allowed at the root and inside top-level folders (two levels).
    private var allowsSubfolders: Bool { folderID == nil || folder?.parentID == nil }

    private var subfolders: [LibraryAlbum] { allowsSubfolders ? store.folders(in: folderID) : [] }

    private var documents: [LibraryItem] {
        let all: [LibraryItem]
        if let folderID {
            all = store.items(in: folderID)
        } else if scope == .unfiled {
            let folderIDs = Set(store.folders.map(\.id))
            all = store.documents.filter { $0.albumIDs.isDisjoint(with: folderIDs) }
        } else {
            all = store.documents
        }
        let query = search.trimmingCharacters(in: .whitespaces)
        let matching = query.isEmpty ? all : all.filter { $0.documentTitle.localizedStandardContains(query) }
        return sort.sorted(matching)
    }

    /// The folder section always exists, so the list never drops a whole section in an update.
    private var visibleFolders: [LibraryAlbum] {
        isSelecting || !search.isEmpty ? [] : subfolders
    }

    var body: some View {
        content
            .navigationTitle(folder?.name ?? String(localized: "Documents"))
            .toolbar { toolbar }
            .onChange(of: folderID != nil && folder == nil) { _, deleted in if deleted { dismiss() } }
            .sheet(isPresented: $gate.isPresentingRequired) {
                PremiumRequiredSheet(feature: gate.requested)
            }
            .sheet(item: $nameRequest) { NameSheet(request: $0) }
            .confirmSheet(
                item: $deletingFolder, systemImage: "trash", title: "Delete this folder?",
                message: "The folder moves to the Trash with everything in it."
            ) { folder in
                [
                    ConfirmAction(title: "Delete folder", role: .destructive) {
                        Task { if await !store.trashFolder(id: folder.id) { failed = true } }
                    }
                ]
            }
            .alert("The folder could not be changed.", isPresented: $failed) {
                Button("OK") {}
            }
    }

    /// A document can be listed in the root and in its folder at once.
    static func zoomID(_ id: String, in folderID: String?) -> String { "document-\(folderID ?? "root")-\(id)" }

    @ViewBuilder
    private var content: some View {
        if folderID == nil, store.documents.isEmpty, store.folders.isEmpty {
            ContentUnavailableView {
                Label("No documents yet", systemImage: "doc.text")
            } description: {
                Text("Scans, files and notes appear here.")
            } actions: {
                emptyActions
            }
        } else if folderID != nil, documents.isEmpty, subfolders.isEmpty {
            ContentUnavailableView {
                Label("No documents in this folder", systemImage: "folder")
            } description: {
                Text("Documents in this folder appear here.")
            } actions: {
                emptyActions
            }
        } else {
            list
        }
    }

    private var emptyActions: some View {
        VStack(spacing: 12) {
            if DocumentScanner.isAvailable {
                Button("Scan", systemImage: "doc.viewfinder") { intoFolder { onScan(folderID) } }
                    .buttonStyle(.glassProminent)
                    .foregroundStyle(Theme.onAccent)
            }
            Button("Import from Files", systemImage: "folder") { intoFolder { onImportFiles(folderID) } }
                .buttonStyle(.glass)
            Button("New note", systemImage: "square.and.pencil") { intoFolder { onNewNote(folderID) } }
                .buttonStyle(.glass)
                .zoomSource(Self.zoomID("new", in: folderID))
        }
        .disabled(isImporting)
    }

    /// Own stacked rows instead of a `List`: in a list, drops on single rows do not arrive
    /// reliably on iOS, and the header controls would not line up with the cards.
    private var list: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 10) {
                if let folderID {
                    FolderPathBar(store: store, folderID: folderID, onNavigate: onNavigate) { providers, target in
                        drop(providers, on: target)
                    }
                    .padding(.bottom, 6)
                }
                if !visibleFolders.isEmpty {
                    sectionTitle("Folders")
                    card(visibleFolders) { folderRow($0) }
                        .padding(.bottom, 14)
                }
                if !isSelecting, search.isEmpty, !documents.isEmpty || scope == .unfiled {
                    documentsHeader
                }
                if !documents.isEmpty {
                    card(documents) { item in
                        DocumentRow(
                            store: store, item: item, actions: isSelecting ? nil : actions,
                            path: folderID == nil ? pathLabel(for: item) : nil,
                            isSelecting: isSelecting, isSelected: selection.contains(item.id),
                            removeFromFolder: folderID.map { id in
                                { Task { _ = await store.remove(ids: [item.id], from: id) } }
                            }
                        ) { item in
                            if isSelecting {
                                if selection.remove(item.id) == nil { selection.insert(item.id) }
                            } else {
                                onOpen(item)
                            }
                        }
                        .zoomSource(Self.zoomID(item.id, in: folderID))
                        .onDrag { NSItemProvider(object: item.id as NSString) }
                    }
                }
            }
            .padding(.horizontal, 16)
            .padding(.bottom, 24)
            .animation(.snappy, value: documents.map(\.id))
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(Color(.systemGroupedBackground).ignoresSafeArea())
        .modifier(RootSearch(isRoot: folderID == nil, text: $search))
        .overlay {
            if documents.isEmpty, !search.isEmpty {
                ContentUnavailableView.search(text: search)
            }
        }
    }

    private func sectionTitle(_ title: LocalizedStringKey) -> some View {
        Text(title)
            .font(.subheadline.weight(.semibold))
            .foregroundStyle(.secondary)
            .padding(.horizontal, 4)
    }

    /// Rows on one rounded card with inset dividers, like a grouped list.
    private func card<Row: Identifiable, Content: View>(
        _ rows: [Row], @ViewBuilder content: @escaping (Row) -> Content
    ) -> some View {
        VStack(spacing: 0) {
            ForEach(Array(rows.enumerated()), id: \.element.id) { index, row in
                content(row)
                    .padding(.horizontal, 16)
                    .padding(.vertical, 10)
                if index < rows.count - 1 {
                    Divider().padding(.leading, 16)
                }
            }
        }
        .background(Color(.secondarySystemGroupedBackground), in: .rect(cornerRadius: 22))
    }

    private func folderRow(_ folder: LibraryAlbum) -> some View {
        let targeted = dropTarget == folder.id
        // A tap gesture instead of a NavigationLink, so a long press opens the menu.
        return HStack(spacing: 12) {
            Image(systemName: targeted ? "folder.fill" : "folder")
                .font(.title3)
                .foregroundStyle(Theme.mint)
                .frame(width: 30)
                .symbolEffect(.bounce, value: targeted)
            Text(folder.name)
                .foregroundStyle(.primary)
            if !folder.showInAll {
                Image(systemName: "eye.slash")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                    .accessibilityLabel("Hidden from All Documents")
            }
            Spacer()
            Text("\(folder.itemCount)").foregroundStyle(.secondary)
            Image(systemName: "chevron.right")
                .font(.footnote.weight(.semibold))
                .foregroundStyle(.tertiary)
        }
        .padding(.vertical, 4)
        .contentShape(.rect)
        .onTapGesture { if !isSelecting { onOpenFolder(folder.id) } }
        .accessibilityElement(children: .combine)
        .accessibilityAddTraits(.isButton)
        .background {
            RoundedRectangle(cornerRadius: 12)
                .fill(Theme.mint.opacity(targeted ? 0.18 : 0))
                .padding(.horizontal, -10)
                .padding(.vertical, -4)
        }
        .scaleEffect(targeted ? 1.03 : 1)
        .animation(.snappy, value: targeted)
        .contextMenu { folderActions(folder) }
        .onDrop(
            of: [UTType.plainText],
            isTargeted: Binding(
                get: { dropTarget == folder.id },
                set: { on in
                    if on {
                        dropTarget = folder.id
                    } else if dropTarget == folder.id {
                        dropTarget = nil
                    }
                })
        ) { providers in
            drop(providers, on: folder.id)
        }
    }

    /// "Verträge › Wohnung" for a document in the root list; nil if it is in no folder.
    private func pathLabel(for item: LibraryItem) -> String? {
        guard let folder = store.folder(of: item) else { return nil }
        return store.folderPath(to: folder.id).map(\.name).joined(separator: " › ")
    }

    /// Folder levels: "In <folder>" and the sort. Root with folders: a full-width switch
    /// between all documents and the unsorted ones, with the sort as a compact menu.
    private var documentsHeader: some View {
        HStack(spacing: 12) {
            if let folder {
                sectionTitle("In \(folder.name)")
                Spacer()
            } else if store.folders.isEmpty {
                sectionTitle("All Documents")
                Spacer()
            } else {
                Picker("Show", selection: $scope) {
                    ForEach(DocumentScope.allCases, id: \.self) { Text($0.title).tag($0) }
                }
                .pickerStyle(.segmented)
                .frame(maxWidth: .infinity)
            }
            Menu {
                Picker("Sort by", selection: $sort) {
                    ForEach(DocumentSort.allCases, id: \.self) { Text($0.title).tag($0) }
                }
            } label: {
                Image(systemName: "arrow.up.arrow.down.circle")
                    .font(.title3)
            }
            .accessibilityLabel("Sort by")
        }
        .textCase(nil)
    }

    /// Dropping a document on a folder moves it there. Putting documents into folders is premium.
    /// `target` nil drops into "Unsorted": out of every folder.
    private func drop(_ providers: [NSItemProvider], on target: String?) -> Bool {
        dropTarget = nil
        guard target != folderID, !providers.isEmpty else { return false }
        guard target == nil || entitlements.isUnlocked(.documentFolders) else {
            gate.require(.documentFolders)
            return false
        }
        for provider in providers {
            _ = provider.loadObject(ofClass: NSString.self) { object, _ in
                guard let id = object as? String else { return }
                Task { @MainActor in
                    guard store.items.contains(where: { $0.id == id && $0.isDocument }) else { return }
                    if await !store.move(ids: [id], to: target) { failed = true }
                }
            }
        }
        return true
    }

    /// Adding into a folder is premium, like changing an album; the root needs nothing.
    private func intoFolder(_ action: () -> Void) {
        if folderID == nil {
            action()
        } else {
            gate.perform(.documentFolders, entitlements: entitlements, action: action)
        }
    }

    private func createFolder() {
        gate.perform(.documentFolders, entitlements: entitlements) {
            let parent = folderID
            nameRequest = NameRequest(title: "New folder", placeholder: "Folder name", confirm: "Create") {
                await store.createFolder(named: $0, in: parent) != nil
            }
        }
    }

    private func rename(_ folder: LibraryAlbum) {
        nameRequest = NameRequest(
            title: "Rename folder", placeholder: "Folder name", confirm: "Rename", initial: folder.name
        ) { await store.renameAlbum(id: folder.id, to: $0) }
    }

    @ViewBuilder
    private func folderActions(_ folder: LibraryAlbum) -> some View {
        if entitlements.hasPremium {
            Button("Rename", systemImage: "pencil") { rename(folder) }
        }
        FolderVisibilityButton(store: store, folder: folder, gate: gate)
        Button("Delete", systemImage: "trash", role: .destructive) { deletingFolder = folder }
    }

    @ToolbarContentBuilder
    private var toolbar: some ToolbarContent {
        if isSelecting {
            ToolbarItem(placement: .topBarLeading) {
                SelectAllButton(ids: documents.map(\.id), selection: $selection)
            }
        }
        if !isSelecting {
            ToolbarItem(placement: .primaryAction) {
                Button("Select") { isSelecting = true }
                    .disabled(documents.isEmpty)
            }
            if allowsSubfolders {
                ToolbarItem(placement: .primaryAction) {
                    Button("New folder", systemImage: "folder.badge.plus", action: createFolder)
                        .accessibilityLabel("New folder")
                }
            }
            ToolbarItem(placement: .primaryAction) {
                Menu("Add", systemImage: "plus") {
                    DocumentImportActions(
                        onScan: { intoFolder { onScan(folderID) } },
                        onImportFiles: { intoFolder { onImportFiles(folderID) } },
                        onNewNote: { intoFolder { onNewNote(folderID) } })
                }
                .disabled(isImporting)
                .accessibilityLabel("Add documents")
            }
        }
    }
}

/// Search only on the root level; inside a folder the list is short.
private struct RootSearch: ViewModifier {
    let isRoot: Bool
    @Binding var text: String

    func body(content: Content) -> some View {
        if isRoot {
            content.searchable(text: $text, prompt: "Search documents")
        } else {
            content
        }
    }
}

/// Scan, file import and new note entries for menus.
struct DocumentImportActions: View {
    let onScan: () -> Void
    let onImportFiles: () -> Void
    let onNewNote: () -> Void

    var body: some View {
        if DocumentScanner.isAvailable {
            Button("Scan", systemImage: "doc.viewfinder", action: onScan)
        }
        Button("Import from Files", systemImage: "folder", action: onImportFiles)
        Button("New note", systemImage: "square.and.pencil", action: onNewNote)
    }
}

/// Shows or hides the documents of a folder in All Documents; changing it is premium.
struct FolderVisibilityButton: View {
    let store: LibraryStore
    let folder: LibraryAlbum
    let gate: PremiumGate

    @Environment(Entitlements.self) private var entitlements

    var body: some View {
        Button(
            folder.showInAll ? "Hide from All Documents" : "Show in All Documents",
            systemImage: folder.showInAll ? "eye.slash" : "eye"
        ) {
            gate.perform(.documentFolders, entitlements: entitlements) {
                Task { _ = await store.setShowInAll(id: folder.id, !folder.showInAll) }
            }
        }
    }
}

/// One document: first page (a note: its symbol), name, date and page count. Long press opens `actions`.
struct DocumentRow: View {
    let store: LibraryStore
    let item: LibraryItem
    var actions: DocumentActions?
    /// Folder path shown in the root list, e.g. "Verträge › Wohnung".
    var path: String?
    var isSelecting = false
    var isSelected = false
    /// Set inside a folder: adds "Remove from folder" to the menu.
    var removeFromFolder: (() -> Void)?
    let onOpen: (LibraryItem) -> Void

    @State private var thumbnail: UIImage?

    // A tap gesture instead of a Button, so a long press opens the menu instead of the document.
    var body: some View {
        HStack(spacing: 12) {
            if isSelecting {
                Image(systemName: isSelected ? "checkmark.circle.fill" : "circle")
                    .font(.title3)
                    .foregroundStyle(isSelected ? Theme.mint : .secondary)
                    .transition(.move(edge: .leading).combined(with: .opacity))
            }
            ZStack {
                Color.secondary.opacity(0.12)
                if let thumbnail {
                    SecureImage(image: thumbnail, contentMode: .scaleAspectFill)
                } else {
                    Image(systemName: item.isNote ? "note.text" : item.isFile ? item.fileSymbol : "doc.text")
                        .foregroundStyle(.secondary)
                }
            }
            .frame(width: 44, height: 58)
            .clipShape(.rect(cornerRadius: 6))
            .overlay { RoundedRectangle(cornerRadius: 6).stroke(.separator, lineWidth: 0.5) }
            .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 3) {
                Text(item.documentTitle)
                    .font(.body)
                    .lineLimit(2)
                    // The extension of a long file name stays readable.
                    .truncationMode(item.isFile ? .middle : .tail)
                Text(subtitle)
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                if let path {
                    HStack(spacing: 4) {
                        Image(systemName: "folder.fill").imageScale(.small)
                        Text(path).lineLimit(1)
                    }
                    .font(.caption)
                    .foregroundStyle(Theme.mint)
                }
            }
            Spacer(minLength: 0)
        }
        .contentShape(.rect)
        .onTapGesture { onOpen(item) }
        .animation(.snappy, value: isSelecting)
        .accessibilityElement(children: .combine)
        .accessibilityAddTraits(isSelected ? [.isButton, .isSelected] : .isButton)
        .contextMenu {
            if let actions {
                Button("Share", systemImage: "square.and.arrow.up") { actions.share(item) }
                // The first line of a note is its name.
                if !item.isNote {
                    Button("Rename", systemImage: "pencil") { actions.rename(item) }
                }
                Button("Move", systemImage: "folder") { actions.move(item) }
                if let removeFromFolder {
                    Button("Remove from folder", systemImage: "folder.badge.minus", action: removeFromFolder)
                }
                Divider()
                Button("Delete", systemImage: "trash", role: .destructive) { actions.delete(item) }
            }
        }
        .task(id: item.smallID) { thumbnail = await store.thumbnail(for: item, large: false) }
    }

    private var subtitle: String {
        let date = item.date.formatted(date: .abbreviated, time: .omitted)
        if item.isFile { return [date, item.sizeLabel].compactMap(\.self).joined(separator: " · ") }
        guard let pages = item.meta.pages else { return date }
        return String(localized: "\(date) · \(Int(pages)) pages")
    }
}

/// Lists the document folders and moves the given documents into the chosen one, a new
/// folder, or out of every folder.
struct MoveToFolderSheet: View {
    let store: LibraryStore
    let itemIDs: Set<String>
    let onDone: () -> Void

    @Environment(\.dismiss) private var dismiss
    @Environment(Entitlements.self) private var entitlements
    @State private var gate = PremiumGate()
    @State private var nameRequest: NameRequest?
    @State private var failed = false

    var body: some View {
        NavigationStack {
            List {
                // Taking documents out of folders needs no premium, putting them in does.
                Button("Unsorted", systemImage: "tray") {
                    Task { await move(to: nil) }
                }
                .foregroundStyle(.primary)
                Button("New folder…", systemImage: "folder.badge.plus") {
                    guard gate.perform(.documentFolders, entitlements: entitlements, action: {}) else { return }
                    nameRequest = NameRequest(title: "New folder", placeholder: "Folder name", confirm: "Create") {
                        guard let id = await store.createFolder(named: $0) else { return false }
                        await move(to: id)
                        return true
                    }
                }
                ForEach(store.folders(in: nil)) { folder in
                    row(folder)
                    ForEach(store.folders(in: folder.id)) { sub in
                        row(sub).padding(.leading, 28)
                    }
                }
            }
            .navigationTitle("Move")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
            }
            .sheet(item: $nameRequest) { NameSheet(request: $0) }
            .sheet(isPresented: $gate.isPresentingRequired) {
                PremiumRequiredSheet(feature: gate.requested)
            }
            .alert("The documents could not be moved.", isPresented: $failed) {
                Button("OK") {}
            }
        }
        .presentationDetents([.medium, .large])
    }

    private func row(_ folder: LibraryAlbum) -> some View {
        Button {
            gate.perform(.documentFolders, entitlements: entitlements) {
                Task { await move(to: folder.id) }
            }
        } label: {
            HStack {
                Label(folder.name, systemImage: "folder")
                Spacer()
                Text("\(folder.itemCount)").foregroundStyle(.secondary)
            }
        }
        .foregroundStyle(.primary)
        .accessibilityLabel(Text("Move to \(folder.name)"))
    }

    private func move(to folderID: String?) async {
        if await store.move(ids: itemIDs, to: folderID) {
            onDone()
            dismiss()
        } else {
            failed = true
        }
    }
}

/// What a `NameSheet` edits.
struct NameRequest: Identifiable {
    let id = UUID()
    let title: LocalizedStringKey
    var icon = "folder.fill"
    let placeholder: LocalizedStringKey
    let confirm: LocalizedStringKey
    var initial = ""
    /// Returns false if the name was refused; the sheet then stays open.
    let save: (String) async -> Bool
}

/// Centered name entry for new and renamed folders and documents.
struct NameSheet: View {
    let request: NameRequest

    @Environment(\.dismiss) private var dismiss
    @State private var name = ""
    @State private var working = false
    @State private var failed = false
    @FocusState private var focused: Bool

    private var canSave: Bool { !working && AlbumName.validated(name) != nil }

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(spacing: 24) {
                    SheetTitle(icon: request.icon, title: request.title)
                    TextField(request.placeholder, text: $name)
                        .focused($focused)
                        .multilineTextAlignment(.center)
                        .submitLabel(.done)
                        .onSubmit(save)
                        .inputFieldContainer()
                    if failed {
                        Text("The name could not be saved.")
                            .font(.footnote)
                            .foregroundStyle(.red)
                    }
                }
                .padding()
                .frame(maxWidth: 420)
                .frame(maxWidth: .infinity)
            }
            .scrollBounceBehavior(.basedOnSize)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
                ToolbarItem(placement: .confirmationAction) {
                    Button(request.confirm, action: save).disabled(!canSave)
                }
            }
        }
        // Full height from the start: with the keyboard a medium sheet would jump up.
        .presentationDetents([.large])
        .autoFocus($focused)
        .interactiveDismissDisabled(working)
        .onAppear { name = request.initial }
    }

    private func save() {
        guard canSave, let valid = AlbumName.validated(name) else { return }
        working = true
        Task {
            let ok = await request.save(valid)
            working = false
            if ok { dismiss() } else { failed = true }
        }
    }
}

/// "Dokumente › Verträge › Wohnung" above a folder; every part jumps back to its level,
/// and documents can be dropped on it to move them there.
struct FolderPathBar: View {
    let store: LibraryStore
    let folderID: String
    let onNavigate: (String?) -> Void
    /// Drop on a part: nil is "Unsorted" (out of every folder), else a folder id.
    let onDrop: ([NSItemProvider], String?) -> Bool

    @State private var targeted: String??

    var body: some View {
        let path = store.folderPath(to: folderID)
        ScrollViewReader { proxy in
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 6) {
                part(String(localized: "Documents"), systemImage: "doc.text", target: nil, isCurrent: false)
                ForEach(path) { folder in
                    Image(systemName: "chevron.right")
                        .font(.caption2.weight(.semibold))
                        .foregroundStyle(.tertiary)
                        .accessibilityHidden(true)
                    part(folder.name, systemImage: "folder", target: folder.id, isCurrent: folder.id == folderID)
                        .id(folder.id)
                }
            }
            .padding(.vertical, 2)
        }
        // Starts at the left edge; a path wider than the screen scrolls to the current folder.
        .onAppear { proxy.scrollTo(folderID, anchor: .trailing) }
        }
        .textCase(nil)
        .accessibilityElement(children: .contain)
        .accessibilityLabel("Path")
    }

    private func part(_ name: String, systemImage: String, target: String?, isCurrent: Bool) -> some View {
        let hot = targeted == .some(target)
        return Button {
            if !isCurrent { onNavigate(target) }
        } label: {
            Label(name, systemImage: systemImage)
                .font(.footnote.weight(isCurrent ? .semibold : .regular))
                .lineLimit(1)
                .padding(.horizontal, 10)
                .padding(.vertical, 5)
                .background(
                    isCurrent || hot ? Theme.mint.opacity(hot ? 0.3 : 0.15) : Color.secondary.opacity(0.1),
                    in: .capsule)
        }
        .buttonStyle(.plain)
        .foregroundStyle(isCurrent ? Theme.mint : .primary)
        .scaleEffect(hot ? 1.08 : 1)
        .animation(.snappy, value: hot)
        .accessibilityAddTraits(isCurrent ? .isSelected : [])
        .onDrop(
            of: [UTType.plainText],
            isTargeted: Binding(
                get: { hot },
                set: { on in
                    if on {
                        targeted = .some(target)
                    } else if hot {
                        targeted = .none
                    }
                })
        ) { providers in
            targeted = .none
            return !isCurrent && onDrop(providers, target)
        }
    }
}
