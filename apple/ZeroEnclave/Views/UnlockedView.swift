import StoreKit
import SwiftUI

/// The gallery of the unlocked vault.
struct UnlockedView: View {
    let vault: VaultService
    /// Photos picked before the vault existed; imported once, as soon as it is open.
    let firstRun: FirstRun

    private enum Section: Hashable { case photos, documents, albums, trash, settings }

    /// What the viewer shows: the whole library, one album, or the trash.
    private struct ViewerTarget: Identifiable {
        let startID: String
        let albumID: String?
        var inTrash = false
        var id: String { startID }
    }

    private struct DocumentTarget: Identifiable {
        let id: String
        /// The level it was opened from; nil for the root.
        let folderID: String?
        /// Only kept: no preview.
        let isFile: Bool
    }

    private struct NoteTarget: Identifiable {
        let id = UUID()
        /// Nil for a new note.
        let item: LibraryItem?
        /// The level it was opened from or is written into; nil for the root.
        let folderID: String?
    }

    @Environment(Entitlements.self) private var entitlements
    @Environment(\.requestReview) private var requestReview
    /// An import just went well; asks for a rating once the user is back in the overview.
    @State private var ratingDue = false
    /// Something was imported; the recovery key comes once nothing else is on screen.
    @State private var keyDue = false
    @State private var showRecoveryKey = false
    #if ZE_LINK
        @Environment(LinkService.self) private var link
    #endif
    @State private var store: LibraryStore
    @State private var importer: ImportCoordinator
    @State private var exporter = ItemExporter()
    @State private var bulk: BulkExporter
    @Environment(\.scenePhase) private var scenePhase
    @State private var gate = PremiumGate()
    @State private var section = Section.photos
    @State private var showPicker = false
    @State private var showCamera = false
    /// Album that receives the items of the running or next import.
    @State private var importAlbumID: String?
    @State private var pickedSources: [any ImportSource] = []
    @State private var isSelecting = false
    @State private var selection = Set<String>()
    @State private var confirmDelete = false
    @State private var confirmSave = false
    @State private var confirmDeleteDocuments = false
    @State private var showAddToAlbum = false
    @State private var viewing: ViewerTarget?
    @State private var viewingDocument: DocumentTarget?
    @State private var editingNote: NoteTarget?
    @State private var showScanner = false
    @State private var scannedPDF: Data?
    @State private var showFileImporter = false
    @State private var showAddToFolder = false
    /// Open folder levels of the Documents tab, for the path bar.
    @State private var documentsPath: [FolderRoute] = []
    @State private var albumsPath = NavigationPath()
    /// Folder that receives the scanned or imported documents; nil for none.
    @State private var importFolderID: String?
    @State private var nameRequest: NameRequest?
    @State private var settingsPath = NavigationPath()
    /// Only the Enclave Link page, opened from its card.
    @State private var photosPath = NavigationPath()
    @State private var showWhatsNew = false
    @State private var sharedFile: SharedFile?
    /// Kept apart from `sharedFile`, which is already nil when the sheet's dismiss handler runs.
    @State private var tempURL: URL?
    @State private var exportMessage: String?
    /// The read-only notice is shown once per unlock unless the user confirms the files.
    @State private var readOnlyNoticeDismissed = false

    init(vault: VaultService, firstRun: FirstRun) {
        self.vault = vault
        self.firstRun = firstRun
        let store = LibraryStore(vault: vault)
        _store = State(initialValue: store)
        _importer = State(initialValue: ImportCoordinator(vault: vault, store: store))
        _bulk = State(initialValue: BulkExporter(store: store, vault: vault))
        #if DEBUG
            let demo: [String: Section] = [
                "albums": .albums, "trash": .trash, "documents": .documents, "settings": .settings,
                "encryption": .settings, "backup": .settings, "security": .settings, "intruders": .albums,
                "inner-enclave": .settings, "link": .settings,
            ]
            var routes: [String: [SettingsView.Route]] = [
                "encryption": [.encryption], "backup": [.backup], "security": [.security],
                "inner-enclave": [.security, .innerEnclave],
            ]
            #if ZE_LINK
                routes["link"] = [.link]
            #endif
            if DemoMode.isRequested, let screen = DemoMode.screen, let start = demo[screen] {
                _section = State(initialValue: start)
                if let route = routes[screen] {
                    _settingsPath = State(initialValue: NavigationPath(route))
                }
                if screen == "intruders" {
                    _albumsPath = State(initialValue: NavigationPath([IntrudersRoute()]))
                }
            }
        #endif
    }

    @Namespace private var zoom

    var body: some View {
        TabView(selection: sectionSelection) {
            Tab("All Photos", systemImage: "photo.on.rectangle", value: Section.photos) {
                NavigationStack(path: $photosPath) {
                    photos
                        #if ZE_LINK
                            .safeAreaInset(edge: .top) { LinkLoadingCard() }
                            .safeAreaInset(edge: .top) {
                                LinkCard(vault: vault, items: ownItems, isImporting: importer.isRunning)
                            }
                            .navigationDestination(for: SettingsView.Route.self) { route in
                                // The page behind the card, and what it leads to.
                                switch route {
                                case .linkCloud: LinkCloudSeesView()
                                case .linkFiles: LinkFilesView()
                                case .linkDuress: DuressView(vault: vault, fromLink: true)
                                default: EnclaveLinkPage(vault: vault).zooms(from: LinkCard.zoomID)
                                }
                            }
                        #endif
                        .navigationTitle("All Photos")
                        .toolbar { commonToolbar }
                        .toolbar { photosToolbar }
                        .toolbar(isSelecting ? .hidden : .visible, for: .tabBar)
                        .confirmSheet(
                            isPresented: $confirmDelete, systemImage: "trash",
                            title: "Delete \(selection.count) items?",
                            message: "Deleted items stay in the Trash for 30 days.",
                            actions: [
                                ConfirmAction(title: "Delete", role: .destructive, action: trashSelection)
                            ]
                        )
                        .confirmSheet(
                            isPresented: $confirmSave, systemImage: "photo.badge.plus",
                            title: "Save \(selection.count) items to Photos?",
                            actions: [ConfirmAction(title: "Save to Photos") { saveToPhotos(selectedPhotos) }]
                        )
                        .safeAreaInset(edge: .bottom) { progressBar }
                }
            }
            Tab("Documents", systemImage: "doc.text", value: Section.documents) {
                NavigationStack(path: $documentsPath) {
                    documentsLevel(folderID: nil)
                    .toolbar { commonToolbar }
                    .navigationDestination(for: FolderRoute.self) { route in
                        documentsLevel(folderID: route.id)
                            .onDisappear {
                                isSelecting = false
                                selection = []
                            }
                    }
                    .confirmSheet(
                        isPresented: $confirmDeleteDocuments, systemImage: "trash",
                        title: "Delete \(selection.count) items?",
                        message: "Deleted items stay in the Trash for 30 days.",
                        actions: [
                            ConfirmAction(title: "Delete", role: .destructive, action: trashSelection)
                        ]
                    )
                    .safeAreaInset(edge: .bottom) { progressBar }
                }
            }
            Tab("Albums", systemImage: "rectangle.stack", value: Section.albums) {
                NavigationStack(path: $albumsPath) {
                    AlbumsView(store: store)
                    .navigationTitle("Albums")
                    .toolbar { commonToolbar }
                    .navigationDestination(for: AlbumRoute.self) { route in
                        AlbumDetailView(
                            store: store, albumID: route.id, isImporting: importer.isRunning,
                            isExporting: bulk.isRunning,
                            onImport: { startImport(into: route.id) },
                            onCapture: { startCapture(into: route.id) },
                            onOpen: { viewing = ViewerTarget(startID: $0.id, albumID: route.id) },
                            onSaveToPhotos: { saveToPhotos($0) })
                            .zooms(from: "album-\(route.id)")
                    }
                    .navigationDestination(for: IntrudersRoute.self) { _ in
                        IntrudersView(store: store, onShare: share)
                            .onAppear { vault.rating.holdBack() }
                    }
                    .safeAreaInset(edge: .bottom) { progressBar }
                }
            }
            Tab("Trash", systemImage: "trash", value: Section.trash) {
                NavigationStack {
                    TrashView(
                        store: store, gate: gate, isSelecting: $isSelecting, selection: $selection,
                        onOpen: { viewing = ViewerTarget(startID: $0.id, albumID: nil, inTrash: true) }
                    )
                    .navigationTitle("Trash")
                    .toolbar { lockToolbar }
                    .toolbar(isSelecting ? .hidden : .visible, for: .tabBar)
                }
            }
            .badge(store.trashed.count + store.trashedFolders.count)
            Tab("Settings", systemImage: "gearshape", value: Section.settings) {
                NavigationStack(path: $settingsPath) {
                    SettingsView(vault: vault)
                        .navigationTitle("Settings")
                        .toolbar { lockToolbar }
                }
            }
        }
        .task {
            // The first run closes above this screen; a sheet of the import must not meet that.
            guard !Task.isCancelled else { return }
            importer.start(firstRun.finish(), isFirstRun: true)
            await store.reload()
            await store.purgeExpired()
            // After the intruder report, if there is one; never on top of it.
            if WhatsNew.shouldShow(), vault.intruderReport == nil { showWhatsNew = true }
            #if DEBUG
                if DemoMode.isRequested, DemoMode.screen == "viewer", let first = store.photos.dropFirst(3).first {
                    viewing = ViewerTarget(startID: first.id, albumID: nil)
                }
            #endif
        }
        // The import starts only after the picker is fully dismissed: a quick import would
        // otherwise present its result sheet during the dismissal and break the presentation state.
        .fullScreenCover(
            isPresented: $showPicker,
            onDismiss: { startPickedImport() }
        ) {
            PhotoPicker { sources in
                pickedSources = sources
                showPicker = false
            }
            .ignoresSafeArea()
            .privacyCover()
        }
        .fullScreenCover(
            isPresented: $showCamera, onDismiss: { startPickedImport(fromCamera: true) }
        ) {
            CameraPicker { source in
                pickedSources = source.map { [$0] } ?? []
                showCamera = false
            }
            .ignoresSafeArea()
            .privacyCover()
        }
        .fullScreenCover(
            isPresented: $showScanner, onDismiss: startScanImport
        ) {
            DocumentScanner { pdf in
                scannedPDF = pdf
                showScanner = false
            }
            .ignoresSafeArea()
            .privacyCover()
        }
        .fileImporter(
            isPresented: $showFileImporter, allowedContentTypes: [.data], allowsMultipleSelection: true
        ) { result in
            guard case .success(let urls) = result, !urls.isEmpty else { return }
            importer.start(urls.map(DocumentFileSource.init), albumID: importFolderID)
            importFolderID = nil
        }
        .fullScreenCover(item: $viewingDocument) { target in
            Group {
                if target.isFile {
                    StoredFileView(store: store, itemID: target.id)
                } else {
                    DocumentViewer(store: store, itemID: target.id)
                }
            }
                .privacyCover()
                .zooms(from: DocumentsView.zoomID(target.id, in: target.folderID))
        }
        .fullScreenCover(item: $editingNote) { target in
            NoteEditor(vault: vault, store: store, item: target.item, folderID: target.folderID)
                .privacyCover()
                .zooms(from: DocumentsView.zoomID(target.item?.id ?? "new", in: target.folderID))
        }
        .sheet(item: $nameRequest) { NameSheet(request: $0) }
        .sheet(isPresented: $showAddToFolder) {
            MoveToFolderSheet(store: store, itemIDs: selection) {
                selection = []
                isSelecting = false
            }
        }
        .sheet(isPresented: $showAddToAlbum) {
            AddToAlbumSheet(store: store, itemIDs: selection) {
                selection = []
                isSelecting = false
            }
        }
        .sheet(isPresented: $gate.isPresentingRequired) {
            PremiumRequiredSheet(feature: gate.requested)
        }
        .sheet(
            isPresented: Binding(
                get: { vault.isReadOnly && !readOnlyNoticeDismissed },
                set: { if !$0 { readOnlyNoticeDismissed = true } })
        ) {
            ReadOnlyNoticeSheet(vault: vault)
                .privacyCover()
        }
        .fullScreenCover(item: $viewing) { target in
            ViewerView(
                store: store, startID: target.startID, albumID: target.albumID, inTrash: target.inTrash
            )
            .privacyCover()
        }
        .sheet(
            isPresented: Binding(
                get: { importer.summary != nil }, set: { if !$0 { importer.summary = nil } })
        ) {
            if let summary = importer.summary {
                ImportResultSheet(summary: summary, onFailure: { vault.rating.holdBack() }) { importer.summary = nil }
                    .privacyCover()
            }
        }
        .sheet(isPresented: $showRecoveryKey) {
            RotateRecoveryFlow(
                vault: vault, isFirstKey: true, asksFirst: true, onDecline: { vault.declineRecoveryKeySheet() }
            ) { showRecoveryKey = false }
                .privacyCover()
        }
        .sheet(isPresented: $showWhatsNew) {
            WhatsNewSheet(
                onLink: {
                    #if ZE_LINK
                        section = .settings
                        settingsPath = NavigationPath([SettingsView.Route.link])
                    #endif
                },
                onEncryption: {
                    section = .settings
                    settingsPath = NavigationPath([SettingsView.Route.encryption])
                },
                onPremium: {
                    section = .settings
                    settingsPath = NavigationPath([SettingsView.Route.premium])
                })
        }
        .sheet(item: Binding(get: { vault.intruderReport }, set: { vault.intruderReport = $0 })) { report in
            IntruderReportSheet(
                report: report,
                onShow: {
                    section = .albums
                    albumsPath = NavigationPath([IntrudersRoute()])
                },
                onDeleteAll: {
                    Task { _ = await store.deletePermanently(ids: Set(report.entries.map(\.id))) }
                })
            .task { await store.reload() }
        }
        .sheet(item: $sharedFile, onDismiss: removeSharedFile) { file in
            ShareSheet(url: file.url, onDone: removeSharedFile)
        }
        .alert(
            "Export", isPresented: Binding(get: { exportMessage != nil }, set: { if !$0 { exportMessage = nil } })
        ) {
            Button("OK") {}
        } message: {
            Text(exportMessage ?? "")
        }
        .alert("Export", isPresented: Binding(get: { bulk.message != nil }, set: { if !$0 { bulk.message = nil } })) {
            Button("OK") {}
        } message: {
            Text(bulk.message ?? "")
        }
        .fileImporter(
            isPresented: Binding(get: { bulk.awaitingFolder != nil }, set: { if !$0 { bulk.awaitingFolder = nil } }),
            allowedContentTypes: [.folder]
        ) { result in
            let items = bulk.awaitingFolder ?? []
            bulk.awaitingFolder = nil
            if case .success(let folder) = result { bulk.start(items, to: .folder(folder)) }
        }
        .environment(\.zoom, zoom)
        .onAppear {
            #if ZE_LINK
                bulk.load = { [link] item in await link.loadOriginal(of: item) }
            #endif
        }
        .onChange(of: scenePhase) { _, phase in
            // In the background iOS may end the app at any moment: stop between two items.
            if phase == .background { bulk.cancel() }
        }
        .onDisappear {
            importer.cancel()
            exporter.cancel()
            bulk.cancel()
            removeSharedFile()
        }
        .onChange(of: importer.cleanImports) { ratingDue = true }
        .onChange(of: importer.importsWithItems) { keyDue = vault.isRecoveryKeySheetDue() }
        .task(id: keyDue && isInOverview) { await offerRecoveryKey() }
        .onChange(of: isInOverview) { _, inOverview in
            // Moved on to something else; the result sheet of the import itself does not count.
            if !inOverview, importer.summary == nil { ratingDue = false }
        }
        .task(id: ratingDue && isInOverview) { await askForRating() }
        #if ZE_LINK
            // A pass changed the library: another device added, moved or deleted items.
            .onChange(of: link.revision) { Task { await store.reload() } }
            .modifier(
                LinkAlertModifier {
                    section = .settings
                    settingsPath = NavigationPath([SettingsView.Route.link])
                })
        #endif
    }

    /// Without trash and intruder photos.
    private var ownItems: Int { store.items.count { $0.trashedAt == nil && !$0.isIntruder } }

    /// Photos or documents with nothing on top and nothing going on.
    private var isInOverview: Bool {
        (section == .photos || section == .documents) && !importer.isRunning && importer.summary == nil
            && photosPath.isEmpty
            && viewing == nil && viewingDocument == nil && editingNote == nil && vault.intruderReport == nil && sharedFile == nil
            && nameRequest == nil && exportMessage == nil && bulk.message == nil && !bulk.isRunning && !isSelecting
            && !(showPicker || showCamera || showScanner || showFileImporter || showWhatsNew || showRecoveryKey)
            && !(showAddToAlbum || showAddToFolder || gate.isPresentingRequired)
    }

    /// After an import into a vault whose key was not saved yet: at most once a day, until the key is
    /// saved or "Don't ask again" was chosen. Settings has the key either way.
    private func offerRecoveryKey() async {
        guard keyDue, isInOverview else { return }
        do { try await Task.sleep(for: .milliseconds(600)) } catch { return }
        keyDue = false
        guard vault.isRecoveryKeySheetDue() else { return }
        vault.recoveryKeySheetShown()
        // Not on the same day as the key.
        ratingDue = false
        vault.rating.holdBack()
        showRecoveryKey = true
    }

    private func askForRating() async {
        guard ratingDue, isInOverview else { return }
        do { try await Task.sleep(for: RatingPrompt.delay) } catch { return }
        ratingDue = false
        #if DEBUG
            if DemoMode.isRequested { return }
        #endif
        guard
            vault.rating.shouldAsk(
                isMainVault: vault.isMainVault, items: ownItems, purchased: entitlements.purchaseDate)
        else { return }
        vault.rating.markAsked()
        requestReview()
    }

    @ViewBuilder
    private var photos: some View {
        if store.photos.isEmpty, importer.isRunning || !firstRun.selection.isEmpty {
            // The first photos are on their way in; the bar below shows the progress.
            ProgressView().frame(maxWidth: .infinity, maxHeight: .infinity)
        } else if store.photos.isEmpty {
            ContentUnavailableView {
                Label("No photos yet", systemImage: "photo.on.rectangle.angled")
            } description: {
                Text("Photos and videos you add to the vault will appear here.")
            } actions: {
                Menu("Import") { importActions(into: nil) }
                    .buttonStyle(.glassProminent)
                    .foregroundStyle(Theme.onAccent)
            }
        } else {
            PhotoGrid(
                store: store, items: store.photos, zoomScope: ViewerView.allScope, isSelecting: isSelecting, selection: $selection,
                onOpen: { viewing = ViewerTarget(startID: $0.id, albumID: nil) },
                actions: GridActions(
                    share: share,
                    addToAlbum: { item in
                        gate.perform(.albums, entitlements: entitlements) {
                            selection = [item.id]
                            showAddToAlbum = true
                        }
                    },
                    delete: { item in
                        selection = [item.id]
                        confirmDelete = true
                    }))
        }
    }

    /// Albums are a premium feature; selecting the tab goes through the gate.
    private var sectionSelection: Binding<Section> {
        Binding(
            get: { section },
            set: { newValue in
                // The Albums tab also holds the trash, so it opens without premium;
                // creating an album and opening the trash go through the gate there.
                if newValue == .settings {
                    // Backup restore and import must not run alongside a photo import.
                    if !importer.isRunning { show(.settings) }
                } else {
                    show(newValue)
                }
            })
    }

    /// One level of the Documents tab; the root and every folder share the same view.
    private func documentsLevel(folderID: String?) -> some View {
        DocumentsView(
            store: store, folderID: folderID, isImporting: importer.isRunning,
            onScan: { folder in
                importFolderID = folder
                showScanner = true
            },
            onImportFiles: { folder in
                importFolderID = folder
                showFileImporter = true
            },
            onNewNote: { folder in
                // Nothing can be written while the vault is read-only; its notice says why.
                if vault.isReadOnly {
                    readOnlyNoticeDismissed = false
                } else {
                    editingNote = NoteTarget(item: nil, folderID: folder)
                }
            },
            onOpen: { item in
                if item.isNote {
                    editingNote = NoteTarget(item: item, folderID: folderID)
                } else {
                    viewingDocument = DocumentTarget(id: item.id, folderID: folderID, isFile: item.isFile)
                }
            },
            actions: documentActions,
            onNavigate: { target in
                if let target, let index = documentsPath.firstIndex(where: { $0.id == target }) {
                    documentsPath.removeSubrange((index + 1)...)
                } else {
                    documentsPath.removeAll()
                }
            },
            onOpenFolder: { documentsPath.append(FolderRoute(id: $0)) },
            isSelecting: $isSelecting, selection: $selection
        )
        .toolbar { documentsSelectionToolbar }
        .toolbar(isSelecting ? .hidden : .visible, for: .tabBar)
    }

    /// Long-press actions on a document; deleting and adding to a folder reuse the selection sheets.
    private var documentActions: DocumentActions {
        DocumentActions(
            share: share,
            rename: { item in
                nameRequest = NameRequest(
                    title: "Rename document", icon: "doc.text.fill", placeholder: "Name", confirm: "Rename", initial: item.renameTitle
                ) { await store.renameDocument(id: item.id, to: $0) }
            },
            // The sheet gates folders itself; moving out to Unsorted needs no premium.
            move: { item in
                selection = [item.id]
                showAddToFolder = true
            },
            delete: { item in
                selection = [item.id]
                confirmDeleteDocuments = true
            })
    }

    /// Decrypts the original into a temporary file for the share sheet; removed when it closes.
    private func share(_ item: LibraryItem) {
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
            onFailure: { exportMessage = $0 })
    }

    private func removeSharedFile() {
        TemporaryFiles.remove(tempURL)
        tempURL = nil
        sharedFile = nil
    }

    private func trashSelection() {
        let ids = selection
        Task {
            _ = await store.trash(ids: ids)
            selection = []
            isSelecting = false
        }
    }

    /// Selected items in library order.
    private var selectedItems: [LibraryItem] { store.items.filter { selection.contains($0.id) } }

    private var selectedPhotos: [LibraryItem] { store.photos.filter { selection.contains($0.id) } }

    /// One item is free, more need Premium. Returns whether the export started.
    @discardableResult
    private func exportGated(_ items: [LibraryItem], start: @escaping () -> Void) -> Bool {
        guard !items.isEmpty, !bulk.isRunning else { return false }
        let run = {
            start()
            selection = []
            isSelecting = false
        }
        guard BulkExporter.needsPremium(items.count) else {
            run()
            return true
        }
        return gate.perform(.bulkExport, entitlements: entitlements, action: run)
    }

    @discardableResult
    private func saveToPhotos(_ items: [LibraryItem]) -> Bool {
        exportGated(items) { bulk.start(items, to: .photos) }
    }

    private func exportDocuments(_ items: [LibraryItem]) {
        exportGated(items) { bulk.awaitingFolder = items }
    }

    private func show(_ new: Section) {
        // A backup import in Settings may have changed the library.
        if section == .settings, new != .settings { Task { await store.reload() } }
        section = new
        isSelecting = false
        selection = []
    }

    private func startImport(into albumID: String?) {
        importAlbumID = albumID
        showPicker = true
    }

    private func startCapture(into albumID: String?) {
        importAlbumID = albumID
        showCamera = true
    }

    /// A scan is imported only after the scanner is fully dismissed, like picked photos.
    private func startScanImport() {
        guard let pdf = scannedPDF else { return }
        scannedPDF = nil
        importer.start(
            [ScannedDocumentSource(pdf: pdf, name: DocumentPDF.scanName())], albumID: importFolderID,
            reportSuccess: false)
        importFolderID = nil
    }

    private func startPickedImport(fromCamera: Bool = false) {
        let sources = pickedSources
        pickedSources = []
        importer.start(sources, albumID: importAlbumID, reportSuccess: !fromCamera)
        importAlbumID = nil
    }

    @ViewBuilder
    private func importActions(into albumID: String?) -> some View {
        Button("Import from Photos", systemImage: "photo.on.rectangle") { startImport(into: albumID) }
        if CameraPicker.isAvailable {
            Button("Take Photo or Video", systemImage: "camera") { startCapture(into: albumID) }
        }
    }

    @ViewBuilder
    private var progressBar: some View {
        if importer.isRunning {
            progressCapsule(
                importer.progress,
                Text("Importing \(min(importer.done + 1, importer.total)) of \(importer.total)"),
                cancel: importer.cancel)
        } else if bulk.isRunning {
            progressCapsule(bulk.progress, Text("Exporting…"), cancel: bulk.cancel)
                .accessibilityLabel("Export progress")
        } else if exporter.showsProgress {
            progressCapsule(exporter.progress, Text("Exporting…"), cancel: exporter.cancel)
        }
    }

    private func progressCapsule(_ value: Double, _ label: Text, cancel: @escaping () -> Void) -> some View {
        HStack(spacing: 12) {
            ProgressView(value: value)
            label
                .font(.footnote)
            Button("Cancel", role: .cancel, action: cancel)
                .font(.footnote)
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 10)
        .glassEffect(.regular, in: .capsule)
        .padding(.horizontal)
        .padding(.bottom, 8)
        .accessibilityElement(children: .combine)
    }

    /// Top left of every tab: lock the vault.
    @ToolbarContentBuilder
    private var commonToolbar: some ToolbarContent {
        lockToolbar
    }

    /// Hidden while selecting: the top bar then holds only Select All and Done.
    @ToolbarContentBuilder
    private var lockToolbar: some ToolbarContent {
        if !isSelecting {
            ToolbarItem(placement: .topBarLeading) {
                Button("Lock", systemImage: "lock.fill") { vault.lockByUser() }
                    .accessibilityLabel("Lock vault")
            }
        }
    }

    @ToolbarContentBuilder
    private var doneToolbar: some ToolbarContent {
        ToolbarItem(placement: .topBarTrailing) {
            Button("Done") {
                isSelecting = false
                selection = []
            }
        }
    }

    @ToolbarContentBuilder
    private var documentsSelectionToolbar: some ToolbarContent {
        if isSelecting {
            doneToolbar
            ToolbarItem(placement: .bottomBar) {
                Button("Move", systemImage: "folder") { showAddToFolder = true }
                    .disabled(selection.isEmpty)
                    .accessibilityLabel("Move selected documents")
            }
            ToolbarSpacer(.flexible, placement: .bottomBar)
            ToolbarItem(placement: .bottomBar) {
                BulkExportButton(
                    title: "Export", systemImage: "square.and.arrow.up", accessibility: "Export selected documents",
                    count: selection.count
                ) { exportDocuments(selectedItems) }
                .disabled(selection.isEmpty || bulk.isRunning)
            }
            ToolbarSpacer(.flexible, placement: .bottomBar)
            ToolbarItem(placement: .bottomBar) {
                Button("Delete", systemImage: "trash", role: .destructive) { confirmDeleteDocuments = true }
                    .tint(.red)
                    .disabled(selection.isEmpty)
                    .accessibilityLabel("Delete selected items")
            }
        }
    }

    @ToolbarContentBuilder
    private var photosToolbar: some ToolbarContent {
        if isSelecting {
            ToolbarItem(placement: .topBarLeading) {
                SelectAllButton(ids: store.photos.map(\.id), selection: $selection)
            }
            doneToolbar
            ToolbarItem(placement: .bottomBar) {
                Button("Add to album", systemImage: "rectangle.stack.badge.plus") {
                    gate.perform(.albums, entitlements: entitlements) { showAddToAlbum = true }
                }
                .disabled(selection.isEmpty)
                .accessibilityLabel("Add selected items to album")
            }
            ToolbarSpacer(.flexible, placement: .bottomBar)
            ToolbarItem(placement: .bottomBar) {
                BulkExportButton(
                    title: "Save to Photos", systemImage: "photo.badge.plus",
                    accessibility: "Save selected items to Photos", count: selection.count
                ) {
                    // Without Premium the page comes at once, there is nothing to confirm.
                    if BulkExporter.isLocked(selection.count, for: entitlements) {
                        saveToPhotos(selectedPhotos)
                    } else {
                        confirmSave = true
                    }
                }
                .disabled(selection.isEmpty || bulk.isRunning)
            }
            ToolbarSpacer(.flexible, placement: .bottomBar)
            ToolbarItem(placement: .bottomBar) {
                Button("Delete", systemImage: "trash", role: .destructive) { confirmDelete = true }
                    .tint(.red)
                    .disabled(selection.isEmpty)
                    .accessibilityLabel("Delete selected items")
            }
        } else {
            ToolbarItem(placement: .primaryAction) {
                Button("Select") { isSelecting = true }
                    .disabled(store.photos.isEmpty)
            }
            ToolbarItem(placement: .primaryAction) {
                Menu("Import", systemImage: "plus") { importActions(into: nil) }
                    .disabled(importer.isRunning)
                    .accessibilityLabel("Import photos and videos")
            }
        }
    }
}
