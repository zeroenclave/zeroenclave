import AVKit
import SwiftUI

/// Full-screen pager over the library.
struct ViewerView: View {
    let store: LibraryStore
    /// Restricts the pager to one album; nil shows the whole library.
    let albumID: String?
    /// Shows Recently Deleted: view only, deleting is permanent.
    let inTrash: Bool
    @State var currentID: String
    @Environment(\.dismiss) private var dismiss
    @Environment(\.zoom) private var zoom
    @Environment(Entitlements.self) private var entitlements
    @State private var gate = PremiumGate()
    @State private var showAddToAlbum = false
    @State private var showInfo = false
    @State private var confirmDelete = false
    @State private var confirmRestore = false
    @State private var isExporting = false
    @State private var sharedFile: SharedFile?
    /// Kept apart from `sharedFile`, which is already nil when the sheet's dismiss handler runs.
    @State private var tempURL: URL?
    @State private var exportMessage: String?
    /// Tapping the photo hides the bars for an unobstructed full-screen view.
    @State private var chromeHidden = false

    init(
        store: LibraryStore, startID: String, albumID: String? = nil, inTrash: Bool = false
    ) {
        self.store = store
        self.albumID = albumID
        self.inTrash = inTrash
        _currentID = State(initialValue: startID)
    }

    private var items: [LibraryItem] {
        // Items hidden from All Photos (locked albums) are not viewable from the trash.
        if inTrash { return store.trashed.filter { !$0.hiddenInAll } }
        return albumID.map(store.items(in:)) ?? store.photos
    }

    /// Grids name the same photo differently; the viewer closes into the one it came from.
    static func zoomID(_ scope: String, _ id: String) -> String { "photo-\(scope)-\(id)" }
    static let allScope = "all"
    static let trashScope = "trash"

    private var current: LibraryItem? { items.first { $0.id == currentID } }

    private var dateTitle: String {
        current?.date.formatted(.dateTime.day().month(.wide).year()) ?? ""
    }

    var body: some View {
        NavigationStack {
            TabView(selection: $currentID) {
                ForEach(items) { item in
                    ViewerPage(store: store, item: item) {
                        withAnimation(.easeInOut(duration: 0.2)) { chromeHidden.toggle() }
                    }
                    .tag(item.id)
                }
            }
            .tabViewStyle(.page(indexDisplayMode: .never))
            .background(.black)
            .ignoresSafeArea()
            .toolbar(chromeHidden ? .hidden : .visible, for: .navigationBar, .bottomBar)
            .statusBarHidden(chromeHidden)
            .toolbarBackground(.visible, for: .navigationBar)
            .navigationTitle(Text(dateTitle))
            .navigationBarTitleDisplayMode(.inline)
            // Photo first: white controls on black, actions at the bottom within thumb reach.
            .toolbarColorScheme(.dark, for: .navigationBar, .bottomBar)
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    Button("Close", systemImage: "xmark") { dismiss() }
                        .accessibilityLabel("Close viewer")
                }
                ToolbarItem(placement: .topBarTrailing) {
                    Button("Info", systemImage: "info.circle") { showInfo = true }
                        .disabled(current == nil)
                }
                .zoomSource("photo-info", in: zoom)
                ToolbarItem(placement: .bottomBar) {
                    if inTrash {
                        // In the trash the item is not exported but brought back.
                        Button("Restore", systemImage: "arrow.uturn.backward") { confirmRestore = true }
                            .disabled(current == nil)
                            .accessibilityLabel("Restore")
                    } else {
                        Menu("Share", systemImage: "square.and.arrow.up") {
                            Button("Save to Photos", systemImage: "photo.badge.plus") { export(.photos) }
                            Button("Share…", systemImage: "square.and.arrow.up") { export(.share) }
                        }
                        .disabled(current == nil || isExporting)
                        .accessibilityLabel("Export original")
                    }
                }
                ToolbarSpacer(.flexible, placement: .bottomBar)
                if !inTrash {
                    ToolbarItem(placement: .bottomBar) {
                        Button("Add to album", systemImage: "rectangle.stack.badge.plus") {
                            gate.perform(.albums, entitlements: entitlements) { showAddToAlbum = true }
                        }
                        .disabled(current == nil)
                        .accessibilityLabel("Add to album")
                    }
                    ToolbarSpacer(.flexible, placement: .bottomBar)
                }
                ToolbarItem(placement: .bottomBar) {
                    Button("Delete", systemImage: "trash", role: .destructive) { confirmDelete = true }
                        .disabled(current == nil)
                        .accessibilityLabel(inTrash ? "Delete permanently" : "Delete")
                }
            }
            .confirmSheet(
                isPresented: $confirmDelete, systemImage: "trash",
                title: inTrash ? "Delete this item permanently?" : "Delete this item?",
                message: inTrash ? "This cannot be undone." : "Deleted items stay in the Trash for 30 days.",
                actions: [
                    ConfirmAction(
                        title: inTrash ? "Delete permanently" : "Delete", role: .destructive,
                        action: deleteCurrent)
                ])
            .confirmSheet(
                isPresented: $confirmRestore, systemImage: "arrow.uturn.backward",
                title: "Restore this item?",
                message: "It is restored to where it was before it was deleted.",
                actions: [ConfirmAction(title: "Restore", action: restoreCurrent)])
            .sheet(isPresented: $showAddToAlbum) {
                if let current {
                    AddToAlbumSheet(store: store, itemIDs: [current.id]) {}
                }
            }
            .sheet(isPresented: $gate.isPresentingRequired) {
                PremiumRequiredSheet(feature: gate.requested)
            }
            .sheet(isPresented: $showInfo) {
                if let current { InfoSheet(item: current).privacyCover().zooms(from: "photo-info") }
            }
            .sheet(item: $sharedFile, onDismiss: removeSharedFile) { file in
                ShareSheet(url: file.url, onDone: removeSharedFile)
                    .privacyCover()
            }
            .alert(
                "Export", isPresented: Binding(get: { exportMessage != nil }, set: { if !$0 { exportMessage = nil } })
            ) {
                Button("OK") {}
            } message: {
                Text(exportMessage ?? "")
            }
            .onDisappear(perform: removeSharedFile)
        }
        .preferredColorScheme(.dark)
        .tint(.white)
        // Back into the photo shown last, not the one opened first.
        .zooms(from: Self.zoomID(inTrash ? Self.trashScope : albumID ?? Self.allScope, currentID))
    }

    private enum Destination { case photos, share }

    /// Decrypts the original of the current item into memory and hands it to its destination.
    private func export(_ destination: Destination) {
        guard let item = current, !isExporting else { return }
        isExporting = true
        Task {
            defer { isExporting = false }
            if destination == .share {
                do {
                    let url = try await store.exportFile(for: item)
                    tempURL = url
                    sharedFile = SharedFile(url: url)
                } catch {
                    exportMessage = ItemExport.message(for: error)
                }
                return
            }
            guard let data = await store.originalData(for: item) else {
                exportMessage = String(localized: "The item could not be read.")
                return
            }
            do {
                try await ItemExport.saveToPhotos(data, item: item)
                exportMessage = String(localized: "Saved to Photos.")
            } catch ItemExport.Failure.denied {
                exportMessage = String(localized: "No permission to add photos.")
            } catch {
                exportMessage = String(localized: "The item could not be exported.")
            }
        }
    }

    private func removeSharedFile() {
        TemporaryFiles.remove(tempURL)
        tempURL = nil
        sharedFile = nil
    }

    /// Takes the current item out of the trash and shows the next one.
    private func restoreCurrent() {
        gate.perform(.trashRestore, entitlements: entitlements) {
            let (id, next) = (currentID, neighbour(of: currentID))
            Task {
                guard await store.restore(ids: [id]) else { return }
                if let next { currentID = next } else { dismiss() }
            }
        }
    }

    /// The item after `id`, else the one before; nil if it is the only one.
    private func neighbour(of id: String) -> String? {
        let items = items
        guard let index = items.firstIndex(where: { $0.id == id }) else { return nil }
        let other = items.indices.contains(index + 1) ? index + 1 : index - 1
        return items.indices.contains(other) ? items[other].id : nil
    }

    private func deleteCurrent() {
        let items = items
        guard let index = items.firstIndex(where: { $0.id == currentID }) else { return }
        let neighbour = items.indices.contains(index + 1) ? index + 1 : index - 1
        let next = items.indices.contains(neighbour) ? items[neighbour].id : nil
        Task {
            let id = currentID
            let done = inTrash ? await store.deletePermanently(ids: [id]) : await store.trash(ids: [id])
            guard done else { return }
            if let next { currentID = next } else { dismiss() }
        }
    }
}

private struct ViewerPage: View {
    /// Follows Dynamic Type instead of a fixed point size.
    @ScaledMetric(relativeTo: .largeTitle) private var iconSize: CGFloat = 64

    let store: LibraryStore
    let item: LibraryItem
    let onSingleTap: () -> Void

    @Environment(\.displayScale) private var displayScale
    @State private var image: UIImage?
    @State private var session: VideoPlaybackSession?
    @State private var isStarting = false
    #if ZE_LINK
        @Environment(LinkService.self) private var link
    #endif
    /// Enclave Link is loading the original from iCloud.
    @State private var loadingOriginal = false
    /// Notes only (trash): shown to read, not to edit.
    @State private var noteText: String?

    var body: some View {
        GeometryReader { proxy in
            ZStack {
                if let noteText {
                    SecureNoteText(text: noteText, onTap: onSingleTap)
                        .environment(\.colorScheme, .dark)
                } else if item.isFile {
                    FileSummary(item: item)
                        .environment(\.colorScheme, .dark)
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                        .contentShape(.rect)
                        .onTapGesture(perform: onSingleTap)
                } else if let image {
                    ZoomableImage(image: image, isEnabled: !item.isVideo, onSingleTap: onSingleTap)
                        .accessibilityLabel(item.isVideo ? Text("Video") : Text("Photo"))
                } else {
                    ProgressView()
                }
                if item.isVideo {
                    Button(action: startPlayback) {
                        Image(systemName: "play.circle.fill")
                            .font(.system(size: iconSize))
                            .foregroundStyle(.white)
                            .shadow(radius: 6)
                    }
                    .disabled(isStarting || loadingOriginal)
                    .accessibilityLabel("Play video")
                }
            }
            .overlay(alignment: .bottom) {
                if loadingOriginal {
                    Label {
                        Text("Loading…")
                    } icon: {
                        ProgressView().tint(.white)
                    }
                    .font(.footnote.weight(.semibold))
                    .foregroundStyle(.white)
                    .padding(.horizontal, 14)
                    .padding(.vertical, 8)
                    .background(.black.opacity(0.45), in: .capsule)
                    .padding(.bottom, 96)
                }
            }
            .frame(width: proxy.size.width, height: proxy.size.height)
            .task(id: item.id) { await load(screen: proxy.size) }
        }
    }

    private func startPlayback() {
        guard session == nil, !isStarting else { return }
        isStarting = true
        Task {
            defer { isStarting = false }
            let started = await store.playbackSession(for: item)
            guard let started else { return }
            session = started
            NativeVideoPlayer.present(session: started) { stopPlayback() }
        }
    }

    private func stopPlayback() {
        session?.stop()
        session = nil
    }

    private func load(screen: CGSize) async {
        if item.isFile { return }
        image = await store.thumbnail(for: item, large: true)
        #if ZE_LINK
            // Enclave Link: the original may still be in iCloud; load it ahead of the pass.
            if link.isOn, let id = item.originalID, !link.isLocal(id) {
                loadingOriginal = true
                _ = await link.fetch(id)
                loadingOriginal = false
                if image == nil { image = await store.thumbnail(for: item, large: true) }
            }
        #endif
        if item.isNote { noteText = await store.noteText(for: item) }
        guard !item.isVideo else { return }
        let side = Int(max(screen.width, screen.height) * displayScale)
        if let full = await store.original(for: item, maxPixel: max(side, 1)) { image = full }
    }
}

/// Native AVKit player presented modally in full screen (with its own close button), without
/// external playback, Picture-in-Picture or Now Playing. Playback ends when it is dismissed.
/// System player whose content (video and controls) lives in a secure canvas, so frames are
/// blank in screenshots, screen recordings and mirroring.
final class NativeVideoPlayer: AVPlayerViewController {
    private var onClose: (() -> Void)?
    private let secureField = SecureCanvasField()

    @MainActor
    static func present(session: VideoPlaybackSession, onClose: @escaping () -> Void) {
        guard let player = session.player else { return onClose() }
        present(player: player, onStart: { session.play() }, onClose: onClose)
    }

    @MainActor
    static func present(player: AVPlayer, onStart: @escaping () -> Void, onClose: @escaping () -> Void) {
        guard
            let root = UIApplication.shared.connectedScenes
                .compactMap({ ($0 as? UIWindowScene)?.keyWindow }).first?.rootViewController
        else {
            onClose()
            return
        }
        var top = root
        while let presented = top.presentedViewController { top = presented }
        let controller = NativeVideoPlayer()
        controller.onClose = onClose
        controller.player = player
        controller.allowsPictureInPicturePlayback = false
        controller.canStartPictureInPictureAutomaticallyFromInline = false
        controller.updatesNowPlayingInfoCenter = false
        controller.videoGravity = .resizeAspect
        controller.modalPresentationStyle = .fullScreen
        top.present(controller, animated: true) { onStart() }
    }

    override func viewDidLoad() {
        super.viewDidLoad()
        secureField.frame = view.bounds
        secureField.autoresizingMask = [.flexibleWidth, .flexibleHeight]
        view.addSubview(secureField)
        moveContentIntoCanvas()
    }

    override func viewDidLayoutSubviews() {
        super.viewDidLayoutSubviews()
        // The player may add views lazily; keep everything inside the canvas.
        moveContentIntoCanvas()
        secureField.frame = view.bounds
    }

    private func moveContentIntoCanvas() {
        for sub in view.subviews where sub !== secureField {
            sub.removeFromSuperview()
            sub.translatesAutoresizingMaskIntoConstraints = true
            sub.autoresizingMask = [.flexibleWidth, .flexibleHeight]
            secureField.canvas.addSubview(sub)
            sub.frame = secureField.canvas.bounds
        }
        view.bringSubviewToFront(secureField)
    }

    override func viewDidDisappear(_ animated: Bool) {
        super.viewDidDisappear(animated)
        guard isBeingDismissed || presentingViewController == nil else { return }
        player = nil
        onClose?()
        onClose = nil
    }
}

/// Pinch and double-tap zoom backed by a scroll view, so it cooperates with the pager:
/// at fit size horizontal swipes page, zoomed in they pan until the image edge.
private struct ZoomableImage: UIViewRepresentable {
    let image: UIImage
    let isEnabled: Bool
    let onSingleTap: () -> Void

    func makeUIView(context: Context) -> ZoomingImageView { ZoomingImageView() }

    func updateUIView(_ view: ZoomingImageView, context: Context) {
        view.onSingleTap = onSingleTap
        view.isZoomEnabled = isEnabled
        view.setImage(image)
    }
}

final class ZoomingImageView: UIScrollView, UIScrollViewDelegate {
    private let content = SecureImageView()
    private var aspect: CGFloat = 0
    private var laidOutSize: CGSize = .zero
    private static let maxZoom: CGFloat = 6
    private static let doubleTapZoom: CGFloat = 3

    var onSingleTap: (() -> Void)?
    var isZoomEnabled = true {
        didSet {
            guard isZoomEnabled != oldValue else { return }
            if !isZoomEnabled { setZoomScale(1, animated: false) }
            maximumZoomScale = isZoomEnabled ? Self.maxZoom : 1
        }
    }

    init() {
        super.init(frame: .zero)
        delegate = self
        minimumZoomScale = 1
        maximumZoomScale = Self.maxZoom
        bouncesZoom = true
        showsHorizontalScrollIndicator = false
        showsVerticalScrollIndicator = false
        contentInsetAdjustmentBehavior = .never
        decelerationRate = .fast
        addSubview(content)

        let doubleTap = UITapGestureRecognizer(target: self, action: #selector(handleDoubleTap(_:)))
        doubleTap.numberOfTapsRequired = 2
        addGestureRecognizer(doubleTap)
        let singleTap = UITapGestureRecognizer(target: self, action: #selector(handleSingleTap))
        singleTap.require(toFail: doubleTap)
        addGestureRecognizer(singleTap)
    }

    required init?(coder: NSCoder) { nil }

    func setImage(_ image: UIImage) {
        guard content.imageView.image !== image else { return }
        content.imageView.image = image
        let newAspect = image.size.height > 0 ? image.size.width / image.size.height : 0
        // The thumbnail is replaced by the full image with the same aspect; keep the zoom then.
        if abs(newAspect - aspect) > 0.01 {
            aspect = newAspect
            setZoomScale(1, animated: false)
            layoutContent()
        }
    }

    override func layoutSubviews() {
        super.layoutSubviews()
        if bounds.size != laidOutSize {
            laidOutSize = bounds.size
            setZoomScale(1, animated: false)
            layoutContent()
        }
    }

    /// Sizes the content to fit at zoom scale 1.
    private func layoutContent() {
        guard aspect > 0, bounds.width > 0, bounds.height > 0 else { return }
        let fitsWidth = bounds.width / bounds.height < aspect
        let size =
            fitsWidth
            ? CGSize(width: bounds.width, height: bounds.width / aspect)
            : CGSize(width: bounds.height * aspect, height: bounds.height)
        content.frame = CGRect(origin: .zero, size: size)
        contentSize = size
        centerContent()
    }

    private func centerContent() {
        let x = max((bounds.width - contentSize.width) / 2, 0)
        let y = max((bounds.height - contentSize.height) / 2, 0)
        contentInset = UIEdgeInsets(top: y, left: x, bottom: y, right: x)
    }

    func viewForZooming(in scrollView: UIScrollView) -> UIView? { isZoomEnabled ? content : nil }

    func scrollViewDidZoom(_ scrollView: UIScrollView) { centerContent() }

    @objc private func handleDoubleTap(_ gesture: UITapGestureRecognizer) {
        guard isZoomEnabled else { return }
        if zoomScale > minimumZoomScale {
            setZoomScale(minimumZoomScale, animated: true)
            return
        }
        let point = gesture.location(in: content)
        let size = CGSize(width: bounds.width / Self.doubleTapZoom, height: bounds.height / Self.doubleTapZoom)
        zoom(
            to: CGRect(x: point.x - size.width / 2, y: point.y - size.height / 2, width: size.width, height: size.height),
            animated: true)
    }

    @objc private func handleSingleTap() { onSingleTap?() }
}

private struct InfoSheet: View {
    let item: LibraryItem
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            List {
                if let name = item.meta.filename { LabeledContent("Name", value: name) }
                LabeledContent("Date", value: item.date.formatted(date: .long, time: .shortened))
                if let size = item.meta.size {
                    LabeledContent("Size", value: size.formatted(.byteCount(style: .file)))
                }
                if let width = item.meta.width, let height = item.meta.height {
                    LabeledContent("Dimensions", value: "\(width) × \(height)")
                }
                if let seconds = item.durationSeconds {
                    LabeledContent(
                        "Duration", value: Duration.seconds(seconds).formatted(.time(pattern: .minuteSecond)))
                }
            }
            .navigationTitle("Info")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) { Button("Done") { dismiss() } }
            }
        }
        .presentationDetents([.medium])
    }
}
