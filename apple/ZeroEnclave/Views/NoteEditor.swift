import SwiftUI
import UIKit

/// The text of an open note. It lives in memory only and is written straight into the vault:
/// when the editor closes, before the vault locks, and with that when the app goes to the background.
@MainActor
@Observable
final class NoteSession {
    enum Phase { case loading, ready, failed }

    private(set) var phase = Phase.loading
    /// The keyboard is up.
    var isEditing = false
    /// Read by the editor once when it appears; not observed, typing must not redraw the view.
    @ObservationIgnored var text = "" {
        didSet {
            let blank = Self.isBlank(text)
            if blank != isBlank { isBlank = blank }
        }
    }
    private(set) var isBlank = true

    /// The version the text belongs to; every save replaces it. Nil until the first save.
    @ObservationIgnored private(set) var itemID: String?
    @ObservationIgnored private var savedText = ""
    /// Where the note belongs if its version is gone when it is saved.
    @ObservationIgnored private let folderIDs: [String]
    @ObservationIgnored private let item: LibraryItem?
    @ObservationIgnored private let vault: VaultService
    @ObservationIgnored private let store: LibraryStore
    @ObservationIgnored private var token: UUID?

    init(vault: VaultService, store: LibraryStore, item: LibraryItem?, folderID: String?) {
        self.vault = vault
        self.store = store
        self.item = item
        itemID = item?.id
        folderIDs = item.map { Array($0.albumIDs) } ?? folderID.map { [$0] } ?? []
    }

    var isNew: Bool { item == nil }

    /// Loads the text. One that cannot be read is never editable, so it is never overwritten.
    func open() async {
        guard phase == .loading else { return }
        if let item {
            guard let loaded = await store.noteText(for: item) else {
                phase = .failed
                return
            }
            savedText = loaded
            text = loaded
        }
        token = vault.registerEditor { [weak self] in self?.save() ?? true }
        phase = .ready
    }

    /// Typing counts as activity: the keyboard is not part of the window that watches for touches.
    func typed(_ new: String) {
        text = new
        vault.noteActivity()
    }

    /// Writes the text if it changed; false if that failed. A blank note is not written, one that
    /// was emptied goes to the trash as it was last saved.
    @discardableResult
    func save() -> Bool {
        guard phase == .ready, text != savedText else { return true }
        do {
            // Without a new id the old one stays: typing on replaces that version.
            if let id = try store.saveNote(base: itemID, folderIDs: folderIDs, text: text) { itemID = id }
            savedText = text
            return true
        } catch {
            return false
        }
    }

    /// Saves and returns the note as the library lists it now; nil if there is nothing to list.
    func savedItem() async -> LibraryItem? {
        guard save() else { return nil }
        await store.reload()
        return store.items.first { $0.id == itemID }
    }

    /// Moves the note to the trash, with what was typed last.
    func delete() async -> Bool {
        guard save() else { return false }
        if let itemID, !isBlank, await !store.trash(ids: [itemID]) { return false }
        close()
        return true
    }

    func close() {
        if let token { vault.unregisterEditor(token) }
        token = nil
    }

    private static func isBlank(_ text: String) -> Bool {
        !text.unicodeScalars.contains {
            !$0.properties.isWhitespace && $0.properties.generalCategory != .control
        }
    }
}

/// Reads and writes one text note. There is no save button; leaving saves.
struct NoteEditor: View {
    let store: LibraryStore

    @Environment(\.dismiss) private var dismiss
    @State private var session: NoteSession
    @State private var focus = NoteFocus()
    @State private var showFolders = false
    @State private var confirmDelete = false
    @State private var sharedFile: SharedFile?
    /// Kept apart from `sharedFile`, which is already nil when the sheet's dismiss handler runs.
    @State private var tempURL: URL?
    @State private var message: String?

    private let title: String
    private let isReadOnly: Bool

    init(vault: VaultService, store: LibraryStore, item: LibraryItem?, folderID: String?) {
        self.store = store
        title = item?.documentTitle ?? ""
        isReadOnly = vault.isReadOnly
        _session = State(initialValue: NoteSession(vault: vault, store: store, item: item, folderID: folderID))
    }

    var body: some View {
        NavigationStack {
            content
                .navigationTitle(title)
                .navigationBarTitleDisplayMode(.inline)
                .toolbar { toolbar }
        }
        // Closing goes through `close`, which keeps the editor open if the text cannot be saved.
        .interactiveDismissDisabled()
        .task {
            await session.open()
            guard session.isNew, session.phase == .ready else { return }
            // A keyboard raised while the page is still opening is dropped.
            try? await Task.sleep(for: .milliseconds(450))
            focus.raise()
        }
        .onDisappear {
            session.save()
            session.close()
            removeSharedFile()
            Task { await store.reload() }
        }
        .confirmSheet(
            isPresented: $confirmDelete, systemImage: "trash", title: "Delete this note?",
            message: "Deleted items stay in the Trash for 30 days.",
            actions: [
                ConfirmAction(title: "Delete", role: .destructive) {
                    Task { if await session.delete() { dismiss() } else { message = Self.notSaved } }
                }
            ])
        .sheet(isPresented: $showFolders) {
            MoveToFolderSheet(store: store, itemIDs: session.itemID.map { [$0] } ?? []) {}
        }
        .sheet(item: $sharedFile, onDismiss: removeSharedFile) { file in
            ShareSheet(url: file.url, onDone: removeSharedFile)
                .privacyCover()
        }
        .alert("Note", isPresented: Binding(get: { message != nil }, set: { if !$0 { message = nil } })) {
            Button("OK") {}
        } message: {
            Text(message ?? "")
        }
    }

    private static var notSaved: String { String(localized: "The note could not be saved.") }

    @ViewBuilder
    private var content: some View {
        switch session.phase {
        case .loading:
            ProgressView()
        case .failed:
            ContentUnavailableView("The note could not be opened.", systemImage: "exclamationmark.triangle")
        case .ready:
            // Inside the safe area, which ends above the keyboard: nothing typed can lie under it.
            SecureNoteText(
                text: session.text, isEditable: !isReadOnly, focus: focus,
                onChange: { session.typed($0) }, onEditing: { session.isEditing = $0 })
        }
    }

    @ToolbarContentBuilder
    private var toolbar: some ToolbarContent {
        ToolbarItem(placement: .topBarLeading) {
            Button("Close", systemImage: "xmark", action: close)
                .accessibilityLabel("Close note")
        }
        if session.isEditing {
            ToolbarItem(placement: .confirmationAction) {
                Button("Done") { focus.lower() }
            }
        }
        ToolbarItem(placement: .bottomBar) {
            Button("Share", systemImage: "square.and.arrow.up", action: share)
                .disabled(hasNothing)
        }
        ToolbarSpacer(.flexible, placement: .bottomBar)
        ToolbarItem(placement: .bottomBar) {
            Button("Move", systemImage: "folder", action: move)
                .disabled(hasNothing || isReadOnly)
        }
        ToolbarSpacer(.flexible, placement: .bottomBar)
        ToolbarItem(placement: .bottomBar) {
            Button("Delete", systemImage: "trash", role: .destructive) { confirmDelete = true }
                .disabled(hasNothing || isReadOnly)
        }
    }

    private var hasNothing: Bool { session.phase != .ready || session.isBlank }

    private func close() {
        if session.save() { dismiss() } else { message = Self.notSaved }
    }

    private func move() {
        Task {
            if await session.savedItem() != nil { showFolders = true } else { message = Self.notSaved }
        }
    }

    private func share() {
        Task {
            guard let item = await session.savedItem() else {
                message = Self.notSaved
                return
            }
            do {
                let url = try ItemExport.writeTemporary(Data(session.text.utf8), name: ItemExport.fileName(for: item))
                store.registerExport(url)
                tempURL = url
                sharedFile = SharedFile(url: url)
            } catch {
                message = String(localized: "The item could not be exported.")
            }
        }
    }

    private func removeSharedFile() {
        TemporaryFiles.remove(tempURL)
        tempURL = nil
        sharedFile = nil
    }
}

/// Raises and lowers the keyboard of the text view it is attached to.
@MainActor
final class NoteFocus {
    weak var textView: UITextView?

    func raise() { textView?.becomeFirstResponder() }
    func lower() { textView?.resignFirstResponder() }
}

/// Plain text in a secure canvas, so it is blank in screenshots, recordings and mirroring like
/// photos and PDFs. `text` is only read when the view is made; changes come out through `onChange`.
struct SecureNoteText: UIViewRepresentable {
    let text: String
    var isEditable = false
    var focus: NoteFocus?
    var onTap: (() -> Void)?
    var onChange: (String) -> Void = { _ in }
    var onEditing: (Bool) -> Void = { _ in }

    func makeUIView(context: Context) -> SecureTextContainer {
        let container = SecureTextContainer()
        container.textView.text = text
        container.textView.isEditable = isEditable
        container.textView.delegate = context.coordinator
        focus?.textView = container.textView
        if onTap != nil {
            let tap = UITapGestureRecognizer(target: context.coordinator, action: #selector(Coordinator.tapped))
            container.textView.addGestureRecognizer(tap)
        }
        return container
    }

    func updateUIView(_ view: SecureTextContainer, context: Context) {
        context.coordinator.parent = self
    }

    func makeCoordinator() -> Coordinator { Coordinator(parent: self) }

    final class Coordinator: NSObject, UITextViewDelegate {
        var parent: SecureNoteText

        init(parent: SecureNoteText) { self.parent = parent }

        func textViewDidChange(_ textView: UITextView) { parent.onChange(textView.text) }
        func textViewDidBeginEditing(_ textView: UITextView) { parent.onEditing(true) }
        func textViewDidEndEditing(_ textView: UITextView) { parent.onEditing(false) }
        @objc func tapped() { parent.onTap?() }
    }
}

final class SecureTextContainer: UIView {
    let textView = UITextView()
    private let field = SecureCanvasField()
    private var laidOutSize = CGSize.zero
    private static let caretGap: CGFloat = 12
    /// The keyboard was up when the app became inactive.
    private var raiseAgain = false

    override init(frame: CGRect) {
        super.init(frame: frame)
        backgroundColor = .systemBackground
        textView.backgroundColor = .systemBackground
        textView.font = .preferredFont(forTextStyle: .body)
        textView.adjustsFontForContentSizeCategory = true
        textView.textColor = .label
        textView.textContainerInset = UIEdgeInsets(top: 12, left: 12, bottom: 24, right: 12)
        textView.alwaysBounceVertical = true
        textView.keyboardDismissMode = .interactive
        textView.contentInsetAdjustmentBehavior = .always
        // Plain text, and it stays on the device: no pictures, no writing tools that send it away.
        textView.allowsEditingTextAttributes = false
        textView.supportsAdaptiveImageGlyph = false
        textView.writingToolsBehavior = .none
        field.canvas.isUserInteractionEnabled = true
        field.canvas.addSubview(textView)
        addSubview(field)
        let center = NotificationCenter.default
        center.addObserver(
            self, selector: #selector(resigned), name: UIApplication.willResignActiveNotification, object: nil)
        center.addObserver(
            self, selector: #selector(activated), name: UIApplication.didBecomeActiveNotification, object: nil)
    }

    required init?(coder: NSCoder) { nil }

    override func layoutSubviews() {
        super.layoutSubviews()
        field.frame = bounds
        // The canvas takes its size in the layout of the field; the text view needs the new one.
        field.layoutIfNeeded()
        textView.frame = field.canvas.bounds
        guard bounds.size != laidOutSize else { return }
        laidOutSize = bounds.size
        // The keyboard came up or the device was turned: the line being written stays in sight.
        if textView.isFirstResponder { showCaret() }
    }

    private func showCaret() {
        guard let end = textView.selectedTextRange?.end else { return }
        textView.layoutIfNeeded()
        let caret = textView.caretRect(for: end)
        guard !caret.isNull, !caret.isInfinite else { return }
        let visible = textView.bounds.inset(by: textView.adjustedContentInset)
        // Set directly: `scrollRectToVisible` stops at a content size that long texts reach only later.
        if caret.maxY > visible.maxY {
            textView.contentOffset.y += caret.maxY + Self.caretGap - visible.maxY
        } else if caret.minY < visible.minY {
            textView.contentOffset.y -= visible.minY - caret.minY
        }
    }

    /// The privacy cover lies below the keyboard, whose suggestions repeat what was typed, so the
    /// keyboard goes before the app switcher takes its picture.
    @objc private func resigned() {
        raiseAgain = textView.isFirstResponder
        if raiseAgain { UIView.performWithoutAnimation { _ = textView.resignFirstResponder() } }
    }

    @objc private func activated() {
        if raiseAgain, window != nil { textView.becomeFirstResponder() }
        raiseAgain = false
    }
}
