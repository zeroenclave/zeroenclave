import PDFKit
import SwiftUI

/// Full-screen PDF viewer. The PDF is opened from decrypted data in memory and drawn inside
/// a secure canvas, so it is blank in screenshots, screen recordings and mirroring.
struct DocumentViewer: View {
    let store: LibraryStore
    let itemID: String

    @Environment(\.dismiss) private var dismiss
    @Environment(Entitlements.self) private var entitlements
    @State private var gate = PremiumGate()
    @State private var document: PDFDocument?
    @State private var failed = false
    @State private var needsPassword = false
    @State private var password = ""
    @State private var wrongPassword = false
    @State private var chromeHidden = false
    @State private var nameRequest: NameRequest?
    @State private var showFolders = false
    @State private var confirmDelete = false
    @State private var sharedFile: SharedFile?
    @State private var tempURL: URL?
    @State private var message: String?

    private var item: LibraryItem? { store.items.first { $0.id == itemID } }

    var body: some View {
        NavigationStack {
            content
                .ignoresSafeArea(edges: .bottom)
                .navigationTitle(item?.documentTitle ?? "")
                .navigationBarTitleDisplayMode(.inline)
                .toolbar(chromeHidden ? .hidden : .visible, for: .navigationBar, .bottomBar)
                .statusBarHidden(chromeHidden)
                .toolbar { toolbar }
        }
        .task { await load() }
        .onChange(of: item == nil) { _, gone in if gone { dismiss() } }
        .onDisappear(perform: removeSharedFile)
        .alert("PDF password", isPresented: $needsPassword) {
            SecureField("Password", text: $password)
            Button("Open") { unlock() }
            Button("Cancel", role: .cancel) { dismiss() }
        } message: {
            Text(
                wrongPassword
                    ? "Wrong password."
                    : "This PDF has its own password.")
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
        .sheet(isPresented: $gate.isPresentingRequired) {
            PremiumRequiredSheet(feature: gate.requested)
        }
        .sheet(item: $sharedFile, onDismiss: removeSharedFile) { file in
            ShareSheet(url: file.url, onDone: removeSharedFile)
                .privacyCover()
        }
        .alert(
            "Document", isPresented: Binding(get: { message != nil }, set: { if !$0 { message = nil } })
        ) {
            Button("OK") {}
        } message: {
            Text(message ?? "")
        }
    }

    @ViewBuilder
    private var content: some View {
        if let document, !document.isLocked {
            SecurePDFView(document: document) {
                withAnimation(.easeInOut(duration: 0.2)) { chromeHidden.toggle() }
            }
        } else if failed {
            ContentUnavailableView(
                "The document could not be opened.", systemImage: "exclamationmark.triangle")
        } else {
            ProgressView()
        }
    }

    @ToolbarContentBuilder
    private var toolbar: some ToolbarContent {
        ToolbarItem(placement: .topBarLeading) {
            Button("Close", systemImage: "xmark") { dismiss() }
                .accessibilityLabel("Close document")
        }
        ToolbarItem(placement: .bottomBar) {
            Button("Share", systemImage: "square.and.arrow.up", action: share)
                .disabled(item == nil)
                .accessibilityLabel("Export original")
        }
        ToolbarSpacer(.flexible, placement: .bottomBar)
        ToolbarItem(placement: .bottomBar) {
            Button("Rename", systemImage: "pencil") {
                nameRequest = NameRequest(
                    title: "Rename document", icon: "doc.text.fill", placeholder: "Name", confirm: "Rename",
                    initial: item?.documentTitle ?? ""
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

    private func load() async {
        guard let item, let data = await store.originalData(for: item), let pdf = PDFDocument(data: data)
        else {
            failed = true
            return
        }
        document = pdf
        needsPassword = pdf.isLocked
    }

    private func unlock() {
        guard let document else { return }
        let ok = document.unlock(withPassword: password)
        password = ""
        if ok {
            // Re-assign so the view sees the unlocked state.
            self.document = nil
            self.document = document
            wrongPassword = false
        } else {
            wrongPassword = true
            needsPassword = true
        }
    }

    private func share() {
        guard let item else { return }
        Task {
            do {
                let url = try await store.exportFile(for: item)
                tempURL = url
                sharedFile = SharedFile(url: url)
            } catch {
                message = ItemExport.message(for: error)
            }
        }
    }

    private func removeSharedFile() {
        TemporaryFiles.remove(tempURL)
        tempURL = nil
        sharedFile = nil
    }
}

/// PDFKit view hosted in a secure canvas; a single tap calls `onTap`.
private struct SecurePDFView: UIViewRepresentable {
    let document: PDFDocument
    let onTap: () -> Void

    func makeUIView(context: Context) -> SecurePDFContainer {
        let container = SecurePDFContainer()
        container.tap.addTarget(context.coordinator, action: #selector(Coordinator.tapped))
        return container
    }

    func updateUIView(_ view: SecurePDFContainer, context: Context) {
        context.coordinator.onTap = onTap
        if view.pdfView.document !== document { view.pdfView.document = document }
    }

    func makeCoordinator() -> Coordinator { Coordinator(onTap: onTap) }

    final class Coordinator: NSObject {
        var onTap: () -> Void

        init(onTap: @escaping () -> Void) {
            self.onTap = onTap
        }

        @objc func tapped() { onTap() }
    }
}

final class SecurePDFContainer: UIView, UIGestureRecognizerDelegate {
    let pdfView = PDFView()
    let tap = UITapGestureRecognizer()
    private let field = SecureCanvasField()

    override init(frame: CGRect) {
        super.init(frame: frame)
        backgroundColor = .secondarySystemBackground
        pdfView.autoScales = true
        pdfView.displayMode = .singlePageContinuous
        pdfView.displayDirection = .vertical
        pdfView.pageShadowsEnabled = true
        pdfView.backgroundColor = .secondarySystemBackground
        tap.delegate = self
        pdfView.addGestureRecognizer(tap)
        field.canvas.addSubview(pdfView)
        addSubview(field)
    }

    required init?(coder: NSCoder) { nil }

    override func layoutSubviews() {
        super.layoutSubviews()
        field.frame = bounds
        pdfView.frame = field.canvas.bounds
    }

    // PDFView has its own taps (links, double-tap zoom); the bar toggle runs alongside them.
    func gestureRecognizer(
        _ gestureRecognizer: UIGestureRecognizer,
        shouldRecognizeSimultaneouslyWith other: UIGestureRecognizer
    ) -> Bool { true }
}
