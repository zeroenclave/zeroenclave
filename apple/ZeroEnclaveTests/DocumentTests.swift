import Foundation
import PDFKit
import Testing
import UIKit
import ZeroEnclaveCore

@testable import ZeroEnclave

@MainActor
struct DocumentTests {
    private static let password = "synthetic test passphrase"

    private let defaults = UserDefaults(suiteName: "ze-test-\(UUID().uuidString)")!

    private func unlockedService() async throws -> (VaultService, VaultHandle) {
        let root = FileManager.default.temporaryDirectory
            .appending(path: "ze-test-\(UUID().uuidString)", directoryHint: .isDirectory)
            .appending(path: "Vault", directoryHint: .isDirectory)
        let service = VaultService(root: root, defaults: defaults, calibrate: { kdfDefault() })
        service.beginOnboarding()
        _ = await service.createVault(password: Self.password)
        service.acknowledgeRecoveryKey()
        service.finishOnboarding()
        guard case .unlocked(let handle) = service.state else { throw CocoaError(.fileReadUnknown) }
        return (service, handle)
    }

    private func page(_ color: UIColor) -> UIImage {
        UIGraphicsImageRenderer(size: CGSize(width: 300, height: 400)).image { context in
            color.setFill()
            context.fill(CGRect(x: 0, y: 0, width: 300, height: 400))
        }
    }

    @Test func scannedPagesBecomeOnePDF() throws {
        let pdf = try #require(DocumentPDF.make(pages: [page(.red), page(.blue), page(.green)]))
        #expect(PDFDocument(data: pdf)?.pageCount == 3)
        #expect(DocumentPDF.make(pages: []) == nil)

        let provider = try #require(CGDataProvider(data: pdf as CFData))
        let rendered = try DocumentPDF.thumbnails(CGPDFDocument(provider))
        #expect(rendered.pages == 3)
        let small = try #require(UIImage(data: rendered.small))
        let large = try #require(UIImage(data: rendered.large))
        #expect(max(small.size.width, small.size.height) == CGFloat(ThumbnailGenerator.smallSide))
        #expect(max(large.size.width, large.size.height) == CGFloat(ThumbnailGenerator.largeSide))
    }

    @Test func passwordProtectedPDFGetsAPlaceholder() throws {
        let data = try #require(DocumentPDF.make(pages: [page(.red)]))
        let document = try #require(PDFDocument(data: data))
        let url = FileManager.default.temporaryDirectory.appending(path: "ze-test-\(UUID().uuidString).pdf")
        defer { try? FileManager.default.removeItem(at: url) }
        #expect(document.write(to: url, withOptions: [.userPasswordOption: "open sesame", .ownerPasswordOption: "owner"]))
        let locked = try #require(CGPDFDocument(url as CFURL))
        #expect(!locked.isUnlocked)
        let rendered = try DocumentPDF.thumbnails(locked)
        #expect(UIImage(data: rendered.small) != nil)
        #expect(UIImage(data: rendered.large) != nil)
    }

    @Test func unreadableDataIsRejected() {
        #expect(throws: ThumbnailError.self) { try DocumentPDF.thumbnails(nil) }
    }

    @Test func scanNameIsAPDFFileName() {
        let name = DocumentPDF.scanName(date: Date(timeIntervalSince1970: 1_800_000_000))
        #expect(name.hasSuffix(".pdf"))
        #expect(!name.contains("/") && !name.contains(":"))
    }

    @Test func scanImportCreatesADocumentOutsideAllPhotos() async throws {
        let (service, handle) = try await unlockedService()
        let pdf = try #require(DocumentPDF.make(pages: [page(.red), page(.blue)]))
        let id = try await ImportPipeline(handle: handle)
            .importItem(ScannedDocumentSource(pdf: pdf, name: "Rechnung.pdf"))

        let store = LibraryStore(vault: service)
        await store.reload()
        let item = try #require(store.items.first { $0.id == id })
        #expect(item.isDocument)
        #expect(item.meta.pages == 2)
        #expect(item.meta.mime == "application/pdf")
        #expect(item.documentTitle == "Rechnung")
        #expect(store.documents.map(\.id) == [id])
        #expect(store.photos.isEmpty)
        // The decrypted original is the PDF byte for byte.
        #expect(await store.originalData(for: item) == pdf)

        #expect(await store.renameDocument(id: id, to: "Miete 2026"))
        #expect(store.items.first { $0.id == id }?.meta.filename == "Miete 2026.pdf")
    }

    @Test func aDocumentLargerThanTheMemoryIsNotLoaded() async throws {
        let (service, handle) = try await unlockedService()
        let pdf = try #require(DocumentPDF.make(pages: [page(.red)]))
        let doc = try await ImportPipeline(handle: handle).importItem(ScannedDocumentSource(pdf: pdf, name: "a.pdf"))
        let photo = try await ImportPipeline(handle: handle).importItem(CameraImportSource(.photo(page(.blue))))
        let store = LibraryStore(vault: service)
        await store.reload()
        let document = try #require(store.items.first { $0.id == doc })
        let picture = try #require(store.items.first { $0.id == photo })

        store.availableMemory = { pdf.count * 4 - 1 }
        #expect(await store.originalData(for: document) == nil)
        store.availableMemory = { pdf.count * 4 }
        #expect(await store.originalData(for: document) == pdf)
        // Photos and videos are as before.
        store.availableMemory = { 1 }
        #expect(await store.originalData(for: picture) != nil)

        #expect(LibraryStore.fitsInMemory(300 << 20, available: 0))
        #expect(!LibraryStore.fitsInMemory(4 << 30, available: 0))
        #expect(!LibraryStore.fitsInMemory(.max, available: .max))
    }

    @Test func foldersOnlyTakeDocuments() async throws {
        let (service, handle) = try await unlockedService()
        let pdf = try #require(DocumentPDF.make(pages: [page(.red)]))
        let doc = try await ImportPipeline(handle: handle).importItem(ScannedDocumentSource(pdf: pdf, name: "a.pdf"))
        let photo = try await ImportPipeline(handle: handle).importItem(CameraImportSource(.photo(page(.blue))))

        let store = LibraryStore(vault: service)
        await store.reload()
        let folder = try #require(await store.createFolder(named: "Verträge"))
        let album = try #require(await store.createAlbum(named: "Urlaub"))
        #expect(store.folders.map(\.id) == [folder])
        #expect(store.photoAlbums.map(\.id) == [album])

        #expect(await store.add(ids: [doc], to: folder))
        #expect(!(await store.add(ids: [photo], to: folder)))
        #expect(!(await store.add(ids: [doc], to: album)))
        #expect(store.items(in: folder).map(\.id) == [doc])

        // A trashed document leaves the list but shares the trash with photos.
        #expect(await store.trash(ids: [doc, photo]))
        #expect(store.documents.isEmpty)
        #expect(Set(store.trashed.map(\.id)) == [doc, photo])
    }

    @Test func moveKeepsOneFolderAndFoldersGoToTheTrash() async throws {
        let (service, handle) = try await unlockedService()
        let pdf = try #require(DocumentPDF.make(pages: [page(.red)]))
        let doc = try await ImportPipeline(handle: handle).importItem(ScannedDocumentSource(pdf: pdf, name: "a.pdf"))
        let store = LibraryStore(vault: service)
        await store.reload()
        let top = try #require(await store.createFolder(named: "Verträge"))
        let sub = try #require(await store.createFolder(named: "Wohnung", in: top))
        #expect(store.folderPath(to: sub).map(\.name) == ["Verträge", "Wohnung"])

        #expect(await store.move(ids: [doc], to: top))
        #expect(await store.move(ids: [doc], to: sub))
        let item = try #require(store.items.first { $0.id == doc })
        #expect(item.albumIDs == [sub])
        #expect(store.folder(of: item)?.id == sub)

        // Deleting the folder puts folder, subfolder and document in the trash; restoring brings them back.
        #expect(await store.trashFolder(id: top))
        #expect(store.folders.isEmpty)
        #expect(store.trashedFolders.map(\.id) == [top])
        #expect(store.documents(trashedWith: try #require(store.trashedFolders.first)).map(\.id) == [doc])
        #expect(store.trashed.isEmpty)
        #expect(await store.restoreFolder(id: top))
        #expect(Set(store.folders.map(\.id)) == [top, sub])
        #expect(store.documents.map(\.id) == [doc])

        #expect(await store.move(ids: [doc], to: nil))
        #expect(store.items.first { $0.id == doc }?.albumIDs.isEmpty == true)
    }
}
