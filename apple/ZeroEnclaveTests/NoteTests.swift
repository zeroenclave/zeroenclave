import Foundation
import Testing
import UIKit
import ZeroEnclaveCore

@testable import ZeroEnclave

@MainActor
struct NoteTests {
    private static let password = "synthetic test passphrase"

    private let defaults = UserDefaults(suiteName: "ze-test-\(UUID().uuidString)")!
    private let root = FileManager.default.temporaryDirectory
        .appending(path: "ze-test-\(UUID().uuidString)", directoryHint: .isDirectory)
        .appending(path: "Vault", directoryHint: .isDirectory)

    private func unlocked(timeout: Duration? = nil) async throws -> (VaultService, LibraryStore) {
        let service = VaultService(
            root: root, defaults: defaults, inactivityTimeout: timeout, calibrate: { kdfDefault() })
        service.beginOnboarding()
        _ = await service.createVault(password: Self.password)
        service.acknowledgeRecoveryKey()
        service.finishOnboarding()
        guard service.isUnlocked else { throw CocoaError(.fileReadUnknown) }
        return (service, LibraryStore(vault: service))
    }

    private func open(
        _ service: VaultService, _ store: LibraryStore, _ item: ZeroEnclave.LibraryItem? = nil, folder: String? = nil
    ) async -> NoteSession {
        let session = NoteSession(vault: service, store: store, item: item, folderID: folder)
        await session.open()
        return session
    }

    /// Nothing typed may lie in a readable file of the vault or in the defaults.
    private func isOnDisk(_ secret: String) throws -> Bool {
        let needle = Data(secret.utf8)
        let base = root.deletingLastPathComponent()
        let files = FileManager.default.enumerator(at: base, includingPropertiesForKeys: nil)?.allObjects as? [URL] ?? []
        for file in files where (try? Data(contentsOf: file))?.range(of: needle) != nil { return true }
        return defaults.dictionaryRepresentation().values.contains { "\($0)".contains(secret) }
    }

    @Test func leavingTheEditorSavesANoteAmongTheDocuments() async throws {
        let (service, store) = try await unlocked()
        let session = await open(service, store)
        #expect(session.phase == .ready && session.isNew && session.isBlank)
        session.typed("\nEinkauf 3/4\nMilch")
        #expect(!session.isBlank)
        #expect(session.save())
        session.close()
        await store.reload()

        let item = try #require(store.documents.first)
        #expect(store.documents.count == 1 && store.photos.isEmpty)
        #expect(item.isNote && item.isDocument)
        #expect(item.documentTitle == "Einkauf 3/4")
        #expect(item.originalID != nil && item.smallID == nil && item.largeID == nil)
        #expect(abs(item.date.timeIntervalSinceNow) < 60)
        #expect(await store.noteText(for: item) == "\nEinkauf 3/4\nMilch")
        #expect(ItemExport.fileName(for: item) == "Einkauf 3-4.txt")
        #expect(try !isOnDisk("Einkauf"))
    }

    @Test func aBlankNoteIsDiscarded() async throws {
        let (service, store) = try await unlocked()
        let session = await open(service, store)
        session.typed(" \n\t")
        #expect(session.isBlank && session.save() && session.itemID == nil)
        await store.reload()
        #expect(store.items.isEmpty)
    }

    @Test func editingKeepsTheFolderAndAnUnchangedNoteIsNotWritten() async throws {
        let (service, store) = try await unlocked()
        let folder = try #require(await store.createFolder(named: "Ideen"))
        let first = await open(service, store, folder: folder)
        first.typed("eins")
        let one = try #require(await first.savedItem())
        #expect(one.albumIDs == [folder])
        first.close()

        let untouched = await open(service, store, one)
        #expect(untouched.text == "eins")
        #expect(untouched.save())
        #expect(untouched.itemID == one.id)

        let second = await open(service, store, one)
        second.typed("zwei")
        let two = try #require(await second.savedItem())
        #expect(two.id != one.id && two.albumIDs == [folder])
        #expect(store.documents.map(\.id) == [two.id])

        // The other editor still has the first version: its text becomes a second note.
        untouched.typed("drei")
        let three = try #require(await untouched.savedItem())
        #expect(Set(store.documents.map(\.documentTitle)) == ["zwei", "drei"])
        #expect(three.albumIDs == [folder])
    }

    @Test func emptyingANoteMovesItToTheTrash() async throws {
        let (service, store) = try await unlocked()
        let session = await open(service, store)
        session.typed("bleibt")
        let item = try #require(await session.savedItem())
        session.typed("")
        #expect(await session.savedItem()?.trashedAt != nil)
        #expect(store.documents.isEmpty && store.trashed.map(\.id) == [item.id])
        #expect(await store.noteText(for: item) == "bleibt")
        // Typing on in the same editor brings it back as one note.
        session.typed("weiter")
        #expect(await session.savedItem()?.trashedAt == nil)
        #expect(store.trashed.isEmpty && store.documents.map(\.documentTitle) == ["weiter"])
    }

    @Test func deletingKeepsWhatWasTypedLast() async throws {
        let (service, store) = try await unlocked()
        let session = await open(service, store)
        session.typed("alt")
        session.save()
        session.typed("neu")
        #expect(await session.delete())
        let item = try #require(store.trashed.first)
        #expect(store.trashed.count == 1 && store.documents.isEmpty)
        #expect(await store.noteText(for: item) == "neu")
    }

    @Test func everyLockSavesFirst() async throws {
        let (service, store) = try await unlocked()
        let locks: [(String, (VaultService) -> Void)] = [
            ("manual", { $0.lockManually() }), ("background", { $0.lockIfNeeded() }),
        ]
        for (name, lock) in locks {
            let session = await open(service, store)
            session.typed("Entwurf \(name)")
            lock(service)
            #expect(!service.isUnlocked && service.lockNotice == nil)
            #expect(try !isOnDisk("Entwurf"))
            session.close()
            #expect(await service.unlock(password: Self.password) == .unlocked)
        }
        await store.reload()
        #expect(Set(store.documents.map(\.documentTitle)) == ["Entwurf manual", "Entwurf background"])
    }

    @Test func autoLockSavesAndTypingPutsItOff() async throws {
        let (service, store) = try await unlocked(timeout: .seconds(3))
        let session = await open(service, store)
        for i in 0..<5 {
            try await Task.sleep(for: .seconds(1))
            session.typed("Zeile \(i)")
        }
        #expect(service.isUnlocked)
        for _ in 0..<80 where service.isUnlocked { try await Task.sleep(for: .milliseconds(100)) }
        #expect(!service.isUnlocked)
        session.close()
        #expect(await service.unlock(password: Self.password) == .unlocked)
        await store.reload()
        #expect(store.documents.map(\.documentTitle) == ["Zeile 4"])
    }

    @Test func anUnreadableNoteIsNeverEditable() async throws {
        let (service, store) = try await unlocked()
        let session = await open(service, store)
        session.typed("wichtig")
        let item = try #require(await session.savedItem())
        session.close()
        let object = try #require(item.originalID)
        let file = root.appending(path: "objects/\(object.prefix(2))/\(object).zeo")
        try FileManager.default.removeItem(at: file)
        let broken = await open(service, store, item)
        #expect(broken.phase == .failed)
        broken.typed("x")
        #expect(broken.save() && broken.itemID == item.id)
    }

    @Test func onlyNotesAreNotes() {
        func item(_ name: String?, _ mime: String?, _ kind: ItemKind = .document) -> ZeroEnclave.LibraryItem {
            ZeroEnclave.LibraryItem(
                ItemSummary(
                    id: "a", kind: kind,
                    meta: ItemMeta(
                        filename: name, created: nil, imported: 0, mime: mime, width: nil, height: nil,
                        duration: nil, size: nil, pages: nil),
                    objects: [], albums: [], hiddenInAll: false, trashedAt: nil))
        }
        #expect(!item("a.pdf", "application/pdf").isNote)
        #expect(!item("a.txt", "text/plain", .photo).isNote)
        // Renamed on a device with 2026.12.3, which adds `.pdf`.
        #expect(item("Liste.pdf", "text/plain").documentTitle == "Liste")
        #expect(ItemExport.fileName(for: item("Liste.pdf", "text/plain")) == "Liste.txt")
        #expect(item("v1.2.txt", "text/plain").documentTitle == "v1.2")
    }

    /// The text view sits inside the secure canvas and must still take touches and the keyboard.
    @Test func theSecureTextViewTakesTouchesAndText() throws {
        let scene = try #require(UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }.first)
        let window = UIWindow(windowScene: scene)
        window.frame = CGRect(x: 0, y: 0, width: 390, height: 700)
        let container = SecureTextContainer()
        let controller = UIViewController()
        window.rootViewController = controller
        window.makeKeyAndVisible()
        defer { window.isHidden = true }
        controller.view.addSubview(container)
        container.frame = controller.view.bounds
        container.layoutIfNeeded()
        let text = container.textView
        #expect(text.frame.size == container.bounds.size)
        let hit = controller.view.hitTest(CGPoint(x: 100, y: 200), with: nil)
        #expect(hit?.isDescendant(of: text) == true)
        #expect(text.becomeFirstResponder())
        text.insertText("Hallo")
        #expect(text.text == "Hallo")

        // The keyboard takes half the height: the last line stays visible.
        text.text = (0..<200).map { "Zeile \($0)" }.joined(separator: "\n")
        text.selectedRange = NSRange(location: text.text.utf16.count, length: 0)
        container.frame.size.height = 350
        container.layoutIfNeeded()
        let end = try #require(text.selectedTextRange?.end)
        let caret = text.caretRect(for: end)
        #expect(text.bounds.minY <= caret.minY && caret.maxY <= text.bounds.maxY, "\(caret) in \(text.bounds), \(text.contentSize)")

        // A second change of the height (suggestions on or off) and a caret in the middle.
        text.selectedRange = NSRange(location: text.text.utf16.count / 2, length: 0)
        container.frame.size.height = 310
        container.layoutIfNeeded()
        let middle = text.caretRect(for: try #require(text.selectedTextRange?.end))
        #expect(text.bounds.minY <= middle.minY && middle.maxY <= text.bounds.maxY, "\(middle) in \(text.bounds)")

        // Before the app switcher takes its picture the keyboard goes; afterwards it returns.
        NotificationCenter.default.post(name: UIApplication.willResignActiveNotification, object: nil)
        #expect(!text.isFirstResponder)
        NotificationCenter.default.post(name: UIApplication.didBecomeActiveNotification, object: nil)
        #expect(text.isFirstResponder)
        #expect(text.writingToolsBehavior == .none && !text.supportsAdaptiveImageGlyph)
    }
}
