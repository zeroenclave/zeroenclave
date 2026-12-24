import Foundation
import Observation
import UIKit
import ZeroEnclaveCore
import os

struct LibraryItem: Identifiable, Hashable, Sendable {
    let id: String
    let kind: ItemKind
    let meta: ItemMeta
    let originalID: String?
    let smallID: String?
    let largeID: String?
    let albumIDs: Set<String>
    /// In an album that is not shown in All Photos.
    let hiddenInAll: Bool
    /// When the item was moved to the trash; nil if it is not trashed.
    let trashedAt: Date?

    init(_ summary: ItemSummary) {
        id = summary.id
        kind = summary.kind
        meta = summary.meta
        func object(_ role: ObjectRole) -> String? {
            summary.objects.first { $0.role == role }?.objectId
        }
        originalID = object(.original)
        smallID = object(.thumbSmall)
        largeID = object(.thumbLarge)
        albumIDs = Set(summary.albums)
        hiddenInAll = summary.hiddenInAll
        trashedAt = summary.trashedAt.map { Date(timeIntervalSince1970: Double($0) / 1000) }
    }

    /// Whole days left before the trash deletes the item for good; 0 on the last day.
    func daysLeftInTrash(now: Date = .now) -> Int? {
        guard let trashedAt else { return nil }
        let left = trashedAt.addingTimeInterval(TrashPolicy.retention).timeIntervalSince(now)
        return max(0, Int((left / 86_400).rounded(.up)))
    }

    var isVideo: Bool { kind == .video }
    /// PDFs, text notes and files that are only kept (`isFile`).
    var isDocument: Bool { kind == .document }
    /// A text note; every save makes a new version with a new id (vault-format §5.2.3).
    var isNote: Bool { isDocument && meta.mime == "text/plain" }
    var isIntruder: Bool { kind == .intruder }

    /// Intruder photos only: the kind of failed unlock.
    var intruderAttempt: IntruderAttempt? { meta.attempt.flatMap(IntruderAttempt.init(coreName:)) }

    /// Name shown for a document: the file name without its extension. A note carries its first
    /// line here; a rename on a device that does not know notes leaves `.pdf` behind. Files that
    /// are only kept show their extension: it says what they are.
    var documentTitle: String {
        if isFile {
            let name = storedFileName
            return name.isEmpty ? String(localized: "Document") : name
        }
        let name = (meta.filename ?? "") as NSString
        let known = isNote ? ["txt", "pdf"] : ["pdf"]
        let base = known.contains(name.pathExtension.lowercased()) ? name.deletingPathExtension : name as String
        guard base.isEmpty else { return base }
        return isNote ? String(localized: "Note") : String(localized: "Document")
    }

    /// Capture date, or the import date when the file carries none; for a note its last change.
    var date: Date {
        Date(timeIntervalSince1970: Double(meta.created ?? meta.imported) / 1000)
    }

    var durationSeconds: Int? { meta.duration.map { Int(($0 + 500) / 1000) } }
}

enum TrashPolicy {
    /// Mirrors `TRASH_RETENTION_MS` of the core (30 days).
    static let retention: TimeInterval = 30 * 24 * 60 * 60
}

struct LibraryAlbum: Identifiable, Hashable, Sendable {
    let id: String
    let name: String
    let itemCount: Int
    /// Newest member, shown as the album thumbnail.
    let coverID: String?
    /// A view-lock code is set.
    let locked: Bool
    let showInAll: Bool
    /// A document folder instead of a photo album.
    let isFolder: Bool
    /// Folders only: the parent folder; nil at the top level.
    let parentID: String?
    /// Folders only: when the folder was moved to the trash.
    let trashedAt: Date?

    init(_ summary: AlbumSummary) {
        id = summary.id
        name = summary.name
        itemCount = Int(summary.itemCount)
        coverID = summary.coverItem
        locked = summary.locked
        showInAll = summary.showInAll
        isFolder = summary.isFolder
        parentID = summary.parentId
        trashedAt = summary.trashedAt.map { Date(timeIntervalSince1970: Double($0) / 1000) }
    }

    /// Whole days left before the trash deletes the folder for good; 0 on the last day.
    func daysLeftInTrash(now: Date = .now) -> Int? {
        guard let trashedAt else { return nil }
        let left = trashedAt.addingTimeInterval(TrashPolicy.retention).timeIntervalSince(now)
        return max(0, Int((left / 86_400).rounded(.up)))
    }
}

enum AlbumName {
    static let maxLength = 100

    /// The trimmed name, or nil if it is empty or too long.
    static func validated(_ raw: String) -> String? {
        let name = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        return (1...maxLength).contains(name.count) ? name : nil
    }
}

/// Reads the library of the unlocked vault and decrypts images into the session cache.
@MainActor
@Observable
final class LibraryStore {
    private(set) var items: [LibraryItem] = []
    private(set) var albums: [LibraryAlbum] = []

    /// Unlock state of locked albums; reset together with the store on every vault unlock.
    let albumLock = AlbumLock()

    @ObservationIgnored private let vault: VaultService
    /// What iOS still lets the app use, in bytes; 0 if it does not say (simulator).
    @ObservationIgnored var availableMemory: @Sendable () -> Int = { os_proc_available_memory() }

    init(vault: VaultService) {
        self.vault = vault
    }

    private var handle: VaultHandle? {
        if case .unlocked(let handle) = vault.state { return handle }
        return nil
    }

    func reload() async {
        guard let handle else { return }
        let loaded = await Task.detached(priority: .userInitiated) { () -> ([ItemSummary], [AlbumSummary])? in
            if let items = try? handle.items(), let albums = try? handle.albums() {
                return (items, albums)
            }
            return nil
        }.value
        guard let loaded, vault.isUnlocked else { return }
        items = loaded.0.map(LibraryItem.init).sorted { $0.date > $1.date }
        albums = loaded.1.map(LibraryAlbum.init)
        vault.libraryDidChange()
    }

    /// Photo albums; document folders are listed in `folders`.
    var photoAlbums: [LibraryAlbum] { albums.filter { !$0.isFolder } }

    /// All live document folders, top level and subfolders.
    var folders: [LibraryAlbum] { albums.filter { $0.isFolder && $0.trashedAt == nil } }

    /// Folders in the trash, shown at their top: a subfolder trashed with its parent is inside it.
    var trashedFolders: [LibraryAlbum] {
        let trashed = albums.filter { $0.isFolder && $0.trashedAt != nil }
        let ids = Set(trashed.map(\.id))
        return trashed.filter { $0.parentID.map { !ids.contains($0) } ?? true }
            .sorted { ($0.trashedAt ?? .distantPast) > ($1.trashedAt ?? .distantPast) }
    }

    /// Documents that went to the trash together with `folder` (same timestamp), subfolders included.
    func documents(trashedWith folder: LibraryAlbum) -> [LibraryItem] {
        guard let at = folder.trashedAt else { return [] }
        let ids = Set([folder.id] + albums.filter { $0.parentID == folder.id }.map(\.id))
        return items.filter { $0.trashedAt == at && !$0.albumIDs.isDisjoint(with: ids) }
    }

    /// Folders directly inside `parentID`; nil lists the top level.
    func folders(in parentID: String?) -> [LibraryAlbum] {
        folders.filter { $0.parentID == parentID }
    }

    /// The documents list: documents in a hidden folder and trashed documents are left out.
    var documents: [LibraryItem] {
        items.filter { $0.isDocument && !$0.hiddenInAll && $0.trashedAt == nil }
    }

    /// Members of an album; trashed items are left out.
    func items(in albumID: String) -> [LibraryItem] {
        items.filter { $0.trashedAt == nil && $0.albumIDs.contains(albumID) }
    }

    /// The All Photos list: items in an album that is not shown there and trashed items are left out.
    var photos: [LibraryItem] {
        items.filter { !$0.isDocument && !$0.isIntruder && !$0.hiddenInAll && $0.trashedAt == nil }
    }

    /// Photos of failed unlock attempts, newest first. They are never in All Photos or albums.
    var intruders: [LibraryItem] {
        items.filter { $0.isIntruder && $0.trashedAt == nil }
    }

    /// Recently Deleted, newest first. Documents trashed with a folder are listed in that folder.
    var trashed: [LibraryItem] {
        let inFolders = Set(trashedFolders.flatMap { documents(trashedWith: $0).map(\.id) })
        return items.filter { $0.trashedAt != nil && !inFolders.contains($0.id) }
            .sorted { ($0.trashedAt ?? .distantPast) > ($1.trashedAt ?? .distantPast) }
    }

    // MARK: Albums

    /// Returns the new album id, or nil if the name or code is invalid or the vault refused.
    /// With a `code` the album is created locked.
    func createAlbum(named raw: String, code: String? = nil) async -> String? {
        guard let handle, let name = AlbumName.validated(raw) else { return nil }
        if let code, !AlbumCode.isValid(code) { return nil }
        let id = await Task.detached(priority: .userInitiated) { () -> String? in
            guard let id = try? handle.createAlbum(name: name) else { return nil }
            if let code {
                do {
                    try handle.setAlbumPin(albumId: id, code: code)
                } catch {
                    try? handle.deleteAlbum(albumId: id, keepSubfolders: false)
                    return nil
                }
            }
            return id
        }.value
        await reload()
        return id
    }

    /// Returns the new folder id, or nil if the name is invalid or the vault refused.
    func createFolder(named raw: String, in parentID: String? = nil) async -> String? {
        guard let handle, let name = AlbumName.validated(raw) else { return nil }
        let id = await Task.detached(priority: .userInitiated) {
            try? handle.createFolder(name: name, parentId: parentID)
        }.value
        await reload()
        return id
    }

    /// Renames a document; the extension is kept.
    func renameDocument(id: String, to raw: String) async -> Bool {
        guard let handle, let name = AlbumName.validated(raw), let item = items.first(where: { $0.id == id })
        else { return false }
        let ext = item.isFile ? (item.documentTitle as NSString).pathExtension : "pdf"
        let keeps = ext.isEmpty || (name as NSString).pathExtension.lowercased() == ext.lowercased()
        let filename = keeps ? name : name + "." + ext
        return await mutate {
            try handle.setMeta(itemId: id, field: "filename", value: .text(value: filename))
        }
    }

    func setShowInAll(id: String, _ show: Bool) async -> Bool {
        guard let handle else { return false }
        return await mutate { try handle.setAlbumShowInAll(albumId: id, show: show) }
    }

    /// Locks the album with `code`, or removes the lock with nil. A freshly set code keeps
    /// the album open until it is left.
    func setAlbumCode(id: String, _ code: String?) async -> Bool {
        guard let handle else { return false }
        if let code, !AlbumCode.isValid(code) { return false }
        let ok = await mutate { try handle.setAlbumPin(albumId: id, code: code) }
        if ok {
            if code == nil { albumLock.forget(id) } else { albumLock.grant(id) }
        }
        return ok
    }

    /// Checks the code of a locked album and opens it on success. After five wrong codes the
    /// album stays blocked until the vault is unlocked again.
    func unlockAlbum(id: String, code: String) async -> AlbumUnlockResult {
        guard let handle, !albumLock.isBlocked(id) else { return .blocked }
        let valid = await Task.detached(priority: .userInitiated) {
            (try? handle.verifyAlbumPin(albumId: id, code: code)) ?? false
        }.value
        guard vault.isUnlocked else { return .blocked }
        if valid {
            albumLock.grant(id)
            return .opened
        }
        return albumLock.recordFailure(id)
    }

    /// True if `password` is the master password (not the duress password).
    func verifyMasterPassword(_ password: String) async -> Bool {
        await vault.verifyPassword(password)
    }

    func renameAlbum(id: String, to raw: String) async -> Bool {
        guard let handle, let name = AlbumName.validated(raw) else { return false }
        return await mutate { try handle.renameAlbum(albumId: id, name: name) }
    }

    /// Moves a folder with its subfolders and documents to the trash.
    func trashFolder(id: String, now: Date = .now) async -> Bool {
        guard let handle else { return false }
        let ms = Self.milliseconds(now)
        return await mutate { try handle.trashFolder(albumId: id, nowMs: ms) }
    }

    /// Brings a trashed folder back with everything that was trashed with it.
    func restoreFolder(id: String) async -> Bool {
        guard let handle else { return false }
        return await mutate { try handle.restoreFolder(albumId: id) }
    }

    /// Deletes a trashed folder and the documents trashed with it for good.
    func deleteTrashedFolder(id: String) async -> Bool {
        guard let handle else { return false }
        return await mutate { try handle.deleteTrashedFolder(albumId: id) }
    }

    /// Deletes only the album; its photos stay in the library.
    func deleteAlbum(id: String, keepSubfolders: Bool = false) async -> Bool {
        guard let handle else { return false }
        let ok = await mutate { try handle.deleteAlbum(albumId: id, keepSubfolders: keepSubfolders) }
        if ok { albumLock.forget(id) }
        return ok
    }

    /// Path from the top level down to a folder, e.g. [Verträge, Wohnung].
    func folderPath(to folderID: String) -> [LibraryAlbum] {
        guard let folder = folders.first(where: { $0.id == folderID }) else { return [] }
        return (folder.parentID.map(folderPath(to:)) ?? []) + [folder]
    }

    /// The folder a document lives in, for its path label; nil if it is in none.
    func folder(of item: LibraryItem) -> LibraryAlbum? {
        folders.filter { item.albumIDs.contains($0.id) }
            .max { folderPath(to: $0.id).count < folderPath(to: $1.id).count }
    }

    /// Moves documents into one folder (nil: out of every folder). A document lives in one
    /// folder at a time, so it leaves the folders it was in.
    func move(ids: Set<String>, to folderID: String?) async -> Bool {
        guard !ids.isEmpty else { return false }
        if let folderID, await !add(ids: ids, to: folderID) { return false }
        for folder in folders where folder.id != folderID {
            let inside = ids.filter { id in items.first { $0.id == id }?.albumIDs.contains(folder.id) == true }
            if !inside.isEmpty, await !remove(ids: inside, from: folder.id) { return false }
        }
        return true
    }

    func add(ids: Set<String>, to albumID: String) async -> Bool {
        guard let handle, !ids.isEmpty else { return false }
        let list = Array(ids)
        return await mutate { try handle.addToAlbum(albumId: albumID, itemIds: list) }
    }

    func remove(ids: Set<String>, from albumID: String) async -> Bool {
        guard let handle, !ids.isEmpty else { return false }
        let list = Array(ids)
        return await mutate { try handle.removeFromAlbum(albumId: albumID, itemIds: list) }
    }

    private func mutate(_ work: @escaping @Sendable () throws -> Void) async -> Bool {
        let ok = await Task.detached(priority: .userInitiated) { (try? work()) != nil }.value
        await reload()
        return ok
    }

    func thumbnail(for item: LibraryItem, large: Bool) async -> UIImage? {
        guard let id = large ? item.largeID : item.smallID else { return nil }
        let side = large ? ThumbnailGenerator.largeSide : ThumbnailGenerator.smallSide
        return await image(objectID: id, maxPixel: side)
    }

    /// The decoded original, downsampled to `maxPixel`.
    func original(for item: LibraryItem, maxPixel: Int) async -> UIImage? {
        guard let id = item.originalID, !item.isVideo, !item.isDocument else { return nil }
        return await image(objectID: id, maxPixel: maxPixel)
    }

    /// The decrypted original file; nil when the vault is locked or the object is unreadable.
    /// Also nil for a document that does not fit into memory: a newer version may sync files of any
    /// size, and iOS would end the app.
    func originalData(for item: LibraryItem) async -> Data? {
        guard let id = item.originalID, let handle else { return nil }
        let isDocument = item.isDocument
        let available = availableMemory
        let data = await Task.detached(priority: .userInitiated) { () -> Data? in
            guard let reader = try? handle.openObject(objectId: id) else { return nil }
            if isDocument, !Self.fitsInMemory(reader.plaintextLen(), available: available()) { return nil }
            return try? reader.readAll()
        }.value
        return vault.isUnlocked ? data : nil
    }

    /// The way from the core to a PDF on screen holds up to four copies for a moment.
    nonisolated static func fitsInMemory(_ size: UInt64, available: Int) -> Bool {
        size <= (available > 0 ? UInt64(available) : 2 << 30) / 4
    }

    /// Decrypts the original into a temporary file, piece by piece; the caller removes it with
    /// `TemporaryFiles.remove`, at the latest the next lock does.
    func exportFile(
        for item: LibraryItem, progress: @escaping @Sendable (Double) -> Void = { _ in }
    ) async throws -> URL {
        guard let id = item.originalID, let handle else { throw ItemExport.Failure.unreadable }
        let url = try await ItemExport.writeTemporary(
            from: handle, objectID: id, name: ItemExport.fileName(for: item), progress: progress)
        guard vault.isUnlocked else {
            TemporaryFiles.remove(url)
            throw ItemExport.Failure.unreadable
        }
        vault.registerExport(url)
        return url
    }

    /// A decrypted file that is offered to the share sheet; a lock removes it.
    func registerExport(_ url: URL) { vault.registerExport(url) }

    /// The text of a note; nil when the vault is locked or the object is unreadable.
    func noteText(for item: LibraryItem) async -> String? {
        guard item.isNote else { return nil }
        return await originalData(for: item).map { String(decoding: $0, as: UTF8.self) }
    }

    /// Saves a note and returns the id of the new version; nil if the text is blank. On the main
    /// thread on purpose: a lock waits for it. The list follows with the next `reload`.
    func saveNote(base: String?, folderIDs: [String], text: String, now: Date = .now) throws -> String? {
        guard let handle else { throw ImportError.locked }
        return try handle.saveNote(
            baseId: base, folderIds: folderIDs, text: text, nowMs: Self.milliseconds(now))
    }

    /// Opens a streaming playback session for a video; nil when the vault is locked or unreadable.
    func playbackSession(for item: LibraryItem) async -> VideoPlaybackSession? {
        guard item.isVideo, let id = item.originalID, let handle else { return nil }
        let reader = await Task.detached(priority: .userInitiated) {
            try? handle.openObject(objectId: id)
        }.value
        guard let reader, vault.isUnlocked else { return nil }
        // The stop closure is set after init; the session reference is weak to avoid a cycle.
        let box = TokenBox()
        let vault = vault
        let session = VideoPlaybackSession(
            objectID: id, reader: reader, mime: item.meta.mime,
            onProgress: { vault.noteActivity() },
            onStop: { [box] in
                if let token = box.token { vault.unregisterPlayback(token) }
            })
        guard let session else { return nil }
        box.token = vault.registerPlayback { [weak session] in session?.stop() }
        return session
    }

    /// Moves items to Recently Deleted. Returns false when the vault refused it.
    func trash(ids: Set<String>, now: Date = .now) async -> Bool {
        guard let handle, !ids.isEmpty else { return false }
        let list = Array(ids)
        let ms = Self.milliseconds(now)
        return await mutate { try handle.trashItems(ids: list, nowMs: ms) }
    }

    /// Takes items out of Recently Deleted; premium, the caller goes through the gate.
    func restore(ids: Set<String>) async -> Bool {
        guard let handle, !ids.isEmpty else { return false }
        let list = Array(ids)
        return await mutate { try handle.restoreItems(ids: list) }
    }

    /// Deletes items for good. Returns false when the vault refused the deletion.
    func deletePermanently(ids: Set<String>) async -> Bool {
        guard let handle, !ids.isEmpty else { return false }
        let list = Array(ids)
        return await mutate { try handle.deleteItems(ids: list) }
    }

    /// Deletes everything in Recently Deleted for good, folders included.
    func emptyTrash() async -> Bool {
        for folder in trashedFolders {
            guard await deleteTrashedFolder(id: folder.id) else { return false }
        }
        let rest = Set(trashed.map(\.id))
        return rest.isEmpty ? true : await deletePermanently(ids: rest)
    }

    /// Deletes trashed items older than the retention period; returns how many were removed.
    @discardableResult
    func purgeExpired(now: Date = .now) async -> Int {
        guard let handle else { return 0 }
        let ms = Self.milliseconds(now)
        let count = await Task.detached(priority: .userInitiated) {
            (try? handle.purgeExpired(nowMs: ms)) ?? 0
        }.value
        await reload()
        return Int(count)
    }

    private static func milliseconds(_ date: Date) -> UInt64 {
        UInt64(max(0, date.timeIntervalSince1970 * 1000))
    }

    private func image(objectID: String, maxPixel: Int) async -> UIImage? {
        let key = "\(objectID)@\(maxPixel)"
        let cache = vault.imageCache
        if let hit = cache.image(forKey: key) { return hit }
        guard let handle else { return nil }
        let image = await Task.detached(priority: .userInitiated) { () -> UIImage? in
            guard let data = try? handle.openObject(objectId: objectID).readAll() else { return nil }
            return ImageDecoder.downsample(data, maxPixel: maxPixel)
        }.value
        // A lock during the read must not leave plaintext behind in the cache.
        guard let image, vault.isUnlocked else { return nil }
        cache.insert(image, forKey: key)
        return image
    }
}

private final class TokenBox {
    var token: UUID?
}
