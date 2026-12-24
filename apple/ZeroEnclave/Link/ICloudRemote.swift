import CryptoKit
import Foundation
import ZeroEnclaveCore

#if ZE_LINK

/// A remote whose waiting downloads can be ended, so leaving does not wait for a whole vault.
protocol InterruptibleRemote {
    /// While set, every download fails at once, also one that is already waiting.
    func setInterrupted(_ value: Bool)
}

/// iCloud needs none of these: every file is valid as soon as it is there.
extension RemoteStore {
    func flush() throws {}
    func finish() throws {}
    func reset() throws {}
}

/// Enclave Link storage in the app's iCloud container (sync.md §3): plain file operations on
/// ciphertext, no keys and no sync logic. The files live outside `Documents`, so the container
/// never shows up in the Files app.
final class ICloudRemote: RemoteStore, InterruptibleRemote, @unchecked Sendable {
    nonisolated static let headerName = "vault.zev"
    nonisolated static let markerName = "ended.zes"
    /// Longest wait for iCloud to bring a file down before a pass moves on.
    nonisolated static let downloadTimeout: TimeInterval = 600

    /// Header and end marker have fixed small sizes (1299 and 62 bytes); anything larger is
    /// not read into memory.
    nonisolated static let smallFileLimit = 4096

    let containerID: String
    private let fm = FileManager()
    private let lock = NSLock()
    /// Conflict versions of the header that the last `header()` read; only these count as merged.
    private var readConflicts: Set<NSObject> = []
    private var interrupted = false
    /// iCloud had no room for a file that was handed over earlier; found by the last `list()`.
    private var isOverQuota = false

    func setInterrupted(_ value: Bool) { lock.withLock { interrupted = value } }

    init(containerID: String) {
        self.containerID = containerID
    }

    /// Container of this app flavor: `iCloud.<bundle id>`.
    static var defaultContainerID: String {
        "iCloud." + (Bundle.main.bundleIdentifier ?? "com.zeroenclave.app")
    }

    // MARK: Paths

    private func root() throws(RemoteStoreError) -> URL {
        guard fm.ubiquityIdentityToken != nil,
            let base = fm.url(forUbiquityContainerIdentifier: containerID)
        else { throw .Unavailable }
        let root = base.appending(path: "Vault", directoryHint: .isDirectory)
        if !fm.fileExists(atPath: root.path) {
            do {
                try fm.createDirectory(at: root, withIntermediateDirectories: true)
            } catch {
                throw .Failed
            }
        }
        return root
    }

    /// 32 lowercase ASCII hex digits.
    nonisolated static func isObjectID(_ id: String) -> Bool {
        id.utf8.count == 32 && id.utf8.allSatisfy { (0x30...0x39).contains($0) || (0x61...0x66).contains($0) }
    }

    /// Unix milliseconds; dates before 1970 or out of range count as 0 instead of trapping.
    nonisolated static func milliseconds(_ date: Date) -> UInt64 {
        let ms = date.timeIntervalSince1970 * 1000
        guard ms.isFinite, ms > 0 else { return 0 }
        return ms >= 1.8e19 ? UInt64.max : UInt64(ms)
    }

    /// The file's bytes, or nil if it is larger than `limit`; reads at most `limit + 1` bytes.
    nonisolated static func readSmall(_ url: URL, limit: Int = smallFileLimit) throws -> Data? {
        let handle = try FileHandle(forReadingFrom: url)
        defer { try? handle.close() }
        let data = try handle.read(upToCount: limit + 1) ?? Data()
        return data.count > limit ? nil : data
    }

    private func objectURL(_ id: String) throws(RemoteStoreError) -> URL {
        guard Self.isObjectID(id) else { throw .Failed }
        return try root()
            .appending(path: "objects/\(id.prefix(2))", directoryHint: .isDirectory)
            .appending(path: "\(id).zeo", directoryHint: .notDirectory)
    }

    // MARK: Coordination

    private func coordinatedRead<T>(_ url: URL, _ body: (URL) throws -> T) throws(RemoteStoreError) -> T {
        var coordinationError: NSError?
        var result: Result<T, Error>?
        NSFileCoordinator().coordinate(readingItemAt: url, options: [], error: &coordinationError) { url in
            result = Result { try body(url) }
        }
        return try Self.unwrap(result, coordinationError)
    }

    private func coordinatedWrite<T>(
        _ url: URL, options: NSFileCoordinator.WritingOptions = [], _ body: (URL) throws -> T
    ) throws(RemoteStoreError) -> T {
        var coordinationError: NSError?
        var result: Result<T, Error>?
        NSFileCoordinator().coordinate(writingItemAt: url, options: options, error: &coordinationError) { url in
            result = Result { try body(url) }
        }
        return try Self.unwrap(result, coordinationError)
    }

    private static func unwrap<T>(_ result: Result<T, Error>?, _ error: NSError?) throws(RemoteStoreError) -> T {
        if let error { throw map(error) }
        switch result {
        case .success(let value): return value
        case .failure(let error): throw map(error)
        case nil: throw .Failed
        }
    }

    nonisolated static func map(_ error: Error) -> RemoteStoreError {
        if let error = error as? RemoteStoreError { return error }
        if isQuotaError(error) { return .QuotaExceeded }
        if isDeviceFull(error) { return .DeviceFull }
        let ns = error as NSError
        if ns.domain == NSCocoaErrorDomain {
            switch ns.code {
            case NSFileNoSuchFileError, NSFileReadNoSuchFileError: return .NotFound
            case NSUbiquitousFileUnavailableError, NSUbiquitousFileUbiquityServerNotAvailable: return .Unavailable
            default: break
            }
        }
        return .Failed
    }

    /// Writing a file only ever meets the limit of this device: iCloud takes every file and uploads
    /// it later.
    nonisolated static func isDeviceFull(_ error: Error) -> Bool {
        chain(error).contains {
            $0.domain == NSCocoaErrorDomain && $0.code == NSFileWriteOutOfSpaceError
                || $0.domain == NSPOSIXErrorDomain && $0.code == Int(ENOSPC)
        }
    }

    /// The upload failed because the iCloud storage of the Apple Account is full.
    nonisolated static func isQuotaError(_ error: Error) -> Bool {
        chain(error).contains {
            $0.domain == NSCocoaErrorDomain && $0.code == NSUbiquitousFileNotUploadedDueToQuotaError
        }
    }

    /// The error and those it was made from.
    nonisolated private static func chain(_ error: Error) -> [NSError] {
        var all = [error as NSError]
        while all.count < 5, let next = all.last?.userInfo[NSUnderlyingErrorKey] as? NSError { all.append(next) }
        return all
    }

    /// True if iCloud still lacks the file and says that there is no room for it.
    nonisolated static func isOverQuota(uploaded: Bool?, error: Error?) -> Bool {
        uploaded != true && error.map(isQuotaError) == true
    }

    /// Brings a file down from iCloud and waits until the local copy is current.
    private func ensureDownloaded(_ url: URL) throws(RemoteStoreError) {
        let keys: Set<URLResourceKey> = [.ubiquitousItemDownloadingStatusKey, .ubiquitousItemDownloadingErrorKey]
        let deadline = Date().addingTimeInterval(Self.downloadTimeout)
        var started = false
        while true {
            // Counts as a failed file: the pass skips it and comes to its end.
            if lock.withLock({ interrupted }) { throw .Failed }
            var url = url
            url.removeAllCachedResourceValues()
            guard fm.fileExists(atPath: url.path) || Self.placeholder(for: url).map({ fm.fileExists(atPath: $0.path) }) == true
            else { throw .NotFound }
            let values = try? url.resourceValues(forKeys: keys)
            if values?.ubiquitousItemDownloadingStatus == .current || values?.ubiquitousItemDownloadingStatus == nil
                && fm.fileExists(atPath: url.path)
            {
                return
            }
            if let error = values?.ubiquitousItemDownloadingError {
                throw Self.isDeviceFull(error) ? .DeviceFull : .Failed
            }
            if !started {
                do {
                    try fm.startDownloadingUbiquitousItem(at: url)
                } catch {
                    throw Self.map(error)
                }
                started = true
            }
            if Date() > deadline { throw .Failed }
            Thread.sleep(forTimeInterval: 0.25)
        }
    }

    /// Older iCloud clients keep files that are not downloaded as `.<name>.icloud`.
    private static func placeholder(for url: URL) -> URL? {
        url.deletingLastPathComponent().appending(path: ".\(url.lastPathComponent).icloud")
    }

    private static func version(of data: Data) -> String {
        SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    // MARK: RemoteStore

    func account() throws(RemoteStoreError) -> Data {
        guard let token = fm.ubiquityIdentityToken else { throw .Unavailable }
        do {
            return try NSKeyedArchiver.archivedData(withRootObject: token, requiringSecureCoding: true)
        } catch {
            throw .Failed
        }
    }

    func header() throws(RemoteStoreError) -> RemoteHeaderFile? {
        let url = try root().appending(path: Self.headerName, directoryHint: .notDirectory)
        do {
            try ensureDownloaded(url)
        } catch .NotFound {
            return nil
        }
        // An oversized header is never read; the pass fails and nothing changes.
        guard let data = try coordinatedRead(url, { try Self.readSmall($0) }) else { throw .Failed }
        var conflicts: [Data] = []
        var read: Set<NSObject> = []
        for version in NSFileVersion.unresolvedConflictVersionsOfItem(at: url) ?? [] {
            // A version that cannot be read now stays unresolved and is tried again next pass.
            guard let bytes = try? Self.readSmall(version.url) else { continue }
            conflicts.append(bytes)
            if let id = version.persistentIdentifier as? NSObject { read.insert(id) }
        }
        lock.withLock { readConflicts = read }
        return RemoteHeaderFile(bytes: data, version: Self.version(of: data), conflicts: conflicts)
    }

    func putHeader(bytes: Data, expected: String?) throws(RemoteStoreError) -> PutHeaderResult {
        let url = try root().appending(path: Self.headerName, directoryHint: .notDirectory)
        let written: Bool = try coordinatedWrite(url, options: .forReplacing) { url in
            let current = try? Self.readSmall(url)
            guard current.map(Self.version(of:)) == expected else { return false }
            try bytes.write(to: url, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
            return true
        }
        guard written else { return .stale }
        // Only the conflict versions the engine read are merged into `bytes`; others stay.
        let read = lock.withLock { readConflicts }
        for version in NSFileVersion.unresolvedConflictVersionsOfItem(at: url) ?? [] {
            guard let id = version.persistentIdentifier as? NSObject, read.contains(id) else { continue }
            version.isResolved = true
            try? version.remove()
        }
        return .done(version: Self.version(of: bytes))
    }

    func deleteHeader() throws(RemoteStoreError) {
        let url = try root().appending(path: Self.headerName, directoryHint: .notDirectory)
        try remove(url)
    }

    func list() throws(RemoteStoreError) -> [RemoteObjectInfo] {
        let objects = try root().appending(path: "objects", directoryHint: .isDirectory)
        let keys: [URLResourceKey] = [
            .fileSizeKey, .contentModificationDateKey, .ubiquitousItemIsUploadedKey,
            .ubiquitousItemDownloadingStatusKey, .ubiquitousItemUploadingErrorKey,
        ]
        var overQuota = isHeaderOverQuota()
        defer { lock.withLock { isOverQuota = overQuota } }
        guard let shards = try? fm.contentsOfDirectory(at: objects, includingPropertiesForKeys: nil) else {
            return []
        }
        var out: [RemoteObjectInfo] = []
        for shard in shards {
            guard let files = try? fm.contentsOfDirectory(at: shard, includingPropertiesForKeys: keys) else { continue }
            for file in files {
                var name = file.lastPathComponent
                let isPlaceholder = name.hasPrefix(".") && name.hasSuffix(".icloud")
                if isPlaceholder { name = String(name.dropFirst().dropLast(".icloud".count)) }
                guard name.hasSuffix(".zeo") else { continue }
                let id = String(name.dropLast(4))
                guard Self.isObjectID(id) else { continue }
                let values = try? file.resourceValues(forKeys: Set(keys))
                let modified = values?.contentModificationDate.map(Self.milliseconds) ?? 0
                out.append(RemoteObjectInfo(id: id, size: UInt64(values?.fileSize ?? 0), modifiedMs: modified))
                if Self.isOverQuota(
                    uploaded: values?.ubiquitousItemIsUploaded, error: values?.ubiquitousItemUploadingError)
                {
                    overQuota = true
                }
                // Uploaded and present here: the vault keeps its own copy, iCloud keeps this one.
                if !isPlaceholder, values?.ubiquitousItemIsUploaded == true,
                    values?.ubiquitousItemDownloadingStatus == .current
                {
                    try? fm.evictUbiquitousItem(at: file)
                }
            }
        }
        return out
    }

    /// Without room a new password does not reach the other devices either.
    private func isHeaderOverQuota() -> Bool {
        guard let url = try? root().appending(path: Self.headerName, directoryHint: .notDirectory),
            let values = try? url.resourceValues(
                forKeys: [.ubiquitousItemIsUploadedKey, .ubiquitousItemUploadingErrorKey])
        else { return false }
        return Self.isOverQuota(
            uploaded: values.ubiquitousItemIsUploaded, error: values.ubiquitousItemUploadingError)
    }

    /// iCloud uploads on its own after a pass; what it could not take is only known at the next one.
    func finish() throws(RemoteStoreError) {
        if lock.withLock({ isOverQuota }) { throw .QuotaExceeded }
    }

    /// Asks iCloud for all of them at once; `download` then mostly finds them already here.
    func prefetch(ids: [String]) throws(RemoteStoreError) {
        for id in ids {
            guard let url = try? objectURL(id) else { continue }
            let status = try? url.resourceValues(forKeys: [.ubiquitousItemDownloadingStatusKey])
                .ubiquitousItemDownloadingStatus
            if status != .current {
                try? fm.startDownloadingUbiquitousItem(at: url)
            }
        }
    }

    func download(id: String, dest: String) throws(RemoteStoreError) {
        let url = try objectURL(id)
        try ensureDownloaded(url)
        let target = URL(filePath: dest)
        try coordinatedRead(url) { url in
            try? FileManager.default.removeItem(at: target)
            try FileManager.default.copyItem(at: url, to: target)
            // The copy keeps the container's weaker class; inside the vault it is Complete.
            try FileManager.default.setAttributes([.protectionKey: FileProtectionType.complete], ofItemAtPath: target.path)
        }
        try? fm.evictUbiquitousItem(at: url)
    }

    func upload(id: String, src: String) throws(RemoteStoreError) {
        let url = try objectURL(id)
        if fm.fileExists(atPath: url.path) || Self.placeholder(for: url).map({ fm.fileExists(atPath: $0.path) }) == true {
            return
        }
        let source = URL(filePath: src)
        try coordinatedWrite(url) { url in
            try FileManager.default.createDirectory(
                at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
            // Same volume: an APFS clone, no extra space until one side changes.
            try FileManager.default.copyItem(at: source, to: url)
            // iCloud uploads in the background, also while the device is locked (ciphertext only).
            try FileManager.default.setAttributes(
                [.protectionKey: FileProtectionType.completeUntilFirstUserAuthentication], ofItemAtPath: url.path)
        }
    }

    func delete(id: String) throws(RemoteStoreError) {
        let url = try objectURL(id)
        guard fm.fileExists(atPath: url.path) || Self.placeholder(for: url).map({ fm.fileExists(atPath: $0.path) }) == true
        else { throw .NotFound }
        try remove(url)
    }

    func marker() throws(RemoteStoreError) -> Data? {
        let url = try root().appending(path: Self.markerName, directoryHint: .notDirectory)
        do {
            try ensureDownloaded(url)
        } catch .NotFound {
            return nil
        }
        // An oversized marker is no valid marker.
        return try coordinatedRead(url) { try Self.readSmall($0) }
    }

    func putMarker(bytes: Data) throws(RemoteStoreError) {
        let url = try root().appending(path: Self.markerName, directoryHint: .notDirectory)
        try coordinatedWrite(url, options: .forReplacing) { url in
            try bytes.write(to: url, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
        }
    }

    func clear() throws(RemoteStoreError) {
        let root = try root()
        let items = (try? fm.contentsOfDirectory(at: root, includingPropertiesForKeys: nil)) ?? []
        for item in items {
            try remove(item)
        }
    }

    private func remove(_ url: URL) throws(RemoteStoreError) {
        try coordinatedWrite(url, options: .forDeleting) { url in
            do {
                try FileManager.default.removeItem(at: url)
            } catch let error as NSError where error.domain == NSCocoaErrorDomain && error.code == NSFileNoSuchFileError {
                return
            }
        }
    }
}

#endif
