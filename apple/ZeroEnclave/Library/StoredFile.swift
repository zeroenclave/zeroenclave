import Foundation
import UniformTypeIdentifiers

/// Files the app only keeps: any document that is neither a PDF nor a note. Their content is never
/// read, only stored and handed back byte for byte.
extension LibraryItem {
    var isFile: Bool { isDocument && !isNote && meta.mime != StoredFile.pdf }

    /// Name of a file with its extension. A device that only knows PDFs adds `.pdf` when it renames
    /// one; that is taken off again and, if it got lost, the extension of the type put back.
    var storedFileName: String {
        let name = (meta.filename ?? "") as NSString
        guard name.pathExtension.lowercased() == "pdf" else { return name as String }
        let base = name.deletingPathExtension
        let inner = (base as NSString).pathExtension
        if StoredFile.isKnown(inner) { return base }
        guard let ext = meta.mime.flatMap(StoredFile.fileExtension) else { return name as String }
        return base + "." + ext
    }

    /// What "Rename" starts with: the name without the extension, which always stays.
    var renameTitle: String { isFile ? (documentTitle as NSString).deletingPathExtension : documentTitle }

    var fileSymbol: String { StoredFile.symbol(for: documentTitle) }

    /// "ZIP archive" in the language of the app, else the extension; nil for a name without one.
    var fileTypeName: String? { StoredFile.typeName(for: documentTitle) }

    var sizeLabel: String? { meta.size.map { $0.formatted(.byteCount(style: .file)) } }
}

enum StoredFile {
    static let pdf = "application/pdf"
    static let unknown = "application/octet-stream"
    /// iOS does not know `.dmg`, the file this is for most of all.
    private static let diskImage = "application/x-apple-diskimage"

    /// Content type written for a file that is only kept. `text/plain` belongs to the notes
    /// (vault-format §5.2.3): an imported text never gets it, so no device opens it in the editor.
    static func mime(for type: UTType) -> String {
        if type.preferredFilenameExtension?.lowercased() == "dmg" { return diskImage }
        guard let mime = type.preferredMIMEType?.lowercased(), !mime.hasPrefix("text/plain"), mime != pdf else {
            return unknown
        }
        return mime
    }

    /// Extension for a content type written by `mime(for:)`; nil if it says nothing.
    static func fileExtension(for mime: String) -> String? {
        mime == diskImage ? "dmg" : mime == unknown ? nil : UTType(mimeType: mime)?.preferredFilenameExtension
    }

    private static let images: Set = ["dmg", "iso", "img", "sparseimage"]
    private static let archives: Set = ["zip", "7z", "rar", "tar", "gz", "tgz", "bz2", "xz", "zst"]

    /// iOS knows neither disk images nor some archives by their extension.
    static func isKnown(_ ext: String) -> Bool {
        let ext = ext.lowercased()
        return images.contains(ext) || archives.contains(ext)
            || !ext.isEmpty && UTType(filenameExtension: ext)?.isDynamic == false
    }

    static func symbol(for name: String) -> String {
        let ext = (name as NSString).pathExtension.lowercased()
        if images.contains(ext) { return "externaldrive" }
        if archives.contains(ext) { return "doc.zipper" }
        return "doc"
    }

    static func typeName(for name: String) -> String? {
        let ext = (name as NSString).pathExtension
        guard !ext.isEmpty else { return nil }
        // The system takes every `.bin` for a MacBinary archive.
        if ext.lowercased() != "bin", let type = UTType(filenameExtension: ext), !type.isDynamic,
            let name = type.localizedDescription
        {
            return name
        }
        return ext.uppercased()
    }
}

/// Free space for an import or an export; asked before and, if writing fails, afterwards.
enum FreeSpace {
    /// Left untouched, so the vault can still write its index.
    static let reserve: UInt64 = 20 << 20

    /// Nil if the system does not say.
    static func available() -> UInt64? {
        let values = try? URL.applicationSupportDirectory.resourceValues(
            forKeys: [.volumeAvailableCapacityForImportantUsageKey])
        guard let bytes = values?.volumeAvailableCapacityForImportantUsage, bytes > 0 else { return nil }
        return UInt64(bytes)
    }

    /// Encryption adds 16 bytes per MiB.
    static func fits(_ size: UInt64, in available: UInt64?) -> Bool {
        guard let available else { return true }
        return available >= size + size / 65_536 + reserve
    }
}

/// Reports a fraction at most once per percent, from any thread.
final class ProgressSteps: @unchecked Sendable {
    private let total: UInt64
    private let report: @Sendable (Double) -> Void
    private let lock = NSLock()
    private var done: UInt64 = 0
    private var last = -1

    init(total: UInt64, report: @escaping @Sendable (Double) -> Void) {
        self.total = max(total, 1)
        self.report = report
    }

    func add(_ bytes: Int) {
        let step: Int? = lock.withLock {
            done += UInt64(bytes)
            let step = min(100, Int(done * 100 / total))
            guard step != last else { return nil }
            last = step
            return step
        }
        if let step { report(Double(step) / 100) }
    }
}
