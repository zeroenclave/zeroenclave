import Photos
import SwiftUI
import UIKit
import UniformTypeIdentifiers
import ZeroEnclaveCore

/// Single-item export of a decrypted original. The plaintext leaves the vault only on the
/// user's request: into the photo library or into a temporary file for the share sheet.
enum ItemExport {
    enum Failure: Error { case denied, failed, unreadable, noSpace }

    /// Length of one piece; the core hands out at most 4 MiB at a time.
    private static let blockSize: UInt64 = 4 << 20

    static func message(for error: Error) -> String {
        switch error as? Failure {
        case .unreadable: String(localized: "The item could not be read.")
        case .noSpace: String(localized: "Not enough storage space.")
        default: String(localized: "The item could not be exported.")
        }
    }

    /// Decrypts an object into a fresh tmp directory without ever holding it as a whole. On any
    /// error, cancelling included, nothing is left behind.
    @concurrent
    static func writeTemporary(
        from handle: VaultHandle, objectID: String, name: String,
        available: @Sendable () -> UInt64? = FreeSpace.available,
        progress: @escaping @Sendable (Double) -> Void = { _ in }
    ) async throws -> URL {
        guard let reader = try? handle.openObject(objectId: objectID) else { throw Failure.unreadable }
        let size = reader.plaintextLen()
        guard FreeSpace.fits(size, in: available()) else { throw Failure.noSpace }
        let url = try TemporaryFiles.makeDirectory().appending(path: name, directoryHint: .notDirectory)
        do {
            guard
                FileManager.default.createFile(
                    atPath: url.path, contents: nil, attributes: [.protectionKey: FileProtectionType.complete])
            else { throw Failure.failed }
            let file = try FileHandle(forWritingTo: url)
            defer { try? file.close() }
            let steps = ProgressSteps(total: size, report: progress)
            var offset: UInt64 = 0
            while offset < size {
                try Task.checkCancellation()
                let length = min(blockSize, size - offset)
                // Without the pool the pieces pile up until the end of the file.
                try autoreleasepool {
                    let data: Data
                    do {
                        data = try reader.readRange(offset: offset, len: UInt32(length))
                    } catch {
                        throw Failure.unreadable
                    }
                    try file.write(contentsOf: data)
                }
                offset += length
                steps.add(Int(length))
            }
            return url
        } catch {
            TemporaryFiles.remove(url)
            throw isFull(error) ? Failure.noSpace : error
        }
    }

    private static func isFull(_ error: Error) -> Bool {
        let error = error as NSError
        return error.domain == NSCocoaErrorDomain && error.code == NSFileWriteOutOfSpaceError
            || error.domain == NSPOSIXErrorDomain && error.code == Int(ENOSPC)
    }

    /// File name for the exported original, with an extension derived from the MIME type.
    static func fileName(for item: LibraryItem) -> String {
        if item.isNote {
            // The first line of a note is free text, "3/4" is no folder.
            let title = item.documentTitle.replacing("/", with: "-").replacing(":", with: "-")
            return TemporaryFiles.safeName(title, fallback: String(localized: "Note")) + ".txt"
        }
        if item.isFile { return TemporaryFiles.safeName(item.storedFileName, fallback: "Document") }
        let fallback = item.isVideo ? "Video" : "Photo"
        var name = TemporaryFiles.safeName(item.meta.filename, fallback: fallback)
        if (name as NSString).pathExtension.isEmpty,
            let ext = item.meta.mime.flatMap({ UTType(mimeType: $0)?.preferredFilenameExtension })
        {
            name += "." + ext
        }
        return name
    }

    /// Writes the data to a fresh tmp directory; the caller removes it with `TemporaryFiles.remove`.
    static func writeTemporary(_ data: Data, name: String) throws -> URL {
        let dir = try TemporaryFiles.makeDirectory()
        let url = dir.appending(path: name, directoryHint: .notDirectory)
        do {
            try data.write(to: url, options: [.completeFileProtection])
        } catch {
            TemporaryFiles.remove(url)
            throw error
        }
        return url
    }

    /// Add-only access to the photo library; asks the first time.
    static func mayAddToPhotos() async -> Bool {
        let status = await PHPhotoLibrary.requestAuthorization(for: .addOnly)
        return status == .authorized || status == .limited
    }

    /// Adds a decrypted file to the photo library without loading it into memory.
    static func saveFileToPhotos(_ url: URL, item: LibraryItem) async throws {
        let options = PHAssetResourceCreationOptions()
        options.originalFilename = fileName(for: item)
        if let mime = item.meta.mime { options.uniformTypeIdentifier = UTType(mimeType: mime)?.identifier }
        let type: PHAssetResourceType = item.isVideo ? .video : .photo
        do {
            try await PHPhotoLibrary.shared().performChanges {
                PHAssetCreationRequest.forAsset().addResource(with: type, fileURL: url, options: options)
            }
        } catch {
            throw Failure.failed
        }
    }

    /// Adds the original to the photo library (add-only access). Videos go through a tmp file.
    static func saveToPhotos(_ data: Data, item: LibraryItem) async throws {
        let status = await PHPhotoLibrary.requestAuthorization(for: .addOnly)
        guard status == .authorized || status == .limited else { throw Failure.denied }
        let name = fileName(for: item)
        let options = PHAssetResourceCreationOptions()
        options.originalFilename = name
        if let mime = item.meta.mime { options.uniformTypeIdentifier = UTType(mimeType: mime)?.identifier }
        var tempURL: URL?
        defer { TemporaryFiles.remove(tempURL) }
        if item.isVideo {
            tempURL = try writeTemporary(data, name: name)
        }
        let videoURL = tempURL
        do {
            try await PHPhotoLibrary.shared().performChanges {
                let request = PHAssetCreationRequest.forAsset()
                if let videoURL {
                    request.addResource(with: .video, fileURL: videoURL, options: options)
                } else {
                    request.addResource(with: .photo, data: data, options: options)
                }
            }
        } catch {
            throw Failure.failed
        }
    }
}

/// A decrypted file in tmp that is offered to the share sheet.
struct SharedFile: Identifiable {
    let id = UUID()
    let url: URL
}

/// System share sheet for one file; `onDone` runs when it is dismissed.
struct ShareSheet: UIViewControllerRepresentable {
    let url: URL
    let onDone: () -> Void

    func makeUIViewController(context: Context) -> UIActivityViewController {
        let controller = UIActivityViewController(activityItems: [url], applicationActivities: nil)
        controller.completionWithItemsHandler = { _, _, _, _ in onDone() }
        return controller
    }

    func updateUIViewController(_ controller: UIActivityViewController, context: Context) {}
}
