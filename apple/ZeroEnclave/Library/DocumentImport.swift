import CoreGraphics
import Foundation
import PDFKit
import UIKit
import UniformTypeIdentifiers

/// A file of any type picked in the Files app. It is read in place through its security-scoped
/// URL; the app makes no copy and leaves the original where it is.
struct DocumentFileSource: ImportSource {
    let url: URL

    var suggestedName: String? { url.lastPathComponent }
    var assetIdentifier: String? { nil }

    func withFile<T: Sendable>(
        _ body: @escaping @Sendable (URL, UTType) async throws -> T
    ) async throws -> T {
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        let values = try? url.resourceValues(forKeys: [.contentTypeKey, .isDirectoryKey])
        // A package is a folder, not a file that could be handed back unchanged.
        guard values?.isDirectory != true else { throw ImportError.unsupported }
        return try await body(url, values?.contentType ?? .data)
    }
}

/// A scan built in memory; it never touches the disk before encryption.
struct ScannedDocumentSource: ImportSource {
    let pdf: Data
    let name: String

    var suggestedName: String? { name }
    var assetIdentifier: String? { nil }

    func withFile<T: Sendable>(
        _ body: @escaping @Sendable (URL, UTType) async throws -> T
    ) async throws -> T {
        throw ImportError.unsupported
    }
}

enum DocumentPDF {
    /// Builds one PDF from scanned pages, entirely in memory.
    static func make(pages: [UIImage]) -> Data? {
        let document = PDFDocument()
        for (index, image) in pages.enumerated() {
            guard let page = PDFPage(image: image) else { return nil }
            document.insert(page, at: index)
        }
        return document.pageCount > 0 ? document.dataRepresentation() : nil
    }

    /// Default name of a new scan, e.g. "Scan 17.11.2026 14.05".
    static func scanName(date: Date = .now) -> String {
        let stamp = date.formatted(.dateTime.day().month(.twoDigits).year().hour().minute())
        let safe = stamp.replacingOccurrences(of: ":", with: ".").replacingOccurrences(of: "/", with: ".")
        return String(localized: "Scan \(safe)") + ".pdf"
    }

    /// Page count and JPEG thumbnails of the first page. A PDF locked with an open password
    /// cannot be rendered; it gets a neutral placeholder instead.
    static func thumbnails(_ document: CGPDFDocument?) throws -> (pages: UInt64?, small: Data, large: Data) {
        guard let document else { throw ThumbnailError.unreadable }
        let pages = UInt64(document.numberOfPages)
        guard document.isUnlocked, let page = document.page(at: 1) else {
            return (pages > 0 ? pages : nil, try placeholder(ThumbnailGenerator.smallSide),
                try placeholder(ThumbnailGenerator.largeSide))
        }
        return (
            pages, try render(page, maxPixel: ThumbnailGenerator.smallSide),
            try render(page, maxPixel: ThumbnailGenerator.largeSide)
        )
    }

    private static func render(_ page: CGPDFPage, maxPixel: Int) throws -> Data {
        let box = page.getBoxRect(.cropBox)
        let rotated = page.rotationAngle % 180 != 0
        let size = rotated ? CGSize(width: box.height, height: box.width) : box.size
        guard size.width > 0, size.height > 0 else { throw ThumbnailError.unreadable }
        let scale = CGFloat(maxPixel) / max(size.width, size.height)
        let pixels = CGSize(width: (size.width * scale).rounded(), height: (size.height * scale).rounded())
        let format = UIGraphicsImageRendererFormat()
        format.scale = 1
        format.opaque = true
        let image = UIGraphicsImageRenderer(size: pixels, format: format).image { context in
            UIColor.white.setFill()
            context.fill(CGRect(origin: .zero, size: pixels))
            let cg = context.cgContext
            // PDF space is bottom-up; flip and let the page transform handle rotation and the crop box.
            cg.translateBy(x: 0, y: pixels.height)
            cg.scaleBy(x: 1, y: -1)
            cg.concatenate(
                page.getDrawingTransform(
                    .cropBox, rect: CGRect(origin: .zero, size: pixels), rotate: 0, preserveAspectRatio: true))
            cg.drawPDFPage(page)
        }
        guard let cgImage = image.cgImage else { throw ThumbnailError.encodingFailed }
        return try ThumbnailGenerator.encode(cgImage)
    }

    private static func placeholder(_ maxPixel: Int) throws -> Data {
        let pixels = CGSize(width: (CGFloat(maxPixel) / 1.414).rounded(), height: CGFloat(maxPixel))
        let format = UIGraphicsImageRendererFormat()
        format.scale = 1
        format.opaque = true
        let image = UIGraphicsImageRenderer(size: pixels, format: format).image { context in
            UIColor(white: 0.94, alpha: 1).setFill()
            context.fill(CGRect(origin: .zero, size: pixels))
            let config = UIImage.SymbolConfiguration(pointSize: pixels.width * 0.3, weight: .regular)
            if let symbol = UIImage(systemName: "lock.doc", withConfiguration: config)?
                .withTintColor(.gray, renderingMode: .alwaysOriginal)
            {
                let origin = CGPoint(
                    x: (pixels.width - symbol.size.width) / 2, y: (pixels.height - symbol.size.height) / 2)
                symbol.draw(at: origin)
            }
        }
        guard let cgImage = image.cgImage else { throw ThumbnailError.encodingFailed }
        return try ThumbnailGenerator.encode(cgImage)
    }
}
