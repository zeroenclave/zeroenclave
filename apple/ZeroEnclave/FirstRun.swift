import Observation
import UIKit

/// A picked item that can show a preview without the app writing a file.
protocol PreviewableSource: ImportSource {
    var isVideo: Bool { get }
    func preview(maxPixel: Int) async -> UIImage?
}

/// What the user picked before a vault exists. Lives in memory only: the items stay in the photo
/// library until the vault is locked with a password, and abandoning the step forgets them.
@MainActor
@Observable
final class FirstRun {
    /// Tiles on the lock step; the last one carries the number of further items.
    static let maxPreviews = 4
    static let previewPixels = 320

    private(set) var selection: [any PreviewableSource] = []
    /// By position in `selection`; items that cannot be read have none.
    private(set) var previews: [Int: UIImage] = [:]
    /// Previews are still being read.
    private(set) var isLoadingPreviews = false
    /// From the welcome screen until the vault is open: screens change softly. Never when an open
    /// vault locks; that has to be immediate.
    var changesSoftly = false

    @ObservationIgnored private var loading: Task<Void, Never>?

    func select(_ sources: [any PreviewableSource]) {
        discardSelection()
        selection = sources
        let first = Array(sources.prefix(Self.maxPreviews))
        // One after the other, so large originals are not decoded at the same time.
        isLoadingPreviews = !first.isEmpty
        loading = Task { [weak self] in
            for (index, source) in first.enumerated() {
                let image = await source.preview(maxPixel: Self.previewPixels)
                if Task.isCancelled { return }
                self?.previews[index] = image
            }
            self?.isLoadingPreviews = false
        }
    }

    func discardSelection() {
        loading?.cancel()
        loading = nil
        selection = []
        previews = [:]
        isLoadingPreviews = false
    }

    /// Hands the selection over to the import of the new vault and ends the first run.
    func finish() -> [any ImportSource] {
        let sources = selection
        discardSelection()
        changesSoftly = false
        return sources
    }
}
