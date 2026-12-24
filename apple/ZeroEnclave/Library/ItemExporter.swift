import Foundation
import Observation
import UIKit

/// Keeps the screen on while a large file is read or written: with the screen the vault would lock
/// and the work end. The auto-lock for inactivity stays as it is.
@MainActor
enum KeepAwake {
    private static var count = 0

    static func begin() {
        count += 1
        UIApplication.shared.isIdleTimerDisabled = true
    }

    static func end() {
        count = max(0, count - 1)
        if count == 0 { UIApplication.shared.isIdleTimerDisabled = false }
    }
}

/// Decrypts one item into a temporary file for the share sheet, with progress and a way to stop.
@MainActor
@Observable
final class ItemExporter {
    /// Below this the file is there before a progress bar could be read.
    private static let progressFrom: UInt64 = 50_000_000

    private(set) var isRunning = false
    private(set) var progress = 0.0
    /// The running export is large enough to show how far it is.
    private(set) var showsProgress = false
    @ObservationIgnored private var task: Task<Void, Never>?

    /// `load` brings an original here that Enclave Link has not loaded yet. Exactly one of the
    /// closures runs, none after `cancel`.
    func start(
        _ item: LibraryItem, store: LibraryStore, load: @escaping () async -> Void = {},
        onFile: @escaping (URL) -> Void, onFailure: @escaping (String) -> Void
    ) {
        guard !isRunning else { return }
        isRunning = true
        progress = 0
        showsProgress = (item.meta.size ?? 0) >= Self.progressFrom
        KeepAwake.begin()
        task = Task { [weak self] in
            await load()
            let result: Result<URL, Error>
            do {
                try Task.checkCancellation()
                result = .success(
                    try await store.exportFile(for: item) { fraction in
                        Task { @MainActor in self?.progress = fraction }
                    })
            } catch {
                result = .failure(error)
            }
            KeepAwake.end()
            guard let self, !Task.isCancelled else {
                if case .success(let url) = result { TemporaryFiles.remove(url) }
                return
            }
            finish()
            switch result {
            case .success(let url): onFile(url)
            case .failure(let error): onFailure(ItemExport.message(for: error))
            }
        }
    }

    func cancel() {
        task?.cancel()
        finish()
    }

    private func finish() {
        task = nil
        isRunning = false
        showsProgress = false
    }
}
