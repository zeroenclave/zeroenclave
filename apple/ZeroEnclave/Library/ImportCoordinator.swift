import Foundation
import Observation

/// Runs imports with bounded concurrency and reports progress.
@MainActor
@Observable
final class ImportCoordinator {
    struct Summary: Equatable {
        var imported = 0
        var failed = 0
        /// Photo library identifiers of the imported items.
        var assetIdentifiers: [String] = []
        /// Some items came from the Files app, where their originals stay.
        var fromFiles = false
        /// At least one item did not fit on the device.
        var noSpace = false
        /// Files over the size limit; not counted in `failed`.
        var tooLarge = 0
    }

    static let maxConcurrent = 3

    private enum Outcome: Sendable {
        case imported(assetIdentifier: String?, itemID: String)
        case failed
        case noSpace
        case tooLarge
        case locked
        case cancelled
    }

    private(set) var isRunning = false
    private(set) var done = 0
    private(set) var total = 0
    /// Shares of the items that are being imported right now, by their position.
    private var partial: [Int: Double] = [:]
    /// All items together, 0 to 1; a single large file moves it too.
    var progress: Double { min(1, (Double(done) + partial.values.reduce(0, +)) / Double(max(total, 1))) }
    var summary: Summary?
    /// Goes up with every import that brought something in and had no error or cancellation.
    /// The first photos of a new vault do not count.
    private(set) var cleanImports = 0
    /// Goes up with every import that brought at least one item in, also with errors.
    private(set) var importsWithItems = 0

    @ObservationIgnored private let vault: VaultService
    @ObservationIgnored private let store: LibraryStore
    @ObservationIgnored private var task: Task<Void, Never>?
    /// Only tests change it.
    @ObservationIgnored var largestFile = ImportPipeline.largestFile

    init(vault: VaultService, store: LibraryStore) {
        self.vault = vault
        self.store = store
    }

    /// With `albumID`, every imported item is also added to that album.
    /// Without `reportSuccess`, the summary is only set if an item failed.
    func start(
        _ sources: [any ImportSource], albumID: String? = nil, reportSuccess: Bool = true, isFirstRun: Bool = false
    ) {
        guard !isRunning, !sources.isEmpty, case .unlocked(let handle) = vault.state else { return }
        isRunning = true
        done = 0
        total = sources.count
        partial = [:]
        summary = nil
        KeepAwake.begin()
        var pipeline = ImportPipeline(handle: handle)
        pipeline.largestFile = largestFile
        let fromFiles = sources.contains { $0 is DocumentFileSource }
        task = Task { [weak self] in
            await self?.run(
                sources, pipeline: pipeline, albumID: albumID, reportSuccess: reportSuccess, fromFiles: fromFiles,
                isFirstRun: isFirstRun)
        }
    }

    /// Aborts the running imports; items that were already committed stay.
    func cancel() {
        task?.cancel()
    }

    private func run(
        _ sources: [any ImportSource], pipeline: ImportPipeline, albumID: String?, reportSuccess: Bool,
        fromFiles: Bool, isFirstRun: Bool
    ) async {
        var result = Summary(fromFiles: fromFiles)
        var lockedOut = false
        await withTaskGroup(of: (Int, Outcome).self) { group in
            var iterator = sources.enumerated().makeIterator()
            var running = 0
            while running < Self.maxConcurrent, let (index, source) = iterator.next() {
                add(source, at: index, to: &group, pipeline: pipeline)
                running += 1
            }
            for await (index, outcome) in group {
                running -= 1
                partial[index] = nil
                switch outcome {
                case .imported(let identifier, let itemID):
                    result.imported += 1
                    if let identifier { result.assetIdentifiers.append(identifier) }
                    done += 1
                    if let albumID {
                        _ = await store.add(ids: [itemID], to: albumID)
                    } else {
                        await store.reload()
                    }
                case .failed, .noSpace:
                    result.failed += 1
                    if case .noSpace = outcome { result.noSpace = true }
                    done += 1
                case .tooLarge:
                    result.tooLarge += 1
                    done += 1
                case .locked:
                    lockedOut = true
                    group.cancelAll()
                case .cancelled:
                    break
                }
                if !lockedOut, !Task.isCancelled, let (index, source) = iterator.next() {
                    add(source, at: index, to: &group, pipeline: pipeline)
                    running += 1
                }
            }
        }
        let isClean = !lockedOut && !Task.isCancelled && result.failed == 0 && result.tooLarge == 0
            && result.imported > 0
        isRunning = false
        task = nil
        KeepAwake.end()
        if isClean, !isFirstRun { cleanImports += 1 }
        if result.imported > 0 { importsWithItems += 1 }
        if lockedOut {
            vault.noteImportCancelledByLock()
        } else if result.failed > 0 || result.tooLarge > 0 || (reportSuccess && result.imported > 0) {
            summary = result
        }
    }

    private func add(
        _ source: any ImportSource, at index: Int, to group: inout TaskGroup<(Int, Outcome)>,
        pipeline: ImportPipeline
    ) {
        partial[index] = 0
        group.addTask { [weak self] in
            let outcome = await Self.run(source, pipeline: pipeline) { fraction in
                Task { @MainActor in
                    // A late report must not bring a finished item back.
                    if self?.partial[index] != nil { self?.partial[index] = fraction }
                }
            }
            return (index, outcome)
        }
    }

    private nonisolated static func run(
        _ source: any ImportSource, pipeline: ImportPipeline, progress: @escaping @Sendable (Double) -> Void
    ) async -> Outcome {
        do {
            let itemID = try await pipeline.importItem(source, progress: progress)
            return .imported(assetIdentifier: source.assetIdentifier, itemID: itemID)
        } catch ImportError.locked {
            return .locked
        } catch ImportError.noSpace {
            return .noSpace
        } catch ImportError.tooLarge {
            return .tooLarge
        } catch is CancellationError {
            return .cancelled
        } catch {
            return Task.isCancelled ? .cancelled : .failed
        }
    }
}
