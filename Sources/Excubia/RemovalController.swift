import Foundation
import Observation
import ExcubiaCore
import ExcubiaRemoval

/// Removes files the user picked, and keeps the Removed Items list. Excubia
/// never removes anything on its own: every call here follows a click and a
/// confirmation.
@MainActor
@Observable
final class RemovalController {
    private(set) var items: [RemovedItem] = []
    /// Holding folders whose record can't be read.
    private(set) var unreadable: [URL] = []
    private(set) var isWorking = false

    static let holdingDirectory = WatchlistStore.defaultDirectory.appendingPathComponent("Removed")

    private let remover = ItemRemover(
        holdingDirectory: RemovalController.holdingDirectory,
        ownPaths: [Bundle.main.bundlePath, WatchlistStore.defaultDirectory.path])
    private let monitor: DetectionMonitor
    private let scanner: ScanController

    init(monitor: DetectionMonitor, scanner: ScanController) {
        self.monitor = monitor
        self.scanner = scanner
    }

    func refresh() async {
        let remover = self.remover
        (items, unreadable) = await Self.offMain { remover.items() }
    }

    func plan(for finding: Finding) async -> Result<RemovalPlan, RemovalError> {
        let remover = self.remover
        return await Self.offMain {
            Result { () throws(RemovalError) in
                try remover.plan(path: finding.path ?? "", stamp: finding.fileStamp)
            }
        }
    }

    /// Returns what went wrong, or nil.
    func remove(_ plan: RemovalPlan, finding: Finding) async -> RemovalError? {
        let remover = self.remover
        let error = await work { () throws(RemovalError) in
            _ = try remover.remove(plan, reason: finding.title)
        }
        guard error == nil else { return error }
        // The finding's own path, as the scanner spelled it; for an app,
        // every finding inside it.
        let flagged = finding.path ?? plan.flaggedPath
        let gone = plan.isApp ? Self.appPath(in: flagged) ?? flagged : flagged
        monitor.forgetFindings(at: gone)
        scanner.forgetThreats(at: gone)
        return nil
    }

    func restore(_ item: RemovedItem) async -> RemovalError? {
        let remover = self.remover
        return await work { () throws(RemovalError) in try remover.restore(item) }
    }

    func delete(_ item: RemovedItem) async -> RemovalError? {
        let remover = self.remover
        return await work { () throws(RemovalError) in try remover.delete(item) }
    }

    private func work(
        _ body: @escaping @Sendable () throws(RemovalError) -> Void
    ) async -> RemovalError? {
        guard !isWorking else { return .failed("Excubia is still working on another item.") }
        isWorking = true
        defer { isWorking = false }
        let error: RemovalError? = await Self.offMain {
            do throws(RemovalError) {
                try body()
                return nil
            } catch {
                return error
            }
        }
        await refresh()
        return error
    }

    private static func appPath(in path: String) -> String? {
        let parts = (path as NSString).pathComponents
        guard let index = parts.firstIndex(where: { $0.lowercased().hasSuffix(".app") })
        else { return nil }
        return NSString.path(withComponents: Array(parts[...index]))
    }

    /// Moving files and waiting for apps to quit both block, so they run on
    /// a GCD queue, never on Swift Concurrency's shared threads.
    private static func offMain<T: Sendable>(_ body: @escaping @Sendable () -> T) async -> T {
        await withCheckedContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async { continuation.resume(returning: body()) }
        }
    }
}
