import Foundation
import Observation
import ExcubiaCore

/// The app-wide findings surface. XProtect log detections (from periodic
/// background sweeps), on-demand scan hits, and File Monitor alerts all land
/// here; the menu bar icon, popover banner, and Detections dashboard section
/// all read from it.
///
/// Findings are saved to disk (`FindingsState`), so a detection stays until
/// the user dismisses it, across restarts and beyond the sweep's 24-hour
/// window. New findings raise a notification.
@MainActor
@Observable
final class DetectionMonitor {
    private(set) var state: FindingsState
    private(set) var lastSweep: Date?
    private(set) var isSweeping = false
    /// Why the last XProtect sweep failed, while it's still failing. Shown
    /// instead of a green all-clear: a sweep that couldn't read the log
    /// proves nothing.
    private(set) var sweepError: String?
    /// Problem loading or saving findings.json.
    private(set) var storeError: String?

    /// Active (not dismissed) findings, newest first, all sources merged.
    var findings: [Finding] { state.visible }
    var count: Int { findings.count }
    var dismissedCount: Int { state.dismissedCount }

    private let store: FindingsStore
    let notifier: FindingNotifier
    private var started = false
    private static let sweepWindow = "24h"
    private static let sweepInterval: Duration = .seconds(30 * 60)

    init(store: FindingsStore = FindingsStore(), notifier: FindingNotifier = FindingNotifier()) {
        self.store = store
        self.notifier = notifier
        do {
            state = try store.load()
        } catch {
            state = FindingsState()
            storeError = "Saved findings couldn't be read (\(error.localizedDescription)); "
                + "starting from an empty list. The file is \(store.url.path)."
        }
    }

    /// Kicks off the periodic background log sweep. Idempotent.
    func start() {
        guard !started else { return }
        started = true
        Task {
            while !Task.isCancelled {
                await sweep()
                try? await Task.sleep(for: Self.sweepInterval)
            }
        }
    }

    func sweep() async {
        guard !isSweeping else { return }
        isSweeping = true
        defer { isSweeping = false }

        do {
            #if DEBUG
                // Exercises the failed-sweep UI without breaking `log show`.
                if ProcessInfo.processInfo.environment["EXCUBIA_FAKE_SWEEP_FAILURE"] != nil {
                    throw XProtectLogReaderError.logCommandFailed(
                        status: 1, stderr: "simulated failure (EXCUBIA_FAKE_SWEEP_FAILURE)")
                }
            #endif
            let entries = try await XProtectLogReader().entries(last: Self.sweepWindow)
            let detections = entries.filter { $0.kind == .detection }.map(Finding.init(detection:))
            notify(state.mergeSweep(detections))
            sweepError = nil
            lastSweep = Date()
        } catch {
            sweepError = error.localizedDescription
        }
        save()
    }

    /// Replaces the scan-sourced findings (called as an on-demand scan
    /// streams results; each new scan starts from its own empty list).
    /// `passComplete` is true once a scan finishes without error.
    func setScanFindings(_ findings: [Finding], passComplete: Bool = false) {
        notify(state.replace(.scan, with: findings, passComplete: passComplete))
        save()
    }

    /// Replaces the file-monitor findings (called during and after each
    /// watchlist check pass). `passComplete` is true once a pass finishes.
    func setFileMonitorFindings(_ findings: [Finding], passComplete: Bool = false) {
        notify(state.replace(.fileMonitor, with: findings, passComplete: passComplete))
        save()
    }

    /// Withdraws alerts raised by File Monitor entries that no longer exist.
    func removeFileMonitorFindings(forEntries ids: Set<UUID>) {
        guard !ids.isEmpty else { return }
        state.removeFileMonitorFindings(forEntries: ids)
        save()
    }

    /// Drops findings about a file the user removed.
    func forgetFindings(at path: String) {
        state.forgetFindings(at: path)
        save()
    }

    func dismiss(_ finding: Finding) {
        state.dismiss(finding)
        save()
    }

    func dismissAll() {
        state.dismissAll()
        save()
    }

    func restoreDismissed() {
        state.restoreDismissed()
        save()
    }

    private func notify(_ fresh: [Finding]) {
        notifier.post(fresh)
    }

    private func save() {
        do {
            try store.save(state)
            if storeError?.hasPrefix("Findings couldn't be saved") == true { storeError = nil }
        } catch {
            storeError = "Findings couldn't be saved: \(error.localizedDescription)"
        }
    }
}
