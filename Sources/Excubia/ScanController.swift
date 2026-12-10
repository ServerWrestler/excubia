import Foundation
import Observation
import ExcubiaCore
import ExcubiaScan

/// Owns all scanning: engine availability, the persisted scan-path list,
/// live scan state, and the schedule loop. Lives at app scope (not the
/// dashboard) so scheduled scans run while the app sits in the menu bar.
@MainActor
@Observable
final class ScanController {
    enum Frequency: String, CaseIterable, Identifiable {
        case daily
        case weekly

        var id: String { rawValue }
        var label: String {
            switch self {
            case .daily: "Daily"
            case .weekly: "Weekly"
            }
        }
        var seconds: TimeInterval {
            switch self {
            case .daily: 86_400
            case .weekly: 7 * 86_400
            }
        }
    }

    private(set) var engineAvailability: EngineAvailability?
    private(set) var isScanning = false
    private(set) var threats: [Finding] = []
    private(set) var summary: ScanSummary?
    private(set) var statusLine: String?
    /// True when the most recent scan was started by the schedule.
    private(set) var lastRunWasScheduled = false

    var paths: [String] {
        didSet { defaults.set(paths, forKey: Keys.paths) }
    }
    var scheduleEnabled: Bool {
        didSet { defaults.set(scheduleEnabled, forKey: Keys.enabled) }
    }
    var frequency: Frequency {
        didSet { defaults.set(frequency.rawValue, forKey: Keys.frequency) }
    }
    private(set) var lastScheduledRun: Date? {
        didSet { defaults.set(lastScheduledRun, forKey: Keys.lastRun) }
    }

    /// The one-click `brew update` / `brew upgrade clamav` / `freshclam` flow.
    let updater = ClamAVUpdateController()

    private let engine = ClamAVEngine(ignoring: [RemovalController.holdingDirectory.path])
    private let monitor: DetectionMonitor
    private let defaults = UserDefaults.standard
    private var scanTask: Task<Void, Never>?
    private var started = false

    /// How often the schedule loop wakes to check whether a scan is due.
    private static let tickInterval: Duration = .seconds(15 * 60)

    private enum Keys {
        static let paths = "scanPaths"
        static let enabled = "scheduledScanEnabled"
        static let frequency = "scheduledScanFrequency"
        static let lastRun = "lastScheduledScanDate"
    }

    init(monitor: DetectionMonitor) {
        self.monitor = monitor
        self.paths = defaults.stringArray(forKey: Keys.paths) ?? Self.defaultPaths()
        self.scheduleEnabled = defaults.bool(forKey: Keys.enabled)
        self.frequency =
            Frequency(rawValue: defaults.string(forKey: Keys.frequency) ?? "") ?? .daily
        self.lastScheduledRun = defaults.object(forKey: Keys.lastRun) as? Date
    }

    static func defaultPaths() -> [String] {
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        let candidates = ["/opt/homebrew", "/usr/local", home + "/Downloads"]
        return candidates.filter { FileManager.default.fileExists(atPath: $0) }
    }

    /// Kicks off the schedule loop. Idempotent.
    func start() {
        guard !started else { return }
        started = true
        Task {
            while !Task.isCancelled {
                tick()
                try? await Task.sleep(for: Self.tickInterval)
            }
        }
    }

    private func tick() {
        // Never scan while the scanner itself is being upgraded.
        guard scheduleEnabled, !isScanning, !updater.isRunning, !paths.isEmpty else { return }
        let due = lastScheduledRun.map {
            Date().timeIntervalSince($0) >= frequency.seconds
        } ?? true
        guard due else { return }
        lastScheduledRun = Date()
        lastRunWasScheduled = true
        scanTask = Task { await runScan() }
    }

    func checkEngine() {
        let engine = self.engine
        updater.refreshReadiness()
        Task { self.engineAvailability = await engine.availability() }
    }

    /// Updates Homebrew, upgrades ClamAV, and refreshes signatures, then
    /// re-checks the engine so the pane reflects the new versions and age.
    func updateEngine() {
        guard !isScanning else { return }
        updater.start { [weak self] in self?.checkEngine() }
    }

    func startManualScan() {
        guard !isScanning, !updater.isRunning else { return }
        lastRunWasScheduled = false
        scanTask = Task { await runScan() }
    }

    func stopScan() {
        scanTask?.cancel()
    }

    /// Drops threats about a file the user removed.
    func forgetThreats(at path: String) {
        threats.removeAll { $0.isAbout(path) }
    }

    func addPath(_ url: URL) {
        if !paths.contains(url.path) { paths.append(url.path) }
    }

    /// Adds a typed path, for folders Finder hides such as /opt/homebrew.
    /// Returns why it couldn't be added, or nil.
    func addPath(typed text: String) -> String? {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        let expanded = (trimmed as NSString).expandingTildeInPath
        guard expanded.hasPrefix("/") else { return "Enter a full path, starting with / or ~." }
        let url = URL(fileURLWithPath: expanded).standardizedFileURL
        guard FileManager.default.fileExists(atPath: url.path) else {
            return "Nothing exists at \(url.path)."
        }
        addPath(url)
        return nil
    }

    func removePath(_ path: String) {
        paths.removeAll { $0 == path }
    }

    private func runScan() async {
        guard !isScanning, !updater.isRunning, !paths.isEmpty else { return }
        isScanning = true
        threats = []
        summary = nil
        statusLine = nil
        monitor.setScanFindings([])

        let urls = paths.map { URL(fileURLWithPath: $0) }
        for await event in engine.scan(paths: urls) {
            switch event {
            case .started(let scanner, _):
                statusLine = "Scanning with \(scanner)…"
            case .threatFound(let path, let signature):
                let finding = Finding(
                    source: .scan, date: Date(),
                    title: signature, detail: path, path: path,
                    fileStamp: FileStamp.read(path))
                threats.append(finding)
                monitor.setScanFindings(threats)
            case .progress(let message):
                statusLine = message
            case .finished(let finished):
                summary = finished
                statusLine = nil
                // Only a scan that ran to completion can show a dismissed
                // threat is gone.
                monitor.setScanFindings(threats, passComplete: finished.errorMessage == nil)
            }
        }
        isScanning = false
        scanTask = nil
    }
}
