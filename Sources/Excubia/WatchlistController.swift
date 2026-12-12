import Foundation
import Observation
import ExcubiaCore

/// Owns the file watchlist: the merged entry list, per-entry check state,
/// remote feed refresh, and the check schedule loop. Lives at app scope
/// (not the dashboard) so scheduled checks run while the app sits in the
/// menu bar — same placement rationale as ScanController.
@MainActor
@Observable
final class WatchlistController {
    enum Frequency: String, CaseIterable, Identifiable {
        case hourly
        case daily

        var id: String { rawValue }
        var label: String {
            switch self {
            case .hourly: "Hourly"
            case .daily: "Daily"
            }
        }
        var seconds: TimeInterval {
            switch self {
            case .hourly: 3_600
            case .daily: 86_400
            }
        }
    }

    private(set) var entries: [WatchlistEntry] = []
    private(set) var checkState: [UUID: WatchlistCheckState] = [:]
    private(set) var isChecking = false
    private(set) var lastCheck: Date?
    private(set) var checkError: String?
    private(set) var checkProgress: (checked: Int, total: Int)?
    private(set) var isFetching = false
    private(set) var lastFetch: Date?
    private(set) var fetchError: String?
    /// Load/save problems worth surfacing in the pane.
    private(set) var storeError: String?

    var remoteURL: String {
        didSet { defaults.set(remoteURL, forKey: Keys.remoteURL) }
    }
    /// What's in the license key field. Saved once a feed accepts it.
    var licenseKey = "" {
        didSet { if licenseKey != oldValue { licenseOrigin = nil } }
    }
    /// The site the key belongs to; nil for a key typed since the last fetch.
    private var licenseOrigin: String?
    private var savedLicense: LicenseKeychain.Entry?
    private var licenseLoad: Task<Void, Never>?
    /// On by default; a stored choice wins.
    var autoRefresh: Bool {
        didSet {
            defaults.set(autoRefresh, forKey: Keys.autoRefresh)
            scheduleChanged()
        }
    }
    var refreshFrequency: Frequency {
        didSet {
            defaults.set(refreshFrequency.rawValue, forKey: Keys.frequency)
            scheduleChanged()
        }
    }
    /// Where the followed feed's publisher takes reports, if it says.
    private(set) var feedContact: ReportContact? {
        didSet { defaults.set(feedContact?.text, forKey: Keys.reportTo) }
    }
    private(set) var lastScheduledRun: Date? {
        didSet { defaults.set(lastScheduledRun, forKey: Keys.lastRun) }
    }

    private let store: WatchlistStore
    private let checker = WatchlistChecker()
    private let fetcher = WatchlistFetcher()
    private let monitor: DetectionMonitor
    private let defaults = UserDefaults.standard
    private var checkTask: Task<Void, Never>?
    private var started = false

    /// How often the schedule loop wakes to check whether work is due.
    private static let tickInterval: Duration = .seconds(15 * 60)

    private enum Keys {
        static let remoteURL = "watchlistRemoteURL"
        static let autoRefresh = "watchlistAutoRefresh"
        static let frequency = "watchlistRefreshFrequency"
        static let lastRun = "watchlistLastScheduledRun"
        static let reportTo = "watchlistFeedReportTo"
    }

    init(monitor: DetectionMonitor, store: WatchlistStore = WatchlistStore()) {
        self.monitor = monitor
        self.store = store
        self.remoteURL = defaults.string(forKey: Keys.remoteURL) ?? ""
        self.autoRefresh = defaults.object(forKey: Keys.autoRefresh) as? Bool ?? true
        self.refreshFrequency =
            Frequency(rawValue: defaults.string(forKey: Keys.frequency) ?? "") ?? .daily
        self.lastScheduledRun = defaults.object(forKey: Keys.lastRun) as? Date
        self.feedContact = defaults.string(forKey: Keys.reportTo).flatMap(ReportContact.init)
        loadLocal()
    }

    // MARK: - Schedule loop

    /// Kicks off the schedule loop. Idempotent.
    func start() {
        guard !started else { return }
        started = true
        Task { await loadLicense() }
        Task {
            while !Task.isCancelled {
                await tick()
                try? await Task.sleep(for: Self.tickInterval)
            }
        }
    }

    /// Turning the schedule on, or shortening it, takes effect now instead
    /// of at the loop's next wake-up, up to 15 minutes later.
    private func scheduleChanged() {
        guard started else { return }
        Task { await tick() }
    }

    private func tick() async {
        guard autoRefresh, !isChecking, !entries.isEmpty || !remoteURL.isEmpty else { return }
        let due = lastScheduledRun.map {
            Date().timeIntervalSince($0) >= refreshFrequency.seconds
        } ?? true
        guard due else { return }
        lastScheduledRun = Date()
        if !remoteURL.isEmpty { await fetchRemote() }
        checkNow()
    }

    // MARK: - Persistence

    func loadLocal() {
        do {
            entries = try store.loadEntries()
            checkState = try store.loadState()
            storeError = nil
        } catch {
            storeError = error.localizedDescription
        }
    }

    private func saveEntries() {
        do {
            try store.saveEntries(entries)
            storeError = nil
        } catch {
            storeError = error.localizedDescription
        }
    }

    private func saveState() {
        do {
            try store.saveState(checkState, keeping: entries)
        } catch {
            storeError = error.localizedDescription
        }
    }

    // MARK: - Entry CRUD (local entries only)

    func addEntry(_ entry: WatchlistEntry) {
        entries.append(entry)
        saveEntries()
    }

    func updateEntry(_ entry: WatchlistEntry) {
        guard let index = entries.firstIndex(where: { $0.id == entry.id }) else { return }
        entries[index] = entry
        saveEntries()
    }

    func removeEntry(_ entry: WatchlistEntry) {
        replaceEntries(entries.filter { $0.id != entry.id })
    }

    /// Swaps in a new entry list and forgets everything about entries that
    /// left it: check state, baselines, and any alert they raised (which
    /// would otherwise keep the shield red until the next check).
    private func replaceEntries(_ newEntries: [WatchlistEntry]) {
        let removed = Set(entries.map(\.id)).subtracting(newEntries.map(\.id))
        entries = newEntries
        for id in removed { checkState[id] = nil }
        monitor.removeFileMonitorFindings(forEntries: removed)
        saveEntries()
        saveState()
    }

    // MARK: - Remote refresh

    func fetchRemote() async {
        guard !isFetching else { return }
        let trimmed = remoteURL.trimmingCharacters(in: .whitespaces)
        guard let url = URL(string: trimmed), !trimmed.isEmpty else {
            fetchError = "Enter a feed URL first."
            return
        }
        isFetching = true
        defer { isFetching = false }
        fetchError = nil
        await loadLicense()
        // A key used with one site is never sent to another.
        let origin = FeedLicense.origin(of: url)
        if let licenseOrigin, licenseOrigin != origin { licenseKey = "" }
        licenseOrigin = origin
        let key = licenseKey
        do {
            let license = FeedLicense(key)
            if license == nil, !key.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                throw WatchlistFetchError.licenseMalformed
            }
            let feed = try await fetcher.fetchFeed(from: url, license: license)
            let fetched = feed.entries
            feedContact = feed.reportTo
            // Baselines for feed entries that persist across fetches survive
            // (state is keyed by ID); entries the feed dropped, or every
            // entry of a previous feed, are forgotten.
            replaceEntries(WatchlistStore.merge(remote: fetched, into: entries))
            lastFetch = Date()
            await saveLicense(license, origin: origin, typed: key)
        } catch {
            fetchError = error.localizedDescription
        }
    }

    /// Reads the saved key once, without overwriting one being typed.
    private func loadLicense() async {
        if licenseLoad == nil {
            licenseLoad = Task {
                guard let saved = await LicenseKeychain.load(), licenseKey.isEmpty else { return }
                savedLicense = saved
                licenseKey = saved.key
                licenseOrigin = saved.origin
            }
        }
        await licenseLoad?.value
    }

    private func saveLicense(_ license: FeedLicense?, origin: String?, typed: String) async {
        // Skip a key edited while the fetch was running.
        guard licenseKey == typed, let origin else { return }
        let entry = license.map { LicenseKeychain.Entry(key: $0.key, origin: origin) }
        guard entry != savedLicense else { return }
        savedLicense = entry
        if let problem = await LicenseKeychain.save(entry) {
            fetchError = "The feed was fetched, but the license key couldn't be saved: \(problem)"
        }
    }

    var remoteEntryCount: Int {
        entries.filter { !$0.source.isLocal }.count
    }

    /// Unfollows the feed: clears the URL and removes every feed entry with
    /// its baselines and alerts. Local entries stay.
    func stopFollowingFeed() {
        guard !isChecking, !isFetching else { return }
        remoteURL = ""
        licenseKey = ""
        savedLicense = nil
        Task { _ = await LicenseKeychain.save(nil) }
        lastFetch = nil
        fetchError = nil
        feedContact = nil
        replaceEntries(WatchlistStore.removingRemote(from: entries))
    }

    // MARK: - Checking

    func checkNow() {
        guard !isChecking, !entries.isEmpty else { return }
        isChecking = true
        checkError = nil
        checkProgress = (checked: 0, total: entries.count)
        monitor.setFileMonitorFindings([])

        let checker = self.checker
        let entries = self.entries
        let state = self.checkState
        checkTask = Task {
            var alerts: [Finding] = []
            for await event in checker.check(entries: entries, state: state) {
                switch event {
                case .checking:
                    break
                case .found(let finding, let entry):
                    if finding.isAlert {
                        alerts.append(Finding(
                            source: .fileMonitor,
                            date: Date(),
                            title: "\(entry.label): \(finding.reasons.joined(separator: ", "))",
                            detail: finding.path,
                            path: finding.exists ? finding.path : nil,
                            watchlistEntryID: entry.id))
                        monitor.setFileMonitorFindings(alerts)
                    }
                case .completed(let entry, let newState):
                    checkState[entry.id] = newState
                    if let progress = checkProgress {
                        checkProgress = (progress.checked + 1, progress.total)
                    }
                case .failed(let entry, let error):
                    checkError = "\(entry.label): \(error)"
                case .finished:
                    break
                }
            }
            // A finished pass settles which dismissed alerts still apply; a
            // cancelled one proves nothing about the entries it skipped.
            monitor.setFileMonitorFindings(alerts, passComplete: !Task.isCancelled)
            saveState()
            lastCheck = Date()
            checkProgress = nil
            isChecking = false
            checkTask = nil
        }
    }

    func stopCheck() {
        checkTask?.cancel()
    }

    // MARK: - Pane helpers

    func entry(withID id: UUID?) -> WatchlistEntry? {
        guard let id else { return nil }
        return entries.first { $0.id == id }
    }

    func state(for entry: WatchlistEntry) -> WatchlistCheckState? {
        checkState[entry.id]
    }

    /// Findings across all entries, alerts first.
    var allFindings: [(entry: WatchlistEntry, finding: WatchlistFinding)] {
        entries.flatMap { entry in
            (checkState[entry.id]?.findings ?? []).map { (entry, $0) }
        }
        .sorted { lhs, rhs in
            if lhs.finding.isAlert != rhs.finding.isAlert { return lhs.finding.isAlert }
            return lhs.finding.path < rhs.finding.path
        }
    }

}
