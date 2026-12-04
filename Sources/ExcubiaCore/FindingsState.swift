import Foundation

/// Everything Excubia has found, what the user has dismissed, and what they
/// have already been notified about. Saved to disk so a detection outlives
/// both the 24-hour log sweep window and an app restart: an XProtect finding
/// stays until the user dismisses it.
///
/// Dismissal semantics differ by source, on purpose:
/// - **XProtect**: each logged detection is a one-off event. Dismissing it
///   hides it for good.
/// - **Scan and File Monitor**: these re-check a condition that can persist
///   (an infected file is still there). Dismissing hides the finding while
///   it keeps recurring. Once a complete scan or check pass no longer
///   reports it, the dismissal is forgotten, so if it comes back it is
///   shown (and notified) again.
public struct FindingsState: Codable, Sendable, Equatable {
    /// Bound on retained XProtect findings, so a noisy false positive can't
    /// grow the file without limit. The oldest go first.
    public static let maxXProtectFindings = 500
    /// Dismissed XProtect findings older than this can't come back (the
    /// sweep only reads 24 hours), so they and their bookkeeping are dropped.
    public static let xprotectRetention: TimeInterval = 3 * 86_400

    public private(set) var xprotect: [Finding] = []
    public private(set) var scan: [Finding] = []
    public private(set) var fileMonitor: [Finding] = []
    /// Finding key -> when it was dismissed.
    public private(set) var dismissed: [String: Date] = [:]
    /// Finding key -> when the user was first notified about it.
    public private(set) var notified: [String: Date] = [:]

    public init() {}

    /// Active (not dismissed) findings, newest first.
    public var visible: [Finding] {
        (scan + fileMonitor + xprotect)
            .filter { dismissed[$0.key] == nil }
            .sorted { ($0.date ?? .distantPast) > ($1.date ?? .distantPast) }
    }

    public var dismissedCount: Int {
        (scan + fileMonitor + xprotect).filter { dismissed[$0.key] != nil }.count
    }

    // MARK: - Updates (each returns the findings to notify about)

    /// Adds the detections from one XProtect log sweep. Findings already
    /// known are left alone; nothing is dropped just because it has aged out
    /// of the sweep window.
    @discardableResult
    public mutating func mergeSweep(_ detections: [Finding], now: Date = Date()) -> [Finding] {
        let known = Set(xprotect.map(\.key))
        var seen = Set<String>()
        let fresh = detections.filter { known.contains($0.key) == false && seen.insert($0.key).inserted }
        xprotect += fresh
        if xprotect.count > Self.maxXProtectFindings {
            xprotect.sort { ($0.date ?? .distantPast) > ($1.date ?? .distantPast) }
            xprotect.removeLast(xprotect.count - Self.maxXProtectFindings)
        }
        prune(now: now)
        return takeNotifiable(fresh, now: now)
    }

    /// Replaces the scan or File Monitor findings with the current pass's
    /// results. `passComplete` marks the end of a full, successful pass:
    /// only then are dismissals and notifications for findings that no
    /// longer occur forgotten (a cancelled or failed pass proves nothing).
    @discardableResult
    public mutating func replace(
        _ source: Finding.Source, with findings: [Finding],
        passComplete: Bool = false, now: Date = Date()
    ) -> [Finding] {
        precondition(source != .xprotect, "XProtect findings are merged, not replaced")
        let keys = Set(findings.map(\.key))
        switch source {
        case .scan: scan = findings
        case .fileMonitor: fileMonitor = findings
        case .xprotect: break
        }
        if passComplete {
            let prefix = source.rawValue + "|"
            dismissed = dismissed.filter { !$0.key.hasPrefix(prefix) || keys.contains($0.key) }
            notified = notified.filter { !$0.key.hasPrefix(prefix) || keys.contains($0.key) }
        }
        return takeNotifiable(findings, now: now)
    }

    /// Drops File Monitor findings raised by entries that no longer exist.
    public mutating func removeFileMonitorFindings(forEntries ids: Set<UUID>) {
        guard !ids.isEmpty else { return }
        let gone = fileMonitor.filter { $0.watchlistEntryID.map(ids.contains) ?? false }
        let goneKeys = Set(gone.map(\.key))
        fileMonitor.removeAll { goneKeys.contains($0.key) }
        dismissed = dismissed.filter { !goneKeys.contains($0.key) }
        notified = notified.filter { !goneKeys.contains($0.key) }
    }

    /// Forgets scan and File Monitor findings about a file that was removed,
    /// or about anything inside it if it was an app.
    public mutating func forgetFindings(at path: String) {
        let matches: (Finding) -> Bool = { $0.isAbout(path) }
        let keys = Set((scan + fileMonitor).filter(matches).map(\.key))
        scan.removeAll(where: matches)
        fileMonitor.removeAll(where: matches)
        dismissed = dismissed.filter { !keys.contains($0.key) }
        notified = notified.filter { !keys.contains($0.key) }
    }

    public mutating func dismiss(_ finding: Finding, now: Date = Date()) {
        dismissed[finding.key] = now
    }

    public mutating func dismissAll(now: Date = Date()) {
        for finding in visible { dismissed[finding.key] = now }
    }

    /// Brings back everything dismissed that is still on record.
    public mutating func restoreDismissed() {
        dismissed = [:]
    }

    // MARK: - Housekeeping

    /// Forgets dismissed XProtect findings that can no longer recur, and
    /// bookkeeping for findings that are no longer on record at all.
    public mutating func prune(now: Date = Date()) {
        let cutoff = now.addingTimeInterval(-Self.xprotectRetention)
        xprotect.removeAll { finding in
            dismissed[finding.key] != nil && (finding.date ?? .distantPast) < cutoff
        }
        // Only XProtect bookkeeping is pruned here. Scan and File Monitor
        // lists are emptied at the start of every pass, so their dismissals
        // are settled by `replace(…, passComplete: true)` instead.
        let onRecord = Set(xprotect.map(\.key))
        let isXProtect: (String) -> Bool = { $0.hasPrefix(Finding.Source.xprotect.rawValue + "|") }
        dismissed = dismissed.filter { !isXProtect($0.key) || onRecord.contains($0.key) }
        // A notification record outlives its finding only while the sweep
        // could still re-read that log line.
        notified = notified.filter {
            !isXProtect($0.key) || onRecord.contains($0.key) || $0.value >= cutoff
        }
    }

    private mutating func takeNotifiable(_ findings: [Finding], now: Date) -> [Finding] {
        var result: [Finding] = []
        for finding in findings where notified[finding.key] == nil && dismissed[finding.key] == nil {
            notified[finding.key] = now
            result.append(finding)
        }
        return result
    }
}

/// Saves `FindingsState` as `findings.json` next to the watchlist.
public struct FindingsStore: Sendable {
    public let url: URL

    public init(directory: URL = WatchlistStore.defaultDirectory) {
        url = directory.appendingPathComponent("findings.json")
    }

    /// A missing file is an empty state. An unreadable one is an error, so
    /// the caller can say so rather than silently showing "no detections".
    public func load() throws -> FindingsState {
        guard FileManager.default.fileExists(atPath: url.path) else { return FindingsState() }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        return try decoder.decode(FindingsState.self, from: Data(contentsOf: url))
    }

    public func save(_ state: FindingsState) throws {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        try FileManager.default.createDirectory(
            at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        try encoder.encode(state).write(to: url, options: .atomic)
    }
}
