import Foundation

/// Mutable per-entry check state, kept separate from `WatchlistEntry` so
/// (a) remote refreshes never clobber integrity baselines and (b) entries
/// stay value-stable for list identity. Persisted keyed by entry ID.
public struct WatchlistCheckState: Codable, Sendable, Equatable {
    public var lastChecked: Date?
    /// Integrity baselines: resolved absolute path → SHA-256 hex digest.
    /// A dictionary, not a single hash — one entry (glob/recursive dir)
    /// can resolve to many files, each needing its own baseline.
    public var baselineHashes: [String: String]
    public var findings: [WatchlistFinding]
    /// Every path the target resolved to on the last complete check, for
    /// `onNewFile`. Nil until the first check (which is the baseline, so it
    /// never reports anything as new). Optional so older state files load.
    public var knownPaths: [String]?
    /// Folders that couldn't be listed on the last check. A file found under
    /// one of them later isn't "new", just newly visible (for example after
    /// Full Disk Access is granted).
    public var unreadableFolders: [String]?

    public init(
        lastChecked: Date? = nil,
        baselineHashes: [String: String] = [:],
        findings: [WatchlistFinding] = [],
        knownPaths: [String]? = nil,
        unreadableFolders: [String]? = nil
    ) {
        self.lastChecked = lastChecked
        self.baselineHashes = baselineHashes
        self.findings = findings
        self.knownPaths = knownPaths
        self.unreadableFolders = unreadableFolders
    }
}
