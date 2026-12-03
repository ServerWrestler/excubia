import CryptoKit
import Foundation

/// Streamed progress of a watchlist check pass.
public enum WatchlistEvent: Sendable {
    case checking(entry: WatchlistEntry)
    case found(WatchlistFinding, for: WatchlistEntry)
    /// Entry finished; carries its fully updated check state (new
    /// baselines, findings, lastChecked). The caller persists it.
    case completed(entry: WatchlistEntry, state: WatchlistCheckState)
    case failed(entry: WatchlistEntry, error: String)
    case finished
}

/// The check engine: resolves targets (tilde, literal, glob, recursive),
/// checks existence, hashes for integrity, and regex-scans text content.
/// Pure data work — no UI dependency; report-only by contract (never
/// modifies, quarantines, or deletes anything it finds).
public struct WatchlistChecker: Sendable {
    /// Max resolved files per entry; beyond this the entry's findings gain
    /// a "truncated" error and resolution stops.
    public static let maxResolvedFiles = 500
    /// Files larger than this are skipped for content scanning.
    public static let maxContentScanBytes = 1_048_576
    /// Wall-clock budget for regex matching per file — a hostile feed
    /// pattern (catastrophic backtracking) must not hang the pass.
    public static let contentScanBudget: TimeInterval = 2

    public init() {}

    /// Streams check events as they complete. One pass over all entries.
    /// `state` supplies prior baselines; consume `.completed` events to
    /// collect the updated state and persist it.
    public func check(
        entries: [WatchlistEntry],
        state: [UUID: WatchlistCheckState]
    ) -> AsyncStream<WatchlistEvent> {
        AsyncStream { continuation in
            // Detached: this is blocking filesystem work (walks, hashing,
            // regex) that must stay off the cooperative pool.
            let task = Task.detached(priority: .utility) {
                for entry in entries {
                    if Task.isCancelled { break }
                    continuation.yield(.checking(entry: entry))
                    let prior = state[entry.id] ?? WatchlistCheckState()
                    let updated = Self.checkEntry(entry, prior: prior) { finding in
                        continuation.yield(.found(finding, for: entry))
                    }
                    continuation.yield(.completed(entry: entry, state: updated))
                }
                continuation.yield(.finished)
                continuation.finish()
            }
            continuation.onTermination = { _ in task.cancel() }
        }
    }

    // MARK: - Per-entry check

    static func checkEntry(
        _ entry: WatchlistEntry,
        prior: WatchlistCheckState,
        onFinding: (WatchlistFinding) -> Void
    ) -> WatchlistCheckState {
        var findings: [WatchlistFinding] = []
        var baselines: [String: String] = [:]
        func record(_ finding: WatchlistFinding) {
            findings.append(finding)
            onFinding(finding)
        }

        // 1. Tilde expansion — FileManager does NOT expand "~"; without
        // this an entry like "~/Library/…" silently matches nothing.
        let target = (entry.target as NSString).expandingTildeInPath

        // 2. Validate regexes up front. Invalid patterns are recorded and
        // skipped; they never abort the entry or the pass.
        var regexes: [(pattern: String, regex: NSRegularExpression)] = []
        for pattern in entry.contentPatterns {
            if let regex = try? NSRegularExpression(pattern: pattern) {
                regexes.append((pattern, regex))
            } else {
                record(WatchlistFinding(
                    path: target, exists: false,
                    error: "invalid pattern skipped: \(pattern)", isProblem: true))
            }
        }

        // 3. Resolve the target to concrete file paths.
        let resolution = resolve(target: target, recursive: entry.recursive)

        // Folders that couldn't be listed make the result incomplete. Say so,
        // rather than letting "nothing found" pass for an all-clear.
        for folder in resolution.unreadable.prefix(maxReportedUnreadable) {
            record(WatchlistFinding(
                path: folder, exists: true,
                error: "couldn't list this folder (permission denied); results are "
                    + "incomplete. Full Disk Access may help; root-only folders "
                    + "can't be read by Excubia.",
                isProblem: true))
        }
        if resolution.unreadable.count > maxReportedUnreadable {
            record(WatchlistFinding(
                path: target, exists: true,
                error: "\(resolution.unreadable.count - maxReportedUnreadable) more "
                    + "folders couldn't be listed",
                isProblem: true))
        }

        if resolution.paths.isEmpty, !resolution.truncated, !containsGlobCharacters(target),
            !FileManager.default.fileExists(atPath: target)
        {
            // Absent literal target. (Globs that match nothing stay silent:
            // "no IOC files present" is the good outcome. An existing folder
            // with no files in it is not "missing" either.)
            record(WatchlistFinding(
                path: target, exists: false,
                isAlert: entry.alertConditions.contains(.onAbsence)))
        }

        // New-file detection compares with the previous check's paths. The
        // first check is the baseline. A truncated check can't tell new from
        // unseen, and a file under a folder that was unreadable last time is
        // newly visible, not new.
        let priorKnown = prior.knownPaths.map(Set.init)
        let priorUnreadable = prior.unreadableFolders ?? []
        func isNew(_ path: String) -> Bool? {
            guard let priorKnown, !resolution.truncated else { return nil }
            if priorKnown.contains(path) { return false }
            if priorUnreadable.contains(where: { path.hasPrefix($0 + "/") }) { return false }
            return true
        }

        // 4/5. Check each resolved file.
        for path in resolution.paths {
            var hashChanged: Bool?
            var hashError: String?
            if entry.trackIntegrity {
                if let hash = sha256OfFile(atPath: path) {
                    // First sighting is a baseline, not a change.
                    hashChanged = prior.baselineHashes[path].map { $0 != hash }
                    baselines[path] = hash
                } else {
                    hashError = "unreadable, couldn't hash for integrity"
                    // Keep the old baseline so a later readable check compares.
                    if let old = prior.baselineHashes[path] { baselines[path] = old }
                }
            }

            var matched: [String] = []
            var scanError: String?
            if !regexes.isEmpty {
                (matched, scanError) = scanContent(atPath: path, regexes: regexes)
            }

            let new = isNew(path)
            let isAlert =
                (entry.alertConditions.contains(.onPresence))
                || (entry.alertConditions.contains(.onChange) && hashChanged == true)
                || (entry.alertConditions.contains(.onMatch) && !matched.isEmpty)
                || (entry.alertConditions.contains(.onNewFile) && new == true)

            record(WatchlistFinding(
                path: path, exists: true, hashChanged: hashChanged,
                matchedPatterns: matched, isNew: new,
                error: [hashError, scanError].compactMap { $0 }.first, isAlert: isAlert))
        }

        if resolution.truncated {
            record(WatchlistFinding(
                path: target, exists: true,
                error: "truncated at \(maxResolvedFiles) files — refine pattern",
                isProblem: true))
        }

        // A truncated check saw only part of the target: add to what's known
        // rather than replacing it (and don't start a baseline from it).
        let knownPaths: [String]?
        if resolution.truncated {
            knownPaths = prior.knownPaths.map { Array(Set($0).union(resolution.paths)).sorted() }
        } else {
            knownPaths = resolution.paths.sorted()
        }

        return WatchlistCheckState(
            lastChecked: Date(), baselineHashes: baselines, findings: findings,
            knownPaths: knownPaths, unreadableFolders: resolution.unreadable)
    }

    /// Unreadable folders listed individually per entry; the rest are counted.
    static let maxReportedUnreadable = 5

    // MARK: - Target resolution

    static func containsGlobCharacters(_ path: String) -> Bool {
        path.contains("*") || path.contains("?") || path.contains("[")
    }

    /// Splits a glob path into its literal directory prefix and the glob
    /// remainder: "/a/b/*.plist" → ("/a/b", "*.plist").
    static func splitGlob(_ path: String) -> (base: String, pattern: String) {
        let components = (path as NSString).pathComponents
        var base: [String] = []
        var index = 0
        while index < components.count, !containsGlobCharacters(components[index]) {
            base.append(components[index])
            index += 1
        }
        return (
            NSString.path(withComponents: base),
            components[index...].joined(separator: "/")
        )
    }

    struct Resolution {
        var paths: [String] = []
        var truncated = false
        /// Folders that exist but couldn't be listed.
        var unreadable: [String] = []
    }

    /// Resolves a (tilde-expanded) target to regular files, capped at
    /// `maxResolvedFiles`.
    static func resolve(target: String, recursive: Bool) -> Resolution {
        let fm = FileManager.default
        var resolution = Resolution()

        if containsGlobCharacters(target) {
            let (base, pattern) = splitGlob(target)
            let listing = enumerateRelativePaths(in: base, deep: recursive)
            resolution.unreadable = listing.unreadable
            for relative in listing.paths {
                // fnmatch without FNM_PATHNAME: "*" crosses "/" so patterns
                // like "*.plist" also match nested files on recursive walks.
                if fnmatch(pattern, relative, 0) == 0 {
                    resolution.paths.append((base as NSString).appendingPathComponent(relative))
                    if resolution.paths.count >= maxResolvedFiles {
                        resolution.truncated = true
                        break
                    }
                }
            }
            return resolution
        }

        var isDirectory: ObjCBool = false
        guard fm.fileExists(atPath: target, isDirectory: &isDirectory) else {
            return resolution
        }
        guard isDirectory.boolValue else {
            resolution.paths = [target]
            return resolution
        }
        let listing = enumerateRelativePaths(in: target, deep: recursive)
        resolution.unreadable = listing.unreadable
        for relative in listing.paths {
            resolution.paths.append((target as NSString).appendingPathComponent(relative))
            if resolution.paths.count >= maxResolvedFiles {
                resolution.truncated = true
                break
            }
        }
        return resolution
    }

    /// Collects enumerator errors; the handler runs synchronously during the
    /// walk, but the API wants an escaping closure.
    private final class ErrorLog: @unchecked Sendable {
        var paths: [String] = []
    }

    /// Relative paths of regular files under `directory` — one level when
    /// `deep` is false, the full tree when true — plus the folders that exist
    /// but couldn't be listed. A missing `directory` is neither. Sorted for
    /// determinism.
    static func enumerateRelativePaths(
        in directory: String, deep: Bool
    ) -> (paths: [String], unreadable: [String]) {
        let fm = FileManager.default
        var isDirectory: ObjCBool = false
        guard fm.fileExists(atPath: directory, isDirectory: &isDirectory),
            isDirectory.boolValue
        else { return ([], []) }
        // Probe explicitly: a TCC-blocked or root-only folder makes the
        // enumerator yield nothing at all, indistinguishable from empty.
        guard let names = try? fm.contentsOfDirectory(atPath: directory) else {
            return ([], [directory])
        }

        var relative: [String] = []
        if deep {
            let directoryURL = URL(fileURLWithPath: directory)
            let errors = ErrorLog()
            guard let enumerator = fm.enumerator(
                at: directoryURL, includingPropertiesForKeys: [.isRegularFileKey],
                options: [.skipsPackageDescendants],
                errorHandler: { url, _ in
                    errors.paths.append(url.path)
                    return true
                })
            else { return ([], [directory]) }
            let prefix = directoryURL.standardizedFileURL.path
            for case let url as URL in enumerator {
                guard (try? url.resourceValues(forKeys: [.isRegularFileKey]))?
                    .isRegularFile == true else { continue }
                let full = url.standardizedFileURL.path
                if full.hasPrefix(prefix + "/") {
                    relative.append(String(full.dropFirst(prefix.count + 1)))
                }
            }
            // The enumerator reports errors under the resolved path
            // (/private/etc/...), but results keep the target's own spelling
            // (/etc/...). Translate back so prefix checks line up.
            let resolved = (directory as NSString).resolvingSymlinksInPath
            let unreadable = errors.paths.map { path -> String in
                for root in [resolved, "/private" + directory]
                where path.hasPrefix(root + "/") || path == root {
                    return directory + path.dropFirst(root.count)
                }
                return path
            }
            return (relative.sorted(), unreadable.sorted())
        }

        for name in names {
            var isDirectory: ObjCBool = false
            let full = (directory as NSString).appendingPathComponent(name)
            if fm.fileExists(atPath: full, isDirectory: &isDirectory),
                !isDirectory.boolValue {
                relative.append(name)
            }
        }
        return (relative.sorted(), [])
    }

    // MARK: - Integrity hashing

    /// Streaming SHA-256 so large files never load fully into memory.
    static func sha256OfFile(atPath path: String) -> String? {
        guard let handle = FileHandle(forReadingAtPath: path) else { return nil }
        defer { try? handle.close() }
        var hasher = SHA256()
        while let chunk = try? handle.read(upToCount: 1 << 20), !chunk.isEmpty {
            hasher.update(data: chunk)
        }
        return hasher.finalize().map { String(format: "%02x", $0) }.joined()
    }

    // MARK: - Content scanning

    /// Regex-scans a file's contents. Skips oversized files, sniffs out
    /// binaries (NUL byte / non-UTF-8 in the first 8 KB), and enforces a
    /// wall-clock budget between patterns as a ReDoS guard.
    static func scanContent(
        atPath path: String,
        regexes: [(pattern: String, regex: NSRegularExpression)],
        budget: TimeInterval = contentScanBudget
    ) -> (matched: [String], error: String?) {
        let fm = FileManager.default
        guard let attributes = try? fm.attributesOfItem(atPath: path),
            let size = attributes[.size] as? Int
        else { return ([], "unreadable — skipped content scan") }
        guard size <= maxContentScanBytes else {
            return ([], "file too large, skipped content scan")
        }
        guard var data = fm.contents(atPath: path) else {
            return ([], "unreadable — skipped content scan")
        }

        // Binary plists (written by `defaults`, Xcode, many apps) are
        // decoded to XML so patterns see the same text as in an XML plist.
        if data.starts(with: Data("bplist00".utf8)) {
            // Insist on binary: with no format check, Foundation falls back
            // to the old text plist format and "parses" garbage as a string.
            var format = PropertyListSerialization.PropertyListFormat.binary
            guard let plist = try? PropertyListSerialization.propertyList(
                    from: data, options: [], format: &format),
                format == .binary,
                let xml = try? PropertyListSerialization.data(
                    fromPropertyList: plist, format: .xml, options: 0)
            else { return ([], "unreadable binary plist — skipped content scan") }
            data = xml
        }

        // Binary sniff: regex-scanning Mach-O bytes as text is noise.
        if data.prefix(8192).contains(0) { return ([], nil) }
        guard let text = String(data: data, encoding: .utf8) else { return ([], nil) }

        var matched: [String] = []
        let deadline = Date().addingTimeInterval(budget)
        let range = NSRange(text.startIndex..., in: text)
        for (pattern, regex) in regexes {
            switch firstMatch(of: regex, in: text, range: range, deadline: deadline) {
            case .matched: matched.append(pattern)
            case .noMatch: break
            case .timedOut: return (matched, "content scan timed out")
            }
        }
        return (matched, nil)
    }

    enum MatchResult { case matched, noMatch, timedOut }

    /// `firstMatch` can't be interrupted, so one catastrophic pattern would
    /// hang the pass however the budget is checked between patterns.
    /// `.reportProgress` makes ICU call back periodically *during* matching,
    /// which is where the deadline is enforced.
    static func firstMatch(
        of regex: NSRegularExpression, in text: String, range: NSRange, deadline: Date
    ) -> MatchResult {
        var result = MatchResult.noMatch
        regex.enumerateMatches(in: text, options: [.reportProgress], range: range) {
            match, _, stop in
            if match != nil {
                result = .matched
                stop.pointee = true
            } else if Date() > deadline {
                result = .timedOut
                stop.pointee = true
            }
        }
        return result
    }
}
