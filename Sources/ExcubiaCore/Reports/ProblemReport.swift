import Foundation

/// Where a feed's publisher wants reports: the feed's optional top-level
/// `reportTo`, either an email address (`mailto:` or bare) or an HTTPS page.
public enum ReportContact: Equatable, Sendable {
    case email(String)
    case webPage(URL)

    /// Nil for anything else, so a bad value never breaks the feed.
    public init?(_ text: String) {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.lowercased().hasPrefix("https://") {
            guard let url = URL(string: trimmed), url.host() != nil else { return nil }
            self = .webPage(url)
            return
        }
        var address = trimmed
        if address.lowercased().hasPrefix("mailto:") { address.removeFirst("mailto:".count) }
        let parts = address.split(separator: "@", omittingEmptySubsequences: false)
        guard parts.count == 2, !parts[0].isEmpty, parts[1].contains("."),
            address.allSatisfy({ !$0.isWhitespace && !"?&<>\"',;:/\\".contains($0) })
        else { return nil }
        self = .email(address)
    }

    public var text: String {
        switch self {
        case .email(let address): "mailto:\(address)"
        case .webPage(let url): url.absoluteString
        }
    }
}

/// Where a report goes. Each finding goes to whoever can fix it.
public enum ReportDestination: Equatable, Sendable {
    case email(String)
    case webPage(URL, name: String)
    /// No public way to report it, e.g. XProtect.
    case nowhere(reason: String)
}

/// What a report is about.
public enum ReportTopic: Sendable {
    /// A finding the user believes is wrong. `entry` is the File Monitor
    /// entry that raised it, if any.
    case falsePositive(Finding, entry: WatchlistEntry?)
    /// One of the user's own File Monitor entries, offered for the feed.
    case suggestion(WatchlistEntry)
    /// A path the user thinks the feed should watch, and why.
    case suggestedFile(path: String, reason: String)
    /// Anything else about Excubia. Always goes to the Excubia project.
    case problem
}

/// Facts about the flagged file that help judge a report without the file.
public struct ReportFileFacts: Equatable, Sendable {
    public var sha256: String?
    public var bundleID: String?
    /// The code signature's certificate chain, leaf first.
    public var signedBy: [String]
    public var signatureNote: String?
    public var gatekeeper: String?

    public init(
        sha256: String? = nil, bundleID: String? = nil, signedBy: [String] = [],
        signatureNote: String? = nil, gatekeeper: String? = nil
    ) {
        self.sha256 = sha256
        self.bundleID = bundleID
        self.signedBy = signedBy
        self.signatureNote = signatureNote
        self.gatekeeper = gatekeeper
    }

    /// Files larger than this aren't hashed, to keep the sheet quick.
    public static let maxHashedBytes = 512 * 1_048_576

    /// Reads hash, bundle ID, signature and Gatekeeper verdict. Blocking:
    /// call off the main actor.
    public static func gather(path: String) -> ReportFileFacts {
        var facts = ReportFileFacts()
        let fm = FileManager.default
        var isDirectory: ObjCBool = false
        guard fm.fileExists(atPath: path, isDirectory: &isDirectory) else { return facts }
        if !isDirectory.boolValue,
            let size = (try? fm.attributesOfItem(atPath: path))?[.size] as? Int,
            size <= maxHashedBytes
        {
            facts.sha256 = WatchlistChecker.sha256OfFile(atPath: path)
        }
        // A file inside an app is judged by the app.
        let target = URL(fileURLWithPath: enclosingBundle(of: path) ?? path)
        facts.bundleID = Bundle(url: target)?.bundleIdentifier
        let signature = EventEnricher.signature(of: target)
        switch signature.status {
        case .signed: facts.signedBy = signature.authorities
        case .unsigned: facts.signatureNote = "not signed"
        case .invalid: facts.signatureNote = "invalid signature" + (signature.problem.map { ": \($0)" } ?? "")
        }
        if let assessment = EventEnricher.assess(target) {
            facts.gatekeeper = (assessment.accepted ? "accepted" : "rejected")
                + (assessment.detail.isEmpty ? "" : ", " + assessment.detail.replacingOccurrences(of: "\n", with: ", "))
        }
        return facts
    }

    /// The outermost `.app`, `.pkg` or similar bundle containing `path`.
    static func enclosingBundle(of path: String) -> String? {
        let components = (path as NSString).pathComponents
        for (index, component) in components.enumerated() {
            let ext = (component as NSString).pathExtension.lowercased()
            if ["app", "bundle", "framework", "plugin", "kext", "appex"].contains(ext) {
                return NSString.path(withComponents: Array(components[...index]))
            }
        }
        return nil
    }
}

/// Builds the text of a report. Everything is plain text the user sees and
/// can edit before sending; nothing is sent automatically.
public enum ProblemReport {
    public static let excubiaAddress = "reports@excubia.us"
    public static let clamAVPage = URL(string: "https://www.clamav.net/reports/fp")!

    /// Who can fix it: the feed's publisher, ClamAV, or (for XProtect) nobody
    /// with a public form. `feedContact` is the followed feed's `reportTo`.
    public static func destination(
        for topic: ReportTopic, feedContact: ReportContact?
    ) -> ReportDestination {
        switch topic {
        case .suggestion, .suggestedFile:
            return route(feedContact)
        case .problem:
            return .email(excubiaAddress)
        case .falsePositive(let finding, _):
            switch finding.source {
            case .fileMonitor: return route(feedContact)
            case .scan: return .webPage(clamAVPage, name: "ClamAV")
            case .xprotect:
                return .nowhere(reason: "Apple has no public form for XProtect false positives. If the file comes from a developer you know, send them this report: only they can ask Apple to fix it.")
            }
        }
    }

    private static func route(_ contact: ReportContact?) -> ReportDestination {
        switch contact {
        case .email(let address): .email(address)
        case .webPage(let url): .webPage(url, name: url.host() ?? "the feed's site")
        case nil: .email(excubiaAddress)
        }
    }

    public struct Versions: Sendable {
        public var excubia: String
        public var macOS: String
        public init(excubia: String, macOS: String) {
            self.excubia = excubia
            self.macOS = macOS
        }

        /// This copy of Excubia and the Mac it runs on.
        public static var current: Versions {
            let os = ProcessInfo.processInfo.operatingSystemVersion
            return Versions(
                excubia: Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String
                    ?? "development build",
                macOS: "macOS \(os.majorVersion).\(os.minorVersion).\(os.patchVersion)")
        }
    }

    public static let notePrompt = "Your note (what the file is, where it came from):"

    /// Subject line and body. `home` paths are shortened to `~`.
    public static func compose(
        _ topic: ReportTopic, facts: ReportFileFacts?, versions: Versions,
        home: String = NSHomeDirectory()
    ) -> (subject: String, body: String) {
        var lines: [String] = [notePrompt, "", ""]
        let subject: String
        switch topic {
        case .falsePositive(let finding, let entry):
            subject = "Excubia false positive: \(finding.title)"
            lines += ["--- False positive ---", "Flagged by: \(finding.source.label)",
                "Detection: \(finding.title)"]
            if let entry {
                if case .remote(let url) = entry.source { lines.append("Feed: \(url)") }
                lines.append("Entry: \(entry.label) (\(entry.id.uuidString.lowercased()))")
                lines.append("Target: \(entry.target)")
            }
            if finding.detail != finding.path { lines.append("Detail: \(finding.detail)") }
            if let path = finding.path { lines.append("File: \(path)") }
            if let facts {
                if let sha256 = facts.sha256 { lines.append("SHA-256: \(sha256)") }
                if let bundleID = facts.bundleID { lines.append("Bundle ID: \(bundleID)") }
                if let leaf = facts.signedBy.first {
                    lines.append("Signed by: \(leaf)")
                } else if let note = facts.signatureNote {
                    lines.append("Signature: \(note)")
                }
                if let gatekeeper = facts.gatekeeper { lines.append("Gatekeeper: \(gatekeeper)") }
            }
        case .suggestion(let entry):
            subject = "Excubia feed suggestion: \(entry.label)"
            lines += ["--- Suggested File Monitor entry ---", entryJSON(entry)]
        case .suggestedFile(let path, let reason):
            let trimmed = path.trimmingCharacters(in: .whitespacesAndNewlines)
            subject = "Excubia feed suggestion: " + (trimmed.isEmpty ? "a file to watch" : trimmed)
            lines = ["--- Suggested file to watch ---", "Path: \(trimmed)", "Why it matters: \(reason)"]
        case .problem:
            subject = "Excubia problem report"
            lines = ["What happened:", "", ""]
        }
        lines += ["", "Excubia \(versions.excubia), \(versions.macOS)"]
        return (redact(subject, home: home), redact(lines.joined(separator: "\n"), home: home))
    }

    /// The entry in feed format, without the local-only `source`.
    static func entryJSON(_ entry: WatchlistEntry) -> String {
        struct FeedEntry: Encodable {
            let id: String, target: String, label: String, notes: String?
            let recursive: Bool, trackIntegrity: Bool
            let contentPatterns: [String], alertConditions: [String]
        }
        let feedEntry = FeedEntry(
            id: entry.id.uuidString.lowercased(), target: entry.target, label: entry.label,
            notes: entry.notes, recursive: entry.recursive, trackIntegrity: entry.trackIntegrity,
            contentPatterns: entry.contentPatterns, alertConditions: entry.alertConditions.map(\.rawValue))
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        return (try? encoder.encode(feedEntry)).map { String(decoding: $0, as: UTF8.self) } ?? ""
    }

    /// Replaces the home folder with `~`, so the user's account name isn't
    /// sent. a longer name that starts the same is left alone.
    public static func redact(_ text: String, home: String) -> String {
        let home = home.hasSuffix("/") ? String(home.dropLast()) : home
        guard home.count > 1,
            let regex = try? NSRegularExpression(
                pattern: NSRegularExpression.escapedPattern(for: home) + "(?![A-Za-z0-9_-]|\\.[A-Za-z0-9_-])")
        else { return text }
        return regex.stringByReplacingMatches(
            in: text, range: NSRange(text.startIndex..., in: text), withTemplate: "~")
    }

    /// A `mailto:` link with the subject and body filled in.
    public static func mailtoURL(to address: String, subject: String, body: String) -> URL? {
        var components = URLComponents()
        components.scheme = "mailto"
        components.path = address
        components.queryItems = [
            URLQueryItem(name: "subject", value: subject),
            URLQueryItem(name: "body", value: body),
        ]
        // URLComponents leaves "+" alone, which mail apps read as a space.
        components.percentEncodedQuery = components.percentEncodedQuery?
            .replacingOccurrences(of: "+", with: "%2B")
        return components.url
    }
}
