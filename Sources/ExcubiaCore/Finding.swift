import CryptoKit
import Foundation

/// A single security finding, regardless of which subsystem produced it.
/// XProtect log detections and on-demand scan hits both funnel into this so
/// the UI has one prominent surface for "something was found".
public struct Finding: Identifiable, Hashable, Sendable, Codable {
    public enum Source: String, Sendable, Codable, CaseIterable {
        case xprotect
        case scan
        case fileMonitor

        public var label: String {
            switch self {
            case .xprotect: "XProtect"
            case .scan: "On-demand scan"
            case .fileMonitor: "File Monitor"
            }
        }
    }

    /// Derived from `key`, so the same finding keeps the same ID across
    /// sweeps, scans and launches (list selection and dismissal survive).
    public let id: UUID
    /// What makes two findings "the same": the same log line, the same
    /// signature on the same file, or the same File Monitor result.
    public let key: String
    public let source: Source
    public let date: Date?
    /// Short headline — a signature name or the flagged log line's gist.
    public let title: String
    /// Full context — the raw log message, or the infected file path.
    public let detail: String
    /// On-disk path, when the finding points at a specific file.
    public let path: String?
    /// The File Monitor entry that raised it, so the alert can be withdrawn
    /// when that entry is removed.
    public let watchlistEntryID: UUID?
    /// `FileStamp` of the flagged file, so removal can tell if it changed.
    public let fileStamp: String?

    public init(
        source: Source,
        date: Date?,
        title: String,
        detail: String,
        path: String? = nil,
        watchlistEntryID: UUID? = nil,
        key: String? = nil,
        fileStamp: String? = nil
    ) {
        let key = key ?? [
            source.rawValue, watchlistEntryID?.uuidString ?? "", path ?? "", title, detail,
        ].joined(separator: "|")
        self.key = key
        self.id = Self.stableID(for: key)
        self.source = source
        self.date = date
        self.title = title
        self.detail = detail
        self.path = path
        self.watchlistEntryID = watchlistEntryID
        self.fileStamp = fileStamp
    }

    /// Builds a finding from a log entry classified as a detection. The key
    /// includes the entry's timestamp: each logged detection is its own
    /// event, and re-reading the same line on the next sweep is not.
    public init(detection entry: XProtectLogEntry) {
        let stamp = entry.date.map { String($0.timeIntervalSinceReferenceDate) } ?? ""
        self.init(
            source: .xprotect,
            date: entry.date,
            title: Self.detectionTitle(for: entry),
            detail: "\(entry.process): \(entry.message)",
            key: ["xprotect", stamp, entry.process, entry.message].joined(separator: "|"))
    }

    /// "XProtect Remediator (BadGacha): ThreatDetected" for a Remediator
    /// report, which is far clearer than its raw JSON; otherwise the start
    /// of the log line.
    static func detectionTitle(for entry: XProtectLogEntry) -> String {
        let prefix = "XProtectRemediator"
        if let report = RemediatorReport(message: entry.message) {
            let module = entry.process.hasPrefix(prefix)
                ? String(entry.process.dropFirst(prefix.count)) : entry.process
            let status = report.statusMessage
                ?? report.statusCode.map { "status \($0)" } ?? "report"
            return "XProtect Remediator (\(module)): \(status)"
        }
        return String(entry.message.prefix(120))
    }

    /// Whether this finding's file is at `path` or inside it.
    public func isAbout(_ path: String) -> Bool {
        guard let own = self.path else { return false }
        return own == path || own.hasPrefix(path + "/")
    }

    /// A UUID from the first 16 bytes of SHA-256 over the key.
    static func stableID(for key: String) -> UUID {
        var bytes = Array(SHA256.hash(data: Data(key.utf8)).prefix(16))
        bytes[6] = (bytes[6] & 0x0F) | 0x50  // version 5-style marker
        bytes[8] = (bytes[8] & 0x3F) | 0x80  // RFC 4122 variant
        return UUID(uuid: (
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]))
    }
}
