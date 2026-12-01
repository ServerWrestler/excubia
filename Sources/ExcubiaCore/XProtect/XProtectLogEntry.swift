import Foundation

/// One entry from the unified log relevant to XProtect / Gatekeeper activity.
public struct XProtectLogEntry: Identifiable, Hashable, Sendable {
    public let id: UUID
    public let date: Date?
    public let process: String
    public let subsystem: String?
    public let category: String?
    /// Unified log message type: Default, Info, Debug, Error, Fault.
    public let level: String?
    public let message: String

    public init(
        id: UUID = UUID(),
        date: Date?,
        process: String,
        subsystem: String?,
        category: String?,
        level: String?,
        message: String
    ) {
        self.id = id
        self.date = date
        self.process = process
        self.subsystem = subsystem
        self.category = category
        self.level = level
        self.message = message
    }

    /// Rough classification of what this entry represents.
    public var kind: Kind { Kind.classify(message) }

    public enum Kind: String, Sendable, Hashable {
        /// Possible detection or remediation event — the interesting ones.
        case detection
        /// Gatekeeper / syspolicyd assessment of a binary.
        case assessment
        /// XProtect Remediator scan activity.
        case scan
        /// Routine service chatter.
        case activity

        /// Higher is more significant; used to summarize activity clusters.
        public var severityRank: Int {
            switch self {
            case .detection: 3
            case .assessment: 2
            case .scan: 1
            case .activity: 0
            }
        }

        public var label: String {
            switch self {
            case .detection: "Possible detection"
            case .assessment: "Gatekeeper assessment"
            case .scan: "Scan activity"
            case .activity: "Service activity"
            }
        }

        /// Threat-shaped language. Requires an actual threat noun or a
        /// "threats found"-style verb phrase — a bare "detected" matches too
        /// much routine chatter ("no new updates detected", …). The space in
        /// "threat detected" is optional because Apple writes status values
        /// in CamelCase ("ThreatDetected").
        nonisolated(unsafe) private static let threatPattern =
            /\b(malware|trojan|adware|spyware|virus|infected|infection|yara)\b|threats? ?(found|detected)|remediation ?(succeeded|performed|complete)|detected xprotect\./

        /// Phrases that flip threat language into an all-clear.
        private static let negationPhrases = [
            "no threat", "nothreat", "not detected", "nothing detected", "0 threats",
            "no malware", "no infected",
        ]

        public static func classify(_ message: String) -> Kind {
            // XProtect Remediator's per-module result is a JSON report
            // ({"status_message":"NoThreatDetected","status_code":20,…}).
            // Classify it from its fields, not from keywords.
            if let report = RemediatorReport(message: message) {
                return report.isThreat ? .detection : .scan
            }
            let lowered = message.lowercased()
            let negated = negationPhrases.contains { lowered.contains($0) }
            if !negated, lowered.firstMatch(of: threatPattern) != nil {
                return .detection
            }
            if lowered.contains("assessment") || lowered.contains("gatekeeper") {
                return .assessment
            }
            if lowered.contains("scan") {
                return .scan
            }
            return .activity
        }
    }
}

/// The result report each XProtect Remediator scanning module writes to the
/// unified log when it finishes, for example
/// `{"caused_by":[],"status_message":"ThreatDetected","status_code":21,…}`.
///
/// Apple doesn't document these codes. Observed values (on real Macs and in
/// published logs): 20 `NoThreatDetected`, 21 `ThreatDetected`,
/// 30 `PluginCanceled` (scan cut short), 31 `BadPluginServiceSignature` or
/// `Unknown` (normal for a while after an XProtect update). Anything that
/// talks about a threat or remediation, other than "no threat", counts as a
/// detection, and so do codes 21–29, so an unseen result in the threat range
/// errs toward being shown.
public struct RemediatorReport: Equatable, Sendable {
    public let statusMessage: String?
    public let statusCode: Int?

    nonisolated(unsafe) private static let messageField = /"status_message"\s*:\s*"([^"]*)"/
    nonisolated(unsafe) private static let codeField = /"status_code"\s*:\s*(\d+)/

    /// Nil unless the message carries a status_message or status_code field.
    /// Uses field extraction rather than JSON decoding: the report's key
    /// order varies run to run, and a partial line should still classify.
    public init?(message: String) {
        guard message.contains("\"status_") else { return nil }
        let text = message.firstMatch(of: Self.messageField).map { String($0.1) }
        let code = message.firstMatch(of: Self.codeField).flatMap { Int($0.1) }
        guard text != nil || code != nil else { return nil }
        statusMessage = text
        statusCode = code
    }

    public var isThreat: Bool {
        let lowered = statusMessage?.lowercased() ?? ""
        if lowered.hasPrefix("nothreat") || statusCode == 20 { return false }
        if let statusCode, (21...29).contains(statusCode) { return true }
        return lowered.contains("threat") || lowered.contains("remediat")
    }
}
