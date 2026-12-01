import Foundation

/// A job payload. Decoding is strict: unknown keys are rejected, because an
/// older agent silently ignoring a newer safety field could do more than
/// the operator intended.
public struct Job: Codable, Sendable, Equatable {
    public static let formatName = "excubia-job"
    public static let supportedVersion = 1

    public var format: String
    public var version: Int
    public var id: UUID
    public var org: String
    public var issuedAt: Date
    public var expiresAt: Date
    public var targets: Targets
    /// Shown to the user and recorded in the audit log.
    public var reason: String
    public var action: JobAction

    public struct Targets: Codable, Sendable, Equatable {
        public var devices: [String]?
        public var allDevices: Bool?

        public init(devices: [String]? = nil, allDevices: Bool? = nil) {
            self.devices = devices
            self.allDevices = allDevices
        }

        private enum CodingKeys: String, CodingKey { case devices, allDevices }

        public init(from decoder: Decoder) throws {
            try rejectUnknownKeys(in: decoder, allowed: ["devices", "allDevices"])
            let container = try decoder.container(keyedBy: CodingKeys.self)
            devices = try container.decodeIfPresent([String].self, forKey: .devices)
            allDevices = try container.decodeIfPresent(Bool.self, forKey: .allDevices)
        }
    }

    public init(
        id: UUID = UUID(), org: String, issuedAt: Date, expiresAt: Date,
        targets: Targets, reason: String, action: JobAction
    ) {
        self.format = Self.formatName
        self.version = Self.supportedVersion
        self.id = id
        self.org = org
        self.issuedAt = issuedAt
        self.expiresAt = expiresAt
        self.targets = targets
        self.reason = reason
        self.action = action
    }

    private enum CodingKeys: String, CodingKey, CaseIterable {
        case format, version, id, org, issuedAt, expiresAt, targets, reason, action
    }

    public init(from decoder: Decoder) throws {
        try rejectUnknownKeys(in: decoder, allowed: Set(CodingKeys.allCases.map(\.rawValue)))
        let container = try decoder.container(keyedBy: CodingKeys.self)
        format = try container.decode(String.self, forKey: .format)
        version = try container.decode(Int.self, forKey: .version)
        id = try container.decode(UUID.self, forKey: .id)
        org = try container.decode(String.self, forKey: .org)
        issuedAt = try container.decode(Date.self, forKey: .issuedAt)
        expiresAt = try container.decode(Date.self, forKey: .expiresAt)
        targets = try container.decode(Targets.self, forKey: .targets)
        reason = try container.decode(String.self, forKey: .reason)
        action = try container.decode(JobAction.self, forKey: .action)
    }

    public static func decoder() -> JSONDecoder {
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        return decoder
    }

    public static func encoder() -> JSONEncoder {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        return encoder
    }
}

/// Typed actions. Each is encoded flat: `{ "type": "removeApp", ... }`.
/// An unknown type fails decoding, so the job is rejected, never skipped.
public enum JobAction: Codable, Sendable, Equatable {
    case removeApp(RemoveAppAction)

    public static let knownTypes: Set<String> = ["removeApp"]

    public var type: String {
        switch self {
        case .removeApp: "removeApp"
        }
    }

    /// One line for logs and prompts.
    public var summary: String {
        switch self {
        case .removeApp(let action):
            var text = "removeApp \(action.bundleID)"
            if let team = action.teamID { text += " (Team ID \(team))" }
            if action.allowUnsigned == true { text += " [unsigned allowed]" }
            return text
        }
    }

    private enum TypeKey: String, CodingKey { case type }

    public init(from decoder: Decoder) throws {
        let type = try decoder.container(keyedBy: TypeKey.self).decode(String.self, forKey: .type)
        switch type {
        case "removeApp":
            self = .removeApp(try RemoveAppAction(from: decoder))
        default:
            throw DecodingError.dataCorrupted(.init(
                codingPath: decoder.codingPath,
                debugDescription: "unsupported action type \"\(type)\""))
        }
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: TypeKey.self)
        try container.encode(type, forKey: .type)
        switch self {
        case .removeApp(let action): try action.encode(to: encoder)
        }
    }
}

/// Remove an app identified by bundle ID AND code-signing Team ID, so a
/// lookalike with the same bundle ID from another developer is never touched.
public struct RemoveAppAction: Codable, Sendable, Equatable {
    public var bundleID: String
    /// Only apps validly signed by this team are removed.
    public var teamID: String?
    /// Also remove matching apps with no Team ID (unsigned or ad-hoc).
    public var allowUnsigned: Bool?
    /// Quit the app first (default true). Without it, a running app fails.
    public var quitIfRunning: Bool?

    public init(
        bundleID: String, teamID: String?, allowUnsigned: Bool? = nil, quitIfRunning: Bool? = nil
    ) {
        self.bundleID = bundleID
        self.teamID = teamID
        self.allowUnsigned = allowUnsigned
        self.quitIfRunning = quitIfRunning
    }

    private enum CodingKeys: String, CodingKey, CaseIterable {
        case bundleID, teamID, allowUnsigned, quitIfRunning
    }

    public init(from decoder: Decoder) throws {
        try rejectUnknownKeys(
            in: decoder, allowed: Set(CodingKeys.allCases.map(\.rawValue) + ["type"]))
        let container = try decoder.container(keyedBy: CodingKeys.self)
        bundleID = try container.decode(String.self, forKey: .bundleID)
        teamID = try container.decodeIfPresent(String.self, forKey: .teamID)
        allowUnsigned = try container.decodeIfPresent(Bool.self, forKey: .allowUnsigned)
        quitIfRunning = try container.decodeIfPresent(Bool.self, forKey: .quitIfRunning)
    }

    /// Problems that make the action unsafe to run, independent of the Mac.
    public var validationError: String? {
        if bundleID.trimmingCharacters(in: .whitespaces).isEmpty { return "bundleID is empty" }
        if teamID == nil && allowUnsigned != true {
            return "teamID is required unless allowUnsigned is true"
        }
        if let teamID, teamID.range(of: "^[A-Z0-9]{10}$", options: .regularExpression) == nil {
            return "teamID \"\(teamID)\" is not a 10-character Team ID"
        }
        return nil
    }
}

private struct AnyKey: CodingKey {
    var stringValue: String
    var intValue: Int? { nil }
    init(stringValue: String) { self.stringValue = stringValue }
    init?(intValue: Int) { nil }
}

func rejectUnknownKeys(in decoder: Decoder, allowed: Set<String>) throws {
    let container = try decoder.container(keyedBy: AnyKey.self)
    let unknown = container.allKeys.map(\.stringValue).filter { !allowed.contains($0) }
    if !unknown.isEmpty {
        throw DecodingError.dataCorrupted(.init(
            codingPath: decoder.codingPath,
            debugDescription: "unknown field(s): \(unknown.sorted().joined(separator: ", "))"))
    }
}
