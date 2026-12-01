import CryptoKit
import Foundation

/// Job IDs that have started, kept until their expiry passes (after that
/// the time check rejects them anyway). Also remembers digests of rejected
/// envelopes so a bad job in a feed is audited once, not on every poll.
public struct ReplayLedger: Codable, Sendable, Equatable {
    /// Job UUID string -> the job's expiry.
    public private(set) var ran: [String: Date] = [:]
    /// SHA-256 of a rejected envelope's payload -> when first seen.
    public private(set) var rejected: [String: Date] = [:]

    public init() {}

    public func hasRun(_ id: UUID) -> Bool { ran[id.uuidString] != nil }

    public mutating func recordRun(_ id: UUID, expiresAt: Date) {
        ran[id.uuidString] = expiresAt
    }

    /// True the first time a payload is rejected.
    public mutating func noteRejection(of payload: Data, at now: Date) -> Bool {
        let digest = SHA256.hash(data: payload).map { String(format: "%02x", $0) }.joined()
        guard rejected[digest] == nil else { return false }
        rejected[digest] = now
        return true
    }

    public mutating func prune(now: Date) {
        ran = ran.filter { $0.value.addingTimeInterval(JobVerifier.clockSkew) >= now }
        rejected = rejected.filter { now.timeIntervalSince($0.value) < 30 * 86_400 }
    }
}

/// One audit log line.
public struct AuditRecord: Codable, Sendable, Equatable {
    public enum Outcome: String, Codable, Sendable {
        case rejected, started, succeeded, failed, notInstalled, restored
    }

    public var time: Date
    public var jobID: UUID?
    public var action: String?
    public var reason: String?
    public var signers: [String]
    public var outcome: Outcome
    public var detail: String
    /// SHA-256 of the previous line's bytes (all zeros for the first).
    public var previousHash: String

    public init(
        time: Date, jobID: UUID?, action: String?, reason: String?,
        signers: [String], outcome: Outcome, detail: String
    ) {
        self.time = time
        self.jobID = jobID
        self.action = action
        self.reason = reason
        self.signers = signers
        self.outcome = outcome
        self.detail = detail
        self.previousHash = ""
    }
}

/// Append-only JSON Lines file with a hash chain, so editing or deleting a
/// record is detectable (see the design doc for the limits of that).
public struct AuditLog: Sendable {
    public static let genesisHash = String(repeating: "0", count: 64)
    public let url: URL

    public init(url: URL) { self.url = url }

    private static func encoder() -> JSONEncoder {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        return encoder
    }

    private static func hash(_ line: Data) -> String {
        SHA256.hash(data: line).map { String(format: "%02x", $0) }.joined()
    }

    private func lines() throws -> [Data] {
        guard FileManager.default.fileExists(atPath: url.path) else { return [] }
        let data = try Data(contentsOf: url)
        return data.split(separator: UInt8(ascii: "\n")).map { Data($0) }
    }

    public func append(_ record: AuditRecord) throws {
        var record = record
        record.previousHash = try lines().last.map(Self.hash) ?? Self.genesisHash
        var line = try Self.encoder().encode(record)
        line.append(UInt8(ascii: "\n"))
        let fm = FileManager.default
        if !fm.fileExists(atPath: url.path) {
            try fm.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
            guard fm.createFile(atPath: url.path, contents: nil, attributes: [.posixPermissions: 0o600])
            else { throw AgentError.storage("Can't create audit log at \(url.path)") }
        }
        let handle = try FileHandle(forWritingTo: url)
        defer { try? handle.close() }
        try handle.seekToEnd()
        try handle.write(contentsOf: line)
    }

    public func records() throws -> [AuditRecord] {
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        return try lines().map { try decoder.decode(AuditRecord.self, from: $0) }
    }

    /// nil when the chain is intact, else the 1-based line where it breaks.
    public func firstBrokenLine() throws -> Int? {
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        var expected = Self.genesisHash
        for (index, line) in try lines().enumerated() {
            guard let record = try? decoder.decode(AuditRecord.self, from: line),
                record.previousHash == expected
            else { return index + 1 }
            expected = Self.hash(line)
        }
        return nil
    }
}
