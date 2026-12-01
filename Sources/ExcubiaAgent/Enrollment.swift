import CryptoKit
import Foundation

public enum AgentError: Error, LocalizedError, Equatable, Sendable {
    case invalidKey(String)
    case invalidEnrollment(String)
    case notEnrolled
    case malformedEnvelope
    case malformedFeed(String)
    case feedTooLarge(Int)
    case insecureURL(String)
    case badResponse(Int)
    case storage(String)

    public var errorDescription: String? {
        switch self {
        case .invalidKey(let why): "Invalid key: \(why)"
        case .invalidEnrollment(let why): "Invalid enrollment: \(why)"
        case .notEnrolled: "This Mac is not enrolled. Run `excubia-agent enroll <file>` first."
        case .malformedEnvelope: "Malformed job envelope"
        case .malformedFeed(let why): "Malformed job feed: \(why)"
        case .feedTooLarge(let bytes): "Job feed is \(bytes) bytes (limit \(JobFeed.maxBytes))"
        case .insecureURL(let url): "Refusing non-HTTPS feed URL: \(url)"
        case .badResponse(let code): "Feed fetch failed (HTTP \(code))"
        case .storage(let why): why
        }
    }
}

/// What an MSP gives a Mac when enrolling it. The required signature count
/// lives here, never in a job, so a job can't lower its own bar.
public struct Enrollment: Codable, Sendable, Equatable {
    public struct Policy: Codable, Sendable, Equatable {
        public var allowedActions: [String]
        /// Per action type; missing types require 1.
        public var requiredSignatures: [String: Int]
        public var allowAllDevices: Bool
        public var maxJobLifetimeHours: Int

        public init(
            allowedActions: [String], requiredSignatures: [String: Int] = [:],
            allowAllDevices: Bool = false, maxJobLifetimeHours: Int = 168
        ) {
            self.allowedActions = allowedActions
            self.requiredSignatures = requiredSignatures
            self.allowAllDevices = allowAllDevices
            self.maxJobLifetimeHours = maxJobLifetimeHours
        }
    }

    public var version: Int
    public var org: String
    public var feedURL: String
    /// Base64 X9.63 P-256 public keys.
    public var trustedKeys: [String]
    public var policy: Policy

    public init(org: String, feedURL: String, trustedKeys: [String], policy: Policy) {
        self.version = 1
        self.org = org
        self.feedURL = feedURL
        self.trustedKeys = trustedKeys
        self.policy = policy
    }

    /// Pinned keys by key ID. IDs are computed here, never taken from input.
    public func trustedKeyMap() throws -> [String: P256.Signing.PublicKey] {
        var map: [String: P256.Signing.PublicKey] = [:]
        for encoded in trustedKeys {
            let key = try JobSignature.publicKey(base64: encoded)
            map[JobSignature.keyID(for: key)] = key
        }
        return map
    }

    public func requiredSignatures(for actionType: String) -> Int {
        max(1, policy.requiredSignatures[actionType] ?? 1)
    }

    public func validate() throws {
        func fail(_ why: String) -> AgentError { .invalidEnrollment(why) }
        guard version == 1 else { throw fail("unsupported version \(version)") }
        guard !org.trimmingCharacters(in: .whitespaces).isEmpty else { throw fail("org is empty") }
        guard let url = URL(string: feedURL), url.scheme?.lowercased() == "https" else {
            throw fail("feedURL must be an https URL")
        }
        let keys = try trustedKeyMap()
        guard !keys.isEmpty else { throw fail("no trusted keys") }
        guard !policy.allowedActions.isEmpty else { throw fail("no allowed actions") }
        for action in policy.allowedActions where !JobAction.knownTypes.contains(action) {
            throw fail("unknown action \"\(action)\"")
        }
        for (action, count) in policy.requiredSignatures {
            guard count >= 1 else { throw fail("requiredSignatures.\(action) must be at least 1") }
            if policy.allowedActions.contains(action), count > keys.count {
                throw fail("\(action) needs \(count) signatures but only \(keys.count) distinct keys are trusted")
            }
        }
        guard (1...720).contains(policy.maxJobLifetimeHours) else {
            throw fail("maxJobLifetimeHours must be 1...720")
        }
    }
}
