import CryptoKit
import Foundation

public enum JobRejection: Error, Equatable, Sendable, CustomStringConvertible {
    case malformedEnvelope
    case payloadTooLarge(Int)
    case insufficientSignatures(valid: Int, required: Int)
    case malformedPayload(String)
    case unsupportedFormat(String)
    case invalidAction(String)
    case wrongOrg(String)
    case notTargeted
    case allDevicesNotAllowed
    case notYetValid
    case expired
    case lifetimeTooLong(hours: Int, limit: Int)
    case actionNotAllowed(String)
    case alreadyRan

    /// Normal for a shared feed (jobs for other Macs, finished or expired
    /// jobs still listed). Not worth an audit record on every poll.
    public var isRoutine: Bool {
        switch self {
        case .notTargeted, .expired, .alreadyRan: true
        default: false
        }
    }

    public var description: String {
        switch self {
        case .malformedEnvelope: "malformed envelope"
        case .payloadTooLarge(let bytes): "payload is \(bytes) bytes (limit \(JobFeed.maxPayloadBytes))"
        case .insufficientSignatures(let valid, let required):
            "\(valid) valid trusted signature(s), \(required) required"
        case .malformedPayload(let why): "malformed payload: \(why)"
        case .unsupportedFormat(let why): "unsupported format: \(why)"
        case .invalidAction(let why): "invalid action: \(why)"
        case .wrongOrg(let org): "job is for organization \"\(org)\""
        case .notTargeted: "not targeted at this Mac"
        case .allDevicesNotAllowed: "allDevices jobs are not allowed by enrollment"
        case .notYetValid: "issued in the future"
        case .expired: "expired"
        case .lifetimeTooLong(let hours, let limit): "lifetime \(hours)h exceeds \(limit)h"
        case .actionNotAllowed(let type): "action \"\(type)\" is not allowed by enrollment"
        case .alreadyRan: "already ran"
        }
    }
}

/// A job that passed every check, with the keys that signed it.
public struct VerifiedJob: Sendable, Equatable {
    public let job: Job
    public let signers: [String]
}

/// Runs the checks in docs/agent-design.md, in order. Pure: no I/O.
public struct JobVerifier: Sendable {
    public static let clockSkew: TimeInterval = 5 * 60

    public let enrollment: Enrollment
    public let deviceID: String
    private let trusted: [String: P256.Signing.PublicKey]

    public init(enrollment: Enrollment, deviceID: String) throws {
        self.enrollment = enrollment
        self.deviceID = deviceID
        self.trusted = try enrollment.trustedKeyMap()
    }

    public func verify(
        _ envelope: SignedJob, now: Date, alreadyRan: (UUID) -> Bool
    ) -> Result<VerifiedJob, JobRejection> {
        guard envelope.payload.count <= JobFeed.maxPayloadBytes else {
            return .failure(.payloadTooLarge(envelope.payload.count))
        }

        // 1. At least one valid trusted signature BEFORE parsing, so
        // unsigned input never reaches the decoder. The per-action
        // threshold is checked once the action type is known.
        let signers = JobSignature.validSigners(of: envelope, trusted: trusted)
        guard !signers.isEmpty else {
            return .failure(.insufficientSignatures(valid: 0, required: 1))
        }

        // 2. Format.
        let job: Job
        do {
            job = try Job.decoder().decode(Job.self, from: envelope.payload)
        } catch {
            return .failure(.malformedPayload(Self.describe(error)))
        }
        guard job.format == Job.formatName else { return .failure(.unsupportedFormat(job.format)) }
        guard job.version == Job.supportedVersion else {
            return .failure(.unsupportedFormat("version \(job.version)"))
        }
        switch job.action {
        case .removeApp(let action):
            if let problem = action.validationError { return .failure(.invalidAction(problem)) }
        }

        // 3. Organization.
        guard job.org == enrollment.org else { return .failure(.wrongOrg(job.org)) }

        // 4. Targeting.
        if job.targets.allDevices == true {
            guard enrollment.policy.allowAllDevices else { return .failure(.allDevicesNotAllowed) }
        } else {
            let devices = job.targets.devices ?? []
            guard devices.contains(where: { $0.caseInsensitiveCompare(deviceID) == .orderedSame })
            else { return .failure(.notTargeted) }
        }

        // 5. Time.
        guard job.issuedAt <= now.addingTimeInterval(Self.clockSkew) else {
            return .failure(.notYetValid)
        }
        guard now <= job.expiresAt else { return .failure(.expired) }
        let lifetimeHours = Int((job.expiresAt.timeIntervalSince(job.issuedAt) / 3600).rounded(.up))
        guard lifetimeHours <= enrollment.policy.maxJobLifetimeHours else {
            return .failure(.lifetimeTooLong(
                hours: lifetimeHours, limit: enrollment.policy.maxJobLifetimeHours))
        }

        // 6. Policy.
        let type = job.action.type
        guard enrollment.policy.allowedActions.contains(type) else {
            return .failure(.actionNotAllowed(type))
        }
        let required = enrollment.requiredSignatures(for: type)
        guard signers.count >= required else {
            return .failure(.insufficientSignatures(valid: signers.count, required: required))
        }

        // 7. Replay.
        guard !alreadyRan(job.id) else { return .failure(.alreadyRan) }

        return .success(VerifiedJob(job: job, signers: signers.sorted()))
    }

    private static func describe(_ error: Error) -> String {
        if case DecodingError.dataCorrupted(let context) = error { return context.debugDescription }
        if case DecodingError.keyNotFound(let key, _) = error { return "missing \(key.stringValue)" }
        if case DecodingError.typeMismatch(_, let context) = error {
            return "wrong type at \(context.codingPath.map(\.stringValue).joined(separator: "."))"
        }
        return error.localizedDescription
    }
}
