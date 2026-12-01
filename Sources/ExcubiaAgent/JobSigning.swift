import CryptoKit
import Foundation

/// Signature scheme for jobs: ECDSA P-256 over a domain tag plus the exact
/// payload bytes. See docs/agent-design.md.
public enum JobSignature {
    /// Prefixed to every signed message so a P-256 signature made for any
    /// other purpose can't be replayed as a job signature.
    public static let domainTag = Data("excubia-job-v1\n".utf8)

    public static func message(for payload: Data) -> Data {
        domainTag + payload
    }

    /// First 16 bytes of SHA-256 over the key's X9.63 representation, hex.
    public static func keyID(for key: P256.Signing.PublicKey) -> String {
        SHA256.hash(data: key.x963Representation).prefix(16)
            .map { String(format: "%02x", $0) }.joined()
    }

    /// Parses a base64 X9.63 public key, the form enrollment files use.
    public static func publicKey(base64: String) throws -> P256.Signing.PublicKey {
        guard let data = Data(base64Encoded: base64.trimmingCharacters(in: .whitespacesAndNewlines))
        else { throw AgentError.invalidKey("not base64") }
        do {
            return try P256.Signing.PublicKey(x963Representation: data)
        } catch {
            throw AgentError.invalidKey("not a P-256 public key")
        }
    }

    /// Key IDs of trusted keys that produced a valid signature over the
    /// payload. Distinct by construction, so one key signing twice counts once.
    public static func validSigners(
        of job: SignedJob, trusted: [String: P256.Signing.PublicKey]
    ) -> Set<String> {
        let message = message(for: job.payload)
        var signers = Set<String>()
        for entry in job.signatures {
            guard let key = trusted[entry.keyID],
                let signature = try? P256.Signing.ECDSASignature(rawRepresentation: entry.signature),
                key.isValidSignature(signature, for: message)
            else { continue }
            signers.insert(entry.keyID)
        }
        return signers
    }
}

/// Something that can sign jobs: a software key or a Secure Enclave key.
public protocol JobSigningKey {
    var publicKey: P256.Signing.PublicKey { get }
    /// Raw (r || s) ECDSA signature over `data`, hashed with SHA-256.
    func signatureData(for data: Data) throws -> Data
}

public struct SoftwareSigningKey: JobSigningKey {
    public let key: P256.Signing.PrivateKey
    public init(key: P256.Signing.PrivateKey) { self.key = key }
    public var publicKey: P256.Signing.PublicKey { key.publicKey }
    public func signatureData(for data: Data) throws -> Data {
        try key.signature(for: data).rawRepresentation
    }
}

public struct SecureEnclaveSigningKey: JobSigningKey {
    public let key: SecureEnclave.P256.Signing.PrivateKey
    public init(key: SecureEnclave.P256.Signing.PrivateKey) { self.key = key }
    public var publicKey: P256.Signing.PublicKey { key.publicKey }
    public func signatureData(for data: Data) throws -> Data {
        try key.signature(for: data).rawRepresentation
    }
}

/// A job as published: the exact payload bytes plus signatures over them.
/// Codable encodes `Data` as base64.
public struct SignedJob: Codable, Sendable, Equatable {
    public struct Signature: Codable, Sendable, Equatable {
        public var keyID: String
        public var signature: Data

        public init(keyID: String, signature: Data) {
            self.keyID = keyID
            self.signature = signature
        }
    }

    public var payload: Data
    public var signatures: [Signature]

    public init(payload: Data, signatures: [Signature] = []) {
        self.payload = payload
        self.signatures = signatures
    }

    /// Adds (or replaces) this key's signature over the payload.
    public func signed(with key: some JobSigningKey) throws -> SignedJob {
        let keyID = JobSignature.keyID(for: key.publicKey)
        let signature = try key.signatureData(for: JobSignature.message(for: payload))
        var copy = self
        copy.signatures.removeAll { $0.keyID == keyID }
        copy.signatures.append(Signature(keyID: keyID, signature: signature))
        return copy
    }
}

/// A feed: signed jobs served from any host. Each job is decoded on its
/// own so one malformed envelope can't block the rest.
public struct JobFeed: Sendable {
    public static let maxBytes = 1_048_576
    public static let maxJobs = 100
    public static let maxPayloadBytes = 65_536

    public var version: Int
    /// Each element is either a decoded envelope or why it couldn't be.
    public var jobs: [Result<SignedJob, AgentError>]

    private struct Wire: Decodable {
        var version: Int
        var jobs: [Lenient]
    }

    private struct OutWire: Encodable {
        var version: Int
        var jobs: [SignedJob]
    }

    private struct Lenient: Decodable {
        var value: Result<SignedJob, AgentError>
        init(from decoder: Decoder) throws {
            do {
                value = .success(try SignedJob(from: decoder))
            } catch {
                value = .failure(.malformedEnvelope)
            }
        }
    }

    public static func decode(_ data: Data) throws -> JobFeed {
        guard data.count <= maxBytes else { throw AgentError.feedTooLarge(data.count) }
        let wire: Wire
        do {
            wire = try JSONDecoder().decode(Wire.self, from: data)
        } catch {
            throw AgentError.malformedFeed(error.localizedDescription)
        }
        guard wire.version == 1 else { throw AgentError.malformedFeed("unsupported version \(wire.version)") }
        guard wire.jobs.count <= maxJobs else {
            throw AgentError.malformedFeed("\(wire.jobs.count) jobs (limit \(maxJobs))")
        }
        return JobFeed(version: wire.version, jobs: wire.jobs.map(\.value))
    }

    public static func encode(_ jobs: [SignedJob]) throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        return try encoder.encode(OutWire(version: 1, jobs: jobs))
    }
}
