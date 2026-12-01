import CryptoKit
import Foundation
import Testing

@testable import ExcubiaAgent

/// Shared fixtures: two operator keys, an enrollment that pins both, and a
/// helper that builds a signed removeApp job.
struct Fixture {
    let keyA = SoftwareSigningKey(key: P256.Signing.PrivateKey())
    let keyB = SoftwareSigningKey(key: P256.Signing.PrivateKey())
    let outsider = SoftwareSigningKey(key: P256.Signing.PrivateKey())
    let deviceID = "DEVICE-1"
    let now = Date(timeIntervalSince1970: 1_800_000_000)

    func enrollment(
        allowed: [String] = ["removeApp"], required: [String: Int] = [:],
        allowAllDevices: Bool = false, maxHours: Int = 168
    ) -> Enrollment {
        Enrollment(
            org: "acme",
            feedURL: "https://jobs.example.com/acme/feed.json",
            trustedKeys: [keyA, keyB].map { $0.publicKey.x963Representation.base64EncodedString() },
            policy: .init(
                allowedActions: allowed, requiredSignatures: required,
                allowAllDevices: allowAllDevices, maxJobLifetimeHours: maxHours))
    }

    func job(
        id: UUID = UUID(), org: String = "acme", devices: [String]? = nil, allDevices: Bool? = nil,
        issuedOffset: TimeInterval = -60, lifetime: TimeInterval = 24 * 3600,
        action: RemoveAppAction = RemoveAppAction(bundleID: "com.example.bad", teamID: "ABCDE12345")
    ) -> Job {
        let issued = now.addingTimeInterval(issuedOffset)
        return Job(
            id: id, org: org, issuedAt: issued, expiresAt: issued.addingTimeInterval(lifetime),
            targets: .init(devices: devices ?? (allDevices == true ? nil : [deviceID]),
                allDevices: allDevices),
            reason: "Policy 4.2", action: .removeApp(action))
    }

    func envelope(_ job: Job, signedBy keys: [any JobSigningKey]) throws -> SignedJob {
        var envelope = SignedJob(payload: try Job.encoder().encode(job))
        for key in keys { envelope = try envelope.signed(with: key) }
        return envelope
    }

    func verify(
        _ envelope: SignedJob, enrollment: Enrollment? = nil, ran: Set<UUID> = []
    ) throws -> Result<VerifiedJob, JobRejection> {
        try JobVerifier(enrollment: enrollment ?? self.enrollment(), deviceID: deviceID)
            .verify(envelope, now: now, alreadyRan: { ran.contains($0) })
    }
}

@Suite struct JobVerifierTests {
    let f = Fixture()

    @Test func acceptsAValidJob() throws {
        let job = f.job()
        let result = try f.verify(f.envelope(job, signedBy: [f.keyA]))
        let verified = try result.get()
        #expect(verified.job == job)
        #expect(verified.signers == [JobSignature.keyID(for: f.keyA.publicKey)])
    }

    @Test func rejectsUnsignedAndUntrustedSignatures() throws {
        let job = f.job()
        #expect(try f.verify(f.envelope(job, signedBy: [])) == .failure(.insufficientSignatures(valid: 0, required: 1)))
        #expect(try f.verify(f.envelope(job, signedBy: [f.outsider])) == .failure(.insufficientSignatures(valid: 0, required: 1)))
    }

    @Test func rejectsATamperedPayload() throws {
        var envelope = try f.envelope(f.job(), signedBy: [f.keyA])
        let text = String(decoding: envelope.payload, as: UTF8.self)
            .replacingOccurrences(of: "com.example.bad", with: "com.example.good")
        envelope.payload = Data(text.utf8)
        #expect(try f.verify(envelope) == .failure(.insufficientSignatures(valid: 0, required: 1)))
    }

    @Test func signatureWithoutTheDomainTagIsRejected() throws {
        let job = f.job()
        let payload = try Job.encoder().encode(job)
        // Signed over the bare payload, as some other protocol might.
        let raw = try f.keyA.key.signature(for: payload).rawRepresentation
        let envelope = SignedJob(payload: payload, signatures: [
            .init(keyID: JobSignature.keyID(for: f.keyA.publicKey), signature: raw)])
        #expect(try f.verify(envelope) == .failure(.insufficientSignatures(valid: 0, required: 1)))
    }

    @Test func keyIDsInTheEnvelopeAreNotTrusted() throws {
        // An outsider's signature labelled with a trusted key's ID fails.
        let payload = try Job.encoder().encode(f.job())
        let forged = try f.outsider.signatureData(for: JobSignature.message(for: payload))
        let envelope = SignedJob(payload: payload, signatures: [
            .init(keyID: JobSignature.keyID(for: f.keyA.publicKey), signature: forged)])
        #expect(try f.verify(envelope) == .failure(.insufficientSignatures(valid: 0, required: 1)))
    }

    @Test func thresholdCountsDistinctKeys() throws {
        let enrollment = f.enrollment(required: ["removeApp": 2])
        let job = f.job()
        var twiceA = try f.envelope(job, signedBy: [f.keyA])
        twiceA.signatures.append(twiceA.signatures[0])
        #expect(try f.verify(twiceA, enrollment: enrollment) == .failure(.insufficientSignatures(valid: 1, required: 2)))
        #expect(try f.verify(f.envelope(job, signedBy: [f.keyA, f.outsider]), enrollment: enrollment)
            == .failure(.insufficientSignatures(valid: 1, required: 2)))
        #expect(try f.verify(f.envelope(job, signedBy: [f.keyA, f.keyB]), enrollment: enrollment).isSuccess)
    }

    @Test func rejectsTheWrongOrganization() throws {
        #expect(try f.verify(f.envelope(f.job(org: "other"), signedBy: [f.keyA])) == .failure(.wrongOrg("other")))
    }

    @Test func targeting() throws {
        #expect(try f.verify(f.envelope(f.job(devices: ["OTHER"]), signedBy: [f.keyA])) == .failure(.notTargeted))
        #expect(try f.verify(f.envelope(f.job(devices: ["device-1"]), signedBy: [f.keyA])).isSuccess)
        let everyone = try f.envelope(f.job(allDevices: true), signedBy: [f.keyA])
        #expect(try f.verify(everyone) == .failure(.allDevicesNotAllowed))
        #expect(try f.verify(everyone, enrollment: f.enrollment(allowAllDevices: true)).isSuccess)
    }

    @Test func timeChecks() throws {
        #expect(try f.verify(f.envelope(f.job(issuedOffset: -7200, lifetime: 3600), signedBy: [f.keyA])) == .failure(.expired))
        #expect(try f.verify(f.envelope(f.job(issuedOffset: 3600), signedBy: [f.keyA])) == .failure(.notYetValid))
        // Small clock skew is tolerated.
        #expect(try f.verify(f.envelope(f.job(issuedOffset: 120), signedBy: [f.keyA])).isSuccess)
        #expect(try f.verify(f.envelope(f.job(lifetime: 200 * 3600), signedBy: [f.keyA]))
            == .failure(.lifetimeTooLong(hours: 200, limit: 168)))
    }

    @Test func rejectsReplays() throws {
        let job = f.job()
        #expect(try f.verify(f.envelope(job, signedBy: [f.keyA]), ran: [job.id]) == .failure(.alreadyRan))
    }

    @Test func enforcesThePolicyAndActionRules() throws {
        let noTeam = f.job(action: RemoveAppAction(bundleID: "com.example.bad", teamID: nil))
        guard case .failure(.invalidAction) = try f.verify(f.envelope(noTeam, signedBy: [f.keyA])) else {
            Issue.record("removeApp without teamID or allowUnsigned must be rejected"); return
        }
        let badTeam = f.job(action: RemoveAppAction(bundleID: "com.example.bad", teamID: "nope"))
        guard case .failure(.invalidAction) = try f.verify(f.envelope(badTeam, signedBy: [f.keyA])) else {
            Issue.record("malformed Team ID must be rejected"); return
        }
        let unsigned = f.job(action: RemoveAppAction(bundleID: "com.example.bad", teamID: nil, allowUnsigned: true))
        #expect(try f.verify(f.envelope(unsigned, signedBy: [f.keyA])).isSuccess)
    }

    @Test func rejectsUnknownActionsAndFields() throws {
        let job = f.job()
        var dict = try #require(
            try JSONSerialization.jsonObject(with: Job.encoder().encode(job)) as? [String: Any])

        var unknownAction = dict
        unknownAction["action"] = ["type": "runScript", "script": "rm -rf /"]
        var extraTopLevel = dict
        extraTopLevel["priority"] = "high"
        dict["action"] = ["type": "removeApp", "bundleID": "com.example.bad",
                          "teamID": "ABCDE12345", "onlyIfVersionBelow": "2.0"]
        for variant in [unknownAction, extraTopLevel, dict] {
            let payload = try JSONSerialization.data(withJSONObject: variant)
            let envelope = try SignedJob(payload: payload).signed(with: f.keyA)
            guard case .failure(.malformedPayload) = try f.verify(envelope) else {
                Issue.record("expected malformedPayload for \(variant)"); continue
            }
        }
    }

    @Test func enrollmentValidation() throws {
        try f.enrollment().validate()
        #expect(throws: AgentError.self) { try f.enrollment(allowed: ["runScript"]).validate() }
        #expect(throws: AgentError.self) { try f.enrollment(required: ["removeApp": 3]).validate() }
        #expect(throws: AgentError.self) { try f.enrollment(maxHours: 0).validate() }
        var http = f.enrollment()
        http.feedURL = "http://jobs.example.com/feed.json"
        #expect(throws: AgentError.self) { try http.validate() }
    }

    @Test func feedDecodingIsolatesBadEnvelopes() throws {
        let good = try f.envelope(f.job(), signedBy: [f.keyA])
        var json = try #require(
            try JSONSerialization.jsonObject(with: JobFeed.encode([good])) as? [String: Any])
        var jobs = try #require(json["jobs"] as? [Any])
        jobs.append(["payload": 42])
        json["jobs"] = jobs
        let feed = try JobFeed.decode(JSONSerialization.data(withJSONObject: json))
        #expect(feed.jobs.count == 2)
        #expect(try feed.jobs[0].get() == good)
        #expect(throws: AgentError.self) { try feed.jobs[1].get() }
        #expect(throws: AgentError.self) { try JobFeed.decode(Data(count: JobFeed.maxBytes + 1)) }
    }
}

extension Result {
    var isSuccess: Bool {
        if case .success = self { return true }
        return false
    }
}
