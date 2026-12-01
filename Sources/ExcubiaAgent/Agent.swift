import Foundation
import IOKit

/// On-disk layout. Phase 1 runs as the user, so this defaults to the
/// user's Application Support; Phase 2 moves it to a root-owned location.
public struct AgentStore: Sendable {
    public let root: URL

    public init(root: URL? = nil) {
        if let root {
            self.root = root
        } else if let override = ProcessInfo.processInfo.environment["EXCUBIA_AGENT_HOME"] {
            self.root = URL(fileURLWithPath: override)
        } else {
            self.root = FileManager.default.homeDirectoryForCurrentUser
                .appendingPathComponent("Library/Application Support/Excubia Agent")
        }
    }

    public var enrollmentURL: URL { root.appendingPathComponent("enrollment.json") }
    public var ledgerURL: URL { root.appendingPathComponent("ledger.json") }
    public var auditLog: AuditLog { AuditLog(url: root.appendingPathComponent("audit.jsonl")) }
    public var holdingDirectory: URL { root.appendingPathComponent("Removed") }

    public func loadEnrollment() throws -> Enrollment {
        guard let data = try? Data(contentsOf: enrollmentURL) else { throw AgentError.notEnrolled }
        let enrollment = try JSONDecoder().decode(Enrollment.self, from: data)
        try enrollment.validate()
        return enrollment
    }

    public func saveEnrollment(_ enrollment: Enrollment) throws {
        try enrollment.validate()
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        try write(encoder.encode(enrollment), to: enrollmentURL)
    }

    /// Removes the enrollment (and with it the pinned keys). The replay
    /// ledger is kept on purpose: deleting it would let every unexpired job
    /// in the feed run again after a re-enroll, for example removing an app
    /// a second time after it was restored. Ledger entries expire with their
    /// jobs, so keeping it costs nothing.
    public func removeEnrollment() throws {
        let fm = FileManager.default
        if fm.fileExists(atPath: enrollmentURL.path) {
            try fm.removeItem(at: enrollmentURL)
        }
    }

    public func loadLedger() throws -> ReplayLedger {
        guard let data = try? Data(contentsOf: ledgerURL) else { return ReplayLedger() }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        do {
            return try decoder.decode(ReplayLedger.self, from: data)
        } catch {
            // A corrupt ledger must stop the agent: treating it as empty
            // would let finished jobs run again.
            throw AgentError.storage("Replay ledger at \(ledgerURL.path) is unreadable; refusing to run jobs")
        }
    }

    public func saveLedger(_ ledger: ReplayLedger) throws {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        encoder.outputFormatting = [.sortedKeys]
        try write(encoder.encode(ledger), to: ledgerURL)
    }

    private func write(_ data: Data, to url: URL) throws {
        do {
            try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
            try data.write(to: url, options: .atomic)
            try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
        } catch {
            throw AgentError.storage("Can't write \(url.path): \(error.localizedDescription)")
        }
    }
}

public enum DeviceIdentity {
    /// The Mac's hardware UUID, which MSPs use to target jobs.
    public static func hardwareUUID() -> String? {
        let service = IOServiceGetMatchingService(
            kIOMainPortDefault, IOServiceMatching("IOPlatformExpertDevice"))
        guard service != 0 else { return nil }
        defer { IOObjectRelease(service) }
        return IORegistryEntryCreateCFProperty(
            service, kIOPlatformUUIDKey as CFString, kCFAllocatorDefault, 0)?
            .takeRetainedValue() as? String
    }
}

public struct JobFeedFetcher: Sendable {
    public static let timeout: TimeInterval = 30

    public init() {}

    public func fetch(from url: URL) async throws -> Data {
        guard url.scheme?.lowercased() == "https" else {
            throw AgentError.insecureURL(url.absoluteString)
        }
        var request = URLRequest(url: url)
        request.timeoutInterval = Self.timeout
        request.cachePolicy = .reloadIgnoringLocalCacheData
        let (data, response) = try await URLSession.shared.data(for: request)
        if let http = response as? HTTPURLResponse, !(200..<300).contains(http.statusCode) {
            throw AgentError.badResponse(http.statusCode)
        }
        guard data.count <= JobFeed.maxBytes else { throw AgentError.feedTooLarge(data.count) }
        return data
    }
}

/// What happened to one envelope in a poll.
public struct JobOutcome: Sendable, Equatable {
    public enum Kind: Sendable, Equatable {
        /// Routine and silent: another Mac's job, expired, already ran.
        case ignored(JobRejection)
        case rejected(JobRejection)
        case ran(AuditRecord.Outcome, detail: String)
    }

    public var jobID: UUID?
    public var summary: String?
    public var kind: Kind
}

/// One poll: verify every job in a feed, run the accepted ones at most
/// once, and audit everything that isn't routine.
public struct Agent: Sendable {
    public let store: AgentStore
    public let deviceID: String
    public var remover: AppRemover

    public init(store: AgentStore, deviceID: String, remover: AppRemover? = nil) {
        self.store = store
        self.deviceID = deviceID
        self.remover = remover ?? AppRemover(holdingDirectory: store.holdingDirectory)
    }

    public func process(feedData: Data, now: Date = Date()) throws -> [JobOutcome] {
        let enrollment = try store.loadEnrollment()
        let verifier = try JobVerifier(enrollment: enrollment, deviceID: deviceID)
        let feed = try JobFeed.decode(feedData)
        let audit = store.auditLog
        var ledger = try store.loadLedger()
        ledger.prune(now: now)
        var outcomes: [JobOutcome] = []

        for entry in feed.jobs {
            guard case .success(let envelope) = entry else {
                outcomes.append(JobOutcome(jobID: nil, summary: nil, kind: .rejected(.malformedEnvelope)))
                continue
            }
            switch verifier.verify(envelope, now: now, alreadyRan: ledger.hasRun) {
            case .failure(let rejection):
                let job = try? Job.decoder().decode(Job.self, from: envelope.payload)
                if rejection.isRoutine {
                    outcomes.append(JobOutcome(
                        jobID: job?.id, summary: job?.action.summary, kind: .ignored(rejection)))
                    continue
                }
                // Audit each distinct bad job once, not on every poll. The
                // decoded fields are labelled unverified: a rejected job's
                // content can't be trusted.
                if ledger.noteRejection(of: envelope.payload, at: now) {
                    try audit.append(AuditRecord(
                        time: now, jobID: job?.id,
                        action: job.map { "\($0.action.summary) (unverified)" },
                        reason: job?.reason, signers: [], outcome: .rejected,
                        detail: rejection.description))
                }
                outcomes.append(JobOutcome(
                    jobID: job?.id, summary: job?.action.summary, kind: .rejected(rejection)))

            case .success(let verified):
                let job = verified.job
                // At most once: the ledger is saved BEFORE acting, so a
                // crash mid-action never re-runs a destructive job.
                ledger.recordRun(job.id, expiresAt: job.expiresAt)
                try store.saveLedger(ledger)
                try audit.append(AuditRecord(
                    time: now, jobID: job.id, action: job.action.summary, reason: job.reason,
                    signers: verified.signers, outcome: .started, detail: "verified; running"))

                let (outcome, detail) = execute(job)
                try audit.append(AuditRecord(
                    time: Date(), jobID: job.id, action: job.action.summary, reason: job.reason,
                    signers: verified.signers, outcome: outcome, detail: detail))
                outcomes.append(JobOutcome(
                    jobID: job.id, summary: job.action.summary, kind: .ran(outcome, detail: detail)))
            }
        }
        try store.saveLedger(ledger)
        return outcomes
    }

    private func execute(_ job: Job) -> (AuditRecord.Outcome, String) {
        switch job.action {
        case .removeApp(let action):
            let report = remover.run(action, jobID: job.id)
            return (report.outcome, report.detail)
        }
    }

    /// Undo a removeApp job and audit it.
    public func restore(jobID: UUID) throws -> (restored: [String], failed: [String]) {
        let result = try remover.restore(jobID: jobID)
        try store.auditLog.append(AuditRecord(
            time: Date(), jobID: jobID, action: "restore", reason: "restored locally",
            signers: [], outcome: result.failed.isEmpty ? .restored : .failed,
            detail: (result.restored.map { "restored: \($0)" } + result.failed.map { "failed: \($0)" })
                .joined(separator: " | ")))
        return result
    }
}
