import Foundation
import ExcubiaAgent

// excubia-agent: the Mac side of Excubia Agent (Phase 1, runs as the user).
// See docs/agent-design.md and docs/agent.md.

let usage = """
    usage: excubia-agent <command>

      id                      print this Mac's device ID (for targeting jobs)
      enroll <file>           enroll with an MSP enrollment file
      status                  show enrollment and pinned keys
      poll [--file <feed>]    fetch the feed (or read a local file), run jobs
      log [--verify]          show the audit log; --verify checks its hash chain
      restore <job-id>        put back apps a removeApp job moved to holding
      unenroll                remove enrollment and keys (keeps the log and ledger)

    Data lives in ~/Library/Application Support/Excubia Agent
    (override with EXCUBIA_AGENT_HOME).
    """

func fail(_ message: String) -> Never {
    FileHandle.standardError.write(Data("excubia-agent: \(message)\n".utf8))
    exit(1)
}

func deviceID() -> String {
    #if DEBUG
        // Testing aid only: release builds always use the hardware UUID.
        if let override = ProcessInfo.processInfo.environment["EXCUBIA_AGENT_DEVICE_ID"] {
            return override
        }
    #endif
    guard let id = DeviceIdentity.hardwareUUID() else { fail("can't read the hardware UUID") }
    return id
}

let store = AgentStore()
var args = Array(CommandLine.arguments.dropFirst())
guard let command = args.first else { print(usage); exit(2) }
args.removeFirst()

do {
    switch command {
    case "id":
        print(deviceID())

    case "enroll":
        guard let path = args.first else { fail("enroll needs an enrollment file") }
        let data = try Data(contentsOf: URL(fileURLWithPath: path))
        let enrollment = try JSONDecoder().decode(Enrollment.self, from: data)
        try store.saveEnrollment(enrollment)
        print("Enrolled with \(enrollment.org).")
        print("Feed: \(enrollment.feedURL)")
        print("Pinned keys: \(try enrollment.trustedKeyMap().keys.sorted().joined(separator: ", "))")
        print("Allowed actions: \(enrollment.policy.allowedActions.joined(separator: ", "))")
        print("Device ID: \(deviceID())")

    case "status":
        let enrollment = try store.loadEnrollment()
        print("Organization: \(enrollment.org)")
        print("Feed: \(enrollment.feedURL)")
        for keyID in try enrollment.trustedKeyMap().keys.sorted() { print("Pinned key: \(keyID)") }
        for action in enrollment.policy.allowedActions {
            print("Allowed: \(action), \(enrollment.requiredSignatures(for: action)) signature(s)")
        }
        print("All-devices jobs: \(enrollment.policy.allowAllDevices ? "allowed" : "not allowed")")
        print("Max job lifetime: \(enrollment.policy.maxJobLifetimeHours)h")
        print("Device ID: \(deviceID())")
        print("Data: \(store.root.path)")

    case "poll":
        let enrollment = try store.loadEnrollment()
        let data: Data
        if let flag = args.firstIndex(of: "--file") {
            guard args.indices.contains(flag + 1) else { fail("--file needs a path") }
            // Safe to allow: every job is signature-checked regardless of
            // where the feed bytes came from.
            data = try Data(contentsOf: URL(fileURLWithPath: args[flag + 1]))
        } else {
            guard let url = URL(string: enrollment.feedURL) else { fail("bad feed URL") }
            data = try await JobFeedFetcher().fetch(from: url)
        }
        let outcomes = try Agent(store: store, deviceID: deviceID()).process(feedData: data)
        var ignored = 0
        for outcome in outcomes {
            let label = [outcome.jobID?.uuidString, outcome.summary].compactMap { $0 }
                .joined(separator: " ")
            switch outcome.kind {
            case .ignored: ignored += 1
            case .rejected(let why): print("REJECTED \(label.isEmpty ? "job" : label): \(why)")
            case .ran(let result, let detail): print("\(result.rawValue.uppercased()) \(label): \(detail)")
            }
        }
        print("\(outcomes.count) job(s) in feed, \(ignored) not for this Mac, expired, or already run.")

    case "log":
        let log = store.auditLog
        if args.contains("--verify") {
            if let line = try log.firstBrokenLine() {
                fail("audit log hash chain is broken at line \(line)")
            }
            print("Audit log intact (\(try log.records().count) records).")
        } else {
            for record in try log.records() {
                let when = record.time.formatted(date: .abbreviated, time: .standard)
                print("\(when)  \(record.outcome.rawValue.uppercased())  \(record.jobID?.uuidString ?? "-")")
                if let action = record.action { print("    action:  \(action)") }
                if let reason = record.reason { print("    reason:  \(reason)") }
                if !record.signers.isEmpty { print("    signed:  \(record.signers.joined(separator: ", "))") }
                print("    detail:  \(record.detail)")
            }
        }

    case "restore":
        guard let raw = args.first, let id = UUID(uuidString: raw) else { fail("restore needs a job ID") }
        let result = try Agent(store: store, deviceID: deviceID()).restore(jobID: id)
        for path in result.restored { print("Restored \(path)") }
        for problem in result.failed { print("FAILED \(problem)") }
        if !result.failed.isEmpty { exit(1) }

    case "unenroll":
        try store.removeEnrollment()
        print("Unenrolled. The audit log, replay ledger and any held apps were kept in \(store.root.path).")

    default:
        print(usage)
        exit(2)
    }
} catch {
    fail(error.localizedDescription)
}
