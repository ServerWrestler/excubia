import CryptoKit
import Foundation
import Testing

@testable import ExcubiaAgent

/// Builds throwaway .app bundles in a temp directory.
struct FakeApps {
    let root: URL
    let applications: URL

    init() throws {
        root = FileManager.default.temporaryDirectory
            .appendingPathComponent("excubia-agent-\(UUID().uuidString)")
        applications = root.appendingPathComponent("Applications")
        try FileManager.default.createDirectory(at: applications, withIntermediateDirectories: true)
    }

    func cleanup() { try? FileManager.default.removeItem(at: root) }

    /// A bundle whose executable sleeps for a minute. `adHocSign` signs it
    /// with no Team ID, the way unsigned developer builds usually are.
    @discardableResult
    func make(_ name: String, bundleID: String, in folder: String? = nil, adHocSign: Bool = true) throws -> URL {
        var parent = applications
        if let folder { parent = parent.appendingPathComponent(folder) }
        let bundle = parent.appendingPathComponent("\(name).app")
        let macOS = bundle.appendingPathComponent("Contents/MacOS")
        try FileManager.default.createDirectory(at: macOS, withIntermediateDirectories: true)
        let plist: [String: Any] = [
            "CFBundleIdentifier": bundleID, "CFBundleExecutable": name,
            "CFBundlePackageType": "APPL", "CFBundleName": name,
        ]
        try PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0)
            .write(to: bundle.appendingPathComponent("Contents/Info.plist"))
        try run("/usr/bin/clang", ["-x", "c", "-o", macOS.appendingPathComponent(name).path, "-"],
            stdin: "#include <unistd.h>\nint main(void) { sleep(60); return 0; }\n")
        if adHocSign {
            try run("/usr/bin/codesign", ["--force", "--sign", "-", bundle.path])
        }
        return bundle
    }

    func run(_ tool: String, _ arguments: [String], stdin: String? = nil) throws {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: tool)
        process.arguments = arguments
        let input = Pipe()
        process.standardInput = input
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        try process.run()
        if let stdin { input.fileHandleForWriting.write(Data(stdin.utf8)) }
        try input.fileHandleForWriting.close()
        process.waitUntilExit()
        guard process.terminationStatus == 0 else {
            throw AgentError.storage("\(tool) failed with \(process.terminationStatus)")
        }
    }

    func remover() -> AppRemover {
        AppRemover(searchRoots: [applications],
            holdingDirectory: root.appendingPathComponent("Removed"), quitTimeout: 5)
    }
}

@Suite(.serialized) struct AppRemoverTests {
    @Test func removesOnlyMatchingAppsAndRestores() throws {
        let apps = try FakeApps()
        defer { apps.cleanup() }
        let target = try apps.make("BadTool", bundleID: "com.example.bad")
        let nested = try apps.make("BadTool", bundleID: "com.example.bad", in: "Utilities")
        let bystander = try apps.make("GoodTool", bundleID: "com.example.good")
        let remover = apps.remover()
        let jobID = UUID()

        let report = remover.run(
            RemoveAppAction(bundleID: "com.example.bad", teamID: nil, allowUnsigned: true), jobID: jobID)
        #expect(report.outcome == .succeeded)
        #expect(Set(report.removed) == [target.path, nested.path])
        let fm = FileManager.default
        #expect(!fm.fileExists(atPath: target.path))
        #expect(!fm.fileExists(atPath: nested.path))
        #expect(fm.fileExists(atPath: bystander.path))

        let restored = try remover.restore(jobID: jobID)
        #expect(Set(restored.restored) == [target.path, nested.path])
        #expect(restored.failed.isEmpty)
        #expect(fm.fileExists(atPath: target.path))
        #expect(fm.fileExists(atPath: nested.path))
        #expect(throws: AgentError.self) { try remover.restore(jobID: jobID) }
    }

    /// The agent stopped after writing the manifest but before moving.
    @Test func restoreIgnoresAppsThatWereNeverMoved() throws {
        let apps = try FakeApps()
        defer { apps.cleanup() }
        let bundle = try apps.make("BadTool", bundleID: "com.example.bad")
        let remover = apps.remover()
        let jobID = UUID()
        let folder = remover.holdingDirectory.appendingPathComponent(jobID.uuidString)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        try JSONEncoder().encode([AppRemover.HeldItem(
            original: bundle.path, held: folder.appendingPathComponent("1/BadTool.app").path)])
            .write(to: folder.appendingPathComponent("manifest.json"))
        let result = try remover.restore(jobID: jobID)
        #expect(result.restored.isEmpty && result.failed.isEmpty)
        #expect(FileManager.default.fileExists(atPath: bundle.path))
    }

    @Test func skipsAppsSignedByAnotherTeam() throws {
        let apps = try FakeApps()
        defer { apps.cleanup() }
        // Same bundle ID, but ad-hoc signed (no Team ID): a lookalike.
        let lookalike = try apps.make("BadTool", bundleID: "com.example.bad")
        let report = apps.remover().run(
            RemoveAppAction(bundleID: "com.example.bad", teamID: "ABCDE12345"), jobID: UUID())
        #expect(report.removed.isEmpty)
        #expect(report.skipped.count == 1)
        #expect(report.outcome == .notInstalled)
        #expect(FileManager.default.fileExists(atPath: lookalike.path))
    }

    @Test func notInstalledIsItsOwnOutcome() throws {
        let apps = try FakeApps()
        defer { apps.cleanup() }
        let report = apps.remover().run(
            RemoveAppAction(bundleID: "com.example.absent", teamID: nil, allowUnsigned: true), jobID: UUID())
        #expect(report.outcome == .notInstalled)
    }

    @Test func quitsARunningAppBeforeMovingIt() throws {
        let apps = try FakeApps()
        defer { apps.cleanup() }
        let bundle = try apps.make("Runner", bundleID: "com.example.runner")
        let process = Process()
        process.executableURL = bundle.appendingPathComponent("Contents/MacOS/Runner")
        try process.run()
        defer { if process.isRunning { process.terminate() } }
        let remover = apps.remover()
        #expect(remover.processes(inBundle: bundle) == [process.processIdentifier])

        let refused = remover.run(
            RemoveAppAction(bundleID: "com.example.runner", teamID: nil, allowUnsigned: true,
                quitIfRunning: false), jobID: UUID())
        #expect(refused.outcome == .failed)
        #expect(process.isRunning)

        let report = remover.run(
            RemoveAppAction(bundleID: "com.example.runner", teamID: nil, allowUnsigned: true),
            jobID: UUID())
        #expect(report.outcome == .succeeded)
        process.waitUntilExit()
        #expect(!FileManager.default.fileExists(atPath: bundle.path))
    }

    @Test func readsAppleSignatures() {
        let info = CodeSigningInfo.read(bundleAt: URL(fileURLWithPath: "/System/Applications/Calculator.app"))
        #expect(info.isValid)
    }
}

@Suite(.serialized) struct AgentTests {
    let f = Fixture()

    @Test func pollRunsOnceAuditsAndDedupes() throws {
        let apps = try FakeApps()
        defer { apps.cleanup() }
        let bundle = try apps.make("BadTool", bundleID: "com.example.bad")
        let store = AgentStore(root: apps.root.appendingPathComponent("agent"))
        try store.saveEnrollment(f.enrollment())
        var remover = apps.remover()
        remover.holdingDirectory = store.holdingDirectory
        let agent = Agent(store: store, deviceID: f.deviceID, remover: remover)

        let mine = f.job(action: RemoveAppAction(bundleID: "com.example.bad", teamID: nil, allowUnsigned: true))
        let other = f.job(devices: ["SOMEONE-ELSE"])
        let forged = f.job()
        let feed = try JobFeed.encode([
            f.envelope(mine, signedBy: [f.keyA]),
            f.envelope(other, signedBy: [f.keyA]),
            f.envelope(forged, signedBy: [f.outsider]),
        ])

        let first = try agent.process(feedData: feed, now: f.now)
        #expect(first[0].kind == .ran(.succeeded, detail: "removed: \(bundle.path)"))
        #expect(first[1].kind == .ignored(.notTargeted))
        #expect(first[2].kind == .rejected(.insufficientSignatures(valid: 0, required: 1)))
        #expect(!FileManager.default.fileExists(atPath: bundle.path))

        let records = try store.auditLog.records()
        #expect(records.map(\.outcome) == [.started, .succeeded, .rejected])
        #expect(records[0].signers == [JobSignature.keyID(for: f.keyA.publicKey)])
        #expect(records[1].reason == "Policy 4.2")

        // Second poll of the same feed: nothing runs, nothing new is logged.
        let second = try agent.process(feedData: feed, now: f.now.addingTimeInterval(60))
        #expect(second[0].kind == .ignored(.alreadyRan))
        #expect(try store.auditLog.records().count == 3)

        // The ledger survives a restart (it's on disk, not in memory).
        #expect(try store.loadLedger().hasRun(mine.id))

        _ = try agent.restore(jobID: mine.id)
        #expect(FileManager.default.fileExists(atPath: bundle.path))
        #expect(try store.auditLog.records().last?.outcome == .restored)
        #expect(try store.auditLog.firstBrokenLine() == nil)
    }

    /// Unenroll then re-enroll against the same feed must not replay jobs
    /// that already ran (e.g. re-remove an app the user restored).
    @Test func reEnrollingDoesNotReplayFinishedJobs() throws {
        let apps = try FakeApps()
        defer { apps.cleanup() }
        let bundle = try apps.make("BadTool", bundleID: "com.example.bad")
        let store = AgentStore(root: apps.root.appendingPathComponent("agent"))
        try store.saveEnrollment(f.enrollment())
        var remover = apps.remover()
        remover.holdingDirectory = store.holdingDirectory
        let agent = Agent(store: store, deviceID: f.deviceID, remover: remover)
        let job = f.job(action: RemoveAppAction(bundleID: "com.example.bad", teamID: nil, allowUnsigned: true))
        let feed = try JobFeed.encode([f.envelope(job, signedBy: [f.keyA])])

        _ = try agent.process(feedData: feed, now: f.now)
        _ = try agent.restore(jobID: job.id)
        #expect(FileManager.default.fileExists(atPath: bundle.path))

        try store.removeEnrollment()
        try store.saveEnrollment(f.enrollment())
        let again = try agent.process(feedData: feed, now: f.now.addingTimeInterval(60))
        #expect(again[0].kind == .ignored(.alreadyRan))
        #expect(FileManager.default.fileExists(atPath: bundle.path))
    }

    @Test func refusesToRunWithACorruptLedger() throws {
        let apps = try FakeApps()
        defer { apps.cleanup() }
        let store = AgentStore(root: apps.root.appendingPathComponent("agent"))
        try store.saveEnrollment(f.enrollment())
        try Data("not json".utf8).write(to: store.ledgerURL)
        let feed = try JobFeed.encode([f.envelope(f.job(), signedBy: [f.keyA])])
        #expect(throws: AgentError.self) {
            try Agent(store: store, deviceID: f.deviceID, remover: apps.remover())
                .process(feedData: feed, now: f.now)
        }
    }

    @Test func requiresEnrollment() throws {
        let apps = try FakeApps()
        defer { apps.cleanup() }
        let store = AgentStore(root: apps.root.appendingPathComponent("agent"))
        #expect(throws: AgentError.notEnrolled) {
            try Agent(store: store, deviceID: f.deviceID).process(feedData: Data(), now: f.now)
        }
    }
}

@Suite struct AuditLogTests {
    @Test func hashChainDetectsEdits() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("excubia-audit-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: dir) }
        let log = AuditLog(url: dir.appendingPathComponent("audit.jsonl"))
        for index in 0..<3 {
            try log.append(AuditRecord(
                time: Date(), jobID: UUID(), action: "removeApp x", reason: "r\(index)",
                signers: ["k"], outcome: .succeeded, detail: "removed /Applications/X\(index).app"))
        }
        #expect(try log.records().count == 3)
        #expect(try log.firstBrokenLine() == nil)

        let text = try String(contentsOf: log.url, encoding: .utf8)
        try text.replacingOccurrences(of: "X1.app", with: "Y1.app")
            .write(to: log.url, atomically: true, encoding: .utf8)
        #expect(try log.firstBrokenLine() == 3)

        var lines = text.split(separator: "\n")
        lines.remove(at: 1)
        try (lines.joined(separator: "\n") + "\n").write(to: log.url, atomically: true, encoding: .utf8)
        #expect(try log.firstBrokenLine() == 2)
    }

    @Test func ledgerPrunesExpiredJobs() {
        var ledger = ReplayLedger()
        let now = Date()
        let old = UUID(), fresh = UUID()
        ledger.recordRun(old, expiresAt: now.addingTimeInterval(-3600))
        ledger.recordRun(fresh, expiresAt: now.addingTimeInterval(3600))
        ledger.prune(now: now)
        #expect(!ledger.hasRun(old))
        #expect(ledger.hasRun(fresh))
        let first = ledger.noteRejection(of: Data("x".utf8), at: now)
        let second = ledger.noteRejection(of: Data("x".utf8), at: now)
        #expect(first)
        #expect(!second)
    }
}
