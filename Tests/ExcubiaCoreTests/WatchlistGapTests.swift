import Foundation
import Testing

@testable import ExcubiaCore

/// The File Monitor gaps listed in feeds/README.md: new files, unreadable
/// folders, and binary plists.
@Suite(.serialized) struct WatchlistGapTests {
    private func run(
        _ entry: WatchlistEntry, prior: WatchlistCheckState = WatchlistCheckState()
    ) -> (state: WatchlistCheckState, findings: [WatchlistFinding]) {
        var findings: [WatchlistFinding] = []
        let state = WatchlistChecker.checkEntry(entry, prior: prior) { findings.append($0) }
        return (state, findings)
    }

    private func makeTempDir() throws -> URL {
        let url = FileManager.default.temporaryDirectory
            .appendingPathComponent("excubia-gaps-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        return url
    }

    // MARK: onNewFile

    @Test func firstCheckIsABaselineThenNewFilesAlert() throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        try Data("a".utf8).write(to: dir.appendingPathComponent("existing.plist"))
        let entry = WatchlistEntry(
            target: dir.path + "/*.plist", label: "agents", alertConditions: [.onNewFile])

        let first = run(entry)
        #expect(first.findings.allSatisfy { !$0.isAlert })
        #expect(first.findings.first?.isNew == nil)
        #expect(first.state.knownPaths == [dir.appendingPathComponent("existing.plist").path])

        try Data("b".utf8).write(to: dir.appendingPathComponent("dropped.plist"))
        let second = run(entry, prior: first.state)
        let alerts = second.findings.filter(\.isAlert)
        #expect(alerts.map(\.path) == [dir.appendingPathComponent("dropped.plist").path])
        #expect(alerts.first?.reasons.contains("new") == true)
        #expect(second.findings.first { $0.path.hasSuffix("existing.plist") }?.isNew == false)

        // Third check: the dropped file is known now, so it no longer alerts.
        let third = run(entry, prior: second.state)
        #expect(third.findings.allSatisfy { !$0.isAlert })
    }

    @Test func filesUnderAPreviouslyUnreadableFolderAreNotNew() throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let locked = dir.appendingPathComponent("locked")
        try FileManager.default.createDirectory(at: locked, withIntermediateDirectories: true)
        try Data("x".utf8).write(to: locked.appendingPathComponent("old.plist"))
        let entry = WatchlistEntry(
            target: dir.path, label: "tree", recursive: true, alertConditions: [.onNewFile])

        try FileManager.default.setAttributes([.posixPermissions: 0o000], ofItemAtPath: locked.path)
        let first = run(entry)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: locked.path)
        #expect(first.state.unreadableFolders == [locked.path], "got \(String(describing: first.state.unreadableFolders)) findings \(first.findings.map(\.reasons))")

        // Now readable (as after granting Full Disk Access): not an alert.
        let second = run(entry, prior: first.state)
        #expect(second.findings.allSatisfy { !$0.isAlert })
    }

    @Test func unknownConditionsFromNewerFeedsAreSkippedNotFatal() throws {
        let json = #"""
            {"version": 1, "entries": [
              {"target": "/a", "alertConditions": ["onNewFile", "onSomethingFromTheFuture"]},
              {"target": "/b", "alertConditions": ["onSomethingFromTheFuture"]}
            ]}
            """#
        let file = try WatchlistStore.decoder().decode(WatchlistFile.self, from: Data(json.utf8))
        #expect(file.entries[0].alertConditions == [.onNewFile])
        // Nothing known: fall back to the shape-based default.
        #expect(file.entries[1].alertConditions == [.onPresence])
    }

    @Test func stateFromOlderVersionsStillLoads() throws {
        let json = #"{"baselineHashes": {}, "findings": [{"id": "6E1A2B3C-0000-4000-8000-000000000001", "path": "/p", "exists": true, "matchedPatterns": [], "isAlert": false}]}"#
        let state = try WatchlistStore.decoder().decode(WatchlistCheckState.self, from: Data(json.utf8))
        #expect(state.knownPaths == nil)
        #expect(state.findings.first?.isNew == nil)
    }

    // MARK: Unreadable folders

    @Test func unreadableGlobBaseIsReportedNotSilent() throws {
        let dir = try makeTempDir()
        defer {
            try? FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: dir.path)
            try? FileManager.default.removeItem(at: dir)
        }
        try Data("x".utf8).write(to: dir.appendingPathComponent("hidden.plist"))
        try FileManager.default.setAttributes([.posixPermissions: 0o000], ofItemAtPath: dir.path)

        let (_, findings) = run(WatchlistEntry(target: dir.path + "/*.plist", label: "locked"))
        #expect(findings.count == 1)
        #expect(findings[0].isProblem == true)
        #expect(!findings[0].isAlert)
        #expect(findings[0].reasons.first?.contains("couldn't list this folder") == true)
    }

    @Test func missingGlobBaseStaysSilent() {
        let (_, findings) = run(WatchlistEntry(
            target: "/nonexistent-\(UUID().uuidString)/*.plist", label: "absent"))
        #expect(findings.isEmpty)
    }

    @Test func emptyExistingFolderIsNotMissing() throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let (_, findings) = run(WatchlistEntry(
            target: dir.path, label: "empty", alertConditions: [.onAbsence]))
        #expect(findings.isEmpty)
    }

    // MARK: Binary plists

    @Test func binaryPlistContentIsScanned() throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let file = dir.appendingPathComponent("com.apple.loginwindow.plist")
        let plist: [String: Any] = ["LoginHook": "/Users/Shared/.hook.sh"]
        try PropertyListSerialization.data(fromPropertyList: plist, format: .binary, options: 0)
            .write(to: file)

        let (_, findings) = run(WatchlistEntry(
            target: file.path, label: "login hook", contentPatterns: ["<key>LoginHook</key>"]))
        #expect(findings.count == 1)
        #expect(findings[0].matchedPatterns == ["<key>LoginHook</key>"])
        #expect(findings[0].isAlert)
    }

    @Test func corruptBinaryPlistReportsAnError() throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let file = dir.appendingPathComponent("broken.plist")
        try Data("bplist00garbage".utf8).write(to: file)
        let (_, findings) = run(WatchlistEntry(
            target: file.path, label: "broken", contentPatterns: ["x"]))
        #expect(findings.first?.error == "unreadable binary plist — skipped content scan", "got \(findings.map(\.reasons))")
    }
}
