import Foundation
import Testing

@testable import ExcubiaCore

@Suite struct FindingsStateTests {
    let now = Date(timeIntervalSinceReferenceDate: 820_000_000)

    func detection(_ message: String, minutesAgo: Double = 0) -> Finding {
        Finding(detection: XProtectLogEntry(
            date: now.addingTimeInterval(-minutesAgo * 60), process: "XProtectRemediatorBadGacha",
            subsystem: nil, category: nil, level: nil, message: message))
    }

    func threat(_ path: String) -> Finding {
        Finding(source: .scan, date: now, title: "Eicar-Signature", detail: path, path: path)
    }

    @Test func findingIDsAreStableAcrossRebuilds() {
        #expect(threat("/a").id == threat("/a").id)
        #expect(threat("/a").id != threat("/b").id)
        #expect(detection("x").id == detection("x").id)
    }

    @Test func remediatorDetectionsGetAReadableTitle() {
        let finding = detection(#"{"status_message":"ThreatDetected","status_code":21}"#)
        #expect(finding.title == "XProtect Remediator (BadGacha): ThreatDetected")
    }

    @Test func sweepsAccumulateAndOnlyNewFindingsNotify() {
        var state = FindingsState()
        let first = detection("malware one", minutesAgo: 60)
        #expect(state.mergeSweep([first], now: now) == [first])
        // Same line re-read by the next sweep: kept, not re-notified.
        let second = detection("malware two")
        #expect(state.mergeSweep([first, second], now: now) == [second])
        // A later sweep no longer sees either (24h window passed): both stay.
        #expect(state.mergeSweep([], now: now.addingTimeInterval(2 * 86_400)).isEmpty)
        #expect(state.visible.count == 2)
    }

    @Test func dismissedDetectionsStayDismissedThenArePruned() {
        var state = FindingsState()
        let old = detection("malware", minutesAgo: 10)
        state.mergeSweep([old], now: now)
        state.dismiss(old, now: now)
        #expect(state.visible.isEmpty)
        #expect(state.dismissedCount == 1)
        // Re-read by the next sweep: still dismissed, no notification.
        #expect(state.mergeSweep([old], now: now).isEmpty)
        #expect(state.visible.isEmpty)
        // Past retention it is forgotten entirely.
        state.prune(now: now.addingTimeInterval(FindingsState.xprotectRetention + 3600))
        #expect(state.xprotect.isEmpty)
        #expect(state.dismissed.isEmpty)
    }

    @Test func scanDismissalHoldsWhileTheThreatPersists() {
        var state = FindingsState()
        let hit = threat("/Users/x/Downloads/bad.zip")
        #expect(state.replace(.scan, with: [hit], passComplete: true, now: now) == [hit])
        state.dismiss(hit, now: now)

        // Next scan: list is emptied at the start, an XProtect sweep runs
        // meanwhile, then the same threat is found again.
        state.replace(.scan, with: [], now: now)
        state.mergeSweep([], now: now)
        #expect(state.replace(.scan, with: [hit], passComplete: true, now: now).isEmpty)
        #expect(state.visible.isEmpty)

        // A complete clean scan forgets it; if it comes back, it's news.
        state.replace(.scan, with: [], passComplete: true, now: now)
        #expect(state.replace(.scan, with: [hit], passComplete: true, now: now) == [hit])
        #expect(state.visible == [hit])
    }

    @Test func cancelledPassKeepsDismissals() {
        var state = FindingsState()
        let hit = threat("/a")
        state.replace(.scan, with: [hit], passComplete: true, now: now)
        state.dismiss(hit, now: now)
        state.replace(.scan, with: [], passComplete: false, now: now)
        #expect(state.replace(.scan, with: [hit], now: now).isEmpty)
        #expect(state.visible.isEmpty)
    }

    @Test func removingAWatchlistEntryWithdrawsItsAlerts() {
        var state = FindingsState()
        let entry = UUID()
        let alert = Finding(source: .fileMonitor, date: now, title: "t", detail: "/p",
            watchlistEntryID: entry)
        state.replace(.fileMonitor, with: [alert], passComplete: true, now: now)
        state.removeFileMonitorFindings(forEntries: [entry])
        #expect(state.visible.isEmpty)
        #expect(state.notified.isEmpty)
    }

    @Test func removingAFileForgetsItsFindings() {
        var state = FindingsState()
        let inside = threat("/Apps/Bad.app/Contents/MacOS/Bad")
        let similar = threat("/Apps/Bad.app.zip")
        state.replace(.scan, with: [inside, similar], passComplete: true, now: now)
        state.forgetFindings(at: "/Apps/Bad.app")
        #expect(state.visible == [similar])
        // Restored and found again: news, so it notifies.
        #expect(state.replace(.scan, with: [inside, similar], passComplete: true, now: now) == [inside])
    }

    @Test func xprotectFindingsAreCapped() {
        var state = FindingsState()
        let many = (0..<(FindingsState.maxXProtectFindings + 10)).map {
            detection("malware \($0)", minutesAgo: Double($0))
        }
        state.mergeSweep(many, now: now)
        #expect(state.xprotect.count == FindingsState.maxXProtectFindings)
        // The newest are kept.
        #expect(state.xprotect.contains { $0.title == "malware 0" })
    }

    @Test func storeRoundTrips() throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("excubia-findings-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: dir) }
        let store = FindingsStore(directory: dir)
        #expect(try store.load() == FindingsState())

        var state = FindingsState()
        state.mergeSweep([detection("malware")], now: now)
        state.replace(.scan, with: [threat("/a")], passComplete: true, now: now)
        state.dismiss(threat("/a"), now: now)
        try store.save(state)
        #expect(try store.load() == state)

        try Data("garbage".utf8).write(to: store.url)
        #expect(throws: (any Error).self) { try store.load() }
    }
}
