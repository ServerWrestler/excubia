import Foundation
import Testing
@testable import ExcubiaCore

// Real-shaped ndjson lines as emitted by `log show --style ndjson`.
private let sampleNDJSON = """
    {"timestamp":"2026-07-10 14:23:40.899000-0400","eventMessage":"Got an event in libXPP dylib","processImagePath":"/Library/Apple/System/Library/CoreServices/XProtect.app/Contents/XPCServices/XProtectBridgeService.xpc/Contents/MacOS/XProtectBridgeService","subsystem":"com.apple.XProtect","category":"behavior","messageType":"Debug"}
    not json at all
    {"timestamp":"2026-07-10 14:25:01.123456-0400","eventMessage":"malware detected: OSX.Trojan.Test","processImagePath":"/usr/libexec/XProtectService","subsystem":"com.apple.XProtect","category":"detection","messageType":"Error"}
    {"timestamp":"2026-07-10 14:26:02.000000-0400","eventMessage":"App gets first launch prompt because responsibility=1, assessment denied","processImagePath":"/usr/libexec/syspolicyd","subsystem":"com.apple.syspolicy.exec","category":"default","messageType":"Default"}
    {"timestamp":"bad-timestamp","eventMessage":"scan started for module TrojanHunter","processImagePath":"/Library/Apple/System/Library/CoreServices/XProtect.app/Contents/MacOS/XProtectRemediatorTrojanHunter","subsystem":"com.apple.XProtectFramework.PluginAPI","category":"scan","messageType":"Info"}
    {"eventMessage":null,"processImagePath":"/usr/libexec/XProtectService"}
    """

@Suite struct XProtectLogParserTests {
    @Test func parsesValidLinesAndSkipsJunk() {
        let entries = XProtectLogParser.parse(ndjson: sampleNDJSON)
        // 5 JSON lines, but one has a null eventMessage and one line isn't JSON.
        #expect(entries.count == 4)
    }

    @Test func extractsFields() throws {
        let entry = try #require(XProtectLogParser.parse(ndjson: sampleNDJSON).first)

        #expect(entry.process == "XProtectBridgeService")
        #expect(entry.subsystem == "com.apple.XProtect")
        #expect(entry.category == "behavior")
        #expect(entry.level == "Debug")
        #expect(entry.message == "Got an event in libXPP dylib")
        #expect(entry.date != nil)
    }

    @Test func parsesUnifiedLogTimestamps() throws {
        let entry = try #require(XProtectLogParser.parse(ndjson: sampleNDJSON).first)
        let date = try #require(entry.date)

        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = TimeZone(secondsFromGMT: -4 * 3600)!
        let parts = calendar.dateComponents([.year, .month, .day, .hour, .minute, .second], from: date)
        #expect(parts.year == 2026)
        #expect(parts.month == 7)
        #expect(parts.day == 10)
        #expect(parts.hour == 14)
        #expect(parts.minute == 23)
        #expect(parts.second == 40)
    }

    @Test func badTimestampYieldsNilDateNotDroppedEntry() {
        let entries = XProtectLogParser.parse(ndjson: sampleNDJSON)
        let scan = entries.first { $0.message.contains("scan started") }
        #expect(scan != nil)
        #expect(scan?.date == nil)
    }

    @Test func classifiesEntries() {
        let entries = XProtectLogParser.parse(ndjson: sampleNDJSON)
        let kinds = Dictionary(grouping: entries, by: \.kind)

        #expect(kinds[.detection]?.count == 1)
        #expect(kinds[.assessment]?.count == 1)
        #expect(kinds[.scan]?.count == 1)
        #expect(kinds[.activity]?.count == 1)
    }
}

@Suite struct DetectionClassifierTests {
    private func kind(_ message: String) -> XProtectLogEntry.Kind {
        XProtectLogEntry.Kind.classify(message)
    }

    @Test func threatNounsAreDetections() {
        #expect(kind("malware detected: OSX.Trojan.Test") == .detection)
        #expect(kind("Found adware component in bundle") == .detection)
        #expect(kind("file is infected") == .detection)
        #expect(kind("YARA rule matched") == .detection)
        #expect(kind("2 threats found during periodic scan") == .detection)
        #expect(kind("Detected XProtect.Adload variant") == .detection)
        #expect(kind("remediation succeeded for module DubRobber") == .detection)
    }

    @Test func allClearLanguageIsNotADetection() {
        #expect(kind("Scan finished: no threats detected") == .scan)
        #expect(kind("nothing detected in this run") == .activity)
        #expect(kind("0 threats found, scan complete") == .scan)
        #expect(kind("no malware present") == .activity)
    }

    @Test func bareDetectedDoesNotTrigger() {
        // The old substring heuristic flagged all of these.
        #expect(kind("no new updates detected") == .activity)
        #expect(kind("display change detected") == .activity)
        #expect(kind("XProtectRemediatorMRTv3 launched") == .activity)
    }

    @Test func otherKindsStillClassify() {
        #expect(kind("assessment denied for /tmp/app") == .assessment)
        #expect(kind("Gatekeeper policy check") == .assessment)
        #expect(kind("Timed scan starting with high priority") == .scan)
        #expect(kind("xpc connection invalidated") == .activity)
    }
}

/// XProtect Remediator result reports, in the exact shape seen on real Macs
/// (this project's development Mac for the clean results; published logs for
/// the threat results, see docs/development.md).
@Suite struct RemediatorReportTests {
    private func kind(_ message: String) -> XProtectLogEntry.Kind {
        XProtectLogEntry.Kind.classify(message)
    }

    @Test func cleanResultIsScanActivityNotADetection() {
        #expect(kind(#"{"status_message":"NoThreatDetected","status_code":20,"caused_by":[],"execution_duration":9.59634780883789e-05}"#) == .scan)
        #expect(kind(#"{"caused_by":[],"status_code":20,"status_message":"NoThreatDetected"}"#) == .scan)
    }

    @Test func threatResultIsADetection() {
        // Shape from a BadGacha detection posted on Apple's developer forums.
        #expect(kind(#"{"status_message":"ThreatDetected","execution_duration":3.3020973205566406e-05,"status_code":21,"caused_by":[]}"#) == .detection)
        #expect(kind(#"{"caused_by":[],"status_code":21}"#) == .detection)
        #expect(kind(#"{"status_message":"ThreatDetected"}"#) == .detection)
    }

    @Test func remediationResultsAreDetections() {
        #expect(kind(#"{"status_message":"FailedToRemediate","status_code":24}"#) == .detection)
        #expect(kind(#"{"status_message":"RemediationSucceeded","status_code":22}"#) == .detection)
    }

    @Test func scanProblemsAreNotDetections() {
        #expect(kind(#"{"caused_by":[],"status_message":"PluginCanceled","status_code":30}"#) == .scan)
        #expect(kind(#"{"caused_by":[],"status_message":"BadPluginServiceSignature","status_code":31}"#) == .scan)
        #expect(kind(#"{"caused_by":[],"status_message":"Unknown","status_code":31}"#) == .scan)
    }

    @Test func camelCasePlainTextIsCaughtToo() {
        #expect(kind("BadGacha ThreatDetected") == .detection)
        #expect(kind("Pirrit NoThreatDetected status_code 20") != .detection)
    }

    @Test func nonReportMessagesAreUntouched() {
        #expect(RemediatorReport(message: "http_status_code=200") == nil)
        #expect(RemediatorReport(message: "XProtectRemediatorMRTv3 launched") == nil)
    }
}
