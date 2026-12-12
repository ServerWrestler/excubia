import Foundation
import Testing

@testable import ExcubiaCore

@Suite struct ProblemReportTests {
    let versions = ProblemReport.Versions(excubia: "1.9.1", macOS: "macOS 27.2.1")
    let home = "/Users/x"

    @Test func contactsAcceptEmailAndHTTPSOnly() {
        #expect(ReportContact("mailto:fp@example.com") == .email("fp@example.com"))
        #expect(ReportContact(" fp@example.com ") == .email("fp@example.com"))
        #expect(ReportContact("https://example.com/report") == .webPage(URL(string: "https://example.com/report")!))
        #expect(ReportContact("http://example.com") == nil)
        #expect(ReportContact("javascript:alert(1)") == nil)
        #expect(ReportContact("mailto:a@b.com?bcc=x@y.com") == nil)
        #expect(ReportContact("not an address") == nil)
    }

    @Test func reportsGoToWhoeverCanFixThem() {
        let feedEntry = WatchlistEntry(target: "/x", label: "x", source: .remote(url: "https://f/feed.json"))
        let monitorAlert = Finding(source: .fileMonitor, date: nil, title: "t", detail: "/x",
            watchlistEntryID: feedEntry.id)
        let custom = ReportContact("mailto:fp@vendor.example")
        #expect(ProblemReport.destination(for: .falsePositive(monitorAlert, entry: feedEntry), feedContact: nil)
            == .email(ProblemReport.excubiaAddress))
        #expect(ProblemReport.destination(for: .falsePositive(monitorAlert, entry: feedEntry), feedContact: custom)
            == .email("fp@vendor.example"))
        let scan = Finding(source: .scan, date: nil, title: "Eicar", detail: "/a", path: "/a")
        #expect(ProblemReport.destination(for: .falsePositive(scan, entry: nil), feedContact: custom)
            == .webPage(ProblemReport.clamAVPage, name: "ClamAV"))
        let xprotect = Finding(source: .xprotect, date: nil, title: "x", detail: "x")
        guard case .nowhere = ProblemReport.destination(for: .falsePositive(xprotect, entry: nil), feedContact: custom)
        else { Issue.record("XProtect should have no destination"); return }
        #expect(ProblemReport.destination(for: .suggestion(feedEntry), feedContact: nil)
            == .email(ProblemReport.excubiaAddress))
    }

    @Test func homeFolderIsRedacted() {
        #expect(ProblemReport.redact("/Users/x/Downloads/a.zip", home: home) == "~/Downloads/a.zip")
        #expect(ProblemReport.redact("in \(home).", home: home) == "in ~.")
        #expect(ProblemReport.redact(home + ".old/x", home: home) == home + ".old/x")
        #expect(ProblemReport.redact("in /Users/x", home: home) == "in ~")
        #expect(ProblemReport.redact(home + "2/x", home: home) == home + "2/x")
        #expect(ProblemReport.redact("/Users/x/a and /Users/x/b", home: home + "/") == "~/a and ~/b")
    }

    @Test func falsePositiveReportCarriesTheFactsButNotTheHomeFolder() {
        let entry = WatchlistEntry(target: "~/Library/LaunchAgents/*.plist", label: "Agents",
            source: .remote(url: "https://example.com/feed.json"))
        let path = "/Users/x/Library/LaunchAgents/com.example.plist"
        let finding = Finding(source: .fileMonitor, date: nil, title: "Agents: matched",
            detail: path, path: path, watchlistEntryID: entry.id)
        let facts = ReportFileFacts(sha256: "abc123", bundleID: "com.example.app",
            signedBy: ["Developer ID Application: Example (TEAM123)", "Apple Root CA"],
            gatekeeper: "accepted, source=Notarized Developer ID")
        let report = ProblemReport.compose(.falsePositive(finding, entry: entry), facts: facts,
            versions: versions, home: home)
        #expect(report.subject == "Excubia false positive: Agents: matched")
        for expected in ["Flagged by: File Monitor", "Feed: https://example.com/feed.json",
            "Entry: Agents (\(entry.id.uuidString.lowercased()))",
            "File: ~/Library/LaunchAgents/com.example.plist", "SHA-256: abc123",
            "Bundle ID: com.example.app", "Signed by: Developer ID Application: Example (TEAM123)",
            "Gatekeeper: accepted, source=Notarized Developer ID", "Excubia 1.9.1, macOS 27.2.1"]
        {
            #expect(report.body.contains(expected), "missing \(expected)")
        }
        #expect(!report.body.contains("/Users/x/"))
        #expect(!report.body.contains("Apple Root CA"))
        #expect(!report.body.contains("Detail:"))  // same as the path
        #expect(report.body.hasPrefix(ProblemReport.notePrompt))
    }

    @Test func suggestionIsAFeedEntry() throws {
        let entry = WatchlistEntry(target: "/Users/x/Library/Thing", label: "Thing",
            notes: "Seen with adware", contentPatterns: ["evil"])
        let report = ProblemReport.compose(.suggestion(entry), facts: nil, versions: versions, home: home)
        #expect(report.subject == "Excubia feed suggestion: Thing")
        let json = try #require(report.body.range(of: "{").map { start in
            String(report.body[start.lowerBound...report.body.range(of: "}", options: .backwards)!.lowerBound])
        })
        let decoded = try WatchlistStore.decoder().decode(WatchlistEntry.self, from: Data(json.utf8))
        #expect(decoded.id == entry.id)
        #expect(decoded.target == "~/Library/Thing")
        #expect(decoded.contentPatterns == ["evil"])
        #expect(decoded.alertConditions == [.onMatch])
        #expect(!json.contains("source"))
    }

    @Test func suggestedFilesAndProblemReports() {
        let file = ProblemReport.compose(
            .suggestedFile(path: " /Users/x/Library/Thing ", reason: "Adware"),
            facts: nil, versions: versions, home: home)
        #expect(file.subject == "Excubia feed suggestion: ~/Library/Thing")
        #expect(file.body.contains("Path: ~/Library/Thing\nWhy it matters: Adware"))
        #expect(ProblemReport.destination(
            for: .suggestedFile(path: "", reason: ""), feedContact: ReportContact("fp@vendor.example"))
            == .email("fp@vendor.example"))

        let problem = ProblemReport.compose(.problem, facts: nil, versions: versions, home: home)
        #expect(problem.subject == "Excubia problem report")
        #expect(problem.body.hasPrefix("What happened:"))
        #expect(problem.body.hasSuffix("Excubia 1.9.1, macOS 27.2.1"))
        // Problems with Excubia itself never go to a feed's publisher.
        #expect(ProblemReport.destination(for: .problem, feedContact: ReportContact("fp@vendor.example"))
            == .email(ProblemReport.excubiaAddress))
    }

    @Test func mailtoKeepsSubjectAndBodyIntact() throws {
        let url = try #require(ProblemReport.mailtoURL(
            to: "reports@excubia.us", subject: "A + B & C", body: "line 1\nline 2 = ok?"))
        #expect(url.absoluteString.hasPrefix("mailto:reports@excubia.us?"))
        let items = try #require(URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems)
        #expect(items.first { $0.name == "subject" }?.value == "A + B & C")
        #expect(items.first { $0.name == "body" }?.value == "line 1\nline 2 = ok?")
        #expect(!url.absoluteString.contains("+"))
    }

    @Test func feedReportToIsReadLeniently() throws {
        let good = #"{"version": 1, "reportTo": "mailto:fp@example.com", "entries": [{"target": "/a"}]}"#
        #expect(try WatchlistFetcher.decode(Data(good.utf8)).reportTo.flatMap(ReportContact.init)
            == .email("fp@example.com"))
        let wrongType = #"{"version": 1, "reportTo": 42, "entries": [{"target": "/a"}]}"#
        let file = try WatchlistFetcher.decode(Data(wrongType.utf8))
        #expect(file.reportTo == nil)
        #expect(file.entries.count == 1)
    }

    @Test func filesInsideAnAppAreJudgedByTheApp() {
        #expect(ReportFileFacts.enclosingBundle(of: "/Applications/Bad.app/Contents/MacOS/Bad")
            == "/Applications/Bad.app")
        #expect(ReportFileFacts.enclosingBundle(of: "/Users/x/Downloads/a.zip") == nil)
    }

    @Test func factsForAPlainFile() throws {
        let file = FileManager.default.temporaryDirectory
            .appendingPathComponent("excubia-report-\(UUID().uuidString).txt")
        defer { try? FileManager.default.removeItem(at: file) }
        try Data("hello".utf8).write(to: file)
        let facts = ReportFileFacts.gather(path: file.path)
        #expect(facts.sha256 == "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824")
        #expect(facts.signatureNote == "not signed")
        #expect(facts.bundleID == nil)
    }
}
