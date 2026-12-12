import AppKit
import SwiftUI
import ExcubiaCore

struct ReportRequest: Identifiable {
    let id = UUID()
    let topic: ReportTopic
}

/// Shows exactly what a report will say and where it goes. Nothing is sent
/// from here: email opens in the user's mail app, web forms in the browser.
struct ReportSheet: View {
    let request: ReportRequest
    let feedContact: ReportContact?
    @Environment(\.dismiss) private var dismiss
    @State private var subject = ""
    @State private var text = ""
    @State private var loading = true
    @State private var status: String?
    @State private var suggestedPath = ""
    @State private var suggestedReason = ""

    private var isFileSuggestion: Bool {
        if case .suggestedFile = request.topic { true } else { false }
    }

    private var destination: ReportDestination {
        ProblemReport.destination(for: request.topic, feedContact: feedContact)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(title).font(.headline)
            Text(explanation)
                .font(.callout)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            if isFileSuggestion {
                Form {
                    TextField("Path", text: $suggestedPath, prompt: Text("~/Library/Application Support/Example"))
                        .font(.callout.monospaced())
                    TextField("Why it matters", text: $suggestedReason,
                        prompt: Text("For example, adware that comes back after removal"), axis: .vertical)
                        .lineLimit(2...4)
                }
                .formStyle(.grouped)
                .frame(height: 140)
                .onChange(of: suggestedPath) { updateSuggestion() }
                .onChange(of: suggestedReason) { updateSuggestion() }
            }
            if loading {
                ProgressView("Reading the file…")
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                TextEditor(text: $text)
                    .font(.callout.monospaced())
                    .disabled(isFileSuggestion)
                    .scrollContentBackground(.hidden)
                    .padding(6)
                    .background(.background, in: RoundedRectangle(cornerRadius: 6))
                    .overlay(RoundedRectangle(cornerRadius: 6).stroke(.quaternary))
            }
            Text("You can edit the report. Only this text is shared, with your home folder shown as ~. The file itself is never attached.")
                .font(.caption)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            HStack {
                if let status {
                    Text(status).font(.caption).foregroundStyle(.secondary)
                }
                Spacer()
                Button("Cancel") { dismiss() }
                    .keyboardShortcut(.cancelAction)
                Button("Copy report") {
                    copy()
                    status = "Copied."
                }
                .disabled(loading)
                primaryButton
            }
        }
        .padding()
        .frame(width: 620, height: 540)
        .task { await compose() }
    }

    private var title: String {
        switch request.topic {
        case .falsePositive: "Report a false positive"
        case .suggestion: "Suggest an entry for the feed"
        case .suggestedFile: "Suggest a file to watch"
        case .problem: "Report a problem"
        }
    }

    private var explanation: String {
        switch destination {
        case .email(let address):
            "Opens a new email to \(address) in your mail app. Nothing is sent until you send it there."
        case .webPage(let url, let name) where url == ProblemReport.clamAVPage:
            "ClamAV takes false positives through a form on \(name)'s website. Excubia copies this report so you can paste it there. The form also asks for the file: upload it only if it holds nothing private."
        case .webPage(_, let name):
            "This feed takes reports on \(name). Excubia copies this report so you can paste it there."
        case .nowhere(let reason):
            reason
        }
    }

    @ViewBuilder
    private var primaryButton: some View {
        switch destination {
        case .email(let address):
            Button("Open in Mail") {
                if let url = ProblemReport.mailtoURL(to: address, subject: subject, body: text),
                    NSWorkspace.shared.open(url)
                {
                    dismiss()
                } else {
                    copy()
                    status = "No mail app opened. The report is copied: email it to \(address)."
                }
            }
            .keyboardShortcut(.defaultAction)
            .disabled(loading || (isFileSuggestion && suggestedPath.trimmingCharacters(in: .whitespaces).isEmpty))
        case .webPage(let url, let name):
            Button("Copy and open \(name)") {
                copy()
                NSWorkspace.shared.open(url)
                dismiss()
            }
            .keyboardShortcut(.defaultAction)
            .disabled(loading)
        case .nowhere:
            EmptyView()
        }
    }

    private func copy() {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
    }

    private func compose() async {
        let topic = request.topic
        var path: String?
        if case .falsePositive(let finding, _) = topic { path = finding.path }
        let facts: ReportFileFacts? = if let path {
            await Task.detached(priority: .userInitiated) { ReportFileFacts.gather(path: path) }.value
        } else {
            nil
        }
        let report = ProblemReport.compose(topic, facts: facts, versions: .current)
        subject = report.subject
        text = report.body
        loading = false
    }

    private func updateSuggestion() {
        let report = ProblemReport.compose(
            .suggestedFile(path: suggestedPath, reason: suggestedReason), facts: nil,
            versions: .current)
        subject = report.subject
        text = report.body
    }
}

/// "Report false positive…" for a finding, unless it came from one of the
/// user's own File Monitor entries (they can just edit those).
struct ReportFalsePositiveButton: View {
    let finding: Finding
    let watchlist: WatchlistController
    @State private var request: ReportRequest?

    var body: some View {
        let entry = watchlist.entry(withID: finding.watchlistEntryID)
        if finding.source != .fileMonitor || entry.map({ !$0.source.isLocal }) == true {
            Button("Report false positive…") {
                request = ReportRequest(topic: .falsePositive(finding, entry: entry))
            }
            .sheet(item: $request) { request in
                ReportSheet(request: request, feedContact: watchlist.feedContact)
            }
        }
    }
}

/// Help ▸ Report a Problem…: a new email to the Excubia project, with
/// versions filled in. The user writes and sends it from their mail app.
@MainActor
enum ProblemReportMail {
    static func open() {
        let report = ProblemReport.compose(.problem, facts: nil, versions: .current)
        if let url = ProblemReport.mailtoURL(
            to: ProblemReport.excubiaAddress, subject: report.subject, body: report.body),
            NSWorkspace.shared.open(url)
        {
            return
        }
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(report.body, forType: .string)
        let alert = NSAlert()
        alert.messageText = "No mail app opened"
        alert.informativeText = "Email your report to \(ProblemReport.excubiaAddress). A template is copied, ready to paste."
        alert.runModal()
    }
}
