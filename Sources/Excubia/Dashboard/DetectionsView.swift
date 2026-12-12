import SwiftUI
import ExcubiaCore

struct DetectionsListView: View {
    @Bindable var model: DashboardModel
    let monitor: DetectionMonitor

    var body: some View {
        VStack(spacing: 0) {
            header
            Divider()
            if let error = monitor.sweepError {
                problemBanner(
                    "Couldn't read the XProtect logs",
                    detail: "XProtect detections may be missing until a sweep succeeds. "
                        + "Scan and File Monitor results are unaffected. (\(error))")
            }
            if let error = monitor.storeError {
                problemBanner("Saved findings problem", detail: error)
            }
            List(selection: $model.selectedFindingID) {
                if monitor.findings.isEmpty {
                    emptyState
                }
                ForEach(monitor.findings) { finding in
                    row(finding)
                        .tag(finding.id)
                        .contextMenu {
                            Button("Dismiss") { monitor.dismiss(finding) }
                        }
                }
            }
            if monitor.dismissedCount > 0 {
                Divider()
                HStack {
                    Text("\(monitor.dismissedCount) dismissed")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Spacer()
                    Button("Show again") { monitor.restoreDismissed() }
                        .font(.caption)
                        .buttonStyle(.borderless)
                }
                .padding(.horizontal, 10)
                .padding(.vertical, 6)
            }
        }
    }

    /// Green only when a sweep has actually succeeded. Before the first
    /// sweep, or while sweeps fail, quiet is not an all-clear.
    @ViewBuilder private var emptyState: some View {
        if monitor.sweepError != nil {
            Label("XProtect status unknown", systemImage: "questionmark.diamond")
                .foregroundStyle(.orange)
        } else if monitor.lastSweep == nil {
            Text(monitor.isSweeping
                ? "Sweeping the last 24h of XProtect logs…"
                : "XProtect logs not swept yet")
                .foregroundStyle(.secondary)
                .font(.caption)
        } else {
            Label("No detections", systemImage: "checkmark.shield")
                .foregroundStyle(.green)
        }
    }

    private func problemBanner(_ title: String, detail: String) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Label(title, systemImage: "exclamationmark.triangle.fill")
                .font(.callout.weight(.semibold))
            Text(detail)
                .font(.caption)
                .textSelection(.enabled)
        }
        .foregroundStyle(.orange)
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(8)
        .background(.orange.opacity(0.12))
    }

    private var header: some View {
        HStack {
            if monitor.count > 0 {
                Label("\(monitor.count) active finding\(monitor.count == 1 ? "" : "s")",
                    systemImage: "exclamationmark.triangle.fill")
                    .foregroundStyle(.red)
                    .font(.callout.weight(.semibold))
                Button("Dismiss all") { monitor.dismissAll() }
                    .font(.caption)
                    .buttonStyle(.borderless)
            } else {
                Text("XProtect detections, scan results and File Monitor alerts")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            Spacer()
            if monitor.isSweeping {
                ProgressView().controlSize(.small)
            } else {
                if let lastSweep = monitor.lastSweep {
                    Text("swept \(lastSweep, format: .dateTime.hour().minute())")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
                Button {
                    Task { await monitor.sweep() }
                } label: {
                    Image(systemName: "arrow.clockwise")
                }
                .buttonStyle(.borderless)
                .help("Sweep logs now")
            }
        }
        .padding(10)
    }

    private func row(_ finding: Finding) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            HStack {
                Image(systemName: "exclamationmark.shield.fill")
                    .foregroundStyle(.red)
                Text(finding.title)
                    .font(.body.weight(.medium))
                    .lineLimit(2)
                Spacer()
            }
            HStack(spacing: 6) {
                Text(finding.source.label)
                    .font(.caption2)
                    .padding(.horizontal, 5)
                    .padding(.vertical, 1)
                    .background(.red.opacity(0.15), in: Capsule())
                    .foregroundStyle(.red)
                if let date = finding.date {
                    Text(date, format: .dateTime.month(.abbreviated).day().hour().minute())
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
        }
        .padding(.vertical, 2)
    }
}

struct FindingDetailView: View {
    let finding: Finding
    let monitor: DetectionMonitor
    let removal: RemovalController
    let watchlist: WatchlistController

    var body: some View {
        Form {
            Section("Finding") {
                LabeledContent("Source", value: finding.source.label)
                if let date = finding.date {
                    LabeledContent("Date",
                        value: date.formatted(date: .abbreviated, time: .standard))
                }
                CopyableRow(label: "Summary", value: finding.title)
                Button("Dismiss") { monitor.dismiss(finding) }
                    .help("Hide this finding. Scan and File Monitor findings come back "
                        + "if a later complete pass finds them again after clearing.")
                ReportFalsePositiveButton(finding: finding, watchlist: watchlist)
            }
            Section("Detail") {
                Text(finding.detail)
                    .font(.callout.monospaced())
                    .textSelection(.enabled)
            }
            if let path = finding.path {
                Section("File") {
                    CopyableRow(label: "Path", value: path)
                    Button("Reveal in Finder") {
                        NSWorkspace.shared.activateFileViewerSelecting(
                            [URL(fileURLWithPath: path)])
                    }
                    if finding.source == .scan {
                        RemoveFindingButton(finding: finding, removal: removal)
                    }
                    Text(finding.source == .scan
                        ? "Scanners can be wrong. If you recognize this file, check it before removing it."
                        : "Excubia can't remove files found by File Monitor. Check the file before you change it.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
        }
        .formStyle(.grouped)
    }
}
