import AppKit
import SwiftUI
import ExcubiaCore
import ExcubiaRemoval

/// "Remove…" for a scan finding: checks the file, asks, then moves it to
/// Removed Items.
struct RemoveFindingButton: View {
    let finding: Finding
    let removal: RemovalController

    @State private var plan: RemovalPlan?
    @State private var confirming = false
    @State private var problem: RemovalError?
    @State private var showingProblem = false

    var body: some View {
        Button("Remove…") {
            Task {
                switch await removal.plan(for: finding) {
                case .success(let ready):
                    plan = ready
                    confirming = true
                case .failure(let error):
                    show(error)
                }
            }
        }
        .disabled(removal.isWorking)
        .alert(
            plan.map { "Remove “\($0.name)”?" } ?? "", isPresented: $confirming, presenting: plan
        ) { plan in
            Button("Remove", role: .destructive) {
                Task {
                    if let error = await removal.remove(plan, finding: finding) { show(error) }
                }
            }
            Button("Cancel", role: .cancel) {}
        } message: { plan in
            Text((plan.isApp
                ? "The flagged file is inside this app, so the whole app will be removed. "
                    + "If it's open, Excubia quits it and unsaved work is lost.\n\n"
                : "")
                + "\(plan.target.path)\n\nYou can restore it from Removed Items.")
        }
        .alert("Couldn't remove the file", isPresented: $showingProblem, presenting: problem) { _ in
            if let path = finding.path, FileManager.default.fileExists(atPath: path) {
                Button("Show in Finder") {
                    NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: path)])
                }
            }
            Button("OK", role: .cancel) {}
        } message: { error in
            Text(error.localizedDescription)
        }
    }

    private func show(_ error: RemovalError) {
        problem = error
        showingProblem = true
    }
}

struct RemovedItemsView: View {
    let removal: RemovalController

    @State private var restoring: RemovedItem?
    @State private var deleting: RemovedItem?
    @State private var problem: String?

    var body: some View {
        List {
            if removal.items.isEmpty && removal.unreadable.isEmpty {
                Text("Files you remove appear here. You can restore them or delete them permanently.")
                    .font(.callout)
                    .foregroundStyle(.secondary)
            }
            ForEach(removal.items) { item in row(item) }
            ForEach(removal.unreadable, id: \.self) { folder in
                HStack {
                    Label("An item's details can't be read", systemImage: "exclamationmark.triangle")
                        .foregroundStyle(.orange)
                    Spacer()
                    Button("Show in Finder") {
                        NSWorkspace.shared.activateFileViewerSelecting([folder])
                    }
                }
            }
        }
        .task { await removal.refresh() }
        .alert("Restore “\(restoring?.name ?? "")”?", isPresented: isSet($restoring), presenting: restoring) { item in
            Button("Restore") { run { await removal.restore(item) } }
            Button("Cancel", role: .cancel) {}
        } message: { item in
            Text("It was flagged as \(item.reason). It goes back to:\n\n\(item.originalPath)")
        }
        .alert("Delete “\(deleting?.name ?? "")” permanently?", isPresented: isSet($deleting), presenting: deleting) { item in
            Button("Delete", role: .destructive) { run { await removal.delete(item) } }
            Button("Cancel", role: .cancel) {}
        } message: { _ in
            Text("You can't undo this.")
        }
        .alert("That didn't work", isPresented: isSet($problem), presenting: problem) { _ in
            Button("OK", role: .cancel) {}
        } message: { Text($0) }
    }

    private func row(_ item: RemovedItem) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack {
                Image(systemName: item.isApp ? "app.dashed" : "doc")
                    .foregroundStyle(.secondary)
                Text(item.name).font(.body.weight(.medium)).lineLimit(1).truncationMode(.middle)
                Spacer()
                Text(item.removedAt, format: .dateTime.month(.abbreviated).day().hour().minute())
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            Text(item.reason).font(.caption).foregroundStyle(.red)
            Text(item.originalPath)
                .font(.caption.monospaced())
                .foregroundStyle(.secondary)
                .lineLimit(2)
                .truncationMode(.middle)
                .textSelection(.enabled)
            HStack {
                Button("Restore…") { restoring = item }
                Button("Delete…") { deleting = item }
            }
            .font(.caption)
            .disabled(removal.isWorking)
        }
        .padding(.vertical, 4)
    }

    private func run(_ action: @escaping () async -> RemovalError?) {
        Task { problem = await action()?.localizedDescription }
    }

    private func isSet<T>(_ value: Binding<T?>) -> Binding<Bool> {
        Binding(get: { value.wrappedValue != nil }, set: { if !$0 { value.wrappedValue = nil } })
    }
}
