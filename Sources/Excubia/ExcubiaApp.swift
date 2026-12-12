import AppKit
import ExcubiaCore
import SwiftUI

@main
struct ExcubiaApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate
    @State private var model: ExcubiaModel
    @State private var monitor: DetectionMonitor
    @State private var scanner: ScanController
    @State private var watchlist: WatchlistController
    @State private var updates: UpdateChecker
    @State private var dashboard: DashboardModel

    init() {
        // Before any controller reads its settings: bring over preferences
        // and the watchlist folder from the xVigil name, once.
        LegacyMigration.runIfNeeded()
        // Before anything touches the network: older versions cached the
        // feed license key there.
        NetworkCachePurge.runIfNeeded()
        _model = State(initialValue: ExcubiaModel())
        _updates = State(initialValue: UpdateChecker())
        let monitor = DetectionMonitor()
        let scanner = ScanController(monitor: monitor)
        let watchlist = WatchlistController(monitor: monitor)
        _monitor = State(initialValue: monitor)
        _scanner = State(initialValue: scanner)
        _watchlist = State(initialValue: watchlist)
        _dashboard = State(initialValue: DashboardModel(
            monitor: monitor, scanner: scanner, watchlist: watchlist))
    }

    /// Always suppressed in release. Debug builds honor EXCUBIA_UITEST, which
    /// opens the dashboard at launch so the real view layer can be exercised
    /// headlessly — the only way to catch view-level bugs like a `.task` that
    /// never re-runs, which no model-level test can see.
    private static var dashboardLaunchBehavior: SceneLaunchBehavior {
        #if DEBUG
            if ProcessInfo.processInfo.environment["EXCUBIA_UITEST"] != nil {
                return .presented
            }
        #endif
        return .suppressed
    }

    var body: some Scene {
        MenuBarExtra {
            MenuBarView(model: model, dashboard: dashboard, monitor: monitor, updates: updates)
        } label: {
            MenuBarLabel(
                monitor: monitor, scanner: scanner, watchlist: watchlist, updates: updates,
                dashboard: dashboard)
        }
        .menuBarExtraStyle(.window)

        Window("Excubia Malware Monitor", id: "dashboard") {
            DashboardView(model: dashboard, monitor: monitor, updates: updates)
        }
        .defaultSize(width: 960, height: 600)
        // Menu bar app: the dashboard opens on demand, not at launch.
        .defaultLaunchBehavior(Self.dashboardLaunchBehavior)
        .commands {
            // Show the programmatic icon (the same drawing as the Dock icon)
            // in the About panel. Running via `swift run` there is no bundle
            // .icns, so without this the panel falls back to a generic icon.
            CommandGroup(replacing: .appInfo) {
                Button("About Excubia Malware Monitor") {
                    NSApplication.shared.orderFrontStandardAboutPanel(options: [
                        .applicationIcon: AppIcon.image(size: 512),
                        .applicationName: "Excubia Malware Monitor",
                    ])
                }
            }
            // Help goes to the project page instead of the (nonexistent)
            // Apple Help book.
            CommandGroup(replacing: .help) {
                Button("Excubia Help") {
                    NSWorkspace.shared.open(
                        URL(string: "https://github.com/ServerWrestler/excubia")!)
                }
                Button("Report a Problem…") { ProblemReportMail.open() }
            }
        }
    }
}

/// The menu bar icon is the app's loudest surface: it flips to a red warning
/// shield whenever any finding is active, so a detection is visible without
/// opening anything.
private struct MenuBarLabel: View {
    let monitor: DetectionMonitor
    let scanner: ScanController
    let watchlist: WatchlistController
    let updates: UpdateChecker
    let dashboard: DashboardModel
    @Environment(\.openWindow) private var openWindow

    /// Red when something was found; an outlined warning shield when the
    /// XProtect sweep is failing, because then quiet isn't an all-clear.
    private var symbol: String {
        if monitor.count > 0 { return "exclamationmark.shield.fill" }
        if monitor.sweepError != nil { return "exclamationmark.shield" }
        return "shield.lefthalf.filled"
    }

    var body: some View {
        Image(systemName: symbol)
            .foregroundStyle(monitor.count > 0 ? .red : .primary)
            .onAppear {
                // The label lives as long as the app, so it can hand the
                // notifier a way to open the dashboard on click.
                monitor.notifier.openDetections = { [dashboard, openWindow] in
                    dashboard.section = .detections
                    openWindow(id: "dashboard")
                }
                monitor.start()
                scanner.start()
                watchlist.start()
                updates.start()
            }
    }
}

final class AppDelegate: NSObject, NSApplicationDelegate {
    func applicationDidFinishLaunching(_ notification: Notification) {
        // Build-time hook: make-app.sh runs the binary with this env var to
        // dump the programmatic icon as a PNG for the bundle's .icns.
        if let iconPath = ProcessInfo.processInfo.environment["EXCUBIA_DUMP_ICON"] {
            AppIcon.writePNG(to: iconPath)
            exit(0)
        }
        // Menu-bar app: start without a Dock icon; DockPresence adds one
        // while the dashboard window is open. The explicit policy matters
        // because `swift run` launches us without a bundle Info.plist.
        NSApp.setActivationPolicy(.accessory)
        NSApp.applicationIconImage = AppIcon.image(size: 512)
    }
}

/// The Dock icon appears while the dashboard is open (like System Settings
/// panes from menu bar apps) and disappears when it closes, keeping the app
/// menu-bar-native the rest of the time.
@MainActor
enum DockPresence {
    /// Drawn once; re-applied on every open.
    private static let icon = AppIcon.image(size: 512)

    static func dashboardOpened() {
        NSApp.setActivationPolicy(.regular)
        // Assigned AFTER the policy switch on purpose. An icon set while the
        // app was still .accessory is dropped when it becomes a regular app,
        // leaving the generic "exec" icon for unbundled `swift run` builds.
        // (Bundled apps also get theirs from the .icns.)
        NSApp.applicationIconImage = icon
        NSApp.activate()
    }

    static func dashboardClosed() {
        NSApp.setActivationPolicy(.accessory)
    }
}
