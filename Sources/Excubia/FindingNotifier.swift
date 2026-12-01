import AppKit
import ExcubiaCore
import UserNotifications

/// Posts a macOS notification for each new finding, so a detection reaches
/// the user even when the menu bar is out of sight. Clicking one opens the
/// Detections pane.
///
/// Notifications need a real app bundle: `UNUserNotificationCenter` aborts
/// the process when there isn't one (`swift run`), so unbundled builds stay
/// silent. Permission is requested the first time there is something to say,
/// not at launch.
@MainActor
final class FindingNotifier: NSObject, UNUserNotificationCenterDelegate {
    /// Above this many new findings at once, post one summary instead.
    static let summaryThreshold = 3

    /// Set by the app once its windows exist: opens the Detections pane.
    var openDetections: (() -> Void)?

    private var center: UNUserNotificationCenter?

    override init() {
        super.init()
        // Check for a bundle identifier, not just a ".app" folder:
        // make-app.sh runs the binary inside a half-built bundle (no
        // Info.plist yet) to draw the icon, and the notification center
        // aborts without an identifier.
        if Bundle.main.bundleURL.pathExtension == "app", Bundle.main.bundleIdentifier != nil {
            let center = UNUserNotificationCenter.current()
            center.delegate = self
            self.center = center
        }
    }

    func post(_ findings: [Finding]) {
        guard let center, !findings.isEmpty else { return }
        let requests = Self.requests(for: findings)
        Task {
            let granted = (try? await center.requestAuthorization(options: [.alert, .sound])) ?? false
            guard granted else { return }
            for request in requests { try? await center.add(request) }
        }
    }

    static func requests(for findings: [Finding]) -> [UNNotificationRequest] {
        func request(id: String, title: String, body: String) -> UNNotificationRequest {
            let content = UNMutableNotificationContent()
            content.title = title
            content.body = body
            content.sound = .default
            content.interruptionLevel = .timeSensitive
            return UNNotificationRequest(identifier: id, content: content, trigger: nil)
        }
        if findings.count > summaryThreshold {
            let sources = Set(findings.map(\.source.label)).sorted().joined(separator: ", ")
            return [request(
                id: "excubia-summary-\(UUID().uuidString)",
                title: "Excubia: \(findings.count) new findings",
                body: "From \(sources). Click to review them in the Detections pane.")]
        }
        return findings.map {
            request(id: $0.id.uuidString, title: "Excubia: \($0.source.label) finding",
                body: $0.title)
        }
    }

    // MARK: - UNUserNotificationCenterDelegate

    /// Show the banner even while Excubia is the active app.
    nonisolated func userNotificationCenter(
        _ center: UNUserNotificationCenter, willPresent notification: UNNotification
    ) async -> UNNotificationPresentationOptions {
        [.banner, .list, .sound]
    }

    nonisolated func userNotificationCenter(
        _ center: UNUserNotificationCenter, didReceive response: UNNotificationResponse
    ) async {
        await MainActor.run {
            openDetections?()
            NSApplication.shared.activate()
        }
    }
}
