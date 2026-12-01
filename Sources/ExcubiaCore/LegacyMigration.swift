import Foundation

/// One-time carry-over from the app's former name, xVigil (renamed to
/// Excubia in December 2026). The bundle identifier changed from
/// `io.github.serverwrestler.xVigil` to `io.github.serverwrestler.excubia`,
/// which gives the app a fresh preferences domain, and the data folder moved
/// from `Application Support/xVigil` to `Application Support/Excubia`.
///
/// Copies, never moves: the old preferences and folder stay as they were, so
/// going back to an xVigil build loses nothing. Values already present under
/// the new name win, and the copy runs once (a marker key records it).
/// Permissions granted to xVigil (Full Disk Access, the login item) are tied
/// to the old identity and cannot be carried over; users grant them again.
public enum LegacyMigration {
    /// Preference domains xVigil wrote to: the bundled app's identifier, and
    /// the executable name `swift run` builds fall back to.
    public static let legacyDefaultsDomains = ["io.github.serverwrestler.xVigil", "xVigil"]
    public static let markerKey = "migratedFromXVigil"

    public static var legacyDataDirectory: URL {
        FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Application Support/xVigil")
    }

    public struct Result: Equatable, Sendable {
        public var copiedDefaultsKeys: [String] = []
        public var copiedDataDirectory = false
        public var alreadyDone = false
    }

    @discardableResult
    public static func runIfNeeded(
        defaults: UserDefaults = .standard,
        legacyDomains: [String] = legacyDefaultsDomains,
        legacyDirectory: URL = legacyDataDirectory,
        newDirectory: URL = WatchlistStore.defaultDirectory
    ) -> Result {
        var result = Result()
        guard !defaults.bool(forKey: markerKey) else {
            result.alreadyDone = true
            return result
        }

        for domain in legacyDomains {
            guard let old = defaults.persistentDomain(forName: domain) else { continue }
            for (key, value) in old.sorted(by: { $0.key < $1.key })
            where defaults.object(forKey: key) == nil {
                defaults.set(value, forKey: key)
                result.copiedDefaultsKeys.append(key)
            }
        }

        let fm = FileManager.default
        var isDir: ObjCBool = false
        if fm.fileExists(atPath: legacyDirectory.path, isDirectory: &isDir), isDir.boolValue,
            !fm.fileExists(atPath: newDirectory.path)
        {
            do {
                try fm.createDirectory(
                    at: newDirectory.deletingLastPathComponent(),
                    withIntermediateDirectories: true)
                try fm.copyItem(at: legacyDirectory, to: newDirectory)
                result.copiedDataDirectory = true
            } catch {
                // Leave the marker unset so the next launch retries.
                return result
            }
        }

        defaults.set(true, forKey: markerKey)
        return result
    }
}
