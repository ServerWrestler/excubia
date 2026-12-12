import Foundation

/// Versions 1.8.0 to 1.10.0 fetched feeds through the shared URL cache,
/// which saved each request, including the license key in its Authorization
/// header, and private feeds in Excubia's Caches folder. Feeds no longer use
/// a cache; this deletes what those versions left, once, at launch and
/// before anything opens the cache.
public enum NetworkCachePurge {
    public static let markerKey = "purgedFeedNetworkCache"

    /// Excubia's own cache folder, the one URLCache.shared uses.
    public static var defaultDirectory: URL {
        FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask)[0]
            .appendingPathComponent(Bundle.main.bundleIdentifier ?? ProcessInfo.processInfo.processName)
    }

    /// The cache database, its journal files, and the large-response folder.
    static let names = ["Cache.db", "Cache.db-wal", "Cache.db-shm", "fsCachedData"]

    /// Returns the names it deleted.
    @discardableResult
    public static func runIfNeeded(
        defaults: UserDefaults = .standard, directory: URL = defaultDirectory
    ) -> [String] {
        guard !defaults.bool(forKey: markerKey) else { return [] }
        var removed: [String] = []
        for name in names {
            let url = directory.appendingPathComponent(name)
            guard FileManager.default.fileExists(atPath: url.path) else { continue }
            if (try? FileManager.default.removeItem(at: url)) != nil { removed.append(name) }
        }
        // Mark done only once nothing is left, so a failure retries next launch.
        if names.allSatisfy({ !FileManager.default.fileExists(atPath: directory.appendingPathComponent($0).path) }) {
            defaults.set(true, forKey: markerKey)
        }
        return removed
    }
}
