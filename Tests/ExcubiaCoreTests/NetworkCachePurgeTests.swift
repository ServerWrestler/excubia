import Foundation
import Testing

@testable import ExcubiaCore

@Suite struct NetworkCachePurgeTests {
    @Test func feedFetchesNeverUseADiskCache() {
        let configuration = WatchlistFetcher.session.configuration
        #expect(configuration.urlCache == nil)
        #expect(configuration.httpCookieStorage == nil)
        #expect(configuration.urlCredentialStorage == nil)
    }

    @Test func oldCacheIsDeletedOnce() throws {
        let fm = FileManager.default
        let dir = fm.temporaryDirectory.appendingPathComponent("excubia-cache-\(UUID().uuidString)")
        defer { try? fm.removeItem(at: dir) }
        try fm.createDirectory(at: dir.appendingPathComponent("fsCachedData"), withIntermediateDirectories: true)
        for name in ["Cache.db", "Cache.db-wal", "Cache.db-shm", "keep.txt"] {
            try Data("x".utf8).write(to: dir.appendingPathComponent(name))
        }
        let defaults = try #require(UserDefaults(suiteName: "excubia-purge-\(UUID().uuidString)"))

        let removed = NetworkCachePurge.runIfNeeded(defaults: defaults, directory: dir)
        #expect(Set(removed) == Set(NetworkCachePurge.names))
        #expect(fm.fileExists(atPath: dir.appendingPathComponent("keep.txt").path))
        #expect(defaults.bool(forKey: NetworkCachePurge.markerKey))

        // Once done, a new cache (e.g. from update checks) is left alone.
        try Data("x".utf8).write(to: dir.appendingPathComponent("Cache.db"))
        #expect(NetworkCachePurge.runIfNeeded(defaults: defaults, directory: dir).isEmpty)
        #expect(fm.fileExists(atPath: dir.appendingPathComponent("Cache.db").path))
    }
}
