import Foundation
import Testing

@testable import ExcubiaCore

@Suite struct LegacyMigrationTests {
    private struct Fixture {
        let defaults: UserDefaults
        let suite: String
        let legacyDomain: String
        let root: URL
        var oldDir: URL { root.appendingPathComponent("xVigil") }
        var newDir: URL { root.appendingPathComponent("Excubia") }

        init() throws {
            suite = "excubia-migration-test-\(UUID().uuidString)"
            legacyDomain = "excubia-migration-legacy-\(UUID().uuidString)"
            defaults = UserDefaults(suiteName: suite)!
            root = FileManager.default.temporaryDirectory
                .appendingPathComponent("excubia-migration-\(UUID().uuidString)")
            try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        }

        func run() -> LegacyMigration.Result {
            LegacyMigration.runIfNeeded(
                defaults: defaults, legacyDomains: [legacyDomain],
                legacyDirectory: oldDir, newDirectory: newDir)
        }

        func cleanUp() {
            defaults.removePersistentDomain(forName: suite)
            defaults.removePersistentDomain(forName: legacyDomain)
            try? FileManager.default.removeItem(at: root)
        }
    }

    @Test func copiesDefaultsAndDataOnce() throws {
        let f = try Fixture()
        defer { f.cleanUp() }
        f.defaults.setPersistentDomain(
            ["scanPaths": ["/tmp/a"], "updateCheckFrequency": "daily"], forName: f.legacyDomain)
        try FileManager.default.createDirectory(at: f.oldDir, withIntermediateDirectories: true)
        try Data("{\"version\":1,\"entries\":[]}".utf8)
            .write(to: f.oldDir.appendingPathComponent("watchlist.json"))

        let first = f.run()
        #expect(first.copiedDefaultsKeys == ["scanPaths", "updateCheckFrequency"])
        #expect(first.copiedDataDirectory)
        #expect(f.defaults.string(forKey: "updateCheckFrequency") == "daily")
        #expect(FileManager.default.fileExists(
            atPath: f.newDir.appendingPathComponent("watchlist.json").path))
        // Copy, not move: the old folder is untouched.
        #expect(FileManager.default.fileExists(
            atPath: f.oldDir.appendingPathComponent("watchlist.json").path))

        let second = f.run()
        #expect(second.alreadyDone)
        #expect(second.copiedDefaultsKeys.isEmpty)
    }

    @Test func existingNewValuesWin() throws {
        let f = try Fixture()
        defer { f.cleanUp() }
        f.defaults.setPersistentDomain(["updateCheckFrequency": "daily"], forName: f.legacyDomain)
        f.defaults.set("monthly", forKey: "updateCheckFrequency")
        try FileManager.default.createDirectory(at: f.oldDir, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: f.newDir, withIntermediateDirectories: true)

        let result = f.run()
        #expect(result.copiedDefaultsKeys.isEmpty)
        #expect(!result.copiedDataDirectory)
        #expect(f.defaults.string(forKey: "updateCheckFrequency") == "monthly")
    }

    @Test func nothingToMigrateStillMarksDone() throws {
        let f = try Fixture()
        defer { f.cleanUp() }
        let result = f.run()
        #expect(result == LegacyMigration.Result())
        #expect(f.defaults.bool(forKey: LegacyMigration.markerKey))
    }
}
