import Foundation
import Testing

@testable import ExcubiaCore
@testable import ExcubiaRemoval

@Suite struct ItemRemoverTests {
    let root: URL
    let remover: ItemRemover

    init() throws {
        let base = FileManager.default.temporaryDirectory
            .appendingPathComponent("excubia-removal-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: base, withIntermediateDirectories: true)
        root = URL(fileURLWithPath: try #require(ItemRemover.resolve(base.path)))
        remover = ItemRemover(
            holdingDirectory: root.appendingPathComponent("holding"),
            ownPaths: [root.appendingPathComponent("holding").path], quitTimeout: 2)
    }

    private func file(_ path: String, mode: Int = 0o755) throws -> URL {
        let url = root.appendingPathComponent(path)
        try FileManager.default.createDirectory(
            at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        try Data("bad".utf8).write(to: url)
        try FileManager.default.setAttributes([.posixPermissions: mode], ofItemAtPath: url.path)
        return url
    }

    private func plan(_ url: URL) throws -> RemovalPlan {
        try remover.plan(path: url.path, stamp: FileStamp.read(url.path))
    }

    private func mode(_ url: URL) throws -> Int? {
        try FileManager.default.attributesOfItem(atPath: url.path)[.posixPermissions] as? Int
    }

    private func exists(_ url: URL) -> Bool { FileManager.default.fileExists(atPath: url.path) }

    @Test func removesAndRestoresAFile() throws {
        defer { try? FileManager.default.removeItem(at: root) }
        let url = try file("Downloads/tool")
        let item = try remover.remove(plan(url), reason: "Eicar-Signature")
        #expect(!exists(url))
        #expect(remover.items().items.map(\.id) == [item.id])
        let held = remover.holdingDirectory.appendingPathComponent("\(item.id.uuidString)/item")
        #expect(try mode(held) == 0o644)  // can't be run

        // Its folder may be gone by the time it's restored.
        try FileManager.default.removeItem(at: url.deletingLastPathComponent())
        try remover.restore(item)
        #expect(try Data(contentsOf: url) == Data("bad".utf8))
        #expect(try mode(url) == 0o755)
        #expect(remover.items().items.isEmpty)
    }

    @Test func removesTheWholeApp() throws {
        defer { try? FileManager.default.removeItem(at: root) }
        let binary = try file("Bad.app/Contents/Helpers/Inner.app/Contents/MacOS/Inner")
        let plan = try plan(binary)
        #expect(plan.isApp && plan.name == "Bad.app")
        let item = try remover.remove(plan, reason: "x")
        #expect(!exists(root.appendingPathComponent("Bad.app")))
        try remover.restore(item)
        #expect(exists(binary))
        #expect(try mode(binary) == 0o755)
    }

    @Test func quitsARunningApp() throws {
        defer { try? FileManager.default.removeItem(at: root) }
        let binary = root.appendingPathComponent("Run.app/Contents/MacOS/Run")
        try FileManager.default.createDirectory(
            at: binary.deletingLastPathComponent(), withIntermediateDirectories: true)
        try FileManager.default.copyItem(atPath: "/bin/sleep", toPath: binary.path)
        let sign = try Process.run(
            URL(fileURLWithPath: "/usr/bin/codesign"), arguments: ["-f", "-s", "-", binary.path])
        sign.waitUntilExit()
        let process = try Process.run(binary, arguments: ["60"])
        _ = try remover.remove(plan(binary), reason: "x")
        process.waitUntilExit()
        #expect(process.terminationReason == .uncaughtSignal)
    }

    @Test func refusesAChangedReplacedOrMissingFile() throws {
        defer { try? FileManager.default.removeItem(at: root) }
        let url = try file("a")
        let confirmed = try plan(url)
        #expect(throws: RemovalError.changed) { try remover.plan(path: url.path, stamp: nil) }

        // Replaced while the confirmation was open.
        try FileManager.default.removeItem(at: url)
        try Data("my important file".utf8).write(to: url)
        #expect(throws: RemovalError.changed) { try remover.remove(confirmed, reason: "x") }
        #expect(exists(url))

        try FileManager.default.removeItem(at: url)
        #expect(throws: RemovalError.gone) { try remover.remove(confirmed, reason: "x") }
        #expect(remover.items().items.isEmpty)
    }

    @Test func refusesLinksAndProtectedPlaces() throws {
        defer { try? FileManager.default.removeItem(at: root) }
        let real = try file("real")
        let link = root.appendingPathComponent("link")
        try FileManager.default.createSymbolicLink(at: link, withDestinationURL: real)
        #expect(throws: RemovalError.notAFile) { try plan(link) }
        #expect(throws: RemovalError.notAFile) { try plan(root) }
        #expect(throws: RemovalError.systemFile) { try plan(URL(fileURLWithPath: "/bin/ls")) }
        #expect(throws: RemovalError.systemFile) { try plan(URL(fileURLWithPath: "/etc/hosts")) }

        // A linked folder is judged by where it really leads.
        let linkedFolder = root.appendingPathComponent("bin")
        try FileManager.default.createSymbolicLink(
            at: linkedFolder, withDestinationURL: URL(fileURLWithPath: "/bin"))
        #expect(throws: RemovalError.systemFile) { try plan(linkedFolder.appendingPathComponent("ls")) }

        #expect(throws: RemovalError.mail) { try plan(file("Library/Thunderbird/Profiles/x/INBOX")) }
        #expect(throws: RemovalError.library("My.photoslibrary")) {
            try plan(file("My.photoslibrary/originals/1.jpg"))
        }
        #expect(throws: RemovalError.excubiaFile) { try plan(file("holding/x/item")) }
    }

    @Test func restoreNeverReplacesAnything() throws {
        defer { try? FileManager.default.removeItem(at: root) }
        let url = try file("a")
        let item = try remover.remove(plan(url), reason: "x")
        try Data("new".utf8).write(to: url)
        #expect(throws: RemovalError.occupied(url.path)) { try remover.restore(item) }
        #expect(try Data(contentsOf: url) == Data("new".utf8))
        #expect(throws: (any Error).self) {
            try ItemRemover.move(
                remover.holdingDirectory.appendingPathComponent("\(item.id.uuidString)/item"), to: url)
        }
        #expect(remover.items().items.count == 1)
    }

    @Test func deletesForGood() throws {
        defer { try? FileManager.default.removeItem(at: root) }
        let item = try remover.remove(plan(file("a")), reason: "x")
        try remover.delete(item)
        #expect(remover.items().items.isEmpty)
        #expect(throws: RemovalError.missingFromHolding) { try remover.restore(item) }
    }

    @Test func aFailedMoveLeavesEverythingInPlace() throws {
        let url = try file("locked/a")
        let folder = url.deletingLastPathComponent()
        let confirmed = try plan(url)
        try FileManager.default.setAttributes([.posixPermissions: 0o555], ofItemAtPath: folder.path)
        defer {
            try? FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: folder.path)
            try? FileManager.default.removeItem(at: root)
        }
        #expect(throws: RemovalError.notPermitted(isApp: false)) {
            try remover.remove(confirmed, reason: "x")
        }
        #expect(exists(url))
        #expect(remover.items().items.isEmpty)
    }

    @Test func damagedRecordsAreReportedNotHidden() throws {
        defer { try? FileManager.default.removeItem(at: root) }
        let item = try remover.remove(plan(file("a")), reason: "x")
        let folder = remover.holdingDirectory.appendingPathComponent(item.id.uuidString)
        try Data("garbage".utf8).write(to: folder.appendingPathComponent("record.json"))
        #expect(remover.items().items.isEmpty)
        #expect(remover.items().unreadable.map(\.lastPathComponent) == [item.id.uuidString])
    }
}
