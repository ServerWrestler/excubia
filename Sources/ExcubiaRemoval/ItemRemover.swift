import Darwin
import ExcubiaCore
import Foundation

/// What a removal would do, for the user to confirm first.
public struct RemovalPlan: Sendable, Equatable {
    /// The file the scan flagged.
    public let flaggedPath: String
    /// What gets moved: that file, or the whole app it's inside.
    public let target: URL
    public let isApp: Bool
    let stamp: String

    public var name: String { target.lastPathComponent }
}

public struct RemovedItem: Codable, Sendable, Identifiable, Hashable {
    public let id: UUID
    public let originalPath: String
    public let isApp: Bool
    /// What it was flagged as, e.g. the ClamAV signature name.
    public let reason: String
    public let removedAt: Date
    /// Original permissions, put back on restore.
    let mode: UInt16

    public var name: String { (originalPath as NSString).lastPathComponent }
}

public enum RemovalError: Error, LocalizedError, Equatable {
    case gone
    case changed
    case notAFile
    case systemFile
    case excubiaFile
    case mail
    case library(String)
    case stillRunning(String)
    case notPermitted(isApp: Bool)
    case occupied(String)
    case missingFromHolding
    case failed(String)

    public var errorDescription: String? {
        switch self {
        case .gone: "The file is no longer there. It may have been moved or deleted."
        case .changed: "The file may have changed since it was flagged. Scan again, then remove it."
        case .notAFile: "This is a link or a special file, so Excubia won't remove it."
        case .systemFile: "This is part of macOS, so Excubia won't remove it."
        case .excubiaFile: "This belongs to Excubia, so it can't remove it."
        case .mail: "This is in a mail app's storage, and removing it could lose other messages. "
            + "Delete the message in your mail app instead."
        case .library(let name): "This is inside “\(name)”, and removing it could damage everything "
            + "stored there. Delete the item in the app that owns it."
        case .stillRunning(let detail): "It's running and couldn't be quit (\(detail))."
        case .notPermitted(let isApp):
            "macOS didn't allow this. The \(isApp ? "app" : "file") may be locked, or need an "
                + "administrator to remove it."
                + (isApp ? " You can also try allowing Excubia in System Settings > Privacy & "
                    + "Security > App Management." : "")
        case .occupied(let path): "Something else is now at \(path). Move it first, then restore."
        case .missingFromHolding: "The removed file is no longer in Excubia's holding folder."
        case .failed(let detail): detail
        }
    }
}

/// Moves flagged files to a private holding folder and back.
///
/// Only ever acts on a plan the user confirmed. Nothing is deleted until
/// the user deletes it from the holding folder. Each item gets its own
/// folder, `<holding>/<id>/`, with `record.json` and the item itself under
/// the plain name `item`, so macOS no longer treats a held app as an app.
public struct ItemRemover: Sendable {
    public let holdingDirectory: URL
    /// Excubia's own app and data, never removable.
    let ownPaths: [String]
    let quitTimeout: TimeInterval

    public init(holdingDirectory: URL, ownPaths: [String] = [], quitTimeout: TimeInterval = 10) {
        self.holdingDirectory = holdingDirectory
        self.ownPaths = ownPaths.map { Self.resolve($0) ?? $0 }
        self.quitTimeout = quitTimeout
    }

    // MARK: - Plan

    /// Checks whether the flagged file can be removed. `stamp` is its
    /// `FileStamp` from when it was flagged.
    public func plan(path: String, stamp: String?) throws(RemovalError) -> RemovalPlan {
        // Resolve the folder but not the file: a link is judged as a link.
        let url = URL(fileURLWithPath: path)
        guard let folder = Self.resolve(url.deletingLastPathComponent().path) else { throw .gone }
        let real = (folder as NSString).appendingPathComponent(url.lastPathComponent)

        var info = stat()
        guard lstat(real, &info) == 0 else { throw .gone }
        guard info.st_mode & S_IFMT == S_IFREG else { throw .notAFile }
        guard let stamp, FileStamp.read(real) == stamp else { throw .changed }

        let target = Self.enclosingApp(of: real) ?? real
        try checkProtected(target)
        return RemovalPlan(
            flaggedPath: path, target: URL(fileURLWithPath: target), isApp: target != real, stamp: stamp)
    }

    private func checkProtected(_ path: String) throws(RemovalError) {
        let system = ["/System", "/bin", "/sbin", "/usr", "/private/etc", "/private/var/db",
            "/Library/Apple", "/dev"]
        if system.contains(where: { Self.isInside(path, $0) }) && !Self.isInside(path, "/usr/local") {
            throw .systemFile
        }
        // Either direction: not a file of ours, nor a folder holding one.
        if ownPaths.contains(where: { Self.isInside(path, $0) || Self.isInside($0, path) }) {
            throw .excubiaFile
        }
        let lower = path.lowercased()
        let mailFolders = ["/library/mail/", "/library/thunderbird/",
            "/group containers/ubf8t346g9.office/outlook/"]
        if mailFolders.contains(where: lower.contains) { throw .mail }
        let packages: Set = ["photoslibrary", "musiclibrary", "tvlibrary", "imovielibrary",
            "fcpbundle", "sparsebundle", "backupdb", "mbox", "utm", "pvm", "vmwarevm"]
        for part in (path as NSString).pathComponents
        where packages.contains((part as NSString).pathExtension.lowercased()) {
            throw part.lowercased().hasSuffix(".mbox") ? .mail : .library(part)
        }
    }

    // MARK: - Remove

    public func remove(_ confirmed: RemovalPlan, reason: String) throws(RemovalError) -> RemovedItem {
        // The confirmation may have been open for a while: check again.
        let plan = try plan(path: confirmed.flaggedPath, stamp: confirmed.stamp)
        guard plan == confirmed else { throw .changed }

        if let problem = RunningProcesses.quit(at: plan.target, timeout: quitTimeout) {
            throw .stillRunning(problem)
        }
        var info = stat()
        guard lstat(plan.target.path, &info) == 0 else { throw .gone }
        let item = RemovedItem(
            id: UUID(), originalPath: plan.target.path, isApp: plan.isApp, reason: reason,
            removedAt: Date(), mode: UInt16(info.st_mode & 0o7777))

        // The record goes first: if Excubia stops halfway, the item can
        // still be listed and restored.
        do {
            try FileManager.default.createDirectory(
                at: folder(item), withIntermediateDirectories: true,
                attributes: [.posixPermissions: 0o700])
            try Self.encoder.encode(item).write(to: recordURL(folder(item)), options: .atomic)
        } catch {
            try? FileManager.default.removeItem(at: folder(item))
            throw .failed("Couldn't prepare the holding folder: \(error.localizedDescription)")
        }
        do {
            try Self.move(plan.target, to: payload(item))
        } catch {
            // `move` leaves a copy behind only when the original may be
            // incomplete. Then it's the good one, so keep it listed.
            guard Self.exists(payload(item).path) else {
                try? FileManager.default.removeItem(at: folder(item))
                throw Self.explain(error, isApp: plan.isApp)
            }
            throw .failed("Part of it couldn't be removed from \(plan.target.path). "
                + "A complete copy is in Removed Items.")
        }
        if !plan.isApp { chmod(payload(item).path, mode_t(item.mode) & ~0o111) }
        return item
    }

    // MARK: - Removed items

    /// Everything held, newest first. `unreadable` lists holding folders
    /// whose record is damaged, so their contents aren't silently lost.
    public func items() -> (items: [RemovedItem], unreadable: [URL]) {
        let folders = (try? FileManager.default.contentsOfDirectory(
            at: holdingDirectory, includingPropertiesForKeys: nil,
            options: .skipsHiddenFiles)) ?? []
        var items: [RemovedItem] = []
        var unreadable: [URL] = []
        for folder in folders where UUID(uuidString: folder.lastPathComponent) != nil {
            guard Self.exists(folder.appendingPathComponent("item").path) else { continue }
            if let data = try? Data(contentsOf: recordURL(folder)),
                let item = try? Self.decoder.decode(RemovedItem.self, from: data),
                item.id.uuidString == folder.lastPathComponent {
                items.append(item)
            } else {
                unreadable.append(folder)
            }
        }
        return (items.sorted { $0.removedAt > $1.removedAt }, unreadable)
    }

    /// Puts an item back where it was. Never replaces anything.
    public func restore(_ item: RemovedItem) throws(RemovalError) {
        guard Self.exists(payload(item).path) else { throw .missingFromHolding }
        guard !Self.exists(item.originalPath) else { throw .occupied(item.originalPath) }
        let original = URL(fileURLWithPath: item.originalPath)
        do {
            try FileManager.default.createDirectory(
                at: original.deletingLastPathComponent(), withIntermediateDirectories: true)
            try Self.move(payload(item), to: original)
        } catch {
            throw Self.explain(error, isApp: item.isApp)
        }
        if !item.isApp { chmod(original.path, mode_t(item.mode)) }
        try? FileManager.default.removeItem(at: folder(item))
    }

    /// Deletes a held item for good.
    public func delete(_ item: RemovedItem) throws(RemovalError) {
        do {
            // The item first: if that fails, its record must survive.
            if Self.exists(payload(item).path) {
                try FileManager.default.removeItem(at: payload(item))
            }
            try FileManager.default.removeItem(at: folder(item))
        } catch {
            throw Self.explain(error, isApp: item.isApp)
        }
    }

    // MARK: - Helpers

    private func folder(_ item: RemovedItem) -> URL {
        holdingDirectory.appendingPathComponent(item.id.uuidString)
    }

    private func payload(_ item: RemovedItem) -> URL { folder(item).appendingPathComponent("item") }

    private func recordURL(_ folder: URL) -> URL { folder.appendingPathComponent("record.json") }

    private static var encoder: JSONEncoder {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        return encoder
    }

    private static var decoder: JSONDecoder {
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        return decoder
    }

    /// The outermost app containing `path`. Taking one file out of an app
    /// breaks it and leaves the rest of it behind.
    static func enclosingApp(of path: String) -> String? {
        let parts = (path as NSString).pathComponents
        guard let index = parts.dropLast().firstIndex(where: { $0.lowercased().hasSuffix(".app") })
        else { return nil }
        return NSString.path(withComponents: Array(parts[...index]))
    }

    static func isInside(_ path: String, _ folder: String) -> Bool {
        let path = path.lowercased()
        let folder = folder.lowercased()
        return path == folder || path.hasPrefix(folder + "/")
    }

    static func resolve(_ path: String) -> String? {
        guard let resolved = realpath(path, nil) else { return nil }
        defer { free(resolved) }
        return String(cString: resolved)
    }

    private static func exists(_ path: String) -> Bool {
        var info = stat()
        return lstat(path, &info) == 0
    }

    /// Moves without ever replacing anything. On one volume that's a single
    /// atomic rename. Between volumes it copies, then removes the source; if
    /// the copy fails, the source is untouched and the copy is cleaned up.
    static func move(_ source: URL, to destination: URL) throws {
        if renamex_np(source.path, destination.path, UInt32(RENAME_EXCL)) == 0 { return }
        let code = errno
        guard code == EXDEV || code == ENOTSUP else {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(code))
        }
        let fm = FileManager.default
        do {
            try fm.copyItem(at: source, to: destination)  // fails if it exists
        } catch {
            if (error as NSError).code != NSFileWriteFileExistsError {
                try? fm.removeItem(at: destination)
            }
            throw error
        }
        var isDirectory: ObjCBool = false
        fm.fileExists(atPath: source.path, isDirectory: &isDirectory)
        do {
            try fm.removeItem(at: source)
        } catch {
            // A single file is either removed or not. A folder may be half gone.
            if !isDirectory.boolValue { try? fm.removeItem(at: destination) }
            throw error
        }
    }

    private static func explain(_ error: Error, isApp: Bool) -> RemovalError {
        let nsError = error as NSError
        let underlying = nsError.userInfo[NSUnderlyingErrorKey] as? NSError
        let posix = [nsError, underlying].compactMap { $0 }
            .first { $0.domain == NSPOSIXErrorDomain }?.code
        if posix == Int(EEXIST) { return .failed("Something is already there.") }
        if (nsError.domain == NSCocoaErrorDomain && nsError.code == NSFileWriteNoPermissionError) || posix == Int(EPERM) || posix == Int(EACCES) {
            return .notPermitted(isApp: isApp)
        }
        return .failed(nsError.localizedDescription)
    }
}
