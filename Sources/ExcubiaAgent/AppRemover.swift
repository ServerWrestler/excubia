import Darwin
import Foundation
import Security

/// What a removeApp run did, per candidate bundle.
public struct RemoveAppReport: Sendable, Equatable {
    public var removed: [String] = []
    /// Matching bundle ID but not removed on purpose (wrong signer, etc.).
    public var skipped: [String] = []
    public var failed: [String] = []

    public var outcome: AuditRecord.Outcome {
        if !failed.isEmpty { return .failed }
        if !removed.isEmpty { return .succeeded }
        return .notInstalled
    }

    public var detail: String {
        var parts: [String] = []
        if !removed.isEmpty { parts.append("removed: " + removed.joined(separator: "; ")) }
        if !skipped.isEmpty { parts.append("skipped: " + skipped.joined(separator: "; ")) }
        if !failed.isEmpty { parts.append("failed: " + failed.joined(separator: "; ")) }
        return parts.isEmpty ? "no app with this bundle ID is installed" : parts.joined(separator: " | ")
    }
}

/// Code-signing facts about a bundle, via the Security framework.
public struct CodeSigningInfo: Sendable, Equatable {
    public var isValid: Bool
    public var teamID: String?

    public static func read(bundleAt url: URL) -> CodeSigningInfo {
        var staticCode: SecStaticCode?
        guard SecStaticCodeCreateWithPath(url as CFURL, [], &staticCode) == errSecSuccess,
            let code = staticCode
        else { return CodeSigningInfo(isValid: false, teamID: nil) }

        // Identity is what matters here: the main executable's signature
        // must be intact for its Team ID to mean anything. Resource
        // validation is skipped because it can take minutes on large apps.
        let flags = SecCSFlags(rawValue: kSecCSDoNotValidateResources)
        let valid = SecStaticCodeCheckValidity(code, flags, nil) == errSecSuccess

        var info: CFDictionary?
        SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &info)
        let team = (info as? [String: Any])?[kSecCodeInfoTeamIdentifier as String] as? String
        return CodeSigningInfo(isValid: valid, teamID: valid ? team : nil)
    }
}

/// Finds, verifies, quits, and moves app bundles to a holding folder.
/// Nothing is deleted; `restore` reverses a removal.
public struct AppRemover: Sendable {
    /// Directories searched two levels deep (so /Applications/Utilities counts).
    public var searchRoots: [URL]
    public var holdingDirectory: URL
    public var quitTimeout: TimeInterval

    public init(searchRoots: [URL]? = nil, holdingDirectory: URL, quitTimeout: TimeInterval = 10) {
        self.searchRoots = searchRoots ?? [
            URL(fileURLWithPath: "/Applications"),
            FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Applications"),
        ]
        self.holdingDirectory = holdingDirectory
        self.quitTimeout = quitTimeout
    }

    struct HeldItem: Codable {
        var original: String
        var held: String
    }

    // MARK: - Remove

    public func run(_ action: RemoveAppAction, jobID: UUID) -> RemoveAppReport {
        var report = RemoveAppReport()
        let jobFolder = holdingDirectory.appendingPathComponent(jobID.uuidString)
        var held: [HeldItem] = []

        for bundle in findBundles(withID: action.bundleID) {
            let path = bundle.path
            let signing = CodeSigningInfo.read(bundleAt: bundle)
            let teamMatches = action.teamID != nil && signing.isValid && signing.teamID == action.teamID
            let unsignedAllowed = action.allowUnsigned == true && signing.teamID == nil
            guard teamMatches || unsignedAllowed else {
                let signer = signing.teamID.map { "Team ID \($0)" }
                    ?? (signing.isValid ? "no Team ID (ad-hoc)" : "no valid signature")
                report.skipped.append("\(path) (signed by \(signer), job expects "
                    + "\(action.teamID.map { "Team ID \($0)" } ?? "unsigned"))")
                continue
            }

            if action.quitIfRunning ?? true {
                if let problem = quitProcesses(inBundle: bundle) {
                    report.failed.append("\(path) (\(problem))")
                    continue
                }
            } else if !processes(inBundle: bundle).isEmpty {
                report.failed.append("\(path) (app is running and quitIfRunning is false)")
                continue
            }

            // <job>/<n>/Name.app keeps two copies with the same name apart.
            let destination = jobFolder
                .appendingPathComponent(String(held.count + 1))
                .appendingPathComponent(bundle.lastPathComponent)
            do {
                try FileManager.default.createDirectory(
                    at: destination.deletingLastPathComponent(), withIntermediateDirectories: true)
                try FileManager.default.moveItem(at: bundle, to: destination)
                held.append(HeldItem(original: path, held: destination.path))
                report.removed.append(path)
            } catch {
                report.failed.append("\(path) (\(Self.explain(error)))")
            }
        }

        if !held.isEmpty {
            let manifest = jobFolder.appendingPathComponent("manifest.json")
            if let data = try? JSONEncoder().encode(held) { try? data.write(to: manifest) }
        }
        return report
    }

    // MARK: - Restore

    /// Moves a job's held apps back. Returns restored paths; throws if the
    /// job has nothing held.
    public func restore(jobID: UUID) throws -> (restored: [String], failed: [String]) {
        let jobFolder = holdingDirectory.appendingPathComponent(jobID.uuidString)
        let manifestURL = jobFolder.appendingPathComponent("manifest.json")
        guard let data = try? Data(contentsOf: manifestURL),
            let items = try? JSONDecoder().decode([HeldItem].self, from: data)
        else { throw AgentError.storage("Nothing is held for job \(jobID.uuidString)") }

        var restored: [String] = []
        var failed: [String] = []
        var remaining: [HeldItem] = []
        let fm = FileManager.default
        for item in items {
            if fm.fileExists(atPath: item.original) {
                failed.append("\(item.original) (something already exists there)")
                remaining.append(item)
                continue
            }
            do {
                try fm.moveItem(atPath: item.held, toPath: item.original)
                restored.append(item.original)
            } catch {
                failed.append("\(item.original) (\(Self.explain(error)))")
                remaining.append(item)
            }
        }
        if remaining.isEmpty {
            try? fm.removeItem(at: jobFolder)
        } else if let data = try? JSONEncoder().encode(remaining) {
            try? data.write(to: manifestURL)
        }
        return (restored, failed)
    }

    // MARK: - Locating

    func findBundles(withID bundleID: String) -> [URL] {
        var found: [URL] = []
        for root in searchRoots {
            for candidate in appBundles(in: root, depth: 2)
            where Self.bundleIdentifier(of: candidate) == bundleID {
                found.append(candidate)
            }
        }
        return found
    }

    private func appBundles(in directory: URL, depth: Int) -> [URL] {
        guard depth > 0,
            let names = try? FileManager.default.contentsOfDirectory(atPath: directory.path)
        else { return [] }
        var bundles: [URL] = []
        for name in names.sorted() {
            let url = directory.appendingPathComponent(name)
            var isDirectory: ObjCBool = false
            guard FileManager.default.fileExists(atPath: url.path, isDirectory: &isDirectory),
                isDirectory.boolValue
            else { continue }
            if name.hasSuffix(".app") {
                bundles.append(url)
            } else {
                bundles += appBundles(in: url, depth: depth - 1)
            }
        }
        return bundles
    }

    /// Read Info.plist directly: `Bundle(url:)` caches by path, which goes
    /// stale when bundles are moved or replaced.
    static func bundleIdentifier(of bundle: URL) -> String? {
        let plist = bundle.appendingPathComponent("Contents/Info.plist")
        guard let data = try? Data(contentsOf: plist),
            let dict = try? PropertyListSerialization.propertyList(from: data, format: nil)
                as? [String: Any]
        else { return nil }
        return dict["CFBundleIdentifier"] as? String
    }

    // MARK: - Quitting

    /// PIDs whose executable lives inside the bundle.
    func processes(inBundle bundle: URL) -> [pid_t] {
        // realpath(3), not URL.resolvingSymlinksInPath: Foundation strips
        // "/private" (giving /var/...), while the kernel reports the real
        // /private/var/... path, so the prefix would never match.
        guard let resolved = realpath(bundle.path, nil) else { return [] }
        let prefix = String(cString: resolved) + "/"
        free(resolved)
        let count = proc_listallpids(nil, 0)
        guard count > 0 else { return [] }
        var pids = [pid_t](repeating: 0, count: Int(count) * 2)
        let filled = pids.withUnsafeMutableBytes {
            proc_listallpids($0.baseAddress, Int32($0.count))
        }
        guard filled > 0 else { return [] }
        var matches: [pid_t] = []
        var buffer = [CChar](repeating: 0, count: 4 * Int(MAXPATHLEN))
        for pid in pids.prefix(Int(filled)) where pid > 0 {
            let length = proc_pidpath(pid, &buffer, UInt32(buffer.count))
            guard length > 0 else { continue }
            let path = String(decoding: buffer.prefix(Int(length)).map { UInt8(bitPattern: $0) },
                as: UTF8.self)
            if path.hasPrefix(prefix) { matches.append(pid) }
        }
        return matches
    }

    /// SIGTERM, wait, then SIGKILL. Returns a problem description or nil.
    func quitProcesses(inBundle bundle: URL) -> String? {
        var running = processes(inBundle: bundle)
        guard !running.isEmpty else { return nil }
        for pid in running where kill(pid, SIGTERM) != 0 && errno == EPERM {
            return "can't quit process \(pid): permission denied"
        }
        let deadline = Date().addingTimeInterval(quitTimeout)
        while Date() < deadline {
            running = processes(inBundle: bundle)
            if running.isEmpty { return nil }
            usleep(250_000)
        }
        for pid in running { kill(pid, SIGKILL) }
        let killDeadline = Date().addingTimeInterval(3)
        while Date() < killDeadline {
            if processes(inBundle: bundle).isEmpty { return nil }
            usleep(100_000)
        }
        return "app is still running after SIGKILL"
    }

    static func explain(_ error: Error) -> String {
        let nsError = error as NSError
        let underlying = nsError.userInfo[NSUnderlyingErrorKey] as? NSError
        let posix = underlying?.domain == NSPOSIXErrorDomain ? underlying?.code : nil
        if nsError.code == NSFileWriteNoPermissionError || posix == Int(EPERM) || posix == Int(EACCES) {
            return "permission denied: the app is owned by another user or protected by "
                + "App Management; system-wide removal needs the Phase 2 privileged helper"
        }
        return nsError.localizedDescription
    }
}
