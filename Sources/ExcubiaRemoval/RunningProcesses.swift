import Darwin
import Foundation

/// Finds and quits processes by where their executable lives.
public enum RunningProcesses {
    /// PIDs whose executable is `url` itself or inside it.
    public static func pids(at url: URL) -> [pid_t] {
        // realpath(3), not URL.resolvingSymlinksInPath: Foundation strips
        // "/private" (giving /var/...), while the kernel reports the real
        // /private/var/... path, so the prefix would never match.
        guard let resolved = realpath(url.path, nil) else { return [] }
        let path = String(cString: resolved)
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
            let executable = String(
                decoding: buffer.prefix(Int(length)).map { UInt8(bitPattern: $0) }, as: UTF8.self)
            if executable == path || executable.hasPrefix(path + "/") { matches.append(pid) }
        }
        return matches
    }

    /// SIGTERM, wait, then SIGKILL. Returns a problem description or nil.
    public static func quit(at url: URL, timeout: TimeInterval) -> String? {
        var running = pids(at: url)
        guard !running.isEmpty else { return nil }
        for pid in running where kill(pid, SIGTERM) != 0 && errno == EPERM {
            return "can't quit process \(pid): permission denied"
        }
        let deadline = Date().addingTimeInterval(timeout)
        while Date() < deadline {
            running = pids(at: url)
            if running.isEmpty { return nil }
            usleep(250_000)
        }
        for pid in running { kill(pid, SIGKILL) }
        let killDeadline = Date().addingTimeInterval(3)
        while Date() < killDeadline {
            if pids(at: url).isEmpty { return nil }
            usleep(100_000)
        }
        return "app is still running after SIGKILL"
    }
}
