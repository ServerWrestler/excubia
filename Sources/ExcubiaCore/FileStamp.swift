import Darwin
import Foundation

/// Identifies the exact file a scan flagged, so a removal minutes or days
/// later can tell whether something else now sits at that path.
public enum FileStamp {
    /// Inode, size and modification time; nil if there's nothing at `path`.
    /// Doesn't follow a symlink at the end of the path.
    public static func read(_ path: String) -> String? {
        var info = stat()
        guard lstat(path, &info) == 0 else { return nil }
        return "\(info.st_ino)-\(info.st_size)-\(info.st_mtimespec.tv_sec).\(info.st_mtimespec.tv_nsec)"
    }
}
