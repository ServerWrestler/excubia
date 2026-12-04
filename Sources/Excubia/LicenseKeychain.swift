import Foundation
import Security

/// Stores the feed license key in the login Keychain, with the site it
/// belongs to. One key at a time, like the feed itself.
enum LicenseKeychain {
    struct Entry: Sendable, Equatable {
        let key: String
        let origin: String
    }

    /// Unbundled builds use their own item, so they don't trigger Keychain
    /// prompts for the installed app's.
    private static var query: [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String:
                (Bundle.main.bundleIdentifier ?? "Excubia") + ".feed-license",
        ]
    }

    static func load() async -> Entry? {
        await offMain {
            var query = query
            query[kSecReturnData as String] = true
            query[kSecReturnAttributes as String] = true
            var result: CFTypeRef?
            guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess,
                let item = result as? [String: Any],
                let data = item[kSecValueData as String] as? Data,
                let origin = item[kSecAttrAccount as String] as? String
            else { return nil }
            return Entry(key: String(decoding: data, as: UTF8.self), origin: origin)
        }
    }

    /// Replaces the stored key; nil removes it. Returns a problem to show.
    static func save(_ entry: Entry?) async -> String? {
        await offMain {
            var status = SecItemDelete(query as CFDictionary)
            if let entry, status == errSecSuccess || status == errSecItemNotFound {
                var item = query
                item[kSecAttrLabel as String] = "Excubia feed license"
                item[kSecAttrAccount as String] = entry.origin
                item[kSecValueData as String] = Data(entry.key.utf8)
                status = SecItemAdd(item as CFDictionary, nil)
            }
            guard status != errSecSuccess, status != errSecItemNotFound else { return nil }
            return SecCopyErrorMessageString(status, nil) as String? ?? "error \(status)"
        }
    }

    /// Keychain calls block while macOS shows a password prompt.
    private static func offMain<T: Sendable>(_ work: @escaping @Sendable () -> T) async -> T {
        await withCheckedContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async { continuation.resume(returning: work()) }
        }
    }
}
