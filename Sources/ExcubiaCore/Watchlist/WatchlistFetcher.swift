import Foundation

public enum WatchlistFetchError: Error, LocalizedError, Equatable {
    case insecureURL(String)
    case badResponse(Int)
    case licenseMalformed
    case licenseRequired
    case licenseRejected
    case webPage
    case notAFeed(missingKey: String)
    case malformed(String)
    case tooManyEntries(count: Int, limit: Int)
    case tooManyPatterns(entry: String, count: Int, limit: Int)
    case patternTooLong(entry: String, length: Int, limit: Int)
    case feedTooLarge(bytes: Int, limit: Int)

    public var errorDescription: String? {
        switch self {
        case .insecureURL(let url):
            "Refusing non-HTTPS watchlist URL: \(url)"
        case .badResponse(let code):
            "Watchlist fetch failed (HTTP \(code))"
        case .licenseMalformed:
            "That license key isn't complete. It should look like name:secret."
        case .licenseRequired:
            "This feed needs a license key."
        case .licenseRejected:
            "The feed didn't accept your license key. It may have expired or been mistyped."
        case .webPage:
            "That address is a web page, not a feed. Use the link to the raw JSON file."
        case .notAFeed(let key):
            "That JSON file isn't a watchlist feed (it has no \"\(key)\")."
        case .malformed(let detail):
            "Watchlist JSON is malformed: \(detail)"
        case .tooManyEntries(let count, let limit):
            "Feed has \(count) entries (limit \(limit))"
        case .tooManyPatterns(let entry, let count, let limit):
            "Entry \"\(entry)\" has \(count) patterns (limit \(limit))"
        case .patternTooLong(let entry, let length, let limit):
            "Entry \"\(entry)\" has a \(length)-character pattern (limit \(limit))"
        case .feedTooLarge(let bytes, let limit):
            "Feed is \(bytes) bytes (limit \(limit))"
        }
    }
}

/// Downloads a remote watchlist feed. The feed is untrusted input — this
/// is a security app, and a hostile or sloppy feed must not be able to
/// hang or mislead it. The fetcher enforces transport and size/shape
/// limits; regex validation happens in the checker (which also guards
/// local entries).
public struct WatchlistFetcher: Sendable {
    public static let maxEntries = 200
    public static let maxPatternsPerEntry = 32
    public static let maxPatternLength = 512
    /// Same cap as Excubia Agent's job feeds.
    public static let maxBytes = 1_048_576
    public static let timeout: TimeInterval = 30

    private let session: URLSession

    public init(session: URLSession = WatchlistFetcher.session) {
        self.session = session
    }

    /// Nothing from a feed fetch is written to disk: the shared session's
    /// cache would store the license key (the request's Authorization
    /// header) and private feeds in plain files, outside the Keychain.
    public static let session: URLSession = {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.urlCache = nil
        configuration.requestCachePolicy = .reloadIgnoringLocalCacheData
        configuration.httpCookieStorage = nil
        configuration.httpShouldSetCookies = false
        configuration.urlCredentialStorage = nil
        return URLSession(configuration: configuration)
    }()

    /// Fetches and validates a feed. Entries come back tagged
    /// `.remote(url:)` regardless of what the feed claims — the feed does
    /// not get to smuggle entries in as "local".
    public func fetch(
        from url: URL, license: FeedLicense? = nil
    ) async throws -> [WatchlistEntry] {
        try await fetchFeed(from: url, license: license).entries
    }

    /// A fetched feed: its entries, tagged as remote, and where its
    /// publisher takes reports.
    public struct Feed: Sendable {
        public var entries: [WatchlistEntry]
        public var reportTo: ReportContact?
    }

    public func fetchFeed(
        from url: URL, license: FeedLicense? = nil
    ) async throws -> Feed {
        guard url.scheme?.lowercased() == "https" else {
            throw WatchlistFetchError.insecureURL(url.absoluteString)
        }

        let url = Self.rawURL(for: url)
        var request = URLRequest(url: url)
        request.timeoutInterval = Self.timeout
        // A cached copy would hide an expired license.
        request.cachePolicy = .reloadIgnoringLocalCacheData
        request.setValue(license?.authorization, forHTTPHeaderField: "Authorization")
        let (data, response) = try await session.data(
            for: request, delegate: license.map { LicenseRedirectGuard(license: $0, url: url) })
        if let http = response as? HTTPURLResponse, !(200..<300).contains(http.statusCode) {
            if http.statusCode == 401 {
                throw license == nil
                    ? WatchlistFetchError.licenseRequired : WatchlistFetchError.licenseRejected
            }
            throw WatchlistFetchError.badResponse(http.statusCode)
        }
        try Self.checkSize(data.count)

        let file = try Self.decode(data)
        try Self.validate(file.entries)
        let entries = file.entries.map { entry in
            var tagged = entry
            tagged.source = .remote(url: url.absoluteString)
            return tagged
        }
        return Feed(entries: entries, reportTo: file.reportTo.flatMap(ReportContact.init))
    }

    /// GitHub's page for a file (`github.com/owner/repo/blob/ref/path`) is
    /// HTML, and it's the link people copy from the browser. Returns the raw
    /// file's address instead; any other URL comes back unchanged.
    static func rawURL(for url: URL) -> URL {
        guard var parts = URLComponents(url: url, resolvingAgainstBaseURL: false),
            ["github.com", "www.github.com"].contains(parts.host?.lowercased() ?? "")
        else { return url }
        // "", owner, repo, "blob", ref, path...
        var path = parts.percentEncodedPath.components(separatedBy: "/")
        guard path.count >= 6, path[3] == "blob" else { return url }
        path.remove(at: 3)
        parts.host = "raw.githubusercontent.com"
        parts.percentEncodedPath = path.joined(separator: "/")
        parts.query = nil
        parts.fragment = nil
        return parts.url ?? url
    }

    /// Decodes a feed, telling apart the usual wrong-address mistakes.
    static func decode(_ data: Data) throws -> WatchlistFile {
        do {
            return try WatchlistStore.decoder().decode(WatchlistFile.self, from: data)
        } catch DecodingError.keyNotFound(let key, let context) where context.codingPath.isEmpty {
            throw WatchlistFetchError.notAFeed(missingKey: key.stringValue)
        } catch {
            let start = String(decoding: data.prefix(512), as: UTF8.self)
                .trimmingCharacters(in: .whitespacesAndNewlines)
            if start.hasPrefix("<") { throw WatchlistFetchError.webPage }
            throw WatchlistFetchError.malformed(error.localizedDescription)
        }
    }

    static func checkSize(_ bytes: Int) throws {
        guard bytes <= maxBytes else {
            throw WatchlistFetchError.feedTooLarge(bytes: bytes, limit: maxBytes)
        }
    }

    /// Size/shape caps, enforced before anything touches the filesystem.
    static func validate(_ entries: [WatchlistEntry]) throws {
        guard entries.count <= maxEntries else {
            throw WatchlistFetchError.tooManyEntries(
                count: entries.count, limit: maxEntries)
        }
        for entry in entries {
            guard entry.contentPatterns.count <= maxPatternsPerEntry else {
                throw WatchlistFetchError.tooManyPatterns(
                    entry: entry.label, count: entry.contentPatterns.count,
                    limit: maxPatternsPerEntry)
            }
            for pattern in entry.contentPatterns where pattern.count > maxPatternLength {
                throw WatchlistFetchError.patternTooLong(
                    entry: entry.label, length: pattern.count, limit: maxPatternLength)
            }
        }
    }
}
