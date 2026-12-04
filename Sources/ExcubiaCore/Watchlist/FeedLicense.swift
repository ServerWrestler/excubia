import Foundation

/// A key for a private feed, in the form `name:secret`. It's sent as HTTP
/// Basic credentials, so any web server can check it without extra code.
public struct FeedLicense: Sendable, Equatable {
    public let key: String

    /// Nil when the text isn't a usable key.
    public init?(_ text: String) {
        let key = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let colon = key.firstIndex(of: ":"), colon != key.startIndex,
            key.index(after: colon) != key.endIndex
        else { return nil }
        self.key = key
    }

    var authorization: String { "Basic " + Data(key.utf8).base64EncodedString() }

    /// Scheme, host and port: the key is only for the site it was entered for.
    public static func origin(of url: URL?) -> String? {
        guard let url, let scheme = url.scheme?.lowercased(), let host = url.host()?.lowercased()
        else { return nil }
        return "\(scheme)://\(host):\(url.port ?? (scheme == "https" ? 443 : 80))"
    }
}

/// Keeps the key from following a redirect to another site.
final class LicenseRedirectGuard: NSObject, URLSessionTaskDelegate {
    private let license: FeedLicense
    private let origin: String?

    init(license: FeedLicense, url: URL) {
        self.license = license
        self.origin = FeedLicense.origin(of: url)
    }

    func request(redirectedTo request: URLRequest) -> URLRequest {
        var request = request
        let sameSite = origin != nil && FeedLicense.origin(of: request.url) == origin
        request.setValue(sameSite ? license.authorization : nil, forHTTPHeaderField: "Authorization")
        return request
    }

    func urlSession(
        _ session: URLSession, task: URLSessionTask,
        willPerformHTTPRedirection response: HTTPURLResponse, newRequest request: URLRequest
    ) async -> URLRequest? {
        self.request(redirectedTo: request)
    }
}
