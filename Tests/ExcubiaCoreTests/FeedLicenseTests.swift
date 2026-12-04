import Foundation
import Testing

@testable import ExcubiaCore

@Suite(.serialized) struct FeedLicenseTests {
    @Test func acceptsNameAndSecret() {
        #expect(FeedLicense(" acme:s3cret\n")?.key == "acme:s3cret")
        #expect(FeedLicense("acme:s3cret")?.authorization == "Basic YWNtZTpzM2NyZXQ=")
        for text in ["", "acme", "acme:", ":s3cret"] { #expect(FeedLicense(text) == nil) }
    }

    @Test func keyOnlyFollowsRedirectsOnTheSameSite() throws {
        let license = try #require(FeedLicense("acme:s3cret"))
        let guardian = LicenseRedirectGuard(
            license: license, url: URL(string: "https://feeds.example.com/a.json")!)
        func sent(to url: String) -> String? {
            var request = URLRequest(url: URL(string: url)!)
            request.setValue(license.authorization, forHTTPHeaderField: "Authorization")
            return guardian.request(redirectedTo: request)
                .value(forHTTPHeaderField: "Authorization")
        }
        #expect(sent(to: "https://FEEDS.example.com:443/b.json") == license.authorization)
        #expect(sent(to: "https://example.com/a.json") == nil)
        #expect(sent(to: "https://feeds.example.com:8443/a.json") == nil)
        #expect(sent(to: "http://feeds.example.com/a.json") == nil)
    }

    @Test func serverDecidesWhoGetsTheFeed() async throws {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [PrivateFeedServer.self]
        let fetcher = WatchlistFetcher(session: URLSession(configuration: configuration))
        let url = URL(string: "https://feeds.example.com/paid.json")!

        let entries = try await fetcher.fetch(from: url, license: FeedLicense("acme:s3cret"))
        #expect(entries.map(\.target) == ["/tmp/bad"])
        // The key must not end up in the saved watchlist.
        #expect(entries.first?.source == .remote(url: url.absoluteString))

        await #expect(throws: WatchlistFetchError.licenseRejected) {
            try await fetcher.fetch(from: url, license: FeedLicense("acme:wrong"))
        }
        await #expect(throws: WatchlistFetchError.licenseRequired) {
            try await fetcher.fetch(from: url)
        }
    }
}

/// Answers like a web server with a password-protected feed.
private final class PrivateFeedServer: URLProtocol {
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func stopLoading() {}
    override func startLoading() {
        let allowed = request.value(forHTTPHeaderField: "Authorization") == "Basic YWNtZTpzM2NyZXQ="
        let response = HTTPURLResponse(
            url: request.url!, statusCode: allowed ? 200 : 401, httpVersion: nil, headerFields: nil)!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        if allowed {
            client?.urlProtocol(
                self, didLoad: Data(#"{"version": 1, "entries": [{"target": "/tmp/bad"}]}"#.utf8))
        }
        client?.urlProtocolDidFinishLoading(self)
    }
}
