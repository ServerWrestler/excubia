# Development notes

## Layout

- `Sources/ExcubiaCore/`: data layer that never modifies the security state
  it observes (quarantine DB, XProtect log parsing, system status, watchlist
  models/store/checker/fetcher; the store writes only Excubia's own config)
- `Sources/ExcubiaScan/`: on-demand scanning (`ScanEngine` protocol, ClamAV
  backend) and the ClamAV update flow (`ClamAVMaintenance`)
- `Sources/ExcubiaRemoval/`: moves files the user chose to remove to a
  holding folder and back (`ItemRemover`); shares its process handling with
  Excubia Agent
- `Sources/Excubia/`: menu bar app + dashboard (SwiftUI)
- `Sources/excubia-cli/`: CLI harness for the data layer
- `Sources/ExcubiaAgent/`, `Sources/excubia-agent/`, `Sources/excubia-jobs/`:
  Excubia Agent, the MSP component that runs signed jobs
  ([design](agent-design.md), [guide](agent.md)). Not linked into the
  menu bar app.
- `Tests/`: unit tests against fixture data
- `scripts/make-app.sh <version>`: builds, signs, and zips
  `dist/Excubia Malware Monitor.app`. Add `--notarize` for releases
  ([details](#signing-and-notarization))
- `feeds/`: example remote watchlist feed, its test samples, and schema
  notes (see [feeds/README.md](../feeds/README.md))
- `scripts/gen-example-feed.py`: source of truth for the example feed;
  edit entries there and regenerate, never edit the JSON by hand
- `scripts/validate-feed.py <feed.json>`: checks any feed against the
  fetcher's schema and limits before publishing
- `scripts/test-feed-patterns.py`: checks the example feed against its
  samples with Python; `ExampleFeedTests` does the same with ICU

## CLI harness

```sh
swift run Excubia                    # menu bar app
swift test                           # unit tests

swift run excubia-cli status         # Gatekeeper + XProtect versions
swift run excubia-cli quarantine 20  # recent quarantine events
swift run excubia-cli agents         # event counts by downloading app
swift run excubia-cli xprotect-log 2h
swift run excubia-cli activities 12h # log entries grouped into activities
swift run excubia-cli enrich         # locate file + verdicts for newest event
swift run excubia-cli engine         # ClamAV availability + signature age
swift run excubia-cli scan ~/Downloads   # on-demand scan (report-only)
swift run excubia-cli watchlist feeds/macos-persistence-example.json  # one check pass
```

Debug-only harnesses run inside the real GUI process:

- `EXCUBIA_SMOKE=1 .build/debug/Excubia`: headless self-check of the
  dashboard's data paths (one event, every pane).
- `EXCUBIA_UITEST=1 .build/debug/Excubia`: opens the dashboard and selects a
  spread of real events in turn, logging how long each takes to resolve.
  Use this for anything the user sees: model-level checks pass happily while
  the view is broken (see the `.task(id:)` note below).
- `EXCUBIA_UITEST=1 EXCUBIA_UITEST_DETECTIONS=1 .build/debug/Excubia`:
  opens the Detections pane. Add `EXCUBIA_FAKE_SWEEP_FAILURE=1` to make
  every XProtect sweep fail, which shows the "status unknown" state.
- `EXCUBIA_UITEST=1 EXCUBIA_UITEST_REMOVED=1 .build/debug/Excubia`: opens
  the Removed Items pane.
- `EXCUBIA_UITEST=1 EXCUBIA_UITEST_UPDATE=1 EXCUBIA_FAKE_PREFIX=<dir>
  .build/debug/Excubia`: opens the Scan pane and runs the ClamAV update
  against a scripted fake Homebrew prefix (`<dir>/bin/brew`,
  `<dir>/bin/freshclam`, `<dir>/etc/clamav/freshclam.conf`), so the flow can
  be exercised and screenshotted without touching the real install.

## Signing and notarization

`make-app.sh` signs with the Developer ID Application certificate in your
keychain. Without one it signs ad-hoc, which is fine for running your own
build. `SIGN_IDENTITY=-` forces ad-hoc.

Releases are also notarized, so other Macs open them without the "Open
Anyway" steps. Save your Apple credentials once. Press Return to skip the
API key question, then enter your Apple Account, an app-specific password
(from account.apple.com), and your Team ID:

```sh
xcrun notarytool store-credentials excubia-notary
```

Then build the release:

```sh
scripts/make-app.sh <version> --notarize
```

The script checks the credentials before building, and stops with Apple's
log if the app is rejected.

## Implementation notes

- The app was called xVigil until December 2026. `LegacyMigration` (in
  ExcubiaCore) runs once at launch, before any controller reads settings: it
  copies the `io.github.serverwrestler.xVigil` (and unbundled `xVigil`)
  preferences and `~/Library/Application Support/xVigil` to the new names.
  It copies rather than moves and never overwrites newer values.
- `LSQuarantineTimeStamp` is seconds since the Core Data reference date
  (2001-01-01); `Date(timeIntervalSinceReferenceDate:)` decodes it directly.
- On recent macOS versions the quarantine DB's URL and sender columns are
  usually NULL. Agent name, timestamp, and type are the reliable fields.
- Apple records type numbers beyond the documented 0-5 (GarageBand content
  downloads are type 7), so type filters must be data-driven.
- The quarantine DB stores no file path. The linkage goes the other way:
  quarantined files carry a `com.apple.quarantine` xattr
  (`flags;hex-timestamp;agent;event-UUID`) whose UUID keys into the DB.
- macOS prunes DB rows on its own schedule while files keep their xattrs, so
  DB→file correlation can fail in both directions. "File not found" is a
  normal outcome, not an error.
- Messages attachments can dominate the quarantine database (over 80% of
  one real Mac's events). They live in TCC-protected
  `~/Library/Messages/Attachments`; file search needs Full Disk Access to
  reach them, and reports honestly when it can't.
- Always invoke `/usr/bin/log` by full path: zsh has a `log` builtin that
  silently shadows it.
- GUI apps inherit launchd's minimal PATH, so the ClamAV update calls brew
  and freshclam by absolute path and sets `PATH` and the non-interactive
  Homebrew variables explicitly.
- Homebrew ships only `freshclam.conf.sample`; `freshclam` will not run until
  it is copied to `freshclam.conf`. An outdated ClamAV also cannot verify a
  current signature database (it fails with "Incorrect digital signature"),
  which is why the update flow upgrades ClamAV before running `freshclam`.
- `brew upgrade <formula>` exits 0 when the formula is already current, so a
  no-op upgrade is not treated as a failure.
- XProtect Remediator logs one JSON result per scanning module (subsystem
  `com.apple.XProtectFramework.PluginAPI`, process `XProtectRemediator<Module>`),
  e.g. `{"status_message":"NoThreatDetected","status_code":20,"caused_by":[]}`.
  The values are CamelCase with no spaces, so keyword matching for "threat
  detected" misses them; `RemediatorReport` reads the fields instead. Observed
  codes: 20 no threat, 21 ThreatDetected, 30 PluginCanceled, 31
  BadPluginServiceSignature/Unknown (normal briefly after an XProtect update).
  The threat samples in the tests come from logs posted publicly (Apple
  developer forums thread 742828, eclecticlight.co), since a real detection
  can't be produced on demand.
- Notifications (`FindingNotifier`) need a bundled app:
  `UNUserNotificationCenter` aborts the process when there is no bundle
  identifier, so `swift run` builds skip them. So does the icon-dump run in
  `make-app.sh`, which starts the binary inside a `.app` folder before its
  Info.plist exists.
- One logical XProtect scan run interleaves several processes, so activity
  clustering splits on time gaps only, never on process changes.
- Nothing blocks Swift Concurrency's fixed-width cooperative pool, because
  blocking it starves every task in the app. Subprocesses use readability and
  termination handlers (no thread is held while one runs), and filesystem
  walks and hashing run on dedicated GCD queues.
- SwiftUI: a bare `.task {}` placed *after* `.id(x)` sits outside the
  identity `.id` establishes, so it runs once and never re-runs when `x`
  changes. The quarantine detail pane needs `.task(id: event.id)`; without
  it, selecting a second event never starts its lookups and the pane spins
  forever. No model-level test catches this, so verify with `EXCUBIA_UITEST`.

## Repo hygiene

Enable the secret-scanning pre-commit hook once per clone:

```sh
git config core.hooksPath .githooks
```

It blocks staged changes resembling keys, tokens, credentials, home paths,
or email addresses. Fixtures use `/Users/x` (one letter is allowed), and
`/Users/Shared` is exempt because it is a system folder, not a user.
Machine-specific patterns go in
`.git/info/personal-patterns` (never committed). Bypass a false positive
with `git commit --no-verify`.
