<img src="docs/images/excubia-icon.png" width="72" align="left" hspace="12" alt="Excubia Malware Monitor icon">

# Excubia Malware Monitor

See what XProtect and Gatekeeper caught on your Macs — malware visibility for Mac fleets.

Formerly **xVigil**. Renamed in December 2026 to avoid confusion with an unrelated product.
Upgrading from xVigil? See [CHANGELOG.md](CHANGELOG.md): settings carry over,
but Full Disk Access and Start at login must be granted again.

**A macOS security dashboard.** Apple ships real protection with every Mac
(XProtect malware scanning, Gatekeeper, quarantine), but it all works in
silence: scans you never see, verdicts you never read, records buried in
databases you'd never open. Excubia lives in your menu bar and puts that
machinery on screen, loudly, when something is found.

**What it does:**

- **Watches.** Sweeps XProtect's activity in the background. A detection
  turns the menu bar shield red, posts a notification, and files into a
  Detections pane, where it stays until you dismiss it.
- **Explains.** Every quarantine event on your Mac: what was downloaded, by
  which app, from where. Drill down to the file on disk, today's Gatekeeper
  verdict, its code-signature chain, and the log activity around the moment
  it arrived.
- **Scans.** On-demand and scheduled ClamAV scans of the places Apple's
  tools never proactively check, with one-click ClamAV and signature updates
  through Homebrew. Remove what they find, and restore it if the scanner was
  wrong. Excubia never removes anything on its own.
- **Monitors.** A file watchlist for IOC hunting, integrity tracking, and
  content inspection, fed locally or from a remote HTTPS feed.

## Install

Grab `Excubia-Malware-Monitor-x.y.z.zip` from [Releases](https://github.com/ServerWrestler/excubia/releases),
unzip, and drag `Excubia Malware Monitor.app` to Applications. Releases are ad-hoc signed, so
macOS blocks the first launch (yes, the Gatekeeper-visibility app has to get
past Gatekeeper first). To allow it once:

1. Double-click `Excubia Malware Monitor.app`. macOS reports that it was blocked.
2. Open **System Settings > Privacy & Security** and scroll to **Security**.
3. Click **Open Anyway** next to the Excubia message, then confirm.

If you don't see the button, try opening the app again first. After this it
opens normally.

"Open Anyway" skips Apple's check, so only do it for software you trust.
Excubia is open source, so you can read the code, or build it yourself (a copy
you build is not quarantined, so macOS doesn't block it):

```sh
scripts/make-app.sh <version>   # produces "dist/Excubia Malware Monitor.app" and a zip
```

Requires macOS 15+. ClamAV (`brew install clamav`) is optional, only needed
for scanning. Grant Excubia Full Disk Access for complete file search.

## Documentation

- [The dashboard, section by section](docs/dashboard.md): what Detections,
  Quarantine Events, XProtect Activity, On-Demand Scan, File Monitor, and
  Protection Status each do
- [Example remote feed](feeds/README.md): macOS persistence watchlist,
  feed schema, and validator
- [Development notes](docs/development.md): layout, CLI harness, macOS
  gotchas, repo hygiene

## License

Copyright (C) 2026 Eric Chadbourne. Excubia is free software, released under
the [GNU General Public License, version 3 or later](LICENSE). XProtect and
Gatekeeper are Apple technologies and ClamAV is a Cisco project; Excubia is
independent and not endorsed by either.

## Next ideas

- `log stream` for live tailing instead of polled `log show`
- Notifications on new quarantine events (new findings already notify)
- Drop-a-file-to-verify: `spctl`/`codesign` verdict for any file
- More scan engines behind `ScanEngine` (YARA, rkhunter). File-on-write
  monitoring stays out of scope (it needs an Endpoint Security entitlement)
