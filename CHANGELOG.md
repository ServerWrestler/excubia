# Changelog

## Unreleased: renamed to Excubia Malware Monitor

xVigil is now **Excubia Malware Monitor** (Excubia for short). The new name
avoids confusion with an unrelated product. The repository moves to
https://github.com/ServerWrestler/excubia; the old URL redirects.

What changes for you:

- The app is now `Excubia Malware Monitor.app`, with bundle identifier
  `io.github.serverwrestler.excubia` (was `io.github.serverwrestler.xVigil`).
  Release downloads are named `Excubia-Malware-Monitor-x.y.z.zip`.
- **Your settings carry over.** On first launch Excubia copies your xVigil
  preferences (scan folders and schedule, update-check settings, followed
  feeds) and `~/Library/Application Support/xVigil` (the File Monitor
  watchlist and its state) to the new locations. The old copies are left in
  place; delete them once you're happy.
- **Grant permissions again.** macOS ties permissions to the app's identity,
  so the new name starts without them:
  1. Quit xVigil and move `xVigil.app` to the Trash.
  2. Open `Excubia Malware Monitor.app`. Like earlier releases it is ad-hoc
     signed, so allow it once under **System Settings > Privacy & Security >
     Open Anyway**.
  3. Give it **Full Disk Access** (System Settings > Privacy & Security >
     Full Disk Access) for complete file search, and remove the old xVigil
     entry there.
  4. If you used **Start at login**, turn it on again in the Protection
     Status pane, and remove xVigil from System Settings > General > Login
     Items.
- Command-line tools are renamed: `xvigil-cli` is now `excubia-cli`.

### Also in this release

- **Real XProtect Remediator detections are now recognized.** Remediator
  reports results as `ThreatDetected` (one word), which the old keyword
  matching missed. Excubia now reads the report's status fields.
- **Findings stay until you dismiss them.** Detections are saved across
  restarts and no longer drop out after the 24-hour sweep window. Dismiss
  them one at a time or all at once; dismissed ones can be shown again.
- **Notifications** for new findings. Clicking one opens Detections.
- **No more false all-clear.** If Excubia can't read the XProtect logs, the
  Detections pane, popover and menu bar shield say so instead of showing a
  green "No detections".
- **File Monitor safety:** the 2-second regex budget is now enforced while a
  pattern runs, so a pathological pattern in a remote feed can't hang a
  check, and remote feeds are capped at 1 MB.
- **Excubia Agent:** `excubia-agent unenroll` now keeps the replay ledger,
  so re-enrolling against the same feed can't re-run jobs that already ran.

The app is still report-only.

## Earlier releases

Releases 0.1.0 to 1.4.0 were published as xVigil. Their notes are on the
[Releases page](https://github.com/ServerWrestler/excubia/releases).
