# Changelog

## 1.10.1 (2026-12-12)

- **Fixed: feed license keys were saved outside the Keychain.** Versions
  1.8.0 to 1.10.0 left a copy of the key, and of private feeds, in
  Excubia's network cache. Feeds are no longer cached, and Excubia deletes
  the old cache once after you update.
- File Monitor now shows Remote source and Check first, then Entries and
  Results.

## 1.10.0 (2026-12-12)

- **Report false positives.** Findings have a **Report false positive…**
  button. You see and can edit the report before anything is sent. It goes
  to whoever can fix the problem: the feed's publisher by email, or
  ClamAV's form for scan findings.
- **Suggest files to watch** from File Monitor, either by path or from
  one of your own entries.
- **Help → Report a Problem…** starts an email to the Excubia project.
- Feeds can name where they take reports with `reportTo`.

## 1.9.1 (2026-12-10)

- **File Monitor checks automatically by default.** The switch is now
  called **Check automatically** and sits under **Check**, since it covers
  your own entries as well as a feed's. If you turned it off, it stays off.
  Turning it on checks right away if a check is due.

## 1.9.0 (2026-12-10)

- **Type a path to scan.** On-Demand Scan accepts typed paths, for folders
  Finder hides such as `/opt/homebrew`.
- The dashboard sidebar now lists Detections, On-Demand Scan, File Monitor
  and Removed Items first.

## 1.8.0 (2026-12-04)

### File Monitor

- **License keys for private feeds.** Enter the key a feed's publisher gave
  you under the feed URL. It's saved in your Keychain and sent only to the
  site you used it with.

## 1.7.0 (2026-12-03)

### Removing files

- **Remove flagged files.** Virus scan findings have a **Remove…** button.
  After you confirm, the file moves to a holding folder. If it's inside an
  app, the whole app goes, and Excubia quits it first.
- **Removed Items** lists everything you've removed. Restore an item, or
  delete it permanently. Excubia never removes anything on its own.
- Excubia refuses when the file has changed since the scan, or when it's
  part of macOS, a mailbox, or a photo library.

### Installing

- Releases are now signed with an Apple Developer ID and notarized, so macOS
  no longer blocks the first launch. If you gave Excubia Full Disk Access,
  you may need to grant it again after this update.

### Excubia Agent

- Fixed: if the agent stopped while removing an app, `restore` couldn't put
  the app back.

## 1.6.0 (2026-12-03)

### File Monitor

- **New file appears** (`onNewFile`): alert when a file shows up that
  wasn't there at the previous check, such as a new launch agent, whatever
  it contains. The first check only records what's there, and files that
  only became visible (after granting Full Disk Access) don't count as new.
- **Unreadable folders are reported.** A folder an entry can't list now
  shows up as a problem in its results instead of looking empty.
- **Binary plists are inspected.** Content patterns now see binary plists
  (written by `defaults` and many apps) as XML, so entries like `LoginHook`
  in `com.apple.loginwindow.plist` can match.
- Feeds that use an alert condition this version doesn't know skip that
  condition instead of being rejected outright.
- **GitHub page links work as feed URLs.** A `github.com/.../blob/...` link
  is fetched as the raw file. Other web pages, and JSON that isn't a feed,
  now say so instead of "malformed".
- Fixed: an existing but empty folder target was reported as missing.

`onNewFile` needs this version: Excubia 1.5.0 and earlier reject a whole
feed that uses it.

## 1.5.0 (2026-12-01): renamed to Excubia Malware Monitor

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
