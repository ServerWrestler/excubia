# The Excubia Dashboard

Open it from the menu bar shield → **Dashboard…**, or by clicking the red
detections banner.
While the dashboard is open, Excubia shows a Dock icon; close it and the app
returns to the menu bar. Seven sections in the sidebar:

## Detections

The one place every "something was found" lands, regardless of source:
XProtect log detections (a background sweep re-reads the last 24 hours of
XProtect activity every 30 minutes), on-demand or scheduled scan hits, and
File Monitor alerts. Any active finding also turns the menu bar shield red
and banners the popover. You never have to open this pane to learn that
something happened; the pane is where you investigate it.

Select a finding for its source, time, full detail, and, when it points at
a file, Reveal in Finder. A green "No detections" appears only after a sweep
has actually read the logs: verifiable quiet, not silence you have to trust.
If the sweep can't read the unified log, the pane shows an orange "Couldn't
read the XProtect logs" banner and "XProtect status unknown" instead, and the
popover and menu bar shield say so too.

**Findings stay until you dismiss them.** They're saved to
`~/Library/Application Support/Excubia/findings.json`, so a detection
survives a restart and stays listed after it ages out of the 24-hour sweep
window. Dismiss one from its detail pane or its right-click menu, or use
**Dismiss all**; **Show again** brings dismissed findings back.

- A dismissed XProtect detection stays dismissed: each logged detection is a
  one-off event.
- A dismissed scan or File Monitor finding stays hidden while later scans or
  checks keep finding the same thing. Once a complete scan or check no longer
  finds it, the dismissal is forgotten, so if it comes back it's shown again.

**Notifications.** Each new finding also posts a macOS notification (one
summary when more than three arrive at once). Clicking it opens this pane.
macOS asks for permission the first time Excubia has something to report.

**How XProtect detections are recognized.** XProtect Remediator writes a
short JSON result for each scanning module it runs, such as
`{"status_message":"NoThreatDetected","status_code":20,...}`. Excubia
reads those fields: `ThreatDetected` (code 21), any other status in the
21–29 range, and any status about a threat or remediation count as a
detection. Other XProtect log lines are matched against threat wording
(malware, trojan, "threat found"). Apple doesn't document these messages,
so treat the classification as best effort.

## Quarantine Events

Every download and attachment macOS has recorded in its quarantine database,
the bookkeeping behind Gatekeeper's "downloaded from the internet" prompts.
The list covers every row still in the database (macOS prunes it on its own
schedule) and loads as you scroll.

- **Search** matches URLs, sender fields, and app names.
- **Filters** are built from your actual data: the agent list is the apps
  that have really quarantined files on this Mac, and the type list contains
  only type numbers that occur in your database (including undocumented ones
  like GarageBand's "Type 7").
- **Select an event** for the full record plus three investigations:
  - **On disk**: locates the actual file by matching the event's UUID
    against `com.apple.quarantine` extended attributes in the likely
    locations (Downloads, Desktop, Documents, Applications, Messages and
    Mail attachment folders). If a location can't be read, the pane says so
    and explains that Full Disk Access would fix it. An incomplete search
    is never passed off as "not found." The most likely location is searched
    first, and the whole lookup is hard-bounded at 15 seconds, so the pane
    always resolves rather than spinning.
  - **Gatekeeper today**: for apps, installer packages, and disk images, a
    live `spctl` assessment of the found file. Every found file also gets
    its full code-signature chain via `codesign` (documents and archives
    are simply reported as unsigned).
  - **Log context**: XProtect/Gatekeeper unified-log entries from ±60
    seconds around the event.

## XProtect Activity

What Apple's own malware scanner has been doing, read from the unified log
and clustered by time gap into logical runs. A scheduled scan that emits
hundreds of log lines across several helper processes collapses into one
row. Rows are badged by significance (possible detection / Gatekeeper
assessment / scan activity / service activity); select one to read the raw
entries. Choose a window of the last 1 hour, 6 hours, 24 hours, or 3 days.

## On-Demand Scan

Active scanning of the places Apple's tools never proactively check, using
your own ClamAV install (`brew install clamav`). The engine section shows
whether the clamd daemon is running (fast scans) or scans fall back to
`clamscan` (slow start), and how old your signature databases are. Stale
signatures get a warning, because they give false confidence.

Pick folders, or type a path for ones Finder hides such as `/opt/homebrew`.
Scan on demand, or enable the daily/weekly schedule. Findings
stream in live and feed the Detections pane and red shield. Scanning never
changes your files.

**Removing a file.** Click **Remove…** next to a scan finding, here or in
Detections. Excubia shows what will be removed and asks you to confirm, then
moves it to [Removed Items](#removed-items). If the file is inside an app, the
whole app is removed, and Excubia quits it first. Excubia refuses if:

- the file may have changed since it was flagged (scan again first)
- it's part of macOS, or belongs to Excubia
- it's in a mail app's storage, or inside a photo library or similar package
- macOS doesn't allow it, for example because it needs an administrator

**Keeping ClamAV current.** When Homebrew and ClamAV are both installed, an
**Update ClamAV & signatures** button appears next to Re-check. It runs
`brew update`, `brew upgrade clamav`, then `freshclam`, in that order,
stopping at the first failure, with a checklist and live output. Only ClamAV
is upgraded; your other Homebrew packages are left alone. Scans, including
scheduled ones, are held while an update runs. It needs a network connection
and only ever runs when you click it.

If Homebrew or ClamAV is missing, the pane says so and suggests installing
it. Excubia never installs software itself. If Homebrew's `freshclam` has no
configuration yet, the pane explains how to create it.

## File Monitor

A file watchlist combining four checks per entry:

1. **Existence**: is the file there? Listing a path because *finding it is
   bad news* (IOC hunting) is the default: a plain entry alerts when the
   file appears. Flip to alert-on-missing for sentinel files.
2. **Integrity**: SHA-256 baseline on first sight, alert when the hash
   changes.
3. **Pattern targets**: globs and recursive directories (`~/Library/
   LaunchAgents/*.plist`), capped at 500 files per entry.
4. **Content inspection**: regex search inside readable text files and
   plists (binary plists are converted to XML first; other binaries and
   files over 1 MB are skipped).
5. **New files**: with **New file appears** on, an entry alerts when a file
   shows up that wasn't there at the previous check, for example a new
   launch agent, whatever it contains. The first check only records what's
   there.

If a folder an entry points into can't be read (it needs Full Disk Access,
or only root can read it), the entry shows that as a problem in its results
instead of staying silent, so an unreadable folder never looks like an empty
one.

Entries are yours (created in the pane, stored in
`~/Library/Application Support/Excubia/watchlist.json`, hand-editable) or
fetched from a remote HTTPS feed, an IOC list you or your team publish.
See [how to publish a feed](../feeds/README.md).
Click an entry to see its notes, target, source, checks, content patterns,
and latest results. Feed entries can't be edited, so this is where their
notes (severity, MITRE IDs, known false positives) show up.

Some feeds need a **license key** from their publisher. Excubia saves it in
your Keychain and sends it only to the site you used it with. If the key
expires, you keep the entries you have but get no updates.

Each fetch replaces every feed entry, so fetching a different URL swaps one
feed for another. Entries that stay in the feed keep their integrity
baselines; entries that leave it lose them, along with any alert they
raised. **Stop following** clears the feed URL and license key, and removes
all feed entries. Your local entries are never touched.

**When checks run.** Click **Check now** at any time. **Check automatically**
(on unless you turn it off) also checks every entry, yours and the feed's,
hourly or daily. If you follow a feed, it's downloaded again first. Checks
only run while Excubia is open, and can start up to 15 minutes after they're
due. If one is overdue when Excubia opens, it runs right away. Alerts land in
Detections like everything else. Excubia can't remove files found by File
Monitor.

**Reporting problems.** Think a finding is wrong? Click **Report false
positive…** on it. Excubia shows the report first, and you can edit it. It
includes the file's path (with your home folder shown as `~`), its SHA-256,
and who signed it, but never the file itself. Where it goes depends on what
flagged the file:

- **File Monitor feed entries:** an email to the feed's publisher, from your
  mail app
- **On-Demand Scan:** ClamAV's false-positive form, in your browser. Excubia
  copies the report so you can paste it in.
- **XProtect:** Apple has no public form, so Excubia only lets you copy the
  report

To suggest a file the feed should watch, click **Suggest a file to watch…**
under Entries, or open one of your own entries and click **Suggest for the
feed…**. For anything else, choose **Help → Report a Problem…** while the
dashboard is open. Nothing is sent until you send it.

## Removed Items

Everything you've removed, with what it was flagged as and where it came from.

- **Restore** puts an item back where it was. It never replaces a file that's
  there now. The next scan will flag the item again.
- **Delete** removes it permanently.

Items stay until you choose. They're kept in
`~/Library/Application Support/Excubia/Removed`, stored so they can't be
opened by accident, and scans ignore that folder.

## Protection Status

The health snapshot: Gatekeeper enabled, XProtect definition and Remediator
versions. Also home to app settings: start at login (registers in System
Settings → Login Items), and the update check (daily/weekly/monthly, a
single anonymous request to GitHub Releases; new versions are linked, never
auto-installed).
