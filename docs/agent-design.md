# Excubia Agent: design

Status: Phase 1 built (command-line only; see [agent.md](agent.md)).
Nothing here ships in the Excubia menu bar app.

Excubia Agent lets a managed service provider (MSP) act on the Macs it looks
after. A typical example is removing an app that breaks a customer's policy.
It is a separate, opt-in component. The Excubia menu bar app only
removes files its user picks, and never runs anything it is told to.

## Threat model

An agent that runs commands on many Macs is one of the most valuable things
an attacker can take over. Several of the largest MSP breaches came through
remote-management tools. The design assumes:

- **The server will be compromised one day.** The web panel, database,
  hosting, or an operator's password. None of these alone may be able to
  run anything on a Mac.
- **The network is hostile.** Jobs may be read, delayed, dropped, or
  replayed in transit.
- **Operators make mistakes.** A job aimed at the wrong app or the wrong
  Mac must fail safely.

Out of scope: an attacker who is already root on the Mac (they can do
anything the agent can), and an attacker who holds the offline signing keys
(protected by the signing ceremony, see below).

## Core rule: the server never holds a key that can run a job

Every job is signed with ECDSA P-256 keys held offline by the MSP. Each Mac
pins the public keys when it is enrolled and refuses any job that is not
signed by enough of them. The server only stores and serves signed jobs. A
compromised server can withhold or delay jobs, but it can't create, change,
or retarget one.

P-256 was chosen over Ed25519 so signing keys can live in hardware: the
Secure Enclave on the operator's Mac (`excubia-jobs keygen
--secure-enclave`), or later a YubiKey (PIV). A Secure Enclave key can't be
copied off the machine that created it.

## Jobs

### Payload

A job is a JSON document:

```
{
  "format": "excubia-job",
  "version": 1,
  "id": "5E3B1C9A-...",                 job UUID, also the replay key
  "org": "acme-msp",                    must match the Mac's enrollment
  "issuedAt": "2026-11-20T15:00:00Z",
  "expiresAt": "2026-11-21T15:00:00Z",
  "targets": { "devices": ["<device id>", ...] },   or { "allDevices": true }
  "reason": "Policy 4.2: unapproved remote access tool",
  "action": { "type": "removeApp",
              "bundleID": "com.example.remote",
              "teamID": "ABCDE12345" }
}
```

`reason` is shown to the user and recorded in the audit log, so every
action carries its justification.

### Envelope and signatures

JSON has no single canonical byte form, so signatures cover the exact
payload bytes rather than a re-serialized object:

```
{
  "payload": "<base64 of the payload JSON bytes>",
  "signatures": [ { "keyID": "<hex>", "signature": "<base64>" } ]
}
```

- The signed message is the ASCII domain tag `excubia-job-v1` plus a
  newline, followed by the payload bytes. The tag stops a signature made
  for anything else from being reused as a job signature.
- `keyID` is the first 16 bytes of SHA-256 over the public key, in hex. The
  agent computes key IDs itself and never trusts the ones a job claims;
  `keyID` only says which pinned key to try.
- Signatures are counted per distinct trusted key. Two signatures from the
  same key count once.
- The agent checks signatures **before** it parses the payload, so
  unsigned input never reaches the JSON decoder.

### Feed

A feed is `{ "version": 1, "jobs": [ envelope, ... ] }` served over HTTPS.
Because each job is signed, the host doesn't need to be trusted: Phase 1
can serve the feed as a static file from GitHub, S3, or any web server.
Limits: 1 MB per feed, 100 jobs, 64 KB per payload. One bad job is
rejected and logged; the rest of the feed still runs.

## Checks before a job runs

In order. Any failure rejects the job and writes an audit record.

1. **Signatures**: at least the required number of distinct pinned keys
   signed the exact payload bytes.
2. **Format**: `format` is `excubia-job`, `version` is supported, and the
   action type is known. Unknown action types are rejected, never ignored.
3. **Organization**: `org` equals the enrolled organization, so a job
   signed for one customer can't run at another that trusts the same MSP
   key.
4. **Targeting**: this Mac's device ID is listed, or the job says
   `allDevices` and enrollment allows that.
5. **Time**: `issuedAt <= now + 5 min` and `now <= expiresAt`. The lifetime
   (`expiresAt - issuedAt`) may not exceed the enrolled maximum (default 7
   days), so an old signed job can't wait in a feed for months.
6. **Policy**: enrollment allows this action type, and the number of
   signatures meets that type's threshold.
7. **Replay**: the job ID is not in the ledger.

The required signature count comes from the Mac's enrollment, never from
the job, so a job can't lower its own bar.

## Execution: at most once

Destructive actions must never run twice. The agent writes the job ID to
the replay ledger **before** acting. If the Mac crashes or the agent is
killed mid-action, the job is not retried; the audit log shows it started
and never finished, and the operator decides what to do. Ledger entries
are kept until the job's expiry has passed (after that the time check
rejects it anyway), so the ledger stays small.

## Actions

Typed actions come first. Each checks that it's touching what it was
asked to touch.

### `removeApp` (Phase 1)

Fields: `bundleID` (required), `teamID` (required unless
`allowUnsigned: true`), `quitIfRunning` (default true).

1. Find every `.app` in `/Applications` (two levels deep, so
   `/Applications/Utilities` is covered) and `~/Applications` whose
   `CFBundleIdentifier` equals `bundleID`.
2. Check each one's code signature with the Security framework. The
   signature must be valid and its Team ID must equal `teamID`. A lookalike
   app with the same bundle ID but another developer's signature is
   **skipped and reported**, never removed. Unsigned or ad-hoc signed apps
   are only removed when the job says `allowUnsigned: true`.
3. If it's running and `quitIfRunning` is set, send SIGTERM to every
   process whose executable is inside the bundle, wait 10 seconds, then
   SIGKILL whatever is left.
4. Move the bundle to the holding folder,
   `<agent data>/Removed/<job id>/`. Nothing is deleted, so
   `excubia-agent restore <job id>` puts it back.
5. Succeed if at least one copy was removed and none failed. "Not
   installed" is reported as its own outcome, not as a failure.

### Planned

| Action | Notes |
| --- | --- |
| `quitProcess` | by bundle ID or code-signing identity, not by name |
| `unloadLaunchItem` | unload and move a launch agent/daemon plist to holding |
| `collectFile` | upload a file for investigation (needs the Phase 3 server) |
| `runScript` | any shell script; see below |

`runScript` comes last and stays off unless enrollment enables it. It
needs at least two signatures from different keys (two-person approval),
runs with a fixed environment and absolute paths, a timeout (default 5
minutes), and output capped at 64 KB. The audit record stores the script's
SHA-256, so what ran can always be matched to an approved script.

## Enrollment

An MSP enrolls a Mac with an enrollment file:

```
{
  "version": 1,
  "org": "acme-msp",
  "feedURL": "https://jobs.example.com/acme/feed.json",
  "trustedKeys": [ "<base64 P-256 public key>", ... ],
  "policy": {
    "allowedActions": ["removeApp"],
    "requiredSignatures": { "removeApp": 1, "runScript": 2 },
    "allowAllDevices": false,
    "maxJobLifetimeHours": 168
  }
}
```

The agent's device ID is the Mac's hardware UUID (`excubia-agent id` prints
it), so the MSP can target jobs. Unenrolling (`excubia-agent unenroll`)
removes the enrollment and keys. The audit log and the replay ledger are
kept: without the ledger, re-enrolling against the same feed would run every
unexpired job again, for example removing an app the user had restored.

Phase 2 moves enrollment into a root-owned location and lets it arrive as
an MDM configuration profile, so a user can't swap the pinned keys.

## Audit log

An append-only JSON Lines file. Each record includes the time, job ID,
action summary, reason, signer key IDs, and outcome (`rejected`,
`started`, `succeeded`, `failed`, `notInstalled`), plus detail text. Each
record also carries the SHA-256 of the previous line, forming a hash chain:
`excubia-agent log --verify` detects an edited record or one removed from
the middle. It can't detect records cut off the end, and anyone who can
write the file can rebuild the whole chain; Phase 3 ships records to the
server as they're written, which closes both gaps.

Rejected jobs are logged once each, marked unverified, since their
contents can't be trusted. Routine skips (another Mac's job, an expired
job, one already run) aren't logged, so polling a shared feed doesn't fill
the log.

## Transparency

The person using the Mac can always see what was done and why:

- `excubia-agent log` (Phase 1).
- An "Organization actions" pane in Excubia and a notification such as
  "Your IT provider removed Foo.app: Policy 4.2" (Phase 2).
- The menu bar app reads the agent's audit log. It never executes jobs.

Many jurisdictions require employers to tell employees about monitoring
and remote management. The visible log supports that, but it doesn't
replace the MSP's own notice.

## Privileges and Apple requirements

- **Phase 1** runs as the logged-in user. It can remove apps that user
  owns (typical for drag-installed apps on a single-user Mac) and fails
  with a clear message otherwise.
- **Phase 2** adds a LaunchDaemon registered with `SMAppService.daemon`,
  approved by the user or by MDM. It needs a Developer ID signature and
  notarization. Moving apps also needs the App Management privacy
  permission; MDM can grant it with a PPPC profile
  (`SystemPolicyAppBundles`).
- The daemon will verify and execute; the menu bar app and any UI only
  display.

## Signing ceremony

- Generate signing keys with `excubia-jobs keygen --secure-enclave` on a
  dedicated, offline-capable Mac, or keep file keys on encrypted removable
  storage. Never put a private key on the server.
- Enroll at least two keys so one can be retired without re-enrolling
  every Mac, and so `runScript` can require two people.
- `excubia-jobs new` writes a payload template; review it, then
  `excubia-jobs sign`. A second operator adds a signature with
  `excubia-jobs sign` on the same envelope. `excubia-jobs feed` bundles
  envelopes into a feed.

## Phases

1. **Agent core, no server** (built; see [agent.md](agent.md)): job
   format, verification, replay ledger, hash-chained audit log,
   `removeApp` with holding and restore, the `excubia-agent` CLI (enroll,
   poll, log, restore), and the `excubia-jobs` operator tool (keygen, new,
   sign, feed, inspect).
2. **Privileged daemon**: Developer ID, notarization, `SMAppService`,
   root-owned enrollment via MDM profile, system-wide removal, scheduled
   polling, the Organization actions pane and notifications.
3. **Server**: enrollment, per-device job queues, result upload signed by
   a per-device key, audit log shipping, an approval workflow, and key
   rotation.
4. **`runScript`**, behind two-person signing and an enrollment setting.

## Known limits

- A compromised server can withhold or delay jobs. Expiry bounds the
  delay; Phase 3 adds "last seen" monitoring so a silent Mac is noticed.
- The agent trusts the Mac's clock. Changing it needs admin rights, which
  is out of scope.
- Revoking a key requires re-enrolling Macs until Phase 3 adds signed key
  rotation.
