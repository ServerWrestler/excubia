# Excubia Agent: Phase 1 guide

Excubia Agent lets an MSP run signed jobs on the Macs it manages. Phase 1
supports one action, `removeApp`, runs as the logged-in user, and reads
jobs from a static feed. The design, threat model, and roadmap are in
[agent-design.md](agent-design.md).

The agent is separate from the Excubia menu bar app, which only removes
files its user picks. Two command-line tools make up Phase 1:

- `excubia-jobs` runs on the operator's Mac: keys, job payloads, signing,
  feeds.
- `excubia-agent` runs on each managed Mac: enroll, poll, log, restore.

Build both with `swift build -c release`; they land in `.build/release/`.

## 1. Create signing keys (operator)

Use a trusted Mac that never hosts the feed. Make at least two keys, held
by two different people:

```sh
excubia-jobs keygen --out alice.key --secure-enclave
excubia-jobs keygen --out bob.key --secure-enclave
```

Each prints a key ID and a public key. With `--secure-enclave` the private
key never leaves that Mac's Secure Enclave, and the key file is useless
anywhere else. Without it, the file holds the private key itself (mode
600); keep it on encrypted storage.

## 2. Enroll a Mac

Write an enrollment file with your organization, the feed URL, and the
public keys:

```json
{
  "version": 1,
  "org": "acme",
  "feedURL": "https://jobs.example.com/acme/feed.json",
  "trustedKeys": ["<alice public key>", "<bob public key>"],
  "policy": {
    "allowedActions": ["removeApp"],
    "requiredSignatures": { "removeApp": 2 },
    "allowAllDevices": false,
    "maxJobLifetimeHours": 168
  }
}
```

On the Mac:

```sh
excubia-agent enroll acme-enrollment.json
excubia-agent id        # the device ID to put in jobs
```

`requiredSignatures` lives in the enrollment, not in jobs, so a job can't
lower its own bar. Enrollment fails if it asks for more signatures than it
pins keys.

## 3. Write, review, and sign a job (operator)

```sh
excubia-jobs new --org acme --device <device id> \
  --bundle-id com.example.remotetool --team-id ABCDE12345 \
  --reason "Policy 4.2: unapproved remote access tool" \
  --hours 24 --out remove-remotetool.json
```

Find an app's Team ID with `codesign -dv /Applications/Tool.app` (the
`TeamIdentifier` line). Only copies signed by that team are removed; a
lookalike with the same bundle ID from anyone else is skipped and
reported. For unsigned apps use `--allow-unsigned` instead of `--team-id`.

Read the payload file, then sign it. A second operator adds their
signature to the same envelope:

```sh
excubia-jobs sign --key alice.key remove-remotetool.json --out remove-remotetool.signed.json
excubia-jobs sign --key bob.key remove-remotetool.signed.json
excubia-jobs inspect remove-remotetool.signed.json
```

## 4. Publish

```sh
excubia-jobs feed --out feed.json remove-remotetool.signed.json other-job.signed.json
```

Upload `feed.json` to the enrollment's `feedURL`. Any HTTPS host works,
because every job is signed: the host can withhold a job but can't create
or change one. Leave finished jobs in the feed until they expire if you
like; each Mac runs a job at most once.

## 5. Run (Mac)

```sh
excubia-agent poll                 # fetch the feed and run what's due
excubia-agent poll --file feed.json  # same, from a local copy
```

Phase 1 has no scheduler; run `poll` by hand or from a launchd agent. A
job runs only if every check passes: enough pinned signatures, the right
organization, this device targeted, not expired, an allowed action, and
not already run. The job is recorded as started **before** it runs, so a
crash never runs it twice.

`removeApp` quits the app (SIGTERM, then SIGKILL after 10 seconds) and
moves it to `~/Library/Application Support/Excubia Agent/Removed/<job id>/`.
Nothing is deleted.

## 6. Review and undo (Mac)

```sh
excubia-agent log            # what ran, why, and who signed it
excubia-agent log --verify   # check the audit log's hash chain
excubia-agent restore <job id>
excubia-agent unenroll       # keeps the log, the replay ledger, and any held apps
```

## Phase 1 limits

- Runs as the user, so it can only remove apps that user can move. An app
  owned by another account, or protected by macOS App Management, fails
  with a clear message. System-wide removal needs the Phase 2 privileged
  helper (Developer ID signed and notarized).
- No server: no result reporting, no per-device queues, no key rotation.
- The person using the Mac sees actions only through `excubia-agent log`
  until Phase 2 adds the Organization actions pane and notifications.
