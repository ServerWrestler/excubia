# Publish a File Monitor feed

A feed is a JSON file on an HTTPS server. Anyone following it enters its URL
in **File Monitor**, under **Remote source**, and clicks **Fetch now**.

## Feed format

```json
{
  "version": 1,
  "reportTo": "mailto:reports@example.com",
  "entries": [
    {
      "id": "0b7e7c52-6f0e-4c1b-9a53-2f1d8c4e7a01",
      "target": "~/Library/LaunchAgents/*.plist",
      "label": "Launch agent runs from a temporary folder",
      "notes": "High. MITRE T1543.001.",
      "contentPatterns": ["<string>/(private/)?tmp/"],
      "alertConditions": ["onMatch"]
    },
    {
      "id": "5d2f9a3e-8c47-4b60-b1de-7e3a90c6f202",
      "target": "/etc/hosts",
      "label": "Hosts file changed",
      "trackIntegrity": true,
      "alertConditions": ["onChange"]
    }
  ]
}
```

| Field | Meaning |
| --- | --- |
| `target` | Required. File, folder, or wildcard path. |
| `id` | A unique UUID. Keep it the same between updates, or Excubia loses track of changes. |
| `label`, `notes` | Shown in File Monitor. |
| `recursive` | `true` includes subfolders. |
| `trackIntegrity` | `true` detects changed files. Needed for `onChange`. |
| `contentPatterns` | Regular expressions to look for in text files and plists. |
| `alertConditions` | `onPresence` (file found), `onAbsence` (file missing), `onChange`, `onMatch` (pattern found), or `onNewFile`. |

`reportTo` is optional: an email address (`mailto:`) or an `https://` page
where subscribers can report false positives and suggest entries. Without
it, their reports go to the Excubia project.

A feed can be up to 1 MB, with 200 entries, 32 patterns per entry, and 512
characters per pattern. Check yours before publishing:

```sh
scripts/validate-feed.py watchlist.json
```

## Host it with Apache on Ubuntu

You need a site that already works over HTTPS. These steps require a license
key to fetch the feed. For a public feed, do only step 1.

1. Save the feed as `feeds/watchlist.json` in your site's folder.

2. Generate a secret, then add a subscriber, pasting the secret as the
   password. Leave out `-c` after the first one, because it erases the list.

   ```sh
   openssl rand -hex 16
   sudo htpasswd -B -c /etc/apache2/feed-keys acme
   ```

3. In your site's file in `/etc/apache2/sites-available`, add this inside
   `<VirtualHost *:443>`:

   ```apache
   <Location "/feeds">
     SSLRequireSSL
     AuthType Basic
     AuthName "Excubia feed"
     AuthUserFile /etc/apache2/feed-keys
     Require valid-user
   </Location>
   ```

4. Check the configuration and reload Apache:

   ```sh
   sudo apache2ctl configtest && sudo systemctl reload apache2
   ```

The subscriber's license key is `acme:` followed by the secret. They enter it
under the feed URL (needs a version later than 1.7.0). To cancel it:

```sh
sudo htpasswd -D /etc/apache2/feed-keys acme
```

**Using Cloudflare?** Error 526 means it doesn't trust your server's
certificate. Install one from **SSL/TLS → Origin Server** in Cloudflare.
