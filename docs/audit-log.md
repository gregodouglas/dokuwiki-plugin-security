[← Security](../README.md)

# Audit log

**Admin → Audit log** lists entries newest first, filtered by day, event, result, user or text. From the command line:

```sh
php bin/plugin.php security log --from 2026-12-01 --event login --result failure
php bin/plugin.php security log --json -n 1000 > audit.jsonl
```

## What is recorded

| Event                                                              | When                                                                                                                                                                                                                                                    |
| ------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `login`                                                            | Password logins (form, HTTP basic auth, API `core.login`), success or failure. Cloudflare Access sign-ons (via the [cloudflare plugin](https://github.com/gregodouglas/dokuwiki-plugin-cloudflare)). Sessions resumed from a cookie are not new logins. |
| `login_throttled`                                                  | An address (or user) was blocked after too many failed logins.                                                                                                                                                                                          |
| `logout`                                                           | A logged-in user logs out.                                                                                                                                                                                                                              |
| `api_token_login`                                                  | API requests with a DokuWiki token. Successes: the first per user and address each day (`audit_tokenuse`). Failures, including tokens refused for age (`reason: expired`): once an hour per address.                                                    |
| `api_token_regenerated`                                            | A user generates a new API token.                                                                                                                                                                                                                       |
| `password_reset_requested`                                         | Someone asks for a new password.                                                                                                                                                                                                                        |
| `user_registered`, `user_created`, `user_modified`, `user_deleted` | Any account change: registration, profile, user manager or API. It records who made the change and which fields changed (values for name, email and groups; never passwords).                                                                           |
| `admin_change`                                                     | A form posted on an admin page. Field names always; values only for known-safe fields.                                                                                                                                                                  |
| `admin_denied`, `access_denied`                                    | An admin page, or a page or action, refused for lack of permission.                                                                                                                                                                                     |
| `page_deleted`, `media_uploaded`, `media_deleted`                  | Deletions and uploads.                                                                                                                                                                                                                                  |
| `config_changed`                                                   | Configuration, ACL, user or plugin files changed, whether in the wiki, from the command line or on disk.                                                                                                                                                |
| `security_applied`                                                 | An item of the security check fixed with **Apply**.                                                                                                                                                                                                     |
| `core_modified`                                                    | The integrity check found modified or missing core files, or unknown PHP files.                                                                                                                                                                         |
| `audit_tampered`                                                   | The daily check of the hash chain found changed, removed or inserted entries.                                                                                                                                                                           |
| `access_enforced`                                                  | The cloudflare plugin refused a request that bypassed Cloudflare Access.                                                                                                                                                                                |
| `audit_started`                                                    | The first request after installing: the baseline of the watched files.                                                                                                                                                                                  |

Each entry carries the time (UTC), user, real client address, user agent, how they came in (`via`), the result and details.

**Never recorded:** passwords, password hashes and API tokens; setting values whose name looks secret (`pass`, `secret`, `token`, `key`, `salt`, `credential`), which show as `***`; the contents of `local.protected.php`, only that it changed; and the values of user records (`users.auth.php` changes are recorded as "which user, which fields").

## Storage, retention and tamper evidence

- **Format:** one JSON line per entry, one file per UTC day, in `data/audit/`. Not `data/log/`: DokuWiki deletes everything there after `logretain` days (3 by default).
- **Retention:** `audit_retention` days (default 365; 0 keeps everything), pruned once a day by DokuWiki's background task (the taskrunner image), not in a visitor's request.
- **Hash chain:** each entry carries `prev`, the SHA-256 of the line before it, across day files. `php bin/plugin.php security verify` walks the chain (exit code 1 on a break), and so does the security check. The daily housekeeping verifies it as well and alerts on new breaks.
- **If it can't be written:** a failed audit write (a full disk, or today's file owned by another user after a command-line run) never breaks a page. The failure goes to DokuWiki's error log, and the entry itself to syslog with `audit_syslog` on. An entry is written whole or not at all, so the chain is intact once there is room again. The security check row "Audit and throttle folders writable" turns red until it is fixed.
- **Access denied entries** are recorded once per address, page and action an hour.
- **Off-server copy:** anyone with admin rights or code execution on the server can edit local files, and could even recompute the chain after an edit. Switch on `audit_syslog` and forward syslog (facility `auth`, tag `dokuwiki-audit`) to another machine. That copy, with its hashes, is the record they can't reach.
