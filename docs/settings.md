[← Security](../README.md)

# Settings

All of them are in **Admin → Configuration Settings → Security**.

| Setting           | Default                  | Meaning                                                                          |
| ----------------- | ------------------------ | -------------------------------------------------------------------------------- |
| `audit`           | on                       | Keep the audit log.                                                              |
| `audit_retention` | 365                      | Days to keep entries (0: forever).                                               |
| `audit_syslog`    | off                      | Also send every entry to syslog (facility `auth`, tag `dokuwiki-audit`).         |
| `audit_tokenuse`  | `daily`                  | API token logins: `daily` (first per user and address each day), `all` or `off`. |
| `audit_watch`     | on                       | Watch the configuration, ACL, user and plugin files.                             |
| `audit_media`     | on                       | Record uploads.                                                                  |
| `audit_denied`    | on                       | Record refused pages and actions.                                                |
| `throttle_ip`     | 10                       | Failed logins per address and window before it's blocked (0: no limit).          |
| `throttle_user`   | 0                        | The same per user name (off: it lets anyone lock a user out).                    |
| `throttle_window` | 15                       | Minutes.                                                                         |
| `token_maxage`    | 0                        | Refuse API tokens older than this many days (0: never).                          |
| `token_mask`      | on                       | Show the API token only right after it was generated.                            |
| `alert_mail`      | _empty_                  | Email address(es) for alerts.                                                    |
| `alert_events`    | all but `access_refused` | What to alert on.                                                                |
| `alert_failures`  | 5                        | Failed logins within an hour that count as repeated.                             |
| `secrets_dir`     | _empty_                  | Folder for secrets files (empty: `secrets` next to the DokuWiki folder).         |
