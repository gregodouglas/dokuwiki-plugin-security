[← Security](../README.md)

# Command line

Run these as the site user, from the DokuWiki folder: `php bin/plugin.php security <command>`.

| Command                  | Does                                                                         | Exit code                      |
| ------------------------ | ---------------------------------------------------------------------------- | ------------------------------ |
| `check [--offline]`      | The security check, plus the access review findings.                         | 2 when something should change |
| `apply <id>`             | Fix one check item, e.g. `apply tok.maxage`.                                 |                                |
| `access`                 | The access review table.                                                     |                                |
| `integrity`              | Compare the core files with the official release.                            | 2 on differences               |
| `verify`                 | Check the audit log's hash chain.                                            | 1 on a break                   |
| `log [filters] [--json]` | Show audit entries (`--from --to --event --user --result --search --limit`). |                                |
| `prune`                  | Delete audit days older than the retention.                                  |                                |
| `watch`                  | Compare the watched files now and record changes.                            |                                |
| `secrets [name …]`       | Where secrets come from, and permission warnings.                            | 1 on warnings                  |
| `alert-test`             | Send a test alert through every configured channel.                          |                                |
