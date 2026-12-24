# Security for DokuWiki

**See what happens in your wiki, find what's misconfigured, and close the gaps DokuWiki leaves open.**

One plugin, with no outside service required.

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![DokuWiki](https://img.shields.io/badge/DokuWiki-2024--02--06%20%22Kaos%22%20or%20later-2ea44f.svg)](https://www.dokuwiki.org/changes)
[![PHP](https://img.shields.io/badge/PHP-8.2%2B-777bb4.svg)](https://www.php.net/supported-versions.php)

## Features

- **Audit log** of logins, account and admin changes, deletions and refused access, even of settings edited on disk. Entries are chained, so tampering shows.
- **Security check** with more than 35 items. **Apply** fixes the safe ones.
- **Access review:** what visitors and each group may do in every namespace.
- **Core file integrity:** finds changed core files and unknown PHP files, the usual sign of a break-in.
- **Failed-login throttling,** which DokuWiki doesn't have.
- **API tokens** that can expire, and aren't shown in full on every visit.
- **Alerts** by email or webhook (Teams, Slack, Discord) for what matters.

## Requirements

- DokuWiki 2024-02-06 "Kaos" or later. Tested on 2024-02-06, 2025-05-14 "Librarian", 2026-07-14 "Mort" and the development version.
- PHP 8.2 or later.
- Optional: `getfacl` on the server, so the check can see permissions set by ACLs (SpinupWP and similar panels).
- Optional: outgoing HTTPS, for extension update checks, the integrity check and webhooks.

## Installation

In **Admin → Extension Manager → Manual Install**, install from this address:

```text
https://github.com/gregodouglas/dokuwiki-plugin-security/archive/refs/heads/main.zip
```

Or clone it on the server:

```sh
cd /path/to/dokuwiki/lib/plugins
git clone https://github.com/gregodouglas/dokuwiki-plugin-security.git security
```

The folder must be called `security`: under any other name, DokuWiki won't load it. The audit log starts with the first request after installing.

## Getting started

1. Open **Admin → Security check**. Fix what's red, and use **Apply** where it's offered.
2. On the server, run the two checks that need the command line, as the site user:

    ```sh
    php bin/plugin.php security check      # also reads ACLs, which the web server can't
    php bin/plugin.php security integrity  # compares core files with the official release
    ```

3. Run the integrity check [daily from cron](docs/core-file-integrity.md).
4. Choose where [alerts](docs/alerts.md) go: `alert_mail`, or a webhook.
5. If you use the API, set `token_maxage`. 365 days is a sensible start.

## Documentation

| Page                                                       | What's in it                                              |
| ---------------------------------------------------------- | --------------------------------------------------------- |
| [Audit log](docs/audit-log.md)                             | What is recorded, for how long, and how tampering shows   |
| [Security check and access review](docs/security-check.md) | What is checked, and who may do what                      |
| [Core file integrity](docs/core-file-integrity.md)         | Reading the results, and running it daily                 |
| [Failed logins and API tokens](docs/logins-and-tokens.md)  | Limits on guessing, and tokens that expire                |
| [Alerts](docs/alerts.md)                                   | Kinds, email and webhooks                                 |
| [Secrets for plugins](docs/secrets.md)                     | Keeping API keys out of the web tree                      |
| [Settings](docs/settings.md)                               | Every setting and its default                             |
| [Command line](docs/command-line.md)                       | Every command and its exit code                           |
| [For plugin developers](docs/extending.md)                 | Writing to the audit log, reacting to it, reading secrets |
| [What this plugin can't do](docs/limits.md)                | Read this before you rely on it                           |
| [Troubleshooting](docs/troubleshooting.md)                 | When something doesn't work                               |
| [Development](docs/development.md)                         | Tests, checks and how to build                            |

## Works well with

It needs no other plugin, and works with any template. This one adds something:

| Extension                                                                | What it adds                                                  |
| ------------------------------------------------------------------------ | ------------------------------------------------------------- |
| [Cloudflare](https://github.com/gregodouglas/dokuwiki-plugin-cloudflare) | Its Access sign-ons and refused requests are in the audit log |

## Help and contributing

- **Something isn't working?** See [Troubleshooting](docs/troubleshooting.md), then [open an issue](https://github.com/gregodouglas/dokuwiki-plugin-security/issues).
- **Want to change something?** [Development](docs/development.md) has the setup, the tests and the checks.
- **Found a vulnerability?** Please don't open a public issue. [SECURITY.md](SECURITY.md) says how to report it.

## License

MIT © 2026 Gregory Douglas. See [LICENSE](LICENSE).
