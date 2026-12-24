# Security policy

## Reporting a vulnerability

Please report security problems privately, not in a public issue:

- **GitHub:** this repository → **Security** → **Report a vulnerability**.

Include what you found, how to reproduce it, and the DokuWiki and plugin versions (`plugin.info.txt` → `date`). You'll get an answer within a week. Please give a fix time before disclosing; we'll agree on a date together.

## Supported versions

Only the latest version on the `main` branch gets fixes.

## Scope

In scope: anything in this plugin that lets someone read, change or hide what they shouldn't. That includes bypassing the audit log, throttling, token expiry or alerts; leaking secrets or tokens; and a check that reports "OK" when it isn't.

Out of scope: weaknesses in DokuWiki itself (report those to [DokuWiki](https://www.dokuwiki.org/security)), and anything that requires code execution as the site user, which this plugin documents it can't prevent.
