[← Security](../README.md)

# Troubleshooting

<details>
<summary><b>The web probes say "unknown"</b></summary>

The server's own request didn't get a clear answer: a redirect from a login front door, or no route to its own public address. Open **Admin → Security check** in the browser. It repeats each probe there, and the row shows "(checked from your browser)".
</details>

<details>
<summary><b>"Mode bits are open (ACLs unknown)"</b></summary>

The web server can't run `getfacl`. Run `php bin/plugin.php security check` on the server; the admin page shows its answer for a week.
</details>

<details>
<summary><b>The integrity check lists files I don't recognise</b></summary>

First suspect a break-in, then check whether they're leftovers from an older release (see the tip under [Core file integrity](core-file-integrity.md)). Delete a file only once you know what it is.
</details>

<details>
<summary><b>Everyone gets "Too many failed logins"</b></summary>

DokuWiki is seeing the proxy's address instead of the visitor's. Restore the real client IP in the web server (see [Failed-login throttling](logins-and-tokens.md#failed-login-throttling)), then delete `data/cache/security-throttle/`.
</details>

<details>
<summary><b>No alert emails arrive</b></summary>

Run `php bin/plugin.php security alert-test`. "The alert mail could not be sent" means PHP's `mail()` has no mail server: install the [smtp plugin](https://www.dokuwiki.org/plugin:smtp), or use a webhook.
</details>
