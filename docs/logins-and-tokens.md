[← Security](../README.md)

# Failed logins and API tokens

## Failed-login throttling

After `throttle_ip` failed password logins (default 10) within `throttle_window` minutes (default 15), an address can't log in with a password until the window has passed. During that time even the right password is refused, without being checked.

- **Covered:** the login form, HTTP basic auth and the API's `core.login`.
- **Not covered:** sessions and cookies (no password is checked), Cloudflare Access sign-ons, and API tokens. Tokens are 256-bit signatures, so guessing them is hopeless.
- A successful login clears the count for that user name, not for the address: otherwise one valid account would let an attacker interleave good logins and never reach the limit. The address's failures age out of the window. Once blocked, an address is released when enough of its oldest failures have left the window to get below the limit.
- The block is audited once, when it starts (`login_throttled`). Refused attempts aren't logged, so a flood can't flood the log.
- If the counters can't be written, nobody is blocked; DokuWiki's error log says so, and the security check turns red.
- `throttle_user` blocks a user name after that many failures from anywhere. It's **off by default**: it lets anyone lock a user out by guessing wrong on purpose.

> [!IMPORTANT]
> Behind a proxy or CDN, DokuWiki must see the real client address, or all visitors share one counter. For Cloudflare, use nginx `real_ip` or Apache `mod_remoteip` with Cloudflare's address ranges.

## API tokens

DokuWiki gives every user one API token (**Profile → Authentication token**). Core keeps it **in plain text** in `data/meta/jwt/`, signed with the wiki's secret in `data/meta/_htcookiesalt2`, and accepts only the stored one. Regenerating it revokes the old one. This plugin adds:

- **Show once.** With `token_mask` on (the default), the Profile page shows the full token only right after it was generated. After that you see the last six characters, when it was issued, when it was last used (from the audit log) and when it expires. Lost it? Generate a new one.
- **Expiry.** Core tokens never expire. With `token_maxage` (days), older tokens are refused: the API answers "not authorized", and the audit log records the failed login with `reason: expired`.

Anyone who can read `data/meta/` can copy any user's token. Keep `data/` unreachable over the web and private on the server: the security check covers both.
