[← Security](../README.md)

# Alerts

The audit log records everything; alerts tell you about what matters, as it happens. Choose the kinds in `alert_events`:

| Kind               | When                                                                                                            |
| ------------------ | --------------------------------------------------------------------------------------------------------------- |
| `admin_login`      | A superuser logs in (any method, Cloudflare Access included) from an address not seen for that user in 30 days. |
| `login_failures`   | `alert_failures` (default 5) failed logins within an hour from one address, or for one user.                    |
| `config_outside`   | Configuration, ACL, user or plugin files changed outside the wiki.                                              |
| `accounts`         | Accounts created, registered or deleted, or moved between groups.                                               |
| `extensions`       | Extensions installed, removed, enabled or disabled.                                                             |
| `security_applied` | A security check item changed with **Apply**.                                                                   |
| `audit_tampered`   | The hash chain found changed or removed audit entries.                                                          |
| `core_modified`    | The integrity check found changed core files or unknown PHP files.                                              |
| `access_refused`   | (Off by default.) Requests refused by the cloudflare plugin's `access_enforce`.                                 |

At most one alert per kind and source an hour, and 20 a day: a flood can't become a mail bomb. Alerts carry what the audit entry carries, never passwords or tokens.

**Channels** (either or both):

- **Email:** `alert_mail`. DokuWiki sends with PHP's `mail()`, which needs a mail server on the host. Many servers have none, so use the [smtp plugin](https://www.dokuwiki.org/plugin:smtp) with any SMTP service.
- **Webhook:** a JSON POST to the URL in the secret `security.alert_webhook` (see [Secrets](secrets.md); whoever has the URL can post to your channel). The body has `text` (Slack, Teams workflows, Mattermost), `content` (Discord) and `event` (the audit entry). Mentions in the text (`@everyone`, `@here`, `<!channel>`, `<@id>`) are defused with a zero-width space. Only `https://` URLs are used.

Test it: `php bin/plugin.php security alert-test`.
