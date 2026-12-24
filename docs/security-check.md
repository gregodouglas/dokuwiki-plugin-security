[← Security](../README.md)

# Security check and access review

## Security check

**Admin → Security check**, or `php bin/plugin.php security check` (exit code 2 when something should change; `--offline` skips the network). Each row shows the current value, the recommended one, a status and, where the change is safe and local, an **Apply** button. Every Apply is audited.

| Group                      | What's checked                                                                                                                                                                                                                                                                                                                                                                    |
| -------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Reachable over the web** | `data/`, `conf/`, `inc/`, `install.php`, probed with harmless files that every install has (never a secret file). Behind a login front door such as Cloudflare Access the server can't tell, so the admin page repeats each probe from your browser.                                                                                                                              |
| **DokuWiki settings**      | Access control; self-registration; password hashing; `securecookie`, `samesitecookie`; the API (`remote`, `remoteuser`, where empty means every user, `remotecors`); `allowdebug`; `fullpath`; `fetchsize` (server-side request forgery); `mailguard`; `iexssprotect`; `updatecheck`; login throttling; extensions that allow raw HTML, PHP or JavaScript in pages.               |
| **Files**                  | Secret files (`local.php`, `users.auth.php`, the cookie secret, stored API tokens, the audit log) that other accounts on the server can read. Folders above them count, and so do ACLs: SpinupWP, for example, keeps other sites out with one. Also covered: whether the whole wiki is open to the server's other accounts, `install.php` on disk, and the core integrity result. |
| **Accounts**               | Superusers; accounts without an email address; accounts with no login in 180 days (once the audit log goes back that far).                                                                                                                                                                                                                                                        |
| **Extensions**             | Known security issues (red), security advice (yellow) and available updates, as the Extension Manager reports them.                                                                                                                                                                                                                                                               |
| **Tokens, secrets, audit** | This plugin's own settings, the audit log's hash chain, loose permissions on secrets files.                                                                                                                                                                                                                                                                                       |

> [!NOTE]
> PHP-FPM on managed hosts usually can't run `getfacl` (`proc_open` is disabled, as it should be). Run `security check` on the command line once a week; the admin page reuses its ACL answer for seven days.

## Access review

Under the security check, and as `php bin/plugin.php security access`: a table of what anonymous visitors (`@ALL`) and each group may do (none, read, edit, create, upload, delete, admin) in the root, every top-level namespace and every namespace with its own rules.

The plugin reads the ACL file and asks DokuWiki's own permission check, so the table shows exactly what DokuWiki decides. It flags:

- anonymous **upload or delete** (red);
- anonymous **edit**;
- edit rights for the default group while **self-registration** is open, which means anyone can sign up and edit.

A namespace is named only where its rights differ from what it inherits. Per-user rules (`%USER%`, `%GROUP%`) depend on who asks, so they are listed, not evaluated.
