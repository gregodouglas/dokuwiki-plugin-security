<?php

/**
 * English strings for the security plugin settings
 */

$lang['audit'] = 'Keep an audit log of logins, account changes, admin changes, deletions and configuration changes (in <code>data/audit/</code>).';
$lang['audit_retention'] = 'Days to keep audit log entries (0: keep forever). Independent of DokuWiki\'s own log retention.';
$lang['audit_syslog'] = 'Also send every entry to the server\'s syslog (facility auth, tag dokuwiki-audit), so a copy exists outside the wiki.';
$lang['audit_tokenuse'] = 'API token logins: record the first per user and address each day, every one, or none. Failed token logins are recorded once an hour per address.';
$lang['audit_watch'] = 'Watch the configuration, ACL, user and plugin files and record what changed, also when they are edited outside the wiki.';
$lang['audit_media'] = 'Record media uploads.';
$lang['audit_denied'] = 'Record pages and actions refused for lack of permission.';
$lang['token_maxage'] = 'Refuse API tokens older than this many days (0: no limit). Users generate a new token on their Profile page.';
$lang['token_mask'] = 'Hide the API token on the Profile page: it is shown in full only right after it was generated.';
$lang['throttle_ip'] = 'Failed logins from one address, within the window below, after which that address may not log in with a password until the window has passed (0: no limit).';
$lang['throttle_user'] = 'Failed logins for one user, from anywhere, after which that user may not log in with a password for the window (0: no limit). Careful: anyone can then lock a user out by guessing wrong on purpose.';
$lang['throttle_window'] = 'Window for the two settings above, in minutes.';
$lang['alert_mail'] = 'Send security alerts to this email address (empty: no mail). The server must be able to send mail; check with <code>php bin/plugin.php security alert-test</code>. Alerts can also go to a webhook: put its URL in the secret <code>security.alert_webhook</code> (see <code>docs/alerts.md</code> in the plugin\'s folder).';
$lang['alert_events'] = 'What to alert on.';
$lang['alert_events_o_admin_login'] = 'an admin logs in from an address not seen for 30 days';
$lang['alert_events_o_login_failures'] = 'repeated failed logins (see below)';
$lang['alert_events_o_config_outside'] = 'configuration, ACL or user files changed outside the wiki';
$lang['alert_events_o_accounts'] = 'accounts created, deleted or moved between groups';
$lang['alert_events_o_extensions'] = 'extensions installed, removed, enabled or disabled';
$lang['alert_events_o_security_applied'] = 'a security check item changed with Apply';
$lang['alert_events_o_access_refused'] = 'requests refused for bypassing Cloudflare Access (cloudflare plugin)';
$lang['alert_events_o_audit_tampered'] = 'audit log entries changed or removed (daily check of the hash chain)';
$lang['alert_events_o_core_modified'] = 'core files changed, or unknown PHP files in core folders (integrity check)';
$lang['alert_failures'] = 'Failed logins within an hour, from one address or for one user, that count as repeated.';
$lang['secrets_dir'] = 'Folder for plugin secrets files, outside the web root (empty: <code>secrets</code> next to the DokuWiki folder). Run <code>php bin/plugin.php security secrets</code> to check it.';
