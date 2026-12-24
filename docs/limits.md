[← Security](../README.md)

# What this plugin can't do

- **Stop someone who already runs code as the site user.** They can read secrets and tokens, and edit the audit log. Off-server syslog and the integrity check make that visible; nothing in PHP can prevent it.
- **Fix core's plain-text token storage.** That needs a change in DokuWiki itself (store a hash, show the token once).
- **See your web server's configuration.** The web probes test the result, not the rules: a rule that's missing for some other path won't show.
- **Replace a front door.** Behind Cloudflare Access (see the [cloudflare plugin](https://github.com/gregodouglas/dokuwiki-plugin-cloudflare)), most attacks never reach DokuWiki; on a public wiki, this plugin is a second line.
