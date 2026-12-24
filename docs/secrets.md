[← Security](../README.md)

# Secrets for plugins

One place to keep API keys and webhook URLs out of the web tree. `secret('plugin.setting')` looks in this order:

1. **Environment variable** `DOKUWIKI_<PLUGIN>_<SETTING>`, e.g. `DOKUWIKI_CLOUDFLARE_APITOKEN`. With PHP-FPM, set it in the pool: `env[DOKUWIKI_CLOUDFLARE_APITOKEN] = …`.
2. **File** `<plugin>.<setting>` in `secrets_dir`. By default that's a `secrets` folder next to the DokuWiki folder, outside the web root.
3. **Configuration:** `$conf['plugin']['<plugin>']['<setting>']`, normally in `conf/local.protected.php`.

```sh
# site user "wiki", DokuWiki in /srv/example/files
sudo install -d -o root -g wiki -m 750 /srv/example/secrets
sudo install -o root -g wiki -m 640 /dev/null /srv/example/secrets/cloudflare.apitoken
sudo sh -c 'printf %s "TOKEN" > /srv/example/secrets/cloudflare.apitoken'
php bin/plugin.php security secrets cloudflare.apitoken   # where it comes from, never the value
```

`security secrets` with no names checks every file in the secrets folder and warns about loose permissions (exit code 1). Owner-only files (600) and root-owned files in the site user's group (640) are both fine; the second is better, because the site user can't change them.

> [!NOTE]
> This keeps secrets out of the web tree, out of wiki backups and away from the Configuration Manager. It doesn't protect them from code that runs as the site user, such as a malicious extension or a code-execution bug: such code can read the same environment and files PHP can.
