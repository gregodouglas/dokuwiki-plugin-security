[← Security](../README.md)

# Core file integrity

```sh
php bin/plugin.php security integrity
```

The check compares the installed DokuWiki with the official release tarball of the same version. It downloads the tarball from `download.dokuwiki.org` over HTTPS once per version and caches its hashes. It reports:

- **Unknown PHP files** (`.php`, `.phtml`, `.phar`, …) anywhere outside `conf/`, `data/` and non-bundled extensions, hidden folders included. This is where web shells hide, so look at these first.
- **`.user.ini` and `.htaccess` files** anywhere in that tree (PHP-FPM reads `.user.ini` and can load code through `auto_prepend_file`). A root `.htaccess` you created from `.htaccess.dist` is reported too: it is expected on Apache, so check that its content is yours.
- **Modified core files:** your own patches, or someone else's.
- **Missing core files.** A deleted `install.php` is fine.

New findings are audited (`core_modified`) and alerted. Run it daily from cron as the site user (exit code 2 on differences):

```cron
17 4 * * *  cd /path/to/dokuwiki && php bin/plugin.php security integrity >/dev/null
```

It's also on the security check page (**Check now**).

> [!TIP]
> On a wiki that has been upgraded many times, the first run often finds a few "unknown" files that are really leftovers from old releases, which the upgrade didn't remove. Make sure of that before deleting them: compare them with the older release they came from (`download.dokuwiki.org/src/dokuwiki/`).

Development checkouts (no `VERSION` file) aren't compared: use `git status`. Your own extensions and templates aren't covered either; compare them with their repositories. In particular, extension folders that DokuWiki doesn't ship (everything in `lib/plugins` and `lib/tpl` apart from the bundled ones) are not compared at all.
