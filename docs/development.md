[← Security](../README.md)

# Development

In a DokuWiki checkout from git, with the plugin in `lib/plugins/security` and the test tools installed once (`composer install` in `_test/`):

```sh
cd _test && php vendor/bin/phpunit --group plugin_security
cd ../lib/plugins/security
../../../_test/vendor/bin/phpcs    # PSR-12
phpstan analyse                    # level 8, with PHPStan installed
```

The tests use DokuWiki's test framework. HTTP probes, extension lookups, release downloads and alert sending are replaced with fakes, so the suite needs no network. Code follows PSR-12.
