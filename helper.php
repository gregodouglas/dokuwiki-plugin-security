<?php

use dokuwiki\Extension\Plugin;

/**
 * One place for plugin secrets (API tokens, shared secrets)
 *
 * secret('cloudflare.apitoken') looks, in this order, at:
 *  1. the environment variable DOKUWIKI_CLOUDFLARE_APITOKEN (e.g. env[...] in the PHP-FPM pool);
 *  2. the file cloudflare.apitoken in the secrets folder (setting secrets_dir; default: a folder
 *     named "secrets" next to the DokuWiki folder, outside the web root);
 *  3. the configuration: $conf['plugin']['cloudflare']['apitoken'] (local.protected.php).
 *
 * This keeps secrets out of the web tree and out of wiki backups. It doesn't stop anyone who can
 * run code as the site user: they can read the same environment and files PHP can.
 *
 * @license MIT
 */
class helper_plugin_security extends Plugin
{
    public const SOURCE_ENV = 'env';
    public const SOURCE_FILE = 'file';
    public const SOURCE_CONF = 'conf';

    /**
     * The value of a secret
     *
     * @param string $name plugin.setting, e.g. cloudflare.apitoken
     * @return string empty when not set anywhere
     */
    public function secret(string $name): string
    {
        return $this->lookup($name, false)['value'];
    }

    /**
     * Where a secret comes from, without its value: for checks and the command line
     *
     * @param string $name plugin.setting
     * @return array{source: string, where: string, warnings: list<string>} source (env|file|conf|''),
     *               where (variable, file or setting name), warnings
     */
    public function describe(string $name): array
    {
        $found = $this->lookup($name, true);
        unset($found['value']);
        return $found;
    }

    /**
     * @param string $name
     * @param bool $warn also work out the warnings (they stat files: only describe() shows them)
     * @return array{value: string, source: string, where: string, warnings: list<string>} value, source,
     *               where, warnings
     */
    protected function lookup(string $name, bool $warn): array
    {
        global $conf;
        if (!preg_match('/^([a-z0-9_]+)\.([a-z0-9_]+)$/', $name, $m)) {
            throw new InvalidArgumentException('Secret names look like plugin.setting: ' . $name);
        }
        [, $plugin, $key] = $m;
        $warnings = [];

        $var = self::envName($name);
        $value = getenv($var);
        if (!is_string($value) || $value === '') $value = $_SERVER[$var] ?? '';
        if (is_string($value) && trim($value) !== '') {
            return ['value' => trim($value), 'source' => self::SOURCE_ENV, 'where' => $var, 'warnings' => []];
        }

        $file = $this->dir() . '/' . $name;
        if (is_file($file)) {
            $warnings = $warn ? $this->fileWarnings($file) : [];
            $value = is_readable($file) ? trim((string)file_get_contents($file)) : '';
            if ($value !== '') {
                return ['value' => $value, 'source' => self::SOURCE_FILE, 'where' => $file, 'warnings' => $warnings];
            }
            $warnings[] = is_readable($file) ? 'the file is empty' : 'the file can\'t be read by the site user';
        }

        $value = $conf['plugin'][$plugin][$key] ?? '';
        if (is_string($value) && $value !== '') {
            return [
                'value' => $value,
                'source' => self::SOURCE_CONF,
                'where' => "\$conf['plugin']['$plugin']['$key']",
                'warnings' => $warnings,
            ];
        }

        return ['value' => '', 'source' => '', 'where' => '', 'warnings' => $warnings];
    }

    /**
     * @param string $name plugin.setting
     * @return string DOKUWIKI_PLUGIN_SETTING
     */
    public static function envName(string $name): string
    {
        return 'DOKUWIKI_' . strtoupper(str_replace('.', '_', $name));
    }

    /**
     * The secrets folder
     *
     * @return string without trailing slash
     */
    public function dir(): string
    {
        $dir = trim((string)$this->getConf('secrets_dir'));
        if ($dir === '') $dir = rtrim(dirname(rtrim(DOKU_INC, '/')), '/') . '/secrets';
        return rtrim($dir, '/');
    }

    /**
     * Secrets files in the secrets folder
     *
     * @return string[] names (plugin.setting)
     */
    public function listFiles(): array
    {
        $names = [];
        foreach (glob($this->dir() . '/*.*') ?: [] as $file) {
            $name = basename($file);
            if (is_file($file) && preg_match('/^[a-z0-9_]+\.[a-z0-9_]+$/', $name)) $names[] = $name;
        }
        return $names;
    }

    /**
     * What's wrong with where a secrets file is kept
     *
     * @param string $file
     * @return list<string>
     */
    public function fileWarnings(string $file): array
    {
        $warnings = [];
        $real = realpath($file) ?: $file;
        $inc = realpath(DOKU_INC) ?: DOKU_INC;
        if (str_starts_with($real, rtrim($inc, '/') . '/')) {
            $warnings[] = 'it is inside the DokuWiki folder: move the secrets folder outside the web root';
        }
        // fine: owner-only (600/400), or a group that is the site user's own (e.g. root:site 640)
        $perms = @fileperms($file);
        $ownGroup = function_exists('posix_getegid') && @filegroup($file) === posix_getegid();
        if ($perms !== false && (($perms & 0o007) || (($perms & 0o070) && !$ownGroup))) {
            $warnings[] = sprintf('other users can read it (mode %o): chmod 600', $perms & 0o777);
        }
        $dirPerms = @fileperms(dirname($file));
        if ($dirPerms !== false && ($dirPerms & 0o007)) {
            $warnings[] = sprintf('the secrets folder is open to everyone (mode %o): chmod 700', $dirPerms & 0o777);
        }
        return $warnings;
    }
}
