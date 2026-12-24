<?php

namespace dokuwiki\plugin\security;

use dokuwiki\HTTP\DokuHTTPClient;
use splitbrain\PHPArchive\Tar;

/**
 * Are the core files the ones the release shipped?
 *
 * Compares the installed DokuWiki with the official release tarball of the same version
 * (download.dokuwiki.org, over HTTPS; the hashes are cached per version). Reports modified
 * and missing core files, and, above all, PHP files in core folders that no release ships:
 * the usual hiding place of a web shell.
 *
 * Not checked: conf/ and data/ (yours), and extensions that are not bundled with DokuWiki.
 *
 * @license MIT
 * @phpstan-type Result array{version: string, time: int, checked: int, modified: list<string>,
 *     missing: list<string>, unexpected: list<string>}
 */
class Integrity
{
    /** @var string release tarballs, by version (e.g. 2026-07-14d) */
    public const DOWNLOAD = 'https://download.dokuwiki.org/src/dokuwiki/dokuwiki-%s.tgz';

    /** @var string[] folders that hold no core code worth comparing */
    protected const SKIP = ['conf/', 'data/'];

    /** @var string[] extensions that run as PHP */
    protected const CODE = ['php', 'phtml', 'phar', 'php3', 'php4', 'php5', 'php7', 'php8', 'inc'];

    /** @var string[] not code by extension, but PHP-FPM and Apache read them: auto_prepend_file persistence */
    protected const CONFIG_FILES = ['.user.ini', '.htaccess'];

    /** @var callable fn(string $url, string $target): void downloads a file (tests replace it) */
    protected $download;

    protected string $root;

    /**
     * @param string|null $root the DokuWiki folder (default: this one)
     * @param callable|null $download replaces the download
     */
    public function __construct(?string $root = null, ?callable $download = null)
    {
        $this->root = rtrim($root ?? DOKU_INC, '/') . '/';
        $this->download = $download ?? self::httpDownload(...);
    }

    /**
     * The installed release, from the VERSION file
     *
     * @return string|null e.g. 2026-07-14d; null for a development (git) checkout
     */
    public function version(): ?string
    {
        $file = $this->root . 'VERSION';
        if (!is_file($file)) return null;
        return preg_match('/^(\d{4}-\d{2}-\d{2}[a-z]?)/', trim((string)file_get_contents($file)), $m) ? $m[1] : null;
    }

    /**
     * Compare the installation with its release
     *
     * @return Result version, time, modified, missing, unexpected (paths relative to the DokuWiki folder)
     * @throws \Exception when the release can't be fetched
     */
    public function check(): array
    {
        $version = $this->version();
        if ($version === null) throw new \RuntimeException('Not a release (no VERSION file): a development checkout?');
        $manifest = $this->manifest($version);

        $modified = [];
        $missing = [];
        foreach ($manifest as $path => $hash) {
            if ($this->skipped($path)) continue;
            $file = $this->root . $path;
            if (!is_file($file)) {
                $missing[] = $path;
            } elseif (hash_file('sha256', $file) !== $hash) {
                $modified[] = $path;
            }
        }

        $unexpected = $this->unexpected($manifest);

        return [
            'version' => $version,
            'time' => time(),
            'checked' => count($manifest),
            'modified' => $modified,
            'missing' => $missing,
            'unexpected' => array_values(array_unique($unexpected)),
        ];
    }

    /**
     * Check, keep the result for the security check page, and audit what's new
     *
     * @return Result as check()
     * @throws \Exception
     */
    public function run(): array
    {
        @set_time_limit(300);
        $previous = self::lastResult();
        $result = $this->check();
        // (JsonState substitutes invalid UTF-8: file names needn't be valid, and one odd name must not
        // stop the result being kept)
        self::state()->update(static fn() => $result);

        $before = array_merge($previous['modified'] ?? [], $previous['unexpected'] ?? [], $previous['missing'] ?? []);
        $new = array_values(array_diff(
            array_merge($result['modified'], $result['unexpected'], $result['missing']),
            ($previous['version'] ?? '') === $result['version'] ? $before : []
        ));
        if ($new) {
            (new AuditLog())->write('core_modified', AuditLog::FAILURE, ['user' => '', 'detail' => [
                'version' => $result['version'],
                'unexpected' => array_slice(array_values(array_intersect($result['unexpected'], $new)), 0, 20),
                'modified' => array_slice(array_values(array_intersect($result['modified'], $new)), 0, 20),
                'missing' => array_slice(array_values(array_intersect($result['missing'], $new)), 0, 20),
            ]]);
        }
        return $result;
    }

    /**
     * @return array<string, mixed>|null the last result of run() (as Result, but whatever was saved)
     */
    public static function lastResult(): ?array
    {
        return self::state()->read() ?: null;
    }

    /**
     * @return JsonState the last result
     */
    protected static function state(): JsonState
    {
        return JsonState::inWatch(AuditLog::defaultDir(), 'integrity.json');
    }

    /**
     * The release's files and their hashes (downloaded once per version)
     *
     * @param string $version
     * @return array<string, string> [path => sha256]
     */
    public function manifest(string $version): array
    {
        global $conf;
        $cache = $conf['cachedir'] . '/security-integrity/' . $version . '.json';
        $manifest = json_decode((string)@file_get_contents($cache), true);
        if (is_array($manifest) && $manifest) return $manifest;

        $work = $conf['tmpdir'] . '/security-integrity-' . md5(uniqid('', true));
        io_mkdir_p($work);
        try {
            $tgz = "$work/release.tgz";
            ($this->download)(sprintf(self::DOWNLOAD, $version), $tgz);
            $tar = new Tar();
            $tar->open($tgz);
            $tar->extract("$work/x", 1); // strip the dokuwiki-<version>/ folder
            $manifest = [];
            $base = "$work/x/";
            $files = new \RecursiveIteratorIterator(
                new \RecursiveDirectoryIterator($base, \FilesystemIterator::SKIP_DOTS)
            );
            foreach ($files as $file) {
                if (!$file->isFile()) continue;
                $hash = hash_file('sha256', $file->getPathname());
                if ($hash === false) throw new \RuntimeException('Cannot hash ' . $file->getPathname());
                $manifest[substr($file->getPathname(), strlen($base))] = $hash;
            }
            if (!$manifest) throw new \RuntimeException('The release archive is empty');
            ksort($manifest);
            $json = json_encode($manifest, JSON_UNESCAPED_SLASHES);
            if ($json !== false) io_saveFile($cache, $json);
            return $manifest;
        } finally {
            io_rmdir($work, true);
        }
    }

    /**
     * @param string $url
     * @param string $target
     */
    public static function httpDownload(string $url, string $target): void
    {
        $http = new DokuHTTPClient();
        $http->timeout = 60;
        $http->max_bodysize = 64 * 1024 * 1024;
        $http->keep_alive = false;
        $data = $http->get($url);
        if ($data === false || (int)$http->status !== 200) {
            throw new \RuntimeException("Downloading $url failed: " . ($http->error ?: $http->status));
        }
        io_saveFile($target, $data);
    }

    /**
     * @param string $path
     * @return bool not compared
     */
    protected function skipped(string $path): bool
    {
        foreach (self::SKIP as $prefix) {
            if (str_starts_with($path, $prefix)) return true;
        }
        // removed on purpose after installing (and recommended)
        return $path === 'install.php';
    }

    /**
     * Code files (and .user.ini / .htaccess) no release ships: everywhere except conf/, data/, .git and extensions
     * that are not bundled with DokuWiki (hidden files and folders included)
     *
     * @param array<string, string> $manifest
     * @return string[] relative paths
     */
    protected function unexpected(array $manifest): array
    {
        $bundled = [];
        foreach (array_keys($manifest) as $path) {
            if (preg_match('~^lib/(plugins|tpl)/([^/]+)/~', $path, $m)) $bundled["lib/$m[1]/$m[2]"] = true;
        }
        $root = $this->root;
        $filter = function (\SplFileInfo $current) use ($root, $bundled): bool {
            if (!$current->isDir()) return true;
            $rel = substr($current->getPathname(), strlen($root));
            if (in_array($rel . '/', self::SKIP, true) || $rel === '.git') return false;
            if (preg_match('~^lib/(plugins|tpl)/[^/]+$~', $rel)) return isset($bundled[$rel]);
            return true;
        };
        $files = new \RecursiveIteratorIterator(new \RecursiveCallbackFilterIterator(
            new \RecursiveDirectoryIterator($root, \FilesystemIterator::SKIP_DOTS),
            $filter
        ));
        $out = [];
        foreach ($files as $file) {
            if (!$file->isFile() || !$this->isSuspect($file->getFilename())) continue;
            $rel = substr($file->getPathname(), strlen($root));
            if (!isset($manifest[$rel])) $out[] = $rel;
        }
        sort($out);
        return $out;
    }

    /**
     * @param string $path
     * @return bool runs as PHP, or is a per-folder PHP/web server setting
     */
    protected function isSuspect(string $path): bool
    {
        return in_array(strtolower(pathinfo($path, PATHINFO_EXTENSION)), self::CODE, true)
            || in_array(strtolower(basename($path)), self::CONFIG_FILES, true);
    }
}
