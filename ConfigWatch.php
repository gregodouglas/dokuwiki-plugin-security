<?php

namespace dokuwiki\plugin\security;

/**
 * Notices changes to the security-relevant configuration files
 *
 * Some admin changes fire no event in core (ACL and configuration saves), and files
 * can also be edited outside the wiki. This compares each file with what was seen
 * last time and describes the difference:
 * - settings, ACL and plugin files: the changed lines, with secret-looking values masked;
 * - users.auth.php: which users were added or removed and which of their fields
 *   changed (password, name, email, groups), from per-field fingerprints only;
 * - local.protected.php: only that it changed (it holds secrets).
 *
 * State lives in data/audit/.watch/ (web access to data/ is denied).
 *
 * @license MIT
 * @phpstan-type Fingerprints array<string, array<string, string>>
 * @phpstan-type FileState array{hash: string, users?: Fingerprints}
 * @phpstan-type UserDiff array{added: list<string>, removed: list<string>, modified: array<string, list<string>>}
 * @phpstan-type LineDiff array{added: list<string>, removed: list<string>}
 */
class ConfigWatch
{
    /** @var string lines matching this are masked in diffs and snapshots */
    protected const SECRET_PATTERN = '/(pass|secret|token|key|salt|credential)/i';

    /** @var string[] settings whose names look secret but whose values aren't */
    protected const NOT_SECRET = [
        'passcrypt', 'autopasswd', 'token_maxage', 'token_mask', 'audit_tokenuse', 'turnstile_sitekey',
    ];

    /**
     * @param string $auditDir the audit log folder
     */
    public function __construct(protected string $auditDir)
    {
    }

    /**
     * The watched files and how each is compared
     *
     * @return array<string,string> path => mode (lines|users|hash)
     */
    public function files(): array
    {
        global $config_cascade;
        $files = [];
        $add = static function ($paths, string $mode) use (&$files) {
            // cascade entries are a path or a list of paths
            foreach ((array)$paths as $path) {
                if (is_string($path) && $path !== '') $files[$path] = $mode;
            }
        };
        $add($config_cascade['main']['local'] ?? [], 'lines');
        $add($config_cascade['main']['protected'] ?? [], 'hash');
        $add($config_cascade['acl']['default'] ?? [], 'lines');
        $add($config_cascade['plainauth.users']['default'] ?? [], 'users');
        $add($config_cascade['plugins']['local'] ?? [], 'lines');
        $add($config_cascade['plugins']['protected'] ?? [], 'lines');
        return $files;
    }

    /**
     * Has the state been recorded yet?
     *
     * @return bool
     */
    public function hasBaseline(): bool
    {
        return file_exists($this->stateFile());
    }

    /**
     * Compare the files with the last state and remember the new state
     *
     * Every file is hashed on every call: the watched files are few and small, and a size or
     * modification time shortcut can be defeated by an edit that restores both (touch -r).
     * The state is read, compared and saved under one lock, so parallel requests report a change once.
     *
     * @return list<array{file: string, change: string, summary: array<string, mixed>}> changes: ['file' =>
     *         basename, 'change' => created|changed|deleted, 'summary' => array]
     */
    public function check(): array
    {
        $changes = [];
        clearstatcache();
        $this->state()->update(function (array $state) use (&$changes) {
            $changes = [];
            $newState = [];
            foreach ($this->files() as $path => $mode) {
                $key = $this->key($path);
                $old = $state[$key] ?? null;
                if (!file_exists($path)) {
                    if ($old) $changes[] = ['file' => basename($path), 'change' => 'deleted', 'summary' => []];
                    continue;
                }
                $content = (string)@file_get_contents($path);
                $hash = sha1($content);
                $entry = ['hash' => $hash];
                $fingerprints = $mode === 'users' ? $this->userFingerprints($content) : [];
                if ($mode === 'users') $entry['users'] = $fingerprints;
                $newState[$key] = $entry;

                if ($old && $old['hash'] === $hash) continue;

                $summary = match ($mode) {
                    'lines' => $this->lineDiff($key, $content, (bool)$old),
                    'users' => $this->userDiff($old['users'] ?? [], $fingerprints),
                    default => [],
                };
                if ($mode === 'lines') $this->saveSnapshot($key, $content);
                // the first look only records the baseline
                if ($old) $changes[] = ['file' => basename($path), 'change' => 'changed', 'summary' => $summary];
                elseif ($state) $changes[] = ['file' => basename($path), 'change' => 'created', 'summary' => $summary];
            }
            return $newState;
        });
        return $changes;
    }

    /**
     * Changed lines against the last snapshot, secret-looking values masked
     *
     * @param string $key
     * @param string $content
     * @param bool $hadOld
     * @return LineDiff ['added' => [...], 'removed' => [...]]
     */
    protected function lineDiff(string $key, string $content, bool $hadOld): array
    {
        $new = $this->meaningfulLines($content);
        $old = $hadOld ? $this->meaningfulLines((string)@file_get_contents($this->snapshotFile($key))) : [];
        return [
            'added' => array_values(array_slice(array_diff($new, $old), 0, 30)),
            'removed' => array_values(array_slice(array_diff($old, $new), 0, 30)),
        ];
    }

    /**
     * Lines that carry configuration (no comments, no blanks), masked
     *
     * A PHP file (local.php, plugins.local.php, ...) is read with PHP's own tokenizer, so a
     * comment hides exactly what PHP ignores: code after a closing "*\/" on the same line
     * still counts. The plain-text files (acl.auth.php, users.auth.php) only know "#"
     * comment lines; a line starting with "*" there is a rule for the whole wiki.
     *
     * @param string $content
     * @return string[]
     */
    protected function meaningfulLines(string $content): array
    {
        if (str_starts_with(ltrim($content), '<?php')) $content = self::withoutPhpComments($content);
        $lines = [];
        foreach (preg_split('/\R/', $content) ?: [] as $line) {
            $line = trim($line);
            if ($line === '' || str_starts_with($line, '#')) continue;
            $lines[] = self::mask($line);
        }
        return $lines;
    }

    /**
     * PHP code without its comments and opening tag, line breaks kept
     *
     * @param string $code
     * @return string
     */
    protected static function withoutPhpComments(string $code): string
    {
        $out = '';
        foreach (token_get_all($code) as $token) {
            if (!is_array($token)) {
                $out .= $token;
            } elseif (in_array($token[0], [T_COMMENT, T_DOC_COMMENT, T_OPEN_TAG], true)) {
                $out .= ' ' . str_repeat("\n", substr_count($token[1], "\n"));
            } else {
                $out .= $token[1];
            }
        }
        return $out;
    }

    /**
     * Mask the value of a secret-looking setting line
     *
     * @param string $line
     * @return string
     */
    public static function mask(string $line): string
    {
        // only the setting's name decides (not its value or a trailing comment)
        $eq = strpos($line, '=');
        if ($eq === false) return $line;
        $name = substr($line, 0, $eq);
        if (!preg_match(self::SECRET_PATTERN, $name)) return $line;
        // the setting itself is the last key: $conf['plugin']['security']['token_maxage']
        if (preg_match("/\\['([^']+)'\\]\\s*$/", $name, $m) && in_array($m[1], self::NOT_SECRET, true)) {
            return $line;
        }
        return $name . '= ***';
    }

    /**
     * Per-user fingerprints of each field (never the values themselves)
     *
     * @param string $content users.auth.php
     * @return array<string,array<string,string>> user => field => sha1
     */
    protected function userFingerprints(string $content): array
    {
        $users = [];
        foreach (preg_split('/\R/', $content) ?: [] as $line) {
            $line = trim($line);
            if ($line === '' || $line[0] === '#') continue;
            $parts = explode(':', $line);
            if (count($parts) < 5) continue;
            $users[$parts[0]] = [
                'password' => sha1($parts[1]),
                'name' => sha1($parts[2]),
                'mail' => sha1($parts[3]),
                'groups' => sha1($parts[4]),
            ];
        }
        return $users;
    }

    /**
     * @param Fingerprints $old
     * @param Fingerprints $new
     * @return UserDiff ['added' => users, 'removed' => users, 'modified' => user => fields]
     */
    protected function userDiff(array $old, array $new): array
    {
        $modified = [];
        foreach (array_intersect_key($new, $old) as $user => $fields) {
            $changed = array_map('strval', array_keys(array_diff_assoc($fields, $old[$user])));
            if ($changed) $modified[(string)$user] = $changed;
        }
        return [
            'added' => array_map('strval', array_keys(array_diff_key($new, $old))),
            'removed' => array_map('strval', array_keys(array_diff_key($old, $new))),
            'modified' => $modified,
        ];
    }

    /**
     * @param string $path
     * @return string
     */
    protected function key(string $path): string
    {
        return sha1(Core::absolute($path));
    }

    /**
     * @return string
     */
    protected function stateFile(): string
    {
        return JsonState::watchPath($this->auditDir, 'state.json');
    }

    /**
     * @return JsonState
     */
    protected function state(): JsonState
    {
        return new JsonState($this->stateFile());
    }

    /**
     * @param string $key
     * @return string
     */
    protected function snapshotFile(string $key): string
    {
        return JsonState::watchPath($this->auditDir, $key . '.snapshot');
    }

    /**
     * Keep the masked lines only, so the snapshot holds no secrets
     *
     * @param string $key
     * @param string $content
     */
    protected function saveSnapshot(string $key, string $content): void
    {
        io_saveFile($this->snapshotFile($key), implode("\n", $this->meaningfulLines($content)));
    }
}
