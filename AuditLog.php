<?php

namespace dokuwiki\plugin\security;

use dokuwiki\Extension\Event;
use dokuwiki\Logger;

/**
 * Append-only audit log: one JSON object per line, one file per UTC day
 *
 * Stored in data/audit/ rather than data/log/: DokuWiki's log viewer deletes every
 * folder under data/log after $conf['logretain'] days (3 by default), which is far
 * too short for an audit trail. Retention here is the plugin's own setting.
 *
 * @license MIT
 */
class AuditLog
{
    public const SUCCESS = 'success';
    public const FAILURE = 'failure';
    public const INFO = 'info';

    /** @var string[] the events this plugin records, for filters and docs */
    public const EVENTS = [
        'login', 'login_throttled', 'logout', 'api_token_login', 'api_token_regenerated', 'password_reset_requested',
        'user_registered', 'user_created', 'user_modified', 'user_deleted',
        'admin_change', 'admin_denied', 'access_denied',
        'page_deleted', 'media_uploaded', 'media_deleted',
        'config_changed', 'audit_started', 'security_applied', 'audit_tampered', 'core_modified',
        // from the cloudflare plugin
        'access_enforced',
    ];

    protected string $dir;

    /**
     * @param string|null $dir log folder (default: data/audit)
     * @param bool $syslog also send every entry to syslog (facility auth)
     */
    public function __construct(?string $dir = null, protected bool $syslog = false)
    {
        $this->dir = $dir ?? self::defaultDir();
    }

    /**
     * @return string data/audit
     */
    public static function defaultDir(): string
    {
        global $conf;
        return dirname($conf['logdir']) . '/audit';
    }

    /**
     * @return string
     */
    public function getDir(): string
    {
        return $this->dir;
    }

    /**
     * Record one entry
     *
     * @param string $event one of EVENTS (other plugins may add their own)
     * @param string $result success|failure|info
     * @param array<string, mixed> $fields user (default: the current user), via, detail (array)
     * @return array<string, mixed> the entry as written
     */
    public function write(string $event, string $result, array $fields = []): array
    {
        global $conf;

        $entry = $this->entry($event, $result, $fields);
        io_mkdir_p($this->dir);
        $file = $this->dir . '/' . gmdate('Y-m-d') . '.jsonl';
        $new = !file_exists($file);

        // chain: each entry carries the hash of the line before it (read and append under one lock)
        $fh = @fopen($file, 'a+');
        if (!$fh) {
            $reason = error_get_last()['message'] ?? 'unknown error';
            throw new \RuntimeException("Cannot open the audit log $file ($reason): is it writable by this user?");
        }
        try {
            if (!flock($fh, LOCK_EX)) throw new \RuntimeException('Cannot lock the audit log ' . $file);
            $previous = self::lastLine($fh);
            if ($previous === null) $previous = $this->lastLineBefore(basename($file));
            $entry['prev'] = $previous === null ? '' : self::hash($previous);
            $flags = JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE;
            $json = json_encode($entry, $flags);
            if ($json === false) {
                // e.g. a NaN or infinite number in the detail: never write an empty line (it would break
                // the chain), record the event without its detail instead
                $entry['detail'] = ['error' => 'detail could not be encoded: ' . json_last_error_msg()];
                $json = json_encode($entry, $flags);
                if ($json === false) throw new \RuntimeException('Cannot encode the audit entry');
            }
            $line = $json . "\n";
            // a line somebody else left unfinished stays a line of its own: it isn't this entry's fault
            $start = $previous !== null && self::isUnfinished($fh) ? "\n" : '';
            if (!WholeWrite::append($fh, $start . $line)) {
                throw new \RuntimeException("Cannot write to the audit log $file: is the disk full?");
            }
            flock($fh, LOCK_UN);
        } finally {
            fclose($fh);
        }
        if ($new && !empty($conf['fperm'])) @chmod($file, $conf['fperm']);

        $this->toSyslog($entry, $line);

        // for alerts (and anything else that wants to react to an entry): the entry is written,
        // so a failing listener must not turn into a failed write
        $data = $entry;
        try {
            Event::createAndTrigger('PLUGIN_SECURITY_AUDIT_WRITTEN', $data);
        } catch (\Throwable $e) {
            Logger::error('security: a listener for the audit entry failed: ' . $e->getMessage());
        }
        return $entry;
    }

    /**
     * Record one entry from a web request: a failure is reported, never thrown
     *
     * An unwritable audit folder (e.g. a day file created by a command-line run as another user)
     * must not turn every login or refused page into an error page. The failure goes to the error
     * log and, with the syslog copy on, the entry still reaches syslog.
     *
     * @param string $event
     * @param string $result
     * @param array<string, mixed> $fields as write()
     * @return array<string, mixed>|null the entry, null if it could not be written
     */
    public function writeSafe(string $event, string $result, array $fields = []): ?array
    {
        try {
            return $this->write($event, $result, $fields);
        } catch (\Throwable $e) {
            Logger::error('security: the audit entry "' . $event . '" could not be written: ' . $e->getMessage());
            try {
                $entry = $this->entry($event, $result, $fields);
                $entry['prev'] = '';
                $flags = JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE;
                $json = json_encode($entry, $flags);
                if ($json !== false) $this->toSyslog($entry, $json);
            } catch (\Throwable) {
                // nothing more to do
            }
            return null;
        }
    }

    /**
     * @param array<string, mixed> $entry
     * @param string $line
     */
    protected function toSyslog(array $entry, string $line): void
    {
        if (!$this->syslog) return;
        openlog('dokuwiki-audit', LOG_PID | LOG_ODELAY, LOG_AUTH);
        syslog($entry['result'] === self::FAILURE ? LOG_WARNING : LOG_NOTICE, rtrim($line));
        closelog();
    }

    /**
     * @param string $event
     * @param string $result
     * @param array<string, mixed> $fields
     * @return array<string, mixed> the entry without its chain link
     */
    protected function entry(string $event, string $result, array $fields): array
    {
        global $INPUT;
        return [
            'time' => gmdate('Y-m-d\TH:i:s\Z'),
            'event' => self::clean($event, 64),
            'result' => in_array($result, [self::SUCCESS, self::FAILURE, self::INFO], true) ? $result : self::INFO,
            'user' => self::clean((string)($fields['user'] ?? $INPUT->server->str('REMOTE_USER')), 128),
            'via' => self::clean((string)($fields['via'] ?? ''), 32),
            'ip' => PHP_SAPI === 'cli' ? 'cli' : clientIP(true),
            'ua' => self::clean($INPUT->server->str('HTTP_USER_AGENT'), 200),
            'detail' => self::cleanDetail($fields['detail'] ?? []),
        ];
    }

    /**
     * Read entries, newest first
     *
     * @param array<string, mixed> $filter from, to (YYYY-MM-DD, UTC), event, user, result, q (text search)
     * @param int $limit
     * @param int $offset entries to skip (paging)
     * @return array{0: list<array<string, mixed>>, 1: bool} [entries, more available]
     */
    public function read(array $filter = [], int $limit = 100, int $offset = 0): array
    {
        $files = glob($this->dir . '/*.jsonl') ?: [];
        rsort($files);
        $out = [];
        $skipped = 0;
        foreach ($files as $file) {
            $day = basename($file, '.jsonl');
            if (!empty($filter['to']) && $day > $filter['to']) continue;
            if (!empty($filter['from']) && $day < $filter['from']) break;

            // stream the file, keeping only the newest matches that can still be needed
            $room = $offset + $limit + 1 - $skipped - count($out);
            $window = [];
            foreach (self::lines($file) as [, $line]) {
                if ($line === '') continue;
                $entry = json_decode($line, true);
                if (!is_array($entry) || !self::matches($entry, $line, $filter)) continue;
                $window[] = $entry;
                if (count($window) > $room) array_shift($window);
            }
            foreach (array_reverse($window) as $entry) {
                if ($skipped < $offset) {
                    $skipped++;
                    continue;
                }
                if (count($out) >= $limit) return [$out, true];
                $out[] = $entry;
            }
        }
        return [$out, false];
    }

    /**
     * The last successful login of every user, and how far back the log goes
     *
     * @return array{0: array<string, string>, 1: string} [user => time (UTC, ISO 8601)], first day in the log
     *               (YYYY-MM-DD or '')
     */
    public function lastSeen(): array
    {
        $files = glob($this->dir . '/*.jsonl') ?: [];
        sort($files);
        $seen = [];
        foreach ($files as $file) {
            foreach (self::lines($file) as [, $line]) {
                if ($line === '') continue;
                // cheap filter before decoding: entries are written by write(), without spaces
                if (!str_contains($line, '"result":"success"')) continue;
                $entry = json_decode($line, true);
                if (!is_array($entry) || ($entry['result'] ?? '') !== self::SUCCESS) continue;
                if (!in_array($entry['event'] ?? '', ['login', 'api_token_login'], true)) continue;
                if (($entry['user'] ?? '') === '') continue;
                $seen[(string)$entry['user']] = (string)$entry['time']; // files and lines are in time order
            }
        }
        $first = $files ? basename($files[0], '.jsonl') : '';
        return [$seen, $first];
    }

    /**
     * The lines of a file, one at a time (a flooded day must not have to fit in memory)
     *
     * @param string $file
     * @return \Generator<int, array{0: int, 1: string}> [line number from 1, line without its newline]
     */
    protected static function lines(string $file): \Generator
    {
        $fh = @fopen($file, 'r');
        if (!$fh) return;
        try {
            $n = 0;
            while (($line = fgets($fh)) !== false) {
                $n++;
                if (str_ends_with($line, "\n")) $line = substr($line, 0, -1);
                if (str_ends_with($line, "\r")) $line = substr($line, 0, -1);
                yield [$n, $line];
            }
        } finally {
            fclose($fh);
        }
    }

    /**
     * The hash that links an entry to the line before it
     *
     * @param string $line without the newline
     * @return string
     */
    public static function hash(string $line): string
    {
        return hash('sha256', $line);
    }

    /**
     * The last line of an open file, or null if it's empty
     *
     * @param resource $fh
     * @return string|null without the newline
     */
    protected static function lastLine($fh): ?string
    {
        $size = fstat($fh)['size'] ?? 0;
        if ($size === 0) return null;
        $buffer = '';
        $pos = $size;
        while ($pos > 0) {
            $read = min(4096, $pos);
            $pos -= $read;
            fseek($fh, $pos);
            $buffer = fread($fh, $read) . $buffer;
            $trimmed = rtrim($buffer, "\n");
            $nl = strrpos($trimmed, "\n");
            if ($nl !== false) return substr($trimmed, $nl + 1);
        }
        $trimmed = rtrim($buffer, "\n");
        return $trimmed === '' ? null : $trimmed;
    }

    /**
     * Does the file end in the middle of a line (a write that was cut off, or an edit)?
     *
     * @param resource $fh
     */
    protected static function isUnfinished($fh): bool
    {
        if ((fstat($fh)['size'] ?? 0) === 0) return false;
        fseek($fh, -1, SEEK_END);
        return fread($fh, 1) !== "\n";
    }

    /**
     * The last line of the newest day file before this one
     *
     * @param string $name e.g. 2026-12-16.jsonl
     * @return string|null
     */
    protected function lastLineBefore(string $name): ?string
    {
        $files = array_filter(
            glob($this->dir . '/*.jsonl') ?: [],
            static fn($f) => basename($f) < $name
        );
        if (!$files) return null;
        rsort($files);
        foreach ($files as $file) {
            $fh = @fopen($file, 'r');
            if (!$fh) continue;
            $line = self::lastLine($fh);
            fclose($fh);
            if ($line !== null) return $line;
        }
        return null;
    }

    /**
     * Check the chain: has any entry been changed, removed or inserted?
     *
     * Detects changes made without recomputing every hash after them. Someone who can write
     * the files can do that too: the syslog copy (audit_syslog), forwarded off the server, is
     * the record they can't reach. Entries from before the chain existed are skipped.
     *
     * @return array{checked: int, breaks: list<array{0: string, 1: int, 2: string}>, start: string} checked,
     *               breaks ([file, line, reason][]), start (where the chain starts in the remaining files:
     *               'file:line', '' if at its very beginning)
     */
    public function verify(): array
    {
        $files = glob($this->dir . '/*.jsonl') ?: [];
        sort($files);
        $previous = null;
        $checked = 0;
        $breaks = [];
        $start = '';
        foreach ($files as $file) {
            $name = basename($file);
            foreach (self::lines($file) as [$n, $line]) {
                $i = $n - 1;
                if ($line === '') continue;
                $entry = json_decode($line, true);
                if (!is_array($entry)) {
                    $breaks[] = [$name, $i + 1, 'not a valid entry'];
                } elseif (!array_key_exists('prev', $entry)) {
                    // written before the chain existed
                } elseif ($previous === null) {
                    // the oldest remaining entry: what came before it was pruned (or it's the first)
                    if ($entry['prev'] !== '') $start = "$name:" . ($i + 1);
                } elseif (!hash_equals(self::hash($previous), (string)$entry['prev'])) {
                    $breaks[] = [$name, $i + 1, 'doesn\'t follow the entry before it'];
                } else {
                    $checked++;
                }
                $previous = $line;
            }
        }
        return ['checked' => $checked, 'breaks' => $breaks, 'start' => $start];
    }

    /**
     * Delete days older than the retention
     *
     * @param int $days keep this many days (0: keep everything)
     * @return int files deleted
     */
    public function prune(int $days): int
    {
        if ($days <= 0) return 0;
        $cutoff = gmdate('Y-m-d', time() - $days * 86400);
        $deleted = 0;
        foreach (glob($this->dir . '/*.jsonl') ?: [] as $file) {
            if (basename($file, '.jsonl') < $cutoff && @unlink($file)) $deleted++;
        }
        return $deleted;
    }

    /**
     * @param array<string, mixed> $entry
     * @param string $line the raw line, for the text search
     * @param array<string, mixed> $filter
     * @return bool
     */
    protected static function matches(array $entry, string $line, array $filter): bool
    {
        if (!empty($filter['event']) && ($entry['event'] ?? '') !== $filter['event']) return false;
        if (!empty($filter['result']) && ($entry['result'] ?? '') !== $filter['result']) return false;
        if (!empty($filter['user'])) {
            if (strcasecmp((string)($entry['user'] ?? ''), (string)$filter['user']) !== 0) return false;
        }
        if (!empty($filter['q']) && stripos($line, (string)$filter['q']) === false) return false;
        return true;
    }

    /**
     * Strip control characters and limit the length
     *
     * @param string $value
     * @param int $max
     * @return string
     */
    protected static function clean(string $value, int $max): string
    {
        // byte-safe (no /u: one bad byte must not blank the whole value), then make it valid UTF-8
        $value = preg_replace('/[\x00-\x1F\x7F]/', ' ', $value) ?? '';
        return mb_substr(mb_scrub($value, 'UTF-8'), 0, $max);
    }

    /**
     * Keep details small: strings shortened, at most three levels
     *
     * @param mixed $detail
     * @param int $depth
     * @return mixed
     */
    protected static function cleanDetail(mixed $detail, int $depth = 0): mixed
    {
        if (is_array($detail)) {
            if ($depth >= 3) return '[…]';
            $out = [];
            foreach (array_slice($detail, 0, 50, true) as $key => $value) {
                $out[self::clean((string)$key, 64)] = self::cleanDetail($value, $depth + 1);
            }
            return $out;
        }
        if (is_bool($detail) || is_int($detail) || is_float($detail) || $detail === null) return $detail;
        return self::clean((string)$detail, 500);
    }
}
