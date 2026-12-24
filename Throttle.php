<?php

namespace dokuwiki\plugin\security;

use dokuwiki\Logger;

/**
 * Failed-login counters: one small file per key (an address or a user), locked while updated
 *
 * @license MIT
 */
class Throttle
{
    /**
     * @param string $dir where the counters live
     * @param int $window seconds a failure counts
     */
    public function __construct(protected string $dir, protected int $window)
    {
    }

    /**
     * @return string data/cache/security-throttle
     */
    public static function defaultDir(): string
    {
        global $conf;
        return $conf['cachedir'] . '/security-throttle';
    }

    /**
     * Seconds this key is still blocked for (0: not blocked)
     *
     * @param string $key
     * @param int $limit failures within the window that block (0: never)
     * @return int
     */
    public function blockedFor(string $key, int $limit): int
    {
        if ($limit <= 0) return 0;
        $times = $this->times($key);
        if (count($times) < $limit) return 0;
        // unblocked once enough of the oldest failures have left the window to get below the limit
        sort($times);
        return max(0, $times[count($times) - $limit] + $this->window - time());
    }

    /**
     * Count one failure
     *
     * @param string $key
     * @return int failures within the window, this one included
     */
    public function record(string $key): int
    {
        return $this->update($key, function (array $times) {
            $times[] = time();
            return $times;
        });
    }

    /**
     * Forget the failures of a key (after a successful login)
     *
     * @param string $key
     */
    public function clear(string $key): void
    {
        @unlink($this->file($key));
    }

    /**
     * Delete counters with nothing left in the window
     *
     * @return int files deleted
     */
    public function prune(): int
    {
        $deleted = 0;
        foreach (glob($this->dir . '/*.json') ?: [] as $file) {
            if (@filemtime($file) < time() - $this->window && @unlink($file)) $deleted++;
        }
        return $deleted;
    }

    /**
     * @param string $key
     * @return int[] failure times within the window
     */
    protected function times(string $key): array
    {
        $times = json_decode((string)@file_get_contents($this->file($key)), true);
        return $this->recent(is_array($times) ? $times : []);
    }

    /**
     * @param string $key
     * @param callable $change fn(int[] $times): int[]
     * @return int number of times stored
     */
    protected function update(string $key, callable $change): int
    {
        global $conf;
        io_mkdir_p($this->dir);
        $file = $this->file($key);
        $fh = @fopen($file, 'c+');
        if (!$fh) {
            $this->reportUncounted('its folder is not writable');
            return 0;
        }
        try {
            flock($fh, LOCK_EX);
            $raw = (string)stream_get_contents($fh);
            $times = json_decode($raw, true);
            $times = $this->recent($change($this->recent(is_array($times) ? $times : [])));
            if (!WholeWrite::replace($fh, json_encode($times) ?: '[]', $raw)) {
                $this->reportUncounted('is the disk full?');
            }
            flock($fh, LOCK_UN);
        } finally {
            fclose($fh);
        }
        if (!empty($conf['fperm'])) @chmod($file, $conf['fperm']);
        return count($times);
    }

    /**
     * Without its counters the throttle lets everybody try as often as they like: say so
     *
     * @param string $why
     */
    protected function reportUncounted(string $why): void
    {
        Logger::error("security: failed sign-ins can't be counted, so nobody is locked out: $why", $this->dir);
    }

    /**
     * @param array<mixed> $times
     * @return int[] those within the window
     */
    protected function recent(array $times): array
    {
        $since = time() - $this->window;
        return array_values(array_filter(array_map('intval', $times), static fn($t) => $t > $since));
    }

    /**
     * @param string $key
     * @return string
     */
    protected function file(string $key): string
    {
        return $this->dir . '/' . sha1($key) . '.json';
    }
}
