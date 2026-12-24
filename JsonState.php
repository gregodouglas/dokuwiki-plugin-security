<?php

namespace dokuwiki\plugin\security;

use dokuwiki\Logger;

/**
 * A small JSON state file with a locked read-modify-write
 *
 * Several requests can update the same state at once (alert throttles, "seen" markers, the
 * config baseline): without a lock the last writer wins and updates are lost. update() holds
 * an exclusive lock from reading to writing and writes only when the result differs.
 *
 * Files and folders get DokuWiki's permissions ($conf['fperm'], $conf['dmode']) like io_saveFile().
 *
 * @license MIT
 */
class JsonState
{
    protected const FLAGS = JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE;

    /**
     * @param string $file
     */
    public function __construct(protected string $file)
    {
    }

    /**
     * The one place the folder for the plugin's state files is spelled out
     *
     * @param string $auditDir the audit log folder (AuditLog::getDir())
     * @param string $name file name (a leading dot for stamps)
     * @return string the path: the audit folder, then .watch/, then the name
     */
    public static function watchPath(string $auditDir, string $name = ''): string
    {
        return rtrim($auditDir, '/') . '/.watch' . ($name === '' ? '' : '/' . $name);
    }

    /**
     * @param string $auditDir the audit log folder
     * @param string $name file name inside .watch
     * @return self
     */
    public static function inWatch(string $auditDir, string $name): self
    {
        return new self(self::watchPath($auditDir, $name));
    }

    /**
     * @return string
     */
    public function file(): string
    {
        return $this->file;
    }

    /**
     * @return array<mixed> the saved state; [] when missing or not valid JSON
     */
    public function read(): array
    {
        $fh = @fopen($this->file, 'r');
        if (!$fh) return [];
        try {
            flock($fh, LOCK_SH);
            return self::decode((string)stream_get_contents($fh));
        } finally {
            fclose($fh);
        }
    }

    /**
     * Change the state under an exclusive lock
     *
     * Nothing is written when $change returns what it was given. If the file can't be opened the
     * change is applied to what can be read and not saved (a request must not fail over this).
     *
     * @param callable $change fn(array $state): array
     * @return array<mixed> the new state
     */
    public function update(callable $change): array
    {
        global $conf;
        io_mkdir_p(dirname($this->file));
        $existed = file_exists($this->file);
        $fh = @fopen($this->file, 'c+');
        if (!$fh) {
            Logger::error('security: cannot open the state file ' . $this->file);
            $new = $change($this->read());
            return is_array($new) ? $new : [];
        }
        if (!$existed && !empty($conf['fperm'])) @chmod($this->file, $conf['fperm']);
        try {
            flock($fh, LOCK_EX);
            $raw = (string)stream_get_contents($fh);
            $old = self::decode($raw);
            $new = $change($old);
            if (!is_array($new)) $new = [];
            if ($new === $old) return $new;

            $json = json_encode($new, self::FLAGS);
            if ($json === false) {
                // keep the old content: losing the state is worse than not updating it
                Logger::error('security: the state ' . $this->file . ' could not be encoded: ' . json_last_error_msg());
                return $old;
            }
            if ($json !== $raw && !WholeWrite::replace($fh, $json, $raw)) {
                Logger::error('security: the state ' . $this->file . ' could not be written: is the disk full?');
                return $old;
            }
            flock($fh, LOCK_UN);
        } finally {
            fclose($fh);
        }
        return $new;
    }

    /**
     * @param string $raw
     * @return array<mixed>
     */
    protected static function decode(string $raw): array
    {
        $data = json_decode($raw, true);
        return is_array($data) ? $data : [];
    }
}
