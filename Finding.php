<?php

namespace dokuwiki\plugin\security;

/**
 * One line of the security check
 *
 * @license MIT
 */
class Finding
{
    public const OK = 'ok';
    public const WARN = 'warn';
    public const INFO = 'info';
    public const ERROR = 'error';

    /**
     * @param string $id e.g. set.passcrypt; the label is the lang string "chk_<id with . replaced by _>"
     * @param string $group settings|web|files|accounts|extensions|tokens
     * @param string $current the current value, as shown
     * @param string $recommended the recommended value, as shown
     * @param string $status one of the constants
     * @param bool $fixable Apply can fix it
     * @param string $note extra explanation (plain text)
     * @param string $probe for web checks: the URL the browser should try (the admin page re-checks it)
     */
    public function __construct(
        public string $id,
        public string $group,
        public string $current,
        public string $recommended,
        public string $status,
        public bool $fixable = false,
        public string $note = '',
        public string $probe = ''
    ) {
        // nothing to apply when it's fine; the integrity check can always be run again
        if ($status === self::OK && $id !== 'file.integrity') $this->fixable = false;
    }

    /**
     * @return string the lang key for the label
     */
    public function langKey(): string
    {
        return 'chk_' . str_replace('.', '_', $this->id);
    }

    /**
     * @return bool something should change
     */
    public function needsAction(): bool
    {
        return in_array($this->status, [self::WARN, self::ERROR], true);
    }
}
