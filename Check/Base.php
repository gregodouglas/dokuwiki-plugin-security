<?php

namespace dokuwiki\plugin\security\Check;

use dokuwiki\Extension\PluginInterface;
use dokuwiki\plugin\security\Core;
use dokuwiki\plugin\security\Finding;

/**
 * One group of the security check (see Hardening): what the groups share
 *
 * @license MIT
 */
abstract class Base
{
    /**
     * @param PluginInterface $plugin the security plugin (settings, language strings)
     */
    public function __construct(protected PluginInterface $plugin)
    {
    }

    /**
     * Run this group's checks
     *
     * @return Finding[]
     */
    abstract public function findings(): array;

    /**
     * @param mixed $value
     * @return string
     */
    protected function onoff(mixed $value): string
    {
        return $this->lang($value ? 'val_on' : 'val_off');
    }

    /**
     * @param string $path
     * @return string relative to the DokuWiki folder where possible
     */
    protected function relative(string $path): string
    {
        $inc = rtrim(Core::absolute(DOKU_INC), '/') . '/';
        $full = Core::absolute($path);
        return str_starts_with($full, $inc) ? substr($full, strlen($inc)) : $full;
    }

    /**
     * @param string $key
     * @param string ...$args
     * @return string
     */
    protected function lang(string $key, ...$args): string
    {
        $text = (string)$this->plugin->getLang($key);
        if ($text === '') $text = $key;
        return $args ? vsprintf($text, $args) : $text;
    }
}
