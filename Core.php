<?php

namespace dokuwiki\plugin\security;

use dokuwiki\Extension\AuthPlugin;

/**
 * Bits of DokuWiki core the plugin needs where core doesn't provide them (the command line)
 * or doesn't provide them in the shape needed
 *
 * @license MIT
 */
class Core
{
    /**
     * The auth backend, loaded the way auth_setup() does it (the command line skips that)
     *
     * @return AuthPlugin|null
     */
    public static function auth(): ?AuthPlugin
    {
        global $auth;
        global $conf;
        global $plugin_controller;
        if ($auth instanceof AuthPlugin) return $auth;
        if (!$conf['useacl']) return null;
        foreach ($plugin_controller->getList('auth') as $name) {
            if ($conf['authtype'] !== $name) continue;
            $loaded = $plugin_controller->load('auth', $name);
            if ($loaded instanceof AuthPlugin && $loaded->success) $auth = $loaded;
            break;
        }
        return $auth instanceof AuthPlugin ? $auth : null;
    }

    /**
     * Core's fullpath() (no symlinks resolved), which is only false for a missing path when asked to check
     *
     * @param string $path
     * @return string the path itself should fullpath() fail
     */
    public static function absolute(string $path): string
    {
        $full = fullpath($path);
        return is_string($full) ? $full : $path;
    }
}
