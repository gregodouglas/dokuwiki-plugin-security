<?php

namespace dokuwiki\plugin\security\Check;

use dokuwiki\plugin\security\AuditLog;
use dokuwiki\plugin\security\Core;
use dokuwiki\plugin\security\JsonState;

/**
 * Who can get into a folder: mode bits along the path, and POSIX ACLs (getfacl)
 *
 * @license MIT
 */
class FolderAccess
{
    /**
     * Groups that ACLs keep out of the folders above the data folder (no "x" after the mask)
     *
     * Needs getfacl, which PHP can only run where proc_open is allowed (usually the command
     * line, not PHP-FPM). The command line's answer is kept for a week, for the admin page.
     *
     * @return string[]|null denied groups ([] when none), null when unknown
     */
    public static function aclDenials(): ?array
    {
        global $conf;
        $cache = JsonState::inWatch(AuditLog::defaultDir(), 'acl.json');
        $denied = self::runGetfacl($conf['datadir']);
        if ($denied !== null) {
            $cache->update(static fn() => ['time' => time(), 'denied' => $denied]);
            return $denied;
        }
        $cached = $cache->read();
        if (($cached['time'] ?? 0) > time() - 7 * 86400) return (array)$cached['denied'];
        return null;
    }

    /**
     * @param string $dir
     * @return string[]|null
     */
    protected static function runGetfacl(string $dir): ?array
    {
        // function_exists() is false for functions disabled with disable_functions (often so for PHP-FPM)
        if (!function_exists('proc_open')) return null;
        $dirs = [];
        $d = rtrim(Core::absolute($dir), '/');
        for (; $d !== '' && $d !== '/' && $d !== '.'; $d = dirname($d)) $dirs[] = $d;
        if (!$dirs) return [];
        $proc = @proc_open(
            array_merge(['getfacl', '-p', '--omit-header'], $dirs),
            [1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
            $pipes
        );
        if (!is_resource($proc)) return null;
        $output = (string)stream_get_contents($pipes[1]);
        fclose($pipes[1]);
        fclose($pipes[2]);
        if (proc_close($proc) !== 0) return null;
        return self::parseAclDenials($output);
    }

    /**
     * Named groups without traverse (x) permission, after the mask, in getfacl output
     *
     * @param string $output getfacl output for one or more folders (blank line between them)
     * @return string[]
     */
    public static function parseAclDenials(string $output): array
    {
        $denied = [];
        foreach (preg_split('/\n\s*\n/', trim($output)) ?: [] as $block) {
            preg_match('/^mask::([rwx-]{3})/m', $block, $mask);
            preg_match_all('/^group:([^:\s]+):([rwx-]{3})/m', $block, $groups, PREG_SET_ORDER);
            foreach ($groups as [, $group, $perms]) {
                $x = $perms[2] === 'x' && (!$mask || $mask[1][2] === 'x');
                if (!$x) $denied[] = $group;
            }
        }
        return array_values(array_unique($denied));
    }

    /**
     * Can users other than the owner (and group) get into this folder: does it, and every
     * folder above it, allow "other" to enter (x)?
     *
     * @param string $dir
     * @return bool
     */
    public static function othersCanEnter(string $dir): bool
    {
        $dir = rtrim(Core::absolute($dir), '/');
        while ($dir !== '' && $dir !== '/' && $dir !== '.') {
            $perms = @fileperms($dir);
            if ($perms !== false && !($perms & 0o001)) return false;
            $dir = dirname($dir);
        }
        return true;
    }
}
