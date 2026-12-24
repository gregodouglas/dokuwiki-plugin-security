<?php

namespace dokuwiki\plugin\security\Check;

use dokuwiki\plugin\security\AuditLog;
use dokuwiki\plugin\security\Core;
use dokuwiki\plugin\security\Finding;
use dokuwiki\plugin\security\Integrity;
use dokuwiki\plugin\security\Throttle;

/**
 * The security check: files (permissions, core integrity, log folders, tokens), and their fixes
 *
 * @license MIT
 */
class Files extends Base
{
    /**
     * Files that hold secrets: readable or writable by every local user?
     *
     * @return Finding[]
     */
    public function findings(): array
    {
        global $conf;
        $files = $this->sensitiveFiles();

        $open = [];
        $openTokens = 0;
        $fixable = true;
        foreach ($files as $file) {
            $perms = @fileperms($file);
            if ($perms === false || !($perms & 0o007)) continue;
            // a closed folder above it keeps other users out anyway
            if (!FolderAccess::othersCanEnter(dirname($file))) continue;
            if (str_ends_with($file, '.token')) {
                $openTokens++;
            } else {
                $open[] = $this->relative($file) . sprintf(' (%o)', $perms & 0o777);
            }
            // only fix what PHP reads as the owner: otherwise the web server may need the "other" bits
            if (!function_exists('posix_geteuid') || @fileowner($file) !== posix_geteuid()) $fixable = false;
        }
        if ($openTokens) $open[] = $this->lang('val_tokenfiles', (string)$openTokens);

        // the mode bits say "open": do ACLs (e.g. SpinupWP's group site-users) keep other accounts out?
        $acl = ($open || $this->wikiOpenByMode()) ? FolderAccess::aclDenials() : [];
        $aclNote = match (true) {
            $acl === null => $this->lang(PHP_SAPI === 'cli' ? 'note_acl_nogetfacl' : 'note_acl_unknown'),
            (bool)$acl => $this->lang('note_acl_blocks', implode(', ', $acl)),
            default => '',
        };
        // with an ACL keeping the server's other site accounts out, the open bits only reach admins
        $downgrade = $acl === null || (bool)$acl;

        $out = [new Finding(
            'file.perms',
            'files',
            $open ? implode(', ', $open) : $this->lang('val_none'),
            $this->lang('val_none'),
            $open ? ($downgrade ? Finding::INFO : Finding::WARN) : Finding::OK,
            (bool)$open && $fixable,
            $open ? trim($this->lang('note_file_perms') . ' ' . $aclNote) : ''
        )];

        // the whole wiki (pages, media, settings) open to the server's other accounts?
        $wikiOpen = $this->wikiOpenByMode();
        $out[] = new Finding(
            'file.siteroot',
            'files',
            $wikiOpen
                ? $this->lang(match (true) {
                    $acl === null => 'val_modeopen',
                    (bool)$acl => 'val_aclrestricted',
                    default => 'val_otherusers',
                })
                : $this->lang('val_ownonly'),
            $this->lang('val_ownonly'),
            $wikiOpen ? ($downgrade ? Finding::INFO : Finding::WARN) : Finding::OK,
            false,
            $wikiOpen ? ($aclNote ?: $this->lang('note_file_siteroot', $this->closestOpenParent())) : ''
        );

        $out[] = $this->integrityFinding();
        $out[] = $this->logWritableFinding();

        $tokens = count(glob($conf['metadir'] . '/jwt/*/*.token') ?: []);
        $out[] = new Finding(
            'file.tokens',
            'files',
            (string)$tokens,
            '',
            Finding::INFO,
            false,
            $this->lang('note_file_tokens')
        );
        return $out;
    }

    /**
     * Do the mode bits let other accounts read the wiki's data folder?
     *
     * @return bool
     */
    protected function wikiOpenByMode(): bool
    {
        global $conf;
        return FolderAccess::othersCanEnter($conf['datadir']) && (@fileperms($conf['datadir']) & 0o005) === 0o005;
    }

    /**
     * The highest folder above the data folder that is still open to other users: the one to close
     *
     * @return string
     */
    protected function closestOpenParent(): string
    {
        global $conf;
        $dir = rtrim(Core::absolute((string)$conf['datadir']), '/');
        $candidate = $dir;
        while ($dir !== '' && $dir !== '/' && $dir !== '.') {
            $owner = @fileowner($dir);
            if ($owner === false || $owner === 0) break; // stop at root-owned folders (/sites, /var/www)
            $candidate = $dir;
            $dir = dirname($dir);
        }
        return $candidate;
    }

    /**
     * The comparison with the release (a seam for the tests)
     *
     * @return Integrity
     */
    protected function integrity(): Integrity
    {
        return new Integrity();
    }

    /**
     * The last integrity check (it downloads the release once and hashes every core file,
     * so it runs on request or from cron, not here)
     *
     * @return Finding
     */
    protected function integrityFinding(): Finding
    {
        $integrity = $this->integrity();
        if ($integrity->version() === null) {
            return new Finding('file.integrity', 'files', $this->lang('val_devcheckout'), '', Finding::INFO);
        }
        $last = Integrity::lastResult();
        if (!$last || ($last['version'] ?? '') !== $integrity->version()) {
            return new Finding(
                'file.integrity',
                'files',
                $this->lang('val_notchecked_yet'),
                '',
                Finding::INFO,
                true,
                $this->lang('note_file_integrity_run')
            );
        }
        $parts = [];
        foreach (['unexpected', 'modified', 'missing'] as $kind) {
            if (!$last[$kind]) continue;
            $parts[] = $this->lang('val_integrity_' . $kind, implode(', ', array_slice($last[$kind], 0, 10)));
        }
        $status = match (true) {
            (bool)$last['unexpected'] => Finding::ERROR,
            $last['modified'] || $last['missing'] => Finding::WARN,
            default => Finding::OK,
        };
        $age = time() - (int)$last['time'];
        $note = $status === Finding::OK ? '' : $this->lang('note_file_integrity');
        if ($age > 8 * 86400) {
            $note = trim($note . ' ' . $this->lang('note_file_integrity_old', (string)floor($age / 86400)));
        }
        return new Finding(
            'file.integrity',
            'files',
            $parts
                ? implode('; ', $parts)
                : $this->lang('val_integrity_ok', $last['version'], gmdate('Y-m-d', $last['time'])),
            $this->lang('val_none'),
            $status === Finding::OK && $age > 8 * 86400 ? Finding::INFO : $status,
            true,
            $note
        );
    }

    /**
     * Can the PHP process write what the audit log and the throttle need?
     *
     * A folder or day file created by a command-line run as another user is the usual cause. The
     * log then loses entries (the request itself carries on) and throttling stops counting.
     *
     * @return Finding
     */
    protected function logWritableFinding(): Finding
    {
        $bad = [];
        if ($this->plugin->getConf('audit')) {
            $dir = AuditLog::defaultDir();
            if (!self::canWriteIn($dir)) $bad[] = $this->relative($dir);
            $today = $dir . '/' . gmdate('Y-m-d') . '.jsonl';
            if (file_exists($today) && !is_writable($today)) $bad[] = $this->relative($today);
        }
        if ((int)$this->plugin->getConf('throttle_ip') > 0 || (int)$this->plugin->getConf('throttle_user') > 0) {
            $dir = Throttle::defaultDir();
            if (!self::canWriteIn($dir)) $bad[] = $this->relative($dir);
        }
        return new Finding(
            'file.logwrite',
            'files',
            $bad ? $this->lang('val_logwrite_bad', implode(', ', $bad)) : $this->lang('val_logwrite_ok'),
            $this->lang('val_logwrite_ok'),
            $bad ? Finding::ERROR : Finding::OK,
            false,
            $bad ? $this->lang('note_file_logwrite') : ''
        );
    }

    /**
     * Can files be created in this folder: it is writable, or it doesn't exist yet and the
     * closest folder above it is?
     *
     * @param string $dir
     * @return bool
     */
    protected static function canWriteIn(string $dir): bool
    {
        clearstatcache();
        if (file_exists($dir) && !is_dir($dir)) return false; // a file where the folder should be
        while (!is_dir($dir)) {
            $parent = dirname($dir);
            if ($parent === $dir) return false;
            $dir = $parent;
        }
        return is_writable($dir);
    }

    /**
     * Files and folders that hold secrets or the audit trail
     *
     * @return string[]
     */
    protected function sensitiveFiles(): array
    {
        global $conf;
        return array_merge(
            [
                DOKU_CONF . 'local.php',
                DOKU_CONF . 'local.protected.php',
                DOKU_CONF . 'users.auth.php',
                DOKU_CONF . 'acl.auth.php',
                $conf['metadir'] . '/_htcookiesalt',
                $conf['metadir'] . '/_htcookiesalt2',
                AuditLog::defaultDir(),
            ],
            glob($conf['metadir'] . '/jwt/*/*.token') ?: []
        );
    }

    /**
     * Remove the "other" permission bits from the files file.perms lists
     *
     * @return string
     */
    public function fixPermissions(): string
    {
        $files = $this->sensitiveFiles();
        $done = [];
        foreach ($files as $file) {
            $perms = @fileperms($file);
            if ($perms === false || !($perms & 0o007)) continue;
            if (@fileowner($file) !== posix_geteuid()) {
                throw new \RuntimeException($this->relative($file) . ': not owned by the site user, change it by hand');
            }
            if (!@chmod($file, $perms & 0o770)) throw new \RuntimeException('chmod failed: ' . $this->relative($file));
            $done[] = $this->relative($file);
        }
        clearstatcache();
        return 'chmod o-rwx ' . implode(' ', $done);
    }

    /**
     * @return string summary
     */
    public function runIntegrity(): string
    {
        $r = $this->integrity()->run();
        return sprintf(
            '%s: %d files compared; %d unexpected, %d modified, %d missing',
            $r['version'],
            $r['checked'],
            count($r['unexpected']),
            count($r['modified']),
            count($r['missing'])
        );
    }
}
