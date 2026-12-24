<?php

namespace dokuwiki\plugin\security\Check;

use dokuwiki\Extension\AuthPlugin;
use dokuwiki\plugin\security\AuditLog;
use dokuwiki\plugin\security\Core;
use dokuwiki\plugin\security\Finding;

/**
 * The security check: accounts (admins, accounts without email, stale accounts)
 *
 * @license MIT
 */
class Accounts extends Base
{
    /** @var int users examined at most (directory backends can be large) */
    protected const MAX_USERS = 2000;

    /** @var int days without a login after which an account counts as stale */
    protected const STALE_DAYS = 180;

    /**
     * @return Finding[]
     */
    public function findings(): array
    {
        global $conf;
        $auth = Core::auth();
        if (!$conf['useacl'] || !$auth instanceof AuthPlugin || !$auth->canDo('getUsers')) {
            return [new Finding('acct.list', 'accounts', $this->lang('val_unknown'), '', Finding::INFO)];
        }
        $users = $auth->retrieveUsers(0, self::MAX_USERS) ?: [];

        $admins = [];
        $noMail = [];
        $names = [];
        foreach ($users as $user => $info) {
            if (!is_array($info)) continue;
            // some backends (authpdo) return a list: take the name from the data
            $user = is_string($user) ? $user : (string)($info['user'] ?? '');
            if ($user === '') continue;
            $names[] = $user;
            // recache: core caches the answer per user and groups, not per superuser setting
            if (auth_isadmin($user, (array)($info['grps'] ?? []), true)) $admins[] = $user;
            if (trim((string)($info['mail'] ?? '')) === '') $noMail[] = $user;
        }

        $out = [new Finding(
            'acct.admins',
            'accounts',
            $admins ? implode(', ', $admins) : $this->lang('val_none'),
            $this->lang('val_admins_rec'),
            count($admins) > 3 ? Finding::WARN : Finding::INFO,
            false,
            $this->lang('note_acct_admins', (string)$conf['superuser'])
        )];

        if ($noMail) {
            $out[] = new Finding(
                'acct.nomail',
                'accounts',
                implode(', ', $noMail),
                $this->lang('val_none'),
                Finding::WARN,
                false,
                $this->lang('note_acct_nomail')
            );
        }

        // who hasn't logged in for a long time (only meaningful once the log goes back far enough)
        if ($this->plugin->getConf('audit')) {
            [$seen, $first] = (new AuditLog())->lastSeen();
            $limit = time() - self::STALE_DAYS * 86400;
            if ($first !== '' && strtotime($first) <= $limit) {
                $stale = [];
                foreach ($names as $user) {
                    $last = isset($seen[$user]) ? strtotime($seen[$user]) : false;
                    if ($last && $last >= $limit) continue;
                    $stale[] = $user . ($last ? ' (' . gmdate('Y-m-d', $last) . ')' : '');
                }
                $out[] = new Finding(
                    'acct.stale',
                    'accounts',
                    $stale ? implode(', ', $stale) : $this->lang('val_none'),
                    $this->lang('val_none'),
                    $stale ? Finding::WARN : Finding::OK,
                    false,
                    $this->lang('note_acct_stale', (string)self::STALE_DAYS)
                );
            } else {
                $out[] = new Finding(
                    'acct.stale',
                    'accounts',
                    $this->lang('val_logtooshort', $first ?: '-'),
                    '',
                    Finding::INFO,
                    false,
                    $this->lang('note_acct_stale', (string)self::STALE_DAYS)
                );
            }
        }
        return $out;
    }
}
