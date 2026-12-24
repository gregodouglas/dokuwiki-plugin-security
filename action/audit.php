<?php

use dokuwiki\Extension\ActionPlugin;
use dokuwiki\Extension\Event;
use dokuwiki\Extension\EventHandler;
use dokuwiki\Logger;
use dokuwiki\plugin\security\AuditLog;
use dokuwiki\plugin\security\ConfigWatch;
use dokuwiki\plugin\security\JsonState;

/**
 * Feeds the audit log from core events
 *
 * Other plugins can add entries by triggering PLUGIN_SECURITY_AUDIT with
 * ['event' => ..., 'result' => success|failure|info, 'user' => ..., 'via' => ..., 'detail' => [...]]
 * (the cloudflare plugin does this for Access sign-ons).
 *
 * @license MIT
 */
class action_plugin_security_audit extends ActionPlugin
{
    /** @var int seconds between two looks at the config files on ordinary requests */
    protected const WATCH_INTERVAL = 60;

    /** @var string[] admin form fields whose values are safe and useful to record */
    protected const ADMIN_SAFE_FIELDS = [
        'cmd', 'ns', 'id', 'acl_t', 'acl_w', 'acl_scope', 'acl_del', 'acl',
        'installurl', 'uninstall', 'enable', 'disable', 'reinstall', 'install',
        'userid', 'usergroups', 'filter', 'revert', 'q', 'log', 'sec_apply', 'cf_apply', 'cf_purge',
    ];

    protected ?AuditLog $log = null;

    /** @inheritdoc */
    public function register(EventHandler $controller): void
    {
        if (!$this->getConf('audit')) return;

        $controller->register_hook('DOKUWIKI_INIT_DONE', 'AFTER', $this, 'handleInitDone');
        // the daily upkeep runs in the background task, not in a visitor's request
        $controller->register_hook('INDEXER_TASKS_RUN', 'BEFORE', $this, 'handleTasks');
        $controller->register_hook('PLUGIN_SECURITY_AUDIT', 'BEFORE', $this, 'handleExternal');
        $controller->register_hook('AUTH_LOGIN_CHECK', 'AFTER', $this, 'handleLogin');
        // early, so it runs before handlers that redirect and exit (e.g. the Access logout)
        $controller->register_hook('ACTION_ACT_PREPROCESS', 'BEFORE', $this, 'handleAction', null, -1000);
        $controller->register_hook('AUTH_USER_CHANGE', 'AFTER', $this, 'handleUserChange');
        $controller->register_hook('COMMON_WIKIPAGE_SAVE', 'AFTER', $this, 'handlePageSave');
        $controller->register_hook('MEDIA_UPLOAD_FINISH', 'AFTER', $this, 'handleMediaUpload');
        $controller->register_hook('MEDIA_DELETE_FILE', 'AFTER', $this, 'handleMediaDelete');
        $controller->register_hook('ACTION_DENIED_TPLCONTENT', 'BEFORE', $this, 'handleDenied');
        $controller->register_hook('ADMINPLUGIN_ACCESS_CHECK', 'AFTER', $this, 'handleAdminAccess');
    }

    /**
     * @return AuditLog
     */
    public function log(): AuditLog
    {
        $this->log ??= new AuditLog(null, (bool)$this->getConf('audit_syslog'));
        return $this->log;
    }

    // region request start and end

    /**
     * Per request: API token logins, config files changed outside the wiki
     *
     * @param Event $event
     */
    public function handleInitDone(Event $event): void
    {
        global $INPUT;

        // nothing here may break the request: it is a log, not a gate
        try {
            $this->recordTokenLogin();
            if ($this->getConf('audit_watch')) $this->watchConfig();
        } catch (\Throwable $e) {
            Logger::error('security: the audit could not look at this request: ' . $e->getMessage());
        }
    }

    /**
     * Config files changed outside the wiki (now) or by this request (when it ends)
     */
    protected function watchConfig(): void
    {
        global $INPUT;
        $watch = new ConfigWatch($this->log()->getDir());
        if (!$watch->hasBaseline()) {
            $watch->check();
            $this->log()->writeSafe('audit_started', AuditLog::INFO, ['user' => '', 'detail' => [
                'watched' => array_map('basename', array_keys($watch->files())),
            ]]);
        } elseif ($this->due('watch', self::WATCH_INTERVAL)) {
            // anything changed since the last look, and not by a request we saw: outside the wiki
            $this->recordConfigChanges($watch, 'outside the wiki');
        }

        // changes made by this request are attributed to its user
        if ($INPUT->server->str('REQUEST_METHOD') === 'POST' || PHP_SAPI === 'cli') {
            register_shutdown_function(function () use ($watch) {
                try {
                    $this->recordConfigChanges($watch, PHP_SAPI === 'cli' ? 'command line' : 'wiki');
                } catch (\Throwable $e) {
                    Logger::error('security: the config watch failed: ' . $e->getMessage());
                }
            });
        }
    }

    /**
     * Daily upkeep in DokuWiki's background task (the taskrunner image, not the page request):
     * delete old days and verify the hash chain
     *
     * Follows the TaskRunner convention: only when due, and then it takes this run for itself.
     *
     * @param Event $event INDEXER_TASKS_RUN
     */
    public function handleTasks(Event $event): void
    {
        if (!$this->due('prune', 86400)) return;
        try {
            $this->log()->prune((int)$this->getConf('audit_retention'));
            $this->checkChain();
        } catch (\Throwable $e) {
            Logger::error('security: the daily audit upkeep failed: ' . $e->getMessage());
        }
        $event->preventDefault();
        $event->stopPropagation();
    }

    /**
     * Verify the hash chain; record new breaks (once each, so a known break doesn't alert every day)
     */
    public function checkChain(): void
    {
        $result = $this->log()->verify();
        if (!$result['breaks']) return;
        $state = JsonState::inWatch($this->log()->getDir(), 'chain.json');
        $new = [];
        // if this can't be saved the breaks are reported again tomorrow rather than not at all
        $state->update(function (array $known) use ($result, &$new) {
            $new = array_values(array_filter(
                $result['breaks'],
                static fn($b) => !in_array(implode(':', $b), $known, true)
            ));
            return $new ? array_map(static fn($b) => implode(':', $b), $result['breaks']) : $known;
        });
        if (!$new) return;
        $this->log()->writeSafe('audit_tampered', AuditLog::FAILURE, ['user' => '', 'detail' => [
            'breaks' => array_map(static fn($b) => "$b[0] line $b[1]: $b[2]", array_slice($new, 0, 10)),
            'count' => count($new),
        ]]);
    }

    /**
     * @param ConfigWatch $watch
     * @param string $source where the change was made
     */
    protected function recordConfigChanges(ConfigWatch $watch, string $source): void
    {
        foreach ($watch->check() as $change) {
            $user = $source === 'outside the wiki' ? '' : null;
            $this->log()->writeSafe('config_changed', AuditLog::INFO, array_filter([
                'user' => $user,
                'via' => $source,
                'detail' => $change,
            ], static fn($v) => $v !== null));
        }
    }

    /**
     * Record logins with an API token (core fires no event for them)
     *
     * Successful ones once a day per user and address (setting audit_tokenuse),
     * failed ones once an hour per address.
     */
    protected function recordTokenLogin(): void
    {
        global $INPUT;
        global $auth;
        // style sheets, scripts and the like: core signs nobody in there, so no token fails either
        if (!$auth) return;
        $mode = (string)$this->getConf('audit_tokenuse');
        if ($mode === 'off' || !$this->hasTokenHeader()) return;

        $user = $INPUT->server->str('REMOTE_USER');
        $ok = action_plugin_security_token::isLoggedInByToken();
        $ip = clientIP(true);
        $key = $ok ? "ok|$user|$ip|" . gmdate('Y-m-d') : "fail|$ip|" . gmdate('Y-m-d-H');
        if ($mode === 'daily' || !$ok) {
            if (!$this->firstTime($key)) return;
        }
        $detail = ['script' => basename($INPUT->server->str('SCRIPT_NAME'))];
        // refused by the token component (e.g. too old): name the user it was issued to
        $refused = action_plugin_security_token::$refused;
        if ($refused !== null) {
            $token = action_plugin_security_token::requestToken();
            $detail['reason'] = $refused;
            $detail['issued'] = gmdate('Y-m-d\TH:i:s\Z', (int)action_plugin_security_token::issued($token));
            $user = self::tokenSubject($token);
        }
        $this->log()->writeSafe('api_token_login', $ok ? AuditLog::SUCCESS : AuditLog::FAILURE, [
            'user' => $user,
            'via' => 'api-token',
            'detail' => $detail,
        ]);
    }

    /**
     * The user a token was issued to (only for tokens core has already validated)
     *
     * @param string $token
     * @return string
     */
    protected static function tokenSubject(string $token): string
    {
        $payload = json_decode((string)base64_decode(explode('.', $token . '..')[1], true), true);
        return is_array($payload) ? (string)($payload['sub'] ?? '') : '';
    }

    /**
     * @return bool the request carries a DokuWiki API token
     */
    protected function hasTokenHeader(): bool
    {
        return action_plugin_security_token::requestToken() !== '';
    }

    // endregion

    // region events

    /**
     * Entries from other plugins
     *
     * @param Event $event
     */
    public function handleExternal(Event $event): void
    {
        $data = is_array($event->data) ? $event->data : [];
        if (empty($data['event'])) return;
        $fields = ['via' => $data['via'] ?? '', 'detail' => $data['detail'] ?? []];
        if (array_key_exists('user', $data)) $fields['user'] = (string)$data['user'];
        $this->log()->writeSafe((string)$data['event'], (string)($data['result'] ?? AuditLog::INFO), $fields);
    }

    /**
     * Logins with a user name and password (form, basic auth, API core.login)
     *
     * Sessions resumed from a cookie carry no user name and are not new logins.
     *
     * @param Event $event
     */
    public function handleLogin(Event $event): void
    {
        global $INPUT;
        $user = (string)($event->data['user'] ?? '');
        if ($user === '') return;
        // refused unchecked while throttled: the block itself was recorded when it started
        if (!empty($event->data[action_plugin_security_throttle::THROTTLED])) return;
        // the Access sign-on handled this request and reports itself
        if (!empty($_SESSION[DOKU_COOKIE]['auth']['cloudflare_access'])) return;

        $script = basename($INPUT->server->str('SCRIPT_NAME'));
        $via = match (true) {
            $INPUT->bool('http_credentials') => 'http-basic',
            in_array($script, ['jsonrpc.php', 'xmlrpc.php'], true) => 'api',
            default => 'password',
        };
        $this->log()->writeSafe('login', $event->result ? AuditLog::SUCCESS : AuditLog::FAILURE, [
            // a failed attempt names who was tried, not who is logged in
            'user' => $user,
            'via' => $via,
        ]);
    }

    /**
     * Logout, token regeneration, password reset requests, admin changes
     *
     * @param Event $event
     */
    public function handleAction(Event $event): void
    {
        global $INPUT;
        $act = act_clean($event->data);
        $user = $INPUT->server->str('REMOTE_USER');
        $isPost = $INPUT->server->str('REQUEST_METHOD') === 'POST';
        $validToken = $INPUT->str('sectok') !== '' && $INPUT->str('sectok') === getSecurityToken();

        switch ($act) {
            case 'logout':
                if ($user !== '' && $validToken) {
                    $via = empty($_SESSION[DOKU_COOKIE]['auth']['cloudflare_access']) ? '' : 'cloudflare-access';
                    $this->log()->writeSafe('logout', AuditLog::SUCCESS, ['via' => $via]);
                }
                break;
            case 'authtoken':
                if ($user !== '' && $isPost && $validToken) {
                    $this->log()->writeSafe('api_token_regenerated', AuditLog::SUCCESS);
                }
                break;
            case 'resendpwd':
                if ($isPost && $INPUT->post->bool('save')) {
                    $this->log()->writeSafe('password_reset_requested', AuditLog::INFO, [
                        'detail' => ['login' => $INPUT->post->str('login')],
                    ]);
                }
                break;
            case 'admin':
                // the security check records its own Apply (security_applied), with the outcome
                if ($INPUT->str('page') === 'security_check' && $INPUT->post->has('sec_apply')) break;
                if ($isPost && $validToken && $user !== '') {
                    $this->log()->writeSafe('admin_change', AuditLog::INFO, [
                        'detail' => ['page' => $INPUT->str('page'), 'fields' => $this->safeFields()],
                    ]);
                }
                break;
        }
    }

    /**
     * Posted admin form fields: names always, values only for known-safe fields
     *
     * @return array<string, mixed>
     */
    protected function safeFields(): array
    {
        $fields = [];
        foreach ($_POST as $name => $value) {
            if (in_array($name, ['sectok', 'do', 'page', 'id', 'call'], true)) continue;
            $name = (string)$name;
            $fields[$name] = in_array($name, self::ADMIN_SAFE_FIELDS, true) ? $value : '…';
        }
        return $fields;
    }

    /**
     * User accounts created, changed or deleted (profile, user manager, registration, API)
     *
     * @param Event $event
     */
    public function handleUserChange(Event $event): void
    {
        global $INPUT;
        $type = $event->data['type'] ?? '';
        $params = $event->data['params'] ?? [];
        $result = $event->data['modification_result'] ? AuditLog::SUCCESS : AuditLog::FAILURE;
        $actor = $INPUT->server->str('REMOTE_USER');

        switch ($type) {
            case 'create':
                $this->log()->writeSafe($actor === '' ? 'user_registered' : 'user_created', $result, [
                    'user' => $actor,
                    'detail' => [
                        'target' => (string)($params[0] ?? ''),
                        'mail' => (string)($params[3] ?? ''),
                        'groups' => (array)($params[4] ?? []),
                    ],
                ]);
                break;
            case 'modify':
                $changes = (array)($params[1] ?? []);
                $detail = ['target' => (string)($params[0] ?? ''), 'fields' => []];
                foreach ($changes as $field => $value) {
                    // values for identity fields, never the password
                    $detail['fields'][$field === 'pass' ? 'password' : $field] =
                        in_array($field, ['mail', 'grps', 'user', 'name'], true) ? $value : 'changed';
                }
                $this->log()->writeSafe('user_modified', $result, ['user' => $actor, 'detail' => $detail]);
                break;
            case 'delete':
                $this->log()->writeSafe('user_deleted', $result, [
                    'user' => $actor,
                    'detail' => ['targets' => array_values((array)($params[0] ?? []))],
                ]);
                break;
        }
    }

    /**
     * Page deletions (an edit that empties the page)
     *
     * @param Event $event
     */
    public function handlePageSave(Event $event): void
    {
        if (($event->data['changeType'] ?? '') !== DOKU_CHANGE_TYPE_DELETE) return;
        $this->log()->writeSafe('page_deleted', AuditLog::SUCCESS, ['detail' => [
            'page' => (string)($event->data['id'] ?? ''),
            'summary' => (string)($event->data['summary'] ?? ''),
        ]]);
    }

    /**
     * @param Event $event
     */
    public function handleMediaUpload(Event $event): void
    {
        if (!$this->getConf('audit_media')) return;
        $this->log()->writeSafe('media_uploaded', $event->result ? AuditLog::SUCCESS : AuditLog::FAILURE, ['detail' => [
            'media' => (string)($event->data[2] ?? ''),
            'mime' => (string)($event->data[3] ?? ''),
            'overwrite' => (bool)($event->data[4] ?? false),
        ]]);
    }

    /**
     * @param Event $event
     */
    public function handleMediaDelete(Event $event): void
    {
        $this->log()->writeSafe('media_deleted', !empty($event->data['unl']) ? AuditLog::SUCCESS : AuditLog::FAILURE, [
            'detail' => ['media' => (string)($event->data['id'] ?? $event->data['name'] ?? '')],
        ]);
    }

    /**
     * A page or action refused for lack of permission
     *
     * @param Event $event
     */
    public function handleDenied(Event $event): void
    {
        global $ID;
        global $ACT;
        if (!$this->getConf('audit_denied')) return;
        // a flood of refused requests is one entry per address and page an hour
        $key = 'denied|' . clientIP(true) . '|' . $ID . '|' . (is_string($ACT) ? $ACT : '');
        if (!$this->firstTime($key, 3600, 'seen-denied.json', 2000)) return;
        $this->log()->writeSafe('access_denied', AuditLog::FAILURE, ['detail' => [
            'page' => (string)$ID,
            'action' => is_string($ACT) ? $ACT : '',
        ]]);
    }

    /**
     * An admin page refused (the check also runs for every menu entry: only the page asked for counts)
     *
     * @param Event $event
     */
    public function handleAdminAccess(Event $event): void
    {
        global $INPUT;
        global $ACT;
        if (!empty($event->data['hasAccess']) || $ACT !== 'admin') return;
        $instance = $event->data['instance'] ?? null;
        if (!is_object($instance) || !method_exists($instance, 'getPluginName')) return;
        $page = $instance->getPluginName();
        if (method_exists($instance, 'getPluginComponent') && $instance->getPluginComponent()) {
            $page .= '_' . $instance->getPluginComponent();
        }
        if ($INPUT->str('page') !== $page) return;
        $this->log()->writeSafe('admin_denied', AuditLog::FAILURE, ['detail' => ['page' => $page]]);
    }

    // endregion

    // region small state

    /**
     * Is it time to do this again? (and remember that it was done)
     *
     * @param string $what
     * @param int $interval seconds
     * @return bool
     */
    protected function due(string $what, int $interval): bool
    {
        $stamp = JsonState::watchPath($this->log()->getDir(), ".$what");
        $last = @filemtime($stamp);
        if ($last && $last > time() - $interval) return false;
        io_mkdir_p(dirname($stamp));
        @touch($stamp);
        return true;
    }

    /**
     * Has this key been seen before? Remembers it; keys are forgotten after $ttl seconds
     *
     * @param string $key
     * @param int $ttl seconds a key is remembered
     * @param string $name state file inside .watch
     * @param int $max keys kept at most (the oldest go first: an attacker can invent keys)
     * @return bool true the first time
     */
    protected function firstTime(
        string $key,
        int $ttl = 2 * 86400,
        string $name = 'seen.json',
        int $max = 5000
    ): bool {
        $hash = sha1($key);
        $first = false;
        JsonState::inWatch($this->log()->getDir(), $name)->update(
            function (array $seen) use ($hash, $ttl, $max, &$first) {
                $now = time();
                $first = !isset($seen[$hash]) || $seen[$hash] <= $now - $ttl;
                if (!$first) return $seen;
                $seen = array_filter($seen, static fn($t) => $t > $now - $ttl);
                $seen[$hash] = $now;
                if (count($seen) > $max) {
                    asort($seen);
                    $seen = array_slice($seen, -$max, null, true);
                }
                return $seen;
            }
        );
        return $first;
    }

    // endregion
}
