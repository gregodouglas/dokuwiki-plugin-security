<?php

use dokuwiki\Extension\ActionPlugin;
use dokuwiki\Extension\Event;
use dokuwiki\Extension\EventHandler;
use dokuwiki\plugin\security\AuditLog;
use dokuwiki\plugin\security\Throttle;
use dokuwiki\Utf8\PhpString;

/**
 * Failed-login throttling: refuse password logins from an address (or for a user) after
 * too many failures, for a while
 *
 * Covers every login that checks a password: the login form, HTTP basic auth and the
 * API's core.login. API tokens are 256-bit signatures: guessing them is hopeless, so they
 * are not throttled (core fires no event for them anyway).
 *
 * @license MIT
 */
class action_plugin_security_throttle extends ActionPlugin
{
    /** @var string marker in the event data: this attempt was refused unchecked */
    public const THROTTLED = 'security_throttled';

    /** @inheritdoc */
    public function register(EventHandler $controller): void
    {
        // before Turnstile and the password check: a blocked attempt costs nothing
        $controller->register_hook('AUTH_LOGIN_CHECK', 'BEFORE', $this, 'handleBefore', null, -500);
        $controller->register_hook('AUTH_LOGIN_CHECK', 'AFTER', $this, 'handleAfter');
        $controller->register_hook('DOKUWIKI_INIT_DONE', 'AFTER', $this, 'handlePrune');
    }

    /**
     * @return Throttle
     */
    protected function throttle(): Throttle
    {
        return new Throttle(Throttle::defaultDir(), max(1, (int)$this->getConf('throttle_window')) * 60);
    }

    /**
     * @param string $user
     * @return array<string, int> [key => limit]
     */
    protected function keys(string $user): array
    {
        return [
            'ip:' . clientIP(true) => (int)$this->getConf('throttle_ip'),
            'user:' . PhpString::strtolower($user) => (int)$this->getConf('throttle_user'),
        ];
    }

    /**
     * Refuse the attempt while its address or user is blocked
     *
     * @param Event $event
     */
    public function handleBefore(Event $event): void
    {
        $user = (string)($event->data['user'] ?? '');
        if ($user === '' || !$event->mayRunDefault()) return; // session/cookie, or logged in by Access

        $throttle = $this->throttle();
        $wait = 0;
        foreach ($this->keys($user) as $key => $limit) {
            $wait = max($wait, $throttle->blockedFor($key, $limit));
        }
        if ($wait === 0) return;

        if (empty($event->data['silent'])) {
            msg(sprintf($this->getLang('throttled'), (int)ceil($wait / 60)), -1);
        }
        auth_logoff();
        $event->data[self::THROTTLED] = true;
        $event->result = false;
        $event->preventDefault();
    }

    /**
     * Count failures; a success clears the failures of its user, not of its address
     *
     * Clearing the address too would let an attacker with one valid account interleave good
     * logins and never reach the limit. The address's failures age out of the window instead.
     *
     * @param Event $event
     */
    public function handleAfter(Event $event): void
    {
        $user = (string)($event->data['user'] ?? '');
        if ($user === '' || !empty($event->data[self::THROTTLED])) return;
        // the Access sign-on handled this request
        if (!empty($_SESSION[DOKU_COOKIE]['auth']['cloudflare_access'])) return;

        $throttle = $this->throttle();
        foreach ($this->keys($user) as $key => $limit) {
            if ($event->result) {
                if (str_starts_with($key, 'user:')) $throttle->clear($key);
                continue;
            }
            if ($limit <= 0) continue;
            if ($throttle->record($key) === $limit) {
                // the block starts now: record it once (the refused attempts that follow aren't logged)
                $data = [
                    'event' => 'login_throttled',
                    'result' => AuditLog::FAILURE,
                    'user' => $user,
                    'via' => '',
                    'detail' => [
                        'blocked' => strtok($key, ':'),
                        'failures' => $limit,
                        'minutes' => (int)$this->getConf('throttle_window'),
                    ],
                ];
                Event::createAndTrigger('PLUGIN_SECURITY_AUDIT', $data);
            }
        }
    }

    /**
     * Drop old counters now and then
     *
     * @param Event $event
     */
    public function handlePrune(Event $event): void
    {
        $stamp = Throttle::defaultDir() . '/.pruned';
        if (@filemtime($stamp) > time() - 3600) return;
        io_mkdir_p(dirname($stamp));
        @touch($stamp);
        $this->throttle()->prune();
    }
}
