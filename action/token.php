<?php

use dokuwiki\Extension\ActionPlugin;
use dokuwiki\Extension\Event;
use dokuwiki\Extension\EventHandler;
use dokuwiki\JWT;
use dokuwiki\plugin\security\AuditLog;

/**
 * API token protection: a maximum age for tokens, and no full token on every Profile visit
 *
 * Core keeps each user's token in data/meta/jwt/ and accepts only that one, but tokens never
 * expire and the Profile page prints the full token every time it's opened.
 *
 * @license MIT
 */
class action_plugin_security_token extends ActionPlugin
{
    /** @var string|null why this request's token was refused (read by the audit log) */
    public static ?string $refused = null;

    /** @var string|null the token header values the remembered request token was read for */
    protected static ?string $tokenKey = null;

    /** @var string|null the remembered request token */
    protected static ?string $tokenCache = null;

    /** @var string|null the user's stored token when this request started (Profile requests only) */
    protected ?string $tokenAtStart = null;

    /** @var bool this request is an accepted "Generate new token" (POST with a valid security token) */
    protected bool $regenerating = false;

    /** @inheritdoc */
    public function register(EventHandler $controller): void
    {
        // ahead of the audit log, so a refused token is recorded as a failed login
        $controller->register_hook('DOKUWIKI_INIT_DONE', 'AFTER', $this, 'handleInitDone', null, -100);
        $controller->register_hook('TPL_CONTENT_DISPLAY', 'BEFORE', $this, 'handleProfile');
    }

    // region maximum age

    /**
     * Log off a request that logged in with a token older than the maximum age
     *
     * auth_tokenlogin() fires no event, so this runs right after auth_setup().
     *
     * @param Event $event
     */
    public function handleInitDone(Event $event): void
    {
        global $INPUT;
        self::$refused = null;
        self::resetRequestToken();
        $this->tokenAtStart = null;
        $this->regenerating = false;

        $user = $INPUT->server->str('REMOTE_USER');
        if ($user !== '' && in_array($INPUT->str('do'), ['profile', 'authtoken'], true)) {
            $this->tokenAtStart = self::storedToken($user);
            $this->regenerating = $INPUT->str('do') === 'authtoken'
                && $INPUT->server->str('REQUEST_METHOD') === 'POST'
                && hash_equals(getSecurityToken(), $INPUT->str('sectok'));
        }

        $maxDays = (int)$this->getConf('token_maxage');
        if ($maxDays <= 0 || $INPUT->server->str('REMOTE_USER') === '') return;

        // only when this request's token is what logged it in
        if (!self::isLoggedInByToken()) return;

        $issued = self::issued(self::requestToken());
        if ($issued !== null && $issued > time() - $maxDays * 86400) return;

        self::$refused = 'expired';
        auth_logoff();
        unset($_SESSION[DOKU_COOKIE]['auth']['token']);
        msg($this->getLang('token_expired_msg'), -1);
    }

    /**
     * Did the token in this request's header log its user in?
     *
     * DokuWiki keeps the token in the session since 2026-07-14. Before, its mark for such a login is
     * the password "nope", and the only token it accepts is the one it has stored.
     */
    public static function isLoggedInByToken(): bool
    {
        global $INPUT;
        $user = $INPUT->server->str('REMOTE_USER');
        $token = self::requestToken();
        if ($user === '' || $token === '') return false;

        $auth = $_SESSION[DOKU_COOKIE]['auth'] ?? [];
        if (!empty($auth['token'])) return $auth['token'] === $token;
        return ($auth['pass'] ?? '') === 'nope'
            && ($auth['user'] ?? '') === $user
            && hash_equals(self::storedToken($user), $token);
    }

    /**
     * The user's token as core stores it
     *
     * @param string $user
     * @return string empty when there is none
     */
    public static function storedToken(string $user): string
    {
        $file = JWT::getStorageFile($user);
        return file_exists($file) ? trim((string)io_readFile($file, false)) : '';
    }

    /**
     * The DokuWiki token this request carries, read the way core's auth_tokenlogin() reads it
     *
     * The headers come from getallheaders() where available: Apache with mod_php doesn't put
     * Authorization into $_SERVER.
     *
     * @return string
     */
    public static function requestToken(): string
    {
        // read twice per request (here and by the audit): remembered, per set of header values
        $key = serialize([
            $_SERVER['HTTP_AUTHORIZATION'] ?? null,
            $_SERVER['REDIRECT_HTTP_AUTHORIZATION'] ?? null,
            $_SERVER['HTTP_X_DOKUWIKI_TOKEN'] ?? null,
        ]);
        if (self::$tokenKey === $key && self::$tokenCache !== null) return self::$tokenCache;
        self::$tokenKey = $key;
        return self::$tokenCache = self::readRequestToken();
    }

    /**
     * Forget the remembered request token (a new request starts, or a test changed the headers)
     */
    public static function resetRequestToken(): void
    {
        self::$tokenKey = null;
        self::$tokenCache = null;
    }

    /**
     * @return string
     */
    protected static function readRequestToken(): string
    {
        $headers = function_exists('getallheaders') ? array_change_key_case(getallheaders()) : [];
        if (!$headers) {
            foreach ($_SERVER as $key => $value) {
                if (str_starts_with($key, 'HTTP_')) {
                    $headers[strtolower(strtr(substr($key, 5), '_', '-'))] = $value;
                }
            }
            // FastCGI setups may only pass it on after a rewrite
            if (!isset($headers['authorization']) && isset($_SERVER['REDIRECT_HTTP_AUTHORIZATION'])) {
                $headers['authorization'] = $_SERVER['REDIRECT_HTTP_AUTHORIZATION'];
            }
        }

        $token = '';
        if (isset($headers['authorization'])) {
            [$type, $value] = sexplode(' ', (string)$headers['authorization'], 2, '');
            if ($type === 'Bearer') $token = $value;
        }
        // core lets this header win over Authorization
        if (isset($headers['x-dokuwiki-token'])) $token = (string)$headers['x-dokuwiki-token'];
        return $token;
    }

    /**
     * Issue time of a token (not validated: core has done that when it logged the request in)
     *
     * @param string $token
     * @return int|null
     */
    public static function issued(string $token): ?int
    {
        $parts = explode('.', $token);
        if (count($parts) !== 3) return null;
        $payload = json_decode((string)base64_decode($parts[1], true), true);
        return is_array($payload) && is_int($payload['iat'] ?? null) ? $payload['iat'] : null;
    }

    // endregion

    // region profile page

    /**
     * Show the token on the Profile page only right after it was generated; add when it was
     * issued, last used and expires
     *
     * Core prints the token with no event to hook, so the finished page content is filtered.
     *
     * @param Event $event
     */
    public function handleProfile(Event $event): void
    {
        global $ACT;
        global $INPUT;
        if ($ACT !== 'profile' || !is_string($event->data)) return;
        $user = $INPUT->server->str('REMOTE_USER');
        if ($user === '') return;

        $token = self::storedToken($user);
        if ($token === '' || !str_contains($event->data, $token)) return;

        $issued = self::issued($token) ?? 0;
        // generated by this request: the first Profile visit ever, or "Generate new token"
        // (which can give the same token again within the same second: user + issue time)
        $fresh = $this->tokenAtStart !== null && (
            $this->tokenAtStart !== $token
            || ($this->regenerating && $issued >= $INPUT->server->int('REQUEST_TIME', time()))
        );

        $shown = ($fresh || !$this->getConf('token_mask'))
            ? hsc($token)
            : '<span class="plugin_security_masked">' . str_repeat('•', 24) . hsc(substr($token, -6)) . '</span>';

        $info = $this->tokenInfo($user, $issued, $fresh);
        // core: <p><code style="...">TOKEN</code></p>; the info goes in a paragraph after it
        $block = '~(<p>\s*<code[^>]*>)\s*' . preg_quote($token, '~') . '\s*(</code>\s*</p>)~';
        $html = preg_replace_callback($block, static fn($m) => $m[1] . $shown . $m[2] . $info, $event->data, 1, $count);
        // markup changed upstream: still never print the token
        $event->data = $count ? $html : str_replace($token, $shown, $event->data);
    }

    /**
     * @param string $user
     * @param int $issued
     * @param bool $fresh
     * @return string HTML paragraph
     */
    protected function tokenInfo(string $user, int $issued, bool $fresh): string
    {
        $lines = [];
        if ($fresh && $this->getConf('token_mask')) {
            $lines[] = '<strong>' . $this->getLang('token_copy_now') . '</strong>';
        } elseif ($this->getConf('token_mask')) {
            $lines[] = $this->getLang('token_masked');
        }

        $lines[] = sprintf($this->getLang('token_issued'), dformat($issued));

        if (!$fresh) {
            $lines[] = sprintf($this->getLang('token_lastused'), $this->lastUsed($user, $issued));
        }

        $maxDays = (int)$this->getConf('token_maxage');
        if ($maxDays > 0) {
            $expires = $issued + $maxDays * 86400;
            $lines[] = $expires > time()
                ? sprintf($this->getLang('token_expires'), dformat($expires))
                : '<strong>' . sprintf($this->getLang('token_expired'), dformat($expires)) . '</strong>';
        }

        return '<p class="plugin_security_tokeninfo">' . implode('<br>', $lines) . '</p>';
    }

    /**
     * When this token was last used, from the audit log
     *
     * @param string $user
     * @param int $issued
     * @return string
     */
    protected function lastUsed(string $user, int $issued): string
    {
        $mode = $this->getConf('audit') ? (string)$this->getConf('audit_tokenuse') : 'off';
        if ($mode === 'off') return $this->getLang('token_lastused_unknown');

        [$entries] = (new AuditLog())->read([
            'event' => 'api_token_login',
            'user' => $user,
            'result' => AuditLog::SUCCESS,
            'from' => gmdate('Y-m-d', $issued),
        ], 1);
        $entry = $entries[0] ?? null;
        $time = $entry ? strtotime((string)$entry['time']) : false;
        if (!$time || $time < $issued) return $this->getLang('token_lastused_never');

        return dformat($time) . ($mode === 'daily' ? ' ' . $this->getLang('token_lastused_daily') : '');
    }

    // endregion
}
