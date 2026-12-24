<?php

namespace dokuwiki\plugin\security;

use dokuwiki\Extension\PluginInterface;
use dokuwiki\HTTP\DokuHTTPClient;
use dokuwiki\Logger;

/**
 * Alerts for the audit events that matter, by email and/or webhook
 *
 * Fed with every audit entry as it is written. Decides whether it is alert-worthy (setting
 * alert_events), throttles (one alert per kind and key an hour, at most MAX_PER_DAY a day),
 * and sends. Audit entries never hold passwords or tokens, so neither do alerts.
 *
 * @license MIT
 */
class Alerts
{
    /** @var string[] the kinds of alerts, as offered in the settings */
    public const KINDS = [
        'admin_login', 'login_failures', 'config_outside', 'accounts', 'extensions', 'security_applied',
        'access_refused', 'audit_tampered', 'core_modified',
    ];

    /** @var int alerts per day at most (a flood must not become a mail bomb) */
    protected const MAX_PER_DAY = 20;

    /** @var int failure counters kept at most (their keys are chosen by whoever fails to log in) */
    protected const MAX_FAIL_KEYS = 500;

    /** @var int days an admin's address counts as known */
    protected const KNOWN_DAYS = 30;

    /** @var callable fn(string $subject, string $text, array $entry): string[] channels used */
    protected $sender;

    protected JsonState $state;

    /**
     * @param PluginInterface $plugin the security plugin (settings, strings)
     * @param string|null $dir state folder (default: the audit log's)
     * @param callable|null $sender replaces sending (tests)
     */
    public function __construct(protected PluginInterface $plugin, ?string $dir = null, ?callable $sender = null)
    {
        $this->state = JsonState::inWatch($dir ?? AuditLog::defaultDir(), 'alerts.json');
        $this->sender = $sender ?? $this->send(...);
    }

    /**
     * Look at one audit entry, alert if needed
     *
     * @param array<string, mixed> $entry as AuditLog::write() returns it
     * @return string|null the alert kind sent, null if none
     */
    public function consider(array $entry): ?string
    {
        $enabled = $this->enabledKinds();
        if (!$enabled || !$this->hasChannel()) return null;
        Core::auth(); // the command line has no auth backend loaded

        // read, classify, throttle and save under one lock: parallel requests must not alert twice
        $kind = null;
        $this->state->update(function (array $state) use ($entry, $enabled, &$kind) {
            $kind = null;
            $state += ['sent' => [], 'fail' => [], 'known' => [], 'day' => '', 'count' => 0];
            [$found, $key] = $this->classify($entry, $state);
            if ($found !== null && in_array($found, $enabled, true)) {
                // throttle: once an hour per kind and key, and a daily cap
                $now = time();
                $throttle = sha1("$found|$key");
                if (($state['sent'][$throttle] ?? 0) <= $now - 3600) {
                    $day = gmdate('Y-m-d');
                    if (($state['day'] ?? '') !== $day) $state = array_merge($state, ['day' => $day, 'count' => 0]);
                    if ($state['count'] < self::MAX_PER_DAY) {
                        $state['sent'][$throttle] = $now;
                        $state['count']++;
                        $kind = $found;
                    }
                }
            }
            return $this->prune($state);
        });
        if ($kind === null) return null;

        [$subject, $text] = $this->compose($kind, $entry);
        try {
            ($this->sender)($subject, $text, $entry);
        } catch (\Throwable $e) {
            Logger::error('security: sending an alert failed: ' . $e->getMessage());
        }
        return $kind;
    }

    /**
     * Which kind of alert, if any, and the throttle key
     *
     * @param array<string, mixed> $entry
     * @param array<string, mixed> $state updated: failure counts, known admin addresses
     * @return array{0: string|null, 1: string} [kind|null, key]
     */
    protected function classify(array $entry, array &$state): array
    {
        $event = (string)($entry['event'] ?? '');
        $result = (string)($entry['result'] ?? '');
        $user = (string)($entry['user'] ?? '');
        $ip = (string)($entry['ip'] ?? '');
        $detail = (array)($entry['detail'] ?? []);
        $now = time();

        switch ($event) {
            case 'login':
            case 'api_token_login':
                if ($result === AuditLog::FAILURE) {
                    // count failures per address and per user over the last hour
                    $limit = max(1, (int)$this->plugin->getConf('alert_failures'));
                    foreach (['ip:' . $ip, 'user:' . $user] as $key) {
                        if ($key === 'user:') continue;
                        $times = array_filter(
                            (array)($state['fail'][$key] ?? []),
                            static fn($t) => $t > $now - 3600
                        );
                        $times[] = $now;
                        $state['fail'][$key] = array_values($times);
                        if (count($times) >= $limit) return ['login_failures', $key];
                    }
                    return [null, ''];
                }
                $isAdmin = $result === AuditLog::SUCCESS && $user !== '' && $event === 'login'
                    && auth_isadmin($user, null, true);
                if ($isAdmin) {
                    $known = sha1($user . '|' . $ip);
                    $seen = $state['known'][$known] ?? 0;
                    $state['known'][$known] = $now;
                    $state['known'] = array_filter(
                        $state['known'],
                        static fn($t) => $t > $now - self::KNOWN_DAYS * 86400
                    );
                    if ($seen > $now - self::KNOWN_DAYS * 86400) return [null, ''];
                    return ['admin_login', $user . '|' . $ip];
                }
                return [null, ''];
            case 'config_changed':
                if (($entry['via'] ?? '') === 'outside the wiki') {
                    return ['config_outside', (string)($detail['file'] ?? '')];
                }
                return [null, ''];
            case 'user_created':
            case 'user_registered':
            case 'user_deleted':
                return ['accounts', $event . '|' . $this->encode($detail)];
            case 'user_modified':
                // group changes only (profile edits are everyday business)
                if (isset($detail['fields']['grps'])) return ['accounts', $event . '|' . $this->encode($detail)];
                return [null, ''];
            case 'admin_change':
                $fields = (array)($detail['fields'] ?? []);
                $changes = array_intersect(
                    ['install', 'installurl', 'uninstall', 'enable', 'disable', 'reinstall'],
                    array_keys($fields)
                );
                if (($detail['page'] ?? '') === 'extension' && $changes) {
                    return ['extensions', $this->encode($fields)];
                }
                return [null, ''];
            case 'security_applied':
                return ['security_applied', (string)($detail['check'] ?? '')];
            case 'access_enforced':
                return ['access_refused', $ip];
            case 'audit_tampered':
                return ['audit_tampered', $this->encode($detail)];
            case 'core_modified':
                return ['core_modified', $this->encode($detail)];
        }
        return [null, ''];
    }

    /**
     * JSON for a throttle key: if it can't be encoded, all such events share one key (and one throttle)
     *
     * @param mixed $data
     * @return string
     */
    protected function encode(mixed $data): string
    {
        return json_encode($data) ?: '';
    }

    /**
     * @param string $kind
     * @param array<string, mixed> $entry
     * @return array{0: string, 1: string} [subject, text]
     */
    protected function compose(string $kind, array $entry): array
    {
        global $conf;
        $subject = sprintf('[%s] %s', $conf['title'], $this->plugin->getLang('alert_' . $kind));
        $lines = [
            $this->plugin->getLang('alert_' . $kind),
            '',
            'Wiki:    ' . DOKU_URL,
            'Time:    ' . ($entry['time'] ?? ''),
            'Event:   ' . ($entry['event'] ?? '') . ' (' . ($entry['result'] ?? '') . ')',
            'User:    ' . (($entry['user'] ?? '') ?: '-'),
            'Via:     ' . (($entry['via'] ?? '') ?: '-'),
            'Address: ' . ($entry['ip'] ?? ''),
            'Browser: ' . (($entry['ua'] ?? '') ?: '-'),
        ];
        if (!empty($entry['detail'])) {
            $lines[] = 'Details: ' . json_encode($entry['detail'], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        }
        $lines[] = '';
        $lines[] = $this->plugin->getLang('alert_footer');
        return [$subject, implode("\n", $lines)];
    }

    /**
     * Send by every configured channel
     *
     * @param string $subject
     * @param string $text
     * @param array<string, mixed> $entry
     * @return string[] channels that accepted it
     */
    public function send(string $subject, string $text, array $entry): array
    {
        $done = [];
        $to = trim((string)$this->plugin->getConf('alert_mail'));
        if ($to !== '') {
            $mail = new \Mailer();
            $mail->to($to);
            $mail->subject($subject);
            $mail->setBody($text, null, null, null, false);
            if ($mail->send()) {
                $done[] = 'mail';
            } else {
                Logger::error('security: the alert mail could not be sent');
            }
        }

        $url = $this->webhookUrl();
        if ($url !== '') {
            $http = new DokuHTTPClient();
            $http->timeout = 5;
            $http->keep_alive = false;
            $http->headers['Content-Type'] = 'application/json';
            $payload = self::webhookPayload($subject, $text, $entry);
            $body = json_encode($payload, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
            if ($body === false) {
                // something in the entry can't be encoded: still send the alert, with the entry's bytes cleaned
                $body = json_encode(
                    $payload,
                    JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE
                        | JSON_PARTIAL_OUTPUT_ON_ERROR
                );
            }
            if ($body === false) {
                Logger::error('security: the alert webhook payload could not be encoded');
                return $done;
            }
            $http->sendRequest($url, $body, 'POST');
            if ((int)$http->status >= 200 && (int)$http->status < 300) {
                $done[] = 'webhook';
            } else {
                Logger::error('security: the alert webhook answered ' . $http->status);
            }
        }
        return $done;
    }

    /**
     * The webhook body
     *
     * The text carries values chosen by whoever caused the event (user name, browser, details):
     * mentions in it must not ping a channel.
     *
     * @param string $subject
     * @param string $text
     * @param array<string, mixed> $entry
     * @return array<string, mixed>
     */
    public static function webhookPayload(string $subject, string $text, array $entry): array
    {
        $subject = self::neutralise($subject);
        $text = self::neutralise($text);
        return [
            'text' => "$subject\n\n$text",       // Slack, Teams workflows, Mattermost
            'content' => "**$subject**\n$text",  // Discord
            'event' => $entry,
        ];
    }

    /**
     * Defuse chat mentions: @everyone, @here, <@123>, <@&role>, <!channel>, <!here>, <!subteam^...>
     *
     * A zero-width space after "@" and after "<" in front of "!", "@" or "#" keeps the text
     * readable but stops Discord and Slack recognising it.
     *
     * @param string $text
     * @return string
     */
    public static function neutralise(string $text): string
    {
        $zwsp = "\u{200B}";
        $text = str_replace('@', '@' . $zwsp, $text);
        return (string)preg_replace('/<(?=[!#@])/', '<' . $zwsp, $text);
    }

    /**
     * @return string[] enabled kinds
     */
    public function enabledKinds(): array
    {
        $kinds = array_map('trim', explode(',', (string)$this->plugin->getConf('alert_events')));
        return array_values(array_intersect(self::KINDS, $kinds));
    }

    /**
     * @return bool an email address or a webhook is configured
     */
    public function hasChannel(): bool
    {
        return trim((string)$this->plugin->getConf('alert_mail')) !== '' || $this->webhookUrl() !== '';
    }

    /**
     * The webhook URL is a secret (whoever has it can post to your channel): from the secrets helper
     *
     * @return string
     */
    protected function webhookUrl(): string
    {
        /** @var \helper_plugin_security|null $helper */
        $helper = plugin_load('helper', 'security');
        $url = $helper ? $helper->secret('security.alert_webhook') : '';
        return preg_match('~^https://~i', $url) ? $url : '';
    }

    /**
     * Drop what has expired, and the oldest failure counters beyond the cap
     *
     * @param array<string, mixed> $state
     * @return array<string, mixed>
     */
    protected function prune(array $state): array
    {
        $now = time();
        $state['sent'] = array_filter((array)$state['sent'], static fn($t) => $t > $now - 3600);
        $fail = [];
        foreach ((array)$state['fail'] as $key => $times) {
            $times = array_values(array_filter((array)$times, static fn($t) => $t > $now - 3600));
            if ($times) $fail[$key] = $times;
        }
        if (count($fail) > self::MAX_FAIL_KEYS) {
            // keep the keys with the newest failure (the sort is stable: of equal times the last added wins)
            $fail = array_reverse($fail, true);
            uasort($fail, static fn($a, $b) => max($b) <=> max($a));
            $fail = array_slice($fail, 0, self::MAX_FAIL_KEYS, true);
        }
        $state['fail'] = $fail;
        return $state;
    }
}
