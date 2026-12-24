<?php

namespace dokuwiki\plugin\security\test;

use dokuwiki\plugin\security\Alerts;
use dokuwiki\plugin\security\JsonState;
use DokuWikiTest;

/**
 * Which audit entries raise an alert, how often, and what the alert says
 *
 * @group plugin_security
 * @group plugins
 */
class AlertsBehaviourTest extends DokuWikiTest
{
    /** @var string[] */
    protected $pluginsEnabled = ['security'];

    /** @var list<array{string, string, array<string, mixed>}> */
    protected array $sent = [];

    protected string $dir;

    public function setUp(): void
    {
        global $conf;
        parent::setUp();
        $conf['useacl'] = 1;
        $conf['superuser'] = 'boss';
        $conf['title'] = 'Test Wiki';
        $conf['plugin']['security']['alert_mail'] = 'admin@example.com';
        $conf['plugin']['security']['alert_events'] = implode(',', Alerts::KINDS);
        $conf['plugin']['security']['alert_failures'] = 3;
        $this->dir = TMP_DIR . '/alerts_' . uniqid();
        $this->sent = [];
        putenv('DOKUWIKI_SECURITY_ALERT_WEBHOOK');
    }

    public function tearDown(): void
    {
        putenv('DOKUWIKI_SECURITY_ALERT_WEBHOOK');
        parent::tearDown();
    }

    protected function helper(): \helper_plugin_security
    {
        $plugin = plugin_load('helper', 'security');
        $this->assertInstanceOf(\helper_plugin_security::class, $plugin);
        return $plugin;
    }

    protected function alerts(): Alerts
    {
        return new Alerts($this->helper(), $this->dir, function ($subject, $text, $entry) {
            $this->sent[] = [$subject, $text, $entry];
            return ['test'];
        });
    }

    /**
     * @param array<string, mixed> $entry
     * @return array<string, mixed>
     */
    protected function entry(string $event, string $result = 'success', array $entry = []): array
    {
        return array_merge(
            ['time' => '2026-01-02T03:04:05Z', 'event' => $event, 'result' => $result, 'user' => 'u', 'via' => '',
                'ip' => '192.0.2.1', 'ua' => 'agent', 'detail' => []],
            $entry
        );
    }

    /** @return array<string, mixed> */
    protected function state(): array
    {
        $file = JsonState::watchPath($this->dir, 'alerts.json');
        $raw = file_get_contents($file);
        $this->assertNotFalse($raw);
        return json_decode($raw, true);
    }

    /**
     * @param array<string, mixed> $state
     */
    protected function seed(array $state): void
    {
        $file = JsonState::watchPath($this->dir, 'alerts.json');
        io_mkdir_p(dirname($file));
        file_put_contents($file, json_encode($state, JSON_THROW_ON_ERROR));
    }

    protected function key(string $kind, string $key): string
    {
        return sha1("$kind|$key");
    }

    // --- what raises an alert

    public function testFailuresAlertWhenAnAddressReachesTheLimit(): void
    {
        $alerts = $this->alerts();
        $fail = fn(string $user, string $ip) => $this->entry('login', 'failure', ['user' => $user, 'ip' => $ip]);
        $this->assertNull($alerts->consider($fail('a', '192.0.2.1')));
        $this->assertNull($alerts->consider($fail('b', '192.0.2.1')));
        $this->assertNull($alerts->consider($fail('c', '192.0.2.9')), 'another address does not add up');
        $this->assertSame('login_failures', $alerts->consider($fail('d', '192.0.2.1')), 'third from one address');
        $this->assertCount(1, $this->sent);
    }

    public function testFailuresAlsoAddUpPerUserAcrossAddresses(): void
    {
        $alerts = $this->alerts();
        $fail = fn(string $ip) => $this->entry('login', 'failure', ['user' => 'victim', 'ip' => $ip]);
        $this->assertNull($alerts->consider($fail('192.0.2.1')));
        $this->assertNull($alerts->consider($fail('192.0.2.2')));
        $this->assertSame('login_failures', $alerts->consider($fail('192.0.2.3')));
    }

    public function testFailuresWithoutAUserCountPerAddressOnly(): void
    {
        $alerts = $this->alerts();
        $fail = $this->entry('login', 'failure', ['user' => '']);
        $this->assertNull($alerts->consider($fail));
        $this->assertNull($alerts->consider($fail));
        $this->assertSame('login_failures', $alerts->consider($fail));
        $this->assertArrayNotHasKey('user:', $this->state()['fail']);
        $this->assertArrayHasKey('ip:192.0.2.1', $this->state()['fail']);
    }

    public function testTokenLoginFailuresCountToo(): void
    {
        $alerts = $this->alerts();
        $fail = $this->entry('api_token_login', 'failure');
        $alerts->consider($fail);
        $alerts->consider($fail);
        $this->assertSame('login_failures', $alerts->consider($fail));
    }

    public function testTheFailureLimitIsAtLeastOne(): void
    {
        global $conf;
        $conf['plugin']['security']['alert_failures'] = 0;
        $this->assertSame('login_failures', $this->alerts()->consider($this->entry('login', 'failure')));
    }

    public function testOldFailuresDoNotCount(): void
    {
        $now = time();
        $this->seed(['fail' => ['ip:192.0.2.1' => [$now - 7200, $now - 7100, $now - 4000]]]);
        $alerts = $this->alerts();
        $this->assertNull($alerts->consider($this->entry('login', 'failure')), 'only this one is recent');
        $this->assertCount(1, $this->state()['fail']['ip:192.0.2.1']);
    }

    public function testRecentFailuresDoCount(): void
    {
        $now = time();
        $this->seed(['fail' => ['ip:192.0.2.1' => [$now - 3000, $now - 2000]]]);
        $this->assertSame('login_failures', $this->alerts()->consider($this->entry('login', 'failure')));
    }

    public function testAnAdminLoginAlertsOncePerUserAndAddress(): void
    {
        $alerts = $this->alerts();
        $login = fn(string $user, string $ip) => $this->entry('login', 'success', ['user' => $user, 'ip' => $ip]);
        $this->assertSame('admin_login', $alerts->consider($login('boss', '192.0.2.1')));
        $this->assertNull($alerts->consider($login('boss', '192.0.2.1')), 'known');
        $this->assertSame('admin_login', $alerts->consider($login('boss', '192.0.2.2')), 'new address');
        $this->assertCount(2, $this->sent);
    }

    public function testOnlyAdminsSuccessfulPasswordLoginsAreNews(): void
    {
        $alerts = $this->alerts();
        $this->assertNull($alerts->consider($this->entry('login', 'success', ['user' => 'nobody'])), 'not an admin');
        $this->assertNull($alerts->consider($this->entry('login', 'success', ['user' => ''])), 'no user');
        $this->assertNull($alerts->consider($this->entry('api_token_login', 'success', ['user' => 'boss'])));
        $this->assertNull($alerts->consider($this->entry('login', 'info', ['user' => 'boss'])));
        $this->assertNull($alerts->consider($this->entry('logout', 'success', ['user' => 'boss'])));
        $this->assertSame([], $this->sent);
    }

    public function testAnAdminAddressIsRememberedForThirtyDays(): void
    {
        $now = time();
        $known = sha1('boss|192.0.2.1');
        $other = sha1('boss|192.0.2.2');
        $this->seed(['known' => [$known => $now - 29 * 86400, $other => $now - 31 * 86400]]);
        $alerts = $this->alerts();
        $this->assertNull($alerts->consider($this->entry('login', 'success', ['user' => 'boss'])), 'seen 29 days ago');
        $this->assertSame(
            'admin_login',
            $alerts->consider($this->entry('login', 'success', ['user' => 'boss', 'ip' => '192.0.2.2'])),
            'last seen 31 days ago'
        );
        $state = $this->state();
        $this->assertArrayHasKey($known, $state['known']);
        $this->assertGreaterThan($now - 5, $state['known'][$known], 'the sighting is refreshed');
    }

    public function testStaleAddressesAreForgotten(): void
    {
        $now = time();
        $stale = sha1('old|192.0.2.7');
        $this->seed(['known' => [$stale => $now - 40 * 86400]]);
        $this->alerts()->consider($this->entry('login', 'success', ['user' => 'boss']));
        $this->assertArrayNotHasKey($stale, $this->state()['known']);
    }

    public function testConfigChangesOutsideTheWikiAreNewsPerFile(): void
    {
        $alerts = $this->alerts();
        $change = fn(string $via, string $file) => $this->entry(
            'config_changed',
            'info',
            ['via' => $via, 'detail' => ['file' => $file]]
        );
        $this->assertNull($alerts->consider($change('wiki', 'local.php')));
        $this->assertSame('config_outside', $alerts->consider($change('outside the wiki', 'local.php')));
        $this->assertNull($alerts->consider($change('outside the wiki', 'local.php')), 'same file, throttled');
        $this->assertSame('config_outside', $alerts->consider($change('outside the wiki', 'acl.auth.php')));
        $this->assertSame('config_outside', $alerts->consider($this->entry(
            'config_changed',
            'info',
            ['via' => 'outside the wiki', 'detail' => []]
        )), 'no file name: its own key');
    }

    public function testAccountEventsAreNewsPerEventAndDetail(): void
    {
        $alerts = $this->alerts();
        $event = fn(string $name, string $target) => $this->entry(
            $name,
            'success',
            ['detail' => ['target' => $target]]
        );
        foreach (['user_created', 'user_registered', 'user_deleted'] as $name) {
            $this->assertSame('accounts', $alerts->consider($event($name, 'ford')), $name);
        }
        $this->assertNull($alerts->consider($event('user_created', 'ford')), 'throttled');
        $this->assertSame('accounts', $alerts->consider($event('user_created', 'arthur')), 'another account');
    }

    public function testOnlyGroupChangesOfAnAccountAreNews(): void
    {
        $alerts = $this->alerts();
        $mod = fn(array $fields) => $this->entry('user_modified', 'success', ['detail' => ['fields' => $fields]]);
        $this->assertNull($alerts->consider($mod(['name' => 'x'])));
        $this->assertNull($alerts->consider($this->entry('user_modified', 'success', ['detail' => []])));
        $this->assertSame('accounts', $alerts->consider($mod(['grps' => ['admin']])));
        $this->assertNull($alerts->consider($mod(['grps' => ['admin']])), 'throttled');
    }

    /**
     * @return array<string, array{string}>
     */
    public static function extensionActions(): array
    {
        return array_combine(
            ['install', 'installurl', 'uninstall', 'enable', 'disable', 'reinstall'],
            array_map(static fn($a) => [$a], ['install', 'installurl', 'uninstall', 'enable', 'disable', 'reinstall'])
        );
    }

    /**
     * @dataProvider extensionActions
     */
    public function testEveryExtensionActionIsNews(string $action): void
    {
        $detail = ['page' => 'extension', 'fields' => [$action => 'x']];
        $entry = $this->entry('admin_change', 'info', ['detail' => $detail]);
        $this->assertSame('extensions', $this->alerts()->consider($entry));
    }

    public function testOtherAdminChangesAreNotExtensionNews(): void
    {
        $alerts = $this->alerts();
        $this->assertNull($alerts->consider($this->entry('admin_change', 'info', [
            'detail' => ['page' => 'config', 'fields' => ['install' => 'x']],
        ])));
        $this->assertNull($alerts->consider($this->entry('admin_change', 'info', [
            'detail' => ['page' => 'extension', 'fields' => ['search' => 'x']],
        ])));
        $bare = $this->entry('admin_change', 'info', ['detail' => ['page' => 'extension']]);
        $this->assertNull($alerts->consider($bare));
        $same = $this->entry('admin_change', 'info', [
            'detail' => ['page' => 'extension', 'fields' => ['enable' => 'a']],
        ]);
        $this->assertSame('extensions', $alerts->consider($same));
        $this->assertNull($alerts->consider($same), 'throttled per set of fields');
        $other = $this->entry('admin_change', 'info', [
            'detail' => ['page' => 'extension', 'fields' => ['enable' => 'b']],
        ]);
        $this->assertSame('extensions', $alerts->consider($other));
    }

    public function testTheRemainingKindsAndTheirKeys(): void
    {
        $alerts = $this->alerts();
        $applied = fn(string $check) => $this->entry('security_applied', 'success', ['detail' => ['check' => $check]]);
        $this->assertSame('security_applied', $alerts->consider($applied('a')));
        $this->assertNull($alerts->consider($applied('a')));
        $this->assertSame('security_applied', $alerts->consider($applied('b')));

        $refused = fn(string $ip) => $this->entry('access_enforced', 'failure', ['ip' => $ip]);
        $this->assertSame('access_refused', $alerts->consider($refused('192.0.2.1')));
        $this->assertNull($alerts->consider($refused('192.0.2.1')));
        $this->assertSame('access_refused', $alerts->consider($refused('192.0.2.2')));

        foreach (['audit_tampered', 'core_modified'] as $kind) {
            $entry = fn(string $n) => $this->entry($kind, 'failure', ['detail' => ['n' => $n]]);
            $this->assertSame($kind, $alerts->consider($entry('1')));
            $this->assertNull($alerts->consider($entry('1')));
            $this->assertSame($kind, $alerts->consider($entry('2')));
        }
    }

    public function testUnknownEventsAreIgnored(): void
    {
        $this->assertNull($this->alerts()->consider($this->entry('page_deleted')));
        $this->assertNull($this->alerts()->consider([]));
        $this->assertSame([], $this->sent);
    }

    public function testKindsThatAreSwitchedOffNeverAlertAndUseNoThrottleSlot(): void
    {
        global $conf;
        $conf['plugin']['security']['alert_events'] = ' accounts , bogus,extensions';
        $alerts = $this->alerts();
        $applied = $this->entry('security_applied', 'success', ['detail' => ['check' => 'a']]);
        $this->assertNull($alerts->consider($applied));
        $this->assertSame(['accounts', 'extensions'], $alerts->enabledKinds());
        $this->assertSame('accounts', $alerts->consider($this->entry('user_created')));
        $this->assertCount(1, $this->state()['sent']);
        $this->assertSame(1, $this->state()['count']);
    }

    public function testEnabledKindsKeepTheOrderOfTheKnownList(): void
    {
        global $conf;
        $conf['plugin']['security']['alert_events'] = 'core_modified,accounts,admin_login';
        $this->assertSame(['admin_login', 'accounts', 'core_modified'], $this->alerts()->enabledKinds());
        $conf['plugin']['security']['alert_events'] = '';
        $this->assertSame([], $this->alerts()->enabledKinds());
    }

    public function testNothingHappensWithoutAChannelOrWithoutKinds(): void
    {
        global $conf;
        $conf['plugin']['security']['alert_mail'] = '   ';
        $alerts = $this->alerts();
        $this->assertFalse($alerts->hasChannel());
        $this->assertNull($alerts->consider($this->entry('user_created')));
        $this->assertFileDoesNotExist(JsonState::watchPath($this->dir, 'alerts.json'));
        $conf['plugin']['security']['alert_mail'] = 'a@example.com';
        $this->assertTrue($alerts->hasChannel());
        $conf['plugin']['security']['alert_events'] = '';
        $this->assertNull($alerts->consider($this->entry('user_created')));
    }

    public function testAWebhookAloneIsAChannelButOnlyOverHttps(): void
    {
        global $conf;
        $conf['plugin']['security']['alert_mail'] = '';
        $alerts = $this->alerts();
        putenv('DOKUWIKI_SECURITY_ALERT_WEBHOOK=http://hooks.example.com/x');
        $this->assertFalse($alerts->hasChannel(), 'plain http is refused');
        putenv('DOKUWIKI_SECURITY_ALERT_WEBHOOK=xhttps://hooks.example.com/x');
        $this->assertFalse($alerts->hasChannel(), 'must start with https');
        putenv('DOKUWIKI_SECURITY_ALERT_WEBHOOK=HTTPS://hooks.example.com/x');
        $this->assertTrue($alerts->hasChannel(), 'the scheme is case-insensitive');
    }

    // --- throttling

    public function testOneAlertPerKindAndSourceAnHour(): void
    {
        $now = time();
        $key = $this->key('accounts', 'user_created|{"target":"ford"}');
        $entry = $this->entry('user_created', 'success', ['detail' => ['target' => 'ford']]);

        $this->seed(['sent' => [$key => $now - 3000]]);
        $this->assertNull($this->alerts()->consider($entry), 'sent 50 minutes ago');

        $this->seed(['sent' => [$key => $now - 3700]]);
        $this->assertSame('accounts', $this->alerts()->consider($entry), 'sent more than an hour ago');
        $this->assertEqualsWithDelta($now, $this->state()['sent'][$key], 3);
    }

    public function testTheThrottleIsPerKind(): void
    {
        $alerts = $this->alerts();
        $alerts->consider($this->entry('user_created', 'success', ['detail' => ['target' => 'x']]));
        $this->assertSame('core_modified', $alerts->consider(
            $this->entry('core_modified', 'failure', ['detail' => ['target' => 'x']])
        ));
    }

    public function testAtMostTwentyAlertsADay(): void
    {
        $this->seed(['day' => gmdate('Y-m-d'), 'count' => 19]);
        $alerts = $this->alerts();
        $created = fn(int $n) => $this->entry('user_created', 'success', ['detail' => ['n' => $n]]);
        $this->assertSame('accounts', $alerts->consider($created(1)));
        $this->assertNull($alerts->consider($created(2)));
        $this->assertSame(20, $this->state()['count']);
        $this->assertCount(1, $this->sent);
    }

    public function testTheDailyCountStartsAgainOnANewDay(): void
    {
        $this->seed(['day' => gmdate('Y-m-d', time() - 86400), 'count' => 20]);
        $this->assertSame('accounts', $this->alerts()->consider($this->entry('user_created')));
        $state = $this->state();
        $this->assertSame(gmdate('Y-m-d'), $state['day']);
        $this->assertSame(1, $state['count']);
    }

    public function testASuppressedAlertDoesNotUseUpTheThrottleSlot(): void
    {
        $this->seed(['day' => gmdate('Y-m-d'), 'count' => 20]);
        $this->alerts()->consider($this->entry('user_created'));
        $this->assertSame([], $this->state()['sent']);
    }

    public function testExpiredThrottleEntriesAreDropped(): void
    {
        $now = time();
        $this->seed(['sent' => ['old' => $now - 4000, 'recent' => $now - 100]]);
        $this->alerts()->consider($this->entry('user_created'));
        $sent = $this->state()['sent'];
        $this->assertArrayNotHasKey('old', $sent);
        $this->assertArrayHasKey('recent', $sent);
    }

    public function testOldFailuresAreDroppedFromTheStateAndEmptyCountersWithThem(): void
    {
        $now = time();
        $this->seed(['fail' => [
            'ip:old' => [$now - 5000, $now - 4000],
            'ip:mixed' => [$now - 5000, $now - 100],
        ]]);
        $this->alerts()->consider($this->entry('user_created'));
        $fail = $this->state()['fail'];
        $this->assertArrayNotHasKey('ip:old', $fail);
        $this->assertSame([$now - 100], $fail['ip:mixed']);
    }

    public function testFailureCountersAreCappedAtTheNewestFiveHundred(): void
    {
        $now = time();
        $fail = [];
        // the later the number, the OLDER the failure: the cap goes by time, not by position
        for ($i = 0; $i < 510; $i++) $fail["ip:$i"] = [$now - 3000 + (509 - $i)];
        $this->seed(['fail' => $fail]);
        $this->alerts()->consider($this->entry('user_created'));
        $kept = $this->state()['fail'];
        $this->assertCount(500, $kept);
        $this->assertArrayHasKey('ip:0', $kept, 'the newest stay');
        $this->assertArrayHasKey('ip:499', $kept);
        $this->assertArrayNotHasKey('ip:500', $kept, 'the oldest go');
        $this->assertArrayNotHasKey('ip:509', $kept);
    }

    // --- what an alert says

    public function testTheAlertTextListsTheEntry(): void
    {
        $this->alerts()->consider($this->entry('user_created', 'success', [
            'user' => 'boss',
            'via' => 'admin form',
            'ua' => 'Firefox',
            'detail' => ['target' => 'ford', 'url' => 'https://x/y', 'name' => 'Zoë'],
        ]));
        [$subject, $text] = [$this->sent[0][0], $this->sent[0][1]];
        $this->assertSame('[Test Wiki] Account change', $subject);
        $this->assertSame(
            implode("\n", [
                'Account change',
                '',
                'Wiki:    ' . DOKU_URL,
                'Time:    2026-01-02T03:04:05Z',
                'Event:   user_created (success)',
                'User:    boss',
                'Via:     admin form',
                'Address: 192.0.2.1',
                'Browser: Firefox',
                'Details: {"target":"ford","url":"https://x/y","name":"Zoë"}',
                '',
                'Sent by the security plugin. Full details: Admin → Audit log. At most one alert per kind and source '
                . 'an hour, and 20 a day.',
            ]),
            $text
        );
    }

    public function testMissingFieldsShowADashAndNoDetailsLine(): void
    {
        $this->alerts()->consider([
            'event' => 'user_created',
            'result' => 'success',
            'ip' => '192.0.2.5',
        ]);
        $text = $this->sent[0][1];
        $this->assertStringContainsString("\nTime:    \n", $text);
        $this->assertStringContainsString("\nUser:    -\n", $text);
        $this->assertStringContainsString("\nVia:     -\n", $text);
        $this->assertStringContainsString("\nBrowser: -\n", $text);
        $this->assertStringNotContainsString('Details:', $text);
    }

    public function testTheSenderGetsTheEntryAndAFailingSenderDoesNotBreakTheRequest(): void
    {
        $entry = $this->entry('user_created');
        $calls = [];
        $alerts = new Alerts($this->helper(), $this->dir, function ($subject, $text, $e) use (&$calls) {
            $calls[] = $e;
            throw new \RuntimeException('smtp down');
        });
        $this->expectLogMessage('security: sending an alert failed: smtp down');
        $this->assertSame('accounts', $alerts->consider($entry));
        $this->assertSame([$entry], $calls);
        $prop = new \ReflectionProperty(\dokuwiki\Logger::getInstance(), 'expected');
        $this->assertSame([], $prop->getValue(\dokuwiki\Logger::getInstance()));
    }

    // --- sending

    public function testTheMailGoesToTheTrimmedAddressAsPlainText(): void
    {
        global $conf, $EVENT_HANDLER;
        $conf['plugin']['security']['alert_mail'] = "  admin@example.com \n";
        $mails = [];
        $EVENT_HANDLER->register_hook('MAIL_MESSAGE_SEND', 'BEFORE', null, function ($event) use (&$mails) {
            $mails[] = $event->data;
            $event->preventDefault();
            $event->data['success'] = true;
        });
        $done = (new Alerts($this->helper(), $this->dir))->send('[W] Subject', "Line one\nLine two", []);
        $this->assertSame(['mail'], $done);
        $this->assertCount(1, $mails);
        $this->assertSame('admin@example.com', trim((string)$mails[0]['to']));
        $this->assertSame('[W] Subject', $mails[0]['subject']);
        $this->assertStringStartsWith("Line one\nLine two", $mails[0]['body']);
    }

    public function testAMailThatCannotBeSentIsLoggedAndNotCounted(): void
    {
        global $EVENT_HANDLER;
        $EVENT_HANDLER->register_hook('MAIL_MESSAGE_SEND', 'BEFORE', null, function ($event) {
            $event->preventDefault();
            $event->data['success'] = false;
        });
        $this->expectLogMessage('security: the alert mail could not be sent');
        $this->assertSame([], (new Alerts($this->helper(), $this->dir))->send('s', 't', []));
        $prop = new \ReflectionProperty(\dokuwiki\Logger::getInstance(), 'expected');
        $this->assertSame([], $prop->getValue(\dokuwiki\Logger::getInstance()));
    }

    public function testNothingIsSentWhereNothingIsConfigured(): void
    {
        global $conf;
        $conf['plugin']['security']['alert_mail'] = '';
        $this->assertSame([], (new Alerts($this->helper(), $this->dir))->send('s', 't', []));
    }

    // --- webhook text

    public function testMentionsAreDefusedInTheWebhookPayload(): void
    {
        $payload = Alerts::webhookPayload('Subj @here', "Hello @everyone <@123> <!channel> <#C1> <b>", ['k' => 'v']);
        $zw = "\u{200B}";
        $body = "Hello @{$zw}everyone <{$zw}@{$zw}123> <{$zw}!channel> <{$zw}#C1> <b>";
        $this->assertSame("Subj @{$zw}here\n\n$body", $payload['text']);
        $this->assertSame("**Subj @{$zw}here**\n$body", $payload['content']);
        $this->assertSame(['k' => 'v'], $payload['event']);
        $this->assertSame(['text', 'content', 'event'], array_keys($payload));
        $this->assertSame('plain', Alerts::neutralise('plain'));
        $this->assertSame("a < b", Alerts::neutralise('a < b'));
    }
}
