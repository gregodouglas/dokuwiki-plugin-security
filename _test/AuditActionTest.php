<?php

namespace dokuwiki\plugin\security\test;

use dokuwiki\Extension\Event;
use dokuwiki\Extension\EventHandler;
use dokuwiki\plugin\security\AuditLog;
use dokuwiki\plugin\security\JsonState;
use DokuWikiTest;

/**
 * What each audit handler records, from which event data, and when it stays quiet
 *
 * @group plugin_security
 * @group plugins
 */
class AuditActionTest extends DokuWikiTest
{
    /** @var string[] */
    protected $pluginsEnabled = ['security'];

    public function setUp(): void
    {
        global $conf, $INPUT, $ID, $ACT;
        parent::setUp();
        $conf['useacl'] = 1;
        $conf['plugin']['security']['audit'] = 1;
        $conf['plugin']['security']['audit_watch'] = 0;
        $conf['plugin']['security']['audit_tokenuse'] = 'daily';
        $conf['plugin']['security']['audit_media'] = 1;
        $conf['plugin']['security']['audit_denied'] = 1;
        $dir = AuditLog::defaultDir();
        foreach (glob($dir . '/*.jsonl') ?: [] as $file) unlink($file);
        io_rmdir($dir . '/.watch', true);
        $INPUT->server->remove('REMOTE_USER');
        $ID = 'start';
        $ACT = 'show';
        unset($_SERVER['HTTP_AUTHORIZATION'], $_SERVER['HTTP_X_DOKUWIKI_TOKEN'], $_SERVER['REQUEST_METHOD']);
        unset($_SESSION[DOKU_COOKIE]['auth']);
        \action_plugin_security_token::resetRequestToken();
        \action_plugin_security_token::$refused = null;
    }

    public function tearDown(): void
    {
        unset($_SERVER['HTTP_AUTHORIZATION'], $_SERVER['REQUEST_METHOD']);
        $_POST = $_REQUEST = [];
        \action_plugin_security_token::resetRequestToken();
        \action_plugin_security_token::$refused = null;
        parent::tearDown();
    }

    protected function plugin(): \action_plugin_security_audit
    {
        $plugin = plugin_load('action', 'security_audit');
        $this->assertInstanceOf(\action_plugin_security_audit::class, $plugin);
        return $plugin;
    }

    /**
     * @param string $event
     * @return list<array<string, mixed>> oldest first
     */
    protected function entries(string $event = ''): array
    {
        return array_reverse((new AuditLog())->read($event === '' ? [] : ['event' => $event])[0]);
    }

    /**
     * The entry of this event that was written last
     *
     * @return array<string, mixed>
     */
    protected function last(string $event): array
    {
        $entries = $this->entries($event);
        $this->assertNotEmpty($entries, "no $event entry was written");
        return end($entries);
    }

    /**
     * @param array<mixed> $data
     */
    protected function event(string $name, array $data = []): Event
    {
        return new Event($name, $data);
    }

    /**
     * A request as the server would hand it over
     *
     * @param array<string, mixed> $post
     * @param array<string, mixed> $get
     */
    protected function request(string $method, array $post = [], array $get = [], string $user = 'testuser'): void
    {
        global $INPUT;
        $_SERVER['REQUEST_METHOD'] = $method;
        unset($_SERVER['REMOTE_USER']);
        if ($user !== '') $_SERVER['REMOTE_USER'] = $user;
        $INPUT = new \dokuwiki\Input\Input();
        if (($post['sectok'] ?? '') === '@valid') $post['sectok'] = getSecurityToken();
        $_POST = $post;
        $_GET = $get;
        $_REQUEST = array_merge($get, $post);
        $INPUT = new \dokuwiki\Input\Input();
    }

    // --- registration

    public function testHooksAndTheirPriority(): void
    {
        $hooks = (new \ReflectionProperty(EventHandler::class, 'hooks'))->getValue(new EventHandler());
        $ours = [];
        foreach ($hooks as $name => $bySeq) {
            foreach ($bySeq as $seq => $list) {
                foreach ($list as [$object, $method]) {
                    if ($object instanceof \action_plugin_security_audit) $ours[$name][] = [$seq, $method];
                }
            }
        }
        $this->assertSame([[-1000, 'handleAction']], $ours['ACTION_ACT_PREPROCESS_BEFORE']);
        foreach (
            [
                'DOKUWIKI_INIT_DONE_AFTER' => 'handleInitDone',
                'INDEXER_TASKS_RUN_BEFORE' => 'handleTasks',
                'PLUGIN_SECURITY_AUDIT_BEFORE' => 'handleExternal',
                'AUTH_LOGIN_CHECK_AFTER' => 'handleLogin',
                'AUTH_USER_CHANGE_AFTER' => 'handleUserChange',
                'COMMON_WIKIPAGE_SAVE_AFTER' => 'handlePageSave',
                'MEDIA_UPLOAD_FINISH_AFTER' => 'handleMediaUpload',
                'MEDIA_DELETE_FILE_AFTER' => 'handleMediaDelete',
                'ACTION_DENIED_TPLCONTENT_BEFORE' => 'handleDenied',
                'ADMINPLUGIN_ACCESS_CHECK_AFTER' => 'handleAdminAccess',
            ] as $name => $method
        ) {
            $this->assertSame([[0, $method]], $ours[$name], $name);
        }
    }

    public function testNothingIsRegisteredWithTheAuditOff(): void
    {
        global $conf;
        $conf['plugin']['security']['audit'] = 0;
        $hooks = (new \ReflectionProperty(EventHandler::class, 'hooks'))->getValue(new EventHandler());
        foreach ($hooks as $bySeq) {
            foreach ($bySeq as $list) {
                foreach ($list as [$object]) $this->assertNotInstanceOf(\action_plugin_security_audit::class, $object);
            }
        }
    }

    // --- request start

    public function testTheFirstRequestRecordsTheBaselineAndWhatIsWatched(): void
    {
        global $conf, $INPUT;
        $conf['plugin']['security']['audit_watch'] = 1;
        $INPUT->server->set('REMOTE_USER', 'whoever-asked');
        $this->plugin()->handleInitDone($this->event('DOKUWIKI_INIT_DONE'));
        $entries = $this->entries('audit_started');
        $this->assertCount(1, $entries);
        $this->assertSame('', $entries[0]['user']);
        $this->assertSame('info', $entries[0]['result']);
        $this->assertContains('local.php', $entries[0]['detail']['watched']);
        $this->assertContains('users.auth.php', $entries[0]['detail']['watched']);
        foreach ($entries[0]['detail']['watched'] as $name) $this->assertStringNotContainsString('/', $name);
        $this->assertFileExists(AuditLog::defaultDir() . '/.watch/state.json', 'the baseline was taken');
    }

    public function testChangesOutsideTheWikiAreFoundAtMostOnceAMinute(): void
    {
        global $conf, $config_cascade, $INPUT;
        $conf['plugin']['security']['audit_watch'] = 1;
        $INPUT->server->set('REMOTE_USER', 'whoever-asked');
        $file = TMP_DIR . '/watched_' . uniqid() . '.php';
        file_put_contents($file, "<?php\n\$conf['a'] = 1;\n");
        $config_cascade['main']['local'] = [$file];
        $config_cascade['main']['protected'] = [];
        $config_cascade['acl']['default'] = '';
        $config_cascade['plainauth.users']['default'] = '';
        $config_cascade['plugins'] = [];

        $plugin = $this->plugin();
        $plugin->handleInitDone($this->event('DOKUWIKI_INIT_DONE')); // baseline
        file_put_contents($file, "<?php\n\$conf['a'] = 2;\n");
        $plugin->handleInitDone($this->event('DOKUWIKI_INIT_DONE'));
        $changes = $this->entries('config_changed');
        $this->assertCount(1, $changes);
        $this->assertSame('', $changes[0]['user'], 'nobody did it through the wiki');
        $this->assertSame('outside the wiki', $changes[0]['via']);
        $this->assertSame('info', $changes[0]['result']);
        $this->assertSame('changed', $changes[0]['detail']['change']);
        $this->assertSame(basename($file), $changes[0]['detail']['file']);

        file_put_contents($file, "<?php\n\$conf['a'] = 3;\n");
        $plugin->handleInitDone($this->event('DOKUWIKI_INIT_DONE'));
        $this->assertCount(1, $this->entries('config_changed'), 'looked a second ago: not again yet');

        touch(AuditLog::defaultDir() . '/.watch/.watch', time() - 120);
        $plugin->handleInitDone($this->event('DOKUWIKI_INIT_DONE'));
        $this->assertCount(2, $this->entries('config_changed'));
    }

    public function testChangesMadeByARequestAreAttributedToItsUser(): void
    {
        global $conf, $config_cascade, $INPUT;
        $file = TMP_DIR . '/watched_' . uniqid() . '.php';
        file_put_contents($file, "<?php\n\$conf['a'] = 1;\n");
        $config_cascade['main']['local'] = [$file];
        $config_cascade['main']['protected'] = [];
        $config_cascade['acl']['default'] = '';
        $config_cascade['plainauth.users']['default'] = '';
        $config_cascade['plugins'] = [];
        $INPUT->server->set('REMOTE_USER', 'testuser');
        $watch = new \dokuwiki\plugin\security\ConfigWatch(AuditLog::defaultDir());
        $watch->check();
        file_put_contents($file, "<?php\n\$conf['a'] = 2;\n");
        $method = new \ReflectionMethod($this->plugin(), 'recordConfigChanges');
        $method->invoke($this->plugin(), $watch, 'wiki');
        $entry = $this->last('config_changed');
        $this->assertSame('testuser', $entry['user']);
        $this->assertSame('wiki', $entry['via']);
        $this->assertSame(basename($file), $entry['detail']['file']);
    }

    public function testTheWatchCanBeSwitchedOff(): void
    {
        $this->plugin()->handleInitDone($this->event('DOKUWIKI_INIT_DONE'));
        $this->assertSame([], $this->entries('audit_started'));
    }

    // --- daily upkeep

    public function testUpkeepPrunesVerifiesAndTakesTheRunForItself(): void
    {
        global $conf;
        $conf['plugin']['security']['audit_retention'] = 30;
        $dir = AuditLog::defaultDir();
        io_mkdir_p($dir);
        $old = $dir . '/' . gmdate('Y-m-d', time() - 40 * 86400) . '.jsonl';
        file_put_contents($old, "{}\n");
        $event = $this->event('INDEXER_TASKS_RUN');
        $this->plugin()->handleTasks($event);
        $this->assertFileDoesNotExist($old);
        $this->assertFalse($event->mayRunDefault());
        $this->assertFalse($event->mayPropagate());

        // not due again until a day has passed: the run is left to the others
        file_put_contents($old, "{}\n");
        $again = $this->event('INDEXER_TASKS_RUN');
        $this->plugin()->handleTasks($again);
        $this->assertFileExists($old);
        $this->assertTrue($again->mayRunDefault());
        $this->assertTrue($again->mayPropagate());

        touch($dir . '/.watch/.prune', time() - 2 * 86400);
        $this->plugin()->handleTasks($this->event('INDEXER_TASKS_RUN'));
        $this->assertFileDoesNotExist($old);
    }

    public function testUpkeepRecordsABrokenChain(): void
    {
        $dir = AuditLog::defaultDir();
        io_mkdir_p($dir);
        $a = json_encode(['event' => 'a', 'prev' => ''], JSON_THROW_ON_ERROR);
        file_put_contents($dir . '/' . gmdate('Y-m-d') . '.jsonl', "$a\n{\"event\":\"b\",\"prev\":\"wrong\"}\n");
        $this->plugin()->handleTasks($this->event('INDEXER_TASKS_RUN'));
        $this->assertCount(1, $this->entries('audit_tampered'));
    }

    // --- the chain check

    /**
     * @param list<array<string, mixed>|string> $lines
     */
    protected function dayFile(string $name, array $lines): void
    {
        $dir = AuditLog::defaultDir();
        io_mkdir_p($dir);
        $text = '';
        foreach ($lines as $line) $text .= (is_array($line) ? json_encode($line, JSON_THROW_ON_ERROR) : $line) . "\n";
        file_put_contents("$dir/$name", $text);
    }

    public function testAnIntactChainRecordsNothing(): void
    {
        (new AuditLog())->write('login', 'success');
        (new AuditLog())->write('login', 'success');
        $this->plugin()->checkChain();
        $this->assertSame([], $this->entries('audit_tampered'));
        $this->assertFileDoesNotExist(AuditLog::defaultDir() . '/.watch/chain.json');
    }

    public function testEachBreakIsRecordedOnceWithItsPlaceAndReason(): void
    {
        global $INPUT;
        $INPUT->server->set('REMOTE_USER', 'whoever-asked');
        $this->dayFile('2020-01-01.jsonl', [['event' => 'a', 'prev' => ''], ['event' => 'b', 'prev' => 'wrong']]);
        $this->plugin()->checkChain();
        $this->plugin()->checkChain();
        $entries = $this->entries('audit_tampered');
        $this->assertCount(1, $entries, 'a known break does not alert again');
        $this->assertSame('', $entries[0]['user']);
        $this->assertSame('failure', $entries[0]['result']);
        $this->assertSame(
            ['breaks' => ["2020-01-01.jsonl line 2: doesn't follow the entry before it"], 'count' => 1],
            $entries[0]['detail']
        );

        // a second break later: only that one is new
        $this->dayFile('2020-01-01.jsonl', [
            ['event' => 'a', 'prev' => ''],
            ['event' => 'b', 'prev' => 'wrong'],
            'garbage',
        ]);
        $this->plugin()->checkChain();
        $entries = $this->entries('audit_tampered');
        $this->assertCount(2, $entries);
        // the entries written since follow the old last line, which has changed: that is a break too
        $this->assertSame(
            [
                '2020-01-01.jsonl line 3: not a valid entry',
                gmdate('Y-m-d') . ".jsonl line 1: doesn't follow the entry before it",
            ],
            $entries[1]['detail']['breaks']
        );
        $this->assertSame(2, $entries[1]['detail']['count']);
    }

    public function testOnlyTenBreaksAreListedButAllAreCounted(): void
    {
        $lines = [['event' => 'a', 'prev' => '']];
        for ($i = 0; $i < 14; $i++) $lines[] = "garbage $i";
        $this->dayFile('2020-01-01.jsonl', $lines);
        $this->plugin()->checkChain();
        $detail = $this->entries('audit_tampered')[0]['detail'];
        $this->assertCount(10, $detail['breaks']);
        $this->assertSame(14, $detail['count']);
        $this->assertSame('2020-01-01.jsonl line 2: not a valid entry', $detail['breaks'][0]);
        $this->assertSame('2020-01-01.jsonl line 11: not a valid entry', $detail['breaks'][9]);
    }

    // --- API tokens

    protected function tokenRequest(string $user, bool $withSessionToken): void
    {
        global $INPUT;
        $_SERVER['HTTP_AUTHORIZATION'] = 'Bearer abc.def.ghi';
        \action_plugin_security_token::resetRequestToken();
        $_SERVER['SCRIPT_NAME'] = '/lib/exe/jsonrpc.php';
        if ($user === '') $INPUT->server->remove('REMOTE_USER');
        else $INPUT->server->set('REMOTE_USER', $user);
        if ($withSessionToken) $_SESSION[DOKU_COOKIE]['auth']['token'] = 'abc.def.ghi';
        else unset($_SESSION[DOKU_COOKIE]['auth']['token']);
    }

    public function testASuccessfulTokenLoginIsRecordedOncePerDay(): void
    {
        $this->tokenRequest('testuser', true);
        $this->plugin()->handleInitDone($this->event('DOKUWIKI_INIT_DONE'));
        $this->plugin()->handleInitDone($this->event('DOKUWIKI_INIT_DONE'));
        $entries = $this->entries('api_token_login');
        $this->assertCount(1, $entries);
        $this->assertSame('success', $entries[0]['result']);
        $this->assertSame('testuser', $entries[0]['user']);
        $this->assertSame('api-token', $entries[0]['via']);
        $this->assertSame(['script' => 'jsonrpc.php'], $entries[0]['detail']);
    }

    public function testEachUserAndAddressIsRecordedOnItsOwn(): void
    {
        $this->tokenRequest('testuser', true);
        $this->plugin()->handleInitDone($this->event('DOKUWIKI_INIT_DONE'));
        $this->tokenRequest('another', true);
        $this->plugin()->handleInitDone($this->event('DOKUWIKI_INIT_DONE'));
        $this->assertSame(['testuser', 'another'], array_column($this->entries('api_token_login'), 'user'));
    }

    public function testOnlyTheKeyOfTodayAndThisHourBlocks(): void
    {
        $dir = AuditLog::defaultDir() . '/.watch';
        io_mkdir_p($dir);
        $ip = clientIP(true);
        // what a day or an hour ago looked like, and keys with the date or hour left out
        file_put_contents("$dir/seen.json", json_encode([
            sha1('ok|testuser|' . $ip . '|' . gmdate('Y-m-d', time() - 86400)) => time(),
            sha1(gmdate('Y-m-d')) => time(),
            sha1("fail|$ip|") => time(),
            sha1(gmdate('Y-m-d-H')) => time(),
            sha1("fail|$ip|" . gmdate('Y-m-d-H', time() - 3600)) => time(),
            sha1("ok|testuser|$ip|") => time(),
        ], JSON_THROW_ON_ERROR));
        $this->tokenRequest('testuser', true);
        $this->plugin()->handleInitDone($this->event('DOKUWIKI_INIT_DONE'));
        $this->tokenRequest('', false);
        $this->plugin()->handleInitDone($this->event('DOKUWIKI_INIT_DONE'));
        $this->assertSame(['success', 'failure'], array_column($this->entries('api_token_login'), 'result'));
    }

    public function testRememberedSightingsLastTwoDaysAndAreCapped(): void
    {
        $dir = AuditLog::defaultDir() . '/.watch';
        io_mkdir_p($dir);
        $ip = clientIP(true);
        $key = sha1("ok|testuser|$ip|" . gmdate('Y-m-d'));
        $seen = [$key => time() - 86400 - 3600, 'stale' => time() - 3 * 86400];
        file_put_contents("$dir/seen.json", json_encode($seen, JSON_THROW_ON_ERROR));
        $this->tokenRequest('testuser', true);
        $this->plugin()->handleInitDone($this->event('DOKUWIKI_INIT_DONE'));
        $this->assertSame([], $this->entries('api_token_login'), 'seen 25 hours ago: still remembered');

        $seen = [$key => time() - 2 * 86400 - 3600];
        file_put_contents("$dir/seen.json", json_encode($seen, JSON_THROW_ON_ERROR));
        $this->plugin()->handleInitDone($this->event('DOKUWIKI_INIT_DONE'));
        $this->assertCount(1, $this->entries('api_token_login'), 'seen 49 hours ago: forgotten');

        // the cap: 5000 keys, the oldest go first (the newest of these are listed first)
        $many = [];
        for ($i = 0; $i < 5000; $i++) $many["k$i"] = time() - 100 - $i;
        file_put_contents("$dir/seen.json", json_encode($many, JSON_THROW_ON_ERROR));
        $this->tokenRequest('someone-new', true);
        $this->plugin()->handleInitDone($this->event('DOKUWIKI_INIT_DONE'));
        $kept = json_decode((string)file_get_contents("$dir/seen.json"), true);
        $this->assertCount(5000, $kept);
        $this->assertArrayHasKey('k0', $kept);
        $this->assertArrayNotHasKey('k4999', $kept, 'the oldest made room');
    }

    public function testEveryUseCanBeRecordedInstead(): void
    {
        global $conf;
        $conf['plugin']['security']['audit_tokenuse'] = 'all';
        $this->tokenRequest('testuser', true);
        $this->plugin()->handleInitDone($this->event('DOKUWIKI_INIT_DONE'));
        $this->plugin()->handleInitDone($this->event('DOKUWIKI_INIT_DONE'));
        $this->assertCount(2, $this->entries('api_token_login'));
    }

    public function testTokenLoginsAreNotRecordedWhenOffOrWithoutAToken(): void
    {
        global $conf;
        $this->tokenRequest('testuser', true);
        $conf['plugin']['security']['audit_tokenuse'] = 'off';
        $this->plugin()->handleInitDone($this->event('DOKUWIKI_INIT_DONE'));
        $conf['plugin']['security']['audit_tokenuse'] = 'daily';
        unset($_SERVER['HTTP_AUTHORIZATION']);
        \action_plugin_security_token::resetRequestToken();
        $this->plugin()->handleInitDone($this->event('DOKUWIKI_INIT_DONE'));
        $this->assertSame([], $this->entries('api_token_login'));
    }

    public function testAFailedTokenLoginIsRecordedOncePerAddressAndHourEvenWhenEveryUseIsLogged(): void
    {
        global $conf;
        $conf['plugin']['security']['audit_tokenuse'] = 'all';
        $this->tokenRequest('', false);
        $this->plugin()->handleInitDone($this->event('DOKUWIKI_INIT_DONE'));
        $this->plugin()->handleInitDone($this->event('DOKUWIKI_INIT_DONE'));
        $entries = $this->entries('api_token_login');
        $this->assertCount(1, $entries);
        $this->assertSame('failure', $entries[0]['result']);
        $this->assertSame('', $entries[0]['user']);
    }

    public function testBothAUserAndASessionTokenAreNeededForASuccess(): void
    {
        $this->tokenRequest('testuser', false);
        $this->plugin()->handleInitDone($this->event('DOKUWIKI_INIT_DONE'));
        $this->tokenRequest('', true);
        $this->plugin()->handleInitDone($this->event('DOKUWIKI_INIT_DONE'));
        $results = array_column($this->entries('api_token_login'), 'result');
        $this->assertSame(['failure'], $results, 'the same address fails once an hour');
    }

    public function testARefusedTokenNamesWhoItWasIssuedTo(): void
    {
        $payload = rtrim(strtr(base64_encode('{"sub":"ford","iat":1700000000}'), '+/', '-_'), '=');
        $_SERVER['HTTP_AUTHORIZATION'] = "Bearer h.$payload.s";
        \action_plugin_security_token::resetRequestToken();
        \action_plugin_security_token::$refused = 'expired';
        $_SERVER['SCRIPT_NAME'] = '/lib/exe/jsonrpc.php';
        $this->plugin()->handleInitDone($this->event('DOKUWIKI_INIT_DONE'));
        $entry = $this->entries('api_token_login')[0];
        $this->assertSame('failure', $entry['result']);
        $this->assertSame('ford', $entry['user']);
        $this->assertSame(
            ['script' => 'jsonrpc.php', 'reason' => 'expired', 'issued' => '2023-11-14T22:13:20Z'],
            $entry['detail']
        );
        $this->assertStringNotContainsString($payload, (string)json_encode($entry));
    }

    public function testARefusedTokenWithoutReadableContentGivesNoUser(): void
    {
        $_SERVER['HTTP_AUTHORIZATION'] = 'Bearer nonsense';
        \action_plugin_security_token::resetRequestToken();
        \action_plugin_security_token::$refused = 'expired';
        $this->plugin()->handleInitDone($this->event('DOKUWIKI_INIT_DONE'));
        $entry = $this->entries('api_token_login')[0];
        $this->assertSame('', $entry['user']);
        $this->assertSame('1970-01-01T00:00:00Z', $entry['detail']['issued']);
    }

    // --- other plugins

    public function testEntriesFromOtherPluginsKeepWhatTheyAskFor(): void
    {
        global $INPUT;
        $INPUT->server->set('REMOTE_USER', 'actor');
        $this->plugin()->handleExternal($this->event('PLUGIN_SECURITY_AUDIT', [
            'event' => 'access_enforced', 'result' => 'failure', 'user' => 'named', 'via' => 'cf',
            'detail' => ['k' => 'v'],
        ]));
        $this->plugin()->handleExternal($this->event('PLUGIN_SECURITY_AUDIT', ['event' => 'other']));
        $this->plugin()->handleExternal($this->event('PLUGIN_SECURITY_AUDIT', ['event' => 'blank', 'user' => '']));
        $this->plugin()->handleExternal($this->event('PLUGIN_SECURITY_AUDIT', ['result' => 'success']));
        $this->plugin()->handleExternal($this->event('PLUGIN_SECURITY_AUDIT', ['event' => '']));
        $entries = $this->entries();
        $this->assertSame(['access_enforced', 'other', 'blank'], array_column($entries, 'event'));
        $this->assertSame(['failure', 'info', 'info'], array_column($entries, 'result'));
        $this->assertSame(['named', 'actor', ''], array_column($entries, 'user'));
        $this->assertSame('cf', $entries[0]['via']);
        $this->assertSame(['k' => 'v'], $entries[0]['detail']);
        $this->assertSame('', $entries[1]['via']);
        $this->assertSame([], $entries[1]['detail']);
    }

    // --- logins

    /**
     * @return array<string, array{array<string, mixed>, string, string, bool}>
     */
    public static function logins(): array
    {
        return [
            'form' => [['user' => 'ford'], '/doku.php', 'password', true],
            'basic auth' => [['user' => 'ford'], '/doku.php', 'http-basic', true],
            'jsonrpc' => [['user' => 'ford'], '/lib/exe/jsonrpc.php', 'api', false],
            'xmlrpc' => [['user' => 'ford'], '/lib/exe/xmlrpc.php', 'api', false],
            'other script' => [['user' => 'ford'], '/lib/exe/other.php', 'password', false],
        ];
    }

    /**
     * @dataProvider logins
     * @param array<string, mixed> $data
     */
    public function testHowALoginCameIn(array $data, string $script, string $via, bool $outcome): void
    {
        global $INPUT;
        $_SERVER['SCRIPT_NAME'] = $script;
        $_REQUEST = $_GET = $via === 'http-basic' ? ['http_credentials' => '1'] : [];
        $INPUT = new \dokuwiki\Input\Input();
        $event = $this->event('AUTH_LOGIN_CHECK', $data);
        $event->result = $outcome;
        $this->plugin()->handleLogin($event);
        $entry = $this->entries('login')[0];
        $this->assertSame($via, $entry['via']);
        $this->assertSame('ford', $entry['user']);
        $this->assertSame($outcome ? 'success' : 'failure', $entry['result']);
        $_REQUEST = $_GET = [];
    }

    public function testSomeLoginsAreNotRecorded(): void
    {
        $quiet = [
            ['user' => ''],
            [],
            ['user' => 'ford', \action_plugin_security_throttle::THROTTLED => true],
        ];
        foreach ($quiet as $data) {
            $event = $this->event('AUTH_LOGIN_CHECK', $data);
            $event->result = false;
            $this->plugin()->handleLogin($event);
        }
        $_SESSION[DOKU_COOKIE]['auth']['cloudflare_access'] = true;
        $event = $this->event('AUTH_LOGIN_CHECK', ['user' => 'ford']);
        $event->result = true;
        $this->plugin()->handleLogin($event);
        $this->assertSame([], $this->entries('login'));
    }

    // --- actions

    protected function action(string $act): void
    {
        $event = new Event('ACTION_ACT_PREPROCESS', $act);
        $this->plugin()->handleAction($event);
    }

    public function testLogoutNeedsAUserAndTheSecurityToken(): void
    {
        $this->request('POST', ['sectok' => 'wrong']);
        $this->action('logout');
        $this->request('POST', ['sectok' => '@valid'], [], '');
        $this->action('logout');
        $this->assertSame([], $this->entries('logout'));

        $this->request('GET', ['sectok' => '@valid']);
        $this->action('logout');
        $_SESSION[DOKU_COOKIE]['auth']['cloudflare_access'] = true;
        $this->action('logout');
        $entries = $this->entries('logout');
        $this->assertSame(['', 'cloudflare-access'], array_column($entries, 'via'));
        $this->assertSame('success', $entries[0]['result']);
        $this->assertSame('testuser', $entries[0]['user']);
    }

    public function testTokenRegenerationNeedsAPostAUserAndTheSecurityToken(): void
    {
        $this->request('GET', ['sectok' => '@valid']);
        $this->action('authtoken');
        $this->request('POST', ['sectok' => 'wrong']);
        $this->action('authtoken');
        $this->request('POST', ['sectok' => '@valid'], [], '');
        $this->action('authtoken');
        $this->assertSame([], $this->entries('api_token_regenerated'));

        $this->request('POST', ['sectok' => '@valid']);
        $this->action('authtoken');
        $entries = $this->entries('api_token_regenerated');
        $this->assertCount(1, $entries);
        $this->assertSame('testuser', $entries[0]['user']);
    }

    public function testAPasswordResetRequestNamesTheLoginAskedFor(): void
    {
        $this->request('GET', ['save' => '1', 'login' => 'ford'], [], '');
        $this->action('resendpwd');
        $this->request('POST', ['login' => 'ford'], [], '');
        $this->action('resendpwd');
        $this->assertSame([], $this->entries('password_reset_requested'));

        $this->request('POST', ['save' => '1', 'login' => 'ford'], [], '');
        $this->action('resendpwd');
        $entries = $this->entries('password_reset_requested');
        $this->assertCount(1, $entries);
        $this->assertSame('info', $entries[0]['result']);
        $this->assertSame(['login' => 'ford'], $entries[0]['detail']);
    }

    public function testAdminFormsAreRecordedWithTheirPageAndOnlySafeValues(): void
    {
        $this->request('POST', [
            'sectok' => '@valid',
            'do' => 'admin',
            'page' => 'extension',
            'id' => 'x',
            'call' => 'y',
            'installurl' => 'https://example.com/p.zip',
            'enable' => 'wrap',
            'password' => 'hunter2',
            'secret' => 's3cr3t',
        ], ['page' => 'extension']);
        $this->action('admin');
        $entry = $this->entries('admin_change')[0];
        $this->assertSame('info', $entry['result']);
        $this->assertSame('testuser', $entry['user']);
        $this->assertSame('extension', $entry['detail']['page']);
        $this->assertSame(
            ['installurl' => 'https://example.com/p.zip', 'enable' => 'wrap', 'password' => '…', 'secret' => '…'],
            $entry['detail']['fields']
        );
        $this->assertStringNotContainsString('hunter2', (string)json_encode($entry));
        $this->assertStringNotContainsString('s3cr3t', (string)json_encode($entry));
    }

    public function testAdminFormsNeedAPostAUserAndTheSecurityToken(): void
    {
        $this->request('GET', ['sectok' => '@valid'], ['page' => 'config']);
        $this->action('admin');
        $this->request('POST', ['sectok' => 'wrong'], ['page' => 'config']);
        $this->action('admin');
        $this->request('POST', ['sectok' => ''], ['page' => 'config']);
        $this->action('admin');
        $this->request('POST', ['sectok' => '@valid'], ['page' => 'config'], '');
        $this->action('admin');
        $this->assertSame([], $this->entries('admin_change'));
    }

    public function testTheSecurityChecksOwnApplyIsNotRecordedTwiceButOtherPostsOfItAre(): void
    {
        $this->request('POST', ['sectok' => '@valid', 'sec_apply' => 'x'], ['page' => 'security_check']);
        $this->action('admin');
        $this->assertSame([], $this->entries('admin_change'));
        $this->request('POST', ['sectok' => '@valid', 'sec_apply' => 'x'], ['page' => 'other']);
        $this->action('admin');
        $this->request('POST', ['sectok' => '@valid', 'other' => 'x'], ['page' => 'security_check']);
        $this->action('admin');
        $this->assertCount(2, $this->entries('admin_change'));
    }

    public function testOtherActionsAreNotRecorded(): void
    {
        $this->request('POST', ['sectok' => '@valid', 'save' => '1'], ['page' => 'x']);
        foreach (['show', 'edit', 'login', 'profile'] as $act) $this->action($act);
        $this->assertSame([], $this->entries());
    }

    // --- accounts

    /**
     * @param array<string, mixed> $data
     */
    protected function userChange(array $data, bool $ok = true): void
    {
        $data += ['modification_result' => $ok];
        $this->plugin()->handleUserChange($this->event('AUTH_USER_CHANGE', $data));
    }

    public function testAnAccountCreatedByAnAdminOrBySelfRegistration(): void
    {
        global $INPUT;
        $params = ['ford', 'pw', 'Ford Prefect', 'ford@example.com', ['user', 'guide']];
        $INPUT->server->set('REMOTE_USER', 'testuser');
        $this->userChange(['type' => 'create', 'params' => $params]);
        $INPUT->server->remove('REMOTE_USER');
        $this->userChange(['type' => 'create', 'params' => $params], false);
        $entries = $this->entries();
        $this->assertSame(['user_created', 'user_registered'], array_column($entries, 'event'));
        $this->assertSame(['success', 'failure'], array_column($entries, 'result'));
        $this->assertSame(['testuser', ''], array_column($entries, 'user'));
        $this->assertSame(
            ['target' => 'ford', 'mail' => 'ford@example.com', 'groups' => ['user', 'guide']],
            $entries[0]['detail']
        );
        $this->assertStringNotContainsString('"pw"', (string)json_encode($entries));
    }

    public function testACreatedAccountWithMissingParametersIsStillRecorded(): void
    {
        $this->userChange(['type' => 'create', 'params' => ['ford', 'pw', 'Ford', 'f@example.com', 'solo']]);
        $this->assertSame(['solo'], $this->last('user_registered')['detail']['groups'], 'one group is still a list');
        $this->userChange(['type' => 'create', 'params' => []]);
        $this->assertSame(
            ['target' => '', 'mail' => '', 'groups' => []],
            $this->last('user_registered')['detail']
        );
    }

    public function testAnAccountChangeNamesTheFieldsAndHidesThePassword(): void
    {
        global $INPUT;
        $INPUT->server->set('REMOTE_USER', 'testuser');
        $this->userChange(['type' => 'modify', 'params' => ['ford', [
            'pass' => 'newsecret', 'mail' => 'new@example.com', 'grps' => ['admin'], 'user' => 'arthur',
            'name' => 'Art',
            'other' => 'value',
        ]]]);
        $entry = $this->entries('user_modified')[0];
        $this->assertSame('testuser', $entry['user']);
        $this->assertSame('success', $entry['result']);
        $this->assertSame(
            [
                'target' => 'ford',
                'fields' => [
                    'password' => 'changed',
                    'mail' => 'new@example.com',
                    'grps' => ['admin'],
                    'user' => 'arthur',
                    'name' => 'Art',
                    'other' => 'changed',
                ],
            ],
            $entry['detail']
        );
        $this->assertStringNotContainsString('newsecret', (string)json_encode($entry));
    }

    public function testADeletionListsTheAccounts(): void
    {
        $this->userChange(['type' => 'delete', 'params' => [['ford', 'arthur']]], false);
        $entry = $this->entries('user_deleted')[0];
        $this->assertSame('failure', $entry['result']);
        $this->assertSame(['targets' => ['ford', 'arthur']], $entry['detail']);
        $this->userChange(['type' => 'delete', 'params' => ['solo']]);
        $this->assertSame(['targets' => ['solo']], $this->entries('user_deleted')[1]['detail']);
        $this->userChange(['type' => 'delete', 'params' => [['a' => 'ford', 'b' => 'arthur']]]);
        $this->assertSame(['targets' => ['ford', 'arthur']], $this->last('user_deleted')['detail']);
    }

    public function testOtherUserChangeTypesAreIgnored(): void
    {
        $this->userChange(['type' => 'getUsers', 'params' => []]);
        $this->userChange([]);
        $this->assertSame([], $this->entries());
    }

    // --- pages and media

    public function testOnlyDeletionsAreRecordedAsPageDeletions(): void
    {
        $edit = ['changeType' => DOKU_CHANGE_TYPE_EDIT, 'id' => 'a'];
        $this->plugin()->handlePageSave($this->event('COMMON_WIKIPAGE_SAVE', $edit));
        $this->plugin()->handlePageSave($this->event('COMMON_WIKIPAGE_SAVE', []));
        $this->plugin()->handlePageSave($this->event('COMMON_WIKIPAGE_SAVE', [
            'changeType' => DOKU_CHANGE_TYPE_DELETE, 'id' => 'ns:gone', 'summary' => 'cleanup',
        ]));
        $entries = $this->entries();
        $this->assertSame(['page_deleted'], array_column($entries, 'event'));
        $this->assertSame('success', $entries[0]['result']);
        $this->assertSame(['page' => 'ns:gone', 'summary' => 'cleanup'], $entries[0]['detail']);
    }

    public function testMediaUploads(): void
    {
        global $conf;
        $event = $this->event('MEDIA_UPLOAD_FINISH', ['/tmp/x', 'x.png', 'wiki:x.png', 'image/png', true]);
        $event->result = true;
        $this->plugin()->handleMediaUpload($event);
        $failed = $this->event('MEDIA_UPLOAD_FINISH', []);
        $failed->result = false;
        $this->plugin()->handleMediaUpload($failed);
        $entries = $this->entries('media_uploaded');
        $this->assertSame(['success', 'failure'], array_column($entries, 'result'));
        $this->assertSame(['media' => 'wiki:x.png', 'mime' => 'image/png', 'overwrite' => true], $entries[0]['detail']);
        $plain = $this->event('MEDIA_UPLOAD_FINISH', ['/tmp/x', 'x.png', 'wiki:y.png', 'image/png', false]);
        $plain->result = true;
        $this->plugin()->handleMediaUpload($plain);
        $this->assertFalse($this->last('media_uploaded')['detail']['overwrite']);
        $numeric = $this->event('MEDIA_UPLOAD_FINISH', ['/tmp/x', 'x.png', 'wiki:z.png', 'image/png', 1]);
        $numeric->result = true;
        $this->plugin()->handleMediaUpload($numeric);
        $this->assertTrue($this->last('media_uploaded')['detail']['overwrite']);
        $this->assertSame(['media' => '', 'mime' => '', 'overwrite' => false], $entries[1]['detail']);

        $conf['plugin']['security']['audit_media'] = 0;
        $this->plugin()->handleMediaUpload($event);
        $this->assertCount(4, $this->entries('media_uploaded'));
    }

    public function testMediaDeletions(): void
    {
        $both = ['id' => 'wiki:a.png', 'name' => 'a.png', 'unl' => true];
        $this->plugin()->handleMediaDelete($this->event('MEDIA_DELETE_FILE', $both));
        $this->plugin()->handleMediaDelete($this->event('MEDIA_DELETE_FILE', ['name' => 'b.png']));
        $this->plugin()->handleMediaDelete($this->event('MEDIA_DELETE_FILE', []));
        $entries = $this->entries('media_deleted');
        $this->assertSame(['success', 'failure', 'failure'], array_column($entries, 'result'));
        $this->assertSame(['wiki:a.png', 'b.png', ''], array_map(static fn($e) => $e['detail']['media'], $entries));
    }

    // --- refusals

    public function testARefusedPageIsRecordedOncePerAddressPageAndAction(): void
    {
        global $ID, $ACT;
        $ID = 'private:page';
        $ACT = 'show';
        $this->plugin()->handleDenied($this->event('ACTION_DENIED_TPLCONTENT'));
        $this->plugin()->handleDenied($this->event('ACTION_DENIED_TPLCONTENT'));
        $ACT = 'edit';
        $this->plugin()->handleDenied($this->event('ACTION_DENIED_TPLCONTENT'));
        $ID = 'other:page';
        $this->plugin()->handleDenied($this->event('ACTION_DENIED_TPLCONTENT'));
        $entries = $this->entries('access_denied');
        $this->assertCount(3, $entries);
        $this->assertSame('failure', $entries[0]['result']);
        $this->assertSame(
            [['page' => 'private:page', 'action' => 'show'], ['page' => 'private:page', 'action' => 'edit'],
                ['page' => 'other:page', 'action' => 'edit']],
            array_column($entries, 'detail')
        );
    }

    public function testRefusalsCanBeSwitchedOffAndNonTextActionsAreEmpty(): void
    {
        global $conf, $ACT;
        $conf['plugin']['security']['audit_denied'] = 0;
        $this->plugin()->handleDenied($this->event('ACTION_DENIED_TPLCONTENT'));
        $this->assertSame([], $this->entries('access_denied'));
        $conf['plugin']['security']['audit_denied'] = 1;
        $ACT = ['not' => 'text'];
        $this->plugin()->handleDenied($this->event('ACTION_DENIED_TPLCONTENT'));
        $this->assertSame('', $this->last('access_denied')['detail']['action']);
    }

    public function testARefusalIsRecordedAgainAfterAnHourAndTheMemoryIsCapped(): void
    {
        global $ID, $ACT;
        $ID = 'p';
        $ACT = 'show';
        $dir = AuditLog::defaultDir() . '/.watch';
        $key = sha1('denied|' . clientIP(true) . '|p|show');
        io_mkdir_p($dir);
        file_put_contents("$dir/seen-denied.json", json_encode([$key => time() - 3000], JSON_THROW_ON_ERROR));
        $this->plugin()->handleDenied($this->event('ACTION_DENIED_TPLCONTENT'));
        $this->assertSame([], $this->entries('access_denied'), 'seen 50 minutes ago');

        file_put_contents("$dir/seen-denied.json", json_encode([$key => time() - 3700], JSON_THROW_ON_ERROR));
        $this->plugin()->handleDenied($this->event('ACTION_DENIED_TPLCONTENT'));
        $this->assertCount(1, $this->entries('access_denied'), 'seen more than an hour ago');

        // a request seen again does not refresh its timestamp
        $before = time() - 1000;
        $state = [$key => $before, 'old' => time() - 9000];
        file_put_contents("$dir/seen-denied.json", json_encode($state, JSON_THROW_ON_ERROR));
        $this->plugin()->handleDenied($this->event('ACTION_DENIED_TPLCONTENT'));
        $stored = json_decode((string)file_get_contents("$dir/seen-denied.json"), true);
        $this->assertSame($before, $stored[$key]);
        $this->assertArrayHasKey('old', $stored, 'nothing was rewritten');

        // a new one clears out what has expired
        $ID = 'r';
        $this->plugin()->handleDenied($this->event('ACTION_DENIED_TPLCONTENT'));
        $stored = json_decode((string)file_get_contents("$dir/seen-denied.json"), true);
        $this->assertArrayNotHasKey('old', $stored);
        $this->assertArrayHasKey($key, $stored);

        // the newest of these are the lowest numbers
        $seen = [];
        for ($i = 0; $i < 2000; $i++) $seen["k$i"] = time() - 100 - $i;
        file_put_contents("$dir/seen-denied.json", json_encode($seen, JSON_THROW_ON_ERROR));
        $ID = 'q';
        $this->plugin()->handleDenied($this->event('ACTION_DENIED_TPLCONTENT'));
        $kept = json_decode((string)file_get_contents("$dir/seen-denied.json"), true);
        $this->assertCount(2000, $kept, 'the oldest key made room');
        $this->assertArrayNotHasKey('k1999', $kept);
        $this->assertArrayHasKey('k0', $kept);
        $this->assertArrayHasKey(sha1('denied|' . clientIP(true) . '|q|show'), $kept);
    }

    public function testRefusedAdminPagesAreRecordedOnlyForThePageAsked(): void
    {
        global $ACT, $INPUT;
        $ACT = 'admin';
        $INPUT->set('page', 'security_check');
        $plugin = $this->plugin();

        $stub = new class () {
            public string $name = 'security';
            public string $component = 'check';

            public function getPluginName(): string
            {
                return $this->name;
            }

            public function getPluginComponent(): string
            {
                return $this->component;
            }
        };
        $allowed = ['hasAccess' => true, 'instance' => $stub];
        $plugin->handleAdminAccess($this->event('ADMINPLUGIN_ACCESS_CHECK', $allowed));
        $plugin->handleAdminAccess($this->event('ADMINPLUGIN_ACCESS_CHECK', ['hasAccess' => false]));
        $plugin->handleAdminAccess($this->event('ADMINPLUGIN_ACCESS_CHECK', ['instance' => 'text']));
        $plugin->handleAdminAccess($this->event('ADMINPLUGIN_ACCESS_CHECK', ['instance' => new \stdClass()]));
        $stub2 = clone $stub;
        $stub2->component = '';
        $plugin->handleAdminAccess($this->event('ADMINPLUGIN_ACCESS_CHECK', ['instance' => $stub2]));
        $this->assertSame([], $this->entries('admin_denied'));

        $ACT = 'show';
        $plugin->handleAdminAccess($this->event('ADMINPLUGIN_ACCESS_CHECK', ['instance' => $stub]));
        $this->assertSame([], $this->entries('admin_denied'));

        $ACT = 'admin';
        $plugin->handleAdminAccess($this->event('ADMINPLUGIN_ACCESS_CHECK', ['instance' => $stub]));
        $this->assertCount(1, $this->entries('admin_denied'));
        $this->assertSame(['page' => 'security_check'], $this->last('admin_denied')['detail']);
        $this->assertSame('failure', $this->last('admin_denied')['result']);

        $INPUT->set('page', 'security');
        $stub2->component = '';
        $plugin->handleAdminAccess($this->event('ADMINPLUGIN_ACCESS_CHECK', ['instance' => $stub2]));
        $pages = array_map(static fn($e) => $e['detail']['page'], $this->entries('admin_denied'));
        $this->assertSame(['security_check', 'security'], $pages);
    }

    public function testTheLogIsOnePerPluginAndFollowsTheSyslogSetting(): void
    {
        $plugin = $this->plugin();
        $this->assertSame($plugin->log(), $plugin->log());
        $this->assertSame(AuditLog::defaultDir(), $plugin->log()->getDir());
        $this->assertSame(1, count(glob(AuditLog::defaultDir() . '/.watch') ?: []) + 1);
        $this->assertInstanceOf(JsonState::class, JsonState::inWatch($plugin->log()->getDir(), 'x.json'));
    }
}
