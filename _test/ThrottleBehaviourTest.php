<?php

namespace dokuwiki\plugin\security\test;

use dokuwiki\Extension\Event;
use dokuwiki\Extension\EventHandler;
use dokuwiki\plugin\security\AuditLog;
use dokuwiki\plugin\security\Throttle;
use DokuWikiTest;

/**
 * The failed-login counters and the plugin that uses them
 *
 * @group plugin_security
 * @group plugins
 */
class ThrottleBehaviourTest extends DokuWikiTest
{
    /** @var string[] */
    protected $pluginsEnabled = ['security'];

    public function setUp(): void
    {
        global $conf;
        parent::setUp();
        $conf['useacl'] = 1;
        $conf['plugin']['security']['throttle_ip'] = 3;
        $conf['plugin']['security']['throttle_user'] = 0;
        $conf['plugin']['security']['throttle_window'] = '15';
        foreach (glob(Throttle::defaultDir() . '/{,.}*', GLOB_BRACE) ?: [] as $file) {
            if (is_file($file)) unlink($file);
        }
        foreach (glob(AuditLog::defaultDir() . '/*.jsonl') ?: [] as $file) unlink($file);
    }

    protected function resetMessages(): void
    {
        $GLOBALS['MSG'] = [];
    }

    /** @return list<array{lvl: string, msg: string}> */
    protected function messages(): array
    {
        return $GLOBALS['MSG'] ?? [];
    }

    protected function file(string $key): string
    {
        return Throttle::defaultDir() . '/' . sha1($key) . '.json';
    }

    /** @param list<int|string> $times */
    protected function put(string $key, array $times): void
    {
        io_mkdir_p(Throttle::defaultDir());
        file_put_contents($this->file($key), json_encode($times));
    }

    /** @return array<int, int> */
    protected function stored(string $key): array
    {
        $json = file_get_contents($this->file($key));
        $this->assertNotFalse($json);
        $times = json_decode($json, true);
        $this->assertIsArray($times, 'the counter file holds valid JSON');
        return $times;
    }

    /** @return \action_plugin_security_throttle */
    protected function plugin(): \action_plugin_security_throttle
    {
        $plugin = plugin_load('action', 'security_throttle');
        $this->assertInstanceOf(\action_plugin_security_throttle::class, $plugin);
        return $plugin;
    }

    /**
     * @param array<string, mixed> $data
     */
    protected function event(array $data): Event
    {
        return new Event('AUTH_LOGIN_CHECK', $data);
    }

    // --- Throttle

    public function testCountersLiveInTheCacheFolder(): void
    {
        global $conf;
        $this->assertSame($conf['cachedir'] . '/security-throttle', Throttle::defaultDir());
    }

    public function testNothingIsBlockedWithoutALimit(): void
    {
        $throttle = new Throttle(Throttle::defaultDir(), 900);
        for ($i = 0; $i < 5; $i++) $throttle->record('ip:x');
        $this->assertSame(0, $throttle->blockedFor('ip:x', 0));
        $this->assertSame(0, $throttle->blockedFor('ip:x', -3));
        $this->assertSame(0, $throttle->blockedFor('ip:unknown', 3));
    }

    public function testReleaseTimeUsesTheOldestFailuresThatCountEvenIfStoredOutOfOrder(): void
    {
        $throttle = new Throttle(Throttle::defaultDir(), 900);
        $now = time();
        // the third newest failure (not the third in the file) decides: 400 s ago, so 500 s to go
        $this->put('ip:y', [$now - 50, $now - 800, $now - 100, $now - 400]);
        $this->assertEqualsWithDelta(500, $throttle->blockedFor('ip:y', 3), 2);
    }

    public function testRecordCountsFailuresInTheWindowAndStoresOnlyThose(): void
    {
        $throttle = new Throttle(Throttle::defaultDir(), 900);
        $now = time();
        $this->put('ip:z', [$now - 5000, $now - 4000, $now - 3000, $now - 10]);
        $this->assertSame(2, $throttle->record('ip:z'));
        $stored = $this->stored('ip:z');
        $this->assertCount(2, $stored, 'old failures are dropped and the file is cut to size');
        $this->assertSame([0, 1], array_keys($stored), 'a list, not an object');
        $this->assertEqualsWithDelta($now, $stored[1], 2);
        $this->assertSame(3, $throttle->record('ip:z'));
    }

    public function testCountersAreSeparatePerKey(): void
    {
        $throttle = new Throttle(Throttle::defaultDir(), 900);
        $throttle->record('ip:a');
        $throttle->record('ip:a');
        $this->assertSame(1, $throttle->record('ip:b'));
        $this->assertFileExists($this->file('ip:a'));
        $this->assertFileExists($this->file('ip:b'));
    }

    public function testStoredTimesMayBeStringsAndGarbageIsIgnored(): void
    {
        $throttle = new Throttle(Throttle::defaultDir(), 900);
        $now = time();
        $this->put('ip:s', [(string)($now - 10), (string)($now - 5), (string)($now - 1)]);
        $this->assertGreaterThan(0, $throttle->blockedFor('ip:s', 3));
        file_put_contents($this->file('ip:s'), 'not json');
        $this->assertSame(0, $throttle->blockedFor('ip:s', 1));
        $this->assertSame(1, $throttle->record('ip:s'));
    }

    public function testClearForgetsAKey(): void
    {
        $throttle = new Throttle(Throttle::defaultDir(), 900);
        $throttle->record('user:a');
        $throttle->record('user:b');
        $throttle->clear('user:a');
        $this->assertFileDoesNotExist($this->file('user:a'));
        $this->assertFileExists($this->file('user:b'));
        $throttle->clear('user:never-seen');
    }

    public function testRecordGivesUpQuietlyWhenTheFileCannotBeOpened(): void
    {
        $throttle = new Throttle(Throttle::defaultDir(), 900);
        io_mkdir_p($this->file('ip:dir'));
        $this->assertSame(0, $throttle->record('ip:dir'));
        $this->assertSame(0, $throttle->blockedFor('ip:dir', 1));
    }

    public function testFilePermissionIsAppliedWhenConfigured(): void
    {
        global $conf;
        $throttle = new Throttle(Throttle::defaultDir(), 900);
        $conf['fperm'] = 0640;
        $throttle->record('ip:perm');
        clearstatcache();
        $this->assertSame(0640, fileperms($this->file('ip:perm')) & 0777);
        $conf['fperm'] = 0;
        $throttle->record('ip:perm2');
        clearstatcache();
        $this->assertNotSame(0, fileperms($this->file('ip:perm2')) & 0777);
        $this->assertSame(1, $throttle->record('ip:perm2') - 1);
    }

    public function testPruneDeletesOnlyCountersOlderThanTheWindow(): void
    {
        $throttle = new Throttle(Throttle::defaultDir(), 900);
        $throttle->record('ip:fresh');
        $throttle->record('ip:old1');
        $throttle->record('ip:old2');
        touch($this->file('ip:old1'), time() - 3600);
        touch($this->file('ip:old2'), time() - 1800);
        $this->assertSame(2, $throttle->prune());
        $this->assertFileExists($this->file('ip:fresh'));
        $this->assertFileDoesNotExist($this->file('ip:old1'));
        $this->assertFileDoesNotExist($this->file('ip:old2'));
        $this->assertSame(0, $throttle->prune());
    }

    // --- the plugin

    public function testHooksAreRegisteredWithTheirPriority(): void
    {
        $handler = new EventHandler();
        $hooks = new \ReflectionProperty($handler, 'hooks');
        $registered = $hooks->getValue($handler);
        // whatever else is on (cloudflare's Turnstile and Access sign-in): the lockout is first
        $sequences = array_keys($registered['AUTH_LOGIN_CHECK_BEFORE']);
        sort($sequences);
        $this->assertSame(-500, $sequences[0] ?? null, 'ahead of Turnstile');
        $this->assertSame('handleBefore', $registered['AUTH_LOGIN_CHECK_BEFORE'][-500][0][1]);
        $this->assertContains('handleAfter', $this->methodsOfThisPlugin($registered['AUTH_LOGIN_CHECK_AFTER'][0]));
        $this->assertContains('handlePrune', $this->methodsOfThisPlugin($registered['DOKUWIKI_INIT_DONE_AFTER'][0]));
    }

    /**
     * @param list<array{0: object, 1: string}> $hooks
     * @return list<string>
     */
    protected function methodsOfThisPlugin(array $hooks): array
    {
        $methods = [];
        foreach ($hooks as [$object, $method]) {
            if ($object instanceof \action_plugin_security_throttle) $methods[] = $method;
        }
        return $methods;
    }

    public function testCountersAreKeptPerAddressAndLowercasedUser(): void
    {
        global $conf;
        $conf['plugin']['security']['throttle_user'] = 5;
        $data = ['user' => 'MixedCase', 'password' => 'x', 'sticky' => false, 'silent' => true];
        $event = $this->event($data);
        $this->plugin()->handleAfter($event);
        $this->assertCount(1, $this->stored('ip:' . clientIP(true)));
        $this->assertCount(1, $this->stored('user:mixedcase'));
        $this->assertFileDoesNotExist($this->file('user:MixedCase'));
    }

    public function testZeroLimitKeepsNoCounter(): void
    {
        global $conf;
        $conf['plugin']['security']['throttle_ip'] = 0;
        $this->plugin()->handleAfter($this->event(['user' => 'a', 'password' => 'x']));
        $this->assertFileDoesNotExist($this->file('ip:' . clientIP(true)));
        $this->assertFileDoesNotExist($this->file('user:a'));
    }

    public function testRefusedAttemptsAndEmptyUsersAreNotCounted(): void
    {
        $this->plugin()->handleAfter($this->event(['user' => 'a', 'password' => 'x', 'security_throttled' => true]));
        $this->plugin()->handleAfter($this->event(['user' => '', 'password' => '']));
        $this->plugin()->handleAfter($this->event(['password' => '']));
        $this->assertFileDoesNotExist($this->file('ip:' . clientIP(true)));
    }

    public function testAccessSignOnRequestsAreNotCounted(): void
    {
        $_SESSION[DOKU_COOKIE]['auth']['cloudflare_access'] = true;
        $this->plugin()->handleAfter($this->event(['user' => 'a', 'password' => 'x']));
        $this->assertFileDoesNotExist($this->file('ip:' . clientIP(true)));
    }

    public function testASuccessClearsTheUserCounterAndLeavesTheAddress(): void
    {
        global $conf;
        $conf['plugin']['security']['throttle_user'] = 5;
        $this->plugin()->handleAfter($this->event(['user' => 'a', 'password' => 'x']));
        $event = $this->event(['user' => 'a', 'password' => 'x']);
        $event->result = true;
        $this->plugin()->handleAfter($event);
        $this->assertFileDoesNotExist($this->file('user:a'));
        $this->assertCount(1, $this->stored('ip:' . clientIP(true)));
    }

    public function testTheBlockIsAuditedOnceWithItsDetails(): void
    {
        global $conf;
        $conf['plugin']['security']['throttle_window'] = '20';
        for ($i = 0; $i < 5; $i++) {
            $this->plugin()->handleAfter($this->event(['user' => 'arthur', 'password' => 'x']));
        }
        $entries = (new AuditLog())->read(['event' => 'login_throttled'])[0];
        $this->assertCount(1, $entries);
        $this->assertSame('arthur', $entries[0]['user']);
        $this->assertSame('failure', $entries[0]['result']);
        $this->assertSame(['blocked' => 'ip', 'failures' => 3, 'minutes' => 20], $entries[0]['detail']);
    }

    public function testTheUserBlockIsAuditedAsUser(): void
    {
        global $conf;
        $conf['plugin']['security']['throttle_ip'] = 0;
        $conf['plugin']['security']['throttle_user'] = 2;
        for ($i = 0; $i < 3; $i++) {
            $this->plugin()->handleAfter($this->event(['user' => 'arthur', 'password' => 'x']));
        }
        $entries = (new AuditLog())->read(['event' => 'login_throttled'])[0];
        $this->assertCount(1, $entries);
        $this->assertSame(['blocked' => 'user', 'failures' => 2, 'minutes' => 15], $entries[0]['detail']);
    }

    public function testABlockedAttemptIsRefusedAndSaysHowLongToWait(): void
    {
        global $conf, $INPUT;
        $conf['plugin']['security']['throttle_window'] = '60';
        $this->put('ip:' . clientIP(true), [time() - 10, time() - 5, time() - 1]);
        $INPUT->server->set('REMOTE_USER', 'arthur');
        $_SESSION[DOKU_COOKIE]['auth']['user'] = 'arthur';
        $this->resetMessages();
        $event = $this->event(['user' => 'arthur', 'password' => 'x', 'sticky' => false]);
        $this->plugin()->handleBefore($event);
        $this->assertFalse($event->result);
        $this->assertTrue($event->data['security_throttled']);
        $this->assertFalse($event->mayRunDefault());
        $this->assertCount(1, $this->messages());
        $this->assertSame('error', $this->messages()[0]['lvl']);
        $this->assertSame('Too many failed logins. Try again in 60 minute(s).', $this->messages()[0]['msg']);
        $this->assertArrayNotHasKey('user', $_SESSION[DOKU_COOKIE]['auth'] ?? [], 'any session is ended');
        $this->assertSame('', $INPUT->server->str('REMOTE_USER'));
    }

    /**
     * @return array<string, array{string, int}>
     */
    public static function windows(): array
    {
        return [
            'zero counts as one minute' => ['0', 1],
            'negative counts as one minute' => ['-5', 1],
            'one minute' => ['1', 1],
            'two minutes' => ['2', 2],
        ];
    }

    /**
     * @dataProvider windows
     */
    public function testTheWindowIsAtLeastOneMinute(string $setting, int $minutes): void
    {
        global $conf;
        $conf['plugin']['security']['throttle_window'] = $setting;
        for ($i = 0; $i < 3; $i++) {
            $this->plugin()->handleAfter($this->event(['user' => 'arthur', 'password' => 'x']));
        }
        $this->resetMessages();
        $this->plugin()->handleBefore($this->event(['user' => 'arthur', 'password' => 'x']));
        $this->assertSame(
            sprintf('Too many failed logins. Try again in %d minute(s).', $minutes),
            $this->messages()[0]['msg'] ?? 'not blocked'
        );
    }

    public function testASilentRefusalShowsNoMessage(): void
    {
                $this->put('ip:' . clientIP(true), [time() - 10, time() - 5, time() - 1]);
        $this->resetMessages();
        $event = $this->event(['user' => 'arthur', 'password' => 'x', 'silent' => true]);
        $this->plugin()->handleBefore($event);
        $this->assertFalse($event->result);
        $this->assertSame([], $this->messages());
    }

    public function testTheLongerOfTheTwoWaitsIsReported(): void
    {
        global $conf;
        $conf['plugin']['security']['throttle_user'] = 1;
        $conf['plugin']['security']['throttle_window'] = '10';
        $now = time();
        $this->put('ip:' . clientIP(true), [$now - 540, $now - 530, $now - 520]);
        $this->put('user:arthur', [$now - 100]);
        $this->resetMessages();
        $this->plugin()->handleBefore($this->event(['user' => 'ARTHUR', 'password' => 'x']));
        $this->assertSame('Too many failed logins. Try again in 9 minute(s).', $this->messages()[0]['msg'] ?? '');
    }

    public function testAnAttemptThatIsNotBlockedPassesUntouched(): void
    {
        $event = $this->event(['user' => 'arthur', 'password' => 'x']);
        $this->plugin()->handleBefore($event);
        $this->assertTrue($event->mayRunDefault());
        $this->assertArrayNotHasKey('security_throttled', $event->data);
    }

    public function testNothingIsCheckedWhenAnotherHandlerHasTakenOverTheLogin(): void
    {
                $this->put('ip:' . clientIP(true), [time() - 10, time() - 5, time() - 1]);
        $this->resetMessages();
        $event = $this->event(['user' => 'arthur', 'password' => 'x']);
        $event->preventDefault();
        $this->plugin()->handleBefore($event);
        $this->assertSame([], $this->messages());
        $this->assertArrayNotHasKey('security_throttled', $event->data);
    }

    public function testPruneRunsAtMostOnceAnHour(): void
    {
        $stamp = Throttle::defaultDir() . '/.pruned';
        $throttle = new Throttle(Throttle::defaultDir(), 900);
        $throttle->record('ip:old');
        touch($this->file('ip:old'), time() - 7200);

        // pruned a minute ago: nothing happens
        touch($stamp, time() - 60);
        $this->plugin()->handlePrune($this->event([]));
        $this->assertFileExists($this->file('ip:old'));
        $this->assertEqualsWithDelta(time() - 60, filemtime($stamp), 2);

        // pruned two hours ago: it runs and notes the time
        touch($stamp, time() - 7200);
        $this->plugin()->handlePrune($this->event([]));
        $this->assertFileDoesNotExist($this->file('ip:old'));
        $this->assertEqualsWithDelta(time(), filemtime($stamp), 2);
    }

    public function testPruneCreatesTheFolderOnTheFirstRun(): void
    {
        $dir = Throttle::defaultDir();
        io_rmdir($dir, true);
        $this->assertDirectoryDoesNotExist($dir);
        $this->plugin()->handlePrune($this->event([]));
        $this->assertFileExists($dir . '/.pruned');
    }
}
