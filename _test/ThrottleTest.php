<?php

namespace dokuwiki\plugin\security\test;

use dokuwiki\Extension\Event;
use dokuwiki\plugin\security\AuditLog;
use dokuwiki\plugin\security\Throttle;
use DokuWikiTest;

/**
 * Failed-login throttling
 *
 * @group plugin_security
 * @group plugins
 */
class ThrottleTest extends DokuWikiTest
{
    /** @var string[] */
    protected $pluginsEnabled = ['security'];

    /** @var int how often the password was actually checked */
    protected int $checked = 0;

    public function setUp(): void
    {
        global $conf;
        parent::setUp();
        $conf['useacl'] = 1;
        $conf['plugin']['security']['throttle_ip'] = 3;
        $conf['plugin']['security']['throttle_user'] = 0;
        $conf['plugin']['security']['throttle_window'] = 15;
        foreach (glob(Throttle::defaultDir() . '/*.json') ?: [] as $file) unlink($file);
        foreach (glob(AuditLog::defaultDir() . '/*.jsonl') ?: [] as $file) unlink($file);
        $this->checked = 0;
    }

    protected function login(string $user, string $password): bool
    {
        $data = ['user' => $user, 'password' => $password, 'sticky' => false, 'silent' => true];
        return (bool)Event::createAndTrigger('AUTH_LOGIN_CHECK', $data, function ($data) {
            $this->checked++;
            return auth_login_wrapper($data);
        });
    }

    public function testAddressIsBlockedAfterTooManyFailures(): void
    {
        for ($i = 0; $i < 3; $i++) $this->assertFalse($this->login('testuser', 'wrong'));
        $this->assertEquals(3, $this->checked);

        $this->assertFalse($this->login('testuser', 'testpass'), 'blocked, even with the right password');
        $this->assertEquals(3, $this->checked, 'the password was not even checked');

        $throttled = (new AuditLog())->read(['event' => 'login_throttled'])[0];
        $this->assertCount(1, $throttled);
        $this->assertEquals('ip', $throttled[0]['detail']['blocked']);
        $this->assertCount(3, (new AuditLog())->read(['event' => 'login'])[0], 'refused attempts are not logged');
    }

    public function testSuccessDoesNotClearTheAddress(): void
    {
        global $conf;
        $conf['plugin']['security']['throttle_ip'] = 10;
        // an attacker with one valid account must not reset the counter by logging in in between
        for ($i = 0; $i < 9; $i++) $this->assertFalse($this->login('testuser', 'wrong'));
        $this->assertTrue($this->login('testuser', 'testpass'));
        $this->assertFalse($this->login('testuser', 'wrong'), 'the tenth failure from this address');
        $this->assertFalse($this->login('testuser', 'testpass'), 'blocked now, even with the right password');
    }

    public function testSuccessClearsTheUsersCount(): void
    {
        global $conf;
        $conf['plugin']['security']['throttle_ip'] = 0;
        $conf['plugin']['security']['throttle_user'] = 3;
        $this->assertFalse($this->login('testuser', 'wrong'));
        $this->assertFalse($this->login('testuser', 'wrong'));
        $this->assertTrue($this->login('testuser', 'testpass'));
        $this->assertFalse($this->login('testuser', 'wrong'));
        $this->assertFalse($this->login('testuser', 'wrong'));
        $this->assertTrue($this->login('testuser', 'testpass'), 'only two failures since the success');
    }

    public function testBlockedForReportsWhenTheAddressIsReleased(): void
    {
        $throttle = new Throttle(Throttle::defaultDir(), 900);
        $key = 'ip:192.0.2.77';
        $file = Throttle::defaultDir() . '/' . sha1($key) . '.json';
        io_mkdir_p(Throttle::defaultDir());
        // limit 3: failures 800, 400, 100 and 50 seconds ago. Four in the window; the oldest leaves in
        // 100 s, which still leaves three (blocked); the next leaves after 500 s: below the limit.
        $now = time();
        file_put_contents($file, json_encode([$now - 800, $now - 400, $now - 100, $now - 50]));
        $this->assertEqualsWithDelta(500, $throttle->blockedFor($key, 3), 2);
        // exactly at the limit: the oldest failure leaving is enough
        file_put_contents($file, json_encode([$now - 800, $now - 400, $now - 100]));
        $this->assertEqualsWithDelta(100, $throttle->blockedFor($key, 3), 2);
        file_put_contents($file, json_encode([$now - 400, $now - 100]));
        $this->assertSame(0, $throttle->blockedFor($key, 3));
    }

    public function testOffMeansNoLimit(): void
    {
        global $conf;
        $conf['plugin']['security']['throttle_ip'] = 0;
        for ($i = 0; $i < 5; $i++) $this->login('testuser', 'wrong');
        $this->assertTrue($this->login('testuser', 'testpass'));
    }

    public function testPerUserLimit(): void
    {
        global $conf;
        $conf['plugin']['security']['throttle_ip'] = 0;
        $conf['plugin']['security']['throttle_user'] = 2;
        $this->login('TestUser', 'wrong');
        $this->login('testuser', 'wrong');
        $this->assertFalse($this->login('testuser', 'testpass'), 'user names are compared case-insensitively');
    }

    public function testSessionsAreNotThrottled(): void
    {
        for ($i = 0; $i < 3; $i++) $this->login('testuser', 'wrong');
        $data = ['user' => '', 'password' => '', 'sticky' => false, 'silent' => true];
        $ran = false;
        Event::createAndTrigger('AUTH_LOGIN_CHECK', $data, function () use (&$ran) {
            $ran = true;
            return false;
        });
        $this->assertTrue($ran, 'a cookie or session check goes through');
    }

    public function testWindowExpires(): void
    {
        $throttle = new Throttle(Throttle::defaultDir(), 15 * 60);
        $key = 'ip:192.0.2.9';
        for ($i = 0; $i < 3; $i++) $throttle->record($key);
        $this->assertGreaterThan(0, $throttle->blockedFor($key, 3));
        // age the failures past the window
        $file = Throttle::defaultDir() . '/' . sha1($key) . '.json';
        file_put_contents($file, json_encode([time() - 3600, time() - 3600, time() - 3600]));
        $this->assertSame(0, $throttle->blockedFor($key, 3));
        touch($file, time() - 3600);
        $this->assertSame(1, $throttle->prune());
    }
}
