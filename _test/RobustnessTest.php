<?php

namespace dokuwiki\plugin\security\test;

use dokuwiki\Extension\Event;
use dokuwiki\plugin\security\Alerts;
use dokuwiki\plugin\security\AuditLog;
use dokuwiki\plugin\security\ConfigWatch;
use dokuwiki\plugin\security\Finding;
use dokuwiki\plugin\security\Hardening;
use dokuwiki\plugin\security\JsonState;
use dokuwiki\plugin\security\Throttle;
use DokuWikiTest;

/**
 * Failures that must not break a request, and the small state files
 *
 * @group plugin_security
 * @group plugins
 */
class RobustnessTest extends DokuWikiTest
{
    /** @var string[] */
    protected $pluginsEnabled = ['security'];

    protected string $dir;

    public function setUp(): void
    {
        global $conf;
        parent::setUp();
        $conf['useacl'] = 1;
        $this->dir = io_mktmpdir() . '/state';
        // a fresh audit action: it remembers its AuditLog (and so the folder) from the first use
        $this->resetAuditAction();
    }

    public function tearDown(): void
    {
        $this->resetAuditAction();
        parent::tearDown();
    }

    protected function audit(): \action_plugin_security_audit
    {
        $audit = plugin_load('action', 'security_audit');
        if (!$audit instanceof \action_plugin_security_audit) $this->fail('The audit action is not loaded');
        return $audit;
    }

    protected function resetAuditAction(): void
    {
        $prop = new \ReflectionProperty(\action_plugin_security_audit::class, 'log');
        $prop->setValue($this->audit(), null);
    }

    /**
     * Put a plain file where the audit folder should be: nothing can be written there, even as root
     *
     * @return string the audit folder's path (now a file)
     */
    protected function blockAuditDir(): string
    {
        $dir = AuditLog::defaultDir();
        io_rmdir($dir, true);
        file_put_contents($dir, 'not a folder');
        $this->resetAuditAction();
        return $dir;
    }

    protected function unblockAuditDir(): void
    {
        @unlink(AuditLog::defaultDir());
        io_mkdir_p(AuditLog::defaultDir());
        $this->resetAuditAction();
    }

    // region audit failures

    public function testUnwritableAuditFolderNeverBreaksARequest(): void
    {
        $this->blockAuditDir();
        try {
            // write() still says why, for the command line
            try {
                (new AuditLog())->write('login', AuditLog::SUCCESS);
                $this->fail('write() should throw');
            } catch (\RuntimeException $e) {
                $this->assertStringContainsString('Cannot open the audit log', $e->getMessage());
            }
            $this->assertNull((new AuditLog())->writeSafe('login', AuditLog::SUCCESS));

            // the hooks on the request path
            $bad = ['user' => 'testuser', 'password' => 'wrong', 'sticky' => false, 'silent' => true];
            $this->assertFalse(Event::createAndTrigger('AUTH_LOGIN_CHECK', $bad, 'auth_login_wrapper'));
            global $ID;
            global $ACT;
            $ID = 'secret:page';
            $ACT = 'show';
            $nil = null;
            Event::createAndTrigger('ACTION_DENIED_TPLCONTENT', $nil);
            $data = ['event' => 'login', 'result' => 'success', 'user' => 'x'];
            Event::createAndTrigger('PLUGIN_SECURITY_AUDIT', $data);
            Event::createAndTrigger('DOKUWIKI_INIT_DONE', $nil, null, false);
            $this->addToAssertionCount(1); // nothing threw
        } finally {
            $this->unblockAuditDir();
        }
    }

    public function testSecurityCheckFlagsUnwritableFolders(): void
    {
        global $conf;
        $plugin = plugin_load('helper', 'security');
        $this->assertInstanceOf(\helper_plugin_security::class, $plugin);
        $find = function () use ($plugin): Finding {
            $found = array_filter(
                (new Hardening($plugin, false, fn() => '404', fn() => []))->run(),
                static fn(Finding $f) => $f->id === 'file.logwrite'
            );
            $this->assertCount(1, $found);
            return array_values($found)[0];
        };
        $this->assertSame(Finding::OK, $find()->status);

        $this->blockAuditDir();
        try {
            $this->assertSame(Finding::ERROR, $find()->status);
        } finally {
            $this->unblockAuditDir();
        }

        $conf['plugin']['security']['throttle_ip'] = 5;
        $throttleDir = Throttle::defaultDir();
        io_rmdir($throttleDir, true);
        file_put_contents($throttleDir, 'not a folder');
        try {
            $f = $find();
            $this->assertSame(Finding::ERROR, $f->status);
            $this->assertStringContainsString('security-throttle', $f->current);
        } finally {
            unlink($throttleDir);
        }
    }

    // endregion

    public function testInvalidUtf8KeepsTheValue(): void
    {
        $log = new AuditLog($this->dir);
        $entry = $log->write('login', AuditLog::FAILURE, ['user' => "ford\xFFprefect\x01"]);
        $this->assertNotSame('', $entry['user']);
        $this->assertStringStartsWith('ford', $entry['user']);
        $this->assertStringEndsWith('prefect ', $entry['user'], 'control characters become spaces');
        $this->assertTrue(mb_check_encoding($entry['user'], 'UTF-8'));
        $this->assertSame($entry['user'], $log->read()[0][0]['user']);
    }

    public function testReadStreamsAndPagesAcrossDays(): void
    {
        io_mkdir_p($this->dir);
        $prev = '';
        foreach (['2026-01-01', '2026-01-02'] as $day) {
            $lines = '';
            for ($i = 1; $i <= 5; $i++) {
                $line = (string)json_encode(
                    ['time' => "{$day}T00:00:0{$i}Z", 'event' => 'login', 'user' => "u$i", 'prev' => $prev]
                );
                $lines .= $line . "\n\n"; // blank lines are skipped
                $prev = AuditLog::hash($line);
            }
            file_put_contents("$this->dir/$day.jsonl", $lines);
        }
        $log = new AuditLog($this->dir);
        [$page, $more] = $log->read([], 3, 4);
        $this->assertSame(
            ['2026-01-02T00:00:01Z', '2026-01-01T00:00:05Z', '2026-01-01T00:00:04Z'],
            array_column($page, 'time')
        );
        $this->assertTrue($more);
        [$rest, $more] = $log->read([], 3, 8);
        $this->assertCount(2, $rest);
        $this->assertFalse($more);
        $this->assertSame([], $log->verify()['breaks']);
        $this->assertSame(9, $log->verify()['checked']);
    }

    // region denied dedupe

    public function testRefusedPagesAreRecordedOncePerAddressAndPageAnHour(): void
    {
        global $ID;
        global $ACT;
        foreach (glob(AuditLog::defaultDir() . '/*.jsonl') ?: [] as $file) unlink($file);
        @unlink(AuditLog::defaultDir() . '/.watch/seen-denied.json');
        $ACT = 'show';
        $nil = null;
        foreach (['secret:a', 'secret:a', 'secret:a', 'secret:b'] as $id) {
            $ID = $id;
            Event::createAndTrigger('ACTION_DENIED_TPLCONTENT', $nil);
        }
        $entries = (new AuditLog())->read(['event' => 'access_denied'])[0];
        $this->assertSame(['secret:b', 'secret:a'], array_column(array_column($entries, 'detail'), 'page'));
    }

    // endregion

    // region config watch

    public function testSameSizeEditWithTheTimeRestoredIsDetected(): void
    {
        global $config_cascade;
        $local = $config_cascade['main']['local'][0];
        $saved = @file_get_contents($local);
        try {
            file_put_contents($local, "<?php\n\$conf['securecookie'] = 1;\n");
            $mtime = (int)filemtime($local);
            $watch = new ConfigWatch($this->dir);
            $watch->check(); // baseline
            file_put_contents($local, "<?php\n\$conf['securecookie'] = 0;\n"); // same size
            touch($local, $mtime); // what touch -r does
            clearstatcache();
            $changes = array_column($watch->check(), null, 'file');
            $this->assertSame('changed', $changes['local.php']['change']);
            $this->assertContains("\$conf['securecookie'] = 0;", $changes['local.php']['summary']['added']);
        } finally {
            if ($saved === false) {
                @unlink($local);
            } else {
                file_put_contents($local, $saved);
            }
        }
    }

    public function testUnchangedStateIsNotRewritten(): void
    {
        $watch = new ConfigWatch($this->dir);
        $watch->check();
        $state = $this->dir . '/.watch/state.json';
        touch($state, time() - 3600);
        $before = filemtime($state);
        $this->assertSame([], $watch->check());
        clearstatcache();
        $this->assertSame($before, filemtime($state));
    }

    // endregion

    // region JsonState

    public function testJsonStateReadsMissingAndInvalidAsEmpty(): void
    {
        $state = new JsonState("$this->dir/x/state.json");
        $this->assertSame([], $state->read());
        io_mkdir_p("$this->dir/x");
        file_put_contents("$this->dir/x/state.json", '{broken');
        $this->assertSame([], $state->read());
        file_put_contents("$this->dir/x/state.json", '"a string"');
        $this->assertSame([], $state->read());
    }

    public function testJsonStateUpdatesAndSkipsUnchangedWrites(): void
    {
        $file = "$this->dir/deep/er/state.json";
        $state = new JsonState($file);
        $this->assertSame(['n' => 1], $state->update(static fn(array $s) => ['n' => ($s['n'] ?? 0) + 1]));
        $this->assertSame(['n' => 1], $state->read());
        $this->assertSame('{"n":1}', file_get_contents($file));

        touch($file, time() - 3600);
        $before = filemtime($file);
        $state->update(static fn(array $s) => $s);
        clearstatcache();
        $this->assertSame($before, filemtime($file), 'unchanged: not written');

        $state->update(static fn(array $s) => ['n' => 2]);
        $this->assertSame(['n' => 2], $state->read());

        // an invalid file starts over; an unencodable result keeps the old content
        file_put_contents($file, 'garbage');
        $this->assertSame(['ok' => true], $state->update(static fn(array $s) => $s + ['ok' => true]));
        $kept = $state->update(static fn(array $s) => ['bad' => NAN]);
        $this->assertSame(['ok' => true], $kept);
        $this->assertSame(['ok' => true], $state->read());
    }

    public function testJsonStateUnderOneLockNoUpdatesAreLost(): void
    {
        $file = "$this->dir/count.json";
        // two instances, as two requests would have
        $a = new JsonState($file);
        $b = new JsonState($file);
        for ($i = 0; $i < 20; $i++) {
            ($i % 2 ? $a : $b)->update(static fn(array $s) => ['n' => ($s['n'] ?? 0) + 1]);
        }
        $this->assertSame(20, $a->read()['n']);
    }

    public function testWatchPathIsBuiltInOnePlace(): void
    {
        $this->assertSame('/x/audit/.watch/seen.json', JsonState::watchPath('/x/audit/', 'seen.json'));
        $this->assertSame('/x/audit/.watch', JsonState::watchPath('/x/audit'));
    }

    // endregion

    // region alerts

    public function testAlertFailureCountersAreCapped(): void
    {
        global $conf;
        $conf['superuser'] = 'testuser';
        $conf['plugin']['security']['alert_mail'] = 'admin@example.com';
        $conf['plugin']['security']['alert_events'] = implode(',', Alerts::KINDS);
        $conf['plugin']['security']['alert_failures'] = 50;
        $plugin = plugin_load('helper', 'security');
        $this->assertInstanceOf(\helper_plugin_security::class, $plugin);
        $alerts = new Alerts($plugin, $this->dir, fn() => []);
        for ($i = 0; $i < 650; $i++) {
            $alerts->consider([
                'event' => 'login', 'result' => 'failure', 'user' => "invented$i",
                'ip' => '10.0.' . intdiv($i, 250) . '.' . ($i % 250),
            ]);
        }
        $state = JsonState::inWatch($this->dir, 'alerts.json')->read();
        $this->assertCount(500, $state['fail']);
        $this->assertArrayHasKey('user:invented649', $state['fail'], 'the newest are kept');
        $this->assertArrayNotHasKey('user:invented0', $state['fail']);
    }

    public function testWebhookTextCannotPingAChannel(): void
    {
        $entry = ['user' => '@everyone', 'ua' => '<!channel> <@U123> <@&99> @here', 'event' => 'login'];
        $payload = Alerts::webhookPayload(
            '[Wiki] @here',
            "User: @everyone\nBrowser: <!channel> <!subteam^S1|x> <@U123> <@&99> <#C1> @here",
            $entry
        );
        foreach (['text', 'content'] as $field) {
            $this->assertStringNotContainsString('@everyone', $payload[$field]);
            $this->assertStringNotContainsString('@here', $payload[$field]);
            $this->assertStringNotContainsString('<!', $payload[$field]);
            $this->assertStringNotContainsString('<@', $payload[$field]);
            $this->assertStringNotContainsString('<#', $payload[$field]);
        }
        $this->assertStringContainsString("@\u{200B}everyone", $payload['text']);
        $this->assertSame($entry, $payload['event'], 'the data itself is untouched');
        $this->assertSame('plain text', Alerts::neutralise('plain text'));
    }

    // endregion

    // region daily upkeep

    public function testDailyUpkeepRunsInTheBackgroundTaskOnly(): void
    {
        global $conf;
        $conf['plugin']['security']['audit_retention'] = 30;
        $dir = AuditLog::defaultDir();
        io_mkdir_p($dir);
        $old = $dir . '/' . gmdate('Y-m-d', time() - 400 * 86400) . '.jsonl';
        file_put_contents($old, '');
        @unlink($dir . '/.watch/.prune');

        // an ordinary request leaves it alone
        $nil = null;
        Event::createAndTrigger('DOKUWIKI_INIT_DONE', $nil, null, false);
        $this->assertFileExists($old);

        // the task runner's event does it, and takes the run for itself
        $tmp = [];
        $event = new Event('INDEXER_TASKS_RUN', $tmp);
        $this->assertFalse($event->advise_before(), 'default prevented: the runner does one task per request');
        $this->assertFileDoesNotExist($old);

        // not due again: the other tasks get their turn
        $again = new Event('INDEXER_TASKS_RUN', $tmp);
        $this->assertTrue($again->advise_before());
    }

    // endregion

    public function testFailedApplyIsAuditedWithoutTheMessage(): void
    {
        global $INPUT;
        foreach (glob(AuditLog::defaultDir() . '/*.jsonl') ?: [] as $file) unlink($file);
        $_SERVER['REQUEST_METHOD'] = 'POST';
        $_POST = $_REQUEST = ['sectok' => getSecurityToken(), 'sec_apply' => 'no.such.check'];
        $INPUT = new \dokuwiki\Input\Input();
        $admin = plugin_load('admin', 'security_check');
        $this->assertInstanceOf(\admin_plugin_security_check::class, $admin);
        $admin->handle();
        $_POST = $_REQUEST = [];
        unset($_SERVER['REQUEST_METHOD']);

        $entry = (new AuditLog())->read(['event' => 'security_applied'])[0][0];
        $this->assertSame('failure', $entry['result']);
        $this->assertSame('no.such.check', $entry['detail']['check']);
        $this->assertSame('InvalidArgumentException', $entry['detail']['error']);
        $this->assertStringNotContainsString('Nothing to apply', json_encode($entry, JSON_THROW_ON_ERROR));
    }

    public function testRequestTokenFollowsTheHeaders(): void
    {
        unset($_SERVER['HTTP_AUTHORIZATION'], $_SERVER['HTTP_X_DOKUWIKI_TOKEN']);
        if (function_exists('getallheaders')) $this->markTestSkipped('headers come from the web server');
        \action_plugin_security_token::resetRequestToken();
        $this->assertSame('', \action_plugin_security_token::requestToken());
        $_SERVER['HTTP_AUTHORIZATION'] = 'Bearer abc';
        $this->assertSame('abc', \action_plugin_security_token::requestToken());
        $this->assertSame('abc', \action_plugin_security_token::requestToken());
        $_SERVER['HTTP_X_DOKUWIKI_TOKEN'] = 'def';
        $this->assertSame('def', \action_plugin_security_token::requestToken());
        unset($_SERVER['HTTP_AUTHORIZATION'], $_SERVER['HTTP_X_DOKUWIKI_TOKEN']);
        $this->assertSame('', \action_plugin_security_token::requestToken());
    }
}
