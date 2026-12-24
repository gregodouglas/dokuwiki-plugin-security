<?php

namespace dokuwiki\plugin\security\test;

use dokuwiki\plugin\security\AuditLog;
use dokuwiki\plugin\security\ConfigWatch;
use DokuWikiTest;

/**
 * Audit log storage and the configuration file watcher
 *
 * @group plugin_security
 * @group plugins
 */
class AuditLogTest extends DokuWikiTest
{
    /** @var string[] */
    protected $pluginsEnabled = ['security'];

    protected string $dir;

    public function setUp(): void
    {
        parent::setUp();
        $this->dir = io_mktmpdir() . '/audit';
    }

    public function testWriteAndRead(): void
    {
        $log = new AuditLog($this->dir);
        $log->write('login', 'success', ['user' => 'arthur', 'via' => 'password']);
        $log->write('login', 'failure', ['user' => 'ford', 'via' => 'password']);
        $log->write('page_deleted', 'success', ['user' => 'arthur', 'detail' => ['page' => 'wiki:x']]);

        [$all, $more] = $log->read();
        $this->assertCount(3, $all);
        $this->assertFalse($more);
        $this->assertEquals('page_deleted', $all[0]['event'], 'newest first');

        [$failures] = $log->read(['result' => 'failure']);
        $this->assertCount(1, $failures);
        $this->assertEquals('ford', $failures[0]['user']);

        [$byUser] = $log->read(['user' => 'ARTHUR']);
        $this->assertCount(2, $byUser);

        [$search] = $log->read(['q' => 'wiki:x']);
        $this->assertCount(1, $search);

        [$page, $more] = $log->read([], 2);
        $this->assertCount(2, $page);
        $this->assertTrue($more);
        [$rest] = $log->read([], 2, 2);
        $this->assertCount(1, $rest);
    }

    public function testControlCharactersCannotForgeLines(): void
    {
        $log = new AuditLog($this->dir);
        $log->write("login\n{\"event\":\"fake\"}", 'success', ['user' => "eve\r\nadmin", 'detail' => ['x' => "a\nb"]]);
        $files = glob($this->dir . '/*.jsonl');
        $this->assertNotFalse($files);
        $lines = file($files[0]);
        $this->assertNotFalse($lines);
        $this->assertCount(1, $lines);
        $entry = json_decode($lines[0], true);
        $this->assertStringNotContainsString("\n", $entry['user']);
    }

    public function testUnknownResultBecomesInfo(): void
    {
        $entry = (new AuditLog($this->dir))->write('x', 'bogus');
        $this->assertEquals('info', $entry['result']);
    }

    public function testPrune(): void
    {
        $log = new AuditLog($this->dir);
        $log->write('login', 'success');
        $old = $this->dir . '/' . gmdate('Y-m-d', time() - 400 * 86400) . '.jsonl';
        file_put_contents($old, "{}\n");
        $this->assertEquals(1, $log->prune(365));
        $this->assertFileDoesNotExist($old);
        $this->assertCount(1, glob($this->dir . '/*.jsonl') ?: []);
        $this->assertEquals(0, $log->prune(0), '0 keeps everything');
    }

    public function testDateFilter(): void
    {
        $log = new AuditLog($this->dir);
        io_mkdir_p($this->dir);
        file_put_contents(
            $this->dir . '/2026-01-01.jsonl',
            json_encode(['event' => 'login', 'result' => 'success']) . "\n"
        );
        $log->write('logout', 'success');
        [$entries] = $log->read(['from' => gmdate('Y-m-d')]);
        $this->assertCount(1, $entries);
        [$entries] = $log->read(['to' => '2026-01-31']);
        $this->assertCount(1, $entries);
        $this->assertEquals('login', $entries[0]['event']);
    }

    public function testConfigWatch(): void
    {
        global $config_cascade;
        $local = $config_cascade['main']['local'][0];
        $users = $config_cascade['plainauth.users']['default'];
        $protected = $config_cascade['main']['protected'][0];
        $saved = [
            $local => @file_get_contents($local),
            $users => @file_get_contents($users),
            $protected => @file_get_contents($protected),
        ];

        try {
            file_put_contents($protected, "<?php\n\$conf['plugin']['x']['apitoken'] = 'zq-first-secret';\n");
            $watch = new ConfigWatch($this->dir);
            $this->assertFalse($watch->hasBaseline());
            $this->assertEquals([], $watch->check(), 'the first look only records the baseline');
            $this->assertTrue($watch->hasBaseline());
            $this->assertEquals([], $watch->check(), 'nothing changed');

            // settings: changed lines, with secrets masked
            file_put_contents(
                $local,
                $saved[$local] . "\$conf['securecookie'] = 0;\n\$conf['plugin']['y']['password'] = 'hunter2';\n"
            );
            // users: a password change and a new user
            file_put_contents($users, $saved[$users] . "ford:\$2y\$10\$abc:Ford Prefect:ford@example.com:user\n");
            $usersBefore = (string)file_get_contents($users);
            file_put_contents($users, preg_replace('/^testuser:[^:]*:/m', 'testuser:NEWHASH:', $usersBefore));
            // protected: only "changed"
            file_put_contents($protected, "<?php\n\$conf['plugin']['x']['apitoken'] = 'zq-second-secret';\n");

            $changes = [];
            foreach ($watch->check() as $change) $changes[$change['file']] = $change;

            $this->assertContains("\$conf['securecookie'] = 0;", $changes['local.php']['summary']['added']);
            $this->assertContains("\$conf['plugin']['y']['password'] = ***", $changes['local.php']['summary']['added']);
            $this->assertStringNotContainsString('hunter2', json_encode($changes, JSON_THROW_ON_ERROR));

            $this->assertEquals(['ford'], $changes['users.auth.php']['summary']['added']);
            $this->assertEquals(['password'], $changes['users.auth.php']['summary']['modified']['testuser']);
            $this->assertStringNotContainsString('NEWHASH', json_encode($changes, JSON_THROW_ON_ERROR));

            $this->assertEquals('changed', $changes['local.protected.php']['change']);
            $this->assertEquals([], $changes['local.protected.php']['summary']);
            $this->assertStringNotContainsString('zq-second-secret', json_encode($changes, JSON_THROW_ON_ERROR));

            // nothing on disk holds the secrets either
            foreach (glob($this->dir . '/.watch/*') ?: [] as $file) {
                $content = (string)file_get_contents($file);
                $this->assertStringNotContainsString('hunter2', $content, basename($file));
                $this->assertStringNotContainsString('zq-second-secret', $content, basename($file));
                $this->assertStringNotContainsString('NEWHASH', $content, basename($file));
            }
        } finally {
            foreach ($saved as $file => $content) {
                if ($content === false) @unlink($file);
                else file_put_contents($file, $content);
            }
        }
    }

    public function testConfigWatchSeesRootAclRules(): void
    {
        global $config_cascade;
        $acl = $config_cascade['acl']['default'];
        $local = $config_cascade['main']['local'][0];
        $saved = [$acl => @file_get_contents($acl), $local => @file_get_contents($local)];
        $header = "# acl.auth.php\n# <?php exit()?>\n# Don't modify the lines above\n";

        try {
            file_put_contents($acl, $header . "*\t@ALL\t0\n*\t@user\t8\n");
            file_put_contents(
                $local,
                "<?php\n/*\n * Auto-generated by config plugin\n */\n\$conf['title'] = 'Wiki';\n"
            );
            $watch = new ConfigWatch($this->dir);
            $watch->check();

            // rules for the whole wiki start with "*": they are settings, not comment lines
            $rules = "*\t@ALL\t0\n*\t@user\t2\n*\t@writers\t16\nrecipes:*\t@user\t4\n";
            file_put_contents($acl, $header . $rules);
            // a PHP block comment still doesn't count, however its lines start
            file_put_contents(
                $local,
                "<?php\n/*\n * Auto-generated by config plugin\n * Date: now\n */\n\$conf['title'] = 'Wiki';\n"
            );

            $changes = [];
            foreach ($watch->check() as $change) $changes[$change['file']] = $change;

            $this->assertEquals(
                ["*\t@user\t2", "*\t@writers\t16", "recipes:*\t@user\t4"],
                $changes['acl.auth.php']['summary']['added']
            );
            $this->assertEquals(["*\t@user\t8"], $changes['acl.auth.php']['summary']['removed']);
            $this->assertEquals(['added' => [], 'removed' => []], $changes['local.php']['summary']);
        } finally {
            foreach ($saved as $file => $content) {
                if ($content === false) @unlink($file);
                else file_put_contents($file, $content);
            }
        }
    }

    /**
     * @return list<array{string, string}>
     */
    public static function provideMask(): array
    {
        return [
            ["\$conf['plugin']['cloudflare']['apitoken'] = 'abc';", "\$conf['plugin']['cloudflare']['apitoken'] = ***"],
            ["\$conf['proxy']['pass'] = 'x';", "\$conf['proxy']['pass'] = ***"],
            [
                "\$conf['superuser'] = '@admin'; // admin password users",
                "\$conf['superuser'] = '@admin'; // admin password users",
            ],
            ["\$conf['title'] = 'Wiki';", "\$conf['title'] = 'Wiki';"],
            ["\$conf['authtype'] = 'authplain';", "\$conf['authtype'] = 'authplain';"],
            // names that look secret, values that aren't
            [
                "\$conf['plugin']['security']['token_maxage'] = 365;",
                "\$conf['plugin']['security']['token_maxage'] = 365;",
            ],
            ["\$conf['passcrypt'] = 'bcrypt';", "\$conf['passcrypt'] = 'bcrypt';"],
            [
                "\$conf['plugin']['cloudflare']['turnstile_sitekey'] = '0x4A';",
                "\$conf['plugin']['cloudflare']['turnstile_sitekey'] = '0x4A';",
            ],
            // still masked: the allowlist is exact
            [
                "\$conf['plugin']['cloudflare']['turnstile_secret'] = 'x';",
                "\$conf['plugin']['cloudflare']['turnstile_secret'] = ***",
            ],
            [
                "\$conf['plugin']['x']['token_maxage_secret'] = 'x';",
                "\$conf['plugin']['x']['token_maxage_secret'] = ***",
            ],
        ];
    }

    /**
     * @dataProvider provideMask
     */
    public function testMask(string $line, string $expected): void
    {
        $this->assertEquals($expected, ConfigWatch::mask($line));
    }
}
