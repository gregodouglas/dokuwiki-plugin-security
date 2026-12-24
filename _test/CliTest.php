<?php

namespace dokuwiki\plugin\security\test;

use dokuwiki\plugin\security\AuditLog;
use dokuwiki\plugin\security\Integrity;
use cli_plugin_security;
use DokuWikiTest;

/**
 * The command line: output, exit codes and what ends up in the audit log
 *
 * @group plugin_security
 * @group plugins
 */
class CliTest extends DokuWikiTest
{
    /** @var string[] */
    protected $pluginsEnabled = ['security'];

    protected string $secrets;
    protected string $dir;

    public function setUp(): void
    {
        global $conf;
        parent::setUp();
        $conf['useacl'] = 1;
        $conf['superuser'] = '@admin';
        $this->secrets = TMP_DIR . '/clisecrets_' . uniqid();
        mkdir($this->secrets, 0700);
        $conf['plugin']['security']['secrets_dir'] = $this->secrets;
        $conf['plugin']['security']['alert_mail'] = '';
        $this->dir = AuditLog::defaultDir();
        foreach (glob($this->dir . '/*.jsonl') ?: [] as $file) unlink($file);
        @unlink($this->dir . '/.watch/config.json');
        putenv('DOKUWIKI_SECURITY_ALERT_WEBHOOK');
        unset($_SERVER['DOKUWIKI_SECURITY_ALERT_WEBHOOK']);
    }

    /**
     * Run a command
     *
     * @param string[] $args
     * @param callable|null $integrity replacement for the release comparison
     * @return array{out: string, log: list<string>, code: int|null, fatal: string|null}
     */
    protected function cli(array $args, ?callable $integrity = null): array
    {
        // (php-cli reads the global $argv first: that is PHPUnit's own)
        $saved = $GLOBALS['argv'] ?? null;
        $GLOBALS['argv'] = array_merge(['plugin.php'], $args);
        try {
            $cli = $this->newCli($integrity);
        } finally {
            $GLOBALS['argv'] = $saved;
        }
        $code = null;
        $fatal = null;
        ob_start();
        try {
            $cli->run();
        // @phpstan-ignore catch.neverThrown (the anonymous subclass's fatal() throws it)
        } catch (\DomainException $e) {
            $fatal = $e->getMessage(); // fatal()
        } catch (\RuntimeException $e) {
            if ($e->getMessage() !== 'exit') throw $e;
            $code = (int)$e->getCode(); // quit()
        } finally {
            $out = (string)ob_get_clean();
        }
        return [
            'out' => $out,
            'log' => $cli->messages,
            'code' => $code,
            'fatal' => $fatal,
        ];
    }

    /**
     * The command line plugin with its exits, messages and the release comparison under the test's control
     *
     * fatal() throws a DomainException, quit() a RuntimeException carrying the exit code.
     *
     * @return cli_plugin_security&object{messages: list<string>}
     */
    protected function newCli(?callable $integrity)
    {
        return new class ($integrity) extends cli_plugin_security {
            /** @var list<string> */
            public array $messages = [];

            /** @param (callable(): Integrity)|null $integrityFactory */
            public function __construct(protected $integrityFactory)
            {
                parent::__construct(false);
            }

            public function getPluginName()
            {
                return 'security';
            }

            /** @param array<string, mixed> $context */
            protected function logMessage($level, $message, array $context = []): void
            {
                $this->messages[] = (string)$this->interpolate($message, $context);
            }

            /** @param array<string, mixed> $context */
            public function fatal($error, array $context = []): never
            {
                throw new \DomainException($error instanceof \Throwable ? $error->getMessage() : (string)$error);
            }

            protected function quit(int $code): void
            {
                throw new \RuntimeException('exit', $code);
            }

            protected function integrity(): Integrity
            {
                return $this->integrityFactory ? ($this->integrityFactory)() : parent::integrity();
            }
        };
    }

    /**
     * @return list<array<string, mixed>> audit entries of the day, oldest first
     */
    protected function entries(): array
    {
        $out = [];
        foreach (glob($this->dir . '/*.jsonl') ?: [] as $file) {
            foreach (file($file, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: [] as $line) {
                $entry = json_decode($line, true);
                if (is_array($entry)) $out[] = $entry;
            }
        }
        return $out;
    }

    /**
     * @return array{string, list<string>} the audit file of today and its lines
     */
    protected function dayFile(): array
    {
        $files = glob($this->dir . '/*.jsonl') ?: [];
        $this->assertCount(1, $files);
        return [$files[0], file($files[0], FILE_IGNORE_NEW_LINES) ?: []];
    }

    public function testNoCommandPrintsHelp(): void
    {
        $r = $this->cli([]);
        $this->assertNull($r['code']);
        $this->assertStringContainsString('Security check and access review', $r['out']);
        $this->assertStringContainsString('integrity', $r['out']);
    }

    public function testCheckOfflineReportsAndExitsWithTwo(): void
    {
        $r = $this->cli(['check', '--offline']);
        $this->assertSame(2, $r['code'], 'something needs a change (tokens never expire by default)');
        $this->assertMatchesRegularExpression('/^\S*\s*(OK|WARN|INFO|ERROR)\s+set\.useacl /m', $r['out']);
        $this->assertMatchesRegularExpression('/WARN\s+tok\.maxage .*\[apply\]/', $r['out']);
    }

    public function testApplyFixesAndAudits(): void
    {
        global $config_cascade;
        $file = $config_cascade['main']['local'][0];
        $original = file_get_contents($file);
        file_put_contents($file, "<?php\n\$conf['useacl'] = 1;\n");
        try {
            $r = $this->cli(['apply', 'tok.maxage']);
            $after = (string)file_get_contents($file);
        } finally {
            file_put_contents($file, $original);
        }
        $this->assertStringContainsString("['plugin']['security']['token_maxage'] = 365", $after);
        $this->assertNull($r['code']);
        $this->assertNull($r['fatal']);
        $entries = $this->entries();
        $last = $entries[count($entries) - 1];
        $this->assertSame('security_applied', $last['event']);
        $this->assertSame('success', $last['result']);
        $this->assertSame('command line', $last['via']);
        $this->assertSame('tok.maxage', $last['detail']['check']);
        $this->assertNotSame('', $last['detail']['change']);
        $this->assertContains($last['detail']['change'], $r['log']);
    }

    public function testApplyUnknownIdIsFatalAndNotAudited(): void
    {
        $r = $this->cli(['apply', 'no.such.check']);
        $this->assertNotNull($r['fatal']);
        $this->assertSame([], $this->entries());
    }

    public function testApplyNeedsAnId(): void
    {
        $this->expectException(\splitbrain\phpcli\Exception::class);
        $this->cli(['apply']);
        $this->assertSame([], $this->entries());
    }

    public function testAccessMatrix(): void
    {
        global $config_cascade;
        file_put_contents(
            $config_cascade['acl']['default'],
            "*\t@ALL\t1\nprivate:*\t@ALL\t0\nprivate:*\t@staff\t4\n%USER%:*\t@ALL\t0\n"
        );
        $r = $this->cli(['access']);
        $lines = explode("\n", trim($r['out']));
        $this->assertSame(['@ALL', '@admin', '@staff', '@user'], preg_split('/\s+/', trim($lines[0])));
        $byScope = [];
        foreach ($lines as $line) {
            if (preg_match('/^(\S+)\s+(none|read|edit|create|upload|delete|admin)\b/', $line, $m)) {
                $byScope[$m[1]] = $line;
            }
        }
        $this->assertMatchesRegularExpression('/^\*\s+read\s+admin\s+read\s+read\s*$/', $byScope['*'] ?? '');
        $this->assertMatchesRegularExpression(
            '/^private:\*\s+none\s+admin\s+create\s+none\s*$/',
            $byScope['private:*'] ?? ''
        );
        $this->assertStringContainsString("per-user rule: %USER%:* @ALL 0", $r['out']);
    }

    public function testAccessWithoutRules(): void
    {
        global $config_cascade;
        file_put_contents($config_cascade['acl']['default'], '');
        $r = $this->cli(['access']);
        $rows = explode("\n", trim($r['out']));
        $this->assertSame(['@ALL', '@admin', '@user'], preg_split('/\s+/', trim($rows[0])));
        $this->assertSame(['*', 'none', 'admin', 'none'], preg_split('/\s+/', trim($rows[1])));
        $this->assertStringNotContainsString('per-user rule', $r['out']);
    }

    public function testIntegrityOutsideAReleaseIsFatal(): void
    {
        // a folder without a VERSION file, whichever checkout runs the tests (a release has one)
        $root = TMP_DIR . '/norelease_' . uniqid();
        mkdir($root);
        $r = $this->cli(['integrity'], fn() => new Integrity($root));
        $this->assertStringContainsString('Not a release', (string)$r['fatal']);
    }

    public function testIntegrityClean(): void
    {
        $r = $this->cli(['integrity'], fn() => $this->fakeIntegrity([]));
        $this->assertNull($r['code']);
        $this->assertContains('7 files match release 2099-01-01a', $r['log']);
    }

    public function testIntegrityDifferencesExitWithTwo(): void
    {
        $r = $this->cli(['integrity'], fn() => $this->fakeIntegrity([
            'unexpected' => ['evil.php'], 'modified' => ['doku.php'], 'missing' => ['inc/common.php'],
        ]));
        $this->assertSame(2, $r['code']);
        $this->assertContains('unknown PHP file: evil.php', $r['log']);
        $this->assertContains('modified: doku.php', $r['log']);
        $this->assertContains('missing: inc/common.php', $r['log']);
        $this->assertNotContains('7 files match release 2099-01-01a', $r['log']);
    }

    /**
     * @param array<string, list<string>> $result
     */
    protected function fakeIntegrity(array $result): Integrity
    {
        return new class ($result) extends Integrity {
            /** @param array<string, list<string>> $found */
            public function __construct(protected array $found)
            {
            }

            public function run(): array
            {
                return [
                    'version' => '2099-01-01a',
                    'time' => 0,
                    'checked' => 7,
                    'modified' => $this->found['modified'] ?? [],
                    'missing' => $this->found['missing'] ?? [],
                    'unexpected' => $this->found['unexpected'] ?? [],
                ];
            }
        };
    }

    public function testAlertTestWithoutChannelIsFatal(): void
    {
        $r = $this->cli(['alert-test']);
        $this->assertStringContainsString('No alert_mail', (string)$r['fatal']);
        $this->assertSame([], $this->entries());
    }

    public function testAlertTestMailFailureIsFatalButAudited(): void
    {
        global $conf;
        $conf['plugin']['security']['alert_mail'] = 'admin@example.com';
        $this->mailResult(false);
        $r = $this->cli(['alert-test']);
        $this->assertStringContainsString('Nothing was sent', (string)$r['fatal']);
        $this->assertSame('alert_test', $this->entries()[0]['event']);
    }

    public function testAlertTestSendsMail(): void
    {
        global $conf;
        $conf['plugin']['security']['alert_mail'] = 'admin@example.com';
        $sent = $this->mailResult(true);
        $r = $this->cli(['alert-test']);
        $this->assertNull($r['fatal']);
        $this->assertContains('Sent via mail', $r['log']);
        $this->assertSame('admin@example.com', $sent->to);
        $this->assertStringStartsWith('[' . $conf['title'] . ']', (string)$sent->subject);
        $entry = $this->entries()[0];
        $this->assertSame('alert_test', $entry['event']);
        $this->assertSame('info', $entry['result']);
        $this->assertSame('command line', $entry['via']);
    }

    /**
     * Make \Mailer::send() succeed or fail without a mail system
     *
     * @return object{to: ?string, subject: ?string}
     */
    protected function mailResult(bool $success)
    {
        global $EVENT_HANDLER;
        $spy = new class {
            public ?string $to = null;
            public ?string $subject = null;
            public bool $success = false;

            public function handle(\dokuwiki\Extension\Event $event): void
            {
                $this->to = $event->data['to'];
                $this->subject = $event->data['subject'];
                $event->data['success'] = $this->success;
                $event->preventDefault();
            }
        };
        $spy->success = $success;
        $EVENT_HANDLER->register_hook('MAIL_MESSAGE_SEND', 'BEFORE', $spy, 'handle');
        return $spy;
    }

    /**
     * @param array<string, mixed> $fields
     */
    protected function seed(string $event, string $result, array $fields): void
    {
        (new AuditLog())->write($event, $result, $fields);
    }

    public function testLogShowsNewestFirstAndFilters(): void
    {
        $this->seed('login', 'success', ['user' => 'alice', 'via' => 'form', 'ip' => '10.0.0.1']);
        $this->seed('login', 'failure', [
            'user' => 'bob', 'via' => 'form', 'ip' => '10.0.0.2', 'detail' => ['why' => 'password'],
        ]);
        $this->seed('page_deleted', 'info', ['user' => 'alice']);

        $r = $this->cli(['log']);
        $lines = explode("\n", trim($r['out']));
        $this->assertCount(3, $lines);
        $this->assertStringContainsString('page_deleted', $lines[0], 'newest first');
        $this->assertStringContainsString('{"why":"password"}', $lines[1]);
        $this->assertMatchesRegularExpression('/login\s+success\s+alice\s+form\s/', $lines[2]);
        $this->assertMatchesRegularExpression('/page_deleted\s+info\s+alice\s+-\s/', $lines[0], 'empty via is a dash');

        $r = $this->cli(['log', '--event', 'login']);
        $this->assertSame(2, substr_count($r['out'], "\n"));
        $this->assertStringNotContainsString('page_deleted', $r['out']);

        $r = $this->cli(['log', '--user', 'BOB']);
        $this->assertSame(1, substr_count($r['out'], "\n"));
        $this->assertStringContainsString('bob', $r['out']);

        $r = $this->cli(['log', '--result', 'success']);
        $this->assertSame(1, substr_count($r['out'], "\n"));

        $r = $this->cli(['log', '--search', 'password']);
        $this->assertSame(1, substr_count($r['out'], "\n"));

        $r = $this->cli(['log', '--limit', '2']);
        $this->assertSame(2, substr_count($r['out'], "\n"));

        $r = $this->cli(['log', '--limit', '0']);
        $this->assertSame(1, substr_count($r['out'], "\n"), 'at least one entry');

        $today = gmdate('Y-m-d');
        $r = $this->cli(['log', '--from', $today, '--to', $today]);
        $this->assertSame(3, substr_count($r['out'], "\n"));
        $r = $this->cli(['log', '--from', '2999-01-01']);
        $this->assertSame('', $r['out']);
        $r = $this->cli(['log', '--to', '2000-01-01']);
        $this->assertSame('', $r['out']);
    }

    public function testLogJson(): void
    {
        $this->seed('login', 'success', ['user' => 'alice', 'detail' => ['path' => 'a/b', 'name' => 'Zoë']]);
        $r = $this->cli(['log', '--json']);
        $lines = explode("\n", trim($r['out']));
        $this->assertCount(1, $lines);
        $this->assertStringContainsString('"path":"a/b"', $lines[0], 'slashes stay as they are');
        $this->assertStringContainsString('Zoë', $lines[0], 'unicode stays as it is');
        $entry = json_decode($lines[0], true);
        $this->assertSame('login', $entry['event']);
        $this->assertSame('alice', $entry['user']);
    }

    public function testVerifyIntactChain(): void
    {
        $this->seed('login', 'success', ['user' => 'a']);
        $this->seed('login', 'success', ['user' => 'b']);
        $this->seed('login', 'success', ['user' => 'c']);
        $r = $this->cli(['verify']);
        $this->assertNull($r['code']);
        $this->assertContains('2 entries verified', $r['log']);
    }

    public function testVerifyFindsTampering(): void
    {
        $this->seed('login', 'success', ['user' => 'a']);
        $this->seed('login', 'success', ['user' => 'b']);
        $this->seed('login', 'success', ['user' => 'c']);
        [$file, $lines] = $this->dayFile();
        unset($lines[1]); // remove the middle entry
        file_put_contents($file, implode("\n", $lines) . "\n");
        $r = $this->cli(['verify']);
        $this->assertSame(1, $r['code']);
        $this->assertMatchesRegularExpression(
            '/\.jsonl line 2: doesn\'t follow the entry before it/',
            implode("\n", $r['log'])
        );
    }

    public function testVerifyMentionsPrunedStart(): void
    {
        $this->seed('login', 'success', ['user' => 'a']);
        $this->seed('login', 'success', ['user' => 'b']);
        [$file, $lines] = $this->dayFile();
        file_put_contents($file, $lines[1] . "\n");
        $r = $this->cli(['verify']);
        $this->assertNull($r['code']);
        $this->assertStringContainsString('older entries pruned', implode("\n", $r['log']));
    }

    public function testPruneDeletesOldDays(): void
    {
        global $conf;
        $conf['plugin']['security']['audit_retention'] = 30;
        file_put_contents($this->dir . '/2001-01-01.jsonl', "{}\n");
        $this->seed('login', 'success', ['user' => 'a']);
        $r = $this->cli(['prune']);
        $this->assertContains('1 day files deleted', $r['log']);
        $this->assertFileDoesNotExist($this->dir . '/2001-01-01.jsonl');
        $this->assertCount(1, $this->entries());
    }

    public function testPruneKeepsEverythingWithoutRetention(): void
    {
        global $conf;
        $conf['plugin']['security']['audit_retention'] = 0;
        file_put_contents($this->dir . '/2001-01-01.jsonl', "{}\n");
        $r = $this->cli(['prune']);
        $this->assertContains('0 day files deleted', $r['log']);
        $this->assertFileExists($this->dir . '/2001-01-01.jsonl');
        unlink($this->dir . '/2001-01-01.jsonl');
    }

    public function testWatchRecordsConfigChanges(): void
    {
        global $config_cascade;
        $first = $this->cli(['watch']);
        $this->assertCount(1, array_filter($first['log'], fn($m) => str_ends_with($m, ' change(s) recorded')));
        $entries = array_filter($this->entries(), fn($e) => $e['event'] === 'config_changed');
        $before = count($entries);

        file_put_contents($config_cascade['acl']['default'], "*\t@ALL\t8\n");
        $second = $this->cli(['watch']);
        $after = array_filter($this->entries(), fn($e) => $e['event'] === 'config_changed');
        $this->assertGreaterThan($before, count($after));
        $new = array_values($after)[count($after) - 1];
        $this->assertSame('command line', $new['via']);
        $this->assertSame('info', $new['result']);
        $this->assertNotEmpty($new['detail']);
        $this->assertContains(count($after) - $before . ' change(s) recorded', $second['log']);

        $third = $this->cli(['watch']);
        $this->assertContains('0 change(s) recorded', $third['log']);
    }

    public function testSecretsWithNoneConfigured(): void
    {
        $r = $this->cli(['secrets']);
        $this->assertNull($r['code']);
        $this->assertContains('Secrets folder: ' . $this->secrets, $r['log']);
        $this->assertStringContainsString('No secrets files', implode("\n", $r['log']));
    }

    public function testSecretsMissingFolderIsSaid(): void
    {
        global $conf;
        $conf['plugin']['security']['secrets_dir'] = $this->secrets . '/gone';
        $r = $this->cli(['secrets']);
        $this->assertContains('Secrets folder: ' . $this->secrets . "/gone (doesn't exist)", $r['log']);
    }

    public function testSecretsShowsSourceNeverValue(): void
    {
        file_put_contents($this->secrets . '/example.apitoken', 'sup3r-secret');
        chmod($this->secrets . '/example.apitoken', 0600);
        $r = $this->cli(['secrets']);
        $text = implode("\n", $r['log']);
        $this->assertNull($r['code']);
        $this->assertStringContainsString('example.apitoken: from file', $text);
        $this->assertStringNotContainsString('sup3r-secret', $text . $r['out']);
    }

    public function testSecretsNamedButNotSet(): void
    {
        $r = $this->cli(['secrets', 'example.apitoken']);
        $text = implode("\n", $r['log']);
        $this->assertNull($r['code'], 'not set is a warning, not a failure');
        $this->assertStringContainsString('example.apitoken: not set (env DOKUWIKI_EXAMPLE_APITOKEN, file ', $text);
    }

    public function testSecretsLoosePermissionsExitWithOne(): void
    {
        file_put_contents($this->secrets . '/example.apitoken', 'x');
        chmod($this->secrets . '/example.apitoken', 0644);
        $r = $this->cli(['secrets', 'example.apitoken']);
        $this->assertSame(1, $r['code']);
        $this->assertStringContainsString('  example.apitoken: ', implode("\n", $r['log']));
    }

    public function testSecretsBadNameExitsWithOne(): void
    {
        $r = $this->cli(['secrets', 'Bad Name']);
        $this->assertSame(1, $r['code']);
        $this->assertStringContainsString('Secret names look like plugin.setting', implode("\n", $r['log']));
    }
}
