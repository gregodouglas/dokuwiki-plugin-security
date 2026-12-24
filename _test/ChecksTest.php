<?php

namespace dokuwiki\plugin\security\test;

use dokuwiki\plugin\security\AuditLog;
use dokuwiki\plugin\security\Check\Accounts;
use dokuwiki\plugin\security\Check\Extensions;
use dokuwiki\plugin\security\Check\Files;
use dokuwiki\plugin\security\Finding;
use dokuwiki\plugin\security\Integrity;
use dokuwiki\plugin\security\Throttle;
use DokuWikiTest;
use splitbrain\PHPArchive\Tar;

/**
 * Groups of the security check that need a particular wiki: accounts, extensions, files
 *
 * @group plugin_security
 * @group plugins
 */
class ChecksTest extends DokuWikiTest
{
    /** @var string[] */
    protected $pluginsEnabled = ['security', 'extension'];

    protected string $users;
    protected string $usersBackup = '';

    public function setUp(): void
    {
        global $conf, $auth;
        parent::setUp();
        $conf['useacl'] = 1;
        $conf['authtype'] = 'authplain';
        $conf['superuser'] = 'boss';
        $auth = null;
        $this->users = DOKU_CONF . 'users.auth.php';
        $this->usersBackup = (string)file_get_contents($this->users);
        foreach (glob(AuditLog::defaultDir() . '/*.jsonl') ?: [] as $file) unlink($file);
    }

    public function tearDown(): void
    {
        global $auth;
        file_put_contents($this->users, $this->usersBackup);
        $auth = null;
        parent::tearDown();
    }

    protected function plugin(): \helper_plugin_security
    {
        $plugin = plugin_load('helper', 'security');
        if (!$plugin instanceof \helper_plugin_security) $this->fail('The security plugin is not loaded');
        return $plugin;
    }

    /**
     * @param list<string> $lines users.auth.php lines
     */
    protected function users(array $lines): void
    {
        global $auth;
        file_put_contents($this->users, implode("\n", $lines) . "\n");
        $auth = null; // the backend reads the file once
    }

    /**
     * @param Finding[] $findings
     * @return array<string, Finding>
     */
    protected function byId(array $findings): array
    {
        $out = [];
        foreach ($findings as $f) $out[$f->id] = $f;
        return $out;
    }

    /**
     * An audit file of an earlier day
     *
     * @param array<string, mixed> $entry
     */
    protected function oldDay(int $daysAgo, array $entry): void
    {
        $time = time() - $daysAgo * 86400;
        $line = json_encode(['time' => gmdate('Y-m-d\TH:i:s\Z', $time)] + $entry);
        io_saveFile(AuditLog::defaultDir() . '/' . gmdate('Y-m-d', $time) . '.jsonl', $line . "\n");
    }

    // region accounts

    public function testAccountsNeedAUserBackend(): void
    {
        global $conf;
        $conf['useacl'] = 0;
        $f = (new Accounts($this->plugin()))->findings();
        $this->assertCount(1, $f);
        $this->assertSame('acct.list', $f[0]->id);
        $this->assertSame(Finding::INFO, $f[0]->status);
    }

    public function testAccountsListAdminsAndMissingMail(): void
    {
        $this->users([
            'boss:x:The Boss:boss@example.com:admin',
            'nomail:x:No Mail::user',
            'blank:x:Blank:  :user',
            'ann:x:Ann:ann@example.com:user',
        ]);
        $f = $this->byId((new Accounts($this->plugin()))->findings());

        $this->assertSame('boss', $f['acct.admins']->current, 'only the superuser is an admin');
        $this->assertSame(Finding::INFO, $f['acct.admins']->status);
        $this->assertFalse($f['acct.admins']->fixable);
        $this->assertStringContainsString('boss', $f['acct.admins']->note, 'names the superuser setting');

        $this->assertSame('blank, nomail', $f['acct.nomail']->current);
        $this->assertSame(Finding::WARN, $f['acct.nomail']->status);
    }

    public function testNoMailFindingOnlyWhenSomeoneLacksIt(): void
    {
        $this->users(['boss:x:The Boss:boss@example.com:admin']);
        $f = $this->byId((new Accounts($this->plugin()))->findings());
        $this->assertArrayNotHasKey('acct.nomail', $f);
    }

    public function testManyAdminsAreAWarning(): void
    {
        global $conf;
        $conf['superuser'] = '@admin';
        $this->users([
            'a1:x:A:a1@example.com:admin',
            'a2:x:A:a2@example.com:admin',
            'a3:x:A:a3@example.com:admin',
            'a4:x:A:a4@example.com:admin',
            'u1:x:U:u1@example.com:user',
        ]);
        $f = $this->byId((new Accounts($this->plugin()))->findings());
        $this->assertSame('a1, a2, a3, a4', $f['acct.admins']->current);
        $this->assertSame(Finding::WARN, $f['acct.admins']->status);
    }

    public function testThreeAdminsAreFine(): void
    {
        global $conf;
        $conf['superuser'] = '@admin';
        $this->users(['a1:x:A:a1@example.com:admin', 'a2:x:A:a2@example.com:admin', 'a3:x:A:a3@example.com:admin']);
        $f = $this->byId((new Accounts($this->plugin()))->findings());
        $this->assertSame('a1, a2, a3', $f['acct.admins']->current);
        $this->assertSame(Finding::INFO, $f['acct.admins']->status);
    }

    public function testNoAdminsIsSaid(): void
    {
        global $conf;
        $conf['superuser'] = 'nobody';
        $this->users(['ann:x:Ann:ann@example.com:user']);
        $f = $this->byId((new Accounts($this->plugin()))->findings());
        $this->assertSame($this->plugin()->getLang('val_none'), $f['acct.admins']->current);
    }

    public function testStaleAccountsNeedALongEnoughLog(): void
    {
        $this->users(['ann:x:Ann:ann@example.com:user']);
        // no log at all
        $f = $this->byId((new Accounts($this->plugin()))->findings());
        $this->assertSame(Finding::INFO, $f['acct.stale']->status);
        $this->assertStringContainsString('-', $f['acct.stale']->current);

        // a log of two weeks isn't long enough to call anyone stale
        $this->oldDay(14, ['event' => 'login', 'result' => 'success', 'user' => 'ann']);
        $f = $this->byId((new Accounts($this->plugin()))->findings());
        $this->assertSame(Finding::INFO, $f['acct.stale']->status);
        $this->assertStringContainsString(gmdate('Y-m-d', time() - 14 * 86400), $f['acct.stale']->current);
    }

    public function testStaleAccountsAreListedWithTheirLastLogin(): void
    {
        $this->users([
            'ann:x:Ann:ann@example.com:user',
            'old:x:Old:old@example.com:user',
            'never:x:Never:never@example.com:user',
        ]);
        $this->oldDay(300, ['event' => 'login', 'result' => 'failure', 'user' => 'ann']);
        $this->oldDay(250, ['event' => 'login', 'result' => 'success', 'user' => 'old']);
        $this->oldDay(1, ['event' => 'login', 'result' => 'success', 'user' => 'ann']);
        $f = $this->byId((new Accounts($this->plugin()))->findings());
        $stale = $f['acct.stale'];
        $this->assertSame(Finding::WARN, $stale->status);
        $this->assertSame('never, old (' . gmdate('Y-m-d', time() - 250 * 86400) . ')', $stale->current);
        $this->assertStringContainsString('180', $stale->note);
    }

    public function testNobodyStaleIsOk(): void
    {
        $this->users(['ann:x:Ann:ann@example.com:user']);
        $this->oldDay(300, ['event' => 'page_deleted', 'result' => 'success', 'user' => 'ann']);
        $this->oldDay(2, ['event' => 'api_token_login', 'result' => 'success', 'user' => 'ann']);
        $f = $this->byId((new Accounts($this->plugin()))->findings());
        $this->assertSame(Finding::OK, $f['acct.stale']->status);
    }

    public function testStaleCheckIsSkippedWithoutTheAuditLog(): void
    {
        global $conf;
        $conf['plugin']['security']['audit'] = 0;
        $this->users(['ann:x:Ann:ann@example.com:user']);
        $this->assertArrayNotHasKey('acct.stale', $this->byId((new Accounts($this->plugin()))->findings()));
    }

    // endregion
    // region extensions

    public function testExtensionsNotCheckedOffline(): void
    {
        $f = (new Extensions($this->plugin(), false, function () {
            $this->fail('looked up while offline');
        }))->findings();
        $this->assertCount(1, $f);
        $this->assertSame('ext.updates', $f[0]->id);
        $this->assertSame(Finding::INFO, $f[0]->status);
    }

    public function testExtensionLookupFailureIsReportedNotThrown(): void
    {
        $f = (new Extensions($this->plugin(), true, function () {
            throw new \RuntimeException('dokuwiki.org said no');
        }))->findings();
        $this->assertCount(1, $f);
        $this->assertSame('ext.updates', $f[0]->id);
        $this->assertSame(Finding::INFO, $f[0]->status);
        $this->assertSame('dokuwiki.org said no', $f[0]->note);
    }

    public function testExtensionFindings(): void
    {
        $f = $this->byId((new Extensions($this->plugin(), true, fn() => [
            ['bad: CVE-1'], ['one', 'two'], ['adv: use https'],
        ]))->findings());
        $this->assertSame(Finding::ERROR, $f['ext.security']->status);
        $this->assertSame('bad: CVE-1', $f['ext.security']->current);
        $this->assertSame(Finding::WARN, $f['ext.warnings']->status);
        $this->assertSame('adv: use https', $f['ext.warnings']->current);
        $this->assertSame(Finding::WARN, $f['ext.updates']->status);
        $this->assertSame('one, two', $f['ext.updates']->current);

        $f = $this->byId((new Extensions($this->plugin(), true, fn() => [[], [], []]))->findings());
        $this->assertSame(Finding::OK, $f['ext.security']->status);
        $this->assertSame(Finding::OK, $f['ext.updates']->status);
        $this->assertArrayNotHasKey('ext.warnings', $f);
        $this->assertSame('', $f['ext.security']->note);
    }

    // endregion
    // region files

    protected string $site = '';

    /**
     * The files check, comparing with a release of its own
     *
     * @param array<string, string> $release files of the release
     * @param array<string, string> $installed files of the installation
     * @param int $downloads
     */
    protected function files(array $release, array $installed, int &$downloads = 0): Files
    {
        global $conf;
        $this->site = TMP_DIR . '/filesite_' . uniqid();
        foreach ($installed as $path => $content) io_saveFile("$this->site/$path", $content);
        io_rmdir($conf['cachedir'] . '/security-integrity', true);
        @unlink(AuditLog::defaultDir() . '/.watch/integrity.json');
        $integrity = new Integrity($this->site, function (string $url, string $target) use ($release, &$downloads) {
            $downloads++;
            $tar = new Tar();
            $tar->create($target);
            foreach ($release as $path => $content) $tar->addData("dokuwiki-2099-01-01a/$path", $content);
            $tar->close();
        });
        return new class ($this->plugin(), $integrity) extends Files {
            public function __construct(\dokuwiki\Extension\PluginInterface $plugin, protected Integrity $fake)
            {
                parent::__construct($plugin);
            }

            protected function integrity(): Integrity
            {
                return $this->fake;
            }
        };
    }

    protected function row(Files $files): Finding
    {
        $row = (new \ReflectionMethod($files, 'integrityFinding'))->invoke($files);
        $this->assertInstanceOf(Finding::class, $row);
        return $row;
    }

    public function testIntegrityOfADevelopmentCheckout(): void
    {
        $files = $this->files([], ['doku.php' => 'x']);
        $row = $this->row($files);
        $this->assertSame('file.integrity', $row->id);
        $this->assertSame(Finding::INFO, $row->status);
        $this->assertFalse($row->fixable);
    }

    public function testIntegrityNotCheckedYet(): void
    {
        $files = $this->files(['VERSION' => '2099-01-01a'], ['VERSION' => '2099-01-01a']);
        $row = $this->row($files);
        $this->assertSame(Finding::INFO, $row->status);
        $this->assertTrue($row->fixable, 'Check now is offered');
        $this->assertNotSame('', $row->note);
    }

    public function testIntegrityCleanThenModified(): void
    {
        $release = ['VERSION' => '2099-01-01a', 'doku.php' => '<?php // doku', 'inc/a.php' => '<?php // a'];
        $files = $this->files($release, $release);
        $summary = $files->runIntegrity();
        $this->assertStringContainsString(
            '2099-01-01a: 3 files compared; 0 unexpected, 0 modified, 0 missing',
            $summary
        );
        $row = $this->row($files);
        $this->assertSame(Finding::OK, $row->status);
        $this->assertTrue($row->fixable, 'can always be run again');
        $this->assertSame('', $row->note);
        $this->assertStringContainsString('2099-01-01a', $row->current);
        $this->assertStringContainsString(gmdate('Y-m-d'), $row->current);

        file_put_contents("$this->site/doku.php", '<?php // changed');
        unlink("$this->site/inc/a.php");
        file_put_contents("$this->site/evil.php", '<?php // evil');
        $this->assertStringContainsString('1 unexpected, 1 modified, 1 missing', $files->runIntegrity());
        $row = $this->row($files);
        $this->assertSame(Finding::ERROR, $row->status, 'an unknown PHP file is the worst');
        $this->assertStringContainsString('evil.php', $row->current);
        $this->assertStringContainsString('doku.php', $row->current);
        $this->assertStringContainsString('inc/a.php', $row->current);
        $this->assertNotSame('', $row->note);

        unlink("$this->site/evil.php");
        $files->runIntegrity();
        $this->assertSame(Finding::WARN, $this->row($files)->status, 'modified or missing: a warning');
    }

    public function testIntegrityResultOfAnOldVersionCountsAsNotChecked(): void
    {
        $release = ['VERSION' => '2099-01-01a', 'doku.php' => 'x'];
        $files = $this->files($release, $release);
        $files->runIntegrity();
        $state = AuditLog::defaultDir() . '/.watch/integrity.json';
        $saved = json_decode((string)file_get_contents($state), true);
        $this->assertIsArray($saved);
        $saved['version'] = '2000-01-01a';
        file_put_contents($state, json_encode($saved));
        $row = $this->row($files);
        $this->assertSame(Finding::INFO, $row->status);
        $this->assertTrue($row->fixable);
    }

    public function testAnOldIntegrityResultSaysHowOldItIs(): void
    {
        $release = ['VERSION' => '2099-01-01a', 'doku.php' => 'x'];
        $files = $this->files($release, $release);
        $files->runIntegrity();
        $state = AuditLog::defaultDir() . '/.watch/integrity.json';
        $saved = json_decode((string)file_get_contents($state), true);
        $this->assertIsArray($saved);
        $saved['time'] = time() - 12 * 86400;
        file_put_contents($state, json_encode($saved));
        $row = $this->row($files);
        $this->assertSame(Finding::INFO, $row->status, 'clean but stale: not "ok"');
        $this->assertStringContainsString('12', $row->note);

        $saved['unexpected'] = ['x.php'];
        file_put_contents($state, json_encode($saved));
        $row = $this->row($files);
        $this->assertSame(Finding::ERROR, $row->status, 'a stale finding stays an error');
        $this->assertStringContainsString('12', $row->note);
    }

    public function testFixPermissionsClosesOpenFiles(): void
    {
        global $conf;
        $salt = $conf['metadir'] . '/_htcookiesalt2';
        io_saveFile($salt, 'secret');
        chmod($salt, 0666);
        $local = DOKU_CONF . 'local.php';
        $before = fileperms($local) & 0o777;
        chmod($local, 0644);
        try {
            $done = (new Files($this->plugin()))->fixPermissions();
            clearstatcache();
            $this->assertSame(0o660, fileperms($salt) & 0o777, 'rw for owner and group stay');
            $this->assertSame(0o640, fileperms($local) & 0o777);
            $this->assertStringStartsWith('chmod o-rwx ', $done);
            $this->assertStringContainsString('_htcookiesalt2', $done);
            $this->assertStringContainsString('conf/local.php', $done);
            $this->assertSame('chmod o-rwx ', (new Files($this->plugin()))->fixPermissions(), 'nothing left to do');
        } finally {
            chmod($local, $before);
        }
    }

    public function testFixPermissionsRefusesForeignFiles(): void
    {
        global $conf;
        if (!function_exists('posix_geteuid') || posix_geteuid() !== 0) {
            $this->markTestSkipped('needs root to hand a file to someone else');
        }
        $salt = $conf['metadir'] . '/_htcookiesalt2';
        io_saveFile($salt, 'secret');
        chmod($salt, 0666);
        chown($salt, 12345);
        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage('not owned by the site user');
        (new Files($this->plugin()))->fixPermissions();
    }

    public function testLogFoldersMustBeWritable(): void
    {
        global $conf;
        $files = new class ($this->plugin()) extends Files {
            public function row(): Finding
            {
                return $this->logWritableFinding();
            }
        };
        $row = $files->row();
        $this->assertSame(Finding::OK, $row->status);
        $this->assertSame('', $row->note);

        // a file where the throttle's folder should be
        $dir = Throttle::defaultDir();
        io_rmdir($dir, true);
        io_mkdir_p(dirname($dir));
        file_put_contents($dir, 'in the way');
        try {
            $row = $files->row();
        } finally {
            unlink($dir);
        }
        $this->assertSame(Finding::ERROR, $row->status);
        $this->assertStringContainsString('security-throttle', $row->current);
        $this->assertNotSame('', $row->note);

        // with throttling and the audit log off nothing is needed
        $conf['plugin']['security']['audit'] = 0;
        $conf['plugin']['security']['throttle_ip'] = 0;
        $conf['plugin']['security']['throttle_user'] = 0;
        file_put_contents($dir, 'in the way');
        try {
            $this->assertSame(Finding::OK, $files->row()->status);
        } finally {
            unlink($dir);
        }
    }

    // endregion
}
