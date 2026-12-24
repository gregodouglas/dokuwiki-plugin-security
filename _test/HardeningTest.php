<?php

namespace dokuwiki\plugin\security\test;

use dokuwiki\plugin\security\AccessReview;
use dokuwiki\plugin\security\AuditLog;
use dokuwiki\plugin\security\Check\FolderAccess;
use dokuwiki\plugin\security\Finding;
use dokuwiki\plugin\security\Hardening;
use DokuWikiTest;

/**
 * The security check and the access review
 *
 * @group plugin_security
 * @group plugins
 */
class HardeningTest extends DokuWikiTest
{
    /** @var string[] */
    protected $pluginsEnabled = ['security', 'extension'];

    /** @var string[] URLs the probe was asked for */
    protected array $probed = [];

    public function setUp(): void
    {
        global $conf;
        parent::setUp();
        $conf['useacl'] = 1;
        $conf['superuser'] = '@admin';
        $this->probed = [];
    }

    /**
     * @return \helper_plugin_security
     */
    protected function plugin(): \helper_plugin_security
    {
        $plugin = plugin_load('helper', 'security');
        if (!$plugin instanceof \helper_plugin_security) $this->fail('The security plugin is not loaded');
        return $plugin;
    }

    /**
     * @param array<string, string> $statuses path suffix => HTTP status for the fake probe
     * @return Finding[] by ID (the last one wins for repeated IDs)
     */
    protected function check(array $statuses = []): array
    {
        $fetch = function (string $url) use ($statuses) {
            $this->probed[] = $url;
            foreach ($statuses as $suffix => $status) {
                if (str_ends_with($url, $suffix)) return $status;
            }
            return '';
        };
        $out = [];
        $hardening = new Hardening(
            $this->plugin(),
            true,
            $fetch,
            static fn() => [[], ['oldplugin'], ['backup: protect the backup namespace']]
        );
        foreach ($hardening->run() as $f) $out[$f->id] = $f;
        return $out;
    }

    public function testDefaultsAreMostlyFine(): void
    {
        $f = $this->check();
        foreach (['set.useacl', 'set.passcrypt', 'set.securecookie', 'set.allowdebug', 'set.fetchsize'] as $id) {
            $this->assertEquals(Finding::OK, $f[$id]->status, $id);
        }
        $this->assertEquals(Finding::WARN, $f['tok.maxage']->status, 'tokens never expire by default');
        $this->assertTrue($f['tok.maxage']->fixable);
    }

    public function testRiskySettings(): void
    {
        global $conf;
        $conf['passcrypt'] = 'md5';
        $conf['fetchsize'] = 2097152;
        $conf['allowdebug'] = 1;
        $conf['remote'] = 1;
        $conf['remoteuser'] = '';
        $conf['remotecors'] = '*';
        $conf['disableactions'] = '';
        $f = $this->check();
        $this->assertEquals(Finding::WARN, $f['set.passcrypt']->status);
        $this->assertEquals(Finding::WARN, $f['set.fetchsize']->status);
        $this->assertEquals(Finding::WARN, $f['set.allowdebug']->status);
        $this->assertEquals(Finding::WARN, $f['set.remote']->status, 'API for every user');
        $this->assertEquals(Finding::WARN, $f['set.remotecors']->status);
        $this->assertEquals(Finding::WARN, $f['set.register']->status);

        $conf['disableactions'] = 'register, recent';
        $conf['remoteuser'] = '@admin';
        $f = $this->check();
        $this->assertEquals(Finding::OK, $f['set.register']->status);
        $this->assertEquals(Finding::OK, $f['set.remote']->status);
    }

    public function testWebProbes(): void
    {
        global $conf;
        $conf['savedir'] = './data'; // the probe only applies to a data folder inside the web root
        $f = $this->check(['.png' => '200', 'mime.conf' => '403', 'admin.txt' => '']);
        $this->assertEquals(Finding::ERROR, $f['web.data']->status, 'data/ is served');
        $this->assertEquals(Finding::OK, $f['web.conf']->status);
        $this->assertEquals(Finding::INFO, $f['web.inc']->status, 'no answer: can\'t tell');
        $this->assertStringStartsWith(DOKU_URL, $f['web.data']->probe, 'the browser repeats the probe');
        foreach ($this->probed as $url) {
            $this->assertStringNotContainsString('users.auth', $url, 'never asks for a secret file');
        }
    }

    public function testOfflineDoesNotProbe(): void
    {
        $this->expectNotToPerformAssertions();
        (new Hardening($this->plugin(), false, function () {
            $this->fail('probed while offline');
        }))->run();
    }

    public function testOpenFilesAreReportedOnlyWhenTheFoldersAboveAreOpen(): void
    {
        global $conf;
        $salt = $conf['metadir'] . '/_htcookiesalt2';
        io_saveFile($salt, 'secret'); // tests use a fixed salt and never write the file
        chmod($salt, 0644);
        // known: no ACL keeps anyone out
        io_saveFile(
            AuditLog::defaultDir() . '/.watch/acl.json',
            json_encode(['time' => time(), 'denied' => []], JSON_THROW_ON_ERROR)
        );
        $f = $this->check();
        @unlink(AuditLog::defaultDir() . '/.watch/acl.json');
        $expected = FolderAccess::othersCanEnter(dirname($salt)) ? Finding::WARN : Finding::OK;
        $this->assertEquals($expected, $f['file.perms']->status);

        chmod($salt, 0600);
        $this->assertStringNotContainsString('_htcookiesalt2', $this->check()['file.perms']->current);
    }

    public function testOthersCanEnter(): void
    {
        $dir = TMP_DIR . '/enter_' . uniqid();
        mkdir("$dir/inner", 0755, true);
        $this->assertSame(FolderAccess::othersCanEnter(TMP_DIR), FolderAccess::othersCanEnter("$dir/inner"));
        chmod($dir, 0750);
        $this->assertFalse(FolderAccess::othersCanEnter("$dir/inner"), 'a closed folder above it');
        chmod($dir, 0755);
    }

    public function testParseAclDenials(): void
    {
        // getfacl -p --omit-header, with an ACL that keeps a group out
        $output = "user::rwx\ngroup::r-x\ngroup:site-users:---\nmask::r-x\nother::r-x\n\n"
            . "user::rwx\ngroup::r-x\ngroup:site-users:--x\nmask::r-x\nother::r-x\n\n"
            . "user::rwx\ngroup::r-x\ngroup:staff:r-x\nmask::r--\nother::r-x\n"
            . "default:group:ignored:---\n";
        $this->assertEquals(['site-users', 'staff'], FolderAccess::parseAclDenials($output), 'staff: x masked off');
        $this->assertEquals([], FolderAccess::parseAclDenials("user::rwx\ngroup::r-x\nother::r-x\n"));
    }

    public function testUnknownAclsAreNotAWarning(): void
    {
        global $conf;
        @unlink(AuditLog::defaultDir() . '/.watch/acl.json');
        // the test data folder may well be open by mode bits; without getfacl the answer is "can't tell"
        $f = $this->check();
        if ($f['file.siteroot']->status !== Finding::OK) {
            $this->assertContains($f['file.siteroot']->status, [Finding::INFO, Finding::WARN]);
        }
        // a cached command-line answer is used
        io_saveFile(
            AuditLog::defaultDir() . '/.watch/acl.json',
            json_encode(['time' => time(), 'denied' => ['site-users']], JSON_THROW_ON_ERROR)
        );
        $f = $this->check();
        if ($f['file.siteroot']->status !== Finding::OK) {
            $this->assertEquals(Finding::INFO, $f['file.siteroot']->status);
            $this->assertStringContainsString('site-users', $f['file.siteroot']->note);
        }
        @unlink(AuditLog::defaultDir() . '/.watch/acl.json');
    }

    public function testAdminsAndAccountsWithoutMail(): void
    {
        global $conf;
        $conf['superuser'] = 'testuser';
        $f = $this->check();
        $this->assertEquals('testuser', $f['acct.admins']->current);
        $this->assertEquals(Finding::WARN, $f['ext.updates']->status);
        $this->assertEquals('oldplugin', $f['ext.updates']->current);
        $this->assertEquals(Finding::OK, $f['ext.security']->status, 'advice is not a vulnerability');
        $this->assertEquals(Finding::WARN, $f['ext.warnings']->status);
    }

    public function testApplyChangesOnlyThatSetting(): void
    {
        global $config_cascade;
        $file = $config_cascade['main']['local'][0];
        $original = file_get_contents($file);
        // a local.php as the config manager writes it, with settings that differ from the defaults
        file_put_contents($file, "<?php\n\$conf['fetchsize'] = 2097152;\n\$conf['useacl'] = 1;\n"
            . "\$conf['compress'] = 0;\n\$conf['plugin']['security']['token_mask'] = 0;\n");
        try {
            $done = (new Hardening($this->plugin(), false))->apply('tok.maxage');
            (new Hardening($this->plugin(), false))->apply('set.fetchsize');
            $after = (string)file_get_contents($file);
        } finally {
            file_put_contents($file, $original);
        }
        $this->assertStringContainsString('token_maxage', $done);
        $this->assertStringContainsString("['plugin']['security']['token_maxage'] = 365", $after);
        $this->assertStringNotContainsString("['fetchsize']", $after, 'back to the default 0, so dropped');
        foreach (["['useacl'] = 1", "['compress'] = 0", "['plugin']['security']['token_mask'] = 0"] as $kept) {
            $this->assertStringContainsString($kept, $after, "$kept was changed");
        }
    }

    public function testApplyRefusesUnknownIds(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        (new Hardening($this->plugin(), false))->apply('set.useacl');
    }

    public function testLastSeen(): void
    {
        foreach (glob(AuditLog::defaultDir() . '/*.jsonl') ?: [] as $file) unlink($file);
        $log = new AuditLog();
        $log->write('login', AuditLog::SUCCESS, ['user' => 'arthur']);
        $log->write('login', AuditLog::FAILURE, ['user' => 'ford']);
        $log->write('api_token_login', AuditLog::SUCCESS, ['user' => 'zaphod']);
        [$seen, $first] = $log->lastSeen();
        $this->assertEquals(['arthur', 'zaphod'], array_keys($seen));
        $this->assertEquals(gmdate('Y-m-d'), $first);
    }

    // region access review

    /**
     * @param string[] $lines ACL lines
     */
    protected function review(array $lines): AccessReview
    {
        return new AccessReview($this->plugin(), $lines);
    }

    public function testMatrix(): void
    {
        $review = $this->review([
            '*  @ALL  1',
            '*  @user  8',
            'secret:*  @ALL  0',
            'secret:*  @user  0',
            'secret:*  @staff  16',
            'users:%USER%:*  %USER%  16',
        ]);
        $m = $review->matrix();
        $this->assertEquals(AUTH_READ, $m['*']['@ALL']);
        $this->assertEquals(AUTH_UPLOAD, $m['*']['@user']);
        $this->assertEquals(AUTH_NONE, $m['secret:*']['@ALL']);
        $this->assertEquals(AUTH_DELETE, $m['secret:*']['@staff']);
        $this->assertEquals(AUTH_ADMIN, $m['secret:*']['@admin'], 'superusers may do everything');
        $this->assertEquals(['users:%USER%:* %USER% 16'], $review->wildcards());
    }

    public function testFindingsNameOnlyWhereRightsChange(): void
    {
        global $conf;
        $conf['disableactions'] = 'register';
        $findings = [];
        foreach ($this->review(['*  @ALL  2', 'open:*  @ALL  8', 'open:sub:*  @ALL  8'])->findings() as $f) {
            $findings[$f->id] = $f;
        }
        $this->assertEquals(Finding::ERROR, $findings['acl.anon_upload']->status);
        $this->assertEquals('open:* (upload)', $findings['acl.anon_upload']->current, 'open:sub:* inherits it');
        $this->assertEquals(Finding::WARN, $findings['acl.anon_edit']->status);
        $this->assertEquals('* (edit)', $findings['acl.anon_edit']->current);
        $this->assertArrayNotHasKey('acl.register_edit', $findings, 'registration is closed');
    }

    public function testOpenRegistrationWithEditRights(): void
    {
        global $conf;
        $conf['disableactions'] = '';
        $ids = array_map(static fn($f) => $f->id, $this->review(['*  @ALL  1', '*  @user  2'])->findings());
        $this->assertContains('acl.register_edit', $ids);
    }

    public function testReviewLeavesTheRequestsAclAlone(): void
    {
        global $AUTH_ACL;
        $AUTH_ACL = ['* @ALL 1'];
        $this->review(['* @ALL 16'])->matrix();
        $this->assertEquals(['* @ALL 1'], $AUTH_ACL);
    }

    // endregion
}
