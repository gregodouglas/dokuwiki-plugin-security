<?php

namespace dokuwiki\plugin\security\test;

use dokuwiki\plugin\security\AuditLog;
use dokuwiki\plugin\security\Integrity;
use DokuWikiTest;
use splitbrain\PHPArchive\Tar;

/**
 * Core files against the release
 *
 * @group plugin_security
 * @group plugins
 */
class IntegrityTest extends DokuWikiTest
{
    /** @var string[] */
    protected $pluginsEnabled = ['security'];

    /** @var array<string, string> release files: path => content */
    protected const RELEASE = [
        'VERSION' => '2099-01-01a "Test"',
        'doku.php' => '<?php // doku',
        'install.php' => '<?php // installer',
        'inc/common.php' => '<?php // common',
        'lib/plugins/config/admin.php' => '<?php // config',
        'lib/images/logo.png' => 'png',
        'conf/dokuwiki.php' => '<?php // defaults',
    ];

    protected string $site;
    protected int $downloads = 0;

    public function setUp(): void
    {
        global $conf;
        parent::setUp();
        $this->site = TMP_DIR . '/integrity_' . uniqid();
        foreach (self::RELEASE as $path => $content) io_saveFile("$this->site/$path", $content);
        io_rmdir($conf['cachedir'] . '/security-integrity', true);
        @unlink(AuditLog::defaultDir() . '/.watch/integrity.json');
        foreach (glob(AuditLog::defaultDir() . '/*.jsonl') ?: [] as $file) unlink($file);
        $this->downloads = 0;
    }

    protected function integrity(): Integrity
    {
        return new Integrity($this->site, function (string $url, string $target) {
            $this->downloads++;
            $this->assertStringContainsString('dokuwiki-2099-01-01a.tgz', $url);
            $tar = new Tar();
            $tar->create($target);
            foreach (self::RELEASE as $path => $content) $tar->addData("dokuwiki-2099-01-01a/$path", $content);
            $tar->close();
        });
    }

    public function testCleanInstall(): void
    {
        $r = $this->integrity()->check();
        $this->assertSame('2099-01-01a', $r['version']);
        $this->assertSame([], $r['modified']);
        $this->assertSame([], $r['missing']);
        $this->assertSame([], $r['unexpected']);
        $this->integrity()->check();
        $this->assertSame(1, $this->downloads, 'the release is downloaded once per version');
    }

    public function testFindsChanges(): void
    {
        file_put_contents("$this->site/inc/common.php", '<?php // patched');
        unlink("$this->site/install.php");                             // removed on purpose: fine
        unlink("$this->site/lib/images/logo.png");
        io_saveFile("$this->site/inc/.cache/x.php", '<?php');          // hidden folder
        io_saveFile("$this->site/lib/images/a.phtml", '<?php');        // not a .php extension
        io_saveFile("$this->site/lib/plugins/myplugin/action.php", '<?php'); // not bundled: not ours to judge
        io_saveFile("$this->site/conf/local.php", '<?php');            // conf/ is yours
        io_saveFile("$this->site/lib/images/readme.txt", 'text');      // not code

        $r = $this->integrity()->check();
        $this->assertSame(['inc/common.php'], $r['modified']);
        $this->assertSame(['lib/images/logo.png'], $r['missing']);
        $this->assertSame(['inc/.cache/x.php', 'lib/images/a.phtml'], $r['unexpected']);
    }

    public function testRunRecordsNewFindingsOnce(): void
    {
        io_saveFile("$this->site/inc/shell.php", '<?php');
        $this->integrity()->run();
        $this->integrity()->run();
        $entries = (new AuditLog())->read(['event' => 'core_modified'])[0];
        $this->assertCount(1, $entries, 'the same finding is not recorded again');
        $this->assertSame(['inc/shell.php'], $entries[0]['detail']['unexpected']);
        $last = Integrity::lastResult();
        $this->assertNotNull($last);
        $this->assertSame(['inc/shell.php'], $last['unexpected']);
    }

    public function testDevelopmentCheckout(): void
    {
        unlink("$this->site/VERSION");
        $this->assertNull($this->integrity()->version());
        $this->expectException(\RuntimeException::class);
        $this->integrity()->check();
    }

    public function testUserIniAndHtaccessAreUnexpectedAnywhere(): void
    {
        io_saveFile("$this->site/lib/images/.user.ini", 'auto_prepend_file=/tmp/x.php');
        io_saveFile("$this->site/.htaccess", 'php_value auto_prepend_file /tmp/x.php');
        io_saveFile("$this->site/lib/images/notes.txt", 'harmless');
        $r = $this->integrity()->check();
        $this->assertContains('lib/images/.user.ini', $r['unexpected']);
        $this->assertContains('.htaccess', $r['unexpected']);
        $this->assertNotContains('lib/images/notes.txt', $r['unexpected']);
    }
}
