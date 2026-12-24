<?php

namespace dokuwiki\plugin\security\test;

use dokuwiki\plugin\security\AuditLog;
use dokuwiki\plugin\security\Integrity;
use DokuWikiTest;
use splitbrain\PHPArchive\Tar;

/**
 * What the integrity check compares, reports and records
 *
 * @group plugin_security
 * @group plugins
 */
class IntegrityBehaviourTest extends DokuWikiTest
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
        'lib/tpl/dokuwiki/main.php' => '<?php // template',
        'lib/images/logo.png' => 'png',
        'conf/dokuwiki.php' => '<?php // defaults',
        'data/pages/wiki/welcome.txt' => 'text',
    ];

    protected string $site;

    /** @var array<string, string> */
    protected array $release = self::RELEASE;

    protected int $downloads = 0;

    public function setUp(): void
    {
        global $conf;
        parent::setUp();
        $this->release = self::RELEASE;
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
            $tar = new Tar();
            $tar->create($target);
            foreach ($this->release as $path => $content) $tar->addData("dokuwiki-2099-01-01a/$path", $content);
            $tar->close();
        });
    }

    protected function put(string $path, string $content = '<?php'): void
    {
        io_saveFile("$this->site/$path", $content);
    }

    /** @return list<array<string, mixed>> the core_modified entries, oldest first */
    protected function audited(): array
    {
        return array_reverse((new AuditLog())->read(['event' => 'core_modified'])[0]);
    }

    // --- version

    /**
     * @return array<string, array{string, string|null}>
     */
    public static function versions(): array
    {
        return [
            'release' => ['2099-01-01a "Test"', '2099-01-01a'],
            'no letter' => ['2099-01-01', '2099-01-01'],
            'newline' => ["\n  2026-07-14d \"Mort\"\n", '2026-07-14d'],
            'text first' => ['release 2099-01-01a', null],
            'garbage' => ['development', null],
            'empty' => ['', null],
        ];
    }

    /**
     * @dataProvider versions
     */
    public function testVersionIsReadFromTheStartOfTheFile(string $content, ?string $expected): void
    {
        file_put_contents("$this->site/VERSION", $content);
        $this->assertSame($expected, $this->integrity()->version());
    }

    public function testTheDefaultRootIsThisInstallation(): void
    {
        $this->assertSame(is_file(DOKU_INC . 'VERSION'), (new Integrity())->version() !== null);
    }

    // --- check

    public function testTheResultDescribesTheComparison(): void
    {
        $result = $this->integrity()->check();
        $this->assertSame('2099-01-01a', $result['version']);
        $this->assertSame(count(self::RELEASE), $result['checked']);
        $this->assertEqualsWithDelta(time(), $result['time'], 5);
        $this->assertSame(['version', 'time', 'checked', 'modified', 'missing', 'unexpected'], array_keys($result));
    }

    public function testConfAndDataAndTheInstallerAreNotCompared(): void
    {
        $this->put('conf/dokuwiki.php', '<?php // changed');
        unlink("$this->site/data/pages/wiki/welcome.txt");
        $this->put('install.php', '<?php // something else');
        $result = $this->integrity()->check();
        $this->assertSame([], $result['modified']);
        $this->assertSame([], $result['missing']);
    }

    public function testModifiedAndMissingFilesAreListedByPath(): void
    {
        $this->put('doku.php', '<?php // patched');
        $this->put('inc/common.php', '<?php // patched');
        unlink("$this->site/lib/images/logo.png");
        unlink("$this->site/lib/plugins/config/admin.php");
        $result = $this->integrity()->check();
        $this->assertEqualsCanonicalizing(['doku.php', 'inc/common.php'], $result['modified']);
        $this->assertEqualsCanonicalizing(['lib/images/logo.png', 'lib/plugins/config/admin.php'], $result['missing']);
        $this->assertSame([], $result['unexpected']);
    }

    public function testFilesInsideBundledExtensionsAreJudgedAtAnyDepth(): void
    {
        $this->put('lib/plugins/config/evil.php');
        $this->put('lib/plugins/config/sub/deeper/evil.php');
        $this->put('lib/tpl/dokuwiki/evil.php');
        $this->put('lib/tpl/dokuwiki/sub/evil.php');
        // the same names in extensions that are not bundled are not ours to judge
        $this->put('lib/plugins/mine/evil.php');
        $this->put('lib/tpl/mine/evil.php');
        // a template is not a plugin of the same name, and the other way round
        $this->put('lib/tpl/config/evil.php');
        $this->put('lib/plugins/dokuwiki/evil.php');
        $this->assertSame(
            [
                'lib/plugins/config/evil.php',
                'lib/plugins/config/sub/deeper/evil.php',
                'lib/tpl/dokuwiki/evil.php',
                'lib/tpl/dokuwiki/sub/evil.php',
            ],
            $this->integrity()->check()['unexpected']
        );
    }

    public function testLooseFilesInThePluginFolderItselfAreFlagged(): void
    {
        $this->put('lib/plugins/stray.php');
        $this->put('lib/tpl/stray.php');
        $this->assertSame(['lib/plugins/stray.php', 'lib/tpl/stray.php'], $this->integrity()->check()['unexpected']);
    }

    public function testConfDataAndGitAreNotSearched(): void
    {
        $this->put('conf/local.php');
        $this->put('conf/tpl/x/y.php');
        $this->put('data/cache/x.php');
        $this->put('.git/hooks/post-merge.php');
        $this->put('.git/x.php');
        $this->assertSame([], $this->integrity()->check()['unexpected']);
    }

    public function testAFolderThatMerelyStartsWithConfOrDataIsSearched(): void
    {
        $this->put('configs/x.php');
        $this->put('database/x.php');
        $this->put('.github/x.php');
        $this->assertSame(
            ['.github/x.php', 'configs/x.php', 'database/x.php'],
            $this->integrity()->check()['unexpected']
        );
    }

    /**
     * @return array<string, array{string, bool}>
     */
    public static function suspects(): array
    {
        $cases = [];
        foreach (['php', 'phtml', 'phar', 'php3', 'php4', 'php5', 'php7', 'php8', 'inc'] as $ext) {
            $cases["x.$ext"] = ["inc/x.$ext", true];
            $cases['x.' . strtoupper($ext)] = ['inc/x.' . strtoupper($ext), true];
        }
        return $cases + [
            '.user.ini' => ['inc/.user.ini', true],
            '.USER.INI' => ['inc/.USER.INI', true],
            '.htaccess' => ['inc/.htaccess', true],
            '.HtAccess' => ['inc/.HtAccess', true],
            'x.txt' => ['inc/x.txt', false],
            'x.js' => ['inc/x.js', false],
            'x.php.txt' => ['inc/x.php.txt', false],
            'php' => ['inc/php', false],
            'x.ini' => ['inc/x.ini', false],
        ];
    }

    /**
     * @dataProvider suspects
     */
    public function testWhichUnknownFilesAreSuspect(string $path, bool $flagged): void
    {
        $this->put($path);
        $this->assertSame($flagged ? [$path] : [], $this->integrity()->check()['unexpected']);
    }

    public function testUnexpectedFilesAreSortedAndListedOnce(): void
    {
        $this->put('inc/b.php');
        $this->put('inc/a.php');
        $this->put('doku2.php');
        $this->assertSame(['doku2.php', 'inc/a.php', 'inc/b.php'], $this->integrity()->check()['unexpected']);
    }

    // --- manifest

    public function testTheManifestIsSortedHashedAndCachedPerVersion(): void
    {
        global $conf;
        $manifest = $this->integrity()->manifest('2099-01-01a');
        $paths = array_keys($manifest);
        $sorted = $paths;
        sort($sorted);
        $this->assertSame($sorted, $paths);
        $this->assertSame(hash('sha256', '<?php // doku'), $manifest['doku.php']);
        $this->assertSame(count(self::RELEASE), count($manifest));
        $cache = $conf['cachedir'] . '/security-integrity/2099-01-01a.json';
        $this->assertFileExists($cache);
        $this->assertSame($manifest, json_decode((string)file_get_contents($cache), true));
        $stored = (string)file_get_contents($cache);
        $this->assertStringContainsString('lib/images/logo.png', $stored, 'slashes unescaped');

        $this->integrity()->manifest('2099-01-01a');
        $this->assertSame(1, $this->downloads);
        $this->integrity()->manifest('2099-01-01b');
        $this->assertSame(2, $this->downloads, 'another version, another file');
        $this->assertFileExists($conf['cachedir'] . '/security-integrity/2099-01-01b.json');
    }

    public function testAnUnusableCacheIsReplaced(): void
    {
        global $conf;
        $cache = $conf['cachedir'] . '/security-integrity/2099-01-01a.json';
        io_saveFile($cache, 'not json');
        $this->assertNotEmpty($this->integrity()->manifest('2099-01-01a'));
        $this->assertSame(1, $this->downloads);
        io_saveFile($cache, '[]');
        $this->assertNotEmpty($this->integrity()->manifest('2099-01-01a'));
        $this->assertSame(2, $this->downloads);
    }

    public function testTheWorkFolderIsRemovedWhateverHappens(): void
    {
        global $conf;
        $this->integrity()->manifest('2099-01-01a');
        $this->assertSame([], glob($conf['tmpdir'] . '/security-integrity-*') ?: []);

        $failing = new Integrity($this->site, function (string $url, string $target) {
            io_saveFile($target . '.partial', 'x');
            throw new \RuntimeException('download failed');
        });
        try {
            $failing->manifest('2099-01-02a');
            $this->fail('expected an exception');
        } catch (\RuntimeException $e) {
            $this->assertSame('download failed', $e->getMessage());
        }
        $this->assertSame([], glob($conf['tmpdir'] . '/security-integrity-*') ?: []);
    }

    public function testAnEmptyReleaseIsAnError(): void
    {
        $empty = new Integrity($this->site, function (string $url, string $target) {
            $tar = new Tar();
            $tar->create($target);
            $dir = new \splitbrain\PHPArchive\FileInfo('dokuwiki-x/sub');
            $dir->setIsdir(true);
            $tar->addData($dir, '');
            $tar->close();
        });
        $this->expectExceptionMessage('The release archive is empty');
        $empty->manifest('2099-01-03a');
    }

    public function testADevelopmentCheckoutSaysSo(): void
    {
        unlink("$this->site/VERSION");
        $this->expectExceptionMessage('Not a release (no VERSION file): a development checkout?');
        $this->integrity()->check();
    }

    // --- run

    public function testRunKeepsTheResultAndAuditsEachNewFindingOnce(): void
    {
        global $INPUT;
        $INPUT->server->set('REMOTE_USER', 'someone');
        $this->put('inc/shell.php');
        $this->put('doku.php', '<?php // patched');
        unlink("$this->site/lib/images/logo.png");

        $result = $this->integrity()->run();
        $this->assertSame($result, Integrity::lastResult());
        $entries = $this->audited();
        $this->assertCount(1, $entries);
        $this->assertSame('failure', $entries[0]['result']);
        $this->assertSame('', $entries[0]['user'], 'not attributed to whoever pressed the button');
        $this->assertSame(
            ['version' => '2099-01-01a', 'unexpected' => ['inc/shell.php'], 'modified' => ['doku.php'],
                'missing' => ['lib/images/logo.png']],
            $entries[0]['detail']
        );

        $this->integrity()->run();
        $this->assertCount(1, $this->audited(), 'nothing new');

        $this->put('inc/shell2.php');
        $this->integrity()->run();
        $entries = $this->audited();
        $this->assertCount(2, $entries);
        $this->assertSame(['inc/shell2.php'], $entries[1]['detail']['unexpected']);
        $this->assertSame([], $entries[1]['detail']['modified']);
        $this->assertSame([], $entries[1]['detail']['missing']);
    }

    public function testACleanRunAuditsNothing(): void
    {
        $this->integrity()->run();
        $this->assertSame([], $this->audited());
        $lastResult = Integrity::lastResult();
        $this->assertNotNull($lastResult);
        $this->assertSame([], $lastResult['unexpected']);
    }

    public function testEveryKindOfFindingCountsAsNewIndependently(): void
    {
        $this->put('inc/a.php');
        $this->integrity()->run();
        $this->put('doku.php', '<?php // patched');
        $this->integrity()->run();
        unlink("$this->site/lib/images/logo.png");
        $this->integrity()->run();
        $entries = $this->audited();
        $this->assertCount(3, $entries);
        $this->assertSame(['doku.php'], $entries[1]['detail']['modified']);
        $this->assertSame([], $entries[1]['detail']['unexpected']);
        $this->assertSame(['lib/images/logo.png'], $entries[2]['detail']['missing']);
        $this->assertSame([], $entries[2]['detail']['modified']);
    }

    public function testAFixedFindingIsReportedAgainIfItComesBack(): void
    {
        $this->put('inc/a.php');
        $this->integrity()->run();
        unlink("$this->site/inc/a.php");
        $this->integrity()->run();
        $this->put('inc/a.php');
        $this->integrity()->run();
        $this->assertCount(2, $this->audited());
    }

    public function testAnUpgradeReportsEverythingAgain(): void
    {
        $this->put('inc/a.php');
        $this->integrity()->run();
        $this->assertCount(1, $this->audited());
        // the previous result belongs to another version
        $state = Integrity::lastResult();
        $this->assertNotNull($state);
        $state['version'] = '2098-01-01a';
        file_put_contents(
            AuditLog::defaultDir() . '/.watch/integrity.json',
            json_encode($state, JSON_THROW_ON_ERROR)
        );
        $this->integrity()->run();
        $this->assertCount(2, $this->audited());
    }

    public function testAuditedListsAreCappedAtTwenty(): void
    {
        for ($i = 0; $i < 25; $i++) {
            $this->put(sprintf('inc/u%02d.php', $i));
            $this->put(sprintf('inc/m%02d.php', $i), 'x');
            $this->release[sprintf('inc/m%02d.php', $i)] = 'original';
            $this->release[sprintf('inc/gone%02d.php', $i)] = 'x';
        }
        $this->integrity()->run();
        $detail = $this->audited()[0]['detail'];
        $this->assertCount(20, $detail['unexpected']);
        $this->assertCount(20, $detail['modified']);
        $this->assertCount(20, $detail['missing']);
        $this->assertSame('inc/u00.php', $detail['unexpected'][0]);
        $this->assertSame('inc/m00.php', $detail['modified'][0]);
        $this->assertSame('inc/gone00.php', $detail['missing'][0]);
        $this->assertSame('inc/u19.php', $detail['unexpected'][19]);
    }

    public function testTheLastResultIsAbsentUntilARun(): void
    {
        $this->assertNull(Integrity::lastResult());
    }
}
