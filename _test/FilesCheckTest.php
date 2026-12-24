<?php

namespace dokuwiki\plugin\security\test;

use dokuwiki\plugin\security\AuditLog;
use dokuwiki\plugin\security\Check\Files;
use dokuwiki\plugin\security\Check\FolderAccess;
use dokuwiki\plugin\security\Finding;
use dokuwiki\plugin\security\Integrity;
use dokuwiki\plugin\security\JsonState;
use dokuwiki\plugin\security\Throttle;
use DokuWikiTest;

/**
 * The files group of the security check: secret file permissions, the wiki's own folder, the integrity
 * result, the writable log folders, and the fixes
 *
 * @group plugin_security
 * @group plugins
 */
class FilesCheckTest extends DokuWikiTest
{
    /** @var string[] */
    protected $pluginsEnabled = ['security'];

    protected string $dir;

    public function setUp(): void
    {
        global $conf;
        parent::setUp();
        $this->dir = TMP_DIR . '/filescheck_' . uniqid();
        mkdir($this->dir, 0755);
        $conf['plugin']['security']['audit'] = 1;
        $conf['plugin']['security']['throttle_ip'] = 10;
        $conf['plugin']['security']['throttle_user'] = 0;
        @unlink(AuditLog::defaultDir() . '/.watch/integrity.json');
        @unlink(AuditLog::defaultDir() . '/.watch/acl.json');
    }

    protected function plugin(): \helper_plugin_security
    {
        $plugin = plugin_load('helper', 'security');
        $this->assertInstanceOf(\helper_plugin_security::class, $plugin);
        return $plugin;
    }

    /**
     * @param list<string> $sensitive the files this check should look at
     */
    protected function check(array $sensitive = [], ?string $version = '2099-01-01a'): TestableFiles
    {
        return new TestableFiles($this->plugin(), $sensitive, $version);
    }

    /**
     * @return array<string, Finding>
     */
    protected function findings(TestableFiles $check): array
    {
        $out = [];
        foreach ($check->findings() as $finding) $out[$finding->id] = $finding;
        return $out;
    }

    protected function secret(string $name, int $mode): string
    {
        $file = "$this->dir/$name";
        file_put_contents($file, 'x');
        chmod($file, $mode);
        clearstatcache();
        return $file;
    }

    // --- permissions

    public function testClosedFilesAreFine(): void
    {
        $findings = $this->findings($this->check([$this->secret('a.php', 0600), $this->secret('b.php', 0660)]));
        $perms = $findings['file.perms'];
        $this->assertSame(Finding::OK, $perms->status);
        $this->assertSame('none', $perms->current);
        $this->assertSame('none', $perms->recommended);
        $this->assertFalse($perms->fixable);
        $this->assertSame('', $perms->note);
    }

    public function testOpenFilesAreListedWithTheirMode(): void
    {
        $a = $this->secret('a.php', 0644);
        $b = $this->secret('b.php', 0606);
        $this->secret('c.php', 0600);
        $perms = $this->findings($this->check([$a, $b, "$this->dir/c.php", "$this->dir/missing.php"]))['file.perms'];
        $this->assertSame($perms->status, FolderAccess::aclDenials() === [] ? Finding::WARN : Finding::INFO);
        $this->assertStringContainsString(' (644), ', $perms->current);
        $this->assertStringContainsString('a.php (644), ', $perms->current);
        $this->assertStringEndsWith('b.php (606)', $perms->current);
        $this->assertStringNotContainsString('c.php', $perms->current);
        $this->assertStringNotContainsString('missing.php', $perms->current);
        $this->assertTrue($perms->fixable, 'owned by the site user');
        $this->assertStringStartsWith(
            'Other local users of the server can read these (or write to them).',
            $perms->note
        );
    }

    public function testFilesInAClosedFolderAreNotOpenToOthers(): void
    {
        mkdir("$this->dir/closed", 0700);
        $file = "$this->dir/closed/a.php";
        file_put_contents($file, 'x');
        chmod($file, 0644);
        clearstatcache();
        $this->assertSame('none', $this->findings($this->check([$file]))['file.perms']->current);
    }

    public function testTokenFilesAreCountedNotNamed(): void
    {
        $one = $this->secret('one.token', 0644);
        $two = $this->secret('two.token', 0640 | 0004);
        $perms = $this->findings($this->check([$one, $two]))['file.perms'];
        $this->assertSame('data/meta/jwt/: 2 token file(s)', $perms->current);
        $this->assertNotSame(Finding::OK, $perms->status);
    }

    public function testNamedFilesAndTokenCountComeTogether(): void
    {
        $files = [$this->secret('a.php', 0644), $this->secret('t.token', 0644)];
        $perms = $this->findings($this->check($files))['file.perms'];
        $this->assertMatchesRegularExpression(
            '/a\.php \(644\), data\/meta\/jwt\/: 1 token file\(s\)$/',
            $perms->current
        );
    }

    public function testFilesOfAnotherOwnerCannotBeFixedByThePlugin(): void
    {
        $mine = $this->secret('mine.php', 0644);
        $theirs = $this->secret('theirs.php', 0644);
        if (!@chown($theirs, 12345)) $this->markTestSkipped('cannot change the owner of a file here');
        clearstatcache();
        $this->assertTrue($this->findings($this->check([$mine]))['file.perms']->fixable);
        $this->assertFalse($this->findings($this->check([$mine, $theirs]))['file.perms']->fixable);
        $this->assertFalse($this->findings($this->check([$theirs, $mine]))['file.perms']->fixable);
    }

    public function testFixingRemovesTheOtherBitsOnlyAndNamesTheFiles(): void
    {
        $a = $this->secret('a.php', 0664);
        $b = $this->secret('b.php', 0707);
        $c = $this->secret('c.php', 0600);
        $result = $this->check([$a, $c, $b])->fixPermissions();
        clearstatcache();
        $this->assertSame(0660, fileperms($a) & 0777);
        $this->assertSame(0700, fileperms($b) & 0777);
        $this->assertSame(0600, fileperms($c) & 0777);
        $this->assertStringStartsWith('chmod o-rwx ', $result);
        $this->assertStringContainsString('a.php', $result);
        $this->assertStringContainsString('b.php', $result);
        $this->assertStringNotContainsString('c.php', $result);
    }

    public function testFixingRefusesFilesOfAnotherOwner(): void
    {
        $theirs = $this->secret('theirs.php', 0644);
        if (!@chown($theirs, 12345)) $this->markTestSkipped('cannot change the owner of a file here');
        clearstatcache();
        try {
            $this->check([$theirs])->fixPermissions();
            $this->fail('expected an exception');
        } catch (\RuntimeException $e) {
            $this->assertStringEndsWith('theirs.php: not owned by the site user, change it by hand', $e->getMessage());
        }
        $this->assertSame(0644, fileperms($theirs) & 0777, 'left alone');
    }

    public function testTheRealListOfSecretFiles(): void
    {
        global $conf;
        $conf['metadir'] = "$this->dir/meta";
        io_saveFile("$conf[metadir]/jwt/ab/one.token", 'x');
        io_saveFile("$conf[metadir]/jwt/cd/two.token", 'x');
        io_saveFile("$conf[metadir]/jwt/cd/not-a-token.txt", 'x');
        $files = (new \ReflectionMethod(Files::class, 'sensitiveFiles'))->invoke(new Files($this->plugin()));
        $this->assertSame(
            [
                DOKU_CONF . 'local.php',
                DOKU_CONF . 'local.protected.php',
                DOKU_CONF . 'users.auth.php',
                DOKU_CONF . 'acl.auth.php',
                "$conf[metadir]/_htcookiesalt",
                "$conf[metadir]/_htcookiesalt2",
                AuditLog::defaultDir(),
                "$conf[metadir]/jwt/ab/one.token",
                "$conf[metadir]/jwt/cd/two.token",
            ],
            $files
        );
    }

    public function testOnlyTheOtherBitsMakeAFileOpenAndTheModeIsShownWhole(): void
    {
        $closedFirst = $this->secret('closed.php', 0660);
        $execOnly = $this->secret('x.php', 0601);
        $perms = $this->findings($this->check([$closedFirst, "$this->dir/missing", $execOnly]))['file.perms'];
        $this->assertStringEndsWith('x.php (601)', $perms->current);
        $this->assertSame(1, substr_count($perms->current, '('), 'the closed file and the missing one are skipped');
        $writeOnly = $this->secret('w.php', 0602);
        $perms = $this->findings($this->check([$writeOnly]))['file.perms'];
        $this->assertStringEndsWith('w.php (602)', $perms->current);
    }

    // --- what the ACLs say, from the command line's kept answer

    /**
     * @param list<string>|null $denied
     */
    protected function keepAclAnswer(?array $denied): void
    {
        if (trim((string)shell_exec('command -v getfacl 2>/dev/null')) !== '') {
            $this->markTestSkipped('getfacl exists here: the kept answer is only used where it cannot run');
        }
        $state = JsonState::inWatch(AuditLog::defaultDir(), 'acl.json');
        io_mkdir_p(dirname($state->file()));
        if ($denied === null) @unlink($state->file());
        else file_put_contents($state->file(), json_encode(['time' => time(), 'denied' => $denied]));
    }

    public function testAclsThatKeepOtherSitesOutDowngradeOpenFilesToInformation(): void
    {
        global $conf;
        $conf['datadir'] = "$this->dir/pages";
        mkdir($conf['datadir'], 0755);
        $this->keepAclAnswer(['site-users', 'staff']);
        $findings = $this->findings($this->check([$this->secret('a.php', 0644)]));
        $this->assertSame(Finding::INFO, $findings['file.perms']->status);
        $this->assertSame(
            'Other local users of the server can read these (or write to them). Apply removes the "other" '
            . 'permissions from files owned by the site user; fix the rest by hand. The mode bits are open, but ACLs '
            . 'keep members of these groups out: site-users, staff. On SpinupWP that group (site-users) holds every '
            . 'site\'s user, so other sites can\'t read the wiki; accounts outside the group (admins, the hosting '
            . 'agent) still can.',
            $findings['file.perms']->note
        );
        $this->assertSame(Finding::INFO, $findings['file.siteroot']->status);
        $this->assertSame('restricted by ACL', $findings['file.siteroot']->current);
        $this->assertStringStartsWith(
            'The mode bits are open, but ACLs keep members',
            $findings['file.siteroot']->note
        );
    }

    public function testWithoutAclsOpenFilesAreAWarning(): void
    {
        global $conf;
        $conf['datadir'] = "$this->dir/pages";
        mkdir($conf['datadir'], 0755);
        $this->keepAclAnswer([]);
        $findings = $this->findings($this->check([$this->secret('a.php', 0644)]));
        $this->assertSame(Finding::WARN, $findings['file.perms']->status);
        $this->assertStringEndsWith('fix the rest by hand.', $findings['file.perms']->note);
        $this->assertSame(Finding::WARN, $findings['file.siteroot']->status);
        $this->assertSame('other accounts on the server can read it', $findings['file.siteroot']->current);
        $this->assertStringStartsWith('Every account on this server', $findings['file.siteroot']->note);
        $this->assertStringContainsString('chmod 750 ', $findings['file.siteroot']->note);
    }

    public function testWithoutAnyAnswerAboutAclsTheCommandLineSaysGetfaclIsMissing(): void
    {
        global $conf;
        $conf['datadir'] = "$this->dir/pages";
        mkdir($conf['datadir'], 0755);
        $this->keepAclAnswer(null);
        $findings = $this->findings($this->check([$this->secret('a.php', 0644)]));
        $this->assertSame(Finding::INFO, $findings['file.perms']->status);
        $this->assertStringEndsWith(
            "The mode bits are open. Whether ACLs keep other accounts out is unknown: getfacl isn't available "
            . '(install the acl package).',
            $findings['file.perms']->note
        );
        $this->assertSame('open by mode bits (ACLs unknown)', $findings['file.siteroot']->current);
        $this->assertSame(
            "The mode bits are open. Whether ACLs keep other accounts out is unknown: getfacl isn't available "
            . '(install the acl package).',
            $findings['file.siteroot']->note
        );
    }

    public function testClosedFilesNeverAskAboutAcls(): void
    {
        global $conf;
        $conf['datadir'] = "$this->dir/pages";
        mkdir($conf['datadir'], 0750);
        $this->keepAclAnswer(null);
        $findings = $this->findings($this->check([$this->secret('a.php', 0600)]));
        $this->assertSame(Finding::OK, $findings['file.perms']->status);
        $this->assertSame('', $findings['file.perms']->note);
        $this->assertSame('', $findings['file.siteroot']->note);
    }

    // --- parsing getfacl

    /**
     * @return array<string, array{string, list<string>}>
     */
    public static function aclOutputs(): array
    {
        return [
            'no named groups' => ["user::rwx\ngroup::r-x\nother::r-x\n", []],
            'group with x, no mask' => ["# file: /a\ngroup:ops:r-x\n", []],
            'group without x' => ["group:ops:r--\n", ['ops']],
            'group with x but masked off' => ["group:ops:rwx\nmask::rw-\n", ['ops']],
            'group with x and mask x' => ["group:ops:rwx\nmask::rwx\n", []],
            'default entries are not the mask' => ["group:ops:rwx\ndefault:mask::---\n", []],
            'two blocks, one each' => ["group:a:r-x\nmask::r-x\n\ngroup:b:r--\nmask::r-x\n", ['b']],
            'mask of another block does not apply' => ["group:a:r-x\nmask::r-x\n\ngroup:b:r-x\n", []],
            'listed once' => ["group:a:r--\n\ngroup:a:r--\n", ['a']],
            'surrounding blank lines' => ["\n\ngroup:a:---\n\n", ['a']],
            'two groups in order' => ["group:z:---\ngroup:y:--x\ngroup:x:---\n", ['z', 'x']],
            'empty' => ['', []],
        ];
    }

    /**
     * @dataProvider aclOutputs
     * @param list<string> $expected
     */
    public function testWhichGroupsAnAclKeepsOut(string $output, array $expected): void
    {
        $this->assertSame($expected, FolderAccess::parseAclDenials($output));
    }

    // --- the wiki's own folder

    public function testTheSiteRootFindingFollowsTheDataFolderMode(): void
    {
        global $conf;
        $conf['datadir'] = "$this->dir/pages";
        mkdir($conf['datadir'], 0755);
        chmod($conf['datadir'], 0755);
        clearstatcache();
        $check = $this->check();
        $this->assertTrue($check->openByMode());
        $root = $this->findings($check)['file.siteroot'];
        $acl = FolderAccess::aclDenials();
        $this->assertSame($acl === [] ? Finding::WARN : Finding::INFO, $root->status);
        $this->assertSame('only the site (and web server)', $root->recommended);
        $this->assertFalse($root->fixable);
        $this->assertSame(
            match (true) {
                $acl === null => 'open by mode bits (ACLs unknown)',
                (bool)$acl => 'restricted by ACL',
                default => 'other accounts on the server can read it',
            },
            $root->current
        );

        chmod($conf['datadir'], 0750);
        clearstatcache();
        $this->assertFalse($check->openByMode());
        $root = $this->findings($check)['file.siteroot'];
        $this->assertSame(Finding::OK, $root->status);
        $this->assertSame('only the site (and web server)', $root->current);
        $this->assertSame('', $root->note);
    }

    public function testTheDataFolderNeedsReadAndEnterForOthers(): void
    {
        global $conf;
        $conf['datadir'] = "$this->dir/pages";
        mkdir($conf['datadir'], 0755);
        foreach ([0711 => false, 0744 => false, 0755 => true, 0705 => true] as $mode => $open) {
            chmod($conf['datadir'], $mode);
            clearstatcache();
            $this->assertSame($open, $this->check()->openByMode(), decoct($mode));
        }
    }

    public function testTheFolderToCloseIsTheHighestOneNotOwnedByRoot(): void
    {
        global $conf;
        $conf['datadir'] = "$this->dir/a/b/pages";
        mkdir($conf['datadir'], 0755, true);
        $deepest = $this->check()->parent();
        $this->assertStringEndsWith('/a/b/pages', $deepest);
        if (posix_geteuid() === 0) {
            $expected = rtrim(\dokuwiki\plugin\security\Core::absolute($conf['datadir']), '/');
            $this->assertSame($expected, $deepest, 'all root-owned: stay');
            foreach (["$this->dir/a", "$this->dir/a/b", $conf['datadir']] as $folder) {
                if (!@chown($folder, 12345)) $this->markTestSkipped('cannot change owners here');
            }
            clearstatcache();
            $this->assertStringEndsWith('/a', $this->check()->parent());
        }
    }

    // --- tokens

    public function testTheTokenCountIsAnInformation(): void
    {
        global $conf;
        $conf['metadir'] = "$this->dir/meta";
        io_saveFile("$conf[metadir]/jwt/ab/one.token", 'x');
        io_saveFile("$conf[metadir]/jwt/cd/two.token", 'x');
        io_saveFile("$conf[metadir]/jwt/cd/other.txt", 'x');
        $tokens = $this->findings($this->check())['file.tokens'];
        $this->assertSame('2', $tokens->current);
        $this->assertSame('', $tokens->recommended);
        $this->assertSame(Finding::INFO, $tokens->status);
        $this->assertFalse($tokens->fixable);
        $this->assertStringContainsString('plain text in data/meta/jwt/', $tokens->note);
    }

    // --- integrity

    /**
     * @param array<string, mixed> $result
     */
    protected function lastResult(array $result): void
    {
        $file = AuditLog::defaultDir() . '/.watch/integrity.json';
        io_mkdir_p(dirname($file));
        file_put_contents($file, json_encode($result, JSON_THROW_ON_ERROR));
    }

    /**
     * @param array<string, mixed> $override
     * @return array<string, mixed>
     */
    protected function result(array $override = []): array
    {
        return $override + [
            'version' => '2099-01-01a', 'time' => time() - 3600, 'checked' => 100,
            'modified' => [], 'missing' => [], 'unexpected' => [],
        ];
    }

    public function testADevelopmentCheckoutHasNothingToCompare(): void
    {
        $integrity = $this->findings($this->check([], null))['file.integrity'];
        $this->assertSame('development checkout: use git status', $integrity->current);
        $this->assertSame('', $integrity->recommended);
        $this->assertSame(Finding::INFO, $integrity->status);
        $this->assertFalse($integrity->fixable);
    }

    public function testNotCheckedYetOrCheckedForAnotherVersionAsksForARun(): void
    {
        $this->assertNull(Integrity::lastResult());
        foreach ([null, $this->result(['version' => '2098-01-01a'])] as $last) {
            if ($last) $this->lastResult($last);
            $integrity = $this->findings($this->check())['file.integrity'];
            $this->assertSame('not checked yet', $integrity->current);
            $this->assertSame(Finding::INFO, $integrity->status);
            $this->assertTrue($integrity->fixable, 'the run button');
            $this->assertStringStartsWith('Downloads the official release once', $integrity->note);
        }
    }

    public function testACleanResultIsOkButCanBeRunAgain(): void
    {
        $this->lastResult($this->result(['time' => 1767312000]));
        $integrity = $this->findings($this->check())['file.integrity'];
        // old: reported as information with its age; see the next test for the recent case
        $this->assertSame(Finding::INFO, $integrity->status);
        $last = $this->result();
        $this->lastResult($last);
        $integrity = $this->findings($this->check())['file.integrity'];
        $this->assertSame(Finding::OK, $integrity->status);
        // the day of the check, which shortly after midnight isn't today
        $this->assertSame('release 2099-01-01a, checked ' . gmdate('Y-m-d', $last['time']), $integrity->current);
        $this->assertSame('none', $integrity->recommended);
        $this->assertTrue($integrity->fixable);
        $this->assertSame('', $integrity->note);
    }

    public function testACleanResultOlderThanAWeekIsOnlyInformationWithItsAge(): void
    {
        $this->lastResult($this->result(['time' => time() - 20 * 86400]));
        $integrity = $this->findings($this->check())['file.integrity'];
        $this->assertSame(Finding::INFO, $integrity->status);
        $this->assertSame('Last checked 20 days ago.', $integrity->note);
        $this->lastResult($this->result(['time' => time() - (int)(7.5 * 86400)]));
        $this->assertSame(Finding::OK, $this->findings($this->check())['file.integrity']->status);
        $this->lastResult($this->result(['time' => time() - (int)(8.5 * 86400)]));
        $this->assertSame(Finding::INFO, $this->findings($this->check())['file.integrity']->status);
        $this->lastResult($this->result(['time' => time() - (int)(20.6 * 86400)]));
        $this->assertSame('Last checked 20 days ago.', $this->findings($this->check())['file.integrity']->note);
    }

    public function testFindingsAreListedByKindAndRankedByDanger(): void
    {
        $this->lastResult($this->result(['modified' => ['m1', 'm2'], 'missing' => ['x1']]));
        $integrity = $this->findings($this->check())['file.integrity'];
        $this->assertSame(Finding::WARN, $integrity->status);
        $this->assertSame('modified: m1, m2; missing: x1', $integrity->current);
        $this->assertSame('none', $integrity->recommended);
        $this->assertTrue($integrity->fixable);
        $this->assertStringStartsWith('Compared with the official release.', $integrity->note);

        $this->lastResult($this->result(['modified' => ['m1'], 'unexpected' => ['evil.php', '.user.ini']]));
        $integrity = $this->findings($this->check())['file.integrity'];
        $this->assertSame(Finding::ERROR, $integrity->status);
        $this->assertSame('unknown PHP or config files: evil.php, .user.ini; modified: m1', $integrity->current);

        $this->lastResult($this->result(['missing' => ['x1']]));
        $this->assertSame(Finding::WARN, $this->findings($this->check())['file.integrity']->status);
    }

    public function testOnlyTenFilesOfAKindAreShown(): void
    {
        $many = [];
        for ($i = 0; $i < 12; $i++) $many[] = "f$i.php";
        $this->lastResult($this->result(['unexpected' => $many]));
        $integrity = $this->findings($this->check())['file.integrity'];
        $shown = implode(', ', array_slice($many, 0, 10));
        $this->assertSame('unknown PHP or config files: ' . $shown, $integrity->current);
    }

    public function testAnOldResultWithProblemsGetsBothNotes(): void
    {
        $this->lastResult($this->result(['modified' => ['m1'], 'time' => time() - 30 * 86400]));
        $integrity = $this->findings($this->check())['file.integrity'];
        $this->assertSame(Finding::WARN, $integrity->status);
        $this->assertStringEndsWith(' Last checked 30 days ago.', $integrity->note);
        $this->assertStringStartsWith('Compared with the official release.', $integrity->note);
    }

    public function testRunningTheIntegrityCheckSummarisesIt(): void
    {
        $this->assertSame(
            '2099-01-01a: 12 files compared; 3 unexpected, 2 modified, 1 missing',
            $this->check()->runIntegrity()
        );
    }

    // --- writable folders

    public function testTheLogFoldersAreWritableOrNamed(): void
    {
        $ok = $this->findings($this->check())['file.logwrite'];
        $this->assertSame(Finding::OK, $ok->status);
        $this->assertSame('writable', $ok->current);
        $this->assertSame('writable', $ok->recommended);
        $this->assertSame('', $ok->note);
        $this->assertFalse($ok->fixable);

        // a file where the folder should be (reliable even when running as root)
        io_rmdir(AuditLog::defaultDir(), true);
        file_put_contents(AuditLog::defaultDir(), 'in the way');
        $bad = $this->findings($this->check())['file.logwrite'];
        $this->assertSame(Finding::ERROR, $bad->status);
        $this->assertFalse($bad->fixable);
        $this->assertStringStartsWith('not writable: ', $bad->current);
        $this->assertStringEndsWith('/audit', $bad->current);
        $this->assertStringContainsString("The audit log (or the failed-login counters) can't be written", $bad->note);
        unlink(AuditLog::defaultDir());
        mkdir(AuditLog::defaultDir(), 0755, true);
    }

    public function testTheThrottleFolderIsOnlyJudgedWhileThrottlingIsOn(): void
    {
        global $conf;
        io_rmdir(Throttle::defaultDir(), true);
        file_put_contents(Throttle::defaultDir(), 'in the way');
        try {
            $bad = $this->findings($this->check())['file.logwrite'];
            $this->assertSame(Finding::ERROR, $bad->status);
            $this->assertStringEndsWith('security-throttle', $bad->current);
            $conf['plugin']['security']['throttle_ip'] = 0;
            $this->assertSame(Finding::OK, $this->findings($this->check())['file.logwrite']->status);
            $conf['plugin']['security']['throttle_user'] = 5;
            $this->assertSame(Finding::ERROR, $this->findings($this->check())['file.logwrite']->status);
        } finally {
            unlink(Throttle::defaultDir());
        }
    }

    public function testTheAuditFolderIsOnlyJudgedWhileTheAuditIsOn(): void
    {
        global $conf;
        io_rmdir(AuditLog::defaultDir(), true);
        file_put_contents(AuditLog::defaultDir(), 'in the way');
        try {
            $this->assertSame(Finding::ERROR, $this->findings($this->check())['file.logwrite']->status);
            $conf['plugin']['security']['audit'] = 0;
            $this->assertSame(Finding::OK, $this->findings($this->check())['file.logwrite']->status);
        } finally {
            unlink(AuditLog::defaultDir());
        }
    }

    public function testBothFoldersAreNamedTogether(): void
    {
        io_rmdir(AuditLog::defaultDir(), true);
        io_rmdir(Throttle::defaultDir(), true);
        file_put_contents(AuditLog::defaultDir(), 'x');
        file_put_contents(Throttle::defaultDir(), 'x');
        try {
            $current = $this->findings($this->check())['file.logwrite']->current;
            $this->assertMatchesRegularExpression('/^not writable: .*\/audit, .*\/security-throttle$/', $current);
        } finally {
            unlink(AuditLog::defaultDir());
            unlink(Throttle::defaultDir());
        }
    }

    public function testAFolderThatDoesNotExistYetIsFineWhileAParentIsWritable(): void
    {
        $check = $this->check();
        $this->assertTrue($check->canWrite("$this->dir/not/yet/there"));
        $this->assertTrue($check->canWrite($this->dir));
        file_put_contents("$this->dir/afile", 'x');
        $this->assertFalse($check->canWrite("$this->dir/afile"));
    }

    public function testATodaysFileOwnedByNobodyElseIsNotAProblemHere(): void
    {
        $dir = AuditLog::defaultDir();
        io_mkdir_p($dir);
        file_put_contents($dir . '/' . gmdate('Y-m-d') . '.jsonl', "{}\n");
        $this->assertSame(Finding::OK, $this->findings($this->check())['file.logwrite']->status);
    }

    // --- the cached answer about ACLs

    public function testTheCommandLinesAclAnswerIsKeptForAWeek(): void
    {
        if (trim((string)shell_exec('command -v getfacl 2>/dev/null')) !== '') {
            $this->markTestSkipped('getfacl exists here: the cache is only used where it cannot run');
        }
        $state = JsonState::inWatch(AuditLog::defaultDir(), 'acl.json');
        io_mkdir_p(dirname($state->file()));
        $this->assertNull(FolderAccess::aclDenials());

        file_put_contents($state->file(), json_encode(['time' => time() - 6 * 86400, 'denied' => ['site-users']]));
        $this->assertSame(['site-users'], FolderAccess::aclDenials());
        file_put_contents($state->file(), json_encode(['time' => time() - 8 * 86400, 'denied' => ['site-users']]));
        $this->assertNull(FolderAccess::aclDenials());
        file_put_contents($state->file(), json_encode(['denied' => ['site-users']]));
        $this->assertNull(FolderAccess::aclDenials(), 'an answer without a time is no answer');
        file_put_contents($state->file(), json_encode(['time' => time(), 'denied' => []]));
        $this->assertSame([], FolderAccess::aclDenials());
    }
}
