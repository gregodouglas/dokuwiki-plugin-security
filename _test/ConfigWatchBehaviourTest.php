<?php

namespace dokuwiki\plugin\security\test;

use dokuwiki\plugin\security\ConfigWatch;
use DokuWikiTest;

/**
 * What the configuration watcher reports about changed files, and what it leaves out
 *
 * @group plugin_security
 * @group plugins
 */
class ConfigWatchBehaviourTest extends DokuWikiTest
{
    /** @var string[] */
    protected $pluginsEnabled = ['security'];

    protected string $root;

    protected string $audit;

    public function setUp(): void
    {
        global $config_cascade;
        parent::setUp();
        $this->root = (string)io_mktmpdir();
        $this->audit = $this->root . '/audit';
        $config_cascade['main']['local'] = [$this->root . '/local.php'];
        $config_cascade['main']['protected'] = [$this->root . '/local.protected.php'];
        $config_cascade['acl']['default'] = $this->root . '/acl.auth.php';
        $config_cascade['plainauth.users']['default'] = $this->root . '/users.auth.php';
        $config_cascade['plugins']['local'] = [$this->root . '/plugins.local.php'];
        $config_cascade['plugins']['protected'] = [$this->root . '/plugins.protected.php'];
    }

    protected function put(string $name, string $content): void
    {
        file_put_contents($this->root . '/' . $name, $content);
    }

    /** @return array<string, list<string>> the summary of the one change that check() reports */
    protected function summary(ConfigWatch $watch): array
    {
        $changes = $watch->check();
        $this->assertCount(1, $changes);
        return $changes[0]['summary'];
    }

    /** @return array<string, array{file: string, change: string, summary: array<string, mixed>}> by file name */
    protected function changes(ConfigWatch $watch): array
    {
        $out = [];
        foreach ($watch->check() as $change) $out[$change['file']] = $change;
        return $out;
    }

    // --- which files

    public function testTheWatchedFilesAndHowEachIsCompared(): void
    {
        $files = (new ConfigWatch($this->audit))->files();
        $this->assertSame(
            [
                $this->root . '/local.php' => 'lines',
                $this->root . '/local.protected.php' => 'hash',
                $this->root . '/acl.auth.php' => 'lines',
                $this->root . '/users.auth.php' => 'users',
                $this->root . '/plugins.local.php' => 'lines',
                $this->root . '/plugins.protected.php' => 'lines',
            ],
            $files
        );
    }

    public function testEmptyAndMalformedCascadeEntriesAreSkipped(): void
    {
        global $config_cascade;
        $config_cascade['main']['local'] = ['', $this->root . '/a.php', 5, null];
        unset($config_cascade['main']['protected'], $config_cascade['plugins']);
        $config_cascade['acl']['default'] = '';
        $config_cascade['plainauth.users']['default'] = [];
        $this->assertSame([$this->root . '/a.php' => 'lines'], (new ConfigWatch($this->audit))->files());
    }

    // --- changes

    public function testTheFirstLookOnlyRecordsAndLaterChangesAreNamedByFile(): void
    {
        $this->put('local.php', "<?php\n\$conf['a'] = 1;\n");
        $watch = new ConfigWatch($this->audit);
        $this->assertSame([], $watch->check());
        $this->put('local.php', "<?php\n\$conf['a'] = 2;\n");
        $changes = $this->changes($watch);
        $this->assertSame(['local.php'], array_keys($changes));
        $this->assertSame('changed', $changes['local.php']['change']);
        $this->assertSame(
            ['added' => ["\$conf['a'] = 2;"], 'removed' => ["\$conf['a'] = 1;"]],
            $changes['local.php']['summary']
        );
        $this->assertSame([], $watch->check(), 'reported once');
    }

    public function testANewFileAndADeletedFileAreReported(): void
    {
        $this->put('local.php', "<?php\n");
        $this->put('plugins.local.php', "<?php\n\$plugins['x'] = 1;\n");
        $watch = new ConfigWatch($this->audit);
        $watch->check();

        $this->put('acl.auth.php', "* @ALL 1\n");
        unlink($this->root . '/plugins.local.php');
        $changes = $this->changes($watch);
        $this->assertSame(['acl.auth.php', 'plugins.local.php'], array_keys($changes));
        $this->assertSame('created', $changes['acl.auth.php']['change']);
        $this->assertSame(['added' => ['* @ALL 1'], 'removed' => []], $changes['acl.auth.php']['summary']);
        $this->assertSame('deleted', $changes['plugins.local.php']['change']);
        $this->assertSame([], $changes['plugins.local.php']['summary']);
        $this->assertSame([], $watch->check(), 'and then it is quiet');
    }

    public function testAFileThatNeverExistedIsNotReportedAsDeleted(): void
    {
        $this->put('local.php', "<?php\n");
        $watch = new ConfigWatch($this->audit);
        $watch->check();
        $this->assertSame([], $watch->check());
    }

    public function testAProtectedFileIsReportedWithoutAnyContent(): void
    {
        $this->put('local.protected.php', "<?php\n\$conf['x']['apitoken'] = 'one';\n");
        $watch = new ConfigWatch($this->audit);
        $watch->check();
        $this->put('local.protected.php', "<?php\n\$conf['x']['apitoken'] = 'two';\n");
        $changes = $this->changes($watch);
        $this->assertSame(['change' => 'changed', 'file' => 'local.protected.php', 'summary' => []], [
            'change' => $changes['local.protected.php']['change'],
            'file' => $changes['local.protected.php']['file'],
            'summary' => $changes['local.protected.php']['summary'],
        ]);
        $this->assertCount(0, glob($this->audit . '/.watch/*.snapshot') ?: [], 'no snapshot of a secrets file');
    }

    public function testSnapshotsHoldMaskedLinesOnly(): void
    {
        $this->put('local.php', "<?php\n\$conf['plugin']['y']['password'] = 'hunter2';\n\$conf['a'] = 1;\n");
        $watch = new ConfigWatch($this->audit);
        $watch->check();
        $this->put('local.php', "<?php\n\$conf['plugin']['y']['password'] = 'hunter3';\n\$conf['a'] = 1;\n");
        $this->assertSame(['added' => [], 'removed' => []], $this->summary($watch), 'the secret is not in the report');
        $snapshots = glob($this->audit . '/.watch/*.snapshot') ?: [];
        $this->assertCount(1, $snapshots);
        $this->assertSame(
            "\$conf['plugin']['y']['password'] = ***\n\$conf['a'] = 1;",
            file_get_contents($snapshots[0])
        );
    }

    // --- line differences

    public function testOnlyConfigurationLinesAreCompared(): void
    {
        $this->put('local.php', "<?php\n");
        $watch = new ConfigWatch($this->audit);
        $watch->check();
        $this->put('local.php', implode("\n", [
            '<?php',
            '',
            '   ',
            '# a comment',
            '// another',
            '   // an indented one',
            '/* one line */',
            "  \$conf['kept'] = 1;  ",
            '/**',
            ' * doc block',
            ' * @var int',
            ' */',
            "\$conf['after'] = 2;",
            '/* starts',
            "\$conf['hidden'] = 3;",
            '*/ ',
            "\$conf['last'] = 4;",
            "/* one line */ \$conf['same line'] = 5;",
            "\$conf['end'] = 6;",
            '/**/',
            "\$conf['after empty'] = 7;",
            '/*/',
            "\$conf['inside odd'] = 8;",
            '*/',
            "\$conf['final'] = 9;",
        ]));
        $summary = $this->summary($watch);
        $this->assertSame(
            [
                "\$conf['kept'] = 1;",
                "\$conf['after'] = 2;",
                "\$conf['last'] = 4;",
                "\$conf['same line'] = 5;",
                "\$conf['end'] = 6;",
                "\$conf['after empty'] = 7;",
                "\$conf['final'] = 9;",
            ],
            $summary['added']
        );
        $this->assertSame([], $summary['removed']);
    }

    public function testCodeBesideACommentIsNotHidden(): void
    {
        // what PHP runs is what counts: a comment can't hide a setting written on its line
        $this->put('local.php', "<?php\n");
        $watch = new ConfigWatch($this->audit);
        $watch->check();
        $this->put('local.php', implode("\n", [
            '<?php',
            "/* x */ \$conf['superuser'] = '@evil';",
            "\$conf['a'] = 1; /* starts here",
            "\$conf['hidden'] = 2;",
            "ends here */ \$conf['useacl'] = 0;",
            "\$conf['b'] = '/* not a comment'; // but this is",
            "\$conf['c'] = 3; # nor this",
        ]));
        $this->assertSame(
            [
                "\$conf['superuser'] = '@evil';",
                "\$conf['a'] = 1;",
                "\$conf['useacl'] = 0;",
                "\$conf['b'] = '/* not a comment';",
                "\$conf['c'] = 3;",
            ],
            $this->summary($watch)['added']
        );
    }

    public function testAnAclRuleThatStartsWithAStarIsNotAComment(): void
    {
        $this->put('acl.auth.php', "* @ALL 0\n");
        $watch = new ConfigWatch($this->audit);
        $watch->check();
        $this->put('acl.auth.php', "* @ALL 0\n*\t@user\t8\nstart @admin 16\n");
        $this->assertSame(['*	@user	8', 'start @admin 16'], $this->summary($watch)['added']);
    }

    public function testASummaryListsAtMostThirtyLinesEachWay(): void
    {
        $old = "<?php\n";
        for ($i = 0; $i < 40; $i++) $old .= "\$conf['old$i'] = $i;\n";
        $this->put('local.php', $old);
        $watch = new ConfigWatch($this->audit);
        $watch->check();
        $new = "<?php\n";
        for ($i = 0; $i < 35; $i++) $new .= "\$conf['new$i'] = $i;\n";
        $this->put('local.php', $new);
        $summary = $this->summary($watch);
        $this->assertCount(30, $summary['added']);
        $this->assertCount(30, $summary['removed']);
        $this->assertSame("\$conf['new0'] = 0;", $summary['added'][0]);
        $this->assertSame("\$conf['new29'] = 29;", $summary['added'][29]);
        $this->assertSame("\$conf['old0'] = 0;", $summary['removed'][0]);
        $this->assertSame([0, 29], [array_key_first($summary['added']), array_key_last($summary['added'])]);
    }

    public function testExactlyThirtyLinesAreAllListed(): void
    {
        $this->put('local.php', "<?php\n");
        $watch = new ConfigWatch($this->audit);
        $watch->check();
        $new = "<?php\n";
        for ($i = 0; $i < 30; $i++) $new .= "\$conf['n$i'] = $i;\n";
        $this->put('local.php', $new);
        $this->assertCount(30, $this->summary($watch)['added']);
    }

    public function testRemovedLinesAreListedFromTheFirst(): void
    {
        $this->put('local.php', "<?php\n\$conf['a'] = 1;\n\$conf['b'] = 2;\n\$conf['c'] = 3;\n");
        $watch = new ConfigWatch($this->audit);
        $watch->check();
        $this->put('local.php', "<?php\n\$conf['b'] = 2;\n");
        $this->assertSame(
            ["\$conf['a'] = 1;", "\$conf['c'] = 3;"],
            $this->summary($watch)['removed']
        );
    }

    // --- users

    protected function users(string ...$lines): string
    {
        return "# comment\n" . implode("\n", $lines) . "\n";
    }

    public function testUserChangesNameTheFieldsThatChanged(): void
    {
        $this->put('users.auth.php', $this->users(
            'a:hash:Name A:a@example.com:user',
            'b:hash:Name B:b@example.com:user',
            'c:hash:Name C:c@example.com:user',
            'd:hash:Name D:d@example.com:user',
            'e:hash:Name E:e@example.com:user',
            'gone:hash:Gone:gone@example.com:user'
        ));
        $watch = new ConfigWatch($this->audit);
        $watch->check();
        $this->put('users.auth.php', $this->users(
            'a:other:Name A:a@example.com:user',
            'b:hash:Other:b@example.com:user',
            'c:hash:Name C:other@example.com:user',
            'd:hash:Name D:d@example.com:user,admin',
            'e:hash2:Name E2:e@example.com:user',
            'new:hash:New:new@example.com:user',
            'short:only:three'
        ));
        $summary = $this->changes($watch)['users.auth.php']['summary'];
        $this->assertSame(['new'], $summary['added']);
        $this->assertSame(['gone'], $summary['removed']);
        $this->assertSame(
            ['a' => ['password'], 'b' => ['name'], 'c' => ['mail'], 'd' => ['groups'], 'e' => ['password', 'name']],
            $summary['modified']
        );
    }

    public function testUserLinesAreTrimmedAndOddOnesSkippedWithoutStoppingTheScan(): void
    {
        $this->put('users.auth.php', "short:line\n");
        $watch = new ConfigWatch($this->audit);
        $watch->check();
        $this->put('users.auth.php', "short:line\n   \n  # indented comment\n  ok:h:N:m@example.com:g\n");
        $summary = $this->changes($watch)['users.auth.php']['summary'];
        $this->assertSame(['ok'], $summary['added']);
        $this->assertSame([], $summary['removed']);
        $this->assertSame([], $summary['modified']);
    }

    public function testUserFingerprintsNeverLeakValues(): void
    {
        $this->put('users.auth.php', $this->users('a:SECRETHASH:Alice:alice@example.com:user'));
        $watch = new ConfigWatch($this->audit);
        $watch->check();
        $state = (string)file_get_contents($this->audit . '/.watch/state.json');
        $this->assertStringContainsString(sha1('SECRETHASH'), $state);
        foreach (['SECRETHASH', 'Alice', 'alice@example.com'] as $value) {
            $this->assertStringNotContainsString($value, $state);
        }
    }
}
