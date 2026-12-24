<?php

namespace dokuwiki\plugin\security\test;

use DokuWikiTest;

/**
 * The secrets helper: which names are valid, the lookup order, and the warnings about where a secret is kept
 *
 * @group plugin_security
 * @group plugins
 */
class SecretsBehaviourTest extends DokuWikiTest
{
    /** @var string[] */
    protected $pluginsEnabled = ['security'];

    protected string $dir;

    public function setUp(): void
    {
        global $conf;
        parent::setUp();
        $this->dir = TMP_DIR . '/secretsbeh_' . uniqid();
        mkdir($this->dir, 0700);
        $conf['plugin']['security']['secrets_dir'] = $this->dir;
        putenv('DOKUWIKI_EXAMPLE_APITOKEN');
        unset($_SERVER['DOKUWIKI_EXAMPLE_APITOKEN'], $conf['plugin']['example']);
    }

    public function tearDown(): void
    {
        putenv('DOKUWIKI_EXAMPLE_APITOKEN');
        unset($_SERVER['DOKUWIKI_EXAMPLE_APITOKEN']);
        parent::tearDown();
    }

    protected function helper(): \helper_plugin_security
    {
        $plugin = plugin_load('helper', 'security');
        $this->assertInstanceOf(\helper_plugin_security::class, $plugin);
        return $plugin;
    }

    protected function secretFile(string $content, int $mode = 0600, string $name = 'example.apitoken'): string
    {
        $file = $this->dir . '/' . $name;
        file_put_contents($file, $content);
        chmod($file, $mode);
        return $file;
    }

    // --- names

    /**
     * @return array<string, array{string}>
     */
    public static function badNames(): array
    {
        return [
            'traversal' => ['x/../etc.passwd'],
            'leading text' => ['../a.b'],
            'trailing text' => ['a.b/../c'],
            'three parts' => ['a.b.c'],
            'no dot' => ['plain'],
            'upper case' => ['Example.Token'],
            'empty side' => ['.token'],
            'empty other side' => ['plugin.'],
            'space' => ['a.b c'],
            'dash' => ['a.b-c'],
            'empty' => [''],
        ];
    }

    /**
     * @dataProvider badNames
     */
    public function testBadNamesAreRefusedWithTheName(string $name): void
    {
        try {
            $this->helper()->secret($name);
            $this->fail('expected an exception');
        } catch (\InvalidArgumentException $e) {
            $this->assertSame('Secret names look like plugin.setting: ' . $name, $e->getMessage());
        }
        $this->expectException(\InvalidArgumentException::class);
        $this->helper()->describe($name);
    }

    public function testEnvironmentVariableNames(): void
    {
        $this->assertSame('DOKUWIKI_EXAMPLE_APITOKEN', \helper_plugin_security::envName('example.apitoken'));
        $this->assertSame('DOKUWIKI_A_1_B_2', \helper_plugin_security::envName('a_1.b_2'));
    }

    // --- lookup order

    public function testTheEnvironmentValueIsTrimmedAndDescribed(): void
    {
        putenv("DOKUWIKI_EXAMPLE_APITOKEN=  from-env \n");
        $this->secretFile('from-file');
        $this->assertSame('from-env', $this->helper()->secret('example.apitoken'));
        $this->assertSame(
            ['source' => 'env', 'where' => 'DOKUWIKI_EXAMPLE_APITOKEN', 'warnings' => []],
            $this->helper()->describe('example.apitoken')
        );
    }

    public function testAnEnvironmentVariableOfOnlyWhitespaceIsIgnored(): void
    {
        putenv('DOKUWIKI_EXAMPLE_APITOKEN=   ');
        $this->secretFile('from-file');
        $this->assertSame('from-file', $this->helper()->secret('example.apitoken'));
        putenv('DOKUWIKI_EXAMPLE_APITOKEN=');
        $this->assertSame('from-file', $this->helper()->secret('example.apitoken'));
    }

    public function testTheServerVariableIsUsedWhenTheEnvironmentHasNothing(): void
    {
        $_SERVER['DOKUWIKI_EXAMPLE_APITOKEN'] = ' from-server ';
        $this->secretFile('from-file');
        $this->assertSame('from-server', $this->helper()->secret('example.apitoken'));
        $this->assertSame('env', $this->helper()->describe('example.apitoken')['source']);
        $_SERVER['DOKUWIKI_EXAMPLE_APITOKEN'] = '   ';
        $this->assertSame('from-file', $this->helper()->secret('example.apitoken'));
    }

    public function testTheEnvironmentBeatsTheServerVariable(): void
    {
        $_SERVER['DOKUWIKI_EXAMPLE_APITOKEN'] = 'from-server';
        putenv('DOKUWIKI_EXAMPLE_APITOKEN=from-env');
        $this->assertSame('from-env', $this->helper()->secret('example.apitoken'));
    }

    public function testTheFileValueIsTrimmedAndDescribedWithItsPath(): void
    {
        $file = $this->secretFile("  from-file \n\n");
        $this->assertSame('from-file', $this->helper()->secret('example.apitoken'));
        $this->assertSame(
            ['source' => 'file', 'where' => $file, 'warnings' => []],
            $this->helper()->describe('example.apitoken')
        );
    }

    public function testAnEmptyFileFallsBackToTheConfigurationAndKeepsItsWarning(): void
    {
        global $conf;
        $this->secretFile("  \n");
        $conf['plugin']['example']['apitoken'] = 'from-conf';
        $this->assertSame('from-conf', $this->helper()->secret('example.apitoken'));
        $this->assertSame(
            [
                'source' => 'conf',
                'where' => "\$conf['plugin']['example']['apitoken']",
                'warnings' => ['the file is empty'],
            ],
            $this->helper()->describe('example.apitoken')
        );
    }

    public function testAnEmptyFileAndNothingElseIsReportedWithoutASource(): void
    {
        $this->secretFile('');
        $this->assertSame('', $this->helper()->secret('example.apitoken'));
        $this->assertSame(
            ['source' => '', 'where' => '', 'warnings' => ['the file is empty']],
            $this->helper()->describe('example.apitoken')
        );
    }

    public function testOnlyTextSettingsCount(): void
    {
        global $conf;
        $conf['plugin']['example']['apitoken'] = ['not', 'text'];
        $this->assertSame('', $this->helper()->secret('example.apitoken'));
        $conf['plugin']['example']['apitoken'] = '';
        $this->assertSame('', $this->helper()->secret('example.apitoken'));
        $conf['plugin']['example']['apitoken'] = 0;
        $this->assertSame('', $this->helper()->secret('example.apitoken'));
        $found = $this->helper()->describe('example.apitoken');
        $this->assertSame(['source' => '', 'where' => '', 'warnings' => []], $found);
    }

    public function testADirectoryOfTheRightNameIsNotASecret(): void
    {
        mkdir($this->dir . '/example.apitoken');
        $this->assertSame('', $this->helper()->secret('example.apitoken'));
        $this->assertSame([], $this->helper()->describe('example.apitoken')['warnings']);
    }

    public function testASecretWithAnOpenFileIsReportedWithItsWarnings(): void
    {
        $this->secretFile('x', 0644);
        $this->assertSame('x', $this->helper()->secret('example.apitoken'));
        $this->assertSame(
            ['other users can read it (mode 644): chmod 600'],
            $this->helper()->describe('example.apitoken')['warnings']
        );
    }

    // --- folder

    public function testTheConfiguredFolderIsTrimmedAndLosesItsTrailingSlash(): void
    {
        global $conf;
        $conf['plugin']['security']['secrets_dir'] = "  /srv/secrets/ \n";
        $this->assertSame('/srv/secrets', $this->helper()->dir());
        $conf['plugin']['security']['secrets_dir'] = '/srv/secrets///';
        $this->assertSame('/srv/secrets', $this->helper()->dir());
    }

    public function testTheDefaultFolderIsNextToTheDokuWikiFolder(): void
    {
        global $conf;
        $conf['plugin']['security']['secrets_dir'] = '   ';
        $this->assertSame(rtrim(dirname(rtrim(DOKU_INC, '/')), '/') . '/secrets', $this->helper()->dir());
    }

    // --- listing

    public function testOnlyProperlyNamedFilesAreListed(): void
    {
        $this->secretFile('x', 0600, 'good.one');
        $this->secretFile('x', 0600, 'also_good.two_2');
        $this->secretFile('x', 0600, 'Upper.Case');
        $this->secretFile('x', 0600, 'three.part.name');
        $this->secretFile('x', 0600, 'good.one~');
        $this->secretFile('x', 0600, 'a.b-c');
        $this->secretFile('x', 0600, 'noext');
        mkdir($this->dir . '/folder.name');
        $this->assertSame(['also_good.two_2', 'good.one'], $this->helper()->listFiles());
    }

    public function testNoFolderNoFiles(): void
    {
        global $conf;
        $conf['plugin']['security']['secrets_dir'] = $this->dir . '/missing';
        $this->assertSame([], $this->helper()->listFiles());
    }

    // --- warnings

    /**
     * @return array<string, array{int, list<string>}>
     */
    public static function fileModes(): array
    {
        return [
            'mode 600' => [0600, []],
            'mode 400' => [0400, []],
            'mode 604' => [0604, ['other users can read it (mode 604): chmod 600']],
            'mode 602' => [0602, ['other users can read it (mode 602): chmod 600']],
            'mode 601' => [0601, ['other users can read it (mode 601): chmod 600']],
            'mode 644' => [0644, ['other users can read it (mode 644): chmod 600']],
            'mode 666' => [0666, ['other users can read it (mode 666): chmod 600']],
        ];
    }

    /**
     * @dataProvider fileModes
     * @param list<string> $expected
     */
    public function testFileModes(int $mode, array $expected): void
    {
        $file = $this->secretFile('x', $mode);
        $this->assertSame($expected, $this->helper()->fileWarnings($file));
    }

    public function testAGroupThatIsTheSiteUsersOwnIsFineAnyOtherGroupIsNot(): void
    {
        $file = $this->secretFile('x', 0640);
        $this->assertSame([], $this->helper()->fileWarnings($file), 'our own group may read');
        $this->assertSame([], $this->helper()->fileWarnings($this->secretFile('x', 0660, 'second.token')));

        $other = posix_getegid() === 12345 ? 12346 : 12345;
        if (!@chgrp($file, $other)) $this->markTestSkipped('cannot change the group of a file here');
        clearstatcache();
        $this->assertSame(
            ['other users can read it (mode 640): chmod 600'],
            $this->helper()->fileWarnings($file)
        );
        // any group permission counts, the execute bit too
        chmod($file, 0610);
        clearstatcache();
        $this->assertSame(
            ['other users can read it (mode 610): chmod 600'],
            $this->helper()->fileWarnings($file)
        );
    }

    public function testTheFolderMustNotBeOpenToEveryone(): void
    {
        $file = $this->secretFile('x');
        foreach ([0700, 0750, 0770] as $mode) {
            chmod($this->dir, $mode);
            clearstatcache();
            $this->assertSame([], $this->helper()->fileWarnings($file), decoct($mode));
        }
        foreach ([0701, 0702, 0704, 0755, 0777] as $mode) {
            chmod($this->dir, $mode);
            clearstatcache();
            $this->assertSame(
                [sprintf('the secrets folder is open to everyone (mode %o): chmod 700', $mode)],
                $this->helper()->fileWarnings($file),
                decoct($mode)
            );
        }
        chmod($this->dir, 0700);
    }

    public function testBothWarningsComeTogether(): void
    {
        $file = $this->secretFile('x', 0644);
        chmod($this->dir, 0755);
        clearstatcache();
        $this->assertSame(
            [
                'other users can read it (mode 644): chmod 600',
                'the secrets folder is open to everyone (mode 755): chmod 700',
            ],
            $this->helper()->fileWarnings($file)
        );
        chmod($this->dir, 0700);
    }

    public function testAFileInsideTheDokuWikiFolderIsWarnedAboutAndOneBesideItIsNot(): void
    {
        $inside = DOKU_INC . 'data/tmp/secretsbeh';
        io_mkdir_p($inside);
        chmod($inside, 0700);
        $file = $inside . '/example.apitoken';
        file_put_contents($file, 'x');
        chmod($file, 0600);
        $this->assertSame(
            ['it is inside the DokuWiki folder: move the secrets folder outside the web root'],
            $this->helper()->fileWarnings($file)
        );

        $beside = rtrim(DOKU_INC, '/') . '-secretsbeh';
        if (!@mkdir($beside, 0700)) $this->markTestSkipped('cannot create a folder next to the DokuWiki folder');
        try {
            file_put_contents($beside . '/example.apitoken', 'x');
            chmod($beside . '/example.apitoken', 0600);
            $this->assertSame([], $this->helper()->fileWarnings($beside . '/example.apitoken'));
        } finally {
            @unlink($beside . '/example.apitoken');
            @rmdir($beside);
        }
    }

    public function testAMissingFileGivesNoWarningsOfItsOwn(): void
    {
        $this->assertSame([], $this->helper()->fileWarnings($this->dir . '/nothing.here'));
    }
}
