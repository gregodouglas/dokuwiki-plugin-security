<?php

namespace dokuwiki\plugin\security\test;

use DokuWikiTest;

/**
 * The secrets helper: environment, then secrets file, then configuration
 *
 * @group plugin_security
 * @group plugins
 */
class SecretsTest extends DokuWikiTest
{
    /** @var string[] */
    protected $pluginsEnabled = ['security'];

    protected string $dir;

    public function setUp(): void
    {
        global $conf;
        parent::setUp();
        $this->dir = TMP_DIR . '/secrets_' . uniqid();
        mkdir($this->dir, 0700);
        $conf['plugin']['security']['secrets_dir'] = $this->dir;
        putenv('DOKUWIKI_EXAMPLE_APITOKEN');
        unset($_SERVER['DOKUWIKI_EXAMPLE_APITOKEN'], $conf['plugin']['example']);
    }

    public function tearDown(): void
    {
        putenv('DOKUWIKI_EXAMPLE_APITOKEN');
        parent::tearDown();
    }

    protected function helper(): \helper_plugin_security
    {
        $plugin = plugin_load('helper', 'security');
        if (!$plugin instanceof \helper_plugin_security) $this->fail('The security plugin is not loaded');
        return $plugin;
    }

    protected function writeSecret(string $value, int $mode = 0600): string
    {
        $file = $this->dir . '/example.apitoken';
        file_put_contents($file, $value);
        chmod($file, $mode);
        return $file;
    }

    public function testNotSet(): void
    {
        $this->assertSame('', $this->helper()->secret('example.apitoken'));
        $this->assertSame('', $this->helper()->describe('example.apitoken')['source']);
    }

    public function testConfigurationFallback(): void
    {
        global $conf;
        $conf['plugin']['example']['apitoken'] = 'from-conf';
        $this->assertSame('from-conf', $this->helper()->secret('example.apitoken'));
        $this->assertSame('conf', $this->helper()->describe('example.apitoken')['source']);
    }

    public function testFileWinsOverConfiguration(): void
    {
        global $conf;
        $conf['plugin']['example']['apitoken'] = 'from-conf';
        $this->writeSecret("from-file\n");
        $this->assertSame('from-file', $this->helper()->secret('example.apitoken'));
        $found = $this->helper()->describe('example.apitoken');
        $this->assertSame('file', $found['source']);
        $this->assertSame([], $found['warnings']);
        $this->assertArrayNotHasKey('value', $found);
    }

    public function testEnvironmentWinsOverFile(): void
    {
        $this->writeSecret('from-file');
        putenv('DOKUWIKI_EXAMPLE_APITOKEN=from-env');
        $this->assertSame('from-env', $this->helper()->secret('example.apitoken'));
        $this->assertSame('DOKUWIKI_EXAMPLE_APITOKEN', $this->helper()->describe('example.apitoken')['where']);
    }

    public function testReadableFileIsUsedButWarned(): void
    {
        $this->writeSecret('from-file', 0644);
        $this->assertSame('from-file', $this->helper()->secret('example.apitoken'));
        $warnings = $this->helper()->describe('example.apitoken')['warnings'];
        $this->assertCount(1, $warnings);
        $this->assertStringContainsString('chmod 600', $warnings[0]);
    }

    public function testFileInsideDokuWikiIsWarned(): void
    {
        $file = DOKU_INC . 'data/tmp/example.apitoken';
        global $conf;
        $conf['plugin']['security']['secrets_dir'] = dirname($file);
        io_saveFile($file, 'x');
        chmod($file, 0600);
        $warnings = $this->helper()->fileWarnings($file);
        $this->assertStringContainsString('inside the DokuWiki folder', implode(' ', $warnings));
    }

    public function testDefaultFolderIsOutsideDokuWiki(): void
    {
        global $conf;
        $conf['plugin']['security']['secrets_dir'] = '';
        $this->assertSame(rtrim(dirname(rtrim(DOKU_INC, '/')), '/') . '/secrets', $this->helper()->dir());
        $this->assertStringStartsNotWith(rtrim(DOKU_INC, '/') . '/', $this->helper()->dir());
    }

    public function testBadNamesAreRefused(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->helper()->secret('../etc/passwd');
    }
}
