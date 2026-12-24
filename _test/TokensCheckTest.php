<?php

namespace dokuwiki\plugin\security\test;

use dokuwiki\plugin\security\AuditLog;
use dokuwiki\plugin\security\Check\Tokens;
use dokuwiki\plugin\security\Finding;
use dokuwiki\plugin\security\Hardening;
use DokuWikiTest;

/**
 * The tokens group of the security check (this plugin's own protections), and what Apply does for each id
 *
 * @group plugin_security
 * @group plugins
 */
class TokensCheckTest extends DokuWikiTest
{
    /** @var string[] */
    protected $pluginsEnabled = ['security', 'config'];

    protected string $secrets;

    public function setUp(): void
    {
        global $conf;
        parent::setUp();
        $conf['plugin']['security']['token_maxage'] = 365;
        $conf['plugin']['security']['token_mask'] = 1;
        $conf['plugin']['security']['audit'] = 1;
        $conf['plugin']['security']['audit_syslog'] = 1;
        $this->secrets = TMP_DIR . '/tokcheck_' . uniqid();
        mkdir($this->secrets, 0700);
        $conf['plugin']['security']['secrets_dir'] = $this->secrets;
        foreach (glob(AuditLog::defaultDir() . '/*.jsonl') ?: [] as $file) unlink($file);
    }

    protected function plugin(): \helper_plugin_security
    {
        $plugin = plugin_load('helper', 'security');
        $this->assertInstanceOf(\helper_plugin_security::class, $plugin);
        return $plugin;
    }

    protected function lang(string $key, string ...$args): string
    {
        return vsprintf((string)$this->plugin()->getLang($key), $args);
    }

    /**
     * @return list<string|bool>
     */
    protected function row(Finding $f): array
    {
        return [$f->current, $f->recommended, $f->status, $f->fixable, $f->note];
    }

    /**
     * @return array<string, Finding>
     */
    protected function findings(): array
    {
        $out = [];
        foreach ((new Tokens($this->plugin()))->findings() as $finding) $out[$finding->id] = $finding;
        return $out;
    }

    public function testTheGroupsFindingsInOrder(): void
    {
        $this->assertSame(
            ['tok.maxage', 'tok.mask', 'tok.audit', 'tok.syslog', 'tok.chain', 'tok.secrets'],
            array_keys($this->findings())
        );
        foreach ($this->findings() as $finding) $this->assertSame('tokens', $finding->group);
    }

    public function testTheMaximumAgeOfTokens(): void
    {
        global $conf;
        $f = $this->findings()['tok.maxage'];
        $this->assertSame(['365', '365', 'ok', false, ''], $this->row($f));
        $conf['plugin']['security']['token_maxage'] = '30';
        $this->assertSame('30', $this->findings()['tok.maxage']->current);
        $this->assertSame('ok', $this->findings()['tok.maxage']->status);
        $conf['plugin']['security']['token_maxage'] = 0;
        $f = $this->findings()['tok.maxage'];
        $this->assertSame(
            ['never', '365', 'warn', true, $this->lang('note_tok_maxage')],
            $this->row($f)
        );
    }

    public function testMaskingAndTheAuditLogAreExpectedToBeOn(): void
    {
        global $conf;
        foreach (['tok.mask' => 'token_mask', 'tok.audit' => 'audit'] as $id => $setting) {
            $f = $this->findings()[$id];
            $this->assertSame(['on', 'on', 'ok', false, ''], $this->row($f), $id);
            $conf['plugin']['security'][$setting] = 0;
            $f = $this->findings()[$id];
            $this->assertSame(['off', 'on', 'warn', true, ''], $this->row($f), $id);
        }
    }

    public function testTheSyslogCopyIsOnlyAnInformation(): void
    {
        global $conf;
        $f = $this->findings()['tok.syslog'];
        $this->assertSame(['on', 'on', 'ok', false, ''], $this->row($f));
        $conf['plugin']['security']['audit_syslog'] = 0;
        $f = $this->findings()['tok.syslog'];
        $this->assertSame(
            ['off', 'on', 'info', false, $this->lang('note_tok_syslog')],
            $this->row($f)
        );
    }

    public function testTheChainRowNeedsTheAuditLog(): void
    {
        global $conf;
        $conf['plugin']['security']['audit'] = 0;
        $this->assertArrayNotHasKey('tok.chain', $this->findings());
    }

    public function testAnIntactChainIsCounted(): void
    {
        $log = new AuditLog();
        for ($i = 0; $i < 4; $i++) $log->write('login', 'success');
        $f = $this->findings()['tok.chain'];
        $this->assertSame([$this->lang('val_chain_ok', '3'), '', 'ok', false, ''], $this->row($f));
    }

    public function testAChainThatStartsAfterPrunedEntriesSaysWhere(): void
    {
        $dir = AuditLog::defaultDir();
        io_mkdir_p($dir);
        file_put_contents("$dir/2020-01-01.jsonl", json_encode(['event' => 'a', 'prev' => 'gone']) . "\n");
        $f = $this->findings()['tok.chain'];
        $this->assertSame('ok', $f->status);
        $this->assertSame($this->lang('note_tok_chain_start', '2020-01-01.jsonl:1'), $f->note);
        $this->assertNotSame('', $f->note);
    }

    public function testBrokenLinksAreCountedAndAtMostFiveNamed(): void
    {
        $dir = AuditLog::defaultDir();
        io_mkdir_p($dir);
        $lines = [json_encode(['event' => 'a', 'prev' => ''])];
        for ($i = 0; $i < 8; $i++) $lines[] = "garbage $i";
        file_put_contents("$dir/2020-01-01.jsonl", implode("\n", $lines) . "\n");
        $f = $this->findings()['tok.chain'];
        $this->assertSame('error', $f->status);
        $this->assertFalse($f->fixable);
        $this->assertSame(
            $this->lang(
                'val_chain_broken',
                '8',
                '2020-01-01.jsonl:2, 2020-01-01.jsonl:3, 2020-01-01.jsonl:4, 2020-01-01.jsonl:5, 2020-01-01.jsonl:6'
            ),
            $f->current
        );
        $this->assertSame($this->lang('note_tok_chain_broken'), $f->note);
    }

    public function testSecretsFilesAreCountedOrTheirWarningsListed(): void
    {
        $f = $this->findings()['tok.secrets'];
        $this->assertSame(['0', '', 'info', false], [$f->current, $f->recommended, $f->status, $f->fixable]);
        $this->assertSame($this->lang('note_tok_secrets', $this->secrets), $f->note);

        file_put_contents("$this->secrets/one.secret", 'x');
        chmod("$this->secrets/one.secret", 0600);
        file_put_contents("$this->secrets/two.secret", 'x');
        chmod("$this->secrets/two.secret", 0600);
        $this->assertSame('2', $this->findings()['tok.secrets']->current);
        $this->assertSame('info', $this->findings()['tok.secrets']->status);

        chmod("$this->secrets/two.secret", 0644);
        $f = $this->findings()['tok.secrets'];
        $this->assertSame('warn', $f->status);
        $this->assertSame('two.secret: other users can read it (mode 644): chmod 600', $f->current);
        chmod("$this->secrets/one.secret", 0604);
        $this->assertSame(
            'one.secret: other users can read it (mode 604): chmod 600; '
            . 'two.secret: other users can read it (mode 644): chmod 600',
            $this->findings()['tok.secrets']->current
        );
    }

    // --- what Apply does

    /**
     * @return array<string, array{string, string}>
     */
    public static function fixes(): array
    {
        return [
            'passcrypt' => ['set.passcrypt', "passcrypt = 'bcrypt'"],
            'securecookie' => ['set.securecookie', 'securecookie = 1'],
            'samesite' => ['set.samesitecookie', "samesitecookie = 'Lax'"],
            'allowdebug' => ['set.allowdebug', 'allowdebug = 0'],
            'fullpath' => ['set.fullpath', 'fullpath = 0'],
            'fetchsize' => ['set.fetchsize', 'fetchsize = 0'],
            'mailguard' => ['set.mailguard', "mailguard = 'hex'"],
            'iexssprotect' => ['set.iexssprotect', 'iexssprotect = 1'],
            'updatecheck' => ['set.updatecheck', 'updatecheck = 1'],
            'throttle' => ['set.throttle', 'plugin____security____throttle_ip = 10'],
            'maxage' => ['tok.maxage', 'plugin____security____token_maxage = 365'],
            'mask' => ['tok.mask', 'plugin____security____token_mask = 1'],
            'audit' => ['tok.audit', 'plugin____security____audit = 1'],
        ];
    }

    /**
     * @dataProvider fixes
     */
    public function testApplyDoesWhatTheFindingRecommends(string $id, string $done): void
    {
        $file = DOKU_CONF . 'local.php';
        $backup = file_exists($file) ? file_get_contents($file) : false;
        try {
            $this->assertSame($done, (new Hardening($this->plugin(), false))->apply($id));
        } finally {
            if ($backup === false) @unlink($file);
            else file_put_contents($file, $backup);
        }
    }

    public function testApplyFixesFilePermissions(): void
    {
        $this->assertStringStartsWith('chmod o-rwx', (new Hardening($this->plugin(), false))->apply('file.perms'));
    }

    public function testApplyRunsTheIntegrityCheckOnARelease(): void
    {
        if (is_file(DOKU_INC . 'VERSION')) $this->markTestSkipped('a VERSION file exists: it would download');
        $this->expectExceptionMessage('Not a release (no VERSION file)');
        (new Hardening($this->plugin(), false))->apply('file.integrity');
    }

    public function testApplyRefusesWhatItCannotFix(): void
    {
        foreach (['set.useacl', 'acl.anon_edit', '', 'tok.chain'] as $id) {
            try {
                (new Hardening($this->plugin(), false))->apply($id);
                $this->fail("$id was applied");
            } catch (\InvalidArgumentException $e) {
                $this->assertSame('Nothing to apply for ' . $id, $e->getMessage());
            }
        }
    }
}
