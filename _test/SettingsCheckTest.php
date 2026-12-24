<?php

namespace dokuwiki\plugin\security\test;

use dokuwiki\plugin\security\Check\Settings;
use dokuwiki\plugin\security\Finding;
use DokuWikiTest;

/**
 * The settings group of the security check: what each core setting is judged by
 *
 * @group plugin_security
 * @group plugins
 */
class SettingsCheckTest extends DokuWikiTest
{
    /** @var string[] */
    protected $pluginsEnabled = ['security', 'config', 'htmlok', 'inlinejs'];

    public function setUp(): void
    {
        global $conf, $auth;
        parent::setUp();
        $auth = null;
        $conf['useacl'] = 1;
        $conf['authtype'] = 'authplain';
        $conf['disableactions'] = 'register';
        $conf['passcrypt'] = 'bcrypt';
        $conf['securecookie'] = 1;
        $conf['samesitecookie'] = 'Lax';
        $conf['remote'] = 0;
        $conf['remoteuser'] = '';
        $conf['remotecors'] = '';
        $conf['allowdebug'] = 0;
        $conf['fullpath'] = 0;
        $conf['fetchsize'] = 0;
        $conf['mailguard'] = 'hex';
        $conf['iexssprotect'] = 1;
        $conf['updatecheck'] = 1;
        $conf['plugin']['security']['throttle_ip'] = 10;
        $conf['plugin']['security']['throttle_window'] = 15;
    }

    protected function plugin(): \helper_plugin_security
    {
        $plugin = plugin_load('helper', 'security');
        $this->assertInstanceOf(\helper_plugin_security::class, $plugin);
        return $plugin;
    }

    /**
     * @return array<string, Finding>
     */
    protected function findings(): array
    {
        $out = [];
        foreach ((new Settings($this->plugin()))->findings() as $finding) $out[$finding->id] = $finding;
        return $out;
    }

    protected function lang(string $key): string
    {
        return (string)$this->plugin()->getLang($key);
    }

    /**
     * @param array<string, mixed> $expected
     */
    protected function assertFinding(Finding $finding, array $expected): void
    {
        $actual = [
            'group' => $finding->group,
            'current' => $finding->current,
            'recommended' => $finding->recommended,
            'status' => $finding->status,
            'fixable' => $finding->fixable,
            'note' => $finding->note,
        ];
        // nothing is "fixable" that is fine already: the Finding itself sees to that
        if (($expected['status'] ?? '') === 'ok') $expected['fixable'] = false;
        $expected += ['group' => 'settings'];
        ksort($expected);
        ksort($actual);
        $this->assertSame($expected, $actual, $finding->id);
    }

    public function testAWellConfiguredWikiIsAllOkInTheOrderShown(): void
    {
        $findings = $this->findings();
        $this->assertSame(
            [
                'set.useacl', 'set.register', 'set.passcrypt', 'set.securecookie', 'set.samesitecookie', 'set.remote',
                'set.allowdebug', 'set.fullpath', 'set.fetchsize', 'set.mailguard', 'set.iexssprotect',
                'set.throttle', 'set.updatecheck',
            ],
            array_keys($findings)
        );
        foreach ($findings as $id => $finding) {
            $this->assertSame(Finding::OK, $finding->status, $id);
        }
    }

    public function testAccessControl(): void
    {
        global $conf;
        $this->assertFinding($this->findings()['set.useacl'], [
            'current' => 'on', 'recommended' => 'on', 'status' => 'ok', 'fixable' => false, 'note' => '',
        ]);
        $conf['useacl'] = 0;
        $this->assertFinding($this->findings()['set.useacl'], [
            'current' => 'off', 'recommended' => 'on', 'status' => 'error', 'fixable' => false,
            'note' => $this->lang('note_set_useacl'),
        ]);
    }

    /**
     * @return array<string, array{int, string, bool}>
     */
    public static function registration(): array
    {
        return [
            'open' => [1, '', true],
            'other actions disabled' => [1, 'index,search', true],
            'closed' => [1, 'register', false],
            'closed among others' => [1, 'index, register ,search', false],
            'similar name' => [1, 'registers', true],
            'no ACL' => [0, '', false],
        ];
    }

    /**
     * @dataProvider registration
     */
    public function testWhoCanRegister(int $useacl, string $disabled, bool $open): void
    {
        global $conf;
        $conf['useacl'] = $useacl;
        $conf['disableactions'] = $disabled;
        $expected = $open
            ? ['current' => 'anyone can register', 'status' => 'warn', 'note' => $this->lang('note_set_register')]
            : ['current' => 'closed', 'status' => 'ok', 'note' => ''];
        $expected += ['recommended' => 'closed', 'fixable' => false];
        $this->assertFinding($this->findings()['set.register'], $expected);
    }

    /**
     * @return array<string, array{string, string}>
     */
    public static function hashes(): array
    {
        return [
            'bcrypt' => ['bcrypt', 'ok'], 'argon2i' => ['argon2i', 'ok'], 'argon2id' => ['argon2id', 'ok'],
            'smd5' => ['smd5', 'warn'], 'md5' => ['md5', 'warn'], 'sha1' => ['sha1', 'warn'], 'empty' => ['', 'warn'],
            'case matters' => ['BCRYPT', 'warn'],
        ];
    }

    /**
     * @dataProvider hashes
     */
    public function testPasswordHash(string $hash, string $status): void
    {
        global $conf;
        $conf['passcrypt'] = $hash;
        $this->assertFinding($this->findings()['set.passcrypt'], [
            'current' => $hash, 'recommended' => 'bcrypt', 'status' => $status, 'fixable' => true,
            'note' => $this->lang('note_set_passcrypt'),
        ]);
    }

    public function testCookies(): void
    {
        global $conf;
        $conf['securecookie'] = 0;
        $this->assertFinding($this->findings()['set.securecookie'], [
            'current' => 'off', 'recommended' => 'on', 'status' => 'warn', 'fixable' => true,
            'note' => $this->lang('note_set_securecookie'),
        ]);
        $conf['securecookie'] = 1;
        $this->assertFinding($this->findings()['set.securecookie'], [
            'current' => 'on', 'recommended' => 'on', 'status' => 'ok', 'fixable' => true, 'note' => '',
        ]);
        foreach (['Lax' => 'ok', 'Strict' => 'ok', 'None' => 'warn', 'lax' => 'warn'] as $value => $status) {
            $conf['samesitecookie'] = $value;
            $this->assertFinding($this->findings()['set.samesitecookie'], [
                'current' => $value, 'recommended' => 'Lax', 'status' => $status, 'fixable' => true, 'note' => '',
            ]);
        }
        $conf['samesitecookie'] = '';
        $this->assertFinding($this->findings()['set.samesitecookie'], [
            'current' => '(empty)', 'recommended' => 'Lax', 'status' => 'warn', 'fixable' => true, 'note' => '',
        ]);
    }

    public function testTheApi(): void
    {
        global $conf;
        $off = ['current' => 'off', 'recommended' => 'off, or named users/groups', 'status' => 'ok',
            'fixable' => false, 'note' => ''];
        $this->assertFinding($this->findings()['set.remote'], $off);

        $conf['remote'] = 1;
        $conf['remoteuser'] = '';
        $this->assertFinding($this->findings()['set.remote'], [
            'current' => 'every user', 'status' => 'warn', 'note' => $this->lang('note_set_remoteuser'),
        ] + $off);

        $conf['remoteuser'] = '  @admin ';
        $this->assertFinding($this->findings()['set.remote'], ['current' => '@admin'] + $off);

        $conf['remoteuser'] = '!!not set!!';
        $this->assertFinding($this->findings()['set.remote'], $off);
        $conf['remote'] = 0;
        $conf['remoteuser'] = '@admin';
        $this->assertFinding($this->findings()['set.remote'], $off);
    }

    public function testCrossOriginApiAccessIsOnlyJudgedWhileTheApiIsOn(): void
    {
        global $conf;
        $conf['remotecors'] = '*';
        $this->assertArrayNotHasKey('set.remotecors', $this->findings());
        $conf['remote'] = 1;
        $conf['remoteuser'] = '@admin';
        $this->assertFinding($this->findings()['set.remotecors'], [
            'current' => '*', 'recommended' => '(empty)', 'status' => 'warn', 'fixable' => false,
            'note' => $this->lang('note_set_remotecors'),
        ]);
        $conf['remotecors'] = ' https://example.com ';
        $this->assertFinding($this->findings()['set.remotecors'], [
            'current' => 'https://example.com', 'recommended' => '(empty)', 'status' => 'info', 'fixable' => false,
            'note' => $this->lang('note_set_remotecors'),
        ]);
        $conf['remotecors'] = '   ';
        $this->assertArrayNotHasKey('set.remotecors', $this->findings());
    }

    public function testDebuggingAndPathSettings(): void
    {
        global $conf;
        $conf['allowdebug'] = 1;
        $conf['fullpath'] = 1;
        $findings = $this->findings();
        foreach (['allowdebug', 'fullpath'] as $key) {
            $this->assertFinding($findings["set.$key"], [
                'current' => 'on', 'recommended' => 'off', 'status' => 'warn', 'fixable' => true,
                'note' => $this->lang("note_set_$key"),
            ]);
        }
        $conf['allowdebug'] = 0;
        $this->assertFinding($this->findings()['set.allowdebug'], [
            'current' => 'off', 'recommended' => 'off', 'status' => 'ok', 'fixable' => true, 'note' => '',
        ]);
    }

    public function testFetchSize(): void
    {
        global $conf;
        $this->assertFinding($this->findings()['set.fetchsize'], [
            'current' => '0', 'recommended' => '0', 'status' => 'ok', 'fixable' => true, 'note' => '',
        ]);
        $conf['fetchsize'] = '2048';
        $this->assertFinding($this->findings()['set.fetchsize'], [
            'current' => '2048', 'recommended' => '0', 'status' => 'warn', 'fixable' => true,
            'note' => $this->lang('note_set_fetchsize'),
        ]);
        $conf['fetchsize'] = -5;
        $this->assertSame('ok', $this->findings()['set.fetchsize']->status);
        $this->assertSame('-5', $this->findings()['set.fetchsize']->current);
    }

    public function testMailGuardAndIeProtection(): void
    {
        global $conf;
        foreach (['hex' => 'ok', 'visible' => 'ok', 'none' => 'warn'] as $value => $status) {
            $conf['mailguard'] = $value;
            $this->assertFinding($this->findings()['set.mailguard'], [
                'current' => $value, 'recommended' => 'hex', 'status' => $status, 'fixable' => true, 'note' => '',
            ]);
        }
        $conf['iexssprotect'] = 0;
        $this->assertFinding($this->findings()['set.iexssprotect'], [
            'current' => 'off', 'recommended' => 'on', 'status' => 'warn', 'fixable' => true,
            'note' => $this->lang('note_set_iexssprotect'),
        ]);
    }

    public function testThrottling(): void
    {
        global $conf;
        $this->assertFinding($this->findings()['set.throttle'], [
            'current' => '10 / 15 min', 'recommended' => '10 / 15 min', 'status' => 'ok', 'fixable' => true,
            'note' => '',
        ]);
        $conf['plugin']['security']['throttle_ip'] = '5';
        $conf['plugin']['security']['throttle_window'] = '30';
        $this->assertSame('5 / 30 min', $this->findings()['set.throttle']->current);
        $conf['plugin']['security']['throttle_ip'] = 0;
        $this->assertFinding($this->findings()['set.throttle'], [
            'current' => 'off', 'recommended' => '10 / 15 min', 'status' => 'warn', 'fixable' => true,
            'note' => $this->lang('note_set_throttle'),
        ]);
    }

    public function testUpdateCheck(): void
    {
        global $conf;
        $conf['updatecheck'] = 0;
        $this->assertFinding($this->findings()['set.updatecheck'], [
            'current' => 'off', 'recommended' => 'on', 'status' => 'warn', 'fixable' => true,
            'note' => $this->lang('note_set_updatecheck'),
        ]);
    }

    public function testExtensionsThatBringBackRawContentAreNamed(): void
    {
        $made = [];
        try {
            foreach (['htmlok', 'inlinejs'] as $name) {
                if (is_dir(DOKU_PLUGIN . $name)) continue;
                mkdir(DOKU_PLUGIN . $name);
                $made[] = DOKU_PLUGIN . $name;
            }
            $raw = [];
            foreach ((new Settings($this->plugin()))->findings() as $finding) {
                if ($finding->id === 'set.rawcontent') $raw[] = $finding;
            }
            $this->assertCount(2, $raw);
            $this->assertSame(['htmlok', 'inlinejs'], array_map(static fn($f) => $f->current, $raw));
            $this->assertFinding($raw[0], [
                'current' => 'htmlok', 'recommended' => 'none', 'status' => 'warn', 'fixable' => false,
                'note' => $this->lang('note_set_rawcontent'),
            ]);
        } finally {
            foreach ($made as $dir) rmdir($dir);
        }
        $this->assertArrayNotHasKey('set.rawcontent', $this->findings());
    }

    // --- changing a setting

    public function testChangingAnUnknownSettingIsRefused(): void
    {
        $this->expectExceptionMessage('Unknown setting no_such_setting');
        (new Settings($this->plugin()))->setConf('no_such_setting', 1);
    }

    public function testChangingASettingSavesItAndSaysWhat(): void
    {
        $file = DOKU_CONF . 'local.php';
        $backup = file_exists($file) ? file_get_contents($file) : false;
        try {
            $this->assertSame("fetchsize = '5'", (new Settings($this->plugin()))->setConf('fetchsize', '5'));
            $this->assertStringContainsString("\$conf['fetchsize'] = 5;", (string)file_get_contents($file));
            $this->assertSame('allowdebug = true', (new Settings($this->plugin()))->setConf('allowdebug', true));
            $this->assertStringContainsString("\$conf['allowdebug'] = 1;", (string)file_get_contents($file));
        } finally {
            if ($backup === false) @unlink($file);
            else file_put_contents($file, $backup);
        }
    }

    public function testChangingASettingNeedsTheConfigPlugin(): void
    {
        global $plugin_controller;
        $plugin_controller->disable('config');
        try {
            $this->expectExceptionMessage('The config plugin is disabled');
            (new Settings($this->plugin()))->setConf('allowdebug', 0);
        } finally {
            $plugin_controller->enable('config');
        }
    }
}
