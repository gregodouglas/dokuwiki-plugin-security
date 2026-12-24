<?php

namespace dokuwiki\plugin\security\test;

use dokuwiki\plugin\security\Alerts;
use dokuwiki\plugin\security\AuditLog;
use DokuWikiTest;

/**
 * Alerts for the audit entries that matter
 *
 * @group plugin_security
 * @group plugins
 */
class AlertsTest extends DokuWikiTest
{
    /** @var string[] */
    protected $pluginsEnabled = ['security'];

    /** @var list<array{string, string, array<string, mixed>}> alerts "sent": [subject, text, entry] */
    protected array $sent = [];

    public function setUp(): void
    {
        global $conf;
        parent::setUp();
        $conf['useacl'] = 1;
        $conf['superuser'] = 'testuser';
        $conf['plugin']['security']['alert_mail'] = 'admin@example.com';
        $conf['plugin']['security']['alert_events'] = implode(',', Alerts::KINDS);
        $conf['plugin']['security']['alert_failures'] = 3;
        @unlink(AuditLog::defaultDir() . '/.watch/alerts.json');
        $this->sent = [];
        \action_plugin_security_alerts::$sender = function ($subject, $text, $entry) {
            $this->sent[] = [$subject, $text, $entry];
            return ['test'];
        };
    }

    public function tearDown(): void
    {
        \action_plugin_security_alerts::$sender = null;
        parent::tearDown();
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
     * @param array<string, mixed> $fields
     */
    protected function write(string $event, string $result, array $fields = []): void
    {
        (new AuditLog())->write($event, $result, $fields);
    }

    public function testAdminLoginFromANewAddressOnly(): void
    {
        // entries written from the command line all carry the address "cli": feed them directly
        $alerts = new Alerts($this->plugin(), null, \action_plugin_security_alerts::$sender);
        $login = fn($ip) => ['event' => 'login', 'result' => 'success', 'user' => 'testuser', 'ip' => $ip];
        $this->assertEquals('admin_login', $alerts->consider($login('192.0.2.1')));
        $this->assertNull($alerts->consider($login('192.0.2.1')), 'known address');
        $this->assertEquals('admin_login', $alerts->consider($login('198.51.100.7')), 'new address');
        $this->assertCount(2, $this->sent);
        $this->assertStringContainsString('Admin login from a new address', $this->sent[0][0]);
    }

    public function testNonAdminLoginIsQuiet(): void
    {
        global $conf;
        $conf['superuser'] = '@admin';
        $this->write('login', AuditLog::SUCCESS, ['user' => 'testuser']);
        $this->assertCount(0, $this->sent);
    }

    public function testRepeatedFailuresAlertOnceAnHour(): void
    {
        for ($i = 0; $i < 6; $i++) {
            $this->write('login', AuditLog::FAILURE, ['user' => 'testuser']);
        }
        $this->assertCount(1, $this->sent, 'threshold reached once, then throttled');
        $this->assertStringContainsString('Repeated failed logins', $this->sent[0][0]);
    }

    public function testConfigOutsideTheWikiAndAccounts(): void
    {
        $this->write(
            'config_changed',
            AuditLog::INFO,
            ['via' => 'outside the wiki', 'detail' => ['file' => 'acl.auth.php']]
        );
        $this->write('config_changed', AuditLog::INFO, ['via' => 'wiki', 'detail' => ['file' => 'local.php']]);
        $this->write('user_created', AuditLog::SUCCESS, ['detail' => ['target' => 'ford']]);
        $this->write(
            'user_modified',
            AuditLog::SUCCESS,
            ['detail' => ['target' => 'ford', 'fields' => ['name' => 'Ford']]]
        );
        $this->write(
            'user_modified',
            AuditLog::SUCCESS,
            ['detail' => ['target' => 'ford', 'fields' => ['grps' => ['admin']]]]
        );
        $subjects = array_column($this->sent, 0);
        $this->assertCount(3, $subjects);
        $this->assertStringContainsString('outside the wiki', $subjects[0]);
        $this->assertStringContainsString('Account change', $subjects[2]);
        $this->assertStringContainsString('"grps":["admin"]', $this->sent[2][1]);
    }

    public function testExtensionInstall(): void
    {
        $this->write(
            'admin_change',
            AuditLog::INFO,
            ['detail' => ['page' => 'extension', 'fields' => ['installurl' => 'https://x/y.zip']]]
        );
        $this->write(
            'admin_change',
            AuditLog::INFO,
            ['detail' => ['page' => 'extension', 'fields' => ['q' => 'search']]]
        );
        $this->assertCount(1, $this->sent);
    }

    public function testOnlyEnabledKindsAndOnlyWithAChannel(): void
    {
        global $conf;
        $conf['plugin']['security']['alert_events'] = 'accounts';
        $this->write('login', AuditLog::SUCCESS, ['user' => 'testuser']);
        $this->assertCount(0, $this->sent, 'admin_login is off');

        $conf['plugin']['security']['alert_mail'] = '';
        $this->write('user_created', AuditLog::SUCCESS, ['detail' => ['target' => 'ford']]);
        $this->assertCount(0, $this->sent, 'nowhere to send');
    }

    public function testDailyCap(): void
    {
        for ($i = 0; $i < 30; $i++) {
            $this->write('user_created', AuditLog::SUCCESS, ['detail' => ['target' => "user$i"]]);
        }
        $this->assertCount(20, $this->sent);
    }

    public function testRealMailGoesThroughDokuWikisMailer(): void
    {
        global $EVENT_HANDLER;
        $mails = [];
        $EVENT_HANDLER->register_hook('MAIL_MESSAGE_SEND', 'BEFORE', null, function ($event) use (&$mails) {
            $mails[] = $event->data;
            $event->preventDefault();
            $event->data['success'] = true;
        });
        $done = (new Alerts($this->plugin()))->send('[Wiki] Test', "Body\nline", ['event' => 'x']);
        $this->assertCount(1, $mails);
        $this->assertStringContainsString('admin@example.com', $mails[0]['to']);
        $this->assertEquals('[Wiki] Test', $mails[0]['subject']);
        $this->assertEquals(['mail'], $done);
    }
}
