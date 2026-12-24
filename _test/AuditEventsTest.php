<?php

namespace dokuwiki\plugin\security\test;

use dokuwiki\Extension\AdminPlugin;
use dokuwiki\Extension\Event;
use dokuwiki\plugin\security\AuditLog;
use DokuWikiTest;

/**
 * The audit log is fed from core events
 *
 * @group plugin_security
 * @group plugins
 */
class AuditEventsTest extends DokuWikiTest
{
    /** @var string[] */
    protected $pluginsEnabled = ['security'];

    public function setUp(): void
    {
        global $conf;
        parent::setUp();
        $conf['useacl'] = 1;
        // a fresh log for every test
        $dir = AuditLog::defaultDir();
        foreach (glob($dir . '/*.jsonl') ?: [] as $file) unlink($file);
    }

    /**
     * @param array<string, mixed> $filter
     * @return list<array<string, mixed>> newest first
     */
    protected function entries(array $filter = []): array
    {
        return (new AuditLog())->read($filter)[0];
    }

    public function testPasswordLoginSuccessAndFailure(): void
    {
        $ok = ['user' => 'testuser', 'password' => 'testpass', 'sticky' => false, 'silent' => true];
        $this->assertTrue(Event::createAndTrigger('AUTH_LOGIN_CHECK', $ok, 'auth_login_wrapper'));
        $bad = ['user' => 'testuser', 'password' => 'wrong', 'sticky' => false, 'silent' => true];
        $this->assertFalse(Event::createAndTrigger('AUTH_LOGIN_CHECK', $bad, 'auth_login_wrapper'));

        $logins = $this->entries(['event' => 'login']);
        $this->assertCount(2, $logins);
        $this->assertEquals('failure', $logins[0]['result']);
        $this->assertEquals('success', $logins[1]['result']);
        $this->assertEquals('testuser', $logins[0]['user']);
        $this->assertStringNotContainsString('wrong', json_encode($logins, JSON_THROW_ON_ERROR));
        $this->assertStringNotContainsString('testpass', json_encode($logins, JSON_THROW_ON_ERROR));
    }

    public function testCookieSessionIsNotANewLogin(): void
    {
        $data = ['user' => '', 'password' => '', 'sticky' => false, 'silent' => false];
        Event::createAndTrigger('AUTH_LOGIN_CHECK', $data, static fn() => true);
        $this->assertCount(0, $this->entries(['event' => 'login']));
    }

    public function testEntriesFromOtherPlugins(): void
    {
        $data = [
            'event' => 'login', 'result' => 'success', 'user' => 'testuser',
            'via' => 'cloudflare-access', 'detail' => ['email' => 'arthur@example.com'],
        ];
        Event::createAndTrigger('PLUGIN_SECURITY_AUDIT', $data);
        $e = $this->entries(['event' => 'login'])[0];
        $this->assertEquals('cloudflare-access', $e['via']);
        $this->assertEquals('arthur@example.com', $e['detail']['email']);
    }

    public function testUserChangesNeverRecordPasswords(): void
    {
        global $auth;
        global $INPUT;
        $INPUT->server->set('REMOTE_USER', 'testuser');
        $auth = new \auth_plugin_authplain();
        $auth->triggerUserMod('create', ['ford', 'secretpw', 'Ford Prefect', 'ford@example.com', ['user']]);
        $auth->triggerUserMod('modify', ['ford', ['pass' => 'newsecret', 'grps' => ['user', 'admin']]]);
        $auth->triggerUserMod('delete', [['ford']]);

        $events = array_column($this->entries(), 'event');
        $this->assertEquals(['user_deleted', 'user_modified', 'user_created'], $events);

        $modified = $this->entries(['event' => 'user_modified'])[0];
        $this->assertEquals('testuser', $modified['user'], 'who made the change');
        $this->assertEquals('ford', $modified['detail']['target']);
        $this->assertEquals('changed', $modified['detail']['fields']['password']);
        $this->assertEquals(['user', 'admin'], $modified['detail']['fields']['grps']);

        $all = json_encode($this->entries(), JSON_THROW_ON_ERROR);
        $this->assertStringNotContainsString('secretpw', $all);
        $this->assertStringNotContainsString('newsecret', $all);
    }

    public function testPageDeletion(): void
    {
        global $INPUT;
        $INPUT->server->set('REMOTE_USER', 'testuser');
        saveWikiText('audit:victim', 'some text', 'created');
        saveWikiText('audit:victim', '', 'gone');
        $e = $this->entries(['event' => 'page_deleted'])[0];
        $this->assertEquals('audit:victim', $e['detail']['page']);
        $this->assertEquals('gone', $e['detail']['summary']);
        $this->assertCount(1, $this->entries(['event' => 'page_deleted']), 'ordinary saves are not recorded');
    }

    public function testAdminPageRefusedOnlyWhenRequested(): void
    {
        global $ACT;
        global $INPUT;
        $ACT = 'admin';
        $INPUT->set('page', 'usermanager');
        $plugin = plugin_load('admin', 'usermanager');
        $acl = plugin_load('admin', 'acl');
        if (!$plugin instanceof AdminPlugin || !$acl instanceof AdminPlugin) $this->fail('Admin plugins missing');
        $plugin->isAccessibleByCurrentUser(); // not logged in: refused
        $acl->isAccessibleByCurrentUser(); // only a menu check: ignored
        $denied = $this->entries(['event' => 'admin_denied']);
        $this->assertCount(1, $denied);
        $this->assertEquals('usermanager', $denied[0]['detail']['page']);
    }

    /**
     * An admin form post, as the request would carry it
     *
     * @param array<string, mixed> $post
     */
    protected function adminPost(array $post): void
    {
        global $INPUT;
        $_SERVER['REQUEST_METHOD'] = 'POST';
        $_SERVER['REMOTE_USER'] = 'testuser';
        $_POST = $_REQUEST = array_merge(['sectok' => getSecurityToken()], $post);
        $INPUT = new \dokuwiki\Input\Input();
        $act = 'admin';
        Event::createAndTrigger('ACTION_ACT_PREPROCESS', $act);
    }

    public function testSecurityCheckApplyIsNotAlsoAnAdminChange(): void
    {
        // other admin pages are recorded, with the safe field values
        $this->adminPost(['page' => 'cloudflare', 'cf_apply' => 'cf.ssl']);
        $entries = $this->entries(['event' => 'admin_change']);
        $this->assertCount(1, $entries);
        $this->assertEquals('cf.ssl', $entries[0]['detail']['fields']['cf_apply']);

        // the security check records its own Apply (security_applied), so not twice
        $this->adminPost(['page' => 'security_check', 'sec_apply' => 'tok.maxage']);
        $this->assertCount(1, $this->entries(['event' => 'admin_change']));

        $_POST = $_REQUEST = [];
        unset($_SERVER['REQUEST_METHOD'], $_SERVER['REMOTE_USER']);
    }

    public function testAuditStartedOnFirstRequest(): void
    {
        $dir = AuditLog::defaultDir() . '/.watch';
        @unlink($dir . '/state.json');
        $nil = null;
        Event::createAndTrigger('DOKUWIKI_INIT_DONE', $nil, null, false);
        $this->assertCount(1, $this->entries(['event' => 'audit_started']));
    }
}
