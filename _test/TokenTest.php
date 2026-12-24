<?php

namespace dokuwiki\plugin\security\test;

use dokuwiki\Extension\Event;
use dokuwiki\JWT;
use dokuwiki\plugin\security\AuditLog;
use dokuwiki\Ui\UserProfile;
use DokuWikiTest;

/**
 * API token maximum age and the Profile page token display
 *
 * @group plugin_security
 * @group plugins
 */
class TokenTest extends DokuWikiTest
{
    /** @var string[] */
    protected $pluginsEnabled = ['security'];

    public function setUp(): void
    {
        global $conf;
        parent::setUp();
        $conf['useacl'] = 1;
        $conf['plugin']['security']['token_maxage'] = 30;
        foreach (glob(AuditLog::defaultDir() . '/*.jsonl') ?: [] as $file) unlink($file);
        @unlink(AuditLog::defaultDir() . '/.watch/seen.json');
        unset($_SERVER['HTTP_AUTHORIZATION'], $_SERVER['HTTP_X_DOKUWIKI_TOKEN']);
        $_SESSION = [];
    }

    /**
     * Store a token for the user, issued at the given time, as core does
     *
     * @param string $user
     * @param int $issued
     * @return string the token
     */
    protected function storeToken(string $user, int $issued): string
    {
        $jwt = new class ($user, $issued) extends JWT {
            public function __construct($user, $issued)
            {
                parent::__construct($user, $issued);
            }
        };
        $token = $jwt->getToken();
        io_saveFile(JWT::getStorageFile($user), $token);
        return $token;
    }

    /**
     * Log in with the token the way a request does, then run the plugin's init hooks
     *
     * @param string $token
     * @param string $header Authorization | X-DokuWiki-Token
     */
    protected function tokenRequest(string $token, string $header = 'Authorization'): void
    {
        global $INPUT;
        if ($header === 'Authorization') {
            $_SERVER['HTTP_AUTHORIZATION'] = 'Bearer ' . $token;
        } else {
            $_SERVER['HTTP_X_DOKUWIKI_TOKEN'] = $token;
        }
        $INPUT->server->remove('REMOTE_USER');
        auth_setup();
        $noUser = $INPUT->server->str('REMOTE_USER') === '';
        if ($header !== 'Authorization' && $noUser && !function_exists('getallheaders')) {
            // fixed upstream in 2cf1eb975; PHP-FPM has getallheaders(), so live sites aren't affected
            $this->markTestSkipped('this core ignores X-DokuWiki-Token on the $_SERVER fallback path');
        }
        $this->assertEquals('testuser', $INPUT->server->str('REMOTE_USER'), 'core accepted the token');
        $nil = null;
        Event::createAndTrigger('DOKUWIKI_INIT_DONE', $nil, null, false);
    }

    public function testOldTokenIsRefusedAndAudited(): void
    {
        global $INPUT;
        $token = $this->storeToken('testuser', time() - 31 * 86400);
        $this->tokenRequest($token);

        $this->assertEquals('', $INPUT->server->str('REMOTE_USER'), 'logged off');
        $this->assertArrayNotHasKey('token', $_SESSION[DOKU_COOKIE]['auth'] ?? []);

        [$entries] = (new AuditLog())->read(['event' => 'api_token_login']);
        $this->assertCount(1, $entries);
        $this->assertEquals('failure', $entries[0]['result']);
        $this->assertEquals('expired', $entries[0]['detail']['reason']);
        $this->assertEquals('testuser', $entries[0]['user'], 'the user the token was issued to');
        $this->assertStringNotContainsString($token, json_encode($entries, JSON_THROW_ON_ERROR));
    }

    public function testOldTokenInOtherHeaderIsRefused(): void
    {
        global $INPUT;
        $this->tokenRequest($this->storeToken('testuser', time() - 31 * 86400), 'X-DokuWiki-Token');
        $this->assertEquals('', $INPUT->server->str('REMOTE_USER'));
    }

    public function testYoungTokenIsAccepted(): void
    {
        global $INPUT;
        $this->tokenRequest($this->storeToken('testuser', time() - 29 * 86400));
        $this->assertEquals('testuser', $INPUT->server->str('REMOTE_USER'));
        [$entries] = (new AuditLog())->read(['event' => 'api_token_login']);
        $this->assertEquals('success', $entries[0]['result']);
    }

    public function testNoLimitAcceptsOldTokens(): void
    {
        global $INPUT;
        global $conf;
        $conf['plugin']['security']['token_maxage'] = 0;
        $this->tokenRequest($this->storeToken('testuser', time() - 3650 * 86400));
        $this->assertEquals('testuser', $INPUT->server->str('REMOTE_USER'));
    }

    public function testPasswordSessionWithStaleTokenIsNotTouched(): void
    {
        global $INPUT;
        // an old token left in the session by an earlier request, no token on this one
        $INPUT->server->set('REMOTE_USER', 'testuser');
        $_SESSION[DOKU_COOKIE]['auth']['token'] = $this->storeToken('testuser', time() - 31 * 86400);
        $nil = null;
        Event::createAndTrigger('DOKUWIKI_INIT_DONE', $nil, null, false);
        $this->assertEquals('testuser', $INPUT->server->str('REMOTE_USER'));
    }

    /**
     * A Profile request: init, an optional action, then the token form as core renders it, filtered
     *
     * @param callable|null $action what the request does before the page is shown
     * @param string $do
     * @return string
     */
    protected function profileHtml(?callable $action = null, string $do = 'profile'): string
    {
        global $ACT;
        global $INPUT;
        $INPUT->server->set('REMOTE_USER', 'testuser');
        $INPUT->set('do', $do);
        $nil = null;
        Event::createAndTrigger('DOKUWIKI_INIT_DONE', $nil, null, false);
        if ($action) $action();
        $ACT = 'profile';
        $form = new \ReflectionMethod(UserProfile::class, 'tokenForm');
        $html = '<h1>Profile</h1>' . $form->invoke(new UserProfile(), 'testuser')->toHTML();
        Event::createAndTrigger('TPL_CONTENT_DISPLAY', $html);
        return $html;
    }

    public function testProfileMasksTheToken(): void
    {
        $issued = time() - 3 * 86400;
        $token = $this->storeToken('testuser', $issued);
        $before = time();
        (new AuditLog())->write('api_token_login', AuditLog::SUCCESS, ['user' => 'testuser']);

        $html = $this->profileHtml();
        $after = time();
        $this->assertStringNotContainsString($token, $html);
        $this->assertStringContainsString(substr($token, -6), $html, 'the end, to tell tokens apart');
        $this->assertStringContainsString('Issued: ' . dformat($issued), $html);
        // the use was logged at some second between $before and $after: the minute may have rolled over
        $this->assertMatchesRegularExpression(
            '/Last used: (' . preg_quote(dformat($before), '/') . '|' . preg_quote(dformat($after), '/') . ')/',
            $html
        );
        $this->assertStringContainsString('Expires: ', $html);
    }

    public function testProfileShowsANewTokenOnce(): void
    {
        @unlink(JWT::getStorageFile('testuser'));
        $html = $this->profileHtml(); // first visit ever: core creates the token now
        $token = (string)io_readFile(JWT::getStorageFile('testuser'), false);
        $this->assertNotSame('', $token);
        $this->assertStringContainsString($token, $html);
        $this->assertStringContainsString('Copy this token now', $html);

        // a reload, even within the same second
        $this->assertStringNotContainsString($token, $this->profileHtml());

        // "Generate new token" (same second, so core gives the same token again)
        global $INPUT;
        $INPUT->server->set('REQUEST_METHOD', 'POST');
        $INPUT->set('sectok', getSecurityToken());
        $INPUT->server->set('REQUEST_TIME', time());
        $html = $this->profileHtml(static function () {
            JWT::fromUser('testuser')->save();
        }, 'authtoken');
        $this->assertStringContainsString((string)io_readFile(JWT::getStorageFile('testuser'), false), $html);
    }

    public function testRefusedRegenerationKeepsTheTokenHidden(): void
    {
        global $INPUT;
        // issued this second by an earlier request
        $token = $this->storeToken('testuser', time());
        $INPUT->server->set('REQUEST_TIME', time());
        $INPUT->server->set('REQUEST_METHOD', 'POST');
        // a bad security token: core shows the Profile page without generating anything
        $INPUT->set('sectok', 'nope');
        $this->assertStringNotContainsString($token, $this->profileHtml(null, 'authtoken'));
    }

    public function testProfileShowsExpiry(): void
    {
        $this->storeToken('testuser', time() - 40 * 86400);
        $html = $this->profileHtml();
        $this->assertStringContainsString('Expired on', $html);
        $this->assertStringContainsString('Last used: not since it was issued', $html);
    }

    public function testMaskingCanBeSwitchedOff(): void
    {
        global $conf;
        $conf['plugin']['security']['token_mask'] = 0;
        $token = $this->storeToken('testuser', time() - 86400);
        $this->assertStringContainsString($token, $this->profileHtml());
    }
}
