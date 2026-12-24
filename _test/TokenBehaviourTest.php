<?php

namespace dokuwiki\plugin\security\test;

use dokuwiki\Extension\Event;
use dokuwiki\JWT;
use dokuwiki\plugin\security\AuditLog;
use DokuWikiTest;

/**
 * What the token plugin shows, hides and refuses, down to the exact text and the age limit
 *
 * @group plugin_security
 * @group plugins
 */
class TokenBehaviourTest extends DokuWikiTest
{
    protected const DOTS = '••••••••••••••••••••••••';

    /** @var string[] */
    protected $pluginsEnabled = ['security'];

    public function setUp(): void
    {
        global $conf, $ACT, $INPUT;
        parent::setUp();
        $conf['useacl'] = 1;
        $conf['plugin']['security']['token_maxage'] = 0;
        $conf['plugin']['security']['token_mask'] = 1;
        $conf['plugin']['security']['audit'] = 1;
        $conf['plugin']['security']['audit_tokenuse'] = 'daily';
        foreach (glob(AuditLog::defaultDir() . '/*.jsonl') ?: [] as $file) unlink($file);
        unset($_SERVER['HTTP_AUTHORIZATION'], $_SERVER['HTTP_X_DOKUWIKI_TOKEN']);
        unset($_SERVER['REDIRECT_HTTP_AUTHORIZATION']);
        $_SESSION = [];
        $INPUT->server->set('REMOTE_USER', 'testuser');
        $INPUT->set('do', 'profile');
        $ACT = 'profile';
        \action_plugin_security_token::resetRequestToken();
    }

    public function tearDown(): void
    {
        unset($_SERVER['HTTP_AUTHORIZATION'], $_SERVER['HTTP_X_DOKUWIKI_TOKEN']);
        unset($_SERVER['REDIRECT_HTTP_AUTHORIZATION']);
        \action_plugin_security_token::resetRequestToken();
        parent::tearDown();
    }

    protected function plugin(): \action_plugin_security_token
    {
        $plugin = plugin_load('action', 'security_token');
        $this->assertInstanceOf(\action_plugin_security_token::class, $plugin);
        return $plugin;
    }

    protected function store(int $issued, string $user = 'testuser'): string
    {
        $jwt = new class ($user, $issued) extends JWT {
            public function __construct(string $user, int $issued)
            {
                parent::__construct($user, $issued);
            }
        };
        $token = $jwt->getToken();
        io_saveFile(JWT::getStorageFile($user), $token);
        return $token;
    }

    protected function init(): void
    {
        $nil = null;
        Event::createAndTrigger('DOKUWIKI_INIT_DONE', $nil, null, false);
    }

    /** the Profile content filter, on the markup core prints (or on any other) */
    protected function filter(string $html): string
    {
        Event::createAndTrigger('TPL_CONTENT_DISPLAY', $html);
        return $html;
    }

    protected function core(string $token): string
    {
        return '<h1>Profile</h1><p><code style="x">' . $token . '</code></p><p>after</p>';
    }

    /**
     * @param string $time ISO time
     */
    protected function auditLine(string $event, string $time, string $user = 'testuser'): void
    {
        io_mkdir_p(AuditLog::defaultDir());
        $line = json_encode(
            ['time' => $time, 'event' => $event, 'result' => 'success', 'user' => $user, 'prev' => ''],
            JSON_THROW_ON_ERROR
        );
        file_put_contents(AuditLog::defaultDir() . '/' . gmdate('Y-m-d') . '.jsonl', $line . "\n", FILE_APPEND);
    }

    public function testTheInitHandlerRunsBeforeTheAuditLogs(): void
    {
        $handler = new \dokuwiki\Extension\EventHandler();
        $hooks = (new \ReflectionProperty($handler, 'hooks'))->getValue($handler);
        // only this component's: other plugins listen to the same events
        $ours = static function (string $event) use ($hooks): array {
            $methods = [];
            foreach ($hooks[$event] as $seq => $list) {
                foreach ($list as [$object, $method]) {
                    if ($object instanceof \action_plugin_security_token) $methods[$seq][] = $method;
                }
            }
            return $methods;
        };
        $this->assertSame([-100 => ['handleInitDone']], $ours('DOKUWIKI_INIT_DONE_AFTER'));
        $this->assertSame([0 => ['handleProfile']], $ours('TPL_CONTENT_DISPLAY_BEFORE'));
    }

    // --- the header

    public function testTokenFromTheAuthorizationHeader(): void
    {
        $_SERVER['HTTP_AUTHORIZATION'] = 'Bearer abc.def.ghi';
        $this->assertSame('abc.def.ghi', \action_plugin_security_token::requestToken());
    }

    public function testOnlyTheBearerSchemeCounts(): void
    {
        $_SERVER['HTTP_AUTHORIZATION'] = 'Basic dXNlcjpwYXNz';
        $this->assertSame('', \action_plugin_security_token::requestToken());
        \action_plugin_security_token::resetRequestToken();
        $_SERVER['HTTP_AUTHORIZATION'] = 'bearer lower';
        $this->assertSame('', \action_plugin_security_token::requestToken());
    }

    public function testTheValueIsEverythingAfterTheFirstSpace(): void
    {
        $_SERVER['HTTP_AUTHORIZATION'] = 'Bearer one two';
        $this->assertSame('one two', \action_plugin_security_token::requestToken());
    }

    public function testTheDokuWikiHeaderBeatsAuthorization(): void
    {
        $_SERVER['HTTP_AUTHORIZATION'] = 'Bearer from-authorization';
        $_SERVER['HTTP_X_DOKUWIKI_TOKEN'] = 'from-dokuwiki';
        $this->assertSame('from-dokuwiki', \action_plugin_security_token::requestToken());
    }

    public function testFastCgiRedirectHeaderIsOnlyAFallback(): void
    {
        $_SERVER['REDIRECT_HTTP_AUTHORIZATION'] = 'Bearer redirected';
        $this->assertSame('redirected', \action_plugin_security_token::requestToken());
        \action_plugin_security_token::resetRequestToken();
        $_SERVER['HTTP_AUTHORIZATION'] = 'Bearer direct';
        $this->assertSame('direct', \action_plugin_security_token::requestToken());
    }

    public function testNoHeaderNoToken(): void
    {
        $this->assertSame('', \action_plugin_security_token::requestToken());
    }

    public function testTheAnswerFollowsTheHeaders(): void
    {
        $_SERVER['HTTP_AUTHORIZATION'] = 'Bearer first';
        $this->assertSame('first', \action_plugin_security_token::requestToken());
        $this->assertSame('first', \action_plugin_security_token::requestToken());
        $_SERVER['HTTP_AUTHORIZATION'] = 'Bearer second';
        $this->assertSame('second', \action_plugin_security_token::requestToken());
    }

    // --- issued

    public function testIssuedTimeComesFromThePayload(): void
    {
        $payload = rtrim(strtr(base64_encode('{"iat":1700000000}'), '+/', '-_'), '=');
        $this->assertSame(1700000000, \action_plugin_security_token::issued("h.$payload.s"));
        $token = $this->store(1700000123);
        $this->assertSame(1700000123, \action_plugin_security_token::issued($token));
    }

    /**
     * @return array<string, array{string}>
     */
    public static function unreadable(): array
    {
        return [
            'two parts' => ['a.b'],
            'four parts' => ['a.b.c.d'],
            'not base64' => ['a.%%%.c'],
            'not json' => ['a.' . 'bm90IGpzb24' . '.c'],
            'a number' => ['a.' . 'NQ' . '.c'],
            'no iat' => ['a.' . 'e30' . '.c'],
            'iat a string' => ['a.' . 'eyJpYXQiOiIxMjMifQ' . '.c'],
            'iat a float' => ['a.' . 'eyJpYXQiOjEuNX0' . '.c'],
        ];
    }

    /**
     * @dataProvider unreadable
     */
    public function testIssuedIsNullWhenThereIsNoIntegerIat(string $token): void
    {
        $this->assertNull(\action_plugin_security_token::issued($token));
    }

    public function testStoredTokenIgnoresSurroundingWhitespace(): void
    {
        $this->assertSame('', \action_plugin_security_token::storedToken('nobody'));
        io_saveFile(JWT::getStorageFile('testuser'), "  tok.en.x \r\n");
        $this->assertSame('tok.en.x', \action_plugin_security_token::storedToken('testuser'));
    }

    // --- maximum age

    public function testTheAgeLimitIsExactToTheSecond(): void
    {
        global $conf, $INPUT;
        $conf['plugin']['security']['token_maxage'] = 30;

        $inside = $this->store(time() - 30 * 86400 + 10);
        $_SERVER['HTTP_AUTHORIZATION'] = 'Bearer ' . $inside;
        $_SESSION[DOKU_COOKIE]['auth']['token'] = $inside;
        $this->init();
        $this->assertSame('testuser', $INPUT->server->str('REMOTE_USER'), 'ten seconds left');
        $this->assertNull(\action_plugin_security_token::$refused);

        $INPUT->server->set('REMOTE_USER', 'testuser');
        \action_plugin_security_token::resetRequestToken();
        $outside = $this->store(time() - 30 * 86400 - 10);
        $_SERVER['HTTP_AUTHORIZATION'] = 'Bearer ' . $outside;
        $_SESSION[DOKU_COOKIE]['auth']['token'] = $outside;
        $this->init();
        $this->assertSame('', $INPUT->server->str('REMOTE_USER'), 'ten seconds over');
        $this->assertSame('expired', \action_plugin_security_token::$refused);
    }

    public function testAnExpiredTokenIsExplainedToTheUser(): void
    {
        global $conf;
        $conf['plugin']['security']['token_maxage'] = 1;
        $token = $this->store(time() - 5 * 86400);
        $_SERVER['HTTP_AUTHORIZATION'] = 'Bearer ' . $token;
        $_SESSION[DOKU_COOKIE]['auth']['token'] = $token;
        $GLOBALS['MSG'] = [];
        $this->init();
        $messages = $GLOBALS['MSG'];
        $this->assertCount(1, $messages);
        $this->assertSame('error', $messages[0]['lvl']);
        $this->assertSame(
            'This API token has expired. Generate a new one on your Profile page.',
            $messages[0]['msg']
        );
    }

    public function testATokenWithoutAnIssueTimeIsRefusedWhenThereIsALimit(): void
    {
        global $conf, $INPUT;
        $conf['plugin']['security']['token_maxage'] = 30;
        $_SERVER['HTTP_AUTHORIZATION'] = 'Bearer not-a-jwt';
        $_SESSION[DOKU_COOKIE]['auth']['token'] = 'not-a-jwt';
        $this->init();
        $this->assertSame('', $INPUT->server->str('REMOTE_USER'));
    }

    public function testARequestWithoutATokenIsNotAffectedByTheLimit(): void
    {
        global $conf, $INPUT;
        $conf['plugin']['security']['token_maxage'] = 30;
        $this->init();
        $this->assertSame('testuser', $INPUT->server->str('REMOTE_USER'));
        $this->assertNull(\action_plugin_security_token::$refused);
    }

    public function testNobodyLoggedInMeansNothingToRefuse(): void
    {
        global $conf, $INPUT;
        $conf['plugin']['security']['token_maxage'] = 30;
        $INPUT->server->remove('REMOTE_USER');
        $token = $this->store(time() - 90 * 86400);
        $_SERVER['HTTP_AUTHORIZATION'] = 'Bearer ' . $token;
        $_SESSION[DOKU_COOKIE]['auth']['token'] = $token;
        $this->init();
        $this->assertNull(\action_plugin_security_token::$refused);
    }

    public function testATokenThatIsNotTheSessionsOwnIsLeftAlone(): void
    {
        global $conf, $INPUT;
        $conf['plugin']['security']['token_maxage'] = 30;
        $_SERVER['HTTP_AUTHORIZATION'] = 'Bearer ' . $this->store(time() - 90 * 86400);
        $_SESSION[DOKU_COOKIE]['auth']['token'] = 'something-else';
        $this->init();
        $this->assertSame('testuser', $INPUT->server->str('REMOTE_USER'));
    }

    // --- Profile

    public function testTheMaskedTokenKeepsOnlyTheLastSixCharacters(): void
    {
        $issued = time() - 2 * 86400;
        $token = $this->store($issued);
        $this->init();
        $html = $this->filter($this->core($token));
        $tail = substr($token, -6);
        $this->assertStringNotContainsString($token, $html);
        $this->assertStringContainsString(
            '<p><code style="x"><span class="plugin_security_masked">' . self::DOTS . $tail . '</span></code></p>'
            . '<p class="plugin_security_tokeninfo">',
            $html
        );
        $this->assertStringStartsWith('<h1>Profile</h1>', $html);
        $this->assertStringEndsWith('</p><p>after</p>', $html);
        $this->assertSame(1, substr_count($html, 'plugin_security_tokeninfo'));
    }

    public function testTheInfoLinesOfAMaskedToken(): void
    {
        $issued = time() - 2 * 86400;
        $this->store($issued);
        $this->init();
        $html = $this->filter($this->core(\action_plugin_security_token::storedToken('testuser')));
        $this->assertStringContainsString(
            '<p class="plugin_security_tokeninfo">'
            . 'The token is hidden. If you have lost it, generate a new one: the old one then stops working.'
            . '<br>Issued: ' . dformat($issued)
            . '<br>Last used: not since it was issued</p>',
            $html
        );
    }

    public function testANewTokenIsShownOnceWithAWarningAndNoUseTime(): void
    {
        @unlink(JWT::getStorageFile('testuser'));
        $this->init(); // nothing stored yet when the request starts
        $token = $this->store(time());
        $html = $this->filter($this->core($token));
        $this->assertStringContainsString('<code style="x">' . $token . '</code>', $html);
        $this->assertStringNotContainsString('plugin_security_masked', $html);
        $this->assertStringContainsString(
            '<p class="plugin_security_tokeninfo"><strong>Copy this token now: it won\'t be shown again.</strong>'
            . '<br>Issued: ',
            $html
        );
        $this->assertStringNotContainsString('Last used', $html);
        $this->assertStringNotContainsString('hidden', $html);
    }

    public function testAPostToTheProfilePageDoesNotShowTheTokenOnlyGenerateNewDoes(): void
    {
        global $INPUT;
        $token = $this->store(time() + 5); // issued "now or later": would pass the same-second test
        $INPUT->server->set('REQUEST_METHOD', 'POST');
        $INPUT->server->set('REQUEST_TIME', time());
        $INPUT->set('sectok', getSecurityToken());
        $INPUT->set('do', 'profile');
        $this->init();
        $this->assertStringNotContainsString($token, $this->filter($this->core($token)));
    }

    public function testGeneratingAgainInTheSameSecondShowsTheTokenAgain(): void
    {
        global $INPUT;
        $token = $this->store(time() + 5);
        $INPUT->server->set('REQUEST_METHOD', 'POST');
        $INPUT->server->set('REQUEST_TIME', time());
        $INPUT->set('sectok', getSecurityToken());
        $INPUT->set('do', 'authtoken');
        $this->init();
        $this->assertStringContainsString('<code style="x">' . $token . '</code>', $this->filter($this->core($token)));
        // a GET, or a POST without the right security token, generates nothing
        $INPUT->server->set('REQUEST_METHOD', 'GET');
        $this->init();
        $this->assertStringNotContainsString($token, $this->filter($this->core($token)));
        $INPUT->server->set('REQUEST_METHOD', 'POST');
        $INPUT->set('sectok', 'wrong');
        $this->init();
        $this->assertStringNotContainsString($token, $this->filter($this->core($token)));
    }

    public function testAChangedTokenIsShownAsNew(): void
    {
        $this->store(time() - 100);
        $this->init();
        $token = $this->store(time() - 50);
        $this->assertStringContainsString('<code style="x">' . $token . '</code>', $this->filter($this->core($token)));
    }

    public function testWithMaskingOffTheTokenIsShownWithoutTheHiddenNotice(): void
    {
        global $conf;
        $conf['plugin']['security']['token_mask'] = 0;
        $token = $this->store(time() - 86400);
        $this->init();
        $html = $this->filter($this->core($token));
        $this->assertStringContainsString('<code style="x">' . $token . '</code>', $html);
        $this->assertStringNotContainsString('hidden', $html);
        $this->assertStringNotContainsString('Copy this token now', $html);
        $this->assertStringContainsString('Issued: ', $html);
        $this->assertStringContainsString('Last used: ', $html);
    }

    public function testTheTokenIsHiddenEvenWhenTheMarkupIsNotWhatCorePrints(): void
    {
        $token = $this->store(time() - 86400);
        $this->init();
        $html = $this->filter('<div>' . $token . '</div><span>' . $token . '</span>');
        $this->assertStringNotContainsString($token, $html);
        $this->assertSame(2, substr_count($html, self::DOTS . substr($token, -6)));
        $this->assertStringStartsWith('<div><span class="plugin_security_masked">', $html);
    }

    public function testOnlyTheProfilePageIsFiltered(): void
    {
        global $ACT;
        $token = $this->store(time() - 86400);
        $this->init();
        $ACT = 'show';
        $page = $this->core($token);
        $this->assertSame($page, $this->filter($page));
    }

    public function testNothingChangesWhenNobodyIsLoggedInOrThereIsNoToken(): void
    {
        global $INPUT;
        $token = $this->store(time() - 86400);
        $this->init();
        $page = $this->core($token);
        $INPUT->server->remove('REMOTE_USER');
        $this->assertSame($page, $this->filter($page));

        $INPUT->server->set('REMOTE_USER', 'testuser');
        $other = '<p>nothing to hide</p>';
        $this->assertSame($other, $this->filter($other));

        @unlink(JWT::getStorageFile('testuser'));
        $this->assertSame($page, $this->filter($page));
    }

    public function testNonTextContentIsPassedOn(): void
    {
        $this->store(time() - 86400);
        $this->init();
        $data = ['not', 'text'];
        $event = new Event('TPL_CONTENT_DISPLAY', $data);
        $this->plugin()->handleProfile($event);
        $this->assertSame(['not', 'text'], $event->data);
    }

    // --- expiry and last use

    public function testExpiryLines(): void
    {
        global $conf;
        $issued = time() - 100 * 86400;
        $this->store($issued);
        $this->init();
        $token = \action_plugin_security_token::storedToken('testuser');

        $this->assertStringNotContainsString('Expire', $this->filter($this->core($token)), 'no limit, no line');

        $conf['plugin']['security']['token_maxage'] = 4000;
        $html = $this->filter($this->core($token));
        $this->assertStringContainsString('<br>Expires: ' . dformat($issued + 4000 * 86400) . '</p>', $html);

        $conf['plugin']['security']['token_maxage'] = 50;
        $html = $this->filter($this->core($token));
        $this->assertStringContainsString(
            '<br><strong>Expired on ' . dformat($issued + 50 * 86400) . ': generate a new token.</strong></p>',
            $html
        );
    }

    public function testLastUseComesFromTheTokenLoginsInTheAuditLog(): void
    {
        $issued = time() - 3 * 86400;
        $this->store($issued);
        $used = gmdate('Y-m-d\TH:i:s\Z', time() - 7200);
        $this->auditLine('api_token_login', $used);
        $this->auditLine('login', gmdate('Y-m-d\TH:i:s\Z', time() - 3600)); // not a token login
        $this->auditLine('api_token_login', gmdate('Y-m-d\TH:i:s\Z', time() - 60), 'someone-else');
        $this->init();
        $html = $this->filter($this->core(\action_plugin_security_token::storedToken('testuser')));
        $this->assertStringContainsString(
            '<br>Last used: ' . dformat((int)strtotime($used)) . ' (the audit log records the first use each day)</p>',
            $html
        );
    }

    public function testLastUseWithoutTheDailyNoteWhenEveryUseIsLogged(): void
    {
        global $conf;
        $conf['plugin']['security']['audit_tokenuse'] = 'all';
        $this->store(time() - 3 * 86400);
        $used = gmdate('Y-m-d\TH:i:s\Z', time() - 7200);
        $this->auditLine('api_token_login', $used);
        $this->init();
        $html = $this->filter($this->core(\action_plugin_security_token::storedToken('testuser')));
        $this->assertStringContainsString('<br>Last used: ' . dformat((int)strtotime($used)) . '</p>', $html);
    }

    public function testLastUseIsUnknownWhenTheAuditLogDoesNotRecordIt(): void
    {
        global $conf;
        $this->store(time() - 3 * 86400);
        $this->auditLine('api_token_login', gmdate('Y-m-d\TH:i:s\Z', time() - 7200));
        $this->init();
        $token = \action_plugin_security_token::storedToken('testuser');
        $unknown = "Last used: unknown (the audit log doesn't record token logins)";

        $conf['plugin']['security']['audit_tokenuse'] = 'off';
        $this->assertStringContainsString($unknown, $this->filter($this->core($token)));
        $conf['plugin']['security']['audit_tokenuse'] = 'daily';
        $conf['plugin']['security']['audit'] = 0;
        $this->assertStringContainsString($unknown, $this->filter($this->core($token)));
    }

    public function testAUseBeforeTheTokenWasIssuedDoesNotCount(): void
    {
        $this->store(time() - 3600);
        $this->auditLine('api_token_login', gmdate('Y-m-d\TH:i:s\Z', time() - 7200));
        $this->init();
        $html = $this->filter($this->core(\action_plugin_security_token::storedToken('testuser')));
        $this->assertStringContainsString('Last used: not since it was issued', $html);
    }

    public function testAUseAtTheMomentOfIssueCounts(): void
    {
        $issued = time() - 3600;
        $this->store($issued);
        $this->auditLine('api_token_login', gmdate('Y-m-d\TH:i:s\Z', $issued));
        $this->init();
        $html = $this->filter($this->core(\action_plugin_security_token::storedToken('testuser')));
        $this->assertStringContainsString('Last used: ' . dformat($issued), $html);
    }
}
