<?php

namespace dokuwiki\plugin\security\test;

use dokuwiki\Input\Input;
use dokuwiki\plugin\security\AuditLog;
use DokuWikiTest;

/**
 * The two admin screens: audit log and security check
 *
 * @group plugin_security
 * @group plugins
 */
class AdminScreensTest extends DokuWikiTest
{
    /** @var string[] */
    protected $pluginsEnabled = ['security'];

    public function setUp(): void
    {
        global $conf, $MSG;
        parent::setUp();
        $conf['useacl'] = 1;
        $conf['superuser'] = '@admin';
        $conf['plugin']['security']['secrets_dir'] = TMP_DIR . '/noSecrets';
        foreach (glob(AuditLog::defaultDir() . '/*.jsonl') ?: [] as $file) unlink($file);
        $MSG = [];
        $this->request([], 'GET');
    }

    /**
     * Set what the next request looks like
     *
     * @param array<string, string> $params
     */
    protected function request(array $params, string $method): void
    {
        global $INPUT, $ID;
        $_GET = $_POST = $_REQUEST = $params;
        $_SERVER['REQUEST_METHOD'] = $method;
        unset($_SERVER['REMOTE_USER']);
        $INPUT = new Input();
        $ID = 'start';
    }

    /**
     * @return \admin_plugin_security_audit
     */
    protected function audit(): \admin_plugin_security_audit
    {
        $plugin = plugin_load('admin', 'security_audit');
        if (!$plugin instanceof \admin_plugin_security_audit) $this->fail('The audit screen is not loaded');
        return $plugin;
    }

    /**
     * @return \admin_plugin_security_check
     */
    protected function check(): \admin_plugin_security_check
    {
        $plugin = plugin_load('admin', 'security_check');
        if (!$plugin instanceof \admin_plugin_security_check) $this->fail('The check screen is not loaded');
        return $plugin;
    }

    protected function html(\dokuwiki\Extension\AdminPlugin $plugin): string
    {
        ob_start();
        try {
            $plugin->html();
        } finally {
            $html = (string)ob_get_clean();
        }
        return $html;
    }

    /**
     * @param array<string, mixed> $fields
     */
    protected function seed(string $event, string $result, array $fields = []): void
    {
        (new AuditLog())->write($event, $result, $fields);
    }

    /**
     * @return \DOMXPath
     */
    protected function xpath(string $html): \DOMXPath
    {
        $doc = new \DOMDocument();
        @$doc->loadHTML('<?xml encoding="utf-8"?><body>' . $html . '</body>');
        return new \DOMXPath($doc);
    }

    /**
     * @return list<\DOMNode>
     */
    protected function nodes(\DOMXPath $xp, string $query, ?\DOMNode $context = null): array
    {
        $found = $xp->query($query, $context);
        $this->assertNotFalse($found, $query);
        $nodes = [];
        foreach ($found as $node) {
            if ($node instanceof \DOMNode) $nodes[] = $node;
        }
        return $nodes;
    }

    protected function val(\DOMXPath $xp, string $query, ?\DOMNode $context = null): ?string
    {
        $first = $this->nodes($xp, $query, $context)[0] ?? null;
        return $first?->textContent;
    }

    public function testMenuAndAccess(): void
    {
        $audit = $this->audit();
        $check = $this->check();
        $this->assertTrue($audit->forAdminOnly());
        $this->assertTrue($check->forAdminOnly());
        $this->assertSame($audit->getLang('menu_audit'), $audit->getMenuText('en'));
        $this->assertSame($check->getLang('menu_check'), $check->getMenuText('en'));
        $this->assertSame(310, $audit->getMenuSort());
        $this->assertSame(305, $check->getMenuSort());
        $this->assertFileExists($audit->getMenuIcon());
        $this->assertFileExists($check->getMenuIcon());
    }

    public function testAuditShowsEntriesWithLabelsAndDetail(): void
    {
        $this->seed('login', 'failure', [
            'user' => 'mallory', 'via' => 'form',
            'detail' => ['reason' => '<script>x</script>', 'ok' => true, 'tags' => ['a', 'b'], 'empty' => []],
        ]);
        $this->seed('page_deleted', 'success', ['user' => '']);
        $html = $this->html($this->audit());
        $xp = $this->xpath($html);

        $this->assertStringContainsString($this->audit()->getLang('menu_audit'), $html);
        $this->assertSame(2, count($this->nodes($xp, '//table[@class="audit"]/tbody/tr')));
        $this->assertStringNotContainsString('<script>x', $html, 'detail is escaped');
        $this->assertStringContainsString('&lt;script&gt;x&lt;/script&gt;', $html);

        $rows = $this->nodes($xp, '//table[@class="audit"]/tbody/tr');
        $first = $rows[0] ?? null;
        $this->assertNotNull($first);
        $this->assertSame('result_success', $this->val($xp, './@class', $first), 'newest first');
        $failed = $rows[1] ?? null;
        $this->assertNotNull($failed);
        $this->assertSame('result_failure', $this->val($xp, './@class', $failed));
        $this->assertStringContainsString('mallory', (string)$failed->textContent);
        $this->assertSame(
            $this->entries()[0]['ua'],
            $this->val($xp, './/td[@class="ip"]/@title', $failed),
            'the browser is the tooltip of the address'
        );
        $ip = $this->entries()[0]['ip'];
        $this->assertNotSame('', $ip);
        $this->assertSame($ip, $this->val($xp, './/td[@class="ip"]', $failed));
        $this->assertSame('form', $this->val($xp, './/td[@class="who"]/span[@class="via"]', $failed));
        $this->assertSame('login', $this->val($xp, './/span[@class="id"]', $failed));
        $dt = [];
        foreach ($this->nodes($xp, './/td[@class="detail"]//dt', $failed) as $n) $dt[] = $n->textContent;
        $this->assertSame(['reason', 'ok', 'tags'], $dt, 'empty values are left out');
        $this->assertSame(2, count($this->nodes($xp, './/td[@class="detail"]//ul/li', $failed)));
        $this->assertStringContainsString($this->audit()->getLang('yes'), (string)$failed->textContent);
        // an entry without a user shows a dash
        $this->assertSame('–', $this->val($xp, './/td[@class="who"]/span[@class="none"]', $first));
        $this->assertSame(
            gmdate('Y-m-d'),
            $this->val($xp, './/td[@class="time"]/span[@class="date"]', $first)
        );
    }

    public function testAuditWithoutEntries(): void
    {
        $html = $this->html($this->audit());
        $this->assertStringContainsString($this->audit()->getLang('none'), $html);
        $this->assertStringNotContainsString('<table', $html);
        $this->assertStringNotContainsString('class="pager"', $html);
    }

    public function testAuditFilters(): void
    {
        $this->seed('login', 'success', ['user' => 'alice', 'detail' => ['note' => 'needle']]);
        $this->seed('login', 'failure', ['user' => 'bob']);
        $this->seed('page_deleted', 'info', ['user' => 'alice']);
        $count = function (array $params): int {
            $this->request($params, 'GET');
            $xp = $this->xpath($this->html($this->audit()));
            return count($this->nodes($xp, '//table[@class="audit"]/tbody/tr'));
        };
        $this->assertSame(3, $count([]));
        $this->assertSame(2, $count(['event' => 'login']));
        $this->assertSame(1, $count(['result' => 'failure']));
        $this->assertSame(2, $count(['user' => 'alice']));
        $this->assertSame(1, $count(['q' => 'needle']));
        $this->assertSame(3, $count(['event' => 'not_an_event']), 'unknown events are ignored');
        $this->assertSame(3, $count(['result' => 'weird']), 'unknown results are ignored');
        $this->assertSame(0, $count(['from' => '2999-01-01', 'to' => '2999-12-31']));
        $this->assertSame(3, $count(['from' => 'yesterday']), 'a bad date falls back to the last week');
    }

    public function testAuditFilterFormKeepsTheChoices(): void
    {
        $this->request(
            ['event' => 'login', 'result' => 'failure', 'user' => 'bob', 'q' => 'x', 'from' => '2026-01-02'],
            'GET'
        );
        $xp = $this->xpath($this->html($this->audit()));
        $this->assertSame('security_audit', $this->val($xp, '//form//input[@name="page"]/@value'));
        $this->assertSame('admin', $this->val($xp, '//form//input[@name="do"]/@value'));
        $this->assertSame('2026-01-02', $this->val($xp, '//input[@name="from"]/@value'));
        $this->assertSame(gmdate('Y-m-d'), $this->val($xp, '//input[@name="to"]/@value'));
        $this->assertSame('date', $this->val($xp, '//input[@name="from"]/@type'));
        $this->assertSame('bob', $this->val($xp, '//input[@name="user"]/@value'));
        $this->assertSame('x', $this->val($xp, '//input[@name="q"]/@value'));
        $this->assertSame('login', $this->val($xp, '//select[@name="event"]/option[@selected]/@value'));
        $this->assertSame('failure', $this->val($xp, '//select[@name="result"]/option[@selected]/@value'));
        $this->assertSame(
            count(AuditLog::EVENTS) + 1,
            count($this->nodes($xp, '//select[@name="event"]/option')),
            'every event and "all"'
        );
    }

    public function testAuditPager(): void
    {
        $log = new AuditLog();
        for ($i = 0; $i < 105; $i++) $log->write('login', 'success', ['user' => 'u' . $i]);

        $xp = $this->xpath($this->html($this->audit()));
        $this->assertSame(100, count($this->nodes($xp, '//table[@class="audit"]/tbody/tr')));
        $this->assertSame(0, count($this->nodes($xp, '//p[@class="pager"]/a[contains(., "←")]')), 'no newer on page 1');
        $older = $this->val($xp, '//p[@class="pager"]/a[contains(., "→")]/@href');
        $this->assertNotNull($older);
        $this->assertStringContainsString('offset=100', (string)$older);
        $this->assertStringContainsString('page=security_audit', (string)$older);

        $this->request(['offset' => '100'], 'GET');
        $xp = $this->xpath($this->html($this->audit()));
        $this->assertSame(5, count($this->nodes($xp, '//table[@class="audit"]/tbody/tr')));
        $older = $this->nodes($xp, '//p[@class="pager"]/a[contains(., "→")]');
        $this->assertSame([], $older, 'no older on the last');
        $newer = $this->val($xp, '//p[@class="pager"]/a[contains(., "←")]/@href');
        $this->assertNotNull($newer);
        $this->assertStringContainsString('offset=0', (string)$newer);

        $this->request(['offset' => '-5'], 'GET');
        $xp = $this->xpath($this->html($this->audit()));
        $rows = $this->nodes($xp, '//table[@class="audit"]/tbody/tr');
        $this->assertCount(100, $rows, 'a negative offset is zero');
    }

    public function testAuditSwitchedOffSaysSo(): void
    {
        global $conf;
        $off = $this->audit()->getLang('audit_off');
        $this->assertStringNotContainsString($off, $this->html($this->audit()));
        $conf['plugin']['security']['audit'] = 0;
        $this->assertStringContainsString(hsc($off), $this->html($this->audit()));
    }

    public function testCheckListsFindingsAndTheAccessMatrix(): void
    {
        $html = $this->html($this->check());
        $xp = $this->xpath($html);
        $this->assertStringContainsString($this->check()->getLang('menu_check'), $html);
        foreach (['settings', 'access'] as $group) {
            $section = $this->nodes($xp, '//section[contains(@class, "group_' . $group . '")]');
            $this->assertCount(1, $section, $group);
        }
        $this->assertSame(1, count($this->nodes($xp, '//table[contains(@class, "acl_matrix")]')));
        $this->assertGreaterThan(0, count($this->nodes($xp, '//table[contains(@class, "acl_matrix")]/tbody/tr')));
        // the apply button belongs to the fixable finding (tokens never expire by default)
        $ids = [];
        foreach ($this->nodes($xp, '//tr[contains(@class, "status_warn")]//input[@name="sec_apply"]/@value') as $n) {
            $ids[] = $n->nodeValue;
        }
        $this->assertContains('tok.maxage', $ids);
        // a fine setting has no button and says OK
        $row = ($this->nodes($xp, '//tr[contains(@class, "status_ok")]')[0] ?? null);
        $this->assertNotNull($row);
        $this->assertSame(0, count($this->nodes($xp, './/input[@name="sec_apply"]', $row)));
    }

    public function testCheckEscapesWhatItShows(): void
    {
        global $conf;
        $conf['superuser'] = 'a<b>';
        $html = $this->html($this->check());
        $this->assertStringContainsString('a&lt;b&gt;', $html);
    }

    public function testHandleIgnoresGetAndEmptyRequests(): void
    {
        $this->request(['sec_apply' => 'tok.maxage'], 'GET');
        $this->check()->handle();
        $this->assertSame([], $this->entries(), 'a GET never applies anything');

        $this->request([], 'POST');
        $this->check()->handle();
        $this->assertSame([], $this->entries());
    }

    public function testHandleAppliesAndAudits(): void
    {
        global $config_cascade, $MSG;
        $file = $config_cascade['main']['local'][0];
        $original = file_get_contents($file);
        file_put_contents($file, "<?php\n\$conf['useacl'] = 1;\n");
        try {
            $this->request(['sec_apply' => 'tok.maxage'], 'POST');
            $this->check()->handle();
            $after = (string)file_get_contents($file);
        } finally {
            file_put_contents($file, $original);
        }
        $this->assertStringContainsString("['plugin']['security']['token_maxage'] = 365", $after);
        $entries = $this->entries();
        $this->assertCount(1, $entries);
        $this->assertSame('security_applied', $entries[0]['event']);
        $this->assertSame('success', $entries[0]['result']);
        $this->assertSame('tok.maxage', $entries[0]['detail']['check']);
        $this->assertSame('success', $MSG[0]['lvl']);
        // the message says what it is now, the audit entry which setting that was
        $this->assertStringEndsWith(': 365', $MSG[0]['msg']);
        $this->assertStringNotContainsString('____', $MSG[0]['msg']);
        $this->assertSame('plugin____security____token_maxage = 365', $entries[0]['detail']['change']);
    }

    /**
     * @return array<int, array{0: string, 1: string}>
     */
    public static function outcomes(): array
    {
        return [
            ['useacl = 1', 'on'],
            ['allowdebug = 0', 'off'],
            ["samesitecookie = 'Lax'", 'Lax'],
            ['plugin____security____token_maxage = 365', '365'],
            ['conf/local.php: rw-r-----', 'conf/local.php: rw-r-----'],
            ["a = 1, b = 'x'", "a = 1, b = 'x'"],
        ];
    }

    /**
     * @dataProvider outcomes
     */
    public function testAChangedSettingIsToldByItsValue(string $done, string $told): void
    {
        $outcome = new \ReflectionMethod(\admin_plugin_security_check::class, 'outcome');
        $this->assertSame($told, $outcome->invoke($this->check(), $done));
    }

    public function testHandleReportsFailuresWithoutLeakingThemIntoTheAudit(): void
    {
        global $MSG;
        $this->request(['sec_apply' => 'no.such.check'], 'POST');
        $this->check()->handle();
        $entries = $this->entries();
        $this->assertCount(1, $entries);
        $this->assertSame('failure', $entries[0]['result']);
        $this->assertSame('no.such.check', $entries[0]['detail']['check']);
        $this->assertSame('InvalidArgumentException', $entries[0]['detail']['error']);
        $this->assertArrayNotHasKey('change', $entries[0]['detail']);
        $this->assertStringNotContainsString('Nothing to apply', (string)json_encode($entries[0]));
        $this->assertSame('error', $MSG[0]['lvl']);
        $this->assertStringContainsString('Nothing to apply for no.such.check', $MSG[0]['msg']);
    }

    public function testHandleNeedsAValidSecurityToken(): void
    {
        global $INPUT;
        $_SERVER['REMOTE_USER'] = 'admin';
        $this->request(['sec_apply' => 'no.such.check', 'sectok' => 'wrong'], 'POST');
        $_SERVER['REMOTE_USER'] = 'admin';
        $INPUT = new Input();
        $this->check()->handle();
        $this->assertSame([], $this->entries(), 'a forged request does nothing');

        $this->request(['sec_apply' => 'no.such.check', 'sectok' => getSecurityToken()], 'POST');
        $_SERVER['REMOTE_USER'] = 'admin';
        $INPUT = new Input();
        $this->check()->handle();
        $this->assertCount(1, $this->entries(), 'with the token the request is handled');
        unset($_SERVER['REMOTE_USER']);
    }

    /**
     * @return list<array<string, mixed>>
     */
    protected function entries(): array
    {
        $out = [];
        foreach (glob(AuditLog::defaultDir() . '/*.jsonl') ?: [] as $file) {
            foreach (file($file, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: [] as $line) {
                $entry = json_decode($line, true);
                if (is_array($entry)) $out[] = $entry;
            }
        }
        return $out;
    }
}
