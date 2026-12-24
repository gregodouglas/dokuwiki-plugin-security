<?php

namespace dokuwiki\plugin\security\test;

use dokuwiki\plugin\security\AuditLog;
use DokuWikiTest;

/**
 * What the audit log stores, how it reads it back and how it checks its own chain
 *
 * @group plugin_security
 * @group plugins
 */
class AuditLogBehaviourTest extends DokuWikiTest
{
    /** @var string[] */
    protected $pluginsEnabled = ['security'];

    protected string $dir;

    public function setUp(): void
    {
        parent::setUp();
        $this->dir = TMP_DIR . '/auditbeh_' . uniqid();
    }

    /** @param array<string, mixed> $value */
    protected function enc(array $value): string
    {
        return json_encode($value, JSON_THROW_ON_ERROR);
    }

    protected function day(int $daysAgo = 0): string
    {
        return $this->dir . '/' . gmdate('Y-m-d', time() - $daysAgo * 86400) . '.jsonl';
    }

    /**
     * @param string $name file name, e.g. 2026-01-01.jsonl
     * @param list<array<string, mixed>|string> $lines arrays are JSON encoded
     */
    protected function put(string $name, array $lines): void
    {
        io_mkdir_p($this->dir);
        $text = '';
        foreach ($lines as $line) $text .= (is_array($line) ? $this->enc($line) : $line) . "\n";
        file_put_contents($this->dir . '/' . $name, $text);
    }

    // --- where and what is written

    public function testDefaultFolderIsAuditNextToTheLogFolder(): void
    {
        global $conf;
        $this->assertSame(dirname($conf['logdir']) . '/audit', AuditLog::defaultDir());
        $this->assertSame(AuditLog::defaultDir(), (new AuditLog())->getDir());
        $this->assertSame('/some/where', (new AuditLog('/some/where'))->getDir());
    }

    public function testEntryIsWrittenToTodaysFileAsOneJsonLine(): void
    {
        $entry = (new AuditLog($this->dir))->write('login', AuditLog::FAILURE, [
            'user' => 'arthur',
            'via' => 'password',
            'detail' => ['reason' => 'bad password', 'ok' => false, 'n' => 3, 'f' => 1.5, 'none' => null],
        ]);
        $lines = file($this->day());
        $this->assertNotFalse($lines);
        $this->assertCount(1, $lines);
        $this->assertStringEndsWith("\n", $lines[0]);
        $stored = json_decode($lines[0], true);
        $this->assertSame($entry, $stored);
        $this->assertSame('login', $stored['event']);
        $this->assertSame('failure', $stored['result']);
        $this->assertSame('arthur', $stored['user']);
        $this->assertSame('password', $stored['via']);
        $this->assertSame('cli', $stored['ip']);
        $this->assertMatchesRegularExpression('/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/', $stored['time']);
        $this->assertSame(
            ['reason' => 'bad password', 'ok' => false, 'n' => 3, 'f' => 1.5, 'none' => null],
            $stored['detail']
        );
        $this->assertSame('', $stored['prev'], 'the first entry has nothing before it');
    }

    public function testSlashesAndUnicodeStayReadableInTheFile(): void
    {
        $detail = ['page' => 'a/b', 'name' => 'Zoë'];
        (new AuditLog($this->dir))->write('admin_change', AuditLog::INFO, ['detail' => $detail]);
        $text = file_get_contents($this->day());
        $this->assertNotFalse($text);
        $this->assertStringContainsString('"a/b"', $text);
        $this->assertStringContainsString('Zoë', $text);
    }

    public function testUserDefaultsToTheRequestUserAndViaToEmpty(): void
    {
        global $INPUT;
        $INPUT->server->set('REMOTE_USER', 'trillian');
        $entry = (new AuditLog($this->dir))->write('logout', AuditLog::SUCCESS);
        $this->assertSame('trillian', $entry['user']);
        $this->assertSame('', $entry['via']);
        $this->assertSame([], $entry['detail']);
        $explicit = (new AuditLog($this->dir))->write('logout', AuditLog::SUCCESS, ['user' => 'ford']);
        $this->assertSame('ford', $explicit['user']);
    }

    public function testUserAgentIsRecorded(): void
    {
        global $INPUT;
        $INPUT->server->set('HTTP_USER_AGENT', "Mozilla\n5.0");
        $entry = (new AuditLog($this->dir))->write('login', AuditLog::SUCCESS);
        $this->assertSame('Mozilla 5.0', $entry['ua']);
    }

    public function testKnownResultsAreKept(): void
    {
        $log = new AuditLog($this->dir);
        foreach ([AuditLog::SUCCESS, AuditLog::FAILURE, AuditLog::INFO] as $result) {
            $this->assertSame($result, $log->write('x', $result)['result']);
        }
        $this->assertSame('info', $log->write('x', 'SUCCESS')['result'], 'case matters');
    }

    public function testFieldsAreCutToTheirLimits(): void
    {
        global $INPUT;
        $INPUT->server->set('HTTP_USER_AGENT', str_repeat('u', 300));
        $entry = (new AuditLog($this->dir))->write(str_repeat('e', 100), AuditLog::INFO, [
            'user' => str_repeat('a', 200),
            'via' => str_repeat('v', 50),
            'detail' => [str_repeat('k', 100) => str_repeat('d', 600)],
        ]);
        $this->assertSame(64, strlen($entry['event']));
        $this->assertSame(128, strlen($entry['user']));
        $this->assertSame(32, strlen($entry['via']));
        $this->assertSame(200, strlen($entry['ua']));
        $this->assertSame([str_repeat('k', 64) => str_repeat('d', 500)], $entry['detail']);
    }

    public function testFieldsAtTheirLimitsAreNotCut(): void
    {
        $entry = (new AuditLog($this->dir))->write(str_repeat('e', 64), AuditLog::INFO, [
            'user' => str_repeat('a', 128),
            'via' => str_repeat('v', 32),
            'detail' => [str_repeat('k', 64) => str_repeat('d', 500)],
        ]);
        $this->assertSame(64, strlen($entry['event']));
        $this->assertSame(128, strlen($entry['user']));
        $this->assertSame(32, strlen($entry['via']));
        $this->assertSame([str_repeat('k', 64) => str_repeat('d', 500)], $entry['detail']);
    }

    public function testCutsCountCharactersNotBytes(): void
    {
        $entry = (new AuditLog($this->dir))->write('x', AuditLog::INFO, ['user' => str_repeat('é', 130)]);
        $this->assertSame(str_repeat('é', 128), $entry['user']);
    }

    public function testControlCharactersAndInvalidBytesAreReplaced(): void
    {
        $entry = (new AuditLog($this->dir))->write('x', AuditLog::INFO, [
            'user' => "a\x00b\x1Fc\x7Fd\te",
            'via' => "ok\xFFbad",
        ]);
        $this->assertSame('a b c d e', $entry['user']);
        $this->assertStringStartsWith('ok', $entry['via']);
        $this->assertStringEndsWith('bad', $entry['via']);
        $this->assertTrue(mb_check_encoding($entry['via'], 'UTF-8'));
    }

    public function testNonStringFieldsAreStrings(): void
    {
        $entry = (new AuditLog($this->dir))->write('x', AuditLog::INFO, ['user' => 42, 'via' => 7]);
        $this->assertSame('42', $entry['user']);
        $this->assertSame('7', $entry['via']);
    }

    public function testDetailIsLimitedInSizeAndDepth(): void
    {
        $many = [];
        for ($i = 0; $i < 60; $i++) $many["k$i"] = $i;
        $entry = (new AuditLog($this->dir))->write('x', AuditLog::INFO, ['detail' => [
            'many' => $many,
            'deep' => ['a' => ['b' => ['c' => 'too deep']]],
            'three' => ['a' => ['b' => 'fine']],
            'number' => 5,
            'text' => 'x',
        ]]);
        $this->assertCount(50, $entry['detail']['many']);
        $this->assertArrayHasKey('k49', $entry['detail']['many']);
        $this->assertArrayNotHasKey('k50', $entry['detail']['many']);
        $this->assertSame('[…]', $entry['detail']['deep']['a']['b']);
        $this->assertSame(['a' => ['b' => 'fine']], $entry['detail']['three']);
        $this->assertSame(5, $entry['detail']['number']);
        $this->assertSame('x', $entry['detail']['text']);
    }

    public function testDetailKeysThatAreNumbersSurvive(): void
    {
        $entry = (new AuditLog($this->dir))->write('x', AuditLog::INFO, ['detail' => ['a', 'b']]);
        $this->assertSame(['a', 'b'], $entry['detail']);
    }

    public function testDetailThatCannotBeEncodedKeepsTheEventWithoutIt(): void
    {
        $log = new AuditLog($this->dir);
        $entry = $log->write('login', AuditLog::SUCCESS, ['user' => 'arthur', 'detail' => ['x' => NAN]]);
        $this->assertSame('arthur', $entry['user']);
        $this->assertSame(
            ['error' => 'detail could not be encoded: ' . 'Inf and NaN cannot be JSON encoded'],
            $entry['detail']
        );
        $lines = file($this->day());
        $this->assertNotFalse($lines);
        $this->assertCount(1, $lines, 'never an empty line');
        $this->assertSame($entry, json_decode($lines[0], true));
        $this->assertSame(['checked' => 0, 'breaks' => [], 'start' => ''], $log->verify());
    }

    public function testUnopenableFileIsReportedWithItsPath(): void
    {
        io_mkdir_p($this->day()); // a folder where the file should be
        try {
            (new AuditLog($this->dir))->write('login', AuditLog::SUCCESS);
            $this->fail('expected an exception');
        } catch (\RuntimeException $e) {
            $this->assertStringStartsWith('Cannot open the audit log ' . $this->day() . ' (', $e->getMessage());
            $this->assertStringEndsWith('): is it writable by this user?', $e->getMessage());
            $this->assertStringNotContainsString('unknown error', $e->getMessage());
        }
    }

    public function testFilePermissionAppliesToNewFilesOnly(): void
    {
        global $conf;
        $conf['fperm'] = 0640;
        $log = new AuditLog($this->dir);
        $log->write('login', AuditLog::SUCCESS);
        clearstatcache();
        $this->assertSame(0640, fileperms($this->day()) & 0777);
        chmod($this->day(), 0600);
        $log->write('login', AuditLog::SUCCESS);
        clearstatcache();
        $this->assertSame(0600, fileperms($this->day()) & 0777, 'an existing file is left alone');
    }

    public function testNoPermissionSettingLeavesTheDefault(): void
    {
        global $conf;
        $conf['fperm'] = 0;
        (new AuditLog($this->dir))->write('login', AuditLog::SUCCESS);
        clearstatcache();
        $this->assertNotSame(0, fileperms($this->day()) & 0777);
    }

    public function testListenerGetsTheEntryAndAFailingOneDoesNotBreakTheWrite(): void
    {
        $seen = [];
        $handler = new class ($seen) {
            /** @param list<array<string, mixed>> $seen */
            public function __construct(public array &$seen)
            {
            }

            public function handle(\dokuwiki\Extension\Event $event, mixed $param): void
            {
                $this->seen[] = $event->data;
                throw new \RuntimeException('listener broke');
            }
        };
        $this->expectLogMessage('security: a listener for the audit entry failed: listener broke');
        global $EVENT_HANDLER;
        $EVENT_HANDLER->register_hook('PLUGIN_SECURITY_AUDIT_WRITTEN', 'AFTER', $handler, 'handle');
        $entry = (new AuditLog($this->dir))->write('login', AuditLog::SUCCESS, ['user' => 'arthur']);
        $this->assertSame('arthur', $entry['user']);
        $this->assertCount(1, $seen);
        $this->assertSame('login', $seen[0]['event']);
        $this->assertSame('', $seen[0]['prev']);
        $this->assertLogsConsumed();
    }

    protected function assertLogsConsumed(): void
    {
        $prop = new \ReflectionProperty(\dokuwiki\Logger::getInstance(), 'expected');
        $left = $prop->getValue(\dokuwiki\Logger::getInstance());
        $this->assertSame([], $left, 'the expected log message was not written');
    }

    // --- syslog

    protected function syslogLog(bool $syslog): RecordingAuditLog
    {
        return new RecordingAuditLog($this->dir, $syslog);
    }

    public function testEveryEntryIsPassedToSyslogWithItsLine(): void
    {
        $log = $this->syslogLog(false);
        $entry = $log->write('login', AuditLog::SUCCESS, ['user' => 'arthur']);
        $this->assertCount(1, $log->sent);
        $this->assertSame($entry, $log->sent[0][0]);
        $json = json_encode($entry, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        $this->assertSame($json . "\n", $log->sent[0][1]);
    }

    public function testWriteSafeStillReachesSyslogWhenTheFileCannotBeWritten(): void
    {
        io_mkdir_p($this->day());
        $log = $this->syslogLog(false);
        $this->expectLogMessage(
            'security: the audit entry "login" could not be written: Cannot open the audit log ' . $this->day()
        );
        $detail = ['a' => 'b/c', 'n' => 'Zoë'];
        $this->assertNull($log->writeSafe('login', AuditLog::FAILURE, ['user' => 'eve', 'detail' => $detail]));
        $this->assertLogsConsumed();
        $this->assertCount(1, $log->sent);
        [$entry, $line] = $log->sent[0];
        $this->assertSame('eve', $entry['user']);
        $this->assertSame('', $entry['prev']);
        $this->assertSame(json_encode($entry, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE), $line);
        $this->assertStringContainsString('b/c', $line);
        $this->assertStringContainsString('Zoë', $line);
    }

    public function testWriteSafeReturnsTheEntryOnSuccess(): void
    {
        $entry = (new AuditLog($this->dir))->writeSafe('login', AuditLog::SUCCESS, ['user' => 'arthur']);
        $this->assertIsArray($entry);
        $this->assertSame('arthur', $entry['user']);
    }

    public function testWriteSafeWithAnEntryThatCannotBeEncodedDoesNotThrow(): void
    {
        io_mkdir_p($this->day());
        $log = $this->syslogLog(false);
        $this->expectLogMessage('could not be written');
        $this->assertNull($log->writeSafe('login', AuditLog::FAILURE, ['detail' => ['x' => NAN]]));
        $this->assertSame([], $log->sent, 'nothing to send when the entry cannot be encoded');
    }

    // --- the chain

    public function testEntriesLinkToTheHashOfTheLineBefore(): void
    {
        $log = new AuditLog($this->dir);
        for ($i = 0; $i < 3; $i++) $log->write('login', AuditLog::SUCCESS, ['user' => "u$i"]);
        $lines = file($this->day(), FILE_IGNORE_NEW_LINES);
        $this->assertNotFalse($lines);
        $this->assertSame('', json_decode($lines[0], true)['prev']);
        $this->assertSame(hash('sha256', $lines[0]), json_decode($lines[1], true)['prev']);
        $this->assertSame(hash('sha256', $lines[1]), json_decode($lines[2], true)['prev']);
        $this->assertSame(hash('sha256', 'abc'), AuditLog::hash('abc'));
    }

    public function testChainContinuesAfterAVeryLongLine(): void
    {
        $log = new AuditLog($this->dir);
        io_mkdir_p($this->dir);
        // a last line longer than the 4096-byte read buffer, with an earlier line before it
        $long = $this->enc(['event' => 'x', 'pad' => str_repeat('p', 9000), 'prev' => '']);
        file_put_contents($this->day(), "{\"event\":\"first\"}\n$long\n");
        $log->write('login', AuditLog::SUCCESS);
        $lines = file($this->day(), FILE_IGNORE_NEW_LINES);
        $this->assertNotFalse($lines);
        $this->assertCount(3, $lines);
        $this->assertSame(hash('sha256', $long), json_decode($lines[2], true)['prev']);
    }

    public function testChainContinuesAfterALineThatCrossesTheBufferBoundary(): void
    {
        io_mkdir_p($this->dir);
        $short = '{"event":"first","pad":"' . str_repeat('a', 4000) . '"}';
        $last = '{"event":"last","pad":"' . str_repeat('b', 200) . '"}';
        file_put_contents($this->day(), "$short\n$last\n");
        (new AuditLog($this->dir))->write('login', AuditLog::SUCCESS);
        $lines = file($this->day(), FILE_IGNORE_NEW_LINES);
        $this->assertNotFalse($lines);
        $this->assertSame(hash('sha256', $last), json_decode($lines[2], true)['prev']);
    }

    public function testChainContinuesWhenTheFileHasOnlyOneLongLine(): void
    {
        io_mkdir_p($this->dir);
        $only = '{"event":"only","pad":"' . str_repeat('a', 5000) . '"}';
        file_put_contents($this->day(), $only . "\n");
        (new AuditLog($this->dir))->write('login', AuditLog::SUCCESS);
        $lines = file($this->day(), FILE_IGNORE_NEW_LINES);
        $this->assertNotFalse($lines);
        $this->assertSame(hash('sha256', $only), json_decode($lines[1], true)['prev'] ?? null);
    }

    public function testChainIgnoresTrailingBlankLines(): void
    {
        io_mkdir_p($this->dir);
        file_put_contents($this->day(), "{\"event\":\"a\"}\n\n\n");
        (new AuditLog($this->dir))->write('login', AuditLog::SUCCESS);
        $lines = file($this->day(), FILE_IGNORE_NEW_LINES);
        $this->assertNotFalse($lines);
        $last = json_decode((string)end($lines), true);
        $this->assertSame(hash('sha256', '{"event":"a"}'), $last['prev']);
    }

    public function testAFileOfOnlyNewlinesStartsAFreshChain(): void
    {
        io_mkdir_p($this->dir);
        file_put_contents($this->day(), "\n\n");
        (new AuditLog($this->dir))->write('login', AuditLog::SUCCESS);
        $lines = file($this->day(), FILE_IGNORE_NEW_LINES);
        $this->assertNotFalse($lines);
        $this->assertSame('', json_decode((string)end($lines), true)['prev']);
    }

    public function testANewDayLinksToTheNewestEarlierDayNotToALaterOne(): void
    {
        $this->put('2020-01-01.jsonl', [['event' => 'old', 'prev' => '']]);
        $this->put('2020-01-02.jsonl', [['event' => 'newer', 'prev' => 'x']]);
        $this->put('2020-01-03.jsonl', []); // empty: skipped
        $future = gmdate('Y-m-d', time() + 5 * 86400) . '.jsonl';
        $this->put($future, [['event' => 'future']]);
        (new AuditLog($this->dir))->write('login', AuditLog::SUCCESS);
        $lines = file($this->day(), FILE_IGNORE_NEW_LINES);
        $this->assertNotFalse($lines);
        $newer = $this->enc(['event' => 'newer', 'prev' => 'x']);
        $this->assertSame(hash('sha256', $newer), json_decode($lines[0], true)['prev']);
    }

    public function testOnlyLaterDaysMeansAFreshChain(): void
    {
        $this->put(gmdate('Y-m-d', time() + 5 * 86400) . '.jsonl', [['event' => 'future']]);
        $entry = (new AuditLog($this->dir))->write('login', AuditLog::SUCCESS);
        $this->assertSame('', $entry['prev']);
    }

    public function testDayFileOfTheSameNameIsNotItsOwnPredecessor(): void
    {
        $log = new AuditLog($this->dir);
        $first = $log->write('login', AuditLog::SUCCESS);
        $second = $log->write('login', AuditLog::SUCCESS);
        $this->assertSame('', $first['prev']);
        $this->assertNotSame('', $second['prev']);
    }

    // --- verify

    public function testVerifyCountsLinkedEntriesAndReportsNoBreaks(): void
    {
        $log = new AuditLog($this->dir);
        for ($i = 0; $i < 4; $i++) $log->write('login', AuditLog::SUCCESS);
        $this->assertSame(['checked' => 3, 'breaks' => [], 'start' => ''], $log->verify());
    }

    public function testVerifyNamesFileLineAndReasonOfEachBreak(): void
    {
        $a = $this->enc(['event' => 'a', 'prev' => '']);
        $b = $this->enc(['event' => 'b', 'prev' => hash('sha256', $a)]);
        $c = $this->enc(['event' => 'c', 'prev' => 'wrong']);
        $this->put('2020-01-01.jsonl', [$a, '', $b, $c]);
        $d = $this->enc(['event' => 'd', 'prev' => hash('sha256', 'not json')]);
        $this->put('2020-01-02.jsonl', ['not json', $d]);
        $result = (new AuditLog($this->dir))->verify();
        $this->assertSame(
            [
                ['2020-01-01.jsonl', 4, 'doesn\'t follow the entry before it'],
                ['2020-01-02.jsonl', 1, 'not a valid entry'],
            ],
            $result['breaks']
        );
        $this->assertSame(2, $result['checked'], 'b follows a, d follows the broken line');
        $this->assertSame('', $result['start']);
    }

    public function testVerifyAcceptsAnEntryAfterABrokenLineWhenItsLinkMatchesThatLine(): void
    {
        $this->put('2020-01-01.jsonl', ['junk', $this->enc(['event' => 'x', 'prev' => hash('sha256', 'junk')])]);
        $result = (new AuditLog($this->dir))->verify();
        $this->assertSame([['2020-01-01.jsonl', 1, 'not a valid entry']], $result['breaks']);
        $this->assertSame(1, $result['checked']);
    }

    public function testVerifyReportsWhereAPrunedChainStarts(): void
    {
        $a = $this->enc(['event' => 'a', 'prev' => 'gone']);
        $this->put('2020-01-01.jsonl', [$a, ['event' => 'b', 'prev' => hash('sha256', $a)]]);
        $result = (new AuditLog($this->dir))->verify();
        $this->assertSame('2020-01-01.jsonl:1', $result['start']);
        $this->assertSame([], $result['breaks']);
        $this->assertSame(1, $result['checked']);
    }

    public function testVerifyAcceptsTheFirstChainedEntryAfterOnesFromBeforeTheChain(): void
    {
        $old = $this->enc(['event' => 'old']);
        $this->put('2020-01-01.jsonl', [$old, ['event' => 'a', 'prev' => hash('sha256', (string)$old)]]);
        $this->assertSame(['checked' => 1, 'breaks' => [], 'start' => ''], (new AuditLog($this->dir))->verify());
    }

    public function testVerifyTreatsAMissingLinkValueAsABreak(): void
    {
        $a = $this->enc(['event' => 'a', 'prev' => '']);
        $this->put('2020-01-01.jsonl', [$a, ['event' => 'b', 'prev' => null]]);
        $this->assertSame(
            [['2020-01-01.jsonl', 2, 'doesn\'t follow the entry before it']],
            (new AuditLog($this->dir))->verify()['breaks']
        );
    }

    public function testVerifyHandlesWindowsLineEndings(): void
    {
        $a = $this->enc(['event' => 'a', 'prev' => '']);
        $b = $this->enc(['event' => 'b', 'prev' => hash('sha256', $a)]);
        io_mkdir_p($this->dir);
        file_put_contents($this->dir . '/2020-01-01.jsonl', "$a\r\n$b\r\n");
        $this->assertSame(['checked' => 1, 'breaks' => [], 'start' => ''], (new AuditLog($this->dir))->verify());
    }

    public function testVerifyHandlesAMissingFolder(): void
    {
        $log = new AuditLog($this->dir . '/nothing');
        $this->assertSame(['checked' => 0, 'breaks' => [], 'start' => ''], $log->verify());
    }

    public function testVerifyFollowsFilesInDateOrder(): void
    {
        $a = $this->enc(['event' => 'a', 'prev' => '']);
        $this->put('2020-01-02.jsonl', [['event' => 'b', 'prev' => hash('sha256', $a)]]);
        $this->put('2020-01-01.jsonl', [$a]);
        $this->assertSame(['checked' => 1, 'breaks' => [], 'start' => ''], (new AuditLog($this->dir))->verify());
    }

    // --- read

    public function testReadStopsAtTheFromDayAndSkipsDaysAfterTo(): void
    {
        $this->put('2020-01-01.jsonl', [['event' => 'one', 'result' => 'success']]);
        $this->put('2020-01-02.jsonl', [['event' => 'two', 'result' => 'success']]);
        $this->put('2020-01-03.jsonl', [['event' => 'three', 'result' => 'success']]);
        $this->put('2020-01-04.jsonl', [['event' => 'four', 'result' => 'success']]);
        $log = new AuditLog($this->dir);
        [$e] = $log->read(['from' => '2020-01-02', 'to' => '2020-01-03']);
        $this->assertSame(['three', 'two'], array_column($e, 'event'));
        [$e] = $log->read(['from' => '2020-01-03']);
        $this->assertSame(['four', 'three'], array_column($e, 'event'));
        [$e] = $log->read(['to' => '2020-01-01']);
        $this->assertSame(['one'], array_column($e, 'event'));
        [$e] = $log->read();
        $this->assertCount(4, $e);
    }

    public function testReadFiltersByEventResultUserAndText(): void
    {
        $this->put('2020-01-01.jsonl', [
            ['event' => 'login', 'result' => 'success', 'user' => 'Arthur', 'detail' => ['n' => 'Needle']],
            ['event' => 'login', 'result' => 'failure', 'user' => 'ford'],
            ['event' => 'logout', 'result' => 'success', 'user' => 'ford'],
            ['event' => 'logout', 'result' => 'failure'],
        ]);
        $log = new AuditLog($this->dir);
        $this->assertCount(2, $log->read(['event' => 'login'])[0]);
        $this->assertCount(2, $log->read(['result' => 'failure'])[0]);
        $this->assertCount(2, $log->read(['user' => 'FORD'])[0]);
        $this->assertCount(0, $log->read(['user' => 'for'])[0], 'whole name, not a part');
        $this->assertCount(1, $log->read(['q' => 'needle'])[0]);
        $all = ['event' => 'login', 'result' => 'failure', 'user' => 'ford', 'q' => 'ford'];
        $this->assertCount(1, $log->read($all)[0]);
        $this->assertCount(0, $log->read(['event' => 'login', 'user' => 'nobody'])[0]);
        $this->assertCount(0, $log->read(['q' => 'absent'])[0]);
        $empty = ['event' => '', 'result' => '', 'user' => '', 'q' => '', 'from' => '', 'to' => ''];
        $this->assertCount(4, $log->read($empty)[0]);
    }

    public function testReadSkipsBlankAndBrokenLines(): void
    {
        $this->put('2020-01-01.jsonl', [['event' => 'a'], '', 'garbage', '"string"', ['event' => 'b']]);
        [$e] = (new AuditLog($this->dir))->read();
        $this->assertSame(['b', 'a'], array_column($e, 'event'));
    }

    public function testReadPagesAcrossDays(): void
    {
        for ($d = 1; $d <= 3; $d++) {
            $this->put("2020-01-0$d.jsonl", [['event' => "d$d-1"], ['event' => "d$d-2"]]);
        }
        $log = new AuditLog($this->dir);
        [$p1, $more1] = $log->read([], 4);
        $this->assertSame(['d3-2', 'd3-1', 'd2-2', 'd2-1'], array_column($p1, 'event'));
        $this->assertTrue($more1);
        [$p2, $more2] = $log->read([], 4, 4);
        $this->assertSame(['d1-2', 'd1-1'], array_column($p2, 'event'));
        $this->assertFalse($more2);
        [$exact, $moreExact] = $log->read([], 6);
        $this->assertCount(6, $exact);
        $this->assertFalse($moreExact, 'nothing left after exactly one full page');
        [$mid, $moreMid] = $log->read([], 2, 1);
        $this->assertSame(['d3-1', 'd2-2'], array_column($mid, 'event'));
        $this->assertTrue($moreMid);
        [$none, $moreNone] = $log->read([], 5, 6);
        $this->assertSame([], $none);
        $this->assertFalse($moreNone);
    }

    public function testReadReturnsAHundredEntriesByDefault(): void
    {
        $lines = [];
        for ($i = 0; $i < 101; $i++) $lines[] = ['event' => "e$i"];
        $this->put('2020-01-01.jsonl', $lines);
        [$e, $more] = (new AuditLog($this->dir))->read();
        $this->assertCount(100, $e);
        $this->assertTrue($more);
        $this->assertSame('e100', $e[0]['event']);
        $this->put('2020-01-01.jsonl', array_slice($lines, 0, 100));
        [$e, $more] = (new AuditLog($this->dir))->read();
        $this->assertCount(100, $e);
        $this->assertFalse($more);
    }

    public function testReadOfAMissingFolderIsEmpty(): void
    {
        $this->assertSame([[], false], (new AuditLog($this->dir . '/nothing'))->read());
    }

    public function testReadHandlesWindowsLineEndings(): void
    {
        io_mkdir_p($this->dir);
        file_put_contents($this->dir . '/2020-01-01.jsonl', "{\"event\":\"a\"}\r\n{\"event\":\"b\"}\r\n");
        [$e] = (new AuditLog($this->dir))->read();
        $this->assertSame(['b', 'a'], array_column($e, 'event'));
    }

    // --- lastSeen

    public function testLastSeenKeepsTheLatestSuccessfulLoginOfEachUser(): void
    {
        $this->put('2020-01-02.jsonl', [
            ['event' => 'login', 'result' => 'success', 'user' => 'arthur', 'time' => '2020-01-02T01:00:00Z'],
            ['event' => 'login', 'result' => 'success', 'user' => 'ford', 'time' => '2020-01-02T02:00:00Z'],
        ]);
        $this->put('2020-01-01.jsonl', [
            '',
            'broken "result":"success"',
            ['event' => 'login', 'result' => 'failure', 'user' => 'early', 'time' => 't', 'x' => '"result":"success"'],
            ['event' => 'logout', 'result' => 'success', 'user' => 'early2', 'time' => 't'],
            ['event' => 'login', 'result' => 'success', 'user' => '', 'time' => 't'],
            ['event' => 'login', 'result' => 'success', 'user' => 'arthur', 'time' => '2020-01-01T01:00:00Z'],
            ['event' => 'api_token_login', 'result' => 'success', 'user' => 'zaphod', 'time' => '2020-01-01T03:00:00Z'],
            ['event' => 'login', 'result' => 'failure', 'user' => 'trillian', 'time' => '2020-01-01T04:00:00Z'],
            ['event' => 'logout', 'result' => 'success', 'user' => 'marvin', 'time' => '2020-01-01T05:00:00Z'],
            ['event' => 'login', 'result' => 'success', 'user' => '', 'time' => '2020-01-01T06:00:00Z'],
            ['event' => 'login', 'result' => 'info', 'user' => 'slarti', 'time' => 't', 'x' => '"result":"success"'],
            'broken "result":"success"',
            '',
        ]);
        [$seen, $first] = (new AuditLog($this->dir))->lastSeen();
        $this->assertSame(
            ['arthur' => '2020-01-02T01:00:00Z', 'zaphod' => '2020-01-01T03:00:00Z', 'ford' => '2020-01-02T02:00:00Z'],
            $seen
        );
        $this->assertSame('2020-01-01', $first);
    }

    public function testLastSeenTimeIsAString(): void
    {
        $this->put('2020-01-01.jsonl', [['event' => 'login', 'result' => 'success', 'user' => 'a', 'time' => 1234]]);
        $this->assertSame(['a' => '1234'], (new AuditLog($this->dir))->lastSeen()[0]);
    }

    public function testLastSeenOfAnEmptyLogIsEmpty(): void
    {
        $this->assertSame([[], ''], (new AuditLog($this->dir . '/nothing'))->lastSeen());
    }

    public function testLastSeenIgnoresEntriesWithoutAUserOrEventKey(): void
    {
        $this->put('2020-01-01.jsonl', [
            ['result' => 'success', 'user' => 'a', 'time' => 't'],
            ['event' => 'login', 'result' => 'success', 'time' => 't'],
        ]);
        $this->assertSame([[], '2020-01-01'], (new AuditLog($this->dir))->lastSeen());
    }

    // --- prune

    public function testPruneKeepsTheCutoffDayAndTheNewerOnesAndCountsDeletions(): void
    {
        $log = new AuditLog($this->dir);
        $this->put(gmdate('Y-m-d', time() - 31 * 86400) . '.jsonl', [['event' => 'a']]);
        $this->put(gmdate('Y-m-d', time() - 40 * 86400) . '.jsonl', [['event' => 'b']]);
        $this->put(gmdate('Y-m-d', time() - 30 * 86400) . '.jsonl', [['event' => 'c']]);
        $this->put(gmdate('Y-m-d', time() - 29 * 86400) . '.jsonl', [['event' => 'd']]);
        $this->assertSame(2, $log->prune(30));
        $this->assertFileDoesNotExist($this->day(31));
        $this->assertFileDoesNotExist($this->day(40));
        $this->assertFileExists($this->day(30));
        $this->assertFileExists($this->day(29));
        $this->assertSame(0, $log->prune(30), 'nothing more to delete');
        $this->assertSame(0, $log->prune(-5));
        $this->assertFileExists($this->day(30));
    }

    public function testPruneWithOneDayKeepsTodayAndYesterday(): void
    {
        $log = new AuditLog($this->dir);
        $this->put(gmdate('Y-m-d', time() - 2 * 86400) . '.jsonl', [['event' => 'a']]);
        $this->put(gmdate('Y-m-d', time() - 86400) . '.jsonl', [['event' => 'b']]);
        $this->assertSame(1, $log->prune(1));
        $this->assertFileExists($this->day(1));
    }
}
