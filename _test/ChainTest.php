<?php

namespace dokuwiki\plugin\security\test;

use dokuwiki\plugin\security\AuditLog;
use DokuWikiTest;

/**
 * The audit log's hash chain
 *
 * @group plugin_security
 * @group plugins
 */
class ChainTest extends DokuWikiTest
{
    /** @var string[] */
    protected $pluginsEnabled = ['security'];

    protected string $dir;

    public function setUp(): void
    {
        parent::setUp();
        $this->dir = TMP_DIR . '/chain_' . uniqid();
    }

    protected function log(int $count): AuditLog
    {
        $log = new AuditLog($this->dir);
        for ($i = 0; $i < $count; $i++) $log->write('login', AuditLog::SUCCESS, ['user' => "user$i"]);
        return $log;
    }

    protected function today(): string
    {
        return $this->dir . '/' . gmdate('Y-m-d') . '.jsonl';
    }

    /**
     * @param string|null $file default: today's file
     * @return list<string> lines with their newline
     */
    protected function lines(?string $file = null): array
    {
        $lines = file($file ?? $this->today());
        if ($lines === false) $this->fail('Cannot read the audit file');
        return $lines;
    }

    public function testIntactChain(): void
    {
        $result = $this->log(5)->verify();
        $this->assertSame([], $result['breaks']);
        $this->assertSame(4, $result['checked'], 'every entry after the first');
        $this->assertSame('', $result['start']);
        $first = json_decode($this->lines()[0], true);
        $this->assertSame('', $first['prev'], 'the first entry starts the chain');
    }

    public function testEditedEntryIsFound(): void
    {
        $log = $this->log(5);
        $lines = $this->lines();
        $lines[2] = str_replace('user2', 'mallory', $lines[2]);
        file_put_contents($this->today(), implode('', $lines));
        $breaks = $log->verify()['breaks'];
        $this->assertCount(1, $breaks);
        $this->assertSame(4, $breaks[0][1], 'the entry after the edited one no longer follows it');
    }

    public function testDeletedEntryIsFound(): void
    {
        $log = $this->log(5);
        $lines = $this->lines();
        unset($lines[1]);
        file_put_contents($this->today(), implode('', $lines));
        $this->assertCount(1, $log->verify()['breaks']);
    }

    public function testChainCrossesDays(): void
    {
        $log = new AuditLog($this->dir);
        io_mkdir_p($this->dir);
        $yesterday = $this->dir . '/' . gmdate('Y-m-d', time() - 86400) . '.jsonl';
        $old = json_encode(['time' => 'x', 'event' => 'login', 'prev' => ''], JSON_THROW_ON_ERROR);
        file_put_contents($yesterday, $old . "\n");
        $log->write('logout', AuditLog::SUCCESS);
        $entry = json_decode($this->lines()[0], true);
        $this->assertSame(AuditLog::hash($old), $entry['prev']);
        $this->assertSame(1, $log->verify()['checked']);
    }

    public function testPrunedStartIsNotABreak(): void
    {
        $log = $this->log(3);
        $lines = $this->lines();
        array_shift($lines);
        file_put_contents($this->today(), implode('', $lines));
        $result = $log->verify();
        $this->assertSame([], $result['breaks']);
        $this->assertStringEndsWith(':1', $result['start']);
    }

    public function testEntriesFromBeforeTheChainAreSkipped(): void
    {
        io_mkdir_p($this->dir);
        file_put_contents($this->today(), json_encode(['time' => 'x', 'event' => 'login']) . "\n");
        $log = new AuditLog($this->dir);
        $log->write('logout', AuditLog::SUCCESS);
        $this->assertSame([], $log->verify()['breaks']);
        $this->assertSame(1, $log->verify()['checked']);
    }

    public function testDailyCheckRecordsABreakOnce(): void
    {
        $log = new AuditLog();
        foreach (glob($log->getDir() . '/*.jsonl') ?: [] as $file) unlink($file);
        @unlink($log->getDir() . '/.watch/chain.json');
        for ($i = 0; $i < 3; $i++) $log->write('login', AuditLog::SUCCESS, ['user' => "u$i"]);
        $file = $log->getDir() . '/' . gmdate('Y-m-d') . '.jsonl';
        $lines = $this->lines($file);
        $lines[1] = str_replace('u1', 'xx', $lines[1]);
        file_put_contents($file, implode('', $lines));

        $audit = plugin_load('action', 'security_audit');
        if (!$audit instanceof \action_plugin_security_audit) $this->fail('The audit action is not loaded');
        $audit->checkChain();
        $audit->checkChain();
        $this->assertCount(1, $log->read(['event' => 'audit_tampered'])[0]);
    }
}
