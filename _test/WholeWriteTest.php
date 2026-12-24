<?php

namespace dokuwiki\plugin\security\test;

use dokuwiki\plugin\security\AuditLog;
use dokuwiki\plugin\security\WholeWrite;
use DokuWikiTest;

/**
 * Writes on a full disk: completely or not at all
 *
 * @group plugin_security
 * @group plugins
 */
class WholeWriteTest extends DokuWikiTest
{
    /** @var string[] */
    protected $pluginsEnabled = ['security'];

    public static function setUpBeforeClass(): void
    {
        parent::setUpBeforeClass();
        require_once __DIR__ . '/SmallDisk.php';
    }

    public function tearDown(): void
    {
        SmallDisk::remove();
        parent::tearDown();
    }

    /**
     * @return resource
     */
    private function file(string $mode, string $content)
    {
        SmallDisk::$files['file'] = $content;
        $fh = fopen('smalldisk://file', $mode);
        if (!$fh) $this->fail('no file');
        return $fh;
    }

    public function testAppendedWhereThereIsRoom(): void
    {
        SmallDisk::insert(20);
        $this->assertTrue(WholeWrite::append($this->file('a+', "one\n"), "two\n"));
        $this->assertSame("one\ntwo\n", SmallDisk::$files['file']);
    }

    public function testHalfALineIsTakenOffAgain(): void
    {
        SmallDisk::insert(6);
        $this->assertFalse(WholeWrite::append($this->file('a+', "one\n"), "two\n"));
        $this->assertSame("one\n", SmallDisk::$files['file']);
    }

    public function testReplacedByShorterAndLonger(): void
    {
        SmallDisk::insert(20);
        $this->assertTrue(WholeWrite::replace($this->file('c+', '{"a":1}'), '{}', '{"a":1}'));
        $this->assertSame('{}', SmallDisk::$files['file']);
        $this->assertTrue(WholeWrite::replace($this->file('c+', '{}'), '{"a":1}', '{}'));
        $this->assertSame('{"a":1}', SmallDisk::$files['file']);
    }

    public function testTheOldContentComesBack(): void
    {
        SmallDisk::insert(10);
        $old = '{"a":1}';
        $this->assertFalse(WholeWrite::replace($this->file('c+', $old), '{"a":1,"b":22}', $old));
        $this->assertSame($old, SmallDisk::$files['file']);
    }

    /** Written by something that was killed, or edited by hand */
    public function testAnUnfinishedLineStaysOnItsOwn(): void
    {
        $dir = io_mktmpdir() . '/audit';
        $log = new AuditLog($dir);
        $log->write('one', 'info');
        $file = glob("$dir/*.jsonl")[0] ?? '';
        file_put_contents($file, '{"event":"cut o', FILE_APPEND);
        $log->write('two', 'info');
        $log->write('three', 'info');

        $lines = file($file, FILE_IGNORE_NEW_LINES) ?: [];
        $this->assertCount(4, $lines);
        $this->assertSame('two', json_decode($lines[2], true)['event'] ?? null);
        // one break, where the line is; what follows is a chain again
        $this->assertSame([[basename($file), 2, 'not a valid entry']], $log->verify()['breaks']);
    }
}
