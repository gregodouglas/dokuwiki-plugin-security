<?php

namespace dokuwiki\plugin\security\test;

use dokuwiki\plugin\security\AuditLog;

/**
 * An audit log that remembers what it hands to syslog
 */
class RecordingAuditLog extends AuditLog
{
    /** @var list<array{0: array<string, mixed>, 1: string}> */
    public array $sent = [];

    protected function toSyslog(array $entry, string $line): void
    {
        $this->sent[] = [$entry, $line];
        parent::toSyslog($entry, $line);
    }
}
