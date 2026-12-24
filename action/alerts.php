<?php

use dokuwiki\Extension\ActionPlugin;
use dokuwiki\Extension\Event;
use dokuwiki\Extension\EventHandler;
use dokuwiki\plugin\security\Alerts;

/**
 * Sends alerts for audit entries that matter (see Alerts)
 *
 * @license MIT
 */
class action_plugin_security_alerts extends ActionPlugin
{
    /** @var callable|null replaces sending (tests) */
    public static $sender = null;

    /** @inheritdoc */
    public function register(EventHandler $controller): void
    {
        $controller->register_hook('PLUGIN_SECURITY_AUDIT_WRITTEN', 'AFTER', $this, 'handleEntry');
    }

    /**
     * @param Event $event
     */
    public function handleEntry(Event $event): void
    {
        if (!is_array($event->data)) return;
        (new Alerts($this, null, self::$sender))->consider($event->data);
    }
}
