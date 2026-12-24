[← Security](../README.md)

# For plugin developers

**Write to the audit log.** Trigger an event; nothing happens when this plugin isn't installed:

```php
$data = [
    'event'  => 'something_happened',  // your event name
    'result' => 'success',             // success | failure | info
    'user'   => $user,                 // optional, default: the current user
    'via'    => 'myplugin',
    'detail' => ['key' => 'value'],    // small: strings are shortened, three levels at most
];
\dokuwiki\Extension\Event::createAndTrigger('PLUGIN_SECURITY_AUDIT', $data);
```

**React to entries.** Every entry, once written, fires `PLUGIN_SECURITY_AUDIT_WRITTEN` with the entry as data. The alerts use it; a SIEM forwarder could too.

**Read secrets:**

```php
/** @var helper_plugin_security|null $security */
$security = plugin_load('helper', 'security');
$token = $security ? $security->secret('myplugin.apitoken') : $this->getConf('apitoken');
```
