<?php

/**
 * Configuration metadata for the security plugin
 */

$meta['audit'] = ['onoff'];
$meta['audit_retention'] = ['numeric', '_min' => 0];
$meta['audit_syslog'] = ['onoff'];
$meta['audit_tokenuse'] = ['multichoice', '_choices' => ['daily', 'all', 'off']];
$meta['audit_watch'] = ['onoff'];
$meta['audit_media'] = ['onoff'];
$meta['audit_denied'] = ['onoff'];
$meta['token_maxage'] = ['numeric', '_min' => 0];
$meta['token_mask'] = ['onoff'];
$meta['secrets_dir'] = ['string'];
$meta['throttle_ip'] = ['numeric', '_min' => 0];
$meta['throttle_user'] = ['numeric', '_min' => 0];
$meta['throttle_window'] = ['numeric', '_min' => 1];
$meta['alert_mail'] = ['email', '_multiple' => true];
$meta['alert_events'] = ['multicheckbox', '_choices' => [
    'admin_login', 'login_failures', 'config_outside', 'accounts', 'extensions', 'security_applied', 'access_refused',
    'audit_tampered', 'core_modified',
]];
$meta['alert_failures'] = ['numeric', '_min' => 1];
