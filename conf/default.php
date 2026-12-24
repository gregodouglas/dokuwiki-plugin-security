<?php

/**
 * Default settings for the security plugin
 */

// audit log
$conf['audit'] = 1;
$conf['audit_retention'] = 365;
$conf['audit_syslog'] = 0;
$conf['audit_tokenuse'] = 'daily';
$conf['audit_watch'] = 1;
$conf['audit_media'] = 1;
$conf['audit_denied'] = 1;

// API tokens
$conf['token_maxage'] = 0;
$conf['token_mask'] = 1;

// failed-login throttling
$conf['throttle_ip'] = 10;
$conf['throttle_user'] = 0;
$conf['throttle_window'] = 15;

// alerts
$conf['alert_mail'] = '';
$conf['alert_events'] = 'admin_login,login_failures,config_outside,accounts,extensions,security_applied,'
    . 'audit_tampered,core_modified';
$conf['alert_failures'] = 5;

// secrets helper
$conf['secrets_dir'] = '';
