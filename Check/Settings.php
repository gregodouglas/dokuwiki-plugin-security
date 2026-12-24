<?php

namespace dokuwiki\plugin\security\Check;

use dokuwiki\Extension\AuthPlugin;
use dokuwiki\plugin\config\core\Configuration;
use dokuwiki\plugin\security\Core;
use dokuwiki\plugin\security\Finding;

/**
 * The security check: DokuWiki settings, and changing one of them
 *
 * @license MIT
 */
class Settings extends Base
{
    /**
     * @return Finding[]
     */
    public function findings(): array
    {
        global $conf;
        $auth = Core::auth();
        $out = [];

        $out[] = new Finding(
            'set.useacl',
            'settings',
            $this->onoff($conf['useacl']),
            $this->onoff(1),
            $conf['useacl'] ? Finding::OK : Finding::ERROR,
            false,
            $conf['useacl'] ? '' : $this->lang('note_set_useacl')
        );

        $actions = array_map('trim', explode(',', (string)$conf['disableactions']));
        $canRegister = $conf['useacl'] && $auth instanceof AuthPlugin && $auth->canDo('addUser')
            && !in_array('register', $actions, true);
        $out[] = new Finding(
            'set.register',
            'settings',
            $canRegister ? $this->lang('val_open') : $this->lang('val_closed'),
            $this->lang('val_closed'),
            $canRegister ? Finding::WARN : Finding::OK,
            false,
            $canRegister ? $this->lang('note_set_register') : ''
        );

        $strong = ['bcrypt', 'argon2i', 'argon2id'];
        $out[] = new Finding(
            'set.passcrypt',
            'settings',
            (string)$conf['passcrypt'],
            'bcrypt',
            in_array($conf['passcrypt'], $strong, true) ? Finding::OK : Finding::WARN,
            true,
            $this->lang('note_set_passcrypt')
        );

        $out[] = $this->simple('securecookie', 1, (bool)$conf['securecookie']);
        $same = (string)$conf['samesitecookie'];
        $out[] = new Finding(
            'set.samesitecookie',
            'settings',
            $same === '' ? $this->lang('val_empty') : $same,
            'Lax',
            in_array($same, ['Lax', 'Strict'], true) ? Finding::OK : Finding::WARN,
            true
        );

        // the API
        $remoteOn = $conf['remote'] && trim((string)$conf['remoteuser']) !== '!!not set!!';
        $remoteUser = trim((string)$conf['remoteuser']);
        $out[] = new Finding(
            'set.remote',
            'settings',
            $remoteOn ? ($remoteUser === '' ? $this->lang('val_everyone') : $remoteUser) : $this->onoff(0),
            $this->lang('val_remote_rec'),
            match (true) {
                !$remoteOn => Finding::OK,
                $remoteUser === '' => Finding::WARN,
                default => Finding::OK,
            },
            false,
            $remoteOn && $remoteUser === '' ? $this->lang('note_set_remoteuser') : ''
        );
        $cors = trim((string)$conf['remotecors']);
        if ($remoteOn && $cors !== '') {
            $out[] = new Finding(
                'set.remotecors',
                'settings',
                $cors,
                $this->lang('val_empty'),
                $cors === '*' ? Finding::WARN : Finding::INFO,
                false,
                $this->lang('note_set_remotecors')
            );
        }

        $out[] = $this->simple('allowdebug', 0, !$conf['allowdebug']);
        $out[] = $this->simple('fullpath', 0, !$conf['fullpath']);
        $out[] = new Finding(
            'set.fetchsize',
            'settings',
            (string)(int)$conf['fetchsize'],
            '0',
            (int)$conf['fetchsize'] > 0 ? Finding::WARN : Finding::OK,
            true,
            (int)$conf['fetchsize'] > 0 ? $this->lang('note_set_fetchsize') : ''
        );
        $out[] = new Finding(
            'set.mailguard',
            'settings',
            (string)$conf['mailguard'],
            'hex',
            $conf['mailguard'] === 'none' ? Finding::WARN : Finding::OK,
            true
        );
        $out[] = $this->simple('iexssprotect', 1, (bool)$conf['iexssprotect']);
        $throttle = (int)$this->plugin->getConf('throttle_ip');
        $out[] = new Finding(
            'set.throttle',
            'settings',
            $throttle > 0
                ? sprintf('%d / %d min', $throttle, (int)$this->plugin->getConf('throttle_window'))
                : $this->onoff(0),
            '10 / 15 min',
            $throttle > 0 ? Finding::OK : Finding::WARN,
            true,
            $throttle > 0 ? '' : $this->lang('note_set_throttle')
        );
        $out[] = $this->simple('updatecheck', 1, (bool)$conf['updatecheck'], $this->lang('note_set_updatecheck'));

        // extensions that bring back raw HTML/PHP in pages
        foreach (['htmlok', 'phpok', 'inlinejs'] as $plugin) {
            if (!plugin_isdisabled($plugin) && is_dir(DOKU_PLUGIN . $plugin)) {
                $out[] = new Finding(
                    'set.rawcontent',
                    'settings',
                    $plugin,
                    $this->lang('val_none'),
                    Finding::WARN,
                    false,
                    $this->lang('note_set_rawcontent')
                );
            }
        }
        return $out;
    }

    /**
     * An on/off (or 0/1) core setting with a fixed recommendation
     *
     * @param string $key
     * @param int $recommended
     * @param bool $ok
     * @param string $note
     * @return Finding
     */
    protected function simple(string $key, int $recommended, bool $ok, string $note = ''): Finding
    {
        global $conf;
        return new Finding(
            'set.' . $key,
            'settings',
            $this->onoff($conf[$key]),
            $this->onoff($recommended),
            $ok ? Finding::OK : Finding::WARN,
            true,
            $ok ? '' : ($note ?: $this->lang('note_set_' . $key))
        );
    }

    /**
     * Change one setting through the configuration manager (one setting object only:
     * updateSettings() would reset every on/off setting missing from its input)
     *
     * @param string $key config manager key (plugin settings: plugin____<name>____<key>)
     * @param mixed $value
     * @return string
     */
    public function setConf(string $key, mixed $value): string
    {
        if (plugin_isdisabled('config')) throw new \RuntimeException('The config plugin is disabled');
        $config = new Configuration();
        if ($config->isLocked()) throw new \RuntimeException($this->lang('conflocked'));
        $settings = $config->getSettings();
        if (!isset($settings[$key])) throw new \RuntimeException('Unknown setting ' . $key);
        if ($settings[$key]->isProtected()) throw new \RuntimeException($this->lang('confprotected', $key));
        $settings[$key]->update($value);
        if ($settings[$key]->hasError()) throw new \RuntimeException('Invalid value for ' . $key);
        $config->save();
        $config->touch();
        return "$key = " . var_export($value, true);
    }
}
