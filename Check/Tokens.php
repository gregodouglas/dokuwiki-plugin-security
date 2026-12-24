<?php

namespace dokuwiki\plugin\security\Check;

use dokuwiki\plugin\security\AuditLog;
use dokuwiki\plugin\security\Finding;

/**
 * The security check: this plugin's own protections (tokens, audit log, secrets)
 *
 * @license MIT
 */
class Tokens extends Base
{
    /**
     * This plugin's own protections
     *
     * @return Finding[]
     */
    public function findings(): array
    {
        $maxage = (int)$this->plugin->getConf('token_maxage');
        $out = [
            new Finding(
                'tok.maxage',
                'tokens',
                $maxage > 0 ? (string)$maxage : $this->lang('val_never'),
                '365',
                $maxage > 0 ? Finding::OK : Finding::WARN,
                true,
                $maxage > 0 ? '' : $this->lang('note_tok_maxage')
            ),
            new Finding(
                'tok.mask',
                'tokens',
                $this->onoff($this->plugin->getConf('token_mask')),
                $this->onoff(1),
                $this->plugin->getConf('token_mask') ? Finding::OK : Finding::WARN,
                true
            ),
            new Finding(
                'tok.audit',
                'tokens',
                $this->onoff($this->plugin->getConf('audit')),
                $this->onoff(1),
                $this->plugin->getConf('audit') ? Finding::OK : Finding::WARN,
                true
            ),
            new Finding(
                'tok.syslog',
                'tokens',
                $this->onoff($this->plugin->getConf('audit_syslog')),
                $this->onoff(1),
                $this->plugin->getConf('audit_syslog') ? Finding::OK : Finding::INFO,
                false,
                $this->plugin->getConf('audit_syslog') ? '' : $this->lang('note_tok_syslog')
            ),
        ];

        if ($this->plugin->getConf('audit')) {
            $chain = (new AuditLog())->verify();
            $breaks = array_map(static fn($b) => "$b[0]:$b[1]", array_slice($chain['breaks'], 0, 5));
            $out[] = new Finding(
                'tok.chain',
                'tokens',
                $chain['breaks']
                    ? $this->lang('val_chain_broken', (string)count($chain['breaks']), implode(', ', $breaks))
                    : $this->lang('val_chain_ok', (string)$chain['checked']),
                '',
                $chain['breaks'] ? Finding::ERROR : Finding::OK,
                false,
                $chain['breaks']
                    ? $this->lang('note_tok_chain_broken')
                    : ($chain['start'] !== '' ? $this->lang('note_tok_chain_start', $chain['start']) : '')
            );
        }

        /** @var \helper_plugin_security $helper */
        $helper = plugin_load('helper', 'security');
        $warnings = [];
        foreach ($helper->listFiles() as $name) {
            foreach ($helper->describe($name)['warnings'] as $warning) $warnings[] = "$name: $warning";
        }
        $out[] = new Finding(
            'tok.secrets',
            'tokens',
            $warnings ? implode('; ', $warnings) : sprintf('%d', count($helper->listFiles())),
            '',
            $warnings ? Finding::WARN : Finding::INFO,
            false,
            $this->lang('note_tok_secrets', $helper->dir())
        );
        return $out;
    }
}
