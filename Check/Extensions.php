<?php

namespace dokuwiki\plugin\security\Check;

use dokuwiki\Extension\PluginInterface;
use dokuwiki\plugin\extension\Extension;
use dokuwiki\plugin\security\Finding;

/**
 * The security check: installed extensions with known security issues or updates
 *
 * @license MIT
 */
class Extensions extends Base
{
    /** @var callable fn(): array [security issues (string[]), names with updates (string[])] */
    protected $extensions;

    /**
     * @param PluginInterface $plugin the security plugin (settings, language strings)
     * @param bool $online ask the network: look up extension updates
     * @param callable $extensions the extension lookup (extensionStatus(), or a replacement in tests)
     */
    public function __construct(PluginInterface $plugin, protected bool $online, callable $extensions)
    {
        parent::__construct($plugin);
        $this->extensions = $extensions;
    }

    /**
     * Installed extensions with known security issues or updates (asks dokuwiki.org, cached a day)
     *
     * @return Finding[]
     */
    public function findings(): array
    {
        if (!$this->online || plugin_isdisabled('extension') || !class_exists(Extension::class)) {
            return [new Finding('ext.updates', 'extensions', $this->lang('val_notchecked'), '', Finding::INFO)];
        }
        try {
            [$issues, $updates, $warnings] = array_pad(($this->extensions)(), 3, []);
        } catch (\Throwable $e) {
            return [new Finding(
                'ext.updates',
                'extensions',
                $this->lang('val_unknown'),
                '',
                Finding::INFO,
                false,
                $e->getMessage()
            )];
        }

        $out = [
            new Finding(
                'ext.security',
                'extensions',
                $issues ? implode('; ', $issues) : $this->lang('val_none'),
                $this->lang('val_none'),
                $issues ? Finding::ERROR : Finding::OK,
                false,
                $issues ? $this->lang('note_ext_security') : ''
            ),
        ];
        if ($warnings) {
            $out[] = new Finding(
                'ext.warnings',
                'extensions',
                implode('; ', $warnings),
                '',
                Finding::WARN,
                false,
                $this->lang('note_ext_warnings')
            );
        }
        return array_merge($out, [
            new Finding(
                'ext.updates',
                'extensions',
                $updates ? implode(', ', $updates) : $this->lang('val_none'),
                $this->lang('val_none'),
                $updates ? Finding::WARN : Finding::OK,
                false,
                $updates ? $this->lang('note_ext_updates') : ''
            ),
        ]);
    }

    /**
     * Ask the extension manager (it caches dokuwiki.org's answers for a day)
     *
     * @return array{0: list<string>, 1: list<string>, 2: list<string>} [security issues, names with
     *               updates, security warnings]
     */
    public static function extensionStatus(): array
    {
        $issues = [];
        $updates = [];
        $warnings = [];
        $dirs = array_merge(
            glob(DOKU_PLUGIN . '*', GLOB_ONLYDIR) ?: [],
            glob(DOKU_INC . 'lib/tpl/*', GLOB_ONLYDIR) ?: []
        );
        foreach ($dirs as $dir) {
            $ext = Extension::createFromDirectory($dir);
            if ($ext->isBundled()) continue;
            // an issue is a known vulnerability; a warning is advice on using the extension safely
            if ($issue = $ext->getSecurityIssue()) $issues[] = $ext->getId() . ': ' . strip_tags($issue);
            if ($warning = $ext->getSecurityWarning()) $warnings[] = $ext->getId() . ': ' . strip_tags($warning);
            if ($ext->isUpdateAvailable()) $updates[] = $ext->getId();
        }
        return [$issues, $updates, $warnings];
    }
}
