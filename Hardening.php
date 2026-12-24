<?php

namespace dokuwiki\plugin\security;

use dokuwiki\Extension\PluginInterface;
use dokuwiki\plugin\security\Check\Accounts;
use dokuwiki\plugin\security\Check\Extensions;
use dokuwiki\plugin\security\Check\Files;
use dokuwiki\plugin\security\Check\Settings;
use dokuwiki\plugin\security\Check\Tokens;
use dokuwiki\plugin\security\Check\Web;

/**
 * The security check: DokuWiki settings, web exposure, files, accounts, extensions, tokens
 *
 * Current vs recommended, with Apply where the change is safe and local. Reports only
 * what it can see; nothing here changes anything except apply(). Each group of checks
 * lives in its own class under Check/.
 *
 * @license MIT
 */
class Hardening
{
    /** @var callable fn(string $url): string HTTP status ('' when no answer) */
    protected $fetch;

    /** @var callable fn(): array [security issues (string[]), names with updates (string[])] */
    protected $extensions;

    /**
     * @param PluginInterface $plugin the security plugin (settings, language strings)
     * @param bool $online ask the network: probe the wiki's own URLs, look up extension updates
     * @param callable|null $fetch replaces the HTTP probe (tests)
     * @param callable|null $extensions replaces the extension lookup (tests)
     */
    public function __construct(
        protected PluginInterface $plugin,
        protected bool $online = true,
        ?callable $fetch = null,
        ?callable $extensions = null
    ) {
        $this->fetch = $fetch ?? Web::httpStatus(...);
        $this->extensions = $extensions ?? Extensions::extensionStatus(...);
    }

    /**
     * Run all checks
     *
     * @return Finding[]
     */
    public function run(): array
    {
        return array_merge(
            (new Settings($this->plugin))->findings(),
            (new Web($this->plugin, $this->online, $this->fetch))->findings(),
            (new Files($this->plugin))->findings(),
            (new Accounts($this->plugin))->findings(),
            (new Extensions($this->plugin, $this->online, $this->extensions))->findings(),
            (new Tokens($this->plugin))->findings()
        );
    }

    /**
     * Fix one finding
     *
     * @param string $id
     * @return string what was done
     * @throws \Exception
     */
    public function apply(string $id): string
    {
        $settings = new Settings($this->plugin);
        $files = new Files($this->plugin);
        return match ($id) {
            'set.passcrypt' => $settings->setConf('passcrypt', 'bcrypt'),
            'set.securecookie' => $settings->setConf('securecookie', 1),
            'set.samesitecookie' => $settings->setConf('samesitecookie', 'Lax'),
            'set.allowdebug' => $settings->setConf('allowdebug', 0),
            'set.fullpath' => $settings->setConf('fullpath', 0),
            'set.fetchsize' => $settings->setConf('fetchsize', 0),
            'set.mailguard' => $settings->setConf('mailguard', 'hex'),
            'set.iexssprotect' => $settings->setConf('iexssprotect', 1),
            'set.updatecheck' => $settings->setConf('updatecheck', 1),
            'set.throttle' => $settings->setConf('plugin____security____throttle_ip', 10),
            'tok.maxage' => $settings->setConf('plugin____security____token_maxage', 365),
            'tok.mask' => $settings->setConf('plugin____security____token_mask', 1),
            'tok.audit' => $settings->setConf('plugin____security____audit', 1),
            'file.perms' => $files->fixPermissions(),
            'file.integrity' => $files->runIntegrity(),
            default => throw new \InvalidArgumentException('Nothing to apply for ' . $id),
        };
    }
}
