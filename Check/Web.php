<?php

namespace dokuwiki\plugin\security\Check;

use dokuwiki\Extension\PluginInterface;
use dokuwiki\HTTP\DokuHTTPClient;
use dokuwiki\plugin\security\Finding;

/**
 * The security check: web exposure (folders that must never be served)
 *
 * @license MIT
 */
class Web extends Base
{
    /** @var callable fn(string $url): string HTTP status ('' when no answer) */
    protected $fetch;

    /**
     * @param PluginInterface $plugin the security plugin (settings, language strings)
     * @param bool $online ask the network: probe the wiki's own URLs
     * @param callable $fetch the HTTP probe (httpStatus(), or a replacement in tests)
     */
    public function __construct(PluginInterface $plugin, protected bool $online, callable $fetch)
    {
        parent::__construct($plugin);
        $this->fetch = $fetch;
    }

    /**
     * Folders that must never be served: probe the wiki's own URLs
     *
     * From the server the answer is often unclear (a front door such as Cloudflare Access
     * redirects the request): the admin page repeats each probe from the browser.
     *
     * @return Finding[]
     */
    public function findings(): array
    {
        global $conf;
        $probes = [
            // harmless files that exist in every install
            'web.data' => str_starts_with($conf['savedir'], './')
                ? substr($conf['savedir'], 2) . '/' .
                'dont-panic-if-you-see-this-in-your-logs-it-means-your-directory-permissions-are-correct.png'
                : null,
            'web.conf' => 'conf/mime.conf',
            'web.inc' => 'inc/lang/en/admin.txt',
            'web.install' => file_exists(DOKU_INC . 'install.php') ? 'install.php' : null,
        ];

        $out = [];
        foreach ($probes as $id => $path) {
            if ($path === null) {
                $out[] = new Finding($id, 'web', $this->lang('val_notapplicable'), '403', Finding::OK);
                continue;
            }
            $url = DOKU_URL . $path;
            $status = $this->online ? (string)($this->fetch)($url) : '';
            [$shown, $state] = match (true) {
                $status === '200' => ['200', $id === 'web.install' ? Finding::WARN : Finding::ERROR],
                in_array($status, ['403', '404', '410', '444'], true) => [$status, Finding::OK],
                default => [$status === '' ? $this->lang('val_unknown') : $status, Finding::INFO],
            };
            $out[] = new Finding(
                $id,
                'web',
                $shown,
                '403',
                $state,
                false,
                $state === Finding::INFO
                    ? $this->lang('note_web_unknown')
                    : $this->lang('note_' . str_replace('.', '_', $id)),
                $url
            );
        }

        if (file_exists(DOKU_INC . 'install.php')) {
            $out[] = new Finding(
                'file.install',
                'files',
                'install.php',
                $this->lang('val_none'),
                Finding::WARN,
                false,
                $this->lang('note_file_install')
            );
        }
        return $out;
    }

    /**
     * @param string $url
     * @return string the HTTP status, '' when there was no answer (redirects are not followed)
     */
    public static function httpStatus(string $url): string
    {
        $http = new DokuHTTPClient();
        $http->timeout = 5;
        $http->max_redirect = 0;
        $http->keep_alive = false;
        $http->debug = false;
        $http->sendRequest($url, '', 'HEAD');
        $status = (string)$http->status;
        return (int)$status >= 100 ? $status : '';
    }
}
