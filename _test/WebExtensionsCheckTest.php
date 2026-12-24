<?php

namespace dokuwiki\plugin\security\test;

use dokuwiki\plugin\security\Check\Base;
use dokuwiki\plugin\security\Check\Extensions;
use dokuwiki\plugin\security\Check\Web;
use dokuwiki\plugin\security\Core;
use dokuwiki\plugin\security\Finding;
use DokuWikiTest;

/**
 * The web probes and extension groups of the security check, and the helpers they share
 *
 * @group plugin_security
 * @group plugins
 */
class WebExtensionsCheckTest extends DokuWikiTest
{
    /** @var string[] */
    protected $pluginsEnabled = ['security', 'extension'];

    protected const DONT_PANIC = 'data/dont-panic-if-you-see-this-in-your-logs-it-means-your-directory-permissions-'
        . 'are-correct.png';

    protected string $installer;

    public function setUp(): void
    {
        parent::setUp();
        $this->installer = DOKU_INC . 'install.php';
    }

    protected function plugin(): \helper_plugin_security
    {
        $plugin = plugin_load('helper', 'security');
        $this->assertInstanceOf(\helper_plugin_security::class, $plugin);
        return $plugin;
    }

    protected function lang(string $key): string
    {
        return (string)$this->plugin()->getLang($key);
    }

    /**
     * @param array<string, string> $answers path (below the wiki URL) => status
     * @return array<string, Finding>
     */
    protected function web(array $answers, bool $online = true): array
    {
        $asked = [];
        $fetch = function (string $url) use ($answers, &$asked): string {
            $asked[] = $url;
            return $answers[substr($url, strlen(DOKU_URL))] ?? '';
        };
        $out = [];
        foreach ((new Web($this->plugin(), $online, $fetch))->findings() as $finding) $out[$finding->id] = $finding;
        return $out;
    }

    protected function withInstaller(callable $test): void
    {
        $existed = file_exists($this->installer);
        if (!$existed) file_put_contents($this->installer, '<?php');
        try {
            $test();
        } finally {
            if (!$existed) unlink($this->installer);
        }
    }

    // --- web probes

    public function testEachFolderIsProbedByAHarmlessFile(): void
    {
        global $conf;
        $conf['savedir'] = './data';
        $urls = [];
        $fetch = function (string $url) use (&$urls): string {
            $urls[] = substr($url, strlen(DOKU_URL));
            return '404';
        };
        $findings = (new Web($this->plugin(), true, $fetch))->findings();
        $this->assertContains(self::DONT_PANIC, $urls);
        $this->assertContains('conf/mime.conf', $urls);
        $this->assertContains('inc/lang/en/admin.txt', $urls);
        $this->assertSame(
            DOKU_URL . 'conf/mime.conf',
            array_values(array_filter($findings, static fn($f) => $f->id === 'web.conf'))[0]->probe
        );
    }

    public function testASavedirOutsideTheWikiFolderCannotBeProbed(): void
    {
        global $conf;
        $conf['savedir'] = '/var/lib/wiki';
        $data = $this->web([])['web.data'];
        $this->assertSame('not applicable', $data->current);
        $this->assertSame('403', $data->recommended);
        $this->assertSame(Finding::OK, $data->status);
        $this->assertSame('', $data->probe);
        $this->assertFalse($data->fixable);
    }

    public function testASavedirInsideItIsProbedWithItsRelativePath(): void
    {
        global $conf;
        $conf['savedir'] = './store/data';
        $probed = [];
        (new Web($this->plugin(), true, function (string $url) use (&$probed): string {
            $probed[] = $url;
            return '403';
        }))->findings();
        $this->assertContains(DOKU_URL . 'store/' . self::DONT_PANIC, $probed);
    }

    /**
     * @return array<string, array{string, string, string}>
     */
    public static function answers(): array
    {
        return [
            'served' => ['200', Finding::ERROR, '200'],
            'forbidden' => ['403', Finding::OK, '403'],
            'missing' => ['404', Finding::OK, '404'],
            'gone' => ['410', Finding::OK, '410'],
            'dropped' => ['444', Finding::OK, '444'],
            'redirect' => ['302', Finding::INFO, '302'],
            'login' => ['401', Finding::INFO, '401'],
            'no answer' => ['', Finding::INFO, 'unknown'],
        ];
    }

    /**
     * @dataProvider answers
     */
    public function testWhatEachAnswerMeans(string $status, string $state, string $shown): void
    {
        $findings = $this->web(['conf/mime.conf' => $status]);
        $conf = $findings['web.conf'];
        $this->assertSame($shown, $conf->current);
        $this->assertSame($state, $conf->status);
        $this->assertSame('403', $conf->recommended);
        $this->assertSame('web', $conf->group);
        $this->assertFalse($conf->fixable);
        $this->assertSame(DOKU_URL . 'conf/mime.conf', $conf->probe);
        $this->assertSame($state === Finding::INFO ? 'note_web_unknown' : 'note_web_conf', array_search($conf->note, [
            'note_web_unknown' => $this->lang('note_web_unknown'),
            'note_web_conf' => $this->lang('note_web_conf'),
        ], true));
    }

    public function testTheNoteNamesTheFolderUnlessTheAnswerIsUnknown(): void
    {
        $findings = $this->web(['conf/mime.conf' => '200', 'inc/lang/en/admin.txt' => '302']);
        $this->assertSame($this->lang('note_web_conf'), $findings['web.conf']->note);
        $this->assertSame($this->lang('note_web_unknown'), $findings['web.inc']->note);
        $this->assertNotSame($this->lang('note_web_conf'), $this->lang('note_web_inc'));
        $this->assertSame($this->lang('note_web_inc'), $this->web(['inc/lang/en/admin.txt' => '200'])['web.inc']->note);
    }

    public function testOfflineNothingIsAskedAndEverythingIsUnknown(): void
    {
        global $conf;
        $conf['savedir'] = './data';
        $asked = [];
        $fetch = function (string $url) use (&$asked): string {
            $asked[] = $url;
            return '200';
        };
        $findings = (new Web($this->plugin(), false, $fetch))->findings();
        $this->assertSame([], $asked);
        foreach ($findings as $finding) {
            if ($finding->group !== 'web') continue;
            $this->assertSame('unknown', $finding->current, $finding->id);
            $this->assertSame(Finding::INFO, $finding->status, $finding->id);
        }
    }

    public function testTheInstallerIsProbedOnlyWhileItExistsAndServedIsOnlyAWarning(): void
    {
        $this->withInstaller(function () {
            $findings = $this->web(['install.php' => '200']);
            $this->assertSame(Finding::WARN, $findings['web.install']->status);
            $this->assertSame(DOKU_URL . 'install.php', $findings['web.install']->probe);
            $this->assertSame('200', $findings['web.install']->current);
            $this->assertSame($this->lang('note_web_install'), $findings['web.install']->note);
            $file = $findings['file.install'];
            $this->assertSame(['files', 'install.php', 'none', Finding::WARN, false], [
                $file->group, $file->current, $file->recommended, $file->status, $file->fixable,
            ]);
            $this->assertSame($this->lang('note_file_install'), $file->note);
        });
    }

    public function testTheOtherFoldersServedAreErrors(): void
    {
        $findings = $this->web(['conf/mime.conf' => '200', 'inc/lang/en/admin.txt' => '200']);
        $this->assertSame(Finding::ERROR, $findings['web.conf']->status);
        $this->assertSame(Finding::ERROR, $findings['web.inc']->status);
    }

    public function testTheHeadRequestToTheWikiItself(): void
    {
        // nothing listens on this address: no answer is not a status
        $this->assertSame('', Web::httpStatus('http://127.0.0.1:9/never'));
    }

    // --- extensions

    /**
     * @param callable $lookup
     * @return array<string, Finding>
     */
    protected function extensions(callable $lookup, bool $online = true): array
    {
        $out = [];
        foreach ((new Extensions($this->plugin(), $online, $lookup))->findings() as $finding) {
            $out[$finding->id] = $finding;
        }
        return $out;
    }

    public function testOfflineTheExtensionsAreNotLookedAt(): void
    {
        $called = false;
        $findings = $this->extensions(function () use (&$called) {
            $called = true;
            return [[], [], []];
        }, false);
        $this->assertFalse($called);
        $this->assertSame(['ext.updates'], array_keys($findings));
        $this->assertSame('not checked (offline)', $findings['ext.updates']->current);
        $this->assertSame(Finding::INFO, $findings['ext.updates']->status);
        $this->assertSame('extensions', $findings['ext.updates']->group);
    }

    public function testNothingToReportIsOk(): void
    {
        $findings = $this->extensions(fn() => [[], [], []]);
        $this->assertSame(['ext.security', 'ext.updates'], array_keys($findings));
        foreach ($findings as $finding) {
            $this->assertSame(['none', 'none', Finding::OK, false, ''], [
                $finding->current, $finding->recommended, $finding->status, $finding->fixable, $finding->note,
            ]);
        }
    }

    public function testIssuesWarningsAndUpdatesAreEachListed(): void
    {
        $findings = $this->extensions(fn() => [['a: bad', 'b: worse'], ['c', 'd'], ['e: careful']]);
        $this->assertSame(['ext.security', 'ext.warnings', 'ext.updates'], array_keys($findings));
        $security = $findings['ext.security'];
        $this->assertSame(['a: bad; b: worse', 'none', Finding::ERROR, false, $this->lang('note_ext_security')], [
            $security->current, $security->recommended, $security->status, $security->fixable, $security->note,
        ]);
        $warnings = $findings['ext.warnings'];
        $this->assertSame(['e: careful', '', Finding::WARN, false, $this->lang('note_ext_warnings')], [
            $warnings->current, $warnings->recommended, $warnings->status, $warnings->fixable, $warnings->note,
        ]);
        $updates = $findings['ext.updates'];
        $this->assertSame(['c, d', 'none', Finding::WARN, false, $this->lang('note_ext_updates')], [
            $updates->current, $updates->recommended, $updates->status, $updates->fixable, $updates->note,
        ]);
    }

    public function testALookupThatReturnsOnlyTwoListsStillWorks(): void
    {
        $findings = $this->extensions(fn() => [[], ['c']]);
        $this->assertSame(['ext.security', 'ext.updates'], array_keys($findings));
        $this->assertSame('c', $findings['ext.updates']->current);
    }

    public function testAFailedLookupIsReportedWithItsMessage(): void
    {
        $findings = $this->extensions(function () {
            throw new \RuntimeException('dokuwiki.org did not answer');
        });
        $this->assertSame(['ext.updates'], array_keys($findings));
        $f = $findings['ext.updates'];
        $this->assertSame(['unknown', '', Finding::INFO, false, 'dokuwiki.org did not answer'], [
            $f->current, $f->recommended, $f->status, $f->fixable, $f->note,
        ]);
    }

    public function testWithTheExtensionManagerDisabledNothingIsLookedUp(): void
    {
        global $plugin_controller;
        $plugin_controller->disable('extension');
        try {
            $called = false;
            $findings = $this->extensions(function () use (&$called) {
                $called = true;
                return [[], [], []];
            });
            $this->assertFalse($called);
            $this->assertSame('not checked (offline)', $findings['ext.updates']->current);
        } finally {
            $plugin_controller->enable('extension');
        }
    }

    // --- shared helpers

    public function testRelativePathsAndSwitchLabels(): void
    {
        $base = new class ($this->plugin()) extends Base {
            public function findings(): array
            {
                return [];
            }

            public function rel(string $path): string
            {
                return $this->relative($path);
            }

            public function sw(mixed $value): string
            {
                return $this->onoff($value);
            }
        };
        $this->assertSame('inc/common.php', $base->rel(DOKU_INC . 'inc/common.php'));
        $this->assertSame('/etc/passwd', $base->rel('/etc/passwd'));
        $this->assertSame(rtrim(DOKU_INC, '/') . '-other/x', $base->rel(rtrim(DOKU_INC, '/') . '-other/x'));
        $this->assertSame('on', $base->sw(1));
        $this->assertSame('on', $base->sw('yes'));
        $this->assertSame('off', $base->sw(0));
        $this->assertSame('off', $base->sw(''));
    }

    public function testAbsolutePathsKeepWhatCoreCannotResolve(): void
    {
        $this->assertSame(Core::absolute(DOKU_INC . 'inc/../inc'), rtrim(Core::absolute(DOKU_INC . 'inc'), '/'));
        $this->assertSame('/definitely/not/there', Core::absolute('/definitely/not/there'));
    }

    public function testTheAuthBackendIsLoadedWhereCoreDidNotDoIt(): void
    {
        global $auth, $conf;
        $conf['useacl'] = 1;
        $conf['authtype'] = 'authplain';
        $auth = null;
        $loaded = Core::auth();
        $this->assertInstanceOf(\dokuwiki\Extension\AuthPlugin::class, $loaded);
        $this->assertSame($loaded, Core::auth(), 'the one that is loaded is kept');
        $auth = null;
        $conf['authtype'] = 'nosuchbackend';
        $this->assertNull(Core::auth());
        $conf['authtype'] = 'authplain';
        $conf['useacl'] = 0;
        $this->assertNull(Core::auth());
    }
}
