<?php

use dokuwiki\Extension\CLIPlugin;
use dokuwiki\plugin\security\AccessReview;
use dokuwiki\plugin\security\AuditLog;
use dokuwiki\plugin\security\ConfigWatch;
use dokuwiki\plugin\security\Finding;
use dokuwiki\plugin\security\Hardening;
use dokuwiki\plugin\security\Integrity;
use splitbrain\phpcli\Colors;
use splitbrain\phpcli\Options;

/**
 * Security from the command line: php bin/plugin.php security <command>
 *
 * @license MIT
 */
class cli_plugin_security extends CLIPlugin
{
    /** @inheritdoc */
    protected function setup(Options $options)
    {
        $options->setHelp('Security check and access review; read and maintain the audit log; check plugin secrets.');

        $options->registerCommand('check', 'Run the security check (exit code 2 when something should change)');
        $options->registerOption('offline', 'Don\'t probe URLs or look up extension updates', 'o', false, 'check');
        $options->registerCommand('apply', 'Fix one item of the security check');
        $options->registerArgument('id', 'Check ID, as shown by "check"', true, 'apply');
        $options->registerCommand('access', 'Access review: what each group may do in each namespace');
        $options->registerCommand(
            'integrity',
            'Compare the core files with the official release (exit code 2 on differences): for a daily cron job'
        );
        $options->registerCommand('alert-test', 'Send a test alert to the configured email address and webhook');

        $options->registerCommand('log', 'Show audit entries, newest first');
        $options->registerOption('from', 'First day (YYYY-MM-DD, UTC)', 'f', 'date', 'log');
        $options->registerOption('to', 'Last day (YYYY-MM-DD, UTC)', 't', 'date', 'log');
        $options->registerOption('event', 'Only this event', 'e', 'event', 'log');
        $options->registerOption('user', 'Only this user', 'u', 'user', 'log');
        $options->registerOption('result', 'Only success, failure or info', 'r', 'result', 'log');
        $options->registerOption('search', 'Text search', 's', 'text', 'log');
        $options->registerOption('limit', 'At most this many entries (default 50)', 'n', 'number', 'log');
        $options->registerOption('json', 'One JSON object per line', 'j', false, 'log');

        $options->registerCommand('prune', 'Delete days older than the retention setting');
        $options->registerCommand(
            'verify',
            'Check the audit log\'s hash chain (exit code 1 when entries were changed or removed)'
        );
        $options->registerCommand('watch', 'Look at the watched configuration files now and record changes');

        $options->registerCommand(
            'secrets',
            'Show where secrets come from (never their values): the given names, or every file in the secrets folder'
        );
        $options->registerArgument('name', 'Secret name, e.g. cloudflare.apitoken', false, 'secrets');
    }

    /** @inheritdoc */
    protected function main(Options $options)
    {
        $log = new AuditLog();
        switch ($options->getCmd()) {
            case 'check':
                if ($this->check(!$options->getOpt('offline'))) $this->quit(2);
                break;
            case 'apply':
                try {
                    $done = (new Hardening($this, false))->apply($options->getArgs()[0]);
                } catch (\Exception $e) {
                    $this->fatal($e->getMessage());
                    return;
                }
                $log->write('security_applied', AuditLog::SUCCESS, [
                    'user' => '',
                    'via' => 'command line',
                    'detail' => ['check' => $options->getArgs()[0], 'change' => $done],
                ]);
                $this->success($done);
                break;
            case 'access':
                $this->access();
                break;
            case 'integrity':
                try {
                    $r = $this->integrity()->run();
                } catch (\Exception $e) {
                    $this->fatal($e->getMessage());
                    return;
                }
                foreach ($r['unexpected'] as $path) $this->error("unknown PHP file: $path");
                foreach ($r['modified'] as $path) $this->warning("modified: $path");
                foreach ($r['missing'] as $path) $this->warning("missing: $path");
                if ($r['unexpected'] || $r['modified'] || $r['missing']) $this->quit(2);
                $this->success(sprintf('%d files match release %s', $r['checked'], $r['version']));
                break;
            case 'alert-test':
                $alerts = new \dokuwiki\plugin\security\Alerts($this);
                if (!$alerts->hasChannel()) $this->fatal('No alert_mail and no security.alert_webhook secret set');
                global $conf;
                $entry = $log->write('alert_test', AuditLog::INFO, ['user' => '', 'via' => 'command line']);
                $subject = '[' . $conf['title'] . '] ' . $this->getLang('alert_test');
                $done = $alerts->send($subject, $this->getLang('alert_test'), $entry);
                if (!$done) $this->fatal('Nothing was sent: see the error log');
                $this->success('Sent via ' . implode(', ', $done));
                break;
            case 'log':
                $filter = [
                    'from' => $this->option($options, 'from'),
                    'to' => $this->option($options, 'to'),
                    'event' => $this->option($options, 'event'),
                    'user' => $this->option($options, 'user'),
                    'result' => $this->option($options, 'result'),
                    'q' => $this->option($options, 'search'),
                ];
                [$entries] = $log->read($filter, max(1, (int)$this->option($options, 'limit', '50')));
                foreach ($entries as $e) {
                    if ($options->getOpt('json')) {
                        echo json_encode($e, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE) . "\n";
                        continue;
                    }
                    $detail = $e['detail']
                        ? ' ' . json_encode($e['detail'], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE)
                        : '';
                    printf(
                        "%s  %-24s %-8s %-16s %-18s %s%s\n",
                        $e['time'],
                        $e['event'],
                        $e['result'],
                        $e['user'] ?: '-',
                        $e['via'] ?: '-',
                        $e['ip'],
                        $detail
                    );
                }
                break;
            case 'verify':
                $result = $log->verify();
                foreach ($result['breaks'] as [$file, $line, $reason]) $this->error("$file line $line: $reason");
                if ($result['start'] !== '') {
                    $this->info('Verified from ' . $result['start'] . ' on (older entries pruned)');
                }
                if ($result['breaks']) $this->quit(1);
                $this->success($result['checked'] . ' entries verified');
                break;
            case 'prune':
                $this->success($log->prune((int)$this->getConf('audit_retention')) . ' day files deleted');
                break;
            case 'watch':
                $watch = new ConfigWatch($log->getDir());
                $changes = $watch->check();
                foreach ($changes as $change) {
                    $log->write('config_changed', AuditLog::INFO, [
                        'user' => '',
                        'via' => 'command line',
                        'detail' => $change,
                    ]);
                }
                $this->success(count($changes) . ' change(s) recorded');
                break;
            case 'secrets':
                $this->secrets($options->getArgs());
                break;
            default:
                echo $options->help();
        }
    }

    /**
     * The comparison with the release (a seam for the tests)
     */
    protected function integrity(): Integrity
    {
        return new Integrity();
    }

    /**
     * End the program with an exit code (a seam for the tests)
     */
    protected function quit(int $code): void
    {
        exit($code);
    }

    /**
     * @param string[] $names
     */
    protected function secrets(array $names): void
    {
        /** @var helper_plugin_security $helper */
        $helper = plugin_load('helper', 'security');
        $dir = $helper->dir();
        $this->info('Secrets folder: ' . $dir . (is_dir($dir) ? '' : ' (doesn\'t exist)'));
        $names = $names ?: $helper->listFiles();
        if (!$names) {
            $this->info('No secrets files. Name a secret to check it, e.g.: security secrets cloudflare.apitoken');
        }
        $bad = false;
        foreach ($names as $name) {
            try {
                $found = $helper->describe($name);
            } catch (InvalidArgumentException $e) {
                $this->error($e->getMessage());
                $bad = true;
                continue;
            }
            if ($found['source'] === '') {
                $env = $helper::envName($name);
                $this->warning(sprintf('%s: not set (env %s, file %s/%s)', $name, $env, $dir, $name));
            } else {
                $this->success(sprintf('%s: from %s %s', $name, $found['source'], $found['where']));
            }
            foreach ($found['warnings'] as $warning) {
                $this->warning("  $name: $warning");
                $bad = true;
            }
        }
        if ($bad) $this->quit(1);
    }

    /**
     * @param bool $online
     * @return int findings that need a change
     */
    protected function check(bool $online): int
    {
        $review = new AccessReview($this);
        $findings = array_merge((new Hardening($this, $online))->run(), $review->findings());
        $colors = [
            Finding::OK => Colors::C_GREEN,
            Finding::WARN => Colors::C_YELLOW,
            Finding::INFO => Colors::C_CYAN,
            Finding::ERROR => Colors::C_RED,
        ];
        $todo = 0;
        foreach ($findings as $f) {
            if ($f->needsAction()) $todo++;
            echo $this->colors->wrap(str_pad(strtoupper($f->status), 6), $colors[$f->status]) . ' '
                . str_pad($f->id, 20) . ' ' . $f->current
                . ($f->recommended !== '' && $f->status !== Finding::OK ? '  → ' . $f->recommended : '')
                . ($f->fixable ? '  [apply]' : '') . "\n";
            if ($f->note !== '' && $f->status !== Finding::OK) echo '       ' . $f->note . "\n";
        }
        return $todo;
    }

    /**
     * A command line option as text
     *
     * @param Options $options
     * @param string $name
     * @param string $default
     * @return string
     */
    protected function option(Options $options, string $name, string $default = ''): string
    {
        $value = $options->getOpt($name, $default);
        return is_string($value) ? $value : $default;
    }

    protected function access(): void
    {
        $review = new AccessReview($this);
        $matrix = $review->matrix();
        if (!$matrix) return;
        $subjects = array_keys(reset($matrix));
        $width = max(array_map('strlen', array_keys($matrix))) + 2;
        echo str_pad('', $width);
        foreach ($subjects as $subject) echo str_pad((string)$subject, 10);
        echo "\n";
        foreach ($matrix as $scope => $row) {
            echo str_pad((string)$scope, $width);
            foreach ($row as $level) echo str_pad(AccessReview::LEVELS[$level] ?? (string)$level, 10);
            echo "\n";
        }
        foreach ($review->wildcards() as $rule) echo "per-user rule: $rule\n";
    }
}
