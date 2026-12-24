<?php

use dokuwiki\Extension\AdminPlugin;
use dokuwiki\Form\Form;
use dokuwiki\Logger;
use dokuwiki\plugin\security\AccessReview;
use dokuwiki\plugin\security\AuditLog;
use dokuwiki\plugin\security\Finding;
use dokuwiki\plugin\security\Hardening;

/**
 * Security check: settings, web exposure, files, accounts, extensions, tokens; access review
 *
 * @license MIT
 */
class admin_plugin_security_check extends AdminPlugin
{
    /** @var string[] display order of the groups */
    protected const GROUPS = ['web', 'settings', 'files', 'accounts', 'extensions', 'tokens', 'access'];

    /** @inheritdoc */
    public function forAdminOnly()
    {
        return true;
    }

    /** @inheritdoc */
    public function getMenuText($language)
    {
        return $this->getLang('menu_check');
    }

    /** @inheritdoc */
    public function getMenuSort()
    {
        return 305;
    }

    /** @inheritdoc */
    public function getMenuIcon()
    {
        return __DIR__ . '/../admin.svg';
    }

    /** @inheritdoc */
    public function handle(): void
    {
        global $INPUT;
        global $ID;
        if ($INPUT->server->str('REQUEST_METHOD') !== 'POST') return;
        $id = $INPUT->post->str('sec_apply');
        if ($id === '' || !checkSecurityToken()) return;

        $log = new AuditLog();
        try {
            $done = (new Hardening($this, false))->apply($id);
            msg(hsc(sprintf($this->getLang('apply_ok'), $this->label($id), $this->outcome($done))), 1);
            $log->writeSafe('security_applied', AuditLog::SUCCESS, ['detail' => [
                'check' => $id,
                'change' => $done,
            ]]);
        } catch (\Throwable $e) {
            // the message may hold file system paths: the admin sees it, the audit entry doesn't
            Logger::error('security: applying ' . $id . ' failed: ' . $e->getMessage(), $e->getTraceAsString());
            msg(hsc(sprintf($this->getLang('apply_fail'), $e->getMessage())), -1);
            $log->writeSafe('security_applied', AuditLog::FAILURE, ['detail' => [
                'check' => $id,
                'error' => get_class($e),
            ]]);
        }
        // post/redirect/get, so a reload doesn't repeat the change
        send_redirect(wl($ID, ['do' => 'admin', 'page' => 'security_check'], true, '&'));
    }

    /**
     * What a change comes down to, for the message: "on" for "plugin____x____y = 1"
     *
     * The change list and the audit log keep the setting's own name.
     *
     * @param string $done what apply() returned
     * @return string
     */
    protected function outcome(string $done): string
    {
        // one setting of the Configuration Manager; anything else is a sentence already
        if (!preg_match('/^\w+ = (\'[^\']*\'|[^\s,\']+)$/', $done, $match)) return $done;
        return match ($match[1]) {
            '1', 'true' => $this->getLang('val_on'),
            '0', 'false' => $this->getLang('val_off'),
            default => trim($match[1], "'"),
        };
    }

    /** @inheritdoc */
    public function html(): void
    {
        $findings = (new Hardening($this))->run();
        $review = new AccessReview($this);
        $matrix = $review->matrix();
        $findings = array_merge($findings, $review->findings($matrix));

        echo '<div class="plugin_security plugin_security_check">';
        echo '<h1>' . hsc($this->getLang('menu_check')) . '</h1>';
        echo '<p>' . $this->getLang('check_summary') . '</p>';

        $grouped = [];
        foreach ($findings as $finding) $grouped[$finding->group][] = $finding;
        foreach (self::GROUPS as $group) {
            if (empty($grouped[$group])) continue;
            echo '<section class="group group_' . $group . '">';
            echo '<h2>' . hsc($this->getLang('grp_' . $group)) . '</h2>';
            if ($group === 'access') {
                echo '<p>' . hsc($this->getLang('access_intro')) . '</p>';
                $this->printMatrix($matrix);
            }
            $this->printTable($grouped[$group]);
            echo '</section>';
        }
        echo '</div>';
    }

    /**
     * @param Finding[] $findings
     */
    protected function printTable(array $findings): void
    {
        echo '<div class="table"><table class="inline check">';
        echo '<thead><tr>';
        foreach (['setting', 'current', 'recommended', 'status', 'action'] as $col) {
            echo '<th>' . hsc($this->getLang('col_' . $col)) . '</th>';
        }
        echo '</tr></thead><tbody>';
        foreach ($findings as $f) {
            $probe = '';
            if ($f->probe !== '') {
                $bad = $f->id === 'web.install' ? 'warn' : 'error';
                $probe = ' data-probe="' . hsc($f->probe) . '" data-probe-bad="' . $bad . '"'
                    . ' data-probe-note="' . hsc($this->getLang('note_' . str_replace('.', '_', $f->id))) . '"';
            }
            echo '<tr class="status_' . $f->status . '"' . $probe . '>';
            echo '<td>' . hsc($this->label($f->id));
            if ($f->note !== '') echo '<div class="note">' . hsc($f->note) . '</div>';
            echo '</td>';
            echo '<td class="current"><code>' . hsc($f->current) . '</code></td>';
            echo '<td>' . ($f->recommended !== '' ? '<code>' . hsc($f->recommended) . '</code>' : '') . '</td>';
            echo '<td><span class="badge">' . hsc($this->getLang('status_' . $f->status)) . '</span></td>';
            echo '<td>';
            if ($f->fixable) $this->printApplyButton($f->id);
            echo '</td></tr>';
        }
        echo '</tbody></table></div>';
    }

    /**
     * @param array<string, array<string, int>> $matrix [scope => [subject => level]]
     */
    protected function printMatrix(array $matrix): void
    {
        if (!$matrix) return;
        $subjects = array_keys(reset($matrix));
        echo '<div class="table"><table class="inline acl_matrix">';
        echo '<thead><tr><th>' . hsc($this->getLang('access_scope')) . '</th>';
        foreach ($subjects as $subject) echo '<th>' . hsc((string)$subject) . '</th>';
        echo '</tr></thead><tbody>';
        foreach ($matrix as $scope => $row) {
            echo '<tr><td><code>' . hsc((string)$scope) . '</code></td>';
            foreach ($row as $level) {
                $name = AccessReview::LEVELS[$level] ?? (string)$level;
                echo '<td class="level level_' . hsc($name) . '">' . hsc($name) . '</td>';
            }
            echo '</tr>';
        }
        echo '</tbody></table></div>';
    }

    /**
     * @param string $id
     */
    protected function printApplyButton(string $id): void
    {
        $form = new Form(['method' => 'POST', 'class' => 'apply']);
        $form->setHiddenField('do', 'admin');
        $form->setHiddenField('page', 'security_check');
        $form->setHiddenField('sec_apply', $id);
        $label = $id === 'file.integrity' ? 'btn_checknow' : 'btn_apply';
        $form->addButton('submit', $this->getLang($label))->attr('type', 'submit');
        echo $form->toHTML();
    }

    /**
     * @param string $id
     * @return string
     */
    protected function label(string $id): string
    {
        $label = $this->getLang('chk_' . str_replace('.', '_', $id));
        return $label !== '' ? $label : $id;
    }
}
