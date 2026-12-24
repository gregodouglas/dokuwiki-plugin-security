<?php

use dokuwiki\Extension\AdminPlugin;
use dokuwiki\Form\Form;
use dokuwiki\plugin\security\AuditLog;

/**
 * Audit log viewer
 *
 * @license MIT
 */
class admin_plugin_security_audit extends AdminPlugin
{
    protected const PAGE_SIZE = 100;

    /** @inheritdoc */
    public function forAdminOnly()
    {
        return true;
    }

    /** @inheritdoc */
    public function getMenuText($language)
    {
        return $this->getLang('menu_audit');
    }

    /** @inheritdoc */
    public function getMenuSort()
    {
        return 310;
    }

    /** @inheritdoc */
    public function getMenuIcon()
    {
        return __DIR__ . '/../admin.svg';
    }

    /** @inheritdoc */
    public function html(): void
    {
        global $INPUT;

        $filter = [
            'from' => $this->date($INPUT->str('from'), gmdate('Y-m-d', time() - 6 * 86400)),
            'to' => $this->date($INPUT->str('to'), gmdate('Y-m-d')),
            'event' => in_array($INPUT->str('event'), AuditLog::EVENTS, true) ? $INPUT->str('event') : '',
            'result' => in_array($INPUT->str('result'), ['success', 'failure', 'info'], true)
                ? $INPUT->str('result')
                : '',
            'user' => $INPUT->str('user'),
            'q' => $INPUT->str('q'),
        ];
        $offset = max(0, $INPUT->int('offset'));

        $log = new AuditLog();
        [$entries, $more] = $log->read($filter, self::PAGE_SIZE, $offset);

        echo '<div class="plugin_security">';
        echo '<h1>' . hsc($this->getLang('menu_audit')) . '</h1>';
        echo $this->locale_xhtml('audit_intro');
        if (!$this->getConf('audit')) {
            echo '<div class="error">' . hsc($this->getLang('audit_off')) . '</div>';
        }
        $this->printFilter($filter);
        $this->printEntries($entries);
        $this->printPager($filter, $offset, count($entries), $more);
        echo '</div>';
    }

    /**
     * @param array<string, string> $filter
     */
    protected function printFilter(array $filter): void
    {
        $form = new Form(['method' => 'GET', 'class' => 'audit_filter']);
        $form->setHiddenField('do', 'admin');
        $form->setHiddenField('page', 'security_audit');
        $from = $form->addTextInput('from', $this->getLang('f_from'));
        $from->val($filter['from']);
        $from->attr('type', 'date');
        $to = $form->addTextInput('to', $this->getLang('f_to'));
        $to->val($filter['to']);
        $to->attr('type', 'date');
        $events = ['' => $this->getLang('f_all')];
        foreach (AuditLog::EVENTS as $event) $events[$event] = $this->eventLabel($event);
        $form->addDropdown('event', $events, $this->getLang('f_event'))->val($filter['event']);
        $results = ['' => $this->getLang('f_all')];
        foreach (['success', 'failure', 'info'] as $result) $results[$result] = $this->getLang('r_' . $result);
        $form->addDropdown('result', $results, $this->getLang('f_result'))->val($filter['result']);
        $form->addTextInput('user', $this->getLang('f_user'))->val($filter['user']);
        $form->addTextInput('q', $this->getLang('f_q'))->val($filter['q']);
        $form->addButton('', $this->getLang('f_go'))->attr('type', 'submit');
        echo $form->toHTML();
    }

    /**
     * @param list<array<string, mixed>> $entries
     */
    protected function printEntries(array $entries): void
    {
        if (!$entries) {
            echo '<p class="none">' . hsc($this->getLang('none')) . '</p>';
            return;
        }
        echo '<div class="table"><table class="audit">';
        echo '<thead><tr>';
        foreach (['time', 'event', 'who', 'ip', 'detail'] as $col) {
            echo '<th class="' . $col . '">' . hsc($this->getLang('col_' . $col)) . '</th>';
        }
        echo '</tr></thead><tbody>';
        foreach ($entries as $e) {
            $event = (string)($e['event'] ?? '');
            $result = (string)($e['result'] ?? '');
            $time = strtotime((string)($e['time'] ?? ''));
            echo '<tr class="result_' . hsc($result) . '">';

            echo '<td class="time" title="' . hsc((string)($e['time'] ?? '')) . '">';
            if ($time) {
                echo '<span class="date">' . hsc(gmdate('Y-m-d', $time)) . '</span>'
                    . '<span class="clock">' . hsc(gmdate('H:i:s', $time)) . '</span>';
            }
            echo '</td>';

            echo '<td class="event"><span class="label">' . hsc($this->eventLabel($event)) . '</span>'
                . ' <span class="badge">' . hsc($this->getLang('r_' . $result) ?: $result) . '</span>'
                . '<span class="id">' . hsc($event) . '</span></td>';

            $user = (string)($e['user'] ?? '');
            $via = (string)($e['via'] ?? '');
            $who = $user !== '' ? '<span class="user">' . hsc($user) . '</span>' : '<span class="none">–</span>';
            if ($via !== '') $who .= '<span class="via">' . hsc($via) . '</span>';
            echo '<td class="who">' . $who . '</td>';

            $ua = hsc((string)($e['ua'] ?? ''));
            echo '<td class="ip" title="' . $ua . '">' . hsc((string)($e['ip'] ?? '')) . '</td>';
            echo '<td class="detail">' . $this->formatDetail($e['detail'] ?? []) . '</td>';
            echo '</tr>';
        }
        echo '</tbody></table></div>';
    }

    /**
     * A readable name for an event ("config_changed" → "Configuration changed")
     *
     * @param string $event
     * @return string
     */
    protected function eventLabel(string $event): string
    {
        $label = $this->getLang('ev_' . $event);
        return $label !== '' ? $label : ucfirst(str_replace('_', ' ', $event));
    }

    /**
     * Details as a key/value list; lists and nested values stay readable instead of JSON
     *
     * @param mixed $detail
     * @return string HTML
     */
    protected function formatDetail(mixed $detail): string
    {
        if (!is_array($detail) || !$detail) return '';
        $rows = '';
        foreach ($detail as $key => $value) {
            $html = $this->formatValue($value);
            if ($html === '') continue; // nothing to show (empty, or only empty parts)
            $rows .= '<dt>' . hsc((string)$key) . '</dt><dd>' . $html . '</dd>';
        }
        return $rows === '' ? '' : '<dl>' . $rows . '</dl>';
    }

    /**
     * @param mixed $value
     * @return string HTML
     */
    protected function formatValue(mixed $value): string
    {
        if (is_bool($value)) return hsc($this->getLang($value ? 'yes' : 'no'));
        if ($value === null || $value === []) return '';
        if (!is_array($value)) return hsc((string)$value);
        if (array_is_list($value)) {
            $items = array_map(fn($v) => '<li>' . $this->formatValue($v) . '</li>', $value);
            return '<ul>' . implode('', $items) . '</ul>';
        }
        return $this->formatDetail($value);
    }

    /**
     * @param array<string, string> $filter
     * @param int $offset
     * @param int $shown
     * @param bool $more
     */
    protected function printPager(array $filter, int $offset, int $shown, bool $more): void
    {
        global $ID;
        if (!$offset && !$more) return;
        $params = array_merge(['do' => 'admin', 'page' => 'security_audit'], array_filter($filter));
        echo '<p class="pager">';
        if ($offset > 0) {
            $url = wl($ID, array_merge($params, ['offset' => max(0, $offset - self::PAGE_SIZE)]));
            echo '<a href="' . $url . '">← ' . hsc($this->getLang('newer')) . '</a> ';
        }
        if ($more) {
            $url = wl($ID, array_merge($params, ['offset' => $offset + $shown]));
            echo '<a href="' . $url . '">' . hsc($this->getLang('older')) . ' →</a>';
        }
        echo '</p>';
    }

    /**
     * @param string $value
     * @param string $default
     * @return string a valid YYYY-MM-DD
     */
    protected function date(string $value, string $default): string
    {
        return preg_match('/^\d{4}-\d{2}-\d{2}$/', $value) ? $value : $default;
    }
}
