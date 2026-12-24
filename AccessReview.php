<?php

namespace dokuwiki\plugin\security;

use dokuwiki\Extension\AuthPlugin;
use dokuwiki\Extension\PluginInterface;

/**
 * Who can do what where: the ACL evaluated for anonymous visitors and every group
 *
 * Reads the raw ACL file and lets core's auth_aclcheck() do the evaluation, so the result is
 * what DokuWiki itself decides. Rules with %USER% or %GROUP% depend on who is asking; they
 * are listed, not evaluated.
 *
 * @license MIT
 */
class AccessReview
{
    /** @var string column name for visitors who aren't logged in */
    public const ANONYMOUS = '@ALL';

    /** @var string[] permission level => name */
    public const LEVELS = [
        AUTH_NONE => 'none',
        AUTH_READ => 'read',
        AUTH_EDIT => 'edit',
        AUTH_CREATE => 'create',
        AUTH_UPLOAD => 'upload',
        AUTH_DELETE => 'delete',
        AUTH_ADMIN => 'admin',
    ];

    /** @var string[] ACL lines with %USER%/%GROUP% */
    protected array $wildcards = [];

    /** @var string[] raw ACL lines (without wildcard ones) */
    protected array $rules = [];

    /**
     * @param PluginInterface $plugin for language strings
     * @param string[]|null $lines ACL lines (default: read the ACL file)
     */
    public function __construct(protected PluginInterface $plugin, ?array $lines = null)
    {
        global $config_cascade;
        if ($lines === null) {
            $lines = [];
            foreach ((array)($config_cascade['acl']['default'] ?? []) as $file) {
                if (is_readable($file)) $lines = array_merge($lines, file($file) ?: []);
            }
        }
        foreach ($lines as $line) {
            $line = trim((string)preg_replace('/#.*$/', '', (string)$line));
            if ($line === '') continue;
            if (str_contains($line, '%USER%') || str_contains($line, '%GROUP%')) {
                $this->wildcards[] = (string)preg_replace('/\s+/', ' ', $line);
            } else {
                $this->rules[] = $line;
            }
        }
    }

    /**
     * The scopes to show: the root, and every namespace or page the ACL mentions
     *
     * @return string[] IDs to check (namespaces as "ns:*")
     */
    public function scopes(): array
    {
        $scopes = ['*'];
        foreach ($this->rules as $line) {
            $scopes[] = (preg_split('/\s+/', $line) ?: [''])[0];
        }
        // and the top-level namespaces that exist
        global $conf;
        foreach (glob($conf['datadir'] . '/*', GLOB_ONLYDIR) ?: [] as $dir) {
            $scopes[] = utf8_decodeFN(basename($dir)) . ':*';
        }
        $scopes = array_values(array_unique($scopes));
        sort($scopes);
        return $scopes;
    }

    /**
     * The subjects to show: anonymous, then every group named in the ACL or used by a user
     *
     * @return string[] '@ALL', '@group', ...
     */
    public function subjects(): array
    {
        global $conf;
        $auth = Core::auth();
        $groups = [];
        foreach ($this->rules as $line) {
            $subject = rawurldecode((preg_split('/\s+/', $line) ?: [])[1] ?? '');
            if (str_starts_with($subject, '@') && $subject !== self::ANONYMOUS) $groups[] = $subject;
        }
        $groups[] = '@' . $conf['defaultgroup'];
        foreach (['superuser', 'manager'] as $key) {
            foreach (explode(',', (string)$conf[$key]) as $who) {
                if (str_starts_with(trim($who), '@')) $groups[] = trim($who);
            }
        }
        if ($auth instanceof AuthPlugin && $auth->canDo('getUsers')) {
            foreach ($auth->retrieveUsers(0, 2000) ?: [] as $info) {
                foreach ((array)($info['grps'] ?? []) as $group) $groups[] = '@' . $group;
            }
        }
        $groups = array_values(array_unique($groups));
        sort($groups);
        return array_merge([self::ANONYMOUS], $groups);
    }

    /**
     * Effective permission for every scope and subject
     *
     * @return array<string, array<string, int>> [scope => [subject => level]]
     */
    public function matrix(): array
    {
        global $AUTH_ACL;
        Core::auth();
        $saved = $AUTH_ACL;
        $AUTH_ACL = $this->rules;
        try {
            $out = [];
            $subjects = $this->subjects();
            foreach ($this->scopes() as $scope) {
                foreach ($subjects as $subject) {
                    $out[$scope][$subject] = $this->check($scope, $subject);
                }
            }
            return $out;
        } finally {
            $AUTH_ACL = $saved;
        }
    }

    /**
     * @param string $scope
     * @param string $subject
     * @return int
     */
    protected function check(string $scope, string $subject): int
    {
        // an ID inside the namespace, for "ns:*"
        $id = $scope === '*' ? 'security_review_probe' : (string)preg_replace('/\*$/', 'security_review_probe', $scope);
        if ($subject === self::ANONYMOUS) return auth_aclcheck($id, '', []);
        // a user name no account can have, in just this group
        return auth_aclcheck($id, "\x01review", [substr($subject, 1)]);
    }

    /**
     * The risky spots
     *
     * @param array<string, array<string, int>>|null $matrix from matrix()
     * @return Finding[]
     */
    public function findings(?array $matrix = null): array
    {
        global $conf;
        $auth = Core::auth();
        $matrix ??= $this->matrix();
        $canRegister = $auth instanceof AuthPlugin && $auth->canDo('addUser')
            && !in_array('register', array_map('trim', explode(',', (string)$conf['disableactions'])), true);
        $default = '@' . $conf['defaultgroup'];

        $anonWrite = [];
        $anonUpload = [];
        $selfWrite = [];
        foreach ($matrix as $scope => $row) {
            $scope = (string)$scope;
            // name a scope only where its rights differ from what it inherits
            $parent = $this->parentLevels($scope, $matrix);
            $anon = $row[self::ANONYMOUS] ?? AUTH_NONE;
            if ($parent === null || $anon !== ($parent[self::ANONYMOUS] ?? AUTH_NONE)) {
                if ($anon >= AUTH_UPLOAD) {
                    $anonUpload[] = $scope . ' (' . self::LEVELS[$anon] . ')';
                } elseif ($anon >= AUTH_EDIT) {
                    $anonWrite[] = $scope . ' (' . self::LEVELS[$anon] . ')';
                }
            }
            $mine = $row[$default] ?? AUTH_NONE;
            $changed = $parent === null || $mine !== ($parent[$default] ?? AUTH_NONE);
            if ($canRegister && $mine >= AUTH_EDIT && $changed) {
                $selfWrite[] = $scope . ' (' . self::LEVELS[$mine] . ')';
            }
        }

        $out = [];
        $out[] = new Finding(
            'acl.anon_upload',
            'access',
            $anonUpload ? implode(', ', $anonUpload) : $this->lang('val_none'),
            $this->lang('val_none'),
            $anonUpload ? Finding::ERROR : Finding::OK,
            false,
            $anonUpload ? $this->lang('note_acl_anon_upload') : ''
        );
        $out[] = new Finding(
            'acl.anon_edit',
            'access',
            $anonWrite ? implode(', ', $anonWrite) : $this->lang('val_none'),
            $this->lang('val_none'),
            $anonWrite ? Finding::WARN : Finding::OK,
            false,
            $anonWrite ? $this->lang('note_acl_anon_edit') : ''
        );
        if ($selfWrite) {
            $out[] = new Finding(
                'acl.register_edit',
                'access',
                implode(', ', $selfWrite),
                $this->lang('val_none'),
                Finding::WARN,
                false,
                $this->lang('note_acl_register_edit', $default)
            );
        }
        if ($this->wildcards) {
            $out[] = new Finding(
                'acl.wildcards',
                'access',
                implode('; ', $this->wildcards),
                '',
                Finding::INFO,
                false,
                $this->lang('note_acl_wildcards')
            );
        }
        return $out;
    }

    /**
     * The rights of the scope this one inherits from
     *
     * @param string $scope "*", "ns:*" or a page ID
     * @param array<string, array<string, int>> $matrix
     * @return array<string, int>|null [subject => level], null for the root
     */
    protected function parentLevels(string $scope, array $matrix): ?array
    {
        if ($scope === '*') return null;
        $ns = getNS((string)preg_replace('/:\*$/', '', $scope));
        $parent = $ns === false || $ns === '' ? '*' : "$ns:*";
        if (isset($matrix[$parent])) return $matrix[$parent];
        global $AUTH_ACL;
        $saved = $AUTH_ACL;
        $AUTH_ACL = $this->rules;
        try {
            $out = [];
            foreach (array_keys($matrix[$scope]) as $subject) {
                $out[(string)$subject] = $this->check($parent, (string)$subject);
            }
            return $out;
        } finally {
            $AUTH_ACL = $saved;
        }
    }

    /**
     * @return string[]
     */
    public function wildcards(): array
    {
        return $this->wildcards;
    }

    /**
     * @param string $key
     * @param string ...$args
     * @return string
     */
    protected function lang(string $key, ...$args): string
    {
        $text = (string)$this->plugin->getLang($key);
        if ($text === '') $text = $key;
        return $args ? vsprintf($text, $args) : $text;
    }
}
