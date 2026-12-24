<?php

namespace dokuwiki\plugin\security\test;

use dokuwiki\plugin\security\AccessReview;
use dokuwiki\plugin\security\Finding;
use DokuWikiTest;

/**
 * Who can do what where: parsing the ACL, the table's rows and columns, and the risky spots named
 *
 * @group plugin_security
 * @group plugins
 */
class AccessReviewBehaviourTest extends DokuWikiTest
{
    /** @var string[] */
    protected $pluginsEnabled = ['security'];

    public function setUp(): void
    {
        global $conf;
        parent::setUp();
        $conf['useacl'] = 1;
        $conf['superuser'] = '@admin';
        $conf['manager'] = '';
        $conf['defaultgroup'] = 'user';
        $conf['disableactions'] = '';
        foreach (glob($conf['datadir'] . '/*', GLOB_ONLYDIR) ?: [] as $dir) io_rmdir($dir, true);
    }

    protected function plugin(): \helper_plugin_security
    {
        $plugin = plugin_load('helper', 'security');
        $this->assertInstanceOf(\helper_plugin_security::class, $plugin);
        return $plugin;
    }

    /**
     * @param string[] $lines
     */
    protected function review(array $lines): AccessReview
    {
        return new AccessReview($this->plugin(), $lines);
    }

    /**
     * @param string[] $lines
     * @return array<string, Finding>
     */
    protected function findings(array $lines): array
    {
        $out = [];
        foreach ($this->review($lines)->findings() as $finding) $out[$finding->id] = $finding;
        return $out;
    }

    // --- reading the ACL

    public function testCommentsBlankLinesAndWildcardsAreSortedOut(): void
    {
        $review = $this->review([
            "# a comment\n",
            "   \n",
            "*   @ALL   1   # trailing comment\n",
            "users:%USER%:*\t%USER%\t16\n",
            "teams:%GROUP%:*   %GROUP%   8\n",
            '',
        ]);
        $this->assertSame(['users:%USER%:* %USER% 16', 'teams:%GROUP%:* %GROUP% 8'], $review->wildcards());
        $this->assertSame(['*'], array_slice($review->scopes(), 0, 1));
        $this->assertNotContains('users:%USER%:*', $review->scopes());
        $this->assertSame(1, $review->matrix()['*']['@ALL']);
    }

    public function testTheAclFilesFromTheConfigurationAreRead(): void
    {
        global $config_cascade;
        $one = TMP_DIR . '/acl_' . uniqid() . '.auth.php';
        $two = TMP_DIR . '/acl2_' . uniqid() . '.auth.php';
        file_put_contents($one, "# acl\nfirst:*  @ALL  8\n");
        file_put_contents($two, "second:*\t@ALL\t0\n");
        $config_cascade['acl']['default'] = [$one, TMP_DIR . '/not-there.php', $two];
        $review = new AccessReview($this->plugin());
        $this->assertContains('first:*', $review->scopes());
        $this->assertContains('second:*', $review->scopes());
        $config_cascade['acl']['default'] = $one;
        $this->assertNotContains('second:*', (new AccessReview($this->plugin()))->scopes());
        unset($config_cascade['acl']);
        $this->assertSame(['*'], (new AccessReview($this->plugin()))->scopes());
    }

    // --- scopes and subjects

    public function testScopesAreTheRootTheNamedPlacesAndTheTopLevelNamespaces(): void
    {
        global $conf;
        io_mkdir_p($conf['datadir'] . '/zeta');
        io_mkdir_p($conf['datadir'] . '/alpha');
        file_put_contents($conf['datadir'] . '/plain.txt', 'x');
        $review = $this->review(
            ['*  @ALL  1', 'alpha:*  @ALL  0', 'start  @ALL  8', 'alpha:*  @user  1', 'ns:sub:*  @ALL  2']
        );
        $this->assertSame(['*', 'alpha:*', 'ns:sub:*', 'start', 'zeta:*'], $review->scopes());
    }

    public function testSubjectsStartWithVisitorsThenSortedGroupsOnce(): void
    {
        global $conf;
        $conf['defaultgroup'] = 'members';
        $conf['superuser'] = 'someone,@owners';
        $conf['manager'] = ' @editors , plain,@owners';
        $review = $this->review([
            '*  @ALL  1',
            '*  @zebra  2',
            'x:*  @Space%20Group  2',
            'y:*  alice  4',
            'z:*  @zebra  4',
        ]);
        $subjects = $review->subjects();
        $this->assertSame('@ALL', $subjects[0]);
        $groups = array_slice($subjects, 1);
        $sorted = $groups;
        sort($sorted);
        $this->assertSame($sorted, $groups);
        $this->assertSame($groups, array_values(array_unique($groups)));
        foreach (['@zebra', '@Space Group', '@members', '@owners', '@editors'] as $group) {
            $this->assertContains($group, $groups, $group);
        }
        $this->assertNotContains('alice', $groups);
        $this->assertNotContains('plain', $groups);
        $this->assertNotContains('@ALL', $groups);
    }

    public function testGroupsOfExistingAccountsAreSubjectsToo(): void
    {
        global $auth;
        $auth = \dokuwiki\plugin\security\Core::auth();
        $this->assertNotNull($auth);
        $this->assertTrue($auth->canDo('addUser'));
        $created = $auth->createUser('reviewer', 'secret', 'Rev', 'rev@example.com', ['reviewgrp', 'second']);
        $this->assertNotFalse($created);
        $subjects = $this->review(['*  @ALL  1'])->subjects();
        $this->assertContains('@reviewgrp', $subjects);
        $this->assertContains('@second', $subjects);
        $this->assertSame(1, count(array_keys($subjects, '@reviewgrp', true)));
        $this->assertSame(array_values($subjects), $subjects);
        $this->assertArrayHasKey('@reviewgrp', $this->review(['*  @ALL  1'])->matrix()['*']);
    }

    // --- the table

    public function testTheMatrixHoldsTheEffectiveLevelForEveryScopeAndSubject(): void
    {
        $review = $this->review(
            ['*  @ALL  1', '*  @user  8', 'secret:*  @ALL  0', 'secret:*  @user  0', 'secret:*  @staff  16']
        );
        $matrix = $review->matrix();
        $this->assertSame(['*', 'secret:*'], array_keys($matrix));
        $this->assertSame(array_merge(['@ALL'], array_slice(array_keys($matrix['*']), 1)), array_keys($matrix['*']));
        $this->assertSame(AUTH_READ, $matrix['*']['@ALL']);
        $this->assertSame(AUTH_UPLOAD, $matrix['*']['@user']);
        $this->assertSame(AUTH_NONE, $matrix['secret:*']['@ALL']);
        $this->assertSame(AUTH_NONE, $matrix['secret:*']['@user']);
        $this->assertSame(AUTH_DELETE, $matrix['secret:*']['@staff']);
        $this->assertSame(AUTH_ADMIN, $matrix['*']['@admin']);
    }

    public function testAPageScopeIsEvaluatedAsThatPage(): void
    {
        $matrix = $this->review(['*  @ALL  1', 'public:page  @ALL  4'])->matrix();
        $this->assertSame(AUTH_READ, $matrix['*']['@ALL']);
        $this->assertSame(AUTH_CREATE, $matrix['public:page']['@ALL']);
    }

    public function testLevelNames(): void
    {
        $this->assertSame(
            [0 => 'none', 1 => 'read', 2 => 'edit', 4 => 'create', 8 => 'upload', 16 => 'delete', 255 => 'admin'],
            AccessReview::LEVELS
        );
    }

    // --- findings

    public function testAQuietAclHasTwoCleanFindings(): void
    {
        $findings = $this->findings(['*  @ALL  1', '*  @user  1']);
        $this->assertSame(['acl.anon_upload', 'acl.anon_edit'], array_keys($findings));
        foreach ($findings as $finding) {
            $this->assertSame(Finding::OK, $finding->status);
            $this->assertSame('access', $finding->group);
            $this->assertSame('none', $finding->current);
            $this->assertSame('none', $finding->recommended);
            $this->assertSame('', $finding->note);
            $this->assertFalse($finding->fixable);
        }
    }

    public function testVisitorsWhoCanUploadAreAnError(): void
    {
        $findings = $this->findings(['*  @ALL  1', 'drop:*  @ALL  8', 'bin:*  @ALL  16']);
        $upload = $findings['acl.anon_upload'];
        $this->assertSame(Finding::ERROR, $upload->status);
        $this->assertSame('bin:* (delete), drop:* (upload)', $upload->current);
        $this->assertSame('Visitors who aren\'t logged in can upload files or delete pages here.', $upload->note);
        $this->assertFalse($upload->fixable);
        $this->assertSame('none', $upload->recommended);
        $this->assertSame(Finding::OK, $findings['acl.anon_edit']->status);
    }

    public function testVisitorsWhoCanOnlyEditAreAWarning(): void
    {
        $findings = $this->findings(['*  @ALL  1', 'wiki:*  @ALL  2', 'new:*  @ALL  4']);
        $edit = $findings['acl.anon_edit'];
        $this->assertSame(Finding::WARN, $edit->status);
        $this->assertSame('new:* (create), wiki:* (edit)', $edit->current);
        $this->assertSame('Visitors who aren\'t logged in can change pages here.', $edit->note);
        $this->assertFalse($edit->fixable);
        $this->assertSame(Finding::OK, $findings['acl.anon_upload']->status);
    }

    public function testAScopeIsNamedOnlyWhereItsRightsDifferFromWhatItInherits(): void
    {
        $findings = $this->findings([
            '*  @ALL  2',
            'a:*  @ALL  2',
            'a:b:*  @ALL  8',
            'a:b:c:*  @ALL  8',
            'a:b:page  @ALL  8',
            'a:b:other  @ALL  2',
        ]);
        $this->assertSame('* (edit), a:b:other (edit)', $findings['acl.anon_edit']->current);
        $this->assertSame('a:b:* (upload)', $findings['acl.anon_upload']->current);
    }

    public function testAScopeWithoutAListedParentInheritsFromTheNamespaceAbove(): void
    {
        $findings = $this->findings(['*  @ALL  1', 'a:*  @ALL  8', 'a:b:c:page  @ALL  8']);
        $this->assertSame('a:* (upload)', $findings['acl.anon_upload']->current, 'a:b:c:page inherits a:*');
    }

    public function testSelfRegistrationWithEditRightsIsAWarningNamingTheGroup(): void
    {
        global $conf;
        $conf['defaultgroup'] = 'members';
        $findings = $this->findings(
            ['*  @ALL  1', '*  @members  1', 'wiki:*  @members  2', 'wiki:sub:*  @members  2', 'big:*  @members  16']
        );
        $this->assertArrayHasKey('acl.register_edit', $findings);
        $finding = $findings['acl.register_edit'];
        $this->assertSame(Finding::WARN, $finding->status);
        $this->assertSame('big:* (delete), wiki:* (edit)', $finding->current);
        $this->assertSame('none', $finding->recommended);
        $this->assertFalse($finding->fixable);
        $this->assertSame('access', $finding->group);
        $this->assertSame(
            'Self-registration is open and new accounts join @members, which can edit here: '
            . 'anyone can sign up and edit.',
            $finding->note
        );
    }

    public function testNoRegistrationFindingWhenRegistrationIsClosedOrRightsAreReadOnly(): void
    {
        global $conf;
        $conf['disableactions'] = 'index, register ,search';
        $this->assertArrayNotHasKey('acl.register_edit', $this->findings(['*  @ALL  1', '*  @user  8']));
        $conf['disableactions'] = 'registerx';
        $this->assertArrayHasKey('acl.register_edit', $this->findings(['*  @ALL  1', '*  @user  8']));
        $this->assertArrayNotHasKey('acl.register_edit', $this->findings(['*  @ALL  1', '*  @user  1']));
    }

    public function testRulesThatDependOnTheUserAreListedAsInformation(): void
    {
        $findings = $this->findings(['*  @ALL  1', 'users:%USER%:*  %USER%  16', 'g:%GROUP%:*  %GROUP%  8']);
        $this->assertArrayHasKey('acl.wildcards', $findings);
        $wild = $findings['acl.wildcards'];
        $this->assertSame(Finding::INFO, $wild->status);
        $this->assertSame('users:%USER%:* %USER% 16; g:%GROUP%:* %GROUP% 8', $wild->current);
        $this->assertSame('', $wild->recommended);
        $this->assertFalse($wild->fixable);
        $this->assertStringContainsString('They are not in the table above.', $wild->note);
        $this->assertArrayNotHasKey('acl.wildcards', $this->findings(['*  @ALL  1']));
    }

    public function testFindingsCanBeGivenAReadyMatrix(): void
    {
        $matrix = ['*' => ['@ALL' => AUTH_UPLOAD, '@user' => AUTH_NONE]];
        $findings = [];
        foreach ($this->review([])->findings($matrix) as $finding) $findings[$finding->id] = $finding;
        $this->assertSame('* (upload)', $findings['acl.anon_upload']->current);
    }

    public function testAMissingStringFallsBackToItsKey(): void
    {
        $review = new class ($this->plugin(), []) extends AccessReview {
            public function text(string $key): string
            {
                return $this->lang($key);
            }
        };
        $this->assertSame('no_such_string', $review->text('no_such_string'));
        $this->assertSame('none', $review->text('val_none'));
    }
}
