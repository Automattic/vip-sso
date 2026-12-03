<?php

use PHPUnit\Framework\TestCase;

use function WPVIP\SSO\Users\reapply_roles_on_login;
use function WPVIP\SSO\Users\on_user_created;

/**
 * Tests for the self-contained role re-sync shim (src/users.php). This is
 * the highest-stakes code in the repo - it can grant superadmin - so it gets
 * its own file rather than living inside ConfigTest.php's role-mapping tests.
 */
class RoleResyncTest extends TestCase {

	protected function tearDown(): void {
		$GLOBALS['__wp_filters']       = [];
		$GLOBALS['__wp_users']         = [];
		$GLOBALS['__wp_super_admins']  = [];
		$GLOBALS['__wp_blogs_of_user'] = [];
		$GLOBALS['__wp_sites']         = [];
		$GLOBALS['__wp_is_multisite']  = false;
		$GLOBALS['__wp_current_blog']  = 1;
		$GLOBALS['__wp_blog_stack']    = [];
		$GLOBALS['__wp_user_meta']     = [];
		$GLOBALS['__wp_site_options']  = [];
		$GLOBALS['__wp_cron']          = [];
	}

	private function allow_role_management(): void {
		add_filter( 'wpsimplesaml_manage_roles', function () {
			return true;
		} );
	}

	private function map_roles_to( $roles ): void {
		add_filter( 'wpsimplesaml_map_role', function () use ( $roles ) {
			return $roles;
		} );
	}

	private function enable_network_mode(): void {
		$GLOBALS['__wp_is_multisite'] = true;
		add_filter( 'wpsimplesaml_network_activated', function () {
			return true;
		} );
	}

	// --- red-team 0.12.1 PR-04: only a resolved account is written to ---------

	public function test_an_account_the_identity_checks_did_not_resolve_gets_no_roles(): void {
		\WPVIP\SSO\Identity\reset_request_state();
		$user = new WP_User( 5, 'staff@example.com' );
		$GLOBALS['__wp_users']['staff@example.com'] = $user;
		$this->allow_role_management();
		$this->map_roles_to( [ 'administrator' ] );

		// The email names an existing account, but nothing resolved it for this sign-in.
		$result = reapply_roles_on_login( null, 'staff@example.com', [], 'name-id' );

		$this->assertNull( $result );
		$this->assertSame( [], $user->roles_on( 1 ), 'no lookup by email, so no role' );
		$this->assertSame( 0, $user->writes );
	}

	public function test_a_matcher_that_returned_false_gets_no_roles_on_the_email_owner(): void {
		$user = new WP_User( 5, 'staff@example.com' );
		$GLOBALS['__wp_users']['staff@example.com'] = $user;
		vip_sso_test_resolve_signing_account( 'staff@example.com' );
		$this->allow_role_management();
		$this->map_roles_to( [ 'administrator' ] );

		$this->assertFalse( reapply_roles_on_login( false, 'staff@example.com', [], 'name-id' ) );
		$this->assertSame( 0, $user->writes, 'upstream creates an account; the email owner is untouched' );
	}

	public function test_the_pass_at_19_records_the_account_the_writers_then_use(): void {
		\WPVIP\SSO\Identity\reset_request_state();
		$user = new WP_User( 5, 'staff@example.com' );
		$GLOBALS['__wp_users']['staff@example.com'] = $user;
		$this->allow_role_management();
		$this->map_roles_to( [ 'editor' ] );
		putenv( 'VIP_SAML_IDENTITY_BINDING=off' );

		try {
			$this->assertNull( \WPVIP\SSO\Identity\enforce_binding( null, 'staff@example.com', [], 'name-id' ) );
		} finally {
			putenv( 'VIP_SAML_IDENTITY_BINDING' );
		}

		$this->assertSame( $user, \WPVIP\SSO\Identity\resolved_account() );

		reapply_roles_on_login( null, 'staff@example.com', [], 'name-id' );
		$this->assertSame( [ 'editor' ], $user->roles_on( 1 ) );
		\WPVIP\SSO\Identity\reset_request_state();
	}

	// --- red-team 0.12.1 PR-05: superadmin outside network mode ---------------

	/** @dataProvider per_site_superadmin_maps */
	public function test_superadmin_in_a_per_site_role_map_is_ignored( $mapped, array $expected, bool $multisite ): void {
		$GLOBALS['__wp_is_multisite'] = $multisite; // per-site mode: no wpsimplesaml_network_activated callback says true
		$user = new WP_User( 5, 'staff@example.com' );
		$GLOBALS['__wp_users']['staff@example.com'] = $user;
		$this->allow_role_management();
		$this->map_roles_to( $mapped );

		vip_sso_test_roles_sign_in( 'staff@example.com', [], 'name-id' );

		$this->assertSame( $expected, $user->roles_on( 1 ), 'no superadmin role slug is written' );
		$this->assertNotContains( 'superadmin', $user->roles );
		$this->assertFalse( is_super_admin( 5 ), 'and no Super Admin is granted' );
	}

	public static function per_site_superadmin_maps(): array {
		return [
			'network list, per-site multisite'   => [ [ 'network' => [ 'superadmin', 'administrator' ] ], [ 'administrator' ], true ],
			'network list, single site'          => [ [ 'network' => [ 'superadmin', 'editor' ] ], [ 'editor' ], false ],
			'flat list'                          => [ [ 'editor', 'superadmin' ], [ 'editor' ], true ],
			'superadmin alone changes no role'   => [ [ 'network' => [ 'superadmin' ] ], [], true ],
			'flat superadmin alone'              => [ [ 'superadmin' ], [], false ],
		];
	}

	public function test_superadmin_alone_in_per_site_mode_keeps_the_roles_the_account_has(): void {
		$GLOBALS['__wp_is_multisite'] = true;
		$user = new WP_User( 5, 'staff@example.com' );
		$user->set_role( 'author' );
		$GLOBALS['__wp_users']['staff@example.com'] = $user;
		$writes = $user->writes;
		$this->allow_role_management();
		$this->map_roles_to( [ 'network' => [ 'superadmin' ] ] );

		vip_sso_test_roles_sign_in( 'staff@example.com', [], 'name-id' );

		$this->assertSame( [ 'author' ], $user->roles_on( 1 ) );
		$this->assertSame( $writes, $user->writes );
	}

	public function test_no_matching_user_is_a_noop(): void {
		$this->allow_role_management();
		$this->map_roles_to( [ 'administrator' ] );

		$result = vip_sso_test_roles_sign_in( 'new-user@example.com', [ 'groups' => [ 'CMS-Admins' ] ], 'name-id' );

		$this->assertNull( $result, 'Pass-through: upstream still does its own creation flow' );
		$this->assertSame( [], $GLOBALS['__wp_users'], 'No user was fabricated' );
	}

	public function test_existing_user_is_reached_but_management_disabled(): void {
		$user = new WP_User( 5, 'staff@example.com' );
		$GLOBALS['__wp_users']['staff@example.com'] = $user;
		// wpsimplesaml_manage_roles not overridden: default value (false) wins.
		$this->map_roles_to( [ 'administrator' ] );

		vip_sso_test_roles_sign_in( 'staff@example.com', [], 'name-id' );

		$this->assertSame( [], $user->roles_on( 1 ), 'Role management off: nothing applied' );
	}

	public function test_single_site_role_reapplied_on_every_login(): void {
		$user = new WP_User( 5, 'staff@example.com' );
		$GLOBALS['__wp_users']['staff@example.com'] = $user;
		$this->allow_role_management();
		$this->map_roles_to( [ 'editor', 'author' ] );

		vip_sso_test_roles_sign_in( 'staff@example.com', [ 'groups' => [ 'CMS-Editors' ] ], 'name-id' );

		$this->assertSame( [ 'editor', 'author' ], $user->roles_on( 1 ) );
	}

	public function test_pass_through_return_value_never_resolves_a_user(): void {
		$user = new WP_User( 5, 'staff@example.com' );
		$GLOBALS['__wp_users']['staff@example.com'] = $user;
		$this->allow_role_management();
		$this->map_roles_to( [ 'editor' ] );

		// Upstream's contract: this filter's job is matching, and our shim
		// must never short-circuit that by returning a resolved user.
		$result = vip_sso_test_roles_sign_in( 'staff@example.com', [], 'name-id' );

		$this->assertNull( $result );
	}

	public function test_network_wide_roles_apply_to_every_site(): void {
		$user = new WP_User( 5, 'staff@example.com' );
		$GLOBALS['__wp_users']['staff@example.com'] = $user;
		$GLOBALS['__wp_sites'] = [ 1, 2, 3 ];
		$this->enable_network_mode();
		$this->allow_role_management();
		$this->map_roles_to( [ 'network' => [ 'editor' ] ] );

		vip_sso_test_roles_sign_in( 'staff@example.com', [], 'name-id' );

		$this->assertSame( [ 'editor' ], $user->roles_on( 1 ) );
		$this->assertSame( [ 'editor' ], $user->roles_on( 2 ) );
		$this->assertSame( [ 'editor' ], $user->roles_on( 3 ) );
	}

	public function test_per_site_roles_apply_only_to_listed_sites(): void {
		$user = new WP_User( 5, 'staff@example.com' );
		$GLOBALS['__wp_users']['staff@example.com'] = $user;
		$this->enable_network_mode();
		$this->allow_role_management();
		$this->map_roles_to( [
			'sites' => [
				2 => [ 'editor' ],
				3 => [ 'author', 'contributor' ],
			],
		] );

		vip_sso_test_roles_sign_in( 'staff@example.com', [], 'name-id' );

		$this->assertSame( [], $user->roles_on( 1 ), 'Site not listed: untouched' );
		$this->assertSame( [ 'editor' ], $user->roles_on( 2 ) );
		$this->assertSame( [ 'author', 'contributor' ], $user->roles_on( 3 ) );
	}

	public function test_per_site_roles_remove_user_from_sites_dropped_from_the_map(): void {
		$user = new WP_User( 5, 'staff@example.com' );
		$GLOBALS['__wp_users']['staff@example.com'] = $user;
		$GLOBALS['__wp_blogs_of_user'][5] = [ 2 => true, 4 => true ];
		$this->enable_network_mode();
		$this->allow_role_management();
		$this->map_roles_to( [ 'sites' => [ 2 => [ 'editor' ] ] ] );

		vip_sso_test_roles_sign_in( 'staff@example.com', [], 'name-id' );

		$this->assertSame( [ 2 => true ], $GLOBALS['__wp_blogs_of_user'][5], 'Site 4, no longer in the map, is removed' );
	}

	public function test_superadmin_group_grants_and_strips_the_flag_role(): void {
		$user = new WP_User( 5, 'staff@example.com' );
		$GLOBALS['__wp_users']['staff@example.com'] = $user;
		$GLOBALS['__wp_sites'] = [ 1 ];
		$this->enable_network_mode();
		$this->allow_role_management();
		$this->map_roles_to( [ 'network' => [ 'superadmin' ] ] );

		vip_sso_test_roles_sign_in( 'staff@example.com', [], 'name-id' );

		$this->assertTrue( is_super_admin( 5 ) );
		$this->assertSame( [], $user->roles_on( 1 ), 'superadmin is a flag, not a WP role to set on a site' );
	}

	public function test_superadmin_is_revoked_when_no_longer_in_the_group(): void {
		$user = new WP_User( 5, 'staff@example.com' );
		$GLOBALS['__wp_users']['staff@example.com'] = $user;
		$GLOBALS['__wp_sites'] = [ 1 ];
		$GLOBALS['__wp_super_admins'][5] = true;
		$this->enable_network_mode();
		$this->allow_role_management();
		$this->map_roles_to( [ 'network' => [ 'editor' ] ] );

		// The IdP sends the group list, which no longer holds the superadmin group. Through 0f8e73b this
		// fixture sent no group attribute at all, a different case (red team 0.15.0 V-07, verify R2-01):
		// see test_network_mode_an_absent_group_attribute_revokes_super_admin.
		vip_sso_test_roles_sign_in( 'staff@example.com', [ 'groups' => [ 'CMS-Editors' ] ], 'name-id' );

		$this->assertFalse( is_super_admin( 5 ), 'Group no longer grants superadmin: revoked on this login' );
	}

	/**
	 * Run $fn with PHP's error_log() captured to a temp file; return the lines.
	 */
	private function capture_error_log( callable $fn ): array {
		$file     = tempnam( sys_get_temp_dir(), 'vip-sso-log' );
		$previous = ini_set( 'error_log', $file );
		try {
			$fn();
		} finally {
			ini_set( 'error_log', (string) $previous );
		}
		$lines = file( $file, FILE_IGNORE_NEW_LINES ) ?: [];
		unlink( $file );
		return $lines;
	}

	public function test_superadmin_grant_and_group_driven_revocation_are_audited(): void {
		$user = new WP_User( 5, 'staff@example.com' );
		$GLOBALS['__wp_users']['staff@example.com'] = $user;
		$GLOBALS['__wp_sites'] = [ 1 ];
		$this->enable_network_mode();
		$this->allow_role_management();

		$roles = [ 'network' => [ 'superadmin' ] ];
		add_filter( 'wpsimplesaml_map_role', function () use ( &$roles ) {
			return $roles;
		} );

		$granted = $this->capture_error_log( function () {
			vip_sso_test_roles_sign_in( 'staff@example.com', [], 'name-id' );
		} );
		$this->assertTrue( is_super_admin( 5 ) );
		$this->assertCount( 1, $granted );
		$this->assertStringContainsString( 'vip-sso audit {"event":"superadmin_granted","user_id":5', $granted[0] );

		$again = $this->capture_error_log( function () {
			vip_sso_test_roles_sign_in( 'staff@example.com', [], 'name-id' );
		} );
		$this->assertSame( [], $again, 'already a super admin: nothing changed, nothing logged' );

		$roles   = [ 'network' => [ 'editor' ] ];
		$revoked = $this->capture_error_log( function () {
			vip_sso_test_roles_sign_in( 'staff@example.com', [ 'groups' => [ 'CMS-Editors' ] ], 'name-id' );
		} );
		$this->assertFalse( is_super_admin( 5 ) );
		$this->assertCount( 1, $revoked, 'the common revocation path leaves an audit line too' );
		$this->assertStringContainsString( 'vip-sso audit {"event":"superadmin_revoked","user_id":5', $revoked[0] );
	}

	/**
	 * Network mode with the plugin's own map and WordPress's `default_role`, the
	 * shape every install has. Super Admin is held before each sign-in.
	 */
	private function network_super_admin_with_real_map(): WP_User {
		$user = new WP_User( 5, 'staff@example.com' );
		$GLOBALS['__wp_users']['staff@example.com'] = $user;
		$GLOBALS['__wp_sites']                      = [ 1 ];
		$GLOBALS['__wp_super_admins'][5]            = true;
		$GLOBALS['__wp_options']['default_role']    = 'subscriber';
		$this->enable_network_mode();
		putenv( 'VIP_SAML_ROLE_MAP={"wp-supers":{"network":["superadmin"]}}' );
		add_filter( 'wpsimplesaml_map_role', 'WPVIP\\SSO\\Users\\map_roles', 20, 4 );
		return $user;
	}

	private function revoked_lines( array $lines ): array {
		return array_values( array_filter( $lines, fn( $l ) => str_contains( $l, '"event":"superadmin_revoked"' ) ) );
	}

	/**
	 * Verify 0.15.0 R2-01, decision A (2026-12-03): an assertion with no group
	 * attribute is "no groups" for Super Admin. Keycloak, Entra and Okta omit
	 * the attribute for a user in no groups, so offboarding by removing every
	 * group must revoke. The V-07 fix (a6400df) kept Super Admin here.
	 */
	public function test_network_mode_an_absent_group_attribute_revokes_super_admin(): void {
		$this->network_super_admin_with_real_map();
		$this->allow_role_management();

		try {
			$lines = $this->capture_error_log( function () {
				vip_sso_test_roles_sign_in( 'staff@example.com', [ 'email' => [ 'staff@example.com' ] ], 'name-id' );
			} );
			$this->assertFalse( is_super_admin( 5 ), 'no group attribute: Super Admin revoked' );
			$revoked = $this->revoked_lines( $lines );
			$this->assertCount( 1, $revoked, 'exactly one audit line' );
			$this->assertStringContainsString( '"reason":"group attribute absent, treated as no groups"', $revoked[0] );
		} finally {
			putenv( 'VIP_SAML_ROLE_MAP' );
			unset( $GLOBALS['__wp_options']['default_role'] );
		}
	}

	public function test_network_mode_a_present_group_attribute_that_maps_to_superadmin_keeps_it(): void {
		$this->network_super_admin_with_real_map();
		$this->allow_role_management();

		try {
			$lines = $this->capture_error_log( function () {
				vip_sso_test_roles_sign_in( 'staff@example.com', [ 'groups' => [ 'wp-supers' ] ], 'name-id' );
			} );
			$this->assertTrue( is_super_admin( 5 ), 'present and maps to superadmin: kept' );
			$this->assertSame( [], $this->revoked_lines( $lines ) );
		} finally {
			putenv( 'VIP_SAML_ROLE_MAP' );
			unset( $GLOBALS['__wp_options']['default_role'] );
		}
	}

	public function test_network_mode_a_present_group_attribute_without_superadmin_revokes(): void {
		$this->network_super_admin_with_real_map();
		$this->allow_role_management();

		try {
			$lines = $this->capture_error_log( function () {
				vip_sso_test_roles_sign_in( 'staff@example.com', [ 'groups' => [ 'other' ] ], 'name-id' );
			} );
			$this->assertFalse( is_super_admin( 5 ), 'present, maps to the default role only: revoked' );
			$revoked = $this->revoked_lines( $lines );
			$this->assertCount( 1, $revoked );
			$this->assertStringContainsString( '"reason":"mapped roles no longer grant superadmin"', $revoked[0] );
		} finally {
			putenv( 'VIP_SAML_ROLE_MAP' );
			unset( $GLOBALS['__wp_options']['default_role'] );
		}
	}

	public function test_network_mode_with_role_management_off_an_absent_group_attribute_changes_nothing(): void {
		$user = $this->network_super_admin_with_real_map();

		try {
			$lines = $this->capture_error_log( function () {
				vip_sso_test_roles_sign_in( 'staff@example.com', [ 'email' => [ 'staff@example.com' ] ], 'name-id' );
			} );
			$this->assertTrue( is_super_admin( 5 ), 'role management off: Super Admin kept' );
			$this->assertSame( [], $this->revoked_lines( $lines ) );
			$this->assertSame( 0, $user->writes, 'no role written' );
		} finally {
			putenv( 'VIP_SAML_ROLE_MAP' );
			unset( $GLOBALS['__wp_options']['default_role'] );
		}
	}

	public function test_switch_to_blog_is_always_balanced_by_a_restore(): void {
		$user = new WP_User( 5, 'staff@example.com' );
		$GLOBALS['__wp_users']['staff@example.com'] = $user;
		$GLOBALS['__wp_sites'] = [ 1, 2, 3 ];
		$this->enable_network_mode();
		$this->allow_role_management();
		$this->map_roles_to( [ 'network' => [ 'editor' ] ] );

		$before = $GLOBALS['__wp_current_blog'];
		vip_sso_test_roles_sign_in( 'staff@example.com', [], 'name-id' );

		$this->assertSame( $before, $GLOBALS['__wp_current_blog'], 'No leaked switch_to_blog() context after the loop' );
		$this->assertSame( [], $GLOBALS['__wp_blog_stack'] );
	}

	public function test_empty_role_result_is_a_noop(): void {
		$user = new WP_User( 5, 'staff@example.com' );
		$GLOBALS['__wp_users']['staff@example.com'] = $user;
		$this->allow_role_management();
		$this->map_roles_to( [] );

		vip_sso_test_roles_sign_in( 'staff@example.com', [], 'name-id' );

		$this->assertSame( [], $user->roles_on( 1 ) );
	}
	public function test_user_resolved_by_an_earlier_callback_is_honoured_over_email(): void {
		// wpsimplesaml_match_user's documented purpose is matching by something
		// other than email (NameID, employee ID). If an earlier callback already
		// resolved the account, the assertion email must not redirect roles to
		// whichever OTHER account happens to hold that email.
		$resolved = new WP_User( 5, 'jane.new@example.com' );
		$bystander = new WP_User( 9, 'jane.old@example.com' );
		$GLOBALS['__wp_users']['jane.old@example.com'] = $bystander;
		$this->allow_role_management();
		$this->map_roles_to( [ 'editor' ] );

		$result = reapply_roles_on_login( $resolved, 'jane.old@example.com', [], 'employee-42' );

		$this->assertSame( $resolved, $result, 'still a pass-through' );
		$this->assertSame( [ 'editor' ], $resolved->roles_on( 1 ), 'roles went to the resolved account' );
		$this->assertSame( [], $bystander->roles_on( 1 ), 'the email-owning bystander is untouched' );
	}

	public function test_on_user_created_runs_the_same_application_path(): void {
		// First login (creation) and later logins must apply roles through one
		// implementation; upstream's own binding is removed in bootstrap().
		$user = new WP_User( 5, 'new@example.com' );
		$this->allow_role_management();
		$this->map_roles_to( [ 'editor', 'author' ] );

		on_user_created( $user, [ 'groups' => [ 'CMS-Editors' ] ] );

		$this->assertSame( [ 'editor', 'author' ], $user->roles_on( 1 ) );
	}

	public function test_on_user_created_respects_manage_roles_gate(): void {
		$user = new WP_User( 5, 'new@example.com' );
		$this->map_roles_to( [ 'administrator' ] );

		on_user_created( $user, [] );

		$this->assertSame( [], $user->roles_on( 1 ) );
	}

	public function test_string_where_a_network_list_was_expected_does_not_fatal(): void {
		$user = new WP_User( 5, 'staff@example.com' );
		$GLOBALS['__wp_users']['staff@example.com'] = $user;
		$GLOBALS['__wp_sites'] = [ 1 ];
		$this->enable_network_mode();
		$this->allow_role_management();
		// {"CMS-Super":{"network":"editor"}} - a string, not a list. Previously
		// reached in_array() with a string haystack: TypeError on every login.
		$this->map_roles_to( [ 'network' => 'editor' ] );

		vip_sso_test_roles_sign_in( 'staff@example.com', [], 'name-id' );

		$this->assertSame( [ 'editor' ], $user->roles_on( 1 ), 'coerced to a one-item list' );
	}

	public function test_scalar_sites_value_is_ignored_not_fatal(): void {
		$user = new WP_User( 5, 'staff@example.com' );
		$GLOBALS['__wp_users']['staff@example.com'] = $user;
		$this->enable_network_mode();
		$this->allow_role_management();
		$this->map_roles_to( [ 'sites' => '2' ] );

		vip_sso_test_roles_sign_in( 'staff@example.com', [], 'name-id' );

		$this->assertSame( [], $user->roles_on( 1 ) );
		$this->assertSame( [], $user->roles_on( 2 ) );
	}

	public function test_multisite_syntax_on_a_single_site_uses_the_network_list(): void {
		// Single site (network mode off) with a network-style map value used to
		// hand WP_User::set_role() an array: "Illegal offset type" fatal.
		$user = new WP_User( 5, 'staff@example.com' );
		$GLOBALS['__wp_users']['staff@example.com'] = $user;
		$this->allow_role_management();
		$this->map_roles_to( [ 'network' => [ 'editor', 'author' ], 'sites' => [ 2 => [ 'administrator' ] ] ] );

		vip_sso_test_roles_sign_in( 'staff@example.com', [], 'name-id' );

		$this->assertSame( [ 'editor', 'author' ], $user->roles_on( 1 ) );
	}

	public function test_network_and_sites_keys_both_survive_dedup(): void {
		// array_unique() without SORT_REGULAR string-cast both nested values to
		// "Array" and dropped one - the 'sites' key vanished silently.
		$user = new WP_User( 5, 'staff@example.com' );
		$GLOBALS['__wp_users']['staff@example.com'] = $user;
		$GLOBALS['__wp_sites'] = [ 1, 2 ];
		$this->enable_network_mode();
		$this->allow_role_management();
		$this->map_roles_to( [ 'network' => [ 'editor' ], 'sites' => [ 2 => [ 'administrator' ] ] ] );

		vip_sso_test_roles_sign_in( 'staff@example.com', [], 'name-id' );

		$this->assertSame( [ 'administrator' ], $user->roles_on( 2 ), 'sites branch ran (and wins, as upstream defines)' );
		$this->assertSame( [], $user->roles_on( 1 ), 'network list not applied when sites is present' );
	}

	public function test_numeric_list_of_per_site_lists_is_not_collapsed(): void {
		$user = new WP_User( 5, 'staff@example.com' );
		$GLOBALS['__wp_users']['staff@example.com'] = $user;
		$this->enable_network_mode();
		$this->allow_role_management();
		$this->map_roles_to( [ 1 => [ 'editor' ], 2 => [ 'administrator' ] ] );

		vip_sso_test_roles_sign_in( 'staff@example.com', [], 'name-id' );

		$this->assertSame( [ 'editor' ], $user->roles_on( 1 ) );
		$this->assertSame( [ 'administrator' ], $user->roles_on( 2 ) );
	}

	public function test_unchanged_roles_are_not_rewritten_on_every_login(): void {
		$user = new WP_User( 5, 'staff@example.com' );
		$GLOBALS['__wp_users']['staff@example.com'] = $user;
		$GLOBALS['__wp_sites'] = [ 1, 2, 3 ];
		$this->enable_network_mode();
		$this->allow_role_management();
		$this->map_roles_to( [ 'network' => [ 'editor', 'author' ] ] );

		vip_sso_test_roles_sign_in( 'staff@example.com', [], 'name-id' );
		$first = $user->writes;
		$this->assertSame( 6, $first, '3 sites x (set_role + add_role) on the first, changing, login' );

		vip_sso_test_roles_sign_in( 'staff@example.com', [], 'name-id' );
		$this->assertSame( $first, $user->writes, 'second login with identical roles writes nothing' );
	}
	public function test_superadmin_is_revoked_when_groups_are_sent_but_none_map(): void {
		$user = new WP_User( 5, 'staff@example.com' );
		$GLOBALS['__wp_users']['staff@example.com'] = $user;
		$GLOBALS['__wp_super_admins'][5] = true;
		$this->enable_network_mode();
		$this->allow_role_management();
		$this->map_roles_to( [] ); // attribute present, nothing mapped, no default role

		vip_sso_test_roles_sign_in( 'staff@example.com', [ 'groups' => [ 'Some-Other-Group' ] ], 'name-id' );

		$this->assertFalse( is_super_admin( 5 ), 'explicit no-match revokes' );
	}

	/**
	 * Verify 0.15.0 R2-01, decision A: an empty result (no default role) with
	 * no group attribute is also "no groups" for Super Admin. Through e6c71a0
	 * this kept Super Admin ("missing attribute is an IdP problem").
	 */
	public function test_superadmin_is_revoked_when_the_group_attribute_is_absent_and_nothing_maps(): void {
		$user = new WP_User( 5, 'staff@example.com' );
		$GLOBALS['__wp_users']['staff@example.com'] = $user;
		$GLOBALS['__wp_super_admins'][5] = true;
		$this->enable_network_mode();
		$this->allow_role_management();
		$this->map_roles_to( [] );

		$lines = $this->capture_error_log( function () {
			vip_sso_test_roles_sign_in( 'staff@example.com', [ 'email' => [ 'staff@example.com' ] ], 'name-id' );
		} );

		$this->assertFalse( is_super_admin( 5 ), 'absent attribute: no groups, revoked' );
		$this->assertCount( 1, $this->revoked_lines( $lines ) );
	}

	public function test_superadmin_is_revoked_when_the_group_attribute_is_absent_whatever_the_map_shape(): void {
		$user = new WP_User( 5, 'staff@example.com' );
		$GLOBALS['__wp_users']['staff@example.com'] = $user;
		$GLOBALS['__wp_super_admins'][5] = true;
		$this->enable_network_mode();
		$this->allow_role_management();
		$this->map_roles_to( [ 'foo' => [ 'editor' ] ] ); // unrecognized shape: a typo keeps Super Admin when groups are sent

		vip_sso_test_roles_sign_in( 'staff@example.com', [ 'groups' => [ 'g' ] ], 'name-id' );
		$this->assertTrue( is_super_admin( 5 ), 'present attribute, unrecognized shape: kept' );

		vip_sso_test_roles_sign_in( 'staff@example.com', [ 'email' => [ 'staff@example.com' ] ], 'name-id' );
		$this->assertFalse( is_super_admin( 5 ), 'absent attribute: no groups, revoked' );
	}

	public function test_network_wide_roles_reach_every_site_past_a_single_page(): void {
		$user = new WP_User( 5, 'staff@example.com' );
		$GLOBALS['__wp_users']['staff@example.com'] = $user;
		$GLOBALS['__wp_sites'] = range( 1, 1203 ); // more than one 500-row page, more than the old 999 cap
		$this->enable_network_mode();
		$this->allow_role_management();
		$this->map_roles_to( [ 'network' => [ 'editor' ] ] );

		vip_sso_test_roles_sign_in( 'staff@example.com', [], 'name-id' );

		$this->assertSame( [ 'editor' ], $user->roles_on( 1203 ) );
		$this->assertSame( [ 'editor' ], $user->roles_on( 1000 ) );
	}
}
