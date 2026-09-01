<?php

use PHPUnit\Framework\TestCase;

use function WPVIP\SimpleSaml\Users\reapply_roles_on_login;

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

	public function test_no_matching_user_is_a_noop(): void {
		$this->allow_role_management();
		$this->map_roles_to( [ 'administrator' ] );

		$result = reapply_roles_on_login( null, 'new-user@example.com', [ 'groups' => [ 'CMS-Admins' ] ], 'name-id' );

		$this->assertNull( $result, 'Pass-through: upstream still does its own creation flow' );
		$this->assertSame( [], $GLOBALS['__wp_users'], 'No user was fabricated' );
	}

	public function test_existing_user_is_reached_but_management_disabled(): void {
		$user = new WP_User( 5, 'staff@example.com' );
		$GLOBALS['__wp_users']['staff@example.com'] = $user;
		// wpsimplesaml_manage_roles not overridden: default value (false) wins.
		$this->map_roles_to( [ 'administrator' ] );

		reapply_roles_on_login( null, 'staff@example.com', [], 'name-id' );

		$this->assertSame( [], $user->roles_on( 1 ), 'Role management off: nothing applied' );
	}

	public function test_single_site_role_reapplied_on_every_login(): void {
		$user = new WP_User( 5, 'staff@example.com' );
		$GLOBALS['__wp_users']['staff@example.com'] = $user;
		$this->allow_role_management();
		$this->map_roles_to( [ 'editor', 'author' ] );

		reapply_roles_on_login( null, 'staff@example.com', [ 'groups' => [ 'CMS-Editors' ] ], 'name-id' );

		$this->assertSame( [ 'editor', 'author' ], $user->roles_on( 1 ) );
	}

	public function test_pass_through_return_value_never_resolves_a_user(): void {
		$user = new WP_User( 5, 'staff@example.com' );
		$GLOBALS['__wp_users']['staff@example.com'] = $user;
		$this->allow_role_management();
		$this->map_roles_to( [ 'editor' ] );

		// Upstream's contract: this filter's job is matching, and our shim
		// must never short-circuit that by returning a resolved user.
		$result = reapply_roles_on_login( null, 'staff@example.com', [], 'name-id' );

		$this->assertNull( $result );
	}

	public function test_network_wide_roles_apply_to_every_site(): void {
		$user = new WP_User( 5, 'staff@example.com' );
		$GLOBALS['__wp_users']['staff@example.com'] = $user;
		$GLOBALS['__wp_sites'] = [ 1, 2, 3 ];
		$this->enable_network_mode();
		$this->allow_role_management();
		$this->map_roles_to( [ 'network' => [ 'editor' ] ] );

		reapply_roles_on_login( null, 'staff@example.com', [], 'name-id' );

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

		reapply_roles_on_login( null, 'staff@example.com', [], 'name-id' );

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

		reapply_roles_on_login( null, 'staff@example.com', [], 'name-id' );

		$this->assertSame( [ 2 => true ], $GLOBALS['__wp_blogs_of_user'][5], 'Site 4, no longer in the map, is removed' );
	}

	public function test_superadmin_group_grants_and_strips_the_flag_role(): void {
		$user = new WP_User( 5, 'staff@example.com' );
		$GLOBALS['__wp_users']['staff@example.com'] = $user;
		$GLOBALS['__wp_sites'] = [ 1 ];
		$this->enable_network_mode();
		$this->allow_role_management();
		$this->map_roles_to( [ 'network' => [ 'superadmin' ] ] );

		reapply_roles_on_login( null, 'staff@example.com', [], 'name-id' );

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

		reapply_roles_on_login( null, 'staff@example.com', [], 'name-id' );

		$this->assertFalse( is_super_admin( 5 ), 'Group no longer grants superadmin: revoked on this login' );
	}

	public function test_switch_to_blog_is_always_balanced_by_a_restore(): void {
		$user = new WP_User( 5, 'staff@example.com' );
		$GLOBALS['__wp_users']['staff@example.com'] = $user;
		$GLOBALS['__wp_sites'] = [ 1, 2, 3 ];
		$this->enable_network_mode();
		$this->allow_role_management();
		$this->map_roles_to( [ 'network' => [ 'editor' ] ] );

		$before = $GLOBALS['__wp_current_blog'];
		reapply_roles_on_login( null, 'staff@example.com', [], 'name-id' );

		$this->assertSame( $before, $GLOBALS['__wp_current_blog'], 'No leaked switch_to_blog() context after the loop' );
		$this->assertSame( [], $GLOBALS['__wp_blog_stack'] );
	}

	public function test_empty_role_result_is_a_noop(): void {
		$user = new WP_User( 5, 'staff@example.com' );
		$GLOBALS['__wp_users']['staff@example.com'] = $user;
		$this->allow_role_management();
		$this->map_roles_to( [] );

		reapply_roles_on_login( null, 'staff@example.com', [], 'name-id' );

		$this->assertSame( [], $user->roles_on( 1 ) );
	}
}
