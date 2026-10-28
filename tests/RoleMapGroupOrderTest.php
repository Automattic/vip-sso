<?php

use PHPUnit\Framework\TestCase;

use function WPVIP\SSO\Users\map_roles;
use function WPVIP\SSO\Users\reapply_roles_on_login;
use function WPVIP\SSO\Dashboard\store_snapshot;

/**
 * Role mapping combines the roles of every matched IdP group, so the result
 * does not depend on the order the IdP lists the groups (PA-vip-sso-087,
 * red-team 0.9.2 PR-01). Models reports/redteam-0.9.2-poc/promises/poc-04.
 */
class RoleMapGroupOrderTest extends TestCase {

	private const MAP = [
		'Network-Admins'   => [ 'network' => [ 'superadmin', 'administrator' ] ],
		'Site-Two-Editors' => [ 'sites' => [ '2' => [ 'editor' ] ] ],
		'Site-Two-Admins'  => [ 'sites' => [ '2' => [ 'administrator' ], '3' => [ 'author' ] ] ],
		'CMS-Authors'      => 'author',
		'CMS-Writers'      => [ 'contributor', 'author' ],
	];

	protected function setUp(): void {
		$this->reset();
		putenv( 'VIP_SAML_ROLE_MAP=' . json_encode( self::MAP ) );
	}

	protected function tearDown(): void {
		$this->reset();
	}

	private function reset(): void {
		foreach ( [ 'VIP_SAML_ROLE_MAP', 'VIP_SAML_ROLE_ATTRIBUTE', 'VIP_SAML_DEFAULT_ROLE', 'VIP_SAML_DASHBOARD_SYNC', 'VIP_SAML_DASHBOARD_TOKEN', 'VIP_SAML_DASHBOARD_ORG_ID', 'VIP_SAML_DASHBOARD_ROLE_SOURCE', 'VIP_SAML_KILL_SWITCH' ] as $name ) {
			putenv( $name );
			unset( $_ENV[ $name ] );
		}

		$GLOBALS['__wp_filters']      = [];
		$GLOBALS['__wp_options']      = [];
		$GLOBALS['__wp_site_options'] = [];
		$GLOBALS['__wp_users']        = [];
		$GLOBALS['__wp_super_admins'] = [];
		$GLOBALS['__wp_sites']        = [];
		$GLOBALS['__wp_is_multisite'] = false;
		$GLOBALS['__wp_user_meta']    = [];
		$GLOBALS['__wp_cron']         = [];
		$GLOBALS['__wp_blogs_of_user'] = [];
	}

	private function resolve( array $groups ) {
		return map_roles( 'subscriber', [ 'groups' => $groups ] );
	}

	/** @return array<string,array{0:string[],1:string[]}> */
	public static function order_pairs(): array {
		return [
			'network and sites'    => [ [ 'Network-Admins', 'Site-Two-Editors' ], [ 'Site-Two-Editors', 'Network-Admins' ] ],
			'flat and network'     => [ [ 'CMS-Authors', 'Network-Admins' ], [ 'Network-Admins', 'CMS-Authors' ] ],
			'flat and sites'       => [ [ 'CMS-Authors', 'Site-Two-Editors' ], [ 'Site-Two-Editors', 'CMS-Authors' ] ],
			'two sites maps'       => [ [ 'Site-Two-Editors', 'Site-Two-Admins' ], [ 'Site-Two-Admins', 'Site-Two-Editors' ] ],
			'two flat groups'      => [ [ 'CMS-Authors', 'CMS-Writers' ], [ 'CMS-Writers', 'CMS-Authors' ] ],
			'all of them'          => [
				[ 'CMS-Authors', 'Site-Two-Admins', 'Network-Admins', 'CMS-Writers', 'Site-Two-Editors' ],
				[ 'Site-Two-Editors', 'CMS-Writers', 'Network-Admins', 'Site-Two-Admins', 'CMS-Authors' ],
			],
		];
	}

	/**
	 * @dataProvider order_pairs
	 */
	public function test_both_group_orders_give_identical_roles( array $one, array $other ): void {
		$this->assertSame( $this->resolve( $one ), $this->resolve( $other ) );
	}

	public function test_the_poc_reordering_gets_the_same_outcome_both_ways(): void {
		// poc-04: on b73eaee the first order returned the network shape and the second the sites shape.
		$forward = $this->resolve( [ 'Network-Admins', 'Site-Two-Editors' ] );

		$this->assertSame(
			[
				'network' => [ 'superadmin', 'administrator' ],
				'sites'   => [ '2' => [ 'editor' ] ],
			],
			$forward
		);
		$this->assertSame( $forward, $this->resolve( [ 'Site-Two-Editors', 'Network-Admins' ] ) );
	}

	public function test_super_admin_comes_from_any_matched_group(): void {
		foreach ( [
			[ 'Network-Admins', 'Site-Two-Editors' ],
			[ 'Site-Two-Editors', 'Network-Admins' ],
			[ 'CMS-Authors', 'Site-Two-Editors', 'Network-Admins' ],
		] as $groups ) {
			$roles = $this->resolve( $groups );

			$this->assertContains( 'superadmin', $roles['network'], json_encode( $groups ) );
		}

		$this->assertNotContains( 'superadmin', $this->resolve( [ 'Site-Two-Editors', 'CMS-Authors' ] )['network'] ?? [] );
	}

	public function test_flat_roles_from_other_groups_are_kept_beside_a_network_list(): void {
		$this->assertSame(
			[ 'network' => [ 'superadmin', 'administrator', 'author' ] ],
			$this->resolve( [ 'CMS-Authors', 'Network-Admins' ] )
		);
	}

	public function test_per_site_roles_combine_across_groups_in_role_map_order(): void {
		// No precedence is documented beyond "every role mapped to a group the
		// user belongs to": the union per site, in role-map order, so the first
		// (primary) role does not depend on the IdP's order either.
		$expected = [ 'sites' => [ '2' => [ 'editor', 'administrator' ], '3' => [ 'author' ] ] ];

		$this->assertSame( $expected, $this->resolve( [ 'Site-Two-Editors', 'Site-Two-Admins' ] ) );
		$this->assertSame( $expected, $this->resolve( [ 'Site-Two-Admins', 'Site-Two-Editors' ] ) );
	}

	public function test_a_single_group_result_is_unchanged(): void {
		$this->assertSame( [ 'network' => [ 'superadmin', 'administrator' ] ], $this->resolve( [ 'Network-Admins' ] ) );
		$this->assertSame( [ 'sites' => [ '2' => [ 'editor' ] ] ], $this->resolve( [ 'Site-Two-Editors' ] ) );
		$this->assertSame( [ 'author' ], $this->resolve( [ 'CMS-Authors' ] ) );
		$this->assertSame( [ 'contributor', 'author' ], $this->resolve( [ 'CMS-Writers' ] ) );
		$this->assertSame( [ 'author', 'contributor' ], $this->resolve( [ 'CMS-Authors', 'CMS-Writers' ] ), 'flat groups merge, duplicates removed' );
	}

	public function test_an_empty_network_list_keeps_its_shape(): void {
		putenv( 'VIP_SAML_ROLE_MAP=' . json_encode( [ 'Nobody' => [ 'network' => [] ] ] ) );

		$this->assertSame( [ 'network' => [] ], $this->resolve( [ 'Nobody' ] ) );
	}

	/** @return array<string,array{0:mixed}> */
	public static function unrecognized_values(): array {
		return [
			'unknown associative key' => [ [ 'foo' => [ 'editor' ] ] ],
			'empty array'             => [ [] ],
		];
	}

	/**
	 * @dataProvider unrecognized_values
	 */
	public function test_one_group_with_an_unrecognized_value_returns_it_untouched_as_before_087( $value ): void {
		putenv( 'VIP_SAML_ROLE_MAP=' . json_encode( [ 'Odd' => $value ] ) );
		putenv( 'VIP_SAML_DEFAULT_ROLE=subscriber' );

		$this->assertSame( $value, $this->resolve( [ 'Odd' ] ), 'same value as 0.9.1, not a list, not the default role' );
	}

	/**
	 * @dataProvider unrecognized_values
	 */
	public function test_an_unrecognized_value_revokes_nothing_on_multisite( $value ): void {
		putenv( 'VIP_SAML_ROLE_MAP=' . json_encode( [ 'Odd' => $value ] ) );

		$user = new WP_User( 5, 'staff@example.com' );
		$GLOBALS['__wp_users']['staff@example.com'] = $user;
		$GLOBALS['__wp_sites']                      = [ 1, 2, 3 ];
		$GLOBALS['__wp_is_multisite']               = true;
		grant_super_admin( 5 );
		$GLOBALS['__wp_blogs_of_user'][5] = [ 1 => true, 2 => true, 3 => true ];
		foreach ( [ 1, 2, 3 ] as $site_id ) {
			$user->for_site( $site_id );
			$user->add_role( 'editor' );
		}
		add_filter( 'wpsimplesaml_network_activated', '__return_true' );
		add_filter( 'wpsimplesaml_manage_roles', '__return_true' );
		add_filter( 'wpsimplesaml_map_role', 'WPVIP\\SSO\\Users\\map_roles', 20, 4 );

		reapply_roles_on_login( null, 'staff@example.com', [ 'groups' => [ 'Odd' ] ], 'name-id' );

		$expected_super = true;
		if ( [] === $value ) {
			$expected_super = false; // 0.9.1: an empty array revokes Super Admin only.
		}

		$this->assertSame( $expected_super, is_super_admin( 5 ) );
		$this->assertSame( [ 1, 2, 3 ], array_keys( get_blogs_of_user( 5 ) ), 'no membership removed' );
		$this->assertSame( [ 'editor' ], $user->roles_on( 1 ) );
		$this->assertSame( [ 'editor' ], $user->roles_on( 2 ) );
		$this->assertSame( [ 'editor' ], $user->roles_on( 3 ) );
	}

	public function test_an_unrecognized_value_in_one_of_several_groups_is_ignored(): void {
		putenv( 'VIP_SAML_ROLE_MAP=' . json_encode( [ 'Odd' => [ 'foo' => [ 'editor' ] ], 'Empty' => [], 'CMS-Authors' => 'author' ] ) );

		$this->assertSame( [ 'author' ], $this->resolve( [ 'Odd', 'CMS-Authors' ] ) );
		$this->assertSame( [ 'author' ], $this->resolve( [ 'CMS-Authors', 'Odd' ] ) );
		$this->assertSame( [ 'author' ], $this->resolve( [ 'Empty', 'CMS-Authors' ] ) );
		$this->assertSame( [ 'author' ], $this->resolve( [ 'CMS-Authors', 'Empty' ] ) );
	}

	/** @return array<string,array{0:array,1:string[],2:mixed}> */
	public static function all_nothing_groups(): array {
		$map = [ 'Odd' => [ 'foo' => [ 'editor' ] ], 'Odd2' => [ 'bar' => [ 'author' ] ], 'Empty' => [], 'Empty2' => [] ];

		return [
			'two unknown, one order'    => [ $map, [ 'Odd', 'Odd2' ], [ 'foo' => [ 'editor' ] ] ],
			'two unknown, other order'  => [ $map, [ 'Odd2', 'Odd' ], [ 'foo' => [ 'editor' ] ] ],
			'unknown then empty'        => [ $map, [ 'Odd', 'Empty' ], [ 'foo' => [ 'editor' ] ] ],
			'empty then unknown'        => [ $map, [ 'Empty', 'Odd' ], [ 'foo' => [ 'editor' ] ] ],
			'two empty, one order'      => [ $map, [ 'Empty', 'Empty2' ], [] ],
			'two empty, other order'    => [ $map, [ 'Empty2', 'Empty' ], [] ],
		];
	}

	/**
	 * @dataProvider all_nothing_groups
	 */
	public function test_groups_that_all_contribute_nothing_return_the_no_change_value( array $map, array $groups, $expected ): void {
		putenv( 'VIP_SAML_ROLE_MAP=' . json_encode( $map ) );
		putenv( 'VIP_SAML_DEFAULT_ROLE=subscriber' );

		$this->assertSame( $expected, $this->resolve( $groups ) );
	}

	/**
	 * @dataProvider all_nothing_groups
	 */
	public function test_groups_that_all_contribute_nothing_demote_nobody_on_a_single_site( array $map, array $groups ): void {
		putenv( 'VIP_SAML_ROLE_MAP=' . json_encode( $map ) );
		putenv( 'VIP_SAML_DEFAULT_ROLE=subscriber' );

		$user = new WP_User( 5, 'staff@example.com' );
		$user->add_role( 'administrator' );
		$GLOBALS['__wp_users']['staff@example.com'] = $user;
		add_filter( 'wpsimplesaml_manage_roles', '__return_true' );
		add_filter( 'wpsimplesaml_map_role', 'WPVIP\\SSO\\Users\\map_roles', 20, 4 );

		reapply_roles_on_login( null, 'staff@example.com', [ 'groups' => $groups ], 'name-id' );

		$this->assertSame( [ 'administrator' ], $user->roles_on( $GLOBALS['__wp_current_blog'] ) );
	}

	/**
	 * @dataProvider all_nothing_groups
	 */
	public function test_groups_that_all_contribute_nothing_revoke_nothing_on_multisite( array $map, array $groups, $expected ): void {
		putenv( 'VIP_SAML_ROLE_MAP=' . json_encode( $map ) );

		$user = new WP_User( 5, 'staff@example.com' );
		$GLOBALS['__wp_users']['staff@example.com'] = $user;
		$GLOBALS['__wp_sites']                      = [ 1, 2, 3 ];
		$GLOBALS['__wp_is_multisite']               = true;
		grant_super_admin( 5 );
		$GLOBALS['__wp_blogs_of_user'][5] = [ 1 => true, 2 => true, 3 => true ];
		foreach ( [ 1, 2, 3 ] as $site_id ) {
			$user->for_site( $site_id );
			$user->add_role( 'editor' );
		}
		add_filter( 'wpsimplesaml_network_activated', '__return_true' );
		add_filter( 'wpsimplesaml_manage_roles', '__return_true' );
		add_filter( 'wpsimplesaml_map_role', 'WPVIP\\SSO\\Users\\map_roles', 20, 4 );

		reapply_roles_on_login( null, 'staff@example.com', [ 'groups' => $groups ], 'name-id' );

		// An unknown shape changes nothing; all-empty is the 0.9.1 [] result (Super Admin revoked only).
		$this->assertSame( [] !== $expected, is_super_admin( 5 ) );
		$this->assertSame( [ 1, 2, 3 ], array_keys( get_blogs_of_user( 5 ) ), 'no membership removed' );
		foreach ( [ 1, 2, 3 ] as $site_id ) {
			$this->assertSame( [ 'editor' ], $user->roles_on( $site_id ) );
		}
	}

	/** @return array<string,array{0:array}> */
	public static function lone_nothing_values(): array {
		return [
			'unknown associative key' => [ [ 'foo' => [ 'editor' ] ] ],
			'empty array'             => [ [] ],
			'bare site IDs'           => [ [ '2' => [ 'editor' ] ] ],
		];
	}

	public function test_a_value_keyed_by_bare_site_ids_is_an_unrecognized_shape(): void {
		putenv( 'VIP_SAML_ROLE_MAP=' . json_encode( [ 'Odd' => [ '2' => [ 'editor' ] ], 'Good' => 'author' ] ) );
		putenv( 'VIP_SAML_DEFAULT_ROLE=subscriber' );

		$result = $this->resolve( [ 'Odd' ] );

		$this->assertArrayNotHasKey( 'sites', $result );
		$this->assertArrayNotHasKey( 'network', $result );
		$this->assertNotSame( [], $result, 'not the empty result that revokes Super Admin' );
		$this->assertSame( [ 'author' ], $this->resolve( [ 'Odd', 'Good' ] ), 'a recognized group wins' );
		$this->assertSame( [ 'author' ], $this->resolve( [ 'Good', 'Odd' ] ) );
	}

	public function test_bare_site_ids_never_pass_through_array_merge(): void {
		putenv( 'VIP_SAML_ROLE_MAP=' . json_encode( [ 'Odd' => [ '2' => [ 'editor' ] ], 'Sites' => [ 'sites' => [ '3' => [ 'author' ] ] ] ] ) );

		$this->assertSame( [ 'sites' => [ 3 => [ 'author' ] ] ], $this->resolve( [ 'Odd', 'Sites' ] ) );
		$this->assertSame( [ 'sites' => [ 3 => [ 'author' ] ] ], $this->resolve( [ 'Sites', 'Odd' ] ) );
	}

	public function test_a_value_keyed_by_bare_site_ids_revokes_and_removes_nothing_on_multisite(): void {
		putenv( 'VIP_SAML_ROLE_MAP=' . json_encode( [ 'Odd' => [ '2' => [ 'editor' ] ] ] ) );

		$user = new WP_User( 5, 'staff@example.com' );
		$GLOBALS['__wp_users']['staff@example.com'] = $user;
		$GLOBALS['__wp_sites']                      = [ 1, 2, 3 ];
		$GLOBALS['__wp_is_multisite']               = true;
		grant_super_admin( 5 );
		$GLOBALS['__wp_blogs_of_user'][5] = [ 1 => true, 2 => true, 3 => true ];
		foreach ( [ 1, 2, 3 ] as $site_id ) {
			$user->for_site( $site_id );
			$user->add_role( 'editor' );
		}
		add_filter( 'wpsimplesaml_network_activated', '__return_true' );
		add_filter( 'wpsimplesaml_manage_roles', '__return_true' );
		add_filter( 'wpsimplesaml_map_role', 'WPVIP\\SSO\\Users\\map_roles', 20, 4 );

		reapply_roles_on_login( null, 'staff@example.com', [ 'groups' => [ 'Odd' ] ], 'name-id' );

		$this->assertTrue( is_super_admin( 5 ) );
		$this->assertSame( [ 1, 2, 3 ], array_keys( get_blogs_of_user( 5 ) ) );
		foreach ( [ 1, 2, 3 ] as $site_id ) {
			$this->assertSame( [ 'editor' ], $user->roles_on( $site_id ) );
		}
	}

	/**
	 * @dataProvider lone_nothing_values
	 */
	public function test_a_lone_value_that_maps_nothing_demotes_nobody_on_a_single_site( array $value ): void {
		putenv( 'VIP_SAML_ROLE_MAP=' . json_encode( [ 'Odd' => $value ] ) );
		putenv( 'VIP_SAML_DEFAULT_ROLE=subscriber' );

		$user = new WP_User( 5, 'staff@example.com' );
		$user->add_role( 'administrator' );
		$GLOBALS['__wp_users']['staff@example.com'] = $user;
		add_filter( 'wpsimplesaml_manage_roles', '__return_true' );
		add_filter( 'wpsimplesaml_map_role', 'WPVIP\\SSO\\Users\\map_roles', 20, 4 );

		reapply_roles_on_login( null, 'staff@example.com', [ 'groups' => [ 'Odd' ] ], 'name-id' );

		$this->assertSame( [ 'administrator' ], $user->roles_on( $GLOBALS['__wp_current_blog'] ) );
	}

	public function test_an_unknown_object_with_a_string_value_changes_no_role_on_a_single_site(): void {
		foreach ( [ [ 'foo' => 'editor' ], [ 'foo' => 'editor', 'bar' => 'author' ] ] as $value ) {
			$this->reset();
			putenv( 'VIP_SAML_ROLE_MAP=' . json_encode( [ 'Odd' => $value ] ) );
			putenv( 'VIP_SAML_DEFAULT_ROLE=subscriber' );

			$user = new WP_User( 5, 'staff@example.com' );
			$user->add_role( 'administrator' );
			$GLOBALS['__wp_users']['staff@example.com'] = $user;
			add_filter( 'wpsimplesaml_manage_roles', '__return_true' );
			add_filter( 'wpsimplesaml_map_role', 'WPVIP\\SSO\\Users\\map_roles', 20, 4 );

			reapply_roles_on_login( null, 'staff@example.com', [ 'groups' => [ 'Odd' ] ], 'name-id' );

			$this->assertSame( [ 'administrator' ], $user->roles_on( $GLOBALS['__wp_current_blog'] ), json_encode( $value ) );
		}
	}

	public function test_a_plain_role_and_a_network_object_still_set_roles_on_a_single_site(): void {
		foreach ( [ 'editor', [ 'editor' ], [ 'network' => [ 'editor' ] ] ] as $value ) {
			$this->reset();
			putenv( 'VIP_SAML_ROLE_MAP=' . json_encode( [ 'Good' => $value ] ) );

			$user = new WP_User( 5, 'staff@example.com' );
			$user->add_role( 'subscriber' );
			$GLOBALS['__wp_users']['staff@example.com'] = $user;
			add_filter( 'wpsimplesaml_manage_roles', '__return_true' );
			add_filter( 'wpsimplesaml_map_role', 'WPVIP\\SSO\\Users\\map_roles', 20, 4 );

			reapply_roles_on_login( null, 'staff@example.com', [ 'groups' => [ 'Good' ] ], 'name-id' );

			$this->assertSame( [ 'editor' ], $user->roles_on( $GLOBALS['__wp_current_blog'] ), json_encode( $value ) );
		}
	}

	public function test_a_recognized_group_beats_unknown_and_empty_ones_in_any_order(): void {
		putenv( 'VIP_SAML_ROLE_MAP=' . json_encode( [ 'Odd' => [ 'foo' => [ 'editor' ] ], 'Empty' => [], 'Good' => 'author' ] ) );

		$this->assertSame( [ 'author' ], $this->resolve( [ 'Odd', 'Empty', 'Good' ] ) );
		$this->assertSame( [ 'author' ], $this->resolve( [ 'Good', 'Empty', 'Odd' ] ) );
	}

	public function test_empty_and_absent_group_attribute_are_unchanged(): void {
		$this->assertSame( 'subscriber', map_roles( 'subscriber', [] ), 'attribute absent: default role' );
		$this->assertSame( 'subscriber', $this->resolve( [] ), 'attribute empty: default role' );
		$this->assertSame( 'subscriber', $this->resolve( [ 'Unmapped' ] ), 'nothing matched: default role' );

		putenv( 'VIP_SAML_DEFAULT_ROLE=contributor' );

		$this->assertSame( 'contributor', map_roles( 'subscriber', [] ) );
		$this->assertSame( 'contributor', $this->resolve( [ 'Unmapped' ] ) );
	}

	public function test_the_role_source_filter_is_offered_the_combined_multisite_value(): void {
		$seen = [];
		add_filter( 'vip_simple_saml_mapped_roles', static function ( $roles ) use ( &$seen ) {
			$seen[] = $roles;
			return $roles;
		}, 10, 4 );

		$roles = $this->resolve( [ 'Site-Two-Editors', 'Network-Admins' ] );

		$this->assertCount( 1, $seen, 'a multisite-shaped group no longer skips the filter' );
		$this->assertSame( $roles, $seen[0] );
	}

	private function enable_dashboard_for( string $email, string $role_source ): void {
		putenv( 'VIP_SAML_DASHBOARD_SYNC=true' );
		putenv( 'VIP_SAML_DASHBOARD_TOKEN=secret-token-value' );
		putenv( 'VIP_SAML_DASHBOARD_ORG_ID=42' );
		putenv( 'VIP_SAML_DASHBOARD_ROLE_SOURCE=' . $role_source );
		store_snapshot( [ 'roles' => [ $email => [ 'org:viewer' ] ] ] );
		add_filter( 'vip_simple_saml_mapped_roles', 'WPVIP\\SSO\\Dashboard\\mapped_roles', 10, 4 );
	}

	public function test_the_authoritative_dashboard_source_is_consulted_for_multisite_shaped_groups(): void {
		$this->enable_dashboard_for( 'dash@example.com', 'authoritative' );

		foreach ( [ [ 'Network-Admins', 'Site-Two-Editors' ], [ 'Site-Two-Editors', 'Network-Admins' ], [ 'Network-Admins' ] ] as $groups ) {
			$roles = map_roles( 'author', [ 'groups' => $groups, 'email' => 'dash@example.com' ] );

			$this->assertSame( [ 'subscriber' ], $roles, 'VIP roles replace the group mapping: ' . json_encode( $groups ) );
		}
	}

	public function test_the_fallback_dashboard_source_keeps_the_group_mapping(): void {
		$this->enable_dashboard_for( 'dash@example.com', 'fallback' );

		$roles = map_roles( 'author', [ 'groups' => [ 'Site-Two-Editors', 'Network-Admins' ], 'email' => 'dash@example.com' ] );

		$this->assertSame( $this->resolve( [ 'Network-Admins', 'Site-Two-Editors' ] ), $roles );
		$this->assertContains( 'superadmin', $roles['network'] );
	}

	public function test_the_dashboard_source_still_fills_in_when_no_group_matched(): void {
		$this->enable_dashboard_for( 'dash@example.com', 'fallback' );

		$this->assertSame( [ 'subscriber' ], map_roles( 'author', [ 'groups' => [ 'Unmapped' ], 'email' => 'dash@example.com' ] ) );
	}

	/**
	 * @dataProvider order_pairs
	 */
	public function test_applied_super_admin_and_site_roles_do_not_depend_on_order( array $one, array $other ): void {
		$outcomes = [];

		foreach ( [ $one, $other ] as $groups ) {
			$this->reset();
			putenv( 'VIP_SAML_ROLE_MAP=' . json_encode( self::MAP ) );

			$user = new WP_User( 5, 'staff@example.com' );
			$GLOBALS['__wp_users']['staff@example.com'] = $user;
			$GLOBALS['__wp_sites']                      = [ 1, 2, 3 ];
			$GLOBALS['__wp_is_multisite']               = true;
			add_filter( 'wpsimplesaml_network_activated', '__return_true' );
			add_filter( 'wpsimplesaml_manage_roles', '__return_true' );
			add_filter( 'wpsimplesaml_map_role', 'WPVIP\\SSO\\Users\\map_roles', 20, 4 );

			reapply_roles_on_login( null, 'staff@example.com', [ 'groups' => $groups ], 'name-id' );

			$outcomes[] = [
				'super' => is_super_admin( 5 ),
				'one'   => $user->roles_on( 1 ),
				'two'   => $user->roles_on( 2 ),
				'three' => $user->roles_on( 3 ),
			];
		}

		$this->assertSame( $outcomes[0], $outcomes[1] );
	}

	public function test_poc_order_that_used_to_strip_super_admin_now_grants_it(): void {
		$user = new WP_User( 5, 'staff@example.com' );
		$GLOBALS['__wp_users']['staff@example.com'] = $user;
		$GLOBALS['__wp_sites']                      = [ 1, 2 ];
		$GLOBALS['__wp_is_multisite']               = true;
		add_filter( 'wpsimplesaml_network_activated', '__return_true' );
		add_filter( 'wpsimplesaml_manage_roles', '__return_true' );
		add_filter( 'wpsimplesaml_map_role', 'WPVIP\\SSO\\Users\\map_roles', 20, 4 );

		reapply_roles_on_login( null, 'staff@example.com', [ 'groups' => [ 'Site-Two-Editors', 'Network-Admins' ] ], 'name-id' );

		$this->assertTrue( is_super_admin( 5 ) );
		$this->assertSame( [ 'editor' ], $user->roles_on( 2 ) );
	}
}
