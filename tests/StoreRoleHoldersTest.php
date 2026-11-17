<?php
/**
 * Store\role_holders(): the one read outside the plugin's own tables
 * (red-team 0.12.1 PR-02, PA-vip-sso-157).
 *
 * The network-wide administrator count needs the accounts that hold an
 * administrator-level role on any site. Matching every site's capabilities
 * row through WP_User_Query needs a pattern on `meta_key`, which reads the
 * whole user meta key index on every Network Settings load and preflight
 * run. This statement names the keys exactly, for a bounded number of sites,
 * so the database uses the meta_key index. These tests run it through the
 * `$wpdb` stand-in (tests/shims/wpdb-store.php), which throws on any
 * statement it does not recognize.
 */

use PHPUnit\Framework\TestCase;

use function WPVIP\SSO\Store\capabilities_key;
use function WPVIP\SSO\Store\role_holders;
use function WPVIP\SSO\Store\role_pattern;

use const WPVIP\SSO\Store\ROLE_HOLDER_SITES;

class StoreRoleHoldersTest extends TestCase {

	protected function setUp(): void {
		$GLOBALS['wpdb']->reset();
		$GLOBALS['__wp_users']     = [];
		$GLOBALS['__wp_user_meta'] = [];
	}

	protected function tearDown(): void {
		$GLOBALS['wpdb']->reset();
		$GLOBALS['__wp_users']     = [];
		$GLOBALS['__wp_user_meta'] = [];
	}

	/** An account with these capabilities rows: site ID => [ role => granted ]. */
	private function account( int $id, array $sites ): void {
		$user             = new WP_User( $id, "user{$id}@example.test" );
		$user->user_login = "user{$id}";
		$user->roles      = [];

		$GLOBALS['__wp_users'][ $user->user_email ] = $user;

		foreach ( $sites as $site => $caps ) {
			$GLOBALS['__wp_user_meta'][ $id ][ capabilities_key( $site ) ] = $caps;
		}
	}

	public function test_the_site_cap_is_the_fan_out_page_and_the_size_of_both_statements(): void {
		$this->assertSame( \WPVIP\SSO\Users\FANOUT_PAGE, ROLE_HOLDER_SITES, 'the existing network-loop cap' );

		$source = (string) file_get_contents( dirname( __DIR__ ) . '/src/store.php' );
		preg_match_all( "/meta_key IN \\(((?:%s, )*%s)\\) AND meta_value REGEXP %s/", $source, $m );

		$this->assertCount( 2, $m[1], 'the list and the count' );

		foreach ( $m[1] as $placeholders ) {
			$this->assertSame( ROLE_HOLDER_SITES, substr_count( $placeholders, '%s' ), 'one key placeholder per site of the cap' );
		}
	}

	public function test_the_capabilities_key_is_the_one_core_builds(): void {
		$this->assertSame( 'wp_capabilities', capabilities_key( 1 ), 'the main site has no ID in its prefix' );
		$this->assertSame( 'wp_2_capabilities', capabilities_key( 2 ) );
		$this->assertSame( 'wp_731_capabilities', capabilities_key( 731 ) );
	}

	public function test_the_role_pattern_matches_a_granted_role_only_and_escapes_names(): void {
		$this->assertSame( '"(administrator|shop_manager)";b:1;', role_pattern( [ 'administrator', 'shop_manager', 'administrator' ] ) );
		$this->assertSame( '"(site\\-admin|a\\.b\\|c)";b:1;', role_pattern( [ 'site-admin', 'a.b|c' ] ), 'a name is always matched literally' );
		$this->assertSame( '', role_pattern( [] ) );
		$this->assertSame( '', role_pattern( [ '', 5, null ] ) );
	}

	public function test_it_finds_holders_on_any_listed_site_once_each_in_id_order(): void {
		$this->account( 30, [ 5 => [ 'administrator' => true ], 6 => [ 'administrator' => true ] ] );
		$this->account( 10, [ 1 => [ 'administrator' => true ] ] );
		$this->account( 20, [ 5 => [ 'editor' => true ] ] );
		$this->account( 40, [ 7 => [ 'administrator' => true ] ] ); // site 7 is not asked for
		$this->account( 50, [ 6 => [ 'shop-manager' => true, 'editor' => true ] ] );

		$found = role_holders( [ 1, 5, 6 ], [ 'administrator', 'shop-manager' ], 100 );

		$this->assertSame( [ 'ids' => [ 10, 30, 50 ], 'total' => 3 ], $found );
		$this->assertCount( 1, $GLOBALS['wpdb']->queries, 'one statement; no count when the limit is not reached' );
	}

	public function test_a_role_stored_as_not_granted_or_a_longer_name_does_not_match(): void {
		$this->account( 10, [ 2 => [ 'administrator' => false ] ] );
		$this->account( 11, [ 2 => [ 'administrator_assistant' => true ] ] );
		$this->account( 12, [ 2 => [ 'administrator' => true ] ] );

		$this->assertSame( [ 12 ], role_holders( [ 2 ], [ 'administrator' ], 100 )['ids'] );
	}

	public function test_the_statement_is_the_pinned_one_with_exact_keys_and_the_padded_list(): void {
		$this->account( 10, [ 1 => [ 'administrator' => true ] ] );

		role_holders( [ 1, 9 ], [ 'administrator' ], 25 );

		$sql  = $GLOBALS['wpdb']->queries[0];
		$keys = "'wp_capabilities', 'wp_9_capabilities'" . str_repeat( ", 'wp_capabilities'", ROLE_HOLDER_SITES - 2 );

		$this->assertSame(
			"SELECT DISTINCT user_id FROM `wp_usermeta` WHERE meta_key IN ({$keys}) AND meta_value REGEXP '\\\"(administrator)\\\";b:1;' ORDER BY user_id LIMIT 26",
			$sql,
			'exact keys (a short list repeats its first key), the role pattern on the value, one row more than the limit'
		);
	}

	public function test_more_holders_than_the_limit_are_cut_and_the_total_is_counted_with_one_more_statement(): void {
		foreach ( [ 11, 12, 13, 14, 15 ] as $id ) {
			$this->account( $id, [ 3 => [ 'administrator' => true ] ] );
		}

		$found = role_holders( [ 3 ], [ 'administrator' ], 2 );

		$this->assertSame( [ 'ids' => [ 11, 12 ], 'total' => 5 ], $found );
		$this->assertCount( 2, $GLOBALS['wpdb']->queries );
		$this->assertStringStartsWith( 'SELECT COUNT(DISTINCT user_id) FROM `wp_usermeta` WHERE meta_key IN (', $GLOBALS['wpdb']->queries[1] );
	}

	public function test_exactly_the_limit_is_not_truncated_and_issues_no_count(): void {
		$this->account( 11, [ 3 => [ 'administrator' => true ] ] );
		$this->account( 12, [ 3 => [ 'administrator' => true ] ] );

		$this->assertSame( [ 'ids' => [ 11, 12 ], 'total' => 2 ], role_holders( [ 3 ], [ 'administrator' ], 2 ) );
		$this->assertCount( 1, $GLOBALS['wpdb']->queries );
	}

	public function test_sites_past_the_cap_are_not_in_the_statement(): void {
		$this->account( 11, [ ROLE_HOLDER_SITES + 5 => [ 'administrator' => true ] ] );

		$found = role_holders( range( 1, ROLE_HOLDER_SITES + 10 ), [ 'administrator' ], 100 );

		$this->assertSame( [], $found['ids'] );
		$this->assertStringNotContainsString( "'wp_" . ( ROLE_HOLDER_SITES + 1 ) . "_capabilities'", $GLOBALS['wpdb']->queries[0] );
		$this->assertStringContainsString( "'wp_" . ROLE_HOLDER_SITES . "_capabilities'", $GLOBALS['wpdb']->queries[0] );
	}

	/** @dataProvider invalid_input */
	public function test_invalid_input_issues_no_statement( array $sites, array $roles, int $limit ): void {
		$this->assertNull( role_holders( $sites, $roles, $limit ) );
		$this->assertSame( [], $GLOBALS['wpdb']->queries );
	}

	public static function invalid_input(): array {
		return [
			'no sites'            => [ [], [ 'administrator' ], 10 ],
			'no roles'            => [ [ 1 ], [], 10 ],
			'no usable site ID'   => [ [ 0, -3, '2', 'x' ], [ 'administrator' ], 10 ],
			'no usable role name' => [ [ 1 ], [ '', null ], 10 ],
			'a limit below one'   => [ [ 1 ], [ 'administrator' ], 0 ],
		];
	}

	public function test_a_failed_list_query_is_null_and_not_an_empty_answer(): void {
		$this->account( 11, [ 3 => [ 'administrator' => true ] ] );
		$GLOBALS['wpdb']->fault = 'false';

		$this->assertNull( role_holders( [ 3 ], [ 'administrator' ], 10 ) );
	}

	public function test_a_failed_count_query_is_null(): void {
		foreach ( [ 11, 12, 13 ] as $id ) {
			$this->account( $id, [ 3 => [ 'administrator' => true ] ] );
		}

		$GLOBALS['wpdb']->fault       = 'false';
		$GLOBALS['wpdb']->fault_match = '/^SELECT COUNT\(DISTINCT/';

		$this->assertNull( role_holders( [ 3 ], [ 'administrator' ], 2 ) );
	}

	public function test_it_writes_nothing(): void {
		$this->account( 11, [ 3 => [ 'administrator' => true ] ] );
		$before = $GLOBALS['__wp_user_meta'];

		role_holders( [ 3 ], [ 'administrator' ], 10 );

		$this->assertSame( $before, $GLOBALS['__wp_user_meta'] );

		foreach ( $GLOBALS['wpdb']->queries as $sql ) {
			$this->assertStringStartsWith( 'SELECT ', $sql, 'read-only' );
		}
	}

	public function test_the_role_names_are_the_ones_sign_in_treats_as_administrator_level(): void {
		$GLOBALS['__wp_roles']['shop_manager'] = [ 'manage_options' => true ];
		$GLOBALS['__wp_roles']['helper']       = [ 'read' => true ];

		try {
			$names = \WPVIP\SSO\Identity\network_admin_role_names();

			$this->assertContains( 'administrator', $names );
			$this->assertContains( 'shop_manager', $names, 'a role this site defines as administrator-level' );
			$this->assertNotContains( 'helper', $names );
			$this->assertSame( array_values( array_unique( array_merge( [ 'administrator' ], \WPVIP\SSO\Identity\admin_level_roles() ) ) ), $names, 'the existing role list, not a second one' );

			// And sign-in agrees for an account that holds one of them on another site.
			$GLOBALS['__wp_is_multisite'] = true;
			$this->account( 11, [ 4 => [ 'shop_manager' => true ] ] );
			$this->account( 12, [ 4 => [ 'helper' => true ] ] );

			$this->assertSame( [ 11 ], role_holders( [ 4 ], $names, 10 )['ids'] );
			$this->assertTrue( \WPVIP\SSO\Identity\holds_admin_role_elsewhere( $GLOBALS['__wp_users']['user11@example.test'] ) );
			$this->assertFalse( \WPVIP\SSO\Identity\holds_admin_role_elsewhere( $GLOBALS['__wp_users']['user12@example.test'] ) );
		} finally {
			unset( $GLOBALS['__wp_roles']['shop_manager'], $GLOBALS['__wp_roles']['helper'] );
			$GLOBALS['__wp_is_multisite'] = false;
		}
	}
}
