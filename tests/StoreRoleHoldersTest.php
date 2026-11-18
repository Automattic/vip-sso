<?php
/**
 * Store\role_holders(): the one read outside the plugin's own tables
 * (red-team 0.12.1 PR-02, PA-vip-sso-157).
 *
 * The network-wide administrator count needs the accounts that hold an
 * administrator-level role on any site. Matching every site's capabilities
 * row through WP_User_Query needs a pattern on `meta_key`. This statement
 * names the keys exactly, for a bounded number of sites, and names the
 * table's `meta_key` index (verify 0.12.1 r3 V3-03: with DISTINCT and
 * ORDER BY, and no index named, MySQL 8.0 scanned the whole table). It has
 * no DISTINCT, no ORDER BY and no second count statement: the rows are
 * de-duplicated and sorted in PHP. These tests run it through the `$wpdb`
 * stand-in (tests/shims/wpdb-store.php), which throws on any statement it
 * does not recognize, answers one row per matching capabilities row in an
 * order that is not ID order, and fails the statement when the index is
 * not there.
 *
 * Which plan a real database picks is not something a stand-in can show:
 * verify measures it with EXPLAIN on the load harness.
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

	public function test_the_site_cap_is_the_fan_out_page_and_the_size_of_the_one_statement(): void {
		$this->assertSame( \WPVIP\SSO\Users\FANOUT_PAGE, ROLE_HOLDER_SITES, 'the existing network-loop cap' );

		$source = (string) file_get_contents( dirname( __DIR__ ) . '/src/store.php' );
		preg_match_all( "/meta_key IN \\(((?:%s, )*%s)\\) AND meta_value REGEXP %s/", $source, $m );

		$this->assertCount( 1, $m[1], 'one statement: the count statement is gone (V3-03)' );
		$this->assertSame( ROLE_HOLDER_SITES, substr_count( $m[1][0], '%s' ), 'one key placeholder per site of the cap' );
	}

	/**
	 * The index the statement names is the one WordPress core creates on the
	 * user meta table on every install. The hint itself is always checked.
	 * Core's own schema file is read too when a copy of WordPress is at hand
	 * (WP_CORE_DIR); the unit harness has none, so for 0.12.1 core 7.1.3 was
	 * read by hand: `KEY meta_key (meta_key($max_index_length))` in the one
	 * definition of `$wpdb->usermeta`, used for single site and multisite.
	 */
	public function test_the_forced_index_is_the_one_core_names_on_the_user_meta_table(): void {
		$source = (string) file_get_contents( dirname( __DIR__ ) . '/src/store.php' );

		$this->assertSame( 1, substr_count( $source, 'FROM %i FORCE INDEX (meta_key) WHERE meta_key IN (' ), 'the hint is on the user meta table, once' );

		$core = (string) getenv( 'WP_CORE_DIR' );
		$file = '' !== $core ? rtrim( $core, '/' ) . '/wp-admin/includes/schema.php' : '';

		if ( '' !== $file && is_file( $file ) ) {
			$schema = (string) file_get_contents( $file );

			$this->assertSame( 1, preg_match_all( '/CREATE TABLE \$wpdb->usermeta \((.*?)\) \$charset_collate;/s', $schema, $m ), 'core defines the user meta table once, for single site and multisite' );
			$this->assertStringContainsString( 'KEY meta_key (meta_key($max_index_length))', $m[1][0] );
		}
	}

	public function test_the_capabilities_key_is_the_one_core_builds(): void {
		$this->assertSame( 'wp_capabilities', capabilities_key( 1 ), 'the main site has no ID in its prefix' );
		$this->assertSame( 'wp_2_capabilities', capabilities_key( 2 ) );
		$this->assertSame( 'wp_731_capabilities', capabilities_key( 731 ) );
	}

	/**
	 * Verify 0.14.0 r3 V3-01: the pattern matches a name as a key whatever value follows (any serialized type tag),
	 * so PHP can judge the row as WordPress does. Red on bc49a42, where it was `"<name>";b:1;`.
	 */
	public function test_the_role_pattern_matches_a_name_key_with_any_value_and_escapes_names(): void {
		$this->assertSame( '"(administrator|shop_manager)";[A-Za-z]', role_pattern( [ 'administrator', 'shop_manager', 'administrator' ] ) );
		$this->assertSame( '"(site\\-admin|a\\.b\\|c)";[A-Za-z]', role_pattern( [ 'site-admin', 'a.b|c' ] ), 'a name is always matched literally' );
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

		$this->assertSame( [ 'ids' => [ 10, 30, 50 ], 'more' => false ], $found, 'account 30 has two rows and is there once; the rows did not arrive in ID order' );
		$this->assertCount( 1, $GLOBALS['wpdb']->queries, 'one statement' );
	}

	/**
	 * Verify 0.14.0 r3 V3-01: every row with the name as a key is a candidate, whatever its value (`i:1`, `s:1:"1"`,
	 * `b:0`, `i:0`, `N`); the PHP confirm judges it. A longer name is not a candidate. Red on bc49a42: only `b:1` was.
	 */
	public function test_a_name_key_with_any_value_is_a_candidate_and_a_longer_name_is_not(): void {
		$this->account( 10, [ 2 => [ 'administrator' => false ] ] );
		$this->account( 11, [ 2 => [ 'administrator_assistant' => true ] ] );
		$this->account( 12, [ 2 => [ 'administrator' => true ] ] );
		$this->account( 13, [ 2 => [ 'administrator' => 1 ] ] );
		$this->account( 14, [ 2 => [ 'administrator' => '1' ] ] );
		$this->account( 15, [ 2 => [ 'administrator' => 0 ] ] );
		$this->account( 16, [ 2 => [ 'administrator' => null ] ] );
		$this->account( 17, [ 2 => [ 'editor' => true ] ] );

		$this->assertSame( [ 10, 12, 13, 14, 15, 16 ], role_holders( [ 2 ], [ 'administrator' ], 100 )['ids'] );
	}

	public function test_the_statement_is_the_pinned_one_with_exact_keys_and_the_padded_list(): void {
		$this->account( 10, [ 1 => [ 'administrator' => true ] ] );

		role_holders( [ 1, 9 ], [ 'administrator' ], 25 );

		$sql  = $GLOBALS['wpdb']->queries[0];
		$keys = "'wp_capabilities', 'wp_9_capabilities'" . str_repeat( ", 'wp_capabilities'", ROLE_HOLDER_SITES - 2 );

		$this->assertSame(
			"SELECT user_id FROM `wp_usermeta` FORCE INDEX (meta_key) WHERE meta_key IN ({$keys}) AND meta_value REGEXP '\\\"(administrator)\\\";[A-Za-z]' LIMIT 26",
			$sql,
			'the meta_key index named, exact keys (a short list repeats its first key), the role pattern on the value, one row more than the limit'
		);
		$this->assertStringNotContainsString( 'DISTINCT', $sql, 'de-duplicated in PHP: DISTINCT made MySQL walk the user_id index (V3-03)' );
		$this->assertStringNotContainsString( 'ORDER BY', $sql, 'sorted in PHP, for the same reason' );
	}

	public function test_more_rows_than_the_limit_are_cut_and_flagged_with_no_second_statement(): void {
		foreach ( [ 11, 12, 13, 14, 15 ] as $id ) {
			$this->account( $id, [ 3 => [ 'administrator' => true ] ] );
		}

		$found = role_holders( [ 3 ], [ 'administrator' ], 2 );

		$this->assertTrue( $found['more'], 'more rows matched than the limit' );
		$this->assertCount( 2, $found['ids'], 'at most the limit' );
		$this->assertSame( $found['ids'], array_values( array_unique( $found['ids'] ) ) );
		$sorted = $found['ids'];
		sort( $sorted );
		$this->assertSame( $sorted, $found['ids'], 'ascending' );
		$this->assertSame( [], array_diff( $found['ids'], [ 11, 12, 13, 14, 15 ] ), 'some of the holders; which ones is not promised' );
		$this->assertCount( 1, $GLOBALS['wpdb']->queries, 'no count statement: "more", not a number (V3-03)' );
	}

	/**
	 * The limit counts rows, one per account per site. An account with a role
	 * on several sites uses several, so `more` can be true while fewer
	 * accounts than the limit were read: flagged, never silently short.
	 */
	public function test_the_limit_counts_rows_so_an_account_on_several_sites_can_reach_it(): void {
		$this->account( 11, [ 3 => [ 'administrator' => true ], 4 => [ 'administrator' => true ], 5 => [ 'administrator' => true ] ] );
		$this->account( 12, [ 3 => [ 'administrator' => true ] ] );

		$found = role_holders( [ 3, 4, 5 ], [ 'administrator' ], 3 );

		$this->assertTrue( $found['more'], 'four rows, limit three' );
		$this->assertNotEmpty( $found['ids'] );
		$this->assertLessThanOrEqual( 3, count( $found['ids'] ) );

		$all = role_holders( [ 3, 4, 5 ], [ 'administrator' ], 4 );

		$this->assertSame( [ 'ids' => [ 11, 12 ], 'more' => false ], $all, 'four rows fit a limit of four' );
	}

	public function test_exactly_the_limit_is_not_truncated(): void {
		$this->account( 11, [ 3 => [ 'administrator' => true ] ] );
		$this->account( 12, [ 3 => [ 'administrator' => true ] ] );

		$this->assertSame( [ 'ids' => [ 11, 12 ], 'more' => false ], role_holders( [ 3 ], [ 'administrator' ], 2 ) );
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

	public function test_a_failed_query_is_null_and_not_an_empty_answer(): void {
		$this->account( 11, [ 3 => [ 'administrator' => true ] ] );
		$GLOBALS['wpdb']->fault = 'false';

		$this->assertNull( role_holders( [ 3 ], [ 'administrator' ], 10 ) );
	}

	/**
	 * A database whose user meta table has no index named `meta_key` (dropped
	 * or renamed by the host) fails the statement that names it. That is a
	 * failed read, null, which the caller turns into the current site's count
	 * with `truncated` set: never an empty answer.
	 */
	public function test_a_database_without_the_meta_key_index_is_a_failed_read(): void {
		$this->account( 11, [ 3 => [ 'administrator' => true ] ] );
		$GLOBALS['wpdb']->usermeta_meta_key_index = false;

		$this->assertNull( role_holders( [ 3 ], [ 'administrator' ], 10 ) );
		$this->assertCount( 1, $GLOBALS['wpdb']->queries, 'no retry without the hint' );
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

	/**
	 * The census passes the administrator-level capability names with the
	 * role names (PA-vip-sso-172), so a direct grant (WP_User::add_cap()) is
	 * found by the same statement: only the REGEXP argument changes.
	 */
	public function test_capability_names_in_the_pattern_find_a_direct_grant_with_the_same_statement(): void {
		$this->account( 10, [ 3 => [ 'subscriber' => true, 'manage_options' => true ] ] );
		$this->account( 11, [ 3 => [ 'subscriber' => true, 'manage_options' => false ] ] );
		$this->account( 12, [ 3 => [ 'subscriber' => true ] ] );

		$names = array_merge( [ 'administrator' ], \WPVIP\SSO\Preflight\ADMIN_LEVEL_CAPS );

		$this->assertSame( [ 10, 11 ], role_holders( [ 3 ], $names, 10 )['ids'], 'a candidate whatever the value; the PHP confirm drops `=> false` (V3-01)' );
		$this->assertSame( [], role_holders( [ 3 ], [ 'administrator' ], 10 )['ids'], 'role names alone miss it (0.13.1)' );
		$this->assertStringContainsString( '|manage_options|', role_pattern( $names ) );
		$this->assertCount( 2, $GLOBALS['wpdb']->queries, 'one statement each' );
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
