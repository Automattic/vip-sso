<?php
/**
 * The administrator census (src/census.php, PA-vip-sso-172; 0.14.0 plan
 * sections 3.1 and 11): a snapshot written by a cron job, a generation token
 * that makes it stale, the pager with the main site first and direct grants,
 * the confirm helper, the 20-second job with its cursor, the bumps on the
 * filtered hooks, the 24-hour age, and count_live() for the CLI.
 *
 * Statements run through the `$wpdb` stand-in (tests/shims/wpdb-store.php),
 * which answers Store\role_holders() from the harness users' capabilities
 * rows in key order (the main site's `wp_capabilities` sorts last, V4-02)
 * and throws on any statement it does not know, so a new statement fails
 * here as well as in StaticGuardsTest.
 */

use PHPUnit\Framework\TestCase;

use WPVIP\SSO\Census;

use function WPVIP\SSO\Identity\holds_admin_role_elsewhere;
use function WPVIP\SSO\Identity\network_admin_role_names;
use function WPVIP\SSO\Identity\reset_request_state;
use function WPVIP\SSO\Identity\write_binding;
use function WPVIP\SSO\Security\name_id_hash;
use function WPVIP\SSO\Store\capabilities_key;

use const WPVIP\SSO\Security\NAME_ID_META_KEY;

class CensusTest extends TestCase {

	private const PERSISTENT = 'urn:oasis:names:tc:SAML:2.0:nameid-format:persistent';

	/** @var array */
	private static $default_roles;

	/** @var string */
	private $log_file = '';

	/** @var string|false */
	private $previous_log = false;

	public static function setUpBeforeClass(): void {
		self::$default_roles = $GLOBALS['__wp_roles'];
	}

	protected function setUp(): void {
		error_reporting( error_reporting() & ~E_DEPRECATED );

		$this->log_file     = (string) tempnam( sys_get_temp_dir(), 'vip-sso-census' );
		$this->previous_log = ini_set( 'error_log', $this->log_file );

		$this->reset_state();
	}

	protected function tearDown(): void {
		$this->reset_state();
		ini_set( 'error_log', (string) $this->previous_log );
		@unlink( $this->log_file ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
	}

	private function reset_state(): void {
		$GLOBALS['__wp_filters']          = array();
		$GLOBALS['__wp_options']          = array();
		$GLOBALS['__wp_site_options']     = array();
		$GLOBALS['__wp_option_autoload']  = array();
		$GLOBALS['__wp_option_writes']    = array();
		$GLOBALS['__wp_current_blog']     = 1;
		$GLOBALS['__wp_blog_stack']       = array();
		$GLOBALS['__wp_users']            = array();
		$GLOBALS['__wp_user_meta']        = array();
		$GLOBALS['__wp_super_admins']     = array();
		$GLOBALS['__wp_is_multisite']     = false;
		$GLOBALS['__wp_write_calls']      = array();
		$GLOBALS['__wp_user_queries']     = array();
		$GLOBALS['__wp_sites']            = array();
		$GLOBALS['__wp_cron']             = array();
		$GLOBALS['__wp_transients']       = array();
		$GLOBALS['__wp_site_transients']  = array();
		$GLOBALS['__wp_site_count_calls'] = 0;
		$GLOBALS['__wp_object_cache']     = array();
		$GLOBALS['__wp_cache_persistent'] = true;
		$GLOBALS['__wp_site_option_names_read'] = array();
		$GLOBALS['__wp_site_option_inserts']    = array();
		$GLOBALS['__wp_option_names_read']      = array();
		$GLOBALS['__wp_roles']            = self::$default_roles;
		$GLOBALS['wpdb']->reset();
		unset( $GLOBALS['wp_filter'] );
		reset_request_state();
	}

	/** An account with these capabilities rows: site ID => [ name => granted ]. Its main-site roles are set too, for sign-in's has_cap(). */
	private function account( int $id, array $sites, string $login = '' ): WP_User {
		$login            = '' === $login ? "user{$id}" : $login;
		$user             = new WP_User( $id, "{$login}@example.test" );
		$user->user_login = $login;
		$user->roles      = array_keys( array_filter( $sites[1] ?? array(), static fn( $granted ) => true === $granted ) );

		$GLOBALS['__wp_users'][ $user->user_email ] = $user;

		foreach ( $sites as $site => $caps ) {
			$GLOBALS['__wp_user_meta'][ $id ][ capabilities_key( $site ) ] = $caps;
		}

		return $user;
	}

	private function network( int $sites ): void {
		$GLOBALS['__wp_is_multisite'] = true;
		$GLOBALS['__wp_sites']        = range( 1, $sites );
		add_filter( 'wpsimplesaml_network_activated', '__return_true' );
	}

	/** Run the job as cron does (the event is removed before it runs) until it books no further run; the number of runs. */
	private function run_job_to_the_end( float $budget = 0.0, int $max = 20 ): int {
		for ( $runs = 1; $runs <= $max; $runs++ ) {
			unset( $GLOBALS['__wp_cron'][ Census\JOB_HOOK ] );
			Census\run_job( $budget );

			if ( ! isset( $GLOBALS['__wp_cron'][ Census\JOB_HOOK ] ) ) {
				return $runs;
			}
		}

		$this->fail( "the job did not finish in $max runs" );
	}

	private function role_holder_statements(): array {
		return array_values( array_filter( $GLOBALS['wpdb']->queries, static fn( $sql ) => str_contains( $sql, 'FORCE INDEX (meta_key)' ) ) );
	}

	private function writes_of( string $option ): int {
		return count( array_keys( $GLOBALS['__wp_option_writes'], $option, true ) );
	}

	/** Four administrators on sites 1, 150, 300 and 450 of a 450-site network, and an editor on 449. */
	private function seed_450_sites(): void {
		$this->network( 450 );
		$this->account( 1, array( 1 => array( 'administrator' => true ) ) );
		$this->account( 2, array( 150 => array( 'administrator' => true ) ) );
		$this->account( 3, array( 300 => array( 'administrator' => true ) ) );
		$this->account( 4, array( 450 => array( 'administrator' => true ) ) );
		$this->account( 5, array( 449 => array( 'editor' => true ) ) );
	}

	// ---- the whole network, not the first 200 sites ----

	public function test_the_job_counts_a_450_site_network_in_full_over_several_runs_and_reports_progress_meanwhile(): void {
		$this->seed_450_sites();

		unset( $GLOBALS['__wp_cron'][ Census\JOB_HOOK ] );
		Census\run_job( 0.0 ); // the main site alone
		Census\run_job( 0.0 ); // sites 2 to 201

		$partial = Census\snapshot();
		$this->assertIsArray( $partial, 'a first run with no snapshot yet leaves a partial one' );
		$this->assertFalse( $partial['complete'] );
		$this->assertSame( 201, $partial['sites_examined'] );
		$this->assertSame( 450, $partial['sites_total'], 'N of M sites examined so far' );
		$this->assertSame( 2, $partial['total'], 'sites 1 and 150 so far' );
		$this->assertIsArray( Census\load_progress(), 'the cursor is stored between runs' );
		$this->assertArrayHasKey( Census\JOB_HOOK, $GLOBALS['__wp_cron'], 'the job booked its next run' );

		$runs = 2 + $this->run_job_to_the_end();

		$snapshot = Census\snapshot();
		$this->assertSame( 5, $runs, 'main site, three pages of the rest, Super Admins' );
		$this->assertSame( 4, $snapshot['total'], 'sites 300 and 450 are past the first 200 and are counted' );
		$this->assertSame( 4, $snapshot['unbound'] );
		$this->assertTrue( $snapshot['complete'] );
		$this->assertFalse( $snapshot['more'] );
		$this->assertSame( 450, $snapshot['sites_examined'] );
		$this->assertSame( 450, $snapshot['sites_total'] );
		$this->assertSame( '', $snapshot['read_error'] );
		$this->assertFalse( Census\is_stale( $snapshot ) );
		$this->assertNull( Census\load_progress(), 'the progress is deleted when the run completes' );
		$this->assertCount( 4, $this->role_holder_statements(), 'one statement per page: the main site, then 199, 200 and 50 sites' );
	}

	public function test_count_live_counts_the_whole_network_and_writes_nothing(): void {
		$this->seed_450_sites();

		$census = Census\count_live();

		$this->assertSame( array( 1, 2, 3, 4 ), $census['accounts']['ids'] );
		$this->assertSame( array( 1, 2, 3, 4 ), $census['unbound'] );
		$this->assertSame( 4, $census['accounts']['total'] );
		$this->assertSame( 'network', $census['accounts']['scope'] );
		$this->assertTrue( $census['accounts']['complete'] );
		$this->assertFalse( $census['accounts']['truncated'] );
		$this->assertFalse( $census['accounts']['sites_truncated'] );
		$this->assertSame( 450, $census['accounts']['sites_examined'] );
		$this->assertSame( 'unbound', $census['overview'][3]['status'] );
		$this->assertSame( 0, $GLOBALS['__wp_site_count_calls'], 'a complete walk needs no site count' );
		$this->assertSame( array(), $GLOBALS['__wp_write_calls'], 'read-only: no snapshot, progress or token' );
	}

	public function test_a_200_site_network_takes_one_site_query_and_one_extra_statement_for_the_main_site(): void {
		$this->network( 200 );
		$this->account( 1, array( 1 => array( 'administrator' => true ) ) );
		$GLOBALS['__wp_get_sites_calls'] = array();

		Census\count_live();

		$this->assertCount( 2, $this->role_holder_statements(), 'the main site alone, then the other 199 (decision D7: 27 to 28 queries)' );
		$this->assertCount( 1, $GLOBALS['__wp_get_sites_calls'], 'one page of sites, read with one to spare so no second site query is needed' );
	}

	// ---- past the budget (end to end through the real pager) ----

	public function test_past_the_budget_count_live_stops_with_the_sites_examined_and_says_so(): void {
		$this->seed_450_sites();

		$census = Census\count_live( 0.0 );

		$this->assertFalse( $census['accounts']['complete'], 'the budget ran out' );
		$this->assertTrue( $census['accounts']['truncated'] );
		$this->assertTrue( $census['accounts']['sites_truncated'] );
		$this->assertSame( 1, $census['accounts']['sites_examined'], 'one page always runs: the main site' );
		$this->assertSame( 450, $census['accounts']['sites_total'], 'the network is counted for the warning' );
		$this->assertSame( array( 1 ), $census['accounts']['ids'] );
		$this->assertSame( array(), $GLOBALS['__wp_write_calls'] );
	}

	public function test_past_the_budget_a_job_run_stores_its_cursor_and_books_the_next_run_now(): void {
		$this->seed_450_sites();

		Census\run_job( 0.0 );

		$progress = Census\load_progress();
		$this->assertSame( 'others', $progress['phase'] );
		$this->assertSame( 0, $progress['offset'] );
		$this->assertSame( array( 1 => true ), $progress['seen'] );
		$this->assertLessThanOrEqual( time(), $GLOBALS['__wp_cron'][ Census\JOB_HOOK ], 'booked again at once, not BUMP_DELAY out' );
	}

	public function test_a_real_budget_finishes_a_small_network_in_one_run(): void {
		$this->network( 30 );
		$this->account( 1, array( 12 => array( 'administrator' => true ) ) );

		$this->assertSame( 1, $this->run_job_to_the_end( Census\CENSUS_JOB_SECONDS ) );
		$this->assertTrue( Census\snapshot()['complete'] );
	}

	// ---- past the ceiling: the main site first ----

	public function test_the_main_sites_administrators_are_counted_first_when_the_row_ceiling_bites(): void {
		$this->network( 6 );

		foreach ( range( 2, 6 ) as $site ) {
			$this->account( $site, array( $site => array( 'administrator' => true ) ) );
		}

		foreach ( array( 100, 101, 102 ) as $id ) {
			$this->account( $id, array( 1 => array( 'administrator' => true ) ) );
		}

		$census = Census\count_live( 120, 3 );

		$this->assertSame( array( 100, 101, 102 ), $census['accounts']['ids'], 'wp_capabilities sorts after every wp_<n>_capabilities; the main site is read alone first (V4-02)' );
		$this->assertTrue( $census['accounts']['more'], 'more may exist past the ceiling' );
		$this->assertTrue( $census['accounts']['truncated'] );
		$this->assertStringContainsString( "IN ('wp_capabilities', 'wp_capabilities'", $this->role_holder_statements()[0], 'the first statement names the main site alone' );
		$this->assertCount( 1, $this->role_holder_statements(), 'no further page once the ceiling is reached' );
	}

	// ---- direct grants, look-alikes, the confirm ----

	public function test_a_direct_administrator_level_grant_is_counted_and_a_plain_account_is_not(): void {
		$this->account(
			7,
			array(
				1 => array(
					'subscriber'     => true,
					'manage_options' => true,
				),
			) 
		);
		$this->account( 8, array( 1 => array( 'subscriber' => true ) ) );

		$census = Census\count_live();

		$this->assertSame( array( 7 ), $census['accounts']['ids'], 'WP_User::add_cap( manage_options ) makes it administrator-level' );
		$this->assertSame( 'site', $census['accounts']['scope'] );
		$this->assertStringContainsString( 'manage_options', $this->role_holder_statements()[0], 'the capability names are in the pattern, the statement is the same' );
	}

	public function test_a_serialized_look_alike_or_a_capability_stored_empty_is_not_counted(): void {
		$this->account(
			9,
			array(
				1 => array(
					'subscriber' => true,
					'note'       => '"administrator";b:1;',
				),
			)
		);
		$this->account(
			10,
			array(
				1 => array(
					'subscriber'     => true,
					'manage_options' => false,
				),
			)
		);
		$this->account(
			11,
			array(
				1 => array(
					'subscriber' => true,
					'role'       => 'administrator',
				),
			)
		);

		$census = Census\count_live();

		$this->assertSame( array(), $census['accounts']['ids'] );
		$this->assertSame( 0, $census['accounts']['total'] );
		$this->assertFalse( Census\confirms_admin_level( array( 'wp_capabilities' => array( 'note' => '"administrator";b:1;' ) ), array( 'administrator' ), array( 'wp_capabilities' ) ) );
		$this->assertFalse( Census\confirms_admin_level( array( 'wp_capabilities' => array( 'role' => 'administrator' ) ), array( 'administrator' ), array( 'wp_capabilities' ) ), 'a string value equal to a role name is not a role' );
	}

	/**
	 * Verify 0.14.0 r3 V3-01: the count reads a capabilities row by core's rule, as sign-in does. A role key holds
	 * the role whatever its value (WP_User::get_role_caps()); a capability grants when not empty (WP_User::has_cap()).
	 * Red on bc49a42: the SQL prefilter found only `=> true`, so count_live() and the job left these accounts out
	 * while sign-in (and the bump) treated them as administrator-level; sign-in also skipped `=> false` and `=> 0`.
	 *
	 * @dataProvider rows_core_reads_as_administrator_level
	 */
	public function test_count_live_the_job_and_sign_in_agree_with_core_on_a_capabilities_row( array $row, bool $expected ): void {
		$this->network( 3 );
		$user = $this->account( 21, array( 3 => $row ) );
		$this->account( 22, array( 3 => array( 'subscriber' => true ) ) );

		$this->assertSame( $expected ? array( 21 ) : array(), Census\count_live()['accounts']['ids'], 'count_live()' );

		$this->run_job_to_the_end();
		$this->assertSame( $expected ? 1 : 0, Census\snapshot()['total'], 'the job' );

		$this->assertSame( $expected, holds_admin_role_elsewhere( $user ), 'sign-in' );
	}

	/** @return array<string, array{0: array, 1: bool}> */
	public static function rows_core_reads_as_administrator_level(): array {
		return array(
			'administrator => true'      => array( array( 'administrator' => true ), true ),
			'administrator => 1'         => array( array( 'administrator' => 1 ), true ),
			"administrator => '1'"       => array( array( 'administrator' => '1' ), true ),
			'administrator => false'     => array( array( 'administrator' => false ), true ),
			'administrator => 0'         => array( array( 'administrator' => 0 ), true ),
			'manage_options => 1'        => array( array( 'subscriber' => true, 'manage_options' => 1 ), true ),
			'manage_options => 0'        => array( array( 'subscriber' => true, 'manage_options' => 0 ), false ),
			'a look-alike string value'  => array( array( 'subscriber' => true, 'role' => 'administrator' ), false ),
		);
	}

	public function test_the_confirm_judges_only_the_keys_it_is_given(): void {
		$meta = array(
			'wp_5_capabilities' => array( 'administrator' => true ),
			'wp_capabilities'   => array( 'subscriber' => true ),
		);

		$this->assertTrue( Census\confirms_admin_level( $meta, array( 'administrator' ), array( 'wp_5_capabilities' ) ) );
		$this->assertFalse( Census\confirms_admin_level( $meta, array( 'administrator' ), array( 'wp_capabilities' ) ) );
		$this->assertFalse( Census\confirms_admin_level( array( 'wp_5_note' => array( 'administrator' => true ) ), array( 'administrator' ), array( 'wp_5_note' ) ), 'not a capabilities key' );
		$this->assertFalse( Census\confirms_admin_level( array( 'wp_capabilities' => 'a:1:{s:13:"administrator";b:1;}' ), array( 'administrator' ), array( 'wp_capabilities' ) ), 'an undecoded string is not a grant' );
	}

	/** @return array<string, array{0: array, 1: bool}> site => caps rows, expected answer. */
	public function matrix(): array {
		return array(
			'administrator on another site'   => array( array( 3 => array( 'administrator' => true ) ), true ),
			'editor'                          => array( array( 3 => array( 'editor' => true ) ), false ),
			'administrator stored as b:0'     => array( array( 3 => array( 'administrator' => false ) ), true ),
			'administrator stored as i:0'     => array( array( 3 => array( 'administrator' => 0 ) ), true ),
			"administrator stored as '1'"     => array( array( 3 => array( 'administrator' => '1' ) ), true ),
			'direct manage_options as i:0'    => array( array( 3 => array( 'manage_options' => 0 ) ), false ),
			'look-alike string value'         => array( array( 3 => array( 'subscriber' => true, 'role' => 'administrator' ) ), false ),
			'administrator stored as i:1'     => array( array( 3 => array( 'administrator' => 1 ) ), true ),
			'direct manage_options as i:1'    => array( array( 3 => array( 'manage_options' => 1 ) ), true ),
			'direct manage_options'           => array(
				array(
					3 => array(
						'subscriber'     => true,
						'manage_options' => true,
					),
				),
				true,
			),
			'direct edit_users on the main'   => array(
				array(
					1 => array(
						'subscriber' => true,
						'edit_users' => true,
					),
				),
				true,
			),
			'direct manage_options as b:0'    => array( array( 3 => array( 'manage_options' => false ) ), false ),
			'custom administrator-level role' => array( array( 4 => array( 'shop_manager' => true ) ), true ),
			'custom role without admin caps'  => array( array( 4 => array( 'helper' => true ) ), false ),
			'unknown role here'               => array( array( 4 => array( 'ghost_role' => true ) ), false ),
			'subscriber, Super Admin only'    => array( array( 1 => array( 'subscriber' => true ) ), false ),
		);
	}

	/**
	 * @dataProvider matrix
	 */
	public function test_the_census_confirm_and_sign_ins_rule_agree( array $sites, bool $expected ): void {
		$GLOBALS['__wp_is_multisite']          = true;
		$GLOBALS['__wp_roles']['shop_manager'] = array( 'manage_options' => true );
		$GLOBALS['__wp_roles']['helper']       = array( 'read' => true );

		$user = $this->account( 11, $sites );
		$meta = array();

		foreach ( array_keys( get_user_meta( 11 ) ) as $key ) {
			$meta[ $key ] = get_user_meta( 11, $key, true );
		}

		$this->assertSame( $expected, holds_admin_role_elsewhere( $user ), 'sign-in' );
		$this->assertSame( $expected, Census\confirms_admin_level( $meta, network_admin_role_names(), array_keys( $meta ) ), 'the census' );
	}

	public function test_a_super_admin_with_no_administrator_role_is_counted_once(): void {
		$this->network( 3 );
		$this->account( 12, array( 1 => array( 'subscriber' => true ) ) );
		$this->account( 13, array( 2 => array( 'administrator' => true ) ) );
		$GLOBALS['__wp_super_admins'] = array(
			12 => true,
			13 => true,
		);

		$census = Census\count_live();

		$this->assertSame( array( 12, 13 ), $census['accounts']['ids'], 'a Super Admin that holds a role too is counted once' );
		$this->assertSame( 2, $census['accounts']['total'] );
	}

	/**
	 * Red on f055f10 (verify 0.14.0 r1 V1-02): count_live() read the
	 * generation token, a statement on a cache miss that the live count never
	 * uses, and the multisite main-site preflight ran 29 queries against the
	 * plan's 28. The live count reads no census option at all.
	 */
	public function test_count_live_reads_no_census_option(): void {
		$this->network( 200 );
		$this->account( 1, array( 1 => array( 'administrator' => true ) ) );
		Census\bump();
		$GLOBALS['__wp_site_option_names_read'] = array();
		$GLOBALS['__wp_option_names_read']      = array();
		$GLOBALS['wpdb']->reset();

		Census\count_live();

		$census_reads = array_intersect( array_merge( $GLOBALS['__wp_site_option_names_read'], $GLOBALS['__wp_option_names_read'] ), array( Census\GENERATION_OPTION, Census\SNAPSHOT_OPTION, Census\PROGRESS_OPTION ) );
		$this->assertSame( array(), array_values( $census_reads ), 'no token, snapshot or progress read' );
		$this->assertCount( 2, $this->role_holder_statements(), 'the main page and the others page, as the plan counts them' );

		$GLOBALS['__wp_is_multisite']      = false;
		$GLOBALS['__wp_option_names_read'] = array();
		Census\count_live();
		$this->assertNotContains( Census\GENERATION_OPTION, $GLOBALS['__wp_option_names_read'], 'single site too' );
	}

	/**
	 * Red on f055f10 (verify 0.14.0 r1 V1-04): a role written straight into a
	 * capabilities row (an importer, `wp user meta update`) fires no role hook,
	 * and the meta hook only looked for capability names, so the snapshot
	 * stayed current for up to 24 hours.
	 */
	public function test_a_role_written_straight_into_the_capabilities_row_bumps(): void {
		\WPVIP\SSO\bootstrap();
		$this->account( 40, array( 1 => array( 'subscriber' => true ) ) );
		$this->account( 41, array( 1 => array( 'subscriber' => true ) ) );
		$this->run_job_to_the_end();
		$this->assertFalse( Census\is_stale( Census\snapshot() ) );
		$GLOBALS['__wp_option_writes'] = array();

		update_user_meta( 40, capabilities_key( 1 ), array( 'administrator' => true ) );

		$this->assertSame( 1, $this->writes_of( Census\GENERATION_OPTION ), 'one token write' );
		$this->assertTrue( Census\is_stale( Census\snapshot() ), 'Updating.' );
		$this->assertArrayHasKey( Census\JOB_HOOK, $GLOBALS['__wp_cron'] );

		$GLOBALS['__wp_roles']['shop_boss'] = array( 'manage_options' => true );
		update_user_meta( 41, 'wp_3_capabilities', array( 'shop_boss' => true ) );
		$this->assertSame( 2, $this->writes_of( Census\GENERATION_OPTION ), 'a custom role that grants an administrator-level capability, on another site\'s row' );

		update_user_meta( 41, 'wp_3_capabilities', array( 'editor' => true, 'manage_options' => false ) );
		update_user_meta( 41, 'nickname', array( 'administrator' => true ) );
		$this->assertSame( 2, $this->writes_of( Census\GENERATION_OPTION ), 'a role that is not administrator-level, a capability stored as false, or another key: no token write' );

		// Verify 0.14.0 r2 V2-03: WordPress takes a role from the row's key whatever its value
		// (WP_User::get_role_caps()), so a role stored as false is held and bumps. Through r2 it did not.
		update_user_meta( 41, 'wp_3_capabilities', array( 'editor' => true, 'administrator' => false ) );
		$this->assertSame( 3, $this->writes_of( Census\GENERATION_OPTION ), 'an administrator-level role stored as false' );

		$this->run_job_to_the_end();
		$this->assertSame( 1, Census\snapshot()['total'], 'the next job counts the account written straight into the row' );
	}

	// ---- the snapshot ----

	public function test_no_snapshot_is_null_and_ensure_booked_books_without_a_token_write(): void {
		$this->assertNull( Census\snapshot() );
		$this->assertSame( '', Census\generation() );

		$this->assertTrue( Census\ensure_booked() );
		$this->assertLessThanOrEqual( time(), $GLOBALS['__wp_cron'][ Census\JOB_HOOK ] );
		$this->assertSame( 0, $this->writes_of( Census\GENERATION_OPTION ), 'booking is not a bump' );
	}

	public function test_the_snapshot_holds_numbers_only_and_nothing_is_autoloaded(): void {
		$this->account( 4242, array( 1 => array( 'administrator' => true ) ), 'secret-login' );
		Census\bump();

		$this->run_job_to_the_end();

		$stored = $GLOBALS['__wp_options'][ Census\SNAPSHOT_OPTION ];
		$this->assertSame( array( 'v', 'unbound', 'total', 'scope', 'sites_examined', 'sites_total', 'complete', 'more', 'read_error', 'computed_at', 'generation' ), array_keys( $stored ) );
		$this->assertStringNotContainsString(
			'4242',
			serialize(
				array_diff_key(
					$stored,
					array(
						'computed_at' => 1,
						'generation'  => 1,
					) 
				) 
			) 
		);
		$this->assertStringNotContainsString( 'secret-login', serialize( $stored ) );
		$this->assertSame( 1, $stored['unbound'] );

		foreach ( array( Census\SNAPSHOT_OPTION, Census\PROGRESS_OPTION, Census\GENERATION_OPTION ) as $option ) {
			$this->assertArrayHasKey( $option, $GLOBALS['__wp_option_autoload'], "$option was written" );
			$this->assertFalse( $GLOBALS['__wp_option_autoload'][ $option ], "$option is not autoloaded" );
		}
	}

	public function test_a_snapshot_of_another_shape_or_scope_is_no_snapshot(): void {
		$GLOBALS['__wp_options'][ Census\SNAPSHOT_OPTION ] = array(
			'v'       => 1,
			'unbound' => 'x',
		);
		$this->assertNull( Census\snapshot() );

		$this->network( 2 );
		$this->run_job_to_the_end();
		$this->assertSame( 'network', Census\snapshot()['scope'] );

		$GLOBALS['__wp_site_options'][ Census\SNAPSHOT_OPTION ]['scope'] = 'site';
		$this->assertNull( Census\snapshot(), 'a per-site snapshot is not the network count' );
	}

	public function test_a_snapshot_older_than_24_hours_is_stale(): void {
		$this->account( 1, array( 1 => array( 'administrator' => true ) ) );
		$this->run_job_to_the_end();

		$snapshot = Census\snapshot();
		$this->assertFalse( Census\is_stale( $snapshot ) );

		$snapshot['computed_at'] = time() - Census\CENSUS_MAX_AGE - 1;
		$this->assertTrue( Census\is_stale( $snapshot ) );
	}

	// ---- invalidation ----

	public function test_a_bump_writes_a_new_token_and_books_one_job_a_minute_out(): void {
		Census\bump();
		$first = Census\generation();
		$at    = $GLOBALS['__wp_cron'][ Census\JOB_HOOK ];

		Census\bump();

		$this->assertMatchesRegularExpression( '/\A[0-9a-f]{32}\z/', $first );
		$this->assertNotSame( $first, Census\generation(), 'a token, not a counter: every bump is a new value' );
		$this->assertGreaterThanOrEqual( time() + Census\BUMP_DELAY - 1, $at );
		$this->assertSame( $at, $GLOBALS['__wp_cron'][ Census\JOB_HOOK ], 'one job for a burst' );
		$this->assertSame( 1, count( array_keys( $GLOBALS['__wp_write_calls'], 'wp_schedule_single_event', true ) ) );
	}

	public function test_promoting_an_account_makes_the_snapshot_stale_and_the_next_job_counts_it(): void {
		$this->account( 1, array( 1 => array( 'administrator' => true ) ) );
		$this->account( 2, array( 1 => array( 'subscriber' => true ) ) );
		$this->run_job_to_the_end();
		$this->assertSame( 1, Census\snapshot()['total'] );

		$GLOBALS['__wp_user_meta'][2]['wp_capabilities'] = array( 'administrator' => true );
		Census\on_set_user_role( 2, 'administrator', array( 'subscriber' ) );

		$this->assertTrue( Census\is_stale( Census\snapshot() ), 'Updating: the old count is still there, stale' );
		$this->assertSame( 1, Census\snapshot()['total'] );

		$this->run_job_to_the_end();
		$this->assertSame( 2, Census\snapshot()['total'] );
		$this->assertFalse( Census\is_stale( Census\snapshot() ) );
	}

	public function test_a_demotion_bumps_and_a_new_subscriber_does_not(): void {
		Census\on_set_user_role( 3, 'editor', array( 'administrator' ) );
		$this->assertSame( 1, $this->writes_of( Census\GENERATION_OPTION ), 'administrator-level on the old side' );

		Census\on_set_user_role( 4, 'subscriber', array() ); // wp_insert_user()
		Census\on_role_change( 4, 'editor' );
		Census\on_add_user_to_blog( 4, 'author' );

		$this->assertSame( 1, $this->writes_of( Census\GENERATION_OPTION ), 'no token write for an account that is not administrator-level' );
	}

	public function test_a_direct_grant_through_the_capabilities_meta_bumps_and_other_meta_does_not(): void {
		Census\on_capabilities_meta(
			1,
			5,
			'wp_capabilities',
			array(
				'subscriber' => true,
				'read'       => true,
			) 
		);
		Census\on_capabilities_meta(
			1,
			5,
			'wp_3_capabilities',
			array(
				'subscriber'     => true,
				'manage_options' => false,
			) 
		);
		Census\on_capabilities_meta( 1, 5, 'nickname', array( 'manage_options' => true ) );
		$this->assertSame( 0, $this->writes_of( Census\GENERATION_OPTION ) );

		Census\on_capabilities_meta(
			1,
			5,
			'wp_3_capabilities',
			array(
				'subscriber'     => true,
				'manage_options' => true,
			) 
		);
		$this->assertSame( 1, $this->writes_of( Census\GENERATION_OPTION ) );
	}

	/**
	 * Verify 0.14.0 r2 V2-03. WordPress takes roles from a capabilities row's keys whatever the value
	 * (WP_User::get_role_caps()) and grants a capability on `! empty()` (WP_User::has_cap()). Red on 50b3319: only
	 * `=> true` bumped, so a row written with `1`, `'1'` or `false` left the snapshot current.
	 *
	 * @dataProvider capabilities_rows_that_bump
	 */
	public function test_a_capabilities_row_bumps_as_wordpress_reads_it( array $row ): void {
		$GLOBALS['__wp_roles']['shop_manager'] = array( 'manage_options' => true );

		Census\on_capabilities_meta( 1, 5, 'wp_3_capabilities', $row );

		$this->assertSame( 1, $this->writes_of( Census\GENERATION_OPTION ) );
	}

	/** @return array<string, array{0: array}> */
	public static function capabilities_rows_that_bump(): array {
		return array(
			'administrator => true'             => array( array( 'administrator' => true ) ),
			'administrator => 1'                => array( array( 'administrator' => 1 ) ),
			"administrator => '1'"              => array( array( 'administrator' => '1' ) ),
			'administrator => false (core: held)' => array( array( 'administrator' => false ) ),
			'administrator => 0 (core: held)'   => array( array( 'administrator' => 0 ) ),
			'custom admin-level role => 1'      => array( array( 'shop_manager' => 1 ) ),
			'manage_options => 1'               => array( array( 'subscriber' => true, 'manage_options' => 1 ) ),
			"manage_options => '1'"             => array( array( 'subscriber' => true, 'manage_options' => '1' ) ),
		);
	}

	/** A capability stored empty is not granted (WP_User::has_cap()), and a role that is not administrator-level never bumps. */
	public function test_a_capabilities_row_that_grants_nothing_administrator_level_does_not_bump(): void {
		foreach ( array( array( 'manage_options' => 0 ), array( 'manage_options' => '0' ), array( 'manage_options' => '' ), array( 'manage_options' => null ), array( 'editor' => 1 ), array( 'subscriber' => true ) ) as $row ) {
			Census\on_capabilities_meta( 1, 5, 'wp_3_capabilities', $row );
		}

		$this->assertSame( 0, $this->writes_of( Census\GENERATION_OPTION ) );
	}

	/**
	 * Verify 0.14.0 r2 V2-03 and r3 V3-01: the confirm reads a row by core's rule, as sign-in does: a role key
	 * whatever its value, a capability when its value is not empty. Red on 50b3319 for `=> 1` and `=> '1'`, and on
	 * bc49a42 for a role stored empty.
	 */
	public function test_the_confirm_reads_a_row_as_core_does(): void {
		foreach ( array( 1, '1', true, false, 0, '0', '', null ) as $value ) {
			$this->assertTrue( Census\confirms_admin_level( array( 'wp_capabilities' => array( 'administrator' => $value ) ), array( 'administrator' ), array( 'wp_capabilities' ) ), var_export( $value, true ) . ' role' );
		}

		foreach ( array( 1, '1', true ) as $value ) {
			$this->assertTrue( Census\confirms_admin_level( array( 'wp_capabilities' => array( 'subscriber' => true, 'manage_options' => $value ) ), array( 'administrator' ), array( 'wp_capabilities' ) ), var_export( $value, true ) . ' capability' );
		}

		foreach ( array( false, 0, '0', '', null ) as $value ) {
			$this->assertFalse( Census\confirms_admin_level( array( 'wp_capabilities' => array( 'manage_options' => $value ) ), array( 'administrator' ), array( 'wp_capabilities' ) ), var_export( $value, true ) . ' capability' );
		}
	}

	public function test_the_hooks_are_registered_and_filtered(): void {
		\WPVIP\SSO\bootstrap();

		foreach ( array( 'set_user_role', 'add_user_role', 'remove_user_role', 'add_user_to_blog', 'added_user_meta', 'updated_user_meta', 'remove_user_from_blog', 'granted_super_admin', 'revoked_super_admin', 'deleted_user', 'wp_initialize_site', 'wp_delete_site', Census\JOB_HOOK ) as $hook ) {
			$this->assertNotEmpty( $GLOBALS['__wp_filters'][ $hook ] ?? array(), "$hook is listened to" );
		}

		do_action( 'set_user_role', 9, 'subscriber', array() );
		do_action( 'added_user_meta', 1, 9, 'wp_capabilities', array( 'subscriber' => true ) );
		$this->assertSame( '', Census\generation(), 'filtered: nothing administrator-level changed' );

		foreach ( array( array( 'set_user_role', 9, 'administrator', array( 'subscriber' ) ), array( 'granted_super_admin', 9 ), array( 'wp_initialize_site', (object) array() ), array( 'deleted_user', 9, null ), array( 'remove_user_from_blog', 9, 3, 0 ) ) as $call ) {
			$before = Census\generation();
			do_action( ...$call );
			$this->assertNotSame( $before, Census\generation(), $call[0] . ' bumps' );
		}
	}

	public function test_binding_an_administrator_bumps_and_binding_a_subscriber_created_at_sign_in_does_not(): void {
		$this->account( 20, array( 1 => array( 'subscriber' => true ) ) );
		$this->account( 21, array( 1 => array( 'administrator' => true ) ) );

		$this->assertTrue( write_binding( 20, name_id_hash( 'sub-20', self::PERSISTENT ), 'created' ) );
		$this->assertSame( 0, $this->writes_of( Census\GENERATION_OPTION ), 'a just-in-time subscriber writes no token' );
		$this->assertArrayNotHasKey( Census\JOB_HOOK, $GLOBALS['__wp_cron'] );

		$this->assertTrue( write_binding( 21, name_id_hash( 'admin-21', self::PERSISTENT ), 'operator' ) );
		$this->assertSame( 1, $this->writes_of( Census\GENERATION_OPTION ), 'an administrator bound: the count changed' );
		$this->assertArrayHasKey( Census\JOB_HOOK, $GLOBALS['__wp_cron'] );

		$this->assertTrue( \WPVIP\SSO\Identity\clear_binding( 21 ) );
		$this->assertSame( 2, $this->writes_of( Census\GENERATION_OPTION ), 'and unbound' );

		\WPVIP\SSO\Identity\approve_next_sign_in( 21, 15 );
		$this->assertSame( 3, $this->writes_of( Census\GENERATION_OPTION ), 'and approved' );
	}

	public function test_per_site_mode_keeps_the_snapshot_on_the_site_and_one_token_for_the_network(): void {
		$GLOBALS['__wp_is_multisite'] = true;
		$GLOBALS['__wp_sites']        = array( 1, 2, 3 );
		$GLOBALS['__wp_current_blog'] = 3;
		$this->account( 30, array( 3 => array( 'administrator' => true ) ) );
		$this->account( 31, array( 2 => array( 'administrator' => true ) ) );

		$this->run_job_to_the_end();

		$snapshot = Census\snapshot();
		$this->assertSame( 'site', $snapshot['scope'] );
		$this->assertSame( 1, $snapshot['total'], "this site's administrators only" );
		$this->assertArrayHasKey( Census\SNAPSHOT_OPTION, $GLOBALS['__wp_options'], 'an option of the site' );
		$this->assertArrayNotHasKey( Census\SNAPSHOT_OPTION, $GLOBALS['__wp_site_options'] );

		$GLOBALS['__wp_current_blog'] = 2;
		Census\bump(); // a change on another site
		$GLOBALS['__wp_current_blog'] = 3;

		$this->assertArrayHasKey( Census\GENERATION_OPTION, $GLOBALS['__wp_site_options'], 'the token is network-wide' );
		$this->assertTrue( Census\is_stale( Census\snapshot() ), 'every site goes stale together' );
	}

	// ---- concurrency ----

	/**
	 * Red on f055f10 (verify 0.14.0 r1 V1-06): a bump during a count threw the
	 * count away. Now it finishes under the token it began with, its snapshot
	 * is stale on arrival (the new numbers, flagged as out of date), and
	 * exactly one more run is booked, which counts under the new token.
	 */
	public function test_a_bump_during_a_job_leaves_the_snapshot_stale_and_books_exactly_one_more_run(): void {
		$this->account( 1, array( 1 => array( 'administrator' => true ) ) );
		$this->run_job_to_the_end();

		$GLOBALS['__wp_user_meta'][2]['wp_capabilities'] = array( 'administrator' => true );
		$this->account( 2, array( 1 => array( 'administrator' => true ) ) );
		Census\bump();
		unset( $GLOBALS['__wp_cron'][ Census\JOB_HOOK ] );
		$counted_under = Census\generation();

		$GLOBALS['wpdb']->interleave( 'meta:read:' . NAME_ID_META_KEY, static fn() => Census\bump() );
		$GLOBALS['__wp_write_calls'] = array();

		Census\run_job( Census\CENSUS_JOB_SECONDS );

		$this->assertSame( array(), $GLOBALS['wpdb']->points, 'the bump landed mid-run' );
		$arrived = Census\snapshot();
		$this->assertSame( 2, $arrived['total'], 'the count is kept, not discarded' );
		$this->assertSame( $counted_under, $arrived['generation'], 'written under the token it began with' );
		$this->assertTrue( Census\is_stale( $arrived ), 'stale on arrival: shown with "Updating."' );
		$this->assertSame( 1, count( array_keys( $GLOBALS['__wp_write_calls'], 'wp_schedule_single_event', true ) ), 'one more run, booked once' );

		$this->run_job_to_the_end();
		$this->assertSame( 2, Census\snapshot()['total'] );
		$this->assertFalse( Census\is_stale( Census\snapshot() ) );
	}

	/**
	 * Red on f055f10 (V1-06): every bump sent a multi-run count back to the
	 * main site, so a network that changes more often than a full count takes
	 * never got a complete snapshot. A bump before every run here: the count
	 * keeps its cursor and finishes in the runs a quiet network needs.
	 */
	public function test_a_count_finishes_under_sustained_bumps(): void {
		$this->seed_450_sites();
		$examined = array();

		for ( $runs = 1; $runs <= 5; $runs++ ) {
			Census\bump();
			unset( $GLOBALS['__wp_cron'][ Census\JOB_HOOK ] );
			Census\run_job( 0.0 );

			$progress   = Census\load_progress();
			$examined[] = null === $progress ? 'done' : $progress['sites_examined'];
		}

		$this->assertSame( array( 1, 201, 401, 450, 'done' ), $examined, 'the cursor moves on through every bump; it never goes back to the main site' );

		$snapshot = Census\snapshot();
		$this->assertTrue( $snapshot['complete'] );
		$this->assertSame( 4, $snapshot['total'], 'the whole network, counted once' );
		$this->assertTrue( Census\is_stale( $snapshot ), 'stale on arrival: tokens moved during the count' );
		$this->assertArrayHasKey( Census\JOB_HOOK, $GLOBALS['__wp_cron'], 'one more run is booked' );
	}

	/**
	 * Red on f055f10 (V1-06): a second runner took over a run in progress, and
	 * the first one's work was thrown away. A second runner that finds a live
	 * claim now leaves it: it runs no statement, keeps the claim, and books a
	 * run only for when the claim lapses. The first run writes.
	 */
	public function test_two_jobs_at_once_write_the_snapshot_once(): void {
		$this->account( 1, array( 1 => array( 'administrator' => true ) ) );
		$seen = array();

		$GLOBALS['wpdb']->interleave(
			'meta:read:' . NAME_ID_META_KEY,
			function () use ( &$seen ) {
				$claim      = Census\load_progress()['run'];
				$statements = count( $this->role_holder_statements() );
				Census\run_job( Census\CENSUS_JOB_SECONDS );
				$seen = array( $claim, Census\load_progress()['run'], $statements, count( $this->role_holder_statements() ) );
			}
		);

		Census\run_job( Census\CENSUS_JOB_SECONDS );

		$this->assertSame( array(), $GLOBALS['wpdb']->points, 'the second job did run inside the first' );
		$this->assertSame( $seen[0], $seen[1], 'the second runner did not take over the live claim' );
		$this->assertSame( $seen[2], $seen[3], 'and ran no statement' );
		$this->assertSame( 1, $this->writes_of( Census\SNAPSHOT_OPTION ), 'the first run writes' );
		$this->assertSame( 1, Census\snapshot()['total'] );
		$this->assertNull( Census\load_progress() );
		$this->assertGreaterThan( time(), $GLOBALS['__wp_cron'][ Census\JOB_HOOK ], 'the second runner booked a run for when the claim lapses, not now' );
	}

	public function test_a_lapsed_claim_is_taken_over_and_its_cursor_kept(): void {
		$this->seed_450_sites();
		Census\run_job( 0.0 );
		Census\run_job( 0.0 );

		$progress                = Census\load_progress();
		$progress['run']         = 'deadbeefdeadbeef';
		$progress['claim_until'] = time() - 1;
		Census\save_progress( $progress );

		Census\run_job( 0.0 );

		$this->assertSame( 401, Census\load_progress()['sites_examined'], 'a run whose holder died is continued, not restarted' );
		$this->assertSame( '', Census\load_progress()['run'], 'and the claim is released at the end of the run' );
	}

	public function test_a_job_with_a_current_snapshot_and_no_progress_counts_nothing(): void {
		$this->account( 1, array( 1 => array( 'administrator' => true ) ) );
		$this->run_job_to_the_end();
		$GLOBALS['wpdb']->reset();
		$GLOBALS['__wp_option_writes'] = array();

		Census\run_job( Census\CENSUS_JOB_SECONDS );

		$this->assertSame( array(), $this->role_holder_statements(), 'a redundant run (a lapsed-claim booking) costs no count' );
		$this->assertSame( array(), $GLOBALS['__wp_option_writes'] );
	}

	// ---- the generation token and core's notoptions race (V1-05) ----

	/**
	 * Red on f055f10 (verify 0.14.0 r1 V1-05, the P1-C wedge). The race shape:
	 * the token's row and its cache entry hold it, but the network `notoptions`
	 * entry lists it, written back stale by a request that read the list before
	 * the first bump dropped the name and missed another option after it. Core
	 * then answers "absent": the token read as '', the snapshot counted under
	 * '' read as current (no "Updating."), and the next bump took core's add
	 * path and inserted a second row.
	 */
	public function test_a_token_hidden_by_a_stale_notoptions_entry_is_still_read_and_updated_in_place(): void {
		$this->network( 2 );
		$this->account( 1, array( 1 => array( 'administrator' => true ) ) );
		$this->run_job_to_the_end();
		$GLOBALS['__wp_site_option_inserts'] = array();

		$before = Census\generation();
		$GLOBALS['__wp_object_cache'][0]['site-options']['1:notoptions'] = array(
			Census\GENERATION_OPTION => true,
			'some_other_option'       => true,
		);
		$GLOBALS['__wp_cache_global_groups']['site-options'] = true;

		$this->assertSame( $before, Census\generation(), 'the token is read although notoptions lists it' );
		$this->assertFalse( Census\is_stale( Census\snapshot() ) );
		$this->assertSame( array( 'some_other_option' => true ), $GLOBALS['__wp_object_cache'][0]['site-options']['1:notoptions'], 'only the census name is dropped from the list' );

		$GLOBALS['__wp_object_cache'][0]['site-options']['1:notoptions'][ Census\GENERATION_OPTION ] = true;
		Census\bump();

		$this->assertSame( array(), $GLOBALS['__wp_site_option_inserts'], 'the bump updates the row it has; no second row' );
		$this->assertNotSame( $before, Census\generation() );
		$this->assertTrue( Census\is_stale( Census\snapshot() ), 'the bump is seen: "Updating."' );

		unset( $GLOBALS['__wp_cache_global_groups']['site-options'] );
	}

	public function test_a_token_that_reads_as_absent_never_vouches_for_a_snapshot_and_the_job_writes_one(): void {
		$this->account( 1, array( 1 => array( 'administrator' => true ) ) );
		$GLOBALS['__wp_options'][ Census\SNAPSHOT_OPTION ] = array(
			'v'              => 1,
			'unbound'        => 1,
			'total'          => 1,
			'scope'          => 'site',
			'sites_examined' => 1,
			'sites_total'    => 1,
			'complete'       => true,
			'more'           => false,
			'read_error'     => '',
			'computed_at'    => time(),
			'generation'     => '',
		);

		$this->assertSame( '', Census\generation() );
		$this->assertTrue( Census\is_stale( Census\snapshot() ), 'a snapshot under no token is not current' );
		$this->assertTrue( Census\needs_recount( Census\snapshot() ) );

		$this->assertSame( 1, $this->run_job_to_the_end( Census\CENSUS_JOB_SECONDS ), 'the job does not wedge: one run' );
		$this->assertMatchesRegularExpression( '/\A[0-9a-f]{32}\z/', Census\generation(), 'the first run writes a token' );
		$this->assertSame( Census\generation(), Census\snapshot()['generation'] );
		$this->assertFalse( Census\is_stale( Census\snapshot() ) );
		$this->assertSame( 1, $this->writes_of( Census\GENERATION_OPTION ), 'one token write' );
	}

	public function test_without_a_persistent_cache_the_notoptions_entry_is_not_read(): void {
		$GLOBALS['__wp_cache_persistent'] = false;
		$GLOBALS['__wp_cache_gets']       = array();

		Census\generation();
		Census\bump();

		$this->assertSame( array(), array_filter( $GLOBALS['__wp_cache_gets'], static fn( $get ) => str_ends_with( (string) $get[2], 'notoptions' ) ), 'per request only: it cannot be stale' );
	}

	// ---- a failed read ----

	public function test_a_missing_meta_key_index_is_a_permanent_failure_and_the_snapshot_says_so(): void {
		$this->network( 3 );
		$this->account( 1, array( 1 => array( 'administrator' => true ) ) );
		$GLOBALS['wpdb']->usermeta_meta_key_index = false;

		$census = Census\count_live();
		$this->assertSame( 'permanent', $census['accounts']['read_error'] );
		$this->assertFalse( $census['accounts']['complete'] );
		$this->assertTrue( $census['accounts']['truncated'], 'never a clean zero' );

		$this->run_job_to_the_end();
		$snapshot = Census\snapshot();
		$this->assertSame( 'permanent', $snapshot['read_error'] );
		$this->assertFalse( $snapshot['complete'] );
		$this->assertTrue( Census\is_stale( $snapshot ), 'counted again when the screen is next viewed' );
		$this->assertArrayNotHasKey( Census\JOB_HOOK, $GLOBALS['__wp_cron'], 'the job does not book itself in a loop on a failing read' );
	}

	public function test_any_other_failed_read_is_transient(): void {
		$GLOBALS['wpdb']->set_mode( 'query_failed' );

		$this->assertSame( 'transient', Census\count_live()['accounts']['read_error'] );
		$this->assertSame( 'transient', Census\read_error_kind( 'Lost connection to MySQL server during query' ) );
		$this->assertSame( 'permanent', Census\read_error_kind( "Key 'meta_key' doesn't exist in table 'wp_usermeta'" ) );
	}
}
