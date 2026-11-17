<?php
/**
 * PA-vip-sso-126 (0.11.0): replay claims are rows in the plugin's replay
 * table, decided by one `INSERT IGNORE` (Store\claim()), and fail closed.
 *
 * Supersedes PA-vip-sso-040's tests of the add_option() claim and its
 * affected-row capture: the decision is the store's CLAIMED / DUPLICATE /
 * UNAVAILABLE, a duplicate reports 0 on every connection flag, and anything
 * that is not exactly 1 or 0 refuses instead of degrading open (I-3).
 *
 * The `$wpdb` stand-in is tests/shims/wpdb-store.php: a table with a
 * unique key behind the real Store functions (src/store.php, PA-vip-sso-124;
 * its own tests are StoreTest). What this file pins is the CALLERS: which
 * kind and retention each claim uses, that every claim kind refuses a
 * replay and an unavailable store the same way, and that the old machinery
 * is gone.
 */

use PHPUnit\Framework\TestCase;

use function WPVIP\SSO\Preflight\check_replay_store;
use function WPVIP\SSO\Security\claim_replay;
use function WPVIP\SSO\Security\is_outgoing_logout_request;
use function WPVIP\SSO\Security\is_replayed_assertion;
use function WPVIP\SSO\Security\is_replayed_logout_request;
use function WPVIP\SSO\Security\is_replayed_logout_response;
use function WPVIP\SSO\Security\outgoing_logout_request_user;
use function WPVIP\SSO\Security\record_outgoing_logout_request;
use function WPVIP\SSO\Store\install as install_store;
use function WPVIP\SSO\Store\replay_key;

use const WPVIP\SSO\Security\REPLAY_MARGIN;
use const WPVIP\SSO\Security\SLO_OUTGOING_TTL;
use const WPVIP\SSO\Security\SOAP_LOGOUT_REPLAY_TTL;
use const WPVIP\SSO\Security\SIGN_IN_REQUEST_TTL;
use const WPVIP\SSO\Store\INSTALL_HOOK;
use const WPVIP\SSO\Store\KIND_ASSERTION;
use const WPVIP\SSO\Store\KIND_LOGOUT_REQUEST;
use const WPVIP\SSO\Store\KIND_LOGOUT_RESPONSE;
use const WPVIP\SSO\Store\KIND_SELF_TEST;
use const WPVIP\SSO\Store\KIND_SIGN_IN_ANSWER;
use const WPVIP\SSO\Store\SELF_TEST_OPTION;

class ReplayClaimTest extends TestCase {

	protected function setUp(): void {
		$GLOBALS['wpdb']->reset();
		$GLOBALS['__wp_site_transients'] = [];
		$GLOBALS['__wp_option_rows']     = [];
		$GLOBALS['__wp_options']         = [];
		$GLOBALS['__wp_site_options']    = [];
		$GLOBALS['__wp_notoptions']      = [];
		$GLOBALS['__wp_cron']            = [];
		$GLOBALS['__wp_cron_blog']       = [];
		$GLOBALS['__wp_is_multisite']    = false;
		$GLOBALS['__wp_current_blog']    = 1;
		$GLOBALS['__wp_blog_stack']      = [];
		$GLOBALS['__wp_switch_count']    = 0;
	}

	protected function tearDown(): void {
		$this->setUp();
	}

	private static function id(): string {
		return '_claim-' . bin2hex( random_bytes( 6 ) );
	}

	/**
	 * Every replay claim: [ claim, kind, retention in seconds from now ].
	 * `claim( $id )` is true when the call won the claim.
	 */
	public static function claims(): array {
		return [
			'assertion'        => [ fn( $id ) => ! is_replayed_assertion( $id, time() + 300 ), KIND_ASSERTION, 300 + REPLAY_MARGIN ],
			'logout request'   => [ fn( $id ) => ! is_replayed_logout_request( $id, time() + 300 ), KIND_LOGOUT_REQUEST, 300 + REPLAY_MARGIN ],
			'unbounded logout' => [ fn( $id ) => ! is_replayed_logout_request( $id, 0 ), KIND_LOGOUT_REQUEST, SOAP_LOGOUT_REPLAY_TTL ],
			'logout response'  => [ fn( $id ) => ! is_replayed_logout_response( $id ), KIND_LOGOUT_RESPONSE, SLO_OUTGOING_TTL + REPLAY_MARGIN ],
			'sign-in answer'   => [ fn( $id ) => claim_replay( KIND_SIGN_IN_ANSWER, $id, time() + SIGN_IN_REQUEST_TTL ), KIND_SIGN_IN_ANSWER, SIGN_IN_REQUEST_TTL ],
		];
	}

	// --- A claim is won once ----------------------------------------------

	/** @dataProvider claims */
	public function test_a_claim_is_won_once_and_refused_after( callable $claim, int $kind, int $retention ): void {
		$id = self::id();

		$this->assertTrue( $claim( $id ), 'the first claim wins' );
		$this->assertFalse( $claim( $id ), 'the same ID again is a replay' );
		$this->assertTrue( $claim( self::id() ), 'a different ID is unaffected' );
	}

	/** @dataProvider claims */
	public function test_a_claim_is_one_row_of_its_kind_with_its_retention( callable $claim, int $kind, int $retention ): void {
		$id = self::id();

		$claim( $id );
		$claim( $id );

		$this->assertCount( 1, $GLOBALS['wpdb']->replay_rows(), 'one row; the duplicate wrote nothing' );
		$row = $GLOBALS['wpdb']->replay_row( $kind, $id );
		$this->assertNotNull( $row, 'under the hash of this kind and ID' );
		$this->assertSame( $kind, $row[0] );
		$this->assertEqualsWithDelta( time() + $retention, $row[1], 2, 'kept as long as the claim can still matter' );
	}

	public function test_the_kinds_do_not_collide(): void {
		$id = self::id();

		$this->assertFalse( is_replayed_assertion( $id, time() + 300 ) );
		$this->assertFalse( is_replayed_logout_request( $id, time() + 300 ), 'a LogoutRequest with an assertion\'s ID is not a replay' );
		$this->assertFalse( is_replayed_logout_response( $id ), 'nor is a LogoutResponse answering a request of that ID' );
		$this->assertTrue( claim_replay( KIND_SIGN_IN_ANSWER, $id, time() + 600 ), 'nor a sign-in answer' );
		$this->assertCount( 4, $GLOBALS['wpdb']->replay_rows() );
	}

	/** @dataProvider claims */
	public function test_a_claim_writes_no_option_row_and_switches_no_site( callable $claim ): void {
		$GLOBALS['__wp_is_multisite'] = true;
		$GLOBALS['__wp_current_blog'] = 3;
		$GLOBALS['__wp_write_calls']  = [];

		$this->assertTrue( $claim( self::id() ) );

		$this->assertSame( [], $GLOBALS['__wp_option_rows'], 'no add_option() claim row (zero _transient_vip_sso_seen_ rows)' );
		$this->assertSame( [], $GLOBALS['__wp_write_calls'], 'nothing written but the table, and on a sub-site nothing scheduled' );
		$this->assertSame( 0, $GLOBALS['__wp_switch_count'], 'the table is network-wide: no switch_to_blog() pair on a sub-site' );
		$this->assertSame( 3, $GLOBALS['__wp_current_blog'] );
		$this->assertSame( [], $GLOBALS['__wp_cron'], 'a sub-site claim schedules nothing' );
	}

	public function test_a_response_claimed_on_one_site_is_a_replay_on_every_other(): void {
		$GLOBALS['__wp_is_multisite'] = true;
		$id                           = self::id();

		$GLOBALS['__wp_current_blog'] = 3;
		$this->assertFalse( is_replayed_assertion( $id, time() + 300 ) );

		$GLOBALS['__wp_current_blog'] = 7;
		$this->assertTrue( is_replayed_assertion( $id, time() + 300 ) );
	}

	public function test_empty_ids_fail_closed_and_write_nothing(): void {
		$this->assertTrue( is_replayed_assertion( '', time() + 300 ) );
		$this->assertTrue( is_replayed_logout_request( '', time() + 300 ) );
		$this->assertTrue( is_replayed_logout_response( '' ) );
		$this->assertSame( [], $GLOBALS['wpdb']->queries, 'refused before any query' );
	}

	public function test_an_unbounded_assertion_fails_closed_without_a_claim(): void {
		$this->assertTrue( is_replayed_assertion( self::id(), 0 ) );
		$this->assertSame( [], $GLOBALS['wpdb']->queries );
	}

	// --- Concurrency -------------------------------------------------------

	/** @dataProvider claims */
	public function test_of_two_copies_racing_for_one_key_exactly_one_wins( callable $claim, int $kind ): void {
		$id    = self::id();
		$wpdb  = $GLOBALS['wpdb'];
		$other = null;

		// The competing copy gets its INSERT in just before ours is applied:
		// the database, not a read before it, decides who is first.
		$wpdb->before_insert = function () use ( $wpdb, $kind, $id, &$other ) {
			$wpdb->before_insert = null;
			$wpdb->seed_replay( $kind, $id, time() + 600 );
			$other = true;
		};

		$this->assertFalse( $claim( $id ), 'the copy that lost the INSERT is refused' );
		$this->assertTrue( $other );
		$this->assertCount( 1, $wpdb->replay_rows() );
	}

	// --- Fail closed -------------------------------------------------------

	public static function failures(): array {
		return [
			'table missing'         => [ 'table_missing', 'table_missing' ],
			'query failed'          => [ 'query_failed', 'query_failed' ],
			'a result that is true' => [ 'non_int', 'query_failed' ],
			'a count of 2'          => [ 'odd_count', 'query_failed' ],
		];
	}

	/** @dataProvider failures */
	public function test_every_claim_kind_refuses_when_the_store_cannot_say( string $mode ): void {
		$GLOBALS['wpdb']->set_mode( $mode );
		$previous              = ini_set( 'error_log', '/dev/null' ); // The audit line has its own test.

		try {
			foreach ( self::claims() as $label => [ $claim ] ) {
				$this->assertFalse( $claim( self::id() ), "$label: not won while the store is unavailable" );
			}
		} finally {
			ini_set( 'error_log', (string) $previous );
		}

		$this->assertSame( [], $GLOBALS['wpdb']->replay_rows() );
	}

	/** @dataProvider failures */
	public function test_the_filter_refuses_a_response_the_store_cannot_vouch_for_exactly_like_a_replay( string $mode ): void {
		$GLOBALS['wpdb']->set_mode( $mode );
		$previous              = ini_set( 'error_log', '/dev/null' );

		try {
			$this->assertTrue( is_replayed_assertion( self::id(), time() + 300 ), 'is_replayed_assertion() is true: reject_replayed_assertion() dies with the replay\'s 403 and text' );
			$this->assertTrue( is_replayed_logout_request( self::id(), time() + 300 ) );
			$this->assertTrue( is_replayed_logout_response( self::id() ) );
		} finally {
			ini_set( 'error_log', (string) $previous );
		}
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_an_unavailable_store_writes_one_audit_line_per_request_with_its_reason(): void {
		$GLOBALS['wpdb']->set_mode( 'query_failed' );
		$log                   = tempnam( sys_get_temp_dir(), 'vip-sso-126' );
		$previous              = ini_set( 'error_log', $log );

		try {
			is_replayed_assertion( self::id(), time() + 300 );
			is_replayed_logout_request( self::id(), time() + 300 );
			is_replayed_logout_response( self::id() );
			claim_replay( KIND_SIGN_IN_ANSWER, self::id(), time() + 600 );
		} finally {
			ini_set( 'error_log', (string) $previous );
		}

		$lines = array_values( preg_grep( '/replay_store_unavailable/', file( $log ) ) );
		unlink( $log );

		$this->assertCount( 1, $lines, 'one line for the request, not one per claim' );
		$this->assertStringContainsString( '{"event":"replay_store_unavailable","reason":"query_failed"}', $lines[0] );
		$this->assertArrayNotHasKey( INSTALL_HOOK, $GLOBALS['__wp_cron'], 'a failed query is not a missing table: nothing to install' );
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_a_missing_table_asks_for_the_install_out_of_band_and_installs_nothing(): void {
		$GLOBALS['wpdb']->set_mode( 'table_missing' );
		$log                   = tempnam( sys_get_temp_dir(), 'vip-sso-126' );
		$previous              = ini_set( 'error_log', $log );

		try {
			is_replayed_assertion( self::id(), time() + 300 );
		} finally {
			ini_set( 'error_log', (string) $previous );
		}

		$contents = (string) file_get_contents( $log );
		unlink( $log );

		$this->assertStringContainsString( '{"event":"replay_store_unavailable","reason":"table_missing"}', $contents );
		$this->assertArrayHasKey( INSTALL_HOOK, $GLOBALS['__wp_cron'], 'a due-now single event heals it within a cron cycle' );
		$this->assertEqualsWithDelta( time(), $GLOBALS['__wp_cron'][ INSTALL_HOOK ], 2 );
		foreach ( $GLOBALS['wpdb']->queries as $sql ) {
			$this->assertDoesNotMatchRegularExpression( '/\A\s*(CREATE|ALTER|DROP)\b/i', $sql, 'no DDL from a request' );
		}
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_a_won_claim_and_a_replay_write_no_unavailable_line(): void {
		$log      = tempnam( sys_get_temp_dir(), 'vip-sso-126' );
		$previous = ini_set( 'error_log', $log );
		$id       = self::id();

		try {
			is_replayed_assertion( $id, time() + 300 );
			is_replayed_assertion( $id, time() + 300 );
		} finally {
			ini_set( 'error_log', (string) $previous );
		}

		$contents = (string) file_get_contents( $log );
		unlink( $log );

		$this->assertStringNotContainsString( 'replay_store_unavailable', $contents );
		$this->assertStringNotContainsString( 'replay_store_degraded', $contents );
	}

	// --- The old machinery is gone ----------------------------------------

	public function test_the_add_option_claim_machinery_is_deleted(): void {
		foreach ( [ 'add_replay_row', 'get_replay_row', 'claim_value', 'replay_insert_rows_affected', 'replay_store_reports_rows_affected', 'note_replay_store_degraded' ] as $function ) {
			$this->assertFalse( function_exists( 'WPVIP\\SSO\\Security\\' . $function ), "$function() is deleted" );
		}

		foreach ( [ 'REPLAY_PREFIX', 'LEGACY_REPLAY_PREFIX', 'SLO_REPLAY_PREFIX', 'SIGN_IN_ANSWERED_PREFIX' ] as $constant ) {
			$this->assertFalse( defined( 'WPVIP\\SSO\\Security\\' . $constant ), "$constant is deleted" );
		}

		$this->assertFalse( function_exists( 'WPVIP\\SSO\\Security\\put_sign_in_row' ), 'the sign-in rows use the shared record helper' );
	}

	public function test_no_legacy_transient_is_read_and_no_degraded_event_remains(): void {
		foreach ( glob( dirname( __DIR__ ) . '/src/*.php' ) as $file ) {
			$code = (string) file_get_contents( $file );

			$this->assertStringNotContainsString( 'vip_saml_seen_', $code, basename( $file ) . ' reads the old site-transient store' );
			$this->assertStringNotContainsString( 'replay_store_degraded', $code, basename( $file ) );
			$this->assertStringNotContainsString( 'rows_affected', 'store.php' === basename( $file ) ? '' : $code, basename( $file ) . ' reads an affected-row count (only the store does)' );
		}
	}

	public function test_an_old_site_transient_is_not_consulted(): void {
		$id = self::id();
		set_site_transient( 'vip_saml_seen_' . md5( $id ), 1, 300 );

		$this->assertFalse( is_replayed_assertion( $id, time() + 300 ), 'all-new installs: nothing reads the 0.5 store' );
	}

	// --- Preflight: replay_store -------------------------------------------

	public function test_preflight_passes_when_both_tables_are_there(): void {
		$GLOBALS['wpdb']->seed_replay( KIND_ASSERTION, self::id(), time() + 100 );
		$GLOBALS['__wp_write_calls'] = [];

		$check = check_replay_store();

		$this->assertSame( 'replay_store', $check['id'] );
		$this->assertSame( 'pass', $check['status'] );
		$this->assertSame( [ 'installed', 'oldest_expires_at', 'reason' ], array_keys( $check['detail'] ) );
		$this->assertTrue( $check['detail']['installed'] );
		$this->assertSame( [], $GLOBALS['__wp_write_calls'], 'reads; installs and claims nothing' );
		$this->assertCount( 1, $GLOBALS['wpdb']->queries, 'Store\\status() is one statement on the healthy path (PA-vip-sso-130, plan 5.1)' );
		$this->assertSame( [], $GLOBALS['wpdb']->replay_rows( KIND_SELF_TEST ), 'no self-test row: that runs in install(), never in preflight' );
	}

	public function test_preflight_passes_on_an_empty_table(): void {
		$check = check_replay_store();

		$this->assertSame( 'pass', $check['status'] );
		$this->assertNull( $check['detail']['oldest_expires_at'] );
	}

	public function test_preflight_warns_when_the_purge_is_not_running(): void {
		$GLOBALS['wpdb']->seed_replay( KIND_ASSERTION, self::id(), time() - 2 * DAY_IN_SECONDS );

		$check = check_replay_store();

		$this->assertSame( 'warn', $check['status'] );
		$this->assertStringContainsString( 'hourly purge is not running', $check['message'] );
		$this->assertTrue( $check['detail']['installed'] );
	}

	public function test_preflight_does_not_warn_for_a_claim_that_expired_an_hour_ago(): void {
		$GLOBALS['wpdb']->seed_replay( KIND_ASSERTION, self::id(), time() - 3600 );

		$this->assertSame( 'pass', check_replay_store()['status'], 'the purge runs hourly; a fresh expiry is normal' );
	}

	public function test_preflight_fails_while_a_table_is_missing(): void {
		$GLOBALS['wpdb']->set_mode( 'table_missing' );

		$check = check_replay_store();

		$this->assertSame( 'fail', $check['status'] );
		$this->assertFalse( $check['detail']['installed'] );
		$this->assertSame( 'table_missing', $check['detail']['reason'] );
		$this->assertStringContainsString( 'install-tables', $check['message'] );
		$this->assertCount( 2, $GLOBALS['wpdb']->queries, 'the failure path adds SHOW TABLES, until one is missing, to name the reason' );
	}

	public function test_preflight_fails_when_the_installer_self_test_failed(): void {
		$GLOBALS['wpdb']->duplicate_reports_one = true;
		$this->assertSame( 'self_test_failed', install_store()['reason'], 'the installer records the failure' );
		$GLOBALS['wpdb']->duplicate_reports_one = false;
		$GLOBALS['wpdb']->queries               = [];

		$check = check_replay_store();

		$this->assertSame( 'fail', $check['status'] );
		$this->assertFalse( $check['detail']['installed'] );
		$this->assertSame( 'self_test_failed', $check['detail']['reason'] );
		$this->assertStringContainsString( 'self-test failed', $check['message'] );
		$this->assertStringContainsString( 'install-tables --force', $check['message'] );
		$this->assertCount( 1, $GLOBALS['wpdb']->queries, 'the recorded result is an option read, not a query' );
	}

	public function test_preflight_passes_again_once_the_self_test_has_passed(): void {
		$GLOBALS['__wp_site_options'][ SELF_TEST_OPTION ] = 'failed';
		$this->assertSame( 'fail', check_replay_store()['status'] );

		$this->assertTrue( install_store( true )['ok'] );

		$this->assertSame( 'pass', check_replay_store()['status'], 'a later passing install clears the failure' );
	}

	public function test_preflight_fails_when_the_tables_cannot_be_queried(): void {
		$GLOBALS['wpdb']->set_mode( 'query_failed' );

		$check = check_replay_store();

		$this->assertSame( 'fail', $check['status'] );
		$this->assertSame( 'query_failed', $check['detail']['reason'] );
	}

	// --- The outgoing logout record's layout ------------------------------

	public static function outgoing_layouts(): array {
		$live = time() + 3600;
		return [
			'expiry and user'             => [ $live . ':5', 5 ],
			'a user of zero'              => [ $live . ':0', 0 ],
			'expired'                     => [ ( time() - 1 ) . ':5', 0 ],
			'expiry only'                 => [ (string) $live, 0 ],
			'a trailing token'            => [ $live . ':5:' . str_repeat( 'a1', 16 ), 0 ],
			'a user ID that is not digits' => [ $live . ':5x', 0 ],
		];
	}

	/** @dataProvider outgoing_layouts */
	public function test_the_outgoing_record_parses_only_its_own_layout( string $value, int $user ): void {
		$GLOBALS['__wp_option_rows'][1][ '_transient_vip_sso_slo_out_' . md5( '_out' ) ] = [ 'value' => $value, 'autoload' => false ];

		$this->assertSame( $user, outgoing_logout_request_user( '_out' ) );
	}

	public function test_a_new_outgoing_record_round_trips_its_user_without_a_token(): void {
		$this->assertTrue( record_outgoing_logout_request( '_out-new', 42 ) );

		$rows = $GLOBALS['__wp_option_rows'][1];
		$this->assertMatchesRegularExpression( '/\A\d+:42\z/', $rows[ '_transient_vip_sso_slo_out_' . md5( '_out-new' ) ]['value'] );
		$this->assertEqualsWithDelta( time() + SLO_OUTGOING_TTL, (int) $rows[ '_transient_timeout_vip_sso_slo_out_' . md5( '_out-new' ) ]['value'], 2 );
		$this->assertFalse( $rows[ '_transient_vip_sso_slo_out_' . md5( '_out-new' ) ]['autoload'], 'not autoloaded' );
		$this->assertSame( 42, outgoing_logout_request_user( '_out-new' ) );
		$this->assertTrue( is_outgoing_logout_request( '_out-new' ) );
		$this->assertSame( [], $GLOBALS['wpdb']->replay_rows(), 'a record is not a claim: nothing in the replay table' );
	}

	public function test_an_outgoing_record_written_again_is_overwritten_in_place(): void {
		$this->assertTrue( record_outgoing_logout_request( '_out-twice', 5 ) );
		$this->assertTrue( record_outgoing_logout_request( '_out-twice', 6 ) );

		$this->assertSame( 6, outgoing_logout_request_user( '_out-twice' ) );
	}

	// --- retention cap (red-team 0.11.0 F-07) --------------------------------

	/**
	 * The docblock of is_replayed_assertion() said retention has no upper
	 * cap. It has one, the table's unsigned 32-bit time column (2106), and
	 * past it the response is refused, not kept for less time.
	 */
	public function test_an_assertion_that_would_have_to_be_kept_past_2106_is_refused_not_stored(): void {
		$id   = self::id();
		$log  = (string) tempnam( sys_get_temp_dir(), 'vip-sso-log' );
		$prev = ini_set( 'error_log', $log );

		try {
			$this->assertTrue( is_replayed_assertion( $id, \WPVIP\SSO\Store\MAX_TIME ), 'refused like a replay' );
		} finally {
			ini_set( 'error_log', (string) $prev );
			unlink( $log );
		}

		$this->assertSame( [], $GLOBALS['wpdb']->replay_rows(), 'no shortened record is written' );
		$this->assertSame( 4294967295, \WPVIP\SSO\Store\MAX_TIME );
		$this->assertSame( '2106-02-07', gmdate( 'Y-m-d', \WPVIP\SSO\Store\MAX_TIME ) );
	}

	public function test_the_retention_docblock_states_the_cap(): void {
		$source = (string) file_get_contents( dirname( __DIR__ ) . '/src/security.php' );
		$start  = strpos( $source, ' * Record an assertion ID as consumed' );
		$end    = strpos( $source, 'function is_replayed_assertion(' );

		$this->assertIsInt( $start );
		$this->assertIsInt( $end );

		$docblock = substr( $source, $start, $end - $start );

		$this->assertStringNotContainsString( 'There is no upper cap', $docblock );
		$this->assertStringContainsString( 'Store\\MAX_TIME, 7 February 2106', $docblock );
		$this->assertStringContainsString( 'refused like a replay', $docblock );
	}
}
