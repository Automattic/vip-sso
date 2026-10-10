<?php
/**
 * PA-vip-sso-040 (0.6.0 review I-3): a replay claim is decided by the
 * INSERT's own affected-row count, never by add_option()'s return value.
 *
 * Core's add_option() inserts with ON DUPLICATE KEY UPDATE. With the
 * constant value the store used to write, a duplicate reports 0 rows on a
 * normal connection (add_option() returns false) but 1 on a connection
 * opened with CLIENT_FOUND_ROWS (add_option() returns true): a copy that got
 * past add_option()'s get_option() pre-check (a concurrent post, or a stale
 * `notoptions` entry) was accepted. Each claim now writes a value of its own,
 * so a duplicate changes the row and reports 2 on either connection, and
 * only the call that reported 1 wins.
 *
 * The `$wpdb` stand-in is tests/shims/wpdb-found-rows.php; the bootstrap's
 * add_option() models core's pre-check and the 0/1/2 counts. "Racing past
 * the pre-check" is simulated the way core sees it: the name is in this
 * request's `notoptions`, so add_option() goes straight to the INSERT.
 */

use PHPUnit\Framework\TestCase;

use function WPVIP\SSO\Preflight\check_replay_store;
use function WPVIP\SSO\Security\is_replayed_assertion;
use function WPVIP\SSO\Security\is_replayed_logout_request;
use function WPVIP\SSO\Security\outgoing_logout_request_user;
use function WPVIP\SSO\Security\record_outgoing_logout_request;

class ReplayClaimTest extends TestCase {

	protected function setUp(): void {
		$GLOBALS['__wp_site_transients'] = [];
		$GLOBALS['__wp_option_rows']     = [];
		$GLOBALS['__wp_options']         = [];
		$GLOBALS['__wp_notoptions']      = [];
		$GLOBALS['__wp_is_multisite']    = false;
		$GLOBALS['__wp_current_blog']    = 1;
		$GLOBALS['__wp_blog_stack']      = [];
		$GLOBALS['wpdb']->reset();
	}

	protected function tearDown(): void {
		$this->setUp();
	}

	private static function id(): string {
		return '_claim-' . bin2hex( random_bytes( 6 ) );
	}

	private static function seen_row( string $id ): string {
		return '_transient_vip_sso_seen_' . md5( $id );
	}

	/** A concurrent copy got past add_option()'s pre-check: core goes straight to the INSERT. */
	private static function race_past_precheck( string $name ): void {
		$GLOBALS['__wp_notoptions'][1][ $name ] = true;
	}

	/** Every replay claim, as [ claim, row name ]: true from claim() means the call won. */
	public static function claims(): array {
		return [
			'assertion'        => [ fn( $id ) => ! is_replayed_assertion( $id, time() + 300 ), fn( $id ) => '_transient_vip_sso_seen_' . md5( $id ) ],
			'logout request'   => [ fn( $id ) => ! is_replayed_logout_request( $id, time() + 300 ), fn( $id ) => '_transient_vip_sso_slo_seen_' . md5( $id ) ],
			'outgoing request' => [ fn( $id ) => record_outgoing_logout_request( $id, 5 ), fn( $id ) => '_transient_vip_sso_slo_out_' . md5( $id ) ],
		];
	}

	// --- Expected Output 1: FOUND_ROWS ------------------------------------

	/** @dataProvider claims */
	public function test_found_rows_a_copy_that_races_past_the_precheck_is_refused( callable $claim, callable $row ): void {
		$GLOBALS['wpdb']->found_rows = true;
		$id                          = self::id();

		$this->assertTrue( $claim( $id ), 'the first claim wins' );

		self::race_past_precheck( $row( $id ) );

		$this->assertFalse( $claim( $id ), 'a duplicate INSERT reporting a found row must not win (failed on 1faabda)' );
		$this->assertSame( 2, $GLOBALS['wpdb']->rows_affected, 'the duplicate changed the row: 2, not the found-rows 1' );
	}

	public function test_found_rows_a_sequential_replay_is_refused(): void {
		$GLOBALS['wpdb']->found_rows = true;
		$id                          = self::id();

		$this->assertFalse( is_replayed_assertion( $id, time() + 300 ) );
		$this->assertTrue( is_replayed_assertion( $id, time() + 300 ), 'replayed' );
	}

	// --- Expected Output 2: normal driver ---------------------------------

	/** @dataProvider claims */
	public function test_normal_driver_the_second_claim_is_refused_as_before( callable $claim, callable $row ): void {
		$id = self::id();

		$this->assertTrue( $claim( $id ) );
		$this->assertFalse( $claim( $id ), 'sequential: refused' );

		self::race_past_precheck( $row( $id ) );
		$this->assertFalse( $claim( $id ), 'racing past the pre-check: refused' );
	}

	// --- Expected Output 3: concurrent claims -----------------------------

	public static function drivers(): array {
		return [ 'normal' => [ false ], 'CLIENT_FOUND_ROWS' => [ true ] ];
	}

	/** @dataProvider drivers */
	public function test_of_two_concurrent_claims_exactly_one_wins_by_the_insert_count( bool $found_rows ): void {
		$GLOBALS['wpdb']->found_rows = $found_rows;
		$id                          = self::id();
		$name                        = self::seen_row( $id );

		// Both copies passed the pre-check before either inserted.
		self::race_past_precheck( $name );
		$first         = ! is_replayed_assertion( $id, time() + 300 );
		$first_count   = $GLOBALS['wpdb']->rows_affected;
		$first_value   = $GLOBALS['__wp_option_rows'][1][ $name ]['value'];
		self::race_past_precheck( $name );
		$second        = ! is_replayed_assertion( $id, time() + 300 );
		$second_count  = $GLOBALS['wpdb']->rows_affected;
		$stored        = $GLOBALS['__wp_option_rows'][1][ $name ]['value'];

		$this->assertSame( [ true, false ], [ $first, $second ], 'exactly one wins' );
		$this->assertSame( [ 1, 2 ], [ $first_count, $second_count ], 'the winner inserted (1); the duplicate changed the row (2)' );
		$this->assertMatchesRegularExpression( '/\A1:[a-f0-9]{32}\z/', $first_value );
		$this->assertMatchesRegularExpression( '/\A1:[a-f0-9]{32}\z/', $stored );
		$this->assertNotSame( $first_value, $stored, 'the stored value is the loser\'s; nothing reads it for the decision' );
	}

	public function test_claim_values_are_unique_per_claim(): void {
		$values = [];
		for ( $i = 0; $i < 50; $i++ ) {
			$id = self::id();
			is_replayed_assertion( $id, time() + 300 );
			$values[] = $GLOBALS['__wp_option_rows'][1][ self::seen_row( $id ) ]['value'];
		}

		$this->assertCount( 50, array_unique( $values ) );
	}

	public function test_a_later_query_on_the_hook_cannot_change_the_decision(): void {
		$id   = self::id();
		$name = self::seen_row( $id );
		$seen = [];

		$this->assertFalse( is_replayed_assertion( $id, time() + 300 ) );

		// Another plugin's add_option_{$name} callback writes something else,
		// which resets rows_affected before a later callback could read it.
		add_action( 'add_option_' . $name, function () use ( &$seen, $name ) {
			$seen[] = array_keys( $GLOBALS['__wp_filters'][ 'add_option_' . $name ] );
			$GLOBALS['wpdb']->rows_affected = 1;
		}, 10 );

		$GLOBALS['wpdb']->found_rows = true;
		self::race_past_precheck( $name );
		$this->assertTrue( is_replayed_assertion( $id, time() + 300 ), 'the count was read first, at PHP_INT_MIN' );
		$this->assertCount( 1, $seen, 'the other callback ran once' );
		$this->assertContains( PHP_INT_MIN, $seen[0], 'the capture was registered at PHP_INT_MIN beside it' );

		unset( $GLOBALS['__wp_filters'][ 'add_option_' . $name ] );
	}

	public function test_the_capture_is_removed_after_every_claim(): void {
		is_replayed_assertion( self::id(), time() + 300 );
		is_replayed_logout_request( self::id(), time() + 300 );
		record_outgoing_logout_request( self::id(), 5 );

		$left = array_filter( array_keys( $GLOBALS['__wp_filters'] ), fn( $hook ) => 0 === strpos( (string) $hook, 'add_option_' ) );
		$this->assertSame( [], array_values( $left ), 'no add_option_{$name} callback outlives its claim' );
	}

	// --- Expected Output 4: rows written by 0.7.1 -------------------------

	public function test_a_0_7_1_row_without_a_token_still_counts_as_claimed(): void {
		$id   = self::id();
		$name = self::seen_row( $id );
		$GLOBALS['__wp_option_rows'][1][ '_transient_timeout_vip_sso_seen_' . md5( $id ) ] = [ 'value' => (string) ( time() + 300 ), 'autoload' => false ];
		$GLOBALS['__wp_option_rows'][1][ $name ] = [ 'value' => '1', 'autoload' => false ];

		$this->assertTrue( is_replayed_assertion( $id, time() + 300 ), 'refused by the pre-check' );

		$GLOBALS['wpdb']->found_rows = true;
		self::race_past_precheck( $name );
		$this->assertTrue( is_replayed_assertion( $id, time() + 300 ), 'refused by the insert count on a found-rows connection (failed on 1faabda)' );
	}

	// --- Fail-safe: no count reported -------------------------------------

	public function test_without_a_reported_count_the_claim_falls_back_to_add_option(): void {
		$GLOBALS['wpdb']->reports_rows_affected = false;
		$id                                     = self::id();
		$previous                               = ini_set( 'error_log', '/dev/null' ); // The audit line has its own test.

		try {
			$this->assert_falls_back( $id );
		} finally {
			ini_set( 'error_log', (string) $previous );
		}
	}

	private function assert_falls_back( string $id ): void {

		$this->assertFalse( is_replayed_assertion( $id, time() + 300 ), 'add_option() inserted: accepted' );
		$this->assertTrue( is_replayed_assertion( $id, time() + 300 ), 'add_option() refused the duplicate: replayed' );

		// The 0.7.1 behavior, accepted as the degraded mode: whatever
		// add_option() returns decides.
		self::race_past_precheck( self::seen_row( $id ) );
		$this->assertFalse( is_replayed_assertion( $id, time() + 300 ), 'a changed duplicate makes add_option() true, so it is accepted, as in 0.7.1' );
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_the_degraded_mode_writes_one_audit_line_per_request(): void {
		$GLOBALS['wpdb']->reports_rows_affected = false;
		$log      = tempnam( sys_get_temp_dir(), 'vip-sso-040' );
		$previous = ini_set( 'error_log', $log );

		try {
			is_replayed_assertion( self::id(), time() + 300 );
			is_replayed_logout_request( self::id(), time() + 300 );
			record_outgoing_logout_request( self::id(), 5 );
		} finally {
			ini_set( 'error_log', (string) $previous );
		}

		$lines = array_values( preg_grep( '/replay_store_degraded/', file( $log ) ) );
		unlink( $log );

		$this->assertCount( 1, $lines, 'one line for the request, not one per claim' );
		$this->assertStringContainsString( '{"event":"replay_store_degraded","reason":"rows_affected_unavailable"}', $lines[0] );
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_a_reported_count_writes_no_degraded_line(): void {
		$log      = tempnam( sys_get_temp_dir(), 'vip-sso-040' );
		$previous = ini_set( 'error_log', $log );

		try {
			is_replayed_assertion( self::id(), time() + 300 );
		} finally {
			ini_set( 'error_log', (string) $previous );
		}

		$contents = (string) file_get_contents( $log );
		unlink( $log );

		$this->assertStringNotContainsString( 'replay_store_degraded', $contents );
	}

	// --- Preflight ---------------------------------------------------------

	public function test_preflight_passes_when_the_count_is_reported(): void {
		$GLOBALS['__wp_write_calls'] = [];

		$this->assertSame( [
			'id'      => 'replay_store',
			'status'  => 'pass',
			'message' => 'Replay protection decides each claim from the database\'s affected-row count.',
			'detail'  => [ 'rows_affected' => true, 'client_found_rows' => false ],
		], check_replay_store() );
		$this->assertSame( [], $GLOBALS['__wp_write_calls'], 'reads one property; writes nothing' );
	}

	public function test_preflight_warns_in_the_degraded_mode(): void {
		$GLOBALS['wpdb']->rows_affected = null;

		$check = check_replay_store();

		$this->assertSame( 'warn', $check['status'] );
		$this->assertStringContainsString( 'reports no affected-row count', $check['message'] );
		$this->assertSame( [ 'rows_affected' => false, 'client_found_rows' => false ], $check['detail'] );
	}

	public function test_preflight_warns_when_there_is_no_database_object(): void {
		$wpdb            = $GLOBALS['wpdb'];
		$GLOBALS['wpdb'] = null;

		try {
			$this->assertSame( 'warn', check_replay_store()['status'] );
		} finally {
			$GLOBALS['wpdb'] = $wpdb;
		}
	}

	// --- The outgoing logout record's layouts -----------------------------

	public static function outgoing_layouts(): array {
		$live = time() + 3600;
		return [
			'0.7.0: expiry only'          => [ (string) $live, 0 ],
			'0.7.1: expiry and user'      => [ $live . ':5', 5 ],
			'0.8.0: expiry, user, token'  => [ $live . ':5:' . str_repeat( 'a1', 16 ), 5 ],
			'expired 0.8.0 record'        => [ ( time() - 1 ) . ':5:' . str_repeat( 'a1', 16 ), 0 ],
			'a token that is not hex'     => [ $live . ':5:not-a-token', 0 ],
			'a user ID that is not digits' => [ $live . ':5x', 0 ],
		];
	}

	/** @dataProvider outgoing_layouts */
	public function test_the_outgoing_record_parses_every_layout( string $value, int $user ): void {
		$GLOBALS['__wp_option_rows'][1][ '_transient_vip_sso_slo_out_' . md5( '_out' ) ] = [ 'value' => $value, 'autoload' => false ];

		$this->assertSame( $user, outgoing_logout_request_user( '_out' ) );
	}

	public function test_a_new_outgoing_record_round_trips_its_user(): void {
		$this->assertTrue( record_outgoing_logout_request( '_out-new', 42 ) );

		$this->assertMatchesRegularExpression( '/\A\d+:42:[a-f0-9]{32}\z/', $GLOBALS['__wp_option_rows'][1][ '_transient_vip_sso_slo_out_' . md5( '_out-new' ) ]['value'] );
		$this->assertSame( 42, outgoing_logout_request_user( '_out-new' ) );
	}

	// --- Every caller goes through the claim ------------------------------

	public function test_every_value_row_claim_in_src_writes_a_claim_value(): void {
		$calls = [];

		foreach ( glob( dirname( __DIR__ ) . '/src/*.php' ) as $file ) {
			$code = '';
			foreach ( token_get_all( (string) file_get_contents( $file ) ) as $token ) {
				if ( is_array( $token ) && in_array( $token[0], [ T_COMMENT, T_DOC_COMMENT ], true ) ) {
					continue;
				}
				$code .= is_array( $token ) ? $token[1] : $token;
			}

			preg_match_all( '/(?<!function )\badd_replay_row\(\s*(.+?)\s*\);\s*$/m', $code, $m );
			foreach ( $m[1] as $args ) {
				$calls[] = basename( $file ) . ': ' . $args;
			}
			preg_match_all( '/\bif \( !? ?add_replay_row\(\s*(.+?)\s*\) \) \{/', $code, $m );
			foreach ( $m[1] as $args ) {
				$calls[] = basename( $file ) . ': ' . $args;
			}
		}

		foreach ( $calls as $call ) {
			if ( false !== strpos( $call, '_transient_timeout_' ) ) {
				continue; // The expiry row: a plain timestamp for the purge, never the decision.
			}

			if ( 'sign-in-binding.php: $name, $value' === $call ) {
				continue; // put_sign_in_row(): an upsert meant to be overwritten, not a claim.
			}

			$this->assertStringContainsString( 'claim_value(', $call, "{$call} decides a claim and must write a claim value" );
		}

		$this->assertGreaterThanOrEqual( 4, count( array_filter( $calls, fn( $c ) => false !== strpos( $c, 'claim_value(' ) ) ), 'assertion, logout request, outgoing request and sign-in answer' );
	}
}
