<?php
/**
 * The store (src/store.php, PA-vip-sso-124): the replay claim, the NameID
 * claim, purge, install and status, against the in-memory `$wpdb` stand-in
 * (tests/shims/wpdb-store.php) that models the unique key and recognizes
 * exactly the pinned statements.
 *
 * The contract every other 0.11.0 ticket codes against is plan section 5.1;
 * these tests pin its behavior: exactly one affected row wins, exactly zero
 * is a replay, anything else is UNAVAILABLE, and invalid input never reaches
 * the database.
 */

use PHPUnit\Framework\TestCase;

use WPVIP\SSO\Store;

class StoreTest extends TestCase {

	/** @var mixed */
	private $saved_wpdb;

	/** @var VIP_SSO_Test_Store_Wpdb */
	private $db;

	protected function setUp(): void {
		$this->saved_wpdb = $GLOBALS['wpdb'] ?? null;
		$this->db         = new VIP_SSO_Test_Store_Wpdb();

		$GLOBALS['wpdb']              = $this->db;
		$GLOBALS['__wp_is_multisite'] = false;
		$GLOBALS['__wp_current_blog'] = 1;
		$GLOBALS['__wp_blog_stack']   = [];
		$GLOBALS['__wp_switch_count'] = 0;
		unset( $GLOBALS['__wp_options'][ Store\VERSION_OPTION ], $GLOBALS['__wp_site_options'][ Store\SELF_TEST_OPTION ] );
	}

	protected function tearDown(): void {
		$GLOBALS['wpdb'] = $this->saved_wpdb;
		unset( $GLOBALS['__wp_options'][ Store\VERSION_OPTION ], $GLOBALS['__wp_site_options'][ Store\SELF_TEST_OPTION ] );
		$GLOBALS['__wp_is_multisite'] = false;
		$GLOBALS['__wp_current_blog'] = 1;
		$GLOBALS['__wp_blog_stack']   = [];
	}

	private function hex_of( string $scope, string $hash ): string {
		return Store\name_id_key( $scope, $hash );
	}

	// ---- keys ----

	public function test_keys_are_pure_64_hex_and_namespaced(): void {
		$a = Store\replay_key( Store\KIND_ASSERTION, '_abc' );

		$this->assertMatchesRegularExpression( '/\A[0-9a-f]{64}\z/', $a );
		$this->assertSame( hash( 'sha256', '1:_abc' ), $a );
		$this->assertNotSame( $a, Store\replay_key( Store\KIND_LOGOUT_REQUEST, '_abc' ), 'kinds do not collide' );
		$this->assertNotSame( $a, Store\replay_key( Store\KIND_ASSERTION, '_abd' ) );

		$n = Store\name_id_key( 'https://idp.example', 'h' );
		$this->assertSame( hash( 'sha256', 'nid:https://idp.example:h' ), $n );
		$this->assertNotSame( $n, Store\name_id_key( '', 'h' ), 'scoped and unscoped keys differ' );
		$this->assertNotSame( Store\name_id_key( '', hash( 'sha256', '1:x' ) ), Store\replay_key( 1, 'x' ), 'the NameID namespace is not the replay namespace' );
		$this->assertSame( [], $this->db->queries, 'key functions touch no database' );
	}

	public function test_table_names_use_the_base_prefix(): void {
		$this->db->base_prefix = 'wp_7_';
		$this->assertSame( 'wp_7_vip_sso_replay', Store\replay_table() );
		$this->assertSame( 'wp_7_vip_sso_name_id', Store\name_id_table() );
	}

	// ---- replay claim ----

	public function test_a_claim_wins_once_then_is_a_duplicate(): void {
		$exp = time() + 300;

		$this->assertSame( Store\CLAIMED, Store\claim( Store\KIND_ASSERTION, '_id1', $exp ) );
		$this->assertSame( Store\DUPLICATE, Store\claim( Store\KIND_ASSERTION, '_id1', $exp ) );
		$this->assertSame( Store\DUPLICATE, Store\claim( Store\KIND_ASSERTION, '_id1', $exp + 999 ) );
		$this->assertCount( 1, $this->db->replay );

		$row = reset( $this->db->replay );
		$this->assertSame( [ 'kind' => 1, 'expires_at' => $exp ], $row );
	}

	public function test_kinds_do_not_collide(): void {
		$exp = time() + 300;

		foreach ( [ Store\KIND_ASSERTION, Store\KIND_LOGOUT_REQUEST, Store\KIND_LOGOUT_RESPONSE, Store\KIND_SIGN_IN_ANSWER ] as $kind ) {
			$this->assertSame( Store\CLAIMED, Store\claim( $kind, 'same-id', $exp ), "kind $kind" );
		}
		$this->assertCount( 4, $this->db->replay );
	}

	public function test_the_claim_decision_is_the_insert_alone(): void {
		Store\claim( Store\KIND_ASSERTION, '_id', time() + 60 );

		$this->assertCount( 1, $this->db->queries, 'one statement per claim, no read first' );
		$this->assertStringStartsWith( 'INSERT IGNORE INTO `wp_vip_sso_replay`', $this->db->queries[0] );
	}

	public function test_a_query_error_is_unavailable_not_claimed(): void {
		$this->db->fault = 'false';
		$this->assertSame( Store\UNAVAILABLE, Store\claim( Store\KIND_ASSERTION, '_id', time() + 60 ) );
	}

	public function test_a_non_int_return_is_unavailable(): void {
		foreach ( [ 'true', 'string' ] as $fault ) {
			$this->db->fault = $fault;
			$this->assertSame( Store\UNAVAILABLE, Store\claim( Store\KIND_ASSERTION, '_id', time() + 60 ), "return $fault" );
		}
		$this->assertSame( [], $this->db->replay );
	}

	public function test_a_missing_table_is_unavailable(): void {
		$this->db->drop_table( 'replay' );

		$this->assertSame( Store\UNAVAILABLE, Store\claim( Store\KIND_ASSERTION, '_id', time() + 60 ) );
		$this->assertNull( Store\is_claimed( Store\KIND_ASSERTION, '_id' ) );
	}

	public function test_invalid_input_never_reaches_the_database(): void {
		$exp = time() + 60;

		$this->assertSame( Store\UNAVAILABLE, Store\claim( Store\KIND_ASSERTION, '', $exp ), 'empty ID' );
		$this->assertSame( Store\UNAVAILABLE, Store\claim( 0, '_id', $exp ), 'kind 0' );
		$this->assertSame( Store\UNAVAILABLE, Store\claim( 6, '_id', $exp ), 'unknown kind (5 is the binding lock since PA-vip-sso-136)' );
		$this->assertSame( Store\UNAVAILABLE, Store\claim( 256, '_id', $exp ), 'kind past tinyint' );
		$this->assertSame( Store\UNAVAILABLE, Store\claim( Store\KIND_ASSERTION, '_id', 0 ), 'no expiry' );
		$this->assertSame( Store\UNAVAILABLE, Store\claim( Store\KIND_ASSERTION, '_id', -5 ), 'negative expiry' );
		$this->assertSame( Store\UNAVAILABLE, Store\claim( Store\KIND_ASSERTION, '_id', Store\MAX_TIME + 1 ), 'expiry past the column' );
		$this->assertNull( Store\is_claimed( Store\KIND_ASSERTION, '' ) );
		$this->assertNull( Store\is_claimed( 9, '_id' ) );

		$this->assertSame( Store\UNAVAILABLE, Store\claim_name_id( 's', '', 5 ), 'empty NameID hash' );
		$this->assertSame( Store\UNAVAILABLE, Store\claim_name_id( 's', 'h', 0 ), 'user 0' );
		$this->assertSame( Store\UNAVAILABLE, Store\claim_name_id( 's', 'h', -1 ), 'negative user' );
		$this->assertNull( Store\name_id_owner( 's', '' ) );
		$this->assertFalse( Store\release_stale_name_id( 's', '', 5, 100 ) );
		$this->assertFalse( Store\release_stale_name_id( 's', 'h', 0, 100 ) );
		$this->assertFalse( Store\release_stale_name_id( 's', 'h', 5, 0 ) );
		$this->assertSame( 0, Store\release_user( 0 ) );
		$this->assertSame( 0, Store\release_user( -3 ) );

		foreach ( [ str_repeat( 'a', 63 ), str_repeat( 'a', 65 ), str_repeat( 'A', 64 ), str_repeat( 'g', 64 ), "' OR 1=1 --", str_repeat( 'a', 63 ) . "\n" ] as $bad ) {
			$this->assertSame( 0, Store\release_user( 5, $bad ), 'bad except key ' . var_export( $bad, true ) );
		}

		$this->assertSame( 0, Store\purge( 0 ) );
		$this->assertSame( 0, Store\purge( time(), 0 ) );
		$this->assertSame( 0, Store\purge( time(), -4 ) );

		$this->assertSame( [], $this->db->queries, 'no statement was issued for any of it' );
	}

	public function test_a_missing_wpdb_fails_closed_without_a_warning(): void {
		$GLOBALS['wpdb'] = null;

		$this->assertSame( Store\UNAVAILABLE, Store\claim( Store\KIND_ASSERTION, '_id', time() + 60 ) );
		$this->assertNull( Store\is_claimed( Store\KIND_ASSERTION, '_id' ) );
		$this->assertSame( Store\UNAVAILABLE, Store\claim_name_id( '', 'h', 5 ) );
		$this->assertNull( Store\name_id_owner( '', 'h' ) );
		$this->assertSame( 0, Store\purge( time() ) );
		$this->assertSame( 'query_failed', Store\unavailable_reason() );
		$this->assertSame( 'query_failed', Store\status()['reason'] );
		$this->assertSame( [ 'ok' => false, 'reason' => 'create_failed' ], Store\install( true ) );
	}

	// ---- is_claimed ----

	public function test_is_claimed_reads_without_claiming(): void {
		$this->assertFalse( Store\is_claimed( Store\KIND_SIGN_IN_ANSWER, '_irt' ) );
		$this->assertSame( [], $this->db->replay, 'a read never inserts' );

		Store\claim( Store\KIND_SIGN_IN_ANSWER, '_irt', time() + 60 );

		$this->assertTrue( Store\is_claimed( Store\KIND_SIGN_IN_ANSWER, '_irt' ) );
		$this->assertFalse( Store\is_claimed( Store\KIND_ASSERTION, '_irt' ), 'a different kind is a different key' );
	}

	public function test_is_claimed_is_null_on_any_error(): void {
		foreach ( [ 'false', 'true', 'string' ] as $fault ) {
			$this->db->fault = $fault;
			// 'string' returns "1" from get_var, which is a real answer; only error shapes are null.
			$expected = 'string' === $fault ? true : null;
			$this->assertSame( $expected, Store\is_claimed( Store\KIND_ASSERTION, '_id' ), $fault );
		}
	}

	// ---- NameID claim ----

	public function test_a_name_id_claim_is_taken_once_and_is_idempotent_for_its_owner(): void {
		$this->assertSame( Store\CLAIMED, Store\claim_name_id( '', 'hash-a', 11 ) );
		$this->assertSame( Store\ALREADY_OWNED, Store\claim_name_id( '', 'hash-a', 11 ), 'the owner claiming again is a success that inserted nothing' );
		$this->assertSame( Store\DUPLICATE, Store\claim_name_id( '', 'hash-a', 12 ), 'another account loses' );
		$this->assertCount( 1, $this->db->name_id );
	}

	public function test_scope_separates_name_id_claims(): void {
		$this->assertSame( Store\CLAIMED, Store\claim_name_id( 'https://idp-one.example', 'h', 11 ) );
		$this->assertSame( Store\CLAIMED, Store\claim_name_id( 'https://idp-two.example', 'h', 12 ) );
		$this->assertSame( Store\CLAIMED, Store\claim_name_id( '', 'h', 13 ) );
		$this->assertCount( 3, $this->db->name_id );
	}

	public function test_a_claim_taken_between_the_check_and_the_insert_loses(): void {
		$other_key = $this->hex_of( '', 'race' );

		$this->db->before_insert = function ( $role, $hex ) use ( $other_key ) {
			if ( 'name_id' === $role && $hex === $other_key ) {
				$this->db->name_id[ $hex ] = [ 'user_id' => 22, 'created_at' => time() ];
			}
		};

		$this->assertSame( Store\DUPLICATE, Store\claim_name_id( '', 'race', 21 ) );
		$this->assertSame( 22, Store\name_id_owner( '', 'race' )['user_id'], 'the interleaved writer keeps it' );
		$this->assertCount( 1, $this->db->name_id );
	}

	public function test_an_unreadable_owner_after_a_lost_insert_still_refuses(): void {
		$this->db->name_id[ $this->hex_of( '', 'x' ) ] = [ 'user_id' => 9, 'created_at' => 1 ];
		$this->db->fault                              = 'false';
		$this->db->fault_match                        = '/^SELECT user_id/';

		$this->assertSame( Store\DUPLICATE, Store\claim_name_id( '', 'x', 10 ) );
		$this->assertSame( Store\DUPLICATE, Store\claim_name_id( '', 'x', 9 ), 'even the owner is refused when the owner cannot be read: fail closed' );
	}

	public function test_a_name_id_claim_fails_closed_on_errors(): void {
		foreach ( [ 'false', 'true', 'string' ] as $fault ) {
			$this->db->fault = $fault;
			$this->assertSame( Store\UNAVAILABLE, Store\claim_name_id( '', 'h', 5 ), $fault );
		}
		$this->db->fault = null;
		$this->db->drop_table( 'name_id' );
		$this->assertSame( Store\UNAVAILABLE, Store\claim_name_id( '', 'h', 5 ), 'missing table' );
		$this->assertSame( [], $this->db->name_id );
	}

	public function test_the_owner_is_returned_as_ints(): void {
		$before = time();
		Store\claim_name_id( 's', 'h', 31 );

		$owner = Store\name_id_owner( 's', 'h' );
		$this->assertSame( 31, $owner['user_id'] );
		$this->assertIsInt( $owner['created_at'] );
		$this->assertGreaterThanOrEqual( $before, $owner['created_at'] );
		$this->assertNull( Store\name_id_owner( 's', 'other' ), 'no row' );
		$this->assertNull( Store\name_id_owner( 'other', 'h' ), 'another scope' );
	}

	public function test_the_owner_read_is_null_on_error_and_on_malformed_rows(): void {
		Store\claim_name_id( '', 'h', 5 );

		$this->db->fault = 'false';
		$this->assertNull( Store\name_id_owner( '', 'h' ) );
		$this->db->fault = null;

		$this->db->name_id[ $this->hex_of( '', 'bad' ) ] = [ 'user_id' => 0, 'created_at' => 5 ];
		$this->assertNull( Store\name_id_owner( '', 'bad' ), 'a zero user ID is not an owner' );
	}

	public function test_a_stale_claim_is_released_only_for_the_named_owner_and_age(): void {
		$key = $this->hex_of( '', 'h' );
		$this->db->name_id[ $key ] = [ 'user_id' => 40, 'created_at' => 1000 ];

		$this->assertFalse( Store\release_stale_name_id( '', 'h', 41, 5000 ), 'wrong owner' );
		$this->assertFalse( Store\release_stale_name_id( '', 'h', 40, 1000 ), 'not strictly older' );
		$this->assertFalse( Store\release_stale_name_id( '', 'h', 40, 999 ), 'too new' );
		$this->assertFalse( Store\release_stale_name_id( '', 'other', 40, 5000 ), 'another hash' );
		$this->assertCount( 1, $this->db->name_id );

		$this->assertTrue( Store\release_stale_name_id( '', 'h', 40, 1001 ) );
		$this->assertSame( [], $this->db->name_id );
		$this->assertFalse( Store\release_stale_name_id( '', 'h', 40, 1001 ), 'already gone' );
	}

	public function test_a_just_taken_claim_is_released_with_a_future_cutoff(): void {
		Store\claim_name_id( '', 'h', 40 );

		$this->assertTrue( Store\release_stale_name_id( '', 'h', 40, time() + 1 ) );
		$this->assertSame( [], $this->db->name_id );
	}

	public function test_release_stale_is_false_on_errors(): void {
		$this->db->name_id[ $this->hex_of( '', 'h' ) ] = [ 'user_id' => 40, 'created_at' => 1 ];

		foreach ( [ 'false', 'true', 'string' ] as $fault ) {
			$this->db->fault = $fault;
			$this->assertFalse( Store\release_stale_name_id( '', 'h', 40, 99999 ), $fault );
		}
		$this->assertCount( 1, $this->db->name_id );
	}

	public function test_release_user_frees_every_claim_the_user_holds(): void {
		Store\claim_name_id( '', 'a', 50 );
		Store\claim_name_id( '', 'b', 50 );
		Store\claim_name_id( '', 'c', 51 );

		$this->assertSame( 2, Store\release_user( 50 ) );
		$this->assertCount( 1, $this->db->name_id );
		$this->assertSame( 51, Store\name_id_owner( '', 'c' )['user_id'] );
		$this->assertSame( 0, Store\release_user( 50 ), 'nothing left' );
	}

	public function test_release_user_keeps_the_excepted_key(): void {
		Store\claim_name_id( '', 'old', 60 );
		Store\claim_name_id( '', 'new', 60 );
		Store\claim_name_id( '', 'other', 61 );

		$this->assertSame( 1, Store\release_user( 60, Store\name_id_key( '', 'new' ) ) );
		$this->assertNull( Store\name_id_owner( '', 'old' ) );
		$this->assertSame( 60, Store\name_id_owner( '', 'new' )['user_id'] );
		$this->assertSame( 61, Store\name_id_owner( '', 'other' )['user_id'] );
	}

	public function test_release_user_works_in_bounded_batches(): void {
		for ( $i = 0; $i < 250; $i++ ) {
			Store\claim_name_id( '', "h$i", 70 );
		}
		$this->db->queries = [];

		$this->assertSame( 250, Store\release_user( 70 ) );
		$this->assertCount( 3, $this->db->queries, '100 + 100 + 50' );
		$this->assertStringContainsString( 'LIMIT 100', $this->db->queries[0] );
	}

	public function test_release_user_stops_at_the_batch_cap_and_on_errors(): void {
		for ( $i = 0; $i < 1500; $i++ ) {
			$this->db->name_id[ hash( 'sha256', "row$i" ) ] = [ 'user_id' => 80, 'created_at' => 1 ];
		}
		$this->assertSame( Store\RELEASE_MAX_BATCHES * Store\RELEASE_BATCH, Store\release_user( 80 ), 'one call never runs unbounded' );

		$this->db->fault = 'false';
		$this->assertSame( 0, Store\release_user( 80 ), 'a query error deletes and counts nothing' );
	}

	// ---- the per-account binding lock (PA-vip-sso-136) ----

	public function test_a_binding_lock_is_taken_once_and_expires_after_thirty_seconds(): void {
		$first = Store\lock_account( 7 );

		$this->assertSame( Store\CLAIMED, $first['state'] );
		$this->assertEqualsWithDelta( time() + Store\BINDING_LOCK_TTL, $first['token'], 2 );
		$this->assertSame( 30, Store\BINDING_LOCK_TTL );
		$this->assertSame( array( Store\KIND_BINDING_LOCK, $first['token'] ), $this->db->replay_row( Store\KIND_BINDING_LOCK, '7' ) );

		$second = Store\lock_account( 7 );
		$this->assertSame( Store\DUPLICATE, $second['state'], 'a second request is told busy, never made to wait' );
		$this->assertSame( 0, $second['token'] );
		$this->assertSame( Store\CLAIMED, Store\lock_account( 8 )['state'], 'one lock per account' );
		$this->assertCount( 2, $this->db->replay_rows( Store\KIND_BINDING_LOCK ), 'one row per locked account' );
	}

	public function test_unlock_deletes_exactly_the_holders_row(): void {
		$lock = Store\lock_account( 7 );

		$this->assertFalse( Store\unlock_account( 7, $lock['token'] + 1 ), 'another holder\'s token deletes nothing' );
		$this->assertFalse( Store\unlock_account( 8, $lock['token'] ), 'nor does another account\'s' );
		$this->assertCount( 1, $this->db->replay_rows( Store\KIND_BINDING_LOCK ) );

		$this->assertTrue( Store\unlock_account( 7, $lock['token'] ) );
		$this->assertSame( array(), $this->db->replay_rows( Store\KIND_BINDING_LOCK ) );
		$this->assertFalse( Store\unlock_account( 7, $lock['token'] ), 'a second release is a no-op' );
	}

	public function test_a_dead_holders_lock_is_taken_over_once_expired_and_never_before(): void {
		$this->db->seed_replay( Store\KIND_BINDING_LOCK, '7', time() + 5 );
		$this->assertSame( Store\DUPLICATE, Store\lock_account( 7 )['state'], 'still live' );

		$this->db->seed_replay( Store\KIND_BINDING_LOCK, '7', time() - 1 );
		$taken = Store\lock_account( 7 );

		$this->assertSame( Store\CLAIMED, $taken['state'], 'the dead holder does not block the account until the hourly purge' );
		$this->assertGreaterThan( time(), $taken['token'] );
	}

	public function test_a_holder_whose_lock_expired_cannot_release_the_next_holders_lock(): void {
		$old = time() + 1;
		$this->db->seed_replay( Store\KIND_BINDING_LOCK, '7', $old );
		$this->db->replay = array();
		$next = Store\lock_account( 7 );

		$this->assertFalse( Store\unlock_account( 7, $old ), 'the first holder wakes up late' );
		$this->assertCount( 1, $this->db->replay_rows( Store\KIND_BINDING_LOCK ), 'and the new holder keeps its lock' );
		$this->assertTrue( Store\unlock_account( 7, $next['token'] ) );
	}

	public function test_a_lock_fails_closed(): void {
		$this->assertSame( Store\UNAVAILABLE, Store\lock_account( 0 )['state'] );
		$this->assertFalse( Store\unlock_account( 0, 5 ) );
		$this->assertFalse( Store\unlock_account( 5, 0 ) );
		$this->assertSame( array(), $this->db->queries, 'invalid input never reaches the database' );

		$this->db->fault = 'false';
		$this->assertSame( Store\UNAVAILABLE, Store\lock_account( 7 )['state'] );
		$this->assertFalse( Store\unlock_account( 7, time() + 30 ) );
		$this->db->fault = null;

		$this->db->drop_table( 'replay' );
		$this->assertSame( Store\UNAVAILABLE, Store\lock_account( 7 )['state'] );
	}

	public function test_the_purge_removes_an_expired_lock_row_and_leaves_a_live_one(): void {
		$this->db->seed_replay( Store\KIND_BINDING_LOCK, '7', 9000 );
		$this->db->seed_replay( Store\KIND_BINDING_LOCK, '8', 20000 );

		$this->assertSame( 1, Store\purge( 10000 ) );
		$this->assertNull( $this->db->replay_row( Store\KIND_BINDING_LOCK, '7' ) );
		$this->assertNotNull( $this->db->replay_row( Store\KIND_BINDING_LOCK, '8' ) );
	}

	public function test_a_lock_key_is_not_an_assertion_key(): void {
		$this->assertNotSame( Store\replay_key( Store\KIND_BINDING_LOCK, '7' ), Store\replay_key( Store\KIND_ASSERTION, '7' ) );
		$this->assertSame( Store\CLAIMED, Store\claim( Store\KIND_ASSERTION, '7', time() + 60 ), 'an assertion ID "7" is not blocked by a lock on account 7' );
		$this->assertSame( Store\CLAIMED, Store\lock_account( 7 )['state'] );
	}

	// ---- purge ----

	public function test_purge_deletes_only_expired_rows(): void {
		$now = 10000;
		Store\claim( Store\KIND_ASSERTION, 'old', 9000 );
		Store\claim( Store\KIND_LOGOUT_REQUEST, 'edge', $now );
		Store\claim( Store\KIND_ASSERTION, 'live', $now + 1 );
		Store\claim_name_id( '', 'permanent', 5 );

		$this->assertSame( 1, Store\purge( $now ) );
		$this->assertTrue( Store\is_claimed( Store\KIND_LOGOUT_REQUEST, 'edge' ), 'expires_at equal to now is not yet expired' );
		$this->assertTrue( Store\is_claimed( Store\KIND_ASSERTION, 'live' ) );
		$this->assertFalse( Store\is_claimed( Store\KIND_ASSERTION, 'old' ) );
		$this->assertCount( 1, $this->db->name_id, 'NameID claims are never purged' );
	}

	public function test_purge_runs_in_batches_oldest_first_until_a_short_batch(): void {
		for ( $i = 1; $i <= 25; $i++ ) {
			Store\claim( Store\KIND_ASSERTION, "r$i", 1000 + $i );
		}
		$this->db->queries = [];

		$this->assertSame( 25, Store\purge( 5000, 10, 20.0 ) );
		$this->assertCount( 3, $this->db->queries, '10 + 10 + 5, and the short batch stops it' );
		$this->assertStringContainsString( 'ORDER BY expires_at LIMIT 10', $this->db->queries[0] );
	}

	public function test_purge_deletes_the_oldest_rows_first(): void {
		Store\claim( Store\KIND_ASSERTION, 'a', 3000 );
		Store\claim( Store\KIND_ASSERTION, 'b', 1000 );
		Store\claim( Store\KIND_ASSERTION, 'c', 2000 );

		$this->assertSame( 2, Store\purge( 9000, 2, 0.0 ) );
		$this->assertTrue( Store\is_claimed( Store\KIND_ASSERTION, 'a' ), 'the newest of the expired rows is the one left' );
	}

	public function test_purge_stops_when_the_time_budget_is_spent(): void {
		for ( $i = 1; $i <= 25; $i++ ) {
			Store\claim( Store\KIND_ASSERTION, "r$i", 1000 + $i );
		}

		$this->assertSame( 10, Store\purge( 5000, 10, 0.0 ), 'a zero budget allows exactly one batch' );
		$this->assertCount( 15, $this->db->replay );
	}

	public function test_purge_stops_on_an_error_and_on_an_odd_return(): void {
		Store\claim( Store\KIND_ASSERTION, 'a', 1000 );

		foreach ( [ 'false', 'true', 'string' ] as $fault ) {
			$this->db->fault = $fault;
			$this->assertSame( 0, Store\purge( 5000 ), $fault );
		}
		$this->assertCount( 1, $this->db->replay );
	}

	// ---- install ----

	private function expected_ddl(): array {
		$cc = $this->db->get_charset_collate();

		return [
			"CREATE TABLE wp_vip_sso_replay (\n  claim_key binary(32) NOT NULL,\n  kind tinyint(3) unsigned NOT NULL,\n  expires_at int(10) unsigned NOT NULL,\n  PRIMARY KEY  (claim_key),\n  KEY expires_at (expires_at)\n) ENGINE=InnoDB {$cc};",
			"CREATE TABLE wp_vip_sso_name_id (\n  claim_key binary(32) NOT NULL,\n  user_id bigint(20) unsigned NOT NULL,\n  created_at int(10) unsigned NOT NULL,\n  PRIMARY KEY  (claim_key),\n  KEY user_id (user_id)\n) ENGINE=InnoDB {$cc};",
		];
	}

	public function test_install_runs_dbdelta_with_the_pinned_ddl_and_records_the_version(): void {
		$this->db->tables = [];

		$this->assertSame( [ 'ok' => true, 'reason' => 'installed' ], Store\install() );
		$this->assertSame( [ $this->expected_ddl() ], $this->db->dbdelta_calls, 'one dbDelta() call, both statements, byte for byte' );
		$this->assertSame( Store\SCHEMA_VERSION, $GLOBALS['__wp_options'][ Store\VERSION_OPTION ] );
		$this->assertSame( [], $this->db->replay, 'the self-test row is removed' );
	}

	public function test_install_is_a_no_op_when_the_version_is_current(): void {
		Store\install();
		$calls   = count( $this->db->dbdelta_calls );
		$queries = count( $this->db->queries );

		$this->assertSame( [ 'ok' => true, 'reason' => 'installed' ], Store\install() );
		$this->assertCount( $calls, $this->db->dbdelta_calls, 'no second dbDelta()' );
		$this->assertCount( $queries, $this->db->queries, 'no query at all' );
	}

	public function test_force_reruns_dbdelta_and_the_self_test(): void {
		Store\install();
		$queries = count( $this->db->queries );

		$this->assertSame( [ 'ok' => true, 'reason' => 'installed' ], Store\install( true ) );
		$this->assertCount( 2, $this->db->dbdelta_calls );
		$this->assertGreaterThan( $queries, count( $this->db->queries ) );
	}

	public function test_a_table_that_is_not_created_fails_install_and_sets_no_version(): void {
		$this->db->tables       = [];
		$this->db->create_fails = true;

		$this->assertSame( [ 'ok' => false, 'reason' => 'create_failed' ], Store\install() );
		$this->assertArrayNotHasKey( Store\VERSION_OPTION, $GLOBALS['__wp_options'] );
		$this->assertSame( [], $this->db->replay, 'no self-test ran' );
	}

	public function test_only_one_table_created_is_still_create_failed(): void {
		unset( $this->db->tables['wp_vip_sso_name_id'] );
		$this->db->create_fails = true;

		$this->assertSame( 'create_failed', Store\install()['reason'] );
		$this->assertArrayNotHasKey( Store\VERSION_OPTION, $GLOBALS['__wp_options'] );
	}

	public function test_a_unique_key_that_does_not_arbitrate_fails_the_self_test(): void {
		$this->db->duplicate_reports_one = true;

		$this->assertSame( [ 'ok' => false, 'reason' => 'self_test_failed' ], Store\install() );
		$this->assertArrayNotHasKey( Store\VERSION_OPTION, $GLOBALS['__wp_options'], 'the version is set only after the self-test passes' );
		$this->assertSame( [], $this->db->replay, 'the self-test row is still removed' );
	}

	public function test_a_database_that_errors_fails_the_self_test(): void {
		$this->db->fault       = 'false';
		$this->db->fault_match = '/^INSERT IGNORE/';

		$this->assertSame( 'self_test_failed', Store\install()['reason'] );
		$this->assertArrayNotHasKey( Store\VERSION_OPTION, $GLOBALS['__wp_options'] );
	}

	public function test_install_from_a_sub_site_writes_the_version_on_the_main_site(): void {
		$GLOBALS['__wp_is_multisite'] = true;
		$GLOBALS['__wp_current_blog'] = 4;

		$this->assertSame( 'installed', Store\install()['reason'] );
		$this->assertSame( 4, $GLOBALS['__wp_current_blog'], 'the current site is restored' );
		$this->assertSame( [], $GLOBALS['__wp_blog_stack'] );
		$this->assertSame( 2, $GLOBALS['__wp_switch_count'], 'one switch to read the version, one to write it' );
	}

	public function test_install_on_the_main_site_never_switches(): void {
		$GLOBALS['__wp_is_multisite'] = true;

		Store\install();
		$this->assertSame( 0, $GLOBALS['__wp_switch_count'] );
	}

	// ---- status and reason ----

	public function test_status_of_an_installed_empty_store(): void {
		$this->assertSame( [ 'installed' => true, 'oldest_expires_at' => null, 'reason' => '' ], Store\status() );
	}

	public function test_status_reports_the_oldest_expiry(): void {
		Store\claim( Store\KIND_ASSERTION, 'a', 7000 );
		Store\claim( Store\KIND_ASSERTION, 'b', 5000 );

		$this->assertSame( [ 'installed' => true, 'oldest_expires_at' => 5000, 'reason' => '' ], Store\status() );
	}

	public function test_status_reads_the_tables_not_the_version_option(): void {
		$GLOBALS['__wp_options'][ Store\VERSION_OPTION ] = Store\SCHEMA_VERSION;
		$this->db->drop_table( 'name_id' );

		$this->assertSame( [ 'installed' => false, 'oldest_expires_at' => null, 'reason' => 'table_missing' ], Store\status() );
	}

	public function test_status_with_a_failing_query(): void {
		$this->db->fault       = 'false';
		$this->db->fault_match = '/^SELECT \( SELECT MIN/';

		$this->assertSame( [ 'installed' => false, 'oldest_expires_at' => null, 'reason' => 'query_failed' ], Store\status() );
	}

	public function test_status_is_one_statement_on_the_healthy_path(): void {
		Store\claim( Store\KIND_ASSERTION, 'a', 5000 );
		$this->db->queries = [];

		Store\status();

		$this->assertCount( 1, $this->db->queries, 'one statement, no SHOW TABLES, no second read (PA-vip-sso-130)' );
		$this->assertStringContainsString( 'MIN( expires_at )', $this->db->queries[0] );
	}

	public function test_status_names_a_missing_table_after_one_failed_statement(): void {
		$this->db->drop_table( 'replay' );
		$this->db->queries = [];

		$this->assertSame( 'table_missing', Store\status()['reason'] );
		$this->assertCount( 2, $this->db->queries, 'the status statement, then SHOW TABLES until one is found missing, failure path only' );
	}

	public function test_status_keeps_missing_and_query_failed_apart(): void {
		$this->db->drop_table( 'name_id' );
		$this->assertSame( 'table_missing', Store\status()['reason'] );

		$this->db->tables['wp_vip_sso_name_id'] = true;
		$this->db->fault                        = 'false';
		$this->db->fault_match                  = '/^SELECT \( SELECT MIN/';
		$this->assertSame( 'query_failed', Store\status()['reason'] );
	}

	public function test_status_rejects_an_answer_that_is_not_a_timestamp(): void {
		$GLOBALS['wpdb'] = new class() extends VIP_SSO_Test_Store_Wpdb {
			public function get_row( $sql, $output = ARRAY_A ) {
				return array(
					'oldest'        => '12abc',
					'name_id_probe' => null,
				);
			}
		};

		$this->assertSame( 'query_failed', Store\status()['reason'] );
	}

	// ---- the self-test record (F-02) ----

	public function test_install_records_a_passing_self_test(): void {
		Store\install();

		$this->assertSame( 'ok', $GLOBALS['__wp_site_options'][ Store\SELF_TEST_OPTION ] );
		$this->assertSame( Store\SCHEMA_VERSION, $GLOBALS['__wp_options'][ Store\VERSION_OPTION ] );
	}

	public function test_install_records_a_failed_self_test_and_status_reports_it(): void {
		$this->db->duplicate_reports_one = true;

		$this->assertSame( 'self_test_failed', Store\install()['reason'] );
		$this->assertSame( 'failed', $GLOBALS['__wp_site_options'][ Store\SELF_TEST_OPTION ] );
		$this->assertArrayNotHasKey( Store\VERSION_OPTION, $GLOBALS['__wp_options'], 'the version still waits for a passing self-test' );

		$this->db->duplicate_reports_one = false;
		$this->db->queries               = [];
		$status                          = Store\status();

		$this->assertSame( [ 'installed' => false, 'oldest_expires_at' => null, 'reason' => 'self_test_failed' ], $status );
		$this->assertCount( 1, $this->db->queries, 'reading the record costs no query' );
	}

	public function test_a_later_passing_install_clears_the_failed_record(): void {
		$this->db->duplicate_reports_one = true;
		Store\install();
		$this->db->duplicate_reports_one = false;

		$this->assertSame( 'installed', Store\install()['reason'] );
		$this->assertSame( 'ok', $GLOBALS['__wp_site_options'][ Store\SELF_TEST_OPTION ] );
		$this->assertTrue( Store\status()['installed'] );
	}

	public function test_a_failed_forced_install_over_a_current_version_still_records_the_failure(): void {
		Store\install();
		$this->db->duplicate_reports_one = true;

		$this->assertSame( 'self_test_failed', Store\install( true )['reason'] );
		$this->assertSame( 'self_test_failed', Store\status()['reason'] );
	}

	public function test_a_missing_table_still_reads_table_missing_with_a_failed_record(): void {
		$GLOBALS['__wp_site_options'][ Store\SELF_TEST_OPTION ] = 'failed';
		$this->db->drop_table( 'replay' );

		$this->assertSame( 'table_missing', Store\status()['reason'], 'the tables are checked first' );
	}

	public function test_the_record_is_a_network_option_and_status_never_switches_sites(): void {
		$GLOBALS['__wp_is_multisite'] = true;
		$GLOBALS['__wp_current_blog'] = 4;
		$GLOBALS['__wp_site_options'][ Store\SELF_TEST_OPTION ] = 'failed';

		$this->assertSame( 'self_test_failed', Store\status()['reason'] );
		$this->assertSame( 0, $GLOBALS['__wp_switch_count'], 'a sub-site preflight read switches no site' );
		$this->assertArrayNotHasKey( Store\SELF_TEST_OPTION, $GLOBALS['__wp_options'], 'not a per-site option' );
	}

	public function test_unavailable_reason(): void {
		$this->assertSame( 'query_failed', Store\unavailable_reason() );

		$this->db->drop_table( 'replay' );
		$this->assertSame( 'table_missing', Store\unavailable_reason() );

		$this->db->tables['wp_vip_sso_replay'] = true;
		$this->db->drop_table( 'name_id' );
		$this->assertSame( 'table_missing', Store\unavailable_reason(), 'either table' );
	}

	// ---- uninstall ----

	public function test_uninstall_drops_both_tables_and_the_version(): void {
		Store\install();
		Store\claim( Store\KIND_ASSERTION, 'a', time() + 60 );

		Store\uninstall();

		$this->assertSame( [], $this->db->tables );
		$this->assertSame( [], $this->db->replay );
		$this->assertArrayNotHasKey( Store\VERSION_OPTION, $GLOBALS['__wp_options'] );
		$this->assertArrayNotHasKey( Store\SELF_TEST_OPTION, $GLOBALS['__wp_site_options'], 'the self-test record goes with the tables' );
		$this->assertSame( Store\UNAVAILABLE, Store\claim( Store\KIND_ASSERTION, 'b', time() + 60 ) );
	}

	// ---- the shim itself ----

	public function test_the_shim_refuses_a_statement_it_does_not_know(): void {
		$this->expectException( LogicException::class );
		$this->db->query( 'DELETE FROM `wp_vip_sso_replay`' );
	}
}
