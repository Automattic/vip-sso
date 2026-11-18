<?php
/**
 * PA-vip-sso-161: a lock holder that outlives its lock yields, and `unbind`
 * frees a stuck NameID (plan 0.13.0 section 3.2, decisions D3 and D4).
 *
 * The binding lock expires after Store\BINDING_LOCK_TTL (30) seconds. On
 * 0.12.1 a holder that was alive but stalled past that kept writing after
 * another request had taken the lock over: the takeover's sign-in was
 * accepted, the stalled request then saw two binding rows, cleared the
 * account, and the takeover's NameID was free for another account (verify
 * 0.11.0 r4 V4-03).
 *
 * One test per row of the plan's race matrix, each forced through the store
 * shim's stall and interleave hooks (no sleeping): H1 is the holder, H2 the
 * second request. Cases 3 to 7 are red on 0.12.1 (ca6abb3); cases 1, 2 and 8
 * are the same on both, as the matrix says.
 */

use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/BindingRaceHarness.php';

use function WPVIP\SSO\Identity\approve_next_sign_in;
use function WPVIP\SSO\Identity\held_binding_locks;
use function WPVIP\SSO\Identity\lock_deadline_passed;
use function WPVIP\SSO\Identity\lost_binding_lock;
use function WPVIP\SSO\Identity\with_binding_lock;
use function WPVIP\SSO\Identity\write_binding;
use function WPVIP\SSO\Store\claim_name_id;
use function WPVIP\SSO\Store\lock_account;
use function WPVIP\SSO\Store\name_id_key;
use function WPVIP\SSO\Store\unlock_account;

use const WPVIP\SSO\Store\BINDING_LOCK_TTL;
use const WPVIP\SSO\Store\CLAIMED;

class BindingLateHolderTest extends TestCase {

	use BindingRaceHarness;

	private const EMAIL     = 'pat@corp.example';
	private const OTHER     = 'sam@corp.example';
	private const KEY       = '_vip_saml_name_id_hash';
	private const IDP_META  = '_vip_saml_name_id_idp';
	private const CERT_META = '_vip_saml_name_id_cert';

	/** A stall that outlasts the lock. */
	private const STALL = BINDING_LOCK_TTL + 1;

	protected function setUp(): void {
		$this->race_set_up();
		$this->race_install_chain();
		$this->race_user( 7, self::EMAIL );
	}

	protected function tearDown(): void {
		$this->race_tear_down();
	}

	private static function x(): string {
		return self::race_hash( 'x-id' );
	}

	private static function y(): string {
		return self::race_hash( 'y-id' );
	}

	/** The account is bound to exactly $hash, with every row a binding has, one claim, and no lock left. */
	private function assert_whole( string $hash, string $message ): void {
		$this->assertSame( [ $hash ], $this->race_rows( 7 ), "$message: one binding row" );
		$this->assertCount( 1, $this->race_rows( 7, '_vip_saml_nid_' . $hash ), "$message: its index row" );
		$this->assertSame( [ self::race_idp() ], $this->race_rows( 7, self::IDP_META ), "$message: its IdP" );
		$this->assertSame( [ self::race_fp() ], $this->race_rows( 7, self::CERT_META ), "$message: its certificate set" );
		$this->assertSame( [ name_id_key( '', $hash ) ], $this->race_claims_of( 7 ), "$message: exactly its claim" );
		$this->assertSame( [], $this->race_lock_rows(), "$message: no lock row" );

		$other = $hash === self::x() ? self::y() : self::x();
		$this->assertSame( [], $this->race_rows( 7, '_vip_saml_nid_' . $other ), "$message: no index row of the other NameID" );
		$this->assertNull( $this->race_claim_owner( $other ), "$message: the other NameID is free, by a release and not by a cleared account" );
	}

	// --- the race matrix (plan 0.13.0 section 3.2, item 4) ---------------------------

	/** Case 1: H1 binds and releases in time; H2, same account, arrives during H1. */
	public function test_case_1_a_second_request_during_a_live_holder_is_refused_binding_busy(): void {
		$second = null;

		$GLOBALS['wpdb']->interleave(
			'store:insert_name_id',
			function () use ( &$second ) {
				$second = $this->race_sign_in( self::EMAIL, 'y-id' );
			}
		);

		[ $error, $log ] = $this->race_sign_in( self::EMAIL, 'x-id' );

		$this->race_assert_refused( $second[0], $second[1], 7, 'binding_busy', 'identity_mismatch', 'H2' );
		$this->race_assert_passed( $error, $log, 'H1' );
		$this->assert_whole( self::x(), 'bound to H1\'s NameID' );
	}

	/** Case 2: H1 dies inside the section; H2 is refused until the lock expires, then reaps it and binds. */
	public function test_case_2_a_dead_holder_blocks_the_account_until_its_lock_expires(): void {
		$this->race_hold_lock( 7 ); // H1 took the lock and died.

		[ $error, $log ] = $this->race_sign_in( self::EMAIL, 'y-id' );
		$this->race_assert_refused( $error, $log, 7, 'binding_busy' );
		$this->assertSame( [], $this->race_binding_keys( 7 ) );

		VIP_SSO_Test_Store_Wpdb::advance_clock( BINDING_LOCK_TTL - 1 );
		[ $error, $log ] = $this->race_sign_in( self::EMAIL, 'y-id' );
		$this->race_assert_refused( $error, $log, 7, 'binding_busy', 'identity_mismatch', 'one second before the expiry' );

		VIP_SSO_Test_Store_Wpdb::advance_clock( 2 );
		$this->race_start_counting();
		[ $error, $log ] = $this->race_sign_in( self::EMAIL, 'y-id' );

		$this->race_assert_passed( $error, $log, 'past the expiry' );
		$this->assertSame( [ 'lock', 'reap', 'lock' ], array_slice( $this->race_statements(), 0, 3 ), 'the dead lock is reaped and taken' );
		$this->assert_whole( self::y(), 'bound to H2\'s NameID' );
	}

	/**
	 * Case 3: H1 stalls before its first write and resumes late. H1 is an
	 * approved sign-in, whose write replaces: on 0.12.1 it removed H2's binding
	 * and bound its own NameID.
	 */
	public function test_case_3_a_holder_that_stalls_before_its_first_write_writes_nothing(): void {
		$this->assertGreaterThan( 0, approve_next_sign_in( 7, 15 ) );
		$second = null;

		// H1 has claimed the approval and stalls at its NameID claim, the first write of the binding.
		$GLOBALS['wpdb']->stall(
			'store:insert_name_id',
			self::STALL,
			function () use ( &$second ) {
				$second = $this->race_sign_in( self::EMAIL, 'y-id' );
			}
		);

		[ $error, $log ] = $this->race_sign_in( self::EMAIL, 'x-id' );

		$this->race_assert_passed( $second[0], $second[1], 'H2 reaped the expired lock and bound' );
		$this->race_assert_refused( $error, $log, 7, 'binding_busy', 'identity_mismatch', 'H1 stops at the deadline' );
		$this->assertSame( [], self::race_events( $log, 'identity_bound' ), 'H1 bound nothing' );
		$this->assert_whole( self::y(), 'bound to H2\'s NameID' );
	}

	/** Case 3, a first-login holder: it stalls at its claim, so it takes no claim and writes no row. */
	public function test_case_3_a_first_login_holder_that_stalls_before_its_claim_takes_nothing(): void {
		$second = null;

		$GLOBALS['wpdb']->stall(
			'store:insert_name_id',
			self::STALL,
			function () use ( &$second ) {
				$second = $this->race_sign_in( self::EMAIL, 'y-id' );
				$this->race_start_counting();
			}
		);

		[ $error, $log ] = $this->race_sign_in( self::EMAIL, 'x-id' );

		$this->race_assert_passed( $second[0], $second[1], 'H2' );
		$this->race_assert_refused( $error, $log, 7, 'binding_busy', 'identity_mismatch', 'H1' );
		$this->assertSame( [], $this->race_writes(), 'H1 wrote no user meta after it resumed' );
		$this->assertNotContains( 'claim', $this->race_statements(), 'and did not insert its claim' );
		$this->assert_whole( self::y(), 'bound to H2\'s NameID' );
	}

	/**
	 * Case 4 (verify 0.11.0 r4, live case 4): H1 stalls inside the binding
	 * insert. Its one row lands late; the deadline stops it; the reconcile
	 * removes that row and H1's claim, and H2's binding stays.
	 */
	public function test_case_4_a_holder_that_stalls_inside_the_binding_insert_yields_to_the_takeover(): void {
		$second = null;

		$GLOBALS['wpdb']->stall(
			'meta:insert:' . self::KEY,
			self::STALL,
			function () use ( &$second ) {
				$second = $this->race_sign_in( self::EMAIL, 'y-id' );
				$this->race_start_counting();
			}
		);

		[ $error, $log ] = $this->race_sign_in( self::EMAIL, 'x-id' );

		$this->race_assert_passed( $second[0], $second[1], 'H2 is accepted' );
		$this->race_assert_refused( $error, $log, 7, 'binding_busy', 'identity_mismatch', 'H1 is refused' );

		// H1 after it resumed. Its insert was already under way when it stalled, and that row lands; the only
		// statements after it are the reconcile's, under a fresh lock.
		// PA-vip-sso-167: the late row goes by its meta ID (the exact row this request added), where it went by value.
		$this->assertSame( [ 'delete_metadata_by_mid' ], $this->race_writes(), 'the reconcile deletes the late row, the exact one, and H1 writes nothing else' );
		$this->assertSame( [ 'unlock', 'lock', 'release', 'unlock' ], $this->race_statements(), 'a release that deletes nothing, a second lock, the claim given back, the release' );
		$this->assert_whole( self::y(), 'H2\'s binding stays' );

		// And H2's person keeps signing in.
		[ $error, $log ] = $this->race_sign_in( self::EMAIL, 'y-id' );
		$this->race_assert_passed( $error, $log, 'the takeover\'s next sign-in' );
	}

	/** Case 4, the end state for other accounts: the takeover's NameID is not free. */
	public function test_case_4_the_takeovers_name_id_is_not_free_for_another_account(): void {
		$this->race_user( 8, self::OTHER );

		$GLOBALS['wpdb']->stall(
			'meta:insert:' . self::KEY,
			self::STALL,
			function () {
				$this->race_sign_in( self::EMAIL, 'y-id' );
			}
		);
		$this->race_sign_in( self::EMAIL, 'x-id' );

		[ $error, $log ] = $this->race_sign_in( self::OTHER, 'y-id' );

		$this->race_assert_refused( $error, $log, 8, 'binding_duplicate' );
		$this->assertSame( [], $this->race_binding_keys( 8 ) );
	}

	/** Case 5: as 4, and both requests carry the same NameID. One row, one claim, both accepted. */
	public function test_case_5_two_requests_for_the_same_name_id_end_bound_once_and_both_pass(): void {
		$second = null;

		$GLOBALS['wpdb']->stall(
			'meta:insert:' . self::KEY,
			self::STALL,
			function () use ( &$second ) {
				$second = $this->race_sign_in( self::EMAIL, 'x-id' );
			}
		);

		[ $error, $log ] = $this->race_sign_in( self::EMAIL, 'x-id' );

		$this->race_assert_passed( $second[0], $second[1], 'H2' );
		$this->race_assert_passed( $error, $log, 'H1: the fresh rows show exactly its own NameID' );
		$this->assert_whole( self::x(), 'bound once' );
		$this->assertCount( 2, self::race_events( $second[1] . $log, 'identity_bound' ), 'each accepted request has its audit line' );
	}

	/**
	 * Case 6: H1 is `wp vip-sso unbind`, stalled inside its first delete; H2
	 * (an operator's `bind --replace`) reaps the lock and binds another
	 * NameID. At most H1's one delete lands late; the command reports busy.
	 */
	public function test_case_6_a_stalled_unbind_lands_at_most_one_late_delete_and_reports_busy(): void {
		$this->assertTrue( write_binding( 7, self::x(), 'first_login', false, self::race_idp(), self::race_fp() ) );
		$second = null;

		$GLOBALS['wpdb']->stall(
			'meta:delete:_vip_saml_nid_' . self::x(),
			self::STALL,
			function () use ( &$second ) {
				$second = $this->race_cli( 'bind', [ '7' ], [ 'name-id' => 'y-id', 'replace' => true ] );
				$this->race_start_counting();
			}
		);

		[ $error, $text ] = $this->race_cli( 'unbind', [ '7' ], [ 'yes' => true ] );

		$this->assertNull( $second[0], 'H2 bound: ' . $second[1] );
		$this->assertNotNull( $error, 'H1\'s command ends in an error' );
		$this->assertStringContainsString( 'busy, retry', $error );
		$this->assertStringContainsString( 'Removed the binding of 0 account(s)', $error );
		$this->assertSame( [], $this->race_writes(), 'after the one delete it was stalled in, H1 issues no write' );
		$this->assertSame( [ self::y() ], $this->race_rows( 7 ), 'H2\'s binding row was not deleted under it' );
		$this->assertCount( 1, $this->race_rows( 7, '_vip_saml_nid_' . self::y() ), 'nor its index row' );
		$this->assertSame( [ name_id_key( '', self::y() ) ], $this->race_claims_of( 7 ), 'nor its claim' );
		$this->assertSame( [], $this->race_lock_rows() );
	}

	/**
	 * Case 7 (verify 0.11.0 r4 V4-05): H1 is reaped early by a node whose
	 * clock runs more than the margin fast. H1 is inside its own deadline and
	 * writes on; its release deletes nothing, and that is what tells it.
	 */
	public function test_case_7_a_holder_reaped_early_by_a_fast_clock_learns_it_from_its_release(): void {
		$second       = null;
		$past_its_own = null;

		$GLOBALS['wpdb']->interleave(
			'meta:insert:' . self::KEY,
			function () use ( &$second, &$past_its_own ) {
				// (The function does not exist on 0.12.1, where this test is red for what happens to the account.)
				$past_its_own = function_exists( 'WPVIP\\SSO\\Identity\\lock_deadline_passed' ) ? lock_deadline_passed( 7 ) : false;

				// H2 runs on a node whose clock is 40 seconds ahead: H1's lock looks expired to it.
				$GLOBALS['__store_clock_offset']    = 40;
				$GLOBALS['__identity_clock_offset'] = 40;
				$second                             = $this->race_sign_in( self::EMAIL, 'y-id' );
				unset( $GLOBALS['__store_clock_offset'], $GLOBALS['__identity_clock_offset'] );
			}
		);

		[ $error, $log ] = $this->race_sign_in( self::EMAIL, 'x-id' );

		$this->assertFalse( $past_its_own, 'H1 is inside its own deadline when it is reaped' );
		$this->race_assert_passed( $second[0], $second[1], 'H2' );
		$this->race_assert_refused( $error, $log, 7, 'binding_busy', 'identity_mismatch', 'H1' );
		$this->assert_whole( self::y(), 'H2\'s binding stays' );
	}

	/**
	 * Case 8: H1 is late and a third request holds the lock when H1 would
	 * reconcile. H1 is refused; the two rows stay until the next sign-in's
	 * conflict cleanup, which clears the account and refuses. The fallback
	 * 0.12.1 had, kept.
	 */
	public function test_case_8_a_late_holder_that_cannot_take_the_lock_again_is_refused_and_the_fallback_still_clears(): void {
		$third = 0;

		$GLOBALS['wpdb']->stall(
			'meta:insert:' . self::KEY,
			self::STALL,
			function () use ( &$third ) {
				$this->race_sign_in( self::EMAIL, 'y-id' );
				$third = $this->race_hold_lock( 7 );
			}
		);

		[ $error, $log ] = $this->race_sign_in( self::EMAIL, 'x-id' );

		$this->race_assert_refused( $error, $log, 7, 'binding_busy', 'identity_mismatch', 'H1' );
		$this->assertSame( [ self::y(), self::x() ], $this->race_rows( 7 ), 'nothing was reconciled: both rows stay' );
		$this->assertSame( [ $third ], array_column( array_values( $this->race_lock_rows() ), 1 ), 'the third request\'s lock is untouched' );

		unlock_account( 7, $third );
		[ $error, $log ] = $this->race_sign_in( self::EMAIL, 'y-id' );

		$this->race_assert_refused( $error, $log, 7, 'binding_conflict', 'identity_mismatch', 'the next sign-in' );
		$this->assertSame( [], $this->race_rows( 7 ), 'the conflict cleanup cleared the account' );
	}

	// --- the deadline and the release result -------------------------------------------

	public function test_the_deadline_is_five_seconds_before_the_lock_expires(): void {
		$this->assertSame( 30, BINDING_LOCK_TTL, 'decision D3: the lock stays 30 seconds' );
		$this->assertSame( 5, \WPVIP\SSO\Identity\LOCK_DEADLINE_MARGIN, 'with a 5 second deadline' );
		$this->assertTrue( lock_deadline_passed( 7 ), 'a request that holds no lock on the account may not write' );

		$seen = [];

		with_binding_lock(
			7,
			function () use ( &$seen ) {
				$seen[0] = lock_deadline_passed( 7 );
				VIP_SSO_Test_Store_Wpdb::advance_clock( 24 );
				$seen[24] = lock_deadline_passed( 7 );
				$lost     = lost_binding_lock( 7 );
				VIP_SSO_Test_Store_Wpdb::advance_clock( 1 );
				$seen[25] = lock_deadline_passed( 7 );
				$seen[]   = $lost;
				$seen[]   = lost_binding_lock( 7 );
			}
		);

		$this->assertSame( [ 0 => false, 24 => false, 25 => true, 26 => false, 27 => true ], $seen, 'writes stop at 25 seconds, and the request knows it is late' );
		$this->assertSame( [], $this->race_lock_rows(), 'its own row is still there to release' );
	}

	public function test_a_release_that_deletes_nothing_marks_the_request_late(): void {
		with_binding_lock( 7, static fn() => true );
		$this->assertFalse( lost_binding_lock( 7 ), 'a release that deleted its row is in time' );

		with_binding_lock(
			7,
			static function () {
				// The row is taken over under the holder: reaped by another request, which holds it now.
				unlock_account( 7, held_binding_locks()[7] );
				VIP_SSO_Test_Store_Wpdb::advance_clock( 1 );
				lock_account( 7 );

				return true;
			}
		);

		$this->assertTrue( lost_binding_lock( 7 ), 'the release deleted nothing' );
		$this->assertCount( 1, $this->race_lock_rows(), 'and left the other request\'s lock alone' );
	}

	/** A holder that is slow and alone: it stops at the deadline, takes the lock again and finishes its own binding. */
	public function test_a_slow_holder_nobody_took_over_from_finishes_under_a_second_lock(): void {
		$GLOBALS['wpdb']->stall( 'meta:added:' . self::KEY, BINDING_LOCK_TTL - 4 );
		$this->race_start_counting();

		[ $error, $log ] = $this->race_sign_in( self::EMAIL, 'x-id' );

		$this->race_assert_passed( $error, $log );
		// PA-vip-sso-167 (verify r1 V1-07): the reconcile reads who holds the claim and never takes it again, so the
		// second section is one statement shorter (no second claim insert).
		$this->assertSame( [ 'lock', 'claim', 'unlock', 'lock', 'owner', 'unlock' ], $this->race_statements(), 'the first section stops after the row it stalled in; the second makes the rows whole' );
		$this->assert_whole( self::x(), 'bound' );
		$this->assertCount( 1, self::race_events( $log, 'identity_bound' ), 'bound once' );
		$this->assertStringStartsWith( 'first_login:', $this->race_rows( 7, '_vip_saml_nid_' . self::x() )[0] );
	}

	/** A late refresh of a bound account is refused and writes nothing after the statement it stalled in. */
	public function test_a_refresh_that_outlives_its_lock_is_refused_and_stops_writing(): void {
		$this->race_bind_raw( 7, 'x-id', false );
		$second = null;

		// The refresh has the IdP, the certificate set and the index row to write; it stalls in the first. Since
		// PA-vip-sso-167 an IdP row that does not exist yet is added, not written with update_user_meta(), so the
		// stall is inside that insert.
		$GLOBALS['wpdb']->stall(
			'meta:insert:' . self::IDP_META,
			self::STALL,
			function () use ( &$second ) {
				$second = $this->race_cli( 'bind', [ '7' ], [ 'name-id' => 'y-id', 'replace' => true ] );
				$this->race_start_counting();
			}
		);

		[ $error, $log ] = $this->race_sign_in( self::EMAIL, 'x-id' );

		$this->assertNull( $second[0], 'H2 bound: ' . $second[1] );
		$this->race_assert_refused( $error, $log, 7, 'binding_busy' );
		// PA-vip-sso-167 (red team VAL-04): the one row that landed late is taken back, by meta ID, under a fresh
		// lock. 0.13.0 before the fix batch issued no write here and left the row on the takeover's binding.
		$this->assertSame( [ 'delete_metadata_by_mid' ], $this->race_writes(), 'after the one write it was stalled in, the late request only takes that row back' );
		$this->assertSame( [ self::race_idp() ], $this->race_rows( 7, self::IDP_META ), 'the takeover\'s IdP row, once' );
		$this->assertSame( [ self::y() ], $this->race_rows( 7 ) );
		$this->assertSame( [], $this->race_rows( 7, self::CERT_META ), 'no certificate of the late request on the takeover\'s binding' );
		$this->assertSame( [], $this->race_rows( 7, '_vip_saml_nid_' . self::x() ), 'no index row of the NameID the account is no longer bound to' );
		$this->assertSame( [ name_id_key( '', self::y() ) ], $this->race_claims_of( 7 ) );
	}

	/** A late request's sign-in stands only on its own NameID: a takeover under another IdP (per-site mode) refuses it. */
	public function test_the_reconcile_does_not_accept_a_binding_another_idp_made(): void {
		$this->race_per_site_network();
		$second = null;

		$GLOBALS['wpdb']->stall(
			'meta:insert:' . self::KEY,
			self::STALL,
			function () use ( &$second ) {
				$second = $this->race_sign_in( self::EMAIL, 'x-id', 'a', 'https://idp-other.corp.example/realm' );
			}
		);

		[ $error, $log ] = $this->race_sign_in( self::EMAIL, 'x-id' );

		$this->race_assert_passed( $second[0], $second[1], 'H2, verified by the other site\'s IdP' );
		$this->race_assert_refused( $error, $log, 7, 'binding_busy', 'identity_mismatch', 'H1: same NameID, another IdP' );
		$this->assertSame( [ 'https://idp-other.corp.example/realm' ], $this->race_rows( 7, self::IDP_META ), 'the takeover\'s IdP stays' );
	}

	// --- decision D4: unbind frees a stuck NameID ---------------------------------------

	public function test_unbind_releases_an_orphan_claim_and_another_account_can_then_bind_that_name_id(): void {
		$this->race_user( 8, self::OTHER );

		// A request of account 7 took the claim and died before it wrote the binding row.
		$this->assertSame( CLAIMED, claim_name_id( '', self::x(), 7 ) );

		[ $error, $log ] = $this->race_sign_in( self::OTHER, 'x-id' );
		$this->race_assert_refused( $error, $log, 8, 'binding_duplicate', 'identity_mismatch', 'refused while the dead request\'s claim stands' );

		[ $error, $text ] = $this->race_cli( 'unbind', [ '7' ], [ 'yes' => true ] );

		$this->assertNull( $error );
		$this->assertStringContainsString( 'Removed the binding of 1 account(s); 0 had none.', $text );
		$this->assertNull( $this->race_claim_owner( self::x() ), 'the claim is released at once, not after the 300 second grace' );
		$this->assertSame( [], $this->race_lock_rows() );

		[ $error, $log ] = $this->race_sign_in( self::OTHER, 'x-id' );
		$this->race_assert_passed( $error, $log, 'the other account binds the NameID' );
		$this->assertSame( [ self::x() ], $this->race_rows( 8 ) );
		$this->assertSame( 8, $this->race_claim_owner( self::x() ) );
	}

	public function test_unbind_releases_every_claim_of_the_account_under_the_lock(): void {
		$this->assertTrue( write_binding( 7, self::x(), 'first_login', false, self::race_idp(), self::race_fp() ) );
		$this->assertSame( CLAIMED, claim_name_id( '', self::y(), 7 ) );
		$locked = null;

		$GLOBALS['wpdb']->interleave(
			'store:release_user',
			function () use ( &$locked ) {
				$locked = count( $this->race_lock_rows() );
			}
		);

		[ $error ] = $this->race_cli( 'unbind', [ '7' ], [ 'yes' => true ] );

		$this->assertNull( $error );
		$this->assertSame( 1, $locked, 'the account-wide release ran while the account lock was held' );
		$this->assertSame( [], $this->race_claims_of( 7 ), 'the claim behind the binding and the orphan one' );
		$this->assertSame( [], $this->race_binding_keys( 7 ) );
	}

	public function test_unbind_leaves_the_claims_of_other_accounts_alone(): void {
		$this->race_user( 8, self::OTHER );
		$this->assertTrue( write_binding( 8, self::y(), 'first_login' ) );
		$this->assertSame( CLAIMED, claim_name_id( '', self::x(), 7 ) );

		$this->race_cli( 'unbind', [ '7' ], [ 'yes' => true ] );

		$this->assertSame( 8, $this->race_claim_owner( self::y() ) );
		$this->assertSame( [ self::y() ], $this->race_rows( 8 ) );
	}

	/** The sign-in's conflict cleanup keeps its exact-key release: it never releases account-wide. */
	public function test_the_conflict_cleanup_at_a_sign_in_still_releases_only_the_claims_behind_the_rows_it_removes(): void {
		$z = self::race_hash( 'z-id' );
		add_user_meta( 7, self::KEY, self::x() );
		add_user_meta( 7, self::KEY, self::y() );
		$this->assertSame( CLAIMED, claim_name_id( '', self::x(), 7 ) );
		$this->assertSame( CLAIMED, claim_name_id( '', self::y(), 7 ) );
		$this->assertSame( CLAIMED, claim_name_id( '', $z, 7 ) );

		[ $error, $log ] = $this->race_sign_in( self::EMAIL, 'x-id' );

		$this->race_assert_refused( $error, $log, 7, 'binding_conflict' );
		$this->assertSame( [ name_id_key( '', $z ) ], $this->race_claims_of( 7 ), 'a claim whose row this request could not see may be a live request\'s' );
	}

	public function test_the_duplicate_message_of_bind_names_the_claiming_account_and_the_remedy(): void {
		$this->race_user( 8, self::OTHER );
		$this->assertSame( CLAIMED, claim_name_id( '', self::x(), 7 ) );

		[ $error ] = $this->race_cli( 'bind', [ '8' ], [ 'name-id' => 'x-id' ] );

		$this->assertStringContainsString( 'User 7 holds the claim on that NameID and format', (string) $error );
		$this->assertStringContainsString( 'wp vip-sso unbind 7', (string) $error );
		$this->assertSame( [], $this->race_binding_keys( 8 ) );

		// The remedy works.
		$this->race_cli( 'unbind', [ '7' ], [ 'yes' => true ] );
		[ $error ] = $this->race_cli( 'bind', [ '8' ], [ 'name-id' => 'x-id' ] );
		$this->assertNull( $error );
		$this->assertSame( [ self::x() ], $this->race_rows( 8 ) );
	}
}
