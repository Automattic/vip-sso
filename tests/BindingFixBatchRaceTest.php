<?php
/**
 * PA-vip-sso-167, fix batch 1 of 0.13.0: the red team's forced interleavings
 * on the binding lock (reports/redteam-0.13.0-validated.md VAL-02 to VAL-05,
 * validate/poc-10-lock-races.php), written as regressions, plus the same
 * races in the modes the validator read and did not race: per-site SSO
 * configs and VIP_SAML_IDENTITY_BINDING=off (Identity\follow_sign_in()).
 *
 * Every race is forced through the store shim's stall hook: the request
 * under test stalls inside one statement for longer than its lock lives, the
 * takeover runs meanwhile, and the stalled statement lands afterward. Nothing
 * sleeps and nothing leaves the process.
 *
 * What a fix has to hold, in every case:
 *
 *  - one NameID is never the binding row of two accounts;
 *  - a late request's sign-in stands only on an account bound to exactly its
 *    NameID, with the IdP and certificate checks a bound sign-in gets;
 *  - a late request leaves no row of its own on a binding another request
 *    made, and removes no row another request wrote, unless that row holds
 *    the very value the late request read under its lock (the residual the
 *    tests at the end of the VAL-05 block pin, so it cannot change unseen).
 *
 * Red on 1688a29: each test names the PoC case it inverts.
 */

use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/BindingRaceHarness.php';

use function WPVIP\SSO\Identity\approve_next_sign_in;
use function WPVIP\SSO\Identity\follow_sign_in;
use function WPVIP\SSO\Identity\pending_approval;
use function WPVIP\SSO\Store\name_id_key;
use function WPVIP\SSO\Store\unlock_account;

use const WPVIP\SSO\Store\BINDING_LOCK_TTL;

class BindingFixBatchRaceTest extends TestCase {

	use BindingRaceHarness;

	private const EMAIL     = 'pat@corp.example';
	private const OTHER     = 'sam@corp.example';
	private const KEY       = '_vip_saml_name_id_hash';
	private const IDP_META  = '_vip_saml_name_id_idp';
	private const CERT_META = '_vip_saml_name_id_cert';
	private const APPROVAL  = '_vip_saml_bind_next';
	private const INDEX     = '_vip_saml_nid_';
	private const IDP_B     = 'https://idp-b.corp.example/realm';

	/** A stall that outlasts the lock. */
	private const STALL = BINDING_LOCK_TTL + 1;

	protected function setUp(): void {
		$this->race_set_up();
		$this->race_install_chain();
		$this->race_user( 7, self::EMAIL );
		$this->race_user( 8, self::OTHER );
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

	private static function z(): string {
		return self::race_hash( 'z-id' );
	}

	/** Everything an account holds for its binding, read straight from the stores. */
	private function state( int $id ): array {
		$claims = [];

		foreach ( [ 'x-id' => 'X', 'y-id' => 'Y', 'z-id' => 'Z' ] as $name_id => $label ) {
			foreach ( [ '', self::race_idp(), self::IDP_B ] as $scope ) {
				if ( in_array( name_id_key( $scope, self::race_hash( $name_id ) ), $this->race_claims_of( $id ), true ) ) {
					$claims[] = $label;
				}
			}
		}

		return [
			'binding'  => array_map( static fn( $hash ) => [ self::x() => 'X', self::y() => 'Y', self::z() => 'Z' ][ $hash ] ?? $hash, $this->race_rows( $id ) ),
			'index_x'  => count( $this->race_rows( $id, self::INDEX . self::x() ) ),
			'index_y'  => count( $this->race_rows( $id, self::INDEX . self::y() ) ),
			'index_z'  => count( $this->race_rows( $id, self::INDEX . self::z() ) ),
			'idp'      => $this->race_rows( $id, self::IDP_META ),
			'certs'    => array_map( static fn( $fp ) => [ self::race_fp( 'a' ) => 'a', self::race_fp( 'b' ) => 'b', self::race_fp( 'c' ) => 'c' ][ $fp ] ?? $fp, $this->race_rows( $id, self::CERT_META ) ),
			'claims'   => $claims,
			'unknown'  => count( $this->race_claims_of( $id ) ) - count( $claims ),
			'approval' => count( $this->race_rows( $id, self::APPROVAL ) ),
		];
	}

	/** An account with nothing of a binding on it. */
	private static function nothing(): array {
		return [
			'binding'  => [],
			'index_x'  => 0,
			'index_y'  => 0,
			'index_z'  => 0,
			'idp'      => [],
			'certs'    => [],
			'claims'   => [],
			'unknown'  => 0,
			'approval' => 0,
		];
	}

	/** An account bound whole to one NameID. */
	private static function whole( string $label, array $certs = [ 'a' ], ?array $idp = null ): array {
		return array_merge(
			self::nothing(),
			[
				'binding'                       => [ $label ],
				'index_' . strtolower( $label ) => 1,
				'idp'                           => $idp ?? [ self::race_idp() ],
				'certs'                         => $certs,
				'claims'                        => [ $label ],
			]
		);
	}

	/** The first value of the index row of a NameID. */
	private function index_value( int $id, string $hash ): string {
		return (string) ( $this->race_rows( $id, self::INDEX . $hash )[0] ?? '' );
	}

	// ---------------------------------------------------------------------------------------------------------------
	// VAL-02 (review 0.13.0 Q1): the late accept path refuses a sign-in with no certificate determined on a binding
	// that has a set, as refresh_decision() does. PoC V-01, V-01b.
	// ---------------------------------------------------------------------------------------------------------------

	public function test_val02_a_late_first_login_with_no_certificate_determined_is_refused_on_a_binding_with_a_set(): void {
		$second = null;

		$GLOBALS['wpdb']->stall(
			'meta:insert:' . self::KEY,
			self::STALL,
			function () use ( &$second ) {
				// The takeover: same account, same NameID, verified by the primary. It binds X with the set [a].
				$second = $this->race_sign_in( self::EMAIL, 'x-id', 'a' );
			}
		);

		[ $error, $log ] = $this->race_sign_in( self::EMAIL, 'x-id', null );

		$this->race_assert_passed( $second[0], $second[1], 'the takeover' );
		$this->race_assert_refused( $error, $log, 7, '', 'idp_cert_mismatch', 'the late request, exactly as the bound path refuses it' );
		$this->assertSame( self::whole( 'X' ), $this->state( 7 ), 'the takeover\'s binding is whole, with one binding row' );
		$this->assertSame( [], $this->race_lock_rows() );

		// The control the PoC printed: the same sign-in through the ordinary bound path gets the same refusal.
		[ $control, $control_log ] = $this->race_sign_in( self::EMAIL, 'x-id', null );
		$this->race_assert_refused( $control, $control_log, 7, '', 'idp_cert_mismatch' );
	}

	public function test_val02_a_late_approved_sign_in_with_no_certificate_determined_is_refused_too(): void {
		$this->assertGreaterThan( 0, approve_next_sign_in( 7, 15 ) );

		$GLOBALS['wpdb']->stall(
			'meta:insert:' . self::KEY,
			self::STALL,
			function () {
				$this->race_cli( 'bind', [ '7' ], [ 'name-id' => 'x-id', 'replace' => true ] );
				$this->race_sign_in( self::EMAIL, 'x-id', 'a' );
			}
		);

		[ $error, $log ] = $this->race_sign_in( self::EMAIL, 'x-id', null );

		$this->race_assert_refused( $error, $log, 7, '', 'idp_cert_mismatch' );
		$this->assertSame( self::whole( 'X' ), $this->state( 7 ) );
		$this->assertStringStartsWith( 'operator:', $this->index_value( 7, self::x() ), 'the operator\'s binding, untouched' );
	}

	public function test_val02_a_late_sign_in_verified_by_a_certificate_outside_the_set_is_refused_busy_and_adds_nothing(): void {
		$this->race_extras = [ 'b' ];

		$GLOBALS['wpdb']->stall(
			'meta:insert:' . self::KEY,
			self::STALL,
			function () {
				$this->race_sign_in( self::EMAIL, 'x-id', 'a' );
			}
		);

		[ $error, $log ] = $this->race_sign_in( self::EMAIL, 'x-id', 'b' );

		// A determined signer outside the set: the person signs in again and the ordinary path decides.
		$this->race_assert_refused( $error, $log, 7, 'binding_busy' );
		$this->assertSame( self::whole( 'X' ), $this->state( 7 ), 'the extra is not in the takeover\'s set' );
	}

	public function test_val02_a_late_operator_bind_is_told_busy_and_leaves_the_sign_ins_binding(): void {
		$GLOBALS['wpdb']->stall(
			'meta:insert:' . self::KEY,
			self::STALL,
			function () {
				$this->race_sign_in( self::EMAIL, 'x-id', 'a' );
			}
		);

		[ $error ] = $this->race_cli( 'bind', [ '7' ], [ 'name-id' => 'x-id' ] );

		// An operator's command has no certificate by design: it is not accepted on a binding with a set, it is
		// told the account is busy and runs again.
		$this->assertIsString( $error );
		$this->assertStringContainsString( 'Busy, retry', $error );
		$this->assertSame( self::whole( 'X' ), $this->state( 7 ) );
		$this->assertStringStartsWith( 'first_login:', $this->index_value( 7, self::x() ) );
	}

	// ---------------------------------------------------------------------------------------------------------------
	// VAL-03: one NameID never ends as the binding row of two accounts. PoC V-02.
	// ---------------------------------------------------------------------------------------------------------------

	public function test_val03_a_late_binding_row_whose_name_id_another_account_claimed_is_removed(): void {
		$unbind = null;
		$other  = null;

		// H1: first login of account 7 as X (the claim is taken), stalled inside the binding insert.
		$GLOBALS['wpdb']->stall(
			'meta:insert:' . self::KEY,
			self::STALL,
			function () use ( &$unbind, &$other ) {
				// The operator unbinds 7 (which releases every claim of the account), then binds X to account 8.
				$unbind = $this->race_cli( 'unbind', [ '7' ], [ 'yes' => true ] );
				$other  = $this->race_cli( 'bind', [ '8' ], [ 'name-id' => 'x-id' ] );
			}
		);

		[ $error, $log ] = $this->race_sign_in( self::EMAIL, 'x-id', 'a' );

		$this->assertNull( $other[0], 'the operator bound account 8: ' . $other[1] );
		$this->race_assert_refused( $error, $log, 7, 'binding_busy' );
		$this->assertSame( self::nothing(), $this->state( 7 ), 'account 7 keeps no row of the late request: X is account 8\'s' );
		$this->assertSame( self::whole( 'X', [] ), $this->state( 8 ), 'account 8 is whole' );
		$this->assertSame( [], $this->race_lock_rows() );

		// The next sign-in of X that matches account 7 is refused as a duplicate, and still leaves nothing.
		[ $again, $again_log ] = $this->race_sign_in( self::EMAIL, 'x-id', 'a' );
		$this->race_assert_refused( $again, $again_log, 7, 'binding_duplicate' );
		$this->assertSame( self::nothing(), $this->state( 7 ) );

		[ $owner, $owner_log ] = $this->race_sign_in( self::OTHER, 'x-id', 'a' );
		$this->race_assert_passed( $owner, $owner_log, 'X signs in to the one account that holds it' );
	}

	public function test_val03_holds_when_the_other_account_took_the_name_id_by_signing_in(): void {
		$GLOBALS['wpdb']->stall(
			'meta:insert:' . self::KEY,
			self::STALL,
			function () {
				$this->race_cli( 'unbind', [ '7' ], [ 'yes' => true ] );
				$this->race_sign_in( self::OTHER, 'x-id', 'a' );
			}
		);

		[ $error, $log ] = $this->race_sign_in( self::EMAIL, 'x-id', 'a' );

		$this->race_assert_refused( $error, $log, 7, 'binding_busy' );
		$this->assertSame( self::nothing(), $this->state( 7 ) );
		$this->assertSame( self::whole( 'X' ), $this->state( 8 ) );
	}

	/** Verify 0.13.0 r1 V1-07 (probe A2): a late bind that lands after an operator's unbind is not accepted. */
	public function test_v107_an_operators_unbind_wins_over_a_late_first_login(): void {
		$unbind = null;

		$GLOBALS['wpdb']->stall(
			'meta:insert:' . self::KEY,
			self::STALL,
			function () use ( &$unbind ) {
				$unbind = $this->race_cli( 'unbind', [ '7' ], [ 'yes' => true ] );
			}
		);

		[ $error, $log ] = $this->race_sign_in( self::EMAIL, 'x-id', 'a' );

		$this->assertNull( $unbind[0], 'the unbind ran: ' . $unbind[1] );
		$this->race_assert_refused( $error, $log, 7, 'binding_busy' );
		$this->assertSame( self::nothing(), $this->state( 7 ), 'the claim this request took is gone, so its row goes and the claim is not taken again' );
		$this->assertSame( [], self::race_events( $log, 'identity_bound' ) );
	}

	public function test_v107_an_operators_unbind_wins_over_a_late_approved_sign_in_of_an_administrator(): void {
		$this->race_user( 7, self::EMAIL, [ 'administrator' ] );
		$this->assertGreaterThan( 0, approve_next_sign_in( 7, 15 ) );

		$GLOBALS['wpdb']->stall(
			'meta:insert:' . self::KEY,
			self::STALL,
			function () {
				$this->race_cli( 'unbind', [ '7' ], [ 'yes' => true ] );
			}
		);

		[ $error, $log ] = $this->race_sign_in( self::EMAIL, 'x-id', 'a' );

		$this->race_assert_refused( $error, $log, 7, 'binding_busy' );
		$this->assertSame( self::nothing(), $this->state( 7 ), 'the approved sign-in does not survive the operator\'s removal' );

		// And the administrator is unbound again: refused until an operator binds or approves it.
		[ $again, $again_log ] = $this->race_sign_in( self::EMAIL, 'x-id', 'a' );
		$this->race_assert_refused( $again, $again_log, 7, '', 'unbound_privileged' );
	}

	// ---------------------------------------------------------------------------------------------------------------
	// The same invariant when the reconcile cannot run (SecUnit ruling on the residual): a late binding row left
	// alone on an account has no index row, and the account's next sign-in settles the claim before it is made whole.
	// ---------------------------------------------------------------------------------------------------------------

	/**
	 * H1's binding row lands late on account 7 after an unbind, and the reconcile finds the lock busy, so the row
	 * stays: bound to X, no claim, no index row. $then runs before account 7 signs in again.
	 */
	private function leave_a_claimless_row_on_account_7( ?callable $during = null ): void {
		$token = 0;

		$GLOBALS['wpdb']->stall(
			'meta:insert:' . self::KEY,
			self::STALL,
			function () use ( &$token, $during ) {
				$this->race_cli( 'unbind', [ '7' ], [ 'yes' => true ] );

				if ( null !== $during ) {
					$during();
				}

				// A third request of the account is inside a locked section when H1 comes back.
				$token = $this->race_other( fn() => $this->race_hold_lock( 7 ) );
			}
		);

		[ $error, $log ] = $this->race_sign_in( self::EMAIL, 'x-id', 'a' );
		unlock_account( 7, (int) $token );

		$this->race_assert_refused( $error, $log, 7, 'binding_busy' );
		$this->assertSame( array_merge( self::nothing(), [ 'binding' => [ 'X' ] ] ), $this->state( 7 ), 'what stays when the reconcile cannot lock: the one late row, no claim, no index row' );
	}

	public function test_a_claimless_row_is_removed_at_the_next_sign_in_when_another_account_bound_the_name_id_afterward(): void {
		$this->leave_a_claimless_row_on_account_7();

		// Order 1: the row is already there when the operator binds X to account 8. The held check looks at index
		// rows and account 7 has none, and the claim is free: account 8 is bound.
		[ $bind ] = $this->race_cli( 'bind', [ '8' ], [ 'name-id' => 'x-id' ] );
		$this->assertNull( $bind );
		$this->assertSame( self::whole( 'X', [] ), $this->state( 8 ) );

		// Account 7's next sign-in as X: the claim is account 8's, so the leftover row goes and the sign-in is refused.
		$this->race_start_counting();
		[ $error, $log ] = $this->race_sign_in( self::EMAIL, 'x-id', 'a' );

		$this->race_assert_refused( $error, $log, 7, 'binding_duplicate' );
		$this->assertSame( self::nothing(), $this->state( 7 ), 'X is not the binding row of two accounts' );
		$this->assertSame( self::whole( 'X', [] ), $this->state( 8 ), 'account 8 is untouched' );
		$this->assertSame( [ 'lock', 'claim', 'owner', 'owner', 'unlock' ], $this->race_statements(), 'the statements of that path: the lock, the claim insert, the owner read by the store and again by the stale-claim check, the release. No claim is released.' );
		$this->assertSame( [ 'delete_user_meta' ], $this->race_writes(), 'one delete, of the binding row, by its value' );

		// From here it is the ordinary duplicate: refused before any lock.
		[ $again, $again_log ] = $this->race_sign_in( self::EMAIL, 'x-id', 'a' );
		$this->race_assert_refused( $again, $again_log, 7, 'binding_duplicate' );
		[ $owner, $owner_log ] = $this->race_sign_in( self::OTHER, 'x-id', 'a' );
		$this->race_assert_passed( $owner, $owner_log );
	}

	public function test_a_claimless_row_is_removed_at_the_next_sign_in_when_another_account_bound_the_name_id_first(): void {
		// Order 2: account 8 signs in as X while H1 is stalled, before H1's row lands.
		$this->leave_a_claimless_row_on_account_7(
			function () {
				[ $error ] = $this->race_sign_in( self::OTHER, 'x-id', 'a' );
				$this->assertNull( $error );
			}
		);
		$this->assertSame( self::whole( 'X' ), $this->state( 8 ) );

		[ $error, $log ] = $this->race_sign_in( self::EMAIL, 'x-id', 'a' );

		$this->race_assert_refused( $error, $log, 7, 'binding_duplicate' );
		$this->assertSame( self::nothing(), $this->state( 7 ) );
		$this->assertSame( self::whole( 'X' ), $this->state( 8 ) );
	}

	public function test_a_claimless_row_is_made_whole_with_its_claim_when_the_name_id_is_free_and_then_no_other_account_can_take_it(): void {
		$this->leave_a_claimless_row_on_account_7();

		// Account 7 signs in first: the claim is free, taken now under the lock, and the binding is whole.
		$this->race_start_counting();
		[ $error, $log ] = $this->race_sign_in( self::EMAIL, 'x-id', 'a' );

		$this->race_assert_passed( $error, $log );
		$this->assertSame( self::whole( 'X' ), $this->state( 7 ), 'whole, with the claim behind it' );
		$this->assertSame( [ 'lock', 'claim', 'unlock' ], $this->race_statements() );

		// The other side: account 8 cannot become a second holder, by sign-in or by an operator's bind.
		[ $other, $other_log ] = $this->race_sign_in( self::OTHER, 'x-id', 'a' );
		$this->race_assert_refused( $other, $other_log, 8, 'binding_duplicate' );
		[ $bind ] = $this->race_cli( 'bind', [ '8' ], [ 'name-id' => 'x-id' ] );
		$this->assertIsString( $bind );
		$this->assertSame( self::nothing(), $this->state( 8 ) );
	}

	public function test_a_claimless_row_is_left_alone_and_refused_when_the_store_cannot_say_who_holds_the_claim(): void {
		$this->leave_a_claimless_row_on_account_7();
		$GLOBALS['wpdb']->fault       = 'false';
		$GLOBALS['wpdb']->fault_match = '/vip_sso_name_id/';

		[ $error, $log ] = $this->race_sign_in( self::EMAIL, 'x-id', 'a' );

		$GLOBALS['wpdb']->fault = null;

		// Fails closed and destroys nothing: not accepted, not removed.
		$this->race_assert_refused( $error, $log, 7, 'store_unavailable' );
		$this->assertSame( array_merge( self::nothing(), [ 'binding' => [ 'X' ] ] ), $this->state( 7 ) );
	}

	// ---------------------------------------------------------------------------------------------------------------
	// Verify 0.13.0 r2 V2-02 and V2-05: a row with no claim behind it is no binding. The account is unbound, and its
	// next sign-in gets the rules of an unbound account.
	// ---------------------------------------------------------------------------------------------------------------

	/** The same leftover on an administrator: its approved sign-in stalls, the operator unbinds, the reconcile cannot lock. */
	private function leave_a_claimless_row_on_administrator_7(): void {
		$this->race_user( 7, self::EMAIL, [ 'administrator' ] );
		$this->assertGreaterThan( 0, approve_next_sign_in( 7, 15 ) );
		$this->leave_a_claimless_row_on_account_7();
	}

	/** Verify r2 probe B1. Red on 16f4f23: the sign-in was accepted and the administrator bound whole with no new approval. */
	public function test_v202_strict_an_administrators_claimless_row_is_removed_and_the_sign_in_refused_as_unbound(): void {
		$this->leave_a_claimless_row_on_administrator_7();

		$this->race_start_counting();
		[ $error, $log ] = $this->race_sign_in( self::EMAIL, 'x-id', 'a' );

		$this->race_assert_refused( $error, $log, 7, '', 'unbound_privileged' );
		$this->assertSame( self::nothing(), $this->state( 7 ), 'the operator\'s unbind stands: no row, no claim, no approval' );
		$this->assertSame( [], self::race_events( $log, 'identity_bound' ) );
		$this->assertSame( [ 'lock', 'owner', 'unlock' ], $this->race_statements(), 'the claim is read, never taken: nothing to give back' );
		$this->assertSame( [ 'delete_user_meta' ], $this->race_writes(), 'one delete, of the binding row, by its value' );

		// From here it is the ordinary unbound administrator: refused before any lock, until an operator acts.
		$this->race_start_counting();
		[ $again, $again_log ] = $this->race_sign_in( self::EMAIL, 'x-id', 'a' );
		$this->race_assert_refused( $again, $again_log, 7, '', 'unbound_privileged' );
		$this->assertSame( [], $this->race_statements() );
		$this->assertSame( self::nothing(), $this->state( 7 ) );

		// And a new approval binds it, as for any unbound administrator.
		$this->assertGreaterThan( 0, approve_next_sign_in( 7, 15 ) );
		[ $approved, $approved_log ] = $this->race_sign_in( self::EMAIL, 'x-id', 'a' );
		$this->race_assert_passed( $approved, $approved_log );
		$this->assertSame( self::whole( 'X' ), $this->state( 7 ) );
	}

	/** The rule is the unbound rule, so it follows the mode: first-login mode binds an administrator on first sight. */
	public function test_v202_first_login_mode_an_administrators_claimless_row_is_made_whole_as_a_first_login_would_bind_it(): void {
		$this->leave_a_claimless_row_on_administrator_7();
		putenv( 'VIP_SAML_IDENTITY_BINDING=first-login' );

		[ $error, $log ] = $this->race_sign_in( self::EMAIL, 'x-id', 'a' );

		$this->race_assert_passed( $error, $log );
		$this->assertSame( self::whole( 'X' ), $this->state( 7 ) );
	}

	/** The stated rule for an account a first login may bind: bound by this sign-in, the row it finds made whole. Unchanged from 16f4f23. */
	public function test_v202_strict_a_non_privileged_accounts_claimless_row_is_bound_as_a_first_login_would_bind_it(): void {
		$this->leave_a_claimless_row_on_account_7();

		$this->race_start_counting();
		[ $error, $log ] = $this->race_sign_in( self::EMAIL, 'x-id', 'a' );

		$this->race_assert_passed( $error, $log );
		$this->assertSame( self::whole( 'X' ), $this->state( 7 ), 'what an unbound editor\'s first login as X leaves' );
		$this->assertSame( [ 'lock', 'claim', 'unlock' ], $this->race_statements() );
	}

	/** Unchanged: a claim that is already the account's backs the row, and the administrator is made whole. */
	public function test_v202_strict_an_administrators_row_with_its_claim_and_no_index_row_is_made_whole(): void {
		$this->race_user( 7, self::EMAIL, [ 'administrator' ] );
		$this->race_bind_raw( 7, 'x-id', false );
		$this->assertSame( array_merge( self::nothing(), [ 'binding' => [ 'X' ], 'claims' => [ 'X' ] ] ), $this->state( 7 ) );

		$this->race_start_counting();
		[ $error, $log ] = $this->race_sign_in( self::EMAIL, 'x-id', 'a' );

		$this->race_assert_passed( $error, $log );
		$this->assertSame( self::whole( 'X' ), $this->state( 7 ) );
		$this->assertSame( [ 'lock', 'owner', 'unlock' ], $this->race_statements(), 'one read of the claim (16f4f23: the insert and the read)' );
		$this->assertSame( [], array_values( array_diff( $this->race_writes(), [ 'add_user_meta', 'update_user_meta' ] ) ), 'nothing is deleted' );
	}

	public function test_v202_strict_an_administrators_claimless_row_goes_as_a_duplicate_when_another_account_holds_the_claim(): void {
		$this->leave_a_claimless_row_on_administrator_7();
		[ $bind ] = $this->race_cli( 'bind', [ '8' ], [ 'name-id' => 'x-id' ] );
		$this->assertNull( $bind );

		[ $error, $log ] = $this->race_sign_in( self::EMAIL, 'x-id', 'a' );

		$this->race_assert_refused( $error, $log, 7, 'binding_duplicate' );
		$this->assertSame( self::nothing(), $this->state( 7 ) );
		$this->assertSame( self::whole( 'X', [] ), $this->state( 8 ), 'account 8 and its claim are untouched' );
	}

	// ---------------------------------------------------------------------------------------------------------------
	// PA-vip-sso-169, verify 0.13.0 r3 V3-01: a claim that could not be read decides nothing. For an account a first
	// login may not bind, the row stays and the sign-in is refused `store_unavailable`. (0.13.0 read the error as
	// "nobody holds it", removed the row and refused `unbound_privileged`.)
	// ---------------------------------------------------------------------------------------------------------------

	private function claim_table_unreadable( bool $on ): void {
		$GLOBALS['wpdb']->fault       = $on ? 'false' : null;
		$GLOBALS['wpdb']->fault_match = $on ? '/vip_sso_name_id/' : null;
	}

	/**
	 * Verify r3 R3-a3: an administrator's row that holds its own claim and has no index row, at a sign-in where the
	 * claim table cannot be read. Red on fa22985: row removed, `unbound_privileged`, the claim left behind.
	 */
	public function test_v301_a_read_error_keeps_an_administrators_row_that_holds_its_claim_and_refuses_store_unavailable(): void {
		$this->race_user( 7, self::EMAIL, [ 'administrator' ] );
		$this->race_bind_raw( 7, 'x-id', false );
		$before = $this->state( 7 );
		$this->assertSame( array_merge( self::nothing(), [ 'binding' => [ 'X' ], 'claims' => [ 'X' ] ] ), $before );

		$this->claim_table_unreadable( true );
		$this->race_start_counting();
		[ $error, $log ] = $this->race_sign_in( self::EMAIL, 'x-id', 'a' );
		$statements      = $this->race_statements();
		$writes          = $this->race_writes();
		$this->claim_table_unreadable( false );

		$this->race_assert_refused( $error, $log, 7, 'store_unavailable' );
		$this->assertSame( $before, $this->state( 7 ), 'the row and its claim are as they were' );
		$this->assertSame( [ 'lock', 'owner', 'unlock' ], $statements, 'the one read, which failed' );
		$this->assertSame( [], $writes, 'nothing removed and nothing written' );
		$this->assertSame( [], self::race_events( $log, 'identity_bound' ) );

		// The store back: the same sign-in is accepted and the binding made whole, with no new approval.
		[ $again, $again_log ] = $this->race_sign_in( self::EMAIL, 'x-id', 'a' );
		$this->race_assert_passed( $again, $again_log );
		$this->assertSame( self::whole( 'X' ), $this->state( 7 ) );
	}

	/**
	 * Verify r3 R3-a2: the same error when no claim stands behind the row. It is not accepted and not removed: the
	 * store could not say. Once it can, the row is read as nobody's and goes, as before. (This test replaces
	 * test_v202_strict_an_administrators_claimless_row_is_removed_when_the_store_cannot_show_a_claim, which pinned
	 * the removal on an error.) Red on fa22985.
	 */
	public function test_v301_a_read_error_never_removes_a_row_and_never_accepts(): void {
		$this->leave_a_claimless_row_on_administrator_7();
		$before = $this->state( 7 );

		$this->claim_table_unreadable( true );
		[ $error, $log ] = $this->race_sign_in( self::EMAIL, 'x-id', 'a' );
		$this->claim_table_unreadable( false );

		$this->race_assert_refused( $error, $log, 7, 'store_unavailable' );
		$this->assertSame( $before, $this->state( 7 ) );
		$this->assertSame( [ 'X' ], $before['binding'] );

		// Readable, and nobody's: only now is the row removed and the account refused as unbound.
		$this->race_start_counting();
		[ $again, $again_log ] = $this->race_sign_in( self::EMAIL, 'x-id', 'a' );
		$this->race_assert_refused( $again, $again_log, 7, '', 'unbound_privileged' );
		$this->assertSame( self::nothing(), $this->state( 7 ) );
		$this->assertSame( [ 'delete_user_meta' ], $this->race_writes() );
	}

	/** Readable, and another account's: the row goes as a duplicate. An error on the same read keeps it. */
	public function test_v301_only_a_claim_the_store_did_read_removes_the_row(): void {
		$this->leave_a_claimless_row_on_administrator_7();
		[ $bind ] = $this->race_cli( 'bind', [ '8' ], [ 'name-id' => 'x-id' ] );
		$this->assertNull( $bind );
		$before = $this->state( 7 );

		$this->claim_table_unreadable( true );
		[ $error, $log ] = $this->race_sign_in( self::EMAIL, 'x-id', 'a' );
		$this->claim_table_unreadable( false );

		$this->race_assert_refused( $error, $log, 7, 'store_unavailable' );
		$this->assertSame( $before, $this->state( 7 ) );
		$this->assertSame( self::whole( 'X', [] ), $this->state( 8 ) );

		[ $again, $again_log ] = $this->race_sign_in( self::EMAIL, 'x-id', 'a' );
		$this->race_assert_refused( $again, $again_log, 7, 'binding_duplicate' );
		$this->assertSame( self::nothing(), $this->state( 7 ) );
	}

	/** The helper says which it was, with the statement it always issued. */
	public function test_v301_the_store_tells_a_read_error_from_no_row(): void {
		$this->race_bind_raw( 8, 'y-id' );

		$readable = null;
		$this->assertNull( \WPVIP\SSO\Store\name_id_owner( '', self::x(), $readable ) );
		$this->assertTrue( $readable, 'no row, read without an error' );

		$owner = \WPVIP\SSO\Store\name_id_owner( '', self::y(), $readable );
		$this->assertSame( 8, $owner['user_id'] );
		$this->assertTrue( $readable );

		$this->claim_table_unreadable( true );
		$readable = true;
		$this->assertNull( \WPVIP\SSO\Store\name_id_owner( '', self::y(), $readable ) );
		$this->assertFalse( $readable, 'an error is not "no row"' );
		$this->claim_table_unreadable( false );

		$GLOBALS['wpdb']->drop_table( 'name_id' );
		$readable = true;
		$this->assertNull( \WPVIP\SSO\Store\name_id_owner( '', self::y(), $readable ) );
		$this->assertFalse( $readable, 'a missing table is an error' );

		$readable = true;
		$this->assertNull( \WPVIP\SSO\Store\name_id_owner( '', '', $readable ) );
		$this->assertFalse( $readable, 'invalid input was not read' );

		// A caller that does not ask gets what it always got.
		$this->assertNull( \WPVIP\SSO\Store\name_id_owner( '', self::x() ) );
	}

	// ---------------------------------------------------------------------------------------------------------------
	// PA-vip-sso-169, verify 0.13.0 r3 V3-03: the settlement that binds an account says so.
	// ---------------------------------------------------------------------------------------------------------------

	/** Red on fa22985: accepted and bound whole with no `identity_bound` line, so nothing showed the unbind undone. */
	public function test_v303_a_claimless_row_made_whole_writes_one_identity_bound_line_marked_settled(): void {
		$this->leave_a_claimless_row_on_account_7();

		[ $error, $log ] = $this->race_sign_in( self::EMAIL, 'x-id', 'a' );

		$this->race_assert_passed( $error, $log );
		$this->assertSame( self::whole( 'X' ), $this->state( 7 ) );
		$this->assertSame(
			[
				[
					'event'   => 'identity_bound',
					'user_id' => 7,
					'source'  => 'first_login',
					'settled' => true,
				],
			],
			self::race_events( $log, 'identity_bound' ),
			'one line: the account, the source a first login has, and that the settlement made it'
		);

		// Bound whole now: the next sign-in writes nothing and says nothing.
		[ $again, $again_log ] = $this->race_sign_in( self::EMAIL, 'x-id', 'a' );
		$this->race_assert_passed( $again, $again_log );
		$this->assertSame( [], self::race_events( $again_log, 'identity_bound' ) );
	}

	/** First-login mode binds an administrator the same way, and says so the same way. */
	public function test_v303_first_login_mode_an_administrators_settled_row_gets_the_line_too(): void {
		$this->leave_a_claimless_row_on_administrator_7();
		putenv( 'VIP_SAML_IDENTITY_BINDING=first-login' );

		[ $error, $log ] = $this->race_sign_in( self::EMAIL, 'x-id', 'a' );

		$this->race_assert_passed( $error, $log );
		$this->assertSame( [ true ], array_column( self::race_events( $log, 'identity_bound' ), 'settled' ) );
	}

	/** No line where nothing was bound: a row that already held its claim, a refusal, a duplicate. */
	public function test_v303_no_line_when_the_settlement_binds_nothing(): void {
		// The account's own claim stood behind the row: the binding was there all along.
		$this->race_bind_raw( 7, 'x-id', false );
		[ $error, $log ] = $this->race_sign_in( self::EMAIL, 'x-id', 'a' );
		$this->race_assert_passed( $error, $log );
		$this->assertSame( [], self::race_events( $log, 'identity_bound' ), 'made whole, not bound' );
	}

	public function test_v303_no_line_when_the_settlement_refuses(): void {
		// An administrator in strict mode is not bound by it.
		$this->leave_a_claimless_row_on_administrator_7();
		[ $error, $log ] = $this->race_sign_in( self::EMAIL, 'x-id', 'a' );
		$this->race_assert_refused( $error, $log, 7, '', 'unbound_privileged' );
		$this->assertSame( [], self::race_events( $log, 'identity_bound' ) );
	}

	public function test_v303_no_line_when_another_account_holds_the_name_id(): void {
		$this->leave_a_claimless_row_on_account_7();
		$GLOBALS['__wp_user_meta'][8][ self::KEY ]               = self::x();
		$GLOBALS['__wp_user_meta'][8][ self::INDEX . self::x() ] = '1';

		[ $error, $log ] = $this->race_sign_in( self::EMAIL, 'x-id', 'a' );

		$this->race_assert_refused( $error, $log, 7, 'binding_duplicate' );
		$this->assertSame( [], self::race_events( $log, 'identity_bound' ) );
	}

	/** A settlement that ran past its lock is refused `binding_busy` and writes no line: it bound nothing it can vouch for. */
	public function test_v303_no_line_from_a_settlement_that_lost_its_lock(): void {
		$this->leave_a_claimless_row_on_account_7();

		$GLOBALS['wpdb']->stall( 'store:insert_name_id:after', self::STALL );
		[ $error, $log ] = $this->race_sign_in( self::EMAIL, 'x-id', 'a' );

		$this->race_assert_refused( $error, $log, 7, 'binding_busy' );
		$this->assertSame( [], self::race_events( $log, 'identity_bound' ) );
	}

	/**
	 * Verify r2 V2-05 (probe S4): account 8 follows X from off mode, so it holds the index row and no claim. The
	 * claim is free, and the held check a first login gets refuses account 7. Red on 16f4f23: both signed in as X.
	 */
	public function test_v205_a_claimless_row_is_removed_when_another_account_holds_the_name_id_with_no_claim(): void {
		$this->leave_a_claimless_row_on_account_7();
		$GLOBALS['__wp_user_meta'][8][ self::KEY ]               = self::x();
		$GLOBALS['__wp_user_meta'][8][ self::INDEX . self::x() ] = '1';
		$eight = $this->state( 8 );

		$this->race_start_counting();
		[ $error, $log ] = $this->race_sign_in( self::EMAIL, 'x-id', 'a' );

		$this->race_assert_refused( $error, $log, 7, 'binding_duplicate' );
		$this->assertSame( self::nothing(), $this->state( 7 ), 'no row, and the claim taken for the check is given back' );
		$this->assertSame( $eight, $this->state( 8 ), 'the holder is untouched' );
		$this->assertSame( [ 'lock', 'claim', 'release', 'unlock' ], $this->race_statements() );
		$this->assertSame( [ 'delete_user_meta' ], $this->race_writes() );
	}

	public function test_an_operators_replace_of_a_claimless_row_leaves_one_holder(): void {
		$this->leave_a_claimless_row_on_account_7();
		[ $bind ] = $this->race_cli( 'bind', [ '8' ], [ 'name-id' => 'x-id' ] );
		$this->assertNull( $bind );

		// The bind path takes the claim itself: binding account 7 to X again is refused, replace or not.
		[ $again ] = $this->race_cli( 'bind', [ '7' ], [ 'name-id' => 'x-id', 'replace' => true ] );
		$this->assertIsString( $again );
		$this->assertSame( [ 'X' ], $this->state( 8 )['binding'] );
		$this->assertSame( [], $this->state( 7 )['claims'] );
	}

	// ---------------------------------------------------------------------------------------------------------------
	// VAL-04: the reconcile takes back every late IdP and certificate row. PoC V-03, V-04, V-05b.
	// ---------------------------------------------------------------------------------------------------------------

	public function test_val04_a_late_refresh_verified_by_a_metadata_extra_never_joins_the_takeovers_set(): void {
		$this->race_extras = [ 'b' ];
		$this->race_bind_raw( 7, 'x-id' ); // bound by an operator: no certificate recorded yet.
		$second = null;

		// H1: a bound sign-in the extra verified. With no set recorded it records the extra alone, and stalls
		// inside that insert.
		$GLOBALS['wpdb']->stall(
			'meta:insert:' . self::CERT_META,
			self::STALL,
			function () use ( &$second ) {
				// The takeover: the operator rebinds the same NameID and the person signs in under the primary.
				$this->race_cli( 'bind', [ '7' ], [ 'name-id' => 'x-id', 'replace' => true ] );
				$second = $this->race_sign_in( self::EMAIL, 'x-id', 'a' );
			}
		);

		[ $error, $log ] = $this->race_sign_in( self::EMAIL, 'x-id', 'b' );

		$this->race_assert_passed( $second[0], $second[1], 'the takeover' );
		$this->race_assert_refused( $error, $log, 7, 'binding_busy' );
		$this->assertSame( self::whole( 'X' ), $this->state( 7 ), 'the set is the takeover\'s: the primary alone' );

		// What the late row used to buy: a later sign-in the extra verifies. Refused, as without the race.
		[ $later, $later_log ] = $this->race_sign_in( self::EMAIL, 'x-id', 'b' );
		$this->race_assert_refused( $later, $later_log, 7, '', 'idp_cert_mismatch' );
		$this->assertSame( [], self::race_events( $later_log, 'identity_binding_rotated' ) );
	}

	public function test_val04_a_late_first_login_under_an_extra_never_joins_a_set_made_under_the_primary(): void {
		$this->race_extras = [ 'b' ];

		// H1: first login as X, verified by the extra, stalled inside the certificate insert (the binding, IdP
		// and index rows are written).
		$GLOBALS['wpdb']->stall(
			'meta:insert:' . self::CERT_META,
			self::STALL,
			function () {
				// The takeover: an unbind, then the same person's first login under the primary.
				$this->race_cli( 'unbind', [ '7' ], [ 'yes' => true ] );
				$this->race_sign_in( self::EMAIL, 'x-id', 'a' );
			}
		);

		[ $error, $log ] = $this->race_sign_in( self::EMAIL, 'x-id', 'b' );

		$this->race_assert_refused( $error, $log, 7, 'binding_busy' );
		$this->assertSame( self::whole( 'X' ), $this->state( 7 ) );
	}

	/** Verify 0.13.0 r1 probe D2, the reverse order: the takeover binds under the extra, the late request is the primary's. */
	public function test_val04_a_late_primary_row_never_joins_a_set_made_under_an_extra(): void {
		$this->race_extras = [ 'b' ];
		$this->race_bind_raw( 7, 'x-id' );

		$GLOBALS['wpdb']->stall(
			'meta:insert:' . self::CERT_META,
			self::STALL,
			function () {
				$this->race_cli( 'bind', [ '7' ], [ 'name-id' => 'x-id', 'replace' => true ] );
				$this->race_sign_in( self::EMAIL, 'x-id', 'b' );
			}
		);

		[ $error, $log ] = $this->race_sign_in( self::EMAIL, 'x-id', 'a' );

		$this->race_assert_refused( $error, $log, 7, 'binding_busy' );
		$this->assertSame( self::whole( 'X', [ 'b' ] ), $this->state( 7 ), 'the set made under the extra holds the extra alone' );

		// So the rule of review 0.13.0 Q3 still holds for it: the primary is refused until an operator rebinds.
		[ $later, $later_log ] = $this->race_sign_in( self::EMAIL, 'x-id', 'a' );
		$this->race_assert_refused( $later, $later_log, 7, '', 'idp_cert_mismatch' );
	}

	/** @dataProvider late_row_points */
	public function test_val04_a_late_row_never_stays_on_a_takeovers_binding_to_another_name_id( string $point ): void {
		$second = null;

		$GLOBALS['wpdb']->stall(
			$point,
			self::STALL,
			function () use ( &$second ) {
				$second = $this->race_cli( 'bind', [ '7' ], [ 'name-id' => 'y-id', 'replace' => true ] );
			}
		);

		[ $error, $log ] = $this->race_sign_in( self::EMAIL, 'x-id', 'a' );

		$this->assertNotNull( $second, "the stall at $point fired" );
		$this->assertNull( $second[0], 'the operator bound Y: ' . $second[1] );
		$this->race_assert_refused( $error, $log, 7, 'binding_busy' );
		// The operator bound Y with no certificate: none of the late request is there, and the IdP is there once.
		$this->assertSame( self::whole( 'Y', [] ), $this->state( 7 ), "stall at $point" );
		$this->assertStringStartsWith( 'operator:', $this->index_value( 7, self::y() ) );
		$this->assertSame( [], $this->race_lock_rows() );
	}

	public static function late_row_points(): array {
		$points = [];

		foreach ( [ self::KEY, self::IDP_META, self::INDEX . self::race_hash( 'x-id' ), self::CERT_META ] as $key ) {
			$points[ 'inside the insert of ' . $key ] = [ 'meta:insert:' . $key ];
			$points[ 'after the insert of ' . $key ]  = [ 'meta:added:' . $key ];
		}

		return $points;
	}

	public function test_val04_when_the_reconcile_cannot_lock_the_row_that_stays_joins_no_later_binding(): void {
		$this->race_extras = [ 'b' ];
		$token             = 0;

		$GLOBALS['wpdb']->stall(
			'meta:insert:' . self::CERT_META,
			self::STALL,
			function () use ( &$token ) {
				$this->race_cli( 'unbind', [ '7' ], [ 'yes' => true ] );
				// A third request of the account is inside a locked section when H1 comes back.
				$token = $this->race_other( fn() => $this->race_hold_lock( 7 ) );
			}
		);

		[ $error, $log ] = $this->race_sign_in( self::EMAIL, 'x-id', 'a' );
		unlock_account( 7, (int) $token );

		// Nothing can be taken back without the lock, and nothing is scheduled. What stays, stated: the one late
		// certificate row, on an account with no binding.
		$this->race_assert_refused( $error, $log, 7, 'binding_busy' );
		$this->assertSame( array_merge( self::nothing(), [ 'certs' => [ 'a' ] ] ), $this->state( 7 ), 'the state that remains' );

		// The next first login, verified by another configured certificate. Before the fix batch it was refused
		// idp_cert_mismatch and still left the account bound, under the stale certificate. Now the row that
		// belongs to no binding goes first, and the binding is this sign-in's own.
		$this->race_start_counting();
		[ $next, $next_log ] = $this->race_sign_in( self::EMAIL, 'x-id', 'b' );

		$this->race_assert_passed( $next, $next_log );
		$this->assertSame( self::whole( 'X', [ 'b' ] ), $this->state( 7 ), 'bound under the certificate that verified, and no other' );
		$this->assertSame( [ 'lock', 'claim', 'unlock' ], $this->race_statements(), 'no store statement more than any first login' );
	}

	public function test_val04_when_the_reconcile_cannot_lock_a_later_sign_in_by_another_name_id_is_whole_too(): void {
		$token = 0;

		$GLOBALS['wpdb']->stall(
			'meta:insert:' . self::IDP_META,
			self::STALL,
			function () use ( &$token ) {
				$this->race_cli( 'unbind', [ '7' ], [ 'yes' => true ] );
				$token = $this->race_other( fn() => $this->race_hold_lock( 7 ) );
			}
		);

		[ $error, $log ] = $this->race_sign_in( self::EMAIL, 'x-id', 'a' );
		unlock_account( 7, (int) $token );

		// What stays here: the late IdP row, and the binding row H1 wrote in time before the unbind... which the
		// unbind removed. So only the IdP row.
		$this->race_assert_refused( $error, $log, 7, 'binding_busy' );
		$this->assertSame( array_merge( self::nothing(), [ 'idp' => [ self::race_idp() ] ] ), $this->state( 7 ) );

		[ $next, $next_log ] = $this->race_sign_in( self::EMAIL, 'y-id', 'a' );

		$this->race_assert_passed( $next, $next_log );
		$this->assertSame( self::whole( 'Y' ), $this->state( 7 ), 'one IdP row, the binding\'s own' );
	}

	// ---------------------------------------------------------------------------------------------------------------
	// VAL-05: a late holder's stalled delete does not remove a takeover's rows. PoC V-06b.
	// ---------------------------------------------------------------------------------------------------------------

	/** Account 7 bound to Y by a sign-in (IdP, certificate, index, claim), with an approval pending. */
	private function bound_to_y_with_an_approval(): void {
		[ $error ] = $this->race_sign_in( self::EMAIL, 'y-id', 'a' );
		$this->assertNull( $error );
		$this->assertGreaterThan( 0, approve_next_sign_in( 7, 15 ) );
	}

	/** @dataProvider replace_delete_points */
	public function test_val05_a_late_replace_delete_leaves_a_takeover_that_bound_another_name_id_whole( string $point ): void {
		$this->bound_to_y_with_an_approval();
		$second = null;

		// H1: the approved sign-in as X, which replaces Y, stalled inside one delete of the old rows.
		$GLOBALS['wpdb']->stall(
			$point,
			self::STALL,
			function () use ( &$second ) {
				$second = $this->race_cli( 'bind', [ '7' ], [ 'name-id' => 'z-id', 'replace' => true ] );
			}
		);

		[ $error, $log ] = $this->race_sign_in( self::EMAIL, 'x-id', 'a' );

		$this->assertNotNull( $second, "the stall at $point fired" );
		$this->assertNull( $second[0], 'the operator bound Z: ' . $second[1] );
		$this->race_assert_refused( $error, $log, 7, 'binding_busy' );

		$state = $this->state( 7 );

		$this->assertSame( [ 'Z' ], $state['binding'], "stall at $point: the operator's binding row stands" );
		$this->assertSame( 1, $state['index_z'], 'with its index row' );
		$this->assertContains( 'Z', $state['claims'], 'and its claim' );
		$this->assertNotContains( 'X', $state['claims'], 'the late request\'s claim is given back' );
		// The claim on Y, the NameID being replaced, is released after the old rows are gone. A request stalled
		// after it deleted the Y row never gets there, and the takeover no longer sees a Y row to release it for:
		// the claim stays with this account until the stale repair (NAME_ID_CLAIM_GRACE) or an unbind. It fails
		// closed (Y cannot be bound to another account meanwhile), as on 1688a29.
		$this->assertSame( in_array( $point, [ 'meta:delete:' . self::IDP_META, 'meta:delete:' . self::CERT_META ], true ) ? [ 'Y', 'Z' ] : [ 'Z' ], $state['claims'] );
		$this->assertSame( 0, $state['index_x'] + $state['index_y'], 'no index row of a NameID the account is not bound to' );
		$this->assertSame( [], $state['certs'], 'the operator recorded no certificate, and none is there' );
		$this->assertStringStartsWith( 'operator:', $this->index_value( 7, self::z() ) );

		// The IdP row is the one place a delete by value cannot tell the takeover's row from the row this request
		// read: both hold the same entityId. Stalled in that delete, it takes the takeover's row with it (the
		// residual, stated in the report); stalled anywhere else, it does not.
		$this->assertSame( 'meta:delete:' . self::IDP_META === $point ? [] : [ self::race_idp() ], $state['idp'] );
	}

	/** @dataProvider replace_delete_points */
	public function test_val05_a_late_replace_delete_leaves_a_takeover_that_bound_the_same_name_id_again_whole( string $point ): void {
		$this->bound_to_y_with_an_approval();
		$second = null;

		$GLOBALS['wpdb']->stall(
			$point,
			self::STALL,
			function () use ( &$second ) {
				// The operator binds Y again, explicitly. The PoC's case: its binding row and its index row have
				// the key, and for the binding row the value, the late request read.
				$second = $this->race_cli( 'bind', [ '7' ], [ 'name-id' => 'y-id', 'replace' => true ] );
			}
		);

		[ $error, $log ] = $this->race_sign_in( self::EMAIL, 'x-id', 'a' );

		$this->assertNotNull( $second, "the stall at $point fired" );
		$this->assertNull( $second[0], 'the operator bound Y: ' . $second[1] );
		$this->race_assert_refused( $error, $log, 7, 'binding_busy' );

		$state = $this->state( 7 );

		$this->assertSame( [ 'Y' ], $state['binding'], "stall at $point: the operator's binding row is there (put back when the late delete took it)" );
		$this->assertSame( 1, $state['index_y'], 'with its index row' );
		$this->assertStringStartsWith( 'operator:', $this->index_value( 7, self::y() ), 'the operator\'s index row, not the one the late request read' );
		$this->assertSame( [ 'Y' ], $state['claims'] );
		$this->assertSame( 0, $state['index_x'] );
		$this->assertSame( [], $state['certs'] );
		$this->assertSame( 'meta:delete:' . self::IDP_META === $point ? [] : [ self::race_idp() ], $state['idp'], 'the same-value residual, only when stalled in the IdP delete' );

		// The account is the operator's Y: Y signs in, X does not.
		[ $y, $y_log ] = $this->race_sign_in( self::EMAIL, 'y-id', 'a' );
		$this->race_assert_passed( $y, $y_log );
		[ $x, $x_log ] = $this->race_sign_in( self::EMAIL, 'x-id', 'a' );
		$this->race_assert_refused( $x, $x_log, 7, '' );
	}

	public static function replace_delete_points(): array {
		return [
			'the index row of the old binding' => [ 'meta:delete:' . self::INDEX . self::race_hash( 'y-id' ) ],
			'the old binding row'              => [ 'meta:delete:' . self::KEY ],
			'the IdP row'                      => [ 'meta:delete:' . self::IDP_META ],
			'the certificate row'              => [ 'meta:delete:' . self::CERT_META ],
		];
	}

	/** @dataProvider replace_delete_points */
	public function test_val05_a_late_unbind_delete_does_not_erase_a_binding_made_meanwhile( string $point ): void {
		[ $bound ] = $this->race_sign_in( self::EMAIL, 'y-id', 'a' );
		$this->assertNull( $bound );
		$second = null;

		$GLOBALS['wpdb']->stall(
			$point,
			self::STALL,
			function () use ( &$second ) {
				$second = $this->race_cli( 'bind', [ '7' ], [ 'name-id' => 'y-id', 'replace' => true ] );
			}
		);

		[ $error ] = $this->race_cli( 'unbind', [ '7' ], [ 'yes' => true ] );

		$this->assertNotNull( $second, "the stall at $point fired" );
		$this->assertNull( $second[0], 'the operator bound Y: ' . $second[1] );
		$this->assertIsString( $error, 'the late unbind says it did not finish' );

		$state = $this->state( 7 );

		$this->assertSame( [ 'Y' ], $state['binding'], "stall at $point: the bind that came after the unbind started stands" );
		$this->assertSame( 1, $state['index_y'] );
		$this->assertStringStartsWith( 'operator:', $this->index_value( 7, self::y() ) );
		$this->assertSame( [ 'Y' ], $state['claims'] );
		$this->assertSame( [], $this->race_lock_rows() );
	}

	public function test_val05_the_residual_a_late_certificate_delete_takes_a_row_of_the_same_fingerprint(): void {
		$this->bound_to_y_with_an_approval();

		// H1 (approved, X) is stalled inside the delete of the old certificate row, fingerprint a.
		$GLOBALS['wpdb']->stall(
			'meta:delete:' . self::CERT_META,
			self::STALL,
			function () {
				// The takeover is approved too and signs in as Z under the same certificate: it records a again.
				$this->race_other( fn() => approve_next_sign_in( 7, 15 ) );
				$this->race_sign_in( self::EMAIL, 'z-id', 'a' );
			}
		);

		[ $error, $log ] = $this->race_sign_in( self::EMAIL, 'x-id', 'a' );

		$this->race_assert_refused( $error, $log, 7, 'binding_busy' );

		// The one statement that was under way lands, and a delete by value removes the takeover's row because it
		// holds the fingerprint this request read. The binding, its index, IdP and claim stand.
		$left = array_merge( self::whole( 'Z', [] ), [ 'claims' => [ 'Y', 'Z' ] ] ); // the Y claim: see the test above.
		$this->assertSame( $left, $this->state( 7 ), 'the residual: the set is empty, nothing else is touched' );

		// Its worst effect: the next sign-in records the set from nothing again.
		[ $next, $next_log ] = $this->race_sign_in( self::EMAIL, 'z-id', 'a' );
		$this->race_assert_passed( $next, $next_log );
		$this->assertSame( array_merge( $left, [ 'certs' => [ 'a' ] ] ), $this->state( 7 ) );
	}

	public function test_val05_a_late_operator_bind_does_not_remove_an_approval_given_after_it_stalled(): void {
		$first = approve_next_sign_in( 7, 15 );
		$this->assertGreaterThan( 0, $first );
		$later = 0;

		// The operator's bind supersedes the approval it read. Stalled inside that delete.
		$GLOBALS['wpdb']->stall(
			'meta:delete:' . self::APPROVAL,
			self::STALL,
			function () use ( &$later ) {
				$this->race_cli( 'unbind', [ '7' ], [ 'yes' => true ] );
				$later = $this->race_other( fn() => approve_next_sign_in( 7, 15 ) );
			}
		);

		[ $error ] = $this->race_cli( 'bind', [ '7' ], [ 'name-id' => 'x-id' ] );

		$this->assertIsString( $error );
		$this->assertStringContainsString( 'Busy, retry', $error );
		$this->assertGreaterThan( $first, $later, 'a different approval, given after the stall began' );
		$this->assertSame( $later, pending_approval( 7 ), 'the later approval is still there: the delete named the value the bind read' );
		$this->assertSame( [], $this->state( 7 )['binding'] );
	}

	public function test_a_late_approval_is_taken_back_so_busy_never_leaves_one_behind(): void {
		// The operator approves; the write of the approval row stalls past the lock.
		$GLOBALS['wpdb']->stall(
			'meta:insert:' . self::APPROVAL,
			self::STALL,
			function () {
				$this->race_cli( 'unbind', [ '7' ], [ 'yes' => true ] );
			}
		);

		[ $error ] = $this->race_cli( 'bind', [ '7' ], [ 'next-sign-in' => true ] );

		$this->assertIsString( $error );
		$this->assertStringContainsString( 'Busy, retry', $error );
		$this->assertSame( 0, pending_approval( 7 ), 'the operator was told nothing was written, and nothing is' );
		$this->assertSame( self::nothing(), $this->state( 7 ) );
	}

	// ---------------------------------------------------------------------------------------------------------------
	// The whole matrix: every statement of a first login, against every takeover. The invariants, not the story.
	// ---------------------------------------------------------------------------------------------------------------

	/** @dataProvider matrix */
	public function test_a_late_first_login_holds_the_invariants_at_every_statement( string $point, string $takeover ): void {
		$fired = false;

		$GLOBALS['wpdb']->stall(
			$point,
			self::STALL,
			function () use ( $takeover, &$fired ) {
				$fired = true;

				switch ( $takeover ) {
					case 'bind another NameID':
						$this->race_cli( 'bind', [ '7' ], [ 'name-id' => 'y-id', 'replace' => true ] );
						break;
					case 'unbind':
						$this->race_cli( 'unbind', [ '7' ], [ 'yes' => true ] );
						break;
					case 'unbind, bind the NameID to another account':
						$this->race_cli( 'unbind', [ '7' ], [ 'yes' => true ] );
						$this->race_cli( 'bind', [ '8' ], [ 'name-id' => 'x-id' ] );
						break;
					case 'the same NameID signs in':
						$this->race_sign_in( self::EMAIL, 'x-id', 'a' );
						break;
				}
			}
		);

		[ $error, $log ] = $this->race_sign_in( self::EMAIL, 'x-id', 'a' );

		$this->assertTrue( $fired, "the stall at $point fired" );

		$seven = $this->state( 7 );
		$eight = $this->state( 8 );
		$where = "stall at $point, takeover: $takeover";

		$this->assertSame( [], $this->race_lock_rows(), "$where: no lock row left" );
		$this->assertFalse( [ 'X' ] === $seven['binding'] && [ 'X' ] === $eight['binding'], "$where: X is never the binding row of both accounts" );
		$this->assertLessThanOrEqual( 1, count( $seven['binding'] ), "$where: never two binding rows" );
		$this->assertSame( 0, $seven['unknown'] + $eight['unknown'] );

		// Account 7 is bound whole to one NameID, or holds nothing at all. Nothing in between.
		if ( [ 'X' ] === $seven['binding'] ) {
			$this->assertSame( self::whole( 'X' ), $seven, "$where: bound to X whole" );
		} elseif ( [ 'Y' ] === $seven['binding'] ) {
			$this->assertSame( self::whole( 'Y', [] ), $seven, "$where: the operator's Y, with nothing of the late request" );
		} else {
			$this->assertSame( self::nothing(), $seven, "$where: unbound, with no row left" );
		}

		// A sign-in that went on did so on an account bound to its NameID.
		if ( null === $error ) {
			$this->assertSame( [], self::race_events( $log, 'identity_refused' ) );
			$this->assertSame( [ 'X' ], $seven['binding'], "$where: accepted only on an account bound to X" );
		} else {
			$this->assertCount( 1, self::race_events( $log, 'identity_refused' ), "$where: one refusal line" );
		}

		if ( 'bind another NameID' === $takeover ) {
			$this->assertNotNull( $error, "$where: never accepted on an account bound to another NameID" );
			$this->assertSame( [ 'Y' ], $seven['binding'] );
		}

		// Verify 0.13.0 r1 V1-07: an operator's unbind wins over a late request, at every statement.
		if ( 'unbind' === $takeover ) {
			$this->assertNotNull( $error, "$where: a late request is never accepted after an unbind" );
			$this->assertSame( self::nothing(), $seven, "$where: the account stays unbound, with nothing left" );
		}

		if ( 'unbind, bind the NameID to another account' === $takeover ) {
			$this->assertNotNull( $error, "$where: X is account 8's" );
			$this->assertSame( self::whole( 'X', [] ), $eight );
			$this->assertSame( self::nothing(), $seven );
		}
	}

	public static function matrix(): array {
		$x      = self::race_hash( 'x-id' );
		$points = [
			'store:insert_name_id',
			'store:insert_name_id:after',
			'meta:insert:' . self::KEY,
			'meta:added:' . self::KEY,
			'meta:insert:' . self::IDP_META,
			'meta:added:' . self::IDP_META,
			'meta:insert:' . self::INDEX . $x,
			'meta:added:' . self::INDEX . $x,
			'meta:insert:' . self::CERT_META,
			'meta:added:' . self::CERT_META,
			'store:unlock',
		];
		$cases  = [];

		foreach ( $points as $point ) {
			foreach ( [ 'bind another NameID', 'unbind', 'unbind, bind the NameID to another account', 'the same NameID signs in' ] as $takeover ) {
				$cases[ str_replace( $x, 'X', $point ) . ' / ' . $takeover ] = [ $point, $takeover ];
			}
		}

		return $cases;
	}

	// ---------------------------------------------------------------------------------------------------------------
	// Per-site SSO configs (VIP_SAML_NETWORK_MODE=false): the validator read this mode and did not race it.
	// ---------------------------------------------------------------------------------------------------------------

	/** @dataProvider late_row_points */
	public function test_per_site_a_late_row_never_pins_a_binding_another_idp_made( string $point ): void {
		$this->race_per_site_network();
		$fired = false;

		// H1: first login as X under the first site's IdP.
		$GLOBALS['wpdb']->stall(
			$point,
			self::STALL,
			function () use ( &$fired ) {
				$fired = true;
				// The takeover: an unbind, then a first login as Y verified by another site's IdP.
				$this->race_cli( 'unbind', [ '7' ], [ 'yes' => true ] );
				$this->race_sign_in( self::EMAIL, 'y-id', 'a', self::IDP_B );
			}
		);

		[ $error, $log ] = $this->race_sign_in( self::EMAIL, 'x-id', 'a' );

		$this->assertTrue( $fired, "the stall at $point fired" );
		$this->race_assert_refused( $error, $log, 7, 'binding_busy' );
		$this->assertSame( self::whole( 'Y', [ 'a' ], [ self::IDP_B ] ), $this->state( 7 ), "stall at $point: the binding records the IdP that made it, once, and nothing of the late request" );

		// The binding is still the other IdP's: the first site's IdP is refused for it.
		[ $again, $again_log ] = $this->race_sign_in( self::EMAIL, 'y-id', 'a' );
		$this->assertNotNull( $again );
		$this->assertSame( 'idp', self::race_events( $again_log, 'identity_refused' )[0]['mismatch'] ?? '' );
	}

	public function test_per_site_a_late_first_login_is_not_accepted_on_a_binding_another_idp_made_for_the_same_name_id(): void {
		$this->race_per_site_network();

		$GLOBALS['wpdb']->stall(
			'meta:insert:' . self::KEY,
			self::STALL,
			function () {
				// With the default email NameID two IdPs assert the same value: the takeover binds X under IdP B.
				$this->race_sign_in( self::EMAIL, 'x-id', 'a', self::IDP_B );
			}
		);

		[ $error, $log ] = $this->race_sign_in( self::EMAIL, 'x-id', 'a' );

		$this->race_assert_refused( $error, $log, 7, 'binding_busy' );
		$this->assertSame( self::whole( 'X', [ 'a' ], [ self::IDP_B ] ), $this->state( 7 ), 'one binding row, IdP B\'s, and no claim under the late request\'s IdP' );
	}

	// ---------------------------------------------------------------------------------------------------------------
	// VIP_SAML_IDENTITY_BINDING=off: follow_sign_in(), read by the validator and not raced.
	// ---------------------------------------------------------------------------------------------------------------

	/** @dataProvider off_mode_points */
	public function test_off_mode_a_late_follow_never_changes_what_the_takeover_wrote( string $point, string $idp ): void {
		putenv( 'VIP_SAML_IDENTITY_BINDING=off' );
		$old = self::race_hash( 'old-id' );
		$this->assertTrue( $this->race_other( fn() => follow_sign_in( 7, $old, self::race_idp() ) ) );
		$fired = false;
		$point = str_replace( '{old}', $old, $point );

		// H1: the account signs in as X. The takeover: it signs in as Y, on another node, while H1 is stalled.
		$GLOBALS['wpdb']->stall(
			$point,
			self::STALL,
			function () use ( &$fired ) {
				$fired = true;
				$this->assertTrue( $this->race_other( fn() => follow_sign_in( 7, self::y(), self::race_idp() ) ) );
			}
		);

		$followed = $this->race_other( fn() => follow_sign_in( 7, self::x(), $idp ) );

		$this->assertTrue( $fired, "the stall at $point fired" );
		$this->assertFalse( $followed, 'the late request says its rows are not the account\'s' );
		$this->assertSame( [ self::y() ], $this->race_rows( 7 ), "stall at $point: the takeover's binding row" );
		$this->assertSame( [ '1' ], $this->race_rows( 7, self::INDEX . self::y() ), 'its index row' );
		$this->assertSame( [], $this->race_rows( 7, self::INDEX . self::x() ), 'no index row of the late request\'s NameID' );
		$this->assertSame( [], $this->race_rows( 7, self::INDEX . $old ) );
		$this->assertSame( [ self::race_idp() ], $this->race_rows( 7, self::IDP_META ), 'the takeover\'s IdP, once' );
		$this->assertSame( [], $this->race_lock_rows() );

		// And the next sign-in of the takeover's NameID has nothing to write.
		$this->race_start_counting();
		$this->assertTrue( $this->race_other( fn() => follow_sign_in( 7, self::y(), self::race_idp() ) ) );
		$this->assertSame( [], $GLOBALS['wpdb']->queries );
		$this->assertSame( [], $this->race_writes() );
	}

	public static function off_mode_points(): array {
		$x = self::race_hash( 'x-id' );

		return [
			'the delete of the old index row'           => [ 'meta:delete:' . self::INDEX . '{old}', self::race_idp() ],
			'the swap of the binding row'               => [ 'meta:update:' . self::KEY, self::race_idp() ],
			'inside the insert of the new index row'    => [ 'meta:insert:' . self::INDEX . $x, self::race_idp() ],
			'after the insert of the new index row'     => [ 'meta:added:' . self::INDEX . $x, self::race_idp() ],
			'the release'                               => [ 'store:unlock', self::race_idp() ],
		];
	}

	public function test_off_mode_the_residual_a_late_idp_swap_lands_when_the_takeover_left_the_value_it_read(): void {
		putenv( 'VIP_SAML_IDENTITY_BINDING=off' );
		$old = self::race_hash( 'old-id' );
		$this->assertTrue( $this->race_other( fn() => follow_sign_in( 7, $old, self::race_idp() ) ) );

		// H1 signs in as X under another IdP and is stalled in the last statement, the swap of the IdP row. The
		// takeover signs in as Y under the IdP already recorded, so it leaves the IdP row as H1 read it.
		$GLOBALS['wpdb']->stall(
			'meta:update:' . self::IDP_META,
			self::STALL,
			function () {
				$this->assertTrue( $this->race_other( fn() => follow_sign_in( 7, self::y(), self::race_idp() ) ) );
			}
		);

		$this->assertFalse( $this->race_other( fn() => follow_sign_in( 7, self::x(), self::IDP_B ) ) );

		// The swap names the value read, and the row still holds it: the one late statement lands. Off mode
		// enforces nothing and compares no IdP; the next sign-in puts its own IdP back.
		$this->assertSame( [ self::y() ], $this->race_rows( 7 ) );
		$this->assertSame( [ self::IDP_B ], $this->race_rows( 7, self::IDP_META ), 'the residual, stated' );
		$this->assertTrue( $this->race_other( fn() => follow_sign_in( 7, self::y(), self::race_idp() ) ) );
		$this->assertSame( [ self::race_idp() ], $this->race_rows( 7, self::IDP_META ) );
	}

	public function test_off_mode_a_late_first_row_is_taken_back(): void {
		putenv( 'VIP_SAML_IDENTITY_BINDING=off' );
		$fired = false;

		// The account has no row yet: H1's binding row is an insert, and it stalls inside it.
		$GLOBALS['wpdb']->stall(
			'meta:insert:' . self::KEY,
			self::STALL,
			function () use ( &$fired ) {
				$fired = true;
				$this->assertTrue( $this->race_other( fn() => follow_sign_in( 7, self::y(), self::race_idp() ) ) );
			}
		);

		$this->assertFalse( $this->race_other( fn() => follow_sign_in( 7, self::x(), self::race_idp() ) ) );
		$this->assertTrue( $fired );
		$this->assertSame( [ self::y() ], $this->race_rows( 7 ), 'the late row is gone, by its meta ID; the takeover\'s stays' );
		$this->assertSame( [ '1' ], $this->race_rows( 7, self::INDEX . self::y() ) );
		$this->assertSame( [], $this->race_rows( 7, self::INDEX . self::x() ) );
	}

	// ---------------------------------------------------------------------------------------------------------------
	// Cost: none of this adds a statement to a sign-in.
	// ---------------------------------------------------------------------------------------------------------------

	public function test_a_bound_sign_in_with_nothing_to_refresh_issues_no_statement_and_no_write(): void {
		[ $first ] = $this->race_sign_in( self::EMAIL, 'x-id', 'a' );
		$this->assertNull( $first );
		$this->race_start_counting();

		[ $error, $log ] = $this->race_sign_in( self::EMAIL, 'x-id', 'a' );

		$this->race_assert_passed( $error, $log );
		$this->assertSame( [], $GLOBALS['wpdb']->queries, 'no store statement' );
		$this->assertSame( [], $this->race_writes(), 'no user meta write' );
	}

	public function test_a_first_login_issues_the_statements_it_issued_before_the_fix_batch(): void {
		$this->race_start_counting();

		[ $error, $log ] = $this->race_sign_in( self::EMAIL, 'x-id', 'a' );

		$this->race_assert_passed( $error, $log );
		$this->assertSame( [ 'lock', 'claim', 'unlock' ], $this->race_statements(), 'three store statements, as on 1688a29' );
		$this->assertSame( [ 'add_user_meta', 'add_user_meta', 'add_user_meta', 'add_user_meta' ], $this->race_writes(), 'four user meta writes, as many as on 1688a29 (which wrote the index row with update_user_meta): the binding, the IdP, the index row, the certificate' );
		$this->assertSame( self::whole( 'X' ), $this->state( 7 ) );
	}
}
