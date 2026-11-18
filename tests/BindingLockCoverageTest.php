<?php
/**
 * PA-vip-sso-160: every write to a binding or approval row happens under that
 * account's lock (plan 0.13.0 section 3.1, decision D2).
 *
 * 0.12.1 wrote four kinds of row outside the lock: the certificate set and
 * the IdP of a bound account (at its sign-in), the logout index row (at
 * `set_logged_in_cookie`), the off-mode rows, and the operator's approval. An
 * `unbind` that ran between such a sign-in's read and its write left an
 * orphan certificate, IdP or index row that nothing removed (verify 0.11.0 r4
 * V4-02). The tests force that order through the store shim's hooks: they
 * are red on 0.12.1 (ca6abb3) and green here.
 */

use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/BindingRaceHarness.php';

use function WPVIP\SSO\Identity\approve_next_sign_in;
use function WPVIP\SSO\Identity\clear_binding;
use function WPVIP\SSO\Identity\last_write_failure;
use function WPVIP\SSO\Identity\pending_approval;
use function WPVIP\SSO\Identity\stored_binding;
use function WPVIP\SSO\Identity\write_binding;
use function WPVIP\SSO\Security\index_name_id;
use function WPVIP\SSO\Store\unlock_account;

class BindingLockCoverageTest extends TestCase {

	use BindingRaceHarness;

	private const EMAIL     = 'pat@corp.example';
	private const KEY       = '_vip_saml_name_id_hash';
	private const IDP_META  = '_vip_saml_name_id_idp';
	private const CERT_META = '_vip_saml_name_id_cert';

	protected function setUp(): void {
		$this->race_set_up();
		$this->race_install_chain();
	}

	protected function tearDown(): void {
		$this->race_tear_down();
	}

	/** An `unbind` of the account, as another request: what `wp vip-sso unbind` runs. Returns whether it removed anything. */
	private function unbind( int $user_id ): bool {
		return (bool) $this->race_other( static fn() => clear_binding( $user_id ) );
	}

	// --- the three orphans (red on 0.12.1) --------------------------------------

	/**
	 * Verify 0.11.0 r4's probe: an operator-bound account has no certificate
	 * recorded, so its first sign-in records the set. `unbind` lands after the
	 * sign-in read the binding and before it writes.
	 */
	public function test_a_certificate_refresh_racing_unbind_leaves_no_orphan_and_is_refused_binding_busy(): void {
		$this->race_user( 7, self::EMAIL );
		$this->race_bind_raw( 7, self::EMAIL );
		$unbound = null;

		$GLOBALS['wpdb']->interleave(
			'meta:read:' . self::CERT_META,
			function () use ( &$unbound ) {
				$unbound = $this->unbind( 7 );
			}
		);

		[ $error, $log ] = $this->race_sign_in( self::EMAIL, self::EMAIL );

		$this->assertTrue( $unbound, 'the unbind ran between the read and the write, and removed the binding' );
		$this->assertSame( [], $this->race_rows( 7, self::CERT_META ), 'no orphan certificate row' );
		$this->assertSame( [], $this->race_binding_keys( 7 ), 'the account has no binding row of any kind' );
		$this->race_assert_refused( $error, $log, 7, 'binding_busy' );
		$this->assertSame( [], $this->race_lock_rows(), 'the lock is given back' );
	}

	/** Per-site mode: a binding with no IdP recorded records the verifying IdP at the sign-in. */
	public function test_an_idp_refresh_racing_unbind_leaves_no_orphan_in_per_site_mode(): void {
		$this->race_per_site_network();
		$this->race_user( 7, self::EMAIL );
		$this->race_bind_raw( 7, self::EMAIL );
		$unbound = null;

		$GLOBALS['wpdb']->interleave(
			'meta:read:' . self::IDP_META,
			function () use ( &$unbound ) {
				$unbound = $this->unbind( 7 );
			}
		);

		[ $error, $log ] = $this->race_sign_in( self::EMAIL, self::EMAIL );

		$this->assertTrue( $unbound );
		$this->assertSame( [], $this->race_rows( 7, self::IDP_META ), 'no orphan IdP row' );
		$this->assertSame( [], $this->race_binding_keys( 7 ) );
		$this->race_assert_refused( $error, $log, 7, 'binding_busy' );
	}

	/** Single site: the recorded IdP follows a changed entityId, and the set follows it. */
	public function test_an_idp_change_racing_unbind_leaves_no_orphan_on_a_single_site(): void {
		$this->race_user( 7, self::EMAIL );
		$this->assertTrue( write_binding( 7, self::race_hash( self::EMAIL ), 'first_login', false, 'https://idp-old.corp.example/realm', self::race_fp() ) );
		$unbound = null;

		$GLOBALS['wpdb']->interleave(
			'meta:read:' . self::IDP_META,
			function () use ( &$unbound ) {
				$unbound = $this->unbind( 7 );
			}
		);

		[ $error, $log ] = $this->race_sign_in( self::EMAIL, self::EMAIL );

		$this->assertTrue( $unbound );
		$this->assertSame( [], $this->race_binding_keys( 7 ), 'neither the IdP row nor a certificate row is left' );
		$this->race_assert_refused( $error, $log, 7, 'binding_busy' );
	}

	/**
	 * A binding whose logout index row is missing gets it back at the sign-in.
	 * 0.12.1 added it at `set_logged_in_cookie`, outside the lock: an unbind
	 * between that callback's read and its add left the index row behind. Here
	 * the add happens under the lock, so the unbind that arrives then is told
	 * the account is busy and removes nothing.
	 */
	public function test_an_index_re_add_racing_unbind_leaves_no_orphan(): void {
		$this->race_user( 7, self::EMAIL );
		$hash = $this->race_bind_raw( 7, self::EMAIL, false );
		update_user_meta( 7, self::CERT_META, self::race_fp() );
		update_user_meta( 7, self::IDP_META, self::race_idp() );
		$unbound = null;

		// The second read of the index key: on 0.12.1 that is the cookie callback's, right before its add.
		$GLOBALS['wpdb']->interleave(
			'meta:read:_vip_saml_nid_' . $hash,
			function () use ( &$unbound ) {
				$unbound = $this->unbind( 7 );
			},
			1
		);

		[ $error, $log ] = $this->race_sign_in( self::EMAIL, self::EMAIL );

		if ( ! $error ) {
			$GLOBALS['vip_simple_saml_authenticating'] = true;
			$this->race_asserting( self::EMAIL );
			index_name_id( 'cookie', 0, 0, 7 );
		}

		$bound   = [] !== $this->race_rows( 7 );
		$indexed = [] !== $this->race_rows( 7, '_vip_saml_nid_' . $hash );

		$this->assertSame( $bound, $indexed, 'an index row only with its binding: no orphan' );
		$this->assertFalse( $unbound, 'the unbind found the account lock held and removed nothing' );
		$this->race_assert_passed( $error, $log );
		$this->assertSame( [ $hash ], $this->race_rows( 7 ) );
		$this->assertSame( [ '1' ], $this->race_rows( 7, '_vip_saml_nid_' . $hash ), 'the index row is back' );
		$this->assertSame( [], $this->race_lock_rows() );
	}

	/** The same account, the unbind landing between the sign-in's read and its lock: the sign-in finds it gone. */
	public function test_an_index_re_add_whose_account_was_unbound_before_the_lock_is_refused(): void {
		$this->race_user( 7, self::EMAIL );
		$hash = $this->race_bind_raw( 7, self::EMAIL, false );
		update_user_meta( 7, self::CERT_META, self::race_fp() );
		update_user_meta( 7, self::IDP_META, self::race_idp() );

		$GLOBALS['wpdb']->interleave(
			'store:insert_replay',
			function () {
				$this->assertTrue( $this->unbind( 7 ) );
			}
		);

		[ $error, $log ] = $this->race_sign_in( self::EMAIL, self::EMAIL );

		$this->race_assert_refused( $error, $log, 7, 'binding_busy' );
		$this->assertSame( [], $this->race_binding_keys( 7 ), 'no index row for an account that is no longer bound' );
		$this->assertSame( [], $this->race_rows( 7, '_vip_saml_nid_' . $hash ) );
	}

	// --- decision D2 -------------------------------------------------------------

	public function test_a_bound_sign_in_that_must_write_is_refused_binding_busy_while_the_lock_is_held(): void {
		$this->race_user( 7, self::EMAIL );
		$this->race_bind_raw( 7, self::EMAIL );
		$token  = $this->race_hold_lock( 7 );
		$before = $GLOBALS['__wp_user_meta'][7];
		$this->race_start_counting();

		[ $error, $log ] = $this->race_sign_in( self::EMAIL, self::EMAIL );

		$this->race_assert_refused( $error, $log, 7, 'binding_busy' );
		$this->assertSame( $before, $GLOBALS['__wp_user_meta'][7], 'nothing was written' );
		$this->assertSame( [], $this->race_writes() );
		$this->assertSame( [ $token ], array_column( array_values( $this->race_lock_rows() ), 1 ), "the holder's lock is untouched" );

		// The holder lets go; the person signs in again and the set is recorded.
		unlock_account( 7, $token );
		[ $error, $log ] = $this->race_sign_in( self::EMAIL, self::EMAIL );
		$this->race_assert_passed( $error, $log );
		$this->assertSame( [ self::race_fp() ], $this->race_rows( 7, self::CERT_META ) );
	}

	public function test_a_bound_sign_in_that_must_write_is_refused_store_unavailable_when_the_lock_table_cannot_decide(): void {
		$this->race_user( 7, self::EMAIL );
		$this->race_bind_raw( 7, self::EMAIL );
		$before = $GLOBALS['__wp_user_meta'][7];
		$GLOBALS['wpdb']->set_mode( 'query_failed' );

		[ $error, $log ] = $this->race_sign_in( self::EMAIL, self::EMAIL );

		$this->race_assert_refused( $error, $log, 7, 'store_unavailable' );
		$this->assertSame( $before, $GLOBALS['__wp_user_meta'][7], 'nothing was written' );
	}

	// --- cost --------------------------------------------------------------------

	public function test_a_bound_sign_in_with_nothing_to_refresh_issues_no_statement_and_no_write(): void {
		$this->race_user( 7, self::EMAIL );
		$this->assertTrue( write_binding( 7, self::race_hash( self::EMAIL ), 'first_login', false, self::race_idp(), self::race_fp() ) );
		$before = $GLOBALS['__wp_user_meta'][7];
		$this->race_start_counting();

		[ $error, $log ] = $this->race_sign_in( self::EMAIL, self::EMAIL );

		$this->race_assert_passed( $error, $log );
		$this->assertSame( [], $GLOBALS['wpdb']->queries, 'no statement of any kind: 0 added' );
		$this->assertSame( [], $this->race_writes() );
		$this->assertSame( $before, $GLOBALS['__wp_user_meta'][7] );

		// Nor does the cookie callback, which no longer writes outside off mode.
		$GLOBALS['vip_simple_saml_authenticating'] = true;
		$this->race_asserting( self::EMAIL );
		index_name_id( 'cookie', 0, 0, 7 );
		$this->assertSame( [], $GLOBALS['wpdb']->queries );
		$this->assertSame( [], $this->race_writes() );
	}

	/**
	 * PA-vip-sso-167 split this test in two. Its fixture was a binding with no index row, and such a binding now has
	 * the NameID's claim settled before it is made whole (the test after this one), which is two store statements
	 * more on that path only. The pin this test exists for is kept on a binding that has its index row: a bound
	 * sign-in that records the IdP and the certificate set costs the lock insert and its release, and nothing else.
	 */
	public function test_a_bound_sign_in_that_writes_costs_the_lock_insert_and_its_release_and_no_other_statement(): void {
		$this->race_user( 7, self::EMAIL );
		$hash  = $this->race_bind_raw( 7, self::EMAIL );
		$index = $this->race_rows( 7, '_vip_saml_nid_' . $hash );
		$this->race_start_counting();

		[ $error, $log ] = $this->race_sign_in( self::EMAIL, self::EMAIL );

		$this->race_assert_passed( $error, $log );
		$this->assertSame( [ 'lock', 'unlock' ], $this->race_statements(), 'the lock insert and the release delete, nothing else' );
		$this->assertSame( [ self::race_idp() ], $this->race_rows( 7, self::IDP_META ), 'the IdP is recorded' );
		$this->assertSame( [ self::race_fp() ], $this->race_rows( 7, self::CERT_META ), 'the certificate set is recorded' );
		$this->assertSame( $index, $this->race_rows( 7, '_vip_saml_nid_' . $hash ), 'the index row is as it was' );
		// PA-vip-sso-167: an IdP row that does not exist yet is added (and can be taken back), not written with update_user_meta().
		$this->assertSame( [ 'add_user_meta', 'add_user_meta' ], $this->race_writes(), 'the IdP row, then the certificate' );
		$this->assertSame( [], $this->race_lock_rows(), 'released' );

		// The next sign-in has nothing left to write.
		$this->race_start_counting();
		[ $error, $log ] = $this->race_sign_in( self::EMAIL, self::EMAIL );
		$this->race_assert_passed( $error, $log );
		$this->assertSame( [], $GLOBALS['wpdb']->queries );
	}

	/** The other half: a binding row with no index row. The claim is settled first, with the store's existing statements. */
	public function test_a_bound_sign_in_whose_binding_has_no_index_row_settles_the_claim_before_it_writes(): void {
		$this->race_user( 7, self::EMAIL );
		$hash = $this->race_bind_raw( 7, self::EMAIL, false );
		$this->race_start_counting();

		[ $error, $log ] = $this->race_sign_in( self::EMAIL, self::EMAIL );

		$this->race_assert_passed( $error, $log );
		$this->assertSame( [ 'lock', 'claim', 'owner', 'unlock' ], $this->race_statements(), 'the claim insert finds a row, the owner read says it is this account\'s' );
		$this->assertSame( [ self::race_idp() ], $this->race_rows( 7, self::IDP_META ), 'the IdP is recorded' );
		$this->assertSame( [ self::race_fp() ], $this->race_rows( 7, self::CERT_META ), 'the certificate set is recorded' );
		$this->assertSame( [ '1' ], $this->race_rows( 7, '_vip_saml_nid_' . $hash ), 'the index row is back' );
		$this->assertSame( [ 'add_user_meta', 'add_user_meta', 'add_user_meta' ], $this->race_writes(), 'the IdP row, the certificate, the index row, in that order' );
		$this->assertSame( [], $this->race_lock_rows(), 'released' );

		// The next sign-in has nothing left to write.
		$this->race_start_counting();
		[ $error, $log ] = $this->race_sign_in( self::EMAIL, self::EMAIL );
		$this->race_assert_passed( $error, $log );
		$this->assertSame( [], $GLOBALS['wpdb']->queries );
		$this->assertSame( [], $this->race_writes() );
	}

	public function test_every_write_of_a_refresh_lands_while_the_lock_is_held(): void {
		$this->race_user( 7, self::EMAIL );
		$hash = $this->race_bind_raw( 7, self::EMAIL, false );
		$held = [];

		// PA-vip-sso-167: the IdP row is added where none is recorded, so its point is `meta:add`.
		foreach ( [ 'meta:add:' . self::IDP_META, 'meta:add:' . self::CERT_META, 'meta:add:_vip_saml_nid_' . $hash ] as $point ) {
			$GLOBALS['wpdb']->interleave(
				$point,
				function () use ( &$held, $point ) {
					$held[ $point ] = count( $this->race_lock_rows() );
				}
			);
		}

		[ $error, $log ] = $this->race_sign_in( self::EMAIL, self::EMAIL );

		$this->race_assert_passed( $error, $log );
		$this->assertSame(
			[
				'meta:add:' . self::IDP_META           => 1,
				'meta:add:' . self::CERT_META          => 1,
				'meta:add:_vip_saml_nid_' . $hash => 1,
			],
			$held,
			'each write found exactly one lock row: this account\'s'
		);
	}

	// --- the decision is made again under the lock ---------------------------------

	public function test_a_refusal_decided_on_the_fresh_rows_under_the_lock_refuses_and_gives_the_lock_back(): void {
		$this->race_user( 7, self::EMAIL );
		$this->race_bind_raw( 7, self::EMAIL, false );
		update_user_meta( 7, self::CERT_META, self::race_fp( 'a' ) );
		update_user_meta( 7, self::IDP_META, self::race_idp() );

		// Between the cached decision (index row missing: write) and the lock, the set becomes another certificate's.
		$GLOBALS['wpdb']->interleave(
			'store:insert_replay',
			static function () {
				update_user_meta( 7, '_vip_saml_name_id_cert', self::race_fp( 'b' ) );
				$GLOBALS['__wp_write_calls'] = [];
			}
		);
		$this->race_start_counting();

		[ $error, $log ] = $this->race_sign_in( self::EMAIL, self::EMAIL );

		$this->race_assert_refused( $error, $log, 7, '', 'idp_cert_mismatch' );
		$this->assertSame( [], $this->race_writes(), 'a refusal writes nothing' );
		$this->assertSame( [ 'lock', 'unlock' ], $this->race_statements(), 'the decision was made again under the lock, and the lock given back' );
		$this->assertSame( [], $this->race_lock_rows() );
	}

	public function test_a_transient_name_id_on_a_bound_account_decides_and_writes_nothing(): void {
		$this->race_user( 7, self::EMAIL );
		$this->assertTrue( write_binding( 7, self::race_hash( self::EMAIL ), 'first_login', false, 'https://idp-old.corp.example/realm', self::race_fp() ) );
		$before = $GLOBALS['__wp_user_meta'][7];
		$this->race_start_counting();

		$stored = stored_binding( 7 );
		\WPVIP\SSO\Identity\refresh_bound_account( 7, $stored, self::race_idp(), [ 'signers' => [ self::race_fp() ], 'rotation' => [], 'configured' => [ self::race_fp() ] ], false );

		$this->assertSame( $before, $GLOBALS['__wp_user_meta'][7] );
		$this->assertSame( [], $GLOBALS['wpdb']->queries, 'no lock when the sign-in may not write' );
	}

	// --- the pure decision --------------------------------------------------------

	/** @dataProvider provide_decisions */
	public function test_the_refresh_decision_is_pure_and_carries_the_0_12_1_rules( array $stored, string $idp, array $certs, array $expected ): void {
		$stored += [ 'state' => 'bound', 'hash' => self::race_hash( self::EMAIL ), 'source' => 'operator', 'at' => 1, 'idp' => '', 'cert' => '', 'certs' => [], 'indexed' => true ];
		$certs  += [ 'signers' => [], 'rotation' => [], 'configured' => [] ];
		$this->race_start_counting();

		$log      = self::race_audit_log_of(
			static function () use ( $stored, $idp, $certs, &$decision ) {
				$decision = \WPVIP\SSO\Identity\refresh_decision( $stored, $idp, $certs );
			}
		);
		$decision = array_intersect_key( $decision, $expected );
		ksort( $decision );
		ksort( $expected );

		$this->assertSame( $expected, $decision );
		$this->assertSame( '', $log, 'no audit line' );
		$this->assertSame( [], $this->race_writes(), 'no write' );
		$this->assertSame( [], $GLOBALS['wpdb']->queries, 'no statement' );
	}

	public static function provide_decisions(): array {
		$a   = self::race_fp( 'a' );
		$b   = self::race_fp( 'b' );
		$idp = self::race_idp();
		$old = 'https://idp-old.corp.example/realm';

		return [
			'current: nothing to write'                              => [
				[ 'idp' => $idp, 'certs' => [ $a ] ],
				$idp,
				[ 'signers' => [ $a ], 'configured' => [ $a ] ],
				[ 'refuse' => '', 'certs' => [ $a ], 'idp' => '', 'index' => false, 'rotated' => false, 'write' => false ],
			],
			'no set recorded: the configured set, the signer last'   => [
				[ 'idp' => $idp ],
				$idp,
				[ 'signers' => [ $a ], 'rotation' => [ $b ], 'configured' => [ $a, $b ] ],
				[ 'refuse' => '', 'certs' => [ $b, $a ], 'rotated' => false, 'write' => true ],
			],
			'no set recorded and no signer: nothing recorded'        => [
				[ 'idp' => $idp ],
				$idp,
				[ 'configured' => [ $a ] ],
				[ 'refuse' => '', 'certs' => [], 'write' => false ],
			],
			'a set and no signer: refused'                           => [
				[ 'idp' => $idp, 'certs' => [ $a ] ],
				$idp,
				[ 'configured' => [ $a ] ],
				[ 'refuse' => 'idp_cert_mismatch', 'write' => false ],
			],
			'a signer outside the set: refused'                      => [
				[ 'idp' => $idp, 'certs' => [ $a ] ],
				$idp,
				[ 'signers' => [ $b ], 'configured' => [ $a ] ],
				[ 'refuse' => 'idp_cert_mismatch', 'write' => false ],
			],
			'the rotation certificate signs: accepted, set unioned'  => [
				[ 'idp' => $idp, 'certs' => [ $a ] ],
				$idp,
				[ 'signers' => [ $b ], 'rotation' => [ $b ], 'configured' => [ $a, $b ] ],
				[ 'refuse' => '', 'certs' => [ $a, $b ], 'rotated' => true, 'write' => true ],
			],
			'the entityId changed: the set and the IdP follow it'    => [
				[ 'idp' => $old, 'certs' => [ $b ] ],
				$idp,
				[ 'signers' => [ $a ], 'configured' => [ $a ] ],
				[ 'refuse' => '', 'certs' => [ $a ], 'idp' => $idp, 'rotated' => false, 'write' => true ],
			],
			'no IdP recorded: it is recorded'                        => [
				[ 'certs' => [ $a ] ],
				$idp,
				[ 'signers' => [ $a ], 'configured' => [ $a ] ],
				[ 'refuse' => '', 'idp' => $idp, 'write' => true ],
			],
			'the index row is missing: it is added'                  => [
				[ 'idp' => $idp, 'certs' => [ $a ], 'indexed' => false ],
				$idp,
				[ 'signers' => [ $a ], 'configured' => [ $a ] ],
				[ 'refuse' => '', 'idp' => '', 'index' => true, 'write' => true ],
			],
		];
	}

	public function test_the_refresh_decision_refuses_a_binding_recorded_under_another_idp_in_per_site_mode(): void {
		$this->race_per_site_network();
		$a = self::race_fp();

		$decision = \WPVIP\SSO\Identity\refresh_decision(
			[ 'state' => 'bound', 'hash' => self::race_hash( self::EMAIL ), 'idp' => 'https://idp-other.corp.example/realm', 'certs' => [ $a ], 'indexed' => true ],
			self::race_idp(),
			[ 'signers' => [ $a ], 'rotation' => [], 'configured' => [ $a ] ]
		);

		$this->assertSame( 'identity_mismatch', $decision['refuse'] );
		$this->assertSame( [ 'mismatch' => 'idp' ], $decision['extra'] );
		$this->assertFalse( $decision['write'] );
	}

	// --- off mode ------------------------------------------------------------------

	private function off_mode_sign_in( int $user_id, string $name_id ): void {
		$GLOBALS['vip_simple_saml_authenticating'] = true;
		$this->race_asserting( $name_id, null );
		index_name_id( 'cookie', 0, 0, $user_id );
	}

	public function test_off_mode_writes_under_the_lock_and_only_when_a_row_changes(): void {
		putenv( 'VIP_SAML_IDENTITY_BINDING=off' );
		$this->race_user( 7, self::EMAIL );
		$old = self::race_hash( 'old-id' );
		$new = self::race_hash( 'new-id' );
		$this->race_start_counting();

		$this->off_mode_sign_in( 7, 'old-id' );

		$this->assertSame( [ 'lock', 'unlock' ], $this->race_statements() );
		$this->assertSame( [ $old ], $this->race_rows( 7 ) );
		$this->assertSame( [ '1' ], $this->race_rows( 7, '_vip_saml_nid_' . $old ) );
		$this->assertSame( [ self::race_idp() ], $this->race_rows( 7, self::IDP_META ) );

		// The same NameID again: nothing differs, so no lock and no write.
		$this->race_start_counting();
		$this->off_mode_sign_in( 7, 'old-id' );
		$this->assertSame( [], $GLOBALS['wpdb']->queries );
		$this->assertSame( [], $this->race_writes() );

		// Another NameID: the rows follow, exactly as 0.6.0 moved them.
		$this->race_start_counting();
		$this->off_mode_sign_in( 7, 'new-id' );
		$this->assertSame( [ 'lock', 'unlock' ], $this->race_statements() );
		$this->assertSame( [ $new ], $this->race_rows( 7 ) );
		$this->assertSame( [], $this->race_rows( 7, '_vip_saml_nid_' . $old ) );
		$this->assertSame( [ '1' ], $this->race_rows( 7, '_vip_saml_nid_' . $new ) );
		$this->assertSame( [], $this->race_lock_rows() );
	}

	public function test_off_mode_skips_the_write_when_the_lock_is_busy_and_the_next_sign_in_does_it(): void {
		putenv( 'VIP_SAML_IDENTITY_BINDING=off' );
		$this->race_user( 7, self::EMAIL );
		$token = $this->race_hold_lock( 7 );
		$this->race_start_counting();

		$this->off_mode_sign_in( 7, 'old-id' );

		$this->assertSame( [], $this->race_writes(), 'off mode enforces nothing: a busy lock skips the write' );
		$this->assertArrayNotHasKey( 7, $GLOBALS['__wp_user_meta'] );

		unlock_account( 7, $token );
		$this->off_mode_sign_in( 7, 'old-id' );
		$this->assertSame( [ self::race_hash( 'old-id' ) ], $this->race_rows( 7 ) );
	}

	public function test_off_mode_racing_unbind_leaves_no_orphan(): void {
		putenv( 'VIP_SAML_IDENTITY_BINDING=off' );
		$this->race_user( 7, self::EMAIL );
		$this->off_mode_sign_in( 7, 'old-id' );
		$new     = self::race_hash( 'new-id' );
		$unbound = null;

		// The unbind arrives when the sign-in is about to write the new index row (added since PA-vip-sso-167, as
		// there is none yet).
		$GLOBALS['wpdb']->interleave(
			'meta:add:_vip_saml_nid_' . $new,
			function () use ( &$unbound ) {
				$unbound = $this->unbind( 7 );
			}
		);

		$this->off_mode_sign_in( 7, 'new-id' );

		$this->assertFalse( $unbound, 'the unbind found the lock held and removed nothing' );
		$this->assertSame( [ $new ], $this->race_rows( 7 ), 'the account is whole' );
		$this->assertSame( [ '1' ], $this->race_rows( 7, '_vip_saml_nid_' . $new ) );
	}

	// --- the operator's writers -----------------------------------------------------

	public function test_an_approval_is_written_under_the_lock(): void {
		$this->race_user( 7, self::EMAIL, [ 'administrator' ] );
		$held = [];

		// PA-vip-sso-167: every delete names a value read under the lock, so an IdP row that does not exist costs no
		// statement, and the approval row is added where there is none.
		foreach ( [ 'meta:delete:_vip_saml_bind_next_idp', 'meta:add:_vip_saml_bind_next' ] as $point ) {
			$GLOBALS['wpdb']->interleave(
				$point,
				function () use ( &$held, $point ) {
					$held[ $point ] = count( $this->race_lock_rows() );
				}
			);
		}
		$this->race_start_counting();

		$expires = approve_next_sign_in( 7, 15 );

		$this->assertGreaterThan( time(), $expires );
		$this->assertSame( $expires, pending_approval( 7 ) );
		$this->assertSame( [ 'meta:add:_vip_saml_bind_next' => 1 ], $held, 'the one write found the lock held, and no delete was issued for a row that is not there' );
		$this->assertSame( [ 'lock', 'unlock' ], $this->race_statements() );
		$this->assertSame( [], $this->race_lock_rows() );
	}

	public function test_an_approval_is_not_written_while_the_lock_is_busy_and_the_command_says_busy_retry(): void {
		$this->race_user( 7, self::EMAIL, [ 'administrator' ] );
		$this->race_hold_lock( 7 );

		$this->assertSame( 0, approve_next_sign_in( 7, 15 ), 'nothing written' );
		$this->assertSame( 'binding_busy', last_write_failure() );
		$this->assertSame( 0, pending_approval( 7 ) );
		$this->assertSame( [], $this->race_binding_keys( 7 ) );

		[ $error, $text ] = $this->race_cli( 'bind', [ '7' ], [ 'next-sign-in' => true ] );

		$this->assertNotNull( $error, 'the command ends in an error' );
		$this->assertStringContainsString( 'Busy, retry', $error );
		$this->assertStringNotContainsString( 'Approved the next sign-in', $text );
		$this->assertSame( [], $this->race_binding_keys( 7 ) );
	}

	public function test_an_approval_that_cannot_take_the_lock_table_names_the_table(): void {
		$this->race_user( 7, self::EMAIL, [ 'administrator' ] );
		$GLOBALS['wpdb']->set_mode( 'table_missing' );

		[ $error ] = $this->race_cli( 'bind', [ '7' ], [ 'next-sign-in' => true ] );

		$this->assertStringContainsString( 'install-tables', (string) $error );
		$this->assertSame( [], $this->race_binding_keys( 7 ) );
	}

	public function test_an_operator_bind_removes_a_leftover_approval_before_it_releases_the_lock(): void {
		$this->race_user( 7, self::EMAIL, [ 'administrator' ] );
		$this->assertGreaterThan( 0, approve_next_sign_in( 7, 15, self::race_idp() ) );
		$at_release = null;

		// The operator bind's own release.
		$GLOBALS['wpdb']->interleave(
			'store:unlock',
			function () use ( &$at_release ) {
				$at_release = $this->race_binding_keys( 7 );
			}
		);

		[ $error ] = $this->race_cli( 'bind', [ '7' ], [ 'name-id' => 'operator-id' ] );

		$this->assertNull( $error );
		$this->assertIsArray( $at_release );
		$this->assertNotContains( '_vip_saml_bind_next', $at_release, 'the approval was gone while the lock was still held' );
		$this->assertNotContains( '_vip_saml_bind_next_idp', $at_release );
		$this->assertContains( self::KEY, $at_release, 'and the binding was written' );
		$this->assertSame( 0, pending_approval( 7 ) );
	}
}
