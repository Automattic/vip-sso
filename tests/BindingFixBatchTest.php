<?php
/**
 * Fix batch 1 of 0.13.0, the parts that are not races:
 *
 *  - item 1 (red team VAL-01): a transient-format NameID never signs in to an
 *    account that holds a binding;
 *  - item 6 (review 0.13.0 Q3, red team VAL-08): a certificate set that holds
 *    only a metadata extra accepts only that extra.
 *
 * Driven through VIP SSO's own `wpsimplesaml_match_user` callbacks as
 * bootstrap() registers them (BindingRaceHarness), with real signatures.
 * Red on 1688a29: the transient sign-ins were accepted, and the rotation
 * certificate widened a set made under an extra.
 */

use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/BindingRaceHarness.php';

use function WPVIP\SSO\Identity\refresh_decision;

class BindingFixBatchTest extends TestCase {

	use BindingRaceHarness;

	private const EMAIL     = 'pat@corp.example';
	private const ADMIN     = 'root@corp.example';
	private const KEY       = '_vip_saml_name_id_hash';
	private const IDP_META  = '_vip_saml_name_id_idp';
	private const CERT_META = '_vip_saml_name_id_cert';
	private const TRANSIENT = 'urn:oasis:names:tc:SAML:2.0:nameid-format:transient';
	private const IDP_B     = 'https://idp-b.corp.example/realm';

	protected function setUp(): void {
		$this->race_set_up();
		$this->race_install_chain();
		$this->race_user( 7, self::EMAIL );
		$this->race_user( 3, self::ADMIN, [ 'administrator' ] );
	}

	protected function tearDown(): void {
		$this->race_tear_down();
	}

	/** One sign-in with a transient NameID; the store statements and user meta writes it made are counted from here. */
	private function transient_sign_in( string $email, ?string $signed_by = 'a', string $entity = '' ): array {
		$this->race_format = self::TRANSIENT;
		$this->race_start_counting();

		try {
			return $this->race_sign_in( $email, '_t-' . bin2hex( random_bytes( 6 ) ), $signed_by, $entity );
		} finally {
			$this->race_format = '';
		}
	}

	private function assert_refused_for_format( ?RuntimeException $error, string $log, int $user_id, string $mode = 'strict' ): void {
		$this->assertInstanceOf( RuntimeException::class, $error, 'the sign-in ends' );
		$this->assertSame( 400, $error->getCode() );
		$this->assertSame( 'This sign-in could not be matched to an account.', $error->getMessage(), 'one text for every refusal' );
		$this->assertSame(
			[
				[
					'event'   => 'identity_refused',
					'reason'  => 'identity_mismatch',
					'user_id' => $user_id,
					'mode'    => $mode,
					'detail'  => 'name_id_format',
				],
			],
			self::race_events( $log, 'identity_refused' ),
			'one audit line that names the format mismatch, and nothing from the sign-in'
		);
		$this->assertSame( [], $GLOBALS['wpdb']->queries, 'no store statement' );
		$this->assertSame( [], $this->race_writes(), 'no user meta write' );
	}

	// --- item 1: VAL-01 ----------------------------------------------------------------------------------------------

	public function test_a_transient_name_id_is_refused_for_an_account_bound_at_its_first_sign_in(): void {
		[ $bound ] = $this->race_sign_in( self::EMAIL, 'owner-id', 'a' );
		$this->assertNull( $bound );
		$before = $GLOBALS['__wp_user_meta'][7];

		// Verified by the binding's own certificate: 1688a29 accepted exactly this, with no NameID comparison.
		[ $error, $log ] = $this->transient_sign_in( self::EMAIL, 'a' );

		$this->assert_refused_for_format( $error, $log, 7 );
		$this->assertSame( $before, $GLOBALS['__wp_user_meta'][7], 'the binding is as it was' );

		// The owner still signs in.
		[ $owner, $owner_log ] = $this->race_sign_in( self::EMAIL, 'owner-id', 'a' );
		$this->race_assert_passed( $owner, $owner_log );
	}

	public function test_the_refusal_is_keyed_on_the_binding_row_not_on_a_recorded_certificate(): void {
		// Bound by an operator: a binding row, no certificate, no IdP. 1688a29 looked at the binding only when a
		// certificate was recorded, so this account was not even compared.
		$this->race_bind_raw( 7, 'owner-id' );
		$before = $GLOBALS['__wp_user_meta'][7];

		foreach ( [ 'a', null ] as $signed_by ) {
			[ $error, $log ] = $this->transient_sign_in( self::EMAIL, $signed_by );

			$this->assert_refused_for_format( $error, $log, 7 );
			$this->assertSame( $before, $GLOBALS['__wp_user_meta'][7] );
		}
	}

	public function test_a_transient_name_id_is_refused_for_an_account_with_two_binding_rows_and_clears_nothing(): void {
		$GLOBALS['__wp_user_meta'][7][ self::KEY ]                = self::race_hash( 'one-id' );
		$GLOBALS['__wp_user_meta'][7][ "\0extra\0" . self::KEY ] = [ self::race_hash( 'two-id' ) ];

		[ $error, $log ] = $this->transient_sign_in( self::EMAIL );

		// State `conflict` holds a binding too. The cleanup a persistent NameID triggers is a write; a transient
		// sign-in writes nothing, so the rows stay for the next persistent sign-in to settle.
		$this->assert_refused_for_format( $error, $log, 7 );
		$this->assertSame( [ self::race_hash( 'one-id' ), self::race_hash( 'two-id' ) ], $this->race_rows( 7 ) );
	}

	public function test_first_login_mode_refuses_it_the_same_way(): void {
		putenv( 'VIP_SAML_IDENTITY_BINDING=first-login' );
		$this->race_bind_raw( 7, 'owner-id' );

		[ $error, $log ] = $this->transient_sign_in( self::EMAIL );

		$this->assert_refused_for_format( $error, $log, 7, 'first-login' );
	}

	public function test_an_account_with_no_binding_still_signs_in_with_a_transient_name_id_and_nothing_is_written(): void {
		$this->race_settle( 7 );

		[ $error, $log ] = $this->transient_sign_in( self::EMAIL );

		$this->race_assert_passed( $error, $log, 'unchanged' );
		$this->assertSame( [], $GLOBALS['wpdb']->queries );
		$this->assertSame( [], $this->race_writes() );
		$this->assertSame( [], $this->race_binding_keys( 7 ), 'never a binding from a transient NameID' );

		// A second one, another value: still nothing.
		[ $again, $again_log ] = $this->transient_sign_in( self::EMAIL );
		$this->race_assert_passed( $again, $again_log );
		$this->assertSame( [], $this->race_binding_keys( 7 ) );
	}

	public function test_an_administrator_level_account_is_refused_as_before_bound_or_not(): void {
		[ $error, $log ] = $this->transient_sign_in( self::ADMIN );
		$this->race_assert_refused( $error, $log, 3, 'transient', 'identity_unbindable' );

		$this->race_bind_raw( 3, 'root-id' );

		[ $error, $log ] = $this->transient_sign_in( self::ADMIN );
		$this->race_assert_refused( $error, $log, 3, 'transient', 'identity_unbindable', 'the administrator refusal comes first, as today' );
	}

	public function test_per_site_a_binding_made_under_another_idp_is_still_named_as_that(): void {
		$this->race_per_site_network();
		[ $bound ] = $this->race_sign_in( self::EMAIL, 'owner-id', 'a', self::IDP_B );
		$this->assertNull( $bound );

		[ $error, $log ] = $this->transient_sign_in( self::EMAIL );
		$this->assertNotNull( $error );
		$this->assertSame( 'idp', self::race_events( $log, 'identity_refused' )[0]['mismatch'] ?? '', 'another IdP: refused for that, as today' );

		// Its own IdP: refused for the format.
		[ $error, $log ] = $this->transient_sign_in( self::EMAIL, 'a', self::IDP_B );
		$this->assert_refused_for_format( $error, $log, 7 );
	}

	public function test_the_detail_is_on_the_closed_list(): void {
		$this->assertContains( 'name_id_format', \WPVIP\SSO\Identity\REFUSAL_DETAILS );
	}

	// --- item 6: a set that holds only a metadata extra accepts only that extra ---------------------------------------

	/** The configuration the tests below sign in under: primary a, metadata extras b and c, c also named as VIP_SAML_IDP_CERT_NEW when $rotation. */
	private function configure( bool $rotation ): void {
		$this->race_extras = [ 'b', 'c' ];

		if ( $rotation ) {
			putenv( 'VIP_SAML_IDP_CERT_NEW=' . self::$race_keys['c'][1] );
		}
	}

	public function test_a_set_made_under_an_extra_refuses_the_primary_and_the_rotation_certificate_and_writes_nothing(): void {
		$this->configure( true );

		[ $first, $first_log ] = $this->race_sign_in( self::EMAIL, 'x-id', 'b' );
		$this->race_assert_passed( $first, $first_log, 'first bind, verified by the extra' );
		$this->assertSame( [ self::race_fp( 'b' ) ], $this->race_rows( 7, self::CERT_META ), 'recorded alone' );
		$this->assertSame( 'metadata_extra', self::race_events( $first_log, 'identity_bound' )[0]['cert_source'] ?? '' );

		$before = $GLOBALS['__wp_user_meta'][7];

		// The rotation certificate (VIP_SAML_IDP_CERT_NEW): on 1688a29 it was accepted and the set became
		// [extra, primary, rotation]. The primary: refused then too, and still.
		foreach ( [ 'c' => 'the rotation certificate', 'a' => 'the primary' ] as $signed_by => $what ) {
			$this->race_start_counting();
			[ $error, $log ] = $this->race_sign_in( self::EMAIL, 'x-id', $signed_by );

			$this->race_assert_refused( $error, $log, 7, '', 'idp_cert_mismatch', $what );
			$this->assertSame( [], $GLOBALS['wpdb']->queries, "$what: no store statement" );
			$this->assertSame( [], $this->race_writes(), "$what: nothing written" );
			$this->assertSame( $before, $GLOBALS['__wp_user_meta'][7], "$what: the set is as it was" );
			$this->assertSame( [], self::race_events( $log, 'identity_binding_rotated' ) );
		}

		// The extra it holds still signs in, and writes nothing.
		$this->race_start_counting();
		[ $again, $again_log ] = $this->race_sign_in( self::EMAIL, 'x-id', 'b' );
		$this->race_assert_passed( $again, $again_log );
		$this->assertSame( [], $GLOBALS['wpdb']->queries );
		$this->assertSame( [], $this->race_writes() );

		// The way out: an operator approves the next sign-in, which replaces the binding and its set.
		$this->race_cli( 'bind', [ '7' ], [ 'replace' => true, 'next-sign-in' => true ] );
		[ $rebound, $rebound_log ] = $this->race_sign_in( self::EMAIL, 'x-id', 'a' );
		$this->race_assert_passed( $rebound, $rebound_log );
		$this->assertSame( [ self::race_fp( 'c' ), self::race_fp( 'a' ) ], $this->race_rows( 7, self::CERT_META ), 'the configured set, the signer last' );
	}

	public function test_a_set_made_under_the_primary_still_takes_the_rotation_certificate(): void {
		$this->configure( true );

		[ $first ] = $this->race_sign_in( self::EMAIL, 'x-id', 'a' );
		$this->assertNull( $first );

		[ $error, $log ] = $this->race_sign_in( self::EMAIL, 'x-id', 'c' );

		$this->race_assert_passed( $error, $log, 'unchanged: the rotation carve-out is for sets the operator\'s certificates made' );
		$this->assertContains( self::race_fp( 'c' ), $this->race_rows( 7, self::CERT_META ) );
		$this->assertContains( self::race_fp( 'a' ), $this->race_rows( 7, self::CERT_META ) );
	}

	/**
	 * The decision itself, on fingerprints (no key is made). `configured` is the primary and the rotation certificate.
	 *
	 * @dataProvider decisions
	 */
	public function test_the_decision_for_a_recorded_set( array $held, array $signers, bool $rotation, string $refuse, array $kept ): void {
		$p   = str_repeat( 'a', 64 );
		$r   = str_repeat( 'b', 64 );
		$fp  = [
			'P' => $p,
			'R' => $r,
			'X' => str_repeat( 'c', 64 ),
			'W' => str_repeat( 'd', 64 ),
		];
		$map = static fn( array $names ) => array_map( static fn( $name ) => $fp[ $name ], $names );
		$idp = 'https://idp.corp.example/realm';

		$decision = refresh_decision(
			[
				'state'   => 'bound',
				'hash'    => str_repeat( 'e', 64 ),
				'idp'     => $idp,
				'certs'   => $map( $held ),
				'cert'    => $fp[ end( $held ) ],
				'indexed' => true,
			],
			$idp,
			[
				'signers'    => $map( $signers ),
				'rotation'   => $rotation ? [ $r ] : [],
				'configured' => $rotation ? [ $p, $r ] : [ $p ],
			]
		);

		$this->assertSame( $refuse, $decision['refuse'] );

		if ( '' === $refuse ) {
			$this->assertSame( $map( $kept ), $decision['certs'] );
		} else {
			$this->assertFalse( $decision['write'], 'a refusal writes nothing' );
		}
	}

	public static function decisions(): array {
		return [
			// A set that holds none of the configured certificates: only what it holds.
			'extra only, the extra signs'                                  => [ [ 'X' ], [ 'X' ], true, '', [ 'X' ] ],
			'extra only, the primary signs'                                => [ [ 'X' ], [ 'P' ], true, 'idp_cert_mismatch', [] ],
			'extra only, the rotation certificate signs (red on 1688a29)'  => [ [ 'X' ], [ 'R' ], true, 'idp_cert_mismatch', [] ],
			'extra only, another extra signs'                              => [ [ 'X' ], [ 'W' ], true, 'idp_cert_mismatch', [] ],
			'two extras, the rotation certificate signs (red on 1688a29)'  => [ [ 'X', 'W' ], [ 'R' ], true, 'idp_cert_mismatch', [] ],
			// The same rule, read from the configuration: a set whose certificates the site no longer names as
			// primary or rotation is such a set too, and the rotation certificate does not open it.
			'only a certificate no longer configured, rotation signs'      => [ [ 'W' ], [ 'R' ], true, 'idp_cert_mismatch', [] ],
			// A set with a configured certificate in it: as before.
			'primary set, the rotation certificate signs'                  => [ [ 'P' ], [ 'R' ], true, '', [ 'P', 'R' ] ],
			'primary set, an extra signs'                                  => [ [ 'P' ], [ 'X' ], true, 'idp_cert_mismatch', [] ],
			'primary set, the primary signs'                               => [ [ 'P' ], [ 'P' ], false, '', [ 'P' ] ],
			'a set from before 0.13.0 with both, the rotation signs'       => [ [ 'X', 'P' ], [ 'R' ], true, '', [ 'X', 'P', 'R' ] ],
			'rotation only in the set, the primary signs'                  => [ [ 'R' ], [ 'P' ], true, 'idp_cert_mismatch', [] ],
		];
	}

	public function test_an_entity_id_change_still_writes_the_set_again_for_a_set_made_under_an_extra(): void {
		// Unchanged, and stated: on a single site or in network mode an entityId change is an IdP migration, and
		// the set is written again from the certificate that verified. The extra-only rule is for the same IdP.
		$p = str_repeat( 'a', 64 );
		$x = str_repeat( 'c', 64 );

		$decision = refresh_decision(
			[
				'state'   => 'bound',
				'hash'    => str_repeat( 'e', 64 ),
				'idp'     => 'https://old-idp.corp.example/realm',
				'certs'   => [ $x ],
				'cert'    => $x,
				'indexed' => true,
			],
			'https://idp.corp.example/realm',
			[
				'signers'    => [ $p ],
				'rotation'   => [],
				'configured' => [ $p ],
			]
		);

		$this->assertSame( '', $decision['refuse'] );
		$this->assertSame( [ $p ], $decision['certs'] );
	}
}
