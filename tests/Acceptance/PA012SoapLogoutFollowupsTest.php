<?php
/**
 * Acceptance (PresAux QA): SOAP back-channel logout
 * follow-ups, NON-ADVERSARIAL SCOPE ONLY.
 *
 * Scope (SecUnit, 2026-10-01, under Chris's stop-on-first-block rule): the
 * empty-envelope uniform fault (I-1), the malformed-XML audit reason (I-2)
 * built from the existing internal-entity fixture shape in
 * tests/XxeSoapTest.php:57, replay of a GENUINE signed request (I-4), the
 * replay store layout, refusals not burning an ID, the main-site store on
 * multisite, the SecretHygieneTest widening (REV-2), and the docs. No
 * wrapping, tampering, transform, or parse-differential cases: Expected
 * Output 1 to 4 and the XPath-transform half of 6 belong to the developer's
 * existing fixtures (tests/SoapLogoutWrappingTest.php) and the Security
 * lane's probe re-run.
 *
 * Written from the ticket's Expected Output and Acceptance Criteria only,
 * not from the implementation. Genuine requests come from the existing
 * PA005Fixtures (runtime throwaway keypairs, strict + wantXMLValidation
 * settings). Traceability: vault Projects/vip-sso/reports/qa-plan-followups.md.
 */

use PHPUnit\Framework\TestCase;

use function WPVIP\SSO\Security\extract_soap_body_xml;

use const WPVIP\SSO\Store\KIND_ASSERTION;
use const WPVIP\SSO\Store\KIND_LOGOUT_REQUEST;

require_once __DIR__ . '/PA005Fixtures.php';

class PA012SoapLogoutFollowupsTest extends TestCase {
	use PA005Fixtures {
		setUp as private fixtures_set_up;
		tearDown as private fixtures_tear_down;
	}

	protected function setUp(): void {
		$this->fixtures_set_up();
		$GLOBALS['wpdb']->reset();
		$GLOBALS['__wp_option_rows']     = [];
		$GLOBALS['__wp_write_calls']     = [];
		$GLOBALS['__wp_site_transients'] = [];
		$GLOBALS['__wp_current_blog']    = 1;
		$GLOBALS['__wp_blog_stack']      = [];
		$GLOBALS['__wp_is_multisite']    = false;
	}

	protected function tearDown(): void {
		$this->fixtures_tear_down();
		$GLOBALS['wpdb']->reset();
		$GLOBALS['__wp_option_rows']  = [];
		$GLOBALS['__wp_write_calls']  = [];
		$GLOBALS['__wp_current_blog'] = 1;
		$GLOBALS['__wp_blog_stack']   = [];
		$GLOBALS['__wp_is_multisite'] = false;
	}

	// ------------------------------------------------------------------
	// Helpers
	// ------------------------------------------------------------------

	private static function iso( int $time ): string {
		return gmdate( 'Y-m-d\TH:i:s\Z', $time );
	}

	/** A genuine root-signed request; $not_on_or_after null omits the attribute. */
	private static function genuine( ?int $not_on_or_after, string $email = self::VICTIM_EMAIL ): string {
		$attrs = null === $not_on_or_after ? '' : ' NotOnOrAfter="' . self::iso( $not_on_or_after ) . '"';
		return self::sign( self::logout_request( '_pa012', self::name_id( $email ), '', $attrs ) );
	}

	/** The request's own ID as sent (addSign() replaces the fixture ID). */
	private static function id_of( string $xml ): string {
		$d = new \DOMDocument();
		$d->loadXML( $xml );
		return $d->documentElement->getAttribute( 'ID' );
	}

	/** The logout-request claims in the replay table: hex key => [ kind, expires_at ]. */
	private function rows(): array {
		return $GLOBALS['wpdb']->replay_rows( KIND_LOGOUT_REQUEST );
	}

	private function add_option_calls(): int {
		return count( array_filter( $GLOBALS['__wp_write_calls'], static fn( $f ) => 'add_option' === $f ) );
	}

	private function assertNoReplayRow( string $label = '' ): void {
		$this->assertSame( [], $this->rows(), "{$label}: no replay claim" );
		$this->assertSame( [], $GLOBALS['__wp_option_rows'], "{$label}: no option row either" );
	}

	/** INSERT statements the store ran: the database work of a claim. */
	private function claim_inserts(): int {
		return count( array_filter( $GLOBALS['wpdb']->queries, static fn( $sql ) => 1 === preg_match( '/\AINSERT\b/i', $sql ) ) );
	}

	private function assertNoEvent( array $r, string $event, string $label = '' ): void {
		$this->assertSame( [], array_values( array_filter( $r['audit'], fn( $e ) => ( $e['event'] ?? null ) === $event ) ), "{$label}: no {$event} logged" );
	}

	private function assertAccepted( array $r, string $label = '' ): void {
		$this->assertSame( 200, $r['status'], "{$label}: 200" );
		$this->assertVictimLoggedOut();
		$this->assertNoEvent( $r, 'slo_request_rejected', $label );
		$this->assertNoEvent( $r, 'slo_rejected', $label );
	}

	/** Token fingerprint of a function in src/security.php: code tokens only. */
	private static function fingerprint( string $name ): ?string {
		$t = token_get_all( (string) file_get_contents( dirname( __DIR__, 2 ) . '/src/security.php' ) );
		$n = count( $t );
		for ( $i = 0; $i < $n; $i++ ) {
			if ( ! is_array( $t[ $i ] ) || T_FUNCTION !== $t[ $i ][0] ) {
				continue;
			}
			$j = $i + 1;
			while ( is_array( $t[ $j ] ) && T_WHITESPACE === $t[ $j ][0] ) {
				$j++;
			}
			if ( ! is_array( $t[ $j ] ) || $name !== $t[ $j ][1] ) {
				continue;
			}
			$depth   = 0;
			$code    = '';
			$started = false;
			for ( $k = $i; $k < $n; $k++ ) {
				$tok = $t[ $k ];
				if ( is_array( $tok ) && in_array( $tok[0], [ T_WHITESPACE, T_COMMENT, T_DOC_COMMENT ], true ) ) {
					continue;
				}
				$s     = is_array( $tok ) ? $tok[1] : $tok;
				$code .= $s . ' ';
				if ( '{' === $s || ( is_array( $tok ) && in_array( $tok[0], [ T_CURLY_OPEN, T_DOLLAR_OPEN_CURLY_BRACES ], true ) ) ) {
					$depth++;
					$started = true;
				}
				if ( '}' === $s ) {
					$depth--;
					if ( $started && 0 === $depth ) {
						return hash( 'sha256', $code );
					}
				}
			}
		}
		return null;
	}

	// ------------------------------------------------------------------
	// Expected Output 5 (I-1): empty envelopes, no exception
	// ------------------------------------------------------------------

	/** @dataProvider provide_empty_envelopes */
	public function test_eo5_an_empty_envelope_gets_the_uniform_fault_and_no_message( string $envelope ): void {
		$this->seed_victim();

		try {
			$r = $this->run_soap( $this->auth(), $envelope );
		} catch ( \Throwable $e ) {
			$this->fail( get_class( $e ) . ' escaped process_soap_logout() for ' . json_encode( $envelope ) );
		}

		$this->assertUniformFault( $r, json_encode( $envelope ) );
		$this->assertAuditEntry( $r, [ 'event' => 'slo_request_rejected', 'reason' => 'no_message' ], json_encode( $envelope ) );
		$this->assertVictimUntouched();
		$this->assertNoReplayRow( 'empty envelope' );
	}

	public static function provide_empty_envelopes(): array {
		return [
			'empty string'  => [ '' ],
			'three spaces'  => [ '   ' ],
			'newline'       => [ "\n" ],
			'tab and CRLF'  => [ "\t\r\n" ],
			'many newlines' => [ str_repeat( "\n", 10000 ) ],
		];
	}

	/** AC: extract_soap_body_xml() returns '' for an envelope that is empty after trim(). */
	public function test_ac_extract_soap_body_xml_returns_empty_for_blank_input(): void {
		foreach ( [ '', ' ', "\n", "\t \r\n" ] as $blank ) {
			try {
				$this->assertSame( '', extract_soap_body_xml( $blank ), json_encode( $blank ) );
			} catch ( \Throwable $e ) {
				$this->fail( get_class( $e ) . ' from extract_soap_body_xml( ' . json_encode( $blank ) . ' )' );
			}
		}
	}

	/**
	 * AC: process_soap_logout() never throws for any string input. Benign
	 * garbage only (not XML, partial XML, text in other scripts, NUL bytes).
	 *
	 * @dataProvider provide_non_soap_strings
	 */
	public function test_ac_process_soap_logout_never_throws_and_always_refuses_uniformly( string $input ): void {
		try {
			$r = $this->run_soap( $this->auth(), $input );
		} catch ( \Throwable $e ) {
			$this->fail( get_class( $e ) . ' escaped for ' . json_encode( substr( $input, 0, 40 ) ) );
		}

		$this->assertUniformFault( $r );
		$this->assertNoReplayRow( 'garbage' );
	}

	public static function provide_non_soap_strings(): array {
		return [
			'plain text'        => [ 'hello' ],
			'lone angle'        => [ '<' ],
			'unicode text'      => [ "caf\u{00E9} \u{4E2D}\u{6587} \u{05E9}\u{05DC}\u{05D5}\u{05DD}" ],
			'nul byte'          => [ "a\0b" ],
			'xml, no envelope'  => [ '<root/>' ],
			'envelope, no body' => [ '<soap:Envelope xmlns:soap="' . self::NS_SOAP . '"/>' ],
			'empty body'        => [ '<soap:Envelope xmlns:soap="' . self::NS_SOAP . '"><soap:Body/></soap:Envelope>' ],
			'leading space'     => [ '  <soap:Envelope xmlns:soap="' . self::NS_SOAP . '"><soap:Body/></soap:Envelope>' ],
		];
	}

	// ------------------------------------------------------------------
	// Expected Output 6 (I-2): malformed XML gets its own reason
	// ------------------------------------------------------------------

	/**
	 * The envelope declares an internal entity that the message references:
	 * the envelope parses (no substitution), the extracted message does not
	 * (its reference has no declaration). Shape from
	 * tests/XxeSoapTest.php:57, with a canary text value only.
	 */
	private static function envelope_with_undeclared_entity_in_message(): string {
		$canary = 'PA012_CANARY_' . uniqid();
		return '<?xml version="1.0"?>' . "\n"
			. '<!DOCTYPE soap:Envelope [ <!ENTITY xxe "' . $canary . '"> ]>' . "\n"
			. '<soap:Envelope xmlns:soap="' . self::NS_SOAP . '"><soap:Body>'
			. '<samlp:LogoutRequest xmlns:samlp="' . self::NS_SAMLP . '" xmlns:saml="' . self::NS_SAML . '" ID="_x" Version="2.0" IssueInstant="' . self::now() . '">'
			. '<saml:Issuer>' . self::IDP_ENTITY . '</saml:Issuer>'
			. '<saml:NameID>&xxe;</saml:NameID>'
			. '</samlp:LogoutRequest>'
			. '</soap:Body></soap:Envelope>';
	}

	public function test_eo6_a_message_that_fails_to_parse_is_audited_as_malformed_xml(): void {
		$this->seed_victim();
		$envelope = self::envelope_with_undeclared_entity_in_message();

		// Precondition: the extractor finds the message (so this is the
		// message-parse branch, not no_message).
		$this->assertNotSame( '', extract_soap_body_xml( $envelope ), 'precondition: the envelope parses and the body has a message' );

		$r = $this->run_soap( $this->auth(), $envelope );

		$this->assertUniformFault( $r, 'malformed' );
		$this->assertAuditEntry( $r, [ 'event' => 'slo_request_rejected', 'reason' => 'malformed_xml' ], 'malformed' );
		$this->assertNoEvent( $r, 'saml_transform_refused', 'malformed xml is not a transform refusal' );
		$this->assertVictimUntouched();
		$this->assertNoReplayRow( 'malformed' );
	}

	public function test_eo6_existing_transform_test_is_kept_unchanged(): void {
		$this->assertStringContainsString(
			'function test_an_xpath_transform_gets_the_uniform_fault',
			(string) file_get_contents( dirname( __DIR__ ) . '/SoapLogoutWrappingTest.php' ),
			'the transform half of Expected Output 6 stays covered by the existing test'
		);
	}

	// ------------------------------------------------------------------
	// Expected Output 7 to 9 (I-4): replay of a genuine request
	// ------------------------------------------------------------------

	public function test_eo7_a_genuine_request_works_once_and_its_replay_is_refused(): void {
		$request = self::genuine( time() + 300 );
		$id      = self::id_of( $request );

		$this->seed_victim();
		$first = $this->run_soap( $this->auth(), self::soap( $request ) );
		$this->assertAccepted( $first, 'first' );

		$this->seed_victim();
		$second = $this->run_soap( $this->auth(), self::soap( $request ) );
		$this->assertUniformFault( $second, 'replay' );
		$this->assertVictimUntouched();
		$this->assertAuditEntry( $second, [ 'event' => 'slo_request_rejected', 'reason' => 'replayed', 'request' => substr( md5( $id ), 0, 12 ) ], 'replay' );
		$this->assertNoEvent( $second, 'slo_sessions_ended_via_soap', 'replay' );
		$this->assertAuditLogClean( $second, [ $id ] );
	}

	public function test_eo8_two_different_genuine_requests_for_the_same_user_both_work(): void {
		$a = self::genuine( time() + 300 );
		$b = self::genuine( time() + 300 );
		$this->assertNotSame( self::id_of( $a ), self::id_of( $b ), 'precondition: distinct IDs' );

		$this->seed_victim();
		$this->assertAccepted( $this->run_soap( $this->auth(), self::soap( $a ) ), 'a' );
		$this->seed_victim();
		$this->assertAccepted( $this->run_soap( $this->auth(), self::soap( $b ) ), 'b' );
	}

	public function test_eo9_a_request_without_not_on_or_after_is_remembered_for_a_day(): void {
		$request = self::genuine( null );
		$id      = self::id_of( $request );

		$this->seed_victim();
		$this->assertAccepted( $this->run_soap( $this->auth(), self::soap( $request ) ), 'first' );

		$row = $GLOBALS['wpdb']->replay_row( KIND_LOGOUT_REQUEST, $id );
		$this->assertNotNull( $row, 'claim written' );
		$this->assertEqualsWithDelta( time() + DAY_IN_SECONDS, $row[1], 5, 'SOAP_LOGOUT_REPLAY_TTL: one day' );

		$this->seed_victim();
		$second = $this->run_soap( $this->auth(), self::soap( $request ) );
		$this->assertUniformFault( $second, 'replay within a day' );
		$this->assertAuditEntry( $second, [ 'event' => 'slo_request_rejected', 'reason' => 'replayed', 'request' => substr( md5( $id ), 0, 12 ) ] );
		$this->assertVictimUntouched();
	}

	public function test_eo9_the_replay_ttl_constant_is_one_day(): void {
		$this->assertTrue( defined( 'WPVIP\\SSO\\Security\\SOAP_LOGOUT_REPLAY_TTL' ), 'SOAP_LOGOUT_REPLAY_TTL defined' );
		$this->assertSame( DAY_IN_SECONDS, constant( 'WPVIP\\SSO\\Security\\SOAP_LOGOUT_REPLAY_TTL' ) );
	}

	// ------------------------------------------------------------------
	// AC: the replay store (layout, TTL, separation from sign-in)
	// ------------------------------------------------------------------

	public function test_ac_the_option_prefix_is_gone_and_the_claim_has_its_own_kind(): void {
		$this->assertFalse( defined( 'WPVIP\\SSO\\Security\\SLO_REPLAY_PREFIX' ), 'logout claims are table rows now' );
		$this->assertNotSame( KIND_ASSERTION, KIND_LOGOUT_REQUEST );
	}

	public function test_ac_an_accepted_request_writes_one_replay_table_row_of_its_kind(): void {
		$not_on_or_after = time() + 300;
		$request         = self::genuine( $not_on_or_after );
		$id              = self::id_of( $request );

		$this->seed_victim();
		$this->assertAccepted( $this->run_soap( $this->auth(), self::soap( $request ) ) );

		$rows = $this->rows();
		$this->assertSame( [ \WPVIP\SSO\Store\replay_key( KIND_LOGOUT_REQUEST, $id ) ], array_keys( $rows ), 'one row, keyed on the hash of kind and ID' );
		$this->assertEqualsWithDelta( $not_on_or_after + 60, $rows[ array_key_first( $rows ) ][1], 2, 'NotOnOrAfter + REPLAY_MARGIN' );
		$this->assertSame( 1, $this->claim_inserts(), 'NFR: exactly one insert for an accepted request' );
		$this->assertSame( 0, $this->add_option_calls(), 'and no option write' );
		$this->assertNull( $GLOBALS['wpdb']->replay_row( KIND_ASSERTION, $id ), 'not the sign-in store' );
	}

	public function test_ac_a_short_not_on_or_after_still_keeps_the_row_at_least_a_minute(): void {
		$request = self::genuine( time() + 5 );
		$id      = self::id_of( $request );

		$this->seed_victim();
		$this->assertAccepted( $this->run_soap( $this->auth(), self::soap( $request ) ) );

		$row = $GLOBALS['wpdb']->replay_row( KIND_LOGOUT_REQUEST, $id );
		$this->assertNotNull( $row, 'claim written' );
		$this->assertGreaterThanOrEqual( time() + 60, $row[1], 'max( ..., 60 )' );
	}

	public function test_ac_a_sign_in_claim_with_the_same_id_does_not_block_logout(): void {
		$request = self::genuine( time() + 300 );
		$GLOBALS['wpdb']->seed_replay( KIND_ASSERTION, self::id_of( $request ), time() + 300 );

		$this->seed_victim();
		$this->assertAccepted( $this->run_soap( $this->auth(), self::soap( $request ) ), 'separate kind' );
	}

	public function test_ac_is_replayed_logout_request_claims_once_and_refuses_an_empty_id(): void {
		$fn = 'WPVIP\\SSO\\Security\\is_replayed_logout_request';
		$this->assertTrue( function_exists( $fn ), 'is_replayed_logout_request() exists beside is_replayed_assertion()' );

		$this->assertFalse( (bool) $fn( '_pa012_direct', time() + 300 ), 'first claim: not a replay' );
		$this->assertTrue( (bool) $fn( '_pa012_direct', time() + 300 ), 'second claim: replay' );
		$this->assertFalse( (bool) $fn( '_pa012_direct_2', time() + 300 ), 'a different ID is its own claim' );

		$before = $GLOBALS['wpdb']->queries;
		$this->assertNotFalse( $fn( '', time() + 300 ), 'an empty ID is refused, never accepted' );
		$this->assertSame( $before, $GLOBALS['wpdb']->queries, 'an empty ID asks the store nothing' );
	}

	public function test_ac_replay_helpers_of_the_sign_in_path_are_repinned_for_the_table(): void {
		// Re-pinned on purpose (0.11.0), which moved the claims
		// from add_option() rows to the replay table. History of the pins:
		// 7e05ba2: is_replayed_assertion f6723a12..., add_replay_row 33c2c4a0...,
		//   purge_expired_replay_records d801bdfc...
		// Is_replayed_assertion 6d6e1c26..., add_replay_row 1c90a7e6...
		//   (a per-claim value and the INSERT's affected-row count decided a claim).
		// Now:
		// - is_replayed_assertion(): the legacy site-transient read and the timeout/claim
		//   option rows are gone; empty ID and unbounded refusals are unchanged; the
		//   claim is claim_replay( KIND_ASSERTION, ... ) with the same retention.
		// - add_replay_row() is deleted; its job is claim_replay(), pinned here in its
		//   place: the store's CLAIMED wins, UNAVAILABLE writes one audit line, and
		//   only a win books the purge and the NameID index.
		// (0.13.0): claim_replay() no longer books the NameID index
		//   migration after a win (it is deleted); only the purge is booked.
		// - purge_expired_replay_records(): Store\purge() before the same
		//   delete_expired_transients( true ) call.
		// (0.18.0): is_replayed_assertion() claims replay_scoped_id( $id ), the
		//   entity ID prefix an additional IdP's IDs carry, so one IdP cannot use
		//   up another's. The primary's IDs are keyed as they always were.
		$this->assertSame( 'd6151597a9afd1ce67183bac933382a2a83a1ca79488fa539427dfe278a5a3de', self::fingerprint( 'is_replayed_assertion' ), 'is_replayed_assertion() claims on the replay table' );
		$this->assertSame( 'c4748393adbd67f0f88cfad38eeb6ba4fe6f7deee0bf5c44669da4f34e6cff0d', self::fingerprint( 'claim_replay' ), 'claim_replay() is the one place a claim is decided' );
		$this->assertSame( '93d816e2ac63515900779e43a8152fd77c3a2301f0f91b7769ee6a7255c1e511', self::fingerprint( 'purge_expired_replay_records' ), 'purge_expired_replay_records() runs Store\\purge() first' );
		$this->assertNull( self::fingerprint( 'add_replay_row' ), 'add_replay_row() is deleted' );
	}

	public function test_ac_expired_logout_rows_are_removed_by_the_existing_purge(): void {
		$request = self::genuine( time() + 300 );
		$id      = self::id_of( $request );
		$this->seed_victim();
		$this->assertAccepted( $this->run_soap( $this->auth(), self::soap( $request ) ) );
		$this->assertCount( 1, $this->rows(), 'precondition: the accepted request left its claim' );

		$GLOBALS['wpdb']->seed_replay( KIND_LOGOUT_REQUEST, $id, time() - 1 );
		\WPVIP\SSO\Security\purge_expired_replay_records();

		$this->assertSame( [], $this->rows(), 'the hourly purge removes an expired logout claim' );
	}

	// ------------------------------------------------------------------
	// Expected Output 10: refusals never burn an ID
	// ------------------------------------------------------------------

	public function test_eo10_refused_requests_write_no_replay_row_and_no_option(): void {
		foreach ( [ 'empty' => '', 'blank' => "  \n", 'malformed' => self::envelope_with_undeclared_entity_in_message() ] as $label => $envelope ) {
			$GLOBALS['__wp_write_calls'] = [];
			try {
				$this->run_soap( $this->auth(), $envelope );
			} catch ( \Throwable $e ) {
				$this->fail( "{$label}: " . get_class( $e ) . ' escaped process_soap_logout()' );
			}
			$this->assertNoReplayRow( $label );
			$this->assertSame( 0, $this->add_option_calls(), "{$label}: NFR, a refused request adds no database work" );
			$this->assertSame( 0, $this->claim_inserts(), "{$label}: nor a claim INSERT" );
		}
	}

	/**
	 * A genuine request first refused because the SP trusts the wrong IdP
	 * certificate (an ordinary rotation mistake), then accepted once the SP
	 * is fixed: the refusal did not consume the ID.
	 */
	public function test_eo10_a_genuine_request_refused_for_sp_misconfiguration_still_works_after_the_fix(): void {
		$request = self::genuine( time() + 300 );
		[ , $other_cert ] = self::keypair( 'stranger' );
		$misconfigured = new PA005Auth( new PA005CountingSettings( [
			'strict'   => true,
			'debug'    => false,
			'sp'       => [
				'entityId'                 => self::SP_ENTITY,
				'assertionConsumerService' => [ 'url' => 'https://sp.example.com/sso/verify/' ],
				'singleLogoutService'      => [ 'url' => 'https://sp.example.com/sso/sls' ],
			],
			'idp'      => [
				'entityId'            => self::IDP_ENTITY,
				'singleSignOnService' => [ 'url' => 'https://idp.example.com/sso' ],
				'x509cert'            => $other_cert,
			],
			'security' => [ 'wantMessagesSigned' => false, 'wantXMLValidation' => true ],
		], false ) );

		$this->seed_victim();
		$refused = $this->run_soap( $misconfigured, self::soap( $request ) );
		$this->assertUniformFault( $refused, 'wrong IdP cert' );
		$this->assertVictimUntouched();
		$this->assertNoReplayRow( 'refused for the wrong cert' );

		$this->assertAccepted( $this->run_soap( $this->auth(), self::soap( $request ) ), 'same bytes after the SP is fixed' );
	}

	// ------------------------------------------------------------------
	// Expected Output 11: multisite, main-site store
	// ------------------------------------------------------------------

	public function test_eo11_a_request_processed_on_a_subsite_is_claimed_network_wide_and_refused_on_every_site(): void {
		$GLOBALS['__wp_is_multisite'] = true;
		// Network mode: the victim is unbound, and per-site mode leaves an unbound account's non-site sessions alone (verify r2 R2-01).
		add_filter( 'wpsimplesaml_network_activated', '__return_true' );
		$request = self::genuine( time() + 300 );

		$GLOBALS['__wp_current_blog'] = 2;
		$this->seed_victim();
		$this->assertAccepted( $this->run_soap( $this->auth(), self::soap( $request ) ), 'subsite 2' );
		$this->assertSame( 2, $GLOBALS['__wp_current_blog'], 'blog restored after the claim' );

		$this->assertCount( 1, $this->rows(), 'one network-wide claim' );
		$this->assertSame( [], $GLOBALS['__wp_option_rows'], 'a table row, not an option on any site' );

		$GLOBALS['__wp_current_blog'] = 3;
		$this->seed_victim();
		$replay = $this->run_soap( $this->auth(), self::soap( $request ) );
		$this->assertUniformFault( $replay, 'subsite 3' );
		$this->assertAuditEntry( $replay, [ 'event' => 'slo_request_rejected', 'reason' => 'replayed', 'request' => substr( md5( self::id_of( $request ) ), 0, 12 ) ] );
		$this->assertVictimUntouched();
	}

	// ------------------------------------------------------------------
	// REV-2: secret hygiene covers every audit emitter
	// ------------------------------------------------------------------

	public function test_rev2_secret_hygiene_regex_is_widened(): void {
		$this->assertStringContainsString(
			"'/\\b(error_log|log_event|log_once|soap_logout_refused|refuse_sign_in)\\s*\\(/'",
			(string) file_get_contents( dirname( __DIR__ ) . '/SecretHygieneTest.php' ),
			'tests/SecretHygieneTest.php scans log_once, soap_logout_refused and refuse_sign_in call sites too'
		);
	}

	public function test_rev2_no_audit_emitter_line_in_src_names_a_secret(): void {
		$needles = [ '$token', 'privateKey', 'sp_key', 'SP_KEY', 'DASHBOARD_TOKEN', '$key ', '$key)', '$pem', '$secret', '$xml', '$envelope', 'getSPkey' ];
		$scanned = [ 'soap_logout_refused' => 0, 'log_once' => 0 ];

		foreach ( glob( dirname( __DIR__, 2 ) . '/src/*.php' ) as $file ) {
			foreach ( file( $file ) as $n => $line ) {
				if ( ! preg_match( '/\b(error_log|log_event|log_once|soap_logout_refused|refuse_sign_in)\s*\(/', $line, $m ) ) {
					continue;
				}
				if ( isset( $scanned[ $m[1] ] ) ) {
					$scanned[ $m[1] ]++;
				}
				if ( preg_match( '/^\s*function\s/', $line ) ) {
					continue; // the definition line, not a call site
				}
				// The managed SP key's audit event names are
				// fixed string literals, not values: only those exact quoted
				// names are set aside; `$sp_key` or any other use still fails.
				$line = preg_replace( "/'sp_key_(created|rotated|deleted|unavailable)'/", "''", $line );
				foreach ( $needles as $needle ) {
					$this->assertStringNotContainsString( $needle, $line, sprintf( '%s:%d logs a value that looks like a secret or raw message', basename( $file ), $n + 1 ) );
				}
			}
		}

		$this->assertGreaterThan( 1, $scanned['soap_logout_refused'], 'SOAP refusal call sites are now in scope (non-vacuous)' );
		$this->assertGreaterThan( 0, $scanned['log_once'], 'log_once call sites are in scope (non-vacuous)' );
	}

	// ------------------------------------------------------------------
	// Docs
	// ------------------------------------------------------------------

	private static function doc( string $path ): string {
		return (string) file_get_contents( dirname( __DIR__, 2 ) . '/' . $path );
	}

	public function test_docs_audit_log_lists_the_new_reasons(): void {
		$log = self::doc( 'docs/guides/audit-log.md' );

		foreach ( [ 'malformed_xml', 'processed_bytes_mismatch', 'replayed', 'no_request_id' ] as $reason ) {
			$this->assertStringContainsString( '`' . $reason . '`', $log, "audit-log.md lists {$reason}" );
		}
		$this->assertMatchesRegularExpression( '/`replayed`[^\n]*`request`/', $log, 'the replayed reason documents its request field' );

		preg_match( '/^\|\s*`saml_transform_refused`.*$/m', $log, $row );
		$this->assertNotEmpty( $row, 'saml_transform_refused row exists' );
		$this->assertStringNotContainsString( 'or because its message could not be parsed', $row[0], 'parse failures moved to malformed_xml' );
	}

	public function test_docs_configure_idp_states_the_once_only_and_one_day_limits(): void {
		$doc = self::doc( 'docs/guides/configure-identity-provider.md' );

		$this->assertMatchesRegularExpression( '/back-channel[^\n]*(accepted once|only once|once)/i', $doc, 'each back-channel logout request ID is accepted once' );
		$this->assertMatchesRegularExpression( '/NotOnOrAfter[^\n]*(a day|one day|24 hours)/i', $doc, 'one without NotOnOrAfter is remembered for a day' );
	}

	public function test_docs_changelog_mentions_logout_replay(): void {
		$log        = self::doc( 'CHANGELOG.md' );
		// The 0.5.0 section, the release this change shipped in. Pinned by version,
		// not position, so a later release heading above it does not break this test.
		preg_match( '/^## 0\.5\.0 .*?(?=^## |\z)/ms', $log, $newest );
		$unreleased = $newest[0];

		$this->assertMatchesRegularExpression( '/logout[^\n]*(replay|once)|(replay|once)[^\n]*logout/i', $unreleased );
	}
}
