<?php
/**
 * PA-vip-sso-005 acceptance: EncryptedID is refused on SOAP logout, never decrypted.
 *
 * Source: ticket Decision section, Expected Output 8, and the Acceptance
 * Criterion on the EncryptedID refusal (any xmlenc-namespace element, or any
 * element with local name EncryptedID in any namespace; runs before any
 * signature or decryption work).
 *
 * "No SP private-key operation" is observed through PA005CountingSettings:
 * php-saml reaches the SP key only via Settings::getSPkey(), so zero reads
 * across a refusal means nothing was decrypted (or signed) with it.
 *
 * Scope (SecUnit ruling): genuinely signed messages only. The wrapped
 * EncryptedID oracle case (Expected Output 7) is covered by the dev's
 * inverted PoC regression and the Security lane's PoC re-run.
 */

use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/PA005Fixtures.php';

class PA005EncryptedIdTest extends TestCase {
	use PA005Fixtures;

	private function assertEncryptedIdRefusal( array $r, string $label = '' ): void {
		$this->assertUniformFault( $r, $label );
		$this->assertAuditEntry( $r, [ 'event' => 'slo_request_rejected', 'reason' => 'encrypted_name_id' ], $label );
		$this->assertSame( 0, PA005CountingSettings::$sp_key_reads, ( $label ? "[$label] " : '' ) . 'no SP private-key read, so no decryption attempted' );
		$this->assertAuditLogClean( $r );
	}

	/** A root-signed request carrying a saml:EncryptedID instead of a saml:NameID. */
	private static function genuine_encrypted_request( string $id, string $role = 'idp' ): string {
		return self::sign( self::logout_request( $id, self::strip_prolog( self::encrypted_id() ) ), $role );
	}

	public function test_fixture_encrypted_id_is_well_formed(): void {
		$d = new \DOMDocument();
		$this->assertTrue( $d->loadXML( self::genuine_encrypted_request( '_fx' ) ) );
		$this->assertSame( 1, $d->getElementsByTagNameNS( self::NS_SAML, 'EncryptedID' )->length );
		$this->assertSame( 0, $d->getElementsByTagNameNS( self::NS_SAML, 'NameID' )->length );
	}

	// --- Expected Output 8 -----------------------------------------------

	public function test_eo8_genuine_root_signed_request_with_encrypted_id_is_refused_with_sp_keypair(): void {
		$this->seed_victim();

		$r = $this->run_soap( $this->auth( [ 'sp_keypair' => true ] ), self::soap( self::genuine_encrypted_request( '_eo8a' ) ) );

		$this->assertEncryptedIdRefusal( $r );
		$this->assertVictimUntouched();
	}

	public function test_eo8_genuine_root_signed_request_with_encrypted_id_is_refused_without_sp_keypair(): void {
		$r = $this->run_soap( $this->auth(), self::soap( self::genuine_encrypted_request( '_eo8b' ) ) );

		$this->assertEncryptedIdRefusal( $r );
	}

	public function test_eo8_encrypted_id_refused_even_when_want_messages_signed_is_true(): void {
		$r = $this->run_soap( $this->auth( [ 'sp_keypair' => true, 'want_messages_signed' => true ] ), self::soap( self::genuine_encrypted_request( '_eo8c' ) ) );

		$this->assertEncryptedIdRefusal( $r );
	}

	// --- Detection rule ----------------------------------------------------

	/** Any element in the xmlenc namespace triggers the refusal, not just EncryptedID. */
	public function test_any_xmlenc_namespace_element_triggers_the_refusal(): void {
		$this->seed_victim();
		$xml = self::sign( self::logout_request(
			'_xenc',
			self::name_id( self::VICTIM_EMAIL ),
			'<samlp:Extensions><xenc:EncryptedData xmlns:xenc="http://www.w3.org/2001/04/xmlenc#"/></samlp:Extensions>'
		) );

		$r = $this->run_soap( $this->auth( [ 'sp_keypair' => true ] ), self::soap( $xml ) );

		$this->assertEncryptedIdRefusal( $r );
		$this->assertVictimUntouched();
	}

	/** Local name EncryptedID in any namespace triggers the refusal. */
	public function test_encrypted_id_local_name_in_another_namespace_triggers_the_refusal(): void {
		$this->seed_victim();
		$xml = self::sign( self::logout_request(
			'_foreign',
			self::name_id( self::VICTIM_EMAIL ),
			'<samlp:Extensions><x:EncryptedID xmlns:x="urn:example:other"/></samlp:Extensions>'
		) );

		$r = $this->run_soap( $this->auth( [ 'sp_keypair' => true ] ), self::soap( $xml ) );

		$this->assertEncryptedIdRefusal( $r );
		$this->assertVictimUntouched();
	}

	// --- Ordering: before any signature work ------------------------------

	/**
	 * The refusal runs before signature work: a request carrying an
	 * EncryptedID is refused as encrypted_name_id whatever its signature
	 * state, never as a signature detail.
	 */
	public function test_encrypted_id_refusal_runs_before_signature_verification_wrong_key(): void {
		$r = $this->run_soap( $this->auth( [ 'sp_keypair' => true ] ), self::soap( self::genuine_encrypted_request( '_ord1', 'stranger' ) ) );

		$this->assertEncryptedIdRefusal( $r );
		$this->assertSame( [], array_values( array_filter( $r['audit'], fn( $e ) => isset( $e['detail'] ) ) ), 'no signature detail logged' );
	}

	public function test_encrypted_id_refusal_runs_before_signature_verification_unsigned(): void {
		$xml = self::logout_request( '_ord2', self::strip_prolog( self::encrypted_id() ) );

		$r = $this->run_soap( $this->auth( [ 'sp_keypair' => true ] ), self::soap( $xml ) );

		$this->assertEncryptedIdRefusal( $r );
		$this->assertSame( [], array_values( array_filter( $r['audit'], fn( $e ) => isset( $e['detail'] ) ) ), 'no signature detail logged' );
	}

	/** The refusal body is byte-identical to every other refusal class. */
	public function test_encrypted_id_refusal_body_is_identical_to_a_signature_refusal_body(): void {
		$auth = $this->auth( [ 'sp_keypair' => true ] );
		$enc  = $this->run_soap( $auth, self::soap( self::genuine_encrypted_request( '_same1' ) ) );
		$sig  = $this->run_soap( $auth, self::soap( self::genuine_request( '_same2', self::VICTIM_EMAIL, 'stranger' ) ) );

		$this->assertSame( 400, $enc['status'] );
		$this->assertSame( $sig['body'], $enc['body'] );
	}
}
