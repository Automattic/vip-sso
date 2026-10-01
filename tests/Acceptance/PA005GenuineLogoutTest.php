<?php
/**
 * PA-vip-sso-005 acceptance: genuine root-signed SOAP logout keeps working.
 *
 * Source: ticket Expected Output 1 and 2; Acceptance Criteria on certificate
 * arguments (rotation cert), the wantMessagesSigned settings copy (original
 * Settings untouched, tripwire), and the root_bound audit field.
 */

use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/PA005Fixtures.php';

class PA005GenuineLogoutTest extends TestCase {
	use PA005Fixtures;

	/** Parse the 200 reply: the samlp:LogoutResponse in the SOAP body. */
	private function logout_response( array $r ): \DOMElement {
		$d = new \DOMDocument();
		$this->assertTrue( $d->loadXML( $r['body'] ), 'response is XML' );
		$x = new \DOMXPath( $d );
		$x->registerNamespace( 'soap', self::NS_SOAP );
		$x->registerNamespace( 'samlp', self::NS_SAMLP );
		$nodes = $x->query( '/soap:Envelope/soap:Body/samlp:LogoutResponse' );
		$this->assertSame( 1, $nodes->length, 'one samlp:LogoutResponse in the SOAP body' );
		$status = $x->query( '/soap:Envelope/soap:Body/samlp:LogoutResponse/samlp:Status/samlp:StatusCode/@Value' )->item( 0 );
		$this->assertSame( 'urn:oasis:names:tc:SAML:2.0:status:Success', $status ? $status->nodeValue : null, 'Success status' );
		return $nodes->item( 0 );
	}

	/** The root ID of a signed request as it was sent. */
	private static function request_id( string $xml ): string {
		$d = new \DOMDocument();
		$d->loadXML( $xml );
		$id = $d->documentElement->getAttribute( 'ID' );
		self::assertNotSame( '', $id );
		return $id;
	}

	private function assertRootBoundSuccess( array $r ): void {
		$this->assertSame( 200, $r['status'] );
		$this->assertSame( '', $r['output'], 'nothing written to output' );
		$this->assertVictimLoggedOut();
		$this->assertAuditEntry( $r, [ 'event' => 'slo_sessions_ended_via_soap', 'signature' => 'root_bound' ] );
		$this->assertSame( [], array_values( array_filter( $r['audit'], fn( $e ) => in_array( $e['event'] ?? '', [ 'slo_request_rejected', 'slo_rejected' ], true ) ) ), 'no rejection logged on success' );
		$this->assertAuditLogClean( $r );
	}

	// --- Expected Output 1 ---------------------------------------------

	public function test_eo1_genuine_root_signed_request_ends_sessions_and_replies_success_unsigned_without_sp_keypair(): void {
		$this->seed_victim();

		$request = self::genuine_request( '_eo1a' );
		$r       = $this->run_soap( $this->auth(), self::soap( $request ) );

		$this->assertRootBoundSuccess( $r );
		$response = $this->logout_response( $r );
		$this->assertSame( self::request_id( $request ), $response->getAttribute( 'InResponseTo' ), 'InResponseTo is the ID of the request as sent (addSign() replaces the fixture ID with its own pfx ID)' );
		$this->assertSame( 0, $response->getElementsByTagNameNS( self::NS_DS, 'Signature' )->length, 'no SP keypair, unsigned reply (as today)' );
	}

	public function test_eo1_genuine_root_signed_request_replies_signed_with_sp_keypair(): void {
		$this->seed_victim();

		$request = self::genuine_request( '_eo1b' );
		$r       = $this->run_soap( $this->auth( [ 'sp_keypair' => true ] ), self::soap( $request ) );

		$this->assertRootBoundSuccess( $r );
		$response = $this->logout_response( $r );
		$this->assertSame( self::request_id( $request ), $response->getAttribute( 'InResponseTo' ), 'InResponseTo is the ID of the request as sent (addSign() replaces the fixture ID with its own pfx ID)' );

		[ , $sp_cert ] = self::keypair( 'sp' );
		$doc           = new \DOMDocument();
		$doc->appendChild( $doc->importNode( $response, true ) );
		$this->assertTrue(
			\OneLogin\Saml2\Utils::validateSign( $doc, $sp_cert, null, 'sha1', '/samlp:LogoutResponse/ds:Signature' ),
			'reply is root-signed with the SP key when a keypair is configured'
		);
	}

	public function test_eo1_audit_line_is_exactly_root_bound(): void {
		$this->seed_victim();

		$r = $this->run_soap( $this->auth(), self::soap( self::genuine_request( '_eo1c' ) ) );

		$this->assertMatchesRegularExpression(
			'/vip-sso audit \{"event":"slo_sessions_ended_via_soap","signature":"root_bound"(,"php_warnings":\d+)?\}/',
			$r['log'],
			'literal audit line from Expected Output 1'
		);
	}

	// --- Expected Output 2: wantMessagesSigned ---------------------------

	public function test_eo2_genuine_request_passes_when_want_messages_signed_is_true(): void {
		$this->seed_victim();
		$auth = $this->auth( [ 'want_messages_signed' => true ] );

		$r = $this->run_soap( $auth, self::soap( self::genuine_request( '_eo2' ) ) );

		$this->assertRootBoundSuccess( $r );
		$this->assertTrue(
			$auth->getSettings()->getSecurityData()['wantMessagesSigned'],
			'the Settings object from $auth->getSettings() still reports wantMessagesSigned => true'
		);
	}

	public function test_eo2_want_messages_signed_true_with_sp_keypair_passes_too(): void {
		$this->seed_victim();
		$auth = $this->auth( [ 'want_messages_signed' => true, 'sp_keypair' => true ] );

		$r = $this->run_soap( $auth, self::soap( self::genuine_request( '_eo2b' ) ) );

		$this->assertRootBoundSuccess( $r );
		$this->assertTrue( $auth->getSettings()->getSecurityData()['wantMessagesSigned'] );
	}

	/** The copy is scoped to one request: the original Settings object is not modified at all. */
	public function test_original_settings_object_is_not_modified(): void {
		$this->seed_victim();
		$auth     = $this->auth( [ 'want_messages_signed' => true, 'sp_keypair' => true ] );
		$settings = $auth->getSettings();
		$before   = serialize( [ $settings->getSecurityData(), $settings->getIdPData(), $settings->getSPData(), $settings->isStrict() ] );

		$this->run_soap( $auth, self::soap( self::genuine_request( '_eo2c' ) ) );

		$this->assertSame( $settings, $auth->getSettings() );
		$this->assertSame( $before, serialize( [ $settings->getSecurityData(), $settings->getIdPData(), $settings->getSPData(), $settings->isStrict() ] ) );
	}

	/** wantMessagesSigned=true does not relax the requirement: an unsigned request is still refused. */
	public function test_eo2_want_messages_signed_true_still_refuses_an_unsigned_request(): void {
		$this->seed_victim();

		$r = $this->run_soap( $this->auth( [ 'want_messages_signed' => true ] ), self::soap( self::logout_request( '_eo2u', self::name_id( self::VICTIM_EMAIL ) ) ) );

		$this->assertUniformFault( $r );
		$this->assertVictimUntouched();
		$this->assertSignatureRefusal( $r, 'no_root_signature' );
	}

	/**
	 * Tripwire for the documented settings-copy mechanism (ticket Technical
	 * Notes): php-saml Settings has no public setter for security data, so the
	 * copy relies on clone plus a private _security array. If a php-saml
	 * upgrade changes that, this fails loudly here, independently of the
	 * dev's own tripwire. (The behavioral guard is the EO2 test above.)
	 */
	public function test_tripwire_php_saml_settings_copy_mechanism_still_works(): void {
		$original = $this->settings( [ 'want_messages_signed' => true ] );
		$this->assertTrue( property_exists( \OneLogin\Saml2\Settings::class, '_security' ), 'Settings::$_security exists' );

		$copy = clone $original;
		$prop = new \ReflectionProperty( \OneLogin\Saml2\Settings::class, '_security' );
		$sec                       = $prop->getValue( $copy );
		$sec['wantMessagesSigned'] = false;
		$prop->setValue( $copy, $sec );

		$this->assertFalse( $copy->getSecurityData()['wantMessagesSigned'], 'the copy reads false' );
		$this->assertTrue( $original->getSecurityData()['wantMessagesSigned'], 'the original still reads true' );
	}

	// --- Certificate arguments: rotation ----------------------------------

	public function test_request_signed_by_the_secondary_rotation_cert_is_accepted(): void {
		$this->seed_victim();
		[ , $primary ]   = self::keypair( 'idp' );
		[ , $secondary ] = self::keypair( 'idp_rotation' );

		$r = $this->run_soap(
			$this->auth( [ 'idp_multi_signing' => [ $primary, $secondary ] ] ),
			self::soap( self::genuine_request( '_rot', self::VICTIM_EMAIL, 'idp_rotation' ) )
		);

		$this->assertRootBoundSuccess( $r );
	}

	public function test_request_signed_by_the_primary_cert_is_accepted_with_multi_cert_configured(): void {
		$this->seed_victim();
		[ , $primary ]   = self::keypair( 'idp' );
		[ , $secondary ] = self::keypair( 'idp_rotation' );

		$r = $this->run_soap(
			$this->auth( [ 'idp_multi_signing' => [ $primary, $secondary ] ] ),
			self::soap( self::genuine_request( '_rotp' ) )
		);

		$this->assertRootBoundSuccess( $r );
	}

	public function test_request_signed_by_a_key_outside_the_multi_cert_set_is_refused(): void {
		$this->seed_victim();
		[ , $primary ]   = self::keypair( 'idp' );
		[ , $secondary ] = self::keypair( 'idp_rotation' );

		$r = $this->run_soap(
			$this->auth( [ 'idp_multi_signing' => [ $primary, $secondary ] ] ),
			self::soap( self::genuine_request( '_rotx', self::VICTIM_EMAIL, 'stranger' ) )
		);

		$this->assertUniformFault( $r );
		$this->assertVictimUntouched();
		$this->assertSignatureRefusal( $r, 'signature_invalid' );
	}
}
