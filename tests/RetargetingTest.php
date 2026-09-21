<?php
/**
 * R11 (test plan): confused-deputy / identifier-trust on single logout.
 *
 * The SLS path resolves an incoming NameID to a WordPress account and
 * destroys that account's sessions. The vip-workflows review's dominant
 * class was "trusting an identifier passed at the wrong layer" (its
 * options.post_id override). The SSO analog is the NameID: it selects whose
 * sessions die, so the guarantee that must hold is that an attacker cannot
 * (a) take a request the IdP signed for victim A and retarget it at victim
 * B, nor (b) steer an email-format NameID onto a look-alike account.
 *
 * (a) is enforced by the embedded XML signature: tampering the NameID breaks
 * the digest, so the request is refused before any session is touched. (b)
 * is enforced by exact-match resolution in find_user_by_name_id(). Both are
 * asserted here directly.
 *
 * The existing SecurityTest covers the wrong-KEY case (signed wholesale with
 * an untrusted keypair). This file covers the different, sharper attack: a
 * genuinely IdP-signed message whose NameID is altered in flight.
 */

use PHPUnit\Framework\TestCase;

use function WPVIP\SSO\Security\process_soap_logout;
use function WPVIP\SSO\Security\soap_envelope;
use function WPVIP\SSO\Security\find_user_by_name_id;

class RetargetingTest extends TestCase {

	protected function tearDown(): void {
		$GLOBALS['__wp_users']       = [];
		$GLOBALS['__wp_user_meta']   = [];
		$GLOBALS['__wp_sessions']    = [];
		$GLOBALS['__wp_current_user_id'] = 0;
		$GLOBALS['__wp_session_token']   = '';
	}

	/** A throwaway self-signed keypair. */
	private static function keypair(): array {
		$pkey = openssl_pkey_new( [ 'private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA ] );
		$csr  = openssl_csr_new( [ 'CN' => 'unit-test-idp' ], $pkey );
		$x509 = openssl_csr_sign( $csr, null, $pkey, 1 );
		openssl_x509_export( $x509, $cert );
		openssl_pkey_export( $pkey, $key );
		return [ $key, $cert ];
	}

	/** An IdP-signed SOAP LogoutRequest naming $name_id. */
	private static function signed_request( string $key, string $cert, string $name_id ): string {
		$id  = '_req-' . bin2hex( random_bytes( 8 ) );
		$xml = '<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="' . $id . '" Version="2.0" IssueInstant="' . gmdate( 'Y-m-d\TH:i:s\Z' ) . '"><saml:Issuer>https://idp.example.com</saml:Issuer><saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">' . $name_id . '</saml:NameID></samlp:LogoutRequest>';
		return soap_envelope( \OneLogin\Saml2\Utils::addSign( $xml, $key, $cert ) );
	}

	private function auth( string $idp_cert ) {
		return new class( $idp_cert ) {
			public function __construct( private $idp_cert ) {}
			public function getSettings() {
				return new \OneLogin\Saml2\Settings( [
					'strict' => false,
					'sp'     => [
						'entityId'                 => 'https://sp.example.com/',
						'assertionConsumerService' => [ 'url' => 'https://sp.example.com/sso/verify/' ],
						'singleLogoutService'      => [ 'url' => 'https://sp.example.com/sso/sls' ],
						'x509cert'                 => '',
						'privateKey'               => '',
					],
					'idp'    => [
						'entityId'            => 'https://idp.example.com',
						'singleSignOnService' => [ 'url' => 'https://idp.example.com/sso' ],
						'x509cert'            => $this->idp_cert,
					],
				], false );
			}
		};
	}

	public function test_a_signed_logout_for_one_user_cannot_be_retargeted_at_another(): void {
		[ $idp_key, $idp_cert ] = self::keypair();

		// The IdP legitimately signs a logout for jane.
		$victim_a = new WP_User( 5, 'jane@example.com' );
		$victim_b = new WP_User( 6, 'mallory@example.com' );
		$GLOBALS['__wp_users']['jane@example.com']    = $victim_a;
		$GLOBALS['__wp_users']['mallory@example.com'] = $victim_b;
		$GLOBALS['__wp_sessions'][5] = [ 'a' => [ 'vip_saml' => true ] ];
		$GLOBALS['__wp_sessions'][6] = [ 'b' => [ 'vip_saml' => true ] ];

		$signed = self::signed_request( $idp_key, $idp_cert, 'jane@example.com' );

		// Attacker flips the NameID to mallory after signing.
		$tampered = str_replace( 'jane@example.com', 'mallory@example.com', $signed );
		$this->assertStringNotContainsString( 'jane@example.com', $tampered, 'NameID actually swapped' );

		[ $status, $body ] = process_soap_logout( $this->auth( $idp_cert ), $tampered );

		$this->assertSame( 400, $status, 'digest no longer matches the mutated NameID' );
		$this->assertStringContainsString( 'soap:Fault', $body );
		$this->assertSame( [ 'a' => [ 'vip_saml' => true ] ], $GLOBALS['__wp_sessions'][5], 'jane untouched' );
		$this->assertSame( [ 'b' => [ 'vip_saml' => true ] ], $GLOBALS['__wp_sessions'][6], 'mallory untouched' );
	}

	public function test_a_valid_logout_ends_only_the_named_user_not_a_bystander(): void {
		[ $idp_key, $idp_cert ] = self::keypair();

		$named     = new WP_User( 5, 'jane@example.com' );
		$bystander = new WP_User( 6, 'jane@example.com.evil' ); // look-alike, must NOT be caught
		$GLOBALS['__wp_users']['jane@example.com']      = $named;
		$GLOBALS['__wp_users']['jane@example.com.evil'] = $bystander;
		$GLOBALS['__wp_sessions'][5] = [ 'a' => [ 'vip_saml' => true ] ];
		$GLOBALS['__wp_sessions'][6] = [ 'b' => [ 'vip_saml' => true ] ];

		$signed = self::signed_request( $idp_key, $idp_cert, 'jane@example.com' );

		[ $status ] = process_soap_logout( $this->auth( $idp_cert ), $signed );

		$this->assertSame( 200, $status );
		$this->assertSame( [], $GLOBALS['__wp_sessions'][5], 'the named user is logged out' );
		$this->assertSame( [ 'b' => [ 'vip_saml' => true ] ], $GLOBALS['__wp_sessions'][6], 'the look-alike account is not' );
	}

	public function test_name_id_resolution_is_exact_not_substring(): void {
		$exact  = new WP_User( 5, 'jane@example.com' );
		$decoy1 = new WP_User( 6, 'jane@example.com.evil' );
		$decoy2 = new WP_User( 7, 'xjane@example.com' );
		$GLOBALS['__wp_users']['jane@example.com']      = $exact;
		$GLOBALS['__wp_users']['jane@example.com.evil'] = $decoy1;
		$GLOBALS['__wp_users']['xjane@example.com']     = $decoy2;

		$this->assertSame( 5, find_user_by_name_id( 'jane@example.com' )->ID, 'resolves the exact identity' );
		$this->assertSame( 6, find_user_by_name_id( 'jane@example.com.evil' )->ID, 'a longer address is its own account, not a match for the shorter one' );
		$this->assertFalse( find_user_by_name_id( 'nobody@example.com' ), 'an unknown identity resolves to nobody, ending no session' );
	}
}
