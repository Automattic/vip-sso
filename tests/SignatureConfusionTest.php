<?php
/**
 * The MiniOrange SAML SSO incident (2026-08-26, #vip-breaking-1422) chained
 * two signature-verification bugs into unauthenticated sign-in as any user:
 *
 *   - CVE-2026-61979, algorithm confusion: an attacker picks HMAC-SHA1 as the
 *     SignatureMethod and "signs" with the IdP's PUBLIC certificate (or public
 *     key) as the shared secret. A verifier that honours the message's own
 *     algorithm and loads the configured cert as the key accepts it.
 *   - CVE-2026-15981, verification errors treated as success: openssl_verify()
 *     returns -1 on an internal error, and -1 is truthy in PHP.
 *
 * Every signature this plugin trusts goes through one of two php-saml calls:
 * Utils::validateSign() (ACS Response/Assertion via upstream, and our own SOAP
 * back-channel logout) and Utils::validateBinarySign() (HTTP-Redirect logout
 * messages, whose SigAlg is attacker-supplied). These tests attack both with
 * both techniques, using the configured IdP certificate exactly as an attacker
 * would have it (it is public, published in IdP metadata).
 *
 * They pass against php-saml 3.8.2 / xmlseclibs 3.1.5 today. They exist so a
 * dependency bump that weakens either guard fails CI instead of shipping.
 *
 * The same techniques, driven through each of the plugin's own signature
 * paths (sign-in Response and Assertion, Redirect, POST and SOAP logout), with
 * the zero-writes-on-refusal assertion, are in MiniOrangeRegressionPinsTest
 * (PA-vip-sso-179).
 */

use OneLogin\Saml2\Utils;
use PHPUnit\Framework\TestCase;
use RobRichards\XMLSecLibs\XMLSecurityDSig;
use RobRichards\XMLSecLibs\XMLSecurityKey;

class SignatureConfusionTest extends TestCase {

	private const RESPONSE = <<<XML
<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_resp1" Version="2.0" IssueInstant="2026-09-28T00:00:00Z"><saml:Issuer>http://idp.example/</saml:Issuer><saml:Assertion ID="_assert1" Version="2.0" IssueInstant="2026-09-28T00:00:00Z"><saml:Issuer>http://idp.example/</saml:Issuer><saml:Subject><saml:NameID>admin@example.com</saml:NameID></saml:Subject></saml:Assertion></samlp:Response>
XML;

	/** A throwaway self-signed IdP keypair of the given OpenSSL key type. */
	private static function keypair( int $type = OPENSSL_KEYTYPE_RSA ): array {
		$args = OPENSSL_KEYTYPE_EC === $type
			? [ 'private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1' ]
			: [ 'private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 2048 ];
		$pkey = openssl_pkey_new( $args );
		$csr  = openssl_csr_new( [ 'commonName' => 'idp.example' ], $pkey, [ 'digest_alg' => 'sha256' ] );
		$x509 = openssl_csr_sign( $csr, null, $pkey, 1, [ 'digest_alg' => 'sha256' ] );
		openssl_x509_export( $x509, $cert );
		openssl_pkey_export( $pkey, $key );

		return [ $key, $cert ];
	}

	/** Sign the assertion (enveloped) with the given algorithm and key material. */
	private static function sign_assertion( string $algorithm, string $key_material, bool $is_private_rsa = false ): DOMDocument {
		$doc = new DOMDocument();
		$doc->loadXML( self::RESPONSE );
		$assertion = $doc->getElementsByTagName( 'Assertion' )->item( 0 );

		$dsig = new XMLSecurityDSig();
		$dsig->setCanonicalMethod( XMLSecurityDSig::EXC_C14N );
		$dsig->addReference(
			$assertion,
			XMLSecurityDSig::SHA256,
			[ 'http://www.w3.org/2000/09/xmldsig#enveloped-signature', XMLSecurityDSig::EXC_C14N ],
			[ 'id_name' => 'ID', 'overwrite' => false ]
		);

		$key = new XMLSecurityKey( $algorithm, [ 'type' => 'private' ] );
		$key->loadKey( $key_material, false, false );
		$dsig->sign( $key );
		$dsig->insertSignature( $assertion, $assertion->getElementsByTagName( 'Subject' )->item( 0 ) );

		return $doc;
	}

	private static function public_key_pem( string $cert ): string {
		return openssl_pkey_get_details( openssl_pkey_get_public( $cert ) )['key'];
	}

	/** Control: a genuine RSA signature by the IdP verifies, so the rejections below mean something. */
	public function test_a_genuine_idp_signature_is_accepted(): void {
		[ $key, $cert ] = self::keypair();
		$doc            = self::sign_assertion( XMLSecurityKey::RSA_SHA256, $key );

		$this->assertTrue( Utils::validateSign( $doc, $cert, null, 'sha1', Utils::ASSERTION_SIGNATURE_XPATH ) );
	}

	/**
	 * CVE-2026-61979 shape, POST binding: HMAC-SHA1 keyed with the IdP's
	 * public certificate or public key. Must never validate.
	 *
	 * @dataProvider public_secrets
	 */
	public function test_hmac_signed_with_the_idp_public_material_is_rejected( string $which ): void {
		[ , $cert ] = self::keypair();
		$secret     = 'cert' === $which ? $cert : self::public_key_pem( $cert );
		$doc        = self::sign_assertion( XMLSecurityKey::HMAC_SHA1, $secret );

		try {
			$valid = Utils::validateSign( $doc, $cert, null, 'sha1', Utils::ASSERTION_SIGNATURE_XPATH );
		} catch ( \Exception $e ) {
			$valid = false;
			$this->assertStringContainsString( 'Unsupported signing algorithm', $e->getMessage() );
		}

		$this->assertFalse( $valid, 'HMAC keyed with the IdP public ' . $which . ' was accepted (MiniOrange CVE-2026-61979 class)' );
	}

	/**
	 * CVE-2026-61979 shape, HTTP-Redirect binding: SigAlg comes straight from
	 * the query string on /sso/sls, so the attacker names HMAC outright.
	 *
	 * @dataProvider public_secrets
	 */
	public function test_redirect_binding_hmac_sigalg_is_rejected( string $which ): void {
		[ , $cert ] = self::keypair();
		$secret     = 'cert' === $which ? $cert : self::public_key_pem( $cert );
		$request    = base64_encode( gzdeflate( '<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_x"/>' ) );
		$query      = 'SAMLRequest=' . urlencode( $request ) . '&SigAlg=' . urlencode( XMLSecurityKey::HMAC_SHA1 );
		$get        = [
			'SAMLRequest' => $request,
			'SigAlg'      => XMLSecurityKey::HMAC_SHA1,
			'Signature'   => base64_encode( hash_hmac( 'sha1', $query, $secret, true ) ),
		];

		try {
			$valid = Utils::validateBinarySign( 'SAMLRequest', $get, [ 'x509cert' => $cert ] );
		} catch ( \Exception $e ) {
			$valid = false;
		}

		$this->assertFalse( $valid, 'redirect-binding SigAlg=hmac-sha1 keyed with the IdP public ' . $which . ' was accepted' );
	}

	public function public_secrets(): array {
		return [
			'certificate PEM' => [ 'cert' ],
			'public key PEM'  => [ 'key' ],
		];
	}

	/**
	 * CVE-2026-15981 shape, POST binding: make openssl_verify() return -1 (an
	 * EC IdP key and a SignatureValue that is not valid DER), which a loose
	 * truthiness check would read as success.
	 */
	public function test_an_openssl_verification_error_is_not_success(): void {
		[ $rsa_key ]   = self::keypair();
		[ , $ec_cert ] = self::keypair( OPENSSL_KEYTYPE_EC );

		// Structurally valid (digest matches), signature bytes are garbage.
		$doc = self::sign_assertion( XMLSecurityKey::RSA_SHA256, $rsa_key );
		$doc->getElementsByTagName( 'SignatureValue' )->item( 0 )->nodeValue = base64_encode( 'not-a-der-signature' );

		// Prove the precondition: this key + these bytes really yield -1.
		$this->assertSame( -1, openssl_verify( 'x', 'not-a-der-signature', openssl_pkey_get_public( $ec_cert ), OPENSSL_ALGO_SHA256 ) );
		while ( openssl_error_string() ) {} // phpcs:ignore Generic.CodeAnalysis.EmptyStatement.DetectedWhile -- drain the OpenSSL error queue.

		$this->assertFalse( Utils::validateSign( $doc, $ec_cert, null, 'sha1', Utils::ASSERTION_SIGNATURE_XPATH ) );
	}

	/** CVE-2026-15981 shape, HTTP-Redirect binding. */
	public function test_redirect_binding_openssl_error_is_not_success(): void {
		[ , $ec_cert ] = self::keypair( OPENSSL_KEYTYPE_EC );
		$get           = [
			'SAMLRequest' => base64_encode( gzdeflate( '<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_x"/>' ) ),
			'SigAlg'      => XMLSecurityKey::RSA_SHA256,
			'Signature'   => base64_encode( 'not-a-der-signature' ),
		];

		try {
			$valid = Utils::validateBinarySign( 'SAMLRequest', $get, [ 'x509cert' => $ec_cert ] );
		} catch ( \Exception $e ) {
			$valid = false;
		}
		while ( openssl_error_string() ) {} // phpcs:ignore Generic.CodeAnalysis.EmptyStatement.DetectedWhile -- drain the OpenSSL error queue.

		$this->assertFalse( $valid );
	}

	/**
	 * Tripwire on the vendored code itself: both verification sites compare
	 * against 1 strictly, and HMAC is not an accepted signing algorithm. A
	 * dependency bump that loosens any of these fails here with a clear name.
	 */
	public function test_vendored_verifiers_keep_their_strict_guards(): void {
		$utils = file_get_contents( dirname( __DIR__ ) . '/vendor/onelogin/php-saml/src/Saml2/Utils.php' );

		$this->assertSame( 2, substr_count( $utils, '$objXMLSecDSig->verify($objKey) === 1' ), 'validateSign() no longer checks verify() === 1' );
		$this->assertStringContainsString( '->verifySignature($signedQuery, base64_decode($getData[\'Signature\'])) === 1', $utils, 'validateBinarySign() no longer checks === 1' );
		$this->assertFalse( Utils::isSupportedSigningAlgorithm( XMLSecurityKey::HMAC_SHA1 ), 'php-saml now accepts HMAC-SHA1 as a signing algorithm' );
	}
}
