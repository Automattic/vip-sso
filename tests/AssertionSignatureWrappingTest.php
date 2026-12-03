<?php
/**
 * The signature policy at the library boundary (PA-vip-sso-002, amended by
 * PA-vip-sso-177). These run real php-saml Response::isValid() against the
 * settings Config\harden() actually builds for a site with no SP keypair, so
 * they prove the policy at the library boundary, not only the shape of the
 * config array:
 *
 *   - in the default `covering` mode a response signed only at the response
 *     level is accepted, and in the strict `assertion` mode
 *     (VIP_SAML_WANT_ASSERTIONS_SIGNED=true) it is refused;
 *   - XML signature wrapping (XSW) variants that try to get an unsigned or
 *     altered assertion consumed next to a validly signed one are refused,
 *     with schema validation on and off, in the default covering mode and in
 *     the strict mode (the plugin's own covering floor, with php-saml's
 *     checks bypassed, is in CoveringSignatureTest).
 *
 * Every wrapping variant fails today at php-saml 3.8.2's single-assertion
 * count, before any digest work. That control is php-saml's, not ours; these
 * exist so a dependency bump that relaxes it fails CI instead of shipping.
 * Adapted from the Security lane's round 1 PoC.
 */

use OneLogin\Saml2\Response;
use OneLogin\Saml2\Settings;
use OneLogin\Saml2\Utils;
use PHPUnit\Framework\TestCase;
use RobRichards\XMLSecLibs\XMLSecurityDSig;
use RobRichards\XMLSecLibs\XMLSecurityKey;

use function WPVIP\SSO\Config\harden;

class AssertionSignatureWrappingTest extends TestCase {

	private const SP  = 'https://sp.test/';
	private const ACS = 'https://sp.test/sso/verify/';
	private const IDP = 'https://idp.test/realm';
	private const NS  = 'xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"';

	private static string $key  = '';
	private static string $cert = '';

	private array $server_backup = [];
	private string $log_file     = '';
	private $previous_log        = false;

	public static function setUpBeforeClass(): void {
		$pkey = openssl_pkey_new( [ 'private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA ] );
		$csr  = openssl_csr_new( [ 'CN' => 'unit-test-idp' ], $pkey );
		$x509 = openssl_csr_sign( $csr, null, $pkey, 2 );
		openssl_x509_export( $x509, $cert );
		openssl_pkey_export( $pkey, $key );
		self::$key  = $key;
		self::$cert = $cert;
	}

	protected function setUp(): void {
		$this->server_backup    = $_SERVER;
		$_SERVER['HTTP_HOST']   = 'sp.test';
		$_SERVER['HTTPS']       = 'on';
		$_SERVER['SERVER_PORT'] = '443';
		$_SERVER['REQUEST_URI'] = '/sso/verify/';

		// php-saml keeps the self URL in static Utils state, set by any earlier
		// test that builds a Response or Logout* with a baseurl setting. Clear
		// it so the destination check reads the $_SERVER values above,
		// whatever ran first (QA-002-5).
		Utils::setBaseURL( null );

		// harden() audits an override that turns signing off; keep that
		// line out of PHPUnit's output.
		$this->log_file     = (string) tempnam( sys_get_temp_dir(), 'vip-sso-log' );
		$this->previous_log = ini_set( 'error_log', $this->log_file );
	}

	protected function tearDown(): void {
		$_SERVER = $this->server_backup;
		Utils::setBaseURL( null );
		putenv( 'VIP_SAML_WANT_ASSERTIONS_SIGNED' );
		ini_set( 'error_log', (string) $this->previous_log );
		if ( $this->log_file && file_exists( $this->log_file ) ) {
			unlink( $this->log_file );
		}
	}

	/** php-saml settings exactly as the pipeline builds them: harden() on a keypair-less config. */
	private function settings( array $extra_security = [] ): Settings {
		$config = harden( [
			'sp'  => [
				'entityId'                 => self::SP,
				'assertionConsumerService' => [ 'url' => self::ACS ],
				'singleLogoutService'      => [ 'url' => 'https://sp.test/sso/sls' ],
			],
			'idp' => [
				'entityId'            => self::IDP,
				'singleSignOnService' => [ 'url' => 'https://idp.test/sso' ],
				'x509cert'            => self::$cert,
			],
		] );

		$config['security'] = array_merge( $config['security'], $extra_security );

		return new Settings( $config, false );
	}

	private static function assertion( string $id, string $name_id ): string {
		$now   = gmdate( 'Y-m-d\TH:i:s\Z' );
		$later = gmdate( 'Y-m-d\TH:i:s\Z', time() + 300 );

		return '<saml:Assertion ' . self::NS . ' ID="' . $id . '" Version="2.0" IssueInstant="' . $now . '">'
			. '<saml:Issuer>' . self::IDP . '</saml:Issuer>'
			. '<saml:Subject><saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">' . $name_id . '</saml:NameID>'
			. '<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData NotOnOrAfter="' . $later . '" Recipient="' . self::ACS . '"/></saml:SubjectConfirmation></saml:Subject>'
			. '<saml:Conditions NotBefore="' . $now . '" NotOnOrAfter="' . $later . '"><saml:AudienceRestriction><saml:Audience>' . self::SP . '</saml:Audience></saml:AudienceRestriction></saml:Conditions>'
			. '<saml:AuthnStatement AuthnInstant="' . $now . '" SessionIndex="s1"><saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:Password</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement>'
			. '</saml:Assertion>';
	}

	/** Sign an assertion the way an IdP does: keep its ID, ds:Signature right after saml:Issuer. */
	private static function signed_assertion( string $id, string $name_id ): string {
		$doc = new DOMDocument();
		$doc->loadXML( self::assertion( $id, $name_id ) );
		$root = $doc->documentElement;

		$dsig = new XMLSecurityDSig();
		$dsig->setCanonicalMethod( XMLSecurityDSig::EXC_C14N );
		$dsig->addReference(
			$root,
			XMLSecurityDSig::SHA256,
			[ 'http://www.w3.org/2000/09/xmldsig#enveloped-signature', XMLSecurityDSig::EXC_C14N ],
			[ 'id_name' => 'ID', 'overwrite' => false ]
		);

		$key = new XMLSecurityKey( XMLSecurityKey::RSA_SHA256, [ 'type' => 'private' ] );
		$key->loadKey( self::$key );
		$dsig->sign( $key );
		$dsig->add509Cert( self::$cert, true );
		$dsig->insertSignature( $root, $root->firstChild->nextSibling );

		return $doc->saveXML( $root );
	}

	private static function response( string $inner, string $extensions = '' ): string {
		return '<samlp:Response ' . self::NS . ' ID="_resp1" Version="2.0" IssueInstant="' . gmdate( 'Y-m-d\TH:i:s\Z' ) . '" Destination="' . self::ACS . '">'
			. '<saml:Issuer>' . self::IDP . '</saml:Issuer>'
			. $extensions
			. '<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>'
			. $inner
			. '</samlp:Response>';
	}

	/** @return array{0: bool, 1: string, 2: string|null} valid, error, NameID */
	private function validate( string $xml, array $extra_security = [] ): array {
		$response = new Response( $this->settings( $extra_security ), base64_encode( $xml ) );
		$valid    = $response->isValid();

		return [ $valid, (string) $response->getError(), $valid ? $response->getNameId() : null ];
	}

	public static function schema_modes(): array {
		return [
			'schema on'  => [ true ],
			'schema off' => [ false ],
		];
	}

	/** Control: a genuine assertion-signed response is accepted, so the refusals below mean something. */
	public function test_a_signed_assertion_is_accepted(): void {
		[ $valid, $error, $name_id ] = $this->validate( self::response( self::signed_assertion( '_a1', 'jane@corp.test' ) ) );

		$this->assertTrue( $valid, $error );
		$this->assertSame( 'jane@corp.test', $name_id );
	}

	public function test_a_response_only_signed_response_is_accepted_by_default_and_refused_in_the_strict_mode(): void {
		$xml = Utils::addSign( self::response( self::assertion( '_a1', 'jane@corp.test' ) ), self::$key, self::$cert );

		[ $valid, $error ] = $this->validate( $xml );
		$this->assertTrue( $valid, 'the default covering mode accepts a Response signature: ' . $error );

		putenv( 'VIP_SAML_WANT_ASSERTIONS_SIGNED=covering' );
		[ $valid, $error ] = $this->validate( $xml );
		$this->assertTrue( $valid, 'covering by name: ' . $error );

		putenv( 'VIP_SAML_WANT_ASSERTIONS_SIGNED=true' );
		[ $valid, $error ] = $this->validate( $xml );
		$this->assertFalse( $valid, 'refused in the strict mode' );
		$this->assertStringContainsString( 'The Assertion of the Response is not signed and the SP requires it', $error );
	}

	/** Nothing signed is refused in both modes, strict mode on or off in php-saml. */
	public function test_nothing_signed_is_refused_in_both_modes(): void {
		foreach ( [ null, 'covering', 'assertion' ] as $mode ) {
			null === $mode ? putenv( 'VIP_SAML_WANT_ASSERTIONS_SIGNED' ) : putenv( 'VIP_SAML_WANT_ASSERTIONS_SIGNED=' . $mode );

			[ $valid, $error ] = $this->validate( self::response( self::assertion( '_a1', 'jane@corp.test' ) ) );

			$this->assertFalse( $valid, (string) $mode );
			$this->assertNotSame( '', $error );
		}
	}

	/**
	 * The wrapping shapes below in the strict mode too: php-saml's single
	 * assertion count and ID checks do not depend on the mode.
	 *
	 * @dataProvider schema_modes
	 */
	public function test_the_wrapping_shapes_are_refused_in_the_strict_mode_too( bool $schema ): void {
		putenv( 'VIP_SAML_WANT_ASSERTIONS_SIGNED=true' );

		$shapes = [
			'unsigned assertion in extensions' => self::response(
				self::assertion( '_evil', 'victim@corp.test' ),
				'<samlp:Extensions>' . self::signed_assertion( '_a1', 'jane@corp.test' ) . '</samlp:Extensions>'
			),
			'assertion in the signature object' => self::response(
				str_replace(
					'</ds:Signature>',
					'<ds:Object>' . self::assertion( '_evil', 'victim@corp.test' ) . '</ds:Object></ds:Signature>',
					self::signed_assertion( '_a1', 'jane@corp.test' )
				)
			),
			'wrapping the signed original'     => self::response(
				str_replace( '</saml:Assertion>', self::signed_assertion( '_a1', 'jane@corp.test' ) . '</saml:Assertion>', self::assertion( '_a1', 'victim@corp.test' ) )
			),
		];

		foreach ( $shapes as $label => $xml ) {
			[ $valid ] = $this->validate( $xml, [ 'wantXMLValidation' => $schema ] );

			$this->assertFalse( $valid, $label );
		}
	}

	/**
	 * @dataProvider schema_modes
	 */
	public function test_an_unsigned_assertion_next_to_a_signed_one_in_extensions_is_refused( bool $schema ): void {
		$xml = self::response(
			self::assertion( '_evil', 'victim@corp.test' ),
			'<samlp:Extensions>' . self::signed_assertion( '_a1', 'jane@corp.test' ) . '</samlp:Extensions>'
		);

		[ $valid ] = $this->validate( $xml, [ 'wantXMLValidation' => $schema ] );

		$this->assertFalse( $valid );
	}

	/**
	 * The evil assertion reuses the signed ID, wraps the signed original, and
	 * carries a copy of its signature where the XPath check looks for one.
	 *
	 * @dataProvider schema_modes
	 */
	public function test_an_assertion_wrapping_the_signed_original_is_refused( bool $schema ): void {
		$signed = self::signed_assertion( '_a1', 'jane@corp.test' );
		$evil   = str_replace( '</saml:Assertion>', $signed . '</saml:Assertion>', self::assertion( '_a1', 'victim@corp.test' ) );

		$doc = new DOMDocument();
		$doc->loadXML( self::response( $evil ) );
		$xpath = new DOMXPath( $doc );
		$xpath->registerNamespace( 'ds', 'http://www.w3.org/2000/09/xmldsig#' );
		$xpath->registerNamespace( 'saml', 'urn:oasis:names:tc:SAML:2.0:assertion' );
		$signature = $xpath->query( '//saml:Assertion/saml:Assertion/ds:Signature' )->item( 0 );
		$outer     = $xpath->query( '/*/saml:Assertion' )->item( 0 );
		$outer->insertBefore( $signature->cloneNode( true ), $outer->firstChild->nextSibling );

		[ $valid ] = $this->validate( $doc->saveXML(), [ 'wantXMLValidation' => $schema ] );

		$this->assertFalse( $valid );
	}

	/**
	 * The enveloped transform drops ds:Signature from the digest, so an
	 * assertion hidden in a ds:Object does not break the signature itself.
	 *
	 * @dataProvider schema_modes
	 */
	public function test_an_assertion_hidden_in_the_signature_object_is_refused( bool $schema ): void {
		$signed = str_replace(
			'</ds:Signature>',
			'<ds:Object>' . self::assertion( '_evil', 'victim@corp.test' ) . '</ds:Object></ds:Signature>',
			self::signed_assertion( '_a1', 'jane@corp.test' )
		);

		[ $valid ] = $this->validate( self::response( $signed ), [ 'wantXMLValidation' => $schema ] );

		$this->assertFalse( $valid );
	}

	/**
	 * @dataProvider schema_modes
	 */
	public function test_a_signature_whose_reference_no_longer_matches_the_assertion_is_refused( bool $schema ): void {
		$evil = str_replace(
			[ 'ID="_a1"', 'jane@corp.test' ],
			[ 'ID="_evil"', 'victim@corp.test' ],
			self::signed_assertion( '_a1', 'jane@corp.test' )
		);
		$xml  = self::response( $evil, '<samlp:Extensions>' . self::assertion( '_a1', 'jane@corp.test' ) . '</samlp:Extensions>' );

		[ $valid ] = $this->validate( $xml, [ 'wantXMLValidation' => $schema ] );

		$this->assertFalse( $valid );
	}

	public function test_a_comment_in_the_name_id_does_not_truncate_it(): void {
		$signed = str_replace(
			'victim@corp.test.attacker.test',
			'victim@corp.test<!---->.attacker.test',
			self::signed_assertion( '_a1', 'victim@corp.test.attacker.test' )
		);

		[ $valid, $error, $name_id ] = $this->validate( self::response( $signed ) );

		$this->assertTrue( $valid, $error );
		$this->assertSame( 'victim@corp.test.attacker.test', $name_id );
	}

	public function test_a_tampered_signed_assertion_is_refused(): void {
		$signed = str_replace( 'jane@corp.test', 'victim@corp.test', self::signed_assertion( '_a1', 'jane@corp.test' ) );

		[ $valid ] = $this->validate( self::response( $signed ) );

		$this->assertFalse( $valid );
	}
}
