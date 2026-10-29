<?php
/**
 * PA-vip-sso-037: refuse SHA-1 signatures and digests on every SAML binding.
 *
 * php-saml accepts RSA-SHA1 signatures and SHA-1 digests on sign-in, SOAP
 * logout and front-channel logout. The plugin now judges the algorithm
 * identifiers a message names (SignatureMethod, Reference DigestMethod, the
 * redirect binding's SigAlg) before anything verifies a signature, and
 * refuses anything outside RSA/ECDSA with SHA-256/384/512 as
 * `weak_algorithm`. VIP_SAML_ALLOW_SHA1 lets SHA-1 (only) through, audited.
 *
 * The proof of "refused before verification" is structural: the auth
 * object counts getSettings() calls, the only way any of the three paths
 * reaches the IdP certificate, and a refused input reads it zero times.
 * SHA-1 messages are genuine signatures made with throwaway test keys
 * (php-saml's own Utils::addSign()); nothing is tampered with or forged.
 */

require_once dirname( __DIR__ ) . '/src/delegation.php';

use PHPUnit\Framework\TestCase;
use RobRichards\XMLSecLibs\XMLSecEnc;
use RobRichards\XMLSecLibs\XMLSecurityDSig;
use RobRichards\XMLSecLibs\XMLSecurityKey;

use function WPVIP\SSO\Preflight\check_crypto_posture;
use function WPVIP\SSO\Security\action_sls_redirect;
use function WPVIP\SSO\Security\allows_sha1;
use function WPVIP\SSO\Security\process_soap_logout;
use function WPVIP\SSO\Security\screen_sign_in_response;
use function WPVIP\SSO\Security\signature_algorithms_in;
use function WPVIP\SSO\Security\soap_envelope;
use function WPVIP\SSO\Security\weak_algorithm_finding;

class WeakAlgorithmTest extends TestCase {

	private const RSA_SHA1   = 'http://www.w3.org/2000/09/xmldsig#rsa-sha1';
	private const SHA1       = 'http://www.w3.org/2000/09/xmldsig#sha1';
	private const RSA_SHA256 = 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256';
	private const SHA256     = 'http://www.w3.org/2001/04/xmlenc#sha256';

	/** @var array<string, array{0: string, 1: string}> */
	private static $keys = [];

	protected function tearDown(): void {
		putenv( 'VIP_SAML_ALLOW_SHA1' );
		putenv( 'WPVIP_SSO_ALLOW_SHA1' );
		$GLOBALS['__vip_env']       = [];
		$GLOBALS['__saml_instance'] = false;
		$GLOBALS['__wp_sessions']   = [];
		$GLOBALS['__wp_users']      = [];
		$GLOBALS['__wp_user_meta']  = [];
		$GLOBALS['__wp_site_transients'] = [];
		$GLOBALS['__wp_option_rows']     = [];
		$GLOBALS['wpdb']->reset();
		unset( $GLOBALS['__wp_filters']['vip_simple_saml_config_source'] );
		unset( $GLOBALS['vip_sso_encrypted_sign_in'], $GLOBALS['vip_sso_sign_in_verify'], $_POST['SAMLResponse'] );
		$_GET = [];
		unset( $_SERVER['QUERY_STRING'] );
	}

	// --- Fixtures ---

	private static function keypair( string $name ): array {
		if ( ! isset( self::$keys[ $name ] ) ) {
			$pkey = openssl_pkey_new( [ 'private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA ] );
			$x509 = openssl_csr_sign( openssl_csr_new( [ 'CN' => 'unit-test-' . $name ], $pkey ), null, $pkey, 1 );
			openssl_x509_export( $x509, $cert );
			openssl_pkey_export( $pkey, $key );
			self::$keys[ $name ] = [ $key, $cert ];
		}

		return self::$keys[ $name ];
	}

	/** An auth object over real php-saml settings that counts every getSettings() call. */
	private static function counting_auth( bool $with_sp_keys = false ) {
		return new class( self::keypair( 'idp' )[1], $with_sp_keys ? self::keypair( 'sp' ) : null ) {
			public $settings_reads = 0;
			public $processed      = false;
			public function __construct( private $idp_cert, private $sp ) {}
			public function getSettings() {
				++$this->settings_reads;
				return new \OneLogin\Saml2\Settings( [
					'strict' => false,
					'sp'     => [
						'entityId'                 => 'https://sp.example.com/',
						'assertionConsumerService' => [ 'url' => 'https://sp.example.com/sso/verify/' ],
						'singleLogoutService'      => [ 'url' => 'https://sp.example.com/sso/sls' ],
						'x509cert'                 => $this->sp ? $this->sp[1] : '',
						'privateKey'               => $this->sp ? $this->sp[0] : '',
					],
					'idp'    => [
						'entityId'            => 'https://idp.example.com',
						'singleSignOnService' => [ 'url' => 'https://idp.example.com/sso' ],
						'x509cert'            => $this->idp_cert,
					],
				], false );
			}
			public function processSLO( ...$args ) { $this->processed = true; return null; }
			public function getErrors() { return []; }
			public function getLastErrorReason() { return null; }
			public function getLastErrorException() { return null; }
		};
	}

	private static function assertion( string $id = '_a' ): string {
		return '<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="' . $id . '" Version="2.0" IssueInstant="2026-10-09T00:00:00Z"><saml:Issuer>https://idp.example.com</saml:Issuer><saml:Subject><saml:NameID>jane@example.com</saml:NameID></saml:Subject></saml:Assertion>';
	}

	private static function response( string $inner ): string {
		return '<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_resp" Version="2.0" IssueInstant="' . gmdate( 'Y-m-d\TH:i:s\Z' ) . '" Destination="https://sp.example.com/sso/verify/"><saml:Issuer>https://idp.example.com</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>' . $inner . '</samlp:Response>';
	}

	/** A genuine signature by the throwaway IdP key, with the given algorithms. */
	private static function sign( string $xml, string $sign_alg = XMLSecurityKey::RSA_SHA256, string $digest_alg = XMLSecurityDSig::SHA256 ): string {
		[ $key, $cert ] = self::keypair( 'idp' );
		return \OneLogin\Saml2\Utils::addSign( $xml, $key, $cert, $sign_alg, $digest_alg );
	}

	/** sign(), without the XML declaration, to embed the signed element in a response. */
	private static function signed_element( string $xml, string $sign_alg = XMLSecurityKey::RSA_SHA256, string $digest_alg = XMLSecurityDSig::SHA256 ): string {
		return (string) preg_replace( '/^<\?xml[^>]*\?>\s*/', '', self::sign( $xml, $sign_alg, $digest_alg ) );
	}

	/** Encrypt an element to the SP certificate (RSA-OAEP, AES-128-CBC); the xenc:EncryptedData XML. */
	private static function encrypt( string $element_xml ): string {
		$doc = new DOMDocument();
		$doc->loadXML( $element_xml );
		$session = new XMLSecurityKey( XMLSecurityKey::AES128_CBC );
		$session->generateSessionKey();
		$transport = new XMLSecurityKey( XMLSecurityKey::RSA_OAEP_MGF1P, [ 'type' => 'public' ] );
		$transport->loadKey( self::keypair( 'sp' )[1], false, true );
		$enc = new XMLSecEnc();
		$enc->setNode( $doc->documentElement );
		$enc->type = XMLSecEnc::Element;
		$enc->encryptKey( $transport, $session );
		$node = $enc->encryptNode( $session, false );
		return $node->ownerDocument->saveXML( $node );
	}

	/** A Signature element naming the given algorithms; its value is never checked by the floor. */
	private static function signature_naming( string $sign_alg, string $digest_alg ): string {
		return '<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="' . $sign_alg . '"/><ds:Reference URI="#_resp"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/></ds:Transforms><ds:DigestMethod Algorithm="' . $digest_alg . '"/><ds:DigestValue>AAAA</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>AAAA</ds:SignatureValue></ds:Signature>';
	}

	/** The audit lines written while $fn runs, decoded. */
	private static function events_of( callable $fn ): array {
		$log      = (string) tempnam( sys_get_temp_dir(), 'vipsso' );
		$previous = ini_set( 'error_log', $log );

		try {
			$fn();
		} finally {
			ini_set( 'error_log', (string) $previous );
		}

		preg_match_all( '/vip-sso audit (\{.*\})/', (string) file_get_contents( $log ), $m );
		unlink( $log );

		return array_map( fn( $line ) => json_decode( $line, true ), $m[1] );
	}

	/** Run the sign-in screen on a response document; [ refused?, events, getSettings() reads ]. */
	private function screen( string $xml, bool $with_sp_keys = false ): array {
		$auth                       = self::counting_auth( $with_sp_keys );
		$GLOBALS['__saml_instance'] = $auth;
		$_POST['SAMLResponse']      = base64_encode( $xml );
		$refused                    = false;

		$events = self::events_of( function () use ( &$refused ) {
			try {
				screen_sign_in_response();
			} catch ( RuntimeException $e ) {
				$this->assertSame( 400, $e->getCode() );
				$this->assertSame( 'The sign-in response could not be accepted. Start the login again, and contact your administrator if this keeps happening.', $e->getMessage(), 'the uniform sign-in message' );
				$refused = true;
			}
		} );

		return [ $refused, $events, $auth->settings_reads ];
	}

	// --- Sign-in (HTTP-POST) ---

	/** @dataProvider weak_signature_methods */
	public function test_a_sign_in_response_naming_a_weak_signature_method_is_refused_before_verification( string $uri, string $name ): void {
		[ $refused, $events, $reads ] = $this->screen( self::response( self::signature_naming( $uri, self::SHA256 ) . self::assertion() ) );

		$this->assertTrue( $refused );
		$this->assertSame( [ [ 'event' => 'sign_in_response_refused', 'reason' => 'weak_algorithm', 'detail' => 'signature_method', 'algorithm' => $name ] ], $events );
		$this->assertSame( 0, $reads, 'the IdP certificate was never read, so nothing was verified' );
	}

	public static function weak_signature_methods(): array {
		return [
			'RSA-SHA1'                     => [ self::RSA_SHA1, 'rsa_sha1' ],
			'DSA-SHA1'                     => [ 'http://www.w3.org/2000/09/xmldsig#dsa-sha1', 'unlisted' ],
			'HMAC-SHA1'                    => [ 'http://www.w3.org/2000/09/xmldsig#hmac-sha1', 'unlisted' ],
			'xmlenc rsa-1_5 URI'           => [ 'http://www.w3.org/2001/04/xmlenc#rsa-1_5', 'unlisted' ],
			'RSA-MD5'                      => [ 'http://www.w3.org/2001/04/xmldsig-more#rsa-md5', 'unlisted' ],
			'SHA-1 digest URI as a method' => [ self::SHA1, 'unlisted' ],
			'empty'                        => [ '', 'missing' ],
		];
	}

	/** @dataProvider weak_digest_methods */
	public function test_a_sign_in_response_with_a_weak_reference_digest_is_refused( string $uri, string $name ): void {
		[ $refused, $events, $reads ] = $this->screen( self::response( self::signature_naming( self::RSA_SHA256, $uri ) . self::assertion() ) );

		$this->assertTrue( $refused );
		$this->assertSame( [ [ 'event' => 'sign_in_response_refused', 'reason' => 'weak_algorithm', 'detail' => 'digest_method', 'algorithm' => $name ] ], $events );
		$this->assertSame( 0, $reads );
	}

	public static function weak_digest_methods(): array {
		return [
			'SHA-1'                      => [ self::SHA1, 'sha1' ],
			'MD5'                        => [ 'http://www.w3.org/2001/04/xmldsig-more#md5', 'unlisted' ],
			'RSA-SHA1 URI as a digest'   => [ self::RSA_SHA1, 'unlisted' ],
			'empty'                      => [ '', 'missing' ],
		];
	}

	/** A response genuinely signed with RSA-SHA1 and SHA-1 digests, as an old IdP sends it. */
	public function test_a_genuinely_sha1_signed_response_and_assertion_are_refused(): void {
		$signed_response  = self::sign( self::response( self::assertion() ), XMLSecurityKey::RSA_SHA1, XMLSecurityDSig::SHA1 );
		$signed_assertion = self::response( self::signed_element( self::assertion(), XMLSecurityKey::RSA_SHA1, XMLSecurityDSig::SHA1 ) );

		foreach ( [ 'response' => $signed_response, 'assertion' => $signed_assertion ] as $label => $xml ) {
			[ $refused, $events, $reads ] = $this->screen( $xml );

			$this->assertTrue( $refused, $label );
			$this->assertSame( 'weak_algorithm', $events[0]['reason'], $label );
			$this->assertSame( 'rsa_sha1', $events[0]['algorithm'], $label . ': the first SHA-1 identifier, the SignatureMethod' );
			$this->assertCount( 1, $events, $label );
			$this->assertSame( 0, $reads, $label );
		}
	}

	/** A SHA-256 signature with one SHA-1 reference digest is still refused. */
	public function test_a_sha256_signature_over_a_sha1_digest_is_refused(): void {
		[ $refused, $events ] = $this->screen( self::sign( self::response( self::assertion() ), XMLSecurityKey::RSA_SHA256, XMLSecurityDSig::SHA1 ) );

		$this->assertTrue( $refused );
		$this->assertSame( [ [ 'event' => 'sign_in_response_refused', 'reason' => 'weak_algorithm', 'detail' => 'digest_method', 'algorithm' => 'sha1' ] ], $events );
	}

	/**
	 * The assertion can hide inside an EncryptedAssertion: the screen
	 * already decrypts (RSA-OAEP, under a covering Response signature) to
	 * look inside, and judges the decrypted assertion too.
	 */
	public function test_a_sha1_signed_assertion_inside_an_encrypted_assertion_is_refused(): void {
		$encrypted = self::encrypt( self::sign( self::assertion(), XMLSecurityKey::RSA_SHA1, XMLSecurityDSig::SHA1 ) );
		$xml       = self::sign( self::response( '<saml:EncryptedAssertion>' . $encrypted . '</saml:EncryptedAssertion>' ) );

		$this->assertStringNotContainsString( self::RSA_SHA1, $xml, 'the SHA-1 signature is not visible outside the encryption' );

		[ $refused, $events ] = $this->screen( $xml, true );

		$this->assertTrue( $refused );
		$this->assertSame( [ [ 'event' => 'sign_in_response_refused', 'reason' => 'weak_algorithm', 'detail' => 'signature_method', 'algorithm' => 'rsa_sha1' ] ], $events );
	}

	/**
	 * Unchanged for SHA-256 and stronger, and for a SHA-256 assertion inside
	 * an encrypted one, while each one's SHA-1 twin (same shape, same keys)
	 * is refused: the floor, not the shape, decides.
	 */
	public function test_sha256_sign_in_responses_pass_the_screen_and_their_sha1_twins_do_not(): void {
		$shapes = [
			'signed response'  => [ fn( $s, $d ) => self::sign( self::response( self::assertion() ), $s, $d ), false ],
			'signed assertion' => [ fn( $s, $d ) => self::response( self::signed_element( self::assertion(), $s, $d ) ), false ],
			'encrypted'        => [ fn( $s, $d ) => self::sign( self::response( '<saml:EncryptedAssertion>' . self::encrypt( self::sign( self::assertion(), $s, $d ) ) . '</saml:EncryptedAssertion>' ) ), true ],
		];

		foreach ( $shapes as $label => [ $make, $keys ] ) {
			foreach ( [ [ XMLSecurityKey::RSA_SHA256, XMLSecurityDSig::SHA256 ], [ XMLSecurityKey::RSA_SHA512, XMLSecurityDSig::SHA512 ] ] as [ $sign_alg, $digest_alg ] ) {
				[ $refused, $events ] = $this->screen( $make( $sign_alg, $digest_alg ), $keys );

				$this->assertFalse( $refused, "$label, $sign_alg" );
				$this->assertSame( [], $events, "$label, $sign_alg" );
			}

			[ $refused, $events ] = $this->screen( $make( XMLSecurityKey::RSA_SHA1, XMLSecurityDSig::SHA1 ), $keys );

			$this->assertTrue( $refused, "$label, SHA-1 twin" );
			$this->assertSame( 'weak_algorithm', $events[0]['reason'], "$label, SHA-1 twin" );
		}
	}

	/** RSA-OAEP's own mask digest (often SHA-1) is encryption, not a signature digest. */
	public function test_an_oaep_digest_inside_an_encryption_method_is_not_judged(): void {
		$dom = new DOMDocument();
		$dom->loadXML( '<r xmlns:xenc="http://www.w3.org/2001/04/xmlenc#" xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><xenc:EncryptedKey><xenc:EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p"><ds:DigestMethod Algorithm="' . self::SHA1 . '"/></xenc:EncryptionMethod></xenc:EncryptedKey></r>' );

		$this->assertSame( [], signature_algorithms_in( $dom ) );
	}

	/** A look-alike namespace does not hide a SignatureMethod. */
	public function test_a_signature_method_in_any_namespace_is_judged(): void {
		$dom = new DOMDocument();
		$dom->loadXML( '<r xmlns:x="urn:look-alike"><x:SignatureMethod Algorithm="' . self::RSA_SHA1 . '"/><x:Reference><x:DigestMethod Algorithm="' . self::SHA1 . '"/></x:Reference></r>' );

		$this->assertSame( [ [ 'signature_method', self::RSA_SHA1 ], [ 'digest_method', self::SHA1 ] ], signature_algorithms_in( $dom ) );
	}

	// --- The escape hatch ---

	public function test_the_escape_hatch_lets_sha1_through_to_verification_and_audits_every_use(): void {
		putenv( 'VIP_SAML_ALLOW_SHA1=true' );
		$xml = self::sign( self::response( self::assertion() ), XMLSecurityKey::RSA_SHA1, XMLSecurityDSig::SHA1 );

		for ( $use = 1; $use <= 2; $use++ ) {
			[ $refused, $events ] = $this->screen( $xml );

			$this->assertFalse( $refused, "use $use" );
			$this->assertSame( [ [ 'event' => 'sign_in_response_warning', 'reason' => 'weak_algorithm_allowed', 'detail' => 'signature_method', 'algorithm' => 'rsa_sha1' ] ], $events, "audited on use $use" );
		}
	}

	public function test_the_escape_hatch_covers_sha1_only(): void {
		putenv( 'VIP_SAML_ALLOW_SHA1=true' );

		foreach ( [
			'DSA-SHA1'            => [ 'http://www.w3.org/2000/09/xmldsig#dsa-sha1', self::SHA1, 'signature_method', 'unlisted' ],
			'MD5 digest'          => [ self::RSA_SHA1, 'http://www.w3.org/2001/04/xmldsig-more#md5', 'digest_method', 'unlisted' ],
			'empty method'        => [ '', self::SHA256, 'signature_method', 'missing' ],
		] as $label => [ $method, $digest, $detail, $name ] ) {
			[ $refused, $events ] = $this->screen( self::response( self::signature_naming( $method, $digest ) . self::assertion() ) );

			$this->assertTrue( $refused, $label );
			$this->assertSame( [ [ 'event' => 'sign_in_response_refused', 'reason' => 'weak_algorithm', 'detail' => $detail, 'algorithm' => $name ] ], $events, $label );
		}
	}

	/** @dataProvider escape_hatch_values */
	public function test_the_escape_hatch_turns_on_only_for_an_explicit_true( string $value, bool $on ): void {
		putenv( 'VIP_SAML_ALLOW_SHA1=' . $value );

		$this->assertSame( $on, allows_sha1(), var_export( $value, true ) );
	}

	public static function escape_hatch_values(): array {
		return [
			'true'        => [ 'true', true ],
			'TRUE'        => [ 'TRUE', true ],
			'padded true' => [ ' true ', true ],
			'1'           => [ '1', true ],
			'yes'         => [ 'yes', false ],
			'on'          => [ 'on', false ],
			'empty'       => [ '', false ],
			'false'       => [ 'false', false ],
			'0'           => [ '0', false ],
		];
	}

	public function test_the_escape_hatch_is_off_by_default_and_reads_the_vip_twin(): void {
		$this->assertFalse( allows_sha1() );

		$GLOBALS['__vip_env']['WPVIP_SSO_ALLOW_SHA1'] = 'true';
		$this->assertTrue( allows_sha1(), 'WPVIP_SSO_ALLOW_SHA1 on VIP' );
	}

	/** A config source (code a plugin can add) is never asked, and cannot turn it on. */
	public function test_a_config_source_filter_cannot_turn_the_escape_hatch_on(): void {
		$asked = [];
		add_filter( 'vip_simple_saml_config_source', function ( $value, $name ) use ( &$asked ) {
			$asked[] = $name;
			return 'VIP_SAML_ALLOW_SHA1' === $name ? true : $value;
		}, 10 );

		$this->assertFalse( allows_sha1() );
		$this->assertNotContains( 'VIP_SAML_ALLOW_SHA1', $asked, 'the filter is never asked for it' );

		[ $refused, $events ] = $this->screen( self::sign( self::response( self::assertion() ), XMLSecurityKey::RSA_SHA1, XMLSecurityDSig::SHA1 ) );

		$this->assertTrue( $refused );
		$this->assertSame( 'weak_algorithm', $events[0]['reason'] );
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_the_constant_turns_the_escape_hatch_on(): void {
		add_filter( 'vip_simple_saml_config_source', function ( $value, $name ) {
			return 'VIP_SAML_ALLOW_SHA1' === $name ? false : $value;
		}, 10 );
		define( 'VIP_SAML_ALLOW_SHA1', true );

		$this->assertTrue( allows_sha1() );
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_vip_sso_config_turns_the_escape_hatch_on(): void {
		define( 'VIP_SSO_CONFIG', [ 'allow_sha1' => true ] );

		$this->assertTrue( allows_sha1() );
	}

	// --- Back-channel (SOAP) logout ---

	private static function soap_logout_request( string $sign_alg, string $digest_alg ): string {
		$xml = '<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_req-' . bin2hex( random_bytes( 8 ) ) . '" Version="2.0" IssueInstant="' . gmdate( 'Y-m-d\TH:i:s\Z' ) . '"><saml:Issuer>https://idp.example.com</saml:Issuer><saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">jane@example.com</saml:NameID></samlp:LogoutRequest>';
		return soap_envelope( self::sign( $xml, $sign_alg, $digest_alg ) );
	}

	private function jane_with_a_session(): void {
		$GLOBALS['__wp_users']['jane@example.com'] = new WP_User( 5, 'jane@example.com' );
		$GLOBALS['__wp_sessions'][5]               = [ 'token' => [ 'login' => 1 ] ];
	}

	/** @dataProvider soap_weak_algorithms */
	public function test_a_sha1_soap_logout_request_is_refused_before_its_signature_is_checked( string $sign_alg, string $digest_alg, string $detail, string $name ): void {
		$this->jane_with_a_session();
		$auth   = self::counting_auth();
		$status = null;
		$body   = '';

		$events = self::events_of( function () use ( $auth, $sign_alg, $digest_alg, &$status, &$body ) {
			[ $status, $body ] = process_soap_logout( $auth, self::soap_logout_request( $sign_alg, $digest_alg ) );
		} );

		$this->assertSame( 400, $status );
		$this->assertStringContainsString( 'The logout request was refused. It must be a SAML LogoutRequest carrying a valid identity provider signature.', $body, 'the one uniform SOAP fault' );
		$this->assertSame( [ [ 'event' => 'slo_request_rejected', 'reason' => 'weak_algorithm', 'detail' => $detail, 'algorithm' => $name, 'binding' => 'soap' ] ], $events );
		$this->assertSame( 0, $auth->settings_reads, 'the IdP certificate was never read, so nothing was verified' );
		$this->assertCount( 1, $GLOBALS['__wp_sessions'][5], 'no session ended' );
	}

	public static function soap_weak_algorithms(): array {
		return [
			'RSA-SHA1 and SHA-1'    => [ XMLSecurityKey::RSA_SHA1, XMLSecurityDSig::SHA1, 'signature_method', 'rsa_sha1' ],
			'SHA-1 digest only'     => [ XMLSecurityKey::RSA_SHA256, XMLSecurityDSig::SHA1, 'digest_method', 'sha1' ],
		];
	}

	public function test_with_the_escape_hatch_a_sha1_soap_logout_request_is_verified_and_accepted(): void {
		putenv( 'VIP_SAML_ALLOW_SHA1=true' );
		$this->jane_with_a_session();
		$auth   = self::counting_auth();
		$status = null;

		$events = self::events_of( function () use ( $auth, &$status ) {
			[ $status ] = process_soap_logout( $auth, self::soap_logout_request( XMLSecurityKey::RSA_SHA1, XMLSecurityDSig::SHA1 ) );
		} );

		$this->assertSame( 200, $status, 'verified with the IdP certificate and accepted' );
		$this->assertSame( [ 'event' => 'slo_request_warning', 'reason' => 'weak_algorithm_allowed', 'detail' => 'signature_method', 'algorithm' => 'rsa_sha1', 'binding' => 'soap' ], $events[0], 'audited first' );
		$this->assertContains( 'slo_sessions_ended_via_soap', array_column( $events, 'event' ) );
		$this->assertGreaterThan( 0, $auth->settings_reads );
		$this->assertSame( [], $GLOBALS['__wp_sessions'][5] );
	}

	public function test_a_sha256_soap_logout_request_is_accepted_and_its_sha1_twin_is_not(): void {
		$statuses = [];

		foreach ( [ 'sha1' => [ XMLSecurityKey::RSA_SHA1, XMLSecurityDSig::SHA1 ], 'sha256' => [ XMLSecurityKey::RSA_SHA256, XMLSecurityDSig::SHA256 ] ] as $label => [ $sign_alg, $digest_alg ] ) {
			$this->jane_with_a_session();

			$events[ $label ] = self::events_of( function () use ( $sign_alg, $digest_alg, &$statuses, $label ) {
				[ $statuses[ $label ] ] = process_soap_logout( self::counting_auth(), self::soap_logout_request( $sign_alg, $digest_alg ) );
			} );
		}

		$this->assertSame( [ 'sha1' => 400, 'sha256' => 200 ], $statuses );
		$this->assertSame( 'weak_algorithm', $events['sha1'][0]['reason'] );
		$this->assertSame( [], array_intersect( [ 'slo_request_warning', 'slo_request_rejected' ], array_column( $events['sha256'], 'event' ) ) );
	}

	// --- Front-channel (HTTP-Redirect) logout ---

	/**
	 * Deliver a redirect-binding message; the signature value is never
	 * checked by the floor, so a placeholder is enough to show where the
	 * refusal happens.
	 *
	 * @return array{status: ?int, events: array, auth: object}
	 */
	private function redirect( string $type, ?string $sig_alg, ?string $raw_query = null ): array {
		$auth  = self::counting_auth();
		$value = base64_encode( gzdeflate( '<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_x" Version="2.0" IssueInstant="' . gmdate( 'Y-m-d\TH:i:s\Z' ) . '"/>' ) );
		$_GET  = [ $type => $value, 'Signature' => base64_encode( 'placeholder' ) ];

		if ( null !== $sig_alg ) {
			$_GET['SigAlg'] = $sig_alg;
		}

		$_SERVER['QUERY_STRING'] = $raw_query ?? http_build_query( $_GET );
		$status                  = null;

		$events = self::events_of( function () use ( $auth, &$status ) {
			try {
				action_sls_redirect( $auth );
			} catch ( RuntimeException $e ) {
				$status = $e->getCode();
				$this->assertSame( 'Could not process the logout message.', $e->getMessage() );
			}
		} );

		return [ 'status' => $status, 'events' => $events, 'auth' => $auth ];
	}

	/** @dataProvider redirect_weak_algorithms */
	public function test_a_redirect_logout_with_a_weak_sig_alg_is_refused_before_verification( string $type, ?string $sig_alg, string $event, string $name ): void {
		$out = $this->redirect( $type, $sig_alg );

		$this->assertSame( 400, $out['status'] );
		$this->assertSame( [ [ 'event' => $event, 'reason' => 'weak_algorithm', 'detail' => 'signature_method', 'algorithm' => $name, 'binding' => 'redirect' ] ], $out['events'] );
		$this->assertSame( 0, $out['auth']->settings_reads, 'the IdP certificate was never read, so nothing was verified' );
		$this->assertFalse( $out['auth']->processed, 'php-saml never saw it' );
	}

	public static function redirect_weak_algorithms(): array {
		return [
			'request, RSA-SHA1'    => [ 'SAMLRequest', self::RSA_SHA1, 'slo_request_rejected', 'rsa_sha1' ],
			'response, RSA-SHA1'   => [ 'SAMLResponse', self::RSA_SHA1, 'slo_response_rejected', 'rsa_sha1' ],
			'request, DSA-SHA1'    => [ 'SAMLRequest', 'http://www.w3.org/2000/09/xmldsig#dsa-sha1', 'slo_request_rejected', 'unlisted' ],
			'request, HMAC-SHA1'   => [ 'SAMLRequest', 'http://www.w3.org/2000/09/xmldsig#hmac-sha1', 'slo_request_rejected', 'unlisted' ],
			'request, no SigAlg'   => [ 'SAMLRequest', null, 'slo_request_rejected', 'missing' ],
		];
	}

	/**
	 * A second SigAlg in the raw query string cannot sit behind the parsed one.
	 * Since PA-vip-sso-094 the parameter parity guard refuses a second spelling
	 * first (`ambiguous_message`); the per-copy judgment in
	 * refuse_weak_redirect_signature_algorithm() stays as a second line.
	 */
	public function test_a_repeated_sig_alg_is_judged_in_every_copy(): void {
		$value = base64_encode( gzdeflate( '<samlp:LogoutRequest/>' ) );
		$raw   = 'SAMLRequest=' . rawurlencode( $value ) . '&SigAlg=' . rawurlencode( self::RSA_SHA1 ) . '&Sig%41lg=' . rawurlencode( self::RSA_SHA256 ) . '&Signature=AAAA';

		$out = $this->redirect( 'SAMLRequest', self::RSA_SHA256, $raw );

		$this->assertSame( 400, $out['status'] );
		$this->assertSame( 'slo_rejected', $out['events'][0]['event'] );
		$this->assertSame( 'ambiguous_message', $out['events'][0]['reason'] );
		$this->assertSame( 0, $out['auth']->settings_reads );
	}

	public function test_a_sha256_redirect_logout_reaches_verification_and_its_sha1_twin_does_not(): void {
		foreach ( [ self::RSA_SHA256, 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha512', 'http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256' ] as $sig_alg ) {
			$out = $this->redirect( 'SAMLRequest', $sig_alg );

			$this->assertGreaterThan( 0, $out['auth']->settings_reads, "$sig_alg went on to the signature check" );
			$this->assertNotContains( 'weak_algorithm', array_column( $out['events'], 'reason' ), $sig_alg );
			$this->assertNotContains( 'slo_request_warning', array_column( $out['events'], 'event' ), $sig_alg );
		}

		$this->assertSame( 0, $this->redirect( 'SAMLRequest', self::RSA_SHA1 )['auth']->settings_reads, 'the SHA-1 twin stops first' );
	}

	public function test_with_the_escape_hatch_a_sha1_redirect_logout_reaches_verification_and_is_audited(): void {
		putenv( 'VIP_SAML_ALLOW_SHA1=true' );

		foreach ( [ 'SAMLRequest' => 'slo_request_warning', 'SAMLResponse' => 'slo_response_warning' ] as $type => $event ) {
			$out = $this->redirect( $type, self::RSA_SHA1 );

			$this->assertGreaterThan( 0, $out['auth']->settings_reads, "$type went on to the signature check" );
			$this->assertSame( [ 'event' => $event, 'reason' => 'weak_algorithm_allowed', 'detail' => 'signature_method', 'algorithm' => 'rsa_sha1', 'binding' => 'redirect' ], $out['events'][0] );
			$this->assertNotContains( 'weak_algorithm', array_column( $out['events'], 'reason' ) );
		}

		// Never for a missing SigAlg.
		$out = $this->redirect( 'SAMLRequest', null );
		$this->assertSame( 'missing', $out['events'][0]['algorithm'] );
		$this->assertSame( 0, $out['auth']->settings_reads );
	}

	// --- The judge ---

	public function test_the_first_non_sha1_offender_wins_so_the_hatch_never_covers_a_mix(): void {
		putenv( 'VIP_SAML_ALLOW_SHA1=true' );

		$this->assertNull( weak_algorithm_finding( [ [ 'signature_method', self::RSA_SHA256 ], [ 'digest_method', self::SHA256 ] ] ) );
		$this->assertSame( [ 'detail' => 'digest_method', 'algorithm' => 'sha1', 'allowed' => true ], weak_algorithm_finding( [ [ 'signature_method', self::RSA_SHA256 ], [ 'digest_method', self::SHA1 ] ] ) );
		$this->assertSame( [ 'detail' => 'digest_method', 'algorithm' => 'unlisted', 'allowed' => false ], weak_algorithm_finding( [ [ 'signature_method', self::RSA_SHA1 ], [ 'digest_method', 'urn:x' ] ] ) );
		$this->assertSame( [ 'detail' => 'signature_method', 'algorithm' => 'unlisted', 'allowed' => false ], weak_algorithm_finding( [ [ 'signature_method', [ 'array' ] ] ] ), 'a non-string SigAlg' );
	}

	// --- Preflight ---

	public function test_preflight_reports_the_inbound_floor_and_flags_the_escape_hatch(): void {
		$settings = self::counting_auth()->getSettings();

		$check = check_crypto_posture( $settings );
		$this->assertSame( 'pass', $check['status'] );
		$this->assertSame( 'sha256', $check['detail']['inbound_algorithm_floor'] );

		putenv( 'VIP_SAML_ALLOW_SHA1=true' );

		$check = check_crypto_posture( $settings );
		$this->assertSame( 'warn', $check['status'] );
		$this->assertSame( 'sha1', $check['detail']['inbound_algorithm_floor'] );
		$this->assertSame( 'VIP_SAML_ALLOW_SHA1 is on, so messages from the identity provider signed with RSA-SHA1 or SHA-1 digests are accepted. Switch the identity provider to SHA-256, then remove it.', $check['message'] );
	}
}
