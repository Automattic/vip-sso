<?php
/**
 * The covering floor (PA-vip-sso-177, src/covering-signature.php): an accepted
 * sign-in response carries exactly one assertion, and a verified IdP signature
 * on the Response or on the Assertion covers it.
 *
 * Real crypto throughout, with throwaway keys this test generates. Accepted
 * shapes first pass real php-saml Auth::processResponse() under the settings
 * Config\harden() builds (the default `covering` mode, php-saml's
 * wantAssertionsSigned off), and then the floor, on the same instance, as the
 * `wpsimplesaml_match_user` chain would hand it over. The wrapping and
 * confusion shapes are run through the floor alone, on a stand-in instance
 * that reports php-saml as having accepted the document: that is the
 * "php-saml's own counts and checks bypassed" half of the plan, proving the
 * plugin's floor holds without the dependency. Where php-saml 3.8.2 refuses
 * the same document, that is asserted as well, so a dependency bump that
 * relaxes it is seen here.
 *
 * Refused-before-any-key-operation for the encrypted cases is not re-proved
 * here: no fixture alters ciphertext (the 2026-10-01 lesson), and the
 * decryption gate has its own structural proof in CiphertextAuthenticationTest.
 */

use OneLogin\Saml2\Auth;
use OneLogin\Saml2\Settings;
use OneLogin\Saml2\Utils;
use PHPUnit\Framework\TestCase;
use RobRichards\XMLSecLibs\XMLSecEnc;
use RobRichards\XMLSecLibs\XMLSecurityDSig;
use RobRichards\XMLSecLibs\XMLSecurityKey;

use function WPVIP\SSO\Config\harden;
use function WPVIP\SSO\Security\covering_signature_failure;
use function WPVIP\SSO\Security\require_covering_signature;
use function WPVIP\SSO\Security\verified_assertion_signature;
use function WPVIP\SSO\Security\verified_root_signature;

class CoveringSignatureTest extends TestCase {

	private const SP  = 'https://sp.test/';
	private const ACS = 'https://sp.test/sso/verify/';
	private const IDP = 'https://idp.test/realm';
	private const NS  = 'xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"';

	/** Every environment name a test here may set. */
	private const ENV_NAMES = [
		'VIP_SAML_WANT_ASSERTIONS_SIGNED',
		'VIP_SAML_WANT_MESSAGES_SIGNED',
		'VIP_SAML_ALLOW_UNAUTHENTICATED_CBC',
		'VIP_SAML_ALLOW_MISSING_AUDIENCE',
		'VIP_SAML_ALLOW_SHA1',
		'VIP_SAML_REJECT_UNSOLICITED',
		'VIP_SAML_REQUIRE_AES_GCM',
		'VIP_SAML_IDENTITY_BINDING',
		'VIP_SAML_KILL_SWITCH',
	];

	/** @var array<string, array{0: string, 1: string}> Throwaway keypairs, generated once per run. */
	private static array $keys = [];

	private array $server_backup = [];
	private string $log_file     = '';
	private $previous_log        = false;

	protected function setUp(): void {
		$this->server_backup    = $_SERVER;
		$_SERVER['HTTP_HOST']   = 'sp.test';
		$_SERVER['HTTPS']       = 'on';
		$_SERVER['SERVER_PORT'] = '443';
		$_SERVER['REQUEST_URI'] = '/sso/verify/';
		Utils::setBaseURL( null );

		$GLOBALS['__saml_instance'] = false;
		$this->log_file             = (string) tempnam( sys_get_temp_dir(), 'vip-sso-cov' );
		$this->previous_log         = ini_set( 'error_log', $this->log_file );
	}

	protected function tearDown(): void {
		$_SERVER = $this->server_backup;
		Utils::setBaseURL( null );
		unset( $_POST['SAMLResponse'] );

		foreach ( self::ENV_NAMES as $name ) {
			putenv( $name );
			unset( $_ENV[ $name ] );
		}

		$GLOBALS['__saml_instance'] = false;
		$GLOBALS['__vip_env']       = [];
		$GLOBALS['__wp_filters']    = [];
		ini_set( 'error_log', (string) $this->previous_log );

		if ( $this->log_file && file_exists( $this->log_file ) ) {
			unlink( $this->log_file );
		}
	}

	// --- Fixtures ----------------------------------------------------------

	private static function keypair( string $name ): array {
		if ( ! isset( self::$keys[ $name ] ) ) {
			$pkey = openssl_pkey_new( [ 'private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA ] );
			$x509 = openssl_csr_sign( openssl_csr_new( [ 'CN' => 'unit-test-' . $name ], $pkey ), null, $pkey, 2 );
			openssl_x509_export( $x509, $cert );
			openssl_pkey_export( $pkey, $key );
			self::$keys[ $name ] = [ $key, $cert ];
		}

		return self::$keys[ $name ];
	}

	/** php-saml settings as the pipeline builds them; with the SP keypair so encrypted assertions decrypt. */
	private static function config( bool $with_sp_key = false, array $security = [], bool $strict = true ): array {
		$sp = [
			'entityId'                 => self::SP,
			'assertionConsumerService' => [ 'url' => self::ACS ],
			'singleLogoutService'      => [ 'url' => 'https://sp.test/sso/sls' ],
		];

		if ( $with_sp_key ) {
			[ $sp['privateKey'], $sp['x509cert'] ] = self::keypair( 'sp' );
		}

		$config = harden( [
			'sp'  => $sp,
			'idp' => [
				'entityId'            => self::IDP,
				'singleSignOnService' => [ 'url' => 'https://idp.test/sso' ],
				'x509cert'            => self::keypair( 'idp' )[1],
			],
		] );

		$config['security'] = array_merge( $config['security'], $security );
		$config['strict']   = $strict;

		return $config;
	}

	/** A complete assertion for this SP and ACS, no signature. */
	private static function assertion( string $id = '_a1', string $name_id = 'jane@corp.test' ): string {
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

	/** A signature element over $target, inserted into $into after its Issuer (or at the end), signed by $signer. */
	private static function sign_element( DOMElement $target, DOMElement $into, string $signer = 'idp', bool $after_issuer = true ): void {
		$dsig = new XMLSecurityDSig();
		$dsig->setCanonicalMethod( XMLSecurityDSig::EXC_C14N );
		$dsig->addReference( $target, XMLSecurityDSig::SHA256, [ 'http://www.w3.org/2000/09/xmldsig#enveloped-signature', XMLSecurityDSig::EXC_C14N ], [ 'id_name' => 'ID', 'overwrite' => false ] );

		[ $key, $cert ] = self::keypair( $signer );
		$private        = new XMLSecurityKey( XMLSecurityKey::RSA_SHA256, [ 'type' => 'private' ] );
		$private->loadKey( $key );
		$dsig->sign( $private );
		$dsig->add509Cert( $cert, true );
		$dsig->insertSignature( $into, $after_issuer && $into->firstChild ? $into->firstChild->nextSibling : null );
	}

	/** Sign an assertion the way an IdP does: enveloped, ds:Signature after saml:Issuer. */
	private static function signed_assertion( string $id = '_a1', string $name_id = 'jane@corp.test', string $signer = 'idp' ): string {
		$doc = new DOMDocument();
		$doc->loadXML( self::assertion( $id, $name_id ) );
		self::sign_element( $doc->documentElement, $doc->documentElement, $signer );

		return $doc->saveXML( $doc->documentElement );
	}

	private static function response( string $inner, string $extensions = '', string $id = '_r1' ): string {
		return '<samlp:Response ' . self::NS . ' ID="' . $id . '" Version="2.0" IssueInstant="' . gmdate( 'Y-m-d\TH:i:s\Z' ) . '" Destination="' . self::ACS . '">'
			. '<saml:Issuer>' . self::IDP . '</saml:Issuer>'
			. $extensions
			. '<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>'
			. $inner
			. '</samlp:Response>';
	}

	/** Sign the Response root, the way an IdP's "sign documents" does. */
	private static function sign_response( string $xml, string $signer = 'idp' ): string {
		[ $key, $cert ] = self::keypair( $signer );

		return Utils::addSign( $xml, $key, $cert );
	}

	/** Genuinely encrypt an assertion to the SP certificate, RSA-OAEP key transport. */
	private static function encrypted_assertion( string $assertion_xml, string $data_alg = XMLSecurityKey::AES256_GCM ): string {
		$doc = new DOMDocument();
		$doc->loadXML( $assertion_xml );
		$session = new XMLSecurityKey( $data_alg );
		$session->generateSessionKey();
		$transport = new XMLSecurityKey( XMLSecurityKey::RSA_OAEP_MGF1P, [ 'type' => 'public' ] );
		$transport->loadKey( self::keypair( 'sp' )[1], false, true );
		$enc = new XMLSecEnc();
		$enc->setNode( $doc->documentElement );
		$enc->type = XMLSecEnc::Element;
		$enc->encryptKey( $transport, $session );
		$node = $enc->encryptNode( $session, false );

		return '<saml:EncryptedAssertion>' . $node->ownerDocument->saveXML( $node ) . '</saml:EncryptedAssertion>';
	}

	private static function evil_assertion( string $prefix = 'saml' ): string {
		return '<' . $prefix . ':Assertion xmlns:' . $prefix . '="urn:oasis:names:tc:SAML:2.0:assertion" ID="_evil" Version="2.0" IssueInstant="' . gmdate( 'Y-m-d\TH:i:s\Z' ) . '"><' . $prefix . ':Issuer>' . self::IDP . '</' . $prefix . ':Issuer></' . $prefix . ':Assertion>';
	}

	// --- Harness -----------------------------------------------------------

	/** Run real php-saml over the posted response, as upstream's process_response() does, and leave it posted. */
	private function processed( string $xml, array $security = [], bool $strict = true ): Auth {
		$_POST['SAMLResponse'] = base64_encode( $xml );
		$auth                  = new Auth( self::config( true, $security, $strict ) );
		$auth->processResponse();

		return $auth;
	}

	/** Precondition for an accepted shape: php-saml accepts it, so what follows is this ticket's floor. */
	private function accepted_by_php_saml( string $xml, array $security = [] ): Auth {
		$auth = $this->processed( $xml, $security );

		$this->assertSame( [], $auth->getErrors(), 'php-saml accepts it: ' . $auth->getLastErrorReason() );
		$this->assertTrue( $auth->isAuthenticated() );

		return $auth;
	}

	/** Precondition for a refused shape php-saml also refuses: it is the dependency's control, pinned. */
	private function refused_by_php_saml( string $xml ): void {
		$auth = $this->processed( $xml );

		$this->assertNotSame( [], $auth->getErrors(), 'php-saml 3.8.2 refuses it too' );
		$this->assertFalse( $auth->isAuthenticated() );
	}

	/**
	 * A stand-in for the php-saml instance after a successful processResponse():
	 * the real settings, and a validated document handed in. Posts $posted.
	 *
	 * @param string      $posted    What the browser posted.
	 * @param string|null $validated What php-saml validated (decrypted); default the posted document.
	 */
	private function stand_in( string $posted, ?string $validated = null, array $security = [], bool $strict = true ): object {
		$_POST['SAMLResponse'] = base64_encode( $posted );

		return new class( new Settings( self::config( false, $security, $strict ), false ), $validated ?? $posted ) {
			public function __construct( private Settings $settings, private string $xml ) {}

			public function getSettings(): Settings {
				return $this->settings;
			}

			public function getLastResponseXML(): string {
				return $this->xml;
			}
		};
	}

	/** The floor's verdict for a document php-saml is assumed to have accepted. */
	private function floor( string $posted, ?string $validated = null, array $security = [], bool $strict = true ): ?string {
		return covering_signature_failure( $this->stand_in( $posted, $validated, $security, $strict ) );
	}

	/** Run $fn and return the audit log it wrote. */
	private function audit_of( callable $fn ): string {
		$fn();

		return (string) file_get_contents( $this->log_file );
	}

	// --- Accepted: php-saml accepts, the floor agrees ------------------------

	public function test_a_response_signed_plain_assertion_is_accepted(): void {
		$auth = $this->accepted_by_php_saml( self::sign_response( self::response( self::assertion() ) ) );

		$this->assertNull( covering_signature_failure( $auth ) );
	}

	public function test_an_assertion_signed_response_is_accepted(): void {
		$auth = $this->accepted_by_php_saml( self::response( self::signed_assertion() ) );

		$this->assertNull( covering_signature_failure( $auth ) );
	}

	public function test_a_response_and_assertion_signed_response_is_accepted(): void {
		$auth = $this->accepted_by_php_saml( self::sign_response( self::response( self::signed_assertion() ) ) );

		$this->assertNull( covering_signature_failure( $auth ) );
	}

	/** An encrypted assertion inside a signed Response: the Response signature covers the ciphertext. */
	public function test_an_encrypted_assertion_inside_a_signed_response_is_accepted(): void {
		foreach ( [ XMLSecurityKey::AES256_GCM, XMLSecurityKey::AES128_GCM, XMLSecurityKey::AES256_CBC, XMLSecurityKey::AES128_CBC ] as $algorithm ) {
			$auth = $this->accepted_by_php_saml( self::sign_response( self::response( self::encrypted_assertion( self::assertion(), $algorithm ) ) ) );

			$this->assertNull( covering_signature_failure( $auth ), $algorithm );
		}
	}

	/** An assertion signed inside the ciphertext, no Response signature: the Assertion place covers it. */
	public function test_an_encrypted_assertion_signed_inside_is_accepted(): void {
		$auth = $this->accepted_by_php_saml( self::response( self::encrypted_assertion( self::signed_assertion() ) ) );

		$this->assertNull( covering_signature_failure( $auth ) );
	}

	/** The hook callback passes the user through when the response is covered. */
	public function test_the_hook_passes_a_covered_response_through(): void {
		$GLOBALS['__saml_instance'] = $this->accepted_by_php_saml( self::sign_response( self::response( self::assertion() ) ) );
		$user                       = new stdClass();

		$this->assertSame( $user, require_covering_signature( $user, 'jane@corp.test', [], 'jane@corp.test' ) );
		$this->assertNull( require_covering_signature( null ) );
	}

	// --- Refused: nothing signed ----------------------------------------------

	/** @dataProvider strict_modes */
	public function test_nothing_signed_is_refused_by_php_saml_and_the_floor( bool $strict ): void {
		$xml = self::response( self::assertion() );

		$auth = $this->processed( $xml, [], $strict );
		$this->assertFalse( $auth->isAuthenticated() );
		$this->assertStringContainsString( 'No Signature found', $auth->getLastErrorReason(), 'php-saml refuses it outside strict mode too (Response.php)' );

		$this->assertSame( 'unsigned', $this->floor( $xml, null, [], $strict ) );
	}

	public static function strict_modes(): array {
		return [
			'strict on'  => [ true ],
			'strict off' => [ false ],
		];
	}

	// --- Refused: signatures that do not cover the assertion --------------------

	public function test_a_tampered_response_is_refused(): void {
		$signed   = self::sign_response( self::response( self::assertion( '_a1', 'jane@corp.test' ) ) );
		$tampered = str_replace( 'jane@corp.test', 'victim@corp.test', $signed );

		$this->refused_by_php_saml( $tampered );
		$this->assertSame( 'signature_invalid', $this->floor( $tampered ) );
	}

	public function test_a_tampered_signed_assertion_is_refused(): void {
		$tampered = str_replace( 'jane@corp.test', 'victim@corp.test', self::response( self::signed_assertion() ) );

		$this->refused_by_php_saml( $tampered );
		$this->assertSame( 'signature_invalid', $this->floor( $tampered ) );
	}

	/** A signature by a key that is not configured, with its own certificate in KeyInfo: the message's certificate is never trusted. */
	public function test_a_response_signed_by_an_unconfigured_key_with_its_own_certificate_is_refused(): void {
		$xml = self::sign_response( self::response( self::assertion() ), 'stranger' );

		$this->assertStringContainsString( 'X509Certificate', $xml, 'the stranger certificate is in KeyInfo' );
		$this->refused_by_php_saml( $xml );
		$this->assertSame( 'signature_invalid', $this->floor( $xml ) );

		$assertion_signed = self::response( self::signed_assertion( '_a1', 'jane@corp.test', 'stranger' ) );

		$this->refused_by_php_saml( $assertion_signed );
		$this->assertSame( 'signature_invalid', $this->floor( $assertion_signed ) );
	}

	/** A signature on an element other than the Response or the Assertion covers nothing that matters. */
	/** Red team 0.15.0 V-I3: xmlseclibs reads Reference `#0` as the whole document, so ID `0` is refused. */
	public function test_an_id_of_zero_on_the_signed_assertion_or_response_is_refused(): void {
		// xmlseclibs never writes ID="0" itself (it reads '0' as empty), so the IDs are set by hand after signing.
		$assertion = str_replace( [ 'ID="_az"', 'URI="#_az"' ], [ 'ID="0"', 'URI="#0"' ], self::signed_assertion( '_az' ) );
		$dom       = new DOMDocument();
		$dom->loadXML( self::response( $assertion ) );
		$this->assertNull( verified_assertion_signature( $dom, ( new Settings( self::config(), false ) )->getIdPData(), $failure ) );
		$this->assertSame( 'wrong_assertion', $failure );
		$this->assertNotNull( $this->floor( self::response( $assertion ) ) );

		$signed = self::sign_response( self::response( self::assertion() ) );
		preg_match( '/<samlp:Response [^>]*\bID="([^"]+)"/', $signed, $root );
		$response = str_replace( [ 'ID="' . $root[1] . '"', 'URI="#' . $root[1] . '"' ], [ 'ID="0"', 'URI="#0"' ], $signed );
		$this->assertStringContainsString( 'URI="#0"', $response );
		$dom = new DOMDocument();
		$dom->loadXML( $response );
		$this->assertNull( verified_root_signature( $dom, '/samlp:Response/ds:Signature', ( new Settings( self::config(), false ) )->getIdPData(), $failure ) );
		$this->assertSame( 'wrong_root', $failure );

		$this->assertNull( $this->floor( self::response( self::signed_assertion( '_0' ) ) ), 'control: any other ID passes' );
	}

	public function test_a_signature_on_another_element_is_refused(): void {
		$doc = new DOMDocument();
		$doc->loadXML( self::assertion() );
		$conditions = $doc->getElementsByTagNameNS( 'urn:oasis:names:tc:SAML:2.0:assertion', 'Conditions' )->item( 0 );
		self::sign_element( $conditions, $conditions, 'idp', false );
		$xml = self::response( $doc->saveXML( $doc->documentElement ) );

		$this->refused_by_php_saml( $xml );
		$this->assertSame( 'unsigned', $this->floor( $xml ) );
	}

	/** A signature that sits on the Response but whose Reference is the assertion. */
	public function test_a_response_signature_whose_reference_is_not_the_root_is_refused(): void {
		$doc = new DOMDocument();
		$doc->loadXML( self::response( self::assertion() ) );
		$assertion = $doc->getElementsByTagNameNS( 'urn:oasis:names:tc:SAML:2.0:assertion', 'Assertion' )->item( 0 );
		self::sign_element( $assertion, $doc->documentElement );
		$xml = $doc->saveXML();

		$this->refused_by_php_saml( $xml );
		$this->assertSame( 'signature_not_bound', $this->floor( $xml ) );
	}

	/** A signature that sits on the Assertion but whose Reference is the Response. */
	public function test_an_assertion_signature_whose_reference_is_not_the_assertion_is_refused(): void {
		$xml = str_replace( 'URI="#_a1"', 'URI="#_r1"', self::response( self::signed_assertion() ) );

		$this->refused_by_php_saml( $xml );
		$this->assertSame( 'signature_not_bound', $this->floor( $xml ) );
	}

	/** An empty Reference URI on an assertion signature would sign the whole message, not the assertion: refused. */
	public function test_an_assertion_signature_with_an_empty_reference_uri_is_refused(): void {
		$xml = str_replace( 'URI="#_a1"', 'URI=""', self::response( self::signed_assertion() ) );

		$this->assertSame( 'signature_not_bound', $this->floor( $xml ) );
	}

	public function test_two_signatures_on_the_response_are_refused(): void {
		$xml = self::sign_response( self::sign_response( self::response( self::assertion() ) ) );

		$this->refused_by_php_saml( $xml );
		$this->assertSame( 'signature_not_bound', $this->floor( $xml ) );
	}

	public function test_two_signatures_on_the_assertion_are_refused(): void {
		$doc = new DOMDocument();
		$doc->loadXML( self::signed_assertion() );
		self::sign_element( $doc->documentElement, $doc->documentElement );
		$xml = self::response( $doc->saveXML( $doc->documentElement ) );

		$this->refused_by_php_saml( $xml );
		$this->assertSame( 'signature_not_bound', $this->floor( $xml ) );
	}

	/** An element carrying the assertion's ID before it in the document: xmlseclibs would resolve the Reference to that one. */
	public function test_a_duplicate_of_the_signed_assertion_id_is_refused(): void {
		$xml = self::response( self::signed_assertion(), '<samlp:Extensions><x:Decoy xmlns:x="urn:decoy" ID="_a1"/></samlp:Extensions>' );

		$this->assertSame( 'signature_not_bound', $this->floor( $xml ) );
	}

	/** Verify 0.15.0 r1 I-02: xmlseclibs also resolves a lowercase `id`, so a decoy carrying it is a duplicate too. */
	public function test_a_duplicate_of_the_signed_assertion_id_in_a_lowercase_id_is_refused(): void {
		$xml = self::response( self::signed_assertion(), '<samlp:Extensions><x:Decoy xmlns:x="urn:decoy" id="_a1"/></samlp:Extensions>' );
		$dom = new DOMDocument();
		$dom->loadXML( $xml );

		$this->assertNull( verified_assertion_signature( $dom, ( new Settings( self::config(), false ) )->getIdPData(), $failure ) );
		$this->assertSame( 'duplicate_id', $failure );
	}

	/** A signature transform outside the allowlist is never handed to the verifier. */
	public function test_an_unsafe_transform_is_refused(): void {
		$xml = str_replace( 'http://www.w3.org/2000/09/xmldsig#enveloped-signature', 'http://www.w3.org/TR/1999/REC-xpath-19991116', self::response( self::signed_assertion() ) );

		$this->assertSame( 'signature_not_bound', $this->floor( $xml ) );

		$root_signed = str_replace( 'http://www.w3.org/2000/09/xmldsig#enveloped-signature', 'http://www.w3.org/TR/1999/REC-xpath-19991116', self::sign_response( self::response( self::assertion() ) ) );

		$this->assertSame( 'signature_not_bound', $this->floor( $root_signed ) );
	}

	// --- Refused: wrapped, duplicated and displaced assertions (XSW) --------------

	/** A second, unsigned assertion in Extensions of a Response the IdP signed (signed after the extra was added). */
	public function test_a_second_assertion_in_a_signed_response_is_refused(): void {
		$xml = self::sign_response( self::response( self::assertion(), '<samlp:Extensions>' . self::evil_assertion() . '</samlp:Extensions>' ) );

		$this->refused_by_php_saml( $xml );
		$this->assertSame( 'assertion_count', $this->floor( $xml ) );
	}

	/** A signed assertion beside an unsigned one in Extensions. */
	public function test_an_unsigned_assertion_next_to_a_signed_one_is_refused(): void {
		$xml = self::response( self::signed_assertion(), '<samlp:Extensions>' . self::evil_assertion() . '</samlp:Extensions>' );

		$this->refused_by_php_saml( $xml );
		$this->assertSame( 'assertion_count', $this->floor( $xml ) );
	}

	/** Other prefix, same namespace, so a prefix-bound count would miss it. */
	public function test_a_second_assertion_with_another_prefix_is_refused(): void {
		$xml = self::sign_response( self::response( self::assertion(), '<samlp:Extensions>' . self::evil_assertion( 'saml2' ) . '</samlp:Extensions>' ) );

		$this->assertSame( 'assertion_count', $this->floor( $xml ) );
	}

	/** An assertion hidden inside the signature's ds:Object: the enveloped transform drops the signature from the digest. */
	public function test_an_assertion_hidden_in_the_signature_object_is_refused(): void {
		$signed = str_replace( '</ds:Signature>', '<ds:Object>' . self::evil_assertion() . '</ds:Object></ds:Signature>', self::signed_assertion() );
		$xml    = self::response( $signed );

		$this->refused_by_php_saml( $xml );
		$this->assertSame( 'assertion_count', $this->floor( $xml ) );
	}

	/** An assertion inside another assertion's Advice. */
	public function test_an_assertion_inside_advice_is_refused(): void {
		$with_advice = str_replace( '</saml:Issuer>', '</saml:Issuer><saml:Advice>' . self::evil_assertion() . '</saml:Advice>', self::assertion() );
		$xml         = self::sign_response( self::response( $with_advice ) );

		$this->assertSame( 'assertion_count', $this->floor( $xml ) );
	}

	/** The evil assertion wraps the signed original and reuses its ID, with a copy of the signature. */
	public function test_an_assertion_wrapping_the_signed_original_is_refused(): void {
		$signed = self::signed_assertion();
		$evil   = str_replace( '</saml:Assertion>', $signed . '</saml:Assertion>', self::assertion( '_a1', 'victim@corp.test' ) );
		$xml    = self::response( $evil );

		$this->refused_by_php_saml( $xml );
		$this->assertSame( 'assertion_count', $this->floor( $xml ) );
	}

	/** An EncryptedAssertion beside a plain Assertion. */
	public function test_an_encrypted_assertion_beside_a_plain_one_is_refused(): void {
		$xml = self::sign_response( self::response( self::assertion() . self::encrypted_assertion( self::assertion( '_a2' ) ) ) );

		$this->refused_by_php_saml( $xml );
		$this->assertSame( 'assertion_count', $this->floor( $xml ) );
	}

	public function test_two_encrypted_assertions_are_refused(): void {
		$xml = self::sign_response( self::response( self::encrypted_assertion( self::assertion() ) . self::encrypted_assertion( self::assertion( '_a2' ) ) ) );

		$this->assertSame( 'assertion_count', $this->floor( $xml ) );
	}

	/** One assertion, signed, but not a direct child of the Response. */
	public function test_an_assertion_that_is_not_a_child_of_the_response_is_refused(): void {
		$xml = self::sign_response( self::response( '', '<samlp:Extensions>' . self::assertion() . '</samlp:Extensions>' ) );

		$this->assertSame( 'assertion_position', $this->floor( $xml ) );
	}

	public function test_no_assertion_at_all_is_refused(): void {
		$this->assertSame( 'assertion_count', $this->floor( self::sign_response( self::response( '' ) ) ) );
	}

	/** An assertion in another namespace (SAML 1.1) is no SAML 2.0 assertion: refused as misplaced. */
	public function test_an_assertion_in_another_namespace_is_refused(): void {
		$other = '<a:Assertion xmlns:a="urn:oasis:names:tc:SAML:1.0:assertion" ID="_old"/>';

		$this->assertSame( 'assertion_position', $this->floor( self::sign_response( self::response( $other ) ) ) );
	}

	/** The decrypted document php-saml validated holds a second assertion that the ciphertext hid. */
	public function test_a_second_assertion_inside_the_decrypted_document_is_refused(): void {
		$posted    = self::sign_response( self::response( self::encrypted_assertion( self::assertion() ) ) );
		$with_evil = str_replace( '</saml:Issuer>', '</saml:Issuer><saml:Advice>' . self::evil_assertion() . '</saml:Advice>', self::assertion() );
		$validated = self::response( $with_evil );

		$this->assertSame( 'assertion_count', $this->floor( $posted, $validated ) );
	}

	/** The validated document still holds an EncryptedAssertion: not what a decryption leaves. */
	public function test_an_encrypted_assertion_left_in_the_validated_document_is_refused(): void {
		$encrypted = self::response( self::encrypted_assertion( self::assertion() ) );
		$posted    = self::sign_response( $encrypted );

		$this->assertSame( 'assertion_position', $this->floor( $posted, $posted ) );
	}

	/**
	 * php-saml decrypts the first EncryptedData it finds, wherever it sits, and
	 * replaces that EncryptedData's parent with the result, so a validated
	 * document can hold the decrypted assertion and a left-over
	 * EncryptedAssertion. php-saml counts only Assertion elements there and
	 * accepts it; the floor counts both.
	 */
	public function test_an_encrypted_assertion_left_beside_the_decrypted_one_is_refused(): void {
		$posted    = self::response( self::encrypted_assertion( self::signed_assertion() ) );
		$validated = self::response( self::signed_assertion() . self::encrypted_assertion( self::signed_assertion( '_a2' ) ) );

		$this->assertSame( 'assertion_count', $this->floor( $posted, $validated ) );
	}

	/** Without encryption the validated document must be the posted one. */
	public function test_a_validated_document_that_differs_from_the_posted_one_is_refused(): void {
		$posted    = self::sign_response( self::response( self::assertion( '_a1', 'jane@corp.test' ) ) );
		$validated = str_replace( 'jane@corp.test', 'victim@corp.test', $posted );

		$this->assertSame( 'document_mismatch', $this->floor( $posted, $validated ) );
	}

	public function test_a_validated_document_of_another_response_is_refused_when_encrypted(): void {
		$posted    = self::sign_response( self::response( self::encrypted_assertion( self::assertion() ) ) );
		$validated = self::response( self::assertion(), '', '_other' );

		$this->assertSame( 'document_mismatch', $this->floor( $posted, $validated ) );
	}

	public function test_a_wrong_root_is_refused(): void {
		$xml = '<samlp:LogoutRequest ' . self::NS . ' ID="_l1">' . self::assertion() . '</samlp:LogoutRequest>';

		$this->assertSame( 'wrong_root', $this->floor( $xml ) );
	}

	// --- The modes ------------------------------------------------------------------

	/** The strict mode additionally requires the assertion signature, whatever php-saml's settings say. */
	public function test_the_assertion_mode_requires_the_assertion_signature_whatever_a_filter_did(): void {
		putenv( 'VIP_SAML_WANT_ASSERTIONS_SIGNED=true' );
		$response_only = self::sign_response( self::response( self::assertion() ) );

		// php-saml's settings were turned off by a filter: the floor holds the decided mode.
		$this->assertSame( 'unsigned', $this->floor( $response_only, null, [ 'wantAssertionsSigned' => false ] ) );
		$this->assertNull( $this->floor( self::response( self::signed_assertion() ), null, [ 'wantAssertionsSigned' => false ] ) );
		$this->assertNull( $this->floor( self::sign_response( self::response( self::signed_assertion() ) ), null, [ 'wantAssertionsSigned' => false ] ) );
	}

	/** php-saml's own wantAssertionsSigned on (a filter made it stricter than the setting) is honored too. */
	public function test_a_stricter_php_saml_setting_is_honored(): void {
		$response_only = self::sign_response( self::response( self::assertion() ) );

		$this->assertNull( $this->floor( $response_only, null, [ 'wantAssertionsSigned' => false ] ) );
		$this->assertSame( 'unsigned', $this->floor( $response_only, null, [ 'wantAssertionsSigned' => true ] ) );
	}

	public function test_the_covering_mode_is_the_default_and_names_do_not_change_it(): void {
		$response_only = self::sign_response( self::response( self::assertion() ) );

		foreach ( [ null, 'false', 'covering', 'off', '' ] as $value ) {
			null === $value ? putenv( 'VIP_SAML_WANT_ASSERTIONS_SIGNED' ) : putenv( 'VIP_SAML_WANT_ASSERTIONS_SIGNED=' . $value );

			$this->assertNull( $this->floor( $response_only, null, [ 'wantAssertionsSigned' => false ] ), var_export( $value, true ) );
		}
	}

	/** VIP_SAML_WANT_MESSAGES_SIGNED requires the Response signature in either mode. */
	public function test_messages_signed_requires_the_response_signature(): void {
		putenv( 'VIP_SAML_WANT_MESSAGES_SIGNED=true' );

		$this->assertSame( 'unsigned', $this->floor( self::response( self::signed_assertion() ), null, [ 'wantMessagesSigned' => true ] ) );
		$this->assertNull( $this->floor( self::sign_response( self::response( self::assertion() ) ), null, [ 'wantMessagesSigned' => true ] ) );

		// And a filter that turned php-saml's setting off does not lower the floor.
		$this->assertSame( 'unsigned', $this->floor( self::response( self::signed_assertion() ), null, [ 'wantMessagesSigned' => false ] ) );
	}

	// --- Not configurable --------------------------------------------------------------

	/** Strict mode off in php-saml's settings, a filter's doing, does not lower the floor. */
	public function test_the_floor_runs_with_strict_mode_off(): void {
		$this->assertSame( 'unsigned', $this->floor( self::response( self::assertion() ), null, [], false ) );
		$this->assertSame( 'assertion_count', $this->floor( self::sign_response( self::response( self::assertion(), '<samlp:Extensions>' . self::evil_assertion() . '</samlp:Extensions>' ) ), null, [], false ) );
		$this->assertNull( $this->floor( self::sign_response( self::response( self::assertion() ) ), null, [], false ) );
	}

	public static function every_plausible_off_switch(): array {
		return [
			'assertions signed false'      => [ 'VIP_SAML_WANT_ASSERTIONS_SIGNED', 'false' ],
			'assertions signed off'        => [ 'VIP_SAML_WANT_ASSERTIONS_SIGNED', 'off' ],
			'assertions signed covering'   => [ 'VIP_SAML_WANT_ASSERTIONS_SIGNED', 'covering' ],
			'messages signed false'        => [ 'VIP_SAML_WANT_MESSAGES_SIGNED', 'false' ],
			'unauthenticated CBC hatch'    => [ 'VIP_SAML_ALLOW_UNAUTHENTICATED_CBC', 'true' ],
			'missing audience hatch'       => [ 'VIP_SAML_ALLOW_MISSING_AUDIENCE', 'true' ],
			'sha1 hatch'                   => [ 'VIP_SAML_ALLOW_SHA1', 'true' ],
			'reject unsolicited off'       => [ 'VIP_SAML_REJECT_UNSOLICITED', 'false' ],
			'identity binding off'         => [ 'VIP_SAML_IDENTITY_BINDING', 'off' ],
			'aes gcm not required'         => [ 'VIP_SAML_REQUIRE_AES_GCM', 'false' ],
		];
	}

	/**
	 * No setting, escape hatch or constant turns the floor off: an unsigned
	 * response and a wrapped one are refused under every one.
	 *
	 * @dataProvider every_plausible_off_switch
	 */
	public function test_no_setting_turns_the_floor_off( string $name, string $value ): void {
		putenv( $name . '=' . $value );
		$GLOBALS['__vip_env'][ 'WPVIP_SSO_' . substr( $name, 9 ) ] = $value;

		$this->assertSame( 'unsigned', $this->floor( self::response( self::assertion() ) ) );
		$this->assertSame( 'assertion_count', $this->floor( self::sign_response( self::response( self::assertion(), '<samlp:Extensions>' . self::evil_assertion() . '</samlp:Extensions>' ) ) ) );
	}

	/** A config-source filter, a settings filter and a config filter that say everything is off change nothing. */
	public function test_no_filter_turns_the_floor_off(): void {
		$lowering = [ 'VIP_SAML_WANT_ASSERTIONS_SIGNED', 'VIP_SAML_WANT_MESSAGES_SIGNED', 'VIP_SAML_REQUIRE_AES_GCM', 'VIP_SAML_REJECT_UNSOLICITED' ];
		add_filter( 'vip_simple_saml_config_source', static fn( $value, $name ) => in_array( $name, $lowering, true ) ? 'false' : $value, 10, 2 );
		add_filter(
			'vip_simple_saml_settings',
			static function ( $config ) {
				$config['strict']                         = false;
				$config['security']['wantAssertionsSigned'] = false;
				$config['security']['wantMessagesSigned']   = false;
				return $config;
			}
		);
		add_filter( 'wpsimplesaml_config', static fn( $config ) => $config, 100 );

		$this->assertSame( 'unsigned', $this->floor( self::response( self::assertion() ), null, [], false ) );
		$this->assertSame( 'assertion_count', $this->floor( self::sign_response( self::response( self::assertion(), '<samlp:Extensions>' . self::evil_assertion() . '</samlp:Extensions>' ) ), null, [], false ) );
	}

	/**
	 * The file reads no filter and no setting beyond the two that only add a
	 * requirement, so there is nothing for an operator or a plugin to flip.
	 */
	public function test_the_floor_has_no_off_switch_in_its_source(): void {
		$src = (string) file_get_contents( dirname( __DIR__ ) . '/src/covering-signature.php' );

		$this->assertStringNotContainsString( 'apply_filters', $src );
		$this->assertStringNotContainsString( 'get_option', $src );
		$this->assertStringNotContainsString( 'defined(', $src );
		$this->assertStringNotContainsString( 'do_action', $src );

		preg_match_all( "/\\benv(?:_bool)?\\(\\s*'([A-Z_]+)'/", $src, $m );
		$this->assertSame( [ 'VIP_SAML_WANT_ASSERTIONS_SIGNED', 'VIP_SAML_WANT_MESSAGES_SIGNED' ], array_values( array_unique( $m[1] ) ), 'only the two settings that add a requirement' );

		// Both are read only to add a requirement: neither appears in a branch that returns null early.
		$this->assertSame( 0, preg_match( '/if \\( *! *\\$need_(root|assertion) *\\) *\\{? *return null/', $src ) );
	}

	/** Registered by the bootstrap at priority 2, before the audience binding, replay protection and the account binding. */
	public function test_it_is_registered_first_at_priority_two(): void {
		$filters                 = $GLOBALS['__wp_filters'];
		$removed                 = $GLOBALS['__wp_removed_actions'];
		$GLOBALS['__wp_filters'] = [];

		try {
			\WPVIP\SSO\bootstrap();
			$registered = $GLOBALS['__wp_filters']['wpsimplesaml_match_user'] ?? [];
		} finally {
			$GLOBALS['__wp_filters']         = $filters;
			$GLOBALS['__wp_removed_actions'] = $removed;
		}

		ksort( $registered );
		$this->assertSame(
			[ 'WPVIP\\SSO\\Security\\require_covering_signature', 'WPVIP\\SSO\\Security\\require_assertion_binding' ],
			array_values( array_map( static fn( $callback ) => is_array( $callback ) ? implode( '::', $callback ) : (string) $callback, $registered[2] ) )
		);
		$this->assertLessThan( min( array_filter( array_keys( $registered ), static fn( $p ) => $p > 3 ) ), 2, 'ahead of replay protection (5) and the binding (8, 19)' );
		$this->assertStringContainsString( "require_once __DIR__ . '/src/covering-signature.php';", (string) file_get_contents( dirname( __DIR__ ) . '/vip-sso.php' ) );
		$this->assertStringContainsString( "'\\\\Security\\\\require_covering_signature', 2, 4 );", (string) file_get_contents( dirname( __DIR__ ) . '/src/namespace.php' ) );
	}

	// --- The hook ----------------------------------------------------------------------------

	/** The refusal is the uniform one, audited with a fixed detail, and nothing after it runs. */
	public function test_the_hook_refuses_with_the_uniform_response_and_runs_nothing_after(): void {
		$_POST['SAMLResponse']      = base64_encode( self::response( self::assertion() ) );
		$GLOBALS['__saml_instance'] = $this->stand_in( self::response( self::assertion() ) );
		$canary                     = 0;

		$GLOBALS['__wp_filters']['wpsimplesaml_match_user'] = [
			2 => [ 'WPVIP\\SSO\\Security\\require_covering_signature' ],
			5 => [
				static function ( $user ) use ( &$canary ) {
					$canary++;
					return $user;
				},
			],
		];

		$status = null;
		$log    = $this->audit_of(
			static function () use ( &$status ) {
				try {
					apply_filters( 'wpsimplesaml_match_user', null, 'jane@corp.test', [], 'jane@corp.test' );
				} catch ( RuntimeException $e ) {
					$status = $e->getCode();
				}
			}
		);

		$this->assertSame( 400, $status );
		$this->assertSame( 0, $canary, 'replay protection and everything after never ran' );
		$this->assertStringContainsString( '"event":"sign_in_response_refused"', $log );
		$this->assertStringContainsString( '"reason":"signature_not_covering_assertion"', $log );
		$this->assertStringContainsString( '"detail":"unsigned"', $log );
		$this->assertStringNotContainsString( 'jane@corp.test', $log, 'nothing from the message reaches the audit line' );
	}

	/** No php-saml instance: refused, never passed. */
	public function test_the_hook_fails_closed_without_an_instance(): void {
		$GLOBALS['__saml_instance'] = false;
		$status                     = null;
		$log                        = $this->audit_of(
			static function () use ( &$status ) {
				try {
					require_covering_signature( null );
				} catch ( RuntimeException $e ) {
					$status = $e->getCode();
				}
			}
		);

		$this->assertSame( 400, $status );
		$this->assertStringContainsString( '"detail":"no_idp_settings"', $log );
	}

	public function test_no_posted_response_and_no_validated_document_fail_closed(): void {
		$auth = $this->stand_in( self::sign_response( self::response( self::assertion() ) ) );
		unset( $_POST['SAMLResponse'] );

		$this->assertSame( 'document_unreadable', covering_signature_failure( $auth ) );

		$empty = $this->stand_in( self::sign_response( self::response( self::assertion() ) ), '' );

		$this->assertSame( 'document_unreadable', covering_signature_failure( $empty ) );
		$this->assertSame( 'no_idp_settings', covering_signature_failure( new stdClass() ) );
	}

	// --- Plumbing ---------------------------------------------------------------------------------

	public function test_verified_assertion_signature_returns_the_signature_for_a_valid_assertion(): void {
		$dom = Utils::loadXML( new DOMDocument(), self::response( self::signed_assertion() ) );
		$idp = [ 'x509cert' => self::keypair( 'idp' )[1] ];

		$signature = verified_assertion_signature( $dom, $idp, $failure );

		$this->assertInstanceOf( DOMElement::class, $signature );
		$this->assertNull( $failure );

		$other = verified_assertion_signature( $dom, [ 'x509cert' => self::keypair( 'stranger' )[1] ], $failure );

		$this->assertNull( $other );
		$this->assertSame( 'signature_invalid', $failure );
	}
}
