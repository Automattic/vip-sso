<?php
/**
 * SOAP back-channel logout: the IdP signature must be bound to the
 * LogoutRequest root (PA-vip-sso-005, 0.5.0).
 *
 * Root cause (0.2.0 to 0.4.2). process_soap_logout() checked the embedded
 * signature with `Utils::validateSign( $xml, $cert, null, 'sha1', null, ... )`:
 * a null XPath means xmlseclibs verifies the FIRST ds:Signature anywhere in
 * the document, and nothing checked that it covered the samlp:LogoutRequest
 * that was then processed. php-saml's LogoutRequest::isValid() never checks
 * an embedded signature (only the redirect binding's $_GET['Signature']). So
 * anyone holding any IdP-signed element (the saml:Assertion from their own
 * sign-in) could wrap it into samlp:Extensions (##other, schema-valid) of a
 * LogoutRequest they wrote:
 *
 * - SEC-2 (high): name any NameID and end every session of that user;
 * - SEC-1 (critical): carry a root-level saml:EncryptedID, which isValid()
 *   decrypted with the SP private key (forced RSA-1.5), returning php-saml's
 *   decryption error verbatim: a decryption oracle.
 *
 * Derived from the Security lane PoC (branch sec/slo-wrapping, 1ff3e24): the
 * three test_poc_* methods are inverted into the regressions below, the
 * control_ and genuine_ tests are kept with their assertions unchanged.
 *
 * Settings are production-faithful (strict = true, wantXMLValidation = true).
 * Every keypair is generated at runtime and thrown away.
 */

use PHPUnit\Framework\TestCase;
use RobRichards\XMLSecLibs\XMLSecurityDSig;
use RobRichards\XMLSecLibs\XMLSecurityKey;

use function WPVIP\SSO\Config\harden;
use function WPVIP\SSO\Security\is_replayed_logout_request;
use function WPVIP\SSO\Security\process_soap_logout;
use function WPVIP\SSO\Security\refuse_unless_verified_bytes_processed;
use function WPVIP\SSO\Security\settings_with_message_signature_verified;
use function WPVIP\SSO\Security\soap_envelope;
use function WPVIP\SSO\Security\verified_root_signature;
use function WPVIP\SSO\Store\replay_key;

use const WPVIP\SSO\Security\SOAP_LOGOUT_REFUSED;
use const WPVIP\SSO\Security\REPLAY_MARGIN;
use const WPVIP\SSO\Security\SOAP_LOGOUT_REPLAY_TTL;
use const WPVIP\SSO\Store\KIND_LOGOUT_REQUEST;

class SoapLogoutWrappingTest extends TestCase {

	private const VICTIM_ID    = 42;
	private const VICTIM_EMAIL = 'victim@example.com';

	private const NS = 'xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"';

	/** @var string Temp file error_log() writes to while a test runs. */
	private $log_file;

	/** @var string|false */
	private $previous_log;

	/** @var array */
	private $server_backup;

	protected function setUp(): void {
		$this->log_file      = tempnam( sys_get_temp_dir(), 'vip-sso-soap' );
		$this->previous_log  = ini_set( 'error_log', $this->log_file );
		$this->server_backup = $_SERVER;
		unset( $_GET['Signature'] );
		// Logout replay claims (PA-vip-sso-012) persist in the replay-table
		// stand-in (PA-vip-sso-126); start every test with none.
		$GLOBALS['__wp_option_rows'] = [];
		$GLOBALS['wpdb']->reset();
		self::$current_pair          = null;
	}

	protected function tearDown(): void {
		ini_set( 'error_log', (string) $this->previous_log );
		@unlink( $this->log_file ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		$_SERVER = $this->server_backup;
		unset( $GLOBALS['__wp_users'][ self::VICTIM_EMAIL ], $GLOBALS['__wp_sessions'][ self::VICTIM_ID ] );
		putenv( 'VIP_SAML_WANT_MESSAGES_SIGNED' );
		putenv( 'VIP_SAML_SP_CERT' );
		putenv( 'VIP_SAML_SP_KEY' );
		$GLOBALS['__wp_option_rows']  = [];
		$GLOBALS['wpdb']->reset();
		$GLOBALS['__wp_is_multisite'] = false;
		$GLOBALS['__wp_current_blog'] = 1;
		$GLOBALS['__wp_blog_stack']   = [];
	}

	/** A throwaway self-signed RSA keypair (same shape as SecurityTest::test_keypair()). */
	private static function test_keypair(): array {
		$pkey = openssl_pkey_new( [ 'private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA ] );
		$csr  = openssl_csr_new( [ 'CN' => 'unit-test-idp' ], $pkey );
		$x509 = openssl_csr_sign( $csr, null, $pkey, 1 );
		openssl_x509_export( $x509, $cert );
		openssl_pkey_export( $pkey, $key );
		return [ $key, $cert ];
	}

	/**
	 * Production-faithful Auth double: strict = true, wantMessagesSigned = false,
	 * wantXMLValidation = true - exactly what harden() + plugin defaults produce.
	 */
	private function strict_soap_auth( string $idp_cert, ?string $sp_key = null, ?string $sp_cert = null ) {
		return new class( $idp_cert, $sp_key, $sp_cert ) {
			public function __construct( private $idp_cert, private $sp_key, private $sp_cert ) {}
			public function getSettings() {
				return new \OneLogin\Saml2\Settings( [
					'strict'   => true,
					'debug'    => false,
					'sp'       => [
						'entityId'                 => 'https://sp.example.com/',
						'assertionConsumerService' => [ 'url' => 'https://sp.example.com/sso/verify/' ],
						'singleLogoutService'      => [ 'url' => 'https://sp.example.com/sso/sls' ],
						'x509cert'                 => $this->sp_cert ?: '',
						'privateKey'               => $this->sp_key ?: '',
					],
					'idp'      => [
						'entityId'            => 'https://idp.example.com',
						'singleSignOnService' => [ 'url' => 'https://idp.example.com/sso' ],
						'x509cert'            => $this->idp_cert,
					],
					'security' => [
						'wantMessagesSigned' => false,
						'wantXMLValidation'  => true,
					],
				], false );
			}
		};
	}

	/**
	 * Strict settings as one object (so a test can inspect it afterwards),
	 * counting every read of the SP private key.
	 */
	private static function strict_settings( string $idp_cert, array $security = [], array $idp = [], ?string $sp_key = null, ?string $sp_cert = null ) {
		$config = [
			'strict'   => true,
			'debug'    => false,
			'sp'       => [
				'entityId'                 => 'https://sp.example.com/',
				'assertionConsumerService' => [ 'url' => 'https://sp.example.com/sso/verify/' ],
				'singleLogoutService'      => [ 'url' => 'https://sp.example.com/sso/sls' ],
				'x509cert'                 => $sp_cert ?: '',
				'privateKey'               => $sp_key ?: '',
			],
			'idp'      => array_merge( [
				'entityId'            => 'https://idp.example.com',
				'singleSignOnService' => [ 'url' => 'https://idp.example.com/sso' ],
				'x509cert'            => $idp_cert,
			], $idp ),
			'security' => array_merge( [
				'wantMessagesSigned' => false,
				'wantXMLValidation'  => true,
			], $security ),
		];

		return new class( $config, false ) extends \OneLogin\Saml2\Settings {
			public static $sp_key_reads = 0;
			public function getSPkey() {
				++self::$sp_key_reads;
				return parent::getSPkey();
			}
		};
	}

	/** An Auth double that always returns the same Settings object. */
	private static function auth_for( $settings ) {
		return new class( $settings ) {
			public function __construct( private $settings ) {}
			public function getSettings() {
				return $this->settings;
			}
		};
	}

	/**
	 * An IdP-signed saml:Assertion, as the attacker captures from their own sign-in.
	 *
	 * php-saml's addSign() does NOT list "Assertion" in its $messageTypes, so for a
	 * bare assertion it inserts the ds:Signature as the FIRST child, before Issuer -
	 * schema-INVALID and unlike any real IdP. Every real IdP (Keycloak, Okta, ...)
	 * signs the assertion with the Signature AFTER the Issuer. Relocate it to match;
	 * the enveloped-signature transform excludes the Signature subtree from the
	 * digest wherever it sits, so the signature still verifies after the move.
	 */
	private static function signed_assertion( string $idp_key, string $idp_cert, string $id = '_captured_a' ): string {
		$assertion = '<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="' . $id . '" Version="2.0" IssueInstant="2026-09-28T00:00:00Z">'
			. '<saml:Issuer>https://idp.example.com</saml:Issuer>'
			. '<saml:Subject><saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">attacker@evil.example</saml:NameID></saml:Subject>'
			. '</saml:Assertion>';
		$signed = \OneLogin\Saml2\Utils::addSign( $assertion, $idp_key, $idp_cert );

		$d = new \DOMDocument();
		$d->loadXML( $signed );
		$root   = $d->documentElement;
		$sig    = $root->getElementsByTagNameNS( 'http://www.w3.org/2000/09/xmldsig#', 'Signature' )->item( 0 );
		$issuer = $root->getElementsByTagNameNS( 'urn:oasis:names:tc:SAML:2.0:assertion', 'Issuer' )->item( 0 );
		$root->removeChild( $sig );
		if ( $issuer->nextSibling ) {
			$root->insertBefore( $sig, $issuer->nextSibling );
		} else {
			$root->appendChild( $sig );
		}
		return $d->saveXML( $root );
	}

	/**
	 * Sign a SAML message's root like an IdP does (enveloped, exc-c14n, RSA-SHA256,
	 * Signature right after Issuer), KEEPING the root's own ID. php-saml's
	 * addSign() replaces the ID with a fresh GUID, which the duplicate-ID and
	 * Reference tests below need to control.
	 *
	 * $reference picks the Reference URI: 'id' is `#<root ID>`; 'empty' is
	 * `URI=""` and 'absent' has no URI attribute, both meaning the whole
	 * document (xmlseclibs writes these when the reference is the document
	 * itself, with and without its force_uri option).
	 */
	private static function sign_root( string $xml, string $key, string $cert, string $reference = 'id' ): string {
		$dom = new \DOMDocument();
		$dom->loadXML( $xml );
		$root = $dom->documentElement;

		$dsig = new XMLSecurityDSig();
		$dsig->setCanonicalMethod( XMLSecurityDSig::EXC_C14N );
		$dsig->addReferenceList(
			[ 'id' === $reference ? $root : $dom ],
			XMLSecurityDSig::SHA256,
			[ 'http://www.w3.org/2000/09/xmldsig#enveloped-signature', XMLSecurityDSig::EXC_C14N ],
			[ 'id_name' => 'ID', 'overwrite' => false, 'force_uri' => 'empty' === $reference ]
		);
		$private = new XMLSecurityKey( XMLSecurityKey::RSA_SHA256, [ 'type' => 'private' ] );
		$private->loadKey( $key, false );
		$dsig->sign( $private );
		$dsig->add509Cert( $cert, true );

		$issuer = null;
		foreach ( $root->childNodes as $child ) {
			if ( $child instanceof \DOMElement && 'Issuer' === $child->localName ) {
				$issuer = $child;
				break;
			}
		}
		$dsig->insertSignature( $root, $issuer ? $issuer->nextSibling : $root->firstChild );

		return $dom->saveXML( $root );
	}

	/** A LogoutRequest (unsigned) with the given ID, body and root attributes. */
	private static function logout_request( string $id, string $inner, string $attributes = '' ): string {
		return '<samlp:LogoutRequest ' . self::NS . ' ID="' . $id . '" Version="2.0" IssueInstant="' . gmdate( 'Y-m-d\TH:i:s\Z' ) . '"' . $attributes . '>'
			. '<saml:Issuer>https://idp.example.com</saml:Issuer>'
			. $inner
			. '</samlp:LogoutRequest>';
	}

	private static function name_id( string $value = self::VICTIM_EMAIL ): string {
		return '<saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">' . $value . '</saml:NameID>';
	}

	/** A saml:EncryptedID built exactly as php-saml emits one (AES-128-CBC + RSA-1.5). */
	private static function encrypted_id_for( string $sp_cert, string $plain_name = 'oracle@example.com', ?callable $tamper = null ): string {
		// Utils::generateNameId() uses RSA-1.5 key transport for AES-128-CBC, which
		// is the SAME algorithm LogoutRequest::getNameIdData() forces on decrypt, so
		// the structure round-trips into php-saml's decryptor.
		$encrypted_id = \OneLogin\Saml2\Utils::generateNameId(
			$plain_name,
			'https://sp.example.com/',
			'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress',
			$sp_cert
		);
		return $tamper ? $tamper( $encrypted_id ) : $encrypted_id;
	}

	/** Flip one base64 character inside the content (second) CipherValue. */
	private static function corrupt_content_cipher( string $xml ): string {
		$n = 0;
		return preg_replace_callback( '#<xenc:CipherValue>([^<]+)</xenc:CipherValue>#', function ( $m ) use ( &$n ) {
			$n++;
			if ( 2 !== $n ) {
				return $m[0];
			}
			$b = $m[1];
			$b[ strlen( $b ) - 6 ] = ( 'A' === $b[ strlen( $b ) - 6 ] ) ? 'B' : 'A';
			return '<xenc:CipherValue>' . $b . '</xenc:CipherValue>';
		}, $xml, 2 );
	}

	private static function strip_prolog( string $xml ): string {
		return preg_replace( '/^<\?xml[^?]*\?>\s*/', '', $xml );
	}

	private function wrap_soap( string $logout_request_xml ): string {
		return '<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body>'
			. $logout_request_xml . '</soap:Body></soap:Envelope>';
	}

	private function seed_victim(): void {
		$GLOBALS['__wp_users'][ self::VICTIM_EMAIL ] = new WP_User( self::VICTIM_ID, self::VICTIM_EMAIL );
		$GLOBALS['__wp_sessions'][ self::VICTIM_ID ] = [ 'tok-v' => [ 'vip_saml' => true ] ];
	}

	private function victim_sessions() {
		return $GLOBALS['__wp_sessions'][ self::VICTIM_ID ] ?? null;
	}

	private static function fault_string( string $soap ): string {
		return preg_match( '#<faultstring>(.*?)</faultstring>#s', $soap, $m )
			? trim( html_entity_decode( $m[1] ) )
			: '(no fault)';
	}

	/** Every audit line written so far in this test, decoded. */
	private function audit(): array {
		$lines = [];
		foreach ( file( $this->log_file ) ?: [] as $line ) {
			if ( preg_match( '/vip-sso audit (\{.*\})\s*$/', $line, $m ) ) {
				$lines[] = json_decode( $m[1], true );
			}
		}
		return $lines;
	}

	/** The audit lines for one event. */
	private function audit_events( string $event ): array {
		return array_values( array_filter( $this->audit(), static fn( $l ) => ( $l['event'] ?? '' ) === $event ) );
	}

	/** Assert the uniform refusal: 400, the one faultstring, soap:Client. */
	private function assertRefused( array $result, string $message = '' ): void {
		[ $status, $body ] = $result;
		$this->assertSame( 400, $status, $message );
		$this->assertSame( SOAP_LOGOUT_REFUSED, self::fault_string( $body ), $message );
		$this->assertStringContainsString( '<faultcode>soap:Client</faultcode>', $body, $message );
	}

	/** Assert exactly one rejection line with this reason (and detail, when given). */
	private function assertRejectedWith( string $reason, ?string $detail = null ): void {
		$lines = $this->audit_events( 'slo_request_rejected' );
		$this->assertCount( 1, $lines, 'one rejection line: ' . json_encode( $this->audit() ) );
		$this->assertSame( $reason, $lines[0]['reason'] );
		if ( null !== $detail ) {
			$this->assertSame( $detail, $lines[0]['detail'] ?? null );
		}
		$this->assertArrayNotHasKey( 'php_warnings', $lines[0], 'no PHP warning was raised on this path' );
		$this->assertSame( [], $this->audit_events( 'slo_sessions_ended_via_soap' ), 'nothing ended' );
	}

	/** Attack (a): the attacker's own signed assertion wrapped into Extensions. */
	private function wrapped_request( string $idp_key, string $idp_cert, string $identifier, string $id = '_atk1' ): string {
		$assertion = self::strip_prolog( self::signed_assertion( $idp_key, $idp_cert ) );
		return self::logout_request( $id, '<samlp:Extensions>' . $assertion . '</samlp:Extensions>' . $identifier );
	}

	/**
	 * Attack (a), strengthened: the captured assertion's Signature is moved to
	 * be a direct child of the LogoutRequest root (after Issuer). Its Reference
	 * still points at the embedded assertion's ID, so the signature itself still
	 * verifies; only the Reference binds it to the wrong element.
	 */
	private function moved_signature_request( string $idp_key, string $idp_cert, string $identifier ): string {
		$dom = new \DOMDocument();
		$dom->loadXML( $this->wrapped_request( $idp_key, $idp_cert, $identifier, '_atk3' ) );
		$root   = $dom->documentElement;
		$sig    = $dom->getElementsByTagNameNS( 'http://www.w3.org/2000/09/xmldsig#', 'Signature' )->item( 0 );
		$issuer = $root->getElementsByTagNameNS( 'urn:oasis:names:tc:SAML:2.0:assertion', 'Issuer' )->item( 0 );
		$root->insertBefore( $sig, $issuer->nextSibling );
		return $dom->saveXML( $root );
	}

	// ----------------------------------------------------------------------
	// (a) Forced logout of a chosen NameID: refused (was SEC-2)
	// ----------------------------------------------------------------------

	/** Expected Output 3: was test_poc_a_wrapped_assertion_forces_logout_of_a_chosen_nameid. */
	public function test_a_wrapped_assertion_cannot_force_logout_of_a_chosen_nameid(): void {
		[ $idp_key, $idp_cert ] = self::test_keypair();
		$this->seed_victim();

		$result = process_soap_logout( $this->strict_soap_auth( $idp_cert ), $this->wrap_soap( $this->wrapped_request( $idp_key, $idp_cert, self::name_id() ) ) );

		$this->assertRefused( $result );
		$this->assertSame( [ 'tok-v' => [ 'vip_saml' => true ] ], $this->victim_sessions(), 'victim sessions untouched' );
		$this->assertRejectedWith( 'unsigned_or_invalid_soap_signature', 'no_root_signature' );
	}

	/**
	 * Expected Output 4: was test_poc_a_reference_covers_embedded_not_the_processed_root,
	 * strengthened to the moved-signature variant.
	 */
	public function test_a_root_level_signature_referencing_the_embedded_assertion_is_refused(): void {
		[ $idp_key, $idp_cert ] = self::test_keypair();
		$this->seed_victim();
		$xml = $this->moved_signature_request( $idp_key, $idp_cert, self::name_id() );

		// The fixture is the strong form: php-saml verifies this exact root
		// signature as valid. Only the Reference check refuses it.
		$dom = new \DOMDocument();
		$dom->loadXML( $xml );
		$this->assertTrue( \OneLogin\Saml2\Utils::validateSign( $dom, $idp_cert, null, 'sha1', '/samlp:LogoutRequest/ds:Signature' ), 'fixture: the moved signature still verifies' );

		$result = process_soap_logout( $this->strict_soap_auth( $idp_cert ), $this->wrap_soap( $xml ) );

		$this->assertRefused( $result );
		$this->assertSame( [ 'tok-v' => [ 'vip_saml' => true ] ], $this->victim_sessions() );
		$this->assertRejectedWith( 'unsigned_or_invalid_soap_signature', 'reference_not_root' );
	}

	// ----------------------------------------------------------------------
	// (b) Decryption oracle: no EncryptedID is ever decrypted (was SEC-1)
	// ----------------------------------------------------------------------

	/** Expected Output 7: was test_poc_b_wrapped_encrypted_id_is_a_decryption_oracle. */
	public function test_a_wrapped_encrypted_id_is_refused_identically_without_touching_the_sp_key(): void {
		[ $idp_key, $idp_cert ] = self::test_keypair();
		[ $sp_key, $sp_cert ]   = self::test_keypair();

		$well_formed = self::encrypted_id_for( $sp_cert, 'secret@victim.example' );
		$corrupted   = self::encrypted_id_for( $sp_cert, 'secret@victim.example', [ self::class, 'corrupt_content_cipher' ] );

		// Control: the well-formed ciphertext really does decrypt with the SP key,
		// so the two inputs are the oracle's two classes.
		$control = self::logout_request( '_ctl', $well_formed );
		$this->assertSame( 'secret@victim.example', \OneLogin\Saml2\LogoutRequest::getNameId( $control, $sp_key ) );

		$settings = self::strict_settings( $idp_cert, [], [], $sp_key, $sp_cert );
		$auth     = self::auth_for( $settings );

		$settings::$sp_key_reads = 0;
		$ok  = process_soap_logout( $auth, $this->wrap_soap( $this->wrapped_request( $idp_key, $idp_cert, $well_formed, '_atkenc' ) ) );
		$bad = process_soap_logout( $auth, $this->wrap_soap( $this->wrapped_request( $idp_key, $idp_cert, $corrupted, '_atkenc' ) ) );

		$this->assertRefused( $ok, 'well-formed ciphertext' );
		$this->assertRefused( $bad, 'corrupted ciphertext' );
		$this->assertSame( $ok[1], $bad[1], 'byte-identical responses: nothing to tell the classes apart' );
		$this->assertSame( 0, $settings::$sp_key_reads, 'the SP private key was never read' );

		$lines = $this->audit_events( 'slo_request_rejected' );
		$this->assertCount( 2, $lines );
		$this->assertSame( [ 'event' => 'slo_request_rejected', 'reason' => 'encrypted_name_id' ], $lines[0] );
		$this->assertSame( $lines[0], $lines[1] );
	}

	/** Expected Output 8: the decision, even for a genuine root-signed request. */
	public function test_a_genuine_root_signed_request_with_an_encrypted_id_is_refused(): void {
		[ $idp_key, $idp_cert ] = self::test_keypair();
		[ $sp_key, $sp_cert ]   = self::test_keypair();
		$settings = self::strict_settings( $idp_cert, [], [], $sp_key, $sp_cert );
		$settings::$sp_key_reads = 0;
		$signed = self::sign_root( self::logout_request( '_genc', self::encrypted_id_for( $sp_cert, self::VICTIM_EMAIL ) ), $idp_key, $idp_cert );

		$result = process_soap_logout( self::auth_for( $settings ), $this->wrap_soap( $signed ) );

		$this->assertRefused( $result );
		$this->assertRejectedWith( 'encrypted_name_id' );
		$this->assertSame( 0, $settings::$sp_key_reads );
	}

	public function test_encryption_anywhere_is_refused_including_inside_the_signature(): void {
		[ $idp_key, $idp_cert ] = self::test_keypair();
		$signed = self::sign_root( self::logout_request( '_kinfo', self::name_id() ), $idp_key, $idp_cert );
		// An EncryptedKey in the one region the enveloped signature does not
		// cover (its KeyInfo), and a foreign-namespace EncryptedID.
		$in_key_info = str_replace( '</ds:KeyInfo>', '<xenc:EncryptedKey xmlns:xenc="http://www.w3.org/2001/04/xmlenc#"/></ds:KeyInfo>', $signed );
		$foreign     = self::logout_request( '_foreign', '<samlp:Extensions><x:EncryptedID xmlns:x="urn:example:other"/></samlp:Extensions>' . self::name_id() );

		$this->assertNotSame( $signed, $in_key_info, 'fixture changed' );

		foreach ( [ $in_key_info, $foreign ] as $xml ) {
			$this->assertRefused( process_soap_logout( $this->strict_soap_auth( $idp_cert ), $this->wrap_soap( $xml ) ) );
		}
		$reasons = array_column( $this->audit_events( 'slo_request_rejected' ), 'reason' );
		$this->assertSame( [ 'encrypted_name_id', 'encrypted_name_id' ], $reasons );
	}

	// ----------------------------------------------------------------------
	// Controls (guard against false positives) - assertions unchanged from the PoC
	// ----------------------------------------------------------------------

	/** An identical LogoutRequest with NO embedded signature is refused. */
	public function test_control_unsigned_wrapper_is_refused(): void {
		[ , $idp_cert ] = self::test_keypair();
		$this->seed_victim();

		$logout = '<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_atk0" Version="2.0" IssueInstant="' . gmdate( 'Y-m-d\TH:i:s\Z' ) . '">'
			. '<saml:Issuer>https://idp.example.com</saml:Issuer>'
			. '<saml:NameID>' . self::VICTIM_EMAIL . '</saml:NameID>'
			. '</samlp:LogoutRequest>';

		[ $status ] = process_soap_logout( $this->strict_soap_auth( $idp_cert ), $this->wrap_soap( $logout ) );

		$this->assertSame( 400, $status );
		$this->assertSame( [ 'tok-v' => [ 'vip_saml' => true ] ], $this->victim_sessions(), 'control: nothing ended' );
	}

	/**
	 * Variant: embedding the whole captured samlp:Response (protocol namespace) in
	 * Extensions is XSD-rejected, because samlp is NOT ##other. Records that the
	 * assertion is the working embedding and documents why.
	 */
	public function test_control_samlp_response_in_extensions_is_xsd_rejected(): void {
		[ $idp_key, $idp_cert ] = self::test_keypair();
		$this->seed_victim();

		$assertion = self::strip_prolog( self::signed_assertion( $idp_key, $idp_cert ) );
		$response = '<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_resp" Version="2.0" IssueInstant="2026-09-28T00:00:00Z">'
			. '<saml:Issuer>https://idp.example.com</saml:Issuer>' . $assertion . '</samlp:Response>';
		$logout = '<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_atk2" Version="2.0" IssueInstant="' . gmdate( 'Y-m-d\TH:i:s\Z' ) . '">'
			. '<saml:Issuer>https://idp.example.com</saml:Issuer>'
			. '<samlp:Extensions>' . $response . '</samlp:Extensions>'
			. '<saml:NameID>' . self::VICTIM_EMAIL . '</saml:NameID>'
			. '</samlp:LogoutRequest>';

		[ $status ] = process_soap_logout( $this->strict_soap_auth( $idp_cert ), $this->wrap_soap( $logout ) );

		$this->assertSame( 400, $status );
		$this->assertSame( [ 'tok-v' => [ 'vip_saml' => true ] ], $this->victim_sessions() );
	}

	/** A genuine, non-wrapped signed LogoutRequest still works under strict settings. */
	public function test_genuine_signed_logout_still_works_under_strict(): void {
		[ $idp_key, $idp_cert ] = self::test_keypair();
		$this->seed_victim();

		$xml = '<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_genuine" Version="2.0" IssueInstant="' . gmdate( 'Y-m-d\TH:i:s\Z' ) . '"><saml:Issuer>https://idp.example.com</saml:Issuer><saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">' . self::VICTIM_EMAIL . '</saml:NameID></samlp:LogoutRequest>';
		$signed = \OneLogin\Saml2\Utils::addSign( $xml, $idp_key, $idp_cert );

		[ $status ] = process_soap_logout( $this->strict_soap_auth( $idp_cert ), $this->wrap_soap( self::strip_prolog( $signed ) ) );

		$this->assertSame( 200, $status );
		$this->assertSame( [], $this->victim_sessions(), 'genuine request ends the named session' );
	}

	// ----------------------------------------------------------------------
	// Genuine requests (Expected Output 1, 2) and certificate rotation
	// ----------------------------------------------------------------------

	/** Expected Output 1. */
	public function test_a_genuine_root_signed_request_ends_sessions_and_records_the_root_bound_signature(): void {
		[ $idp_key, $idp_cert ] = self::test_keypair();
		$this->seed_victim();
		$signed = self::sign_root( self::logout_request( '_eo1', self::name_id() ), $idp_key, $idp_cert );

		[ $status, $body ] = process_soap_logout( $this->strict_soap_auth( $idp_cert ), $this->wrap_soap( $signed ) );

		$this->assertSame( 200, $status, $body );
		$this->assertStringContainsString( 'samlp:LogoutResponse', $body );
		$this->assertStringContainsString( 'urn:oasis:names:tc:SAML:2.0:status:Success', $body );
		$this->assertSame( [], $this->victim_sessions() );
		$this->assertSame( [ [ 'event' => 'slo_sessions_ended_via_soap', 'signature' => 'root_bound' ] ], $this->audit_events( 'slo_sessions_ended_via_soap' ) );
		$this->assertSame( [], $this->audit_events( 'slo_request_rejected' ) );
	}

	/** Expected Output 2: the root-bound signature satisfies wantMessagesSigned. */
	public function test_want_messages_signed_is_satisfied_by_the_root_bound_signature(): void {
		[ $idp_key, $idp_cert ] = self::test_keypair();
		$this->seed_victim();
		$settings = self::strict_settings( $idp_cert, [ 'wantMessagesSigned' => true ] );
		$signed   = self::sign_root( self::logout_request( '_eo2', self::name_id() ), $idp_key, $idp_cert );

		[ $status, $body ] = process_soap_logout( self::auth_for( $settings ), $this->wrap_soap( $signed ) );

		$this->assertSame( 200, $status, $body );
		$this->assertSame( [], $this->victim_sessions() );
		$this->assertTrue( $settings->getSecurityData()['wantMessagesSigned'], 'the site\'s own Settings object is unchanged' );
	}

	/** Expected Output 2, but without a valid signature: the flag is never relaxed for it. */
	public function test_want_messages_signed_still_refuses_an_unsigned_request(): void {
		[ , $idp_cert ] = self::test_keypair();
		$this->seed_victim();
		$settings = self::strict_settings( $idp_cert, [ 'wantMessagesSigned' => true ] );

		$this->assertRefused( process_soap_logout( self::auth_for( $settings ), $this->wrap_soap( self::logout_request( '_eo2u', self::name_id() ) ) ) );
		$this->assertSame( [ 'tok-v' => [ 'vip_saml' => true ] ], $this->victim_sessions() );
		$this->assertRejectedWith( 'unsigned_or_invalid_soap_signature', 'no_root_signature' );
	}

	/**
	 * PA-vip-sso-002 Security PoC b1 (sec/PA-002, d02c700), flipped into a
	 * regression: settings built by the real harden(), VIP_SAML_WANT_MESSAGES_SIGNED
	 * on, a validly signed SOAP logout. It was refused with "not signed and the SP
	 * require it" and the sessions survived. The PoC ran without an SP keypair,
	 * which PA-002 made reachable (harden() applies the flag on every site);
	 * the keypair case is the 0.4.2 shape. Both are covered.
	 *
	 * @dataProvider provide_b1_keypair
	 */
	public function test_b1_flipped_a_signed_soap_logout_is_accepted_with_want_messages_signed_from_harden( bool $keypair ): void {
		[ $idp_key, $idp_cert ] = self::test_keypair();
		putenv( 'VIP_SAML_WANT_MESSAGES_SIGNED=true' );

		if ( $keypair ) {
			[ $sp_key, $sp_cert ] = self::test_keypair();
			putenv( 'VIP_SAML_SP_CERT=' . $sp_cert );
			putenv( 'VIP_SAML_SP_KEY=' . $sp_key );
		}
		$_SERVER['HTTP_HOST']   = 'sp.test';
		$_SERVER['HTTPS']       = 'on';
		$_SERVER['SERVER_PORT'] = '443';
		$_SERVER['REQUEST_URI'] = '/sso/sls';

		$config = harden( [
			'sp'  => [
				'entityId'                 => 'https://sp.test/',
				'assertionConsumerService' => [ 'url' => 'https://sp.test/sso/verify/' ],
				'singleLogoutService'      => [ 'url' => 'https://sp.test/sso/sls' ],
			],
			'idp' => [
				'entityId'            => 'https://idp.example.com',
				'singleSignOnService' => [ 'url' => 'https://idp.test/sso' ],
				'x509cert'            => $idp_cert,
			],
		] );
		$settings = new \OneLogin\Saml2\Settings( $config, false );
		$this->assertTrue( $settings->getSecurityData()['wantMessagesSigned'], 'harden() applied the flag' );
		$this->seed_victim();

		$request = '<samlp:LogoutRequest ' . self::NS . ' ID="_b1" Version="2.0" IssueInstant="' . gmdate( 'Y-m-d\TH:i:s\Z' ) . '"><saml:Issuer>https://idp.example.com</saml:Issuer>' . self::name_id() . '</samlp:LogoutRequest>';
		[ $status, $body ] = process_soap_logout( self::auth_for( $settings ), soap_envelope( \OneLogin\Saml2\Utils::addSign( $request, $idp_key, $idp_cert ) ) );

		$this->assertSame( 200, $status, $body );
		$this->assertStringNotContainsString( 'not signed and the SP require it', $body );
		$this->assertSame( [], $this->victim_sessions(), 'the IdP logout ended the sessions' );
	}

	public static function provide_b1_keypair(): array {
		return [
			'without an SP keypair (the PoC)' => [ false ],
			'with an SP keypair'              => [ true ],
		];
	}

	/** A request signed by the secondary (rotation) cert in x509certMulti['signing'] is accepted. */
	public function test_a_request_signed_by_the_rotation_certificate_is_accepted(): void {
		[ , $old_cert ]         = self::test_keypair();
		[ $new_key, $new_cert ] = self::test_keypair();
		$this->seed_victim();
		$settings = self::strict_settings( $old_cert, [], [ 'x509certMulti' => [ 'signing' => [ $old_cert, $new_cert ] ] ] );
		$signed   = self::sign_root( self::logout_request( '_rot', self::name_id() ), $new_key, $new_cert );

		[ $status, $body ] = process_soap_logout( self::auth_for( $settings ), $this->wrap_soap( $signed ) );

		$this->assertSame( 200, $status, $body );
		$this->assertSame( [], $this->victim_sessions() );

		// And a third, untrusted key is still refused under the same settings.
		[ $other_key, $other_cert ] = self::test_keypair();
		$this->seed_victim();
		$this->assertRefused( process_soap_logout( self::auth_for( $settings ), $this->wrap_soap( self::sign_root( self::logout_request( '_rot2', self::name_id() ), $other_key, $other_cert ) ) ) );
		$this->assertSame( [ 'tok-v' => [ 'vip_saml' => true ] ], $this->victim_sessions() );
	}

	// ----------------------------------------------------------------------
	// Structural refusals (Expected Output 5, 6)
	// ----------------------------------------------------------------------

	/** Expected Output 5. */
	public function test_a_root_id_shared_with_another_element_is_refused_before_signature_verification(): void {
		[ $idp_key, $idp_cert ] = self::test_keypair();
		$this->seed_victim();

		foreach ( [ 'ID', 'Id' ] as $attribute ) {
			$extensions = '<samlp:Extensions><x:Thing xmlns:x="urn:example:ext" ' . $attribute . '="_dup"/></samlp:Extensions>';
			$signed     = self::sign_root( self::logout_request( '_dup', $extensions . self::name_id() ), $idp_key, $idp_cert );

			// A valid root signature: without the duplicate check, xmlseclibs
			// resolves "#_dup" to the root (first in document order) and accepts.
			$this->assertRefused( process_soap_logout( $this->strict_soap_auth( $idp_cert ), $this->wrap_soap( $signed ) ), $attribute );

			// Same document with the signature broken as well: the detail is
			// still duplicate_id, not signature_invalid, so validateSign() was
			// never reached.
			$broken = str_replace( self::VICTIM_EMAIL, 'someone-else@example.com', $signed );
			$this->assertRefused( process_soap_logout( $this->strict_soap_auth( $idp_cert ), $this->wrap_soap( $broken ) ), $attribute );
		}

		$this->assertSame( [ 'tok-v' => [ 'vip_saml' => true ] ], $this->victim_sessions() );
		$details = array_column( $this->audit_events( 'slo_request_rejected' ), 'detail' );
		$this->assertSame( array_fill( 0, 4, 'duplicate_id' ), $details );
	}

	/**
	 * The root's own signature is the one verified, not the first ds:Signature
	 * in document order. Here a genuine IdP signature (the captured assertion's)
	 * comes first, inside Extensions, and a forged root signature referencing
	 * the root comes after it: a null-XPath validateSign() would verify the
	 * genuine one and accept.
	 */
	public function test_the_root_signature_itself_is_verified_not_the_first_in_the_document(): void {
		[ $idp_key, $idp_cert ] = self::test_keypair();
		$this->seed_victim();
		$forged = self::sign_root( self::logout_request( '_late', '' ), ...self::test_keypair() );
		preg_match( '#<ds:Signature.*</ds:Signature>#s', $forged, $sig );
		$xml = $this->wrapped_request( $idp_key, $idp_cert, self::name_id() . $sig[0], '_late' );

		$this->assertRefused( process_soap_logout( $this->strict_soap_auth( $idp_cert ), $this->wrap_soap( $xml ) ) );
		$this->assertSame( [ 'tok-v' => [ 'vip_saml' => true ] ], $this->victim_sessions() );
		$this->assertRejectedWith( 'unsigned_or_invalid_soap_signature', 'signature_invalid' );
	}

	/** Expected Output 6: two signatures on the root. */
	public function test_two_root_signatures_are_refused(): void {
		[ $idp_key, $idp_cert ] = self::test_keypair();
		$dom = new \DOMDocument();
		$dom->loadXML( self::sign_root( self::logout_request( '_two', self::name_id() ), $idp_key, $idp_cert ) );
		$sig = $dom->getElementsByTagNameNS( 'http://www.w3.org/2000/09/xmldsig#', 'Signature' )->item( 0 );
		$sig->parentNode->insertBefore( $sig->cloneNode( true ), $sig->nextSibling );

		$this->assertRefused( process_soap_logout( $this->strict_soap_auth( $idp_cert ), $this->wrap_soap( $dom->saveXML( $dom->documentElement ) ) ) );
		$this->assertRejectedWith( 'unsigned_or_invalid_soap_signature', 'multiple_root_signatures' );
	}

	/** Expected Output 6: a key other than the IdP's, and content altered after signing. */
	public function test_a_wrong_key_or_altered_content_is_an_invalid_signature(): void {
		[ $idp_key, $idp_cert ]     = self::test_keypair();
		[ $wrong_key, $wrong_cert ] = self::test_keypair();
		$this->seed_victim();

		$wrong   = self::sign_root( self::logout_request( '_wk', self::name_id() ), $wrong_key, $wrong_cert );
		$altered = str_replace( 'attacker@evil.example', self::VICTIM_EMAIL, self::sign_root( self::logout_request( '_alt', self::name_id( 'attacker@evil.example' ) ), $idp_key, $idp_cert ) );

		$this->assertRefused( process_soap_logout( $this->strict_soap_auth( $idp_cert ), $this->wrap_soap( $wrong ) ) );
		$this->assertRefused( process_soap_logout( $this->strict_soap_auth( $idp_cert ), $this->wrap_soap( $altered ) ) );

		$this->assertSame( [ 'tok-v' => [ 'vip_saml' => true ] ], $this->victim_sessions() );
		$this->assertSame( [ 'signature_invalid', 'signature_invalid' ], array_column( $this->audit_events( 'slo_request_rejected' ), 'detail' ) );
	}

	/** Expected Output 6: the root must be a LogoutRequest with a non-empty ID. */
	public function test_a_root_that_is_not_an_identified_logout_request_is_refused(): void {
		[ $idp_key, $idp_cert ] = self::test_keypair();

		$response = self::sign_root( '<samlp:LogoutResponse ' . self::NS . ' ID="_lresp" Version="2.0" IssueInstant="' . gmdate( 'Y-m-d\TH:i:s\Z' ) . '" InResponseTo="_x"><saml:Issuer>https://idp.example.com</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status></samlp:LogoutResponse>', $idp_key, $idp_cert );
		$no_id    = preg_replace( '/ ID="_noid"/', '', self::sign_root( self::logout_request( '_noid', self::name_id() ), $idp_key, $idp_cert ), 1 );
		$empty_id = preg_replace( '/ ID="_emptyid"/', ' ID=""', self::sign_root( self::logout_request( '_emptyid', self::name_id() ), $idp_key, $idp_cert ), 1 );
		$foreign  = str_replace( 'urn:oasis:names:tc:SAML:2.0:protocol', 'urn:example:not-saml', self::sign_root( self::logout_request( '_ns', self::name_id() ), $idp_key, $idp_cert ) );

		foreach ( [ $response, $no_id, $empty_id, $foreign ] as $xml ) {
			$this->assertRefused( process_soap_logout( $this->strict_soap_auth( $idp_cert ), $this->wrap_soap( $xml ) ) );
		}
		$this->assertSame( array_fill( 0, 4, 'wrong_root' ), array_column( $this->audit_events( 'slo_request_rejected' ), 'detail' ) );
	}

	public function test_a_reference_that_is_not_exactly_the_root_id_is_refused(): void {
		[ $idp_key, $idp_cert ] = self::test_keypair();
		$signed = self::sign_root( self::logout_request( '_ref', self::name_id() ), $idp_key, $idp_cert );

		$variants = [
			'two references'   => str_replace( '</ds:SignedInfo>', '<ds:Reference URI="#_ref"/></ds:SignedInfo>', $signed ),
			'path before hash' => str_replace( 'URI="#_ref"', 'URI="other#_ref"', $signed ),
			'other fragment'   => str_replace( 'URI="#_ref"', 'URI="#_other"', $signed ),
			'bare hash'        => str_replace( 'URI="#_ref"', 'URI="#"', $signed ),
		];

		foreach ( $variants as $label => $xml ) {
			$this->assertNotSame( $signed, $xml, $label );
			$this->assertRefused( process_soap_logout( $this->strict_soap_auth( $idp_cert ), $this->wrap_soap( $xml ) ), $label );
		}
		$this->assertSame( array_fill( 0, 4, 'reference_not_root' ), array_column( $this->audit_events( 'slo_request_rejected' ), 'detail' ) );
	}

	/**
	 * PA-vip-sso-012 REV-1 (Expected Output 1): a root signature whose
	 * Reference is `URI=""` or has no URI covers the whole document, which
	 * xmlseclibs and php-saml both accept. Step 3 of verified_root_signature()
	 * skips the fragment check for both; this pins that a genuine request
	 * signed either way is accepted.
	 */
	public function test_a_whole_document_reference_empty_or_absent_is_accepted(): void {
		[ $idp_key, $idp_cert ] = self::test_keypair();

		foreach ( [ 'empty' => '_uri_empty', 'absent' => '_uri_absent' ] as $reference => $id ) {
			$signed = self::sign_root( self::logout_request( $id, self::name_id() ), $idp_key, $idp_cert, $reference );
			$this->assertStringNotContainsString( 'URI="#', $signed, $reference );
			$this->assertSame( 'empty' === $reference, false !== strpos( $signed, 'URI=""' ), $reference );

			$this->seed_victim();
			[ $status, $body ] = process_soap_logout( $this->strict_soap_auth( $idp_cert ), $this->wrap_soap( $signed ) );
			$this->assertSame( 200, $status, $reference . ': ' . $body );
			$this->assertSame( [], $this->victim_sessions(), $reference );
		}
		$this->assertSame( [], $this->audit_events( 'slo_request_rejected' ) );
	}

	/** PA-vip-sso-012 REV-1 (Expected Output 2): the whole document is still covered. */
	public function test_a_whole_document_reference_still_covers_the_name_id(): void {
		[ $idp_key, $idp_cert ] = self::test_keypair();
		$this->seed_victim();

		foreach ( [ 'empty' => '_alt_empty', 'absent' => '_alt_absent' ] as $reference => $id ) {
			$signed  = self::sign_root( self::logout_request( $id, self::name_id( 'attacker@evil.example' ) ), $idp_key, $idp_cert, $reference );
			$altered = str_replace( 'attacker@evil.example', self::VICTIM_EMAIL, $signed );
			$this->assertNotSame( $signed, $altered, $reference );
			$this->assertRefused( process_soap_logout( $this->strict_soap_auth( $idp_cert ), $this->wrap_soap( $altered ) ), $reference );
		}

		$this->assertSame( [ 'tok-v' => [ 'vip_saml' => true ] ], $this->victim_sessions() );
		$lines = $this->audit_events( 'slo_request_rejected' );
		$this->assertSame( [ 'unsigned_or_invalid_soap_signature', 'unsigned_or_invalid_soap_signature' ], array_column( $lines, 'reason' ) );
		$this->assertSame( [ 'signature_invalid', 'signature_invalid' ], array_column( $lines, 'detail' ) );
	}

	// ----------------------------------------------------------------------
	// The helper itself (PA-vip-sso-004 reuses it for the sign-in Response)
	// ----------------------------------------------------------------------

	public function test_verified_root_signature_returns_the_root_signature_for_any_named_root(): void {
		[ $idp_key, $idp_cert ] = self::test_keypair();
		$idp_data = [ 'x509cert' => $idp_cert ];

		$dom = new \DOMDocument();
		$dom->loadXML( self::sign_root( '<samlp:Response ' . self::NS . ' ID="_resp" Version="2.0" IssueInstant="' . gmdate( 'Y-m-d\TH:i:s\Z' ) . '"><saml:Issuer>https://idp.example.com</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status></samlp:Response>', $idp_key, $idp_cert ) );

		$signature = verified_root_signature( $dom, '/samlp:Response/ds:Signature', $idp_data, $failure );
		$this->assertInstanceOf( \DOMElement::class, $signature );
		$this->assertTrue( $signature->parentNode->isSameNode( $dom->documentElement ), 'the root\'s own signature, from the caller\'s document' );
		$this->assertNull( $failure );

		$this->assertNull( verified_root_signature( $dom, '/samlp:LogoutRequest/ds:Signature', $idp_data, $failure ) );
		$this->assertSame( 'wrong_root', $failure, 'root named by the XPath is enforced' );

		$this->assertNull( verified_root_signature( $dom, '//ds:Signature', $idp_data, $failure ) );
		$this->assertSame( 'wrong_root', $failure, 'only /<prefix>:<Root>/ds:Signature is accepted' );
	}

	// ----------------------------------------------------------------------
	// Settings copy for wantMessagesSigned (tripwire)
	// ----------------------------------------------------------------------

	/**
	 * Tripwire: the copy relies on php-saml's private Settings::$_security array
	 * (no public setter). If a php-saml upgrade renames or reshapes it, this
	 * fails here, and process_soap_logout() refuses (fail closed) rather than
	 * silently skipping the check.
	 */
	public function test_tripwire_the_settings_copy_mechanism_still_works(): void {
		$this->assertTrue( property_exists( \OneLogin\Saml2\Settings::class, '_security' ), 'php-saml Settings::$_security is gone: revisit settings_with_message_signature_verified()' );

		[ , $idp_cert ] = self::test_keypair();
		$original       = self::strict_settings( $idp_cert, [ 'wantMessagesSigned' => true, 'wantNameId' => true ] );
		$copy           = settings_with_message_signature_verified( $original );

		$this->assertNotSame( $original, $copy );
		$this->assertFalse( $copy->getSecurityData()['wantMessagesSigned'] );
		$this->assertTrue( $original->getSecurityData()['wantMessagesSigned'], 'original untouched' );

		$expected = $original->getSecurityData();
		$expected['wantMessagesSigned'] = false;
		$this->assertSame( $expected, $copy->getSecurityData(), 'nothing else in the security data changed' );
		$this->assertSame( $original->getIdPData(), $copy->getIdPData() );
		$this->assertSame( $original->isStrict(), $copy->isStrict() );
	}

	// ----------------------------------------------------------------------
	// No output, uniform fault, server-side detail only (Expected Output 9 to 11)
	// ----------------------------------------------------------------------

	/** Expected Output 9: display_errors on, inputs from cases 3 to 8, nothing printed. */
	public function test_nothing_but_the_soap_envelope_is_ever_written_out(): void {
		[ $idp_key, $idp_cert ] = self::test_keypair();
		[ $sp_key, $sp_cert ]   = self::test_keypair();
		$auth = self::auth_for( self::strict_settings( $idp_cert, [], [], $sp_key, $sp_cert ) );

		$inputs = [
			$this->wrapped_request( $idp_key, $idp_cert, self::name_id() ),
			$this->moved_signature_request( $idp_key, $idp_cert, self::name_id() ),
			self::sign_root( self::logout_request( '_d', '<samlp:Extensions><x:T xmlns:x="urn:e" ID="_d"/></samlp:Extensions>' . self::name_id() ), $idp_key, $idp_cert ),
			$this->wrapped_request( $idp_key, $idp_cert, self::encrypted_id_for( $sp_cert ) ),
			$this->wrapped_request( $idp_key, $idp_cert, self::encrypted_id_for( $sp_cert, 'x@example.com', [ self::class, 'corrupt_content_cipher' ] ) ),
			self::sign_root( self::logout_request( '_e8', self::encrypted_id_for( $sp_cert ) ), $idp_key, $idp_cert ),
		];

		$previous = ini_set( 'display_errors', '1' );
		try {
			foreach ( $inputs as $i => $xml ) {
				ob_start();
				$result = process_soap_logout( $auth, $this->wrap_soap( $xml ) );
				$this->assertSame( '', ob_get_clean(), "input $i printed nothing" );
				$this->assertRefused( $result, "input $i" );
			}
		} finally {
			ini_set( 'display_errors', (string) $previous );
		}
	}

	/** Expected Output 9: swallowed warnings are counted in the audit line, never printed. */
	public function test_swallowed_warnings_are_counted_not_printed(): void {
		[ $idp_key, $idp_cert ] = self::test_keypair();
		// A misconfigured IdP cert makes openssl raise warnings inside
		// validateSign() (openssl_x509_read: certificate cannot be retrieved).
		$broken_cert = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----";
		$signed      = self::sign_root( self::logout_request( '_warn', self::name_id() ), $idp_key, $idp_cert );

		$previous = ini_set( 'display_errors', '1' );
		try {
			ob_start();
			$result = process_soap_logout( $this->strict_soap_auth( $broken_cert ), $this->wrap_soap( $signed ) );
			$output = ob_get_clean();
		} finally {
			ini_set( 'display_errors', (string) $previous );
		}

		$this->assertSame( '', $output );
		$this->assertRefused( $result );
		$line = $this->audit_events( 'slo_request_rejected' )[0];
		$this->assertSame( 'signature_invalid', $line['detail'] );
		$this->assertIsInt( $line['php_warnings'] );
		$this->assertGreaterThan( 0, $line['php_warnings'] );
		$this->assertStringNotContainsString( 'openssl', json_encode( $this->audit() ), 'a count only, never the text' );
	}

	/** The warning handler and libxml mode are scoped to the call. */
	public function test_error_handling_is_restored_after_the_call(): void {
		[ $idp_key, $idp_cert ] = self::test_keypair();
		$seen = [];
		set_error_handler( static function ( $errno, $errstr ) use ( &$seen ) {
			$seen[] = $errstr;
			return true;
		} );
		$libxml = libxml_use_internal_errors( false );

		try {
			process_soap_logout( $this->strict_soap_auth( $idp_cert ), $this->wrap_soap( $this->wrapped_request( $idp_key, $idp_cert, self::name_id() ) ) );
			process_soap_logout( $this->strict_soap_auth( $idp_cert ), 'not xml' );

			$this->assertFalse( libxml_use_internal_errors( false ), 'libxml mode restored' );
			trigger_error( 'after the call', E_USER_WARNING ); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_trigger_error
			$this->assertSame( [ 'after the call' ], $seen, 'a later warning reaches the previous handler' );
		} finally {
			restore_error_handler();
			libxml_use_internal_errors( $libxml );
		}
	}

	/** Expected Output 10: an empty SOAP body. */
	public function test_an_envelope_without_a_message_is_refused(): void {
		[ , $idp_cert ] = self::test_keypair();

		$this->assertRefused( process_soap_logout( $this->strict_soap_auth( $idp_cert ), '<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body></soap:Body></soap:Envelope>' ) );
		$this->assertSame( [ [ 'event' => 'slo_request_rejected', 'reason' => 'no_message' ] ], $this->audit_events( 'slo_request_rejected' ) );
	}

	/**
	 * PA-vip-sso-012 I-1: an empty or whitespace-only envelope is the uniform
	 * fault too. DOMDocument::loadXML( '' ) throws a ValueError, which used to
	 * escape process_soap_logout() for a direct caller.
	 */
	public function test_an_empty_envelope_is_refused_without_an_exception(): void {
		[ , $idp_cert ] = self::test_keypair();

		foreach ( [ 'empty' => '', 'spaces' => '   ', 'newline' => "\n" ] as $label => $envelope ) {
			$this->assertRefused( process_soap_logout( $this->strict_soap_auth( $idp_cert ), $envelope ), $label );
		}
		$this->assertSame( array_fill( 0, 3, [ 'event' => 'slo_request_rejected', 'reason' => 'no_message' ] ), $this->audit_events( 'slo_request_rejected' ) );
	}

	/** Expected Output 10: an XPath transform gets the uniform fault and its own audit line. */
	public function test_an_xpath_transform_gets_the_uniform_fault(): void {
		[ , $idp_cert ] = self::test_keypair();
		$signature = '<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#_x"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/TR/1999/REC-xpath-19991116"><ds:XPath>1</ds:XPath></ds:Transform></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>AAAA</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>AAAA</ds:SignatureValue></ds:Signature>';

		$this->assertRefused( process_soap_logout( $this->strict_soap_auth( $idp_cert ), $this->wrap_soap( self::logout_request( '_x', $signature . self::name_id() ) ) ) );
		$this->assertSame( [ [ 'event' => 'saml_transform_refused', 'binding' => 'soap' ] ], $this->audit_events( 'saml_transform_refused' ) );
	}

	/**
	 * PA-vip-sso-012 I-2: a message that does not parse once extracted is
	 * audited as malformed_xml, not as a transform refusal. The envelope is the
	 * internal-entity shape from XxeSoapTest::test_internal_entity_in_the_body_is_not_substituted():
	 * the envelope parses, but the extracted LogoutRequest references an
	 * entity only the envelope declared.
	 */
	public function test_a_message_that_does_not_parse_is_audited_as_malformed_xml(): void {
		[ , $idp_cert ] = self::test_keypair();
		$envelope = <<<XML
<?xml version="1.0"?>
<!DOCTYPE soap:Envelope [ <!ENTITY xxe "internal-entity-value"> ]>
<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/">
  <soap:Body>
    <samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_x" Version="2.0">
      <saml:Issuer>http://idp.example/</saml:Issuer>
      <saml:NameID>&xxe;</saml:NameID>
    </samlp:LogoutRequest>
  </soap:Body>
</soap:Envelope>
XML;

		$this->assertRefused( process_soap_logout( $this->strict_soap_auth( $idp_cert ), $envelope ) );
		$lines = $this->audit_events( 'slo_request_rejected' );
		$this->assertCount( 1, $lines );
		$this->assertSame( 'malformed_xml', $lines[0]['reason'] );
		$this->assertSame( [], $this->audit_events( 'saml_transform_refused' ), 'a parse failure is not a transform refusal' );
		$this->assertSame( [], $this->audit_events( 'slo_sessions_ended_via_soap' ) );
	}

	/** Expected Output 11: a root-bound, valid signature on a request php-saml rejects. */
	public function test_php_saml_rejections_stay_server_side(): void {
		[ $idp_key, $idp_cert ] = self::test_keypair();
		$this->seed_victim();
		$_SERVER['HTTP_HOST']   = 'sp.example.com';
		$_SERVER['HTTPS']       = 'on';
		$_SERVER['SERVER_PORT'] = '443';
		$_SERVER['REQUEST_URI'] = '/sso/sls';

		$cases = [
			'expired'     => self::logout_request( '_exp', self::name_id(), ' NotOnOrAfter="2020-01-01T00:00:00Z"' ),
			'destination' => self::logout_request( '_dst', self::name_id(), ' Destination="https://elsewhere.example/sso/sls"' ),
			'issuer'      => str_replace( '<saml:Issuer>https://idp.example.com</saml:Issuer>', '<saml:Issuer>https://other-idp.example</saml:Issuer>', self::logout_request( '_iss', self::name_id() ) ),
			'xsd'         => self::logout_request( '_xsd', '' ),
		];

		foreach ( $cases as $label => $xml ) {
			[ $status, $body ] = process_soap_logout( $this->strict_soap_auth( $idp_cert ), $this->wrap_soap( self::sign_root( $xml, $idp_key, $idp_cert ) ) );
			$this->assertRefused( [ $status, $body ], $label );
		}

		$this->assertSame( [ 'tok-v' => [ 'vip_saml' => true ] ], $this->victim_sessions() );
		$this->assertSame( [], $this->audit_events( 'slo_request_rejected' ), 'every signature was root-bound and valid' );

		// php-saml's constant names, never its text, which quotes values the
		// sender chose (the destination and issuer here).
		$rejected = $this->audit_events( 'slo_rejected' );
		$this->assertSame( [ 'response_expired', 'wrong_destination', 'wrong_issuer', 'invalid_xml_format' ], array_column( $rejected, 'error' ) );
		foreach ( [ 'elsewhere.example', 'other-idp.example', 'expired.', 'xsd', ' ' ] as $text ) {
			$this->assertStringNotContainsString( $text, (string) wp_json_encode( $rejected ), "no php-saml text in slo_rejected: $text" );
		}
	}

	public function test_refusal_audit_lines_carry_no_name_id_ciphertext_or_certificate(): void {
		[ $idp_key, $idp_cert ] = self::test_keypair();
		[ $sp_key, $sp_cert ]   = self::test_keypair();
		$auth      = self::auth_for( self::strict_settings( $idp_cert, [], [], $sp_key, $sp_cert ) );
		$encrypted = self::encrypted_id_for( $sp_cert );
		preg_match( '#<xenc:CipherValue>([^<]{16})#', $encrypted, $cipher );

		process_soap_logout( $auth, $this->wrap_soap( $this->wrapped_request( $idp_key, $idp_cert, self::name_id() ) ) );
		process_soap_logout( $auth, $this->wrap_soap( $this->wrapped_request( $idp_key, $idp_cert, $encrypted ) ) );
		process_soap_logout( $auth, $this->wrap_soap( self::sign_root( self::logout_request( '_x', self::name_id(), ' NotOnOrAfter="2020-01-01T00:00:00Z"' ), $idp_key, $idp_cert ) ) );

		$log = (string) file_get_contents( $this->log_file );
		$this->assertCount( 3, $this->audit() );
		$this->assertStringNotContainsString( self::VICTIM_EMAIL, $log );
		$this->assertStringNotContainsString( 'attacker@evil.example', $log );
		$this->assertStringNotContainsString( $cipher[1], $log );
		$this->assertStringNotContainsString( 'BEGIN', $log );
		$this->assertStringNotContainsString( substr( preg_replace( '/-----[^-]+-----|\s/', '', $idp_cert ), 0, 32 ), $log );
	}

	// ----------------------------------------------------------------------
	// Each genuine request ID is accepted once (PA-vip-sso-012 I-4)
	// ----------------------------------------------------------------------

	/** A NotOnOrAfter attribute $seconds from now. */
	private static function not_on_or_after( int $seconds ): string {
		return ' NotOnOrAfter="' . gmdate( 'Y-m-d\TH:i:s\Z', time() + $seconds ) . '"';
	}

	/** The logout-request claims in the replay table, keyed by hex key: [ kind, expires_at ]. */
	private static function replay_rows(): array {
		return $GLOBALS['wpdb']->replay_rows( KIND_LOGOUT_REQUEST );
	}

	/** Expected Output 7. */
	public function test_a_genuine_request_is_accepted_once(): void {
		[ $idp_key, $idp_cert ] = self::test_keypair();
		$this->seed_victim();
		$envelope = $this->wrap_soap( self::sign_root( self::logout_request( '_once', self::name_id(), self::not_on_or_after( 300 ) ), $idp_key, $idp_cert ) );

		[ $status, $body ] = process_soap_logout( $this->strict_soap_auth( $idp_cert ), $envelope );
		$this->assertSame( 200, $status, $body );
		$this->assertSame( [], $this->victim_sessions() );

		$this->seed_victim();
		$this->assertRefused( process_soap_logout( $this->strict_soap_auth( $idp_cert ), $envelope ) );
		$this->assertSame( [ 'tok-v' => [ 'vip_saml' => true ] ], $this->victim_sessions(), 'the replay ended nothing' );
		$this->assertSame(
			[ [ 'event' => 'slo_request_rejected', 'reason' => 'replayed', 'request' => substr( md5( '_once' ), 0, 12 ) ] ],
			$this->audit_events( 'slo_request_rejected' )
		);
		$this->assertCount( 1, $this->audit_events( 'slo_sessions_ended_via_soap' ), 'only the first was accepted' );

		// One row in the replay table, keyed by a hash of the kind and ID
		// only, kept until REPLAY_MARGIN past NotOnOrAfter.
		$rows = self::replay_rows();
		$this->assertSame( [ replay_key( KIND_LOGOUT_REQUEST, '_once' ) ], array_keys( $rows ) );
		$this->assertEqualsWithDelta( time() + 300 + 60, $rows[ replay_key( KIND_LOGOUT_REQUEST, '_once' ) ][1], 2 );
		$this->assertSame( [], $GLOBALS['__wp_option_rows'], 'no option rows' );
		$this->assertStringNotContainsString( '_once', json_encode( [ $GLOBALS['wpdb']->replay, $GLOBALS['wpdb']->name_id ] ) );
	}

	/** Expected Output 8. */
	public function test_two_different_requests_for_the_same_user_are_both_accepted(): void {
		[ $idp_key, $idp_cert ] = self::test_keypair();

		foreach ( [ '_first', '_second' ] as $id ) {
			$this->seed_victim();
			[ $status, $body ] = process_soap_logout( $this->strict_soap_auth( $idp_cert ), $this->wrap_soap( self::sign_root( self::logout_request( $id, self::name_id(), self::not_on_or_after( 300 ) ), $idp_key, $idp_cert ) ) );
			$this->assertSame( 200, $status, $id . ': ' . $body );
			$this->assertSame( [], $this->victim_sessions(), $id );
		}
		$this->assertSame( [], $this->audit_events( 'slo_request_rejected' ) );
	}

	/** Expected Output 9: no NotOnOrAfter, remembered for SOAP_LOGOUT_REPLAY_TTL. */
	public function test_a_request_without_not_on_or_after_is_remembered_for_a_day(): void {
		[ $idp_key, $idp_cert ] = self::test_keypair();
		$this->seed_victim();
		$envelope = $this->wrap_soap( self::sign_root( self::logout_request( '_nobound', self::name_id() ), $idp_key, $idp_cert ) );

		$this->assertSame( 200, process_soap_logout( $this->strict_soap_auth( $idp_cert ), $envelope )[0] );
		$this->seed_victim();
		$this->assertRefused( process_soap_logout( $this->strict_soap_auth( $idp_cert ), $envelope ) );
		$this->assertSame( [ 'tok-v' => [ 'vip_saml' => true ] ], $this->victim_sessions() );
		$this->assertSame( [ 'replayed' ], array_column( $this->audit_events( 'slo_request_rejected' ), 'reason' ) );

		$this->assertSame( 86400, SOAP_LOGOUT_REPLAY_TTL );
		$expires = $GLOBALS['wpdb']->replay_row( KIND_LOGOUT_REQUEST, '_nobound' )[1];
		$this->assertEqualsWithDelta( time() + SOAP_LOGOUT_REPLAY_TTL, $expires, 2 );
	}

	/**
	 * Expected Output 10: a refused request writes no replay row, so it never
	 * burns an ID the IdP may still send. The same ID, sent genuinely after
	 * every refusal, is still accepted.
	 */
	public function test_a_refused_request_writes_no_replay_row(): void {
		[ $idp_key, $idp_cert ] = self::test_keypair();
		[ $sp_key, $sp_cert ]   = self::test_keypair();
		$this->seed_victim();
		$_SERVER['HTTP_HOST']   = 'sp.example.com';
		$_SERVER['HTTPS']       = 'on';
		$_SERVER['SERVER_PORT'] = '443';
		$_SERVER['REQUEST_URI'] = '/sso/sls';

		$genuine = self::sign_root( self::logout_request( '_burn', self::name_id( 'attacker@evil.example' ), self::not_on_or_after( 300 ) ), $idp_key, $idp_cert );
		$refused = [
			'altered after signing' => str_replace( 'attacker@evil.example', self::VICTIM_EMAIL, $genuine ),
			'reference not root'    => str_replace( 'URI="#_burn"', 'URI="#_other"', $genuine ),
			'encrypted'             => self::sign_root( self::logout_request( '_burn', self::encrypted_id_for( $sp_cert, self::VICTIM_EMAIL ), self::not_on_or_after( 300 ) ), $idp_key, $idp_cert ),
			'php-saml rejects'      => self::sign_root( self::logout_request( '_burn', self::name_id(), ' Destination="https://elsewhere.example/sso/sls"' ), $idp_key, $idp_cert ),
		];

		foreach ( $refused as $label => $xml ) {
			$this->assertRefused( process_soap_logout( $this->strict_soap_auth( $idp_cert ), $this->wrap_soap( $xml ) ), $label );
		}
		$this->assertRefused( process_soap_logout( $this->strict_soap_auth( $idp_cert ), '' ), 'empty' );
		$this->assertSame( [], $GLOBALS['wpdb']->replay_rows(), 'no refusal wrote a row' );
		$this->assertSame( [ 'tok-v' => [ 'vip_saml' => true ] ], $this->victim_sessions() );

		[ $status, $body ] = process_soap_logout( $this->strict_soap_auth( $idp_cert ), $this->wrap_soap( $genuine ) );
		$this->assertSame( 200, $status, $body );
		$this->assertCount( 1, self::replay_rows(), 'the genuine request claimed its ID once' );
	}

	/** Expected Output 11: the claim is network-wide (the replay table), shared by every site, with no site switch. */
	public function test_on_multisite_the_claim_is_network_wide(): void {
		[ $idp_key, $idp_cert ] = self::test_keypair();
		$envelope = $this->wrap_soap( self::sign_root( self::logout_request( '_net', self::name_id(), self::not_on_or_after( 300 ) ), $idp_key, $idp_cert ) );
		$GLOBALS['__wp_is_multisite'] = true;

		$GLOBALS['__wp_current_blog'] = 2;
		$this->seed_victim();
		$this->assertSame( 200, process_soap_logout( $this->strict_soap_auth( $idp_cert ), $envelope )[0] );
		$this->assertSame( 2, get_current_blog_id(), 'switched back' );
		$this->assertCount( 1, self::replay_rows() );
		$this->assertSame( [], $GLOBALS['__wp_option_rows'], 'a table row, never an option on any site' );

		$GLOBALS['__wp_current_blog'] = 3;
		$this->seed_victim();
		$this->assertRefused( process_soap_logout( $this->strict_soap_auth( $idp_cert ), $envelope ) );
		$this->assertSame( [ 'tok-v' => [ 'vip_saml' => true ] ], $this->victim_sessions() );
		$this->assertSame( [ 'replayed' ], array_column( $this->audit_events( 'slo_request_rejected' ), 'reason' ) );
	}

	/**
	 * PA-vip-sso-012 REV-4 (Expected Output 4): php-saml must act on exactly the
	 * verified bytes. Its constructor inflates whatever is a valid raw DEFLATE
	 * stream, so a LogoutRequest built from gzdeflate() bytes holds a different
	 * document than those bytes: the check refuses it.
	 */
	public function test_php_saml_must_process_exactly_the_verified_bytes(): void {
		[ $idp_key, $idp_cert ] = self::test_keypair();
		$this->seed_victim();
		$settings = self::strict_settings( $idp_cert );
		$xml      = self::sign_root( self::logout_request( '_bytes', self::name_id() ), $idp_key, $idp_cert );

		$same = new \OneLogin\Saml2\LogoutRequest( $settings, base64_encode( $xml ) );
		$this->assertNull( refuse_unless_verified_bytes_processed( $same, $xml, 0 ), 'the genuine path: same bytes' );

		$deflated = gzdeflate( $xml );
		$inflated = new \OneLogin\Saml2\LogoutRequest( $settings, base64_encode( $deflated ) );
		$this->assertNotSame( $deflated, $inflated->getXML(), 'php-saml inflated the bytes it was given' );

		$result = refuse_unless_verified_bytes_processed( $inflated, $deflated, 0 );
		$this->assertIsArray( $result );
		$this->assertRefused( $result );
		$this->assertSame( [ [ 'event' => 'slo_request_rejected', 'reason' => 'processed_bytes_mismatch' ] ], $this->audit_events( 'slo_request_rejected' ) );
	}

	/** decide_soap_logout()'s source, comments stripped. */
	private static function decide_soap_logout_source(): string {
		$code = '';
		foreach ( token_get_all( (string) file_get_contents( dirname( __DIR__ ) . '/src/security.php' ) ) as $token ) {
			if ( is_array( $token ) && in_array( $token[0], [ T_COMMENT, T_DOC_COMMENT ], true ) ) {
				continue;
			}
			$code .= is_array( $token ) ? $token[1] : $token;
		}

		$start = strpos( $code, 'function decide_soap_logout(' );
		$end   = strpos( $code, "\nfunction ", $start + 1 );
		return substr( $code, (int) $start, false === $end ? null : $end - $start );
	}

	/**
	 * PA-vip-sso-012 REV-012-2: decide_soap_logout() itself calls the
	 * processed-bytes check, and calls it before php-saml's isValid() (so
	 * php-saml never parses bytes whose signature was not checked) and before
	 * anything acts on the request. A genuine request cannot reach a mismatch,
	 * so this is a source-order guard: it fails if the call is removed or
	 * moved after any of these.
	 */
	public function test_decide_soap_logout_checks_the_processed_bytes_before_php_saml_and_before_acting(): void {
		$body = self::decide_soap_logout_source();
		$this->assertStringContainsString( 'function decide_soap_logout(', $body );

		$position = static fn( string $needle ) => strpos( $body, $needle );
		$check    = $position( 'refuse_unless_verified_bytes_processed( $request, $xml,' );
		$this->assertNotFalse( $check, 'decide_soap_logout() calls refuse_unless_verified_bytes_processed() on the verified bytes' );
		$this->assertSame( 1, substr_count( $body, 'refuse_unless_verified_bytes_processed(' ), 'called once' );

		foreach ( [ 'new \\OneLogin\\Saml2\\LogoutRequest(' => 'after', '->isValid()' => 'before', 'is_replayed_logout_request(' => 'before', 'end_sessions_named_in_request(' => 'before', 'LogoutResponse(' => 'before' ] as $needle => $relation ) {
			$at = $position( $needle );
			$this->assertNotFalse( $at, $needle . ' is in decide_soap_logout()' );
			if ( 'after' === $relation ) {
				$this->assertLessThan( $check, $at, 'the check runs after ' . $needle );
			} else {
				$this->assertGreaterThan( $check, $at, 'the check runs before ' . $needle );
			}
		}

		// The IssueInstant bound sits before the replay claim, so a stale
		// request writes no row.
		$age = $position( 'unbounded_logout_request_age_refusal(' );
		$this->assertNotFalse( $age );
		$this->assertLessThan( $position( 'is_replayed_logout_request(' ), $age );
	}

	// ----------------------------------------------------------------------
	// A request with no NotOnOrAfter is bounded by its IssueInstant
	// (PA-vip-sso-012 security I-2)
	// ----------------------------------------------------------------------

	/** A genuine, IdP-signed LogoutRequest whose IssueInstant is $offset seconds from now. */
	private static function issued_at( string $id, int $offset, string $attributes = '' ): string {
		$xml = preg_replace(
			'/IssueInstant="[^"]*"/',
			'IssueInstant="' . gmdate( 'Y-m-d\TH:i:s\Z', time() + $offset ) . '"',
			self::logout_request( $id, self::name_id(), $attributes ),
			1
		);
		[ $idp_key, $idp_cert ] = self::idp_pair();
		return self::sign_root( $xml, $idp_key, $idp_cert );
	}

	/** Bound: SOAP_LOGOUT_REPLAY_TTL less php-saml's clock drift and REPLAY_MARGIN. */
	private static function max_age(): int {
		return SOAP_LOGOUT_REPLAY_TTL - \OneLogin\Saml2\Constants::ALLOWED_CLOCK_DRIFT - REPLAY_MARGIN;
	}

	/** Refused with $reason, nothing ended, no replay row; then the same ID, fresh, is accepted. */
	private function assertAgeRefused( string $xml, string $reason, string $id ): void {
		[ , $idp_cert ] = self::$current_pair;
		$this->seed_victim();
		$this->assertRefused( process_soap_logout( $this->strict_soap_auth( $idp_cert ), $this->wrap_soap( $xml ) ), $reason );
		$this->assertRejectedWith( $reason );
		$this->assertSame( [ 'tok-v' => [ 'vip_saml' => true ] ], $this->victim_sessions() );
		$this->assertSame( [], self::replay_rows(), 'a refused request writes no replay row' );

		[ $status, $body ] = process_soap_logout( $this->strict_soap_auth( $idp_cert ), $this->wrap_soap( self::issued_at( $id, 0 ) ) );
		$this->assertSame( 200, $status, 'the same ID, freshly issued, still works: ' . $body );
	}

	/** @var array|null One IdP keypair per test (reset in setUp()), so issued_at() and the auth match. */
	private static $current_pair;

	private static function idp_pair(): array {
		return self::$current_pair ??= self::test_keypair();
	}

	public function test_a_request_without_not_on_or_after_older_than_the_record_is_refused_as_stale(): void {
		$this->assertAgeRefused( self::issued_at( '_stale', -( self::max_age() + 5 ) ), 'stale', '_stale' );
	}

	public function test_a_captured_request_a_day_old_is_refused_as_stale(): void {
		$this->assertAgeRefused( self::issued_at( '_day_old', -( SOAP_LOGOUT_REPLAY_TTL + 1 ) ), 'stale', '_day_old' );
	}

	public function test_a_request_without_not_on_or_after_inside_the_bound_is_accepted(): void {
		[ , $idp_cert ] = self::idp_pair();
		$this->seed_victim();

		[ $status, $body ] = process_soap_logout( $this->strict_soap_auth( $idp_cert ), $this->wrap_soap( self::issued_at( '_recent', -( self::max_age() - 5 ) ) ) );
		$this->assertSame( 200, $status, $body );
		$this->assertSame( [], $this->victim_sessions() );
	}

	public function test_a_request_dated_ahead_within_clock_drift_is_accepted(): void {
		[ , $idp_cert ] = self::idp_pair();
		$this->seed_victim();

		[ $status, $body ] = process_soap_logout( $this->strict_soap_auth( $idp_cert ), $this->wrap_soap( self::issued_at( '_skewed', \OneLogin\Saml2\Constants::ALLOWED_CLOCK_DRIFT - 5 ) ) );
		$this->assertSame( 200, $status, 'an IdP clock a little fast: ' . $body );
		$this->assertSame( [], $this->victim_sessions() );
	}

	public function test_a_request_dated_ahead_beyond_clock_drift_is_refused(): void {
		$this->assertAgeRefused( self::issued_at( '_future', \OneLogin\Saml2\Constants::ALLOWED_CLOCK_DRIFT + 60 ), 'issued_in_future', '_future' );
	}

	public function test_an_issue_instant_this_site_cannot_parse_fails_closed(): void {
		$xml = preg_replace( '/IssueInstant="([^"]*)Z"/', 'IssueInstant="$1+00:00"', self::logout_request( '_offset', self::name_id() ), 1 );
		[ $idp_key, $idp_cert ] = self::idp_pair();
		$this->assertAgeRefused( self::sign_root( $xml, $idp_key, $idp_cert ), 'bad_issue_instant', '_offset' );
	}

	/** With a NotOnOrAfter, php-saml's bound and the record cover it; IssueInstant age is not checked. */
	public function test_a_request_with_not_on_or_after_is_not_bounded_by_issue_instant(): void {
		[ , $idp_cert ] = self::idp_pair();
		$this->seed_victim();

		[ $status, $body ] = process_soap_logout( $this->strict_soap_auth( $idp_cert ), $this->wrap_soap( self::issued_at( '_old_bounded', -( SOAP_LOGOUT_REPLAY_TTL * 2 ), self::not_on_or_after( 300 ) ) ) );
		$this->assertSame( 200, $status, $body );
		$this->assertSame( [], $this->audit_events( 'slo_request_rejected' ) );
	}

	/** The accepted window closes at least REPLAY_MARGIN before the record of an accepted request can expire. */
	public function test_the_issue_instant_bound_closes_before_the_record_expires(): void {
		$latest_accepted_issue = \OneLogin\Saml2\Constants::ALLOWED_CLOCK_DRIFT; // relative to acceptance
		$this->assertLessThanOrEqual( SOAP_LOGOUT_REPLAY_TTL - REPLAY_MARGIN, $latest_accepted_issue + self::max_age() );
	}

	/** An empty ID is refused as no_request_id, never claimed. */
	public function test_an_empty_request_id_is_never_claimed(): void {
		$this->assertTrue( is_replayed_logout_request( '', time() + 300 ) );
		$this->assertSame( [], $GLOBALS['wpdb']->queries, 'asks the store nothing' );

		$this->assertFalse( is_replayed_logout_request( '_fresh', time() + 300 ) );
		$this->assertTrue( is_replayed_logout_request( '_fresh', time() + 300 ) );
	}

	// ----------------------------------------------------------------------
	// Performance budget (NFR)
	// ----------------------------------------------------------------------

	public function test_a_padded_wrapped_request_is_refused_within_budget(): void {
		[ $idp_key, $idp_cert ] = self::test_keypair();
		$assertion = self::strip_prolog( self::signed_assertion( $idp_key, $idp_cert ) );
		$padding   = '';
		for ( $i = 0; $i < 20000; $i++ ) {
			$padding .= '<x:p xmlns:x="urn:pad" ID="_p' . $i . '"/>';
		}

		// Attack (a) padded with 20,000 Extensions children.
		$wrapped = self::logout_request( '_pad', '<samlp:Extensions>' . $assertion . $padding . '</samlp:Extensions>' . self::name_id() );
		$start   = microtime( true );
		$this->assertRefused( process_soap_logout( $this->strict_soap_auth( $idp_cert ), $this->wrap_soap( $wrapped ) ) );
		$this->assertLessThan( 1.0, microtime( true ) - $start, 'wrapped request refused in under 1 s' );

		// Worst case for the duplicate-ID pass: a root signature, 20,000
		// identified elements, and the duplicate last.
		$dup = self::logout_request( '_padroot', '<samlp:Extensions>' . $padding . '<x:p xmlns:x="urn:pad" ID="_padroot"/></samlp:Extensions>' . self::name_id() );
		$dup = str_replace( '</saml:Issuer>', '</saml:Issuer>' . self::fake_root_signature( '_padroot' ), $dup );
		$start = microtime( true );
		$this->assertRefused( process_soap_logout( $this->strict_soap_auth( $idp_cert ), $this->wrap_soap( $dup ) ) );
		$this->assertLessThan( 1.0, microtime( true ) - $start, 'duplicate-ID pass over 20,000 elements in under 1 s' );

		$this->assertSame( [ 'no_root_signature', 'duplicate_id' ], array_column( $this->audit_events( 'slo_request_rejected' ), 'detail' ) );
	}

	/** A structurally plausible root signature (never verified: refused earlier). */
	private static function fake_root_signature( string $root_id ): string {
		return '<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#' . $root_id . '"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>AAAA</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>AAAA</ds:SignatureValue></ds:Signature>';
	}
}
