<?php
/**
 * PA-vip-sso-005 acceptance fixtures (QA, written from the ticket only).
 *
 * Shared by tests/Acceptance/PA005*Test.php. Not a test case itself (no
 * "Test" suffix, so PHPUnit does not collect it).
 *
 * Derived from the ticket's Expected Output and Acceptance Criteria:
 * runtime throwaway keypairs and strict + wantXMLValidation settings.
 * Scope (SecUnit ruling 2026-10-01): genuine and plainly invalid messages
 * only. Wrapping and attack-request cases are covered by the dev's
 * inverted-PoC regressions and the Security lane's PoC re-run.
 */

use function WPVIP\SSO\Security\process_soap_logout;

/**
 * Settings double that counts SP private-key reads. php-saml reaches the SP
 * key only through Settings::getSPkey() (LogoutRequest::isValid() passes it
 * to getNameId(), which is what decrypts an EncryptedID; LogoutResponse
 * signing reads it too). Zero reads across a refusal is the observable
 * proof that no SP private-key operation ran. A clone (the ticket's
 * wantMessagesSigned copy) keeps this class, so the count still applies.
 */
class PA005CountingSettings extends \OneLogin\Saml2\Settings {
	public static int $sp_key_reads = 0;

	public function getSPkey() {
		self::$sp_key_reads++;
		return parent::getSPkey();
	}
}

/** Auth double that returns ONE Settings instance, so a test can inspect it afterward. */
class PA005Auth {
	public function __construct( private \OneLogin\Saml2\Settings $settings ) {}

	public function getSettings() {
		return $this->settings;
	}
}

trait PA005Fixtures {

	/** Ticket, Expected Output: the uniform fault. */
	protected const UNIFORM_FAULTSTRING = 'The logout request was refused. It must be a SAML LogoutRequest carrying a valid identity provider signature.';

	protected const VICTIM_ID       = 42;
	protected const VICTIM_EMAIL    = 'victim@example.com';
	protected const ATTACKER_EMAIL  = 'attacker@evil.example';
	protected const IDP_ENTITY      = 'https://idp.example.com';
	protected const SP_ENTITY       = 'https://sp.example.com/';
	protected const NS_SAMLP        = 'urn:oasis:names:tc:SAML:2.0:protocol';
	protected const NS_SAML         = 'urn:oasis:names:tc:SAML:2.0:assertion';
	protected const NS_DS           = 'http://www.w3.org/2000/09/xmldsig#';
	protected const NS_SOAP         = 'http://schemas.xmlsoap.org/soap/envelope/';
	protected const EMAIL_FORMAT    = 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress';

	/** @var array<string, array{0:string,1:string}> */
	private static array $pa005_keys = [];

	protected function setUp(): void {
		PA005CountingSettings::$sp_key_reads = 0;
		$GLOBALS['__wp_users']       = [];
		$GLOBALS['__wp_sessions']    = [];
		// Logout replay claims (PA-vip-sso-012): no request ID carries over.
		$GLOBALS['__wp_option_rows'] = [];
		$GLOBALS['wpdb']->reset();
	}

	protected function tearDown(): void {
		$GLOBALS['__wp_users']         = [];
		$GLOBALS['__wp_sessions']      = [];
		$GLOBALS['__wp_status_header'] = null;
	}

	// ------------------------------------------------------------------
	// Keys and settings
	// ------------------------------------------------------------------

	/**
	 * A throwaway self-signed RSA keypair, generated at runtime and cached per
	 * process by role ('idp', 'idp_rotation', 'stranger', 'sp').
	 *
	 * @return array{0:string,1:string} [ private key PEM, cert PEM ]
	 */
	protected static function keypair( string $role ): array {
		if ( ! isset( self::$pa005_keys[ $role ] ) ) {
			$pkey = openssl_pkey_new( [ 'private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA ] );
			$csr  = openssl_csr_new( [ 'CN' => 'pa005-' . $role ], $pkey );
			$x509 = openssl_csr_sign( $csr, null, $pkey, 1 );
			openssl_x509_export( $x509, $cert );
			openssl_pkey_export( $pkey, $key );
			self::$pa005_keys[ $role ] = [ $key, $cert ];
		}
		return self::$pa005_keys[ $role ];
	}

	/**
	 * Production-faithful settings (strict, wantXMLValidation on), as harden()
	 * produces. Options: sp_keypair (bool), want_messages_signed (bool),
	 * idp_multi_signing (list of cert PEMs).
	 */
	protected function settings( array $opts = [] ): PA005CountingSettings {
		[ , $idp_cert ] = self::keypair( 'idp' );
		$sp_key         = '';
		$sp_cert        = '';

		if ( ! empty( $opts['sp_keypair'] ) ) {
			[ $sp_key, $sp_cert ] = self::keypair( 'sp' );
		}

		$idp = [
			'entityId'            => self::IDP_ENTITY,
			'singleSignOnService' => [ 'url' => 'https://idp.example.com/sso' ],
			'x509cert'            => $idp_cert,
		];

		if ( ! empty( $opts['idp_multi_signing'] ) ) {
			$idp['x509certMulti'] = [ 'signing' => $opts['idp_multi_signing'] ];
		}

		return new PA005CountingSettings( [
			'strict'   => true,
			'debug'    => false,
			'sp'       => [
				'entityId'                 => self::SP_ENTITY,
				'assertionConsumerService' => [ 'url' => 'https://sp.example.com/sso/verify/' ],
				'singleLogoutService'      => [ 'url' => 'https://sp.example.com/sso/sls' ],
				'x509cert'                 => $sp_cert,
				'privateKey'               => $sp_key,
			],
			'idp'      => $idp,
			'security' => [
				'wantMessagesSigned' => ! empty( $opts['want_messages_signed'] ),
				'wantXMLValidation'  => true,
			],
		], false );
	}

	protected function auth( array $opts = [] ): PA005Auth {
		return new PA005Auth( $this->settings( $opts ) );
	}

	// ------------------------------------------------------------------
	// XML builders
	// ------------------------------------------------------------------

	protected static function now(): string {
		return gmdate( 'Y-m-d\TH:i:s\Z' );
	}

	protected static function strip_prolog( string $xml ): string {
		return preg_replace( '/^<\?xml[^?]*\?>\s*/', '', $xml );
	}

	protected static function name_id( string $email ): string {
		return '<saml:NameID Format="' . self::EMAIL_FORMAT . '">' . $email . '</saml:NameID>';
	}

	/**
	 * A samlp:LogoutRequest string. $after_issuer goes between Issuer and the
	 * identifier (where Signature and Extensions live in the schema).
	 */
	protected static function logout_request( string $id, string $identifier, string $after_issuer = '', string $extra_attrs = '', string $issuer = self::IDP_ENTITY ): string {
		return '<samlp:LogoutRequest xmlns:samlp="' . self::NS_SAMLP . '" xmlns:saml="' . self::NS_SAML . '" ID="' . $id . '" Version="2.0" IssueInstant="' . self::now() . '"' . $extra_attrs . '>'
			. '<saml:Issuer>' . $issuer . '</saml:Issuer>'
			. $after_issuer
			. $identifier
			. '</samlp:LogoutRequest>';
	}

	/** Sign a protocol message the way a real IdP does (php-saml puts the Signature after Issuer for LogoutRequest/Response). */
	protected static function sign( string $xml, string $role = 'idp' ): string {
		[ $key, $cert ] = self::keypair( $role );
		return self::strip_prolog( \OneLogin\Saml2\Utils::addSign( $xml, $key, $cert ) );
	}

	/** A genuine, root-signed LogoutRequest naming $email (Expected Output 1). */
	protected static function genuine_request( string $id = '_genuine', string $email = self::VICTIM_EMAIL, string $role = 'idp' ): string {
		return self::sign( self::logout_request( $id, self::name_id( $email ) ), $role );
	}

	/** A well-formed saml:EncryptedID for the SP cert, as php-saml emits one. */
	protected static function encrypted_id( string $plain = 'secret@victim.example' ): string {
		[ , $sp_cert ] = self::keypair( 'sp' );
		return \OneLogin\Saml2\Utils::generateNameId( $plain, self::SP_ENTITY, self::EMAIL_FORMAT, $sp_cert );
	}

	protected static function soap( string $body_inner ): string {
		return '<soap:Envelope xmlns:soap="' . self::NS_SOAP . '"><soap:Body>' . $body_inner . '</soap:Body></soap:Envelope>';
	}

	// ------------------------------------------------------------------
	// Victim session state
	// ------------------------------------------------------------------

	protected function seed_victim(): void {
		$GLOBALS['__wp_users'][ self::VICTIM_EMAIL ] = new WP_User( self::VICTIM_ID, self::VICTIM_EMAIL );
		$GLOBALS['__wp_sessions'][ self::VICTIM_ID ] = [ 'tok-v' => [ 'vip_saml' => true ] ];
	}

	protected function assertVictimUntouched(): void {
		$this->assertSame(
			[ 'tok-v' => [ 'vip_saml' => true ] ],
			$GLOBALS['__wp_sessions'][ self::VICTIM_ID ] ?? null,
			'the victim\'s sessions must be untouched by a refused request'
		);
	}

	protected function assertVictimLoggedOut(): void {
		$this->assertSame( [], $GLOBALS['__wp_sessions'][ self::VICTIM_ID ] ?? null, 'every session of the named user ended' );
	}

	// ------------------------------------------------------------------
	// Running the endpoint
	// ------------------------------------------------------------------

	/**
	 * Run process_soap_logout() the way the endpoint does, capturing:
	 * status, body, anything written to output (display_errors=1, Expected
	 * Output 9), and the audit lines (error_log redirected to a temp file,
	 * the SecurityTest pattern).
	 *
	 * @return array{status:int, body:string, output:string, audit:array<int,array>, log:string, seconds:float}
	 */
	protected function run_soap( $auth, string $envelope ): array {
		$log          = tempnam( sys_get_temp_dir(), 'pa005' );
		$prev_log     = ini_set( 'error_log', $log );
		$prev_display = ini_set( 'display_errors', '1' );
		$start        = microtime( true );
		ob_start();

		try {
			[ $status, $body ] = process_soap_logout( $auth, $envelope );
		} finally {
			$output  = (string) ob_get_clean();
			$seconds = microtime( true ) - $start;
			ini_set( 'error_log', (string) $prev_log );
			ini_set( 'display_errors', (string) $prev_display );
		}

		$raw = (string) file_get_contents( $log );
		unlink( $log );

		$audit = [];
		if ( preg_match_all( '/vip-sso audit (\{.*\})\s*$/m', $raw, $m ) ) {
			foreach ( $m[1] as $json ) {
				$audit[] = json_decode( $json, true );
			}
		}

		return [
			'status'  => $status,
			'body'    => $body,
			'output'  => $output,
			'audit'   => $audit,
			'log'     => $raw,
			'seconds' => $seconds,
		];
	}

	// ------------------------------------------------------------------
	// Assertions
	// ------------------------------------------------------------------

	/** Status 400, soap:Client, the exact uniform faultstring, no internal detail, nothing on output. */
	protected function assertUniformFault( array $r, string $label = '' ): void {
		$p = $label ? "[$label] " : '';
		$this->assertSame( 400, $r['status'], $p . 'HTTP 400' );

		$d = new \DOMDocument();
		$this->assertTrue( @$d->loadXML( $r['body'] ), $p . 'response is XML' );
		$x = new \DOMXPath( $d );
		$x->registerNamespace( 'soap', self::NS_SOAP );
		$this->assertSame( 1, $x->query( '/soap:Envelope/soap:Body/soap:Fault' )->length, $p . 'one soap:Fault' );
		$this->assertSame( 'soap:Client', trim( (string) $x->evaluate( 'string(//faultcode)' ) ), $p . 'faultcode' );
		$this->assertSame( self::UNIFORM_FAULTSTRING, trim( (string) $x->evaluate( 'string(//faultstring)' ) ), $p . 'uniform faultstring' );

		foreach ( [ 'php-saml', 'OneLogin', 'xmlseclibs', 'openssl', 'libxml', 'Warning', 'Notice', 'decrypt', 'Missing encrypted', 'Failed to parse', 'Invalid SAML', 'transform', self::VICTIM_EMAIL ] as $needle ) {
			$this->assertStringNotContainsStringIgnoringCase( $needle, $r['body'], $p . "no '$needle' in the response" );
		}
		$this->assertSame( '', $r['output'], $p . 'nothing written to output but the envelope (Expected Output 9)' );
	}

	/**
	 * Exactly one audit entry for $expected['event'] and it equals $expected,
	 * allowing only the optional php_warnings count (an int, never text).
	 */
	protected function assertAuditEntry( array $r, array $expected, string $label = '' ): array {
		$p       = $label ? "[$label] " : '';
		$matches = array_values( array_filter( $r['audit'], fn( $e ) => ( $e['event'] ?? null ) === $expected['event'] ) );
		$this->assertCount( 1, $matches, $p . 'exactly one ' . $expected['event'] . ' audit line; log was: ' . $r['log'] );
		$entry = $matches[0];
		if ( array_key_exists( 'php_warnings', $entry ) ) {
			$this->assertIsInt( $entry['php_warnings'], $p . 'php_warnings is a count only' );
			$this->assertGreaterThan( 0, $entry['php_warnings'], $p . 'php_warnings present only when warnings were swallowed' );
			unset( $entry['php_warnings'] );
		}
		if ( array_key_exists( 'error', $expected ) && true === $expected['error'] ) {
			$this->assertIsString( $entry['error'] ?? null, $p . 'error text logged server-side' );
			$this->assertNotSame( '', $entry['error'], $p . 'error text non-empty' );
			$expected['error'] = $entry['error'];
		}
		$this->assertSame( $expected, $entry, $p . 'audit line shape' );
		return $entry;
	}

	/** Shorthand for the signature-refusal audit line. */
	protected function assertSignatureRefusal( array $r, string $detail, string $label = '' ): void {
		$this->assertAuditEntry( $r, [
			'event'  => 'slo_request_rejected',
			'reason' => 'unsigned_or_invalid_soap_signature',
			'detail' => $detail,
		], $label );
	}

	/** No ciphertext, NameID, key, or certificate material in the audit log. */
	protected function assertAuditLogClean( array $r, array $extra_needles = [] ): void {
		$needles = array_merge( [ self::VICTIM_EMAIL, self::ATTACKER_EMAIL, 'secret@victim.example', 'BEGIN CERTIFICATE', 'PRIVATE KEY', 'CipherValue', 'X509Certificate' ], $extra_needles );
		foreach ( $needles as $needle ) {
			$this->assertStringNotContainsString( $needle, $r['log'], "no '$needle' in the audit log" );
		}
	}
}
