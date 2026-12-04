<?php
/**
 * PA-vip-sso-180: the managed SP encryption keypair (src/sp-key.php, plan
 * 0.15.0 section 3.5, security model section 6).
 *
 * Real crypto throughout: generated keys, a real sealed row, real RSA-OAEP
 * encryption of an assertion to the published certificate, php-saml building
 * and schema-checking the metadata. Nothing here reaches the network. Every
 * test fails on af8d148, where no managed keypair exists.
 *
 * Covered: generation (RSA-3072, self-signed, 10 years), sealing (authenticated,
 * bound to the salt and the certificate, never plaintext at rest), race-safe
 * first write, the SP metadata (use="encryption" only, EncryptionMethod with
 * GCM first), decrypt-only wiring (the key reaches the settings on /sso/verify
 * and /sso/sls only, no certificate beside it, signing off), an operator
 * keypair always winning, rotation with an overlap window (both published, the
 * right one picked on decrypt), salt rotation, the audit lines, preflight, the
 * status ability, the `wp vip-sso sp-key` command and uninstall.
 */

require_once dirname( __DIR__ ) . '/src/delegation.php';

use PHPUnit\Framework\TestCase;
use RobRichards\XMLSecLibs\XMLSecEnc;
use RobRichards\XMLSecLibs\XMLSecurityKey;
use WPVIP\SSO\SpKey;
use WPVIP\SSO\Store;

use function WPVIP\SSO\Config\finalize;
use function WPVIP\SSO\Config\sp_metadata_response;
use function WPVIP\SSO\Config\sp_only_metadata;
use function WPVIP\SSO\Security\decrypt_assertion_for_screening;
use function WPVIP\SSO\Security\screen_sign_in_response;

require_once __DIR__ . '/shims/wp-cli-recorder.php';
require_once dirname( __DIR__ ) . '/src/class-cli.php';

/** The CLI with a terminal (or none) as the test says. */
class SpKeyCliCommand extends \WPVIP\SSO\CLI {

	/** @var bool Whether standard input is a terminal. */
	public $tty = true;

	protected function stdin_is_tty() {
		return $this->tty;
	}
}

class SpKeyTest extends TestCase {

	private const MD  = 'urn:oasis:names:tc:SAML:2.0:metadata';
	private const DS  = 'http://www.w3.org/2000/09/xmldsig#';
	private const OPT = 'vip_sso_sp_keypair';

	private const ENV_KEYS = [
		'VIP_SAML_KILL_SWITCH',
		'VIP_SAML_IDP_ENTITY_ID',
		'VIP_SAML_IDP_SSO_URL',
		'VIP_SAML_IDP_CERT',
		'VIP_SAML_SP_ENTITY_ID',
		'VIP_SAML_SP_CERT',
		'VIP_SAML_SP_KEY',
		'VIP_SAML_SIGN_REQUESTS',
		'VIP_SAML_WANT_ASSERTIONS_SIGNED',
		'VIP_SAML_WANT_ASSERTIONS_ENCRYPTED',
	];

	/** @var array{0: string, 1: string}|null An operator keypair (cert, key), generated once. */
	private static ?array $operator = null;

	private string $log_file = '';
	private $previous_log    = false;

	protected function setUp(): void {
		$this->log_file     = (string) tempnam( sys_get_temp_dir(), 'vip-sso-log' );
		$this->previous_log = ini_set( 'error_log', $this->log_file );
		$this->reset_state();
	}

	protected function tearDown(): void {
		ini_set( 'error_log', (string) $this->previous_log );

		if ( $this->log_file && file_exists( $this->log_file ) ) {
			unlink( $this->log_file );
		}

		$this->reset_state();
	}

	private function reset_state(): void {
		foreach ( self::ENV_KEYS as $key ) {
			putenv( $key );
			unset( $_ENV[ $key ] );
		}

		$GLOBALS['__wp_options']         = [];
		$GLOBALS['__wp_option_rows']     = [];
		$GLOBALS['__wp_site_options']    = [];
		$GLOBALS['__wp_notoptions']      = [];
		$GLOBALS['__wp_is_multisite']    = false;
		$GLOBALS['__wp_current_blog']    = 1;
		$GLOBALS['__wp_filters']         = [];
		$GLOBALS['__wp_write_calls']     = [];
		$GLOBALS['__wp_object_cache']    = [];
		$GLOBALS['__vip_env']            = [];
		$GLOBALS['__saml_instance']      = false;
		$GLOBALS['__wp_cli_output']      = [];
		$GLOBALS['__wp_cli_confirm_answer'] = true;
		$GLOBALS['__wp_transients']      = [];
		$GLOBALS['__wp_site_transients'] = [];
		SpKey\generation_attempts( false, true );

		unset( $GLOBALS['__wp_salt'], $GLOBALS['wp_query'], $_POST['SAMLResponse'] );
	}

	// ---- fixtures ----

	private static function operator_pair(): array {
		if ( null === self::$operator ) {
			$pkey = openssl_pkey_new( [ 'private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA ] );
			$x509 = openssl_csr_sign( openssl_csr_new( [ 'CN' => 'unit-test-operator' ], $pkey ), null, $pkey, 365 ); // Past preflight's 30-day expiry warning.
			openssl_x509_export( $x509, $cert );
			openssl_pkey_export( $pkey, $key );
			self::$operator = [ $cert, $key ];
		}

		return self::$operator;
	}

	private static function use_operator_pair(): void {
		[ $cert, $key ] = self::operator_pair();

		putenv( 'VIP_SAML_SP_CERT=' . $cert );
		putenv( 'VIP_SAML_SP_KEY=' . $key );
	}

	private static function pem( string $body ): string {
		return "-----BEGIN CERTIFICATE-----\n" . chunk_split( $body, 64, "\n" ) . "-----END CERTIFICATE-----\n";
	}

	private static function query( string $sso ): object {
		return (object) [ 'query_vars' => [ 'sso' => $sso ] ];
	}

	private static function in_request( string $sso ): void {
		$GLOBALS['wp_query'] = self::query( $sso );
	}

	/** The stored option value as the stub database holds it (per-site scope). */
	private static function stored() {
		return $GLOBALS['__wp_option_rows'][1][ self::OPT ]['value'] ?? $GLOBALS['__wp_options'][ self::OPT ] ?? null;
	}

	private function log(): string {
		return (string) file_get_contents( $this->log_file );
	}

	/** A managed keypair made the way the first metadata request makes it. */
	private function make_keypair(): array {
		$loaded = SpKey\ensure( time() );
		$this->assertSame( 'ok', $loaded['state'] );

		return $loaded['record'];
	}

	/** The served SP-only metadata, parsed. */
	private function served(): DOMXPath {
		$xml = sp_metadata_response( self::query( 'metadata' ) );

		$this->assertIsString( $xml );

		$dom = new DOMDocument();
		$this->assertTrue( $dom->loadXML( $xml, LIBXML_NONET ) );

		$xpath = new DOMXPath( $dom );
		$xpath->registerNamespace( 'md', self::MD );
		$xpath->registerNamespace( 'ds', self::DS );

		return $xpath;
	}

	/** A signed-or-not Response around an assertion encrypted (RSA-OAEP, AES-128-GCM) to a certificate. */
	/**
	 * @param string $hint '' for none, or `cert`, `digest`, `keyname`: the EncryptedKey's ds:KeyInfo names
	 *                     the certificate it was wrapped to, as Shibboleth and most IdPs do.
	 */
	private static function encrypted_response( string $cert_body, string $algorithm = XMLSecurityKey::AES128_GCM, string $hint = '' ): string {
		$assertion = '<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_a" Version="2.0" IssueInstant="2026-12-03T00:00:00Z"><saml:Issuer>https://idp.example.com</saml:Issuer><saml:Subject><saml:NameID>jane@example.com</saml:NameID></saml:Subject></saml:Assertion>';
		$doc       = new DOMDocument();
		$doc->loadXML( $assertion );

		$session = new XMLSecurityKey( $algorithm );
		$session->generateSessionKey();
		$transport = new XMLSecurityKey( XMLSecurityKey::RSA_OAEP_MGF1P, [ 'type' => 'public' ] );
		$transport->loadKey( self::pem( $cert_body ), false, true );

		$enc = new XMLSecEnc();
		$enc->setNode( $doc->documentElement );
		$enc->type = XMLSecEnc::Element;
		$enc->encryptKey( $transport, $session );
		$node = $enc->encryptNode( $session, false );

		if ( '' !== $hint ) {
			$der  = base64_decode( $cert_body );
			$info = [
				'cert'    => '<ds:X509Data><ds:X509Certificate>' . chunk_split( $cert_body, 64, "\n" ) . '</ds:X509Certificate></ds:X509Data>',
				'digest'  => '<ds:X509Data><dsig11:X509Digest xmlns:dsig11="http://www.w3.org/2009/xmldsig11#" Algorithm="http://www.w3.org/2001/04/xmlenc#sha256">' . base64_encode( hash( 'sha256', $der, true ) ) . '</dsig11:X509Digest></ds:X509Data>',
				'keyname' => '<ds:KeyName>' . strtoupper( hash( 'sha256', $der ) ) . '</ds:KeyName>',
			][ $hint ];
			$key      = $node->getElementsByTagNameNS( XMLSecEnc::XMLENCNS, 'EncryptedKey' )->item( 0 );
			$fragment = $node->ownerDocument->createDocumentFragment();
			$fragment->appendXML( '<ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">' . $info . '</ds:KeyInfo>' );
			$key->insertBefore( $fragment, $key->getElementsByTagNameNS( XMLSecEnc::XMLENCNS, 'CipherData' )->item( 0 ) );
		}

		$data = $node->ownerDocument->saveXML( $node );

		return '<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_resp" Version="2.0" IssueInstant="2026-12-03T00:00:00Z"><saml:Issuer>https://idp.example.com</saml:Issuer><saml:EncryptedAssertion>' . $data . '</saml:EncryptedAssertion></samlp:Response>';
	}

	/**
	 * Certificate bodies in the KeyDescriptors of a use.
	 *
	 * @return string[]
	 */
	private static function certs_for( DOMXPath $xpath, string $use ): array {
		$out = [];

		foreach ( $xpath->query( '//md:KeyDescriptor[@use="' . $use . '"]/ds:KeyInfo/ds:X509Data/ds:X509Certificate' ) as $node ) {
			$out[] = preg_replace( '/\s+/', '', $node->textContent );
		}

		return $out;
	}

	/** PA-vip-sso-191: no encryption certificate is ever published for signing, and the reverse. */
	private static function assert_one_job_per_certificate( DOMXPath $xpath ): void {
		self::assertSame( [], array_intersect( self::certs_for( $xpath, 'encryption' ), self::certs_for( $xpath, 'signing' ) ), 'no certificate in both roles' );
		self::assertSame( 0, $xpath->query( '//md:KeyDescriptor[not(@use)]' )->length, 'never published with use unset' );
	}

	private static function dom( string $xml ): DOMDocument {
		return \OneLogin\Saml2\Utils::loadXML( new DOMDocument(), $xml );
	}

	// ---- generation ----

	public function test_a_generated_keypair_is_rsa_3072_self_signed_for_ten_years(): void {
		$pair = SpKey\generate();

		$this->assertIsArray( $pair );

		$details = openssl_pkey_get_details( openssl_pkey_get_private( $pair['key'] ) );
		$this->assertSame( OPENSSL_KEYTYPE_RSA, $details['type'] );
		$this->assertSame( 3072, $details['bits'] );
		$this->assertSame( 3072, SpKey\KEY_BITS );

		$parsed = openssl_x509_parse( $pair['cert'] );
		$this->assertSame( $parsed['subject'], $parsed['issuer'], 'self-signed' );
		$this->assertStringContainsStringIgnoringCase( 'sha256', (string) ( $parsed['signatureTypeSN'] ?? '' ), 'a SHA-256 signature' );
		$days = ( $parsed['validTo_time_t'] - $parsed['validFrom_time_t'] ) / 86400;
		$this->assertEqualsWithDelta( 3650, $days, 1 );
		$this->assertTrue( SpKey\key_matches( $pair['key'], $pair['cert'] ) );
	}

	// ---- sealing ----

	public function test_the_private_key_is_sealed_authenticated_and_never_stored_in_the_clear(): void {
		$pair   = SpKey\generate();
		$entry  = SpKey\entry( $pair, 1000 );
		$stored = json_encode( $entry );

		$this->assertStringNotContainsString( 'PRIVATE KEY', $stored );
		$this->assertStringNotContainsString( substr( preg_replace( '/-----[^-]+-----|\s+/', '', $pair['key'] ), 40, 60 ), $stored, 'no part of the key body' );
		$this->assertSame( $pair['key'], SpKey\unseal( $entry ), 'it opens under the same salt' );
	}

	public function test_a_changed_salt_a_swapped_certificate_or_an_altered_byte_does_not_open(): void {
		$a = SpKey\entry( SpKey\generate(), 1 );
		$b = SpKey\entry( SpKey\generate(), 1 );

		$this->assertNotSame( '', SpKey\unseal( $a ) );

		// A key sealed for one certificate does not open under another.
		$this->assertSame( '', SpKey\open_key( $a['sealed_key'], $b['cert'] ) );

		// One altered byte of the sealed value.
		$raw       = base64_decode( $a['sealed_key'], true );
		$raw[40]   = chr( ord( $raw[40] ) ^ 1 );
		$this->assertSame( '', SpKey\open_key( base64_encode( $raw ), $a['cert'] ) );
		$this->assertSame( '', SpKey\open_key( 'not base64 !!', $a['cert'] ) );
		$this->assertSame( '', SpKey\open_key( '', $a['cert'] ) );

		// The salts changed: nothing opens, nothing is guessed.
		$GLOBALS['__wp_salt']['auth'] = 'a-different-auth-salt-' . str_repeat( 'z', 40 );
		$this->assertSame( '', SpKey\unseal( $a ) );
	}

	public function test_an_empty_salt_seals_nothing(): void {
		$GLOBALS['__wp_salt']['auth'] = '';

		$this->assertSame( '', SpKey\seal_key( 'a key', SpKey\cert_body( self::operator_pair()[0] ) ) );
		$this->assertNull( SpKey\entry( [ 'cert' => self::operator_pair()[0], 'key' => 'a key' ], 1 ), 'a key under an empty salt would be one anybody could compute' );
	}

	// ---- storage ----

	public function test_the_keypair_is_made_once_stored_not_autoloaded_and_holds_no_plaintext_key(): void {
		$first = $this->make_keypair();

		$this->assertStringContainsString( '"event":"sp_key_created","scope":"site"', $this->log() );

		$row = $GLOBALS['__wp_option_rows'][1][ self::OPT ];
		$this->assertFalse( $row['autoload'], 'not autoloaded' );
		$this->assertSame( SpKey\RECORD_VERSION, $row['value']['v'] );
		$this->assertStringNotContainsString( 'PRIVATE KEY', json_encode( $row ) );

		$GLOBALS['__wp_write_calls'] = [];
		$second                      = $this->make_keypair();

		$this->assertSame( $first['cert'], $second['cert'], 'the same keypair' );
		$this->assertSame( [], $GLOBALS['__wp_write_calls'], 'an existing keypair is read, nothing is written' );
	}

	public function test_a_network_in_network_mode_keeps_one_site_option_and_per_site_mode_keeps_site_options(): void {
		$GLOBALS['__wp_is_multisite'] = true;
		add_filter( 'wpsimplesaml_network_activated', '__return_true' );

		$network = $this->make_keypair();

		$this->assertSame( $network['cert'], $GLOBALS['__wp_site_options'][ self::OPT ]['cert'] );
		$this->assertArrayNotHasKey( self::OPT, $GLOBALS['__wp_option_rows'][1] ?? [] );
		$this->assertStringContainsString( '"scope":"network"', $this->log() );

		$GLOBALS['__wp_site_options'] = [];
		$GLOBALS['__wp_filters']      = [];
		add_filter( 'wpsimplesaml_network_activated', '__return_false' );

		$per_site = $this->make_keypair();

		$this->assertSame( $per_site['cert'], $GLOBALS['__wp_option_rows'][1][ self::OPT ]['value']['cert'] );
		$this->assertArrayNotHasKey( self::OPT, $GLOBALS['__wp_site_options'] );
	}

	public function test_the_write_is_add_only_so_a_row_that_landed_first_is_never_replaced(): void {
		$winner = [ 'v' => 1 ] + SpKey\entry( SpKey\generate(), 5 );

		$this->assertTrue( Store\sp_keypair_add( $winner ) );

		$loser = [ 'v' => 1 ] + SpKey\entry( SpKey\generate(), 6 );

		$this->assertFalse( Store\sp_keypair_add( $loser ), 'add_option() refuses an existing row' );
		$this->assertSame( $winner['cert'], Store\sp_keypair_read()['cert'] );

		// ensure() with a valid row present generates and writes nothing.
		$GLOBALS['__wp_write_calls'] = [];
		$this->assertSame( $winner['cert'], SpKey\ensure( time() )['record']['cert'] );
		$this->assertSame( [], $GLOBALS['__wp_write_calls'] );
	}

	public function test_a_record_that_is_not_valid_is_never_overwritten_by_a_request(): void {
		add_option( self::OPT, [ 'v' => 99, 'junk' => true ], '', false );

		$loaded = SpKey\ensure( time() );

		$this->assertSame( 'invalid', $loaded['state'] );
		$this->assertSame( [ 'v' => 99, 'junk' => true ], $GLOBALS['__wp_option_rows'][1][ self::OPT ]['value'], 'left as it was' );
	}

	public function test_a_fresh_read_caches_no_miss_and_an_ordinary_read_does(): void {
		$this->assertNull( Store\sp_keypair_read( true ) );
		$this->assertArrayNotHasKey( self::OPT, $GLOBALS['__wp_notoptions'][1] ?? [], 'a fresh read reads the row and records no notoption (the peek_sign_in_row() pattern)' );

		$this->assertNull( Store\sp_keypair_read() );
		$this->assertArrayHasKey( self::OPT, $GLOBALS['__wp_notoptions'][1] ?? [], 'the cached read does' );
	}

	public function test_record_shapes_that_are_not_a_record_are_refused(): void {
		$good = SpKey\entry( SpKey\generate(), 7 );

		$this->assertNotNull( SpKey\valid_record( [ 'v' => 1 ] + $good ) );
		$this->assertNull( SpKey\valid_record( 'a string' ) );
		$this->assertNull( SpKey\valid_record( [ 'v' => 2 ] + $good ) );
		$this->assertNull( SpKey\valid_record( [ 'v' => 1, 'cert' => 'not base64!', 'sealed_key' => 'x', 'created' => 1 ] ) );
		$this->assertNull( SpKey\valid_record( [ 'v' => 1 ] + array_merge( $good, [ 'created' => '7' ] ) ) );
		$this->assertNull( SpKey\valid_record( [ 'v' => 1 ] + array_merge( $good, [ 'previous' => [ 'cert' => $good['cert'] ] ] ) ), 'a previous entry needs its sealed key and its end time' );
	}

	// ---- SP metadata ----

	public function test_the_sp_metadata_publishes_the_certificate_for_encryption_only_gcm_first(): void {
		$xpath  = $this->served();
		$record = Store\sp_keypair_read();

		// PA-vip-sso-191: the managed signing key is published beside it, as its own KeyDescriptor.
		$this->assertSame( 2, $xpath->query( '//md:SPSSODescriptor/md:KeyDescriptor' )->length );
		$this->assertNotContains( $record['cert'], self::certs_for( $xpath, 'signing' ), 'never published for signing' );
		self::assert_one_job_per_certificate( $xpath );

		$cert = $xpath->query( '//md:KeyDescriptor[@use="encryption"]/ds:KeyInfo/ds:X509Data/ds:X509Certificate' );
		$this->assertSame( 1, $cert->length );
		$this->assertSame( $record['cert'], preg_replace( '/\s+/', '', $cert->item( 0 )->textContent ) );

		$methods = [];
		foreach ( $xpath->query( '//md:KeyDescriptor[@use="encryption"]/md:EncryptionMethod' ) as $method ) {
			$methods[] = $method->getAttribute( 'Algorithm' );
		}

		$this->assertSame( SpKey\ENCRYPTION_METHODS, $methods );
		$this->assertSame( 'http://www.w3.org/2009/xmlenc11#aes256-gcm', $methods[0], 'GCM first' );
		$this->assertLessThan( array_search( 'http://www.w3.org/2001/04/xmlenc#aes256-cbc', $methods, true ), array_search( 'http://www.w3.org/2009/xmlenc11#aes128-gcm', $methods, true ), 'both GCM entries before any CBC one' );
		// PA-vip-sso-191: requests are signed, by the separate signing key; the encryption key still decrypts only.
		$this->assertSame( 'true', $xpath->query( '//md:SPSSODescriptor' )->item( 0 )->getAttribute( 'AuthnRequestsSigned' ) );
		$this->assertSame( [ Store\sp_keypair_read( false, 'signing' )['cert'] ], self::certs_for( $xpath, 'signing' ) );
	}

	public function test_the_metadata_document_is_schema_valid_and_carries_no_key_material(): void {
		$this->served();

		$xml = (string) sp_metadata_response( self::query( 'metadata' ) );

		$this->assertNotInstanceOf( WP_Error::class, sp_only_metadata(), 'php-saml validated the document against the metadata schema' );
		$this->assertStringNotContainsString( 'PRIVATE KEY', $xml );
		$this->assertStringNotContainsString( Store\sp_keypair_read()['sealed_key'], $xml );
	}

	public function test_the_first_metadata_request_makes_the_keypair_and_no_other_request_does(): void {
		$this->assertNull( Store\sp_keypair_read() );

		// A settings build, a sign-in start, a login request: none generates.
		finalize( [] );
		self::in_request( 'login' );
		SpKey\apply_to_config( [ 'sp' => [] ], time() );
		self::in_request( 'verify' );
		SpKey\apply_to_config( [ 'sp' => [] ], time() );

		$this->assertNull( Store\sp_keypair_read(), 'nothing was made' );
		$this->assertNotContains( 'add_option', $GLOBALS['__wp_write_calls'] );

		$this->served();

		$this->assertSame( 'ok', SpKey\load()['state'] );
	}

	public function test_a_site_with_an_idp_is_served_the_key_by_the_hook_ahead_of_upstream(): void {
		SpKey\bootstrap();

		$this->assertSame( 9, has_filter( 'wpsimplesaml_action_metadata', 'WPVIP\\SSO\\SpKey\\serve_managed_metadata' ), 'one ahead of upstream\'s action_metadata() at 10' );

		$GLOBALS['__saml_instance'] = $this->auth( [] );

		$xml = SpKey\managed_metadata_response( time() );

		$this->assertIsString( $xml );

		$dom   = self::dom( $xml );
		$xpath = new DOMXPath( $dom );
		$xpath->registerNamespace( 'md', self::MD );
		$xpath->registerNamespace( 'ds', self::DS );

		$this->assertSame( 1, $xpath->query( '//md:KeyDescriptor[@use="encryption"]' )->length );
		// PA-vip-sso-191: one signing KeyDescriptor, the managed signing key's, never the encryption key's.
		$this->assertSame( [ Store\sp_keypair_read( false, 'signing' )['cert'] ], self::certs_for( $xpath, 'signing' ) );
		self::assert_one_job_per_certificate( $xpath );
		$this->assertSame( SpKey\ENCRYPTION_METHODS[0], $xpath->query( '//md:KeyDescriptor/md:EncryptionMethod' )->item( 0 )->getAttribute( 'Algorithm' ) );
	}

	private function auth( array $sp ): \OneLogin\Saml2\Auth {
		return new \OneLogin\Saml2\Auth(
			[
				'strict' => true,
				'sp'     => array_merge(
					[
						'entityId'                 => 'https://example.com/',
						'assertionConsumerService' => [ 'url' => 'https://example.com/sso/verify' ],
					],
					$sp
				),
				'idp'    => [
					'entityId'            => 'https://idp.example.org/metadata',
					'singleSignOnService' => [ 'url' => 'https://idp.example.org/sso' ],
					'x509cert'            => 'MIICcert',
				],
			]
		);
	}

	// ---- an operator keypair always wins ----

	public function test_an_env_keypair_is_published_as_before_and_no_managed_one_is_made(): void {
		self::use_operator_pair();

		$xpath = $this->served();

		$this->assertSame( 1, $xpath->query( '//md:KeyDescriptor[@use="signing"]' )->length, 'the operator certificate, for signing, as in 0.14.0' );
		$this->assertSame( 0, $xpath->query( '//md:KeyDescriptor/md:EncryptionMethod' )->length );
		$this->assertNull( Store\sp_keypair_read(), 'no managed keypair was made' );
		$this->assertNotContains( 'add_option', $GLOBALS['__wp_write_calls'] );
	}

	public function test_either_half_of_an_env_keypair_keeps_the_managed_one_out(): void {
		putenv( 'VIP_SAML_SP_CERT=' . self::operator_pair()[0] );

		$this->assertTrue( SpKey\operator_keypair_configured() );
		$this->served();
		$this->assertNull( Store\sp_keypair_read() );

		putenv( 'VIP_SAML_SP_CERT' );
		putenv( 'VIP_SAML_SP_KEY=' . self::operator_pair()[1] );

		$this->assertTrue( SpKey\operator_keypair_configured() );
		$this->assertSame( 'env', SpKey\inspect( null, time() )['source'] );
	}

	public function test_a_keypair_from_a_settings_filter_wins_too(): void {
		[ $cert, $key ] = self::operator_pair();

		add_filter(
			'vip_simple_saml_settings',
			static function ( $config ) use ( $cert, $key ) {
				$config['sp']['x509cert']   = $cert;
				$config['sp']['privateKey'] = $key;
				return $config;
			}
		);

		$this->served();

		$this->assertNull( Store\sp_keypair_read(), 'no managed keypair was made beside the filter\'s' );

		// Already built with the filter's pair: the managed key is not added.
		$this->make_keypair();
		self::in_request( 'verify' );
		$config = [ 'sp' => [ 'x509cert' => $cert, 'privateKey' => $key ] ];

		$this->assertSame( $config, SpKey\apply_to_config( $config, time() ) );
		$this->assertSame( 'filter', SpKey\inspect( $config, time() )['source'] );
	}

	public function test_an_operator_keypair_in_the_sites_own_settings_stops_the_managed_metadata(): void {
		$this->make_keypair();

		$GLOBALS['__saml_instance'] = $this->auth( [ 'x509cert' => self::operator_pair()[0], 'privateKey' => self::operator_pair()[1] ] );

		$this->assertNull( SpKey\managed_metadata_response( time() ), 'upstream serves its own document' );

		$GLOBALS['__saml_instance'] = $this->auth( [] );
		putenv( 'VIP_SAML_SP_CERT=' . self::operator_pair()[0] );
		putenv( 'VIP_SAML_SP_KEY=' . self::operator_pair()[1] );

		$this->assertNull( SpKey\managed_metadata_response( time() ) );
	}

	public function test_the_kill_switch_serves_nothing_from_here(): void {
		$this->make_keypair();
		$GLOBALS['__saml_instance'] = $this->auth( [] );
		putenv( 'VIP_SAML_KILL_SWITCH=1' );

		$this->assertNull( SpKey\managed_metadata_response( time() ) );
	}

	// ---- decrypt only ----

	public function test_the_key_reaches_the_settings_on_verify_and_sls_only_without_a_certificate_beside_it(): void {
		$record = $this->make_keypair();

		foreach ( [ 'verify', 'sls' ] as $action ) {
			self::in_request( $action );

			$config = SpKey\apply_to_config( [ 'sp' => [ 'entityId' => 'https://example.com/' ], 'security' => [ 'authnRequestsSigned' => true, 'logoutRequestSigned' => true, 'logoutResponseSigned' => true, 'signMetadata' => true ] ], time() );

			$this->assertTrue( SpKey\key_matches( $config['sp']['privateKey'], $record['cert'] ), $action );
			$this->assertArrayNotHasKey( 'x509cert', $config['sp'], 'no certificate: nothing can sign with the pair' );
			$this->assertFalse( $config['security']['authnRequestsSigned'] );
			$this->assertFalse( $config['security']['logoutRequestSigned'] );
			$this->assertFalse( $config['security']['logoutResponseSigned'] );
			$this->assertFalse( $config['security']['signMetadata'] );
		}

		foreach ( [ 'metadata', 'login', '', 'verifyx' ] as $action ) {
			self::in_request( $action );

			$this->assertSame( [ 'sp' => [ 'entityId' => 'https://example.com/' ] ], SpKey\apply_to_config( [ 'sp' => [ 'entityId' => 'https://example.com/' ] ], time() ), 'no private key on /sso/' . $action );
		}

		unset( $GLOBALS['wp_query'] );
		$this->assertArrayNotHasKey( 'privateKey', SpKey\apply_to_config( [ 'sp' => [] ], time() )['sp'], 'nor outside an /sso/ request' );
	}

	public function test_the_pair_in_the_settings_cannot_sign_anything(): void {
		$this->make_keypair();
		self::in_request( 'verify' );

		$config   = SpKey\apply_to_config( [ 'sp' => [ 'entityId' => 'https://example.com/', 'assertionConsumerService' => [ 'url' => 'https://example.com/sso/verify' ] ] ], time() );
		$settings = new \OneLogin\Saml2\Settings( [ 'strict' => true, 'sp' => $config['sp'], 'security' => $config['security'] ], true );

		$this->assertNotEmpty( $settings->getSPkey(), 'the key is there to decrypt' );
		$this->assertEmpty( $settings->getSPcert() );
		$this->assertFalse( $settings->checkSPCerts(), 'php-saml signs only with both halves; the SOAP logout answer checks both (security.php)' );
	}

	public function test_finalize_adds_the_managed_key_after_the_filter_and_an_operator_pair_beats_it(): void {
		$record = $this->make_keypair();

		putenv( 'VIP_SAML_IDP_ENTITY_ID=https://idp.example.gov/metadata' );
		putenv( 'VIP_SAML_IDP_SSO_URL=https://idp.example.gov/sso' );
		putenv( 'VIP_SAML_IDP_CERT=MIICtestcert' );
		self::in_request( 'verify' );

		$config = finalize( [] );

		$this->assertTrue( SpKey\key_matches( $config['sp']['privateKey'], $record['cert'] ) );
		$this->assertEmpty( $config['sp']['x509cert'] ?? '' );

		self::use_operator_pair();
		$config = finalize( [] );

		$this->assertTrue( SpKey\key_matches( $config['sp']['privateKey'], self::operator_pair()[0] ), 'the operator\'s key' );
		$this->assertFalse( SpKey\key_matches( $config['sp']['privateKey'], $record['cert'] ), 'the managed key is not used beside an operator keypair' );
	}

	public function test_the_managed_key_decrypts_an_assertion_encrypted_to_the_published_certificate(): void {
		$record = $this->make_keypair();
		self::in_request( 'verify' );

		$config = SpKey\apply_to_config( [ 'sp' => [] ], time() );
		$dom    = self::dom( self::encrypted_response( $record['cert'] ) );

		$this->assertNotNull( decrypt_assertion_for_screening( $dom, $config['sp']['privateKey'] ), 'what the screen decrypts with' );
		$this->assertNull( decrypt_assertion_for_screening( $dom, self::operator_pair()[1] ), 'another key does not' );
	}

	// ---- rotation ----

	public function test_a_rotation_publishes_both_certificates_new_first_and_the_old_one_stops_after_the_overlap(): void {
		$old = $this->make_keypair();
		$now = time();

		$this->assertSame( [ 'ok' => true, 'reason' => 'rotated' ], SpKey\rotate( 14, $now ) );

		$record = Store\sp_keypair_read();

		$this->assertNotSame( $old['cert'], $record['cert'] );
		$this->assertSame( $old['cert'], $record['previous']['cert'] );
		$this->assertSame( $now + 14 * 86400, $record['previous']['until'] );
		$this->assertSame( [ $record['cert'], $old['cert'] ], SpKey\published_certs( $record, $now ), 'new first' );
		$this->assertSame( [ $record['cert'] ], SpKey\published_certs( $record, $now + 14 * 86400 ), 'the old one is gone when the window ends' );
		$this->assertStringContainsString( '"event":"sp_key_rotated","scope":"site","overlap_days":14', $this->log() );
		$this->assertStringNotContainsString( 'PRIVATE KEY', json_encode( $GLOBALS['__wp_option_rows'] ) );

		$xpath = $this->served();
		$certs = $xpath->query( '//md:KeyDescriptor[@use="encryption"]/ds:KeyInfo/ds:X509Data/ds:X509Certificate' );

		$this->assertSame( 2, $certs->length );
		$this->assertSame( $record['cert'], preg_replace( '/\s+/', '', $certs->item( 0 )->textContent ) );
		$this->assertSame( $old['cert'], preg_replace( '/\s+/', '', $certs->item( 1 )->textContent ) );
		// PA-vip-sso-191: neither encryption certificate is published for signing; the signing key was not rotated.
		$this->assertSame( [ Store\sp_keypair_read( false, 'signing' )['cert'] ], self::certs_for( $xpath, 'signing' ) );
		self::assert_one_job_per_certificate( $xpath );
	}

	public function test_during_the_overlap_a_response_is_decrypted_with_the_key_it_was_encrypted_to(): void {
		$old = $this->make_keypair();
		SpKey\rotate( 30, time() );
		$new = Store\sp_keypair_read();

		self::in_request( 'verify' );

		// Picked by the EncryptedKey's KeyInfo certificate (verify 0.15.0 r1 F-03: never by trying the keys).
		foreach ( [ 'new' => $new['cert'], 'old' => $old['cert'] ] as $which => $cert ) {
			$_POST['SAMLResponse'] = base64_encode( self::encrypted_response( $cert, XMLSecurityKey::AES128_GCM, 'cert' ) );

			$config = SpKey\apply_to_config( [ 'sp' => [] ], time() );

			$this->assertTrue( SpKey\key_matches( $config['sp']['privateKey'], $cert ), 'a response encrypted to the ' . $which . ' certificate gets the ' . $which . ' key' );
			$this->assertNotNull( decrypt_assertion_for_screening( self::dom( self::encrypted_response( $cert ) ), $config['sp']['privateKey'] ) );
		}

		// No hint: the current key, even for a response encrypted to the old one (the screen retries only under a signature).
		$_POST['SAMLResponse'] = base64_encode( self::encrypted_response( $old['cert'] ) );
		$this->assertTrue( SpKey\key_matches( SpKey\apply_to_config( [ 'sp' => [] ], time() )['sp']['privateKey'], $new['cert'] ) );

		// Encrypted to neither, or no response at all: the current key, so the refusal is the usual one.
		$_POST['SAMLResponse'] = base64_encode( self::encrypted_response( self::operator_body() ) );
		$this->assertTrue( SpKey\key_matches( SpKey\apply_to_config( [ 'sp' => [] ], time() )['sp']['privateKey'], $new['cert'] ) );
		unset( $_POST['SAMLResponse'] );
		$this->assertTrue( SpKey\key_matches( SpKey\apply_to_config( [ 'sp' => [] ], time() )['sp']['privateKey'], $new['cert'] ) );
		$_POST['SAMLResponse'] = '!!not base64!!';
		$this->assertTrue( SpKey\key_matches( SpKey\apply_to_config( [ 'sp' => [] ], time() )['sp']['privateKey'], $new['cert'] ) );
	}

	// ---- verify 0.15.0 r1 F-03: no private-key operation on unauthenticated input during an overlap ----

	/** A key-rotation overlap: [ old record, new record ], in a /sso/verify request. */
	private function overlap(): array {
		$old = $this->make_keypair();
		SpKey\rotate( 30, time() );
		self::in_request( 'verify' );

		return [ $old, Store\sp_keypair_read() ];
	}

	public function test_overlap_a_keyinfo_hint_picks_the_key_with_no_decrypt_attempt(): void {
		[ $old, $new ] = $this->overlap();

		foreach ( [ 'cert', 'digest', 'keyname' ] as $hint ) {
			foreach ( [ 'old' => $old['cert'], 'new' => $new['cert'] ] as $which => $cert ) {
				$_POST['SAMLResponse'] = base64_encode( self::encrypted_response( $cert, XMLSecurityKey::AES128_GCM, $hint ) );
				vip_sso_reset_crypto_calls();

				$config = SpKey\apply_to_config( [ 'sp' => [] ], time() );

				$this->assertTrue( SpKey\key_matches( $config['sp']['privateKey'], $cert ), $hint . ' hint picks the ' . $which . ' key' );
				$this->assertSame( 0, vip_sso_crypto_calls()['openssl_private_decrypt'], $hint . ': no private-key operation to choose' );
			}
		}
	}

	public function test_overlap_junk_ciphertext_costs_at_most_one_private_key_operation(): void {
		$this->overlap();

		// Unsigned, labeled AES-GCM (so the screen's gate lets it reach decryption), random wrapped key.
		$junk = '<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_j" Version="2.0" IssueInstant="2026-12-03T00:00:00Z"><saml:Issuer>https://idp.example.com</saml:Issuer><saml:EncryptedAssertion><xenc:EncryptedData xmlns:xenc="http://www.w3.org/2001/04/xmlenc#" Type="http://www.w3.org/2001/04/xmlenc#Element"><xenc:EncryptionMethod Algorithm="http://www.w3.org/2009/xmlenc11#aes128-gcm"/><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><xenc:EncryptedKey><xenc:EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p"/><xenc:CipherData><xenc:CipherValue>' . base64_encode( random_bytes( 384 ) ) . '</xenc:CipherValue></xenc:CipherData></xenc:EncryptedKey></ds:KeyInfo><xenc:CipherData><xenc:CipherValue>' . base64_encode( random_bytes( 64 ) ) . '</xenc:CipherValue></xenc:CipherData></xenc:EncryptedData></saml:EncryptedAssertion></samlp:Response>';

		[ $refused, $calls ] = $this->screen_overlap( $junk );

		$this->assertTrue( $refused, 'refused with the uniform message' );
		$this->assertSame( 1, $calls['openssl_private_decrypt'], 'settings plus screen: one private-key operation, as with no rotation (0f8e73b: three)' );
		$this->assertStringContainsString( '"reason":"decryption_failed"', $this->log() );
	}

	public function test_overlap_a_response_signed_response_encrypted_to_the_old_key_is_retried_after_the_signature(): void {
		[ $old ] = $this->overlap();
		[ $idp_cert, $idp_key ] = self::operator_pair();
		$signed  = \OneLogin\Saml2\Utils::addSign( self::encrypted_response( $old['cert'] ), $idp_key, $idp_cert );

		[ $refused, $calls, $settings ] = $this->screen_overlap( $signed, $idp_cert );

		$this->assertFalse( $refused, 'accepted: the Response signature covers the ciphertext' );
		$this->assertSame( 2, $calls['openssl_private_decrypt'], 'current key, then the previous one once the signature verified' );
		$this->assertTrue( SpKey\key_matches( (string) $settings->getSPkey(), $old['cert'] ), 'php-saml decrypts with the previous key too' );
	}

	public function test_overlap_an_unsigned_gcm_response_encrypted_to_the_old_key_without_a_hint_is_refused(): void {
		[ $old ] = $this->overlap();

		[ $refused, $calls ] = $this->screen_overlap( self::encrypted_response( $old['cert'] ) );

		$this->assertTrue( $refused, 'no verified signature: the previous key is never tried' );
		$this->assertSame( 1, $calls['openssl_private_decrypt'] );
	}

	/**
	 * Build the settings as upstream does (finalize() adds the managed key) and run the sign-in screen.
	 *
	 * @return array{0: bool, 1: array, 2: \OneLogin\Saml2\Settings} [ refused?, crypto calls, the live settings ]
	 */
	private function screen_overlap( string $xml, string $idp_cert = '' ): array {
		$_POST['SAMLResponse'] = base64_encode( $xml );
		vip_sso_reset_crypto_calls();

		$config   = SpKey\apply_to_config(
			[
				'strict' => false,
				'sp'     => [
					'entityId'                 => 'https://sp.example.com/',
					'assertionConsumerService' => [ 'url' => 'https://sp.example.com/sso/verify/' ],
				],
				'idp'    => [
					'entityId'            => 'https://idp.example.com',
					'singleSignOnService' => [ 'url' => 'https://idp.example.com/sso' ],
					'x509cert'            => '' !== $idp_cert ? $idp_cert : self::operator_pair()[0],
				],
			],
			time()
		);
		$settings = new \OneLogin\Saml2\Settings( $config, false );
		$GLOBALS['__saml_instance'] = new class( $settings ) {
			public function __construct( private $settings ) {}
			public function getSettings() { return $this->settings; }
		};

		$refused = false;

		try {
			screen_sign_in_response();
		} catch ( RuntimeException $e ) {
			$refused = 400 === $e->getCode();
		} finally {
			unset( $GLOBALS['vip_sso_encrypted_sign_in'], $GLOBALS['vip_sso_sign_in_verify'] );
		}

		return [ $refused, vip_sso_crypto_calls(), $settings ];
	}

	private static function operator_body(): string {
		return SpKey\cert_body( self::operator_pair()[0] );
	}

	public function test_after_the_overlap_the_old_key_no_longer_decrypts(): void {
		$old = $this->make_keypair();
		SpKey\rotate( 1, time() - 2 * 86400 );
		$record = Store\sp_keypair_read();

		self::in_request( 'verify' );
		$_POST['SAMLResponse'] = base64_encode( self::encrypted_response( $old['cert'] ) );

		$this->assertNull( SpKey\live_previous( $record, time() ) );
		$this->assertTrue( SpKey\key_matches( SpKey\apply_to_config( [ 'sp' => [] ], time() )['sp']['privateKey'], $record['cert'] ), 'only the current key is offered' );
	}

	public function test_a_second_rotation_keeps_one_previous_and_a_bad_overlap_is_refused(): void {
		$first = $this->make_keypair();
		SpKey\rotate( 30, time() );
		$second = Store\sp_keypair_read();
		SpKey\rotate( 30, time() );
		$third = Store\sp_keypair_read();

		$this->assertSame( $second['cert'], $third['previous']['cert'], 'the one before is the previous' );
		$this->assertNotSame( $first['cert'], $third['previous']['cert'], 'the oldest is dropped' );

		foreach ( [ 0, -1, SpKey\OVERLAP_MAX_DAYS + 1 ] as $days ) {
			$this->assertSame( [ 'ok' => false, 'reason' => 'bad_overlap' ], SpKey\rotate( $days, time() ) );
		}

		$this->assertSame( $third['cert'], Store\sp_keypair_read()['cert'], 'nothing changed' );
	}

	public function test_rotating_a_key_that_cannot_be_opened_keeps_no_previous(): void {
		$this->make_keypair();
		$GLOBALS['__wp_salt']['auth'] = 'the-salts-were-rotated-' . str_repeat( 'q', 40 );

		$this->assertTrue( SpKey\rotate( 30, time() )['ok'] );

		$record = Store\sp_keypair_read();

		$this->assertArrayNotHasKey( 'previous', $record, 'nothing could use the old key' );
		$this->assertNotSame( '', SpKey\unseal( $record ), 'the new keypair opens under the new salts' );
	}

	public function test_delete_removes_the_keypair_and_the_next_metadata_request_makes_another(): void {
		$first = $this->make_keypair();

		SpKey\delete_keypair();

		$this->assertNull( Store\sp_keypair_read() );
		$this->assertStringContainsString( '"event":"sp_key_deleted"', $this->log() );

		$this->served();

		$this->assertNotSame( $first['cert'], Store\sp_keypair_read()['cert'] );
	}

	// ---- salt rotation and a damaged record ----

	public function test_after_the_salts_change_an_encrypted_sign_in_gets_no_key_and_the_audit_line_names_no_key(): void {
		$record = $this->make_keypair();
		$GLOBALS['__wp_salt']['auth'] = 'the-salts-were-rotated-' . str_repeat( 'q', 40 );
		self::in_request( 'verify' );

		$config = SpKey\apply_to_config( [ 'sp' => [] ], time() );

		$this->assertArrayNotHasKey( 'privateKey', $config['sp'], 'no key: php-saml refuses, and the screen answers decryption_failed' );
		$this->assertNull( decrypt_assertion_for_screening( self::dom( self::encrypted_response( $record['cert'] ) ), (string) ( $config['sp']['privateKey'] ?? '' ) ) );

		$log = $this->log();

		$this->assertStringContainsString( '"event":"sp_key_unavailable","reason":"unseal_failed"', $log );
		$this->assertStringNotContainsString( 'PRIVATE KEY', $log );
		$this->assertStringNotContainsString( $record['cert'], $log );

		// Rate limited: one line an hour.
		SpKey\apply_to_config( [ 'sp' => [] ], time() );
		$this->assertSame( 1, substr_count( $this->log(), 'sp_key_unavailable' ) );
	}

	public function test_nothing_regenerates_the_published_key_after_a_salt_change(): void {
		$record = $this->make_keypair();
		$GLOBALS['__wp_salt']['auth'] = 'the-salts-were-rotated-' . str_repeat( 'q', 40 );

		$xml = sp_metadata_response( self::query( 'metadata' ) );

		$this->assertIsString( $xml );
		$this->assertSame( $record['cert'], Store\sp_keypair_read()['cert'], 'the stored keypair is untouched' );
		$this->assertStringContainsString( $record['cert'], preg_replace( '/\s+/', '', $xml ), 'the identity provider keeps the key it has' );
	}

	// ---- red team 0.15.0 V-05: generation is bounded ----

	public function test_a_failed_generation_is_not_retried_by_every_metadata_request(): void {
		$GLOBALS['__wp_salt']['auth'] = ''; // Sealing fails: seal_secret() refuses an empty salt.

		for ( $i = 0; $i < 3; $i++ ) {
			$this->assertSame( 'none', SpKey\ensure( time() )['state'] );
		}

		$this->assertSame( 1, SpKey\generation_attempts(), '0f8e73b generated RSA-3072 on every request' );
		$this->assertSame( 'failed', get_transient( SpKey\GENERATION_MARKER ) );
		$this->assertSame( SpKey\GENERATION_BACKOFF_SECONDS, $GLOBALS['__wp_transient_ttls'][ SpKey\GENERATION_MARKER ] );
		$this->assertNull( Store\sp_keypair_read(), 'nothing stored' );

		// The operator fixes the salt and rotates: the marker goes, the key exists.
		unset( $GLOBALS['__wp_salt'] );
		$this->assertTrue( SpKey\rotate( SpKey\OVERLAP_DAYS, time() )['ok'] );
		$this->assertFalse( get_transient( SpKey\GENERATION_MARKER ) );
		$this->assertSame( 'ok', SpKey\ensure( time() )['state'] );
	}

	public function test_a_generation_in_progress_is_not_repeated_and_the_site_without_an_idp_still_gets_a_document(): void {
		set_transient( SpKey\GENERATION_MARKER, 'generating', SpKey\GENERATION_LOCK_SECONDS );

		$xml = sp_only_metadata();

		$this->assertIsString( $xml, 'the document is served without the managed key' );
		$this->assertSame( 0, SpKey\generation_attempts() );
		$this->assertNull( Store\sp_keypair_read() );
	}

	public function test_a_successful_generation_takes_and_clears_the_marker(): void {
		$this->assertSame( 'ok', SpKey\ensure( time() )['state'] );
		$this->assertSame( 1, SpKey\generation_attempts() );
		$this->assertSame( SpKey\GENERATION_LOCK_SECONDS, $GLOBALS['__wp_transient_ttls'][ SpKey\GENERATION_MARKER ], 'held while generating' );
		$this->assertFalse( get_transient( SpKey\GENERATION_MARKER ), 'cleared once the row exists' );

		SpKey\ensure( time() );
		$this->assertSame( 1, SpKey\generation_attempts(), 'a stored keypair is read, not made' );
	}

	public function test_network_mode_keeps_the_marker_network_wide(): void {
		$GLOBALS['__wp_is_multisite'] = true;
		add_filter( 'wpsimplesaml_network_activated', '__return_true' );
		$GLOBALS['__wp_salt']['auth'] = '';

		SpKey\ensure( time() );
		$GLOBALS['__wp_current_blog'] = 2;
		SpKey\ensure( time() );

		$this->assertSame( 1, SpKey\generation_attempts(), 'another subsite does not retry' );
		$this->assertSame( 'failed', get_site_transient( SpKey\GENERATION_MARKER ) );
	}

	public function test_an_unreadable_record_is_reported_and_serves_the_document_unchanged(): void {
		add_option( self::OPT, 'garbage', '', false );
		self::in_request( 'verify' );

		$this->assertArrayNotHasKey( 'privateKey', SpKey\apply_to_config( [ 'sp' => [] ], time() )['sp'] );
		$this->assertStringContainsString( '"event":"sp_key_unavailable","reason":"record_invalid"', $this->log() );

		$xpath = $this->served();

		$this->assertSame( 0, $xpath->query( '//md:KeyDescriptor[@use="encryption"]' )->length, 'no encryption key is published, as before 0.15.0' );
		// PA-vip-sso-191: the separate signing key does not depend on the encryption record.
		$this->assertSame( [ Store\sp_keypair_read( false, 'signing' )['cert'] ], self::certs_for( $xpath, 'signing' ) );
	}

	// ---- preflight ----

	private function sp_keypair_check( int $now = 0, int $warn_days = 30 ): array {
		return \WPVIP\SSO\Preflight\check_sp_keypair( [], $now ? $now : time(), $warn_days );
	}

	public function test_preflight_with_no_keypair_skips_and_writes_nothing(): void {
		$check = $this->sp_keypair_check();

		$this->assertSame( 'skip', $check['status'] );
		$this->assertSame( 'none', $check['detail']['sp_key']['source'] );
		$this->assertSame( [], $GLOBALS['__wp_write_calls'], 'preflight never makes the keypair' );
		$this->assertNull( Store\sp_keypair_read() );
	}

	public function test_preflight_reports_the_managed_keypair_with_public_facts_only(): void {
		$record = $this->make_keypair();
		$check  = $this->sp_keypair_check();

		$this->assertSame( 'pass', $check['status'] );
		$this->assertSame( 'managed', $check['detail']['sp_key']['source'] );
		$this->assertFalse( $check['detail']['sp_key']['signs'] );
		$this->assertTrue( $check['detail']['sp_key']['decrypts'] );
		$this->assertSame( SpKey\fingerprint( $record['cert'] ), $check['detail']['sp_key']['fingerprint_sha256'] );
		$this->assertGreaterThan( 3000, $check['detail']['sp_key']['days_left'] );

		$json = json_encode( $check );

		$this->assertStringNotContainsString( 'PRIVATE KEY', $json );
		$this->assertStringNotContainsString( $record['sealed_key'], $json );
	}

	public function test_preflight_fails_loudly_after_a_salt_change_and_for_a_damaged_record(): void {
		$this->make_keypair();
		$GLOBALS['__wp_salt']['auth'] = 'the-salts-were-rotated-' . str_repeat( 'q', 40 );

		$check = $this->sp_keypair_check();

		$this->assertSame( 'fail', $check['status'] );
		$this->assertStringContainsString( 'wp vip-sso sp-key rotate', $check['message'] );
		$this->assertStringContainsString( 'decryption_failed', $check['message'] );
		$this->assertSame( 'cannot_be_opened', $check['detail']['sp_key']['reason'], 'verify 0.15.0 r1 F-09: the JSON says which failure' );

		unset( $GLOBALS['__wp_salt'] );
		update_option( self::OPT, [ 'v' => 9 ], false );

		$damaged = $this->sp_keypair_check();
		$this->assertSame( 'fail', $damaged['status'] );
		$this->assertSame( 'record_invalid', $damaged['detail']['sp_key']['reason'] );
	}

	public function test_preflight_warns_before_expiry_and_fails_after_it(): void {
		$record = $this->make_keypair();
		$ends   = SpKey\cert_not_after( $record['cert'] );

		$this->assertSame( 'warn', $this->sp_keypair_check( $ends - 5 * 86400 )['status'] );
		$this->assertSame( 'fail', $this->sp_keypair_check( $ends + 86400 )['status'] );
	}

	public function test_preflight_shows_the_overlap_window(): void {
		$this->make_keypair();
		SpKey\rotate( 10, time() );

		$detail = $this->sp_keypair_check()['detail']['sp_key'];

		$this->assertSame( gmdate( 'Y-m-d', time() + 10 * 86400 ), $detail['previous_until'] );
		$this->assertNotSame( '', $detail['previous_fingerprint_sha256'] );
	}

	public function test_an_env_keypair_is_judged_as_before_and_reads_no_managed_row(): void {
		self::use_operator_pair();
		$GLOBALS['__wp_option_names_read'] = [];

		$check = \WPVIP\SSO\Preflight\check_sp_keypair( [], time(), 30 );

		$this->assertSame( 'pass', $check['status'] );
		$this->assertNotContains( self::OPT, $GLOBALS['__wp_option_names_read'] );
	}

	// ---- the status ability ----

	public function test_the_status_ability_reports_the_source_and_expiry_and_no_key_material(): void {
		require_once dirname( __DIR__ ) . '/src/abilities.php';

		$this->assertSame( 'none', \WPVIP\SSO\Abilities\status()['sp_key_source'] );
		$this->assertSame( '', \WPVIP\SSO\Abilities\status()['sp_key_expires'] );

		$record = $this->make_keypair();
		$status = \WPVIP\SSO\Abilities\status();

		$this->assertSame( 'managed', $status['sp_key_source'] );
		$this->assertSame( gmdate( 'Y-m-d', SpKey\cert_not_after( $record['cert'] ) ), $status['sp_key_expires'] );

		$json = json_encode( $status );

		$this->assertStringNotContainsString( 'PRIVATE KEY', $json );
		$this->assertStringNotContainsString( $record['sealed_key'], $json );
		$this->assertStringNotContainsString( $record['cert'], $json );

		self::use_operator_pair();
		$this->assertSame( 'env', \WPVIP\SSO\Abilities\status()['sp_key_source'] );
	}

	// ---- wp vip-sso sp-key ----

	private function sp_key( array $args, array $assoc = [], bool $tty = true ): array {
		$GLOBALS['__wp_cli_output'] = [];
		$command                    = new SpKeyCliCommand();
		$command->tty               = $tty;
		$error                      = '';

		try {
			$command->sp_key( $args, $assoc );
		} catch ( WP_CLI_Recorder_Exit $e ) {
			$error = $e->getMessage();
		}

		return [
			'out'   => $GLOBALS['__wp_cli_output'],
			'error' => $error,
			'text'  => (string) json_encode( $GLOBALS['__wp_cli_output'] ),
		];
	}

	public function test_the_command_reports_status_with_public_facts_only(): void {
		$none = $this->sp_key( [ 'status' ] );
		$rows = array_column( $none['out'][0][2], 'value', 'key' );

		$this->assertSame( 'none', $rows['source'] );

		$record = $this->make_keypair();
		$run    = $this->sp_key( [ 'status' ] );
		$rows   = array_column( $run['out'][0][2], 'value', 'key' );

		$this->assertSame( 'managed', $rows['source'] );
		$this->assertSame( 'ok', $rows['state'] );
		$this->assertSame( SpKey\fingerprint( $record['cert'] ), $rows['fingerprint_sha256'] );
		$this->assertStringNotContainsString( 'PRIVATE KEY', $run['text'] );
		$this->assertStringNotContainsString( $record['sealed_key'], $run['text'] );

		$GLOBALS['__wp_salt']['auth'] = 'the-salts-were-rotated-' . str_repeat( 'q', 40 );
		$rows = array_column( $this->sp_key( [ 'status' ] )['out'][0][2], 'value', 'key' );
		$this->assertSame( 'cannot be opened', $rows['state'] );

		$json = $this->sp_key( [ 'status' ], [ 'format' => 'json' ] );
		$this->assertSame( 'line', $json['out'][0][0] );
		$this->assertSame( 'managed', json_decode( $json['out'][0][1], true )['source'] );
	}

	public function test_the_command_rotates_and_deletes_with_a_confirmation(): void {
		$old = $this->make_keypair();

		$rotate = $this->sp_key( [ 'rotate' ], [ 'yes' => true, 'overlap-days' => '7' ] );

		$this->assertSame( '', $rotate['error'] );
		$this->assertSame( 'confirm', $rotate['out'][0][0] );
		$this->assertSame( 'success', $rotate['out'][1][0] );
		$this->assertStringContainsString( '7 day(s)', $rotate['out'][1][1] );
		$this->assertSame( $old['cert'], Store\sp_keypair_read()['previous']['cert'] );
		$this->assertStringNotContainsString( 'PRIVATE KEY', $rotate['text'] );

		$delete = $this->sp_key( [ 'delete' ], [ 'yes' => true ] );

		$this->assertSame( '', $delete['error'] );
		$this->assertNull( Store\sp_keypair_read() );
	}

	public function test_the_command_refuses_without_a_terminal_a_yes_or_a_good_argument(): void {
		$record = $this->make_keypair();

		$this->assertStringContainsString( 'no terminal', $this->sp_key( [ 'rotate' ], [], false )['error'] );
		$this->assertStringContainsString( 'no terminal', $this->sp_key( [ 'delete' ], [], false )['error'] );
		$this->assertStringContainsString( 'Give one action', $this->sp_key( [ 'bogus' ] )['error'] );
		$this->assertStringContainsString( 'Give one action', $this->sp_key( [] )['error'] );
		$this->assertStringContainsString( 'Invalid --overlap-days', $this->sp_key( [ 'rotate' ], [ 'yes' => true, 'overlap-days' => '0' ] )['error'] );
		$this->assertStringContainsString( 'Invalid --overlap-days', $this->sp_key( [ 'rotate' ], [ 'yes' => true, 'overlap-days' => '91' ] )['error'] );
		$this->assertStringContainsString( 'Invalid format', $this->sp_key( [ 'status' ], [ 'format' => 'xml' ] )['error'] );

		$GLOBALS['__wp_cli_confirm_answer'] = false;
		$this->assertSame( 'declined', $this->sp_key( [ 'rotate' ] )['error'] );

		$this->assertSame( $record['cert'], Store\sp_keypair_read()['cert'], 'nothing was changed' );
		$this->assertArrayNotHasKey( 'previous', Store\sp_keypair_read() );
	}

	public function test_the_command_will_not_rotate_beside_an_operator_keypair(): void {
		$record = $this->make_keypair();
		self::use_operator_pair();

		$run = $this->sp_key( [ 'rotate' ], [ 'yes' => true ] );

		$this->assertStringContainsString( 'VIP_SAML_SP_CERT or VIP_SAML_SP_KEY is set', $run['error'] );
		$this->assertSame( $record['cert'], Store\sp_keypair_read()['cert'] );
		$this->assertSame( 'env', array_column( $this->sp_key( [ 'status' ] )['out'][0][2], 'value', 'key' )['source'] );
	}
}
