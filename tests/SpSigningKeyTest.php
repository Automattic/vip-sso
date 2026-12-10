<?php
/**
 * PA-vip-sso-191: the managed SP signing key (src/sp-signing-key.php, with the
 * storage in src/sp-key.php as USE_SIGNING).
 *
 * Real crypto throughout: generated keys, real sealed rows, php-saml building
 * and signing the messages, OpenSSL and php-saml checking the signatures
 * against the published certificates. Nothing here reaches the network. Every
 * test fails on bb2471e (0.15.0), where no managed key signs.
 *
 * Covered (the ticket's Expected Output and failure cases): a second keypair,
 * signing only, stored and sealed like the encryption keypair under its own
 * label; made on the first metadata request or by the CLI, never on config
 * build or a sign-in; published as use="signing" with AuthnRequestsSigned;
 * AuthnRequests, SP-initiated LogoutRequests and LogoutResponses (Redirect,
 * POST, SOAP) signed with it, RSA-SHA256 always; the encryption key never
 * signs (V-I1) and the signing key never decrypts; an operator keypair wins;
 * VIP_SAML_SIGN_REQUESTS false; a key that cannot be opened (no fallback);
 * one certificate never in both roles; the reuse context; the CLI; preflight;
 * uninstall.
 */

require_once dirname( __DIR__ ) . '/src/delegation.php';
require_once __DIR__ . '/shims/wp-cli-recorder.php';
require_once __DIR__ . '/shims/upstream-force-filter.php';
require_once dirname( __DIR__ ) . '/src/class-cli.php';

use PHPUnit\Framework\TestCase;
use RobRichards\XMLSecLibs\XMLSecurityKey;
use WPVIP\SSO\SpKey;
use WPVIP\SSO\Store;

use function WPVIP\SSO\Config\finalize;
use function WPVIP\SSO\Config\observe_final;
use function WPVIP\SSO\Config\sp_metadata_response;
use function WPVIP\SSO\Security\action_sls_redirect;
use function WPVIP\SSO\Security\idp_logout_url;
use function WPVIP\SSO\Security\process_post_logout;
use function WPVIP\SSO\Security\process_soap_logout;
use function WPVIP\SSO\Security\sign_in_reuse_context;
use function WPVIP\SSO\Security\soap_envelope;
use function WPVIP\SSO\Security\start_bound_sign_in;

/** The CLI with a terminal, for the sp-key tests here. */
class SpSigningKeyCliCommand extends \WPVIP\SSO\CLI {

	protected function stdin_is_tty() {
		return true;
	}
}

class SpSigningKeyTest extends TestCase {

	private const MD     = 'urn:oasis:names:tc:SAML:2.0:metadata';
	private const DS     = 'http://www.w3.org/2000/09/xmldsig#';
	private const NS     = 'xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"';
	private const IDP    = 'https://idp.example.com';
	private const SLS    = 'https://sp.example.com/sso/sls';
	private const JANE   = 'jane@example.com';
	private const RSA256 = 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256';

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
		'VIP_SAML_REJECT_UNSOLICITED',
	];

	/** Upstream's callback on each start hook, as has_action() names it. */
	private const UPSTREAM_START = [
		'wpsimplesaml_action_login' => 'HumanMade\\SimpleSaml\\action_login',
		'wp_authenticate'           => 'HumanMade\\SimpleSaml\\authenticate_with_sso',
	];

	/** @var array{0: string, 1: string} The IdP's keypair (key, cert). */
	private static array $idp = [];

	/** @var array{0: string, 1: string} An operator keypair (key, cert). */
	private static array $operator = [];

	/** @var array<string, array> Records made once with real generation, re-stored per test. */
	private static array $records = [];

	private string $log_file = '';
	private $previous_log    = false;
	private $server_backup;

	public static function setUpBeforeClass(): void {
		self::$idp      = self::keypair( 'unit-test-idp' );
		self::$operator = self::keypair( 'unit-test-operator' );
	}

	protected function setUp(): void {
		$this->server_backup = $_SERVER;
		$this->log_file      = (string) tempnam( sys_get_temp_dir(), 'vip-sso-log' );
		$this->previous_log  = ini_set( 'error_log', $this->log_file );
		$this->reset_state();
	}

	protected function tearDown(): void {
		ini_set( 'error_log', (string) $this->previous_log );

		if ( $this->log_file && file_exists( $this->log_file ) ) {
			unlink( $this->log_file );
		}

		$_SERVER = $this->server_backup;
		$this->reset_state();
	}

	private function reset_state(): void {
		foreach ( self::ENV_KEYS as $key ) {
			putenv( $key );
			unset( $_ENV[ $key ] );
		}

		$GLOBALS['wpdb']->reset();
		$GLOBALS['__wp_options']            = [];
		$GLOBALS['__wp_option_rows']        = [];
		$GLOBALS['__wp_site_options']       = [];
		$GLOBALS['__wp_notoptions']         = [];
		$GLOBALS['__wp_option_names_read']  = [];
		$GLOBALS['__wp_is_multisite']       = false;
		$GLOBALS['__wp_current_blog']       = 1;
		$GLOBALS['__wp_filters']            = [];
		$GLOBALS['__wp_write_calls']        = [];
		$GLOBALS['__wp_object_cache']       = [];
		$GLOBALS['__wp_cache_gets']         = [];
		$GLOBALS['__wp_cache_incrs']        = [];
		$GLOBALS['__wp_cache_decrs']        = [];
		$GLOBALS['__vip_env']               = [];
		$GLOBALS['__saml_instance']         = false;
		$GLOBALS['__wp_cli_output']         = [];
		$GLOBALS['__wp_cli_confirm_answer'] = true;
		$GLOBALS['__wp_transients']         = [];
		$GLOBALS['__wp_site_transients']    = [];
		$GLOBALS['__wp_cookies_set']        = [];
		$GLOBALS['__wp_redirects']          = [];
		$GLOBALS['__wp_current_user_id']    = 0;
		$GLOBALS['__wp_sessions']           = [];
		$GLOBALS['__wp_users']              = [];
		$GLOBALS['__wp_user_meta']          = [];
		$GLOBALS['__wp_removed_actions']    = [];
		$GLOBALS['__saml_redirect_url']     = 'https://sp.example.com/wp-admin/';
		$_COOKIE                            = [];
		$_GET                               = [];
		$_POST                              = [];
		$_REQUEST                           = [];

		if ( function_exists( 'WPVIP\\SSO\\SpKey\\generation_attempts' ) ) {
			SpKey\generation_attempts( false, true );
		}

		if ( function_exists( 'WPVIP\\SSO\\SpKey\\managed_encryption_key_fingerprint' ) ) {
			SpKey\managed_encryption_key_fingerprint( '' );
		}

		unset( $GLOBALS['__wp_salt'], $GLOBALS['wp_query'] );
	}

	// ---- fixtures ----

	private static function keypair( string $cn ): array {
		$pkey = openssl_pkey_new( [ 'private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA ] );
		$x509 = openssl_csr_sign( openssl_csr_new( [ 'CN' => $cn ], $pkey ), null, $pkey, 365 );
		openssl_x509_export( $x509, $cert );
		openssl_pkey_export( $pkey, $key );

		return [ $key, $cert ];
	}

	private static function pem( string $body ): string {
		return "-----BEGIN CERTIFICATE-----\n" . chunk_split( $body, 64, "\n" ) . "-----END CERTIFICATE-----\n";
	}

	private static function in_request( string $sso ): void {
		$GLOBALS['wp_query'] = (object) [ 'query_vars' => [ 'sso' => $sso ] ];
	}

	private function log(): string {
		return (string) file_get_contents( $this->log_file );
	}

	/**
	 * Both managed keypairs in this test's store: generated for real the first
	 * time (as the first metadata request makes them), the same records after.
	 *
	 * @return array{encryption: array, signing: array}
	 */
	private function install_keys( bool $signing = true ): array {
		if ( [] === self::$records ) {
			$encryption = SpKey\ensure( time() );
			$signed     = SpKey\ensure( time(), SpKey\USE_SIGNING );

			$this->assertSame( 'ok', $encryption['state'] );
			$this->assertSame( 'ok', $signed['state'] );

			self::$records = [
				'encryption' => $encryption['record'],
				'signing'    => $signed['record'],
			];
		} else {
			Store\sp_keypair_add( self::$records['encryption'] );
		}

		// The first call generated both keys for real: without a signing key
		// asked for, drop it, so the result does not depend on test order.
		if ( ! $signing ) {
			delete_option( Store\sp_key_option( 'signing' ) );
		}

		if ( $signing && null === Store\sp_keypair_read( true, 'signing' ) ) {
			Store\sp_keypair_add( self::$records['signing'], 'signing' );
		}

		return self::$records;
	}

	private static function config( array $security = [] ): array {
		return [
			'strict'   => true,
			'debug'    => false,
			'sp'       => [
				'entityId'                 => 'https://sp.example.com/',
				'assertionConsumerService' => [ 'url' => 'https://sp.example.com/sso/verify/' ],
				'singleLogoutService'      => [ 'url' => self::SLS ],
			],
			'idp'      => [
				'entityId'            => self::IDP,
				'singleSignOnService' => [ 'url' => self::IDP . '/sso' ],
				'singleLogoutService' => [ 'url' => self::IDP . '/slo' ],
				'x509cert'            => self::$idp[1],
			],
			'security' => array_merge( [ 'wantXMLValidation' => true ], $security ),
		];
	}

	/** An Auth built from settings as finalize() leaves them for the request in $sso. */
	private static function auth_in( string $sso, array $config = [] ): \OneLogin\Saml2\Auth {
		self::in_request( $sso );

		return new \OneLogin\Saml2\Auth( SpKey\apply_to_config( [] === $config ? self::config() : $config, time() ) );
	}

	/** Whether a Redirect-binding URL's detached signature verifies with a certificate. */
	private static function detached_signature_verifies( string $url, string $cert_pem ): bool {
		$query = (string) parse_url( $url, PHP_URL_QUERY );
		$at    = strpos( $query, '&Signature=' );

		if ( false === $at ) {
			return false;
		}

		parse_str( $query, $parameters );

		return 1 === openssl_verify( substr( $query, 0, $at ), base64_decode( $parameters['Signature'] ), $cert_pem, OPENSSL_ALGO_SHA256 );
	}

	private static function query_of( string $url ): array {
		parse_str( (string) parse_url( $url, PHP_URL_QUERY ), $parameters );

		return $parameters;
	}

	private function served(): DOMXPath {
		$xml = sp_metadata_response( (object) [ 'query_vars' => [ 'sso' => 'metadata' ] ] );

		$this->assertIsString( $xml );

		$dom = new DOMDocument();
		$this->assertTrue( $dom->loadXML( $xml, LIBXML_NONET ) );

		$xpath = new DOMXPath( $dom );
		$xpath->registerNamespace( 'md', self::MD );
		$xpath->registerNamespace( 'ds', self::DS );

		return $xpath;
	}

	/** @return string[] Certificate bodies of the KeyDescriptors of a use. */
	private static function certs_for( DOMXPath $xpath, string $use ): array {
		$out = [];

		foreach ( $xpath->query( '//md:KeyDescriptor[@use="' . $use . '"]/ds:KeyInfo/ds:X509Data/ds:X509Certificate' ) as $node ) {
			$out[] = preg_replace( '/\s+/', '', $node->textContent );
		}

		return $out;
	}

	private static function logout_request( string $id ): string {
		return '<samlp:LogoutRequest ' . self::NS . ' ID="' . $id . '" Version="2.0" IssueInstant="' . gmdate( 'Y-m-d\TH:i:s\Z' ) . '" Destination="' . self::SLS . '">'
			. '<saml:Issuer>' . self::IDP . '</saml:Issuer>'
			. '<saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">' . self::JANE . '</saml:NameID>'
			. '</samlp:LogoutRequest>';
	}

	private function seed_jane(): void {
		$GLOBALS['__wp_users'][ self::JANE ] = new WP_User( 5, self::JANE );
		$GLOBALS['__wp_sessions'][5]         = [ 'tok-a' => [ 'vip_saml' => true ] ];
	}

	private function server( string $method, string $query = '' ): void {
		$_SERVER = array_merge(
			$this->server_backup,
			[
				'REQUEST_METHOD' => $method,
				'HTTP_HOST'      => 'sp.example.com',
				'HTTPS'          => 'on',
				'SERVER_PORT'    => 443,
				'REQUEST_URI'    => '/sso/sls' . ( '' === $query ? '' : '?' . $query ),
				'QUERY_STRING'   => $query,
				'REMOTE_ADDR'    => '192.0.2.10',
			]
		);
	}

	/** A sign-in start through the real start path; the redirect it sends. */
	private function start_sign_in( \OneLogin\Saml2\Auth $auth ): string {
		$GLOBALS['__saml_instance'] = $auth;
		$_SERVER['REMOTE_ADDR']     = '192.0.2.10';

		try {
			start_bound_sign_in( 'https://sp.example.com/wp-admin/' );
		} catch ( RuntimeException $e ) {
			$this->assertStringStartsWith( 'redirect:', $e->getMessage() );

			return substr( $e->getMessage(), strlen( 'redirect:' ) );
		}

		$this->fail( 'the start did not redirect' );
	}

	private function sp_key( array $args, array $assoc = [] ): array {
		$GLOBALS['__wp_cli_output'] = [];
		$error                      = '';

		try {
			( new SpSigningKeyCliCommand() )->sp_key( $args, $assoc );
		} catch ( WP_CLI_Recorder_Exit $e ) {
			$error = $e->getMessage();
		}

		return [
			'out'   => $GLOBALS['__wp_cli_output'],
			'error' => $error,
			'text'  => (string) json_encode( $GLOBALS['__wp_cli_output'] ),
		];
	}

	// ---- storage: a second keypair, its own record and seal ----

	public function test_a_separate_signing_keypair_is_stored_sealed_in_its_own_option(): void {
		$keys = $this->install_keys();

		$signing = Store\sp_keypair_read( true, 'signing' );

		$this->assertSame( 'vip_sso_sp_signing_keypair', Store\SP_SIGNING_KEYPAIR_OPTION );
		$this->assertSame( $keys['signing']['cert'], $signing['cert'] );
		$this->assertNotSame( $keys['encryption']['cert'], $signing['cert'], 'no key does both jobs' );
		$this->assertFalse( $GLOBALS['__wp_option_rows'][1]['vip_sso_sp_signing_keypair']['autoload'] ?? true, 'not autoloaded' );
		$this->assertStringNotContainsString( 'PRIVATE KEY', json_encode( $GLOBALS['__wp_option_rows'] ), 'no plaintext key at rest' );

		$x509 = openssl_x509_parse( self::pem( $signing['cert'] ) );
		$this->assertSame( 'VIP SSO SP signing', $x509['subject']['CN'] );
		$this->assertSame( 3072, openssl_pkey_get_details( openssl_pkey_get_public( self::pem( $signing['cert'] ) ) )['bits'] );
	}

	public function test_each_key_is_sealed_under_its_own_label_so_a_moved_key_does_not_open(): void {
		$keys = $this->install_keys();

		$this->assertNotSame( SpKey\SEAL_LABEL, SpKey\SIGNING_SEAL_LABEL );
		$this->assertNotSame( '', SpKey\unseal( $keys['signing'], SpKey\USE_SIGNING ) );
		$this->assertNotSame( '', SpKey\unseal( $keys['encryption'] ) );

		// Each sealed entry moved into the other record: it never opens there.
		$this->assertSame( '', SpKey\unseal( $keys['signing'] ), 'the signing key does not open as the encryption key' );
		$this->assertSame( '', SpKey\unseal( $keys['encryption'], SpKey\USE_SIGNING ), 'the encryption key does not open as the signing key' );

		Store\sp_keypair_replace( array_merge( [ 'v' => SpKey\RECORD_VERSION ], array_intersect_key( $keys['signing'], array_flip( [ 'cert', 'sealed_key', 'created' ] ) ) ) );
		self::in_request( 'verify' );
		$config = SpKey\apply_to_config( [ 'sp' => [] ], time() );

		$this->assertArrayNotHasKey( 'privateKey', $config['sp'], 'a signing row copied over the encryption row decrypts nothing' );
	}

	// ---- when it is made ----

	public function test_the_first_metadata_request_makes_both_keys_and_nothing_else_does(): void {
		$GLOBALS['__saml_instance'] = new \OneLogin\Saml2\Auth( self::config() );

		finalize( [] );
		\WPVIP\SSO\SpSigningKey\sign_with( $GLOBALS['__saml_instance'] );
		self::in_request( 'sls' );
		SpKey\apply_to_config( self::config(), time() );
		\WPVIP\SSO\SpSigningKey\sign_with( new \OneLogin\Saml2\Auth( self::config() ) );

		$this->assertNull( Store\sp_keypair_read( true, 'signing' ), 'a config build, a sign-in start and a logout make nothing' );
		$this->assertSame( 0, SpKey\generation_attempts( false, false, SpKey\USE_SIGNING ) );

		$GLOBALS['__saml_instance'] = false;
		$this->served();

		$this->assertSame( 1, SpKey\generation_attempts( false, false, SpKey\USE_SIGNING ) );
		$this->assertSame( 'ok', SpKey\load( true, SpKey\USE_SIGNING )['state'] );
		$this->assertStringContainsString( '"event":"sp_signing_key_created","scope":"site"', $this->log() );
		$this->assertFalse( Store\sp_keypair_generation_marker( 'signing' ), 'the marker is cleared after a good generation' );
	}

	// ---- SP metadata ----

	public function test_the_metadata_publishes_the_signing_key_for_signing_only_and_says_requests_are_signed(): void {
		$keys  = $this->install_keys();
		$xpath = $this->served();
		$sp    = $xpath->query( '//md:SPSSODescriptor' )->item( 0 );

		$this->assertSame( [ $keys['signing']['cert'] ], self::certs_for( $xpath, 'signing' ) );
		$this->assertSame( [ $keys['encryption']['cert'] ], self::certs_for( $xpath, 'encryption' ) );
		$this->assertSame( 'true', $sp->getAttribute( 'AuthnRequestsSigned' ) );
		$this->assertSame( 0, $xpath->query( '//md:KeyDescriptor[@use="signing"]/md:EncryptionMethod' )->length, 'the signing key is offered for no encryption' );
		$this->assertNotInstanceOf( WP_Error::class, \WPVIP\SSO\Config\sp_only_metadata(), 'php-saml validated the document against the schema' );

		$xml = $xpath->document->saveXML();
		$this->assertStringNotContainsString( 'PRIVATE KEY', $xml );
		$this->assertStringNotContainsString( $keys['signing']['sealed_key'], $xml );
	}

	public function test_during_a_signing_rotation_both_certificates_are_published_new_first(): void {
		$keys = $this->install_keys();
		$now  = time();

		$this->assertSame( [ 'ok' => true, 'reason' => 'rotated' ], SpKey\rotate( 7, $now, SpKey\USE_SIGNING ) );

		$record = Store\sp_keypair_read( true, 'signing' );
		$xpath  = $this->served();

		$this->assertSame( [ $record['cert'], $keys['signing']['cert'] ], self::certs_for( $xpath, 'signing' ) );
		$this->assertSame( $keys['encryption']['cert'], Store\sp_keypair_read( true )['cert'], 'the encryption keypair is not touched' );
		$this->assertStringContainsString( '"event":"sp_signing_key_rotated","scope":"site","overlap_days":7', $this->log() );
		$this->assertSame( [ $record['cert'] ], SpKey\published_certs( $record, $now + 7 * 86400 ), 'the old one is gone when the window ends' );
	}

	// ---- what it signs ----

	public function test_a_sign_in_request_is_signed_with_the_signing_key_rsa_sha256_and_never_the_encryption_key(): void {
		$keys = $this->install_keys();
		$url  = $this->start_sign_in( new \OneLogin\Saml2\Auth( self::config() ) );

		$this->assertStringStartsWith( self::IDP . '/sso?SAMLRequest=', $url );
		$this->assertSame( self::RSA256, self::query_of( $url )['SigAlg'] );
		$this->assertTrue( self::detached_signature_verifies( $url, self::pem( $keys['signing']['cert'] ) ), 'signed by the published signing certificate' );
		$this->assertFalse( self::detached_signature_verifies( $url, self::pem( $keys['encryption']['cert'] ) ), 'not by the encryption key' );
	}

	public function test_a_filter_that_chose_sha1_still_gets_rsa_sha256(): void {
		$keys = $this->install_keys();
		$auth = new \OneLogin\Saml2\Auth( self::config( [ 'signatureAlgorithm' => XMLSecurityKey::RSA_SHA1, 'digestAlgorithm' => 'http://www.w3.org/2000/09/xmldsig#sha1' ] ) );

		$this->assertTrue( \WPVIP\SSO\SpSigningKey\sign_with( $auth ) );
		$this->assertSame( self::RSA256, $auth->getSettings()->getSecurityData()['signatureAlgorithm'] );
		$this->assertSame( 'http://www.w3.org/2001/04/xmlenc#sha256', $auth->getSettings()->getSecurityData()['digestAlgorithm'] );

		$url = (string) $auth->login( 'https://sp.example.com/', [], false, false, true );

		$this->assertSame( self::RSA256, self::query_of( $url )['SigAlg'] );
		$this->assertTrue( self::detached_signature_verifies( $url, self::pem( $keys['signing']['cert'] ) ) );
	}

	public function test_an_sp_initiated_logout_request_is_signed_with_the_signing_key(): void {
		$keys                       = $this->install_keys();
		$GLOBALS['__saml_instance'] = new \OneLogin\Saml2\Auth( self::config() );

		$url = (string) idp_logout_url( [ 'vip_saml' => true, 'vip_saml_name_id' => self::JANE, 'vip_saml_name_id_format' => '', 'vip_saml_session_index' => '' ], 5 );

		$this->assertStringStartsWith( self::IDP . '/slo?SAMLRequest=', $url );
		$this->assertSame( self::RSA256, self::query_of( $url )['SigAlg'] );
		$this->assertTrue( self::detached_signature_verifies( $url, self::pem( $keys['signing']['cert'] ) ) );
	}

	public function test_on_sls_the_redirect_logout_response_is_signed_with_the_signing_key_after_the_name_id_is_read(): void {
		$keys = $this->install_keys();
		$this->seed_jane();

		$signed = 'SAMLRequest=' . rawurlencode( base64_encode( gzdeflate( self::logout_request( '_redirect-req' ) ) ) ) . '&SigAlg=' . rawurlencode( self::RSA256 );
		openssl_sign( $signed, $signature, self::$idp[0], OPENSSL_ALGO_SHA256 );
		$query = $signed . '&Signature=' . rawurlencode( base64_encode( $signature ) );

		parse_str( $query, $_GET );
		$_REQUEST = $_GET;
		$this->server( 'GET', $query );

		$auth = self::auth_in( 'sls' );

		$this->assertTrue( SpKey\is_managed_encryption_key( (string) $auth->getSettings()->getSPkey() ), 'the managed encryption key is in the settings to decrypt' );

		$url = '';

		try {
			action_sls_redirect( $auth );
		} catch ( RuntimeException $e ) {
			$url = substr( $e->getMessage(), strlen( 'redirect:' ) );
		}

		$this->assertStringStartsWith( self::IDP . '/slo?SAMLResponse=', $url, $this->log() );
		$this->assertSame( [], $GLOBALS['__wp_sessions'][5], 'the named sessions ended' );
		$this->assertSame( self::RSA256, self::query_of( $url )['SigAlg'] );
		$this->assertTrue( self::detached_signature_verifies( $url, self::pem( $keys['signing']['cert'] ) ), 'signed by the signing key' );
		$this->assertFalse( self::detached_signature_verifies( $url, self::pem( $keys['encryption']['cert'] ) ) );
		$this->assertFalse( SpKey\is_managed_encryption_key( (string) $auth->getSettings()->getSPkey() ), 'the signing key replaced the encryption key' );
	}

	public function test_on_sls_the_post_logout_answer_is_signed_with_the_signing_key_by_redirect_and_by_form(): void {
		$keys = $this->install_keys();

		foreach ( [ 'redirect' => null, 'form' => \OneLogin\Saml2\Constants::BINDING_HTTP_POST ] as $label => $binding ) {
			$this->seed_jane();
			$config = self::config( [ 'wantMessagesSigned' => true ] );

			if ( null !== $binding ) {
				$config['idp']['singleLogoutService']['binding'] = $binding;
			}

			$body = 'SAMLRequest=' . rawurlencode( base64_encode( \OneLogin\Saml2\Utils::addSign( self::logout_request( '_post-' . $label ), self::$idp[0], self::$idp[1] ) ) );
			parse_str( $body, $_POST );
			$_REQUEST = $_POST;
			$this->server( 'POST' );

			$outcome = process_post_logout( self::auth_in( 'sls', $config ), $body );

			if ( null === $binding ) {
				$this->assertSame( 'redirect', $outcome['action'] ?? null, $label . ' ' . $this->log() );
				$this->assertSame( self::RSA256, self::query_of( $outcome['url'] )['SigAlg'] );
				$this->assertTrue( self::detached_signature_verifies( $outcome['url'], self::pem( $keys['signing']['cert'] ) ), $label );
				$this->assertFalse( self::detached_signature_verifies( $outcome['url'], self::pem( $keys['encryption']['cert'] ) ), $label );
				continue;
			}

			$this->assertSame( 'post', $outcome['action'] ?? null, $label . ' ' . $this->log() );
			$dom = new DOMDocument();
			$dom->loadXML( base64_decode( $outcome['fields']['SAMLResponse'] ) );
			$this->assertSame( self::RSA256, $dom->getElementsByTagNameNS( self::DS, 'SignatureMethod' )->item( 0 )->getAttribute( 'Algorithm' ) );
			$this->assertTrue( \OneLogin\Saml2\Utils::validateSign( $dom, self::pem( $keys['signing']['cert'] ), null, 'sha1', '/samlp:LogoutResponse/ds:Signature' ), $label . ': enveloped signature by the signing key' );
		}
	}

	public function test_on_sls_the_soap_logout_answer_is_signed_with_the_signing_key(): void {
		$keys = $this->install_keys();
		$this->seed_jane();
		$this->server( 'POST' );

		$xml      = '<samlp:LogoutRequest ' . self::NS . ' ID="_soap-req" Version="2.0" IssueInstant="' . gmdate( 'Y-m-d\TH:i:s\Z' ) . '"><saml:Issuer>' . self::IDP . '</saml:Issuer><saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">' . self::JANE . '</saml:NameID></samlp:LogoutRequest>';
		$signed   = preg_replace( '/^<\?xml[^>]*>\s*/', '', \OneLogin\Saml2\Utils::addSign( $xml, self::$idp[0], self::$idp[1] ) );
		$settings = self::auth_in( 'sls' )->getSettings();
		$auth     = new class( $settings ) {
			public function __construct( private $settings ) {}
			public function getSettings() {
				return $this->settings;
			}
		};

		[ $status, $body ] = process_soap_logout( $auth, soap_envelope( $signed ) );

		$this->assertSame( 200, $status, $body . $this->log() );

		$soap = new DOMDocument();
		$soap->loadXML( $body );
		$answer = new DOMDocument();
		$answer->appendChild( $answer->importNode( $soap->getElementsByTagNameNS( 'urn:oasis:names:tc:SAML:2.0:protocol', 'LogoutResponse' )->item( 0 ), true ) );

		$this->assertSame( self::RSA256, $answer->getElementsByTagNameNS( self::DS, 'SignatureMethod' )->item( 0 )->getAttribute( 'Algorithm' ) );
		$this->assertTrue( \OneLogin\Saml2\Utils::validateSign( $answer, self::pem( $keys['signing']['cert'] ), null, 'sha1', '/samlp:LogoutResponse/ds:Signature' ) );
		$this->assertFalse( @\OneLogin\Saml2\Utils::validateSign( $answer, self::pem( $keys['encryption']['cert'] ), null, 'sha1', '/samlp:LogoutResponse/ds:Signature' ) ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
	}

	// ---- the encryption key never signs (V-I1), the signing key never decrypts ----

	public function test_a_late_filter_cannot_make_the_encryption_key_sign(): void {
		$this->install_keys( false );
		self::in_request( 'sls' );

		$built = finalize( self::config() );
		$this->assertTrue( SpKey\is_managed_encryption_key( (string) $built['sp']['privateKey'] ) );

		// A wpsimplesaml_config callback above priority 20: signing on, a certificate beside the key.
		$late                                     = $built;
		$late['security']['logoutResponseSigned'] = true;
		$late['security']['logoutRequestSigned']  = true;
		$late['security']['authnRequestsSigned']  = true;
		$late['security']['signMetadata']         = true;
		$late['sp']['x509cert']                   = self::$operator[1];

		$final = observe_final( $late );

		$this->assertFalse( $final['security']['logoutResponseSigned'] );
		$this->assertFalse( $final['security']['logoutRequestSigned'] );
		$this->assertFalse( $final['security']['authnRequestsSigned'] );
		$this->assertFalse( $final['security']['signMetadata'] );
		$this->assertArrayNotHasKey( 'x509cert', $final['sp'], 'no certificate beside the encryption key, so the SOAP answer cannot sign with it' );
		$this->assertTrue( SpKey\is_managed_encryption_key( (string) $final['sp']['privateKey'] ), 'it still decrypts' );

		// An operator's own key from a late filter is not touched.
		$operator                             = self::config( [ 'logoutResponseSigned' => true ] );
		$operator['sp']['x509cert']           = self::$operator[1];
		$operator['sp']['privateKey']         = self::$operator[0];
		$this->assertSame( $operator, SpKey\keep_decrypt_only( $operator ) );
	}

	public function test_signing_never_falls_back_to_the_encryption_key_when_the_signing_key_does_not_open(): void {
		$this->install_keys();

		$GLOBALS['__wp_salt']['auth'] = 'the-salts-were-rotated-' . str_repeat( 'q', 40 );

		// The encryption key does not open either here; with the salts back it does, and the signing row is altered.
		unset( $GLOBALS['__wp_salt'] );
		$row               = Store\sp_keypair_read( true, 'signing' );
		$row['sealed_key'] = base64_encode( str_repeat( "\0", 80 ) );
		Store\sp_keypair_replace( $row, 'signing' );

		$auth = self::auth_in( 'sls' );
		$this->assertTrue( SpKey\is_managed_encryption_key( (string) $auth->getSettings()->getSPkey() ) );

		$this->assertFalse( \WPVIP\SSO\SpSigningKey\sign_with( $auth ) );

		$settings = $auth->getSettings();
		$security = $settings->getSecurityData();

		$this->assertFalse( $security['logoutResponseSigned'] );
		$this->assertFalse( $security['authnRequestsSigned'] );
		$this->assertFalse( $security['logoutRequestSigned'] );
		$this->assertSame( '', (string) $settings->getSPcert(), 'no certificate beside the encryption key: nothing can sign with it' );
		$this->assertStringContainsString( '"event":"sp_signing_key_unavailable","reason":"unseal_failed"', $this->log() );
		$this->assertStringNotContainsString( 'PRIVATE KEY', $this->log() );
	}

	public function test_the_signing_module_never_decrypts_and_touches_only_the_signing_record(): void {
		$code = (string) file_get_contents( dirname( __DIR__ ) . '/src/sp-signing-key.php' );
		$code = (string) preg_replace( '#/\*.*?\*/|//[^\n]*#s', '', $code );

		$this->assertDoesNotMatchRegularExpression( '/decrypt|XMLSecEnc|openssl_private_decrypt|openssl_open|getNameId|EncryptedAssertion/i', $code, 'the signing module never decrypts' );
		$this->assertDoesNotMatchRegularExpression( '/\b(get|add|update|delete)_(site_)?option\s*\(|\$wpdb|set_transient/', $code, 'storage goes through SpKey and the store' );

		preg_match_all( '/SpKey\\\\(load|unseal|ensure|rotate|delete_keypair|audit_unavailable)\(([^;]*)\)/', $code, $calls, PREG_SET_ORDER );
		$this->assertNotEmpty( $calls );

		foreach ( $calls as $call ) {
			$this->assertStringContainsString( 'SpKey\\USE_SIGNING', $call[2], 'every storage call names the signing record: ' . $call[0] );
		}

		// And the encryption module still signs nothing and never sets a certificate (0.15.0's guard, kept).
		$key_module = (string) file_get_contents( dirname( __DIR__ ) . '/src/sp-key.php' );
		$this->assertDoesNotMatchRegularExpression( '/openssl_sign|addSign|buildMessageSignature|XMLSecurityDSig/', $key_module );
	}

	public function test_on_sls_the_signing_key_is_handed_over_only_after_the_name_id_is_read(): void {
		$code = (string) file_get_contents( dirname( __DIR__ ) . '/src/security.php' );

		// Redirect: inside the processSLO() callback, after end_sessions_named_in().
		$this->assertMatchesRegularExpression( '/end_sessions_named_in\( \$auth \);.*?SpSigningKey\\\\sign_with\( \$auth \);.*?\},\s*true\s*\);/s', $code );
		// POST: after the front-channel session ending, before the answer is built.
		$this->assertMatchesRegularExpression( '/end_sessions_named_in_front_channel_request\( \$xml, \$auth \);\s*(\/\/[^\n]*\n\s*)*\\\\WPVIP\\\\SSO\\\\SpSigningKey\\\\sign_with\( \$auth \);\s*return post_logout_answer\(/', $code );
		// SOAP: after end_sessions_named_in_request(), before the LogoutResponse.
		$this->assertMatchesRegularExpression( '/end_sessions_named_in_request\( \$request->getXML\(\).*?SpSigningKey\\\\sign_settings\( \$settings \);\s*\$response = new \\\\OneLogin\\\\Saml2\\\\LogoutResponse/s', $code );
	}

	// ---- an operator keypair always wins ----

	public function test_an_env_operator_keypair_wins_the_managed_signing_key_is_not_made_published_or_used(): void {
		putenv( 'VIP_SAML_SP_CERT=' . self::$operator[1] );
		putenv( 'VIP_SAML_SP_KEY=' . self::$operator[0] );

		$xpath = $this->served();

		$this->assertNull( Store\sp_keypair_read( true, 'signing' ), 'not made' );
		$this->assertSame( 0, SpKey\generation_attempts( false, false, SpKey\USE_SIGNING ) );
		$this->assertSame( [ preg_replace( '/-----[A-Z ]+-----|\s+/', '', self::$operator[1] ) ], self::certs_for( $xpath, 'signing' ), 'only the operator certificate' );

		$config                       = self::config( [ 'authnRequestsSigned' => true ] );
		$config['sp']['x509cert']     = self::$operator[1];
		$config['sp']['privateKey']   = self::$operator[0];
		$auth                         = new \OneLogin\Saml2\Auth( $config );
		$this->install_keys();

		$this->assertFalse( \WPVIP\SSO\SpSigningKey\sign_with( $auth ), 'the operator keypair signs, as before' );

		$url = (string) $auth->login( 'https://sp.example.com/', [], false, false, true );
		$this->assertTrue( self::detached_signature_verifies( $url, self::$operator[1] ) );
		$this->assertSame( 'env', SpKey\inspect( null, time(), SpKey\USE_SIGNING )['source'] );
	}

	public function test_a_filter_keypair_wins_too(): void {
		$keys                       = $this->install_keys();
		$config                     = self::config( [ 'authnRequestsSigned' => true ] );
		$config['sp']['x509cert']   = self::$operator[1];
		$config['sp']['privateKey'] = self::$operator[0];
		$auth                       = new \OneLogin\Saml2\Auth( $config );

		$this->assertFalse( \WPVIP\SSO\SpSigningKey\sign_with( $auth ) );

		$url = (string) $auth->login( 'https://sp.example.com/', [], false, false, true );
		$this->assertTrue( self::detached_signature_verifies( $url, self::$operator[1] ) );
		$this->assertFalse( self::detached_signature_verifies( $url, self::pem( $keys['signing']['cert'] ) ) );
		$this->assertSame( 'filter', SpKey\inspect( $config, time(), SpKey\USE_SIGNING )['source'] );
	}

	// ---- VIP_SAML_SIGN_REQUESTS false ----

	public function test_with_request_signing_off_nothing_is_signed_and_no_signing_key_is_made_or_published(): void {
		putenv( 'VIP_SAML_SIGN_REQUESTS=false' );

		$xpath = $this->served();

		$this->assertSame( [], self::certs_for( $xpath, 'signing' ) );
		$this->assertNotSame( 'true', $xpath->query( '//md:SPSSODescriptor' )->item( 0 )->getAttribute( 'AuthnRequestsSigned' ) );
		$this->assertNull( Store\sp_keypair_read( true, 'signing' ), 'not made' );
		$this->assertSame( 'ok', SpKey\load( true )['state'], 'the encryption key is made as before' );

		Store\sp_keypair_add( $this->install_keys()['signing'], 'signing' );
		$url = $this->start_sign_in( new \OneLogin\Saml2\Auth( self::config() ) );

		$this->assertArrayNotHasKey( 'Signature', self::query_of( $url ), 'an existing signing key is not used either' );
		$this->assertArrayNotHasKey( 'SigAlg', self::query_of( $url ) );
		$this->assertSame( 'disabled', SpKey\inspect( null, time(), SpKey\USE_SIGNING )['source'] );

		$run = $this->sp_key( [ 'rotate' ], [ 'use' => 'signing', 'yes' => true ] );
		$this->assertStringContainsString( 'VIP_SAML_SIGN_REQUESTS is false', $run['error'] );
	}

	// ---- a key that cannot be used ----

	public function test_after_a_salt_change_requests_go_out_unsigned_preflight_fails_and_the_metadata_stops_claiming_signatures(): void {
		$this->install_keys();
		$GLOBALS['__wp_salt']['auth'] = 'the-salts-were-rotated-' . str_repeat( 'q', 40 );

		$url = $this->start_sign_in( new \OneLogin\Saml2\Auth( self::config() ) );

		$this->assertArrayNotHasKey( 'Signature', self::query_of( $url ), 'unsigned, never signed with another key' );
		$this->assertStringContainsString( '"event":"sp_signing_key_unavailable","reason":"unseal_failed"', $this->log() );

		$check = \WPVIP\SSO\Preflight\check_sp_keypair( [], time(), 30 );

		$this->assertSame( 'fail', $check['status'] );
		$this->assertSame( 'cannot_be_opened', $check['detail']['sp_signing_key']['reason'] );
		$this->assertStringContainsString( 'wp vip-sso sp-key rotate --use=signing', $check['message'] );
		$this->assertStringContainsString( 'nothing is ever signed with the encryption key', $check['message'] );

		$GLOBALS['__saml_instance'] = false;
		$xpath                      = $this->served();
		$this->assertSame( [], self::certs_for( $xpath, 'signing' ) );
		$this->assertNotSame( 'true', $xpath->query( '//md:SPSSODescriptor' )->item( 0 )->getAttribute( 'AuthnRequestsSigned' ) );
	}

	public function test_a_signing_certificate_that_is_also_an_encryption_certificate_is_never_used_or_published(): void {
		$keys = $this->install_keys( false );

		// An altered row: the encryption record copied into the signing option.
		Store\sp_keypair_add( $keys['encryption'], 'signing' );

		$auth = new \OneLogin\Saml2\Auth( self::config() );

		$this->assertFalse( \WPVIP\SSO\SpSigningKey\sign_with( $auth ) );
		$this->assertNull( \WPVIP\SSO\SpSigningKey\pair() );
		$this->assertStringContainsString( '"event":"sp_signing_key_unavailable","reason":"shared_certificate"', $this->log() );

		$xpath = $this->served();
		$this->assertSame( [], self::certs_for( $xpath, 'signing' ), 'no certificate in both roles' );
		$this->assertSame( [ $keys['encryption']['cert'] ], self::certs_for( $xpath, 'encryption' ) );
	}

	public function test_an_idp_that_ignores_request_signatures_still_gets_a_valid_request(): void {
		$this->install_keys();
		$url = $this->start_sign_in( new \OneLogin\Saml2\Auth( self::config() ) );

		// The request itself is unchanged by the signature: the same AuthnRequest an unsigned start sends.
		$request = gzinflate( base64_decode( self::query_of( $url )['SAMLRequest'] ) );
		$dom     = new DOMDocument();

		$this->assertTrue( $dom->loadXML( $request ) );
		$this->assertSame( 'AuthnRequest', $dom->documentElement->localName );
		$this->assertSame( 0, $dom->getElementsByTagNameNS( self::DS, 'Signature' )->length, 'a detached signature: nothing in the XML for an IdP to choke on' );
		$this->assertSame( 'https://sp.example.com/wp-admin/', self::query_of( $url )['RelayState'] );
	}

	// ---- request reuse ----

	public function test_the_reuse_context_names_the_signing_mode_the_same_on_the_start_and_on_verify_without_a_read(): void {
		$this->install_keys();

		$start = new \OneLogin\Saml2\Auth( self::config() );
		\WPVIP\SSO\SpSigningKey\sign_with( $start );
		$at_start = sign_in_reuse_context( $start );

		$GLOBALS['__wp_option_names_read'] = [];
		$verify                            = self::auth_in( 'verify' );
		$reads                             = count( $GLOBALS['__wp_option_names_read'] );
		$at_verify                         = sign_in_reuse_context( $verify );

		$this->assertSame( $reads, count( $GLOBALS['__wp_option_names_read'] ), 'the context reads no option on verify (cookie-bound verify reads nothing before its claim)' );
		$this->assertStringContainsString( "\nsigned " . self::RSA256 . "\n", $at_start );
		$this->assertSame( $at_start, $at_verify, 'a request signed at the start is the one verify expects' );

		putenv( 'VIP_SAML_SIGN_REQUESTS=false' );
		$off = sign_in_reuse_context( new \OneLogin\Saml2\Auth( self::config() ) );

		$this->assertStringContainsString( "\nunsigned\n", $off );
		$this->assertNotSame( $at_start, $off, 'turning signing off never reuses a signed request' );
	}

	// ---- the CLI ----

	public function test_the_command_shows_both_keys_and_rotates_and_deletes_the_signing_key_with_use(): void {
		$keys = $this->install_keys();

		$rows = array_column( $this->sp_key( [ 'status' ] )['out'][0][2], 'value', 'key' );

		$this->assertSame( 'managed', $rows['source'] );
		$this->assertSame( SpKey\fingerprint( $keys['encryption']['cert'] ), $rows['fingerprint_sha256'] );
		$this->assertSame( 'managed', $rows['signing_source'] );
		$this->assertSame( 'ok', $rows['signing_state'] );
		$this->assertSame( SpKey\fingerprint( $keys['signing']['cert'] ), $rows['signing_fingerprint_sha256'] );

		$rotate = $this->sp_key( [ 'rotate' ], [ 'use' => 'signing', 'yes' => true, 'overlap-days' => '5' ] );

		$this->assertSame( '', $rotate['error'] );
		$this->assertStringContainsString( 'SP signing keypair', $rotate['out'][1][1] );
		$this->assertSame( $keys['signing']['cert'], Store\sp_keypair_read( true, 'signing' )['previous']['cert'] );
		$this->assertSame( $keys['encryption']['cert'], Store\sp_keypair_read( true )['cert'], 'the encryption keypair is not touched' );
		$this->assertArrayNotHasKey( 'previous', Store\sp_keypair_read( true ) );
		$this->assertStringNotContainsString( 'PRIVATE KEY', $rotate['text'] );

		$json = json_decode( $this->sp_key( [ 'status' ], [ 'format' => 'json' ] )['out'][0][1], true );
		$this->assertSame( SpKey\fingerprint( $keys['signing']['cert'] ), $json['signing_previous_fingerprint_sha256'] );

		$this->assertStringContainsString( 'Invalid --use', $this->sp_key( [ 'rotate' ], [ 'use' => 'both', 'yes' => true ] )['error'] );

		$delete = $this->sp_key( [ 'delete' ], [ 'use' => 'signing', 'yes' => true ] );

		$this->assertSame( '', $delete['error'] );
		$this->assertNull( Store\sp_keypair_read( true, 'signing' ) );
		$this->assertNotNull( Store\sp_keypair_read( true ), 'delete --use=signing leaves the encryption keypair' );
		$this->assertStringContainsString( '"event":"sp_signing_key_deleted","scope":"site"', $this->log() );
	}

	// ---- preflight and the Keycloak hint ----

	public function test_preflight_reports_both_keys_with_public_facts_only(): void {
		$keys  = $this->install_keys();
		$check = \WPVIP\SSO\Preflight\check_sp_keypair( [], time(), 30 );

		$this->assertSame( 'pass', $check['status'], $check['message'] );
		$this->assertTrue( $check['detail']['sp_key']['decrypts'] );
		$this->assertFalse( $check['detail']['sp_key']['signs'] );
		$this->assertTrue( $check['detail']['sp_signing_key']['signs'] );
		$this->assertFalse( $check['detail']['sp_signing_key']['decrypts'] );
		$this->assertSame( SpKey\fingerprint( $keys['signing']['cert'] ), $check['detail']['sp_signing_key']['fingerprint_sha256'] );
		$this->assertStringContainsString( 'Managed SP encryption keypair', $check['message'] );
		$this->assertStringContainsString( 'Managed SP signing keypair', $check['message'] );

		$json = json_encode( $check );
		$this->assertStringNotContainsString( 'PRIVATE KEY', $json );
		$this->assertStringNotContainsString( $keys['signing']['sealed_key'], $json );

		putenv( 'VIP_SAML_SIGN_REQUESTS=false' );
		$off = \WPVIP\SSO\Preflight\check_sp_keypair( [], time(), 30 );
		$this->assertSame( 'disabled', $off['detail']['sp_signing_key']['source'] );
	}

	public function test_the_keycloak_hint_says_client_signature_required_works_as_is(): void {
		$profile = \WPVIP\SSO\Preflight\IDP_PROFILES['keycloak'];
		$text    = implode( ' ', array_merge( $profile['auto'], $profile['needs'] ) );

		$this->assertStringContainsString( '"Client signature required" works as is', $text );
		$this->assertStringNotContainsString( 'Turn it off', $text );
	}

	// ---- scope and uninstall ----

	public function test_network_mode_keeps_the_signing_key_in_a_site_option_and_uninstall_removes_both(): void {
		$GLOBALS['__wp_is_multisite'] = true;
		add_filter( 'wpsimplesaml_network_activated', '__return_true' );

		Store\sp_keypair_add( [ 'v' => 1 ], 'signing' );
		Store\sp_keypair_add( [ 'v' => 1 ] );

		$this->assertSame( [ 'v' => 1 ], get_site_option( 'vip_sso_sp_signing_keypair' ) );
		$this->assertContains( 'vip_sso_sp_signing_keypair', Store\network_options_to_prime() );

		Store\sp_keypair_delete_everywhere( true );

		$this->assertFalse( get_site_option( 'vip_sso_sp_signing_keypair' ) );
		$this->assertFalse( get_site_option( 'vip_sso_sp_keypair' ) );
	}

	// ---- every start signs (0.15.1 fix batch 1, V-01 / CH-01 / PR-01) ----

	/**
	 * Fire one start hook the way a real request does: every callback VIP
	 * SSO's bootstrap() registers on it, in its real order, then upstream's
	 * own callback at 10 (action_login() or authenticate_with_sso(), which
	 * call instance()->login() under the same conditions; here with $stay so
	 * the URL comes back instead of an exit). Returns the redirect URL, or the
	 * wp_die() status as "die:<code>".
	 */
	private function fire_start( string $hook, string $username = '', string $password = '' ): string {
		$kept                    = $GLOBALS['__wp_filters'];
		$GLOBALS['__wp_filters'] = [];
		\WPVIP\SSO\bootstrap();
		$chain                   = $GLOBALS['__wp_filters'][ $hook ] ?? [];
		$GLOBALS['__wp_filters'] = $kept;

		$upstream                                  = self::UPSTREAM_START[ $hook ];
		$chain[10][]                               = static function () use ( $hook, $upstream ) {
			if ( false === has_action( $hook, $upstream ) ) {
				return;
			}

			if ( 'wp_authenticate' === $hook && ! apply_filters( 'wpsimplesaml_force', false ) ) {
				return;
			}

			if ( 'wpsimplesaml_action_login' === $hook && is_user_logged_in() ) {
				return;
			}

			$url = (string) \HumanMade\SimpleSaml\instance()->login( \HumanMade\SimpleSaml\get_redirection_url(), [], false, false, true );

			throw new RuntimeException( 'redirect:' . $url );
		};
		$GLOBALS['__wp_filters'][ $hook ]          = $chain;
		$_SERVER['REMOTE_ADDR']                    = $_SERVER['REMOTE_ADDR'] ?? '192.0.2.10';

		try {
			do_action( $hook, $username, $password );
		} catch ( RuntimeException $e ) {
			if ( 0 === strpos( $e->getMessage(), 'redirect:' ) ) {
				return substr( $e->getMessage(), strlen( 'redirect:' ) );
			}

			return 'die:' . $e->getCode();
		}

		return '';
	}

	/** The published use="signing" certificate, as a PEM, from the served metadata. */
	private function published_signing_cert(): string {
		$instance                   = $GLOBALS['__saml_instance'];
		$GLOBALS['__saml_instance'] = false;
		$certs                      = self::certs_for( $this->served(), 'signing' );
		$GLOBALS['__saml_instance'] = $instance;

		$this->assertCount( 1, $certs, 'one signing certificate is published' );

		return self::pem( $certs[0] );
	}

	private function authn_requests_signed_attribute(): string {
		$instance                   = $GLOBALS['__saml_instance'];
		$GLOBALS['__saml_instance'] = false;
		$value                      = $this->served()->query( '//md:SPSSODescriptor' )->item( 0 )->getAttribute( 'AuthnRequestsSigned' );
		$GLOBALS['__saml_instance'] = $instance;

		return $value;
	}

	public function test_bootstrap_hooks_the_signing_step_ahead_of_both_upstream_starts_after_the_bound_start(): void {
		$kept                    = $GLOBALS['__wp_filters'];
		$GLOBALS['__wp_filters'] = [];

		try {
			\WPVIP\SSO\bootstrap();
			$login = $GLOBALS['__wp_filters']['wpsimplesaml_action_login'][9] ?? [];
			$auth  = $GLOBALS['__wp_filters']['wp_authenticate'][9] ?? [];
		} finally {
			$GLOBALS['__wp_filters'] = $kept;
		}

		$this->assertContains( 'WPVIP\\SSO\\SpSigningKey\\sign_upstream_login_start', $login );
		$this->assertContains( 'WPVIP\\SSO\\SpSigningKey\\sign_upstream_forced_start', $auth );
		$this->assertGreaterThan( array_search( 'WPVIP\\SSO\\Security\\start_bound_sign_in_from_login_action', $login, true ), array_search( 'WPVIP\\SSO\\SpSigningKey\\sign_upstream_login_start', $login, true ) );
		$this->assertGreaterThan( array_search( 'WPVIP\\SSO\\Security\\start_bound_sign_in_from_forced_login', $auth, true ), array_search( 'WPVIP\\SSO\\SpSigningKey\\sign_upstream_forced_start', $auth, true ) );
	}

	public function test_the_default_sso_login_start_is_signed_rsa_sha256_with_the_published_signing_key(): void {
		$keys = $this->install_keys();
		$cert = $this->published_signing_cert();

		$this->assertSame( 'true', $this->authn_requests_signed_attribute() );

		$GLOBALS['__saml_instance'] = new \OneLogin\Saml2\Auth( self::config() );
		$url                        = $this->fire_start( 'wpsimplesaml_action_login' );

		$this->assertStringStartsWith( self::IDP . '/sso?SAMLRequest=', $url, 'upstream redirected (VIP_SAML_REJECT_UNSOLICITED unset)' );
		$this->assertSame( self::RSA256, self::query_of( $url )['SigAlg'] ?? null );
		$this->assertArrayHasKey( 'Signature', self::query_of( $url ) );
		$this->assertTrue( self::detached_signature_verifies( $url, $cert ), 'verifies with the published use="signing" certificate' );
		$this->assertFalse( self::detached_signature_verifies( $url, self::pem( $keys['encryption']['cert'] ) ), 'never the encryption key' );
	}

	public function test_the_forced_sso_wp_login_start_is_signed_with_the_published_signing_key(): void {
		$this->install_keys();
		$cert = $this->published_signing_cert();

		vip_sso_test_force_chain();
		$GLOBALS['__wp_options']['sso_enabled'] = 'force';
		$GLOBALS['__saml_instance']             = new \OneLogin\Saml2\Auth( self::config() );

		$url = $this->fire_start( 'wp_authenticate' );

		$this->assertStringStartsWith( self::IDP . '/sso?SAMLRequest=', $url );
		$this->assertSame( self::RSA256, self::query_of( $url )['SigAlg'] ?? null );
		$this->assertTrue( self::detached_signature_verifies( $url, $cert ) );
	}

	public function test_a_network_subsite_start_is_signed_too(): void {
		$GLOBALS['__wp_is_multisite'] = true;
		$GLOBALS['__wp_current_blog'] = 2;
		add_filter( 'wpsimplesaml_network_activated', '__return_true' );

		$this->install_keys();
		$cert = $this->published_signing_cert();

		$GLOBALS['__saml_instance'] = new \OneLogin\Saml2\Auth( self::config() );
		$url                        = $this->fire_start( 'wpsimplesaml_action_login' );

		$this->assertTrue( self::detached_signature_verifies( $url, $cert ), 'the network key signs the subsite start' );
	}

	public function test_with_request_signing_off_the_default_start_is_unsigned_and_the_metadata_says_false(): void {
		putenv( 'VIP_SAML_SIGN_REQUESTS=false' );

		$this->assertSame( 'false', $this->authn_requests_signed_attribute() );

		Store\sp_keypair_add( $this->install_keys()['signing'], 'signing' );
		$GLOBALS['__saml_instance'] = new \OneLogin\Saml2\Auth( self::config() );
		$url                        = $this->fire_start( 'wpsimplesaml_action_login' );

		$this->assertStringStartsWith( self::IDP . '/sso?SAMLRequest=', $url );
		$this->assertArrayNotHasKey( 'Signature', self::query_of( $url ) );
		$this->assertArrayNotHasKey( 'SigAlg', self::query_of( $url ) );
	}

	public function test_a_signing_key_that_cannot_be_opened_leaves_the_default_start_unsigned_preflight_failing_and_no_claim_in_metadata(): void {
		$this->install_keys();
		$GLOBALS['__wp_salt']['auth'] = 'the-salts-were-rotated-' . str_repeat( 'q', 40 );

		$GLOBALS['__saml_instance'] = new \OneLogin\Saml2\Auth( self::config() );
		$url                        = $this->fire_start( 'wpsimplesaml_action_login' );

		$this->assertStringStartsWith( self::IDP . '/sso?SAMLRequest=', $url );
		$this->assertArrayNotHasKey( 'Signature', self::query_of( $url ), 'unsigned, never signed with another key' );
		$this->assertStringContainsString( '"event":"sp_signing_key_unavailable","reason":"unseal_failed"', $this->log() );
		$this->assertSame( 'fail', \WPVIP\SSO\Preflight\check_sp_keypair( [], time(), 30 )['status'] );
		$this->assertSame( 'false', $this->authn_requests_signed_attribute() );
	}

	public function test_no_key_is_handed_over_when_upstream_starts_nothing(): void {
		$this->install_keys();
		$GLOBALS['__saml_instance'] = new \OneLogin\Saml2\Auth( self::config() );

		// Upstream's callback unhooked (the kill switch, VIP Support).
		remove_action( 'wpsimplesaml_action_login', 'HumanMade\\SimpleSaml\\action_login' );
		remove_action( 'wp_authenticate', 'HumanMade\\SimpleSaml\\authenticate_with_sso' );
		$this->assertFalse( \WPVIP\SSO\SpSigningKey\sign_upstream_login_start() );
		$this->assertFalse( \WPVIP\SSO\SpSigningKey\sign_upstream_forced_start() );
		$GLOBALS['__wp_removed_actions'] = [];

		// Not forced; a signed-in user; a posted SAMLResponse.
		vip_sso_test_force_chain();
		$this->assertFalse( \WPVIP\SSO\SpSigningKey\sign_upstream_forced_start() );

		$GLOBALS['__wp_current_user_id'] = 5;
		$this->assertFalse( \WPVIP\SSO\SpSigningKey\sign_upstream_login_start() );
		$GLOBALS['__wp_current_user_id'] = 0;

		$_POST['SAMLResponse'] = 'x';
		$this->assertFalse( \WPVIP\SSO\SpSigningKey\sign_upstream_login_start() );
		$_POST = [];

		$this->assertFalse( $GLOBALS['__saml_instance']->getSettings()->getSecurityData()['authnRequestsSigned'], 'nothing was handed over' );
		$this->assertSame( '', (string) $GLOBALS['__saml_instance']->getSettings()->getSPkey() );

		// The kill switch: no instance at all.
		putenv( 'VIP_SAML_KILL_SWITCH=1' );
		$this->assertFalse( \WPVIP\SSO\SpSigningKey\sign_upstream_login_start() );
	}

	public function test_sp_initiated_logout_on_the_default_path_is_signed(): void {
		$keys = $this->install_keys();
		$this->seed_jane();
		$GLOBALS['__saml_instance']                = new \OneLogin\Saml2\Auth( self::config() );
		$GLOBALS['vip_simple_saml_logout_session'] = [ 'vip_saml' => true, 'vip_saml_name_id' => self::JANE, 'vip_saml_name_id_format' => '', 'vip_saml_session_index' => '' ];

		try {
			\WPVIP\SSO\Security\single_logout_at_idp( 5 );
			$this->fail( 'no LogoutRequest was sent' );
		} catch ( RuntimeException $e ) {
			$url = substr( $e->getMessage(), strlen( 'redirect:' ) );
		}

		$this->assertStringStartsWith( self::IDP . '/slo?SAMLRequest=', $url );
		$this->assertSame( self::RSA256, self::query_of( $url )['SigAlg'] );
		$this->assertTrue( self::detached_signature_verifies( $url, self::pem( $keys['signing']['cert'] ) ) );
	}

	// ---- default path: the bound start's gates, no budget (verify 0.15.1 r1 F-01, F-04); bound reuse counted (CH-06) ----

	/** Fetch metadata of one kind of request, as a browser sets it. */
	private static function fetch_metadata( string $site, string $mode, string $dest, string $purpose = '' ): void {
		$_SERVER['HTTP_SEC_FETCH_SITE'] = $site;
		$_SERVER['HTTP_SEC_FETCH_MODE'] = $mode;
		$_SERVER['HTTP_SEC_FETCH_DEST'] = $dest;

		if ( '' === $purpose ) {
			unset( $_SERVER['HTTP_SEC_PURPOSE'] );
		} else {
			$_SERVER['HTTP_SEC_PURPOSE'] = $purpose;
		}
	}

	/** Whether the instance of the request was handed a signing key. */
	private static function key_handed_over(): bool {
		$settings = $GLOBALS['__saml_instance']->getSettings();

		return (bool) $settings->getSecurityData()['authnRequestsSigned'] || '' !== (string) $settings->getSPkey();
	}

	public function test_cross_site_image_requests_on_the_default_path_neither_count_nor_sign_and_the_persons_navigation_then_signs(): void {
		// Verify 0.15.1 r1 F-01 probe: with the setting off (the default), a
		// third-party page's <img> tags used to spend the shared budget of the
		// visitor's address, and then the person's own click got the 429.
		$this->install_keys();
		$cert = $this->published_signing_cert();
		add_filter( 'vip_sso_sign_in_start_client_budget', static fn() => 3 );
		$_SERVER['REMOTE_ADDR'] = '203.0.113.50';
		self::fetch_metadata( 'cross-site', 'no-cors', 'image' );

		for ( $i = 0; $i < 4; $i++ ) {
			$GLOBALS['__saml_instance'] = new \OneLogin\Saml2\Auth( self::config() );
			$this->assertSame( 'die:409', $this->fire_start( 'wpsimplesaml_action_login' ), 'an image request starts nothing: the 409 page' );
			$this->assertFalse( self::key_handed_over(), 'and nothing is signed' );
		}

		$this->assertSame( [], $GLOBALS['__wp_cache_incrs'], 'nothing is counted' );

		self::fetch_metadata( 'none', 'navigate', 'document' );
		$GLOBALS['__saml_instance'] = new \OneLogin\Saml2\Auth( self::config() );
		$url                        = $this->fire_start( 'wpsimplesaml_action_login' );

		$this->assertStringStartsWith( self::IDP . '/sso?SAMLRequest=', $url, "the person's own top-level navigation from the same address starts the sign-in" );
		$this->assertTrue( self::detached_signature_verifies( $url, $cert ), 'signed with the published signing key' );
	}

	public function test_every_non_navigation_on_the_default_path_gets_the_409_page_from_any_site_on_both_starts(): void {
		$this->install_keys();
		vip_sso_test_force_chain();
		$GLOBALS['__wp_options']['sso_enabled'] = 'force';

		$requests = [
			'cross-site frame'      => [ 'cross-site', 'navigate', 'iframe' ],
			'same-origin frame'     => [ 'same-origin', 'navigate', 'iframe' ],
			'same-site fetch'       => [ 'same-site', 'cors', 'empty' ],
			'same-origin no-cors'   => [ 'same-origin', 'no-cors', 'script' ],
			'none with image dest'  => [ 'none', 'no-cors', 'image' ],
			'mode only, no dest'    => [ 'cross-site', 'no-cors', '' ],
		];

		foreach ( [ 'wpsimplesaml_action_login', 'wp_authenticate' ] as $hook ) {
			foreach ( $requests as $label => $meta ) {
				self::fetch_metadata( ...$meta );

				if ( '' === $meta[2] ) {
					unset( $_SERVER['HTTP_SEC_FETCH_DEST'] );
				}

				$GLOBALS['__saml_instance'] = new \OneLogin\Saml2\Auth( self::config() );
				$this->assertSame( 'die:409', $this->fire_start( $hook ), "$hook, $label" );
				$this->assertFalse( self::key_handed_over(), "$hook, $label: nothing signed" );
			}
		}

		$this->assertSame( [], $GLOBALS['__wp_cache_incrs'], 'nothing is counted' );
	}

	public function test_speculative_requests_on_the_default_path_get_the_409_page_and_nothing_is_signed(): void {
		$this->install_keys();
		vip_sso_test_force_chain();
		$GLOBALS['__wp_options']['sso_enabled'] = 'force';

		foreach ( [ 'wpsimplesaml_action_login', 'wp_authenticate' ] as $hook ) {
			foreach ( [ 'prefetch', 'prefetch;prerender', 'Prefetch;anonymous-client-ip' ] as $purpose ) {
				// Chromium's cross-site speculation rules prefetch: the fetch
				// metadata of a typed address, told apart only by Sec-Purpose.
				self::fetch_metadata( 'none', 'navigate', 'document', $purpose );
				$GLOBALS['__saml_instance'] = new \OneLogin\Saml2\Auth( self::config() );

				$this->assertSame( 'die:409', $this->fire_start( $hook ), "$hook, Sec-Purpose: $purpose" );
				$this->assertFalse( self::key_handed_over(), "$hook, $purpose: nothing signed" );
			}

			// The legacy header, with no fetch metadata at all.
			unset( $_SERVER['HTTP_SEC_FETCH_SITE'], $_SERVER['HTTP_SEC_FETCH_MODE'], $_SERVER['HTTP_SEC_FETCH_DEST'], $_SERVER['HTTP_SEC_PURPOSE'] );
			$_SERVER['HTTP_PURPOSE']    = 'prefetch';
			$GLOBALS['__saml_instance'] = new \OneLogin\Saml2\Auth( self::config() );
			$this->assertSame( 'die:409', $this->fire_start( $hook ), "$hook, Purpose: prefetch" );
			$this->assertFalse( self::key_handed_over() );
			unset( $_SERVER['HTTP_PURPOSE'] );
		}

		$this->assertSame( [], $GLOBALS['__wp_cache_incrs'], 'nothing is counted' );
	}

	public function test_a_credential_post_on_a_forced_site_on_the_default_path_starts_signs_and_counts_nothing(): void {
		// Red team 0.13.1 VAL-02 on the default path too (verify 0.15.1 r1 F-04).
		$this->install_keys();
		vip_sso_test_force_chain();
		$GLOBALS['__wp_options']['sso_enabled'] = 'force';
		self::fetch_metadata( 'same-origin', 'navigate', 'document' );

		foreach ( [ [ 'log' => 'jane', 'pwd' => 'guess' ], [ 'log' => 'jane' ], [ 'pwd' => 'guess' ] ] as $post ) {
			$_POST                           = $post;
			$GLOBALS['__wp_removed_actions'] = [];
			$GLOBALS['__saml_instance']      = new \OneLogin\Saml2\Auth( self::config() );

			// wp_signon() passes what was posted to `wp_authenticate`.
			$this->assertSame( '', $this->fire_start( 'wp_authenticate', $post['log'] ?? '', $post['pwd'] ?? '' ), 'no redirect to the identity provider: ' . implode( ',', array_keys( $post ) ) );
			$this->assertFalse( self::key_handed_over(), 'nothing signed' );
			$this->assertFalse( has_action( 'wp_authenticate', 'HumanMade\\SimpleSaml\\authenticate_with_sso' ), "upstream's redirect is unhooked for the request" );

			if ( isset( $post['pwd'] ) ) {
				$this->assertNotFalse( has_filter( 'authenticate', 'WPVIP\\SSO\\Security\\refuse_forced_credentials_early' ), 'refused before any password is checked' );
			}

			\WPVIP\SSO\Security\end_forced_credential_attempt( null );
		}

		$this->assertSame( [], $GLOBALS['__wp_cache_incrs'], 'nothing is counted' );

		// The same POST with the username passed by wp_signon() only.
		$_POST                           = [];
		$GLOBALS['__wp_removed_actions'] = [];
		$GLOBALS['__saml_instance']      = new \OneLogin\Saml2\Auth( self::config() );
		$this->assertFalse( \WPVIP\SSO\SpSigningKey\sign_upstream_forced_start( 'jane', '' ) );
		$this->assertFalse( self::key_handed_over() );
		\WPVIP\SSO\Security\end_forced_credential_attempt( null );

		// Where other sign-ins are allowed under forced SSO, the attempt starts as before.
		$GLOBALS['__wp_removed_actions'] = [];
		add_filter( 'vip_sso_allow_alt_auth_when_forced', '__return_true' );
		$_POST                      = [ 'log' => 'jane', 'pwd' => 'guess' ];
		$GLOBALS['__saml_instance'] = new \OneLogin\Saml2\Auth( self::config() );
		$this->assertArrayHasKey( 'Signature', self::query_of( $this->fire_start( 'wp_authenticate', 'jane', 'guess' ) ) );
	}

	public function test_the_default_path_has_no_start_budget_and_never_answers_429(): void {
		$this->install_keys();
		vip_sso_test_force_chain();
		$GLOBALS['__wp_options']['sso_enabled'] = 'force';
		add_filter( 'vip_sso_sign_in_start_client_budget', static fn() => 1 );

		$visits = [
			'top-level navigation, same origin' => [ 'same-origin', 'navigate', 'document' ],
			'link from another site'            => [ 'cross-site', 'navigate', 'document' ],
			'typed address'                     => [ 'none', 'navigate', 'document' ],
			'no fetch metadata (curl)'          => null,
		];

		foreach ( [ 'wpsimplesaml_action_login', 'wp_authenticate' ] as $hook ) {
			foreach ( $visits as $label => $meta ) {
				for ( $i = 0; $i < 3; $i++ ) {
					if ( null === $meta ) {
						unset( $_SERVER['HTTP_SEC_FETCH_SITE'], $_SERVER['HTTP_SEC_FETCH_MODE'], $_SERVER['HTTP_SEC_FETCH_DEST'], $_SERVER['HTTP_SEC_PURPOSE'] );
					} else {
						self::fetch_metadata( ...$meta );
					}

					$GLOBALS['__saml_instance'] = new \OneLogin\Saml2\Auth( self::config() );
					$url                        = $this->fire_start( $hook );

					$this->assertStringStartsWith( self::IDP . '/sso?SAMLRequest=', $url, "$hook, $label, start $i: never a 429 on the default path" );
					$this->assertArrayHasKey( 'Signature', self::query_of( $url ) );
				}
			}
		}

		$this->assertSame( [], $GLOBALS['__wp_cache_incrs'], 'the default path counts nothing' );
	}

	public function test_default_starts_without_the_managed_key_get_the_same_gates(): void {
		putenv( 'VIP_SAML_SIGN_REQUESTS=false' );
		self::fetch_metadata( 'cross-site', 'no-cors', 'image' );
		$GLOBALS['__saml_instance'] = new \OneLogin\Saml2\Auth( self::config() );
		$this->assertSame( 'die:409', $this->fire_start( 'wpsimplesaml_action_login' ), 'a page cannot make browsers start a sign-in whether or not it is signed' );

		self::fetch_metadata( 'same-origin', 'navigate', 'document' );
		$GLOBALS['__saml_instance'] = new \OneLogin\Saml2\Auth( self::config() );
		$url                        = $this->fire_start( 'wpsimplesaml_action_login' );
		$this->assertStringStartsWith( self::IDP . '/sso?SAMLRequest=', $url );
		$this->assertArrayNotHasKey( 'Signature', self::query_of( $url ) );
	}

	public function test_a_bound_request_sent_again_with_the_managed_key_is_counted_and_refused_past_the_budget(): void {
		$this->install_keys();
		putenv( 'VIP_SAML_REJECT_UNSOLICITED=1' );
		add_filter( 'vip_sso_reuse_sign_in_start', '__return_true' );
		add_filter( 'vip_sso_sign_in_start_client_budget', static fn() => 1 );

		$first   = $this->start_sign_in( new \OneLogin\Saml2\Auth( self::config() ) );
		$cookies = array_column( $GLOBALS['__wp_cookies_set'], 'value', 'name' );

		$this->assertArrayHasKey( 'Signature', self::query_of( $first ) );
		$this->assertNotEmpty( $cookies );

		$_COOKIE                    = $cookies;
		$GLOBALS['__saml_instance'] = new \OneLogin\Saml2\Auth( self::config() );

		try {
			start_bound_sign_in( 'https://sp.example.com/wp-admin/' );
			$this->fail( 'the start went through' );
		} catch ( RuntimeException $e ) {
			$this->assertSame( 429, $e->getCode(), 'sending the request again would sign it: past the budget it is refused, ' . $e->getMessage() );
		}
	}

	// ---- the encryption key never signs (V-03 / CH-02 / PR-05) ----

	/** Point php-saml's certs/ file fallback of some settings at a directory holding sp.crt. */
	private static function file_fallback_cert( \OneLogin\Saml2\Settings $settings, string $dir ): void {
		if ( ! is_dir( $dir . 'certs' ) ) {
			mkdir( $dir . 'certs', 0700, true );
		}
		file_put_contents( $dir . 'certs/sp.crt', self::$operator[1] );

		$paths         = new ReflectionProperty( \OneLogin\Saml2\Settings::class, '_paths' );
		$value         = $paths->getValue( $settings );
		$value['cert'] = $dir . 'certs/';
		$paths->setValue( $settings, $value );
	}

	private static function soap_answer( \OneLogin\Saml2\Settings $settings ): array {
		$xml    = '<samlp:LogoutRequest ' . self::NS . ' ID="_soap-' . bin2hex( random_bytes( 4 ) ) . '" Version="2.0" IssueInstant="' . gmdate( 'Y-m-d\TH:i:s\Z' ) . '"><saml:Issuer>' . self::IDP . '</saml:Issuer><saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">' . self::JANE . '</saml:NameID></samlp:LogoutRequest>';
		$signed = preg_replace( '/^<\?xml[^>]*>\s*/', '', \OneLogin\Saml2\Utils::addSign( $xml, self::$idp[0], self::$idp[1] ) );
		$auth   = new class( $settings ) {
			public function __construct( private $settings ) {}
			public function getSettings() {
				return $this->settings;
			}
		};

		[ $status, $body ] = process_soap_logout( $auth, soap_envelope( $signed ) );

		$soap = new DOMDocument();
		$soap->loadXML( $body );
		$answer = new DOMDocument();
		$node   = $soap->getElementsByTagNameNS( 'urn:oasis:names:tc:SAML:2.0:protocol', 'LogoutResponse' )->item( 0 );

		if ( $node ) {
			$answer->appendChild( $answer->importNode( $node, true ) );
		}

		return [ $status, $answer ];
	}

	private static function soap_signed_by( DOMDocument $answer, string $cert_pem ): bool {
		if ( 0 === $answer->getElementsByTagNameNS( self::DS, 'Signature' )->length ) {
			return false;
		}

		return (bool) @\OneLogin\Saml2\Utils::validateSign( $answer, $cert_pem, null, 'sha1', '/samlp:LogoutResponse/ds:Signature' ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
	}

	public function test_a_php_saml_file_certificate_never_lets_the_encryption_key_sign_the_soap_answer(): void {
		$keys = $this->install_keys();
		$this->seed_jane();
		$this->server( 'POST' );
		$dir = sys_get_temp_dir() . '/vip-sso-filecert-' . bin2hex( random_bytes( 4 ) ) . '/';

		try {
			// With the signing key: it signs, the file certificate is ignored.
			$settings = self::auth_in( 'sls' )->getSettings();
			self::file_fallback_cert( $settings, $dir );
			$this->assertNotSame( '', (string) $settings->getSPcert(), 'php-saml reads the file certificate' );
			$this->assertFalse( \WPVIP\SSO\SpSigningKey\operator_keypair_in( $settings ), 'a php-saml file is not an operator keypair' );

			[ $status, $answer ] = self::soap_answer( $settings );
			$this->assertSame( 200, $status );
			$this->assertTrue( self::soap_signed_by( $answer, self::pem( $keys['signing']['cert'] ) ) );
			$this->assertFalse( self::soap_signed_by( $answer, self::pem( $keys['encryption']['cert'] ) ) );

			// With no usable signing key: unsigned, never the encryption key.
			$this->seed_jane();
			Store\sp_keypair_delete( 'signing' );
			$settings = self::auth_in( 'sls' )->getSettings();
			self::file_fallback_cert( $settings, $dir );

			[ $status, $answer ] = self::soap_answer( $settings );
			$this->assertSame( 200, $status );
			$this->assertSame( 0, $answer->getElementsByTagNameNS( self::DS, 'Signature' )->length, 'unsigned' );
		} finally {
			@unlink( $dir . 'certs/sp.crt' ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
			@rmdir( $dir . 'certs' ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
			@rmdir( $dir ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		}
	}

	public function test_a_certificate_a_late_filter_put_beside_the_encryption_key_never_lets_it_sign(): void {
		$keys = $this->install_keys();
		$this->seed_jane();
		self::in_request( 'sls' );

		// A wpsimplesaml_config callback added at PHP_INT_MAX after observe_final(): the encryption key, a certificate beside it, signing on.
		$late                                     = SpKey\apply_to_config( self::config(), time() );
		$late['sp']['x509cert']                   = self::$operator[1];
		$late['security']['logoutResponseSigned'] = true;
		$auth                                     = new \OneLogin\Saml2\Auth( $late );

		$this->assertTrue( SpKey\is_managed_encryption_key( (string) $auth->getSettings()->getSPkey() ) );
		$this->assertTrue( \WPVIP\SSO\SpSigningKey\sign_with( $auth ), 'the managed signing key replaces both' );

		$built = $auth->buildResponseSignature( 'SAMLResponse=x', null, self::RSA256 );
		$data  = 'SAMLResponse=' . rawurlencode( 'SAMLResponse=x' ) . '&SigAlg=' . rawurlencode( self::RSA256 );
		$this->assertSame( 1, openssl_verify( $data, base64_decode( $built ), self::pem( $keys['signing']['cert'] ), OPENSSL_ALGO_SHA256 ), 'signed by the signing key' );
		$this->assertSame( 0, openssl_verify( $data, base64_decode( $built ), self::pem( $keys['encryption']['cert'] ), OPENSSL_ALGO_SHA256 ) );

		// No usable signing key: nothing signs, and the late certificate is gone.
		Store\sp_keypair_delete( 'signing' );
		$auth = new \OneLogin\Saml2\Auth( $late );
		$this->assertFalse( \WPVIP\SSO\SpSigningKey\sign_with( $auth ) );
		$this->assertFalse( $auth->getSettings()->getSecurityData()['logoutResponseSigned'] );
		$this->assertSame( '', (string) $auth->getSettings()->getSPcert() );
		$this->assertFalse( \WPVIP\SSO\SpSigningKey\key_may_sign( $auth->getSettings() ) );
	}

	public function test_with_an_operator_keypair_and_request_signing_off_the_soap_answer_is_unsigned(): void {
		$this->seed_jane();
		$this->server( 'POST' );
		putenv( 'VIP_SAML_SIGN_REQUESTS=false' );

		$config                     = self::config();
		$config['sp']['x509cert']   = self::$operator[1];
		$config['sp']['privateKey'] = self::$operator[0];
		self::in_request( 'sls' );

		[ $status, $answer ] = self::soap_answer( ( new \OneLogin\Saml2\Auth( $config ) )->getSettings() );

		$this->assertSame( 200, $status );
		$this->assertSame( 0, $answer->getElementsByTagNameNS( self::DS, 'Signature' )->length );

		// The control: with signing on, the operator's key signs it, as in 0.15.0 (PA-005).
		putenv( 'VIP_SAML_SIGN_REQUESTS' );
		$this->seed_jane();
		[ , $answer ] = self::soap_answer( ( new \OneLogin\Saml2\Auth( $config ) )->getSettings() );
		$this->assertTrue( self::soap_signed_by( $answer, self::$operator[1] ) );
	}

	public function test_a_soap_answer_whose_signing_step_throws_still_completes_unsigned(): void {
		$keys = $this->install_keys();
		$this->seed_jane();
		$this->server( 'POST' );
		self::in_request( 'sls' );

		// Settings whose first certificate read, inside the signing step, throws.
		$settings = new class( SpKey\apply_to_config( self::config(), time() ) ) extends \OneLogin\Saml2\Settings {
			public int $throws = 1;

			public function getSPcert() {
				if ( $this->throws > 0 ) {
					--$this->throws;
					throw new RuntimeException( 'store down' );
				}

				return parent::getSPcert();
			}
		};

		[ $status, $answer ] = self::soap_answer( $settings );

		$this->assertSame( 0, $settings->throws, 'the signing step did throw' );
		$this->assertSame( 200, $status, 'the logout is answered, not faulted' );
		$this->assertFalse( self::soap_signed_by( $answer, self::pem( $keys['encryption']['cert'] ) ), 'never by the encryption key' );
	}

	// ---- the reuse context during an encryption key overlap (V-02 / PR-03) ----

	public function test_the_reuse_context_reads_signed_at_verify_after_the_overlap_retry_swaps_in_the_previous_key(): void {
		$this->install_keys();

		$start = new \OneLogin\Saml2\Auth( self::config() );
		\WPVIP\SSO\SpSigningKey\sign_with( $start );
		$at_start = sign_in_reuse_context( $start );

		$verify   = self::auth_in( 'verify' );
		$previous = self::keypair( 'unit-test-previous-encryption' )[0];

		// What screen_sign_in_response() does on a verified Response signature during an overlap.
		$this->assertTrue( \WPVIP\SSO\Security\use_settings_private_key( $verify->getSettings(), $previous ) );

		$this->assertSame( $at_start, sign_in_reuse_context( $verify ), 'the signing mode is the start\'s, whichever managed encryption key decrypts' );
	}

	// ---- preflight sees what pair() refuses (V-04 / PR-02, V-06 / CH-05) ----

	public function test_preflight_fails_when_the_signing_keypair_could_not_be_made(): void {
		$this->install_keys( false );
		Store\sp_keypair_set_generation_marker( 'failed', 600, 'signing' );

		$this->assertNull( \WPVIP\SSO\SpSigningKey\pair() );

		$check = \WPVIP\SSO\Preflight\check_sp_keypair( [], time(), 30 );

		$this->assertSame( 'fail', $check['status'] );
		$this->assertSame( 'generation_failed', $check['detail']['sp_signing_key']['reason'] );
		$this->assertStringContainsString( 'could not be made', $check['message'] );
	}

	public function test_preflight_fails_when_the_signing_certificate_is_also_an_encryption_certificate(): void {
		$keys = $this->install_keys( false );
		Store\sp_keypair_add( $keys['encryption'], 'signing' );

		$check = \WPVIP\SSO\Preflight\check_sp_keypair( [], time(), 30 );

		$this->assertSame( 'fail', $check['status'] );
		$this->assertSame( 'shared_certificate', $check['detail']['sp_signing_key']['reason'] );
		$this->assertTrue( SpKey\inspect( null, time(), SpKey\USE_SIGNING )['shared'] );
	}
}
