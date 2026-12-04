<?php
/**
 * SP metadata before the identity provider is configured (PA-vip-sso-152,
 * src/sp-metadata.php).
 *
 * The decision function is driven with the query upstream's endpoint()
 * reads, real php-saml builds and schema-checks the document, and the
 * "IdP configured" side is the php-saml instance upstream's instance()
 * would return (the test shim reads $GLOBALS['__saml_instance']).
 */

use PHPUnit\Framework\TestCase;

use function WPVIP\SSO\Config\finalize;
use function WPVIP\SSO\Config\serve_sp_metadata_without_idp;
use function WPVIP\SSO\Config\sp_metadata_response;
use function WPVIP\SSO\Config\sp_only_config;
use function WPVIP\SSO\Config\sp_only_metadata;

class SpMetadataWithoutIdpTest extends TestCase {

	private const MD = 'urn:oasis:names:tc:SAML:2.0:metadata';

	private const ENV_KEYS = [
		'VIP_SAML_KILL_SWITCH',
		'VIP_SAML_IDP_ENTITY_ID',
		'VIP_SAML_IDP_SSO_URL',
		'VIP_SAML_IDP_CERT',
		'VIP_SAML_SP_ENTITY_ID',
		'VIP_SAML_SP_CERT',
		'VIP_SAML_SP_KEY',
		'VIP_SAML_SIGN_REQUESTS',
		'VIP_SAML_NAMEID_FORMAT',
		'VIP_SAML_WANT_ASSERTIONS_SIGNED',
		'VIP_SAML_WANT_ASSERTIONS_ENCRYPTED',
	];

	/** @var array{0: string, 1: string}|null Throwaway SP keypair (cert, key), generated once. */
	private static ?array $keypair = null;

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

		$GLOBALS['__wp_options']      = [];
		$GLOBALS['__wp_site_options'] = [];
		$GLOBALS['__wp_is_multisite'] = false;
		$GLOBALS['__wp_filters']      = [];
		$GLOBALS['__vip_env']         = [];
		$GLOBALS['__saml_instance']   = false;

		unset( $GLOBALS['wp_query'] );
	}

	private static function keypair(): array {
		if ( null === self::$keypair ) {
			$pkey = openssl_pkey_new( [ 'private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA ] );
			$x509 = openssl_csr_sign( openssl_csr_new( [ 'CN' => 'unit-test-sp' ], $pkey ), null, $pkey, 2 );
			openssl_x509_export( $x509, $cert );
			openssl_pkey_export( $pkey, $key );
			self::$keypair = [ $cert, $key ];
		}

		return self::$keypair;
	}

	private static function use_sp_keypair(): void {
		[ $cert, $key ] = self::keypair();

		putenv( 'VIP_SAML_SP_CERT=' . $cert );
		putenv( 'VIP_SAML_SP_KEY=' . $key );
	}

	private static function query( $sso ): object {
		return (object) [ 'query_vars' => [ 'sso' => $sso ] ];
	}

	/** The served document, parsed; fails the test when none is served. */
	private function served( $sso = 'metadata' ): DOMXPath {
		$xml = sp_metadata_response( self::query( $sso ) );

		$this->assertIsString( $xml, 'a document is served' );

		$dom = new DOMDocument();
		$this->assertTrue( $dom->loadXML( $xml, LIBXML_NONET ) );

		$xpath = new DOMXPath( $dom );
		$xpath->registerNamespace( 'md', self::MD );
		$xpath->registerNamespace( 'ds', 'http://www.w3.org/2000/09/xmldsig#' );

		return $xpath;
	}

	private static function attr( DOMXPath $xpath, string $path, string $name ): ?string {
		$node = $xpath->query( $path )->item( 0 );

		return $node instanceof DOMElement && $node->hasAttribute( $name ) ? $node->getAttribute( $name ) : null;
	}

	// --- No IdP configured: the SP half is served ---

	public function test_without_an_idp_the_sp_entity_descriptor_is_served(): void {
		$xpath = $this->served();

		$this->assertSame( 'md:EntityDescriptor', $xpath->document->documentElement->tagName );
		$this->assertSame( 'https://example.com/', self::attr( $xpath, '/md:EntityDescriptor', 'entityID' ) );
		$this->assertSame( 'https://example.com/sso/verify', self::attr( $xpath, '//md:SPSSODescriptor/md:AssertionConsumerService', 'Location' ) );
		$this->assertSame( 'urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST', self::attr( $xpath, '//md:SPSSODescriptor/md:AssertionConsumerService', 'Binding' ) );
		$this->assertSame( 'https://example.com/sso/sls', self::attr( $xpath, '//md:SPSSODescriptor/md:SingleLogoutService', 'Location' ) );
		$this->assertSame( 'false', self::attr( $xpath, '//md:SPSSODescriptor', 'WantAssertionsSigned' ), 'the default `covering` mode (PA-vip-sso-177): a signature on the Response or the Assertion' );
		$this->assertSame( 1, $xpath->query( '//md:SPSSODescriptor' )->length );
		// No SP certificate is configured, so the managed encryption keypair
		// (PA-vip-sso-180) is published for encryption only, and the separate
		// managed signing keypair (PA-vip-sso-191) for signing only.
		$this->assertSame( 2, $xpath->query( '//md:KeyDescriptor' )->length, 'the two managed certificates' );
		$this->assertSame( 1, $xpath->query( '//md:KeyDescriptor[@use="encryption"]' )->length );
		$this->assertSame( 1, $xpath->query( '//md:KeyDescriptor[@use="signing"]' )->length );
		$this->assertNotSame(
			$xpath->query( '//md:KeyDescriptor[@use="encryption"]//ds:X509Certificate' )->item( 0 )->textContent,
			$xpath->query( '//md:KeyDescriptor[@use="signing"]//ds:X509Certificate' )->item( 0 )->textContent,
			'no certificate in both roles'
		);
	}

	public function test_the_document_carries_no_idp_data(): void {
		// Even when a settings filter supplies an IdP block of its own.
		add_filter( 'vip_simple_saml_settings', static function ( $config ) {
			$config['idp'] = [
				'entityId'            => 'https://filter-idp.example.org/metadata',
				'singleSignOnService' => [ 'url' => 'https://filter-idp.example.org/sso' ],
				'x509cert'            => 'MIICfiltercert',
			];
			return $config;
		} );

		$this->assertArrayNotHasKey( 'idp', sp_only_config() );

		$xml = sp_metadata_response( self::query( 'metadata' ) );

		$this->assertIsString( $xml );
		$this->assertStringNotContainsString( 'IDPSSODescriptor', $xml );
		$this->assertStringNotContainsString( 'filter-idp.example.org', $xml );
		$this->assertStringNotContainsString( 'MIICfiltercert', $xml );
	}

	public function test_want_assertions_signed_is_published_as_configured(): void {
		putenv( 'VIP_SAML_WANT_ASSERTIONS_SIGNED=false' );

		$this->assertSame( 'false', self::attr( $this->served(), '//md:SPSSODescriptor', 'WantAssertionsSigned' ) );
	}

	/** PA-vip-sso-177: the default covering mode publishes false; the strict mode publishes true. */
	public function test_want_assertions_signed_follows_the_signature_mode(): void {
		$this->assertSame( 'false', self::attr( $this->served(), '//md:SPSSODescriptor', 'WantAssertionsSigned' ), 'default: covering' );

		putenv( 'VIP_SAML_WANT_ASSERTIONS_SIGNED=assertion' );

		$this->assertSame( 'true', self::attr( $this->served(), '//md:SPSSODescriptor', 'WantAssertionsSigned' ), 'assertion' );
	}

	public function test_the_sp_certificate_is_published_when_set_and_the_key_never_is(): void {
		self::use_sp_keypair();
		[ $cert, $key ] = self::keypair();

		$body  = static fn( string $pem ): string => preg_replace( '/-----[^-]+-----|\s+/', '', $pem );
		$xpath = $this->served();
		$certs = $xpath->query( '//md:SPSSODescriptor/md:KeyDescriptor[@use="signing"]/ds:KeyInfo/ds:X509Data/ds:X509Certificate' );

		$this->assertSame( 1, $certs->length );
		$this->assertSame( $body( $cert ), preg_replace( '/\s+/', '', $certs->item( 0 )->textContent ) );
		$this->assertSame( 'true', self::attr( $xpath, '//md:SPSSODescriptor', 'AuthnRequestsSigned' ), 'requests are signed once a keypair is set' );

		$xml = (string) sp_metadata_response( self::query( 'metadata' ) );

		$this->assertStringNotContainsString( substr( $body( $key ), 0, 64 ), preg_replace( '/\s+/', '', $xml ), 'the private key is not in the document' );
		$this->assertStringNotContainsString( 'PRIVATE KEY', $xml );
	}

	public function test_the_sp_entity_id_setting_is_published(): void {
		putenv( 'VIP_SAML_SP_ENTITY_ID=urn:customer:wordpress' );

		$xpath = $this->served();

		$this->assertSame( 'urn:customer:wordpress', self::attr( $xpath, '/md:EntityDescriptor', 'entityID' ) );
		$this->assertSame( 'https://example.com/sso/verify', self::attr( $xpath, '//md:AssertionConsumerService', 'Location' ) );
	}

	public function test_a_custom_sso_base_url_names_the_sp_as_the_ui_builder_will(): void {
		$GLOBALS['__wp_options']['sso_sp_base'] = 'https://www.customer.example/';

		$xpath = $this->served();

		$this->assertSame( 'https://www.customer.example/', self::attr( $xpath, '/md:EntityDescriptor', 'entityID' ) );
		$this->assertSame( 'https://www.customer.example/sso/verify', self::attr( $xpath, '//md:AssertionConsumerService', 'Location' ) );
		$this->assertSame( 'https://www.customer.example/sso/sls', self::attr( $xpath, '//md:SingleLogoutService', 'Location' ) );
	}

	public function test_a_blank_stored_sso_base_url_reads_as_the_home_url(): void {
		$GLOBALS['__wp_options']['sso_sp_base'] = '  ';

		$this->assertSame( 'https://example.com/sso/verify', self::attr( $this->served(), '//md:AssertionConsumerService', 'Location' ) );
	}

	public function test_network_mode_publishes_the_main_site_as_the_sp(): void {
		$GLOBALS['__wp_is_multisite'] = true;
		add_filter( 'wpsimplesaml_network_activated', '__return_true' );

		$xpath = $this->served();

		$this->assertSame( 'https://main.example.com/', self::attr( $xpath, '/md:EntityDescriptor', 'entityID' ) );
		$this->assertSame( 'https://main.example.com/sso/verify', self::attr( $xpath, '//md:AssertionConsumerService', 'Location' ) );
	}

	/** One string: the SP-only document names the ACS and SLS URLs the env builder will, once the IdP arrives. */
	public function test_the_document_matches_the_config_built_once_the_idp_is_added(): void {
		$before = $this->served();

		putenv( 'VIP_SAML_IDP_ENTITY_ID=https://idp.example.gov/metadata' );
		putenv( 'VIP_SAML_IDP_SSO_URL=https://idp.example.gov/sso' );
		putenv( 'VIP_SAML_IDP_CERT=MIICtestcert' );

		$config = finalize( [] );

		$this->assertSame( $config['sp']['entityId'], self::attr( $before, '/md:EntityDescriptor', 'entityID' ) );
		$this->assertSame( $config['sp']['assertionConsumerService']['url'], self::attr( $before, '//md:AssertionConsumerService', 'Location' ) );
		$this->assertSame( $config['sp']['singleLogoutService']['url'], self::attr( $before, '//md:SingleLogoutService', 'Location' ) );
		$this->assertSame( 'https://example.com/sso/verify', $config['sp']['assertionConsumerService']['url'] );
	}

	// --- What is not answered here ---

	public function not_metadata(): array {
		return [
			'/sso/login'              => [ 'login' ],
			'/sso/verify'             => [ 'verify' ],
			'/sso/verify/'            => [ 'verify/' ],
			'/sso/sls'                => [ 'sls' ],
			'/sso/ (upstream: login)' => [ '' ],
			'/sso/metadatax'          => [ 'metadatax' ],
			'/sso/login/metadata'     => [ 'login/metadata' ],
			'/sso/Metadata'           => [ 'Metadata' ],
			'not a string'            => [ [ 'metadata' ] ],
		];
	}

	/** @dataProvider not_metadata */
	public function test_other_sso_endpoints_keep_upstreams_not_configured_answer( $sso ): void {
		$this->assertNull( sp_metadata_response( self::query( $sso ) ) );
	}

	public function test_a_request_outside_the_sso_endpoint_is_left_alone(): void {
		$this->assertNull( sp_metadata_response( (object) [ 'query_vars' => [] ] ) );
		$this->assertNull( sp_metadata_response( null ) );

		serve_sp_metadata_without_idp();
		$this->addToAssertionCount( 1 ); // Returned: no output, no exit, no die.
	}

	public function test_the_paths_upstream_dispatches_to_metadata_are_served(): void {
		foreach ( [ 'metadata', 'metadata/', 'metadata/extra' ] as $sso ) {
			$this->assertIsString( sp_metadata_response( self::query( $sso ) ), $sso );
		}
	}

	public function test_with_an_idp_configured_upstream_serves_its_own_document(): void {
		$GLOBALS['__saml_instance'] = new \OneLogin\Saml2\Auth( [
			'strict' => true,
			'sp'     => [
				'entityId'                 => 'https://example.com/',
				'assertionConsumerService' => [ 'url' => 'https://example.com/sso/verify' ],
			],
			'idp'    => [
				'entityId'            => 'https://idp.example.org/metadata',
				'singleSignOnService' => [ 'url' => 'https://idp.example.org/sso' ],
				'x509cert'            => 'MIICcert',
			],
		] );

		$this->assertNull( sp_metadata_response( self::query( 'metadata' ) ), 'left to upstream, unchanged' );
	}

	// --- Kill switch and broken SP settings ---

	public function test_the_kill_switch_answers_503(): void {
		putenv( 'VIP_SAML_KILL_SWITCH=1' );

		try {
			sp_metadata_response( self::query( 'metadata' ) );
			$this->fail( 'not refused' );
		} catch ( RuntimeException $e ) {
			$this->assertSame( 503, $e->getCode() );
			$this->assertSame( 'Single sign-on is turned off on this site.', $e->getMessage() );
		}

		$this->assertStringContainsString( '"event":"kill_switch_blocked","action":"metadata"', (string) file_get_contents( $this->log_file ) );
	}

	public function broken_sp_settings(): array {
		[ $cert, $key ] = self::keypair();

		return [
			'certificate that is not one'    => [ 'not a certificate', $key ],
			'base64 that is not a certificate' => [ base64_encode( str_repeat( 'x', 300 ) ), $key ],
			'key that is not one'            => [ $cert, 'not a key' ],
			'both unreadable'                => [ 'not a certificate', 'not a key' ],
		];
	}

	/** @dataProvider broken_sp_settings */
	public function test_a_malformed_sp_certificate_or_key_still_errors( string $cert, string $key ): void {
		putenv( 'VIP_SAML_SP_CERT=' . $cert );
		putenv( 'VIP_SAML_SP_KEY=' . $key );

		$result = sp_only_metadata();

		$this->assertInstanceOf( WP_Error::class, $result );
		$this->assertSame( 'vip_sso_invalid_sp_settings', $result->get_error_code() );

		$GLOBALS['wp_query'] = self::query( 'metadata' );

		try {
			serve_sp_metadata_without_idp();
			$this->fail( 'not refused' );
		} catch ( RuntimeException $e ) {
			$this->assertSame( 500, $e->getCode(), "upstream's status for the same failure" );
			$this->assertSame( 'Invalid SSO settings. Contact your administrator.', $e->getMessage() );
			$this->assertStringNotContainsString( 'not a', $e->getMessage() );
		}
	}

	public function test_sp_settings_php_saml_refuses_still_error(): void {
		// Not a URL: php-saml's own SP validation (sp_acs_url_invalid).
		$GLOBALS['__wp_options']['sso_sp_base'] = 'not a url';

		$result = sp_only_metadata();

		$this->assertInstanceOf( WP_Error::class, $result );
		$this->assertSame( 'vip_sso_invalid_sp_settings', $result->get_error_code() );
	}

	public function test_a_settings_filter_that_returns_no_array_errors(): void {
		add_filter( 'vip_simple_saml_settings', '__return_false' );

		$this->assertInstanceOf( WP_Error::class, sp_only_metadata() );
	}

	// --- Wiring ---

	public function test_hooked_one_ahead_of_upstreams_endpoint_and_loaded_by_the_plugin(): void {
		$root = dirname( __DIR__ );
		$src  = (string) file_get_contents( $root . '/src/namespace.php' );

		$this->assertStringContainsString( "add_action( 'template_redirect', __NAMESPACE__ . '\\\\Config\\\\serve_sp_metadata_without_idp', 8 );", $src );
		$this->assertStringContainsString( "add_action( 'template_redirect', __NAMESPACE__ . '\\\\endpoint', 9 );", (string) file_get_contents( $root . '/vendor/humanmade/wp-simple-saml/inc/namespace.php' ) );
		$this->assertStringContainsString( "require_once __DIR__ . '/src/sp-metadata.php';", (string) file_get_contents( $root . '/vip-sso.php' ) );
	}

	/**
	 * One string everywhere: no code in src/ builds the ACS URL with a
	 * trailing slash, and the settings screen prints the canonical form.
	 */
	public function test_no_source_line_builds_the_acs_url_with_a_trailing_slash(): void {
		$root = dirname( __DIR__ );

		foreach ( glob( $root . '/src/*.php' ) as $file ) {
			foreach ( file( $file ) as $number => $line ) {
				$code = trim( $line );

				// Prose (docblocks, comments, messages about the route) may name the path.
				if ( '' === $code || '*' === $code[0] || 0 === strpos( $code, '//' ) || 0 === strpos( $code, '/*' ) ) {
					continue;
				}

				$this->assertDoesNotMatchRegularExpression( '#sso/verify/[\'"]#', $code, basename( $file ) . ':' . ( $number + 1 ) );
			}
		}

		$admin = (string) file_get_contents( $root . '/src/admin.php' );

		// The settings screen prints both URLs from the SSO Base URL, not home_url() (PA-vip-sso-158).
		$this->assertStringContainsString( "esc_url( \\WPVIP\\SSO\\Config\\sp_endpoint_url( 'verify', \$sp_base ) )", $admin, 'the settings screen' );
		$this->assertStringNotContainsString( "home_url( '/sso/", $admin, 'no SP URL on the settings screen is built from this site\'s home URL' );
		$this->assertStringContainsString( "'url'     => sp_home_url( '/sso/verify' ),", (string) file_get_contents( $root . '/src/config.php' ), 'the env builder' );
		$this->assertStringContainsString( "\$expected = \$base . 'sso/verify';", (string) file_get_contents( $root . '/src/preflight.php' ), 'preflight sp_endpoints' );
	}
}
