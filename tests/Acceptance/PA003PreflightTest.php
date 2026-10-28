<?php
/**
 * PA-vip-sso-003 acceptance tests: `wp vip-sso preflight`'s WP-CLI-free
 * check function.
 *
 * Written by PresAux QA from the ticket's Expected Output and Acceptance
 * Criteria only (not from the implementation). Test names lead with the
 * check id and the path (pass / warn / fail / skip). Traceability: vault
 * Projects/vip-sso/reports/qa-plan-PA-vip-sso-003.md.
 *
 * Assumptions taken from the ticket text, flagged for SecUnit at merge:
 *  - The function is WPVIP\SSO\Preflight\run( array $args ): array in
 *    src/preflight.php (the ticket's own example). One adapter below.
 *  - The warn window arrives in $args as the CLI option name
 *    'expiry-warn-days'; the adapter also passes 'expiry_warn_days'.
 *  - run() returns the JSON-shaped array from Expected Output:
 *    plugin_version, site, network_mode, ready, summary, checks[].
 */

use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/pa003-shims.php';

class PA003PreflightTest extends TestCase {

	/** Check ids, in the order the ticket lists them. */
	public const IDS = [
		'kill_switch',
		'config',
		'config_sources',
		'idp_certificate',
		'idp_endpoints',
		'sp_endpoints',
		'sp_keypair',
		'signature_policy',
		'crypto_posture',
		'role_map',
		'force_sso',
		'jetpack_sso',
		'jetpack_connection',
		'vip_support',
		'two_factor',
		'dashboard_sync',
		'name_id_index',
		'identity_binding',
		'replay_store',
		'back_channel_logout',
	];

	/** Checks that only make sense with a SAML config; skipped under the kill switch. */
	public const CONFIG_DEPENDENT = [ 'config', 'idp_certificate', 'idp_endpoints', 'sp_endpoints', 'sp_keypair', 'signature_policy' ];

	private const OUR_2FA = 'WPVIP\\SSO\\Security\\custom_sso_for_platform_2fa';

	private const ENV_NAMES = [
		'VIP_SAML_KILL_SWITCH', 'VIP_SAML_FORCE', 'VIP_SAML_IDP_ENTITY_ID', 'VIP_SAML_IDP_SSO_URL',
		'VIP_SAML_IDP_CERT', 'VIP_SAML_IDP_CERT_NEW', 'VIP_SAML_IDP_SLO_URL', 'VIP_SAML_IDP_METADATA_XML_PATH',
		'VIP_SAML_SP_ENTITY_ID', 'VIP_SAML_SP_CERT', 'VIP_SAML_SP_KEY', 'VIP_SAML_NAMEID_FORMAT',
		'VIP_SAML_ROLE_MAP', 'VIP_SAML_ROLE_ATTRIBUTE', 'VIP_SAML_DEFAULT_ROLE', 'VIP_SAML_MANAGE_ROLES',
		'VIP_SAML_ALLOW_VIP_SUPPORT', 'VIP_SAML_SIGN_REQUESTS', 'VIP_SAML_WANT_ASSERTIONS_SIGNED',
		'VIP_SAML_WANT_MESSAGES_SIGNED', 'VIP_SAML_WANT_ASSERTIONS_ENCRYPTED', 'VIP_SAML_NETWORK_MODE',
		'VIP_SAML_DASHBOARD_SYNC', 'VIP_SAML_DASHBOARD_TOKEN', 'VIP_SAML_DASHBOARD_ORG_ID',
		'VIP_SAML_DASHBOARD_APP_ID', 'VIP_SAML_DASHBOARD_API_URL',
	];

	private static ?array $idp = null; // [ key PEM, cert PEM ], valid one year, shared to keep the suite fast

	protected function setUp(): void {
		$this->reset();
		$this->healthy_site();
	}

	protected function tearDown(): void {
		$this->reset();
	}

	private function reset(): void {
		foreach ( self::ENV_NAMES as $name ) {
			putenv( $name );
			unset( $_ENV[ $name ] );
			$wpvip = 'WPVIP_SSO_' . substr( $name, 9 );
			putenv( $wpvip );
			unset( $_ENV[ $wpvip ] );
		}
		foreach ( [ '__wp_options', '__wp_site_options', '__wp_filters', '__wp_option_rows', '__wp_site_transients', '__wp_user_meta', '__wp_users', '__wp_super_admins', '__wp_cron', '__wp_http_requests', '__wp_http_responses', '__vip_env', '__pa003_writes', '__pa003_transients', 'wp_filter' ] as $g ) {
			$GLOBALS[ $g ] = [];
		}
		$GLOBALS['__wp_is_multisite']   = false;
		$GLOBALS['__wp_current_blog']   = 1;
		$GLOBALS['__wp_blog_stack']     = [];
		$GLOBALS['__wp_switch_count']   = 0;
		$GLOBALS['wpdb']->reset();
		unset( $GLOBALS['__wp_environment_type'], $GLOBALS['__wp_home_url'] );
	}

	// ------------------------------------------------------------------
	// Fixtures
	// ------------------------------------------------------------------

	/** Self-signed RSA keypair valid from now for $days (0 or more). [ key PEM, cert PEM ]. */
	private static function keypair( int $days = 365, string $cn = 'unit-test' ): array {
		if ( $days < 0 ) {
			return self::cert_between( time() - 30 * DAY_IN_SECONDS, time() + $days * DAY_IN_SECONDS, $cn );
		}
		$pkey = openssl_pkey_new( [ 'private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA ] );
		$csr  = openssl_csr_new( [ 'CN' => $cn ], $pkey, [ 'digest_alg' => 'sha256' ] );
		$x509 = openssl_csr_sign( $csr, null, $pkey, $days, [ 'digest_alg' => 'sha256' ], random_int( 1, PHP_INT_MAX ) );
		openssl_x509_export( $x509, $cert );
		openssl_pkey_export( $pkey, $key );
		return [ $key, $cert ];
	}

	/**
	 * Self-signed keypair with an exact validity window. PHP's
	 * openssl_csr_sign() only counts whole days forward from now, so an
	 * already-expired cert (the ticket's "expired yesterday" fixture) or one
	 * a precise distance from expiry goes through `openssl ca`, which takes
	 * -startdate/-enddate on every OpenSSL from 1.1 on. [ key PEM, cert PEM ].
	 */
	private static function cert_between( int $not_before, int $not_after, string $cn = 'unit-test' ): array {
		$dir = sys_get_temp_dir() . '/pa003-ca-' . bin2hex( random_bytes( 6 ) );
		mkdir( $dir );
		$pkey = openssl_pkey_new( [ 'private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA ] );
		openssl_pkey_export( $pkey, $key );
		openssl_csr_export( openssl_csr_new( [ 'CN' => $cn ], $pkey, [ 'digest_alg' => 'sha256' ] ), $csr );
		file_put_contents( "$dir/key.pem", $key );
		file_put_contents( "$dir/csr.pem", $csr );
		file_put_contents( "$dir/index.txt", '' );
		file_put_contents( "$dir/serial", sprintf( "%02X\n", random_int( 16, 255 ) ) );
		file_put_contents( "$dir/ca.cnf", "[ ca ]\ndefault_ca = d\n[ d ]\ndatabase = $dir/index.txt\nnew_certs_dir = $dir\nserial = $dir/serial\ndefault_md = sha256\npolicy = p\nunique_subject = no\n[ p ]\ncommonName = supplied\n" );
		$cmd = sprintf(
			'openssl ca -batch -notext -selfsign -config %s -keyfile %s -in %s -out %s -startdate %s -enddate %s 2>&1',
			escapeshellarg( "$dir/ca.cnf" ),
			escapeshellarg( "$dir/key.pem" ),
			escapeshellarg( "$dir/csr.pem" ),
			escapeshellarg( "$dir/cert.pem" ),
			gmdate( 'YmdHis\Z', $not_before ),
			gmdate( 'YmdHis\Z', $not_after )
		);
		exec( $cmd, $out, $code );
		$cert = (string) @file_get_contents( "$dir/cert.pem" );
		array_map( 'unlink', glob( "$dir/*" ) );
		rmdir( $dir );
		if ( 0 !== $code || false === strpos( $cert, 'BEGIN CERTIFICATE' ) ) {
			throw new RuntimeException( "fixture: openssl ca failed ($code): " . implode( "\n", $out ) );
		}
		return [ $key, $cert ];
	}

	/** Bare base64 body, as env vars deliver it (tests/e2e/run.sh SP_CERT_BODY). */
	private static function body( string $pem ): string {
		return implode( '', array_filter( explode( "\n", $pem ), fn( $l ) => false === strpos( $l, '-----' ) ) );
	}

	private static function not_after( string $cert_pem ): int {
		return (int) openssl_x509_parse( $cert_pem )['validTo_time_t'];
	}

	private static function idp(): array {
		return self::$idp ??= self::keypair( 365, 'idp.example.gov' );
	}

	/** A production-shaped, ready site: IdP from env, https everywhere, SLO set, roles exist, our 2FA callback only. */
	private function healthy_site(): void {
		[ , $cert ] = self::idp();
		putenv( 'VIP_SAML_IDP_ENTITY_ID=https://idp.example.gov/metadata' );
		putenv( 'VIP_SAML_IDP_SSO_URL=https://idp.example.gov/sso' );
		putenv( 'VIP_SAML_IDP_SLO_URL=https://idp.example.gov/slo' );
		putenv( 'VIP_SAML_IDP_CERT=' . self::body( $cert ) );

		$GLOBALS['__wp_options']['default_role'] = 'subscriber';
		$GLOBALS['__wp_site_options']['vip_sso_name_id_index'] = [ 'done' => true ];
		$GLOBALS['__wp_roles'] = [
			'administrator' => [ 'read' => true, 'edit_posts' => true, 'manage_options' => true, 'promote_users' => true ],
			'editor'        => [ 'read' => true, 'edit_posts' => true, 'edit_others_posts' => true ],
			'author'        => [ 'read' => true, 'edit_posts' => true ],
			'contributor'   => [ 'read' => true, 'edit_posts' => true ],
			'subscriber'    => [ 'read' => true ],
		];
		$this->attach_2fa( self::OUR_2FA, 10 );
	}

	/** Attach a callback to wpcom_vip_use_custom_sso in both the shim registry and a WP_Hook-shaped $wp_filter. */
	private function attach_2fa( $callback, int $priority ): void {
		add_filter( 'wpcom_vip_use_custom_sso', $callback, $priority );
		if ( ! isset( $GLOBALS['wp_filter']['wpcom_vip_use_custom_sso'] ) ) {
			$GLOBALS['wp_filter']['wpcom_vip_use_custom_sso'] = new WP_Hook();
		}
		$id = is_string( $callback ) ? $callback : spl_object_hash( (object) $callback );
		$GLOBALS['wp_filter']['wpcom_vip_use_custom_sso']->callbacks[ $priority ][ $id ] = [ 'function' => $callback, 'accepted_args' => 1 ];
		ksort( $GLOBALS['wp_filter']['wpcom_vip_use_custom_sso']->callbacks );
	}

	private function sp_keypair( int $days = 365 ): array {
		[ $key, $cert ] = self::keypair( $days, 'unit-test-sp' );
		putenv( 'VIP_SAML_SP_CERT=' . self::body( $cert ) );
		putenv( 'VIP_SAML_SP_KEY=' . self::body( $key ) );
		return [ $key, $cert ];
	}

	/** The upstream admin builder at priority 10 (settings screen / pasted metadata), plus finalize at 20. */
	private function ui_builder( $value ): void {
		foreach ( [ 'VIP_SAML_IDP_ENTITY_ID', 'VIP_SAML_IDP_SSO_URL', 'VIP_SAML_IDP_CERT', 'VIP_SAML_IDP_SLO_URL' ] as $n ) {
			putenv( $n );
		}
		add_filter( 'wpsimplesaml_config', fn() => $value, 10 );
	}

	private function ui_config( array $idp_overrides = [], array $sp_overrides = [] ): array {
		[ , $cert ] = self::idp();
		return [
			'sp'  => array_merge( [
				'entityId'                 => 'https://example.com/',
				'assertionConsumerService' => [ 'url' => 'https://example.com/sso/verify/' ],
			], $sp_overrides ),
			'idp' => array_merge( [
				'entityId'            => 'https://ui-idp.example.org/metadata',
				'singleSignOnService' => [ 'url' => 'https://ui-idp.example.org/sso' ],
				'singleLogoutService' => [ 'url' => 'https://ui-idp.example.org/slo' ],
				'x509cert'            => self::body( $cert ),
			], $idp_overrides ),
		];
	}

	/** The plugin's own wiring, as bootstrap() does it. */
	private bool $wired = false;

	private function wire(): void {
		if ( $this->wired ) {
			return;
		}
		$this->wired = true;
		add_filter( 'wpsimplesaml_config', 'WPVIP\\SSO\\Config\\finalize', 20 );
		add_filter( 'wpsimplesaml_force', 'WPVIP\\SSO\\Security\\force_sso', 20 );
		add_filter( 'wpsimplesaml_network_activated', 'WPVIP\\SSO\\network_mode', 10 );
	}

	/** Adapter: the only line that names the function under test. */
	private function preflight( array $args = [] ): array {
		$file = dirname( __DIR__, 2 ) . '/src/preflight.php';
		if ( ! function_exists( 'WPVIP\\SSO\\Preflight\\run' ) && is_file( $file ) ) {
			require_once $file;
		}
		$this->assertTrue( function_exists( 'WPVIP\\SSO\\Preflight\\run' ), 'AC2: WPVIP\\SSO\\Preflight\\run( array $args ): array in src/preflight.php does not exist' );

		if ( isset( $args['expiry-warn-days'] ) ) {
			$args['expiry_warn_days'] = $args['expiry-warn-days'];
		}

		$this->wire();
		$result = \WPVIP\SSO\Preflight\run( $args );
		$this->assertIsArray( $result );
		$this->assertArrayHasKey( 'checks', $result );

		return $result;
	}

	private function check( array $result, string $id ): array {
		foreach ( $result['checks'] as $check ) {
			if ( ( $check['id'] ?? null ) === $id ) {
				return $check;
			}
		}
		$this->fail( "check $id missing from output" );
	}

	private function assert_status( string $expected, array $result, string $id, string $why = '' ): array {
		$check = $this->check( $result, $id );
		$this->assertSame( $expected, $check['status'], trim( "$id: $why " ) . ' (message: ' . ( $check['message'] ?? '' ) . ')' );
		return $check;
	}

	private function assert_not_flagged( array $result, string $id, string $why = '' ): array {
		$check = $this->check( $result, $id );
		$this->assertContains( $check['status'], [ 'pass', 'skip' ], trim( "$id: $why " ) . ' (message: ' . ( $check['message'] ?? '' ) . ')' );
		return $check;
	}

	/**
	 * Separate processes print PHP 8.4+ deprecations from vendored php-saml
	 * (implicit nullable parameters) when it autoloads, and PHPUnit turns any
	 * child output into an error. Silence display only; nothing asserted
	 * depends on it, and the parent process behaves the same way already.
	 */
	private static function quiet_vendor_deprecations(): void {
		ini_set( 'display_errors', '0' );
		ini_set( 'log_errors', '0' );
	}

	private static function json( array $result ): string {
		return (string) json_encode( $result, JSON_UNESCAPED_SLASHES );
	}

	// ------------------------------------------------------------------
	// Envelope and shape (Expected Output, AC2)
	// ------------------------------------------------------------------

	public function test_shape_ready_site_returns_the_documented_envelope(): void {
		$result = $this->preflight();

		$this->assertSame( \WPVIP\SSO\VERSION, $result['plugin_version'] ?? null );
		$this->assertSame( rtrim( home_url(), '/' ), rtrim( (string) ( $result['site'] ?? '' ), '/' ), 'site is home_url' );
		$this->assertIsBool( $result['network_mode'] ?? null );
		$this->assertTrue( $result['ready'] ?? null, 'healthy site is ready: ' . self::json( $result ) );
		$this->assertSame( [ 'pass', 'warn', 'fail', 'skip' ], array_keys( $result['summary'] ?? [] ), 'summary keys and order' );
		$this->assertSame( 0, $result['summary']['fail'] );
	}

	public function test_shape_every_check_id_present_once_in_ticket_order(): void {
		$ids = array_column( $this->preflight()['checks'], 'id' );

		$this->assertSame( self::IDS, $ids );
	}

	public function test_shape_every_check_has_a_valid_status_and_a_one_line_message(): void {
		foreach ( $this->preflight()['checks'] as $check ) {
			$this->assertContains( $check['status'] ?? null, [ 'pass', 'warn', 'fail', 'skip' ], $check['id'] );
			$this->assertIsString( $check['message'] ?? null, $check['id'] );
			$this->assertNotSame( '', trim( $check['message'] ), $check['id'] . ' message empty' );
			$this->assertStringNotContainsString( "\n", $check['message'], $check['id'] . ' message is one line' );
			if ( array_key_exists( 'detail', $check ) ) {
				$this->assertTrue( is_array( $check['detail'] ) || is_object( $check['detail'] ), $check['id'] . ' detail is an object' );
			}
		}
	}

	public function test_shape_summary_counts_match_the_checks(): void {
		$this->sp_keypair( 10 ); // force at least one warn
		$result = $this->preflight();
		$counts = array_count_values( array_column( $result['checks'], 'status' ) ) + [ 'pass' => 0, 'warn' => 0, 'fail' => 0, 'skip' => 0 ];

		foreach ( [ 'pass', 'warn', 'fail', 'skip' ] as $s ) {
			$this->assertSame( $counts[ $s ], $result['summary'][ $s ], "summary.$s" );
		}
		$this->assertSame( count( self::IDS ), array_sum( $result['summary'] ) );
	}

	public function test_shape_warnings_do_not_make_a_site_unready(): void {
		putenv( 'VIP_SAML_IDP_SLO_URL' ); // idp_endpoints warn
		$result = $this->preflight();

		$this->assert_status( 'warn', $result, 'idp_endpoints' );
		$this->assertTrue( $result['ready'] );
	}

	public function test_shape_any_fail_makes_ready_false(): void {
		putenv( 'VIP_SAML_SP_CERT=' . self::body( self::idp()[1] ) ); // cert without key
		$result = $this->preflight();

		$this->assertGreaterThan( 0, $result['summary']['fail'] );
		$this->assertFalse( $result['ready'] );
	}

	public function test_shape_output_is_json_encodable_with_scalar_and_object_values_only(): void {
		$result = $this->preflight();
		$json   = json_encode( $result );

		$this->assertNotFalse( $json, json_last_error_msg() );
		$this->assertSame( json_decode( $json, true ), json_decode( json_encode( json_decode( $json, true ) ), true ) );
	}

	// ------------------------------------------------------------------
	// kill_switch
	// ------------------------------------------------------------------

	public function test_kill_switch_pass_when_off(): void {
		$this->assert_status( 'pass', $this->preflight(), 'kill_switch' );
	}

	public function test_kill_switch_fail_when_on_and_config_checks_skip(): void {
		putenv( 'VIP_SAML_KILL_SWITCH=true' );
		$result = $this->preflight();

		$this->assert_status( 'fail', $result, 'kill_switch' );
		foreach ( self::CONFIG_DEPENDENT as $id ) {
			$check = $this->assert_status( 'skip', $result, $id, 'config-dependent under kill switch' );
			$this->assertSame( 'Kill switch is on.', $check['message'], $id );
		}
		foreach ( $result['checks'] as $check ) {
			if ( 'kill_switch' !== $check['id'] ) {
				$this->assertNotSame( 'fail', $check['status'], $check['id'] . ' must not add a second fail under the kill switch' );
			}
		}
		$this->assertFalse( $result['ready'] );
	}

	public function test_kill_switch_from_dashboard_env_var_is_reported(): void {
		$GLOBALS['__vip_env']['WPVIP_SSO_KILL_SWITCH'] = 'true';

		$this->assert_status( 'fail', $this->preflight(), 'kill_switch' );
	}

	// ------------------------------------------------------------------
	// config
	// ------------------------------------------------------------------

	public function test_config_pass_when_settings_accept_it(): void {
		$this->assert_status( 'pass', $this->preflight(), 'config' );
	}

	public function test_config_fail_when_nothing_is_configured(): void {
		foreach ( [ 'VIP_SAML_IDP_ENTITY_ID', 'VIP_SAML_IDP_SSO_URL', 'VIP_SAML_IDP_CERT', 'VIP_SAML_IDP_SLO_URL' ] as $n ) {
			putenv( $n );
		}
		$result = $this->preflight();

		$this->assert_status( 'fail', $result, 'config' );
		$this->assertFalse( $result['ready'] );
	}

	public function test_config_fail_when_onelogin_settings_rejects_it(): void {
		$this->ui_builder( $this->ui_config( [ 'singleSignOnService' => [ 'url' => 'not a url' ] ] ) );

		$this->assert_status( 'fail', $this->preflight(), 'config' );
	}

	public function test_config_fail_carries_upstream_wp_error_text_without_fatal(): void {
		$this->ui_builder( new WP_Error( 'invalid-idp-metadata', 'Upstream says the IdP metadata is missing 9f3c' ) );

		$check = $this->assert_status( 'fail', $this->preflight(), 'config' );
		$this->assertStringContainsString( 'Upstream says the IdP metadata is missing 9f3c', $check['message'] );
	}

	/** SecUnit ruling after QA r1 (QA-003-3): a fresh install says no IdP is configured, not only "Invalid IdP XML metadata". */
	public function test_config_fail_on_a_fresh_install_says_no_identity_provider_is_configured(): void {
		$this->ui_builder( new WP_Error( 'invalid-idp-metadata', 'Invalid IdP XML metadata' ) );

		$check = $this->assert_status( 'fail', $this->preflight(), 'config' );
		$this->assertStringContainsStringIgnoringCase( 'no identity provider is configured', $check['message'] );
	}

	/** Guard for the ruling: pasted metadata that does not parse is not reported as "no identity provider". */
	public function test_config_fail_with_pasted_but_broken_metadata_does_not_claim_no_identity_provider(): void {
		// Upstream hands pasted metadata to the builder through this filter
		// (Admin\get_config_from_db reads sso_idp_metadata); the unit shim
		// does not load upstream's admin hooks, so supply it the same way.
		add_filter( 'wpsimplesaml_idp_metadata_xml', fn() => '<EntityDescriptor broken', 10 );
		$this->ui_builder( new WP_Error( 'invalid-idp-metadata', 'Invalid IdP XML metadata' ) );

		$check = $this->assert_status( 'fail', $this->preflight(), 'config' );
		$this->assertStringNotContainsStringIgnoringCase( 'no identity provider is configured', $check['message'] );
		$this->assertStringContainsString( 'Invalid IdP XML metadata', $check['message'] );
	}

	// ------------------------------------------------------------------
	// config_sources
	// ------------------------------------------------------------------

	public function test_config_sources_pass_off_vip_with_server_env(): void {
		// Not a VIP environment (no VIP_GO_* constants in this process): legacy env is fine.
		$this->assert_not_flagged( $this->preflight(), 'config_sources' );
	}

	public function test_config_sources_pass_with_dashboard_env_vars(): void {
		[ , $cert ] = self::idp();
		foreach ( [ 'VIP_SAML_IDP_ENTITY_ID', 'VIP_SAML_IDP_SSO_URL', 'VIP_SAML_IDP_CERT', 'VIP_SAML_IDP_SLO_URL' ] as $n ) {
			putenv( $n );
		}
		$GLOBALS['__vip_env'] = [
			'WPVIP_SSO_IDP_ENTITY_ID' => 'https://idp.example.gov/metadata',
			'WPVIP_SSO_IDP_SSO_URL'   => 'https://idp.example.gov/sso',
			'WPVIP_SSO_IDP_SLO_URL'   => 'https://idp.example.gov/slo',
			'WPVIP_SSO_IDP_CERT'      => self::body( $cert ),
		];

		$result = $this->preflight();
		$this->assert_status( 'pass', $result, 'config' );
		$this->assert_not_flagged( $result, 'config_sources' );
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_config_sources_fail_when_vip_sso_config_is_not_an_array(): void {
		self::quiet_vendor_deprecations();
		define( 'VIP_SSO_CONFIG', 'not-an-array' );

		$result = $this->preflight();
		$this->assert_status( 'fail', $result, 'config_sources' );
		$this->assertFalse( $result['ready'] );
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_config_sources_pass_when_vip_sso_config_is_an_array(): void {
		self::quiet_vendor_deprecations();
		define( 'VIP_SSO_CONFIG', [ 'nameid_format' => 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress' ] );

		$this->assert_not_flagged( $this->preflight(), 'config_sources' );
	}

	/**
	 * A VIP environment, marked every way the platform marks one.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_config_sources_warn_for_legacy_vip_saml_server_env_on_vip(): void {
		self::quiet_vendor_deprecations();
		define( 'VIP_GO_APP_ENVIRONMENT', 'production' );
		define( 'VIP_GO_ENV', 'production' );
		define( 'WPCOM_IS_VIP_ENV', true );

		$check = $this->assert_status( 'warn', $this->preflight(), 'config_sources' );
		$this->assertStringContainsString( 'VIP_SAML_IDP_SSO_URL', self::json( $check ), 'names the legacy setting, not its value' );
		$this->assertStringNotContainsString( 'https://idp.example.gov/sso', self::json( $check ), 'reports the source, never the value' );
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_config_sources_pass_on_vip_when_values_come_from_dashboard_env_vars(): void {
		self::quiet_vendor_deprecations();
		define( 'VIP_GO_APP_ENVIRONMENT', 'production' );
		define( 'VIP_GO_ENV', 'production' );
		define( 'WPCOM_IS_VIP_ENV', true );
		[ , $cert ] = self::idp();
		foreach ( [ 'VIP_SAML_IDP_ENTITY_ID', 'VIP_SAML_IDP_SSO_URL', 'VIP_SAML_IDP_CERT', 'VIP_SAML_IDP_SLO_URL' ] as $n ) {
			putenv( $n );
		}
		$GLOBALS['__vip_env'] = [
			'WPVIP_SSO_IDP_ENTITY_ID' => 'https://idp.example.gov/metadata',
			'WPVIP_SSO_IDP_SSO_URL'   => 'https://idp.example.gov/sso',
			'WPVIP_SSO_IDP_SLO_URL'   => 'https://idp.example.gov/slo',
			'WPVIP_SSO_IDP_CERT'      => self::body( $cert ),
		];

		$this->assert_not_flagged( $this->preflight(), 'config_sources' );
	}

	// ------------------------------------------------------------------
	// idp_certificate
	// ------------------------------------------------------------------

	public function test_idp_certificate_pass_for_a_valid_bare_base64_cert(): void {
		$this->assert_status( 'pass', $this->preflight(), 'idp_certificate' );
	}

	public function test_idp_certificate_pass_for_armored_pem_with_literal_backslash_n(): void {
		// Env PEM with literal "\n" sequences (normalize_pem's input shape).
		putenv( 'VIP_SAML_IDP_CERT=' . str_replace( "\n", '\\n', trim( self::idp()[1] ) ) );

		$this->assert_status( 'pass', $this->preflight(), 'idp_certificate' );
	}

	public function test_idp_certificate_fail_when_the_cert_does_not_parse(): void {
		putenv( 'VIP_SAML_IDP_CERT=MIICnotacertificateatall' );

		$result = $this->preflight();
		$this->assert_status( 'fail', $result, 'idp_certificate' );
		$this->assertFalse( $result['ready'] );
	}

	public function test_idp_certificate_fail_when_expired_with_date_message_and_iso_not_after(): void {
		[ , $cert ] = self::keypair( -1, 'expired-idp' );
		putenv( 'VIP_SAML_IDP_CERT=' . self::body( $cert ) );
		$not_after = self::not_after( $cert );

		$check = $this->assert_status( 'fail', $this->preflight(), 'idp_certificate' );

		$this->assertSame( 'IdP signing certificate expired on ' . gmdate( 'Y-m-d', $not_after ) . '.', $check['message'] );
		$detail = (array) ( $check['detail'] ?? [] );
		$this->assertArrayHasKey( 'not_after', $detail );
		$this->assertMatchesRegularExpression( '/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(Z|\+00:00)$/', (string) $detail['not_after'], 'ISO 8601 UTC' );
		$this->assertSame( $not_after, strtotime( (string) $detail['not_after'] ) );
	}

	public function test_idp_certificate_warn_when_expiring_inside_the_default_30_day_window(): void {
		// Pin "now" to 11:00 UTC today and expire the cert 10 days and 1 hour
		// later (12:00 UTC, 10 calendar days out). Anchoring on wall-clock
		// time() put notAfter on the 11th calendar day whenever the suite ran
		// between 23:00 and 24:00 UTC, so the expected "(10 days)" was wrong
		// in that hour (QA r2 test bug, not a product defect).
		$now = (int) ( floor( time() / DAY_IN_SECONDS ) * DAY_IN_SECONDS ) + 11 * HOUR_IN_SECONDS;
		[ , $cert ] = self::cert_between( $now - DAY_IN_SECONDS, $now + 10 * DAY_IN_SECONDS + HOUR_IN_SECONDS, 'soon-idp' );
		putenv( 'VIP_SAML_IDP_CERT=' . self::body( $cert ) );
		$date = gmdate( 'Y-m-d', self::not_after( $cert ) );
		$this->assertSame( gmdate( 'Y-m-d', $now + 10 * DAY_IN_SECONDS ), $date, 'fixture: notAfter is 10 calendar days after the pinned now' );

		$check = $this->assert_status( 'warn', $this->preflight( [ 'now' => $now ] ), 'idp_certificate' );

		$this->assertSame( 'IdP signing certificate expires on ' . $date . ' (10 days).', $check['message'] );
	}

	public function test_idp_certificate_pass_when_expiry_is_outside_a_narrower_window(): void {
		[ , $cert ] = self::keypair( 10, 'soon-idp' );
		putenv( 'VIP_SAML_IDP_CERT=' . self::body( $cert ) );

		$this->assert_status( 'pass', $this->preflight( [ 'expiry-warn-days' => 5 ] ), 'idp_certificate' );
	}

	public function test_idp_certificate_warn_when_a_wider_window_covers_the_expiry(): void {
		// Valid for 60 days: pass by default, warn with a 90-day window.
		[ , $cert ] = self::keypair( 60, 'later-idp' );
		putenv( 'VIP_SAML_IDP_CERT=' . self::body( $cert ) );

		$this->assert_status( 'pass', $this->preflight(), 'idp_certificate' );
		$this->assert_status( 'warn', $this->preflight( [ 'expiry-warn-days' => 90 ] ), 'idp_certificate' );
	}

	public function test_idp_certificate_fail_when_the_rotation_cert_in_x509certmulti_is_expired(): void {
		[ , $old ] = self::keypair( -1, 'expired-rotation' );
		putenv( 'VIP_SAML_IDP_CERT_NEW=' . self::body( $old ) );

		$this->assert_status( 'fail', $this->preflight(), 'idp_certificate', 'each x509certMulti.signing cert is checked' );
	}

	public function test_idp_certificate_fail_when_the_rotation_cert_does_not_parse(): void {
		putenv( 'VIP_SAML_IDP_CERT_NEW=MIICgarbagegarbage' );

		$this->assert_status( 'fail', $this->preflight(), 'idp_certificate' );
	}

	public function test_idp_certificate_pass_with_a_valid_rotation_cert(): void {
		[ , $next ] = self::keypair( 400, 'next-idp' );
		putenv( 'VIP_SAML_IDP_CERT_NEW=' . self::body( $next ) );

		$this->assert_status( 'pass', $this->preflight(), 'idp_certificate' );
	}

	public function test_idp_certificate_warn_when_config_uses_only_a_fingerprint(): void {
		$config = $this->ui_config();
		unset( $config['idp']['x509cert'] );
		$config['idp']['certFingerprint']          = openssl_x509_fingerprint( self::idp()[1], 'sha256' );
		$config['idp']['certFingerprintAlgorithm'] = 'sha256';
		$this->ui_builder( $config );

		$this->assert_status( 'warn', $this->preflight(), 'idp_certificate' );
	}

	// ------------------------------------------------------------------
	// idp_endpoints
	// ------------------------------------------------------------------

	public function test_idp_endpoints_pass_with_https_sso_and_slo(): void {
		$this->assert_status( 'pass', $this->preflight(), 'idp_endpoints' );
	}

	public function test_idp_endpoints_fail_with_http_sso_url_outside_local(): void {
		putenv( 'VIP_SAML_IDP_SSO_URL=http://idp.example.gov/sso' );

		$result = $this->preflight();
		$this->assert_status( 'fail', $result, 'idp_endpoints' );
		$this->assertFalse( $result['ready'] );
	}

	/** @dataProvider non_local_environments */
	public function test_idp_endpoints_fail_with_http_sso_url_in_every_non_local_environment( string $env ): void {
		$GLOBALS['__wp_environment_type'] = $env;
		putenv( 'VIP_SAML_IDP_SSO_URL=http://idp.example.gov/sso' );

		$this->assert_status( 'fail', $this->preflight(), 'idp_endpoints', $env );
	}

	public function non_local_environments(): array {
		return [ [ 'production' ], [ 'staging' ], [ 'development' ] ];
	}

	public function test_idp_endpoints_http_sso_url_allowed_on_local(): void {
		$GLOBALS['__wp_environment_type'] = 'local';
		putenv( 'VIP_SAML_IDP_SSO_URL=http://localhost:8091/realms/vip-e2e/protocol/saml' );

		$this->assertNotSame( 'fail', $this->check( $this->preflight(), 'idp_endpoints' )['status'] );
	}

	public function test_idp_endpoints_warn_without_an_slo_url(): void {
		putenv( 'VIP_SAML_IDP_SLO_URL' );

		$this->assert_status( 'warn', $this->preflight(), 'idp_endpoints' );
	}

	public function test_idp_endpoints_https_check_is_case_insensitive_on_the_scheme_only(): void {
		putenv( 'VIP_SAML_IDP_SSO_URL=HTTPS://idp.example.gov/sso' );

		$this->assertNotSame( 'fail', $this->check( $this->preflight(), 'idp_endpoints' )['status'] );
	}

	// ------------------------------------------------------------------
	// sp_endpoints
	// ------------------------------------------------------------------

	public function test_sp_endpoints_pass_when_acs_is_the_url_the_plugin_serves(): void {
		$this->assert_status( 'pass', $this->preflight(), 'sp_endpoints' );
	}

	public function test_sp_endpoints_fail_when_acs_differs_from_sp_home_url_verify(): void {
		$this->ui_builder( $this->ui_config( [], [ 'assertionConsumerService' => [ 'url' => 'https://example.com/wrong/acs/' ] ] ) );

		$result = $this->preflight();
		$this->assert_status( 'fail', $result, 'sp_endpoints' );
		$this->assertFalse( $result['ready'] );
	}

	public function test_sp_endpoints_fail_when_sp_entity_id_is_empty(): void {
		$this->ui_builder( $this->ui_config( [], [ 'entityId' => '' ] ) );

		$this->assert_status( 'fail', $this->preflight(), 'sp_endpoints' );
	}

	public function test_sp_endpoints_warn_when_home_url_is_not_https_outside_local(): void {
		// The bootstrap shim hard-codes https://example.com. A dev-extended
		// shim must honor one of these for this path to be testable; if
		// neither works this fails loudly rather than skipping.
		$GLOBALS['__wp_home_url'] = 'http://example.com';
		add_filter( 'home_url', fn( $url ) => preg_replace( '#^https://#', 'http://', (string) $url ), 10 );
		$this->assertStringStartsWith( 'http://', home_url( '/' ), 'harness gap: tests/bootstrap.php home_url() cannot return a non-https URL (needs $GLOBALS[\'__wp_home_url\'] or the home_url filter)' );

		$this->assert_status( 'warn', $this->preflight(), 'sp_endpoints' );
	}

	public function test_sp_endpoints_network_mode_subsite_reports_the_main_site_as_sp(): void {
		$GLOBALS['__wp_is_multisite'] = true;
		$GLOBALS['__wp_current_blog'] = 2;

		$result = $this->preflight();
		$this->assertTrue( $result['network_mode'] );
		$this->assert_status( 'pass', $result, 'sp_endpoints', 'ACS is the main site in network mode' );
		$this->assertStringContainsString( 'https://main.example.com', self::json( $this->check( $result, 'sp_endpoints' ) ), 'subsite run reports that the SP is the main site' );
	}

	// ------------------------------------------------------------------
	// sp_keypair
	// ------------------------------------------------------------------

	public function test_sp_keypair_not_flagged_when_neither_is_set(): void {
		$this->assert_not_flagged( $this->preflight(), 'sp_keypair' );
	}

	public function test_sp_keypair_pass_with_a_matching_pair_as_bare_bodies(): void {
		$this->sp_keypair();

		$this->assert_status( 'pass', $this->preflight(), 'sp_keypair' );
	}

	public function test_sp_keypair_fail_cert_without_key_with_exact_message(): void {
		[ , $cert ] = self::keypair( 365, 'sp' );
		putenv( 'VIP_SAML_SP_CERT=' . self::body( $cert ) );

		$result = $this->preflight();
		$check  = $this->assert_status( 'fail', $result, 'sp_keypair' );
		$this->assertSame( 'VIP_SAML_SP_CERT is set without VIP_SAML_SP_KEY; the certificate is ignored.', $check['message'] );
		$this->assertFalse( $result['ready'] );
	}

	public function test_sp_keypair_fail_key_without_cert(): void {
		[ $key ] = self::keypair( 365, 'sp' );
		putenv( 'VIP_SAML_SP_KEY=' . self::body( $key ) );

		$check = $this->assert_status( 'fail', $this->preflight(), 'sp_keypair' );
		$this->assertStringContainsString( 'VIP_SAML_SP_KEY', $check['message'] );
	}

	public function test_sp_keypair_fail_when_the_cert_does_not_parse(): void {
		[ $key ] = self::keypair( 365, 'sp' );
		putenv( 'VIP_SAML_SP_CERT=MIICnotacert' );
		putenv( 'VIP_SAML_SP_KEY=' . self::body( $key ) );

		$this->assert_status( 'fail', $this->preflight(), 'sp_keypair' );
	}

	public function test_sp_keypair_fail_when_the_cert_is_expired(): void {
		$this->sp_keypair( -1 );

		$this->assert_status( 'fail', $this->preflight(), 'sp_keypair' );
	}

	public function test_sp_keypair_fail_when_the_key_does_not_match_the_cert(): void {
		[ , $cert ]  = self::keypair( 365, 'sp-a' );
		[ $other ]   = self::keypair( 365, 'sp-b' );
		putenv( 'VIP_SAML_SP_CERT=' . self::body( $cert ) );
		putenv( 'VIP_SAML_SP_KEY=' . self::body( $other ) );

		$this->assert_status( 'fail', $this->preflight(), 'sp_keypair' );
	}

	public function test_sp_keypair_fail_when_the_key_is_garbage(): void {
		[ , $cert ] = self::keypair( 365, 'sp' );
		putenv( 'VIP_SAML_SP_CERT=' . self::body( $cert ) );
		putenv( 'VIP_SAML_SP_KEY=MIIEnotakey' );

		$this->assert_status( 'fail', $this->preflight(), 'sp_keypair' );
	}

	public function test_sp_keypair_warn_when_the_cert_expires_inside_the_window(): void {
		$this->sp_keypair( 10 );

		$this->assert_status( 'warn', $this->preflight(), 'sp_keypair' );
	}

	public function test_sp_keypair_pass_when_window_is_narrower_than_the_remaining_validity(): void {
		$this->sp_keypair( 10 );

		$this->assert_status( 'pass', $this->preflight( [ 'expiry-warn-days' => 5 ] ), 'sp_keypair' );
	}

	// ------------------------------------------------------------------
	// signature_policy (never fails; warns when assertions need not be signed)
	// ------------------------------------------------------------------

	public function test_signature_policy_pass_when_signed_assertions_are_required(): void {
		$this->sp_keypair(); // keypair site: wantAssertionsSigned is true on main and after PA-002

		$this->assert_status( 'pass', $this->preflight(), 'signature_policy' );
	}

	public function test_signature_policy_warn_when_want_assertions_signed_is_false(): void {
		$this->sp_keypair();
		putenv( 'VIP_SAML_WANT_ASSERTIONS_SIGNED=false' );

		$this->assert_status( 'warn', $this->preflight(), 'signature_policy' );
	}

	public function test_signature_policy_reads_the_effective_config_after_every_filter(): void {
		$this->sp_keypair();
		add_filter( 'vip_simple_saml_settings', function ( $c ) {
			$c['security']['wantAssertionsSigned'] = false;
			return $c;
		} );

		$this->assert_status( 'warn', $this->preflight(), 'signature_policy' );
	}

	/**
	 * Added at verify r1. Security SEC-1 (routed by SecUnit in fix round 1)
	 * extends the ticket table: strict mode off in the final settings fails,
	 * php-saml debug on fails (PA-067, SecUnit ruling). The "never fails" test below still holds for
	 * the ticket's own condition, wantAssertionsSigned false.
	 */
	public function test_signature_policy_fail_when_a_later_filter_turns_strict_mode_off_sec_1(): void {
		$this->sp_keypair();
		add_filter( 'vip_simple_saml_settings', function ( $c ) {
			$c['strict'] = false;
			return $c;
		} );

		$check = $this->assert_status( 'fail', $this->preflight(), 'signature_policy' );
		$this->assertStringContainsStringIgnoringCase( 'strict', $check['message'] );
	}

	public function test_signature_policy_fail_when_a_later_filter_turns_php_saml_debug_on_sec_1(): void {
		$this->sp_keypair();
		add_filter( 'vip_simple_saml_settings', function ( $c ) {
			$c['debug'] = true;
			return $c;
		} );

		$check = $this->assert_status( 'fail', $this->preflight(), 'signature_policy' );
		$this->assertStringContainsStringIgnoringCase( 'debug', $check['message'] );
	}

	public function test_signature_policy_never_fails(): void {
		$this->sp_keypair();
		putenv( 'VIP_SAML_WANT_ASSERTIONS_SIGNED=false' );
		putenv( 'VIP_SAML_WANT_MESSAGES_SIGNED=false' );

		$this->assertNotSame( 'fail', $this->check( $this->preflight(), 'signature_policy' )['status'] );
	}

	// ------------------------------------------------------------------
	// role_map
	// ------------------------------------------------------------------

	public function test_role_map_pass_with_existing_non_privileged_roles(): void {
		putenv( 'VIP_SAML_ROLE_MAP={"CMS-Editors":"editor","CMS-Writers":["author","contributor"]}' );
		putenv( 'VIP_SAML_DEFAULT_ROLE=subscriber' );

		$this->assert_status( 'pass', $this->preflight(), 'role_map' );
	}

	public function test_role_map_fail_names_the_missing_role_and_lists_privileged_groups(): void {
		putenv( 'VIP_SAML_ROLE_MAP={"wp-admins":"administrator","editors":"edtor"}' );

		$result = $this->preflight();
		$check  = $this->assert_status( 'fail', $result, 'role_map' );

		$this->assertStringContainsString( 'edtor', self::json( $check ), 'names edtor as a role that does not exist' );
		$detail = json_decode( json_encode( $check['detail'] ?? [] ), true );
		$this->assertArrayHasKey( 'privileged_groups', $detail );
		$this->assertContains( 'wp-admins', (array) $detail['privileged_groups'] );
		$this->assertNotContains( 'editors', (array) $detail['privileged_groups'] );
		$this->assertFalse( $result['ready'] );
	}

	public function test_role_map_fail_reads_the_settings_screen_map_not_only_env(): void {
		// `status` counts only the env map; preflight must not repeat that.
		$GLOBALS['__wp_options']['vip_simple_saml_settings'] = [ 'role_map' => [ 'staff' => 'edtor' ] ];

		$check = $this->assert_status( 'fail', $this->preflight(), 'role_map' );
		$this->assertStringContainsString( 'edtor', self::json( $check ) );
	}

	public function test_role_map_fail_when_a_role_inside_a_list_does_not_exist(): void {
		putenv( 'VIP_SAML_ROLE_MAP={"CMS-Writers":["author","ghostwriter"]}' );

		$check = $this->assert_status( 'fail', $this->preflight(), 'role_map' );
		$this->assertStringContainsString( 'ghostwriter', self::json( $check ) );
	}

	public function test_role_map_fail_when_the_default_role_does_not_exist(): void {
		putenv( 'VIP_SAML_ROLE_MAP={"CMS-Editors":"editor"}' );
		putenv( 'VIP_SAML_DEFAULT_ROLE=ghost' );

		$check = $this->assert_status( 'fail', $this->preflight(), 'role_map' );
		$this->assertStringContainsString( 'ghost', self::json( $check ) );
	}

	public function test_role_map_warn_when_a_group_maps_to_administrator(): void {
		putenv( 'VIP_SAML_ROLE_MAP={"wp-admins":"administrator","CMS-Editors":"editor"}' );

		$check  = $this->assert_status( 'warn', $this->preflight(), 'role_map' );
		$detail = json_decode( json_encode( $check['detail'] ?? [] ), true );
		$this->assertSame( [ 'wp-admins' ], array_values( (array) ( $detail['privileged_groups'] ?? [] ) ) );
	}

	public function test_role_map_warn_is_by_capability_not_by_role_name(): void {
		$GLOBALS['__wp_roles']['site_owner'] = [ 'read' => true, 'manage_options' => true ];
		putenv( 'VIP_SAML_ROLE_MAP={"owners":"site_owner"}' );

		$check  = $this->assert_status( 'warn', $this->preflight(), 'role_map' );
		$detail = json_decode( json_encode( $check['detail'] ?? [] ), true );
		$this->assertContains( 'owners', (array) ( $detail['privileged_groups'] ?? [] ) );
	}

	public function test_role_map_warn_when_a_group_maps_to_network_admin(): void {
		$GLOBALS['__wp_is_multisite'] = true;
		putenv( 'VIP_SAML_ROLE_MAP={"CMS-Super":{"network":["superadmin"]},"CMS-Editors":"editor"}' );

		$result = $this->preflight();
		$check  = $this->assert_status( 'warn', $result, 'role_map', 'superadmin is network admin, not a missing role' );
		$this->assertStringContainsString( 'CMS-Super', self::json( $check ) );
	}

	public function test_role_map_warn_when_the_default_role_is_privileged(): void {
		putenv( 'VIP_SAML_ROLE_MAP={"CMS-Editors":"editor"}' );
		putenv( 'VIP_SAML_DEFAULT_ROLE=administrator' );

		$this->assert_status( 'warn', $this->preflight(), 'role_map' );
	}

	public function test_role_map_warn_when_map_is_empty_but_a_group_attribute_is_set(): void {
		putenv( 'VIP_SAML_ROLE_ATTRIBUTE=memberOf' );

		$this->assert_status( 'warn', $this->preflight(), 'role_map' );
	}

	public function test_role_map_warn_when_settings_screen_sets_a_group_attribute_without_a_map(): void {
		$GLOBALS['__wp_options']['vip_simple_saml_settings'] = [ 'role_attribute' => 'memberOf' ];

		$this->assert_status( 'warn', $this->preflight(), 'role_map' );
	}

	public function test_role_map_unicode_group_names_survive_into_the_detail(): void {
		putenv( 'VIP_SAML_ROLE_MAP=' . json_encode( [ "Админы-\u{1F510}" => 'administrator' ] ) );

		$check  = $this->assert_status( 'warn', $this->preflight(), 'role_map' );
		$detail = json_decode( json_encode( $check['detail'] ?? [] ), true );
		$this->assertContains( "Админы-\u{1F510}", (array) ( $detail['privileged_groups'] ?? [] ) );
	}

	public function test_role_map_large_map_is_checked_by_role_name_without_enumerating_users(): void {
		$map = [];
		for ( $i = 0; $i < 2000; $i++ ) {
			$map[ "group-$i" ] = 0 === $i % 2 ? 'editor' : 'author';
		}
		putenv( 'VIP_SAML_ROLE_MAP=' . json_encode( $map ) );
		$GLOBALS['__wp_users'] = [];
		$scans_before          = $GLOBALS['__wp_meta_value_scans'] ?? 0;

		$start  = microtime( true );
		$result = $this->preflight();

		$this->assert_status( 'pass', $result, 'role_map' );
		$this->assertLessThan( 2.0, microtime( true ) - $start, 'NFR: under 2 s' );
		$this->assertSame( $scans_before, $GLOBALS['__wp_meta_value_scans'] ?? 0, 'no user meta scans' );
	}

	// ------------------------------------------------------------------
	// force_sso
	// ------------------------------------------------------------------

	public function test_force_sso_pass_when_not_forced(): void {
		$this->assert_status( 'pass', $this->preflight(), 'force_sso' );
	}

	public function test_force_sso_pass_when_forced_with_vip_support_on(): void {
		putenv( 'VIP_SAML_FORCE=true' );
		putenv( 'VIP_SAML_ALLOW_VIP_SUPPORT=true' );

		$this->assert_status( 'pass', $this->preflight(), 'force_sso' );
	}

	public function test_force_sso_warn_when_forced_and_vip_support_off(): void {
		putenv( 'VIP_SAML_FORCE=true' );
		putenv( 'VIP_SAML_ALLOW_VIP_SUPPORT=false' );

		$result = $this->preflight();
		$this->assert_status( 'warn', $result, 'force_sso' );
		$this->assertTrue( $result['ready'], 'warn only' );
	}

	public function test_force_sso_warn_when_settings_screen_turns_vip_support_off(): void {
		putenv( 'VIP_SAML_FORCE=true' );
		$GLOBALS['__wp_options']['vip_simple_saml_settings'] = [ 'allow_vip_support' => false ];

		$this->assert_status( 'warn', $this->preflight(), 'force_sso' );
	}

	// ------------------------------------------------------------------
	// jetpack_sso (PA-vip-sso-029): pass or warn, never fail
	// ------------------------------------------------------------------

	public function test_jetpack_sso_never_fails_and_passes_on_a_site_without_the_module(): void {
		$check = $this->assert_not_flagged( $this->preflight(), 'jetpack_sso' );

		$this->assertSame( 'pass', $check['status'] );
	}

	// ------------------------------------------------------------------
	// vip_support (reports only)
	// ------------------------------------------------------------------

	public function test_vip_support_reports_enabled_by_default_and_never_flags(): void {
		$check = $this->assert_not_flagged( $this->preflight(), 'vip_support' );
		$this->assertTrue( (bool) ( json_decode( json_encode( $check['detail'] ?? [] ), true )['enabled'] ?? null ), 'detail.enabled' );
	}

	public function test_vip_support_reports_disabled_and_its_source_without_flagging(): void {
		putenv( 'VIP_SAML_ALLOW_VIP_SUPPORT=false' );

		$check = $this->assert_not_flagged( $this->preflight(), 'vip_support' );
		$detail = json_decode( json_encode( $check['detail'] ?? [] ), true );
		$this->assertFalse( (bool) ( $detail['enabled'] ?? true ), 'detail.enabled' );
		$this->assertStringContainsString( 'VIP_SAML_ALLOW_VIP_SUPPORT', self::json( $check ), 'reports the source' );
	}

	public function test_vip_support_source_is_the_dashboard_variable_name_when_set_there(): void {
		$GLOBALS['__vip_env']['WPVIP_SSO_ALLOW_VIP_SUPPORT'] = 'false';

		$this->assertStringContainsString( 'WPVIP_SSO_ALLOW_VIP_SUPPORT', self::json( $this->check( $this->preflight(), 'vip_support' ) ) );
	}

	// ------------------------------------------------------------------
	// two_factor
	// ------------------------------------------------------------------

	public function test_two_factor_pass_with_only_our_callback(): void {
		$this->assert_status( 'pass', $this->preflight(), 'two_factor' );
	}

	public function test_two_factor_warn_when_another_callback_runs_ahead_of_ours(): void {
		$this->attach_2fa( '__return_true', 5 );

		$result = $this->preflight();
		$this->assert_status( 'warn', $result, 'two_factor' );
		$this->assertTrue( $result['ready'] );
	}

	public function test_two_factor_warn_for_a_closure_after_ours(): void {
		$this->attach_2fa( static fn( $v ) => true, 20 );

		$this->assert_status( 'warn', $this->preflight(), 'two_factor' );
	}

	// ------------------------------------------------------------------
	// dashboard_sync
	// ------------------------------------------------------------------

	private function enable_dashboard(): void {
		putenv( 'VIP_SAML_DASHBOARD_SYNC=true' );
		putenv( 'VIP_SAML_DASHBOARD_TOKEN=e2e-not-a-real-token' );
		putenv( 'VIP_SAML_DASHBOARD_ORG_ID=42' );
	}

	private function snapshot( int $age_seconds, bool $truncated = false ): void {
		$GLOBALS['__wp_options']['vip_simple_saml_dashboard_snapshot'] = [
			'fetched_at'      => time() - $age_seconds,
			'organization_id' => 42,
			'idp'             => [ 'idp_name' => 'Example IdP' ],
			'roles_count'     => 3,
			'roles_truncated' => $truncated,
		];
	}

	public function test_dashboard_sync_not_flagged_when_disabled(): void {
		$this->assert_not_flagged( $this->preflight(), 'dashboard_sync' );
	}

	public function test_dashboard_sync_pass_when_enabled_and_fresh(): void {
		$this->enable_dashboard();
		$this->snapshot( HOUR_IN_SECONDS );

		$this->assert_status( 'pass', $this->preflight(), 'dashboard_sync' );
	}

	public function test_dashboard_sync_warn_when_never_synced(): void {
		$this->enable_dashboard();

		$this->assert_status( 'warn', $this->preflight(), 'dashboard_sync' );
	}

	public function test_dashboard_sync_warn_when_snapshot_is_older_than_24_hours(): void {
		$this->enable_dashboard();
		$this->snapshot( DAY_IN_SECONDS + HOUR_IN_SECONDS );

		$this->assert_status( 'warn', $this->preflight(), 'dashboard_sync' );
	}

	public function test_dashboard_sync_warn_when_roles_truncated(): void {
		$this->enable_dashboard();
		$this->snapshot( HOUR_IN_SECONDS, true );

		$this->assert_status( 'warn', $this->preflight(), 'dashboard_sync' );
	}

	public function test_dashboard_sync_never_calls_the_vip_api(): void {
		$this->enable_dashboard();
		$this->preflight();

		$this->assertSame( [], $GLOBALS['__wp_http_requests'], 'no VIP API call' );
	}

	// ------------------------------------------------------------------
	// name_id_index
	// ------------------------------------------------------------------

	public function test_name_id_index_pass_when_slo_configured_and_index_complete(): void {
		$this->assert_not_flagged( $this->preflight(), 'name_id_index' );
	}

	public function test_name_id_index_not_flagged_without_slo(): void {
		putenv( 'VIP_SAML_IDP_SLO_URL' );
		$GLOBALS['__wp_site_options']['vip_sso_name_id_index'] = [ 'cursor' => 10 ];

		$this->assert_not_flagged( $this->preflight(), 'name_id_index' );
	}

	public function test_name_id_index_warn_when_slo_configured_and_migration_incomplete(): void {
		$GLOBALS['__wp_site_options']['vip_sso_name_id_index'] = [ 'cursor' => 10 ];

		$result = $this->preflight();
		$this->assert_status( 'warn', $result, 'name_id_index' );
		$this->assertTrue( $result['ready'] );
	}

	public function test_name_id_index_warn_when_migration_never_started(): void {
		unset( $GLOBALS['__wp_site_options']['vip_sso_name_id_index'] );

		$this->assert_status( 'warn', $this->preflight(), 'name_id_index' );
	}

	// ------------------------------------------------------------------
	// Secret hygiene (AC5, Expected Output "no output contains ...")
	// ------------------------------------------------------------------

	public function test_secret_hygiene_no_secret_typed_integration_key_value_appears_in_output(): void {
		$manifest = json_decode( (string) file_get_contents( dirname( __DIR__, 2 ) . '/integration.json' ), true );
		$secrets  = array_filter( $manifest['config']['keys'], fn( $k ) => ! empty( $k['secret'] ) && ! empty( $k['constant'] ) );
		$this->assertNotEmpty( $secrets, 'integration.json marks at least one secret' );

		$sentinels = [];
		foreach ( $secrets as $entry ) {
			$sentinel                        = 'SENTINEL' . strtoupper( bin2hex( random_bytes( 6 ) ) ) . $entry['key'];
			$sentinels[ $entry['constant'] ] = $sentinel;
			putenv( $entry['constant'] . '=' . $sentinel );
		}
		putenv( 'VIP_SAML_DASHBOARD_SYNC=true' );
		putenv( 'VIP_SAML_DASHBOARD_ORG_ID=42' );
		[ , $cert ] = self::keypair( 365, 'sp' );
		putenv( 'VIP_SAML_SP_CERT=' . self::body( $cert ) ); // a garbage key next to a real cert: worst case for an error message

		$json = self::json( $this->preflight() );

		foreach ( $sentinels as $constant => $sentinel ) {
			$this->assertStringNotContainsString( $sentinel, $json, "$constant value leaked into preflight output" );
			$this->assertStringNotContainsString( substr( $sentinel, 0, 14 ), $json, "$constant value prefix leaked" );
		}
	}

	public function test_secret_hygiene_no_private_key_or_certificate_body_appears_in_output(): void {
		[ $sp_key, $sp_cert ] = $this->sp_keypair( 10 ); // warn path: detail likely carries cert metadata
		putenv( 'VIP_SAML_IDP_CERT_NEW=' . self::body( self::keypair( 20, 'next' )[1] ) );

		$json = self::json( $this->preflight() );

		foreach ( [ 'SP private key' => $sp_key, 'SP cert' => $sp_cert, 'IdP cert' => self::idp()[1] ] as $what => $pem ) {
			$body = self::body( $pem );
			foreach ( [ 0, (int) ( strlen( $body ) / 2 ), strlen( $body ) - 48 ] as $offset ) {
				$this->assertStringNotContainsString( substr( $body, $offset, 40 ), $json, "$what body leaked (offset $offset)" );
			}
		}
		$this->assertStringNotContainsString( 'PRIVATE KEY', $json );
		$this->assertStringNotContainsString( 'BEGIN CERTIFICATE', $json );
	}

	public function test_secret_hygiene_certificate_metadata_is_allowed_and_reported(): void {
		[ , $cert ] = self::keypair( 10, 'meta-check-idp' );
		putenv( 'VIP_SAML_IDP_CERT=' . self::body( $cert ) );

		$json = self::json( $this->check( $this->preflight(), 'idp_certificate' ) );

		$this->assertStringContainsString( gmdate( 'Y-m-d', self::not_after( $cert ) ), $json, 'validity dates are reported' );
	}

	// ------------------------------------------------------------------
	// No-write guarantee (AC6) and scale NFRs
	// ------------------------------------------------------------------

	private function state(): array {
		$keys = [ '__wp_options', '__wp_site_options', '__wp_option_rows', '__wp_site_transients', '__pa003_transients', '__wp_user_meta', '__wp_cron', '__wp_http_requests', '__wp_super_admins', '__wp_blogs_of_user', '__wp_sessions', '__wp_redirects' ];
		$out  = [];
		foreach ( $keys as $k ) {
			$out[ $k ] = $GLOBALS[ $k ] ?? null;
		}
		return $out;
	}

	/** @dataProvider write_tempting_scenarios */
	public function test_no_write_run_adds_changes_or_deletes_nothing_and_makes_no_http_request( string $scenario ): void {
		switch ( $scenario ) {
			case 'kill_switch':
				putenv( 'VIP_SAML_KILL_SWITCH=true' );
				break;
			case 'dashboard_never_synced':
				$this->enable_dashboard();
				break;
			case 'dashboard_stale':
				$this->enable_dashboard();
				$this->snapshot( 3 * DAY_IN_SECONDS );
				break;
			case 'name_id_index_incomplete':
				unset( $GLOBALS['__wp_site_options']['vip_sso_name_id_index'] );
				break;
			case 'every_fail':
				putenv( 'VIP_SAML_IDP_CERT=MIICbroken' );
				putenv( 'VIP_SAML_SP_CERT=MIICbroken' );
				putenv( 'VIP_SAML_ROLE_MAP={"x":"nope"}' );
				break;
			case 'upstream_wp_error':
				$this->ui_builder( new WP_Error( 'invalid-idp-metadata', 'no metadata' ) );
				break;
			case 'multisite_network':
				$GLOBALS['__wp_is_multisite'] = true;
				$GLOBALS['__wp_sites']        = [ 1, 2, 3 ];
				break;
		}
		$before                      = $this->state();
		$GLOBALS['__pa003_writes']   = [];
		$GLOBALS['__wp_switch_count'] = 0;

		$this->preflight( [ 'format' => 'json' ] );

		$this->assertSame( [], $GLOBALS['__pa003_writes'], 'write or HTTP function called: ' . json_encode( $GLOBALS['__pa003_writes'] ) );
		$this->assertSame( $before, $this->state(), 'option, transient, user meta, cron, or HTTP state changed' );
		$this->assertSame( 0, $GLOBALS['__wp_switch_count'] ?? 0, 'NFR: no switch_to_blog, no per-site loop' );
	}

	public function write_tempting_scenarios(): array {
		return [
			'healthy'                  => [ 'healthy' ],
			'kill switch'              => [ 'kill_switch' ],
			'dashboard never synced'   => [ 'dashboard_never_synced' ],
			'dashboard stale'          => [ 'dashboard_stale' ],
			'name id index incomplete' => [ 'name_id_index_incomplete' ],
			'every fail'               => [ 'every_fail' ],
			'upstream WP_Error'        => [ 'upstream_wp_error' ],
			'multisite network'        => [ 'multisite_network' ],
		];
	}

	public function test_no_write_run_is_idempotent(): void {
		$first  = $this->preflight();
		$second = $this->preflight();

		$this->assertSame( $first, $second, 'two runs, same answer: nothing the first run did changed the second' );
	}
}
