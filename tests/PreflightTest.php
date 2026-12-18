<?php

use PHPUnit\Framework\TestCase;

use function WPVIP\SSO\Preflight\redact_userinfo;
use function WPVIP\SSO\Preflight\run;

use const WPVIP\SSO\Preflight\CHECK_IDS;

/**
 * `wp vip-sso preflight` logic (src/preflight.php): every check's pass path
 * and its fail or warn path, the report envelope, secret hygiene, and the
 * read-only guarantee. Configuration is driven the way production drives it:
 * real environment variables, the shimmed option store, and the real config
 * pipeline (Config\finalize() on wpsimplesaml_config, behind a stand-in for
 * upstream's UI builder at priority 10). Certificates are generated in-test
 * with chosen lifetimes.
 */
class PreflightTest extends TestCase {

	private const IDP_ENTITY = 'https://idp.example.gov/metadata';
	private const IDP_SSO    = 'https://idp.example.gov/sso';
	private const IDP_SLO    = 'https://idp.example.gov/slo';

	/** @var array|null A long-lived keypair shared by tests that need "some valid cert". */
	private static $long_pair = null;

	protected function setUp(): void {
		$this->clear_env();
		\WPVIP\SSO\Config\set_signing_override( null );

		$GLOBALS['__wp_options']          = [];
		$GLOBALS['__wp_site_options']     = [];
		$GLOBALS['__wp_is_multisite']     = false;
		$GLOBALS['__wp_filters']          = [];
		$GLOBALS['__wp_current_blog']     = 1;
		$GLOBALS['__wp_cron']             = [];
		$GLOBALS['__wp_http_requests']    = [];
		$GLOBALS['__wp_http_responses']   = [];
		$GLOBALS['__wp_write_calls']      = [];
		$GLOBALS['__wp_get_users_calls']  = 0;
		$GLOBALS['__wp_switch_count']     = 0;
		$GLOBALS['__vip_env']             = [];
		$GLOBALS['__upstream_config']     = [];
		$GLOBALS['__wp_environment_type'] = 'production';
		$GLOBALS['__wp_users']            = [];
		$GLOBALS['__wp_user_meta']        = [];
		$GLOBALS['__wp_super_admins']     = [];
		$GLOBALS['__wp_user_queries']     = [];
		$GLOBALS['__wp_meta_cache_calls'] = [];
		$GLOBALS['wpdb']->reset();
		unset( $GLOBALS['wp_filter'], $GLOBALS['__wp_home_url'], $GLOBALS['__wp_user_query_throws'] );

		$GLOBALS['__wp_roles'] = [
			'administrator' => [ 'manage_options' => true, 'edit_posts' => true, 'read' => true ],
			'editor'        => [ 'edit_posts' => true, 'edit_others_posts' => true, 'read' => true ],
			'author'        => [ 'edit_posts' => true, 'read' => true ],
			'subscriber'    => [ 'read' => true ],
		];

		// The config chain as a sign-in sees it: upstream's UI builder at 10
		// (here a stand-in returning whatever a test sets), ours at 20.
		add_filter( 'wpsimplesaml_config', function () {
			return $GLOBALS['__upstream_config'];
		}, 10 );
		add_filter( 'wpsimplesaml_config', 'WPVIP\\SSO\\Config\\finalize', 20 );
		add_filter( 'wpsimplesaml_config', 'WPVIP\\SSO\\Config\\open_build', PHP_INT_MIN );
		add_filter( 'wpsimplesaml_config', 'WPVIP\\SSO\\Config\\observe_final', PHP_INT_MAX );
		add_filter( 'wpsimplesaml_force', 'WPVIP\\SSO\\Security\\force_sso', 20 );

		// Our 2FA callback, registered in core's shape.
		$this->set_custom_sso_callbacks( [ 10 => [ 'WPVIP\\SSO\\Security\\custom_sso_for_platform_2fa' ] ] );
	}

	protected function tearDown(): void {
		if ( null !== $this->previous_error_log ) {
			$log = (string) ini_get( 'error_log' );
			ini_set( 'error_log', $this->previous_error_log );
			@unlink( $log ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
			$this->previous_error_log = null;
		}

		if ( class_exists( 'Jetpack', false ) ) {
			\Jetpack::$active_modules = [];
		}

		if ( class_exists( 'Automattic\\Jetpack\\Connection\\Manager', false ) ) {
			\Automattic\Jetpack\Connection\Manager::reset();
		}

		$this->clear_env();
		unset( $GLOBALS['wp_filter'], $GLOBALS['__wp_home_url'], $GLOBALS['__wp_environment_type'], $GLOBALS['__wp_user_query_throws'] );
		$GLOBALS['__wp_users']        = [];
		$GLOBALS['__wp_user_meta']    = [];
		$GLOBALS['__wp_super_admins'] = [];
		$GLOBALS['__wp_filters']      = [];
		$GLOBALS['__wp_options']      = [];
		$GLOBALS['__wp_site_options'] = [];
		$GLOBALS['__wp_is_multisite'] = false;
		$GLOBALS['__wp_current_blog'] = 1;
		$GLOBALS['__wp_sites']        = [];
	}

	/**
	 * Send env_json()'s "not valid JSON" log line to a temp file for the
	 * rest of the test, so the bad-JSON tests do not print to the console.
	 */
	private function capture_error_log(): void {
		$this->previous_error_log = (string) ini_get( 'error_log' );
		ini_set( 'error_log', (string) tempnam( sys_get_temp_dir(), 'vip-sso-preflight' ) );
	}

	/** @var string|null */
	private $previous_error_log = null;

	private function clear_env(): void {
		$names = array_merge( [ 'VIP_SAML_KILL_SWITCH' ], array_keys( \WPVIP\SSO\config_key_map() ), array_keys( \WPVIP\SSO\Preflight\REMOVED_DASHBOARD_SETTINGS ) );

		foreach ( $names as $name ) {
			foreach ( [ $name, \WPVIP\SSO\env_var_name( $name ) ] as $var ) {
				putenv( $var );
				unset( $_ENV[ $var ] );
			}
		}
	}

	// --- fixtures -------------------------------------------------------

	/**
	 * A self-signed keypair valid for $days from now, as bare base64 bodies
	 * (the way the e2e stack and many env deliveries pass them).
	 */
	private static function pair( int $days, string $cn = 'unit-test' ): array {
		$pkey = openssl_pkey_new( [ 'private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA ] );
		$csr  = openssl_csr_new( [ 'CN' => $cn ], $pkey );
		$x509 = openssl_csr_sign( $csr, null, $pkey, $days, [], random_int( 1, PHP_INT_MAX ) );
		openssl_x509_export( $x509, $cert );
		openssl_pkey_export( $pkey, $key );
		$strip = fn( $pem ) => implode( '', array_filter( explode( "\n", $pem ), fn( $l ) => false === strpos( $l, '-----' ) ) );
		return [ 'cert' => $strip( $cert ), 'key' => $strip( $key ) ];
	}

	private static function long_pair(): array {
		return self::$long_pair ??= self::pair( 3650, 'long-lived' );
	}

	/** A complete, valid IdP from environment variables. */
	private function configure_idp_env( ?string $cert = null, bool $slo = true ): void {
		putenv( 'VIP_SAML_IDP_ENTITY_ID=' . self::IDP_ENTITY );
		putenv( 'VIP_SAML_IDP_SSO_URL=' . self::IDP_SSO );
		putenv( 'VIP_SAML_IDP_CERT=' . ( $cert ?? self::long_pair()['cert'] ) );

		if ( $slo ) {
			putenv( 'VIP_SAML_IDP_SLO_URL=' . self::IDP_SLO );
		}
	}

	/** A config as upstream's UI builder produces it from pasted metadata. */
	private function ui_config( array $idp = [], array $sp = [] ): array {
		return [
			'sp'  => array_merge( [
				'entityId'                 => 'https://example.com/',
				'assertionConsumerService' => [ 'url' => 'https://example.com/sso/verify' ],
				'singleLogoutService'      => [ 'url' => 'https://example.com/sso/sls' ],
				'NameIDFormat'             => 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress',
			], $sp ),
			'idp' => array_merge( [
				'entityId'            => 'https://ui-idp.example.org/metadata',
				'singleSignOnService' => [ 'url' => 'https://ui-idp.example.org/sso' ],
				'x509cert'            => self::long_pair()['cert'],
			], $idp ),
		];
	}

	/**
	 * Upstream's UI builder with SSO Base URL set: entity ID is the base,
	 * the ACS URL is the base plus sso/verify.
	 */
	private function use_custom_sso_base( string $base ): void {
		$GLOBALS['__wp_options']['sso_sp_base'] = $base;
		$GLOBALS['__upstream_config']           = $this->ui_config( [], [
			'entityId'                 => $base,
			'assertionConsumerService' => [ 'url' => rtrim( $base, '/' ) . '/sso/verify' ],
		] );
	}

	private function set_custom_sso_callbacks( array $by_priority ): void {
		$this->set_hook_callbacks( 'wpcom_vip_use_custom_sso', $by_priority );
	}

	/** Core's registry: $wp_filter[ hook ] is a WP_Hook with public $callbacks. */
	private function set_hook_callbacks( string $hook, array $by_priority ): void {
		$callbacks = [];

		foreach ( $by_priority as $priority => $functions ) {
			foreach ( $functions as $n => $function ) {
				$callbacks[ $priority ][ 'cb' . $n ] = [ 'function' => $function, 'accepted_args' => 1 ];
			}
		}

		$GLOBALS['wp_filter'][ $hook ] = (object) [ 'callbacks' => $callbacks ];
	}

	/**
	 * For tests in a separate process only. php-saml 3.x declares implicitly
	 * nullable parameters, which PHP 8.4+ reports as E_DEPRECATED when the
	 * class first loads. The parent process loads it once outside any test;
	 * a child process loads it inside the test, and PHPUnit reads the notice
	 * on the child's stderr as an error. Vendor code is never edited, so
	 * mute that one level, in that one child.
	 */
	private function mute_vendor_deprecations_in_child(): void {
		error_reporting( error_reporting() & ~E_DEPRECATED );
	}

	private function check( array $report, string $id ): array {
		foreach ( $report['checks'] as $check ) {
			if ( $id === $check['id'] ) {
				return $check;
			}
		}

		$this->fail( "no check with id {$id}" );
	}

	// --- envelope -------------------------------------------------------

	public function test_a_healthy_site_reports_every_check_once_in_order_and_is_ready(): void {
		$this->configure_idp_env();

		$report = run();

		$this->assertSame( CHECK_IDS, array_column( $report['checks'], 'id' ) );
		$this->assertTrue( $report['ready'] );
		$this->assertSame( 0, $report['summary']['fail'] );
		$this->assertSame( count( CHECK_IDS ), array_sum( $report['summary'] ) );
		$this->assertSame( \WPVIP\SSO\VERSION, $report['plugin_version'] );
		$this->assertSame( 'https://example.com', $report['site'] );
		$this->assertFalse( $report['network_mode'] );

		foreach ( $report['checks'] as $check ) {
			$this->assertContains( $check['status'], [ 'pass', 'warn', 'fail', 'skip' ] );
			$this->assertIsString( $check['message'] );
			$this->assertStringNotContainsString( "\n", $check['message'], 'messages are one line' );

			if ( isset( $check['detail'] ) ) {
				$this->assertIsArray( $check['detail'] );
				$this->assertNotSame( [], $check['detail'], 'empty detail is omitted, so it never encodes as []' );
			}
		}

		$json = json_decode( json_encode( $report ), true );
		$this->assertSame( $report['summary'], $json['summary'] );
	}

	public function test_kill_switch_on_fails_and_skips_every_other_check(): void {
		$this->configure_idp_env();
		putenv( 'VIP_SAML_KILL_SWITCH=true' );

		$report = run();
		$kill   = $this->check( $report, 'kill_switch' );

		$this->assertSame( 'fail', $kill['status'] );
		$this->assertSame( 'VIP_SAML_KILL_SWITCH', $kill['detail']['source'] );
		$this->assertFalse( $report['ready'] );

		foreach ( array_slice( $report['checks'], 1 ) as $check ) {
			$this->assertSame( 'skip', $check['status'], $check['id'] );
			$this->assertSame( 'Kill switch is on.', $check['message'] );
		}

		$this->assertSame( [ 'pass' => 0, 'warn' => 0, 'fail' => 1, 'skip' => count( CHECK_IDS ) - 1 ], $report['summary'] );
	}

	public function test_kill_switch_off_passes(): void {
		$this->assertSame( 'pass', $this->check( run(), 'kill_switch' )['status'] );
	}

	// --- config ---------------------------------------------------------

	public function test_config_passes_when_php_saml_accepts_it(): void {
		$this->configure_idp_env();

		$check = $this->check( run(), 'config' );

		$this->assertSame( 'pass', $check['status'] );
		$this->assertSame( self::IDP_ENTITY, $check['detail']['idp_entity_id'] );
	}

	public function test_no_config_fails_and_config_dependent_checks_skip(): void {
		$report = run();

		$this->assertSame( 'fail', $this->check( $report, 'config' )['status'] );
		$this->assertStringContainsString( 'No SSO configuration', $this->check( $report, 'config' )['message'] );
		$this->assertFalse( $report['ready'] );

		foreach ( [ 'idp_certificate', 'idp_endpoints', 'sp_endpoints', 'signature_policy', 'identity_binding', 'back_channel_logout' ] as $id ) {
			$this->assertSame( 'skip', $this->check( $report, $id )['status'], $id );
		}
	}

	public function test_an_upstream_wp_error_fails_config_with_its_text(): void {
		$GLOBALS['__upstream_config'] = new WP_Error( 'invalid-idp-metadata', 'Invalid IdP XML metadata' );

		$report = run();
		$check  = $this->check( $report, 'config' );

		$this->assertSame( 'fail', $check['status'] );
		$this->assertStringContainsString( 'Invalid IdP XML metadata', $check['message'] );
		$this->assertFalse( $report['ready'] );
	}

	/**
	 * Upstream reports "Invalid IdP XML metadata" when it has no metadata at
	 * all, which reads as "your pasted metadata is broken" on a fresh
	 * install (QA-003-3). The real metadata filters are registered so the
	 * check sees what upstream's parser saw.
	 */
	private function upstream_metadata_error( string $code = 'invalid-idp-metadata' ): void {
		$GLOBALS['__upstream_config'] = new WP_Error( $code, 'Invalid IdP XML metadata' );
		add_filter( 'wpsimplesaml_idp_metadata_xml_path', 'WPVIP\\SSO\\Config\\idp_metadata_xml_path', 10 );
		add_filter( 'wpsimplesaml_idp_metadata_xml', 'WPVIP\\SSO\\Config\\idp_metadata_xml', \WPVIP\SSO\Config\IDP_METADATA_XML_PRIORITY );
	}

	public function test_config_on_a_fresh_install_says_no_identity_provider_is_configured(): void {
		$this->upstream_metadata_error();

		$report = run();
		$check  = $this->check( $report, 'config' );

		$this->assertSame( 'fail', $check['status'], 'SSO cannot work' );
		$this->assertSame( 'No identity provider is configured yet, so SSO cannot work. Add the IdP metadata or the IdP settings (Invalid IdP XML metadata).', $check['message'] );
		$this->assertFalse( $report['ready'] );
	}

	public function test_config_with_half_the_idp_settings_names_the_missing_ones(): void {
		$this->upstream_metadata_error();
		putenv( 'VIP_SAML_IDP_ENTITY_ID=' . self::IDP_ENTITY );

		$check = $this->check( run(), 'config' );

		$this->assertSame( 'fail', $check['status'] );
		$this->assertSame( 'The identity provider settings are incomplete: VIP_SAML_IDP_SSO_URL, VIP_SAML_IDP_CERT not set, so SSO cannot work (Invalid IdP XML metadata).', $check['message'] );
	}

	public function test_config_with_broken_pasted_metadata_keeps_upstreams_reason(): void {
		$this->upstream_metadata_error();
		add_filter( 'wpsimplesaml_idp_metadata_xml', fn() => '<md:EntityDescriptor', 5 ); // upstream's paste box, ahead of ours

		$check = $this->check( run(), 'config' );

		$this->assertSame( 'fail', $check['status'] );
		$this->assertSame( 'The SSO configuration could not be built: Invalid IdP XML metadata', $check['message'] );
	}

	public function test_config_with_a_metadata_file_keeps_upstreams_reason(): void {
		$this->upstream_metadata_error();
		$file = tempnam( sys_get_temp_dir(), 'vip-sso-idp' );
		file_put_contents( $file, '<md:EntityDescriptor' ); // readable, not valid XML
		add_filter( 'wpsimplesaml_idp_metadata_xml_path', fn() => $file, 5 );

		try {
			$this->assertSame( 'The SSO configuration could not be built: Invalid IdP XML metadata', $this->check( run(), 'config' )['message'] );
		} finally {
			unlink( $file );
		}
	}

	/**
	 * REV-17: a metadata path that points at nothing is dropped, and the
	 * operator who configured it must not be told no IdP is configured.
	 */
	public function test_config_names_a_missing_metadata_file_from_the_env_setting(): void {
		$this->upstream_metadata_error();
		putenv( 'VIP_SAML_IDP_METADATA_XML_PATH=/srv/does-not-exist/idp.xml' );

		$report = run();
		$check  = $this->check( $report, 'config' );

		$this->assertSame( 'fail', $check['status'] );
		$this->assertSame( 'The configured IdP metadata file cannot be read: VIP_SAML_IDP_METADATA_XML_PATH points at /srv/does-not-exist/idp.xml, but no file exists at that path, so it is ignored and SSO cannot work.', $check['message'] );
		$this->assertSame( '/srv/does-not-exist/idp.xml', $check['detail']['metadata_file'] );
		$this->assertStringNotContainsString( 'No identity provider is configured', $check['message'] );
		$this->assertFalse( $report['ready'] );
	}

	public function test_config_names_a_missing_metadata_file_from_the_filter_when_upstream_builds_nothing(): void {
		// Upstream skips a filtered path with no file behind it and returns
		// an empty config, not an error.
		$GLOBALS['__upstream_config'] = [];
		add_filter( 'wpsimplesaml_idp_metadata_xml_path', fn() => '/srv/missing/metadata.xml', 5 );

		$check = $this->check( run(), 'config' );

		$this->assertSame( 'fail', $check['status'] );
		$this->assertSame( 'The configured IdP metadata file cannot be read: the wpsimplesaml_idp_metadata_xml_path filter points at /srv/missing/metadata.xml, but no file exists at that path, so it is ignored and SSO cannot work.', $check['message'] );
	}

	public function test_config_names_an_unreadable_metadata_file(): void {
		$file = tempnam( sys_get_temp_dir(), 'vip-sso-idp' );
		chmod( $file, 0 );

		if ( is_readable( $file ) ) {
			unlink( $file );
			$this->markTestSkipped( 'Running as a user that can read a mode 000 file (root).' );
		}

		$this->upstream_metadata_error();
		putenv( 'VIP_SAML_IDP_METADATA_XML_PATH=' . $file );

		try {
			$check = $this->check( run(), 'config' );
		} finally {
			chmod( $file, 0600 );
			unlink( $file );
		}

		$this->assertSame( 'fail', $check['status'] );
		$this->assertStringStartsWith( 'The configured IdP metadata file cannot be read: VIP_SAML_IDP_METADATA_XML_PATH points at ', $check['message'] );
		$this->assertStringEndsWith( ', but the file is not readable, so it is ignored and SSO cannot work.', $check['message'] );
	}

	/**
	 * Expected Output 10 changes this case from pass to warn
	 * (REV-17 follow-up): SSO works, but the operator believes the file is
	 * in use.
	 */
	public function test_a_missing_metadata_file_warns_when_env_idp_settings_build_a_config(): void {
		$this->configure_idp_env();
		putenv( 'VIP_SAML_IDP_METADATA_XML_PATH=/srv/does-not-exist/idp.xml' );

		$check = $this->check( run(), 'config' );

		$this->assertSame( 'warn', $check['status'], 'the env IdP settings are used, and the dead path is reported' );
		$this->assertSame( 'VIP_SAML_IDP_METADATA_XML_PATH points at /srv/does-not-exist/idp.xml, but no file exists at that path, so it is ignored. SSO works from the other identity provider settings.', $check['message'] );
		$this->assertSame( '/srv/does-not-exist/idp.xml', $check['detail']['metadata_file'] );
	}

	public function test_config_keeps_upstreams_reason_for_any_other_error(): void {
		$this->upstream_metadata_error( 'some-other-error' );

		$this->assertSame( 'The SSO configuration could not be built: Invalid IdP XML metadata', $this->check( run(), 'config' )['message'] );
	}

	public function test_a_config_php_saml_rejects_fails_config(): void {
		$GLOBALS['__upstream_config'] = $this->ui_config( [ 'singleSignOnService' => [ 'url' => 'not a url' ] ] );

		$check = $this->check( run(), 'config' );

		$this->assertSame( 'fail', $check['status'] );
		$this->assertStringContainsString( 'php-saml rejected', $check['message'] );
		$this->assertStringContainsString( 'idp_sso_url_invalid', $check['message'] );
	}

	// --- config_sources -------------------------------------------------

	public function test_config_sources_lists_names_and_sources_but_never_values(): void {
		$this->configure_idp_env();
		$GLOBALS['__vip_env']['WPVIP_SSO_FORCE'] = 'false';

		$check = $this->check( run(), 'config_sources' );

		$this->assertSame( 'pass', $check['status'] );
		$this->assertSame( 'VIP_SAML_IDP_ENTITY_ID', $check['detail']['sources']['VIP_SAML_IDP_ENTITY_ID'] );
		$this->assertSame( 'WPVIP_SSO_FORCE', $check['detail']['sources']['VIP_SAML_FORCE'] );
		$this->assertStringNotContainsString( self::IDP_ENTITY, json_encode( $check, JSON_UNESCAPED_SLASHES ) );
	}

	public function test_legacy_server_env_off_vip_is_reported_but_passes(): void {
		$this->configure_idp_env();

		$check = $this->check( run(), 'config_sources' );

		$this->assertSame( 'pass', $check['status'] );
		$this->assertContains( 'VIP_SAML_IDP_CERT', $check['detail']['legacy_env'] );
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_legacy_server_env_on_a_vip_environment_warns(): void {
		$this->mute_vendor_deprecations_in_child();
		define( 'VIP_GO_APP_ENVIRONMENT', 'production' );
		$this->configure_idp_env();
		$GLOBALS['__vip_env']['WPVIP_SSO_FORCE'] = 'false'; // the supported delivery: not flagged

		$check = $this->check( run(), 'config_sources' );

		$this->assertSame( 'warn', $check['status'] );
		$this->assertStringContainsString( 'VIP_SAML_IDP_SSO_URL', $check['message'] );
		$this->assertStringNotContainsString( 'VIP_SAML_FORCE', $check['message'] );
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_a_non_array_vip_sso_config_fails(): void {
		$this->mute_vendor_deprecations_in_child();
		define( 'VIP_SSO_CONFIG', 'idp_entity_id=https://idp.example.gov/metadata' );
		$this->configure_idp_env();

		$check = $this->check( run(), 'config_sources' );

		$this->assertSame( 'fail', $check['status'] );
		$this->assertSame( 'VIP_SSO_CONFIG is defined but is not an array; every setting in it is ignored.', $check['message'] );
	}

	// --- config_sources: a refused config-source downgrade

	/** `off` is the default covering mode, so a source supplying it lowers nothing and is not warned about. */
	public function test_config_sources_does_not_warn_when_a_config_source_supplies_the_covering_mode(): void {
		$this->capture_error_log();
		$this->configure_idp_env();
		add_filter( 'vip_simple_saml_config_source', fn( $value, $name ) => 'VIP_SAML_WANT_ASSERTIONS_SIGNED' === $name ? 'off' : $value, 10, 2 );

		$check = $this->check( run(), 'config_sources' );

		$this->assertArrayNotHasKey( 'refused_source', $check['detail'] );
	}

	public function test_config_sources_does_not_warn_for_a_sourced_true(): void {
		$this->capture_error_log();
		$this->configure_idp_env();
		add_filter( 'vip_simple_saml_config_source', fn( $value, $name ) => 'VIP_SAML_WANT_ASSERTIONS_SIGNED' === $name ? 'true' : $value, 10, 2 );

		$check = $this->check( run(), 'config_sources' );

		$this->assertArrayNotHasKey( 'refused_source', $check['detail'] );
	}

	public function test_config_sources_does_not_warn_when_the_setting_is_pinned(): void {
		$this->capture_error_log();
		$this->configure_idp_env();
		putenv( 'VIP_SAML_WANT_ASSERTIONS_SIGNED=false' );
		add_filter( 'vip_simple_saml_config_source', fn( $value, $name ) => 'VIP_SAML_WANT_ASSERTIONS_SIGNED' === $name ? 'false' : $value, 10, 2 );

		$check = $this->check( run(), 'config_sources' );

		$this->assertArrayNotHasKey( 'refused_source', $check['detail'], 'a pinned value is never asked of the source' );
		$this->assertSame( 'VIP_SAML_WANT_ASSERTIONS_SIGNED', $check['detail']['sources']['VIP_SAML_WANT_ASSERTIONS_SIGNED'] );
	}

	// --- config_sources: forced SSO and the unsolicited refusal

	public function test_config_sources_lists_every_refused_one_way_setting(): void {
		$this->capture_error_log();
		$this->configure_idp_env();
		$GLOBALS['__wp_options']['sso_enabled'] = 'force';
		add_filter( 'vip_simple_saml_config_source', function ( $value, $name ) {
			$off = [ 'VIP_SAML_FORCE' => 'false', 'VIP_SAML_REJECT_UNSOLICITED' => 0, 'VIP_SAML_WANT_ASSERTIONS_SIGNED' => 'off' ];

			return $off[ $name ] ?? $value;
		}, 10, 2 );

		$report = run();
		$check  = $this->check( $report, 'config_sources' );

		$this->assertSame( 'warn', $check['status'] );
		$this->assertSame( [ 'VIP_SAML_FORCE', 'VIP_SAML_REJECT_UNSOLICITED' ], $check['detail']['refused_source'], 'the signature mode has no value below the default to refuse' );
		$this->assertStringContainsString( 'VIP_SAML_FORCE, VIP_SAML_REJECT_UNSOLICITED', $check['message'] );
		$this->assertStringContainsString( 'vip_simple_saml_config_source', $check['message'] );
		$this->assertStringNotContainsString( '"off"', json_encode( $check ), 'names only, never values' );

		// The refused value does not lift forcing, and force_sso does not
		// credit the source with it.
		$force = $this->check( $report, 'force_sso' );
		$this->assertTrue( $force['detail']['forced'] );
		$this->assertSame( 'settings screen', $force['detail']['source'] );
	}

	public function test_config_sources_does_not_list_a_sourced_true_force_or_reject(): void {
		$this->capture_error_log();
		$this->configure_idp_env();
		add_filter( 'vip_simple_saml_config_source', fn( $value, $name ) => in_array( $name, [ 'VIP_SAML_FORCE', 'VIP_SAML_REJECT_UNSOLICITED' ], true ) ? 'true' : $value, 10, 2 );

		$check = $this->check( run(), 'config_sources' );

		$this->assertArrayNotHasKey( 'refused_source', $check['detail'] );
	}

	public function test_config_sources_does_not_list_a_pinned_force(): void {
		$this->capture_error_log();
		$this->configure_idp_env();
		putenv( 'VIP_SAML_FORCE=false' );
		add_filter( 'vip_simple_saml_config_source', fn( $value, $name ) => 'VIP_SAML_FORCE' === $name ? 'false' : $value, 10, 2 );

		$check = $this->check( run(), 'config_sources' );

		$this->assertArrayNotHasKey( 'refused_source', $check['detail'], 'a pinned value is never asked of the source' );
	}

	// --- idp_certificate ------------------------------------------------

	public function test_an_idp_certificate_that_expired_yesterday_fails_with_its_date(): void {
		$pair = self::pair( 1 ); // expires about 24 h from now ...
		$this->configure_idp_env( $pair['cert'] );

		$now       = time() + 2 * DAY_IN_SECONDS; // ... so judged two days on, it expired yesterday
		$check     = $this->check( run( [ 'now' => $now ] ), 'idp_certificate' );
		$not_after = openssl_x509_parse( \OneLogin\Saml2\Utils::formatCert( $pair['cert'] ) )['validTo_time_t'];

		$this->assertSame( 'fail', $check['status'] );
		$this->assertSame( gmdate( 'Y-m-d', $now - DAY_IN_SECONDS ), gmdate( 'Y-m-d', $not_after ), 'fixture: expired yesterday' );
		$this->assertSame( sprintf( 'IdP signing certificate expired on %s.', gmdate( 'Y-m-d', $not_after ) ), $check['message'] );
		$this->assertMatchesRegularExpression( '/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/', $check['detail']['not_after'] );
		$this->assertSame( gmdate( 'Y-m-d\TH:i:s\Z', $not_after ), $check['detail']['not_after'] );
		$this->assertStringContainsString( 'CN=unit-test', $check['detail']['subject'] );
	}

	public function test_an_idp_certificate_expiring_in_ten_days_warns(): void {
		$pair = self::pair( 10 );
		$this->configure_idp_env( $pair['cert'] );

		$check     = $this->check( run(), 'idp_certificate' );
		$not_after = openssl_x509_parse( \OneLogin\Saml2\Utils::formatCert( $pair['cert'] ) )['validTo_time_t'];

		$this->assertSame( 'warn', $check['status'] );
		$this->assertSame( sprintf( 'IdP signing certificate expires on %s (10 days).', gmdate( 'Y-m-d', $not_after ) ), $check['message'] );
		$this->assertSame( 10, $check['detail']['days_left'] );
	}

	/**
	 * The day count is the UTC date difference between today and the expiry
	 * date, so it always agrees with the date printed beside it (QA-003-1).
	 * Fixed timestamps: no dependence on the time of day the suite runs.
	 *
	 * @dataProvider day_count_cases
	 */
	public function test_days_between_is_a_utc_date_difference( string $from, string $to, int $days ): void {
		$this->assertSame( $days, \WPVIP\SSO\Preflight\days_between( strtotime( $from . ' UTC' ), strtotime( $to . ' UTC' ) ) );
	}

	public function day_count_cases(): array {
		return [
			'expires later today'                     => [ '2026-10-11 08:00:00', '2026-10-11 20:00:00', 0 ],
			'expires tomorrow, 2 seconds away'        => [ '2026-10-10 23:59:59', '2026-10-11 00:00:01', 1 ],
			'expires tomorrow, 47 hours away'         => [ '2026-10-10 00:00:00', '2026-10-11 23:00:00', 1 ],
			'exactly 10 days'                         => [ '2026-10-01 12:00:00', '2026-10-11 12:00:00', 10 ],
			'10 days and 1 hour (ceil() said 11)'     => [ '2026-10-01 11:00:00', '2026-10-11 12:00:00', 10 ],
			'10 days less 1 hour (floor() says 9)'    => [ '2026-10-01 13:00:00', '2026-10-11 12:00:00', 10 ],
			'UTC midnight boundary: 23:59:59 to 00:00:01' => [ '2026-09-30 23:59:59', '2026-10-11 00:00:01', 11 ],
			'expired yesterday'                       => [ '2026-10-12 01:00:00', '2026-10-11 23:00:00', -1 ],
			'across a leap day'                       => [ '2028-02-28 23:00:00', '2028-03-01 01:00:00', 2 ],
		];
	}

	public function test_the_expiry_message_counts_dates_not_hours(): void {
		$pair      = self::pair( 40, 'day-count' );
		$not_after = openssl_x509_parse( \OneLogin\Saml2\Utils::formatCert( $pair['cert'] ) )['validTo_time_t'];
		$midnight  = $not_after - ( $not_after % DAY_IN_SECONDS ); // 00:00:00 UTC on the expiry date
		$date      = gmdate( 'Y-m-d', $not_after );
		$this->configure_idp_env( $pair['cert'] );

		// Exactly 240 h before expiry.
		$check = $this->check( run( [ 'now' => $not_after - 10 * DAY_IN_SECONDS ] ), 'idp_certificate' );
		$this->assertSame( "IdP signing certificate expires on {$date} (10 days).", $check['message'] );

		// 00:00:00 ten dates before: more than 240 h of time, still 10 days.
		$check = $this->check( run( [ 'now' => $midnight - 10 * DAY_IN_SECONDS ] ), 'idp_certificate' );
		$this->assertSame( "IdP signing certificate expires on {$date} (10 days).", $check['message'] );
		$this->assertSame( 10, $check['detail']['days_left'] );

		// 23:59:59 the day before: under 24 h of time, but tomorrow.
		$check = $this->check( run( [ 'now' => $midnight - 1 ] ), 'idp_certificate' );
		$this->assertSame( "IdP signing certificate expires on {$date} (1 day).", $check['message'] );
	}

	public function test_the_expiry_day_count_ignores_the_php_timezone(): void {
		$pair      = self::pair( 40, 'day-count-tz' );
		$not_after = openssl_x509_parse( \OneLogin\Saml2\Utils::formatCert( $pair['cert'] ) )['validTo_time_t'];
		$now       = $not_after - ( $not_after % DAY_IN_SECONDS ) - 10 * DAY_IN_SECONDS - 1; // 23:59:59 UTC, 11 UTC dates before expiry
		$this->configure_idp_env( $pair['cert'] );
		$previous = date_default_timezone_get();

		try {
			foreach ( [ 'UTC', 'Pacific/Auckland', 'America/Los_Angeles' ] as $zone ) {
				date_default_timezone_set( $zone ); // phpcs:ignore WordPress.DateTime.RestrictedFunctions.timezone_change_date_default_timezone_set
				$check = $this->check( run( [ 'now' => $now ] ), 'idp_certificate' );

				$this->assertSame( sprintf( 'IdP signing certificate expires on %s (11 days).', gmdate( 'Y-m-d', $not_after ) ), $check['message'], $zone );
			}
		} finally {
			date_default_timezone_set( $previous ); // phpcs:ignore WordPress.DateTime.RestrictedFunctions.timezone_change_date_default_timezone_set
		}
	}

	public function test_the_sp_certificate_day_count_matches_its_date(): void {
		$pair      = self::pair( 40, 'sp-day-count' );
		$not_after = openssl_x509_parse( \OneLogin\Saml2\Utils::formatCert( $pair['cert'] ) )['validTo_time_t'];
		$this->configure_idp_env();
		putenv( 'VIP_SAML_SP_CERT=' . $pair['cert'] );
		putenv( 'VIP_SAML_SP_KEY=' . $pair['key'] );

		$check = $this->check( run( [ 'now' => $not_after - ( $not_after % DAY_IN_SECONDS ) - 10 * DAY_IN_SECONDS ] ), 'sp_keypair' ); // 00:00:00 UTC, ten dates before

		$this->assertSame( 'warn', $check['status'] );
		$this->assertStringContainsString( sprintf( 'SP certificate expires on %s (10 days).', gmdate( 'Y-m-d', $not_after ) ), $check['message'] );
	}

	public function test_the_expiry_window_is_configurable(): void {
		$this->configure_idp_env( self::pair( 45 )['cert'] );

		$this->assertSame( 'pass', $this->check( run(), 'idp_certificate' )['status'], 'outside the default 30 days' );
		$this->assertSame( 'warn', $this->check( run( [ 'expiry_warn_days' => 60 ] ), 'idp_certificate' )['status'] );
	}

	public function test_a_valid_idp_certificate_passes(): void {
		$this->configure_idp_env();

		$check = $this->check( run(), 'idp_certificate' );

		$this->assertSame( 'pass', $check['status'] );
		$this->assertStringStartsWith( 'IdP signing certificate valid until ', $check['message'] );
	}

	public function test_an_idp_certificate_that_does_not_parse_fails(): void {
		$this->configure_idp_env( 'MIICnotarealcertificate' );

		$check = $this->check( run(), 'idp_certificate' );

		$this->assertSame( 'fail', $check['status'] );
		$this->assertSame( 'The IdP signing certificate does not parse.', $check['message'] );
	}

	public function test_every_rotation_certificate_is_checked(): void {
		$this->configure_idp_env();
		putenv( 'VIP_SAML_IDP_CERT_NEW=' . self::pair( 5 )['cert'] );

		$check = $this->check( run(), 'idp_certificate' );

		$this->assertSame( 'warn', $check['status'], 'the new cert expires within the window' );
		$this->assertCount( 2, $check['detail']['certificates'] );
		$this->assertSame( 5, $check['detail']['days_left'], 'detail leads with the first to expire' );
	}

	public function test_a_rotation_certificate_that_does_not_parse_fails_and_says_which(): void {
		$this->configure_idp_env();
		putenv( 'VIP_SAML_IDP_CERT_NEW=MIICgarbage' );

		$check = $this->check( run(), 'idp_certificate' );

		$this->assertSame( 'fail', $check['status'] );
		$this->assertSame( 'IdP signing certificate 2 of 2 does not parse.', $check['message'] );
		$this->assertStringContainsString( 'CN=long-lived', $check['detail']['subject'], 'the certificate that parses is still reported' );
	}

	/** QA-003-7: with a rotation list, the expiry messages say which certificate, like the parse message. */
	public function test_expiring_and_expired_rotation_certificates_say_which(): void {
		$current  = self::pair( 5, 'current' )['cert'];
		$rotation = self::pair( 10, 'rotation' )['cert'];
		$this->configure_idp_env( $current );
		putenv( 'VIP_SAML_IDP_CERT_NEW=' . $rotation );

		// Tie each index to its own certificate's date, so swapped numbering fails.
		$expires_on = static function ( string $cert ): string {
			$pem = "-----BEGIN CERTIFICATE-----\n" . chunk_split( $cert, 64, "\n" ) . "-----END CERTIFICATE-----\n";
			return gmdate( 'Y-m-d', (int) openssl_x509_parse( $pem )['validTo_time_t'] );
		};
		$current_on  = $expires_on( $current );
		$rotation_on = $expires_on( $rotation );
		$this->assertNotSame( $current_on, $rotation_on );

		$check = $this->check( run(), 'idp_certificate' );

		$this->assertSame( 'warn', $check['status'] );
		$this->assertStringContainsString( 'IdP signing certificate 1 of 2 expires on ' . $current_on . ' (', $check['message'] );
		$this->assertStringContainsString( 'IdP signing certificate 2 of 2 expires on ' . $rotation_on . ' (', $check['message'] );

		$check = $this->check( run( [ 'now' => time() + 30 * DAY_IN_SECONDS ] ), 'idp_certificate' );

		$this->assertSame( 'fail', $check['status'] );
		$this->assertStringContainsString( 'IdP signing certificate 1 of 2 expired on ' . $current_on . '.', $check['message'] );
		$this->assertStringContainsString( 'IdP signing certificate 2 of 2 expired on ' . $rotation_on . '.', $check['message'] );
	}

	public function test_a_fingerprint_only_idp_warns(): void {
		$GLOBALS['__upstream_config'] = $this->ui_config( [ 'x509cert' => '', 'certFingerprint' => 'AB:CD:EF' ] );

		$check = $this->check( run(), 'idp_certificate' );

		$this->assertSame( 'warn', $check['status'] );
		$this->assertStringContainsString( 'fingerprint only', $check['message'] );
	}

	// --- idp_certificate: extra signing certificates (plan 0.13.0 section 3.4 rule 6) ---

	/** A config from pasted metadata listing the long-lived certificate first, then $extras more. */
	private function metadata_with_extras( array $extras ): array {
		$first = self::long_pair()['cert'];

		return $this->ui_config( [ 'x509cert' => $first, 'x509certMulti' => [ 'signing' => array_merge( [ $first ], $extras ) ] ] );
	}

	public function test_an_extra_signing_certificate_in_the_metadata_warns_with_the_count_and_no_fingerprint(): void {
		$extra                        = self::pair( 3650, 'metadata-extra' )['cert'];
		$GLOBALS['__upstream_config'] = $this->metadata_with_extras( [ $extra ] );

		$check = $this->check( run(), 'idp_certificate' );

		$this->assertSame( 'warn', $check['status'], '0.12.1 passes' );
		$this->assertSame( 1, $check['detail']['extra_signing_certs'] ?? null );
		$this->assertStringContainsString( '1 signing certificate(s) beyond the first that VIP_SAML_IDP_CERT_NEW does not name', $check['message'] );
		$this->assertStringNotContainsString( hash( 'sha256', base64_decode( $extra ) ), (string) wp_json_encode( $check ), 'a count, never a fingerprint' );
	}

	public function test_the_extra_count_leaves_out_the_certificate_vip_saml_idp_cert_new_names(): void {
		$named                        = self::pair( 3650, 'operator-rotation' )['cert'];
		$extra                        = self::pair( 3650, 'metadata-extra' )['cert'];
		$GLOBALS['__upstream_config'] = $this->metadata_with_extras( [ $named, $extra ] );
		putenv( 'VIP_SAML_IDP_CERT_NEW=' . $named );

		$check = $this->check( run(), 'idp_certificate' );

		$this->assertSame( 'warn', $check['status'] );
		$this->assertSame( 1, $check['detail']['extra_signing_certs'] ?? null, 'three listed, one named by the operator' );
	}

	public function test_a_single_certificate_and_an_operator_rotation_certificate_raise_no_extra_warning(): void {
		$GLOBALS['__upstream_config'] = $this->metadata_with_extras( [] );

		$check = $this->check( run(), 'idp_certificate' );

		$this->assertSame( 'pass', $check['status'] );
		$this->assertArrayNotHasKey( 'extra_signing_certs', $check['detail'] );

		$GLOBALS['__upstream_config'] = [];
		$this->configure_idp_env();
		putenv( 'VIP_SAML_IDP_CERT_NEW=' . self::pair( 3650, 'operator-rotation' )['cert'] );

		$check = $this->check( run(), 'idp_certificate' );

		$this->assertSame( 'pass', $check['status'], 'the operator named it: not an extra' );
		$this->assertArrayNotHasKey( 'extra_signing_certs', $check['detail'] );
	}

	public function test_an_extra_alongside_an_expired_certificate_stays_visible_in_the_failure(): void {
		$extra                        = self::pair( 3650, 'metadata-extra' )['cert'];
		$GLOBALS['__upstream_config'] = $this->metadata_with_extras( [ $extra ] );

		$check = $this->check( run( [ 'now' => time() + 3700 * DAY_IN_SECONDS ] ), 'idp_certificate' );

		$this->assertSame( 'fail', $check['status'] );
		$this->assertSame( 1, $check['detail']['extra_signing_certs'] ?? null );
		$this->assertStringContainsString( 'VIP_SAML_IDP_CERT_NEW does not name', implode( ' ', $check['detail']['warnings'] ?? [] ) );
	}

	// --- idp_endpoints --------------------------------------------------

	public function test_https_idp_endpoints_pass(): void {
		$this->configure_idp_env();

		$check = $this->check( run(), 'idp_endpoints' );

		$this->assertSame( 'pass', $check['status'] );
		$this->assertSame( self::IDP_SLO, $check['detail']['slo_url'] );
	}

	public function test_an_http_idp_sso_url_fails_outside_local(): void {
		$this->configure_idp_env();
		putenv( 'VIP_SAML_IDP_SSO_URL=http://idp.example.gov/sso' );

		$this->assertSame( 'fail', $this->check( run(), 'idp_endpoints' )['status'] );

		$GLOBALS['__wp_environment_type'] = 'local';

		$this->assertSame( 'pass', $this->check( run(), 'idp_endpoints' )['status'], 'local development may use http' );
	}

	public function test_an_http_idp_slo_url_warns_outside_local(): void {
		$this->configure_idp_env();
		putenv( 'VIP_SAML_IDP_SLO_URL=http://idp.example.gov/slo' );

		$check = $this->check( run(), 'idp_endpoints' );

		$this->assertSame( 'warn', $check['status'] );
		$this->assertSame( 'The IdP single logout URL does not use https://.', $check['message'] );

		$GLOBALS['__wp_environment_type'] = 'local';

		$this->assertSame( 'pass', $this->check( run(), 'idp_endpoints' )['status'], 'local development may use http' );
	}

	public function test_an_idp_slo_url_that_is_the_sites_own_sls_warns_and_is_not_used(): void {
		// The value is dropped from the config (no LogoutRequest
		// to the site itself) and preflight says so.
		$this->configure_idp_env( null, false );
		putenv( 'VIP_SAML_IDP_SLO_URL=HTTP://Example.COM/sso/sls/' );

		$check = $this->check( run(), 'idp_endpoints' );

		$this->assertSame( 'warn', $check['status'] );
		$this->assertStringContainsString( 'own /sso/sls', $check['message'] );
		$this->assertSame( '', \WPVIP\SSO\Config\idp_slo_url_setting() );
		$this->assertArrayNotHasKey( 'singleLogoutService', \WPVIP\SSO\Config\idp_from_env() );
	}

	public function test_no_idp_slo_url_warns(): void {
		$this->configure_idp_env( null, false );

		$check = $this->check( run(), 'idp_endpoints' );

		$this->assertSame( 'warn', $check['status'] );
		$this->assertStringContainsString( 'single logout URL is not configured', $check['message'] );
	}

	// --- back_channel_logout ----------------------------

	private static function soap_metadata( bool $soap ): string {
		return '<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://ui-idp.example.org/metadata"><md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">'
			. ( $soap ? '<md:SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:SOAP" Location="https://ui-idp.example.org/soap"/>' : '' )
			. '<md:SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://ui-idp.example.org/slo"/>'
			. '</md:IDPSSODescriptor></md:EntityDescriptor>';
	}

	/** Pasted metadata, through upstream's own paste-box callback (tests/shims/upstream-paste-box.php). */
	private function paste_box( string $xml ): void {
		require_once __DIR__ . '/shims/upstream-paste-box.php';
		$GLOBALS['__wp_options']['sso_idp_metadata'] = $xml;
		add_filter( 'wpsimplesaml_idp_metadata_xml', 'HumanMade\\SimpleSaml\\Admin\\get_config_from_db', 10 );
	}

	public function test_back_channel_logout_is_on_when_the_idp_metadata_lists_a_soap_service(): void {
		$GLOBALS['__upstream_config'] = $this->ui_config();
		$this->paste_box( self::soap_metadata( true ) );

		$check = $this->check( run(), 'back_channel_logout' );

		$this->assertSame( 'pass', $check['status'] );
		$this->assertStringStartsWith( 'Back-channel (SOAP) logout is on:', $check['message'] );
		$this->assertSame( [ 'enabled' => true, 'reason' => 'advertised', 'source' => 'metadata XML' ], $check['detail'] );
	}

	public function test_back_channel_logout_is_off_when_the_idp_metadata_lists_none(): void {
		$GLOBALS['__upstream_config'] = $this->ui_config();
		$this->paste_box( self::soap_metadata( false ) );

		$check = $this->check( run(), 'back_channel_logout' );

		$this->assertSame( 'pass', $check['status'], 'off is the normal state, not a finding' );
		$this->assertStringStartsWith( 'Back-channel (SOAP) logout is off:', $check['message'] );
		$this->assertStringContainsString( 'lists no SOAP single logout service', $check['message'] );
		$this->assertSame( [ 'enabled' => false, 'reason' => 'no_soap_binding', 'source' => 'metadata XML' ], $check['detail'] );
	}

	public function test_back_channel_logout_is_off_for_a_site_configured_by_individual_settings_and_says_how_to_turn_it_on(): void {
		$this->configure_idp_env();
		add_filter( 'wpsimplesaml_idp_metadata_xml', 'WPVIP\\SSO\\Config\\idp_metadata_xml', \WPVIP\SSO\Config\IDP_METADATA_XML_PRIORITY );

		$check = $this->check( run(), 'back_channel_logout' );

		$this->assertSame( 'pass', $check['status'] );
		$this->assertSame( [ 'enabled' => false, 'reason' => 'settings_only', 'source' => '' ], $check['detail'] );
		$this->assertStringContainsString( 'individual settings, which carry no metadata document', $check['message'] );
		$this->assertStringContainsString( 'VIP_SAML_IDP_METADATA_XML_PATH', $check['message'] );
	}

	public function test_back_channel_logout_reads_a_metadata_file_without_printing_its_path(): void {
		$path = (string) tempnam( sys_get_temp_dir(), 'vip-sso-097-pf' );
		file_put_contents( $path, self::soap_metadata( true ) );
		$GLOBALS['__upstream_config'] = $this->ui_config();
		add_filter( 'wpsimplesaml_idp_metadata_xml_path', fn() => $path, 10 );

		$report = run();
		@unlink( $path ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged

		$check = $this->check( $report, 'back_channel_logout' );

		$this->assertTrue( $check['detail']['enabled'] );
		$this->assertStringNotContainsString( $path, json_encode( $check ) );
	}

	public function test_back_channel_logout_skips_without_a_config_and_writes_nothing(): void {
		$report = run();

		$this->assertSame( [ 'id' => 'back_channel_logout', 'status' => 'skip', 'message' => 'No SSO configuration to check.' ], $this->check( $report, 'back_channel_logout' ) );
		$this->assertSame( [], $GLOBALS['__wp_write_calls'] );
		$this->assertSame( [], $GLOBALS['__wp_http_requests'], 'no outbound request' );
	}

	// --- sp_endpoints ---------------------------------------------------

	public function test_the_served_acs_url_passes_with_or_without_the_trailing_slash(): void {
		$this->configure_idp_env();
		$check = $this->check( run(), 'sp_endpoints' );

		$this->assertSame( 'pass', $check['status'], 'env-built: /sso/verify' );
		$this->assertSame( 'https://example.com/sso/verify', $check['detail']['acs_url'], 'the env builder advertises no trailing slash' );

		$this->clear_env();
		$GLOBALS['__upstream_config'] = $this->ui_config();
		$check                        = $this->check( run(), 'sp_endpoints' );

		$this->assertSame( 'pass', $check['status'], 'UI-built: /sso/verify' );
		$this->assertSame( 'https://example.com/sso/verify', $check['detail']['expected_acs_url'], 'one canonical form, no trailing slash' );

		// A config that still carries the slash (a filter, say) names the same route.
		$GLOBALS['__upstream_config'] = $this->ui_config( [], [ 'assertionConsumerService' => [ 'url' => 'https://example.com/sso/verify/' ] ] );

		$this->assertSame( 'pass', $this->check( run(), 'sp_endpoints' )['status'], 'slashed: still the served route' );
	}

	/**
	 * Sp_endpoints reports the request the site sends, as built: the NameIDPolicy Format and the
	 * authentication context, each with its source (a setting name, never a value) or `default`.
	 */
	public function test_sp_endpoints_reports_the_effective_request_defaults(): void {
		$this->configure_idp_env();

		$check = $this->check( run(), 'sp_endpoints' );

		$this->assertSame( 'pass', $check['status'] );
		$this->assertSame( 'urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified', $check['detail']['nameid_policy_format'] );
		$this->assertSame( 'default', $check['detail']['nameid_format_source'] );
		$this->assertSame( 'none', $check['detail']['requested_authn_context'] );
		$this->assertSame( 'default', $check['detail']['requested_authn_context_source'] );

		// Built by upstream's UI builder, which names emailAddress: still unspecified.
		$this->clear_env();
		$GLOBALS['__upstream_config'] = $this->ui_config();
		$check                        = $this->check( run(), 'sp_endpoints' );

		$this->assertSame( 'urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified', $check['detail']['nameid_policy_format'] );
	}

	public function test_sp_endpoints_reports_an_override_and_where_it_came_from(): void {
		$this->configure_idp_env();
		putenv( 'VIP_SAML_NAMEID_FORMAT=urn:oasis:names:tc:SAML:2.0:nameid-format:persistent' );
		$GLOBALS['__vip_env']['WPVIP_SSO_REQUESTED_AUTHN_CONTEXT'] = 'urn:oasis:names:tc:SAML:2.0:ac:classes:X509,urn:oasis:names:tc:SAML:2.0:ac:classes:Kerberos';

		$check = $this->check( run(), 'sp_endpoints' );

		$this->assertSame( 'urn:oasis:names:tc:SAML:2.0:nameid-format:persistent', $check['detail']['nameid_policy_format'] );
		$this->assertSame( 'VIP_SAML_NAMEID_FORMAT', $check['detail']['nameid_format_source'] );
		$this->assertSame( [ 'urn:oasis:names:tc:SAML:2.0:ac:classes:X509', 'urn:oasis:names:tc:SAML:2.0:ac:classes:Kerberos' ], $check['detail']['requested_authn_context'] );
		$this->assertSame( 'WPVIP_SSO_REQUESTED_AUTHN_CONTEXT', $check['detail']['requested_authn_context_source'] );
		$this->assertSame( 'pass', $check['status'] );

		$GLOBALS['__vip_env']['WPVIP_SSO_REQUESTED_AUTHN_CONTEXT'] = 'default';
		$this->assertSame( 'default', $this->check( run(), 'sp_endpoints' )['detail']['requested_authn_context'] );
	}

	/** A value that is not understood is ignored (no context asked for); preflight says so, names the setting, and never prints the value. */
	public function test_sp_endpoints_warns_about_an_unrecognized_authn_context_without_printing_it(): void {
		$this->capture_error_log();
		$this->configure_idp_env();
		putenv( 'VIP_SAML_REQUESTED_AUTHN_CONTEXT=secret-looking<value>' );

		$check = $this->check( run(), 'sp_endpoints' );

		$this->assertSame( 'warn', $check['status'] );
		$this->assertStringContainsString( 'VIP_SAML_REQUESTED_AUTHN_CONTEXT is not a recognized value', $check['message'] );
		$this->assertStringNotContainsString( 'secret-looking', json_encode( $check ) );
		$this->assertSame( 'none', $check['detail']['requested_authn_context'], 'the default applies' );
	}

	public function test_an_acs_url_this_plugin_does_not_serve_fails(): void {
		$GLOBALS['__upstream_config'] = $this->ui_config( [], [ 'assertionConsumerService' => [ 'url' => 'https://other.example.com/sso/verify' ] ] );

		$check = $this->check( run(), 'sp_endpoints' );

		$this->assertSame( 'fail', $check['status'] );
		$this->assertStringContainsString( 'https://other.example.com/sso/verify', $check['message'] );
	}

	public function test_an_acs_url_at_a_custom_sso_base_url_warns_instead_of_failing(): void {
		// Upstream's UI builder, with SSO Base URL set to another host.
		$GLOBALS['__wp_options']['sso_sp_base'] = 'https://www.customer.example/';
		$GLOBALS['__upstream_config']           = $this->ui_config( [], [
			'entityId'                 => 'https://www.customer.example/',
			'assertionConsumerService' => [ 'url' => 'https://www.customer.example/sso/verify' ],
		] );

		$report = run();
		$check  = $this->check( $report, 'sp_endpoints' );

		$this->assertSame( 'warn', $check['status'] );
		$this->assertStringContainsString( 'A custom SSO Base URL is set (https://www.customer.example/)', $check['message'] );
		$this->assertStringContainsString( 'https://www.customer.example/sso/verify', $check['message'] );
		$this->assertSame( 'https://www.customer.example/', $check['detail']['custom_sso_base'] );
		$this->assertSame( 'https://www.customer.example/sso/verify', $check['detail']['acs_url'] );
		$this->assertSame( 0, $report['summary']['fail'] );
	}

	public function test_a_custom_sso_base_url_on_another_host_says_its_assertions_are_accepted_here(): void {
		$this->use_custom_sso_base( 'https://www.customer.example/' );

		$check = $this->check( run(), 'sp_endpoints' );

		$this->assertSame( 'warn', $check['status'] );
		$this->assertStringContainsString( 'another host, www.customer.example, not example.com', $check['message'] );
		$this->assertStringContainsString( 'SAML assertions issued to www.customer.example will be accepted here', $check['message'] );
		$this->assertSame( 'www.customer.example', $check['detail']['custom_sso_base_host'] );
	}

	public function test_a_custom_https_sso_base_url_on_this_host_warns_without_the_foreign_host_note(): void {
		$this->use_custom_sso_base( 'https://example.com/sso-base/' );

		$report = run();
		$check  = $this->check( $report, 'sp_endpoints' );

		$this->assertSame( 'warn', $check['status'] );
		$this->assertStringContainsString( 'A custom SSO Base URL is set (https://example.com/sso-base/)', $check['message'] );
		$this->assertStringNotContainsString( 'another host', $check['message'] );
		$this->assertSame( 'example.com', $check['detail']['custom_sso_base_host'] );
		$this->assertSame( 0, $report['summary']['fail'] );
	}

	public function test_a_custom_http_sso_base_url_fails_outside_local(): void {
		foreach ( [ 'http://example.com/', 'http://www.customer.example/', 'HTTP://example.com/sso-base/' ] as $base ) {
			$this->use_custom_sso_base( $base );

			$report = run();
			$check  = $this->check( $report, 'sp_endpoints' );

			$this->assertSame( 'fail', $check['status'], $base );
			$this->assertStringContainsString( 'does not use https://', $check['message'], $base );
			$this->assertFalse( $report['ready'], $base );
		}
	}

	public function test_a_custom_http_sso_base_url_is_allowed_on_a_local_environment(): void {
		$GLOBALS['__wp_environment_type'] = 'local';
		$this->use_custom_sso_base( 'http://www.customer.test/' );

		$this->assertSame( 'warn', $this->check( run(), 'sp_endpoints' )['status'] );
	}

	public function test_a_custom_sso_base_url_with_userinfo_fails_and_never_echoes_it(): void {
		foreach ( [ 'https://example.com@attacker.example/', 'https://admin:s3cret-sentinel@www.customer.example/' ] as $base ) {
			$this->use_custom_sso_base( $base );

			$report = run();
			$check  = $this->check( $report, 'sp_endpoints' );
			$json   = json_encode( $report );

			$this->assertSame( 'fail', $check['status'], $base );
			$this->assertStringContainsString( 'carries a user name or password', $check['message'], $base );
			$this->assertFalse( $report['ready'], $base );
			$this->assertStringNotContainsString( 's3cret-sentinel', $json, $base );
			$this->assertStringNotContainsString( 'admin:', $json, $base );
			$this->assertStringNotContainsString( 'https://example.com@', $json, $base );
		}

		// No host read from a value with an @ is printed, not even the one
		// PHP finds after the last @ (009-R2-1).
		$this->assertStringNotContainsString( 'www.customer.example', $check['message'] );
		$this->assertSame( '', $check['detail']['custom_sso_base_host'] );
		$this->assertSame( 'https://[redacted]', $check['detail']['custom_sso_base'] );
	}

	/**
	 * 009-R2-1: a digit password before a raw / makes PHP read the user name
	 * as the host and the password as a port, with no userinfo at all. The
	 * check used to warn "another host, user" and report the user name as
	 * custom_sso_base_host. Lookalike at signs (009-R2-2) fail the same way.
	 *
	 * @dataProvider provide_custom_bases_with_an_at_sign
	 */
	public function test_a_custom_sso_base_url_with_any_at_sign_fails_without_a_host( string $base, string $shown ): void {
		$this->use_custom_sso_base( $base );

		$report = run();
		$check  = $this->check( $report, 'sp_endpoints' );
		$json   = (string) json_encode( $report, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE );

		$this->assertSame( 'fail', $check['status'] );
		$this->assertStringContainsString( 'carries a user name or password', $check['message'] );
		$this->assertSame( '', $check['detail']['custom_sso_base_host'] );
		$this->assertSame( $shown, $check['detail']['custom_sso_base'] );
		$this->assertFalse( $report['ready'] );

		foreach ( [ 'USERSENT', 'usersent', 'PWSENT', 'pwsent', '12345', 'sso.example.test' ] as $secret ) {
			$this->assertStringNotContainsString( $secret, $json, "$secret in the report" );
		}
	}

	public static function provide_custom_bases_with_an_at_sign(): array {
		return [
			'digit password, raw /' => [ 'https://USERSENT:12345/PWSENT@sso.example.test/', 'https://[redacted]' ],
			'fullwidth at U+FF20'   => [ "https://USERSENT:PWSENT\u{FF20}sso.example.test/", 'https://[redacted]' ],
			'small at U+FE6B'       => [ "https://USERSENT:PWSENT\u{FE6B}sso.example.test/", 'https://[redacted]' ],
			'%40'                   => [ 'https://USERSENT:PWSENT%40sso.example.test/', 'https://[redacted]' ],
			'%40, host in capitals' => [ 'https://USERSENT:PWSENT%40SSO.example.test/', 'https://[redacted]' ],
		];
	}

	/**
	 * 009-R2-2: lookalike at signs and %40 (any case) trigger the same
	 * redaction as @, so a typed password never prints.
	 *
	 * @dataProvider provide_lookalike_at_signs
	 */
	public function test_redact_userinfo_treats_lookalike_at_signs_as_at( string $url, string $shown ): void {
		$this->assertSame( $shown, redact_userinfo( $url ) );
	}

	public static function provide_lookalike_at_signs(): array {
		return [
			'fullwidth U+FF20'      => [ "https://admin:s3cret\u{FF20}idp.example.com/sso", 'https://[redacted]' ],
			'small U+FE6B'          => [ "https://admin:s3cret\u{FE6B}idp.example.com/sso", 'https://[redacted]' ],
			'%40'                   => [ 'https://admin:s3cret%40idp.example.com/sso', 'https://[redacted]' ],
			'%40 upper hex, no scheme' => [ 'admin:s3cret%40idp.example.com', '[redacted]' ],
			'%4a is not an at sign' => [ 'https://idp.example.com/a%4ab', 'https://idp.example.com/a%4ab' ],
			'fullwidth in the query' => [ "https://idp.example.com/sso?hint=me\u{FF20}example.com", 'https://[redacted]' ],
			// SEC-F2: encoded forms of @.
			'%2540 (double-encoded)'  => [ 'https://admin:s3cret%2540idp.example.com/sso', 'https://[redacted]' ],
			'%252540 (triple-encoded)' => [ 'https://admin:s3cret%252540idp.example.com/sso', 'https://[redacted]' ],
			'&#64; entity'            => [ 'https://admin:s3cret&#64;idp.example.com/sso', 'https://[redacted]' ],
			'&#064 no semicolon'      => [ 'https://admin:s3cret&#064idp.example.com/sso', 'https://[redacted]' ],
			'&#x40; hex entity'       => [ 'https://admin:s3cret&#x40;idp.example.com/sso', 'https://[redacted]' ],
			'&#X0040; upper hex'      => [ 'https://admin:s3cret&#X0040;idp.example.com/sso', 'https://[redacted]' ],
			'%u0040'                  => [ 'https://admin:s3cret%u0040idp.example.com/sso', 'https://[redacted]' ],
			'%U0040 upper'            => [ 'https://admin:s3cret%U0040idp.example.com/sso', 'https://[redacted]' ],
			// Not an at sign: left alone apart from the usual query redaction.
			'%2541 is not an at sign' => [ 'https://idp.example.com/a%2541b', 'https://idp.example.com/a%2541b' ],
			// The # still starts a fragment, so only the fragment rule applies.
			'&#640; is not an at sign' => [ 'https://idp.example.com/a&#640;b', 'https://idp.example.com/a&#[redacted]' ],
			'&#x401; is not an at sign' => [ 'https://idp.example.com/a&#x401;b', 'https://idp.example.com/a&#[redacted]' ],
			'%u00401 is not an at sign' => [ 'https://idp.example.com/a%u00401b', 'https://idp.example.com/a%u00401b' ],
		];
	}

	/**
	 * SEC-P3: a %, &, or \ in the authority redacts the
	 * whole value, so the five escaped @ shapes no list covered never print
	 * the password. The same characters in a path, query, or fragment, and
	 * plain ports and IPv6 hosts, are left alone.
	 *
	 * @dataProvider provide_authority_escapes
	 */
	public function test_redact_userinfo_redacts_an_escape_in_the_authority( string $url, string $shown ): void {
		$this->assertSame( $shown, redact_userinfo( $url ) );
	}

	public static function provide_authority_escapes(): array {
		return [
			// The five SEC-P3 shapes.
			'&commat;'                  => [ 'https://u:SEKRETpw&commat;h.example/', 'https://[redacted]' ],
			'%25%34%30'                 => [ 'https://u:SEKRETpw%25%34%30h.example/', 'https://[redacted]' ],
			'literal \\u0040'           => [ 'https://u:SEKRETpw\\u0040h.example/', 'https://[redacted]' ],
			'literal \\x40'             => [ 'https://u:SEKRETpw\\x40h.example/', 'https://[redacted]' ],
			'overlong %C1%80'           => [ 'https://u:SEKRETpw%C1%80h.example/', 'https://[redacted]' ],
			// The ticket's examples and other authority shapes.
			'&commat; short'            => [ 'https://u:p&commat;h/', 'https://[redacted]' ],
			'%25%34%30 short'           => [ 'https://u:p%25%34%30h/', 'https://[redacted]' ],
			'%C1%80 short'              => [ 'https://u:p%C1%80h/', 'https://[redacted]' ],
			'http scheme'               => [ 'http://u:p&commat;h/', 'http://[redacted]' ],
			'no path'                   => [ 'https://u:p&commat;h', 'https://[redacted]' ],
			'# before the host'         => [ 'https://u:p#x&commat;h/', 'https://[redacted]' ],
			'? before the host'         => [ 'https://u:p?x%C1%80h/', 'https://[redacted]' ],
			'scheme-relative'           => [ '//u:p&commat;h/', '[redacted]' ],
			'leading space'             => [ ' https://u:p&commat;h/', '[redacted]' ],
			'backslashes after scheme'  => [ 'https:\\\\u:p&commat;h/', '[redacted]' ],
			'triple slash'              => [ 'https:///u:p&commat;h/', 'https://[redacted]' ],
			'no scheme, user:pw'        => [ 'admin:p&commat;idp.example.com/sso', '[redacted]' ],
			'IPv6 zone id'              => [ 'https://[fe80::1%25en0]/sso', 'https://[redacted]' ],
			// Negatives: no escape in the authority.
			'% in the path'             => [ 'https://idp.example.com/a%20b', 'https://idp.example.com/a%20b' ],
			'& in the path'             => [ 'https://idp.example.com/a&b', 'https://idp.example.com/a&b' ],
			'\\ in the path'            => [ 'https://idp.example.com/a\\b', 'https://idp.example.com/a\\b' ],
			'% in the query'            => [ 'https://idp.example.com/sso?x=a%20b', 'https://idp.example.com/sso?[redacted]' ],
			'%C1%80 in the path'        => [ 'https://idp.example.com/a%C1%80b', 'https://idp.example.com/a%C1%80b' ],
			'port'                      => [ 'https://idp.example.com:8443/a%20b', 'https://idp.example.com:8443/a%20b' ],
			'IPv6 and port'             => [ 'https://[2001:db8::1]:8443/a%20b', 'https://[2001:db8::1]:8443/a%20b' ],
			'IPv6 loopback'             => [ 'https://[::1]/sso', 'https://[::1]/sso' ],
			'no scheme, host and port'  => [ 'idp.example.com:8443/a%20b', 'idp.example.com:8443/a%20b' ],
			'path with %'               => [ '/srv/a%20b/idp.xml', '/srv/a%20b/idp.xml' ],
			'windows path with & and \\' => [ 'C:\\srv\\a&b\\idp.xml', 'C:\\srv\\a&b\\idp.xml' ],
			'drive letter, / path, %'   => [ 'C:/srv/a%20b.xml', 'C:/srv/a%20b.xml' ],
			'urn'                       => [ 'urn:oasis:names:tc:SAML', 'urn:oasis:names:tc:SAML' ],
		];
	}

	/**
	 * A backslash escape of @ (\x40, \u0040, \x{40},
	 * \u{0040}) reads as an @ anywhere in the value, not only in the
	 * authority. With a raw / in the password the authority ends early
	 * (https://u:12345/\x40h/ has the authority u:12345), which printed
	 * u:12345 in 0.5.1.
	 *
	 * @dataProvider provide_backslash_escaped_at
	 */
	public function test_redact_userinfo_redacts_a_backslash_escaped_at_anywhere( string $url, string $shown ): void {
		$this->assertSame( $shown, redact_userinfo( $url ) );
	}

	public static function provide_backslash_escaped_at(): array {
		return [
			// The residual and its siblings.
			'raw / then \x40'           => [ 'https://u:12345/\\x40h/', 'https://[redacted]' ],
			'raw / then \X40'           => [ 'https://u:12345/\\X40h/', 'https://[redacted]' ],
			'raw / then \u0040'         => [ 'https://u:12345/\\u0040h/', 'https://[redacted]' ],
			'raw / then \x{40}'         => [ 'https://u:12345/\\x{40}h/', 'https://[redacted]' ],
			'raw / then \u{0040}'       => [ 'https://u:12345/\\u{0040}h/', 'https://[redacted]' ],
			'raw / then \x040'          => [ 'https://u:12345/\\x040h/', 'https://[redacted]' ],
			'http'                      => [ 'http://u:p/q\\x40h/', 'http://[redacted]' ],
			'\x40 in the path'          => [ 'https://idp.example.com/a\\x40b', 'https://[redacted]' ],
			'\x40 in the query'         => [ 'https://idp.example.com/sso?u=me\\x40corp', 'https://[redacted]' ],
			'\x40 in the fragment'      => [ 'https://idp.example.com/sso#me\\x40corp', 'https://[redacted]' ],
			'scheme-relative'           => [ '//u:1/\\x40h/', '[redacted]' ],
			'no scheme'                 => [ 'u:12345/\\x40h/', '[redacted]' ],
			'path with \x40'            => [ '/srv/a\\x40b/idp.xml', '[redacted]' ],
			// \x40 takes two hex digits and \u0040 four in most languages,
			// so a digit after them still reads as an @.
			'\x400 in the path'         => [ 'https://idp.example.com/a\\x400', 'https://[redacted]' ],
			'\u00400 in the path'       => [ 'https://idp.example.com/a\\u00400', 'https://[redacted]' ],
			// Octal escapes of @: \100 (C, PHP, Python) and \0100 (echo -e,
			// printf %b), and the same digit-suffix rule (\1000 reads as @0).
			'raw / then \100'           => [ 'https://u:12345/\\100h/', 'https://[redacted]' ],
			'raw / then \0100'          => [ 'https://u:12345/\\0100h/', 'https://[redacted]' ],
			'\100 in the query'         => [ 'https://idp.example.com/sso?u=me\\100corp', 'https://[redacted]' ],
			'\1000 in the path'         => [ 'https://idp.example.com/a\\1000', 'https://[redacted]' ],
			'path with \100'            => [ '/srv/a\\100b/idp.xml', '[redacted]' ],
			// Negatives: a backslash that escapes something else, or an
			// x40 with no backslash, is unchanged (0.5.1 shapes).
			'\ in the path'             => [ 'https://idp.example.com/a\\b', 'https://idp.example.com/a\\b' ],
			'\x41 in the path'          => [ 'https://idp.example.com/a\\x41b', 'https://idp.example.com/a\\x41b' ],
			'x40 without \\'            => [ 'https://idp.example.com/x40/sso', 'https://idp.example.com/x40/sso' ],
			'\u4040 in the path'        => [ 'https://idp.example.com/a\\u4040', 'https://idp.example.com/a\\u4040' ],
			'windows path'              => [ 'C:\\srv\\x41\\idp.xml', 'C:\\srv\\x41\\idp.xml' ],
			'\101 in the path'          => [ 'https://idp.example.com/a\\101b', 'https://idp.example.com/a\\101b' ],
			'\010 in the path'          => [ 'https://idp.example.com/a\\010b', 'https://idp.example.com/a\\010b' ],
			'100 without \\'            => [ 'https://idp.example.com/100/sso', 'https://idp.example.com/100/sso' ],
		];
	}

	/**
	 * SEC-P3 end to end: an escaped @ in the custom SSO Base URL and the IdP
	 * URLs never reaches the preflight report or table.
	 *
	 * @dataProvider provide_sec_p3_secrets
	 */
	public function test_an_escape_in_the_idp_authority_prints_no_secret_in_preflight( string $escape ): void {
		$this->configure_idp_env();
		putenv( "VIP_SAML_IDP_ENTITY_ID=https://USERSENT:PWSENT{$escape}idp.example.com/realms/x" );
		putenv( "VIP_SAML_IDP_SSO_URL=https://USERSENT:PWSENT{$escape}idp.example.com/sso" );
		putenv( "VIP_SAML_IDP_SLO_URL=https://USERSENT:PWSENT{$escape}idp.example.com/slo" );

		$report = run();
		$out    = json_encode( $report, JSON_UNESCAPED_SLASHES ) . json_encode( \WPVIP\SSO\Preflight\table_rows( $report ), JSON_UNESCAPED_SLASHES );

		$this->assertStringNotContainsString( 'PWSENT', $out, $escape );
		$this->assertStringNotContainsString( 'USERSENT', $out, $escape );
		$this->assertSame( 'https://[redacted]', $this->check( $report, 'idp_endpoints' )['detail']['sso_url'], $escape );
		$this->assertSame( 'https://[redacted]', $this->check( $report, 'idp_endpoints' )['detail']['slo_url'], $escape );
		$this->assertSame( 'https://[redacted]', $this->check( $report, 'config' )['detail']['idp_entity_id'], $escape );
	}

	/** @dataProvider provide_sec_p3_secrets */
	public function test_an_escape_in_the_sso_base_authority_prints_no_secret_in_preflight( string $escape ): void {
		$this->use_custom_sso_base( "https://USERSENT:PWSENT{$escape}sso.example.test/" );

		$report = run();
		$out    = json_encode( $report, JSON_UNESCAPED_SLASHES ) . json_encode( \WPVIP\SSO\Preflight\table_rows( $report ), JSON_UNESCAPED_SLASHES );

		$this->assertStringNotContainsString( 'PWSENT', $out, $escape );
		$this->assertStringNotContainsString( 'USERSENT', $out, $escape );
		$this->assertStringContainsString( 'https://[redacted]', $out, $escape );
		$this->assertFalse( $report['ready'], $escape );
	}

	public static function provide_sec_p3_secrets(): array {
		return [
			'&commat;'  => [ '&commat;' ],
			'%25%34%30' => [ '%25%34%30' ],
			'\\u0040'   => [ '\\u0040' ],
			'\\x40'     => [ '\\x40' ],
			'%C1%80'    => [ '%C1%80' ],
		];
	}

	/**
	 * SEC-F2 end to end: a custom SSO Base URL with an encoded @ fails
	 * sp_endpoints without printing the password or a guessed host.
	 *
	 * @dataProvider provide_encoded_at_bases
	 */
	public function test_an_encoded_at_sign_in_the_sso_base_prints_no_secret( string $base ): void {
		$this->use_custom_sso_base( $base );

		$report = run();
		$out    = json_encode( $report, JSON_UNESCAPED_SLASHES ) . json_encode( \WPVIP\SSO\Preflight\table_rows( $report ), JSON_UNESCAPED_SLASHES );

		$this->assertStringNotContainsString( 'PWSENT', $out, $base );
		$this->assertStringNotContainsString( 'USERSENT', $out, $base );
		$this->assertStringContainsString( 'https://[redacted]', $out, $base );
	}

	public static function provide_encoded_at_bases(): array {
		return [
			'%2540'  => [ 'https://USERSENT:PWSENT%2540sso.example.test/' ],
			'&#64;'  => [ 'https://USERSENT:PWSENT&#64;sso.example.test/' ],
			'%u0040' => [ 'https://USERSENT:PWSENT%u0040sso.example.test/' ],
		];
	}

	/**
	 * SEC-14: the URL shapes that slipped past the scheme:// anchor. Each
	 * carries a sentinel password that must never reach the report or table.
	 *
	 * @dataProvider provide_userinfo_bypass_shapes
	 */
	public function test_userinfo_in_any_url_shape_is_redacted_from_json_and_table( string $base ): void {
		$this->use_custom_sso_base( $base );

		$report = run();
		$out    = json_encode( $report ) . json_encode( \WPVIP\SSO\Preflight\table_rows( $report ) );

		$this->assertStringNotContainsString( 's3cret-sentinel', $out, $base );
		$this->assertStringNotContainsString( 'svc-user', $out, $base );
		$this->assertStringContainsString( '[redacted]', $out, $base );
		$this->assertFalse( $report['ready'], $base );
	}

	public static function provide_userinfo_bypass_shapes(): array {
		return [
			'leading space'   => [ ' https://svc-user:s3cret-sentinel@www.customer.example/' ],
			'scheme-relative' => [ '//svc-user:s3cret-sentinel@www.customer.example/' ],
			'backslashes'     => [ 'https:\\\\svc-user:s3cret-sentinel@www.customer.example/' ],
			'single slash'    => [ 'https:/svc-user:s3cret-sentinel@www.customer.example/' ],
			'no slashes'      => [ 'https:svc-user:s3cret-sentinel@www.customer.example/' ],
		];
	}

	/**
	 * SEC-I1: copy-paste junk before the scheme, and a password holding an
	 * unencoded #, /, ?, or \. Neither half of the password may reach the
	 * report or the table.
	 *
	 * @dataProvider provide_userinfo_residual_shapes
	 */
	public function test_userinfo_behind_paste_junk_or_with_raw_delimiters_is_redacted( string $base ): void {
		$this->use_custom_sso_base( $base );

		$report = run();
		$out    = json_encode( $report ) . json_encode( \WPVIP\SSO\Preflight\table_rows( $report ) );

		$this->assertNotFalse( $out, $base );
		$this->assertStringNotContainsString( 's3cret', $out, $base );
		$this->assertStringNotContainsString( 'sentinel', $out, $base );
		$this->assertStringNotContainsString( 'svc-user', $out, $base );
		$this->assertStringContainsString( '[redacted]', $out, $base );
		$this->assertFalse( $report['ready'], $base );
	}

	public static function provide_userinfo_residual_shapes(): array {
		return [
			'nbsp prefix'           => [ "\xC2\xA0https://svc-user:s3cret-sentinel@www.customer.example/" ],
			'bom prefix'            => [ "\xEF\xBB\xBFhttps://svc-user:s3cret-sentinel@www.customer.example/" ],
			'zero-width prefix'     => [ "\xE2\x80\x8Bhttps://svc-user:s3cret-sentinel@www.customer.example/" ],
			'quote prefix'          => [ '"https://svc-user:s3cret-sentinel@www.customer.example/' ],
			'space after scheme'    => [ 'https: //svc-user:s3cret-sentinel@www.customer.example/' ],
			'# in password'         => [ 'https://svc-user:s3cret#sentinel@www.customer.example/' ],
			'/ in password'         => [ 'https://svc-user:s3cret/sentinel@www.customer.example/' ],
			'? in password'         => [ 'https://svc-user:s3cret?sentinel@www.customer.example/' ],
			'\\ in password'        => [ 'https://svc-user:s3cret\\sentinel@www.customer.example/' ],
			'bom and # in password' => [ "\xEF\xBB\xBFhttps://svc-user:s3cret#sentinel@www.customer.example/" ],
		];
	}

	public function test_userinfo_behind_a_bom_or_with_a_raw_hash_in_idp_fields_is_redacted(): void {
		$this->configure_idp_env();
		putenv( "VIP_SAML_IDP_SSO_URL=\xEF\xBB\xBFhttps://idp:s3cret-sentinel@idp.example.com/sso" );
		putenv( 'VIP_SAML_IDP_ENTITY_ID=https://idp:s3cret#sentinel@idp.example.com/realms/x' );

		$report = run();
		$out    = json_encode( $report ) . json_encode( \WPVIP\SSO\Preflight\table_rows( $report ) );

		$this->assertNotFalse( $out );
		$this->assertStringNotContainsString( 's3cret', $out );
		$this->assertStringNotContainsString( 'sentinel', $out );
		$this->assertSame( 'https://[redacted]', $this->check( $report, 'config' )['detail']['idp_entity_id'] );
		$this->assertSame( '[redacted]', $this->check( $report, 'idp_endpoints' )['detail']['sso_url'], 'no scheme is printed behind a byte order mark' );
	}

	public function test_userinfo_in_idp_urls_and_entity_id_is_redacted_from_json_and_table(): void {
		$this->configure_idp_env();
		putenv( 'VIP_SAML_IDP_ENTITY_ID=https://idp:s3cret-sentinel@idp.example.com/realms/x' );
		putenv( 'VIP_SAML_IDP_SSO_URL=https://idp:s3cret-sentinel@idp.example.com/sso' );
		putenv( 'VIP_SAML_IDP_SLO_URL= https://idp:s3cret-sentinel@idp.example.com/slo' );

		$report = run();
		$out    = json_encode( $report ) . json_encode( \WPVIP\SSO\Preflight\table_rows( $report ) );

		$this->assertStringNotContainsString( 's3cret-sentinel', $out );
		$this->assertSame( 'https://[redacted]', $this->check( $report, 'idp_endpoints' )['detail']['sso_url'] );
		$this->assertSame( '[redacted]', $this->check( $report, 'idp_endpoints' )['detail']['slo_url'] );
		$this->assertSame( 'https://[redacted]', $this->check( $report, 'config' )['detail']['idp_entity_id'] );
	}

	public function test_userinfo_in_the_metadata_path_is_redacted_from_json_and_table(): void {
		putenv( 'VIP_SAML_IDP_METADATA_XML_PATH=https://meta:s3cret-sentinel@idp.example.com/metadata.xml' );

		$report = run();
		$check  = $this->check( $report, 'config' );
		$out    = json_encode( $report ) . json_encode( \WPVIP\SSO\Preflight\table_rows( $report ) );

		$this->assertSame( 'fail', $check['status'] );
		$this->assertStringNotContainsString( 's3cret-sentinel', $out );
		$this->assertSame( 'https://[redacted]', $check['detail']['metadata_file'] );
	}

	/** @dataProvider provide_redaction_shapes */
	public function test_redact_userinfo_covers_every_shape( string $in, string $out ): void {
		$this->assertSame( $out, \WPVIP\SSO\Preflight\redact_userinfo( $in ) );
	}

	/**
	 * The rule ( fix round 1): any @ anywhere prints the
	 * http:// or https:// scheme, if the value starts with one, and
	 * [redacted] for the rest, never a host. With no @, a query string or
	 * fragment becomes ?[redacted] or #[redacted] and the rest is unchanged.
	 * Cases: every shape from security r1 to r3, the integration report
	 * (SEC-I1), security--r1 (SEC-009-3 to 6), and REV-009-1.
	 */
	public static function provide_redaction_shapes(): array {
		return [
			// security r1 to r3.
			'plain'                       => [ 'https://u:p@h/', 'https://[redacted]' ],
			'http'                        => [ 'http://u:p@h/', 'http://[redacted]' ],
			'upper scheme'                => [ 'HTTPS://u:p@h/', 'HTTPS://[redacted]' ],
			'mixed case scheme'           => [ 'HtTpS://u:p@h/', 'HtTpS://[redacted]' ],
			'user only'                   => [ 'https://token@h/', 'https://[redacted]' ],
			'multi @'                     => [ 'https://a@b@h/', 'https://[redacted]' ],
			'leading space'               => [ '  https://u:p@h/', '[redacted]' ],
			'scheme-relative'             => [ '//u:p@h/', '[redacted]' ],
			'backslashes'                 => [ 'https:\\\\u:p@h/', '[redacted]' ],
			'single slash'                => [ 'https:/u:p@h/', '[redacted]' ],
			'no slashes'                  => [ 'https:u:p@h/', '[redacted]' ],
			'other scheme'                => [ 'ftp://u:p@h/', '[redacted]' ],
			// SEC-I1: paste junk and raw delimiters in the password.
			'tab prefix'                  => [ "\thttps://u:p@h/", '[redacted]' ],
			'crlf prefix'                 => [ "\r\nhttps://u:p@h/", '[redacted]' ],
			'nbsp prefix'                 => [ "\xC2\xA0https://u:p@h/", '[redacted]' ],
			'bom prefix'                  => [ "\xEF\xBB\xBFhttps://u:p@h/", '[redacted]' ],
			'zwsp prefix'                 => [ "\xE2\x80\x8Bhttps://u:p@h/", '[redacted]' ],
			'invalid utf-8'               => [ "\xC3https://u:p@h/", '[redacted]' ],
			'quote prefix'                => [ '"https://u:p@h/', '[redacted]' ],
			'angle brackets'              => [ '<https://u:p@h/>', '[redacted]' ],
			'space in slashes'            => [ 'https: //u:p@h/', '[redacted]' ],
			'triple slash'                => [ 'https:///u:p@h/', 'https://[redacted]' ],
			'mixed slashes'               => [ 'https:/\\u:p@h/', '[redacted]' ],
			'space in userinfo'           => [ 'https://u: p@h/', 'https://[redacted]' ],
			'newline mid-password'        => [ "https://u:p\nq@h/", 'https://[redacted]' ],
			'urn with @'                  => [ 'urn:a:b/c@d', '[redacted]' ],
			'pw #'                        => [ 'https://u:se#cret@h/', 'https://[redacted]' ],
			'pw /'                        => [ 'https://u:se/cret@h/', 'https://[redacted]' ],
			'pw ?'                        => [ 'https://u:se?cret@h/', 'https://[redacted]' ],
			'pw \\'                       => [ 'https://u:se\\cret@h/', 'https://[redacted]' ],
			'pw @ and #'                  => [ 'https://u:s@e#cret@h/', 'https://[redacted]' ],
			'pw 6 digits /'               => [ 'https://u:123456/x@h/', 'https://[redacted]' ],
			'pw, path @'                  => [ 'https://u:p@h/p@x', 'https://[redacted]' ],
			'pw # then path @'            => [ 'https://u:p#q@h/p@x', 'https://[redacted]' ],
			// The two 0.5.0 residuals.
			'no scheme, pw /'             => [ 'admin:se/cret@idp.example.com/sso', '[redacted]' ],
			'no scheme, pw #'             => [ 'admin:se#cret@idp.example.com', '[redacted]' ],
			'no scheme, pw ?'             => [ 'admin:se?cret@idp.example.com', '[redacted]' ],
			'no scheme, pw \\'            => [ 'admin:se\\cret@idp.example.com', '[redacted]' ],
			'no scheme, pw starts /'      => [ 'admin:/X@localhost/sso', '[redacted]' ],
			'no scheme, junk, pw /'       => [ '"admin:se/cret@idp.example.com', '[redacted]' ],
			'no scheme, dotted user'      => [ 'first.last:se/cret@idp.example.com', '[redacted]' ],
			'no scheme, no delimiter'     => [ 'admin:secret@idp.example.com/x', '[redacted]' ],
			'no scheme, ipv6'             => [ 'admin:se/X@[::1]/sso', '[redacted]' ],
			'digits pw, dotted host'      => [ 'https://u:12345/x@idp.example.com/', 'https://[redacted]' ],
			'digits pw ?, dotted host'    => [ 'https://u:12345?x@idp.example.com/', 'https://[redacted]' ],
			'digits pw #'                 => [ 'https://u:7#x@idp.example.com/', 'https://[redacted]' ],
			'no scheme, digits pw'        => [ 'admin:12345/x@idp.example.com', '[redacted]' ],
			// SEC-009-3: the old five-digit limit, now closed.
			'digits pw, localhost'        => [ 'https://u:12345/X@localhost/', 'https://[redacted]' ],
			'digits pw, single label'     => [ 'https://u:12345/X@idp/', 'https://[redacted]' ],
			'digits pw, ipv6'             => [ 'https://u:12345/X@[::1]/', 'https://[redacted]' ],
			'digits pw, ipv6 port'        => [ 'https://u:12345/X@[2001:db8::1]:8443/', 'https://[redacted]' ],
			'digits pw, ideographic dots' => [ "https://u:12345/X@idp\u{3002}example\u{3002}com/", 'https://[redacted]' ],
			'digits pw, dotted user'      => [ 'https://first.last:12345/X@idp.example.com/', 'https://[redacted]' ],
			'no scheme, digits, lhost'    => [ 'admin:12345/X@localhost', '[redacted]' ],
			'digits pw, dot after /'      => [ 'https://u:12345/X@idp/x.y', 'https://[redacted]' ],
			// SEC-009-4: an email user name.
			'email user, no scheme'       => [ 'me@corp.com:se/X@idp.example.com/sso', '[redacted]' ],
			'email user, scheme'          => [ 'https://me@corp.com:se/X@idp.example.com/sso', 'https://[redacted]' ],
			// SEC-009-5: a format character or junk inside the scheme.
			'zwsp in scheme'              => [ "ht\u{200B}tps://u:pw@localhost/", '[redacted]' ],
			'shy in scheme'               => [ "ht\u{00AD}tps://u:pw@localhost/", '[redacted]' ],
			'rlo in scheme'               => [ "ht\u{202E}tps://u:pw@localhost/", '[redacted]' ],
			'zwsp before colon'           => [ "https\u{200B}://u:pw@localhost/", '[redacted]' ],
			'tilde in scheme'             => [ 'ht~tps://u:pw@localhost/', '[redacted]' ],
			// SEC-009-6 and REV-009-1: an @ in the path or query never
			// prints the text after it as the host.
			'REV-009-1 keycloak'          => [ 'http://keycloak:8080/realms/x?x=a@b.com', 'http://[redacted]' ],
			'REV-009-1 login hint'        => [ 'http://localhost:8090/realms/x/protocol/saml?login_hint=a@corp.example.com', 'http://[redacted]' ],
			'REV-009-1 idp port query'    => [ 'https://idp:8443/sso?u=me@example.com', 'https://[redacted]' ],
			'SEC-009-6 localhost path'    => [ 'https://localhost:8443/saml/alice@corp.com', 'https://[redacted]' ],
			'SEC-009-6 idp path'          => [ 'https://idp:8443/users/bob@example.com', 'https://[redacted]' ],
			'port, path @'                => [ 'https://h:8443/p@x', 'https://[redacted]' ],
			'port, query @'               => [ 'https://h:8443?q=@x', 'https://[redacted]' ],
			'dotted host, port, path @'   => [ 'https://idp.example.com:8443/p@team', 'https://[redacted]' ],
			'ipv6, path @'                => [ 'https://[::1]:8443/p@x', 'https://[redacted]' ],
			'url path @'                  => [ 'https://h/p@x', 'https://[redacted]' ],
			'query @'                     => [ 'https://h?q=@x', 'https://[redacted]' ],
			'fragment @'                  => [ 'https://h#@x', 'https://[redacted]' ],
			'path @'                      => [ '/srv/a@b/idp.xml', '[redacted]' ],
			'windows path @'              => [ 'C:\\srv\\a@b\\idp.xml', '[redacted]' ],
			// No @: the query and fragment go, the rest is unchanged
			// (security--r1 leak c, a ?token= in the base).
			'query token'                 => [ 'https://www.customer.example/?token=abc', 'https://www.customer.example/?[redacted]' ],
			'fragment'                    => [ 'https://h/p#frag', 'https://h/p#[redacted]' ],
			'query and fragment'          => [ 'https://h/p?q=1#f', 'https://h/p?[redacted]#[redacted]' ],
			'? inside the fragment'       => [ 'https://h/p#f?x', 'https://h/p#[redacted]' ],
			'empty query'                 => [ 'https://h/p?', 'https://h/p?[redacted]' ],
			'no scheme, query'            => [ 'idp.example.com/sso?k=v', 'idp.example.com/sso?[redacted]' ],
			// Unchanged.
			'empty'                       => [ '', '' ],
			'clean url'                   => [ 'https://idp.example.com/sso', 'https://idp.example.com/sso' ],
			'clean url, port'             => [ 'https://keycloak:8080/realms/x/protocol/saml', 'https://keycloak:8080/realms/x/protocol/saml' ],
			'clean ipv6'                  => [ 'https://[::1]:8443/sso', 'https://[::1]:8443/sso' ],
			'urn'                         => [ 'urn:oasis:names:tc:SAML', 'urn:oasis:names:tc:SAML' ],
			'path'                        => [ '/srv/idp.xml', '/srv/idp.xml' ],
			'windows path'                => [ 'C:\\srv\\idp.xml', 'C:\\srv\\idp.xml' ],
		];
	}

	/**
	 * Whatever the shape, nothing from before the last @ reaches the output,
	 * and no text from after an @ is printed as if it were the host.
	 *
	 * @dataProvider provide_redaction_shapes
	 */
	public function test_redact_userinfo_never_prints_text_around_an_at_sign( string $in ): void {
		$out = \WPVIP\SSO\Preflight\redact_userinfo( $in );

		if ( false === strpos( $in, '@' ) ) {
			$this->assertStringNotContainsString( '@', $out );
			return;
		}

		$this->assertMatchesRegularExpression( '~^(?:https?://)?\[redacted\]$~i', $out, $in );
	}

	public function test_an_unparseable_custom_sso_base_url_fails(): void {
		foreach ( [ 'https:///sso-base/', 'www.customer.example/' ] as $base ) {
			$this->use_custom_sso_base( $base );

			$report = run();
			$check  = $this->check( $report, 'sp_endpoints' );

			$this->assertSame( 'fail', $check['status'], $base );
			$this->assertStringContainsString( 'not an absolute URL with a host', $check['message'], $base );
			$this->assertFalse( $report['ready'], $base );
		}
	}

	public function test_an_acs_url_matching_neither_this_site_nor_the_custom_base_still_fails(): void {
		$GLOBALS['__wp_options']['sso_sp_base'] = 'https://www.customer.example/';
		$GLOBALS['__upstream_config']           = $this->ui_config( [], [ 'assertionConsumerService' => [ 'url' => 'https://other.example.com/sso/verify' ] ] );

		$this->assertSame( 'fail', $this->check( run(), 'sp_endpoints' )['status'] );
	}

	public function test_an_sso_base_url_equal_to_the_home_url_is_not_custom(): void {
		$GLOBALS['__wp_options']['sso_sp_base'] = 'https://example.com/';
		$GLOBALS['__upstream_config']           = $this->ui_config();

		$check = $this->check( run(), 'sp_endpoints' );

		$this->assertSame( 'pass', $check['status'] );
		$this->assertSame( '', $check['detail']['custom_sso_base'] );
	}

	public function test_an_empty_sp_entity_id_fails(): void {
		$GLOBALS['__upstream_config'] = $this->ui_config( [], [ 'entityId' => '' ] );

		$check = $this->check( run(), 'sp_endpoints' );

		$this->assertSame( 'fail', $check['status'] );
		$this->assertStringContainsString( 'SP entity ID is empty', $check['message'] );
	}

	public function test_an_http_home_url_warns_outside_local(): void {
		$GLOBALS['__wp_home_url'] = 'http://example.com';
		$this->configure_idp_env();

		$this->assertSame( 'warn', $this->check( run(), 'sp_endpoints' )['status'] );
	}

	public function test_a_network_subsite_reports_that_the_sp_is_the_main_site(): void {
		$GLOBALS['__wp_is_multisite'] = true;
		$GLOBALS['__wp_current_blog'] = 2;
		add_filter( 'wpsimplesaml_network_activated', '__return_true' );
		$this->configure_idp_env();

		$report = run();
		$check  = $this->check( $report, 'sp_endpoints' );

		$this->assertTrue( $report['network_mode'] );
		$this->assertSame( 'pass', $check['status'] );
		$this->assertStringContainsString( 'the service provider is the main site, https://main.example.com/', $check['message'] );
		$this->assertSame( 'main', $check['detail']['sp_site'] );
		$this->assertSame( 0, $GLOBALS['__wp_switch_count'], 'no switch_to_blog' );
	}

	// --- sp_keypair -----------------------------------------------------

	public function test_no_sp_keypair_skips(): void {
		$this->configure_idp_env();

		$this->assertSame( 'skip', $this->check( run(), 'sp_keypair' )['status'] );
	}

	public function test_an_sp_cert_without_a_key_fails(): void {
		$this->configure_idp_env();
		putenv( 'VIP_SAML_SP_CERT=' . self::long_pair()['cert'] );

		$check = $this->check( run(), 'sp_keypair' );

		$this->assertSame( 'fail', $check['status'] );
		$this->assertSame( 'VIP_SAML_SP_CERT is set without VIP_SAML_SP_KEY; the certificate is ignored.', $check['message'] );
	}

	public function test_an_sp_key_without_a_cert_fails(): void {
		$this->configure_idp_env();
		putenv( 'VIP_SAML_SP_KEY=' . self::long_pair()['key'] );

		$check = $this->check( run(), 'sp_keypair' );

		$this->assertSame( 'fail', $check['status'] );
		$this->assertSame( 'VIP_SAML_SP_KEY is set without VIP_SAML_SP_CERT; the key is ignored.', $check['message'] );
	}

	public function test_half_an_sp_keypair_supplied_by_a_settings_filter_fails(): void {
		$this->configure_idp_env();
		add_filter( 'vip_simple_saml_settings', function ( $config ) {
			$config['sp']['x509cert'] = self::long_pair()['cert'];
			return $config;
		} );

		$check = $this->check( run(), 'sp_keypair' );

		$this->assertSame( 'fail', $check['status'] );
		$this->assertSame( 'The final SAML settings carry only one half of the SP keypair.', $check['message'] );
	}

	public function test_a_matching_sp_keypair_passes(): void {
		$this->configure_idp_env();
		$pair = self::pair( 365, 'sp' );
		putenv( 'VIP_SAML_SP_CERT=' . $pair['cert'] );
		putenv( 'VIP_SAML_SP_KEY=' . $pair['key'] );

		$check = $this->check( run(), 'sp_keypair' );

		$this->assertSame( 'pass', $check['status'] );
		$this->assertSame( 'VIP_SAML_SP_KEY', $check['detail']['key_source'] );
		$this->assertStringContainsString( 'CN=sp', $check['detail']['subject'] );
	}

	public function test_an_sp_key_that_does_not_match_the_cert_fails(): void {
		$this->configure_idp_env();
		putenv( 'VIP_SAML_SP_CERT=' . self::long_pair()['cert'] );
		putenv( 'VIP_SAML_SP_KEY=' . self::pair( 365, 'other' )['key'] );

		$check = $this->check( run(), 'sp_keypair' );

		$this->assertSame( 'fail', $check['status'] );
		$this->assertSame( 'The SP private key does not match the SP certificate.', $check['message'] );
	}

	public function test_an_sp_key_that_does_not_parse_fails(): void {
		$this->configure_idp_env();
		putenv( 'VIP_SAML_SP_CERT=' . self::long_pair()['cert'] );
		putenv( 'VIP_SAML_SP_KEY=MIIEnotarealkey' );

		$check = $this->check( run(), 'sp_keypair' );

		$this->assertSame( 'fail', $check['status'] );
		$this->assertSame( 'The SP private key does not parse.', $check['message'] );
	}

	public function test_an_sp_cert_that_does_not_parse_fails(): void {
		$this->configure_idp_env();
		putenv( 'VIP_SAML_SP_CERT=MIICnotarealcertificate' );
		putenv( 'VIP_SAML_SP_KEY=' . self::long_pair()['key'] );

		$this->assertSame( 'The SP certificate does not parse.', $this->check( run(), 'sp_keypair' )['message'] );
	}

	public function test_an_expired_or_expiring_sp_cert_fails_or_warns(): void {
		$this->configure_idp_env();
		$pair = self::pair( 1, 'sp' );
		putenv( 'VIP_SAML_SP_CERT=' . $pair['cert'] );
		putenv( 'VIP_SAML_SP_KEY=' . $pair['key'] );

		$expiring = $this->check( run(), 'sp_keypair' );
		$expired  = $this->check( run( [ 'now' => time() + 2 * DAY_IN_SECONDS ] ), 'sp_keypair' );

		$this->assertSame( 'warn', $expiring['status'] );
		$this->assertStringStartsWith( 'SP certificate expires on ', $expiring['message'] );
		$this->assertSame( 'fail', $expired['status'] );
		$this->assertStringStartsWith( 'SP certificate expired on ', $expired['message'] );
	}

	// --- signature_policy -----------------------------------------------

	public function test_signature_policy_reports_the_effective_setting_php_saml_applies(): void {
		// Driven by explicit settings, not by whatever the default is today, so
		// this holds whichever way the wantAssertionsSigned default goes.
		$this->configure_idp_env();
		$pair = self::pair( 365, 'sp' );
		putenv( 'VIP_SAML_SP_CERT=' . $pair['cert'] );
		putenv( 'VIP_SAML_SP_KEY=' . $pair['key'] );
		putenv( 'VIP_SAML_WANT_ASSERTIONS_SIGNED=true' );

		$check = $this->check( run(), 'signature_policy' );
		$this->assertSame( 'pass', $check['status'] );
		$this->assertTrue( $check['detail']['want_assertions_signed'] );
		$this->assertSame( 'assertion', $check['detail']['signature_mode'] );
		$this->assertSame( 'VIP_SAML_WANT_ASSERTIONS_SIGNED', $check['detail']['source'] );

		// False is the covering mode, which passes.
		putenv( 'VIP_SAML_WANT_ASSERTIONS_SIGNED=false' );

		$check = $this->check( run(), 'signature_policy' );
		$this->assertSame( 'pass', $check['status'] );
		$this->assertFalse( $check['detail']['want_assertions_signed'] );
		$this->assertSame( 'covering', $check['detail']['signature_mode'] );
		$this->assertTrue( $check['detail']['signature_floor'], 'the covering floor runs in both modes' );
	}

	/**
	 * QA-003-5, on the merged state: harden() requires signed
	 * assertions on every site, so signature_policy passes with no SP keypair,
	 * whichever way the IdP is configured. Before it warned here with
	 * source "php-saml default".
	 *
	 * @dataProvider provide_keypair_less_sites
	 */
	public function test_signature_policy_passes_without_an_sp_keypair( string $shape ): void {
		if ( 'ui' === $shape ) {
			$GLOBALS['__upstream_config'] = $this->ui_config();
		} else {
			$this->configure_idp_env();
		}

		if ( 'network subsite' === $shape ) {
			$GLOBALS['__wp_is_multisite'] = true;
			$GLOBALS['__wp_current_blog'] = 2;
			add_filter( 'wpsimplesaml_network_activated', '__return_true' );
		}

		$report = run();
		$check  = $this->check( $report, 'signature_policy' );

		$this->assertSame( 'skip', $this->check( $report, 'sp_keypair' )['status'], 'no SP keypair' );
		$this->assertSame( 'pass', $check['status'], $check['message'] );
		$this->assertFalse( $check['detail']['want_assertions_signed'], 'the default mode is covering' );
		$this->assertSame( 'covering', $check['detail']['signature_mode'] );
		$this->assertSame( 'default', $check['detail']['source'] );
		$this->assertStringStartsWith( 'Signature mode is covering', $check['message'] );
	}

	public static function provide_keypair_less_sites(): array {
		return [
			'env IdP'         => [ 'env' ],
			'settings screen' => [ 'ui' ],
			'network subsite' => [ 'network subsite' ],
		];
	}

	public function test_signature_policy_reads_the_final_settings_not_the_env(): void {
		$this->configure_idp_env();
		putenv( 'VIP_SAML_WANT_ASSERTIONS_SIGNED=true' );
		add_filter( 'vip_simple_saml_settings', function ( $config ) {
			$config['security']['wantAssertionsSigned'] = false;
			return $config;
		} );

		$check = $this->check( run(), 'signature_policy' );

		$this->assertSame( 'warn', $check['status'] );
		$this->assertSame( 'code (vip_simple_saml_settings filter)', $check['detail']['source'] );
	}

	private function configure_signing_site(): void {
		$this->configure_idp_env();
		$pair = self::pair( 365, 'sp' );
		putenv( 'VIP_SAML_SP_CERT=' . $pair['cert'] );
		putenv( 'VIP_SAML_SP_KEY=' . $pair['key'] );
		putenv( 'VIP_SAML_WANT_ASSERTIONS_SIGNED=true' );
	}

	public function test_strict_mode_turned_off_after_hardening_fails_signature_policy_and_readiness(): void {
		// php-saml checks wantAssertionsSigned, destination, audience, and
		// conditions only in strict mode, so "required" means nothing here.
		$this->configure_signing_site();
		add_filter( 'vip_simple_saml_settings', function ( $config ) {
			$config['strict'] = false;
			return $config;
		} );

		$report = run();
		$check  = $this->check( $report, 'signature_policy' );

		$this->assertSame( 'fail', $check['status'] );
		$this->assertStringStartsWith( 'Strict mode is off in the final SAML settings', $check['message'] );
		$this->assertFalse( $check['detail']['strict'] );
		$this->assertTrue( $check['detail']['want_assertions_signed'], 'the setting itself still reads true' );
		$this->assertFalse( $report['ready'] );
	}

	public function test_debug_mode_turned_on_after_hardening_fails(): void {
		$this->configure_signing_site();
		add_filter( 'vip_simple_saml_settings', function ( $config ) {
			$config['debug'] = true;
			return $config;
		} );

		$report = run();
		$check  = $this->check( $report, 'signature_policy' );

		$this->assertSame( 'fail', $check['status'], 'php-saml prints validation text before any die handler' );
		$this->assertStringStartsWith( 'php-saml debug mode is on', $check['message'] );
		$this->assertStringContainsString( 'before VIP SSO can replace them', $check['message'] );
		$this->assertTrue( $check['detail']['debug'] );
		$this->assertTrue( $check['detail']['strict'] );
		$this->assertArrayNotHasKey( 'warnings', $check['detail'], 'nothing else to warn about' );
		$this->assertFalse( $report['ready'], 'a failing check makes the site not ready' );
	}

	public function test_strict_off_and_debug_on_together_both_fail(): void {
		$this->configure_signing_site();
		add_filter( 'vip_simple_saml_settings', function ( $config ) {
			$config['strict'] = false;
			$config['debug']  = true;
			return $config;
		} );

		$check = $this->check( run(), 'signature_policy' );

		$this->assertSame( 'fail', $check['status'] );
		$this->assertStringStartsWith( 'Strict mode is off', $check['message'] );
		$this->assertStringContainsString( 'php-saml debug mode is on', $check['message'], 'both reasons are reported' );
	}

	public function test_debug_mode_with_unsigned_assertions_fails_and_keeps_the_signing_warning(): void {
		$this->configure_signing_site();
		add_filter( 'vip_simple_saml_settings', function ( $config ) {
			$config['debug']                            = true;
			$config['security']['wantAssertionsSigned'] = false;
			return $config;
		} );

		$check = $this->check( run(), 'signature_policy' );

		$this->assertSame( 'fail', $check['status'] );
		$this->assertCount( 1, $check['detail']['warnings'] );
		$this->assertStringStartsWith( 'VIP_SAML_WANT_ASSERTIONS_SIGNED requires the assertion itself to be signed', $check['detail']['warnings'][0] );
	}

	public function test_the_hardened_settings_pass_with_strict_on_and_debug_off(): void {
		$this->configure_signing_site();

		$check = $this->check( run(), 'signature_policy' );

		$this->assertSame( 'pass', $check['status'] );
		$this->assertTrue( $check['detail']['strict'] );
		$this->assertFalse( $check['detail']['debug'] );
	}

	public function test_signature_policy_source_names_where_the_effective_value_came_from(): void {
		$source = 'WPVIP\\SSO\\Preflight\\want_assertions_signed_source';

		$this->assertSame( 'php-saml default', $source( [], false ), 'harden() set nothing, and no layer is recorded (SEC-4)' );
		$this->assertSame( 'code (filter)', $source( [ 'security' => [ 'wantAssertionsSigned' => true ] ], true ), 'true with no env can only be code: the default is covering' );
		$this->assertSame( 'default', $source( [ 'security' => [ 'wantAssertionsSigned' => false ] ], false ) );

		putenv( 'VIP_SAML_WANT_ASSERTIONS_SIGNED=false' );
		$this->assertSame( 'VIP_SAML_WANT_ASSERTIONS_SIGNED', $source( [ 'security' => [ 'wantAssertionsSigned' => false ] ], false ) );
		$this->assertSame( 'code (filter)', $source( [ 'security' => [ 'wantAssertionsSigned' => true ] ], true ), 'env says false, code said true' );

		putenv( 'VIP_SAML_WANT_ASSERTIONS_SIGNED=true' );
		$this->assertSame( 'VIP_SAML_WANT_ASSERTIONS_SIGNED', $source( [ 'security' => [ 'wantAssertionsSigned' => true ] ], true ) );
		$this->assertSame( 'php-saml default', $source( [ 'sp' => [] ], false ), 'env set but not applied: not the source' );

		// harden() turns the requirement off only on an explicit false: a typo
		// keeps it on, and the label says the variable's value was ignored.
		putenv( 'VIP_SAML_WANT_ASSERTIONS_SIGNED=disabled' );
		$this->assertSame( 'VIP_SAML_WANT_ASSERTIONS_SIGNED (ignored value)', $source( [ 'security' => [ 'wantAssertionsSigned' => true ] ], true ) );
		$this->assertSame( 'code (filter)', $source( [ 'security' => [ 'wantAssertionsSigned' => false ] ], false ), 'a typo never turns it off, so a false is code' );
	}

	// --- SEC-I2: signature_policy names the code layer --------------------

	/** A settings-screen config whose incoming security key is set, as a filter below priority 20 leaves it. */
	private function incoming_signing( bool $value ): void {
		$GLOBALS['__upstream_config']                                     = $this->ui_config();
		$GLOBALS['__upstream_config']['security']['wantAssertionsSigned'] = $value;
	}

	private function settings_filter_signing( bool $value ): void {
		add_filter( 'vip_simple_saml_settings', function ( $config ) use ( $value ) {
			$config['security']['wantAssertionsSigned'] = $value;
			return $config;
		} );
	}

	/** Expected Output 6: status and message as today, the filter named. */
	public function test_signature_policy_names_a_wpsimplesaml_config_filter_that_turns_signing_off(): void {
		$this->capture_error_log();
		putenv( 'VIP_SAML_WANT_ASSERTIONS_SIGNED=true' );
		$this->incoming_signing( false );

		$check = $this->check( run(), 'signature_policy' );

		$this->assertSame( 'warn', $check['status'] );
		$this->assertStringStartsWith( 'VIP_SAML_WANT_ASSERTIONS_SIGNED requires the assertion itself to be signed', $check['message'] );
		$this->assertFalse( $check['detail']['want_assertions_signed'] );
		$this->assertSame( 'code (wpsimplesaml_config filter)', $check['detail']['source'] );
	}

	/** Expected Output 7 on a settings-screen site (the env-IdP case is test_signature_policy_reads_the_final_settings_not_the_env()). */
	public function test_signature_policy_names_a_settings_filter_that_turns_signing_off(): void {
		$this->capture_error_log();
		putenv( 'VIP_SAML_WANT_ASSERTIONS_SIGNED=true' );
		$GLOBALS['__upstream_config'] = $this->ui_config();
		$this->settings_filter_signing( false );

		$check = $this->check( run(), 'signature_policy' );

		$this->assertSame( 'warn', $check['status'] );
		$this->assertSame( 'code (vip_simple_saml_settings filter)', $check['detail']['source'] );
	}

	/** Expected Output 8: code that turns signing back on over an off setting is named too. */
	public function test_signature_policy_names_code_that_turns_signing_back_on(): void {
		$this->capture_error_log();
		putenv( 'VIP_SAML_WANT_ASSERTIONS_SIGNED=false' );
		$GLOBALS['__upstream_config'] = $this->ui_config();
		$this->settings_filter_signing( true );

		$check = $this->check( run(), 'signature_policy' );

		$this->assertSame( 'pass', $check['status'] );
		$this->assertSame( 'code (vip_simple_saml_settings filter)', $check['detail']['source'] );

		$GLOBALS['__wp_filters']['vip_simple_saml_settings'] = [];
		$this->incoming_signing( true );

		$check = $this->check( run(), 'signature_policy' );

		$this->assertSame( 'pass', $check['status'] );
		$this->assertSame( 'code (wpsimplesaml_config filter)', $check['detail']['source'] );
	}

	/** Expected Output 5 through run(): a downgrade undone later ends where the setting decided, and names the setting, not a layer. */
	public function test_signature_policy_names_no_layer_when_code_ends_at_the_setting(): void {
		$this->capture_error_log();
		putenv( 'VIP_SAML_WANT_ASSERTIONS_SIGNED=true' );
		$this->incoming_signing( false );
		$this->settings_filter_signing( true );

		$check = $this->check( run(), 'signature_policy' );

		$this->assertSame( 'pass', $check['status'] );
		$this->assertSame( 'VIP_SAML_WANT_ASSERTIONS_SIGNED', $check['detail']['source'] );
	}

	/**
	 * Expected Output 9: a filter after finalize() is code finalize() never
	 * saw. With observe_final() removed (a bypass the docs name), nothing
	 * records the late filter, so the label is the generic one.
	 */
	public function test_signature_policy_labels_a_late_wpsimplesaml_config_filter_as_code(): void {
		$this->capture_error_log();
		putenv( 'VIP_SAML_WANT_ASSERTIONS_SIGNED=true' );
		$GLOBALS['__upstream_config'] = $this->ui_config();
		unset( $GLOBALS['__wp_filters']['wpsimplesaml_config'][ PHP_INT_MAX ] );
		add_filter( 'wpsimplesaml_config', function ( $config ) {
			$config['security']['wantAssertionsSigned'] = false;
			return $config;
		}, 30 );

		$check = $this->check( run(), 'signature_policy' );

		$this->assertSame( 'warn', $check['status'] );
		$this->assertSame( 'code (filter)', $check['detail']['source'] );
	}

	/**
	 * Expected Output 10: with no code on the key, the labels are today's.
	 *
	 * @dataProvider provide_labels_without_code
	 */
	public function test_signature_policy_labels_are_unchanged_without_code( ?string $env, string $status, string $label ): void {
		$this->capture_error_log();
		$GLOBALS['__upstream_config'] = $this->ui_config();

		if ( null !== $env ) {
			putenv( 'VIP_SAML_WANT_ASSERTIONS_SIGNED=' . $env );
		}

		$check = $this->check( run(), 'signature_policy' );

		$this->assertSame( $status, $check['status'] );
		$this->assertSame( $label, $check['detail']['source'] );
	}

	public static function provide_labels_without_code(): array {
		return [
			'default'        => [ null, 'pass', 'default' ],
			'explicit false' => [ 'false', 'pass', 'VIP_SAML_WANT_ASSERTIONS_SIGNED' ],
			'explicit true'  => [ 'true', 'pass', 'VIP_SAML_WANT_ASSERTIONS_SIGNED' ],
			'ignored value'  => [ 'disabled', 'pass', 'VIP_SAML_WANT_ASSERTIONS_SIGNED (ignored value)' ],
		];
	}

	/**
	 * SEC-4 (final polish, replacing Expected Output 10's last label): with
	 * no key in the built config php-saml's default, false, applies, but
	 * harden() always sets the key, so the code that removed it is named.
	 * It used to say "php-saml default", which pointed nowhere.
	 */
	public function test_signature_policy_names_the_settings_filter_that_removed_the_key(): void {
		$this->capture_error_log();
		putenv( 'VIP_SAML_WANT_ASSERTIONS_SIGNED=true' );
		$GLOBALS['__upstream_config'] = $this->ui_config();
		add_filter( 'vip_simple_saml_settings', function ( $config ) {
			unset( $config['security']['wantAssertionsSigned'] );
			return $config;
		} );

		$check = $this->check( run(), 'signature_policy' );

		$this->assertSame( 'warn', $check['status'] );
		$this->assertFalse( $check['detail']['want_assertions_signed'], 'php-saml\'s default applies' );
		$this->assertSame( 'code (vip_simple_saml_settings filter, key removed)', $check['detail']['source'] );
	}

	/** SEC-4: a late wpsimplesaml_config filter that removes the key is named too. */
	public function test_signature_policy_names_a_late_filter_that_removed_the_key(): void {
		$this->capture_error_log();
		putenv( 'VIP_SAML_WANT_ASSERTIONS_SIGNED=true' );
		$GLOBALS['__upstream_config'] = $this->ui_config();
		add_filter( 'wpsimplesaml_config', function ( $config ) {
			unset( $config['security']['wantAssertionsSigned'] );
			return $config;
		}, 30 );

		$check = $this->check( run(), 'signature_policy' );

		$this->assertSame( 'warn', $check['status'] );
		$this->assertSame( 'code (wpsimplesaml_config_late filter, key removed)', $check['detail']['source'] );
	}

	/**
	 * F-1 (review-0.5.0-final): an earlier layer sets the value to false and
	 * a late filter then removes the key. The value does not change (false
	 * to php-saml's default, false), but the key's presence does, so the
	 * late filter is the one named, not the layer that set false.
	 *
	 * @dataProvider provide_earlier_false_layers
	 */
	public function test_signature_policy_names_the_late_filter_that_removed_a_key_an_earlier_layer_set_false( string $earlier ): void {
		$this->capture_error_log();
		$GLOBALS['__upstream_config'] = $this->ui_config();

		if ( 'wpsimplesaml_config' === $earlier ) {
			add_filter( 'wpsimplesaml_config', function ( $config ) {
				$config['security']['wantAssertionsSigned'] = false;
				return $config;
			}, 15 );
		} else {
			add_filter( 'vip_simple_saml_settings', function ( $config ) {
				$config['security']['wantAssertionsSigned'] = false;
				return $config;
			} );
		}

		add_filter( 'wpsimplesaml_config', function ( $config ) {
			unset( $config['security']['wantAssertionsSigned'] );
			return $config;
		}, 30 );

		$check = $this->check( run(), 'signature_policy' );

		$this->assertSame( 'code (wpsimplesaml_config_late filter, key removed)', $check['detail']['source'] );
	}

	public function provide_earlier_false_layers(): array {
		return [
			'wpsimplesaml_config at 15' => [ 'wpsimplesaml_config' ],
			'vip_simple_saml_settings'  => [ 'vip_simple_saml_settings' ],
		];
	}

	/** F-1 control: a late filter that leaves the key alone is not named. */
	public function test_signature_policy_keeps_the_earlier_layer_when_the_key_stays(): void {
		$this->capture_error_log();
		// Since a layer setting false is a downgrade only in the strict mode.
		putenv( 'VIP_SAML_WANT_ASSERTIONS_SIGNED=true' );
		$GLOBALS['__upstream_config'] = $this->ui_config();
		add_filter( 'wpsimplesaml_config', function ( $config ) {
			$config['security']['wantAssertionsSigned'] = false;
			return $config;
		}, 15 );
		add_filter( 'wpsimplesaml_config', fn( $config ) => $config, 30 );

		$check = $this->check( run(), 'signature_policy' );

		$this->assertSame( 'code (wpsimplesaml_config filter)', $check['detail']['source'] );
	}

	// --- Fix round 1: late filters (SEC-1, SEC-2) and config sources (SEC-5)

	private function late_signing( bool $value ): void {
		add_filter( 'wpsimplesaml_config', function ( $config ) use ( $value ) {
			$config['security']['wantAssertionsSigned'] = $value;
			return $config;
		}, 30 );
	}

	/**
	 * Expected Output 1: nothing configured, a late filter
	 * supplies a full config. SSO works from it, so config is not a fail,
	 * but it warns that the config did not pass VIP SSO's hardening.
	 */
	public function test_config_warns_when_a_late_filter_supplied_the_config(): void {
		$this->capture_error_log();
		$late = $this->ui_config();
		add_filter( 'wpsimplesaml_config', fn() => $late, PHP_INT_MAX - 1 );

		$check = $this->check( run(), 'config' );

		$this->assertSame( 'warn', $check['status'] );
		$this->assertStringContainsString( "did not pass VIP SSO's hardening", $check['message'] );
		$this->assertStringContainsString( 'wpsimplesaml_config', $check['message'] );
		$this->assertSame( 'wpsimplesaml_config_late', $check['detail']['supplied_by'] );
		$this->assertSame( 'https://ui-idp.example.org/metadata', $check['detail']['idp_entity_id'] );
	}

	/** Expected Output 3: the same late filter over a normal config changes nothing. */
	public function test_config_passes_when_a_late_filter_only_passes_a_normal_config_through(): void {
		$this->capture_error_log();
		$GLOBALS['__upstream_config'] = $this->ui_config();
		add_filter( 'wpsimplesaml_config', fn( $config ) => $config, PHP_INT_MAX - 1 );

		$check = $this->check( run(), 'config' );

		$this->assertSame( 'pass', $check['status'] );
		$this->assertArrayNotHasKey( 'supplied_by', $check['detail'] );
	}

	/** SEC-2: with the production wiring, a filter after finalize() is named. */
	public function test_signature_policy_names_a_late_wpsimplesaml_config_filter(): void {
		$this->capture_error_log();
		putenv( 'VIP_SAML_WANT_ASSERTIONS_SIGNED=true' );
		$GLOBALS['__upstream_config'] = $this->ui_config();
		$this->late_signing( false );

		$check = $this->check( run(), 'signature_policy' );

		$this->assertSame( 'warn', $check['status'] );
		$this->assertStringStartsWith( 'VIP_SAML_WANT_ASSERTIONS_SIGNED requires the assertion itself to be signed', $check['message'] );
		$this->assertSame( 'code (wpsimplesaml_config_late filter)', $check['detail']['source'] );
	}

	/**
	 * SEC-1 shape C: env false, an incoming true, a late false. The final
	 * value is what the setting decided, so the setting is the label, with
	 * or without observe_final().
	 *
	 * @dataProvider provide_observer_wiring
	 */
	public function test_signature_policy_labels_shape_c_by_the_setting( bool $observer ): void {
		$this->capture_error_log();
		putenv( 'VIP_SAML_WANT_ASSERTIONS_SIGNED=false' );
		$this->incoming_signing( true );
		$this->late_signing( false );

		if ( ! $observer ) {
			unset( $GLOBALS['__wp_filters']['wpsimplesaml_config'][ PHP_INT_MAX ] );
		}

		$check = $this->check( run(), 'signature_policy' );

		$this->assertSame( 'pass', $check['status'], 'covering is the setting; ending there is no downgrade' );
		$this->assertFalse( $check['detail']['want_assertions_signed'] );
		$this->assertSame( 'VIP_SAML_WANT_ASSERTIONS_SIGNED', $check['detail']['source'], 'never the filter that turned signing on' );
	}

	/**
	 * SEC-1 shape D: an incoming false turned back on late. The final value
	 * is the default, so the label is `default`, with or without
	 * observe_final().
	 *
	 * @dataProvider provide_observer_wiring
	 */
	public function test_signature_policy_labels_shape_d_as_the_setting( bool $observer ): void {
		$this->capture_error_log();
		putenv( 'VIP_SAML_WANT_ASSERTIONS_SIGNED=true' );
		$this->incoming_signing( false );
		$this->late_signing( true );

		if ( ! $observer ) {
			unset( $GLOBALS['__wp_filters']['wpsimplesaml_config'][ PHP_INT_MAX ] );
		}

		$check = $this->check( run(), 'signature_policy' );

		$this->assertSame( 'pass', $check['status'] );
		$this->assertSame( 'VIP_SAML_WANT_ASSERTIONS_SIGNED', $check['detail']['source'], 'no downgrade layer for a value that ended where the setting decided' );
	}

	public static function provide_observer_wiring(): array {
		return [
			'with observe_final()'    => [ true ],
			'without observe_final()' => [ false ],
		];
	}

	/** SEC-1, direct: a recorded layer is credited only when the value differs from the setting. */
	public function test_signature_policy_source_ignores_a_stale_layer(): void {
		\WPVIP\SSO\Config\set_signing_override( 'wpsimplesaml_config' );
		$source = fn( bool $value ) => \WPVIP\SSO\Preflight\want_assertions_signed_source( [ 'security' => [ 'wantAssertionsSigned' => $value ] ], $value );

		$this->assertSame( 'default', $source( false ), 'env unset decided covering (false); false agrees' );
		$this->assertSame( 'code (wpsimplesaml_config filter)', $source( true ), 'env unset decided covering; true differs and is credited' );

		putenv( 'VIP_SAML_WANT_ASSERTIONS_SIGNED=false' );
		$this->assertSame( 'VIP_SAML_WANT_ASSERTIONS_SIGNED', $source( false ), 'env decided false; false agrees' );
		$this->assertSame( 'code (wpsimplesaml_config filter)', $source( true ), 'env decided false; true differs and is credited' );

		putenv( 'VIP_SAML_WANT_ASSERTIONS_SIGNED=true' );
		$this->assertSame( 'VIP_SAML_WANT_ASSERTIONS_SIGNED', $source( true ), 'env decided true; true agrees' );
		$this->assertSame( 'code (wpsimplesaml_config filter)', $source( false ), 'env decided true; false differs and is credited' );
	}

	/** SEC-5: a value supplied by the vip_simple_saml_config_source filter is labeled as that filter. */
	public function test_signature_policy_labels_a_config_source_value_as_that_filter(): void {
		$this->capture_error_log();
		$GLOBALS['__upstream_config'] = $this->ui_config();
		add_filter( 'vip_simple_saml_config_source', fn( $value, $name ) => 'VIP_SAML_WANT_ASSERTIONS_SIGNED' === $name ? 'true' : $value, 10 );

		$check = $this->check( run(), 'signature_policy' );

		$this->assertSame( 'pass', $check['status'] );
		$this->assertSame( 'code (vip_simple_saml_config_source filter)', $check['detail']['source'] );
	}

	/** a sourced false is the default covering mode, accepted, and the label names the filter. */
	public function test_signature_policy_reports_a_sourced_false_as_the_covering_mode(): void {
		$this->capture_error_log();
		$GLOBALS['__upstream_config'] = $this->ui_config();
		add_filter( 'vip_simple_saml_config_source', fn( $value, $name ) => 'VIP_SAML_WANT_ASSERTIONS_SIGNED' === $name ? 'false' : $value, 10 );

		$check = $this->check( run(), 'signature_policy' );

		$this->assertSame( 'pass', $check['status'] );
		$this->assertFalse( $check['detail']['want_assertions_signed'] );
		$this->assertSame( 'covering', $check['detail']['signature_mode'] );
		$this->assertSame( 'code (vip_simple_saml_config_source filter)', $check['detail']['source'] );
	}

	/**
	 * REV-008-4: a config-source value harden() does not understand keeps
	 * signing on; the label says so in one parenthetical, not
	 * "code (... filter) (ignored value)".
	 */
	public function test_signature_policy_labels_an_ignored_config_source_value_in_one_parenthetical(): void {
		$this->capture_error_log();
		$GLOBALS['__upstream_config'] = $this->ui_config();
		add_filter( 'vip_simple_saml_config_source', fn( $value, $name ) => 'VIP_SAML_WANT_ASSERTIONS_SIGNED' === $name ? 'disabled' : $value, 10 );

		$check = $this->check( run(), 'signature_policy' );

		$this->assertSame( 'pass', $check['status'] );
		$this->assertSame( 'code (vip_simple_saml_config_source filter, ignored value)', $check['detail']['source'] );
	}

	public function test_signature_policy_source_reads_the_layer_finalize_recorded(): void {
		\WPVIP\SSO\Config\set_signing_override( 'wpsimplesaml_config' );

		$this->assertSame(
			'code (wpsimplesaml_config filter)',
			\WPVIP\SSO\Preflight\want_assertions_signed_source( [ 'security' => [ 'wantAssertionsSigned' => true ] ], true )
		);
	}

	/**
	 * REV-18, on the merged state: the label follows the
	 * strict parse harden() uses, through the whole pipeline.
	 *
	 * @dataProvider provide_ignored_signing_values
	 */
	public function test_a_typo_in_the_signing_override_is_reported_as_ignored_not_as_disabling( string $value, bool $keypair ): void {
		$this->configure_idp_env();

		if ( $keypair ) {
			$pair = self::pair( 365, 'sp' );
			putenv( 'VIP_SAML_SP_CERT=' . $pair['cert'] );
			putenv( 'VIP_SAML_SP_KEY=' . $pair['key'] );
		}

		putenv( 'VIP_SAML_WANT_ASSERTIONS_SIGNED=' . $value );

		$check = $this->check( run(), 'signature_policy' );

		$this->assertSame( 'pass', $check['status'] );
		$this->assertTrue( $check['detail']['want_assertions_signed'] );
		$this->assertSame( 'VIP_SAML_WANT_ASSERTIONS_SIGNED (ignored value)', $check['detail']['source'] );
	}

	public static function provide_ignored_signing_values(): array {
		return [
			'disabled, no keypair' => [ 'disabled', false ],
			'flase, keypair'       => [ 'flase', true ],
			'flase, no keypair'    => [ 'flase', false ],
		];
	}

	/**
	 * Preflight and harden() agree on every value shape: the effective
	 * setting harden() builds is exactly what the source label assumes.
	 *
	 * @dataProvider provide_signing_values
	 */
	public function test_the_source_label_agrees_with_harden_on_every_value( string $value, bool $effective, string $label ): void {
		putenv( 'VIP_SAML_WANT_ASSERTIONS_SIGNED=' . $value );

		$built = \WPVIP\SSO\Config\harden( [] );
		$this->assertSame( $effective, $built['security']['wantAssertionsSigned'] );
		$this->assertSame( $label, \WPVIP\SSO\Preflight\want_assertions_signed_source( $built, $effective ) );
	}

	public static function provide_signing_values(): array {
		$name = 'VIP_SAML_WANT_ASSERTIONS_SIGNED';

		return [
			'false'      => [ 'false', false, $name ],
			'OFF'        => [ 'OFF', false, $name ],
			' 0 '        => [ ' 0 ', false, $name ],
			'no'         => [ 'no', false, $name ],
			'true'       => [ 'true', true, $name ],
			'Yes'        => [ 'Yes', true, $name ],
			'disabled'   => [ 'disabled', true, $name . ' (ignored value)' ],
			'flase'      => [ 'flase', true, $name . ' (ignored value)' ],
			'2'          => [ '2', true, $name . ' (ignored value)' ],
		];
	}

	// --- role_map -------------------------------------------------------

	public function test_a_role_map_naming_a_missing_role_fails_and_lists_privileged_groups(): void {
		$this->configure_idp_env();
		putenv( 'VIP_SAML_ROLE_MAP={"wp-admins":"administrator","editors":"edtor"}' );

		$check = $this->check( run(), 'role_map' );

		$this->assertSame( 'fail', $check['status'] );
		$this->assertStringContainsString( 'edtor', $check['message'] );
		$this->assertSame( [ 'edtor' ], $check['detail']['missing_roles'] );
		$this->assertSame( [ 'wp-admins' ], $check['detail']['privileged_groups'] );
		$this->assertSame( 'VIP_SAML_ROLE_MAP', $check['detail']['source'] );
		$this->assertNotEmpty( $check['detail']['warnings'], 'the privileged group warning stays visible beside the fail' );
	}

	public function test_a_role_map_of_existing_unprivileged_roles_passes(): void {
		putenv( 'VIP_SAML_ROLE_MAP={"CMS-Editors":"editor","CMS-Writers":["author","subscriber"]}' );

		$check = $this->check( run(), 'role_map' );

		$this->assertSame( 'pass', $check['status'] );
		$this->assertSame( 2, $check['detail']['groups'] );
	}

	public function test_a_settings_screen_role_map_is_checked_too(): void {
		$GLOBALS['__wp_options'][ \WPVIP\SSO\OPTION_NAME ] = [ 'role_map' => [ 'CMS-Editors' => 'editr' ] ];

		$check = $this->check( run(), 'role_map' );

		$this->assertSame( 'fail', $check['status'] );
		$this->assertSame( 'settings screen', $check['detail']['source'] );
	}

	public function test_a_group_mapped_to_super_admin_warns(): void {
		// Network mode: the only place the entry grants Super Admin.
		$GLOBALS['__wp_is_multisite'] = true;
		add_filter( 'wpsimplesaml_network_activated', '__return_true' );
		putenv( 'VIP_SAML_ROLE_MAP={"CMS-Editors":"editor","CMS-Super":{"network":["superadmin"]}}' );

		$check = $this->check( run(), 'role_map' );

		$this->assertSame( 'warn', $check['status'] );
		$this->assertSame( [ 'CMS-Super' ], $check['detail']['privileged_groups'] );
		$this->assertArrayNotHasKey( 'superadmin_ignored_groups', $check['detail'] );
		$this->assertArrayNotHasKey( 'super_admins', $check['detail'], 'the Super Admin count is a per-site mode warning' );
	}

	// --- red-team 0.12.1 PR-05: superadmin outside network mode is flagged ---

	/** @dataProvider modes_without_super_admin_grants */
	public function test_a_superadmin_entry_outside_network_mode_is_flagged_as_ignored( bool $multisite, string $why ): void {
		$GLOBALS['__wp_is_multisite'] = $multisite;
		putenv( 'VIP_SAML_NETWORK_MODE=false' );
		add_filter( 'wpsimplesaml_network_activated', 'WPVIP\\SSO\\network_mode', 10 );
		putenv( 'VIP_SAML_ROLE_MAP={"CMS-Editors":"editor","CMS-Super":{"network":["superadmin","editor"]},"CMS-Flat":["superadmin"]}' );

		$check = $this->check( run(), 'role_map' );

		$this->assertSame( 'warn', $check['status'] );
		$this->assertSame( [ 'CMS-Super', 'CMS-Flat' ], $check['detail']['superadmin_ignored_groups'] );
		$this->assertSame( [], $check['detail']['privileged_groups'], 'the entry grants nothing here, so the group is not administrator-level for it' );
		$this->assertSame( [], $check['detail']['missing_roles'], 'superadmin is not reported as a missing role' );
		$this->assertStringContainsString( 'Groups mapped to superadmin: CMS-Super, CMS-Flat. Super Admin is granted in network mode only (' . $why . '), so the entry is ignored', $check['message'] );
	}

	public static function modes_without_super_admin_grants(): array {
		return [
			'multisite in per-site mode' => [ true, 'this network is in per-site mode' ],
			'single site'                => [ false, 'this is a single site' ],
		];
	}

	// --- red-team 0.12.0 V-01: Super Admins in per-site mode ---------------

	public function test_per_site_mode_warns_with_the_number_of_super_admins_and_no_names(): void {
		$GLOBALS['__wp_is_multisite'] = true;
		putenv( 'VIP_SAML_NETWORK_MODE=false' );
		add_filter( 'wpsimplesaml_network_activated', 'WPVIP\\SSO\\network_mode', 10 );
		$this->binding_account( 41, [ 'administrator' ], 'root-one' );
		$this->binding_account( 42, [ 'editor' ], 'root-two' );
		$GLOBALS['__wp_super_admins'] = [ 41 => true, 42 => true ];

		$check = $this->check( run(), 'role_map' );

		$this->assertSame( 'warn', $check['status'] );
		$this->assertStringContainsString( '2 Super Admins exist; in per-site mode role mapping never revokes Super Admin.', $check['message'] );
		$this->assertSame( 2, $check['detail']['super_admins'] );
		$this->assertStringNotContainsString( 'root-', (string) json_encode( $check ), 'a count only: no login' );
	}

	public function test_per_site_mode_says_one_super_admin_in_the_singular(): void {
		$GLOBALS['__wp_is_multisite'] = true;
		putenv( 'VIP_SAML_NETWORK_MODE=false' );
		add_filter( 'wpsimplesaml_network_activated', 'WPVIP\\SSO\\network_mode', 10 );
		$this->binding_account( 41, [ 'administrator' ], 'root-one' );
		$GLOBALS['__wp_super_admins'] = [ 41 => true ];

		$this->assertStringContainsString( '1 Super Admin exists; in per-site mode role mapping never revokes Super Admin.', $this->check( run(), 'role_map' )['message'] );
	}

	/** @dataProvider modes_where_the_super_admin_count_does_not_apply */
	public function test_the_super_admin_count_is_a_per_site_mode_warning_only( bool $multisite, bool $network, array $super_admins ): void {
		$GLOBALS['__wp_is_multisite'] = $multisite;
		add_filter( 'wpsimplesaml_network_activated', $network ? '__return_true' : '__return_false' );
		$this->binding_account( 41, [ 'administrator' ], 'root-one' );
		$GLOBALS['__wp_super_admins'] = $super_admins;

		$check = $this->check( run(), 'role_map' );

		$this->assertSame( 'pass', $check['status'] );
		$this->assertStringNotContainsString( 'Super Admin', $check['message'] );
	}

	public static function modes_where_the_super_admin_count_does_not_apply(): array {
		return [
			'network mode'                       => [ true, true, [ 41 => true ] ],
			'single site'                        => [ false, false, [ 41 => true ] ],
			'per-site mode with no Super Admins' => [ true, false, [] ],
		];
	}

	// --- 0.12.0 followup: one wpsimplesaml_force answer per run ------------

	public function test_the_jetpack_linked_users_message_reuses_the_forced_answer_of_the_run(): void {
		$this->connect_jetpack( [ 5, 6 ] );
		$this->configure_idp_env();
		putenv( 'VIP_SAML_FORCE=true' );
		add_filter( 'vip_sso_allow_alt_auth_when_forced', '__return_true' );

		$asked = 0;
		add_filter(
			'wpsimplesaml_force',
			static function ( $force ) use ( &$asked ) {
				++$asked;
				return $force;
			},
			5
		);

		$check = $this->check( run(), 'jetpack_connection' );

		$this->assertStringContainsString( 'or remove the vip_sso_allow_alt_auth_when_forced filter so that forced SSO refuses it.', $check['message'], 'the forced wording, from the shared answer' );

		$with_linked_users = $asked;
		$asked             = 0;
		\Automattic\Jetpack\Connection\Manager::$user_tokens = [ self::JETPACK_OWNER_ID => 'owner-token-placeholder' ];
		run();

		$this->assertSame( $asked, $with_linked_users, 'linked users add no wpsimplesaml_force call of their own' );
	}

	public function test_the_jetpack_linked_users_message_asks_the_given_resolver_and_not_the_filter(): void {
		add_filter( 'wpsimplesaml_force', function () {
			$this->fail( 'the filter is not applied when the run already has the answer' );
		} );

		$forced = \WPVIP\SSO\Preflight\jetpack_linked_users_message( 2, false, static fn() => true );
		$open   = \WPVIP\SSO\Preflight\jetpack_linked_users_message( 2, false, static fn() => false );

		$this->assertStringEndsWith( 'or remove the vip_sso_allow_alt_auth_when_forced filter so that forced SSO refuses it.', $forced );
		$this->assertStringEndsWith( 'or force SSO, which refuses it.', $open );
	}

	/**
	 * @dataProvider unrecognized_role_map_values
	 */
	public function test_a_role_map_value_that_is_not_recognized_warns_with_the_group_name( string $json, bool $multisite ): void {
		$GLOBALS['__wp_is_multisite'] = $multisite;
		putenv( 'VIP_SAML_ROLE_MAP={"CMS-Editors":"editor","Odd-Group":' . $json . '}' );

		$check = $this->check( run(), 'role_map' );

		$this->assertSame( 'warn', $check['status'] );
		$this->assertStringContainsString( 'does not recognize', $check['message'] );
		$this->assertStringContainsString( 'Odd-Group.', $check['message'] );
		$this->assertStringNotContainsString( 'CMS-Editors', $check['message'] );
		$this->assertStringNotContainsString( 'secretvalue', json_encode( $check ) );
	}

	/** @return array<string,array{0:string,1:bool}> */
	public static function unrecognized_role_map_values(): array {
		$cases = [
			'unknown object'      => '{"foo":"secretvalue"}',
			'empty list'          => '[]',
			'bare site-ID object' => '{"2":["editor"]}',
			'non-string entry'    => '["editor",5]',
			'nested entry'        => '[["editor"]]',
			'empty network list'  => '{"network":[]}',
			'sites not a map'     => '{"sites":"editor"}',
		];
		$out   = [];

		foreach ( $cases as $name => $json ) {
			$out[ $name . ', single site' ] = [ $json, false ];
			$out[ $name . ', multisite' ]   = [ $json, true ];
		}

		return $out;
	}

	public function test_recognized_role_map_values_do_not_warn_as_unrecognized(): void {
		putenv( 'VIP_SAML_ROLE_MAP={"A":"editor","B":["editor","author"],"C":{"network":["author"]},"D":{"sites":{"2":["editor"]}},"E":{"network":"author","sites":{"3":"editor"}}}' );

		$check = $this->check( run(), 'role_map' );

		$this->assertSame( 'pass', $check['status'] );
	}

	public function test_a_privileged_or_missing_default_role_is_reported(): void {
		putenv( 'VIP_SAML_ROLE_MAP={"CMS-Editors":"editor"}' );
		putenv( 'VIP_SAML_DEFAULT_ROLE=administrator' );

		$check = $this->check( run(), 'role_map' );
		$this->assertSame( 'warn', $check['status'] );
		$this->assertTrue( $check['detail']['default_privileged'] );

		putenv( 'VIP_SAML_DEFAULT_ROLE=nobody' );

		$check = $this->check( run(), 'role_map' );
		$this->assertSame( 'fail', $check['status'] );
		$this->assertSame( [ 'nobody' ], $check['detail']['missing_roles'] );
	}

	public function test_a_custom_role_with_manage_options_counts_as_privileged(): void {
		$GLOBALS['__wp_roles']['site_owner'] = [ 'manage_options' => true, 'read' => true ];
		putenv( 'VIP_SAML_ROLE_MAP={"Owners":"site_owner"}' );

		$this->assertSame( [ 'Owners' ], $this->check( run(), 'role_map' )['detail']['privileged_groups'] );
	}

	public function test_a_group_attribute_without_a_role_map_warns(): void {
		putenv( 'VIP_SAML_ROLE_ATTRIBUTE=memberOf' );

		$check = $this->check( run(), 'role_map' );

		$this->assertSame( 'warn', $check['status'] );
		$this->assertStringContainsString( 'role map is empty', $check['message'] );
	}

	public function test_a_role_map_that_is_not_valid_json_fails_and_names_the_real_source(): void {
		$this->capture_error_log();
		putenv( 'VIP_SAML_ROLE_MAP={"CMS-Admins":"administrator",}' );

		$check = $this->check( run(), 'role_map' );

		$this->assertSame( 'fail', $check['status'] );
		$this->assertSame( 'VIP_SAML_ROLE_MAP is set but is not valid JSON, so it is ignored and no role map applies.', $check['message'] );
		$this->assertSame( 'none', $check['detail']['source'] );
		$this->assertSame( 0, $check['detail']['groups'] );

		$GLOBALS['__wp_options'][ \WPVIP\SSO\OPTION_NAME ] = [ 'role_map' => [ 'CMS-Editors' => 'editor' ] ];

		$check = $this->check( run(), 'role_map' );

		$this->assertSame( 'fail', $check['status'] );
		$this->assertStringEndsWith( 'so it is ignored and the settings-screen role map applies.', $check['message'] );
		$this->assertSame( 'settings screen', $check['detail']['source'] );
	}

	public function test_a_valid_but_empty_env_role_map_is_not_named_as_the_source(): void {
		putenv( 'VIP_SAML_ROLE_MAP={}' );
		$GLOBALS['__wp_options'][ \WPVIP\SSO\OPTION_NAME ] = [ 'role_map' => [ 'CMS-Editors' => 'editor' ] ];

		$check = $this->check( run(), 'role_map' );

		$this->assertSame( 'pass', $check['status'] );
		$this->assertSame( 'settings screen', $check['detail']['source'] );
	}

	public function test_the_settings_screen_default_group_attribute_alone_does_not_warn(): void {
		// The settings screen saves role_attribute = groups on every save.
		$GLOBALS['__wp_options'][ \WPVIP\SSO\OPTION_NAME ] = [ 'role_attribute' => 'groups', 'default_role' => 'subscriber' ];

		$this->assertSame( 'pass', $this->check( run(), 'role_map' )['status'] );

		$GLOBALS['__wp_options'][ \WPVIP\SSO\OPTION_NAME ]['role_attribute'] = 'memberOf';

		$check = $this->check( run(), 'role_map' );
		$this->assertSame( 'warn', $check['status'], 'an attribute someone changed says a map was meant' );
		$this->assertStringContainsString( 'A group attribute (memberOf) is set', $check['message'] );
	}

	// --- table output ---------------------------------------------------

	public function test_table_rows_strip_terminal_escape_sequences_from_admin_controlled_text(): void {
		putenv( 'VIP_SAML_ROLE_MAP=' . json_encode( [ "\u{1b}[2J\u{1b}[31mOWNED\u{9b}31m\x07" => 'administrator' ] ) );

		$report = run();
		$rows   = \WPVIP\SSO\Preflight\table_rows( $report );

		$this->assertStringContainsString( "\x1b", $this->check( $report, 'role_map' )['message'], 'the report itself is unchanged; JSON escapes it' );
		$this->assertSame( array_column( $report['checks'], 'id' ), array_column( $rows, 'id' ) );

		foreach ( $rows as $row ) {
			$this->assertDoesNotMatchRegularExpression( '/[\x00-\x1F\x7F]|\xC2[\x80-\x9F]/', implode( '', $row ) );
		}

		$role_map = $rows[ array_search( 'role_map', array_column( $rows, 'id' ), true ) ];
		$this->assertStringContainsString( '[2J[31mOWNED31m', $role_map['message'] );
	}

	public function test_terminal_safe_handles_line_breaks_c1_controls_and_invalid_utf8(): void {
		$safe = 'WPVIP\\SSO\\Preflight\\terminal_safe';

		$this->assertSame( 'a b c', $safe( "a\nb\tc" ) );
		$this->assertSame( "caf\u{e9} \u{2713}", $safe( "caf\u{e9} \u{2713}" ), 'printable UTF-8 is kept' );
		$this->assertSame( '31mred', $safe( "\u{9b}31mred" ), 'the 8-bit CSI is a C1 control' );
		$this->assertSame( 'ab', $safe( "a\x9bb" ), 'a lone byte in invalid UTF-8 is dropped' );
	}

	// --- force_sso and vip_support --------------------------------------

	public function test_forced_sso_with_vip_support_off_warns(): void {
		putenv( 'VIP_SAML_FORCE=true' );
		putenv( 'VIP_SAML_ALLOW_VIP_SUPPORT=false' );

		$report = run();

		$this->assertSame( 'warn', $this->check( $report, 'force_sso' )['status'] );
		$this->assertSame( 'pass', $this->check( $report, 'vip_support' )['status'] );
		$this->assertFalse( $this->check( $report, 'vip_support' )['detail']['enabled'] );
		$this->assertSame( 'VIP_SAML_ALLOW_VIP_SUPPORT', $this->check( $report, 'vip_support' )['detail']['source'] );
	}

	public function test_forced_sso_with_vip_support_on_passes(): void {
		putenv( 'VIP_SAML_FORCE=true' );

		$report = run();

		$this->assertSame( 'pass', $this->check( $report, 'force_sso' )['status'] );
		$this->assertTrue( $this->check( $report, 'force_sso' )['detail']['forced'] );
		$this->assertTrue( $this->check( $report, 'vip_support' )['detail']['enabled'] );
	}

	public function test_an_unrecognized_force_value_warns_and_the_settings_screen_still_forces(): void {
		$this->capture_error_log();
		$GLOBALS['__wp_options']['sso_enabled'] = 'force';

		foreach ( [ 'enabled', '' ] as $raw ) {
			putenv( 'VIP_SAML_FORCE=' . $raw );

			$check = $this->check( run(), 'force_sso' );

			$this->assertSame( 'warn', $check['status'], "'{$raw}'" );
			$this->assertTrue( $check['detail']['forced'], "'{$raw}': forcing stays on" );
			$this->assertTrue( $check['detail']['force_value_ignored'] );
			$this->assertStringContainsString( 'VIP_SAML_FORCE', $check['message'] );
			$this->assertStringNotContainsString( 'enabled', $check['message'], 'the value is never echoed' );
		}
	}

	public function test_a_recognized_force_value_does_not_set_force_value_ignored(): void {
		foreach ( [ 'true', 'false' ] as $raw ) {
			putenv( 'VIP_SAML_FORCE=' . $raw );

			$check = $this->check( run(), 'force_sso' );

			$this->assertArrayNotHasKey( 'force_value_ignored', $check['detail'], $raw );
		}
	}

	public function test_forced_sso_from_another_config_source_filter_names_the_filter(): void {
		add_filter( 'vip_simple_saml_config_source', fn( $value, $name ) => 'VIP_SAML_FORCE' === $name ? 'true' : $value, 10, 2 );

		$check = $this->check( run(), 'force_sso' );

		$this->assertTrue( $check['detail']['forced'] );
		$this->assertSame( 'vip_simple_saml_config_source filter', $check['detail']['source'] );
	}

	public function test_forced_sso_from_the_vip_environment_variable_names_it(): void {
		putenv( 'WPVIP_SSO_FORCE=true' );

		$this->assertSame( 'WPVIP_SSO_FORCE', $this->check( run(), 'force_sso' )['detail']['source'] );
	}

	public function test_forced_sso_from_the_settings_screen_names_the_settings_screen(): void {
		$this->assertSame( 'settings screen', $this->check( run(), 'force_sso' )['detail']['source'] );

		putenv( 'VIP_SAML_FORCE=true' );

		$this->assertSame( 'VIP_SAML_FORCE', $this->check( run(), 'force_sso' )['detail']['source'] );
	}

	public function test_optional_sso_passes(): void {
		$check = $this->check( run(), 'force_sso' );

		$this->assertSame( 'pass', $check['status'] );
		$this->assertFalse( $check['detail']['forced'] );
	}

	public function test_a_site_forced_from_the_settings_screen_reports_forced(): void {
		$GLOBALS['__wp_options']['sso_enabled'] = 'force';

		$check = $this->check( run(), 'force_sso' );

		$this->assertSame( 'pass', $check['status'] );
		$this->assertTrue( $check['detail']['forced'] );
		$this->assertArrayNotHasKey( 'sso_debug', $check['detail'] );
	}

	public function test_sso_debug_via_cookies_warns_because_vip_sso_ignores_it(): void {
		$GLOBALS['__wp_options']['sso_debug'] = 1;

		foreach ( [ '' => 'not forced', 'force' => 'forced from the settings screen' ] as $status => $label ) {
			$GLOBALS['__wp_options']['sso_enabled'] = $status;

			$check = $this->check( run(), 'force_sso' );

			$this->assertSame( 'warn', $check['status'], $label );
			$this->assertStringContainsString( 'SSO Debug via Cookies is on', $check['message'], $label );
			$this->assertStringContainsString( 'VIP SSO ignores it', $check['message'], $label );
			$this->assertTrue( $check['detail']['sso_debug'], $label );
		}
	}

	public function test_sso_debug_via_cookies_is_read_from_the_network_option_in_network_mode(): void {
		$GLOBALS['__wp_is_multisite']                                    = true;
		$GLOBALS['__wp_filters']['wpsimplesaml_network_activated'][10][] = '__return_true';
		$GLOBALS['__wp_options']['sso_debug']                            = 1;

		$this->assertSame( 'pass', $this->check( run(), 'force_sso' )['status'], 'the site option is not the network setting' );

		$GLOBALS['__wp_site_options']['sso_debug'] = 1;

		$this->assertSame( 'warn', $this->check( run(), 'force_sso' )['status'] );
	}

	public function test_sso_debug_via_cookies_adds_to_the_vip_support_warning(): void {
		putenv( 'VIP_SAML_FORCE=true' );
		putenv( 'VIP_SAML_ALLOW_VIP_SUPPORT=false' );
		$GLOBALS['__wp_options']['sso_debug'] = 1;

		$message = $this->check( run(), 'force_sso' )['message'];

		$this->assertStringContainsString( 'VIP Support cannot sign in', $message );
		$this->assertStringContainsString( 'SSO Debug via Cookies is on', $message );
	}

	// --- jetpack_sso -----------------------------------

	/** Load the Jetpack stand-in and switch its Log in with WordPress.com module on. */
	private function activate_jetpack_sso(): void {
		require_once __DIR__ . '/shims/jetpack-stub.php';
		\Jetpack::$active_modules = [ 'sso' ];
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_jetpack_sso_passes_without_errors_when_jetpack_is_absent(): void {
		$this->mute_vendor_deprecations_in_child();
		$this->assertFalse( class_exists( 'Jetpack', false ), 'fixture: no Jetpack in this process' );

		$notices = [];
		set_error_handler( function ( $no, $message ) use ( &$notices ) {
			$notices[] = $message;
			return true;
		} );
		$report = run();
		restore_error_handler();

		$check = $this->check( $report, 'jetpack_sso' );

		$this->assertSame( 'pass', $check['status'] );
		$this->assertSame( [ 'module_active' => false ], $check['detail'] );
		$this->assertSame( [], $notices );
	}

	public function test_jetpack_sso_passes_when_the_module_is_not_active(): void {
		require_once __DIR__ . '/shims/jetpack-stub.php';

		$check = $this->check( run(), 'jetpack_sso' );

		$this->assertSame( 'pass', $check['status'] );
		$this->assertFalse( $check['detail']['module_active'] );
	}

	public function test_jetpack_sso_warns_when_the_module_matches_by_email_and_sso_is_not_forced(): void {
		$this->activate_jetpack_sso();
		$this->configure_idp_env();

		$report = run();
		$check  = $this->check( $report, 'jetpack_sso' );

		$this->assertSame( 'warn', $check['status'] );
		$this->assertStringContainsString( 'jetpack_sso_match_by_email', $check['message'] );
		$this->assertStringContainsString( 'WPCC_MATCH_BY_EMAIL', $check['message'] );
		$this->assertStringContainsString( 'vip_sso_refuse_jetpack_sso', $check['message'] );
		$this->assertSame( [ 'module_active' => true, 'match_by_email' => true, 'refused' => false ], $check['detail'] );
		$this->assertTrue( $report['ready'], 'a warning does not make the site unready' );
	}

	public function test_jetpack_sso_passes_when_email_matching_is_off_by_option_or_filter(): void {
		$this->activate_jetpack_sso();

		$GLOBALS['__wp_options']['jetpack_sso_match_by_email'] = 0;
		$check = $this->check( run(), 'jetpack_sso' );
		$this->assertSame( 'pass', $check['status'], 'the Jetpack setting' );
		$this->assertFalse( $check['detail']['match_by_email'] );

		unset( $GLOBALS['__wp_options']['jetpack_sso_match_by_email'] );
		$this->assertSame( 'warn', $this->check( run(), 'jetpack_sso' )['status'], 'guards the guard: default on' );

		add_filter( 'jetpack_sso_match_by_email', '__return_false' );
		$this->assertSame( 'pass', $this->check( run(), 'jetpack_sso' )['status'], 'the filter' );
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_jetpack_sso_reads_the_match_by_email_constant(): void {
		$this->mute_vendor_deprecations_in_child();
		$this->activate_jetpack_sso();
		define( 'WPCC_MATCH_BY_EMAIL', false );

		$check = $this->check( run(), 'jetpack_sso' );

		$this->assertSame( 'pass', $check['status'], 'the constant wins over the option, as in Jetpack' );
		$this->assertFalse( $check['detail']['match_by_email'] );
	}

	public function test_jetpack_sso_passes_when_sso_is_forced(): void {
		$this->activate_jetpack_sso();
		putenv( 'VIP_SAML_FORCE=true' );

		$check = $this->check( run(), 'jetpack_sso' );

		$this->assertSame( 'pass', $check['status'] );
		$this->assertSame( [ 'module_active' => true, 'match_by_email' => true, 'refused' => true ], $check['detail'] );
	}

	public function test_jetpack_sso_warns_when_forced_sso_is_reopened_for_alternative_sign_in(): void {
		$this->activate_jetpack_sso();
		putenv( 'VIP_SAML_FORCE=true' );
		add_filter( 'vip_sso_allow_alt_auth_when_forced', '__return_true' );

		$this->assertSame( 'warn', $this->check( run(), 'jetpack_sso' )['status'] );
	}

	public function test_jetpack_sso_passes_when_the_site_opted_in_to_refusing_it(): void {
		$this->activate_jetpack_sso();
		add_filter( 'vip_sso_refuse_jetpack_sso', '__return_true' );

		$check = $this->check( run(), 'jetpack_sso' );

		$this->assertSame( 'pass', $check['status'] );
		$this->assertTrue( $check['detail']['refused'] );
	}

	public function test_jetpack_sso_is_skipped_while_the_kill_switch_is_on(): void {
		$this->activate_jetpack_sso();
		putenv( 'VIP_SAML_KILL_SWITCH=true' );

		$this->assertSame( 'skip', $this->check( run(), 'jetpack_sso' )['status'] );
	}

	// --- jetpack_connection ----------------------------

	private const JETPACK_OWNER_ID = 2;

	private const JETPACK_LINKED_MESSAGE = '3 users have a WordPress.com account linked through Jetpack, and VIP SSO does not refuse it. WordPress.com can act as each of these users on this site through the REST API and Jetpack\'s XML-RPC methods, without the identity provider and without its multi-factor authentication, including after the identity provider has disabled the account. Disconnect users who do not need the link with wp jetpack disconnect user <ID>, ';

	/**
	 * Load the connection manager stand-in: connected, owned by a user with
	 * $owner_login, and with user tokens for the owner and $linked users.
	 *
	 * @param int[] $linked User IDs other than the owner that hold a token.
	 */
	private function connect_jetpack( array $linked, string $owner_login = 'wpvip-jetpack-connection-owner' ): void {
		require_once __DIR__ . '/shims/jetpack-connection-stub.php';

		$this->binding_account( self::JETPACK_OWNER_ID, [ 'administrator' ], $owner_login );
		$tokens = [ self::JETPACK_OWNER_ID => 'owner-token-placeholder' ];

		foreach ( $linked as $id ) {
			$this->binding_account( $id, [ 'editor' ], "linked-person{$id}" );
			$tokens[ $id ] = 'user-token-placeholder';
		}

		\Automattic\Jetpack\Connection\Manager::$connected   = true;
		\Automattic\Jetpack\Connection\Manager::$owner_id    = self::JETPACK_OWNER_ID;
		\Automattic\Jetpack\Connection\Manager::$user_tokens = $tokens;
	}

	/** SSO forced, with alternative sign-in reopened: the refusal is off. */
	private function force_with_refusal_disabled(): void {
		putenv( 'VIP_SAML_FORCE=true' );
		add_filter( 'vip_sso_allow_alt_auth_when_forced', '__return_true' );
	}

	/**
	 * Expected Output 1: forced SSO with the refusal disabled, three linked
	 * users other than the owner.
	 */
	public function test_jetpack_connection_warns_about_linked_users_when_forced_sso_does_not_refuse_them(): void {
		$this->connect_jetpack( [ 5, 6, 7 ] );
		$this->force_with_refusal_disabled();
		$this->configure_idp_env();

		$report = run();
		$check  = $this->check( $report, 'jetpack_connection' );

		$this->assertSame( 'warn', $check['status'] );
		$this->assertSame( self::JETPACK_LINKED_MESSAGE . 'or remove the vip_sso_allow_alt_auth_when_forced filter so that forced SSO refuses it.', $check['message'] );
		$this->assertSame( [
			'owner_id'      => self::JETPACK_OWNER_ID,
			'owner_is_vip'  => true,
			'refusing'      => false,
			'linked_users'  => 3,
			'user_ids'      => [ 5, 6, 7 ],
			'refused_users' => 0,
		], $check['detail'] );
		$this->assertTrue( $report['ready'], 'a warning does not make the site unready' );

		$json = (string) json_encode( $report );
		$this->assertStringNotContainsString( 'linked-person', $json, 'no login of a non-owner user' );
		$this->assertStringNotContainsString( '@corp.example', $json, 'no email address' );
		$this->assertStringNotContainsString( 'token-placeholder', $json, 'no token value' );
		$this->assertSame( 0, \Automattic\Jetpack\Connection\Manager::$connected_users_calls, 'IDs from the token store, no WP_User per linked user' );
	}

	public function test_jetpack_connection_caps_the_listed_user_ids_at_50(): void {
		$this->connect_jetpack( range( 10, 69 ) );
		$this->force_with_refusal_disabled();

		$check = $this->check( run(), 'jetpack_connection' );

		$this->assertSame( 'warn', $check['status'] );
		$this->assertSame( 60, $check['detail']['linked_users'], 'the true count' );
		$this->assertSame( range( 10, 59 ), $check['detail']['user_ids'] );
		$this->assertStringStartsWith( '60 users have', $check['message'] );
	}

	public function test_jetpack_connection_names_one_linked_user_in_the_singular(): void {
		$this->connect_jetpack( [ 5 ] );
		$this->force_with_refusal_disabled();

		$message = $this->check( run(), 'jetpack_connection' )['message'];

		$this->assertStringStartsWith( '1 user has a WordPress.com account linked', $message );
		$this->assertStringContainsString( 'can act as this user on this site', $message );
	}

	/** Expected Output 2, for the per-organization and the legacy VIP account. */
	public function test_jetpack_connection_passes_when_the_owner_is_a_vip_account_and_no_one_else_is_linked(): void {
		foreach ( [ 'wpvip-jetpack-connection-owner', 'wpcomvip' ] as $login ) {
			$this->connect_jetpack( [], $login );

			$check = $this->check( run(), 'jetpack_connection' );

			$this->assertSame( 'pass', $check['status'], $login );
			$this->assertTrue( $check['detail']['owner_is_vip'], $login );
			$this->assertSame( 0, $check['detail']['linked_users'], 'the owner\'s own token is not counted' );
			$this->assertArrayNotHasKey( 'owner_login', $check['detail'] );
		}
	}

	/** Expected Output 2: an owner that is not a VIP machine account, whatever the SSO mode. */
	public function test_jetpack_connection_warns_when_the_owner_is_not_the_vip_account(): void {
		$this->connect_jetpack( [], 'jane-admin' );
		putenv( 'VIP_SAML_FORCE=true' );

		$check = $this->check( run(), 'jetpack_connection' );

		$this->assertSame( 'warn', $check['status'] );
		$this->assertSame( 'The Jetpack connection is owned by jane-admin, not the VIP connection owner account. WordPress.com can act as this administrator on this site without the identity provider, whatever the SSO setting, and removing this administrator from the identity provider does not end that access. Ask VIP Support to move the connection to the VIP connection owner before this administrator is offboarded.', $check['message'] );
		$this->assertFalse( $check['detail']['owner_is_vip'] );
		$this->assertSame( 'jane-admin', $check['detail']['owner_login'] );
		$this->assertTrue( $check['detail']['refusing'], 'forced, no opt-out' );
	}

	public function test_jetpack_connection_reports_both_warnings_in_one_message(): void {
		$this->connect_jetpack( [ 5, 6, 7 ], 'jane-admin' );
		$this->force_with_refusal_disabled();

		$message = $this->check( run(), 'jetpack_connection' )['message'];

		$this->assertStringStartsWith( self::JETPACK_LINKED_MESSAGE, $message );
		$this->assertStringEndsWith( 'Ask VIP Support to move the connection to the VIP connection owner before this administrator is offboarded.', $message );
	}

	/** Expected Output 3. */
	public function test_jetpack_connection_passes_when_jetpack_is_loaded_but_not_connected(): void {
		$this->connect_jetpack( [ 5, 6, 7 ] );
		\Automattic\Jetpack\Connection\Manager::$connected = false;

		$check = $this->check( run(), 'jetpack_connection' );

		$this->assertSame( 'pass', $check['status'] );
		$this->assertSame( [ 'reason' => 'jetpack_inactive' ], $check['detail'] );
	}

	/**
	 * Expected Output 3: no Jetpack at all.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_jetpack_connection_passes_without_errors_when_jetpack_is_absent(): void {
		$this->mute_vendor_deprecations_in_child();
		$this->assertFalse( class_exists( 'Automattic\\Jetpack\\Connection\\Manager', false ), 'fixture: no Jetpack in this process' );

		$notices = [];
		set_error_handler( function ( $no, $message ) use ( &$notices ) {
			$notices[] = $message;
			return true;
		} );
		$report = run();
		restore_error_handler();

		$check = $this->check( $report, 'jetpack_connection' );

		$this->assertSame( 'pass', $check['status'] );
		$this->assertSame( [ 'reason' => 'jetpack_inactive' ], $check['detail'] );
		$this->assertSame( [], $notices );
	}

	/** Expected Output 4: Jetpack's Manager throws; the check fails alone. */
	public function test_jetpack_connection_fails_alone_when_the_manager_throws(): void {
		$this->configure_idp_env();
		$this->connect_jetpack( [ 5 ] );
		\Automattic\Jetpack\Connection\Manager::$throw = new \RuntimeException( 's3cret-sentinel' );

		$report = run();
		$check  = $this->check( $report, 'jetpack_connection' );

		$this->assertSame( CHECK_IDS, array_column( $report['checks'], 'id' ), 'every other check still reports' );
		$this->assertSame( 'fail', $check['status'] );
		$this->assertSame( self::GUARD_MESSAGE, $check['message'] );
		$this->assertSame( [ 'error_class' => 'RuntimeException' ], $check['detail'] );
		$this->assertStringNotContainsString( 's3cret-sentinel', (string) json_encode( $report ) );

		foreach ( $report['checks'] as $one ) {
			if ( 'jetpack_connection' !== $one['id'] ) {
				$this->assertNotSame( 'fail', $one['status'], $one['id'] . ' is unaffected' );
			}
		}
	}

	/** With's refusal on, linked users are refused and the check passes. */
	public function test_jetpack_connection_passes_when_forced_sso_refuses_the_linked_users(): void {
		$this->connect_jetpack( [ 5, 6, 7 ] );
		putenv( 'VIP_SAML_FORCE=true' );

		$check = $this->check( run(), 'jetpack_connection' );

		$this->assertSame( 'pass', $check['status'] );
		$this->assertSame( 'Jetpack is connected, and VIP SSO refuses the WordPress.com accounts that 3 users have linked through Jetpack.', $check['message'] );
		$this->assertTrue( $check['detail']['refusing'] );
		$this->assertSame( 0, $check['detail']['linked_users'] );
		$this->assertSame( [], $check['detail']['user_ids'] );
		$this->assertSame( 3, $check['detail']['refused_users'] );
	}

	public function test_jetpack_connection_warns_about_users_let_through_by_the_per_user_filter(): void {
		$this->connect_jetpack( [ 5, 6, 7 ] );
		putenv( 'VIP_SAML_FORCE=true' );
		$seen = [];
		add_filter( 'vip_sso_allow_jetpack_user_token', function ( $allow, $user_id ) use ( &$seen ) {
			$seen[] = $user_id;
			return 6 === $user_id;
		}, 10, 2 );

		$check = $this->check( run(), 'jetpack_connection' );

		$this->assertSame( 'warn', $check['status'] );
		$this->assertStringStartsWith( '1 user has', $check['message'] );
		$this->assertStringEndsWith( 'or stop returning true from the vip_sso_allow_jetpack_user_token filter for them.', $check['message'] );
		$this->assertSame( [ 6 ], $check['detail']['user_ids'] );
		$this->assertSame( 2, $check['detail']['refused_users'] );
		$this->assertSame( [ 5, 6, 7 ], $seen, 'asked per linked user, never for the owner' );
	}

	public function test_jetpack_connection_warns_about_linked_users_when_sso_is_not_forced(): void {
		$this->connect_jetpack( [ 5, 6, 7 ] );

		$check = $this->check( run(), 'jetpack_connection' );

		$this->assertSame( 'warn', $check['status'] );
		$this->assertSame( self::JETPACK_LINKED_MESSAGE . 'or force SSO, which refuses it.', $check['message'] );
		$this->assertFalse( $check['detail']['refusing'] );
	}

	public function test_jetpack_connection_reports_the_opt_in_and_passes_when_it_refuses_every_linked_user(): void {
		$this->connect_jetpack( [ 5, 6, 7 ] );
		putenv( 'VIP_SAML_REFUSE_JETPACK_USER_TOKENS=true' );

		$check = $this->check( run(), 'jetpack_connection' );

		$this->assertSame( 'pass', $check['status'] );
		$this->assertTrue( $check['detail']['refusing'], 'not forced, but opted in' );
		$this->assertTrue( $check['detail']['opt_in'] );
		$this->assertSame( 3, $check['detail']['refused_users'] );
		$this->assertSame( 0, $check['detail']['linked_users'] );
		putenv( 'VIP_SAML_REFUSE_JETPACK_USER_TOKENS' );
	}

	public function test_jetpack_connection_has_no_opt_in_key_when_the_setting_is_off(): void {
		$this->connect_jetpack( [ 5 ] );

		$this->assertArrayNotHasKey( 'opt_in', $this->check( run(), 'jetpack_connection' )['detail'] );
	}

	public function test_jetpack_user_token_refusal_follows_the_opt_in_and_the_kill_switch(): void {
		$active = '\\WPVIP\\SSO\\Jetpack\\refusal_active'; // One gate.

		$this->assertFalse( $active(), 'not forced, not opted in' );
		putenv( 'VIP_SAML_REFUSE_JETPACK_USER_TOKENS=true' );
		$this->assertTrue( $active(), 'opted in' );
		putenv( 'VIP_SAML_KILL_SWITCH=true' );
		$this->assertFalse( $active(), 'kill switch' );
		putenv( 'VIP_SAML_KILL_SWITCH' );
		putenv( 'VIP_SAML_REFUSE_JETPACK_USER_TOKENS' );
	}

	public function test_jetpack_connection_is_skipped_while_the_kill_switch_is_on(): void {
		$this->connect_jetpack( [ 5 ], 'jane-admin' );
		putenv( 'VIP_SAML_KILL_SWITCH=true' );

		$this->assertSame( 'skip', $this->check( run(), 'jetpack_connection' )['status'] );
	}

	public function test_jetpack_user_token_refusal_follows_the_alternative_sign_in_gate(): void {
		$active = '\\WPVIP\\SSO\\Jetpack\\refusal_active';

		$this->assertFalse( $active(), 'not forced' );

		putenv( 'VIP_SAML_FORCE=true' );
		$this->assertTrue( $active(), 'forced' );

		add_filter( 'vip_sso_allow_alt_auth_when_forced', '__return_true' );
		$this->assertFalse( $active(), 'forced, reopened' );

		$GLOBALS['__wp_filters'] = [];
		add_filter( 'wpsimplesaml_force', 'WPVIP\\SSO\\Security\\force_sso', 20 );
		putenv( 'VIP_SAML_KILL_SWITCH=true' );
		$this->assertFalse( $active(), 'kill switch' );
	}

	// --- two_factor -----------------------------------------------------

	public function test_only_our_2fa_callback_passes(): void {
		$check = $this->check( run(), 'two_factor' );

		$this->assertSame( 'pass', $check['status'] );
		$this->assertTrue( $check['detail']['narrowing_callback'] );
	}

	public function test_another_callback_on_the_custom_sso_filter_warns(): void {
		$this->set_custom_sso_callbacks( [
			5  => [ '__return_true' ],
			10 => [ 'WPVIP\\SSO\\Security\\custom_sso_for_platform_2fa' ],
		] );

		$check = $this->check( run(), 'two_factor' );

		$this->assertSame( 'warn', $check['status'] );
		$this->assertStringContainsString( '__return_true (priority 5)', $check['message'] );
	}

	public function test_a_missing_2fa_callback_warns(): void {
		$GLOBALS['wp_filter'] = [];

		$check = $this->check( run(), 'two_factor' );

		$this->assertSame( 'warn', $check['status'] );
		$this->assertFalse( $check['detail']['narrowing_callback'] );
	}

	/** The one list the opt-in two-factor step and this check share (0.17.0). */
	public function test_the_two_factor_api_list_is_the_four_methods_the_step_calls(): void {
		$this->assertSame( 'Two_Factor_Core', \WPVIP\SSO\Preflight\TWO_FACTOR_CLASS );
		$this->assertSame(
			[ 'get_available_providers_for_user', 'get_provider_for_user', 'process_provider', 'maybe_show_last_login_failure_notice' ],
			\WPVIP\SSO\TwoFactor\REQUIRED_API_METHODS
		);
	}

	public function test_two_factor_check_reports_the_step_off_and_keeps_the_pass_message(): void {
		$check = $this->check( run(), 'two_factor' );

		$this->assertSame( 'pass', $check['status'] );
		$this->assertSame( 'The platform two-factor exemption applies to SSO sessions only.', $check['message'], 'off: the message is the 0.16.0 one' );
		$this->assertFalse( $check['detail']['require_2fa'] );
		$this->assertSame( 'all', $check['detail']['scope'] );
		$this->assertSame( 'refuse', $check['detail']['unenrolled'] );
		$this->assertIsBool( $check['detail']['two_factor_api'] );
		$this->assertIsArray( $check['detail']['missing_api'] );
		$this->assertSame( [], $check['detail']['site_filters'] );
	}

	public function test_two_factor_check_lists_callbacks_on_the_step_filters(): void {
		// check_two_factor() reads core's registry ($GLOBALS['wp_filter']), which the shim's add_filter() does not fill.
		$this->set_hook_callbacks( 'vip_sso_two_factor_user_in_scope', [ 12 => [ '__return_true' ] ] );
		$this->set_hook_callbacks( 'vip_sso_two_factor_accepted_providers', [ 10 => [ '__return_empty_array' ] ] );

		$check = $this->check( run(), 'two_factor' );

		$this->assertContains( 'vip_sso_two_factor_user_in_scope: __return_true (priority 12)', $check['detail']['site_filters'] );
		$this->assertContains( 'vip_sso_two_factor_accepted_providers: __return_empty_array (priority 10)', $check['detail']['site_filters'] );
		$this->assertSame( 'pass', $check['status'], 'listed, not a failure: site code is trusted' );
	}

	public function test_two_factor_check_fails_when_required_and_two_factor_is_missing(): void {
		if ( ! function_exists( 'WPVIP\\SSO\\TwoFactor\\required' ) ) {
			$this->markTestSkipped( 'src/two-factor.php (PA-vip-sso-207) is not loaded.' );
		}

		if ( ! \WPVIP\SSO\Preflight\two_factor_api_missing() ) {
			$this->markTestSkipped( 'A Two Factor shim is loaded; the fail path runs where no shim is loaded (TwoFactorUnavailableTest covers the unavailable state in its own process).' );
		}

		$GLOBALS['__wp_options']['vip_simple_saml_settings'] = [ 'require_2fa' => true ];

		$report = run();
		$check  = $this->check( $report, 'two_factor' );

		$this->assertSame( 'fail', $check['status'] );
		$this->assertGreaterThanOrEqual( 1, $report['summary']['fail'] );
		$this->assertStringContainsString( 'every SSO sign-in is refused', $check['message'] );
		$this->assertStringContainsString( 'WPVIP_SSO_REQUIRE_2FA', $check['message'], 'the recovery is named' );
		$this->assertTrue( $check['detail']['require_2fa'] );
		$this->assertFalse( $check['detail']['two_factor_api'] );
		$this->assertContains( 'Two_Factor_Core', $check['detail']['missing_api'] );
		$this->assertFalse( $report['ready'], 'a failing check makes the report not ready' );
	}

	public function test_two_factor_check_does_not_fail_when_off_and_two_factor_is_missing(): void {
		if ( ! \WPVIP\SSO\Preflight\two_factor_api_missing() ) {
			$this->markTestSkipped( 'A Two Factor shim is loaded.' );
		}

		$check = $this->check( run(), 'two_factor' );

		$this->assertSame( 'pass', $check['status'], 'off: Two Factor is not needed by this plugin' );
		$this->assertFalse( $check['detail']['two_factor_api'] );
	}

	/**
	 * The two_factor check adds no blog switch: the budget on a network stays
	 * exactly where 0.16.0 left it (Lessons 0.15.2).
	 */
	public function test_two_factor_check_makes_no_blog_switch(): void {
		$GLOBALS['__wp_is_multisite'] = true;
		$GLOBALS['__wp_blog_stack']   = [];
		$before                       = $GLOBALS['__wp_switch_count'] ?? 0;

		\WPVIP\SSO\Preflight\check_two_factor();

		$this->assertSame( $before, $GLOBALS['__wp_switch_count'] ?? 0 );
		$this->assertSame( [], $GLOBALS['__wp_blog_stack'] );
	}

	// --- dashboard_sync_removed -----------------------------------------

	private const SENTINEL = 'SEKRET-DASH-9f3a-do-not-print';

	/** @return array<string, array{0: string}> */
	public static function removed_dashboard_settings(): array {
		$cases = [];

		foreach ( array_keys( \WPVIP\SSO\Preflight\REMOVED_DASHBOARD_SETTINGS ) as $name ) {
			$cases[ $name ] = [ $name ];
		}

		return $cases;
	}

	public function test_no_leftover_setting_passes(): void {
		$check = $this->check( run(), 'dashboard_sync_removed' );

		$this->assertSame( 'pass', $check['status'] );
		$this->assertArrayNotHasKey( 'detail', $check );
	}

	public function test_the_report_has_no_other_dashboard_check(): void {
		$ids = array_column( run()['checks'], 'id' );

		$this->assertSame( [ 'dashboard_sync_removed' ], array_values( preg_grep( '/dashboard/', $ids ) ) );
		$this->assertNotContains( 'dashboard_sync', $ids );
	}

	/**
	 * @dataProvider removed_dashboard_settings
	 */
	public function test_a_leftover_server_environment_variable_warns_by_name_and_never_prints_the_value( string $name ): void {
		putenv( $name . '=' . self::SENTINEL );

		$report = run();
		$check  = $this->check( $report, 'dashboard_sync_removed' );

		$this->assertSame( 'warn', $check['status'] );
		$this->assertStringContainsString( $name, $check['message'] );
		$this->assertStringContainsString( 'removed in 0.12.0', $check['message'] );
		$this->assertSame( 'VIP_SAML_DASHBOARD_TOKEN' === $name, str_contains( $check['message'], 'Revoke the token in the VIP Dashboard' ), 'the revoke sentence only when a token setting is left over' );
		$this->assertStringContainsString( 'VIP_SAML_FORCE', $check['message'], 'tells a site that relied on the organization setting to force SSO itself' );
		$this->assertSame( [ $name ], $check['detail']['removed_settings'] );
		$this->assertStringNotContainsString( self::SENTINEL, (string) json_encode( $report ) );

		putenv( $name );
	}

	/**
	 * @dataProvider removed_dashboard_settings
	 */
	public function test_a_leftover_vip_environment_variable_warns_and_never_prints_the_value( string $name ): void {
		$GLOBALS['__vip_env'][ 'WPVIP_SSO_' . substr( $name, 9 ) ] = self::SENTINEL;

		$report = run();
		$check  = $this->check( $report, 'dashboard_sync_removed' );

		$this->assertSame( 'warn', $check['status'] );
		$this->assertSame( [ $name ], $check['detail']['removed_settings'] );
		$this->assertStringNotContainsString( self::SENTINEL, (string) json_encode( $report ) );
	}

	public function test_several_leftover_settings_are_named_in_one_check(): void {
		putenv( 'VIP_SAML_DASHBOARD_SYNC=true' );
		putenv( 'VIP_SAML_DASHBOARD_TOKEN=' . self::SENTINEL );

		$report = run();
		$check  = $this->check( $report, 'dashboard_sync_removed' );

		$this->assertSame( [ 'VIP_SAML_DASHBOARD_SYNC', 'VIP_SAML_DASHBOARD_TOKEN' ], $check['detail']['removed_settings'] );
		$this->assertSame( 1, count( array_filter( $report['checks'], fn( $c ) => 'dashboard_sync_removed' === $c['id'] ) ) );
		$this->assertStringNotContainsString( self::SENTINEL, (string) json_encode( $report ) );
	}

	public function test_a_leftover_token_on_a_site_that_is_not_forced_gets_both_sentences(): void {
		add_filter( 'wpsimplesaml_force', '\\WPVIP\\SSO\\Security\\force_sso', 20 );
		putenv( 'VIP_SAML_DASHBOARD_TOKEN=' . self::SENTINEL );

		$check = $this->check( run(), 'dashboard_sync_removed' );

		$this->assertSame( 'warn', $check['status'] );
		$this->assertStringContainsString( 'Revoke the token in the VIP Dashboard.', $check['message'] );
		$this->assertStringContainsString( 'SSO is no longer forced', $check['message'] );
		$this->assertStringNotContainsString( self::SENTINEL, $check['message'] );
	}

	public function test_a_leftover_org_id_on_a_site_forced_by_vip_saml_force_gets_neither_sentence(): void {
		add_filter( 'wpsimplesaml_force', '\\WPVIP\\SSO\\Security\\force_sso', 20 );
		putenv( 'VIP_SAML_FORCE=true' );
		putenv( 'VIP_SAML_DASHBOARD_ORG_ID=12345' );

		$check = $this->check( run(), 'dashboard_sync_removed' );

		$this->assertSame( 'warn', $check['status'] );
		$this->assertSame( [ 'VIP_SAML_DASHBOARD_ORG_ID' ], $check['detail']['removed_settings'] );
		$this->assertStringNotContainsString( 'no longer forced', $check['message'] );
		$this->assertStringNotContainsString( 'Revoke', $check['message'] );
		$this->assertStringNotContainsString( '12345', $check['message'] );
	}

	public function test_wpsimplesaml_force_is_resolved_once_per_run_with_a_leftover_setting(): void {
		$calls = 0;
		add_filter(
			'wpsimplesaml_force',
			static function ( $forced ) use ( &$calls ) {
				++$calls;

				return $forced;
			},
			5
		);
		putenv( 'VIP_SAML_DASHBOARD_TOKEN=' . self::SENTINEL );

		$first = $this->check( run(), 'dashboard_sync_removed' );

		$this->assertSame( 1, $calls, 'force_sso and dashboard_sync_removed share one answer' );
		$this->assertStringContainsString( 'SSO is no longer forced', $first['message'] );

		run();

		$this->assertSame( 2, $calls, 'each run asks again; nothing outlives a run' );
	}

	public function test_wpsimplesaml_force_is_asked_once_even_when_both_checks_want_it_and_forced_is_true(): void {
		$calls = 0;
		add_filter(
			'wpsimplesaml_force',
			static function () use ( &$calls ) {
				++$calls;

				return true;
			},
			5
		);
		putenv( 'VIP_SAML_DASHBOARD_ORG_ID=12345' );

		$check = $this->check( run(), 'dashboard_sync_removed' );

		$this->assertSame( 1, $calls );
		$this->assertStringNotContainsString( 'no longer forced', $check['message'] );
	}

	public function test_the_leftover_check_reads_no_option_and_makes_no_request(): void {
		putenv( 'VIP_SAML_DASHBOARD_TOKEN=' . self::SENTINEL );
		$GLOBALS['__wp_http_requests'] = [];

		run();

		$this->assertSame( [], $GLOBALS['__wp_http_requests'] );
	}

	// --- identity_binding -------------------------------

	private const NAMEID_EMAIL = 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress';

	/** An account with these roles on the current site, findable by the harness. */
	private function binding_account( int $id, array $roles = [ 'administrator' ], string $login = '' ): WP_User {
		$user                                           = new WP_User( $id, "person{$id}@corp.example" );
		$user->roles                                    = $roles;
		// The capabilities row WordPress keeps for these roles: the census reads it (0.14.0).
		if ( $roles ) {
			$GLOBALS['__wp_user_meta'][ $id ][ \WPVIP\SSO\Store\capabilities_key( get_current_blog_id() ) ] = array_fill_keys( $roles, true );
		}
		$user->user_login                               = '' === $login ? "person{$id}" : $login;
		$GLOBALS['__wp_users'][ $user->user_email ]     = $user;

		return $user;
	}

	/** Bind an account the way the CLI does, without the audit line. */
	private function bind_account( int $id, string $source = 'operator' ): void {
		$hash = hash( 'sha256', self::NAMEID_EMAIL . '|person' . $id );
		add_user_meta( $id, '_vip_saml_name_id_hash', $hash, true );
		update_user_meta( $id, '_vip_saml_nid_' . $hash, '' === $source ? '1' : $source . ':' . time() );
	}

	public function test_identity_binding_passes_when_every_administrator_is_bound(): void {
		$this->configure_idp_env();
		$this->binding_account( 10 );
		$this->binding_account( 11, [ 'administrator', 'editor' ] );
		$this->binding_account( 12, [ 'editor' ] );
		$this->bind_account( 10 );
		$this->bind_account( 11, 'created' );

		$check = $this->check( run(), 'identity_binding' );

		$this->assertSame( 'pass', $check['status'] );
		$this->assertSame( 'Every administrator-level account is bound (2 checked).', $check['message'] );
		$this->assertSame( 'live', $check['detail']['census_source'], 'the CLI counts now' );
		$this->assertIsInt( $check['detail']['computed_at'] );
		unset( $check['detail']['census_source'], $check['detail']['computed_at'] );
		$this->assertSame( [
			'mode'                       => 'strict',
			'requested_nameid_transient' => false,
			'total_admin_level'          => 2,
			'examined'                   => 2,
			'truncated'                  => false,
			'unbound_count'              => 0,
			'unbound_ids'                => [],
			'pending_count'              => 0,
			'legacy_count'               => 0,
		], $check['detail'] );
	}

	public function test_identity_binding_with_no_administrators_passes_and_says_so(): void {
		$this->configure_idp_env();
		$this->binding_account( 12, [ 'editor' ] );

		$check = $this->check( run(), 'identity_binding' );

		$this->assertSame( 'pass', $check['status'] );
		$this->assertSame( 'There are no administrator-level accounts to bind.', $check['message'] );
	}

	public function test_identity_binding_warns_in_strict_mode_with_the_count_ids_and_the_fix(): void {
		$this->configure_idp_env();
		$this->binding_account( 12 );
		$this->binding_account( 15 );
		$this->binding_account( 16 );
		$this->bind_account( 16 );

		$report = run();
		$check  = $this->check( $report, 'identity_binding' );

		$this->assertSame( 'warn', $check['status'] );
		$this->assertSame(
			'2 administrator-level account(s) are not bound to an SSO identity and cannot sign in with SSO until an operator binds them: wp vip-sso bind <user> --next-sign-in or --name-id. IDs: 12, 15.',
			$check['message']
		);
		$this->assertSame( [ 12, 15 ], $check['detail']['unbound_ids'] );
		$this->assertSame( 2, $check['detail']['unbound_count'] );
		$this->assertSame( 3, $check['detail']['total_admin_level'] );
		$this->assertTrue( $report['ready'], 'a warning does not make the site unready' );
	}

	public function test_identity_binding_lists_ten_ids_in_the_message_and_the_rest_by_count(): void {
		$this->configure_idp_env();

		for ( $id = 100; $id < 115; $id++ ) {
			$this->binding_account( $id );
		}

		$check = $this->check( run(), 'identity_binding' );

		$this->assertStringContainsString( '15 administrator-level account(s) are not bound', $check['message'] );
		$this->assertStringContainsString( 'IDs: 100, 101, 102, 103, 104, 105, 106, 107, 108, 109 and 5 more (wp vip-sso bindings lists them).', $check['message'] );
		$this->assertCount( 15, $check['detail']['unbound_ids'] );
	}

	public function test_identity_binding_caps_the_listed_ids_but_reports_the_true_count(): void {
		$this->configure_idp_env();

		for ( $id = 1; $id <= 1005; $id++ ) {
			$this->binding_account( $id );
		}

		$check = $this->check( run(), 'identity_binding' );

		$this->assertSame( 1005, $check['detail']['unbound_count'] );
		$this->assertSame( 1005, $check['detail']['total_admin_level'] );
		$this->assertCount( 1000, $check['detail']['unbound_ids'], 'the list is capped' );
		$this->assertStringContainsString( '1005 administrator-level account(s)', $check['message'] );
	}

	public function test_identity_binding_counts_an_approved_account_separately(): void {
		$this->configure_idp_env();
		$this->binding_account( 12 );
		$this->binding_account( 13 );
		$this->bind_account( 12 );
		update_user_meta( 13, '_vip_saml_bind_next', time() + 600 );

		$check = $this->check( run(), 'identity_binding' );

		$this->assertSame( 'pass', $check['status'], 'an approved account is the operator\'s answer to unbound' );
		$this->assertSame( 'Every administrator-level account is bound or approved for its next sign-in (2 checked).', $check['message'] );
		$this->assertSame( 1, $check['detail']['pending_count'] );
		$this->assertSame( 0, $check['detail']['unbound_count'] );

		update_user_meta( 13, '_vip_saml_bind_next', time() - 1 );

		$expired = $this->check( run(), 'identity_binding' );

		$this->assertSame( 'warn', $expired['status'], 'an expired approval is unbound again' );
		$this->assertSame( [ 13 ], $expired['detail']['unbound_ids'] );
	}

	public function test_identity_binding_counts_legacy_bindings_without_warning(): void {
		$this->configure_idp_env();
		$this->binding_account( 12 );
		$this->bind_account( 12, '' );

		$check = $this->check( run(), 'identity_binding' );

		$this->assertSame( 'pass', $check['status'] );
		$this->assertSame( 1, $check['detail']['legacy_count'] );
	}

	public function test_identity_binding_first_login_warns_about_unbound_administrators(): void {
		$this->configure_idp_env();
		putenv( 'VIP_SAML_IDENTITY_BINDING=first-login' );
		$this->binding_account( 12 );

		$check = $this->check( run(), 'identity_binding' );

		$this->assertSame( 'warn', $check['status'] );
		$this->assertSame(
			'Identity binding is first-login and 1 administrator-level account(s) are not bound: whoever signs in to one first becomes bound to it. Bind them first with wp vip-sso bind <user> --next-sign-in. IDs: 12.',
			$check['message']
		);
		$this->assertSame( 'first-login', $check['detail']['mode'] );

		$this->bind_account( 12 );

		$this->assertSame( 'pass', $this->check( run(), 'identity_binding' )['status'], 'nothing unbound, nothing to warn about' );
	}

	public function test_identity_binding_off_warns_and_runs_no_query(): void {
		$this->configure_idp_env();
		putenv( 'VIP_SAML_IDENTITY_BINDING=off' );
		$this->binding_account( 12 );

		$check = $this->check( run(), 'identity_binding' );

		$this->assertSame( 'warn', $check['status'] );
		$this->assertSame(
			'Identity binding is off (VIP_SAML_IDENTITY_BINDING): a sign-in whose email matches an account signs in to it whatever identity provider principal it came from. Remove the setting to restore the default, strict.',
			$check['message']
		);
		$this->assertSame( [ 'mode' => 'off' ], $check['detail'] );
		$this->assertSame( [], $GLOBALS['__wp_user_queries'], 'off needs no account list' );
	}

	public function test_identity_binding_reads_the_dashboard_alias(): void {
		$this->configure_idp_env();
		putenv( 'WPVIP_SSO_IDENTITY_BINDING=off' );

		$this->assertSame( 'off', $this->check( run(), 'identity_binding' )['detail']['mode'] );
	}

	public function test_identity_binding_warns_when_the_requested_nameid_is_transient(): void {
		$this->configure_idp_env();
		putenv( 'VIP_SAML_NAMEID_FORMAT=urn:oasis:names:tc:SAML:2.0:nameid-format:transient' );
		$this->binding_account( 12 );
		$this->bind_account( 12 );

		$check = $this->check( run(), 'identity_binding' );

		$this->assertSame( 'warn', $check['status'] );
		$this->assertSame(
			'The service provider requests a transient NameID, which cannot be bound, so administrator-level accounts cannot sign in with SSO. Use a persistent or emailAddress NameID.',
			$check['message']
		);
		$this->assertTrue( $check['detail']['requested_nameid_transient'] );

		$this->binding_account( 13 );
		$both = $this->check( run(), 'identity_binding' );

		$this->assertStringContainsString( 'requests a transient NameID', $both['message'] );
		$this->assertStringContainsString( '1 administrator-level account(s) are not bound', $both['message'], 'both findings are reported' );
	}

	public function test_identity_binding_does_not_mention_a_transient_request_when_off(): void {
		$this->configure_idp_env();
		putenv( 'VIP_SAML_IDENTITY_BINDING=off' );
		putenv( 'VIP_SAML_NAMEID_FORMAT=urn:oasis:names:tc:SAML:2.0:nameid-format:transient' );

		$this->assertStringNotContainsString( 'transient', $this->check( run(), 'identity_binding' )['message'] );
	}

	public function test_identity_binding_applies_strict_to_an_unrecognized_setting_without_logging(): void {
		$this->configure_idp_env();
		$this->capture_error_log();
		putenv( 'VIP_SAML_IDENTITY_BINDING=lenient' );
		$this->binding_account( 12 );

		$check = $this->check( run(), 'identity_binding' );

		$this->assertSame( 'strict', $check['detail']['mode'] );
		$this->assertSame( 'warn', $check['status'] );
		$this->assertSame( '', (string) file_get_contents( (string) ini_get( 'error_log' ) ), 'a read-only check writes no audit line' );
	}

	public function test_identity_binding_truncates_at_the_cap_and_says_so(): void {
		$this->configure_idp_env();

		for ( $id = 1; $id <= 5; $id++ ) {
			$this->binding_account( $id );
		}

		$check = \WPVIP\SSO\Preflight\check_identity_binding( \WPVIP\SSO\Preflight\build_config()['config'], 3 );

		// 0.14.0: every scope reads through Store\role_holders(), which
		// says "more" past its cap and does not count the rest (no FOUND_ROWS()).
		$this->assertSame( 'warn', $check['status'] );
		$this->assertTrue( $check['detail']['truncated'] );
		$this->assertTrue( $check['detail']['more_accounts'] );
		$this->assertSame( 3, $check['detail']['examined'] );
		$this->assertSame( 3, $check['detail']['total_admin_level'], 'the number read: past the cap the count says "more"' );
		$this->assertSame( 3, $check['detail']['unbound_count'] );
		$this->assertStringContainsString( 'More administrator-level accounts may exist on the sites examined than the 3 that were read', $check['message'] );
		$this->assertCount( 1, $GLOBALS['wpdb']->queries );
		$this->assertStringEndsWith( ' LIMIT 4', $GLOBALS['wpdb']->queries[0], 'capped at 3, one more row to see whether more exist' );
	}

	public function test_identity_binding_does_not_pass_a_truncated_list(): void {
		$this->configure_idp_env();

		for ( $id = 1; $id <= 4; $id++ ) {
			$this->binding_account( $id );
			$this->bind_account( $id );
		}

		$check = \WPVIP\SSO\Preflight\check_identity_binding( \WPVIP\SSO\Preflight\build_config()['config'], 2 );

		$this->assertSame( 'warn', $check['status'], 'two bound, two never looked at' );
		$this->assertSame( 0, $check['detail']['unbound_count'] );
	}

	public function test_identity_binding_loads_meta_a_chunk_at_a_time_not_per_account(): void {
		$this->configure_idp_env();

		for ( $id = 1; $id <= 1200; $id++ ) {
			$this->binding_account( $id );
		}

		run();

		$sizes = array_map( fn( $call ) => count( $call[1] ), $GLOBALS['__wp_meta_cache_calls'] );

		$this->assertSame( [ 500, 500, 200 ], $sizes );
		$this->assertSame( 'user', $GLOBALS['__wp_meta_cache_calls'][0][0] );
	}

	public function test_identity_binding_asks_for_administrator_level_roles_only_and_never_scans_users(): void {
		$this->configure_idp_env();
		$GLOBALS['__wp_roles']['site_manager'] = [ 'promote_users' => true, 'read' => true ];
		$this->binding_account( 12, [ 'editor' ] );

		run();

		// 0.14.0: one Store\role_holders() statement on the current site's capabilities row.
		$this->assertSame( [], $GLOBALS['__wp_user_queries'], 'no WP_User_Query on a single site' );
		$roles = array_values( array_filter( $GLOBALS['wpdb']->queries, static fn( $sql ) => str_contains( $sql, 'FORCE INDEX (meta_key)' ) ) );
		$this->assertCount( 1, $roles, 'one role statement on a single site' );
		$statement = $roles[0];
		$this->assertStringContainsString( "IN ('wp_capabilities', 'wp_capabilities'", $statement, 'the current site only, by exact key' );
		$this->assertStringContainsString( 'administrator', $statement );
		$this->assertStringContainsString( 'site_manager', $statement, 'a role with an administrator-level capability is asked for' );
		$this->assertStringNotContainsString( 'editor', $statement, 'a role without one is not' );
		$this->assertSame( 0, $GLOBALS['__wp_get_users_calls'], 'no get_users() call' );
		$this->assertSame( 0, $GLOBALS['__wp_meta_value_scans'] ?? 0, 'no scan by meta value' );
	}

	public function test_identity_binding_does_not_list_every_user_when_no_role_is_administrator_level(): void {
		$this->configure_idp_env();
		$GLOBALS['__wp_roles'] = [ 'subscriber' => [ 'read' => true ] ];
		$this->binding_account( 12, [ 'subscriber' ] );

		$check = $this->check( run(), 'identity_binding' );

		$this->assertSame( [], $GLOBALS['__wp_user_queries'], 'an empty role list is not sent: WP_User_Query would drop the filter' );
		$this->assertSame( 'pass', $check['status'] );
		$this->assertSame( 0, $check['detail']['total_admin_level'] );
	}

	public function test_identity_binding_includes_super_admins_on_multisite(): void {
		$this->configure_idp_env();
		$GLOBALS['__wp_is_multisite'] = true;
		$this->binding_account( 12 );
		$this->binding_account( 13, [] );
		$this->binding_account( 14, [ 'subscriber' ] );
		grant_super_admin( 13 );
		grant_super_admin( 12 );
		$this->bind_account( 12 );

		$check = $this->check( run(), 'identity_binding' );

		$this->assertSame( 'warn', $check['status'] );
		$this->assertSame( [ 13 ], $check['detail']['unbound_ids'], 'the Super Admin with no role here is listed once; the one who is also an administrator is bound' );
		$this->assertSame( 2, $check['detail']['total_admin_level'] );
		$this->assertCount( 1, array_filter( $GLOBALS['wpdb']->queries, static fn( $sql ) => str_contains( $sql, 'FORCE INDEX (meta_key)' ) ), 'one role statement' );
		$this->assertCount( 1, $GLOBALS['__wp_user_queries'], 'and one Super Admin query' );
	}

	public function test_identity_binding_fails_alone_when_the_query_throws(): void {
		$this->configure_idp_env();
		// The census's WP_User_Query is the Super Admin read (0.14.0): a multisite with one.
		$GLOBALS['__wp_is_multisite'] = true;
		$this->binding_account( 13, [] );
		grant_super_admin( 13 );
		$GLOBALS['__wp_user_query_throws'] = true;

		$report = run();
		$check  = $this->check( $report, 'identity_binding' );

		$this->assertSame( 'fail', $check['status'] );
		$this->assertSame( self::GUARD_MESSAGE, $check['message'] );
		$this->assertSame( CHECK_IDS, array_column( $report['checks'], 'id' ), 'every other check still reports' );
		$this->assertFalse( $report['ready'] );
		$this->assertStringNotContainsString( 'query failed', json_encode( $report ), 'the throwable\'s message is not printed' );
	}

	public function test_identity_binding_is_last_of_the_config_checks_and_skips_without_a_config(): void {
		$this->assertSame( 'identity_binding', CHECK_IDS[ count( CHECK_IDS ) - 3 ], 'only replay_store and back_channel_logout follow it' );
		$this->assertSame( 'dashboard_sync_removed', CHECK_IDS[ count( CHECK_IDS ) - 4 ], 'existing checks keep their order' );

		$check = $this->check( run(), 'identity_binding' );

		$this->assertSame( [ 'id' => 'identity_binding', 'status' => 'skip', 'message' => 'No SSO configuration to check.' ], $check );
		$this->assertSame( [], $GLOBALS['__wp_user_queries'], 'skipped before any query' );
	}

	public function test_identity_binding_writes_nothing_and_prints_no_identity_data(): void {
		$this->configure_idp_env();
		$this->capture_error_log();
		putenv( 'VIP_SAML_IDENTITY_BINDING=first-login' );
		$this->binding_account( 12, [ 'administrator' ], 'sentinel_login' );
		$GLOBALS['__wp_users']['person12@corp.example']->user_email = 'sentinel.person@sentinel-corp.example';
		$this->binding_account( 13 );
		$this->bind_account( 13 );
		$meta_before = $GLOBALS['__wp_user_meta'];
		$GLOBALS['__wp_write_calls'] = [];

		$report = run();
		$out    = json_encode( $report ) . json_encode( \WPVIP\SSO\Preflight\table_rows( $report ) );

		$this->assertSame( [], $GLOBALS['__wp_write_calls'], 'read only' );
		$this->assertSame( $meta_before, $GLOBALS['__wp_user_meta'] );
		$this->assertSame( '', (string) file_get_contents( (string) ini_get( 'error_log' ) ), 'and no audit line, even in a relaxed mode' );

		foreach ( [ 'sentinel', 'corp.example', hash( 'sha256', self::NAMEID_EMAIL . '|person13' ) ] as $needle ) {
			$this->assertStringNotContainsString( $needle, $out );
		}
	}

	// --- secrets --------------------------------------------------------

	public function test_no_secret_typed_setting_appears_in_the_output(): void {
		$sentinel = 'SEKRET-SENTINEL-7c1e-do-not-print';
		$manifest = json_decode( (string) file_get_contents( dirname( __DIR__ ) . '/integration.json' ), true );
		$secrets  = [];

		foreach ( $manifest['config']['keys'] as $key ) {
			if ( ! empty( $key['secret'] ) && ! empty( $key['constant'] ) ) {
				$secrets[] = $key['constant'];
				putenv( $key['constant'] . '=' . $sentinel );
			}
		}

		$this->assertContains( 'VIP_SAML_SP_KEY', $secrets );
		$this->assertNotContains( 'VIP_SAML_DASHBOARD_TOKEN', $secrets, 'the removed sync token is no longer a setting' );

		$this->configure_idp_env();

		$json = (string) json_encode( run(), JSON_UNESCAPED_SLASHES );

		$this->assertStringNotContainsString( $sentinel, $json );
		$this->assertStringNotContainsString( 'SEKRET', $json );
	}

	public function test_no_key_or_certificate_body_appears_in_the_output(): void {
		$idp     = self::pair( 365, 'idp' );
		$idp_new = self::pair( 20, 'idp-new' );
		$sp      = self::pair( 365, 'sp' );
		$this->configure_idp_env( $idp['cert'] );
		putenv( 'VIP_SAML_IDP_CERT_NEW=' . $idp_new['cert'] );
		putenv( 'VIP_SAML_SP_CERT=' . $sp['cert'] );
		putenv( 'VIP_SAML_SP_KEY=' . $sp['key'] );

		$json = (string) json_encode( run(), JSON_UNESCAPED_SLASHES );

		// Any 40-character run of a body would be a leak; check several.
		foreach ( [ $idp['cert'], $idp_new['cert'], $sp['cert'], $sp['key'] ] as $body ) {
			foreach ( [ 40, 200, strlen( $body ) - 80 ] as $offset ) {
				$this->assertStringNotContainsString( substr( $body, $offset, 40 ), $json );
			}
		}

		// Certificate metadata is not secret, and is there.
		$this->assertStringContainsString( 'CN=idp', $json );
		$this->assertStringContainsString( 'CN=sp', $json );
	}

	// --- read-only ------------------------------------------------------

	/**
	 * Every shape of site a preflight can meet: healthy with every optional
	 * feature on, kill switch, nothing configured, upstream WP_Error, broken
	 * keypair, multisite subsite.
	 */
	public function scenarios(): array {
		return [
			'healthy, every feature on' => [ 'healthy' ],
			'kill switch'               => [ 'kill' ],
			'nothing configured'        => [ 'empty' ],
			'upstream WP_Error'         => [ 'wp_error' ],
			'half a keypair'            => [ 'half_keypair' ],
			'network subsite'           => [ 'subsite' ],
		];
	}

	/**
	 * @dataProvider scenarios
	 */
	public function test_preflight_writes_nothing_and_makes_no_request( string $scenario ): void {
		$pair = self::long_pair();

		switch ( $scenario ) {
			case 'healthy':
				$this->configure_idp_env();
				putenv( 'VIP_SAML_SP_CERT=' . $pair['cert'] );
				putenv( 'VIP_SAML_SP_KEY=' . $pair['key'] );
				putenv( 'VIP_SAML_FORCE=true' );
				putenv( 'VIP_SAML_ROLE_MAP={"CMS-Editors":"editor","CMS-Admins":"administrator"}' );
				break;
			case 'kill':
				$this->configure_idp_env();
				putenv( 'VIP_SAML_KILL_SWITCH=true' );
				break;
			case 'wp_error':
				$GLOBALS['__upstream_config'] = new WP_Error( 'invalid-idp-metadata', 'Invalid IdP XML metadata' );
				break;
			case 'half_keypair':
				$this->configure_idp_env();
				putenv( 'VIP_SAML_SP_CERT=' . $pair['cert'] );
				break;
			case 'subsite':
				$GLOBALS['__wp_is_multisite'] = true;
				$GLOBALS['__wp_current_blog'] = 2;
				$GLOBALS['__wp_sites']        = range( 1, 50 );
				add_filter( 'wpsimplesaml_network_activated', '__return_true' );
				$this->configure_idp_env();
				break;
		}

		$options      = $GLOBALS['__wp_options'];
		$site_options = $GLOBALS['__wp_site_options'];
		$cron         = $GLOBALS['__wp_cron'];
		$user_meta    = $GLOBALS['__wp_user_meta'];

		run();

		$this->assertSame( [], $GLOBALS['__wp_write_calls'], 'no option, transient, user meta, cron, or HTTP call' );
		$this->assertSame( [], $GLOBALS['__wp_http_requests'], 'no request leaves the site' );
		$this->assertSame( $options, $GLOBALS['__wp_options'] );
		$this->assertSame( $site_options, $GLOBALS['__wp_site_options'] );
		$this->assertSame( $cron, $GLOBALS['__wp_cron'] );
		$this->assertSame( $user_meta, $GLOBALS['__wp_user_meta'] );
		$this->assertSame( 0, $GLOBALS['__wp_switch_count'], 'no per-site loop' );
		$this->assertSame( 0, $GLOBALS['__wp_get_users_calls'], 'no user query' );
	}

	/**
	 * Performance NFR as restated for QA-003-2: the cost of a run is
	 * constant as sites and users grow, nothing switches to a site other
	 * than the main site, and a single site switches nowhere. A network main
	 * site looks itself up through Config\sp_home_url() the same way a
	 * subsite does (that function is out of this ticket's scope); preflight
	 * adds one lookup of its own however many sites exist.
	 * Cost here is what the shims can see: get_home_url( id ) calls (each a
	 * core switch_to_blog() and restore), switch_to_blog() calls, option
	 * reads, and user queries. The e2e NFR test measures real queries.
	 */
	public function test_preflight_cost_is_constant_as_sites_and_users_grow(): void {
		$cost = [];

		foreach ( [ 'single site', 'network main site', 'network subsite' ] as $where ) {
			foreach ( [ 2, 10, 5000 ] as $n ) {
				$this->clear_env();
				$this->configure_idp_env();
				$GLOBALS['__wp_filters']      = [];
				$GLOBALS['__wp_is_multisite'] = 'single site' !== $where;
				$GLOBALS['__wp_current_blog'] = 'network subsite' === $where ? 2 : 1;
				$GLOBALS['__wp_sites']        = range( 1, $n );
				$GLOBALS['__wp_users']        = [];

				for ( $i = 1; $i <= $n; $i++ ) {
					$GLOBALS['__wp_users'][ "user{$i}@example.com" ] = new WP_User( $i, "user{$i}@example.com" );
					$GLOBALS['__wp_blogs_of_user'][ $i ]          = array_fill_keys( range( 1, min( $n, 3 ) ), true );
				}

				add_filter( 'wpsimplesaml_config', fn() => [], 10 );
				add_filter( 'wpsimplesaml_config', 'WPVIP\\SSO\\Config\\finalize', 20 );
				add_filter( 'wpsimplesaml_force', 'WPVIP\\SSO\\Security\\force_sso', 20 );
				add_filter( 'wpsimplesaml_network_activated', 'WPVIP\\SSO\\network_mode', 10 );

				$GLOBALS['__wp_get_home_url_calls'] = [];
				$GLOBALS['__wp_switch_count']       = 0;
				$GLOBALS['__wp_option_reads']       = 0;
				$GLOBALS['__wp_get_users_calls']    = 0;
				\WPVIP\SSO\Config\slo_own_keys( true ); // each size is a fresh request
				\WPVIP\SSO\Idps\reset_request_state(); // the registry's memo too, or the 2nd size skips its reads (V-04b)

				$report = run();

				$this->assertSame( 'pass', $this->check( $report, 'sp_endpoints' )['status'], "{$where}, {$n}" );
				$this->assertSame( [], array_values( array_diff( array_unique( array_map( 'intval', $GLOBALS['__wp_get_home_url_calls'] ) ), [ get_main_site_id() ] ) ), "{$where}, {$n}: no switch to a site other than the main site" );

				$cost[ $where ][ $n ] = [
					'home_url_switches' => count( $GLOBALS['__wp_get_home_url_calls'] ),
					'switch_to_blog'    => $GLOBALS['__wp_switch_count'],
					'option_reads'      => $GLOBALS['__wp_option_reads'],
					'user_queries'      => $GLOBALS['__wp_get_users_calls'],
				];
			}

			$this->assertSame( $cost[ $where ][2], $cost[ $where ][10], "{$where}: 2 vs 10 sites and users" );
			$this->assertSame( $cost[ $where ][2], $cost[ $where ][5000], "{$where}: 2 vs 5,000 sites and users" );
			$this->assertSame( 0, $cost[ $where ][2]['switch_to_blog'], "{$where}: no per-site loop" );
			$this->assertSame( 0, $cost[ $where ][2]['user_queries'], "{$where}: no user query" );
		}

		$this->assertSame( 0, $cost['single site'][2]['home_url_switches'], 'single site: no switch' );
		$this->assertGreaterThan( 0, $cost['network subsite'][2]['home_url_switches'], 'guards the guard: a subsite does look up the main site' );
		$this->assertSame( $cost['network subsite'][2], $cost['network main site'][2], 'main site: same cost as a subsite, every lookup to the main site' );
	}

	/**
	 * (verify 0.8.0 V-05): a network-mode run primes the
	 * network options it reads with one call, and a single site or a
	 * per-site run does not prime.
	 */
	public function test_network_mode_run_primes_its_network_options_once(): void {
		foreach ( [ 'single site' => false, 'network main site' => true ] as $where => $network ) {
			$this->clear_env();
			$this->configure_idp_env();
			$GLOBALS['__wp_filters']             = [];
			$GLOBALS['__wp_is_multisite']        = $network;
			$GLOBALS['__wp_current_blog']        = 1;
			$GLOBALS['__wp_prime_network_calls'] = [];

			add_filter( 'wpsimplesaml_config', fn() => [], 10 );
			add_filter( 'wpsimplesaml_config', 'WPVIP\\SSO\\Config\\finalize', 20 );
			add_filter( 'wpsimplesaml_network_activated', 'WPVIP\\SSO\\network_mode', 10 );

			run();

			if ( ! $network ) {
				$this->assertSame( [], $GLOBALS['__wp_prime_network_calls'], "{$where}: nothing to prime" );
				continue;
			}

			$this->assertCount( 1, $GLOBALS['__wp_prime_network_calls'], "{$where}: primed once" );
			$this->assertNull( $GLOBALS['__wp_prime_network_calls'][0][0], "{$where}: current network" );
			$this->assertSame( \WPVIP\SSO\Preflight\network_options_to_prime(), $GLOBALS['__wp_prime_network_calls'][0][1] );
			$this->assertSame( \WPVIP\SSO\Preflight\NETWORK_OPTIONS_READ, array_slice( $GLOBALS['__wp_prime_network_calls'][0][1], 0, count( \WPVIP\SSO\Preflight\NETWORK_OPTIONS_READ ) ), 'the preflight list first' );
			$this->assertNotContains( 'vip_simple_saml_dashboard_roles', $GLOBALS['__wp_prime_network_calls'][0][1], 'the removed role index is not read' );
			$this->assertContains( 'sso_sp_base', $GLOBALS['__wp_prime_network_calls'][0][1] );
		}
	}

	// --- output stability -----------------------------

	/** Fixed clock for the golden report: the certificate's dates and day counts never move. */
	private const GOLDEN_NOW = 1790900000;

	/**
	 * A healthy site, built only from fixed inputs: a committed public
	 * certificate, a fixed clock, a role map, and single logout. No private key is committed, so sp_keypair skips.
	 */
	private function golden_report(): array {
		$pem  = (string) file_get_contents( __DIR__ . '/fixtures/preflight/healthy-idp-cert.pem' );
		$body = implode( '', array_filter( explode( "\n", $pem ), fn( $l ) => '' !== $l && false === strpos( $l, '-----' ) ) );

		$this->configure_idp_env( $body );
		putenv( 'VIP_SAML_ROLE_MAP=' . json_encode( [ 'staff' => 'editor', 'writers' => [ 'author', 'subscriber' ] ] ) );

		$report = run( [ 'now' => self::GOLDEN_NOW ] );

		// The version moves with every release; nothing else may.
		$report['plugin_version'] = 'VERSION';

		return [
			'report' => $report,
			'table'  => \WPVIP\SSO\Preflight\table_rows( $report ),
		];
	}

	/**
	 * Expected Output 8: on a healthy configuration the JSON report and the
	 * table rows are byte-identical to the ones captured at 7e05ba2, before
	 * the guard, the text helper, the import, and the untrailingslashit()
	 * refactors. The fixture was written by this same function at that
	 * commit.
	 */
	public function test_a_healthy_report_is_byte_identical_to_the_one_before_the_refactors(): void {
		$golden = $this->golden_report();

		// Added idps, idp_credentials and idp_roles (0.18.0, multiple identity
		// providers). With no additional identity provider each is a skipped
		// row; take them out, with the skips they added to the summary, so the
		// rest of the report is still held to the 7e05ba2 bytes.
		foreach ( [ 'idps', 'idp_credentials', 'idp_roles' ] as $idp_check ) {
			$taken = $this->take_check( $golden, $idp_check );
			$this->assertSame( 'skip', $taken['check']['status'], "{$idp_check} skips on a single-IdP site" );
		}

		// Added crypto_posture after the fixture was captured
		// (Chris's ruling, option a): take it out, with the pass it added to
		// the summary, so the other fourteen checks are still held to the
		// pre-refactor bytes. It gets its own assertions below.
		$crypto = $this->take_check( $golden, 'crypto_posture' );

		// Added jetpack_connection the same way, after jetpack_sso.
		$connection = $this->take_check( $golden, 'jetpack_connection' );

		// Added jetpack_sso the same way.
		$jetpack = $this->take_check( $golden, 'jetpack_sso' );

		// Added back_channel_logout the same way, at the end.
		$back_channel = $this->take_check( $golden, 'back_channel_logout' );

		// Added replay_store the same way, after identity_binding.
		$replay = $this->take_check( $golden, 'replay_store' );

		// Added identity_binding the same way, at the end.
		$identity = $this->take_check( $golden, 'identity_binding' );

		// Dropped the trailing slash from the ACS URL the env
		// builder advertises and preflight expects. Assert the new form here,
		// then hold the rest of the report to the 7e05ba2 bytes by putting
		// back the form that commit printed in these two fields only.
		$sp_index = array_search( 'sp_endpoints', array_column( $golden['report']['checks'], 'id' ), true );
		$this->assertIsInt( $sp_index, 'sp_endpoints is in the report' );
		$this->assertSame( 'https://example.com/sso/verify', $golden['report']['checks'][ $sp_index ]['detail']['acs_url'] );
		$this->assertSame( 'https://example.com/sso/verify', $golden['report']['checks'][ $sp_index ]['detail']['expected_acs_url'] );
		$golden['report']['checks'][ $sp_index ]['detail']['acs_url']          = 'https://example.com/sso/verify/';
		$golden['report']['checks'][ $sp_index ]['detail']['expected_acs_url'] = 'https://example.com/sso/verify/';

		// Dropped the trailing slash from the metadata URL the same way.
		$this->assertSame( 'https://example.com/sso/metadata', $golden['report']['checks'][ $sp_index ]['detail']['metadata_url'] );
		$golden['report']['checks'][ $sp_index ]['detail']['metadata_url'] = 'https://example.com/sso/metadata/';

		// Made `covering` the default signature mode, which
		// changes this check's message and adds two detail keys. Assert the
		// new form, then hold the rest of the report to the 7e05ba2 bytes by
		// putting back the form that commit printed for this one check.
		$policy_index = array_search( 'signature_policy', array_column( $golden['report']['checks'], 'id' ), true );
		$this->assertIsInt( $policy_index, 'signature_policy is in the report' );
		$policy = $golden['report']['checks'][ $policy_index ];
		$this->assertSame( 'pass', $policy['status'] );
		$this->assertStringStartsWith( 'Signature mode is covering', $policy['message'] );
		$this->assertFalse( $policy['detail']['want_assertions_signed'] );
		$this->assertSame( 'covering', $policy['detail']['signature_mode'] );
		$this->assertTrue( $policy['detail']['signature_floor'] );
		$this->assertSame( 'default', $policy['detail']['source'] );

		$golden['report']['checks'][ $policy_index ] = [
			'id'      => 'signature_policy',
			'status'  => 'pass',
			'message' => 'Signed assertions are required (wantAssertionsSigned is true) and strict mode is on.',
			'detail'  => [
				'want_assertions_signed' => true,
				'want_messages_signed'   => false,
				'source'                 => 'default',
				'strict'                 => true,
				'debug'                  => false,
			],
		];
		$golden['table'][ $policy_index ]['message'] = 'Signed assertions are required (wantAssertionsSigned is true) and strict mode is on.';

		// Added the request the site sends (NameIDPolicy Format, authentication context, and their
		// sources) to the sp_endpoints detail. Assert the defaults here, then take the keys out so the rest of the
		// report is still held to the 7e05ba2 bytes.
		$detail = $golden['report']['checks'][ $sp_index ]['detail'];
		$this->assertSame( 'urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified', $detail['nameid_policy_format'] );
		$this->assertSame( 'default', $detail['nameid_format_source'] );
		$this->assertSame( 'none', $detail['requested_authn_context'] );
		$this->assertSame( 'default', $detail['requested_authn_context_source'] );
		unset(
			$golden['report']['checks'][ $sp_index ]['detail']['nameid_policy_format'],
			$golden['report']['checks'][ $sp_index ]['detail']['nameid_format_source'],
			$golden['report']['checks'][ $sp_index ]['detail']['requested_authn_context'],
			$golden['report']['checks'][ $sp_index ]['detail']['requested_authn_context_source']
		);

		// With no SP keypair set, sp_keypair now says the
		// managed encryption keypair is made on the first SP metadata request,
		// and reports its source. Assert the new form, then put back the
		// message 7e05ba2 printed and drop the detail.
		$key_index = array_search( 'sp_keypair', array_column( $golden['report']['checks'], 'id' ), true );
		$this->assertIsInt( $key_index, 'sp_keypair is in the report' );
		$key_check = $golden['report']['checks'][ $key_index ];
		$this->assertSame( 'skip', $key_check['status'] );
		$this->assertStringStartsWith( 'No SP certificate and key are set. VIP SSO makes an encryption keypair the first time the SP metadata is requested', $key_check['message'] );
		// The managed signing keypair is reported beside it.
		$this->assertSame( [ 'sp_key' => [ 'source' => 'none' ], 'sp_signing_key' => [ 'source' => 'none' ] ], $key_check['detail'] );
		$golden['report']['checks'][ $key_index ] = [
			'id'      => 'sp_keypair',
			'status'  => 'skip',
			'message' => 'No SP certificate and key are set, so sign-in requests are not signed and assertions cannot be encrypted.',
		];
		$golden['table'][ $key_index ]['message'] = 'No SP certificate and key are set, so sign-in requests are not signed and assertions cannot be encrypted.';

		// Added idp_profile to the config check's detail (hints
		// only; the check's status and message are unchanged). The fixture's
		// IdP matches no known profile. Assert it, then take it out.
		$config_index = array_search( 'config', array_column( $golden['report']['checks'], 'id' ), true );
		$this->assertIsInt( $config_index, 'config is in the report' );
		$profile = $golden['report']['checks'][ $config_index ]['detail']['idp_profile'];
		$this->assertSame( 'generic', $profile['idp'] );
		$this->assertSame( '', $profile['class'] );
		$this->assertSame( '', $profile['matched_on'] );
		$this->assertNotEmpty( $profile['needs'] );
		$this->assertSame( [], $profile['notes'] );
		unset( $golden['report']['checks'][ $config_index ]['detail']['idp_profile'] );

		// Added the opt-in two-factor step's detail to the two_factor check
		// (0.17.0): the message and status are the 0.16.0 ones with the option
		// off. Assert the new keys, then take them out so the rest of the
		// report is still held to the 7e05ba2 bytes. This is a deliberate
		// change to the check, not to the fixture file.
		$tf_index = array_search( 'two_factor', array_column( $golden['report']['checks'], 'id' ), true );
		$this->assertIsInt( $tf_index, 'two_factor is in the report' );
		$tf = $golden['report']['checks'][ $tf_index ]['detail'];
		$this->assertFalse( $tf['require_2fa'] );
		$this->assertSame( 'all', $tf['scope'] );
		$this->assertSame( 'refuse', $tf['unenrolled'] );
		$this->assertArrayHasKey( 'two_factor_api', $tf );
		$this->assertSame( [], $tf['site_filters'] );
		unset(
			$golden['report']['checks'][ $tf_index ]['detail']['require_2fa'],
			$golden['report']['checks'][ $tf_index ]['detail']['scope'],
			$golden['report']['checks'][ $tf_index ]['detail']['unenrolled'],
			$golden['report']['checks'][ $tf_index ]['detail']['two_factor_api'],
			$golden['report']['checks'][ $tf_index ]['detail']['missing_api'],
			$golden['report']['checks'][ $tf_index ]['detail']['site_filters']
		);

		$actual = (string) json_encode( $golden, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES ) . "\n";

		$this->assertSame( (string) file_get_contents( __DIR__ . '/fixtures/preflight/healthy-report-7e05ba2.json' ), $actual );

		$this->assertSame( 'pass', $crypto['check']['status'] );
		$this->assertSame( 'Signature and digest algorithms are SHA-256 or stronger.', $crypto['check']['message'] );
		$this->assertSame( [
			'signature_algorithm'          => 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256',
			'digest_algorithm'             => 'http://www.w3.org/2001/04/xmlenc#sha256',
			'want_assertions_encrypted'    => false,
			'want_name_id_encrypted'       => false,
			'require_aes_gcm'              => false,
			'reject_unsolicited_responses' => false,
			'reject_unsolicited_sign_in'   => false,
			'allow_missing_audience'       => false,
			// (E1) added the CBC escape hatch after it.
			'allow_unauthenticated_cbc'    => false,
			'idp_trust'                    => 'certificate',
			// Added the inbound floor at the end.
			'inbound_algorithm_floor'      => 'sha256',
		], $crypto['check']['detail'] );
		$this->assertSame( [ 'id' => 'crypto_posture', 'status' => 'pass', 'message' => 'Signature and digest algorithms are SHA-256 or stronger.' ], $crypto['row'] );
		$this->assertSame( 'signature_policy', $golden['report']['checks'][ $crypto['index'] - 1 ]['id'], 'placed directly after signature_policy' );

		$this->assertSame( [ 'id' => 'jetpack_sso', 'status' => 'pass', 'message' => 'Jetpack Log in with WordPress.com is not active.', 'detail' => [ 'module_active' => false ] ], $jetpack['check'] );
		$this->assertSame( 'force_sso', $golden['report']['checks'][ $jetpack['index'] - 1 ]['id'], 'placed directly after force_sso' );

		$this->assertSame( [ 'id' => 'jetpack_connection', 'status' => 'pass', 'message' => 'Jetpack is not active or not connected to WordPress.com.', 'detail' => [ 'reason' => 'jetpack_inactive' ] ], $connection['check'] );
		$this->assertSame( [ 'id' => 'jetpack_connection', 'status' => 'pass', 'message' => 'Jetpack is not active or not connected to WordPress.com.' ], $connection['row'] );
		$this->assertSame( $jetpack['index'] + 1, $connection['index'], 'placed directly after jetpack_sso' );

		$this->assertSame( 'pass', $identity['check']['status'] );
		$this->assertSame( 'There are no administrator-level accounts to bind.', $identity['check']['message'] );
		$this->assertSame( 'strict', $identity['check']['detail']['mode'] );
		$this->assertSame( [ 'id' => 'identity_binding', 'status' => 'pass', 'message' => 'There are no administrator-level accounts to bind.' ], $identity['row'] );
		$this->assertSame( 'dashboard_sync_removed', $golden['report']['checks'][ $identity['index'] - 1 ]['id'], 'placed directly after dashboard_sync_removed' );
		$this->assertSame( count( $golden['report']['checks'] ), $identity['index'], 'and last' );

		// (0.11.0) rewrote it: the claim tables are installed (the stand-in's default), and the table is empty.
		$this->assertSame( [ 'id' => 'replay_store', 'status' => 'pass', 'message' => 'Replay protection is on: the replay and NameID claim tables are installed.', 'detail' => [ 'installed' => true, 'oldest_expires_at' => null, 'reason' => '' ] ], $replay['check'] );
		$this->assertSame( [ 'id' => 'replay_store', 'status' => 'pass', 'message' => 'Replay protection is on: the replay and NameID claim tables are installed.' ], $replay['row'] );
		$this->assertSame( $identity['index'] + 1, $replay['index'], 'placed directly after identity_binding' );

		$this->assertSame( 'back_channel_logout', $back_channel['check']['id'] );
		$this->assertSame( 'pass', $back_channel['check']['status'] );
		$this->assertSame( [ 'enabled' => false, 'reason' => 'settings_only', 'source' => '' ], $back_channel['check']['detail'] );
		$this->assertSame( $replay['index'] + 1, $back_channel['index'], 'placed directly after replay_store' );
	}

	/**
	 * Remove one check from a golden_report() result: from the checks, the
	 * table rows, and the summary count for its status.
	 *
	 * @return array { check: array, row: array, index: int }
	 */
	private function take_check( array &$golden, string $id ): array {
		$index = array_search( $id, array_column( $golden['report']['checks'], 'id' ), true );
		$this->assertIsInt( $index, "{$id} is in the report" );

		$check = $golden['report']['checks'][ $index ];
		$row   = $golden['table'][ $index ];

		array_splice( $golden['report']['checks'], $index, 1 );
		array_splice( $golden['table'], $index, 1 );
		$golden['report']['summary'][ $check['status'] ]--;

		return [ 'check' => $check, 'row' => $row, 'index' => $index ];
	}

	// --- robustness ----------------------------------

	private const GUARD_MESSAGE = 'This check could not run: it stopped with an error. The usual cause is a custom vip_simple_saml_settings, wpsimplesaml_config, or other SSO filter that sets a value of an unexpected type or throws; review that code. If there is none, report this to VIP Support.';

	private static function not_text( string $field ): string {
		return $field . ' in the final SAML settings is not a text value, usually set by a vip_simple_saml_settings filter.';
	}

	/** Set one dotted path in the final settings, through the filter customers use. */
	private function set_final_setting( string $path, $value ): void {
		add_filter( 'vip_simple_saml_settings', function ( $config ) use ( $path, $value ) {
			$ref = &$config;

			foreach ( explode( '.', $path ) as $key ) {
				$ref = &$ref[ $key ];
			}

			$ref = $value;

			return $config;
		} );
	}

	/**
	 * Expected Output 1 (SEC-5): an object as the ACS URL used to throw from
	 * a (string) cast and kill the whole command with exit 255.
	 */
	public function test_an_object_acs_url_fails_sp_endpoints_and_every_other_check_still_runs(): void {
		$this->configure_idp_env();
		$this->set_final_setting( 'sp.assertionConsumerService.url', new \stdClass() );

		$report = run();
		$json   = json_encode( $report, JSON_UNESCAPED_SLASHES );
		$sp     = $this->check( $report, 'sp_endpoints' );

		$this->assertNotFalse( $json );
		$this->assertSame( CHECK_IDS, array_column( json_decode( $json, true )['checks'], 'id' ) );
		$this->assertFalse( $report['ready'], 'the CLI exits 1, not 255' );
		$this->assertSame( 'fail', $sp['status'] );
		$this->assertSame( 'The ACS URL in the final SAML settings is not a text value, usually set by a vip_simple_saml_settings filter.', $sp['message'] );

		foreach ( $report['checks'] as $check ) {
			$this->assertNotSame( self::GUARD_MESSAGE, $check['message'], $check['id'] . ' ran to completion' );
		}

		foreach ( [ 'kill_switch', 'config_sources', 'idp_certificate', 'idp_endpoints', 'role_map', 'force_sso', 'vip_support', 'two_factor' ] as $id ) {
			$this->assertSame( 'pass', $this->check( $report, $id )['status'], $id );
		}
	}

	/**
	 * Expected Output 2: an array where text belongs raises no "Array to
	 * string conversion" warning (PHPUnit turns one into an exception, which
	 * the guard would report with its own message instead) and fails only
	 * its own check, naming the field.
	 *
	 * @dataProvider provide_non_text_fields
	 */
	public function test_a_non_text_value_in_a_config_field_fails_its_check_naming_the_field( string $path, string $id, string $field, $value ): void {
		$this->configure_idp_env();
		$this->set_final_setting( $path, $value );

		$report = run();
		$check  = $this->check( $report, $id );

		$this->assertSame( CHECK_IDS, array_column( $report['checks'], 'id' ) );
		$this->assertSame( 'fail', $check['status'] );
		$this->assertStringContainsString( self::not_text( $field ), $check['message'] );
		$this->assertNotFalse( json_encode( $report ) );

		foreach ( $report['checks'] as $one ) {
			$this->assertNotSame( self::GUARD_MESSAGE, $one['message'], $one['id'] );
		}
	}

	public static function provide_non_text_fields(): array {
		return [
			'IdP SLO URL array'   => [ 'idp.singleLogoutService.url', 'idp_endpoints', 'The IdP single logout URL', [ 'https://idp.example.gov/slo' ] ],
			'SP cert array'       => [ 'sp.x509cert', 'sp_keypair', 'The SP certificate', [ 'MIIB' ] ],
			'SP key array'        => [ 'sp.privateKey', 'sp_keypair', 'The SP private key', [ 'MIIE' ] ],
			'IdP SSO URL array'   => [ 'idp.singleSignOnService.url', 'idp_endpoints', 'The IdP single sign-on URL', [ 'https://idp.example.gov/sso' ] ],
			'ACS URL array'       => [ 'sp.assertionConsumerService.url', 'sp_endpoints', 'The ACS URL', [ 'https://example.com/sso/verify/' ] ],
			'SP entity ID object' => [ 'sp.entityId', 'sp_endpoints', 'The SP entity ID', new \stdClass() ],
			'SP entity ID bool'   => [ 'sp.entityId', 'config', 'The SP entity ID', true ],
			'IdP entity ID array' => [ 'idp.entityId', 'config', 'The IdP entity ID', [ 'x' ] ],
			'SP cert object'      => [ 'sp.x509cert', 'sp_keypair', 'The SP certificate', new \ArrayObject() ],
		];
	}

	public function test_the_exact_message_for_each_field_expected_output_2_names(): void {
		$this->configure_idp_env();
		$this->set_final_setting( 'idp.singleLogoutService.url', [ 'x' ] );
		$this->set_final_setting( 'sp.x509cert', [ 'x' ] );
		$this->set_final_setting( 'sp.privateKey', [ 'y' ] );

		$report = run();

		$this->assertSame( self::not_text( 'The IdP single logout URL' ), $this->check( $report, 'idp_endpoints' )['message'] );
		$this->assertSame( self::not_text( 'The SP certificate' ) . ' ' . self::not_text( 'The SP private key' ), $this->check( $report, 'sp_keypair' )['message'] );
	}

	public function test_config_text_reads_strings_and_numbers_and_refuses_the_rest(): void {
		$text = 'WPVIP\\SSO\\Preflight\\config_text';

		$this->assertSame( 'a', $text( 'a' ) );
		$this->assertSame( '', $text( '' ) );
		$this->assertSame( '42', $text( 42 ) );
		$this->assertSame( '1.5', $text( 1.5 ) );
		$this->assertSame( '', $text( null ) );

		foreach ( [ [], [ 'a' ], new \stdClass(), true, false ] as $n => $value ) {
			$this->assertNull( $text( $value ), (string) $n );
		}
	}

	/**
	 * Expected Output 3: whatever a check throws, it fails alone, naming the
	 * class and never the message (which may quote a secret).
	 *
	 * @dataProvider provide_throwables
	 */
	public function test_a_check_that_throws_fails_alone_with_the_class_name_only( \Throwable $throwable, string $class ): void {
		$this->configure_idp_env();
		add_filter( 'wpsimplesaml_force', function () use ( $throwable ) {
			throw $throwable;
		}, 30 );

		$report = run();
		$check  = $this->check( $report, 'force_sso' );
		$json   = (string) json_encode( $report, JSON_UNESCAPED_SLASHES );
		$table  = (string) json_encode( \WPVIP\SSO\Preflight\table_rows( $report ) );

		$this->assertSame( CHECK_IDS, array_column( $report['checks'], 'id' ) );
		$this->assertSame( 'fail', $check['status'] );
		$this->assertSame( self::GUARD_MESSAGE, $check['message'] );
		$this->assertSame( [ 'error_class' => $class ], $check['detail'] );
		$this->assertFalse( $report['ready'] );
		$this->assertStringNotContainsString( 's3cret-sentinel', $json . $table );
		$this->assertStringNotContainsString( __FILE__, $json, 'an anonymous class name carries its file path' );
		$this->assertStringNotContainsString( '\u0000', $json );

		foreach ( $report['checks'] as $one ) {
			if ( 'force_sso' !== $one['id'] ) {
				$this->assertNotSame( self::GUARD_MESSAGE, $one['message'], $one['id'] . ' still ran' );
			}
		}

		$this->assertSame( 'pass', $this->check( $report, 'vip_support' )['status'], 'the check after it ran' );
	}

	public static function provide_throwables(): array {
		return [
			'exception'       => [ new \RuntimeException( 's3cret-sentinel' ), 'RuntimeException' ],
			'error'           => [ new \TypeError( 's3cret-sentinel' ), 'TypeError' ],
			'anonymous class' => [ new class( 's3cret-sentinel' ) extends \RuntimeException {}, 'RuntimeException@anonymous' ],
		];
	}

	public function test_a_role_lookup_that_throws_fails_only_role_map(): void {
		$this->configure_idp_env();
		putenv( 'VIP_SAML_ROLE_MAP=' . json_encode( [ 'staff' => 'editor' ] ) );
		// A role definition that is not an array makes the shim's get_role()
		// build a WP_Role from garbage: stand in for any helper that throws.
		$GLOBALS['__wp_roles']['editor'] = new \stdClass();

		$report = run();

		$this->assertSame( CHECK_IDS, array_column( $report['checks'], 'id' ) );
		$this->assertSame( self::GUARD_MESSAGE, $this->check( $report, 'role_map' )['message'] );
		$this->assertSame( 'pass', $this->check( $report, 'force_sso' )['status'] );
	}

	/**
	 * Expected Output 4: a throwing filter on the config chain, upstream's
	 * wpsimplesaml_config or our vip_simple_saml_settings inside it.
	 *
	 * @dataProvider provide_throwing_config_filters
	 */
	public function test_a_config_filter_that_throws_fails_config_and_skips_what_needs_it( string $hook ): void {
		$this->configure_idp_env();
		add_filter( $hook, function () {
			throw new \LogicException( 's3cret-sentinel' );
		}, 15 );

		$report = run();
		$config = $this->check( $report, 'config' );
		$built  = \WPVIP\SSO\Preflight\build_config();

		$this->assertSame( CHECK_IDS, array_column( $report['checks'], 'id' ) );
		$this->assertSame( 'fail', $config['status'] );
		$this->assertSame( 'The SSO configuration could not be built: a settings filter threw LogicException.', $config['message'] );
		$this->assertSame( 'filter_threw', $built['error_code'] );
		$this->assertFalse( $built['upstream_error'] );
		$this->assertSame( [], $built['config'] );

		foreach ( \WPVIP\SSO\Preflight\CONFIG_CHECKS as $id ) {
			$this->assertSame( 'skip', $this->check( $report, $id )['status'], $id );
		}

		$this->assertSame( 'skip', $this->check( $report, 'signature_policy' )['status'] );
		$this->assertSame( count( CHECK_IDS ), array_sum( $report['summary'] ) );
		$this->assertStringNotContainsString( 's3cret-sentinel', (string) json_encode( $report ) );
	}

	/**
	 * REV-008-6: preflight catches the throw (fail closed, class name only),
	 * and once the filter stops throwing the next build in the same request
	 * is whole again: the frame the throw left open is never read.
	 *
	 * @dataProvider provide_throwing_config_filters
	 */
	public function test_a_build_after_a_throwing_filter_is_whole_again( string $hook ): void {
		$this->configure_idp_env();
		$throw = true;
		add_filter( $hook, function ( $config ) use ( &$throw ) {
			if ( $throw ) {
				throw new \LogicException( 's3cret-sentinel' );
			}
			return $config;
		}, 15 );

		$failed = \WPVIP\SSO\Preflight\build_config();
		$throw  = false;
		$built  = \WPVIP\SSO\Preflight\build_config();

		$this->assertSame( 'filter_threw', $failed['error_code'] );
		$this->assertSame( [], $failed['config'] );
		$this->assertNull( $failed['settings'] );
		$this->assertStringNotContainsString( 's3cret-sentinel', $failed['error'] );

		$this->assertSame( '', $built['error_code'] );
		$this->assertSame( '', $built['error'] );
		$this->assertSame( self::IDP_ENTITY, $built['config']['idp']['entityId'] );
		$this->assertInstanceOf( \OneLogin\Saml2\Settings::class, $built['settings'] );
		$this->assertNull( \WPVIP\SSO\Config\signing_overridden_by(), 'no stale layer from the throwing build' );
		$this->assertSame( 'pass', $this->check( run(), 'config' )['status'] );
	}

	public static function provide_throwing_config_filters(): array {
		return [
			'wpsimplesaml_config'      => [ 'wpsimplesaml_config' ],
			'vip_simple_saml_settings' => [ 'vip_simple_saml_settings' ],
		];
	}

	/**
	 * Expected Output 5 (SEC-13, REV-009-3, SecUnit ruling 2): bidi,
	 * zero-width, and Unicode line breaks never reach the terminal as
	 * themselves; each prints as a visible <U+XXXX> escape. JSON keeps them,
	 * escaped.
	 */
	public function test_table_rows_show_bidi_and_zero_width_characters_as_visible_escapes(): void {
		$group = "a\u{202E}b\u{200B}c\u{FEFF}d\u{2066}e\u{2028}f\u{2029}g\u{202A}h\u{2069}i\u{200F}j";
		putenv( 'VIP_SAML_ROLE_MAP=' . json_encode( [ $group => 'administrator' ] ) );

		$report   = run();
		$rows     = \WPVIP\SSO\Preflight\table_rows( $report );
		$role_map = $rows[ array_search( 'role_map', array_column( $rows, 'id' ), true ) ];

		foreach ( $rows as $row ) {
			$this->assertDoesNotMatchRegularExpression( '/[\x{200B}-\x{200F}\x{2028}-\x{202E}\x{2066}-\x{2069}\x{FEFF}]/u', implode( '', $row ) );
		}

		$this->assertStringContainsString( 'a<U+202E>b<U+200B>c<U+FEFF>d<U+2066>e<U+2028>f<U+2029>g<U+202A>h<U+2069>i<U+200F>j', $role_map['message'] );

		$json = (string) json_encode( $report );
		$this->assertStringContainsString( $group, $this->check( $report, 'role_map' )['message'], 'the report itself is unchanged' );

		foreach ( [ '\u202e', '\u200b', '\ufeff', '\u2066', '\u2028' ] as $escaped ) {
			$this->assertStringContainsString( $escaped, $json );
		}
	}

	public function test_a_look_alike_group_name_is_visibly_different_in_the_table(): void {
		putenv( 'VIP_SAML_ROLE_MAP=' . json_encode( [ "Admins\u{200B}" => 'administrator', 'Admins' => 'editor' ] ) );

		$rows     = \WPVIP\SSO\Preflight\table_rows( run() );
		$role_map = $rows[ array_search( 'role_map', array_column( $rows, 'id' ), true ) ]['message'];

		$this->assertStringContainsString( 'Admins<U+200B>', $role_map );
	}

	/** @dataProvider provide_invisible_characters */
	public function test_terminal_safe_shows_every_invisible_character_as_an_escape( int $cp ): void {
		$this->assertSame(
			sprintf( 'a<U+%04X>b', $cp ),
			\WPVIP\SSO\Preflight\terminal_safe( 'a' . mb_chr( $cp, 'UTF-8' ) . 'b' )
		);
	}

	public static function provide_invisible_characters(): array {
		$cases = [];

		foreach ( array_merge(
			range( 0x202A, 0x202E ), // Bidi embeddings and overrides.
			range( 0x2066, 0x2069 ), // Bidi isolates.
			range( 0x200B, 0x200F ), // Zero-width space, ZWNJ, ZWJ, LRM, RLM.
			range( 0x2060, 0x2064 ), // Word joiner and invisible operators.
			range( 0x206A, 0x206F ), // Deprecated format characters.
			range( 0xFFF9, 0xFFFB ), // Interlinear annotation.
			[ 0xFEFF, 0x061C, 0x00AD, 0x180E, 0xE0001, 0xE0041, 0xE007F ], // BOM, ALM, soft hyphen, MVS, tags.
			[ 0x2028, 0x2029 ], // Line and paragraph separators.
			[ 0x034F, 0x115F, 0x1160, 0x3164, 0xFFA0 ] // CGJ and Hangul fillers.
		) as $cp ) {
			$cases[ sprintf( 'U+%04X', $cp ) ] = [ $cp ];
		}

		return $cases;
	}

	public function test_terminal_safe_keeps_text_and_still_strips_controls(): void {
		$safe = 'WPVIP\\SSO\\Preflight\\terminal_safe';

		$this->assertSame( "caf\u{e9} \u{2713} \u{65E5}\u{672C} \u{05E9}\u{05DC}\u{05D5}\u{05DD}", $safe( "caf\u{e9} \u{2713} \u{65E5}\u{672C} \u{05E9}\u{05DC}\u{05D5}\u{05DD}" ), 'printable text in any script is kept' );
		$this->assertSame( 'a b c d', $safe( "a\nb\tc\r\nd" ), 'C0 line breaks and tabs become spaces' );
		$this->assertSame( '[31mred', $safe( "\x1B[31mred" ), 'ESC is removed' );
		$this->assertSame( 'ab', $safe( "a\u{009B}b" ), 'C1 CSI is removed' );
		$this->assertSame( 'a<U+200B>b', $safe( "a\x1B\u{200B}\x1Bb" ), 'an escape cannot be rebuilt around an invisible character' );
		$this->assertSame( 'ab', $safe( "a\x9bb" ), 'invalid UTF-8 branch unchanged' );
	}

	/**
	 * Expected Output 6: the two residual shapes, end to end, through every
	 * URL field that reaches the report.
	 *
	 * @dataProvider provide_redaction_residuals
	 */
	public function test_redaction_residuals_never_reach_json_or_table( string $url, string $password ): void {
		$this->configure_idp_env();
		putenv( 'VIP_SAML_IDP_ENTITY_ID=' . $url );
		putenv( 'VIP_SAML_IDP_SSO_URL=' . $url );
		putenv( 'VIP_SAML_IDP_SLO_URL=' . $url );

		$report = run();
		$out    = json_encode( $report, JSON_UNESCAPED_SLASHES ) . json_encode( \WPVIP\SSO\Preflight\table_rows( $report ), JSON_UNESCAPED_SLASHES );

		$this->assertStringNotContainsString( $password, $out, $url );
		$this->assertStringNotContainsString( 'idp.example.com', $out, $url );
		$this->assertStringContainsString( '[redacted]', $out, $url );

		$this->clear_env();
		$this->use_custom_sso_base( $url );

		$report = run();
		$out    = json_encode( $report, JSON_UNESCAPED_SLASHES ) . json_encode( \WPVIP\SSO\Preflight\table_rows( $report ), JSON_UNESCAPED_SLASHES );

		$this->assertStringNotContainsString( $password, $out, $url );
		$this->assertStringNotContainsString( 'idp.example.com', $out, $url );
		$this->assertStringContainsString( '[redacted]', $out, $url );
	}

	public static function provide_redaction_residuals(): array {
		return [
			'no scheme, raw /' => [ 'admin:se/cret@idp.example.com/sso', 'cret' ],
			'no scheme, raw #' => [ 'admin:se#cret@idp.example.com', 'cret' ],
			'digit password'   => [ 'https://u:12345/x@idp.example.com/', '12345' ],
		];
	}

	/**
	 * REV-009-1: an @ in the path or query of a dotless host with a port
	 * never shows the text after it as the host, end to end.
	 *
	 * @dataProvider provide_at_in_path_or_query
	 */
	public function test_an_at_in_the_path_or_query_never_reports_a_wrong_host( string $url, string $wrong_host ): void {
		$GLOBALS['__wp_environment_type'] = 'local';
		$this->configure_idp_env();
		putenv( 'VIP_SAML_IDP_SSO_URL=' . $url );

		$report = run();
		$out    = json_encode( $report, JSON_UNESCAPED_SLASHES ) . json_encode( \WPVIP\SSO\Preflight\table_rows( $report ), JSON_UNESCAPED_SLASHES );

		$this->assertSame( 'http://[redacted]', $this->check( $report, 'idp_endpoints' )['detail']['sso_url'] );
		$this->assertStringNotContainsString( $wrong_host, $out, $url );
	}

	public static function provide_at_in_path_or_query(): array {
		return [
			'keycloak query'  => [ 'http://keycloak:8080/realms/x?x=a@b.com', 'b.com' ],
			'login hint'      => [ 'http://localhost:8090/realms/x/protocol/saml?login_hint=a@corp.example.com', 'corp.example.com' ],
			'path email'      => [ 'http://idp:8443/users/bob@example.com', '@example.com' ],
		];
	}

	/**
	 * security--r1 leak (c): a query token in the custom SSO
	 * Base URL reaches the entity ID, the ACS URL, and the base itself.
	 * None of them may print it.
	 */
	public function test_a_query_token_in_the_custom_sso_base_never_reaches_json_or_table(): void {
		$this->use_custom_sso_base( 'https://www.customer.example/?token=qtoken-sentinel' );

		$report = run();
		$sp     = $this->check( $report, 'sp_endpoints' );
		$out    = json_encode( $report, JSON_UNESCAPED_SLASHES ) . json_encode( \WPVIP\SSO\Preflight\table_rows( $report ), JSON_UNESCAPED_SLASHES );

		$this->assertStringNotContainsString( 'qtoken-sentinel', $out );
		$this->assertSame( 'https://www.customer.example/?[redacted]', $sp['detail']['custom_sso_base'] );
		$this->assertSame( 'https://www.customer.example/?[redacted]', $sp['detail']['sp_entity_id'] );
		$this->assertSame( 'https://www.customer.example/?[redacted]', $this->check( $report, 'config' )['detail']['sp_entity_id'] );
	}

	/**
	 * SEC-009-1: the report envelope reads home_url() and, on multisite,
	 * the wpsimplesaml_network_activated filter. A throw from either never
	 * escapes run(), never prints its message, and never reads as ready.
	 *
	 * @dataProvider provide_kill_switch_states
	 */
	public function test_a_throwing_network_activated_filter_never_escapes_run( bool $kill_switch ): void {
		$this->configure_idp_env();
		$GLOBALS['__wp_is_multisite'] = true;
		putenv( 'VIP_SAML_KILL_SWITCH=' . ( $kill_switch ? '1' : '' ) );
		add_filter( 'wpsimplesaml_network_activated', function () {
			throw new \RuntimeException( 's3cret-sentinel' );
		}, 10 );

		$report = run();
		$out    = json_encode( $report, JSON_UNESCAPED_SLASHES ) . json_encode( \WPVIP\SSO\Preflight\table_rows( $report ), JSON_UNESCAPED_SLASHES );

		$this->assertSame( CHECK_IDS, array_column( $report['checks'], 'id' ) );
		$this->assertFalse( $report['ready'] );
		$this->assertFalse( $report['network_mode'] );
		$this->assertStringNotContainsString( 's3cret-sentinel', $out );
	}

	public static function provide_kill_switch_states(): array {
		return [
			'kill switch off' => [ false ],
			'kill switch on'  => [ true ],
		];
	}

	public function test_a_throwing_home_url_filter_never_escapes_run(): void {
		$this->configure_idp_env();
		add_filter( 'home_url', function () {
			throw new \RuntimeException( 's3cret-sentinel' );
		}, 10 );

		$report = run();
		$out    = json_encode( $report, JSON_UNESCAPED_SLASHES ) . json_encode( \WPVIP\SSO\Preflight\table_rows( $report ), JSON_UNESCAPED_SLASHES );

		$this->assertSame( CHECK_IDS, array_column( $report['checks'], 'id' ) );
		$this->assertSame( '', $report['site'] );
		$this->assertFalse( $report['ready'] );
		$this->assertStringNotContainsString( 's3cret-sentinel', $out );
	}

	public function test_an_envelope_throw_alone_still_reads_as_not_ready(): void {
		$GLOBALS['__wp_filters'] = [];
		$this->configure_idp_env();

		$checks = array_map( fn( $id ) => \WPVIP\SSO\Preflight\check( $id, 'pass', 'ok' ), CHECK_IDS );
		$this->assertTrue( \WPVIP\SSO\Preflight\report( $checks )['ready'], 'precondition: all-pass checks are ready' );

		add_filter( 'home_url', function () {
			throw new \RuntimeException( 's3cret-sentinel' );
		}, 10 );

		$this->assertFalse( \WPVIP\SSO\Preflight\report( $checks )['ready'] );
	}

	/**
	 * SEC-009-2: a value whose __toString() throws, put in a field php-saml
	 * reads, prints only its class, never its message.
	 *
	 * @dataProvider provide_settings_string_fields
	 */
	public function test_a_settings_value_whose_tostring_throws_prints_its_class_only( string $path ): void {
		$this->configure_idp_env();
		add_filter( 'vip_simple_saml_settings', function ( $config ) use ( $path ) {
			$keys = explode( '.', $path );
			$ref  = &$config;

			foreach ( $keys as $key ) {
				$ref = &$ref[ $key ];
			}

			$ref = new class() {
				public function __toString(): string {
					throw new \RuntimeException( 's3cret-sentinel' );
				}
			};

			return $config;
		}, 50 );

		$report = run();
		$config = $this->check( $report, 'config' );
		$out    = json_encode( $report, JSON_UNESCAPED_SLASHES ) . json_encode( \WPVIP\SSO\Preflight\table_rows( $report ), JSON_UNESCAPED_SLASHES );

		$this->assertSame( CHECK_IDS, array_column( $report['checks'], 'id' ) );
		$this->assertSame( 'fail', $config['status'], $path );
		$this->assertSame( 'php-saml rejected the SSO configuration: a settings value raised RuntimeException.', $config['message'], $path );
		$this->assertFalse( $report['ready'] );
		$this->assertStringNotContainsString( 's3cret-sentinel', $out, $path );
	}

	public static function provide_settings_string_fields(): array {
		return [
			'IdP SSO URL' => [ 'idp.singleSignOnService.url' ],
			'ACS URL'     => [ 'sp.assertionConsumerService.url' ],
			'IdP cert'    => [ 'idp.x509cert' ],
			'SP SLO URL'  => [ 'sp.singleLogoutService.url' ],
		];
	}

	public function test_php_saml_errors_keep_their_fixed_message(): void {
		$this->configure_idp_env();
		putenv( 'VIP_SAML_IDP_SSO_URL=not a url' );

		$config = $this->check( run(), 'config' );

		$this->assertSame( 'fail', $config['status'] );
		$this->assertStringContainsString( 'php-saml rejected the SSO configuration: Invalid array settings: idp_sso_url_invalid', $config['message'] );
	}

	/**
	 * REV-009-2: a fault in the plugin's own code is reported as an internal
	 * error, not blamed on customer filters.
	 */
	public function test_a_plugin_fault_in_a_check_reads_as_an_internal_error(): void {
		// check() needs at least three arguments; the ArgumentCountError is
		// raised from src/preflight.php, as a mistyped call in run() would be.
		$result = \WPVIP\SSO\Preflight\guarded( 'role_map', fn() => \WPVIP\SSO\Preflight\check( 'role_map' ) );

		$this->assertSame( 'fail', $result['status'] );
		$this->assertSame( \WPVIP\SSO\Preflight\INTERNAL_ERROR_MESSAGE, $result['message'] );
		$this->assertSame( [ 'error_class' => 'ArgumentCountError' ], $result['detail'] );
	}

	public function test_an_undefined_function_in_plugin_code_is_internal_and_in_customer_code_is_not(): void {
		$error = new \Error( 'Call to undefined function WPVIP\\SSO\\Preflight\\check_idp_endpoint()' );

		$this->assertFalse( \WPVIP\SSO\Preflight\is_internal_error( $error ), 'raised from a file outside the plugin (this test): customer code' );

		$file = new \ReflectionProperty( \Error::class, 'file' );
		$file->setValue( $error, dirname( __DIR__ ) . '/src/preflight.php' );

		$this->assertTrue( \WPVIP\SSO\Preflight\is_internal_error( $error ), 'raised from src/preflight.php: internal' );
		$this->assertFalse( \WPVIP\SSO\Preflight\is_internal_error( new \TypeError( 'x' ) ), 'a type error is not classed as internal' );
	}

	public function test_a_customer_callback_with_the_same_fault_still_points_at_filter_code(): void {
		$this->configure_idp_env();
		add_filter( 'wpsimplesaml_force', function () {
			return \WPVIP\SSO\Preflight\no_such_function_s3cret();
		}, 30 );

		$check = $this->check( run(), 'force_sso' );

		$this->assertSame( self::GUARD_MESSAGE, $check['message'] );
		$this->assertSame( [ 'error_class' => 'Error' ], $check['detail'] );
	}

	public function test_the_no_write_spies_are_live(): void {
		// Guards the guard: if a shim stopped recording, the test above would
		// pass vacuously.
		foreach ( [
			fn() => update_option( 'x', 1 ),
			fn() => add_option( 'x2', 1 ),
			fn() => delete_option( 'x' ),
			fn() => set_transient( 'x', 1 ),
			fn() => set_site_transient( 'x', 1 ),
			fn() => update_user_meta( 1, 'x', 1 ),
			fn() => wp_schedule_event( time(), 'hourly', 'x' ),
			fn() => wp_schedule_single_event( time(), 'x' ),
			fn() => wp_remote_get( 'https://example.org/' ),
			fn() => wp_remote_post( 'https://example.org/' ),
			fn() => wp_remote_request( 'https://example.org/' ),
		] as $n => $write ) {
			$GLOBALS['__wp_write_calls'] = [];
			$write();
			$this->assertCount( 1, $GLOBALS['__wp_write_calls'], "spy {$n} records" );
		}
	}

	// --- crypto_posture (SEC-8) ---------------------------

	private const SHA1_SIGNING = 'http://www.w3.org/2000/09/xmldsig#rsa-sha1';
	private const SHA1_DIGEST  = 'http://www.w3.org/2000/09/xmldsig#sha1';

	private const SHA1_SIGNING_WARNING     = 'SHA-1 is configured for signing in the final SAML settings, usually by a vip_simple_saml_settings filter. Use SHA-256.';
	private const SHA1_DIGEST_WARNING      = 'SHA-1 is configured for digests in the final SAML settings, usually by a vip_simple_saml_settings filter. Use SHA-256.';
	private const SHA1_FINGERPRINT_WARNING = 'The IdP is trusted by a SHA-1 certificate fingerprint. Configure the IdP signing certificate instead.';

	/** Expected Output 1. */
	public function test_crypto_posture_passes_on_php_saml_defaults_and_reports_the_posture(): void {
		$this->configure_idp_env();

		$report = run();
		$check  = $this->check( $report, 'crypto_posture' );

		$this->assertSame( 'pass', $check['status'] );
		$this->assertSame( 'Signature and digest algorithms are SHA-256 or stronger.', $check['message'] );
		$this->assertSame( [
			'signature_algorithm'          => 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256',
			'digest_algorithm'             => 'http://www.w3.org/2001/04/xmlenc#sha256',
			'want_assertions_encrypted'    => false,
			'want_name_id_encrypted'       => false,
			'require_aes_gcm'              => false,
			'reject_unsolicited_responses' => false,
			'reject_unsolicited_sign_in'   => false,
			'allow_missing_audience'       => false,
			// (E1) added the CBC escape hatch after it.
			'allow_unauthenticated_cbc'    => false,
			'idp_trust'                    => 'certificate',
			'inbound_algorithm_floor'      => 'sha256',
		], $check['detail'] );

		$ids = array_column( $report['checks'], 'id' );
		$this->assertSame( array_search( 'signature_policy', $ids, true ) + 1, array_search( 'crypto_posture', $ids, true ), 'directly after signature_policy' );
		$this->assertCount( 22, CHECK_IDS );
	}

	public static function sha1_settings(): array {
		return [
			'RSA-SHA1 signing' => [ [ 'security.signatureAlgorithm' => self::SHA1_SIGNING ], self::SHA1_SIGNING_WARNING ],
			'DSA-SHA1 signing' => [ [ 'security.signatureAlgorithm' => 'http://www.w3.org/2000/09/xmldsig#dsa-sha1' ], self::SHA1_SIGNING_WARNING ],
			'SHA-1 digest'     => [ [ 'security.digestAlgorithm' => self::SHA1_DIGEST ], self::SHA1_DIGEST_WARNING ],
			'both, in order'   => [ [ 'security.digestAlgorithm' => self::SHA1_DIGEST, 'security.signatureAlgorithm' => self::SHA1_SIGNING ], self::SHA1_SIGNING_WARNING . ' ' . self::SHA1_DIGEST_WARNING ],
		];
	}

	/**
	 * Expected Output 2.
	 *
	 * @dataProvider sha1_settings
	 */
	public function test_crypto_posture_warns_on_sha1_from_a_settings_filter( array $settings, string $message ): void {
		$this->configure_idp_env();
		foreach ( $settings as $path => $value ) {
			$this->set_final_setting( $path, $value );
		}

		$report = run();
		$check  = $this->check( $report, 'crypto_posture' );

		$this->assertSame( 'warn', $check['status'] );
		$this->assertSame( $message, $check['message'] );
		$this->assertTrue( $report['ready'], 'report-only: never fails' );
	}

	public function test_crypto_posture_compares_the_sha1_uris_exactly(): void {
		$this->configure_idp_env();
		$this->set_final_setting( 'security.signatureAlgorithm', 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha512' );
		$this->set_final_setting( 'security.digestAlgorithm', 'http://www.w3.org/2001/04/xmlenc#sha512' );

		$check = $this->check( run(), 'crypto_posture' );

		$this->assertSame( 'pass', $check['status'] );
		$this->assertSame( 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha512', $check['detail']['signature_algorithm'] );
	}

	public static function fingerprint_algorithms(): array {
		return [
			'unset (php-saml defaults to sha1)'    => [ null, 'warn', 'sha1' ],
			'sha1'                                 => [ 'sha1', 'warn', 'sha1' ],
			'SHA256 (php-saml hashes it as sha1)'  => [ 'SHA256', 'warn', 'SHA256' ],
			'sha256'                               => [ 'sha256', 'pass', 'sha256' ],
			'sha512'                               => [ 'sha512', 'pass', 'sha512' ],
		];
	}

	/**
	 * Expected Output 3. php-saml's Utils::calculateX509Fingerprint() uses
	 * SHA-1 for anything but exactly sha256, sha384, or sha512.
	 *
	 * @dataProvider fingerprint_algorithms
	 */
	public function test_crypto_posture_warns_on_an_idp_trusted_by_a_sha1_fingerprint( ?string $algorithm, string $status, string $reported ): void {
		$this->configure_idp_env();
		$this->set_final_setting( 'idp.x509cert', '' );
		$this->set_final_setting( 'idp.certFingerprint', 'AF:6C:6F:1B:9D:D2:46:0F:B6:4B:2A:4C:62:23:22:39:60:2F:6C:A3' );
		if ( null !== $algorithm ) {
			$this->set_final_setting( 'idp.certFingerprintAlgorithm', $algorithm );
		}

		$check = $this->check( run(), 'crypto_posture' );

		$this->assertSame( $status, $check['status'] );
		$this->assertSame( 'fingerprint', $check['detail']['idp_trust'] );
		$this->assertSame( $reported, $check['detail']['fingerprint_algorithm'] );
		if ( 'warn' === $status ) {
			$this->assertSame( self::SHA1_FINGERPRINT_WARNING, $check['message'] );
		}
	}

	public function test_crypto_posture_reports_no_fingerprint_algorithm_when_trusted_by_certificate(): void {
		$this->configure_idp_env();
		$this->set_final_setting( 'idp.certFingerprint', 'AF:6C:6F:1B' );

		$check = $this->check( run(), 'crypto_posture' );

		$this->assertSame( 'pass', $check['status'], 'php-saml uses the certificate when one is set' );
		$this->assertSame( 'certificate', $check['detail']['idp_trust'] );
		$this->assertArrayNotHasKey( 'fingerprint_algorithm', $check['detail'] );
	}

	/** Expected Output 4: no AES-CBC policy here ( owns it). */
	public function test_crypto_posture_reports_encryption_without_judging_aes_cbc(): void {
		$this->configure_idp_env();
		$sp = self::long_pair();
		putenv( 'VIP_SAML_SP_CERT=' . $sp['cert'] );
		putenv( 'VIP_SAML_SP_KEY=' . $sp['key'] );
		putenv( 'VIP_SAML_WANT_ASSERTIONS_ENCRYPTED=true' );

		$check = $this->check( run(), 'crypto_posture' );

		$this->assertSame( 'pass', $check['status'] );
		$this->assertSame( 'Signature and digest algorithms are SHA-256 or stronger.', $check['message'] );
		$this->assertTrue( $check['detail']['want_assertions_encrypted'] );
		$this->assertFalse( $check['detail']['require_aes_gcm'] );
		// (E1) added the escape hatch's own detail key, so the
		// message is what carries no AES-CBC policy.
		$this->assertStringNotContainsStringIgnoringCase( 'cbc', $check['message'] );

		putenv( 'VIP_SAML_REQUIRE_AES_GCM=true' );
		$this->assertTrue( $this->check( run(), 'crypto_posture' )['detail']['require_aes_gcm'] );
	}

	// --- encryption x signing review (E1, E2, E3) ---------

	private function set_sp_keypair_env(): void {
		$sp = self::long_pair();
		putenv( 'VIP_SAML_SP_CERT=' . $sp['cert'] );
		putenv( 'VIP_SAML_SP_KEY=' . $sp['key'] );
	}

	/** E1: off, no warning, detail false, no source. */
	public function test_crypto_posture_cbc_escape_hatch_off_reports_false_and_does_not_warn(): void {
		$this->configure_idp_env();
		$this->set_sp_keypair_env();

		$check = $this->check( run(), 'crypto_posture' );

		$this->assertSame( 'pass', $check['status'] );
		$this->assertFalse( $check['detail']['allow_unauthenticated_cbc'] );
		$this->assertArrayNotHasKey( 'allow_unauthenticated_cbc_source', $check['detail'] );
		$this->assertArrayNotHasKey( 'notes', $check['detail'] );
	}

	/** E1: on from an environment variable: reported with its source, warned with the fix. */
	public function test_crypto_posture_warns_while_the_cbc_escape_hatch_is_on(): void {
		$this->configure_idp_env();
		$this->set_sp_keypair_env();
		putenv( 'VIP_SAML_ALLOW_UNAUTHENTICATED_CBC=true' );

		$check = $this->check( run(), 'crypto_posture' );

		$this->assertSame( 'warn', $check['status'] );
		$this->assertTrue( $check['detail']['allow_unauthenticated_cbc'] );
		$this->assertSame( 'VIP_SAML_ALLOW_UNAUTHENTICATED_CBC', $check['detail']['allow_unauthenticated_cbc_source'] );
		$this->assertStringContainsString( 'VIP_SAML_ALLOW_UNAUTHENTICATED_CBC is on', $check['message'] );
		$this->assertStringContainsString( 'sign the whole Response or encrypt with AES-GCM, then remove the setting', $check['message'] );
		$this->assertStringNotContainsString( 'wins', $check['message'], 'GCM is off, so nothing to say about it' );
	}

	/** E1, E6: a VIP Dashboard variable turns it on without a deploy; the source says so. */
	public function test_crypto_posture_names_the_dashboard_variable_as_the_source_of_the_hatch(): void {
		$this->configure_idp_env();
		$this->set_sp_keypair_env();
		$GLOBALS['__vip_env']['WPVIP_SSO_ALLOW_UNAUTHENTICATED_CBC'] = 'true';

		$check = $this->check( run(), 'crypto_posture' );

		$this->assertSame( 'warn', $check['status'] );
		$this->assertSame( 'WPVIP_SSO_ALLOW_UNAUTHENTICATED_CBC', $check['detail']['allow_unauthenticated_cbc_source'] );
	}

	/** E1, E4: with REQUIRE_AES_GCM also on, the warning says GCM wins and the hatch has no effect. */
	public function test_crypto_posture_says_gcm_wins_when_both_are_on(): void {
		$this->configure_idp_env();
		$this->set_sp_keypair_env();
		putenv( 'VIP_SAML_ALLOW_UNAUTHENTICATED_CBC=true' );
		putenv( 'VIP_SAML_REQUIRE_AES_GCM=true' );

		$check = $this->check( run(), 'crypto_posture' );

		$this->assertSame( 'warn', $check['status'] );
		$this->assertStringContainsString( 'VIP_SAML_REQUIRE_AES_GCM is also on and wins, so the setting has no effect', $check['message'] );
	}

	/** E1: only `true` or `1` turns the hatch on, so a typo is not reported as on. */
	public function test_crypto_posture_does_not_report_a_mistyped_hatch_as_on(): void {
		$this->configure_idp_env();
		$this->set_sp_keypair_env();
		putenv( 'VIP_SAML_ALLOW_UNAUTHENTICATED_CBC=yes' );

		$check = $this->check( run(), 'crypto_posture' );

		$this->assertSame( 'pass', $check['status'] );
		$this->assertFalse( $check['detail']['allow_unauthenticated_cbc'] );
	}

	/** E2: encryption required by setting, no keypair: not applied, and the warning says why. */
	public function test_crypto_posture_warns_when_encryption_is_required_without_an_sp_keypair(): void {
		$this->configure_idp_env();
		putenv( 'VIP_SAML_WANT_ASSERTIONS_ENCRYPTED=true' );

		$check = $this->check( run(), 'crypto_posture' );

		$this->assertSame( 'warn', $check['status'] );
		$this->assertFalse( $check['detail']['want_assertions_encrypted'] );
		$this->assertStringContainsString( 'VIP_SAML_WANT_ASSERTIONS_ENCRYPTED is on but encrypted assertions are not being required', $check['message'] );
		$this->assertStringContainsString( 'Set both', $check['message'] );
		$this->assertStringContainsString( 'VIP_SAML_SP_CERT and VIP_SAML_SP_KEY', $check['message'] );
	}

	/** E2: with the keypair set, the same setting is applied and nothing warns. */
	public function test_crypto_posture_does_not_warn_when_encryption_is_required_with_a_keypair(): void {
		$this->configure_idp_env();
		$this->set_sp_keypair_env();
		putenv( 'VIP_SAML_WANT_ASSERTIONS_ENCRYPTED=true' );

		$check = $this->check( run(), 'crypto_posture' );

		$this->assertSame( 'pass', $check['status'] );
		$this->assertTrue( $check['detail']['want_assertions_encrypted'] );
	}

	/** E2: REQUIRE_AES_GCM without a keypair is inert: a note in the detail, not a warning. */
	public function test_crypto_posture_notes_an_inert_aes_gcm_setting_without_warning(): void {
		$this->configure_idp_env();
		putenv( 'VIP_SAML_REQUIRE_AES_GCM=true' );

		$check = $this->check( run(), 'crypto_posture' );

		$this->assertSame( 'pass', $check['status'] );
		$this->assertCount( 1, $check['detail']['notes'] );
		$this->assertStringContainsString( 'VIP_SAML_REQUIRE_AES_GCM is set but has no effect', $check['detail']['notes'][0] );
		$this->assertStringContainsString( 'VIP_SAML_SP_CERT and VIP_SAML_SP_KEY', $check['detail']['notes'][0] );
	}

	/** V1-02: the hatch without a keypair lowers nothing: the note only, no E1 warning. */
	public function test_crypto_posture_notes_an_inert_cbc_hatch_without_the_e1_warning(): void {
		$this->configure_idp_env();
		putenv( 'VIP_SAML_ALLOW_UNAUTHENTICATED_CBC=true' );

		$check = $this->check( run(), 'crypto_posture' );

		$this->assertSame( 'pass', $check['status'] );
		$this->assertTrue( $check['detail']['allow_unauthenticated_cbc'], 'still reported' );
		$this->assertCount( 1, $check['detail']['notes'] );
		$this->assertStringContainsString( 'VIP_SAML_ALLOW_UNAUTHENTICATED_CBC is set but has no effect', $check['detail']['notes'][0] );
		$this->assertStringNotContainsString( 'timing risk', $check['message'] );
	}

	/** V1-01: keypair from the settings, encryption turned off by code at PHP_INT_MAX: blame the filter. */
	public function test_crypto_posture_blames_the_late_filter_not_the_keypair(): void {
		$this->configure_idp_env();
		$this->set_sp_keypair_env();
		putenv( 'VIP_SAML_WANT_ASSERTIONS_ENCRYPTED=true' );
		add_filter( 'wpsimplesaml_config', function ( $config ) {
			$config['security']['wantAssertionsEncrypted'] = false;
			return $config;
		}, PHP_INT_MAX );

		$check = $this->check( run(), 'crypto_posture' );

		$this->assertSame( 'warn', $check['status'] );
		$this->assertFalse( $check['detail']['want_assertions_encrypted'] );
		$this->assertStringContainsString( 'the SP keypair is set', $check['message'] );
		$this->assertStringContainsString( 'PHP_INT_MAX', $check['message'] );
		$this->assertStringContainsString( 'Find and remove that filter', $check['message'] );
		$this->assertStringNotContainsString( 'Set both', $check['message'] );
	}

	/** V1-01: a keypair only a filter supplied is named as such. */
	public function test_crypto_posture_says_when_the_keypair_came_only_from_a_filter(): void {
		$this->configure_idp_env();
		putenv( 'VIP_SAML_WANT_ASSERTIONS_ENCRYPTED=true' );
		$sp = self::long_pair();
		$this->set_final_setting( 'sp.x509cert', $sp['cert'] );
		$this->set_final_setting( 'sp.privateKey', $sp['key'] );

		$check = $this->check( run(), 'crypto_posture' );

		$this->assertSame( 'warn', $check['status'] );
		$this->assertStringContainsString( 'the SP keypair comes from a filter', $check['message'] );
	}

	/** E3: a vip_simple_saml_settings filter turns encryption off; it stays on and the layer is named. */
	public function test_crypto_posture_names_the_layer_that_tried_to_turn_encryption_off(): void {
		$this->configure_idp_env();
		$this->set_sp_keypair_env();
		putenv( 'VIP_SAML_WANT_ASSERTIONS_ENCRYPTED=true' );
		$this->set_final_setting( 'security.wantAssertionsEncrypted', false );

		$check = $this->check( run(), 'crypto_posture' );

		$this->assertSame( 'warn', $check['status'] );
		$this->assertTrue( $check['detail']['want_assertions_encrypted'], 'php-saml still requires it' );
		$this->assertSame( 'vip_simple_saml_settings', $check['detail']['want_assertions_encrypted_refused_by'] );
		$this->assertStringContainsString( 'A vip_simple_saml_settings filter tried to turn off wantAssertionsEncrypted', $check['message'] );
	}

	/** E3: a late wpsimplesaml_config filter, and an incoming security key, are named the same way. */
	public function test_signature_policy_names_the_layer_that_tried_to_turn_message_signing_off(): void {
		$this->configure_idp_env();
		putenv( 'VIP_SAML_WANT_MESSAGES_SIGNED=true' );
		$GLOBALS['__upstream_config'] = $this->ui_config() + [ 'security' => [ 'wantMessagesSigned' => false ] ];

		$check = $this->check( run(), 'signature_policy' );

		$this->assertSame( 'warn', $check['status'] );
		$this->assertTrue( $check['detail']['want_messages_signed'] );
		$this->assertSame( 'wpsimplesaml_config', $check['detail']['want_messages_signed_refused_by'] );
		$this->assertStringContainsString( 'A wpsimplesaml_config filter tried to turn off wantMessagesSigned', $check['message'] );

		// A filter after VIP SSO's own, at priority 30.
		$GLOBALS['__upstream_config'] = $this->ui_config();
		add_filter( 'wpsimplesaml_config', function ( $config ) {
			unset( $config['security']['wantMessagesSigned'] );
			return $config;
		}, 30 );

		$check = $this->check( run(), 'signature_policy' );

		$this->assertTrue( $check['detail']['want_messages_signed'] );
		$this->assertSame( 'wpsimplesaml_config_late', $check['detail']['want_messages_signed_refused_by'] );
	}

	/** E3: nothing refused, no extra detail keys. */
	public function test_nothing_is_added_to_the_detail_when_no_layer_was_refused(): void {
		$this->configure_idp_env();
		$this->set_sp_keypair_env();
		putenv( 'VIP_SAML_WANT_ASSERTIONS_ENCRYPTED=true' );
		putenv( 'VIP_SAML_WANT_MESSAGES_SIGNED=true' );

		$report = run();

		$this->assertArrayNotHasKey( 'want_assertions_encrypted_refused_by', $this->check( $report, 'crypto_posture' )['detail'] );
		$this->assertArrayNotHasKey( 'want_messages_signed_refused_by', $this->check( $report, 'signature_policy' )['detail'] );
		$this->assertSame( 'pass', $this->check( $report, 'signature_policy' )['status'] );
	}

	public function test_crypto_posture_reports_reject_unsolicited_responses_and_name_id_encryption(): void {
		$this->configure_idp_env();
		$this->set_final_setting( 'security.rejectUnsolicitedResponsesWithInResponseTo', true );

		$check = $this->check( run(), 'crypto_posture' );

		$this->assertTrue( $check['detail']['reject_unsolicited_responses'] );
		$this->assertFalse( $check['detail']['want_name_id_encrypted'] );
	}

	/** the opt-in setting is reported, report-only. */
	public function test_crypto_posture_reports_reject_unsolicited_sign_in(): void {
		$this->configure_idp_env();
		$this->assertFalse( $this->check( run(), 'crypto_posture' )['detail']['reject_unsolicited_sign_in'], 'off by default' );

		putenv( 'VIP_SAML_REJECT_UNSOLICITED=true' );
		$check = $this->check( run(), 'crypto_posture' );

		$this->assertTrue( $check['detail']['reject_unsolicited_sign_in'] );
		$this->assertFalse( $check['detail']['reject_unsolicited_responses'], 'php-saml\'s own flag stays off' );
		$this->assertSame( 'pass', $check['status'], 'IdP-initiated sign-in is configured at the IdP and cannot be seen here, so no warning' );
	}

	/** A config source that turns VIP_SAML_REJECT_UNSOLICITED on for every site but those in $off (per-blog code). */
	private static function per_site_reject_unsolicited_source( array $off ): void {
		add_filter(
			'vip_simple_saml_config_source',
			static function ( $value, $name ) use ( $off ) {
				if ( 'VIP_SAML_REJECT_UNSOLICITED' !== $name ) {
					return $value;
				}

				return in_array( get_current_blog_id(), $off, true ) ? null : 'true';
			},
			10,
			2
		);
	}

	/**
	 * Red team 0.14.0 VAL-I4: sites of one network can disagree on VIP_SAML_REJECT_UNSOLICITED through a
	 * vip_simple_saml_config_source filter that answers per blog, and a site where it is off accepts a response it did
	 * not ask for. crypto_posture warns, names the sites in detail, and says the setting must be network-wide. Red on
	 * e16c346: a pass with no detail.
	 */
	public function test_crypto_posture_warns_when_sites_of_a_network_disagree_on_reject_unsolicited(): void {
		$this->configure_idp_env();
		$GLOBALS['__wp_is_multisite'] = true;
		$GLOBALS['__wp_sites']        = [ 1, 2, 3, 4 ];
		self::per_site_reject_unsolicited_source( [ 3 ] );

		$check = $this->check( run(), 'crypto_posture' );

		$this->assertSame( 'warn', $check['status'] );
		$this->assertStringContainsString( 'VIP_SAML_REJECT_UNSOLICITED is on on the main site and off on 1 of the 4 sites examined (of 4)', $check['message'] );
		$this->assertStringContainsString( 'It must be the same on every site of a network', $check['message'] );
		$this->assertSame( [ 3 ], $check['detail']['reject_unsolicited_differs_on'] );
		$this->assertSame( 4, $check['detail']['reject_unsolicited_sites_examined'] );
		$this->assertSame( 4, $check['detail']['reject_unsolicited_sites_total'] );
		$this->assertSame( 1, $GLOBALS['__wp_current_blog'], 'back on the site it ran on' );

		// Every site agrees: no warning, and the detail says what was compared.
		$GLOBALS['__wp_filters']['vip_simple_saml_config_source'] = [];
		self::per_site_reject_unsolicited_source( [] );
		$check = $this->check( run(), 'crypto_posture' );

		$this->assertSame( 'pass', $check['status'] );
		$this->assertSame( [], $check['detail']['reject_unsolicited_differs_on'] );

		// Run from a sub-site, with the main site the odd one out.
		$GLOBALS['__wp_filters']['vip_simple_saml_config_source'] = [];
		self::per_site_reject_unsolicited_source( [ 1 ] );
		$GLOBALS['__wp_current_blog'] = 2;
		$check                        = $this->check( run(), 'crypto_posture' );
		$GLOBALS['__wp_current_blog'] = 1;

		$this->assertSame( 'warn', $check['status'] );
		$this->assertStringContainsString( 'is off on the main site and on on 3 of the 4 sites examined', $check['message'] );
		$this->assertSame( [ 2, 3, 4 ], $check['detail']['reject_unsolicited_differs_on'] );
	}

	/**
	 * The walk runs only where sites can disagree in one request: a multisite whose setting no constant, environment
	 * variable or VIP_SSO_CONFIG sets, with a config source filter registered. Elsewhere no site is switched to and
	 * the detail has no split keys. Bounded: at most REJECT_UNSOLICITED_SITES_EXAMINED sites, one switch each.
	 */
	public function test_the_reject_unsolicited_walk_runs_only_where_sites_can_disagree_and_is_bounded(): void {
		$this->configure_idp_env();
		$GLOBALS['__wp_is_multisite'] = true;
		$GLOBALS['__wp_sites']        = range( 1, 150 );
		$keys                         = [ 'reject_unsolicited_sites_examined', 'reject_unsolicited_sites_total', 'reject_unsolicited_differs_on' ];

		// No config source filter: nothing to compare.
		$GLOBALS['__wp_switch_count'] = 0;
		$this->assertSame( [], array_intersect_key( $this->check( run(), 'crypto_posture' )['detail'], array_flip( $keys ) ), 'no filter' );
		$switches_without = $GLOBALS['__wp_switch_count'];

		// A filter, but the environment sets the value for every site of the process.
		self::per_site_reject_unsolicited_source( [ 3 ] );
		putenv( 'VIP_SAML_REJECT_UNSOLICITED=true' );

		try {
			$GLOBALS['__wp_switch_count'] = 0;
			$check                        = $this->check( run(), 'crypto_posture' );
		} finally {
			putenv( 'VIP_SAML_REJECT_UNSOLICITED' );
		}

		$this->assertSame( [], array_intersect_key( $check['detail'], array_flip( $keys ) ), 'set by the environment' );
		$this->assertSame( $switches_without, $GLOBALS['__wp_switch_count'], 'no switch for it' );

		// Single site: never.
		$GLOBALS['__wp_is_multisite'] = false;
		$this->assertSame( [], array_intersect_key( $this->check( run(), 'crypto_posture' )['detail'], array_flip( $keys ) ), 'single site' );

		// 150 sites, the walk stops at the first 100 by ID; site 3 is among them, site 120 is not.
		$GLOBALS['__wp_is_multisite']                             = true;
		$GLOBALS['__wp_filters']['vip_simple_saml_config_source'] = [];
		self::per_site_reject_unsolicited_source( [ 3, 120 ] );
		$GLOBALS['__wp_switch_count'] = 0;
		$check                        = $this->check( run(), 'crypto_posture' );

		$this->assertSame( 100, \WPVIP\SSO\Preflight\REJECT_UNSOLICITED_SITES_EXAMINED );
		$this->assertSame( 100, $check['detail']['reject_unsolicited_sites_examined'] );
		$this->assertSame( 150, $check['detail']['reject_unsolicited_sites_total'] );
		$this->assertSame( [ 3 ], $check['detail']['reject_unsolicited_differs_on'] );
		$this->assertStringContainsString( 'off on 1 of the 100 sites examined (of 150)', $check['message'] );
		$this->assertLessThanOrEqual( $switches_without + 99, $GLOBALS['__wp_switch_count'], 'one switch per site examined, the main site not switched to' );
	}

	/**
	 * Red team 0.13.1 VAL-02: the per-client sign-in start budget keys on REMOTE_ADDR. A True-Client-IP or
	 * CF-Connecting-IP that differs from it means a reverse proxy without VIP's request header verification, so
	 * crypto_posture warns with the docs link. The same address, no header, or the setting off: no warning. The
	 * header is never used as the client key. Red on a55c3a9: no warning.
	 */
	public function test_crypto_posture_warns_when_a_proxy_header_differs_from_remote_addr(): void {
		$this->configure_idp_env();
		$keys = [ 'REMOTE_ADDR', 'HTTP_TRUE_CLIENT_IP', 'HTTP_CF_CONNECTING_IP' ];
		$saved = array_intersect_key( $_SERVER, array_flip( $keys ) );

		try {
			putenv( 'VIP_SAML_REJECT_UNSOLICITED=true' );
			$_SERVER['REMOTE_ADDR'] = '192.0.2.1';

			foreach ( [ 'HTTP_TRUE_CLIENT_IP' => 'True-Client-IP', 'HTTP_CF_CONNECTING_IP' => 'CF-Connecting-IP' ] as $header => $name ) {
				unset( $_SERVER['HTTP_TRUE_CLIENT_IP'], $_SERVER['HTTP_CF_CONNECTING_IP'] );
				$_SERVER[ $header ] = '198.51.100.7';

				$check = $this->check( run(), 'crypto_posture' );
				$this->assertSame( 'warn', $check['status'], $name );
				$this->assertStringContainsString( 'this request carries ' . $name . ' with an address other than REMOTE_ADDR', $check['message'] );
				$this->assertStringContainsString( 'every visitor shares one sign-in start budget', $check['message'] );
				$this->assertStringContainsString( 'https://docs.wpvip.com/reverse-proxy/configure/request-header-verification/', $check['message'] );
				$this->assertStringNotContainsString( '198.51.100.7', $check['message'], 'no address in the message' );
				$this->assertSame( '192.0.2.1', \WPVIP\SSO\Security\sign_in_start_client_key(), 'the header is never the key' );

				// Verified: REMOTE_ADDR is the client, the same address.
				$_SERVER[ $header ] = '192.0.2.1';
				$this->assertSame( 'pass', $this->check( run(), 'crypto_posture' )['status'], "$name equal to REMOTE_ADDR" );
			}

			unset( $_SERVER['HTTP_TRUE_CLIENT_IP'], $_SERVER['HTTP_CF_CONNECTING_IP'] );
			$this->assertSame( 'pass', $this->check( run(), 'crypto_posture' )['status'], 'no header (WP-CLI)' );

			$_SERVER['HTTP_TRUE_CLIENT_IP'] = '198.51.100.7';
			putenv( 'VIP_SAML_REJECT_UNSOLICITED' );
			$this->assertSame( 'pass', $this->check( run(), 'crypto_posture' )['status'], 'the setting off: no budget, no warning' );
		} finally {
			putenv( 'VIP_SAML_REJECT_UNSOLICITED' );
			foreach ( $keys as $key ) {
				unset( $_SERVER[ $key ] );
			}
			$_SERVER = array_merge( $_SERVER, $saved );
		}
	}

	/**
	 * 0.13.1: with VIP_SAML_REJECT_UNSOLICITED on and no persistent object cache, crypto_posture warns that the
	 * sign-in start cap and the hourly audit-line limits need one. The setting off, or a persistent cache: no
	 * warning. The check costs no query. Red on b21785e: pass.
	 */
	public function test_crypto_posture_warns_when_reject_unsolicited_has_no_persistent_object_cache(): void {
		$this->configure_idp_env();
		$GLOBALS['__wp_cache_persistent'] = false;

		try {
			$this->assertSame( 'pass', $this->check( run(), 'crypto_posture' )['status'], 'the setting off: nothing to warn about' );

			putenv( 'VIP_SAML_REJECT_UNSOLICITED=true' );
			$cost = function () {
				$GLOBALS['wpdb']->queries     = [];
				$GLOBALS['__wp_switch_count'] = 0;
				$check                        = $this->check( run(), 'crypto_posture' );

				return [ $check, count( $GLOBALS['wpdb']->queries ), $GLOBALS['__wp_switch_count'] ];
			};

			[ $check, $queries, $switches ] = $cost();

			$this->assertSame( 'warn', $check['status'] );
			$this->assertStringContainsString( 'VIP_SAML_REJECT_UNSOLICITED is on, but this site has no persistent object cache', $check['message'] );
			$this->assertStringContainsString( 'sign-in start cap and the hourly audit-line limits need one', $check['message'] );
			$this->assertTrue( $check['detail']['reject_unsolicited_sign_in'] );

			$GLOBALS['__wp_cache_persistent'] = true;
			[ $quiet, $queries_quiet, $switches_quiet ] = $cost();
			$this->assertSame( 'pass', $quiet['status'], 'a persistent cache: no warning' );
			$this->assertSame( $queries_quiet, $queries, 'the warning costs no query' );
			$this->assertSame( $switches_quiet, $switches, 'and no switch' );
		} finally {
			unset( $GLOBALS['__wp_cache_persistent'] );
			putenv( 'VIP_SAML_REJECT_UNSOLICITED' );
		}
	}

	/** php-saml's flag refuses every SP-initiated sign-in under upstream, so it warns. */
	public function test_crypto_posture_warns_when_php_saml_rejects_unsolicited_responses(): void {
		$this->configure_idp_env();
		$this->set_final_setting( 'security.rejectUnsolicitedResponsesWithInResponseTo', true );

		$check = $this->check( run(), 'crypto_posture' );

		$this->assertSame( 'warn', $check['status'] );
		$this->assertStringContainsString( 'refuses every SP-initiated sign-in', $check['message'] );
		$this->assertStringContainsString( 'VIP_SAML_REJECT_UNSOLICITED', $check['message'] );
	}

	/** Expected Output 5, and the no-config skip. */
	public function test_crypto_posture_skips_under_the_kill_switch_and_without_valid_settings(): void {
		$this->assertSame( 'skip', $this->check( run(), 'crypto_posture' )['status'], 'no config' );

		$this->configure_idp_env();
		putenv( 'VIP_SAML_KILL_SWITCH=true' );

		$check = $this->check( run(), 'crypto_posture' );
		$this->assertSame( [ 'id' => 'crypto_posture', 'status' => 'skip', 'message' => 'Kill switch is on.' ], $check );
	}

	public function test_crypto_posture_runs_through_the_per_check_guard(): void {
		$this->configure_idp_env();
		$this->set_final_setting( 'security.signatureAlgorithm', new class() {
			public function __toString(): string {
				throw new \RuntimeException( 'secret-in-message' );
			}
		} );

		$report = run();

		$this->assertSame( CHECK_IDS, array_column( $report['checks'], 'id' ), 'every check still reports' );
		$this->assertStringNotContainsString( 'secret-in-message', (string) json_encode( $report ) );
	}

	// --- role_map: administrator-level roles --------------------------------

	/**
	 * SEC-010-5: a role without manage_options that can edit or promote
	 * users can make itself an administrator, so it counts as
	 * administrator-level in the role map.
	 *
	 * @dataProvider provide_user_management_caps
	 */
	public function test_a_role_that_can_manage_users_is_administrator_level( string $cap ): void {
		$GLOBALS['__wp_roles']['people_manager'] = [ $cap => true, 'read' => true ];
		putenv( 'VIP_SAML_ROLE_MAP=' . json_encode( [ 'hr-team' => 'people_manager' ] ) );

		$check = $this->check( run(), 'role_map' );

		$this->assertSame( [ 'hr-team' ], $check['detail']['privileged_groups'] );
	}

	public static function provide_user_management_caps(): array {
		return [
			'promote_users'          => [ 'promote_users' ],
			'edit_users'             => [ 'edit_users' ],
			// F-8: the network capabilities in ADMIN_LEVEL_CAPS.
			'manage_network'         => [ 'manage_network' ],
			'manage_network_users'   => [ 'manage_network_users' ],
			'manage_network_options' => [ 'manage_network_options' ],
			// SEC-F3: plugin and theme capabilities that run or change code.
			'activate_plugins'       => [ 'activate_plugins' ],
			'install_plugins'        => [ 'install_plugins' ],
			'upload_plugins'         => [ 'upload_plugins' ],
			'edit_plugins'           => [ 'edit_plugins' ],
			'install_themes'         => [ 'install_themes' ],
			'edit_themes'            => [ 'edit_themes' ],
			// Core, file, theme-switching, user-deletion and network site capabilities.
			'edit_files'             => [ 'edit_files' ],
			'update_core'            => [ 'update_core' ],
			'delete_plugins'         => [ 'delete_plugins' ],
			'switch_themes'          => [ 'switch_themes' ],
			'edit_theme_options'     => [ 'edit_theme_options' ],
			'delete_users'           => [ 'delete_users' ],
			'manage_sites'           => [ 'manage_sites' ],
			'create_sites'           => [ 'create_sites' ],
		];
	}

	/** F-8: the warning says network capabilities count, as the docs do. */
	public function test_the_administrator_level_warning_names_network_capabilities(): void {
		$GLOBALS['__wp_roles']['network_operator'] = [ 'manage_network' => true, 'read' => true ];
		putenv( 'VIP_SAML_ROLE_MAP=' . json_encode( [ 'net-ops' => 'network_operator' ] ) );

		$check = $this->check( run(), 'role_map' );

		$this->assertSame( 'warn', $check['status'] );
		$this->assertStringContainsString( 'network, plugin, or theme management capability', $check['message'] );
		$this->assertStringContainsString( 'net-ops', $check['message'] );
	}

	/** control: unfiltered_html stays out (Editors hold it on single sites). */
	public function test_unfiltered_html_alone_is_not_administrator_level(): void {
		$GLOBALS['__wp_roles']['designer'] = [ 'unfiltered_html' => true, 'upload_files' => true, 'read' => true ];
		putenv( 'VIP_SAML_ROLE_MAP=' . json_encode( [ 'design' => 'designer' ] ) );

		$this->assertSame( [], $this->check( run(), 'role_map' )['detail']['privileged_groups'] );
	}

	// --- config: metadata path (REV-17 follow-up, SEC-15) --

	/** The plugin's own metadata filters, at the priorities bootstrap() registers them. */
	private function wire_metadata_filters(): void {
		add_filter( 'wpsimplesaml_idp_metadata_xml_path', 'WPVIP\\SSO\\Config\\idp_metadata_xml_path', 10 );
		add_filter( 'wpsimplesaml_idp_metadata_xml', 'WPVIP\\SSO\\Config\\idp_metadata_xml', \WPVIP\SSO\Config\IDP_METADATA_XML_PRIORITY );
	}

	/** @return array{0: resource, 1: int} */
	private static function listener(): array {
		ini_set( 'default_socket_timeout', '2' );
		$srv  = stream_socket_server( 'tcp://127.0.0.1:0' );
		$port = (int) substr( (string) strrchr( (string) stream_socket_get_name( $srv, false ), ':' ), 1 );

		return [ $srv, $port ];
	}

	private static function connected( $srv ): bool {
		return false !== @stream_socket_accept( $srv, 0 ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
	}

	/** Expected Output 10, through the real filter chain. */
	public function test_a_dead_metadata_path_warns_while_the_idp_settings_build_a_config(): void {
		$this->wire_metadata_filters();
		$this->configure_idp_env();
		putenv( 'VIP_SAML_IDP_METADATA_XML_PATH=/srv/does-not-exist/idp.xml' );

		$report = run();
		$check  = $this->check( $report, 'config' );

		$this->assertSame( 'warn', $check['status'] );
		$this->assertSame( 'VIP_SAML_IDP_METADATA_XML_PATH points at /srv/does-not-exist/idp.xml, but no file exists at that path, so it is ignored. SSO works from the other identity provider settings.', $check['message'] );
		$this->assertSame( '/srv/does-not-exist/idp.xml', $check['detail']['metadata_file'] );
		$this->assertSame( self::IDP_ENTITY, $check['detail']['idp_entity_id'], 'the usual detail stays' );
		$this->assertTrue( $report['ready'] );
	}

	public function test_a_readable_metadata_file_in_use_still_passes(): void {
		$this->wire_metadata_filters();
		$this->configure_idp_env();
		$file = (string) tempnam( sys_get_temp_dir(), 'idp' );
		putenv( 'VIP_SAML_IDP_METADATA_XML_PATH=' . $file );

		try {
			$check = $this->check( run(), 'config' );
		} finally {
			unlink( $file );
		}

		$this->assertSame( 'pass', $check['status'] );
		$this->assertArrayNotHasKey( 'metadata_file', $check['detail'] );
	}

	/** Expected Output 11: unchanged REV-17 failure. */
	public function test_a_dead_metadata_path_with_no_other_idp_settings_fails_as_before(): void {
		$this->upstream_metadata_error();
		putenv( 'VIP_SAML_IDP_METADATA_XML_PATH=/srv/does-not-exist/idp.xml' );

		$check = $this->check( run(), 'config' );

		$this->assertSame( 'fail', $check['status'] );
		$this->assertSame( 'The configured IdP metadata file cannot be read: VIP_SAML_IDP_METADATA_XML_PATH points at /srv/does-not-exist/idp.xml, but no file exists at that path, so it is ignored and SSO cannot work.', $check['message'] );
	}

	/**
	 * Expected Output 12. The setting carries a user name and password, so
	 * the whole value prints as [redacted] (the redaction rule's final
	 * redaction rule: any @ redacts everything after an http(s) scheme).
	 */
	public function test_a_url_metadata_path_warns_without_a_connection_while_the_idp_settings_build_a_config(): void {
		$this->capture_error_log();
		[ $srv, $port ] = self::listener();
		$this->wire_metadata_filters();
		$this->configure_idp_env();
		putenv( "VIP_SAML_IDP_METADATA_XML_PATH=ftp://u:secret@127.0.0.1:$port/idp.xml" );

		$report = run();
		$check  = $this->check( $report, 'config' );

		$this->assertFalse( self::connected( $srv ), 'no connection reached the listener' );
		$this->assertSame( 'warn', $check['status'] );
		$this->assertSame( 'VIP_SAML_IDP_METADATA_XML_PATH is [redacted], which is not a local file path, so it is ignored. VIP SSO reads IdP metadata only from a file on the server. SSO works from the other identity provider settings.', $check['message'] );
		$this->assertSame( '[redacted]', $check['detail']['metadata_file'] );
		$this->assertStringNotContainsString( 'secret', (string) json_encode( $report ) );
		$this->assertStringNotContainsString( 'secret', (string) json_encode( \WPVIP\SSO\Preflight\table_rows( $report ) ) );
	}

	public function test_a_url_metadata_path_without_credentials_is_printed(): void {
		$this->capture_error_log();
		[ $srv, $port ] = self::listener();
		$this->wire_metadata_filters();
		$this->configure_idp_env();
		putenv( "VIP_SAML_IDP_METADATA_XML_PATH=FTP://127.0.0.1:$port/idp.xml" );

		$check = $this->check( run(), 'config' );

		$this->assertFalse( self::connected( $srv ), 'no connection, upper-case scheme included' );
		$this->assertSame( "VIP_SAML_IDP_METADATA_XML_PATH is FTP://127.0.0.1:$port/idp.xml, which is not a local file path, so it is ignored. VIP SSO reads IdP metadata only from a file on the server. SSO works from the other identity provider settings.", $check['message'] );
	}

	/**
	 * SEC-010-2, SEC-010-3: a scheme led by a digit or a dot, and a value
	 * led by a no-break space, are reported as not local paths, never as a
	 * missing file.
	 *
	 * @dataProvider provide_odd_metadata_path_prefixes
	 */
	public function test_odd_metadata_path_prefixes_are_not_local_paths( string $prefix ): void {
		$this->capture_error_log();
		[ $srv, $port ] = self::listener();
		$this->wire_metadata_filters();
		$this->configure_idp_env();
		putenv( "VIP_SAML_IDP_METADATA_XML_PATH={$prefix}127.0.0.1:$port/idp.xml" );

		$check = $this->check( run(), 'config' );

		$this->assertFalse( self::connected( $srv ) );
		$this->assertStringContainsString( 'which is not a local file path, so it is ignored', $check['message'] );
		$this->assertStringNotContainsString( 'no file exists', $check['message'] );
	}

	public static function provide_odd_metadata_path_prefixes(): array {
		return [
			'digit-led scheme' => [ '9ftp://' ],
			'dot-led scheme'   => [ '.ftp://' ],
			'leading NBSP'     => [ "\u{00A0}ftp://" ],
			'leading BOM'      => [ "\u{FEFF}ftp://" ],
		];
	}

	/** Expected Output 13. */
	public function test_a_url_metadata_path_with_no_other_idp_settings_fails_without_a_connection(): void {
		$this->capture_error_log();
		[ $srv, $port ] = self::listener();
		$this->upstream_metadata_error();
		putenv( "VIP_SAML_IDP_METADATA_XML_PATH=ftp://u:secret@127.0.0.1:$port/idp.xml" );

		$report = run();
		$check  = $this->check( $report, 'config' );

		$this->assertFalse( self::connected( $srv ), 'no connection reached the listener' );
		$this->assertSame( 'fail', $check['status'] );
		$this->assertSame( 'The configured IdP metadata file cannot be used: VIP_SAML_IDP_METADATA_XML_PATH is [redacted], which is not a local file path, so it is ignored and SSO cannot work.', $check['message'] );
		$this->assertSame( '[redacted]', $check['detail']['metadata_file'] );
		$this->assertStringNotContainsString( 'secret', (string) json_encode( $report ) );
	}

	/** A third-party filter's stream path is reported, never stat-ed by preflight. */
	public function test_a_url_from_the_metadata_path_filter_is_reported_without_a_connection(): void {
		[ $srv, $port ] = self::listener();
		$this->upstream_metadata_error();
		add_filter( 'wpsimplesaml_idp_metadata_xml_path', fn() => "ftp://127.0.0.1:$port/idp.xml", 5 );

		$check = $this->check( run(), 'config' );

		$this->assertFalse( self::connected( $srv ), 'no connection reached the listener' );
		$this->assertSame( "The configured IdP metadata file cannot be used: the wpsimplesaml_idp_metadata_xml_path filter returns ftp://127.0.0.1:$port/idp.xml, which is not a local file path, so it is ignored and SSO cannot work.", $check['message'] );
	}

	public function test_unreadable_metadata_file_marks_local_and_non_local_results(): void {
		putenv( 'VIP_SAML_IDP_METADATA_XML_PATH=/srv/does-not-exist/idp.xml' );
		$this->assertSame( [ 'source' => 'VIP_SAML_IDP_METADATA_XML_PATH', 'path' => '/srv/does-not-exist/idp.xml', 'exists' => false, 'local' => true ], \WPVIP\SSO\Preflight\unreadable_metadata_file() );

		putenv( 'VIP_SAML_IDP_METADATA_XML_PATH=phar:///srv/x.phar/idp.xml' );
		$this->assertSame( [ 'source' => 'VIP_SAML_IDP_METADATA_XML_PATH', 'path' => 'phar:///srv/x.phar/idp.xml', 'exists' => false, 'local' => false ], \WPVIP\SSO\Preflight\unreadable_metadata_file() );
	}
}
