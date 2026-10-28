<?php

use PHPUnit\Framework\TestCase;

use function WPVIP\SSO\Preflight\run;

/**
 * PA-vip-sso-101: on a multisite in network mode, WP Simple SAML settings
 * stored on the site (a network moved from the plugin activated per site) are
 * invisible to SSO, which reads the empty network settings. Preflight warns in
 * config_sources; a failing /sso/* request writes one audit line. Neither
 * switches blogs, and neither reads a site option unless the network IdP
 * metadata is empty and no config was built.
 */
class NetworkSettingsEmptyTest extends TestCase {
	// Each test runs in its own process (annotation on every test): the audit
	// guard is a function static and the environment is process-wide.


	private const REASON = 'network_settings_empty_site_settings_present';

	private string $log_file = '';
	private $previous_log    = false;

	protected function setUp(): void {
		// Vendor php-saml deprecations on newer PHP; each test is its own process.
		error_reporting( error_reporting() & ~E_DEPRECATED );

		$this->log_file     = (string) tempnam( sys_get_temp_dir(), 'vip-sso-log' );
		$this->previous_log = ini_set( 'error_log', $this->log_file );

		foreach ( array_merge( [ 'VIP_SAML_KILL_SWITCH', 'VIP_SAML_NETWORK_MODE' ], array_keys( \WPVIP\SSO\config_key_map() ) ) as $name ) {
			putenv( $name );
		}

		$GLOBALS['__wp_options']          = [];
		$GLOBALS['__wp_site_options']     = [];
		$GLOBALS['__wp_is_multisite']     = true;
		$GLOBALS['__wp_filters']          = [];
		$GLOBALS['__wp_current_blog']     = 1;
		$GLOBALS['__wp_switch_count']     = 0;
		$GLOBALS['__wp_option_names_read'] = [];
		$GLOBALS['__vip_env']             = [];
		$GLOBALS['__upstream_config']     = [];
		$GLOBALS['__wp_environment_type'] = 'production';
		unset( $GLOBALS['wp_filter'], $GLOBALS['wp_query'] );

		add_filter( 'wpsimplesaml_network_activated', 'WPVIP\\SSO\\network_mode', 10 );
		add_filter( 'wpsimplesaml_config', function () {
			return $GLOBALS['__upstream_config'];
		}, 10 );
		add_filter( 'wpsimplesaml_config', 'WPVIP\\SSO\\Config\\finalize', 20 );
		add_filter( 'wpsimplesaml_config', 'WPVIP\\SSO\\Config\\open_build', PHP_INT_MIN );
		add_filter( 'wpsimplesaml_config', 'WPVIP\\SSO\\Config\\observe_final', PHP_INT_MAX );
	}

	protected function tearDown(): void {
		ini_set( 'error_log', (string) $this->previous_log );

		if ( $this->log_file && file_exists( $this->log_file ) ) {
			unlink( $this->log_file );
		}

		putenv( 'VIP_SAML_NETWORK_MODE' );
		putenv( 'VIP_SAML_IDP_ENTITY_ID' );
		putenv( 'VIP_SAML_IDP_SSO_URL' );
		putenv( 'VIP_SAML_IDP_CERT' );
		$GLOBALS['__wp_options']      = [];
		$GLOBALS['__wp_site_options'] = [];
		$GLOBALS['__wp_is_multisite'] = false;
		$GLOBALS['__wp_filters']      = [];
		$GLOBALS['__wp_current_blog'] = 1;
		unset( $GLOBALS['wp_filter'], $GLOBALS['wp_query'] );
	}

	private function check( array $report, string $id ): array {
		foreach ( $report['checks'] as $check ) {
			if ( $id === $check['id'] ) {
				return $check;
			}
		}

		$this->fail( "no check with id {$id}" );
	}

	private function site_metadata(): void {
		$GLOBALS['__wp_options']['sso_idp_metadata'] = '<EntityDescriptor entityID="https://idp.example.gov/"/>';
	}

	private function sso_request(): void {
		$GLOBALS['wp_query'] = (object) [ 'query_vars' => [ 'sso' => 'login' ] ];
	}

	/** @return string[] audit payloads for the event, as decoded arrays. */
	private function refusals(): array {
		$lines = file( $this->log_file, FILE_IGNORE_NEW_LINES ) ?: [];
		$out   = [];

		foreach ( $lines as $line ) {
			$at = strpos( $line, 'vip-sso audit ' );

			if ( false === $at ) {
				continue;
			}

			$data = json_decode( substr( $line, $at + strlen( 'vip-sso audit ' ) ), true );

			if ( is_array( $data ) && 'sign_in_response_refused' === ( $data['event'] ?? '' ) ) {
				$out[] = $data;
			}
		}

		return $out;
	}

	// --- preflight: config_sources -----------------------------------

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_preflight_warns_when_the_site_has_settings_and_the_network_has_none(): void {
		$this->site_metadata();
		$GLOBALS['__wp_options']['sso_enabled'] = 'link';

		$report = run();
		$check  = $this->check( $report, 'config_sources' );

		$this->assertSame( 'warn', $check['status'] );
		$this->assertStringContainsString( 'this site has its own SSO settings (sso_idp_metadata, sso_enabled)', $check['message'] );
		$this->assertStringContainsString( 'VIP_SAML_NETWORK_MODE=false (WPVIP_SSO_NETWORK_MODE on VIP)', $check['message'] );
		$this->assertStringContainsString( 'docs/guides/migrate-from-wp-simple-saml.md#settings-that-carry-over', $check['message'] );
		$this->assertSame( [ 'sso_idp_metadata', 'sso_enabled' ], $check['detail']['site_settings'] );
		$this->assertStringNotContainsString( 'idp.example.gov', json_encode( $check ), 'names only, never values' );
		$this->assertSame( 0, $GLOBALS['__wp_switch_count'], 'no switch_to_blog' );
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_preflight_names_only_the_metadata_when_sso_enabled_is_not_stored_on_the_site(): void {
		$this->site_metadata();

		$check = $this->check( run(), 'config_sources' );

		$this->assertSame( 'warn', $check['status'] );
		$this->assertSame( [ 'sso_idp_metadata' ], $check['detail']['site_settings'] );
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_preflight_does_not_warn_when_the_network_has_metadata(): void {
		$this->site_metadata();
		$GLOBALS['__wp_site_options']['sso_idp_metadata'] = '<EntityDescriptor entityID="https://idp.example.gov/"/>';
		$GLOBALS['__wp_option_names_read']                 = [];

		$check = $this->check( run(), 'config_sources' );

		$this->assertNotSame( 'warn', $check['status'] );
		$this->assertArrayNotHasKey( 'site_settings', $check['detail'] ?? [] );
		$this->assertNotContains( 'sso_idp_metadata', $GLOBALS['__wp_option_names_read'], 'no site option read when the network has metadata' );
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_preflight_does_not_warn_in_per_site_mode(): void {
		putenv( 'VIP_SAML_NETWORK_MODE=false' );
		$this->site_metadata();

		$check = $this->check( run(), 'config_sources' );

		$this->assertNotSame( 'warn', $check['status'] );
		$this->assertArrayNotHasKey( 'site_settings', $check['detail'] ?? [] );
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_preflight_does_not_warn_on_a_single_site(): void {
		$GLOBALS['__wp_is_multisite'] = false;
		$this->site_metadata();

		$check = $this->check( run(), 'config_sources' );

		$this->assertNotSame( 'warn', $check['status'] );
		$this->assertArrayNotHasKey( 'site_settings', $check['detail'] ?? [] );
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_preflight_does_not_warn_when_the_site_has_no_settings(): void {
		$check = $this->check( run(), 'config_sources' );

		$this->assertNotSame( 'warn', $check['status'] );
		$this->assertArrayNotHasKey( 'site_settings', $check['detail'] ?? [] );
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_preflight_does_not_warn_when_the_idp_comes_from_code(): void {
		$this->site_metadata();
		putenv( 'VIP_SAML_IDP_ENTITY_ID=https://idp.example.gov/metadata' );
		putenv( 'VIP_SAML_IDP_SSO_URL=https://idp.example.gov/sso' );
		putenv( 'VIP_SAML_IDP_CERT=MIIB' );
		$GLOBALS['__wp_option_names_read'] = [];

		$check = $this->check( run(), 'config_sources' );

		$this->assertArrayNotHasKey( 'site_settings', $check['detail'] ?? [] );
		$this->assertNotContains( 'sso_idp_metadata', $GLOBALS['__wp_option_names_read'], 'a built config reads no site option' );
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_the_warn_case_adds_no_blog_switch_over_a_run_without_site_settings(): void {
		// Upstream's callback on this filter reads get_sso_settings(), whose
		// sso_sp_base default is get_home_url( main ): a core switch_to_blog().
		add_filter( 'wpsimplesaml_idp_metadata_xml', function ( $xml ) {
			get_home_url( get_main_site_id(), '/' );
			return $xml;
		}, 10 );
		// As upstream answers an empty network: the parse error check_config() reads.
		$GLOBALS['__upstream_config'] = new WP_Error( 'invalid-idp-metadata', 'Invalid IdP XML metadata' );

		$GLOBALS['__wp_get_home_url_calls'] = [];
		$this->assertNotSame( 'warn', $this->check( run(), 'config_sources' )['status'] );
		// get_home_url( $id ) is a core switch_to_blog(); the bootstrap stub records each call.
		$without = count( $GLOBALS['__wp_get_home_url_calls'] );

		$this->assertGreaterThan( 0, $without, 'the stand-in switches, so the count can see an extra call' );

		$this->site_metadata();
		$GLOBALS['__wp_get_home_url_calls'] = [];
		$this->assertSame( 'warn', $this->check( run(), 'config_sources' )['status'] );

		$this->assertSame( $without, count( $GLOBALS['__wp_get_home_url_calls'] ), 'the warning adds 0 switches' );
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_preflight_reads_only_the_current_site(): void {
		$this->site_metadata();
		$GLOBALS['__wp_current_blog'] = 2;

		$GLOBALS['__wp_get_home_url_calls'] = [];

		$check = $this->check( run(), 'config_sources' );

		$this->assertSame( 'warn', $check['status'] );
		// R2-01: get_home_url( $id ) is a core switch_to_blog(). The bootstrap stub
		// records each call but never bumps __wp_switch_count, so asserting that
		// counter alone was blind to this path. The count is the real assertion.
		$this->assertCount( 0, $GLOBALS['__wp_get_home_url_calls'], 'no get_home_url() call at all: the main site is never read, so never switched to' );
		$this->assertSame( 0, $GLOBALS['__wp_switch_count'], 'no direct switch either' );
	}

	// --- sign-in audit -----------------------------------------------

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_a_failing_sso_request_writes_one_audit_line_with_the_fixed_reason(): void {
		$this->site_metadata();
		$GLOBALS['__wp_options']['sso_enabled'] = 'force';
		$this->sso_request();

		apply_filters( 'wpsimplesaml_config', [] );
		apply_filters( 'wpsimplesaml_config', [] );

		$lines = $this->refusals();

		$this->assertCount( 1, $lines, 'one line per site and request' );
		$this->assertSame( self::REASON, $lines[0]['reason'] );
		$this->assertSame( [ 'sso_idp_metadata', 'sso_enabled' ], $lines[0]['settings'] );
		$this->assertSame( 1, $lines[0]['site_id'] );
		$this->assertStringNotContainsString( 'idp.example.gov', (string) file_get_contents( $this->log_file ), 'no value in the log' );
		$this->assertSame( 0, $GLOBALS['__wp_switch_count'] );
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_no_audit_line_outside_the_sso_endpoint(): void {
		$this->site_metadata();

		apply_filters( 'wpsimplesaml_config', [] );

		$this->assertSame( [], $this->refusals() );
		$this->assertNotContains( 'sso_idp_metadata', $GLOBALS['__wp_option_names_read'], 'an ordinary request reads no site option' );
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_no_audit_line_when_the_network_has_metadata(): void {
		$this->site_metadata();
		$GLOBALS['__wp_site_options']['sso_idp_metadata'] = '<EntityDescriptor/>';
		$this->sso_request();

		apply_filters( 'wpsimplesaml_config', [] );

		$this->assertSame( [], $this->refusals() );
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_no_audit_line_in_per_site_mode_or_with_a_config_built(): void {
		$this->site_metadata();
		$this->sso_request();
		putenv( 'VIP_SAML_NETWORK_MODE=false' );

		apply_filters( 'wpsimplesaml_config', [] );
		$this->assertSame( [], $this->refusals(), 'per-site mode reads the site settings: nothing is ignored' );

		putenv( 'VIP_SAML_NETWORK_MODE' );
		putenv( 'VIP_SAML_IDP_ENTITY_ID=https://idp.example.gov/metadata' );
		putenv( 'VIP_SAML_IDP_SSO_URL=https://idp.example.gov/sso' );
		putenv( 'VIP_SAML_IDP_CERT=MIIB' );

		apply_filters( 'wpsimplesaml_config', [] );
		$this->assertSame( [], $this->refusals(), 'an IdP set in code builds a config' );
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_no_audit_line_on_a_single_site(): void {
		$GLOBALS['__wp_is_multisite'] = false;
		$this->site_metadata();
		$this->sso_request();

		apply_filters( 'wpsimplesaml_config', [] );

		$this->assertSame( [], $this->refusals() );
	}
}
