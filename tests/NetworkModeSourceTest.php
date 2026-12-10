<?php
/**
 * A vip_simple_saml_config_source value never sets VIP_SAML_NETWORK_MODE
 * (PA-vip-sso-147, red team 0.12.0 F-02). A sourced false on a network-mode
 * multisite would move every read to the per-site options and lift forced SSO.
 */

use PHPUnit\Framework\TestCase;

use function WPVIP\SSO\network_mode;
use function WPVIP\SSO\config_source_value;
use function WPVIP\SSO\refuses_source_value;
use function WPVIP\SSO\Preflight\check_config_sources;
use function WPVIP\SSO\Security\block_alt_auth_when_forced;

use const WPVIP\SSO\NEVER_APPLIED_SOURCE_SETTINGS;

class NetworkModeSourceTest extends TestCase {

	private string $log_file = '';

	protected function setUp(): void {
		$GLOBALS['__wp_is_multisite'] = true;
		$GLOBALS['__wp_current_blog'] = 2;
		$GLOBALS['__wp_site_options'] = [ 'sso_enabled' => 'force' ];
		$GLOBALS['__wp_options']      = [];
		$GLOBALS['__vip_env']         = [];
		$GLOBALS['__wp_filters']      = [];
		// PA-vip-sso-201: config_audit() logs an event once per request, so an earlier case's line hid this one's.
		$GLOBALS['vip_sso_config_audit_logged'] = [];
		putenv( 'VIP_SAML_NETWORK_MODE' );
		$this->log_file = (string) tempnam( sys_get_temp_dir(), 'vipsso147' );
		ini_set( 'error_log', $this->log_file );
	}

	protected function tearDown(): void {
		$GLOBALS['__wp_is_multisite'] = false;
		$GLOBALS['__wp_current_blog'] = 1;
		$GLOBALS['__wp_blog_stack']   = [];
		$GLOBALS['__wp_site_options'] = [];
		$GLOBALS['__vip_env']         = [];
		$GLOBALS['__wp_filters']      = [];
		putenv( 'VIP_SAML_NETWORK_MODE' );
	}

	private function source( $answer ): void {
		add_filter(
			'vip_simple_saml_config_source',
			fn( $value, $name ) => 'VIP_SAML_NETWORK_MODE' === $name ? $answer : $value,
			10,
			2
		);
	}

	public function test_the_name_is_on_the_never_applied_list(): void {
		$this->assertContains( 'VIP_SAML_NETWORK_MODE', NEVER_APPLIED_SOURCE_SETTINGS );
		$this->assertTrue( refuses_source_value( 'VIP_SAML_NETWORK_MODE', true ) );
		$this->assertTrue( refuses_source_value( 'VIP_SAML_NETWORK_MODE', false ) );
	}

	public function test_a_sourced_false_changes_nothing_and_is_audited(): void {
		$this->source( false );
		add_filter( 'wpsimplesaml_network_activated', 'WPVIP\\SSO\\network_mode', 10 );
		// WP Simple SAML's own forced-SSO callback reads the scope the same filter picks.
		add_filter(
			'wpsimplesaml_force',
			static function () {
				$get = apply_filters( 'wpsimplesaml_network_activated', false ) ? 'get_site_option' : 'get_option';
				return 'force' === $get( 'sso_enabled', '' );
			},
			10
		);
		add_filter( 'wpsimplesaml_force', 'WPVIP\\SSO\\Security\\force_sso', 20 );

		$this->assertTrue( apply_filters( 'wpsimplesaml_network_activated', false ), 'network mode stays on' );
		$this->assertTrue( apply_filters( 'wpsimplesaml_force', false ), 'forced SSO stays on' );
		$this->assertFalse( block_alt_auth_when_forced( true ), 'app-password and XML-RPC lockdown stays on' );

		$log = (string) file_get_contents( $this->log_file );
		$this->assertStringContainsString( 'config_value_refused', $log );
		$this->assertStringContainsString( 'VIP_SAML_NETWORK_MODE', $log );
	}

	public function test_a_sourced_string_false_is_ignored_too(): void {
		$this->source( 'false' );
		$this->assertTrue( network_mode( false ) );
	}

	public function test_a_sourced_true_is_ignored_in_per_site_mode(): void {
		$GLOBALS['__vip_env'] = [ 'WPVIP_SSO_NETWORK_MODE' => 'false' ];
		$this->source( true );
		$this->assertFalse( network_mode( true ), 'the Dashboard variable decides, not the source' );
	}

	public function test_an_environment_variable_still_turns_network_mode_off(): void {
		putenv( 'VIP_SAML_NETWORK_MODE=false' );
		$this->assertFalse( network_mode( true ) );
	}

	public function test_a_dashboard_variable_still_turns_network_mode_off(): void {
		$GLOBALS['__vip_env'] = [ 'WPVIP_SSO_NETWORK_MODE' => 'false' ];
		$this->assertFalse( network_mode( true ) );
	}

	public function test_the_source_is_not_asked_when_the_name_is_pinned(): void {
		putenv( 'VIP_SAML_NETWORK_MODE=true' );
		$asked = false;
		add_filter(
			'vip_simple_saml_config_source',
			function ( $value, $name ) use ( &$asked ) {
				$asked = $asked || 'VIP_SAML_NETWORK_MODE' === $name;
				return $value;
			},
			10,
			2
		);
		network_mode( false );
		$this->assertFalse( $asked );
	}

	public function test_preflight_warns_with_the_name_only(): void {
		$this->source( false );
		$result = check_config_sources( [], static fn() => true );
		$text   = wp_json_encode( $result );
		$this->assertStringContainsString( 'VIP_SAML_NETWORK_MODE', $text );
		$this->assertStringContainsString( 'tried to supply', $text );
	}
}
