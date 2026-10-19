<?php
/**
 * Upstream's `sso_enabled` and `sso_role_management` are allow-listed
 * (PA-vip-sso-070, A1 review packet Q8).
 *
 * Saves are driven through save_option() and save_site_option(), which call
 * `sanitize_option_{$option}` in core's order (update_option(): sanitize, read
 * the stored value, write; update_network_option(): `pre_update_site_option_*`,
 * then sanitize_option(), then write). Hooks come from
 * UpstreamSettings\bootstrap() as vip-sso.php calls it; on a branch without
 * the module nothing refuses and the tests fail on their assertions.
 *
 * Every test runs in its own process: the is_network_admin() shim defined
 * for the network cases must not leak.
 *
 * @runTestsInSeparateProcesses
 * @preserveGlobalState disabled
 */

use PHPUnit\Framework\TestCase;

require_once dirname( __DIR__ ) . '/src/admin.php';
require_once dirname( __DIR__ ) . '/src/idp-trust.php';

class UpstreamSettingsTest extends TestCase {

	private const SITE = 2;

	/** @var string */
	private $log_file = '';

	protected function setUp(): void {
		if ( ! function_exists( 'add_settings_error' ) ) {
			function add_settings_error( $setting, $code, $message, $type = 'error' ) {
				$GLOBALS['__settings_errors'][] = compact( 'setting', 'code', 'message', 'type' );
			}
		}

		if ( ! function_exists( 'is_network_admin' ) ) {
			function is_network_admin() {
				return ! empty( $GLOBALS['__test_is_network_admin'] );
			}
		}

		$GLOBALS['__wp_filters']             = [];
		$GLOBALS['__settings_errors']        = [];
		$GLOBALS['__wp_options']             = [];
		$GLOBALS['__wp_site_options']        = [];
		$GLOBALS['__wp_site_transients']     = [];
		$GLOBALS['__wp_is_multisite']        = true;
		$GLOBALS['__wp_current_blog']        = self::SITE;
		$GLOBALS['__test_is_network_admin']  = false;

		$this->log_file = (string) tempnam( sys_get_temp_dir(), 'vip-sso-upstream-settings' );
		ini_set( 'error_log', $this->log_file );

		$module = dirname( __DIR__ ) . '/src/upstream-settings.php';
		if ( file_exists( $module ) ) {
			require_once $module;
			\WPVIP\SSO\UpstreamSettings\bootstrap();
		}

		$this->network_mode( false );
	}

	protected function tearDown(): void {
		putenv( 'VIP_SAML_FORCE' );

		if ( $this->log_file && file_exists( $this->log_file ) ) {
			unlink( $this->log_file );
		}
	}

	private function network_mode( bool $on ): void {
		unset( $GLOBALS['__wp_filters']['wpsimplesaml_network_activated'] );
		add_filter( 'wpsimplesaml_network_activated', $on ? '__return_true' : '__return_false', 10 );
	}

	/** update_option() / add_option(): sanitize first, then store. */
	private function save_option( string $option, $value ) {
		$value = apply_filters( "sanitize_option_{$option}", $value, $option, $value );
		$GLOBALS['__wp_options'][ $option ] = $value;
		return $value;
	}

	/** update_site_option() / add_site_option(): sanitize_option(), then store. */
	private function save_site_option( string $option, $value ) {
		$value = apply_filters( "sanitize_option_{$option}", $value, $option, $value );
		$GLOBALS['__wp_site_options'][ $option ] = $value;
		return $value;
	}

	/** @return array<int, array> Parsed `vip-sso audit` lines. */
	private function audit(): array {
		$lines = [];
		foreach ( file( $this->log_file ) ?: [] as $line ) {
			if ( preg_match( '/vip-sso audit (\{.*\})/', $line, $m ) ) {
				$lines[] = json_decode( $m[1], true );
			}
		}
		return $lines;
	}

	/** @return array<string, array{0: string, 1: string}> option, label */
	public static function options(): array {
		return [
			'sso_enabled'         => [ 'sso_enabled', 'SSO Status' ],
			'sso_role_management' => [ 'sso_role_management', 'SSO Role Management' ],
		];
	}

	/** @return array<string, array{0: string, 1: string[]}> */
	public static function valid_values(): array {
		return [
			'sso_enabled'         => [ 'sso_enabled', [ '', 'link', 'force' ] ],
			'sso_role_management' => [ 'sso_role_management', [ '', 'enabled', 'forced' ] ],
		];
	}

	/** @dataProvider valid_values */
	public function test_valid_values_are_stored_as_they_are( string $option, array $values ): void {
		foreach ( $values as $value ) {
			$this->assertSame( $value, $this->save_option( $option, $value ), "per-site '$value'" );
			$this->assertSame( $value, $this->save_site_option( $option, $value ), "network '$value'" );
		}

		$this->assertSame( [], $GLOBALS['__settings_errors'] );
		$this->assertSame( [], $this->audit() );
	}

	/** @dataProvider options */
	public function test_an_unsupported_value_keeps_the_stored_value_and_reports_once( string $option, string $label ): void {
		$GLOBALS['__wp_options'][ $option ] = 'sso_enabled' === $option ? 'link' : 'enabled';
		$kept = $GLOBALS['__wp_options'][ $option ];

		$this->assertSame( $kept, $this->save_option( $option, 'garbage' ) );
		$this->assertSame( $kept, $GLOBALS['__wp_options'][ $option ] );

		$this->assertCount( 1, $GLOBALS['__settings_errors'] );
		$this->assertSame( "$label was not changed: unsupported value", $GLOBALS['__settings_errors'][0]['message'] );
		$this->assertSame( 'error', $GLOBALS['__settings_errors'][0]['type'] );

		$lines = $this->audit();
		$this->assertCount( 1, $lines );
		$this->assertSame( 'config_value_ignored', $lines[0]['event'] );
		$this->assertSame( $option, $lines[0]['name'] );
		$this->assertStringNotContainsString( 'garbage', (string) file_get_contents( $this->log_file ), 'the value is never logged' );
	}

	/** @dataProvider options */
	public function test_never_saved_falls_back_to_empty( string $option ): void {
		$this->assertSame( '', $this->save_option( $option, 'garbage' ) );
		$this->assertCount( 1, $GLOBALS['__settings_errors'] );
	}

	/** @dataProvider options */
	public function test_values_that_only_look_valid_are_refused( string $option ): void {
		$near = [ 'FORCE', 'Link', ' force', 'force ', 'enabled ', 'Forced', "force\n", '0', '1', 'true', 'on' ];

		foreach ( $near as $value ) {
			$this->assertSame( '', $this->save_option( $option, $value ), 'near miss: ' . json_encode( $value ) );
		}
	}

	/** @dataProvider options */
	public function test_non_string_values_are_refused( string $option ): void {
		foreach ( [ null, true, false, 0, 1, [], [ 'force' ], new stdClass() ] as $value ) {
			$this->assertSame( '', $this->save_option( $option, $value ), 'type ' . gettype( $value ) );
		}
	}

	public function test_the_two_options_do_not_share_a_list(): void {
		$this->assertSame( '', $this->save_option( 'sso_enabled', 'enabled' ), 'a role management word is not an SSO status' );
		$this->assertSame( '', $this->save_option( 'sso_role_management', 'force' ), 'an SSO status word is not role management' );
	}

	/** @dataProvider options */
	public function test_network_save_keeps_the_network_value_and_queues_the_notice( string $option, string $label ): void {
		$this->network_mode( true );
		$GLOBALS['__test_is_network_admin']    = true;
		$GLOBALS['__wp_site_options'][ $option ] = 'sso_enabled' === $option ? 'force' : 'forced';
		// A different site-level value must not be read in network mode.
		$GLOBALS['__wp_options'][ $option ]      = '';

		$kept = $GLOBALS['__wp_site_options'][ $option ];
		$this->assertSame( $kept, $this->save_site_option( $option, 'garbage' ) );

		$this->assertSame( [], $GLOBALS['__settings_errors'], 'network screens do not read settings errors' );

		$pending = get_site_transient( 'vip_sso_settings_errors_' . get_current_user_id() );
		$this->assertIsArray( $pending );
		$this->assertContains( "$label was not changed: unsupported value", array_values( $pending ) );

		$lines = $this->audit();
		$this->assertCount( 1, $lines );
		$this->assertSame( $option, $lines[0]['name'] );
	}

	/** @dataProvider options */
	public function test_network_never_saved_falls_back_to_empty( string $option ): void {
		$this->network_mode( true );
		$GLOBALS['__test_is_network_admin'] = true;

		$this->assertSame( '', $this->save_site_option( $option, 'garbage' ) );
	}

	/** @dataProvider options */
	public function test_network_valid_value_after_nonsense_is_stored( string $option ): void {
		$this->network_mode( true );
		$valid = 'sso_enabled' === $option ? 'force' : 'enabled';

		$this->save_site_option( $option, 'garbage' );
		$this->assertSame( $valid, $this->save_site_option( $option, $valid ) );
	}

	/** @dataProvider options */
	public function test_a_value_stored_before_this_release_is_not_touched_by_reads( string $option ): void {
		$GLOBALS['__wp_options'][ $option ] = 'legacy-garbage';

		$this->assertSame( 'legacy-garbage', get_option( $option ) );
		$this->assertSame( [], $this->audit(), 'no sanitize call, no audit line' );
	}

	public function test_other_options_are_untouched(): void {
		$this->assertSame( 'whatever', apply_filters( 'sanitize_option_sso_debug', 'whatever', 'sso_debug', 'whatever' ) );
		$this->assertSame( 'x', \WPVIP\SSO\UpstreamSettings\sanitize( 'x', 'blogname' ) );
	}

	public function test_the_sanitizers_sit_at_priority_20_and_off_the_trust_gate(): void {
		foreach ( [ 'sso_enabled', 'sso_role_management' ] as $option ) {
			$this->assertArrayHasKey( 20, $GLOBALS['__wp_filters'][ "sanitize_option_{$option}" ] ?? [] );
			$this->assertNotContains( $option, \WPVIP\SSO\IdpTrust\trust_options(), 'the PA-047/058 gate does not act on this option' );
		}
	}

	public function test_it_is_registered_from_the_plugin_bootstrap(): void {
		$main = (string) file_get_contents( dirname( __DIR__ ) . '/vip-sso.php' );
		$this->assertStringContainsString( "/src/upstream-settings.php'", $main );
		$this->assertStringContainsString( 'UpstreamSettings\\bootstrap();', $main );
	}

	// --- Locked SSO Status (PA-vip-sso-076) --------------------------------

	public function test_a_locked_sso_status_keeps_the_stored_value_for_a_disabled_control(): void {
		putenv( 'VIP_SAML_FORCE=true' );
		$GLOBALS['__wp_options']['sso_enabled'] = 'link';

		// A disabled select posts nothing (null) or '' from Network Settings.
		$this->assertSame( 'link', $this->save_option( 'sso_enabled', null ) );
		$this->assertSame( 'link', $this->save_option( 'sso_enabled', '' ) );
		$this->assertSame( [], $GLOBALS['__settings_errors'], 'quiet: nothing was attempted' );
		$this->assertSame( [], $this->audit() );
	}

	public function test_a_locked_sso_status_refuses_a_different_valid_value_and_says_so(): void {
		putenv( 'VIP_SAML_FORCE=false' );
		$GLOBALS['__wp_options']['sso_enabled'] = 'link';

		$this->assertSame( 'link', $this->save_option( 'sso_enabled', 'force' ) );
		$this->assertCount( 1, $GLOBALS['__settings_errors'] );
		$this->assertStringContainsString( 'SSO Status was not changed', $GLOBALS['__settings_errors'][0]['message'] );
		$this->assertStringContainsString( 'VIP_SAML_FORCE', $GLOBALS['__settings_errors'][0]['message'] );

		$lines = $this->audit();
		$this->assertCount( 1, $lines );
		$this->assertSame( 'config_value_ignored', $lines[0]['event'] );
		$this->assertSame( 'sso_enabled', $lines[0]['name'] );
		$this->assertStringNotContainsString( 'force"', (string) json_encode( $lines[0] ) . '"', 'never the value' );
	}

	public function test_a_locked_sso_status_with_nothing_stored_stays_empty(): void {
		putenv( 'VIP_SAML_FORCE=true' );

		$this->assertSame( '', $this->save_option( 'sso_enabled', 'force' ) );
	}

	public function test_a_locked_sso_status_keeps_the_network_option_in_network_mode(): void {
		putenv( 'VIP_SAML_FORCE=true' );
		$this->network_mode( true );
		$GLOBALS['__wp_site_options']['sso_enabled'] = 'force';

		$this->assertSame( 'force', $this->save_site_option( 'sso_enabled', '' ) );
		$this->assertSame( 'force', $this->save_site_option( 'sso_enabled', 'link' ) );
	}

	public function test_an_unrecognized_force_value_does_not_lock_the_status(): void {
		putenv( 'VIP_SAML_FORCE=ture' );

		$this->assertSame( 'force', $this->save_option( 'sso_enabled', 'force' ) );
	}

	public function test_the_lock_does_not_touch_role_management(): void {
		putenv( 'VIP_SAML_FORCE=true' );

		$this->assertSame( 'enabled', $this->save_option( 'sso_role_management', 'enabled' ) );
	}
}
