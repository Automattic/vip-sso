<?php
/**
 * A stored empty SSO Base URL reads as the default (PA-vip-sso-081).
 *
 * 0.8.0 could store '' in `sso_sp_base` (site option, or network option in
 * network mode). Upstream's get_sso_settings() only applies its default when
 * the option is absent, so a stored '' built the SP entity ID and ACS URL from
 * nothing. The read filters from UpstreamSettings\bootstrap() now answer the
 * default; nothing is written on read. The preflight `sp_endpoints` check
 * warns about a stored ''.
 *
 * The option stores are shimmed like core's: get_option() / get_site_option()
 * apply `option_*` / `site_option_*` only to a stored value, never to the
 * default of an absent option, exactly as core does.
 *
 * @runTestsInSeparateProcesses
 * @preserveGlobalState disabled
 */

use PHPUnit\Framework\TestCase;

use function WPVIP\SSO\Preflight\check_sp_endpoints;

class BlankSsoBaseUrlReadTest extends TestCase {

	private const MAIN_HOME = 'https://main.example.com/';

	protected function setUp(): void {
		$GLOBALS['__wp_filters']       = [];
		$GLOBALS['__wp_options']       = [];
		$GLOBALS['__wp_site_options']  = [];
		$GLOBALS['__wp_is_multisite']  = false;
		$GLOBALS['__wp_home_url']      = 'https://site.example.test';
		$GLOBALS['__wp_write_calls']   = [];
		$GLOBALS['__wp_environment_type'] = 'production';

		require_once dirname( __DIR__ ) . '/src/upstream-settings.php';
		\WPVIP\SSO\UpstreamSettings\bootstrap();

		$this->network_mode( false );
	}

	private function network_mode( bool $on ): void {
		unset( $GLOBALS['__wp_filters']['wpsimplesaml_network_activated'] );
		$GLOBALS['__wp_is_multisite'] = $on;
		add_filter( 'wpsimplesaml_network_activated', $on ? '__return_true' : '__return_false', 10 );
	}

	/** get_option() as core does it: the filter sees a stored value only. */
	private function read_site( string $option, $default ) {
		if ( ! array_key_exists( $option, $GLOBALS['__wp_options'] ) ) {
			return $default;
		}

		return apply_filters( "option_{$option}", $GLOBALS['__wp_options'][ $option ], $option );
	}

	/** get_site_option() as core does it. */
	private function read_network( string $option, $default ) {
		if ( ! array_key_exists( $option, $GLOBALS['__wp_site_options'] ) ) {
			return $default;
		}

		return apply_filters( "site_option_{$option}", $GLOBALS['__wp_site_options'][ $option ], $option, 1 );
	}

	public function test_both_read_filters_are_registered_at_priority_20_over_upstream(): void {
		$this->assertArrayHasKey( 20, $GLOBALS['__wp_filters']['option_sso_sp_base'] ?? [] );
		$this->assertArrayHasKey( 20, $GLOBALS['__wp_filters']['site_option_sso_sp_base'] ?? [] );
	}

	public function test_a_stored_empty_site_option_reads_as_the_home_url(): void {
		$GLOBALS['__wp_options']['sso_sp_base'] = '';

		$this->assertSame( 'https://site.example.test/', $this->read_site( 'sso_sp_base', 'https://site.example.test/' ) );
	}

	public function test_a_stored_white_space_only_site_option_reads_as_the_home_url(): void {
		foreach ( [ ' ', "\t", "\r\n " ] as $blank ) {
			$GLOBALS['__wp_options']['sso_sp_base'] = $blank;

			$this->assertSame( 'https://site.example.test/', $this->read_site( 'sso_sp_base', 'x' ) );
		}
	}

	public function test_a_stored_empty_network_option_reads_as_the_main_sites_home_url(): void {
		$this->network_mode( true );
		$GLOBALS['__wp_site_options']['sso_sp_base'] = '';

		$this->assertSame( self::MAIN_HOME, $this->read_network( 'sso_sp_base', self::MAIN_HOME ) );
		$this->assertSame( [ 1 ], array_values( array_unique( $GLOBALS['__wp_get_home_url_calls'] ) ), 'the main site, not the current one' );
	}

	public function test_a_stored_value_is_unchanged_in_both_modes(): void {
		foreach ( [ 'https://www.customer.example/', 'https://www.customer.example', ' https://www.customer.example/ ', 'not a url' ] as $stored ) {
			$GLOBALS['__wp_options']['sso_sp_base']      = $stored;
			$GLOBALS['__wp_site_options']['sso_sp_base'] = $stored;

			$this->assertSame( $stored, $this->read_site( 'sso_sp_base', 'd' ) );
			$this->assertSame( $stored, $this->read_network( 'sso_sp_base', 'd' ) );
		}
	}

	public function test_a_value_that_is_not_a_string_passes_through(): void {
		foreach ( [ false, null, 0, [], [ '' ] ] as $odd ) {
			$GLOBALS['__wp_options']['sso_sp_base'] = $odd;

			$this->assertSame( $odd, $this->read_site( 'sso_sp_base', 'd' ) );
		}
	}

	public function test_an_absent_option_still_answers_the_callers_default(): void {
		$this->assertSame( 'https://site.example.test/', $this->read_site( 'sso_sp_base', 'https://site.example.test/' ) );
		$this->assertSame( false, $this->read_site( 'sso_sp_base', false ) );
	}

	public function test_reading_writes_nothing_and_leaves_the_stored_empty_value_in_place(): void {
		$GLOBALS['__wp_options']['sso_sp_base']      = '';
		$GLOBALS['__wp_site_options']['sso_sp_base'] = '';

		$this->read_site( 'sso_sp_base', 'd' );
		$this->read_network( 'sso_sp_base', 'd' );

		$this->assertSame( '', $GLOBALS['__wp_options']['sso_sp_base'] );
		$this->assertSame( '', $GLOBALS['__wp_site_options']['sso_sp_base'] );
		$this->assertSame( [], $GLOBALS['__wp_write_calls'], 'no add, update or delete on read' );
	}

	public function test_the_raw_reader_sees_the_stored_empty_value_and_restores_the_filter(): void {
		$GLOBALS['__wp_options']['sso_sp_base'] = '';

		$this->assertSame( '', \WPVIP\SSO\Config\stored_sp_base( false ), 'stored, past the filter' );
		$this->assertFalse( \WPVIP\SSO\Config\sp_base_raw_mode(), 'raw mode is off again' );
		$this->assertSame( 'https://site.example.test/', $this->read_site( 'sso_sp_base', 'x' ) );

		unset( $GLOBALS['__wp_options']['sso_sp_base'] );

		$this->assertFalse( \WPVIP\SSO\Config\stored_sp_base( false ), 'absent stays absent' );
	}

	// --- preflight: sp_endpoints --------------------------------------

	private function ui_config( string $base ): array {
		return [
			'sp'  => [
				'entityId'                 => $base,
				'assertionConsumerService' => [ 'url' => rtrim( $base, '/' ) . '/sso/verify' ],
			],
			'idp' => [],
		];
	}

	public function test_preflight_warns_about_a_stored_empty_base_and_names_the_way_to_clear_it(): void {
		$GLOBALS['__wp_options']['sso_sp_base'] = '';

		$check = check_sp_endpoints( $this->ui_config( 'https://site.example.test/' ) );

		$this->assertSame( 'warn', $check['status'] );
		$this->assertStringContainsString( 'stored as an empty value', $check['message'] );
		$this->assertStringContainsString( 'wp option delete sso_sp_base', $check['message'] );
		$this->assertStringContainsString( 'Saving the field blank', $check['message'] );
		$this->assertSame( '', $check['detail']['custom_sso_base'], 'a blank is not a custom base' );
	}

	public function test_preflight_warns_in_network_mode_for_a_stored_empty_network_option(): void {
		$this->network_mode( true );
		$GLOBALS['__wp_site_options']['sso_sp_base'] = '';

		$check = check_sp_endpoints( $this->ui_config( 'https://main.example.com/' ) );

		$this->assertSame( 'warn', $check['status'] );
		$this->assertStringContainsString( 'stored as an empty value', $check['message'] );
	}

	public function test_preflight_is_quiet_for_an_absent_option_and_for_a_stored_default(): void {
		$config = $this->ui_config( 'https://site.example.test/' );

		$check = check_sp_endpoints( $config );
		$this->assertSame( 'pass', $check['status'] );

		$GLOBALS['__wp_options']['sso_sp_base'] = 'https://site.example.test/';
		$check                                  = check_sp_endpoints( $config );
		$this->assertSame( 'pass', $check['status'] );
	}

	public function test_preflight_reads_the_option_once_and_writes_nothing(): void {
		$GLOBALS['__wp_options']['sso_sp_base'] = '';
		$GLOBALS['__wp_option_names_read']      = [];

		check_sp_endpoints( $this->ui_config( 'https://site.example.test/' ) );

		$this->assertSame( 1, count( array_keys( $GLOBALS['__wp_option_names_read'], 'sso_sp_base', true ) ), 'the check adds no read of its own' );
		$this->assertSame( [], $GLOBALS['__wp_write_calls'] );
	}
}
