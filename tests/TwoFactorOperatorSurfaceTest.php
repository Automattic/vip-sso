<?php
/**
 * 0.17.0 fix batch r1, lane C: what an operator sees of the two-factor
 * requirement.
 *
 * - RT-P-05: `wp vip-sso two-factor status --user` reports the provider types
 *   through TwoFactor\accepted_providers() (the filter applied), and the
 *   two_factor preflight check lists the platform enforcement capability and
 *   Two Factor's own provider filters.
 * - RT-P-02: the preflight warning for a per-site network whose sites do not
 *   hold users without a factor to the same rule, within the blog-switch budget.
 * - Followup: an unrecognized VIP_SAML_2FA_SCOPE or VIP_SAML_2FA_UNENROLLED is
 *   named in the preflight ignored-settings warning.
 *
 * @package WPVIP\SSO\Tests
 */

use PHPUnit\Framework\TestCase;

use function WPVIP\SSO\Preflight\check_config_sources;
use function WPVIP\SSO\Preflight\check_two_factor;
use function WPVIP\SSO\Preflight\two_factor_recovery_text;

use const WPVIP\SSO\OPTION_NAME;
use const WPVIP\SSO\Preflight\TWO_FACTOR_SIBLING_SITES_EXAMINED;

require_once __DIR__ . '/shims/two-factor-core.php';
require_once __DIR__ . '/shims/wp-cli-recorder.php';
require_once dirname( __DIR__ ) . '/src/class-two-factor-cli.php';

class TwoFactorOperatorSurfaceTest extends TestCase {

	private const USER = 10;

	private const NAMES = [ 'VIP_SAML_REQUIRE_2FA', 'VIP_SAML_2FA_SCOPE', 'VIP_SAML_2FA_UNENROLLED' ];

	protected function setUp(): void {
		$this->reset_state();
	}

	protected function tearDown(): void {
		$this->reset_state();
	}

	private function reset_state(): void {
		foreach ( self::NAMES as $name ) {
			foreach ( [ $name, (string) \WPVIP\SSO\env_var_name( $name ) ] as $var ) {
				putenv( $var );
				unset( $_ENV[ $var ] );
			}
		}

		unset( $GLOBALS['wp_filter'] );

		$GLOBALS['__vip_env']         = [];
		$GLOBALS['__wp_filters']      = [];
		$GLOBALS['__wp_options']      = [];
		$GLOBALS['__wp_option_rows']  = [];
		$GLOBALS['__wp_site_options'] = [];
		$GLOBALS['__wp_is_multisite'] = false;
		$GLOBALS['__wp_current_blog'] = 1;
		$GLOBALS['__wp_blog_stack']   = [];
		$GLOBALS['__wp_switch_count'] = 0;
		$GLOBALS['__wp_sites']        = [];
		$GLOBALS['__wp_users']        = [];
		$GLOBALS['__wp_user_meta']    = [];
		$GLOBALS['__wp_cli_output']   = [];
		$GLOBALS['__two_factor']      = [ 'providers' => [], 'codes' => [], 'rate_limited' => [], 'processed' => [] ];
	}

	// --- RT-P-05: the status command ---------------------------------------

	private function user(): WP_User {
		$user             = new WP_User( self::USER, 'u10@example.test' );
		$user->user_login = 'u10';

		$GLOBALS['__wp_users'][ $user->user_email ] = $user;

		return $user;
	}

	/** @return array<string,string> key => value of the status table */
	private function status( array $assoc = [] ): array {
		$GLOBALS['__wp_cli_output'] = [];
		( new \WPVIP\SSO\Two_Factor_CLI() )->status( [], $assoc );

		foreach ( $GLOBALS['__wp_cli_output'] as $out ) {
			if ( 'items' === $out[0] ) {
				return array_column( $out[2], 'value', 'key' );
			}
		}

		$this->fail( 'status printed no table' );
	}

	/** Promises PoC 06: the filter changes what the challenge accepts, so status must show it. */
	public function test_status_for_a_user_reports_accepted_providers_with_the_filter_applied(): void {
		$this->user();
		$GLOBALS['__wp_options'][ OPTION_NAME ]                 = [ 'require_2fa' => true ];
		$GLOBALS['__two_factor']['providers'][ self::USER ] = [ 'Two_Factor_Email', 'Two_Factor_Totp', 'Two_Factor_Backup_Codes' ];

		$before = $this->status( [ 'user' => '10' ] );

		$this->assertSame( 'Two_Factor_Totp, Two_Factor_Backup_Codes', $before['provider_types_counted'], 'Email never counts by default' );

		// Site code re-adds Email and drops backup codes (the hooks.md example).
		add_filter(
			'vip_sso_two_factor_accepted_providers',
			static function ( $keys ) {
				$keys[] = 'Two_Factor_Email';

				return array_values( array_diff( $keys, [ 'Two_Factor_Backup_Codes' ] ) );
			}
		);

		$after = $this->status( [ 'user' => 'u10@example.test' ] );

		$this->assertSame( 'Two_Factor_Totp, Two_Factor_Email', $after['provider_types_counted'] );
		$this->assertSame(
			implode( ', ', \WPVIP\SSO\TwoFactor\accepted_providers( get_userdata( self::USER ) ) ),
			$after['provider_types_counted'],
			'status and the challenge read the same function'
		);
	}

	public function test_status_for_a_user_says_none_and_an_unknown_user_is_an_error(): void {
		$this->user();

		$this->assertSame( 'none', $this->status( [ 'user' => 'u10' ] )['provider_types_counted'] );

		$this->expectException( WP_CLI_Recorder_Exit::class );
		$this->expectExceptionMessage( 'No user matches that ID, email address or login.' );
		$this->status( [ 'user' => 'nobody' ] );
	}

	public function test_status_without_a_user_keeps_its_rows_and_says_when_a_filter_can_change_the_list(): void {
		$rows = $this->status();

		$this->assertSame(
			[ 'require_2fa', 'require_2fa_source', 'scope', 'unenrolled_mode', 'two_factor_available', 'provider_types_counted', 'setup_pass_hours' ],
			array_keys( $rows )
		);
		$this->assertStringNotContainsString( 'vip_sso_two_factor_accepted_providers', $rows['provider_types_counted'] );
	}

	// --- RT-P-05: preflight site_filters -------------------------------------

	public function test_the_two_factor_check_lists_the_platform_cap_and_two_factors_provider_filters(): void {
		// check_two_factor() reads core's registry, which the shim's add_filter() does not fill.
		foreach ( [
			'wpcom_vip_two_factor_enforcement_cap'  => [ 11, '__return_empty_string' ],
			'two_factor_providers'                  => [ 10, '__return_empty_array' ],
			'two_factor_enabled_providers_for_user' => [ 20, '__return_empty_array' ],
			'two_factor_providers_for_user'         => [ 10, '__return_empty_array' ],
		] as $hook => [ $priority, $function ] ) {
			$GLOBALS['wp_filter'][ $hook ] = (object) [ 'callbacks' => [ $priority => [ 'cb' => [ 'function' => $function, 'accepted_args' => 1 ] ] ] ];
		}

		$listed = check_two_factor()['detail']['site_filters'];

		$this->assertContains( 'wpcom_vip_two_factor_enforcement_cap: __return_empty_string (priority 11)', $listed );
		$this->assertContains( 'two_factor_providers: __return_empty_array (priority 10)', $listed );
		$this->assertContains( 'two_factor_enabled_providers_for_user: __return_empty_array (priority 20)', $listed );
		$this->assertContains( 'two_factor_providers_for_user: __return_empty_array (priority 10)', $listed );
	}

	// --- RT-P-02: per-site sibling split -------------------------------------

	/**
	 * A per-site network: this site (2) requires two-factor in refuse mode and
	 * the sites in $siblings (id => settings) say what they say.
	 *
	 * @param array<int,array> $siblings
	 */
	private function per_site_network( array $siblings, array $this_site = [ 'require_2fa' => true, 'two_factor_unenrolled' => 'refuse' ] ): void {
		$GLOBALS['__wp_is_multisite'] = true;
		$GLOBALS['__wp_current_blog'] = 2;
		$GLOBALS['__wp_sites']        = array_merge( [ 1, 2 ], array_keys( $siblings ) );

		$GLOBALS['__wp_option_rows'][2][ OPTION_NAME ]['value'] = $this_site;
		$GLOBALS['__wp_option_rows'][1][ OPTION_NAME ]['value'] = [ 'require_2fa' => true, 'two_factor_unenrolled' => 'refuse' ]; // The main site is a sibling too.

		foreach ( $siblings as $id => $settings ) {
			$GLOBALS['__wp_option_rows'][ $id ][ OPTION_NAME ]['value'] = $settings;
		}

		// Our callback on the platform exemption, so the check would pass on its own.
		$GLOBALS['wp_filter']['wpcom_vip_use_custom_sso'] = (object) [
			'callbacks' => [ 10 => [ 'cb' => [ 'function' => 'WPVIP\\SSO\\Security\\custom_sso_for_platform_2fa', 'accepted_args' => 1 ] ] ],
		];
	}

	public function test_a_strict_site_warns_when_siblings_have_it_off_or_in_enroll_mode(): void {
		$this->per_site_network(
			[
				3 => [ 'require_2fa' => false ],
				4 => [ 'require_2fa' => true, 'two_factor_unenrolled' => 'enroll' ],
				5 => [ 'require_2fa' => true, 'two_factor_unenrolled' => 'refuse' ],
			]
		);

		$check = check_two_factor();

		$this->assertSame( 'warn', $check['status'] );
		$this->assertStringContainsString( 'per-site mode and sites 3, 4 (of 4 other site(s) examined) have two-factor off or let users without a factor sign in to set one up', $check['message'] );
		$this->assertStringContainsString( 'belongs to the user on every site of the network', $check['message'], 'says factors are network-wide' );
		$this->assertStringContainsString( 'this site trusts it', $check['message'], 'names what keeps refuse mode strict' );
		$this->assertStringNotContainsString( '_vip_sso_2fa_unverified', $check['message'] );
		$this->assertSame( [ 3, 4 ], $check['detail']['sibling_sites_weaker'] );
		$this->assertSame( 4, $check['detail']['sibling_sites_examined'], 'the main site and sites 3, 4 and 5' );
	}

	public function test_no_warning_when_every_sibling_is_in_refuse_mode_with_the_requirement_on(): void {
		$this->per_site_network(
			[
				3 => [ 'require_2fa' => true, 'two_factor_unenrolled' => 'refuse' ],
				4 => [ 'require_2fa' => '1' ],
			]
		);

		$check = check_two_factor();

		$this->assertSame( 'pass', $check['status'] );
		$this->assertArrayNotHasKey( 'sibling_sites_weaker', $check['detail'] );
	}

	public function test_the_sibling_reads_stay_inside_the_blog_switch_budget_and_leave_the_stack_empty(): void {
		$siblings = [];

		for ( $id = 3; $id < 40; $id++ ) {
			$siblings[ $id ] = [ 'require_2fa' => false ];
		}

		$this->per_site_network( $siblings );

		$check = check_two_factor();

		$this->assertSame( TWO_FACTOR_SIBLING_SITES_EXAMINED, $GLOBALS['__wp_switch_count'], 'one switch per sibling read, never more than the cap' );
		$this->assertLessThanOrEqual( 10, $GLOBALS['__wp_switch_count'] );
		$this->assertSame( [], $GLOBALS['__wp_blog_stack'] );
		$this->assertSame( 2, $GLOBALS['__wp_current_blog'] );
		$this->assertSame( TWO_FACTOR_SIBLING_SITES_EXAMINED, $check['detail']['sibling_sites_examined'] );
	}

	/** @dataProvider no_walk_cases */
	public function test_nothing_is_read_unless_this_site_requires_two_factor_in_refuse_mode_per_site( string $case ): void {
		$siblings = [ 3 => [ 'require_2fa' => false ] ];

		switch ( $case ) {
			case 'this site off':
				$this->per_site_network( $siblings, [ 'require_2fa' => false ] );
				break;
			case 'this site enroll':
				$this->per_site_network( $siblings, [ 'require_2fa' => true, 'two_factor_unenrolled' => 'enroll' ] );
				break;
			case 'network mode':
				$this->per_site_network( $siblings );
				add_filter( 'wpsimplesaml_network_activated', '__return_true' );
				$GLOBALS['__wp_site_options'][ OPTION_NAME ] = [ 'require_2fa' => true ];
				break;
			case 'single site':
				$this->per_site_network( $siblings );
				$GLOBALS['__wp_is_multisite'] = false;
				break;
			case 'requirement and mode pinned':
				$this->per_site_network( $siblings );
				putenv( 'VIP_SAML_REQUIRE_2FA=true' );
				putenv( 'VIP_SAML_2FA_UNENROLLED=refuse' );
				break;
		}

		$check = check_two_factor();

		$this->assertSame( 0, $GLOBALS['__wp_switch_count'], $case );
		$this->assertArrayNotHasKey( 'sibling_sites_weaker', $check['detail'], $case );
	}

	/** @return array<string,array{0:string}> */
	public static function no_walk_cases(): array {
		return array_combine(
			[ 'this site off', 'this site enroll', 'network mode', 'single site', 'requirement and mode pinned' ],
			array_map( static fn( $c ) => [ $c ], [ 'this site off', 'this site enroll', 'network mode', 'single site', 'requirement and mode pinned' ] )
		);
	}

	public function test_a_pinned_requirement_still_compares_the_stored_mode_of_siblings(): void {
		$this->per_site_network( [ 3 => [ 'two_factor_unenrolled' => 'enroll' ], 4 => [] ], [] );
		putenv( 'VIP_SAML_REQUIRE_2FA=true' );

		$check = check_two_factor();

		$this->assertSame( 'warn', $check['status'] );
		$this->assertSame( [ 3 ], $check['detail']['sibling_sites_weaker'] );
	}

	// --- Followup: unrecognized scope and mode in the ignored-settings warning ---

	/** @dataProvider unrecognized_choice_values */
	public function test_preflight_names_an_unrecognized_scope_or_mode_and_never_prints_the_value( string $name, string $raw ): void {
		putenv( $name . '=' . $raw );

		$check = check_config_sources( [ 'idp' => [ 'entityId' => 'https://idp.example.test/' ] ] );

		$this->assertSame( 'warn', $check['status'] );
		$this->assertStringContainsString( $name . ' is not a recognized value (use all or admins for VIP_SAML_2FA_SCOPE, refuse or enroll for VIP_SAML_2FA_UNENROLLED) and is ignored, so the value on the settings screen applies', $check['message'] );
		$this->assertSame( [ $name ], $check['detail']['ignored_values'] );

		if ( '' !== $raw ) { // An empty needle is contained in every string.
			$this->assertStringNotContainsString( $raw, (string) json_encode( $check ), 'never the value' );
		}
	}

	/** @return array<string,array{0:string,1:string}> */
	public static function unrecognized_choice_values(): array {
		return [
			'scope word'      => [ 'VIP_SAML_2FA_SCOPE', 'editorsonly' ],
			'scope empty'     => [ 'VIP_SAML_2FA_SCOPE', '' ],
			'unenrolled word' => [ 'VIP_SAML_2FA_UNENROLLED', 'maybelater' ],
		];
	}

	public function test_both_names_are_listed_together_and_recognized_values_say_nothing(): void {
		putenv( 'VIP_SAML_2FA_SCOPE=zzz' );
		putenv( 'VIP_SAML_2FA_UNENROLLED=yyy' );

		$check = check_config_sources( [ 'idp' => [ 'entityId' => 'https://idp.example.test/' ] ] );

		$this->assertSame( [ 'VIP_SAML_2FA_SCOPE', 'VIP_SAML_2FA_UNENROLLED' ], $check['detail']['ignored_values'] );

		foreach ( [ 'all', 'ADMINS', ' admins ' ] as $raw ) {
			putenv( 'VIP_SAML_2FA_SCOPE=' . $raw );
			putenv( 'VIP_SAML_2FA_UNENROLLED=Enroll' );

			$check = check_config_sources( [ 'idp' => [ 'entityId' => 'https://idp.example.test/' ] ] );

			$this->assertArrayNotHasKey( 'ignored_values', $check['detail'], var_export( $raw, true ) );
		}
	}

	public function test_the_recovery_helper_the_save_warning_uses_always_names_the_kill_switch(): void {
		$this->assertStringContainsString( 'WPVIP_SSO_KILL_SWITCH', two_factor_recovery_text() );
	}

	public function test_the_recovery_text_names_an_invalid_value_and_the_default_it_falls_back_to(): void {
		foreach ( [ 'ture', 'maybe', '2' ] as $raw ) {
			putenv( 'VIP_SAML_REQUIRE_2FA=' . $raw );

			$text = two_factor_recovery_text();

			$this->assertStringContainsString( 'correct or remove the invalid value in VIP_SAML_REQUIRE_2FA', $text, $raw );
			$this->assertStringContainsString( 'it is not a recognized on or off value, so it is ignored', $text, $raw );
			$this->assertStringContainsString( 'whose default is off', $text, $raw );
			$this->assertStringContainsString( 'WPVIP_SSO_KILL_SWITCH', $text, 'the kill switch always works' );
			$this->assertStringNotContainsString( 'cannot override it', $text, $raw );
		}
	}

	public function test_the_recovery_text_for_a_valid_value_is_unchanged(): void {
		putenv( 'VIP_SAML_REQUIRE_2FA=true' );

		$this->assertStringNotContainsString( 'invalid value', two_factor_recovery_text() );
		$this->assertStringStartsWith( 'set WPVIP_SSO_REQUIRE_2FA to false in the VIP Dashboard', two_factor_recovery_text() );
	}
}
