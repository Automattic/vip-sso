<?php
/**
 * The "Two-factor after SSO" settings field (PA-vip-sso-209, plan 0.17.0
 * sections 4 and 8): save, locks, ignored values, accessible markup.
 */

use PHPUnit\Framework\TestCase;

use function WPVIP\SSO\Admin\field_two_factor;
use function WPVIP\SSO\Admin\is_field_locked;
use function WPVIP\SSO\Admin\sanitize_settings;
use function WPVIP\SSO\Admin\two_factor_available_for_screen;

// Core's echoing translation helper, which the field renderers use.
if ( ! function_exists( 'esc_html_e' ) ) {
	function esc_html_e( $text, $domain = 'default' ) {
		echo esc_html( $text ); // phpcs:ignore WordPress.Security.EscapeOutput
	}
}

// Shares the function stubs these declare (checked(), disabled(), sanitizer helpers).
require_once __DIR__ . '/AdminSanitizeTest.php';
require_once __DIR__ . '/AdminSsoDebugFieldTest.php';

class AdminTwoFactorFieldTest extends TestCase {

	private const NAMES = [ 'VIP_SAML_REQUIRE_2FA', 'VIP_SAML_2FA_SCOPE', 'VIP_SAML_2FA_UNENROLLED' ];

	protected function setUp(): void {
		$this->reset_state();
	}

	protected function tearDown(): void {
		$this->reset_state();
	}

	private function reset_state(): void {
		foreach ( self::NAMES as $name ) {
			putenv( $name );
		}

		$GLOBALS['__wp_options']          = [];
		$GLOBALS['__wp_site_options']     = [];
		$GLOBALS['__wp_filters']          = [];
		$GLOBALS['__wp_is_multisite']     = false;
		$GLOBALS['__wp_is_network_admin'] = false;
		$GLOBALS['__wp_site_transients']  = [];
		$GLOBALS['__settings_errors']     = [];
		$GLOBALS['__vip_env']             = [];
	}

	private function render(): string {
		ob_start();
		field_two_factor();

		return (string) ob_get_clean();
	}

	// --- Save ------------------------------------------------------------------

	public function test_a_first_save_stores_the_three_keys(): void {
		$clean = sanitize_settings( [ 'require_2fa' => '1', 'two_factor_scope' => 'admins', 'two_factor_unenrolled' => 'enroll' ] );

		$this->assertTrue( $clean['require_2fa'] );
		$this->assertSame( 'admins', $clean['two_factor_scope'] );
		$this->assertSame( 'enroll', $clean['two_factor_unenrolled'] );
	}

	public function test_an_unchecked_box_and_missing_radios_store_off_and_the_stricter_choices(): void {
		$clean = sanitize_settings( [] );

		$this->assertFalse( $clean['require_2fa'] );
		$this->assertSame( 'all', $clean['two_factor_scope'] );
		$this->assertSame( 'refuse', $clean['two_factor_unenrolled'] );
	}

	public function test_unknown_or_non_string_radio_values_fall_to_the_stricter_choice(): void {
		foreach ( [ 'ADMINS', 'editors', '', [ 'admins' ], 1, null ] as $value ) {
			$clean = sanitize_settings( [ 'two_factor_scope' => $value, 'two_factor_unenrolled' => $value ] );

			$this->assertSame( 'all', $clean['two_factor_scope'], 'scope: ' . wp_json_encode( $value ) );
			$this->assertSame( 'refuse', $clean['two_factor_unenrolled'], 'unenrolled: ' . wp_json_encode( $value ) );
		}
	}

	public function test_a_second_pass_over_its_own_output_is_unchanged(): void {
		$once = sanitize_settings( [ 'require_2fa' => '1', 'two_factor_scope' => 'admins', 'two_factor_unenrolled' => 'enroll' ] );

		$this->assertSame( $once, sanitize_settings( $once ) );
	}

	// --- Locks -----------------------------------------------------------------

	public function test_a_recognized_value_locks_each_field(): void {
		$this->assertFalse( is_field_locked( 'require_2fa' ) );
		$this->assertFalse( is_field_locked( 'two_factor_scope' ) );
		$this->assertFalse( is_field_locked( 'two_factor_unenrolled' ) );

		putenv( 'VIP_SAML_REQUIRE_2FA=false' );
		putenv( 'VIP_SAML_2FA_SCOPE=admins' );
		putenv( 'VIP_SAML_2FA_UNENROLLED=refuse' );

		$this->assertTrue( is_field_locked( 'require_2fa' ), 'false locks too: it is the break-glass off switch' );
		$this->assertTrue( is_field_locked( 'two_factor_scope' ) );
		$this->assertTrue( is_field_locked( 'two_factor_unenrolled' ) );
	}

	public function test_an_empty_or_unrecognized_value_does_not_lock(): void {
		foreach ( [ '', ' ', 'ture', 'enabled' ] as $raw ) {
			putenv( 'VIP_SAML_REQUIRE_2FA=' . $raw );
			putenv( 'VIP_SAML_2FA_SCOPE=' . $raw );
			putenv( 'VIP_SAML_2FA_UNENROLLED=' . $raw );

			$this->assertFalse( is_field_locked( 'require_2fa' ), "require_2fa '$raw'" );
			$this->assertFalse( is_field_locked( 'two_factor_scope' ), "scope '$raw'" );
			$this->assertFalse( is_field_locked( 'two_factor_unenrolled' ), "unenrolled '$raw'" );
		}
	}

	public function test_a_locked_field_keeps_its_stored_value_and_ignores_the_post(): void {
		putenv( 'VIP_SAML_REQUIRE_2FA=false' );
		putenv( 'VIP_SAML_2FA_SCOPE=admins' );
		putenv( 'VIP_SAML_2FA_UNENROLLED=enroll' );
		$GLOBALS['__wp_options'][ \WPVIP\SSO\OPTION_NAME ] = [ 'require_2fa' => true, 'two_factor_scope' => 'all', 'two_factor_unenrolled' => 'refuse' ];

		$clean = sanitize_settings( [ 'require_2fa' => '', 'two_factor_scope' => 'admins', 'two_factor_unenrolled' => 'enroll' ] );

		$this->assertTrue( $clean['require_2fa'] );
		$this->assertSame( 'all', $clean['two_factor_scope'] );
		$this->assertSame( 'refuse', $clean['two_factor_unenrolled'] );
	}

	public function test_a_locked_field_that_was_never_saved_stays_unsaved(): void {
		putenv( 'VIP_SAML_REQUIRE_2FA=true' );
		putenv( 'VIP_SAML_2FA_SCOPE=all' );
		putenv( 'VIP_SAML_2FA_UNENROLLED=refuse' );

		$clean = sanitize_settings( [] );

		$this->assertArrayNotHasKey( 'require_2fa', $clean );
		$this->assertArrayNotHasKey( 'two_factor_scope', $clean );
		$this->assertArrayNotHasKey( 'two_factor_unenrolled', $clean );
	}

	// --- Unavailable notice ----------------------------------------------------

	public function test_saving_on_while_two_factor_is_unavailable_stores_it_and_says_so(): void {
		if ( two_factor_available_for_screen() ) {
			$this->markTestSkipped( 'Two Factor is present in this environment.' );
		}

		$clean = sanitize_settings( [ 'require_2fa' => '1' ] );

		$this->assertTrue( $clean['require_2fa'] );
		$this->assertSame( [ 'vip_sso_two_factor_unavailable' ], array_column( $GLOBALS['__settings_errors'], 'code' ) );
	}

	public function test_saving_off_or_locked_reports_nothing(): void {
		sanitize_settings( [] );
		$this->assertSame( [], $GLOBALS['__settings_errors'] );

		putenv( 'VIP_SAML_REQUIRE_2FA=true' );
		sanitize_settings( [ 'require_2fa' => '1' ] );
		$this->assertSame( [], $GLOBALS['__settings_errors'] );
	}

	public function test_in_the_network_admin_the_notice_waits_in_the_per_user_transient(): void {
		if ( two_factor_available_for_screen() ) {
			$this->markTestSkipped( 'Two Factor is present in this environment.' );
		}

		$GLOBALS['__wp_is_network_admin'] = true;
		sanitize_settings( [ 'require_2fa' => '1' ] );

		$this->assertSame( [], $GLOBALS['__settings_errors'] );
		$this->assertNotEmpty( $GLOBALS['__wp_site_transients'] );
	}

	/**
	 * Q2 (human review 0.17.0): the sentence names what applies, the radio the
	 * screen shows, and that is the stored selection, not a fixed strict value.
	 * With a stored weaker choice and a bad configured value, sign-in uses the
	 * stored one, so the screen must not say the strict mode applies.
	 */
	public function test_the_ignored_value_warning_points_at_the_stored_selection_not_a_fixed_mode(): void {
		putenv( 'VIP_SAML_2FA_SCOPE=editors' );
		putenv( 'VIP_SAML_2FA_UNENROLLED=maybe' );
		$GLOBALS['__wp_options'][ \WPVIP\SSO\OPTION_NAME ] = [ 'two_factor_scope' => 'admins', 'two_factor_unenrolled' => 'enroll' ];

		$html = $this->render();

		$this->assertStringContainsString( '<strong>Warning:</strong> VIP_SAML_2FA_SCOPE is not a recognized value and is ignored. The selection above applies.', $html );
		$this->assertStringContainsString( '<strong>Warning:</strong> VIP_SAML_2FA_UNENROLLED is not a recognized value and is ignored. The selection above applies.', $html );
		$this->assertStringNotContainsString( 'Everyone who signs in with SSO applies', $html );
		$this->assertStringNotContainsString( 'Refuse sign-in applies', $html );
		$this->assertMatchesRegularExpression( '/value="admins"\s+checked=\'checked\'/', $html, 'the selection above is the stored one' );
		$this->assertMatchesRegularExpression( '/value="enroll"\s+checked=\'checked\'/', $html );

		// The runtime logs the ignored value; keep that out of the console.
		$log = (string) tempnam( sys_get_temp_dir(), 'vip-sso-q2' );
		$was = ini_set( 'error_log', $log );

		$this->assertSame( 'admins', \WPVIP\SSO\TwoFactor\scope(), 'and that is what sign-in applies' );
		$this->assertSame( 'enroll', \WPVIP\SSO\TwoFactor\unenrolled_mode() );

		ini_set( 'error_log', (string) $was );
		@unlink( $log ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
	}

	/**
	 * Q1 (human review 0.17.0): a value from a config source that
	 * refuses_source_value() refuses decides nothing at sign-in, so the screen
	 * locks nothing and shows the stored value. The screen and the runtime read
	 * one predicate (env()).
	 */
	public function test_a_refused_config_source_value_locks_nothing_and_the_screen_shows_the_stored_value(): void {
		$log = (string) tempnam( sys_get_temp_dir(), 'vip-sso-q1' );
		$was = ini_set( 'error_log', $log );

		$source = [ 'VIP_SAML_REQUIRE_2FA' => false, 'VIP_SAML_2FA_SCOPE' => 'admins', 'VIP_SAML_2FA_UNENROLLED' => 'enroll' ];

		foreach ( $source as $name => $value ) {
			$this->assertTrue( \WPVIP\SSO\refuses_source_value( $name, $value ), $name . ' is refused from a config source' );
		}

		add_filter(
			'vip_simple_saml_config_source',
			static fn( $value, $name ) => array_key_exists( $name, $source ) ? $source[ $name ] : $value,
			10,
			2
		);
		$GLOBALS['__wp_options'][ \WPVIP\SSO\OPTION_NAME ] = [ 'require_2fa' => true, 'two_factor_scope' => 'all', 'two_factor_unenrolled' => 'refuse' ];

		try {
			$this->assertFalse( is_field_locked( 'require_2fa' ) );
			$this->assertFalse( is_field_locked( 'two_factor_scope' ) );
			$this->assertFalse( is_field_locked( 'two_factor_unenrolled' ) );

			$html = $this->render();

			$this->assertStringNotContainsString( 'disabled', $html );
			$this->assertStringNotContainsString( 'Locked: managed by', $html );
			$this->assertStringNotContainsString( 'is not a recognized value', $html, 'a refused value is not an ignored one: nothing is delivered' );
			$this->assertMatchesRegularExpression( '/value="1"\s+checked=\'checked\'/', $html, 'the stored requirement' );
			$this->assertMatchesRegularExpression( '/value="all"\s+checked=\'checked\'/', $html, 'the stored scope' );
			$this->assertMatchesRegularExpression( '/value="refuse"\s+checked=\'checked\'/', $html, 'the stored mode' );
			$this->assertDoesNotMatchRegularExpression( '/value="(admins|enroll)"\s+checked/', $html );

			// The runtime agrees with what the screen shows.
			$this->assertTrue( \WPVIP\SSO\TwoFactor\required() );
			$this->assertSame( 'all', \WPVIP\SSO\TwoFactor\scope() );
			$this->assertSame( 'refuse', \WPVIP\SSO\TwoFactor\unenrolled_mode() );

			// And a save is not held back by the refused values: the form's own post decides.
			$clean = sanitize_settings( [ 'require_2fa' => '', 'two_factor_scope' => 'admins', 'two_factor_unenrolled' => 'enroll' ] );

			$this->assertFalse( $clean['require_2fa'] );
			$this->assertSame( 'admins', $clean['two_factor_scope'] );
			$this->assertSame( 'enroll', $clean['two_factor_unenrolled'] );
		} finally {
			ini_set( 'error_log', (string) $was );
			@unlink( $log ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		}
	}

	/**
	 * Q3 (human review 0.17.0): the save-and-warn notice names the recovery
	 * from preflight's helper: the kill switch always, the environment variable
	 * only when it can work. Its own process, because Two Factor must be absent
	 * and other tests load a stand-in for it.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_the_unavailable_warning_names_the_recovery(): void {
		$this->assertFalse( two_factor_available_for_screen() );

		sanitize_settings( [ 'require_2fa' => '1' ] );

		$this->assertCount( 1, $GLOBALS['__settings_errors'] );
		$this->assertSame(
			'Two-factor after SSO was saved, but Two Factor is not available on this site, so SSO sign-ins are refused until it is available or this setting is turned off. To recover now: '
				. \WPVIP\SSO\Preflight\two_factor_recovery_text(),
			html_entity_decode( $GLOBALS['__settings_errors'][0]['message'] )
		);
		$this->assertStringContainsString( 'WPVIP_SSO_KILL_SWITCH', $GLOBALS['__settings_errors'][0]['message'], 'the kill switch always works' );
		$this->assertStringContainsString( 'set WPVIP_SSO_REQUIRE_2FA to false in the VIP Dashboard', $GLOBALS['__settings_errors'][0]['message'], 'no constant or config value decides here, so the variable works' );
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_in_the_network_admin_the_queued_notice_carries_the_recovery_too(): void {
		$GLOBALS['__wp_is_network_admin'] = true;

		sanitize_settings( [ 'require_2fa' => '1' ] );

		$queued = array_values( (array) get_site_transient( \WPVIP\SSO\Admin\network_errors_key() ) );

		$this->assertCount( 1, $queued );
		$this->assertStringContainsString( 'To recover now: ', $queued[0] );
		$this->assertStringContainsString( 'WPVIP_SSO_KILL_SWITCH', $queued[0] );
	}

	// --- Markup ----------------------------------------------------------------

	public function test_the_unlocked_field_is_labeled_and_described(): void {
		$html = $this->render();

		$this->assertStringContainsString( '<label>', $html );
		$this->assertStringContainsString( 'Require WordPress two-factor authentication after SSO sign-in', $html );
		$this->assertStringContainsString( 'id="vip-sso-require-2fa"', $html );
		$this->assertStringContainsString( 'aria-describedby="vip-sso-require-2fa-description vip-sso-require-2fa-status"', $html );
		$this->assertStringContainsString( 'id="vip-sso-require-2fa-description"', $html );
		$this->assertStringContainsString( 'id="vip-sso-require-2fa-status"', $html );
		$this->assertStringNotContainsString( 'disabled', $html );
		$this->assertStringNotContainsString( 'Locked: managed by', $html );
		$this->assertStringContainsString( 'ends every current SSO session', $html, 'says what turning it on does' );

		foreach ( [ 'vip-sso-2fa-scope' => 'Who must have two-factor', 'vip-sso-2fa-unenrolled' => 'Users without two-factor' ] as $id => $legend ) {
			$this->assertStringContainsString( '<fieldset id="' . $id . '" aria-describedby="' . $id . '-description">', $html );
			$this->assertStringContainsString( '<legend><strong>' . $legend . '</strong></legend>', $html );
			$this->assertStringContainsString( 'id="' . $id . '-description"', $html );
		}

		$this->assertSame( 4, substr_count( $html, 'type="radio"' ), 'radios are always rendered, never hidden by script' );
		$this->assertStringNotContainsString( '<script', $html );
	}

	public function test_defaults_select_everyone_and_refuse(): void {
		$html = $this->render();

		$this->assertMatchesRegularExpression( '/value="all"\s+checked=\'checked\'/', $html );
		$this->assertMatchesRegularExpression( '/value="refuse"\s+checked=\'checked\'/', $html );
		$this->assertStringNotContainsString( "name=\"vip_simple_saml_settings[require_2fa]\" value=\"1\" checked", $html );
	}

	public function test_saved_values_are_shown(): void {
		$GLOBALS['__wp_options'][ \WPVIP\SSO\OPTION_NAME ] = [ 'require_2fa' => true, 'two_factor_scope' => 'admins', 'two_factor_unenrolled' => 'enroll' ];

		$html = $this->render();

		$this->assertMatchesRegularExpression( '/value="1"\s+checked=\'checked\'/', $html );
		$this->assertMatchesRegularExpression( '/value="admins"\s+checked=\'checked\'/', $html );
		$this->assertMatchesRegularExpression( '/value="enroll"\s+checked=\'checked\'/', $html );
	}

	public function test_a_locked_field_is_disabled_and_says_so_in_text(): void {
		putenv( 'VIP_SAML_REQUIRE_2FA=true' );
		putenv( 'VIP_SAML_2FA_SCOPE=admins' );
		putenv( 'VIP_SAML_2FA_UNENROLLED=enroll' );
		$GLOBALS['__wp_options'][ \WPVIP\SSO\OPTION_NAME ] = [ 'require_2fa' => false, 'two_factor_scope' => 'all', 'two_factor_unenrolled' => 'refuse' ];

		$html = $this->render();

		$this->assertStringContainsString( 'aria-describedby="vip-sso-require-2fa-description vip-sso-require-2fa-locked vip-sso-require-2fa-status"', $html );
		$this->assertStringContainsString( 'id="vip-sso-require-2fa-locked">Locked: managed by <code>VIP_SAML_REQUIRE_2FA</code>', $html );
		$this->assertStringContainsString( 'id="vip-sso-2fa-scope-locked">Locked: managed by <code>VIP_SAML_2FA_SCOPE</code>', $html );
		$this->assertStringContainsString( 'id="vip-sso-2fa-unenrolled-locked">Locked: managed by <code>VIP_SAML_2FA_UNENROLLED</code>', $html );
		$this->assertStringContainsString( 'aria-describedby="vip-sso-2fa-scope-description vip-sso-2fa-scope-locked"', $html );
		$this->assertSame( 5, substr_count( $html, "disabled='disabled'" ), 'checkbox and four radios' );
		$this->assertMatchesRegularExpression( '/value="1"\s+checked=\'checked\'/', $html, 'shows what the environment decides, not the stored value' );
		$this->assertMatchesRegularExpression( '/value="admins"\s+checked=\'checked\'/', $html );
		$this->assertMatchesRegularExpression( '/value="enroll"\s+checked=\'checked\'/', $html );
	}

	public function test_an_unrecognized_value_warns_names_the_setting_and_never_shows_the_value(): void {
		putenv( 'VIP_SAML_REQUIRE_2FA=ture' );
		putenv( 'VIP_SAML_2FA_SCOPE=editors' );
		putenv( 'VIP_SAML_2FA_UNENROLLED=maybe' );
		$GLOBALS['__wp_options'][ \WPVIP\SSO\OPTION_NAME ] = [ 'require_2fa' => true, 'two_factor_scope' => 'admins' ];

		$html = $this->render();

		$this->assertStringNotContainsString( 'disabled', $html );
		$this->assertStringNotContainsString( 'Locked: managed by', $html );
		$this->assertStringContainsString( 'id="vip-sso-require-2fa-ignored"><strong>Warning:</strong> VIP_SAML_REQUIRE_2FA is empty or not a recognized value (use true or false) and is ignored. The checkbox above applies.', $html );
		$this->assertStringContainsString( 'aria-describedby="vip-sso-require-2fa-description vip-sso-require-2fa-ignored vip-sso-require-2fa-status"', $html );
		$this->assertStringContainsString( 'id="vip-sso-2fa-scope-ignored"><strong>Warning:</strong> VIP_SAML_2FA_SCOPE is not a recognized value and is ignored. The selection above applies.', $html );
		$this->assertStringContainsString( 'id="vip-sso-2fa-unenrolled-ignored"><strong>Warning:</strong> VIP_SAML_2FA_UNENROLLED is not a recognized value and is ignored. The selection above applies.', $html );

		foreach ( [ 'ture', 'editors', 'maybe' ] as $value ) {
			$this->assertStringNotContainsString( $value, $html );
		}
	}

	public function test_the_status_line_is_text_not_color_only(): void {
		$html      = $this->render();
		$available = two_factor_available_for_screen();

		$this->assertStringContainsString(
			$available ? '<strong>Status:</strong>' : '<strong>Error:</strong>',
			$html
		);
		$this->assertSame( $available, false !== strpos( $html, 'Two Factor is available on this site.' ) );
		$this->assertSame( ! $available, false !== strpos( $html, 'SSO sign-ins are refused' ) );
	}
}
