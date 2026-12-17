<?php
/**
 * Human review 0.17.0 Q4: the three two-factor keys (require_2fa,
 * two_factor_scope, two_factor_unenrolled) posted through each real save path.
 *
 * - Single site: the Settings API. register_settings() registers the option
 *   under core's `general` page with sanitize_settings() as its callback, so
 *   core's options.php supplies the capability (`manage_options`) and the
 *   `general-options` nonce, and runs our sanitizer; the test registers the
 *   setting and runs the callback it is given, the way core does.
 * - Network Settings: save_network_settings() on `update_wpmu_options`, which
 *   has no Settings API behind it, so it checks the capability, the nonce and
 *   the network-mode gate itself and then runs the same sanitizer.
 *
 * Each path: capability, nonce, sanitizer, lock rules, and a locked field not
 * overwritten.
 */

use PHPUnit\Framework\TestCase;

use function WPVIP\SSO\Admin\save_network_settings;

use const WPVIP\SSO\OPTION_NAME;

// Shares the function stubs these declare (sanitizer helpers, settings errors, is_network_admin).
require_once __DIR__ . '/AdminSanitizeTest.php';
require_once __DIR__ . '/AdminSsoDebugFieldTest.php';

// Core's nonce check for the Network Settings form: dies on a bad nonce. A test arms
// $GLOBALS['__nonce_ok'] and reads the action it was asked about.
if ( ! function_exists( 'check_admin_referer' ) ) {
	function check_admin_referer( $action = -1, $query_arg = '_wpnonce' ) {
		$GLOBALS['__nonce_actions'][] = $action;

		if ( empty( $GLOBALS['__nonce_ok'] ) ) {
			throw new RuntimeException( 'The link you followed has expired.' );
		}

		return 1;
	}
}

if ( ! function_exists( 'current_user_can' ) ) {
	function current_user_can( $cap ) {
		return in_array( $cap, $GLOBALS['__wp_user_caps'] ?? [], true );
	}
}

class AdminTwoFactorSaveTest extends TestCase {

	private const NAMES = [ 'VIP_SAML_REQUIRE_2FA', 'VIP_SAML_2FA_SCOPE', 'VIP_SAML_2FA_UNENROLLED' ];

	/** @var array */
	private $post_before = [];

	protected function setUp(): void {
		$this->post_before = $_POST;
		$this->reset_state();

		// A network-mode multisite, a network administrator, a good nonce.
		$GLOBALS['__wp_is_multisite'] = true;
		$GLOBALS['__wp_user_caps']    = [ 'manage_network_options' ];
		$GLOBALS['__nonce_ok']        = true;
		add_filter( 'wpsimplesaml_network_activated', '__return_true' );
	}

	protected function tearDown(): void {
		$this->reset_state();
		$_POST = $this->post_before;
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
		$GLOBALS['__wp_user_caps']        = [];
		$GLOBALS['__settings_errors']     = [];
		$GLOBALS['__nonce_actions']       = [];
		$GLOBALS['__nonce_ok']            = false;
		$GLOBALS['__vip_env']             = [];
	}

	/** The Network Settings form posting these values. */
	private function post( array $settings ): void {
		$_POST = [ OPTION_NAME => $settings ];
	}

	/** @return array|null The network option as stored, or null when nothing was written. */
	private function stored() {
		return $GLOBALS['__wp_site_options'][ OPTION_NAME ] ?? null;
	}

	// --- Network Settings: save_network_settings() -----------------------------

	public function test_a_network_save_stores_the_three_keys_after_the_capability_and_the_nonce(): void {
		$this->post( [ 'require_2fa' => '1', 'two_factor_scope' => 'admins', 'two_factor_unenrolled' => 'enroll' ] );

		save_network_settings();

		$stored = $this->stored();

		$this->assertTrue( $stored['require_2fa'] );
		$this->assertSame( 'admins', $stored['two_factor_scope'] );
		$this->assertSame( 'enroll', $stored['two_factor_unenrolled'] );
		$this->assertSame( [ 'siteoptions' ], $GLOBALS['__nonce_actions'], 'the nonce of the Network Settings form was checked' );
	}

	public function test_a_network_save_runs_the_sanitizer_unknown_words_fall_to_the_stricter_choice(): void {
		foreach ( [ 'ADMINS', 'editors', '', [ 'admins' ] ] as $value ) {
			$GLOBALS['__wp_site_options'] = [];
			$this->post( [ 'two_factor_scope' => $value, 'two_factor_unenrolled' => $value ] );

			save_network_settings();

			$this->assertSame( 'all', $this->stored()['two_factor_scope'], 'scope ' . wp_json_encode( $value ) );
			$this->assertSame( 'refuse', $this->stored()['two_factor_unenrolled'], 'mode ' . wp_json_encode( $value ) );
			$this->assertFalse( $this->stored()['require_2fa'], 'an absent box is off' );
		}
	}

	public function test_a_network_save_without_the_capability_writes_nothing_and_asks_for_no_nonce(): void {
		$GLOBALS['__wp_user_caps'] = [ 'manage_options' ]; // A site administrator is not a network administrator.
		$this->post( [ 'require_2fa' => '1', 'two_factor_scope' => 'admins', 'two_factor_unenrolled' => 'enroll' ] );

		save_network_settings();

		$this->assertNull( $this->stored() );
		$this->assertSame( [], $GLOBALS['__nonce_actions'] );
	}

	public function test_a_network_save_with_a_bad_nonce_ends_before_anything_is_written(): void {
		$GLOBALS['__nonce_ok'] = false;
		$this->post( [ 'require_2fa' => '1', 'two_factor_scope' => 'admins', 'two_factor_unenrolled' => 'enroll' ] );

		try {
			save_network_settings();
			$this->fail( 'A bad nonce must end the request.' );
		} catch ( RuntimeException $e ) {
			$this->assertSame( 'The link you followed has expired.', $e->getMessage() );
		}

		$this->assertNull( $this->stored() );
	}

	public function test_a_network_save_outside_network_mode_or_without_our_post_writes_nothing(): void {
		$this->post( [ 'require_2fa' => '1' ] );
		$GLOBALS['__wp_filters'] = []; // Network mode off: the per-site option is the store.

		save_network_settings();
		$this->assertNull( $this->stored(), 'not network mode' );

		add_filter( 'wpsimplesaml_network_activated', '__return_true' );
		$_POST = [];

		save_network_settings();
		$this->assertNull( $this->stored(), 'our fields were not on the form' );
	}

	public function test_a_locked_field_is_not_overwritten_by_a_network_save(): void {
		putenv( 'VIP_SAML_REQUIRE_2FA=true' );
		putenv( 'VIP_SAML_2FA_SCOPE=all' );
		putenv( 'VIP_SAML_2FA_UNENROLLED=refuse' );
		$GLOBALS['__wp_site_options'][ OPTION_NAME ] = [ 'require_2fa' => false, 'two_factor_scope' => 'admins', 'two_factor_unenrolled' => 'enroll' ];

		// Disabled controls post nothing; a hand-made post tries to change all three anyway.
		$this->post( [ 'require_2fa' => '', 'two_factor_scope' => 'admins', 'two_factor_unenrolled' => 'enroll' ] );

		save_network_settings();

		$stored = $this->stored();

		$this->assertFalse( $stored['require_2fa'], 'the stored value is kept' );
		$this->assertSame( 'admins', $stored['two_factor_scope'] );
		$this->assertSame( 'enroll', $stored['two_factor_unenrolled'] );
	}

	public function test_a_locked_field_that_was_never_saved_stays_unsaved_in_a_network_save_and_the_others_still_save(): void {
		putenv( 'VIP_SAML_2FA_SCOPE=admins' );
		$this->post( [ 'require_2fa' => '1', 'two_factor_scope' => 'all', 'two_factor_unenrolled' => 'enroll' ] );

		save_network_settings();

		$stored = $this->stored();

		$this->assertArrayNotHasKey( 'two_factor_scope', $stored, 'locked, never saved: nothing is stored for it' );
		$this->assertTrue( $stored['require_2fa'] );
		$this->assertSame( 'enroll', $stored['two_factor_unenrolled'] );
	}

	// --- Single site: the Settings API ----------------------------------------

	/**
	 * Registers the setting the way admin_init does, with Settings API stand-ins
	 * that keep the arguments, and returns the sanitize callback core would run.
	 *
	 * @return callable
	 */
	private function registered_sanitizer(): callable {
		if ( ! function_exists( 'add_settings_section' ) ) {
			function add_settings_section( $id, $title, $callback, $page, $args = [] ) {
				$GLOBALS['__registered']['sections'][] = $page;
			}
		}

		if ( ! function_exists( 'add_settings_field' ) ) {
			function add_settings_field( $id, $title, $callback, $page, $section = 'default', $args = [] ) {
				$GLOBALS['__registered']['fields'][ $id ] = $page;
			}
		}

		if ( ! function_exists( 'register_setting' ) ) {
			function register_setting( $group, $name, $args = [] ) {
				$GLOBALS['__registered']['settings'][ $name ] = compact( 'group', 'args' );
			}
		}

		$GLOBALS['__registered'] = [ 'sections' => [], 'fields' => [], 'settings' => [] ];

		\WPVIP\SSO\Admin\register_settings();

		return $GLOBALS['__registered']['settings'][ OPTION_NAME ]['args']['sanitize_callback'];
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_the_single_site_form_saves_through_core_options_php_and_our_sanitizer(): void {
		$GLOBALS['__wp_is_multisite'] = false;
		$GLOBALS['__wp_filters']      = [];

		$sanitize = $this->registered_sanitizer();
		$setting  = $GLOBALS['__registered']['settings'][ OPTION_NAME ];

		// Core's `general` page: options.php requires manage_options and the
		// `general-options` nonce before it calls the sanitizer. Nothing of ours
		// widens or replaces either.
		$this->assertSame( 'general', $setting['group'] );
		$this->assertSame( 'WPVIP\\SSO\\Admin\\sanitize_settings', $setting['args']['sanitize_callback'] );
		$this->assertSame( 'general', $GLOBALS['__registered']['fields']['vip_sso_two_factor'], 'the field is on that page' );
		$this->assertFalse( has_filter( 'option_page_capability_general' ), 'the capability filter is not touched' );

		// Sanitizer.
		$clean = $sanitize( [ 'require_2fa' => '1', 'two_factor_scope' => 'admins', 'two_factor_unenrolled' => 'enroll' ] );

		$this->assertTrue( $clean['require_2fa'] );
		$this->assertSame( 'admins', $clean['two_factor_scope'] );
		$this->assertSame( 'enroll', $clean['two_factor_unenrolled'] );

		$clean = $sanitize( [ 'two_factor_scope' => 'ADMINS', 'two_factor_unenrolled' => [ 'enroll' ] ] );

		$this->assertFalse( $clean['require_2fa'] );
		$this->assertSame( 'all', $clean['two_factor_scope'] );
		$this->assertSame( 'refuse', $clean['two_factor_unenrolled'] );
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_the_single_site_form_keeps_a_locked_field_and_never_stores_what_was_posted_for_it(): void {
		$GLOBALS['__wp_is_multisite'] = false;
		$GLOBALS['__wp_filters']      = [];

		$sanitize = $this->registered_sanitizer();

		putenv( 'VIP_SAML_REQUIRE_2FA=false' );
		putenv( 'VIP_SAML_2FA_SCOPE=all' );
		$GLOBALS['__wp_options'][ OPTION_NAME ] = [ 'require_2fa' => true, 'two_factor_scope' => 'admins', 'two_factor_unenrolled' => 'refuse' ];

		$clean = $sanitize( [ 'require_2fa' => '', 'two_factor_scope' => 'admins', 'two_factor_unenrolled' => 'enroll' ] );

		$this->assertTrue( $clean['require_2fa'], 'locked (false is the break-glass off): the stored value is kept, not the post' );
		$this->assertSame( 'admins', $clean['two_factor_scope'], 'locked: the stored value is kept' );
		$this->assertSame( 'enroll', $clean['two_factor_unenrolled'], 'not locked: the post decides' );

		// Never saved and locked: nothing is stored for it.
		$GLOBALS['__wp_options'] = [];

		$clean = $sanitize( [ 'require_2fa' => '1', 'two_factor_scope' => 'admins' ] );

		$this->assertArrayNotHasKey( 'require_2fa', $clean );
		$this->assertArrayNotHasKey( 'two_factor_scope', $clean );
		$this->assertSame( 'refuse', $clean['two_factor_unenrolled'] );
	}
}
