<?php
/**
 * PA-vip-sso-207: opt-in WordPress two-factor after SAML sign-in (core).
 *
 * Settings, the outcome table (plan 3.5), the ACS interception through a
 * stand-in wp_set_auth_cookie() that follows core's order and the hooks the
 * real bootstrap() registers (plan 3.1), the challenge endpoint
 * (serve_challenge(): GET, POST, cancel, bad cookies), single logout, the
 * session gate per cookie scheme and the platform exemption.
 *
 * Two Factor is a stand-in with the same public signatures
 * (tests/shims/two-factor-core.php), pinned against the real file by the e2e
 * contract spec.
 *
 * @package WPVIP\SSO\Tests
 */

use PHPUnit\Framework\TestCase;

use function WPVIP\SSO\parse_flag;
use function WPVIP\SSO\refuses_source_value;
use function WPVIP\SSO\TwoFactor\accepted_providers;
use function WPVIP\SSO\TwoFactor\outcome_for;
use function WPVIP\SSO\TwoFactor\required;
use function WPVIP\SSO\TwoFactor\scope;
use function WPVIP\SSO\TwoFactor\serve_challenge;
use function WPVIP\SSO\TwoFactor\should_refuse_session;
use function WPVIP\SSO\TwoFactor\unenrolled_mode;

require_once __DIR__ . '/shims/two-factor-core.php';

class TwoFactorTest extends TestCase {

	private const USER     = 10;
	private const TOTP     = 'Two_Factor_Totp';
	private const BACKUP   = 'Two_Factor_Backup_Codes';
	private const EMAIL    = 'Two_Factor_Email';
	private const COOKIE   = '__Host-vip_sso_2fa_1';
	private const DEEPLINK = 'https://example.com/wp-admin/edit.php?post_type=page';

	/** @var string */
	private $log_file = '';

	/** @var string|false */
	private $previous_log = false;

	protected function setUp(): void {
		$GLOBALS['__wp_filters']              = [];
		$GLOBALS['__wp_options']              = [];
		$GLOBALS['__wp_site_options']         = [];
		$GLOBALS['__wp_users']                = [];
		$GLOBALS['__wp_user_meta']            = [];
		$GLOBALS['__wp_sessions']             = [];
		$GLOBALS['__wp_cookies_set']          = [];
		$GLOBALS['__wp_auth_cookies_sent']    = [];
		$GLOBALS['__wp_object_cache']         = [];
		$GLOBALS['__wp_is_multisite']         = false;
		$GLOBALS['__wp_current_blog']         = 1;
		$GLOBALS['__wp_current_user_id']      = 0;
		$GLOBALS['__saml_instance']           = new class() {
			public function getNameId() {
				return 'name-id-10';
			}
			public function getNameIdFormat() {
				return 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress';
			}
			public function getSessionIndex() {
				return 'session-index-10';
			}
		};
		$GLOBALS['__two_factor']              = [
			'providers'    => [],
			'codes'        => [
				self::TOTP   => '123456',
				self::BACKUP => 'backup-1',
				self::EMAIL  => '999999',
			],
			'rate_limited' => [],
			'processed'    => [],
		];

		if ( isset( $GLOBALS['wpdb'] ) && method_exists( $GLOBALS['wpdb'], 'reset' ) ) {
			$GLOBALS['wpdb']->reset(); // The challenge spends claims in the replay table; start each test with none.
		}

		$this->log_file     = (string) tempnam( sys_get_temp_dir(), 'vip-sso-2fa' );
		$this->previous_log = ini_set( 'error_log', $this->log_file );
	}

	protected function tearDown(): void {
		ini_set( 'error_log', (string) $this->previous_log );
		@unlink( $this->log_file ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		putenv( 'VIP_SAML_KILL_SWITCH' );
		unset( $_ENV['VIP_SAML_KILL_SWITCH'] );
	}

	// --- helpers --------------------------------------------------------------

	private function turn_on( array $extra = [] ): void {
		$GLOBALS['__wp_options'][ \WPVIP\SSO\OPTION_NAME ] = array_merge( [ 'require_2fa' => '1' ], $extra );
	}

	private function user( int $id = self::USER, array $providers = [ self::TOTP ], bool $admin = true ): WP_User {
		$user             = new WP_User( $id, 'u' . $id . '@example.test' );
		$user->user_login = 'u' . $id;

		if ( $admin ) {
			$user->caps['manage_options'] = true;
		}

		$GLOBALS['__wp_users'][ $user->user_email ]    = $user;
		$GLOBALS['__two_factor']['providers'][ $id ] = $providers;

		return $user;
	}

	/** The real bootstrap()'s hooks, kept to the ones an ACS run needs; their priorities are the real ones. */
	private function real_hooks(): void {
		$GLOBALS['__wp_filters'] = [];
		\WPVIP\SSO\bootstrap();

		$keep                    = [ 'attach_session_information', 'send_auth_cookies', 'wp_redirect', 'set_logged_in_cookie' ];
		$GLOBALS['__wp_filters'] = array_intersect_key( $GLOBALS['__wp_filters'], array_flip( $keep ) );

		foreach ( $GLOBALS['__wp_filters']['set_logged_in_cookie'] as $priority => $callbacks ) {
			$GLOBALS['__wp_filters']['set_logged_in_cookie'][ $priority ] = array_values(
				array_filter( $callbacks, fn( $cb ) => 'WPVIP\\SSO\\Security\\audit_login' === $cb )
			);
		}
	}

	/**
	 * What upstream's action_verify() does after a good response: signon(),
	 * then wp_safe_redirect(), which applies the wp_redirect filter.
	 *
	 * @return string The location the browser is sent to.
	 */
	private function acs( WP_User $user, string $location = self::DEEPLINK ): string {
		$GLOBALS['vip_simple_saml_authenticating'] = true;

		wp_set_auth_cookie( $user->ID, true, true );

		return apply_filters( 'wp_redirect', $location, 302 );
	}

	/** Carry the challenge cookie the ACS set to the next request. */
	private function carry_cookie(): void {
		foreach ( array_reverse( $GLOBALS['__wp_cookies_set'] ) as $cookie ) {
			if ( self::COOKIE === $cookie['name'] && '' !== $cookie['value'] ) {
				$_COOKIE[ self::COOKIE ] = $cookie['value'];

				return;
			}
		}

		$this->fail( 'the ACS set no challenge cookie' );
	}

	private function post( string $code, string $token, string $provider = '' ): array {
		// The challenge POST is its own request: the ACS's "sign-in in progress" flag
		// does not carry over (reset-between-tests.php clears it between tests too).
		unset( $GLOBALS['vip_simple_saml_authenticating'] );

		$_SERVER['REQUEST_METHOD']  = 'POST';
		$_POST['vip_sso_2fa_token'] = $token;
		$_REQUEST['authcode']       = $code;

		if ( '' !== $provider ) {
			$_REQUEST['provider'] = $provider;
		}

		return serve_challenge();
	}

	private function form_token( array $response ): string {
		$this->assertSame( 1, preg_match( '/name="vip_sso_2fa_token" value="([^"]+)"/', $response['html'], $m ), 'the form carries its token' );

		return $m[1];
	}

	private function record( int $user_id = self::USER ) {
		return get_user_meta( $user_id, '_vip_sso_2fa_challenge', true );
	}

	private function log_text(): string {
		return (string) file_get_contents( $this->log_file );
	}

	private function die_code( callable $run ): int {
		try {
			$run();
		} catch ( RuntimeException $e ) {
			return (int) $e->getCode();
		}

		$this->fail( 'expected the request to end' );
	}

	/** Start a challenge for the default user and return the first GET's response. */
	private function challenge( array $providers = [ self::TOTP ] ): array {
		$this->turn_on();
		$this->user( self::USER, $providers );
		$this->real_hooks();

		$this->assertStringContainsString( 'action=vip_sso_2fa', $this->acs( $GLOBALS['__wp_users']['u10@example.test'] ) );

		$this->carry_cookie();

		return serve_challenge();
	}

	// --- settings -------------------------------------------------------------

	public function test_the_requirement_is_off_by_default(): void {
		$this->assertFalse( required() );
		$this->assertSame( 'all', scope() );
		$this->assertSame( 'refuse', unenrolled_mode() );
	}

	public function test_the_settings_screen_value_turns_it_on(): void {
		$this->turn_on();

		$this->assertTrue( required() );
	}

	public function test_a_recognized_env_value_decides_either_way(): void {
		$this->turn_on();
		putenv( 'WPVIP_SSO_REQUIRE_2FA=false' );
		$this->assertFalse( required(), 'the Dashboard variable is the break-glass off' );

		putenv( 'WPVIP_SSO_REQUIRE_2FA=true' );
		$GLOBALS['__wp_options'] = [];
		$this->assertTrue( required(), 'and turns it on without the screen' );
	}

	public function test_an_unrecognized_env_value_is_ignored_and_the_screen_value_applies(): void {
		$this->turn_on();
		putenv( 'WPVIP_SSO_REQUIRE_2FA=maybe' );

		$this->assertTrue( required() );
		$this->assertStringContainsString( 'config_value_ignored', $this->log_text() );
	}

	public function test_scope_and_mode_read_the_screen_then_the_environment(): void {
		$this->turn_on( [ 'two_factor_scope' => 'admins', 'two_factor_unenrolled' => 'enroll' ] );

		$this->assertSame( 'admins', scope() );
		$this->assertSame( 'enroll', unenrolled_mode() );

		putenv( 'WPVIP_SSO_2FA_SCOPE= ALL ' );
		putenv( 'WPVIP_SSO_2FA_UNENROLLED=Refuse' );

		$this->assertSame( 'all', scope() );
		$this->assertSame( 'refuse', unenrolled_mode() );
	}

	public function test_an_unrecognized_scope_or_mode_keeps_the_strict_default(): void {
		putenv( 'WPVIP_SSO_2FA_SCOPE=everyone' );
		putenv( 'WPVIP_SSO_2FA_UNENROLLED=allow' );

		$this->assertSame( 'all', scope() );
		$this->assertSame( 'refuse', unenrolled_mode() );
		$this->assertStringContainsString( 'config_value_ignored', $this->log_text() );

		$this->turn_on( [ 'two_factor_scope' => 'nobody' ] );
		putenv( 'WPVIP_SSO_2FA_SCOPE' );
		$this->assertSame( 'all', scope() );
	}

	public function test_a_config_source_may_only_tighten(): void {
		$source = [];
		add_filter(
			'vip_simple_saml_config_source',
			function ( $value, $name ) use ( &$source ) {
				return array_key_exists( $name, $source ) ? $source[ $name ] : $value;
			}
		);

		$this->turn_on( [ 'two_factor_scope' => 'admins', 'two_factor_unenrolled' => 'enroll' ] );

		$source = [ 'VIP_SAML_REQUIRE_2FA' => false ];
		$this->assertTrue( required(), 'a sourced off is refused: the screen value stays' );

		$source = [
			'VIP_SAML_2FA_SCOPE'      => 'all',
			'VIP_SAML_2FA_UNENROLLED' => 'refuse',
		];
		$this->assertSame( 'all', scope(), 'the strict value is accepted' );
		$this->assertSame( 'refuse', unenrolled_mode() );

		$GLOBALS['__wp_options'] = [];
		$this->turn_on( [ 'two_factor_scope' => 'all' ] );
		$source = [
			'VIP_SAML_2FA_SCOPE'      => 'admins',
			'VIP_SAML_2FA_UNENROLLED' => 'enroll',
		];
		$this->assertSame( 'all', scope(), 'a sourced admins is refused' );
		$this->assertSame( 'refuse', unenrolled_mode(), 'a sourced enroll is refused' );

		$GLOBALS['__wp_options'] = [];
		$source                  = [ 'VIP_SAML_REQUIRE_2FA' => true ];
		$this->assertTrue( required(), 'a sourced on is honored' );
	}

	public function test_refuses_source_value_rules(): void {
		$this->assertTrue( refuses_source_value( 'VIP_SAML_REQUIRE_2FA', false ) );
		$this->assertTrue( refuses_source_value( 'VIP_SAML_REQUIRE_2FA', 'off' ) );
		$this->assertFalse( refuses_source_value( 'VIP_SAML_REQUIRE_2FA', 'yes' ) );
		$this->assertTrue( refuses_source_value( 'VIP_SAML_2FA_SCOPE', 'admins' ) );
		$this->assertTrue( refuses_source_value( 'VIP_SAML_2FA_SCOPE', [ 'all' ] ) );
		$this->assertFalse( refuses_source_value( 'VIP_SAML_2FA_SCOPE', ' ALL ' ) );
		$this->assertTrue( refuses_source_value( 'VIP_SAML_2FA_UNENROLLED', 'enroll' ) );
		$this->assertFalse( refuses_source_value( 'VIP_SAML_2FA_UNENROLLED', 'refuse' ) );
	}

	public function test_the_names_are_frozen_and_mapped(): void {
		$map = \WPVIP\SSO\config_key_map();

		$this->assertSame( 'require_2fa', $map['VIP_SAML_REQUIRE_2FA'] );
		$this->assertSame( 'two_factor_scope', $map['VIP_SAML_2FA_SCOPE'] );
		$this->assertSame( 'two_factor_unenrolled', $map['VIP_SAML_2FA_UNENROLLED'] );
		$this->assertSame( 'WPVIP_SSO_2FA_SCOPE', \WPVIP\SSO\env_var_name( 'VIP_SAML_2FA_SCOPE' ) );
		$this->assertSame( 'WPVIP_SSO_REQUIRE_2FA', \WPVIP\SSO\env_var_name( 'VIP_SAML_REQUIRE_2FA' ) );
	}

	public function test_the_real_bootstrap_registers_the_hold_at_the_documented_priorities(): void {
		$GLOBALS['__wp_filters'] = [];
		\WPVIP\SSO\bootstrap();

		$this->assertSame( PHP_INT_MAX, has_filter( 'send_auth_cookies', 'WPVIP\\SSO\\TwoFactor\\veto_pending_cookies' ) );
		$this->assertSame( PHP_INT_MAX, has_filter( 'wp_redirect', 'WPVIP\\SSO\\TwoFactor\\redirect_to_challenge' ) );
		$this->assertSame( 10, has_filter( 'login_form_vip_sso_2fa', 'WPVIP\\SSO\\TwoFactor\\handle_challenge' ) );
		$this->assertSame( 10, has_filter( 'attach_session_information', 'WPVIP\\SSO\\Security\\attach_saml_session_flag' ) );
		$this->assertSame( 10, has_filter( 'update_user_metadata', 'WPVIP\\SSO\\TwoFactor\\note_enrollment' ), 'enrollment provenance (RT-P-02)' );
		$this->assertSame( 10, has_filter( 'add_user_metadata', 'WPVIP\\SSO\\TwoFactor\\note_enrollment' ) );
		$this->assertSame( 10, has_filter( 'add_option_vip_simple_saml_settings', 'WPVIP\\SSO\\TwoFactor\\note_settings_added' ), 'turn-on time (PA-vip-sso-220)' );
		$this->assertSame( 10, has_filter( 'update_option_vip_simple_saml_settings', 'WPVIP\\SSO\\TwoFactor\\note_settings_updated' ) );
		$this->assertSame( 20, has_filter( 'show_user_profile', 'WPVIP\\SSO\\TwoFactorSetup\\render_confirm_forms' ) );
		$this->assertSame( 10, has_filter( 'admin_post_vip_sso_2fa_confirm', 'WPVIP\\SSO\\TwoFactorSetup\\handle_confirm_post' ) );
	}

	// --- the outcome table (3.5) ------------------------------------------------

	public function test_a_user_with_an_accepted_factor_is_challenged_whatever_the_scope(): void {
		$this->turn_on( [ 'two_factor_scope' => 'admins' ] );
		$editor = $this->user( 11, [ self::TOTP ], false );

		$this->assertSame( 'challenge', outcome_for( $editor ) );
	}

	public function test_email_and_dummy_do_not_count_as_a_factor(): void {
		$this->turn_on();
		$user = $this->user( 12, [ self::EMAIL, 'Two_Factor_Dummy' ] );

		$this->assertSame( [], accepted_providers( $user ) );
		$this->assertSame( 'refuse', outcome_for( $user ), 'Email alone is no factor' );
	}

	public function test_the_accepted_provider_filter_narrows_the_list(): void {
		$this->turn_on();
		$user = $this->user( 13, [ self::TOTP, self::BACKUP ] );

		$this->assertSame( [ self::TOTP, self::BACKUP ], accepted_providers( $user ) );

		add_filter( 'vip_sso_two_factor_accepted_providers', fn( $keys ) => array_values( array_diff( $keys, [ self::BACKUP, 'Not_Available' ] ) ) );
		$this->assertSame( [ self::TOTP ], accepted_providers( $user ) );
	}

	public function test_an_unenrolled_user_out_of_scope_signs_in_normally(): void {
		$this->turn_on( [ 'two_factor_scope' => 'admins' ] );

		$this->assertSame( 'none', outcome_for( $this->user( 14, [], false ) ) );
	}

	public function test_an_unenrolled_admin_is_in_scope_when_scope_is_admins(): void {
		$this->turn_on( [ 'two_factor_scope' => 'admins' ] );

		$this->assertSame( 'refuse', outcome_for( $this->user( 15, [], true ) ) );
	}

	public function test_the_scope_filter_can_put_a_user_out_of_scope(): void {
		$this->turn_on();
		add_filter( 'vip_sso_two_factor_user_in_scope', fn( $in, $user ) => 16 !== $user->ID, 10, 2 );

		$this->assertSame( 'none', outcome_for( $this->user( 16, [], true ) ) );
		$this->assertSame( 'refuse', outcome_for( $this->user( 17, [], true ) ) );
	}

	public function test_enroll_mode_sends_an_unenrolled_user_to_setup(): void {
		$this->turn_on( [ 'two_factor_unenrolled' => 'enroll' ] );

		$this->assertSame( 'setup', outcome_for( $this->user( 18, [], true ) ) );
	}

	public function test_refuse_mode_without_a_pass_refuses(): void {
		$this->turn_on();

		$this->assertSame( 'refuse', outcome_for( $this->user( 19, [], true ) ) );
	}

	public function test_a_missing_user_is_refused(): void {
		$this->turn_on();

		$this->assertSame( 'refuse', outcome_for( false ) );
	}

	// --- the ACS (3.1) ------------------------------------------------------------

	public function test_the_acs_destroys_the_session_sends_no_cookie_and_redirects_to_the_challenge(): void {
		$this->turn_on();
		$this->user();
		$this->real_hooks();

		$location = $this->acs( $GLOBALS['__wp_users']['u10@example.test'] );

		$this->assertSame( [], $GLOBALS['__wp_auth_cookies_sent'], 'no authentication cookie leaves' );
		$this->assertSame( [], $GLOBALS['__wp_sessions'][ self::USER ] ?? [], 'the session upstream created is destroyed' );
		$this->assertSame( 'https://example.com/wp-login.php?action=vip_sso_2fa', $location );
		$this->assertNotSame( '', get_user_meta( self::USER, '_vip_sso_2fa_challenge', true ) );
	}

	public function test_the_record_stores_the_location_upstream_resolved_and_the_saml_data(): void {
		$this->turn_on();
		$this->user();
		$this->real_hooks();

		$this->acs( $GLOBALS['__wp_users']['u10@example.test'], self::DEEPLINK );
		$record = $this->record();

		$this->assertSame( self::DEEPLINK, $record['redirect'], 'RelayState survives' );
		$this->assertSame( 1, $record['site'] );
		$this->assertSame( 'challenge', $record['outcome'] );
		$this->assertSame( 'name-id-10', $record['saml']['name_id'] );
		$this->assertSame( 'session-index-10', $record['saml']['session_index'] );
		$this->assertEqualsWithDelta( time() + 600, $record['expires'], 5 );
		$this->assertSame( 64, strlen( $record['secret'] ), 'only a SHA-256 of the secret is stored' );
	}

	public function test_the_idp_that_signed_the_user_in_is_held_in_the_record_and_carried_to_the_completed_session(): void {
		putenv( 'VIP_SAML_IDP_ENTITY_ID=https://primary.example.test/entity' );
		VIP_SSO_Test_Idps::store( [ VIP_SSO_Test_Idps::entry( 'brand-b' ) ] );
		\WPVIP\SSO\Idps\reset_request_state();

		$this->turn_on();
		$this->user();
		$this->real_hooks();

		\WPVIP\SSO\Idps\with_idp( 'brand-b', fn() => $this->acs( $GLOBALS['__wp_users']['u10@example.test'] ) );

		$this->assertSame( 'brand-b', $this->record()['saml']['idp'], 'hold_session() keeps the field in the record' );

		$this->carry_cookie();
		$token    = $this->form_token( serve_challenge() );
		$response = $this->post( '123456', $token );
		putenv( 'VIP_SAML_IDP_ENTITY_ID' );

		$this->assertArrayHasKey( 'redirect', $response );
		$this->assertSame( 'brand-b', current( $GLOBALS['__wp_sessions'][ self::USER ] )['vip_saml_idp'], 'complete() copies it onto the completed session' );
	}

	/** Verify 0.18.0 r2 R2-07: the identity (entity ID and certificate fingerprints) rides the hold, so the completed session is judged by it, not by the key alone. */
	public function test_the_idp_identity_is_held_in_the_record_and_carried_to_the_completed_session(): void {
		putenv( 'VIP_SAML_IDP_ENTITY_ID=https://primary.example.test/entity' );
		VIP_SSO_Test_Idps::store( [ VIP_SSO_Test_Idps::entry( 'brand-b' ) ] );
		\WPVIP\SSO\Idps\reset_request_state();

		$this->turn_on();
		$this->user();
		$this->real_hooks();

		\WPVIP\SSO\Idps\with_idp( 'brand-b', fn() => $this->acs( $GLOBALS['__wp_users']['u10@example.test'] ) );

		$held = $this->record()['saml']['idp_id'];

		$this->assertIsArray( $held, 'hold_session() keeps the recorded identity in the record' );
		$this->assertSame( VIP_SSO_Test_Idps::entity_id( 'brand-b' ), $held['entity'] );
		$this->assertNotSame( [], $held['certs'], 'with the fingerprints of its signing certificates' );

		$this->carry_cookie();
		$token    = $this->form_token( serve_challenge() );
		$response = $this->post( '123456', $token );
		putenv( 'VIP_SAML_IDP_ENTITY_ID' );

		$this->assertArrayHasKey( 'redirect', $response );
		$this->assertSame( $held, current( $GLOBALS['__wp_sessions'][ self::USER ] )['vip_saml_idp_id'], 'complete() copies it onto the completed session' );
	}

	public function test_a_single_idp_session_has_no_idp_field_after_the_challenge(): void {
		$token = $this->form_token( $this->challenge() );

		$this->post( '123456', $token );

		$this->assertArrayNotHasKey( 'vip_saml_idp', current( $GLOBALS['__wp_sessions'][ self::USER ] ) );
	}

	public function test_the_record_is_written_only_at_the_redirect(): void {
		$this->turn_on();
		$this->user();
		$this->real_hooks();

		$GLOBALS['vip_simple_saml_authenticating'] = true;
		wp_set_auth_cookie( self::USER, true, true );

		$this->assertSame( '', $this->record(), 'upstream never reached the redirect: nothing written, no session' );
		$this->assertSame( [], $GLOBALS['__wp_auth_cookies_sent'] );
	}

	public function test_the_challenge_cookie_is_host_prefixed_http_only_and_lax(): void {
		$this->turn_on();
		$this->user();
		$this->real_hooks();
		$this->acs( $GLOBALS['__wp_users']['u10@example.test'] );

		$cookie = $GLOBALS['__wp_cookies_set'][0];

		$this->assertSame( self::COOKIE, $cookie['name'] );
		$this->assertMatchesRegularExpression( '/^10\.[A-Za-z0-9_-]{43}$/', $cookie['value'] );
		$this->assertSame( '/', $cookie['options']['path'] );
		$this->assertArrayNotHasKey( 'domain', $cookie['options'] );
		$this->assertTrue( $cookie['options']['secure'] );
		$this->assertTrue( $cookie['options']['httponly'] );
		$this->assertSame( 'Lax', $cookie['options']['samesite'] );
	}

	public function test_the_cookie_name_names_the_site_and_drops_the_prefix_on_http(): void {
		$GLOBALS['__is_ssl']          = false;
		$GLOBALS['__wp_current_blog'] = 3;

		$this->assertSame( 'vip_sso_2fa_3', \WPVIP\SSO\TwoFactor\cookie_name() );
	}

	public function test_the_login_line_waits_for_the_completed_session(): void {
		$this->challenge();

		$this->assertStringNotContainsString( '"event":"login"', $this->log_text(), 'no login line at the ACS' );
		$this->assertStringContainsString( '"event":"two_factor_challenge_issued"', $this->log_text() );
	}

	public function test_a_sign_in_that_cannot_set_its_cookie_fails_closed(): void {
		$this->turn_on();
		$this->user();
		$this->real_hooks();
		$GLOBALS['__wp_setcookie_fails'] = true;

		$code = $this->die_code( fn() => $this->acs( $GLOBALS['__wp_users']['u10@example.test'] ) );

		$this->assertSame( 403, $code );
		$this->assertSame( '', $this->record(), 'the record is removed again' );
		$this->assertSame( [], $GLOBALS['__wp_auth_cookies_sent'] );
	}

	public function test_an_unenrolled_user_is_refused_at_the_acs_with_a_403_and_no_session(): void {
		$this->turn_on();
		$this->user( self::USER, [] );
		$this->real_hooks();

		$code = $this->die_code( fn() => $this->acs( $GLOBALS['__wp_users']['u10@example.test'] ) );

		$this->assertSame( 403, $code );
		$this->assertSame( [], $GLOBALS['__wp_auth_cookies_sent'] );
		$this->assertSame( [], $GLOBALS['__wp_sessions'][ self::USER ] ?? [] );
		$this->assertSame( '', $this->record() );
		$this->assertStringContainsString( '"event":"two_factor_refused","reason":"unenrolled","user_id":10', $this->log_text() );
	}

	public function test_enroll_mode_hands_an_unenrolled_user_to_the_setup_path(): void {
		$this->turn_on( [ 'two_factor_unenrolled' => 'enroll' ] );
		$this->user( self::USER, [] );
		$this->real_hooks();

		$this->assertStringContainsString( 'action=vip_sso_2fa', $this->acs( $GLOBALS['__wp_users']['u10@example.test'] ) );
		$this->assertSame( 'setup', $this->record()['outcome'] );
	}

	public function test_a_user_out_of_scope_gets_the_normal_session_marked_exempt(): void {
		$this->turn_on( [ 'two_factor_scope' => 'admins' ] );
		$this->user( self::USER, [], false );
		$this->real_hooks();

		$location = $this->acs( $GLOBALS['__wp_users']['u10@example.test'] );

		$this->assertSame( self::DEEPLINK, $location, 'upstream redirect untouched' );
		$this->assertCount( 1, $GLOBALS['__wp_auth_cookies_sent'], 'the cookie is sent' );

		$session = current( $GLOBALS['__wp_sessions'][ self::USER ] );
		$this->assertTrue( $session['vip_saml'] );
		$this->assertArrayHasKey( 'vip_saml_2fa_exempt', $session );
		$this->assertArrayNotHasKey( 'vip_saml_2fa_pending', $session );
		$this->assertStringContainsString( '"event":"login"', $this->log_text() );
	}

	public function test_the_option_off_changes_nothing_at_the_acs(): void {
		$this->user();
		$this->real_hooks();

		$location = $this->acs( $GLOBALS['__wp_users']['u10@example.test'] );

		$this->assertSame( self::DEEPLINK, $location );
		$this->assertCount( 1, $GLOBALS['__wp_auth_cookies_sent'] );

		$session = current( $GLOBALS['__wp_sessions'][ self::USER ] );
		$this->assertTrue( $session['vip_saml'] );
		$this->assertArrayNotHasKey( 'vip_saml_2fa_pending', $session );
		$this->assertArrayNotHasKey( 'vip_saml_2fa_exempt', $session );
	}

	// --- the challenge: GET -----------------------------------------------------------

	public function test_the_challenge_page_shows_a_labeled_form_without_auto_submit(): void {
		$response = $this->challenge();

		$this->assertSame( 200, $response['status'] );
		$this->assertStringContainsString( '<h2 class="vip-sso-2fa-heading">Two-factor authentication</h2>', $response['html'] );
		$this->assertStringContainsString( '<label for="authcode">', $response['html'] );
		$this->assertStringContainsString( 'autocomplete="one-time-code"', $response['html'] );
		$this->assertStringContainsString( 'Cancel sign-in', $response['html'] );
		$this->assertStringNotContainsString( '<script', $response['html'], 'no auto-submit script (WCAG 3.2.2)' );
		$this->assertStringNotContainsString( 'onpaste', $response['html'] );
	}

	public function test_a_get_lets_the_provider_send_a_code_like_two_factors_own_get(): void {
		$this->challenge();

		$this->assertSame( [ self::TOTP, self::USER, false ], $GLOBALS['__two_factor']['processed'][0] );
	}

	public function test_other_accepted_factors_are_linked_and_email_is_not(): void {
		$response = $this->challenge( [ self::TOTP, self::BACKUP, self::EMAIL ] );

		$this->assertStringContainsString( 'provider=' . self::BACKUP, $response['html'] );
		$this->assertStringNotContainsString( self::EMAIL, $response['html'] );
	}

	public function test_a_requested_provider_the_user_does_not_accept_is_not_shown(): void {
		$this->challenge( [ self::EMAIL, self::TOTP ] );
		$_REQUEST['provider'] = self::EMAIL;

		$response = serve_challenge();

		$this->assertStringContainsString( 'value="' . self::TOTP . '"', $response['html'] );
		$this->assertStringNotContainsString( 'value="' . self::EMAIL . '"', $response['html'] );
	}

	// --- the challenge: POST ------------------------------------------------------------

	public function test_a_passed_code_creates_the_session_with_every_key_and_redirects_to_the_deep_link(): void {
		$token = $this->form_token( $this->challenge() );

		$response = $this->post( '123456', $token );

		$this->assertSame( [ 'redirect' => self::DEEPLINK ], $response );
		$this->assertCount( 1, $GLOBALS['__wp_auth_cookies_sent'], 'the cookie leaves only now' );

		$session = current( $GLOBALS['__wp_sessions'][ self::USER ] );
		$this->assertTrue( $session['vip_saml'] );
		$this->assertSame( 1, $session['vip_saml_site'] );
		$this->assertSame( 'name-id-10', $session['vip_saml_name_id'] );
		$this->assertSame( 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress', $session['vip_saml_name_id_format'] );
		$this->assertSame( 'session-index-10', $session['vip_saml_session_index'] );
		$this->assertArrayHasKey( 'vip_saml_2fa', $session );
		$this->assertArrayHasKey( 'two-factor-login', $session );
		$this->assertSame( self::TOTP, $session['two-factor-provider'] );
		$this->assertArrayNotHasKey( 'vip_saml_2fa_pending', $session );

		$this->assertSame( '', $this->record(), 'the record is consumed' );
		$this->assertSame( '', end( $GLOBALS['__wp_cookies_set'] )['value'], 'and the cookie cleared' );
	}

	public function test_a_passed_code_writes_the_login_line_with_two_factor_and_fires_the_actions(): void {
		$token  = $this->form_token( $this->challenge() );
		$fired  = [];
		$fired2 = [];

		add_action( 'two_factor_user_authenticated', function ( $user, $provider ) use ( &$fired ) {
			$fired[] = [ $user->ID, $provider->get_key() ];
		} );
		add_action( 'vip_sso_two_factor_passed', function ( $user, $key ) use ( &$fired2 ) {
			$fired2[] = [ $user->ID, $key ];
		} );

		$this->post( '123456', $token );

		$this->assertSame( [ [ self::USER, self::TOTP ] ], $fired, 'Two Factor\'s own event (D16)' );
		$this->assertSame( [ [ self::USER, self::TOTP ] ], $fired2 );
		$this->assertMatchesRegularExpression( '/"event":"login".*"two_factor":true/', $this->log_text() );
		$this->assertStringContainsString( '"event":"two_factor_passed"', $this->log_text() );
		$this->assertStringNotContainsString( '123456', $this->log_text(), 'never the code' );
	}

	public function test_a_wrong_code_shows_the_error_with_a_fresh_token_and_no_session(): void {
		$first = $this->challenge();
		$token = $this->form_token( $first );

		$response = $this->post( '000000', $token );

		$this->assertSame( 200, $response['status'] );
		$this->assertStringContainsString( 'id="login_error" role="alert"', $response['html'] );
		$this->assertStringContainsString( 'Invalid verification code', $response['html'] );
		$this->assertNotSame( $token, $this->form_token( $response ) );
		$this->assertSame( [], $GLOBALS['__wp_auth_cookies_sent'] );
		$this->assertNotSame( '', $this->record(), 'the challenge stays open' );
		$this->assertMatchesRegularExpression( '/"event":"two_factor_failed".*"count":1/', $this->log_text() );
	}

	public function test_a_rate_limited_submission_is_not_judged_spends_no_attempt_and_says_how_long_to_wait(): void {
		$token                                     = $this->form_token( $this->challenge() );
		$GLOBALS['__two_factor']['rate_limited'][] = self::USER;
		$GLOBALS['__two_factor']['delay']          = 2.2;

		$response = $this->post( '123456', $token );

		$this->assertSame( 200, $response['status'] );
		$this->assertStringContainsString( 'id="login_error" role="alert"', $response['html'], 'in the existing alert region' );
		$this->assertStringContainsString( 'Too many attempts. Wait a few minutes and try again.', $response['html'], 'one fixed text, not the delay' );
		$this->assertSame( 0, $this->judged(), 'not even the right code is checked while limited' );
		$this->assertSame( [], $GLOBALS['__wp_auth_cookies_sent'] );
		$this->assertNotSame( '', $this->record(), 'the challenge stays open' );
		$this->assertNotSame( $token, $this->form_token( $response ), 'with a fresh form token' );
		$this->assertSame( \WPVIP\SSO\TwoFactor\MAX_ATTEMPTS, $this->attempts_left(), 'every attempt is still there' );
	}

	public function test_a_right_code_after_the_wait_passes_and_the_wait_cost_no_attempt(): void {
		$response                                  = $this->post( '000000', $this->form_token( $this->challenge() ) );
		$GLOBALS['__two_factor']['rate_limited'][] = self::USER;
		$GLOBALS['__two_factor']['delay']          = 1;

		$response = $this->post( '123456', $this->form_token( $response ) );

		// Polling shows no band: whatever the remaining wait, the same words, so the end of the backoff cannot be read off them (PR-182-07).
		foreach ( [ 1, 60, 61, 300, 301, 3600 ] as $delay ) {
			$GLOBALS['__two_factor']['delay'] = $delay;
			$response                         = $this->post( '123456', $this->form_token( $response ) );

			$this->assertStringContainsString( 'Too many attempts. Wait a few minutes and try again.', $response['html'], $delay . ' seconds of backoff' );
			$this->assertStringNotContainsString( 'Wait a minute', $response['html'], $delay . ' seconds of backoff' );
			$this->assertStringNotContainsString( 'several minutes', $response['html'], $delay . ' seconds of backoff' );
		}

		$text = \WPVIP\SSO\TwoFactor\rate_limit_message();

		$this->assertSame( 'Too many attempts. Wait a few minutes and try again.', $text );
		$this->assertSame( 0, preg_match( '/\d/', $text ), 'no number of seconds in the text' );
		$this->assertStringNotContainsString( 'a minute', $text );
		$this->assertStringNotContainsString( 'several', $text );

		$GLOBALS['__two_factor']['rate_limited'] = [];

		$passed = $this->post( '123456', $this->form_token( $response ) );

		$this->assertArrayHasKey( 'redirect', $passed );
		$this->assertCount( 1, $GLOBALS['__wp_auth_cookies_sent'] );
		$this->assertSame( 2, $this->judged(), 'the wrong code and the right one; the limited one was never judged' );
	}

	/** Slots of this challenge's attempt cap that are still free (takes them, so call it last). */
	private function attempts_left(): int {
		$user   = $GLOBALS['__wp_users']['u10@example.test'];
		$record = $this->record();
		$left   = 0;

		while ( \WPVIP\SSO\TwoFactor\take_attempt( $user, $record ) > 0 ) {
			++$left;
		}

		return $left;
	}

	public function test_a_replayed_form_token_voids_the_challenge(): void {
		$token = $this->form_token( $this->challenge() );
		$this->post( '000000', $token );

		$response = $this->post( '123456', $token );

		$this->assertSame( 400, $response['status'] );
		$this->assertSame( [], $GLOBALS['__wp_auth_cookies_sent'] );
		$this->assertSame( '', $this->record() );
	}

	public function test_a_post_without_a_token_voids_the_challenge(): void {
		$this->challenge();

		$response = $this->post( '123456', '' );

		$this->assertSame( 400, $response['status'] );
		$this->assertSame( [], $GLOBALS['__wp_auth_cookies_sent'] );
	}

	public function test_a_provider_the_user_does_not_accept_cannot_pass(): void {
		$token = $this->form_token( $this->challenge( [ self::EMAIL, self::TOTP ] ) );

		$response = $this->post( '999999', $token, self::EMAIL );

		$this->assertSame( [], $GLOBALS['__wp_auth_cookies_sent'], 'the Email code does not open a session' );
		$this->assertSame( self::TOTP, end( $GLOBALS['__two_factor']['processed'] )[0], 'the code was judged by an accepted provider' );
		$this->assertStringContainsString( 'Invalid verification code', $response['html'] );
	}

	public function test_a_backup_code_passes_and_the_session_records_it(): void {
		$token = $this->form_token( $this->challenge( [ self::TOTP, self::BACKUP ] ) );

		$this->post( 'backup-1', $token, self::BACKUP );

		$this->assertSame( self::BACKUP, current( $GLOBALS['__wp_sessions'][ self::USER ] )['two-factor-provider'] );
	}

	// --- the challenge: refused requests --------------------------------------------------

	public function test_a_cookie_of_the_wrong_shape_is_refused_with_one_text(): void {
		$this->challenge();

		foreach ( [ 'garbage', '10.short', '10.' . str_repeat( 'a', 44 ), 'x.' . str_repeat( 'a', 43 ), '' ] as $value ) {
			$_COOKIE[ self::COOKIE ] = $value;
			$response                = serve_challenge();

			$this->assertSame( 400, $response['status'], $value );
			$this->assertStringContainsString( 'This sign-in has expired. Sign in again.', $response['html'] );
		}
	}

	public function test_a_wrong_secret_is_refused_and_does_not_void_the_real_challenge(): void {
		$this->challenge();
		$_COOKIE[ self::COOKIE ] = '10.' . str_repeat( 'A', 43 );

		$this->assertSame( 400, serve_challenge()['status'] );
		$this->assertNotSame( '', $this->record(), 'an anonymous request cannot void a pending challenge' );
	}

	public function test_a_cookie_naming_another_user_is_refused(): void {
		$this->challenge();
		$this->user( 11, [ self::TOTP ] );
		$_COOKIE[ self::COOKIE ] = '11.' . explode( '.', $_COOKIE[ self::COOKIE ] )[1];

		$this->assertSame( 400, serve_challenge()['status'] );
		$this->assertSame( [], $GLOBALS['__wp_auth_cookies_sent'] );
	}

	public function test_a_record_written_by_another_site_is_refused_here(): void {
		$this->challenge();
		$GLOBALS['__wp_current_blog']   = 2;
		$_COOKIE['__Host-vip_sso_2fa_2'] = $_COOKIE[ self::COOKIE ];

		$this->assertSame( 400, serve_challenge()['status'], 'the blog ID is in the cookie name and the record' );

		$GLOBALS['__wp_current_blog'] = 1;
		$this->assertNotSame( '', $this->record() );
	}

	public function test_an_expired_challenge_is_refused_and_removed(): void {
		$this->challenge();
		$record            = $this->record();
		$record['expires'] = time() - 1;
		update_user_meta( self::USER, '_vip_sso_2fa_challenge', $record );

		$this->assertSame( 400, serve_challenge()['status'] );
		$this->assertSame( '', $this->record() );
	}

	public function test_the_latest_sign_in_wins(): void {
		$this->challenge();
		$first = $_COOKIE[ self::COOKIE ];

		$this->acs( $GLOBALS['__wp_users']['u10@example.test'] );
		$this->carry_cookie();
		$second = $_COOKIE[ self::COOKIE ];

		$this->assertNotSame( $first, $second );

		$_COOKIE[ self::COOKIE ] = $first;
		$this->assertSame( 400, serve_challenge()['status'], 'the first sign-in\'s cookie no longer matches' );

		$_COOKIE[ self::COOKIE ] = $second;
		$this->assertSame( 200, serve_challenge()['status'] );
	}

	public function test_turning_the_option_off_mid_challenge_ends_it(): void {
		$this->challenge();
		$GLOBALS['__wp_options'] = [];

		$this->assertSame( 400, serve_challenge()['status'] );
		$this->assertSame( '', $this->record() );
	}

	public function test_the_kill_switch_refuses_the_challenge_and_removes_the_record(): void {
		$this->challenge();
		putenv( 'VIP_SAML_KILL_SWITCH=1' );

		$this->assertSame( 503, $this->die_code( fn() => serve_challenge() ) );
		$this->assertSame( '', $this->record() );
	}

	public function test_cancel_needs_its_own_token_and_is_local_only(): void {
		$response = $this->challenge();
		preg_match( '/cancel=([A-Za-z0-9_-]+)/', $response['html'], $m );

		$_GET['cancel'] = 'wrong';
		$this->assertSame( 400, serve_challenge()['status'] );
		$this->assertNotSame( '', $this->record(), 'a wrong cancel token abandons nothing' );

		$_GET['cancel'] = $m[1];
		$this->assertSame( [ 'redirect' => 'https://example.com/' ], serve_challenge(), 'home, not the IdP' );
		$this->assertSame( '', $this->record() );
	}

	public function test_the_form_token_is_not_a_cancel_token(): void {
		$response = $this->challenge();

		$_GET['cancel'] = $this->form_token( $response );

		$this->assertSame( 400, serve_challenge()['status'] );
	}

	// --- single logout (3.6) ----------------------------------------------------------------

	public function test_slo_deletes_a_pending_challenge_and_a_late_code_finds_none(): void {
		$token = $this->form_token( $this->challenge() );

		\WPVIP\SSO\Security\end_logout_sessions( $GLOBALS['__wp_users']['u10@example.test'], '' );

		$this->assertSame( '', $this->record() );
		$this->assertSame( 400, $this->post( '123456', $token )['status'] );
		$this->assertSame( [], $GLOBALS['__wp_auth_cookies_sent'] );
	}

	public function test_slo_narrowed_to_one_site_deletes_only_that_sites_challenge(): void {
		$GLOBALS['__wp_is_multisite'] = true;
		$this->challenge();

		$GLOBALS['__wp_current_blog'] = 2;
		\WPVIP\SSO\Security\end_logout_sessions( $GLOBALS['__wp_users']['u10@example.test'], '' );
		$this->assertNotSame( '', $this->record(), 'a record written by site 1 survives a narrowed logout on site 2' );

		$GLOBALS['__wp_current_blog'] = 1;
		\WPVIP\SSO\Security\end_logout_sessions( $GLOBALS['__wp_users']['u10@example.test'], '' );
		$this->assertSame( '', $this->record() );
	}

	// --- the form token and the attempt cap (RT-P-03, RT-P-04) -------------------------------

	/** How many codes Two Factor was asked to judge (POST calls to process_provider()). */
	private function judged(): int {
		return count( array_filter( $GLOBALS['__two_factor']['processed'], fn( $call ) => true === $call[2] ) );
	}

	public function test_two_concurrent_consumes_of_one_form_token_let_exactly_one_through(): void {
		$this->challenge();
		$record = $this->record();
		$user   = $GLOBALS['__wp_users']['u10@example.test'];

		$first  = \WPVIP\SSO\TwoFactor\claim_form_token( $user, $record );
		$second = \WPVIP\SSO\TwoFactor\claim_form_token( $user, $record );

		$this->assertSame( \WPVIP\SSO\Store\CLAIMED, $first );
		$this->assertSame( \WPVIP\SSO\Store\DUPLICATE, $second );
	}

	public function test_a_request_that_read_the_record_before_another_spent_the_token_is_refused(): void {
		$token = $this->form_token( $this->challenge() );

		// Request A has read the record and passed the token comparison; request B, same token, runs whole
		// between A's comparison and A's claim.
		$inner = null;
		$GLOBALS['wpdb']->interleave(
			'store:insert_replay',
			function () use ( $token, &$inner ) {
				$inner = $this->post( '000000', $token );
			}
		);

		$outer = $this->post( '000000', $token );

		$this->assertSame( 200, $inner['status'], 'the request that spent the token is judged' );
		$this->assertSame( 400, $outer['status'], 'the one that lost gets the uniform page' );
		$this->assertSame( 1, $this->judged(), 'Two Factor is asked about one code, not two' );
		$this->assertNotSame( '', $this->record(), 'the loser does not end the winner\'s challenge' );
	}

	public function test_poc_03_a_second_post_landing_at_the_record_clear_is_refused(): void {
		$token = $this->form_token( $this->challenge() );

		// Red team 0.17.0 PoC 03: request A is suspended at its own clear of the record, request B (same token) runs.
		$inner = null;
		$GLOBALS['wpdb']->interleave(
			'meta:update:_vip_sso_2fa_challenge',
			function () use ( $token, &$inner ) {
				$inner = $this->post( '000000', $token );
			}
		);

		$outer = $this->post( '000000', $token );

		$this->assertSame( 400, $inner['status'], 'B reaches the token check and finds it spent' );
		$this->assertSame( 200, $outer['status'] );
		$this->assertSame( 1, $this->judged(), 'of two requests that held one token, one code was judged' );
	}

	public function test_two_requests_with_the_right_code_and_one_token_make_one_session(): void {
		$token = $this->form_token( $this->challenge() );

		$inner = null;
		$GLOBALS['wpdb']->interleave(
			'store:insert_replay',
			function () use ( $token, &$inner ) {
				$inner = $this->post( '123456', $token );
			}
		);

		$outer = $this->post( '123456', $token );

		$this->assertArrayHasKey( 'redirect', $inner );
		$this->assertSame( 400, $outer['status'] );
		$this->assertCount( 1, $GLOBALS['__wp_auth_cookies_sent'], 'exactly one session' );
	}

	public function test_the_fifth_attempt_ends_the_challenge_and_a_sixth_finds_none(): void {
		$response = $this->challenge();

		for ( $i = 1; $i <= 4; $i++ ) {
			$response = $this->post( '000000', $this->form_token( $response ) );

			$this->assertSame( 200, $response['status'], "attempt {$i} is judged and the form comes back" );
			$this->assertNotSame( '', $this->record() );
		}

		$last = $this->post( '000000', $this->form_token( $response ) );

		$this->assertSame( 400, $last['status'], 'the fifth attempt ends the challenge' );
		$this->assertSame( '', $this->record() );
		$this->assertSame( 5, $this->judged() );
		$this->assertMatchesRegularExpression( '/"event":"two_factor_refused".*"reason":"too_many_attempts".*"user_id":10/', $this->log_text() );

		// The browser still holds the cookie and the last token; a new sign-in is the only way back.
		$after = $this->post( '123456', $this->form_token( $response ) );

		$this->assertSame( 400, $after['status'] );
		$this->assertSame( 5, $this->judged(), 'the right code is never judged after the cap' );
		$this->assertSame( [], $GLOBALS['__wp_auth_cookies_sent'] );
	}

	public function test_a_right_code_on_the_fifth_attempt_still_passes(): void {
		$response = $this->challenge();

		for ( $i = 1; $i <= 4; $i++ ) {
			$response = $this->post( '000000', $this->form_token( $response ) );
		}

		$passed = $this->post( '123456', $this->form_token( $response ) );

		$this->assertArrayHasKey( 'redirect', $passed, 'four failures leave the fifth attempt open to a right code' );
		$this->assertCount( 1, $GLOBALS['__wp_auth_cookies_sent'] );
	}

	public function test_attempts_are_taken_atomically_five_slots_per_challenge(): void {
		$this->challenge();
		$user   = $GLOBALS['__wp_users']['u10@example.test'];
		$record = $this->record();

		$taken = [];

		for ( $i = 0; $i < 8; $i++ ) {
			$taken[] = \WPVIP\SSO\TwoFactor\take_attempt( $user, $record );
		}

		$this->assertSame( [ 1, 2, 3, 4, 5, 0, 0, 0 ], $taken, 'each slot is won once, then none is left' );

		$other           = $record;
		$other['secret'] = hash( 'sha256', 'another challenge' );

		$this->assertSame( 1, \WPVIP\SSO\TwoFactor\take_attempt( $user, $other ), 'a new challenge starts with its own five' );
	}

	public function test_a_limited_submission_never_ends_the_challenge_however_often_it_repeats(): void {
		$response                                  = $this->challenge();
		$GLOBALS['__two_factor']['rate_limited'][] = self::USER;

		for ( $i = 1; $i <= 8; $i++ ) {
			$response = $this->post( '123456', $this->form_token( $response ) );

			$this->assertSame( 200, $response['status'], "limited request {$i} gets the wait screen" );
		}

		$this->assertSame( 0, $this->judged(), 'no guess is ever judged while limited, so the wait is the cap' );

		$GLOBALS['__two_factor']['rate_limited'] = [];

		$this->assertArrayHasKey( 'redirect', $this->post( '123456', $this->form_token( $response ) ), 'the challenge is still alive' );
	}

	public function test_a_store_that_cannot_claim_fails_closed_before_any_code_is_judged(): void {
		$token = $this->form_token( $this->challenge() );
		$GLOBALS['wpdb']->set_mode( 'table_missing' );

		$response = $this->post( '123456', $token );

		$this->assertSame( 403, $response['status'] );
		$this->assertSame( 0, $this->judged() );
		$this->assertSame( [], $GLOBALS['__wp_auth_cookies_sent'] );
	}

	// --- the kill switch and the cookie's user ID (CH-01) -------------------------------------

	public function test_poc_v01_the_kill_switch_with_a_wrong_secret_deletes_nothing_and_names_nobody(): void {
		$this->challenge();

		$fired = [];
		add_action(
			'vip_sso_two_factor_refused',
			function ( $user, $reason ) use ( &$fired ) {
				$fired[] = ( $user ? $user->ID : 0 ) . ':' . $reason;
			},
			10,
			2
		);

		$_COOKIE[ self::COOKIE ] = self::USER . '.' . str_repeat( 'A', 43 );
		putenv( 'VIP_SAML_KILL_SWITCH=1' );

		$this->assertSame( 503, $this->die_code( fn() => serve_challenge() ) );
		$this->assertIsArray( $this->record(), 'an anonymous request with a made-up secret does not void the victim\'s challenge' );
		$this->assertSame( [ '0:kill_switch' ], $fired, 'and the action does not name the victim' );
		$this->assertMatchesRegularExpression( '/"event":"two_factor_refused".*"reason":"kill_switch".*"user_id":0/', $this->log_text() );
	}

	public function test_the_kill_switch_with_a_cookie_for_another_site_deletes_nothing(): void {
		$this->challenge();
		$GLOBALS['__wp_current_blog'] = 2;
		putenv( 'VIP_SAML_KILL_SWITCH=1' );

		$this->die_code( fn() => serve_challenge() );

		$this->assertIsArray( $this->record(), 'the record belongs to site 1' );
	}

	// --- the session gate (3.4) ----------------------------------------------------------------

	/** @return array<string, array{0: string}> */
	public static function cookie_schemes(): array {
		return [
			'auth'        => [ 'auth' ],
			'secure_auth' => [ 'secure_auth' ],
			'logged_in'   => [ 'logged_in' ],
		];
	}

	private function session( array $data, string $scheme = 'logged_in', int $user_id = 20 ): string {
		$token = 'token-' . $scheme . '-' . count( $GLOBALS['__wp_sessions'][ $user_id ] ?? [] );

		$GLOBALS['__wp_sessions'][ $user_id ][ $token ] = array_merge( [ 'login' => time() ], $data );

		\WPVIP\SSO\Security\record_authenticating_cookie(
			[ 'username' => 'u', 'expiration' => time() + 100, 'token' => $token, 'hmac' => 'h', 'scheme' => $scheme ],
			new WP_User( $user_id, 'u@example.test' )
		);

		return $token;
	}

	/** @dataProvider cookie_schemes */
	public function test_an_unchallenged_saml_session_is_refused_through_every_caller_per_cookie_scheme( string $scheme ): void {
		$this->turn_on();
		$user = $this->user( 20 );
		$this->session( [ 'vip_saml' => true, 'vip_saml_site' => 1 ], $scheme );

		$this->assertTrue( should_refuse_session( 20 ) );
		$this->assertTrue( \WPVIP\SSO\Security\should_refuse_session( 20 ) );

		// determine_current_user.
		$this->assertSame( 0, \WPVIP\SSO\Security\refuse_non_saml_session_on_forced_site( 20 ) );

		// set_current_user.
		$GLOBALS['__wp_current_user_id'] = 20;
		\WPVIP\SSO\Security\refuse_non_saml_session_when_user_set();
		$this->assertSame( 0, get_current_user_id() );

		// The init catch-up, on a single site.
		$GLOBALS['__wp_current_user_id'] = 20;
		$GLOBALS['current_user']         = $user;
		unset( $GLOBALS['vip_sso_session_kept'], $GLOBALS['vip_sso_determine_ran'] );
		\WPVIP\SSO\Security\judge_user_resolved_before_hooks();
		$this->assertSame( 0, get_current_user_id() );
		unset( $GLOBALS['current_user'] );

		// auth_redirect.
		$this->assertStringStartsWith( 'redirect:', $this->redirect_of( fn() => \WPVIP\SSO\Security\redirect_refused_session_to_sign_in( 20 ) ) );
	}

	private function redirect_of( callable $run ): string {
		try {
			$run();
		} catch ( RuntimeException $e ) {
			return $e->getMessage();
		}

		return '';
	}

	/** @dataProvider cookie_schemes */
	public function test_a_challenged_session_is_kept_per_cookie_scheme( string $scheme ): void {
		$this->turn_on();
		$this->user( 20 );
		$this->session( [ 'vip_saml' => true, 'vip_saml_site' => 1, 'vip_saml_2fa' => time() ], $scheme );

		$this->assertFalse( \WPVIP\SSO\Security\should_refuse_session( 20 ) );
		$this->assertSame( 20, \WPVIP\SSO\Security\refuse_non_saml_session_on_forced_site( 20 ) );
	}

	/** @dataProvider cookie_schemes */
	public function test_a_pending_session_is_refused_per_cookie_scheme( string $scheme ): void {
		$this->turn_on();
		$this->user( 20 );
		$this->session( [ 'vip_saml' => true, 'vip_saml_site' => 1, 'vip_saml_2fa_pending' => true, 'vip_saml_2fa' => time() ], $scheme );

		$this->assertTrue( should_refuse_session( 20 ), 'pending wins over any other key' );
	}

	public function test_a_session_from_before_the_option_is_refused_and_kept_when_it_is_off(): void {
		$this->user( 20 );
		$this->session( [ 'vip_saml' => true, 'vip_saml_site' => 1 ] );

		$this->assertFalse( should_refuse_session( 20 ), 'option off: 0.16.0 behavior' );

		$this->turn_on();
		$this->assertTrue( should_refuse_session( 20 ), 'D8: no grandfathering' );
	}

	public function test_a_password_session_is_not_this_gates_business(): void {
		$this->turn_on();
		$this->user( 20 );
		$this->session( [] );

		$this->assertFalse( should_refuse_session( 20 ) );
	}

	public function test_a_request_with_no_cookie_session_is_not_judged(): void {
		$this->turn_on();
		$this->user( 20 );

		$this->assertFalse( should_refuse_session( 20 ), 'token auth, WP-CLI, cron' );
	}

	public function test_every_cookie_of_the_request_is_judged(): void {
		$this->turn_on();
		$this->user( 20 );
		$this->session( [ 'vip_saml' => true, 'vip_saml_site' => 1, 'vip_saml_2fa' => time() ], 'secure_auth' );
		$this->session( [ 'vip_saml' => true, 'vip_saml_site' => 1 ], 'auth' );

		$this->assertTrue( should_refuse_session( 20 ), 'a good cookie does not vouch for a bad one' );
	}

	public function test_a_setup_session_is_kept_only_until_its_expiry(): void {
		$this->turn_on();
		$this->user( 20 );
		$this->session( [ 'vip_saml' => true, 'vip_saml_site' => 1, 'vip_saml_2fa_setup' => time() + 600 ] );
		$this->assertFalse( should_refuse_session( 20 ) );

		$GLOBALS['vip_sso_cookie_tokens'] = [];
		$this->session( [ 'vip_saml' => true, 'vip_saml_site' => 1, 'vip_saml_2fa_setup' => time() - 1 ] );
		$this->assertTrue( should_refuse_session( 20 ) );
	}

	public function test_an_exempt_session_is_kept_only_while_the_user_stays_out_of_scope(): void {
		$this->turn_on( [ 'two_factor_scope' => 'admins' ] );
		$user = $this->user( 20, [], false );
		$this->session( [ 'vip_saml' => true, 'vip_saml_site' => 1, 'vip_saml_2fa_exempt' => time() ] );
		$this->assertFalse( should_refuse_session( 20 ) );

		$user->caps['manage_options'] = true;
		$this->assertTrue( should_refuse_session( 20 ), 'promoted to an administrator since sign-in' );
	}

	public function test_the_gate_is_quiet_during_the_acs_request_itself(): void {
		$this->turn_on();
		$this->user( 20 );
		$this->session( [ 'vip_saml' => true, 'vip_saml_site' => 1 ] );
		$GLOBALS['vip_simple_saml_authenticating'] = true;

		$this->assertFalse( should_refuse_session( 20 ) );
	}

	public function test_a_refused_session_is_audited_once_without_the_token(): void {
		$this->turn_on();
		$this->user( 20 );
		$token = $this->session( [ 'vip_saml' => true, 'vip_saml_site' => 1 ] );

		should_refuse_session( 20 );
		should_refuse_session( 20 );

		$this->assertSame( 1, substr_count( $this->log_text(), '"event":"two_factor_session_refused"' ) );
		$this->assertStringContainsString( '"reason":"unchallenged"', $this->log_text() );
		$this->assertStringNotContainsString( $token, $this->log_text() );
	}

	// --- the platform exemption (3.3) --------------------------------------------------------------

	public function test_the_exemption_answers_per_session_type_with_the_option_on_and_off(): void {
		$expected = [
			'off|saml'     => true,
			'off|password' => false,
			'on|saml'      => false,
			'on|password'  => false,
		];

		foreach ( [ 'off', 'on' ] as $option ) {
			foreach ( [ 'saml', 'password' ] as $type ) {
				$GLOBALS['__wp_options'] = [];
				unset( $GLOBALS['vip_simple_saml_authenticating'] );

				if ( 'on' === $option ) {
					$this->turn_on();
				}

				if ( 'saml' === $type ) {
					$GLOBALS['vip_simple_saml_authenticating'] = true;
				}

				$this->assertSame( $expected[ $option . '|' . $type ], \WPVIP\SSO\Security\custom_sso_for_platform_2fa( null ), $option . '|' . $type );
			}
		}
	}

	public function test_a_customer_exemption_still_passes_through_and_the_kill_switch_still_wins(): void {
		$this->turn_on();
		$GLOBALS['vip_simple_saml_authenticating'] = true;

		$this->assertTrue( \WPVIP\SSO\Security\custom_sso_for_platform_2fa( true ), 'the customer lever is unchanged' );

		putenv( 'VIP_SAML_KILL_SWITCH=1' );
		$this->assertFalse( \WPVIP\SSO\Security\custom_sso_for_platform_2fa( true ) );
	}

	public function test_parse_flag_is_what_the_screen_value_goes_through(): void {
		$this->assertTrue( parse_flag( '1' ) );
		$this->assertNull( parse_flag( '' ) );
	}
}
