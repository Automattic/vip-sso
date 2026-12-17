<?php
/**
 * PA-vip-sso-208: users without a second factor (plan 3.5, 3.6, D2, D10).
 *
 * The `setup` outcome on the challenge page (serve_setup() through
 * serve_challenge(), after an ACS run through the real hooks), the setup
 * session and its limits (capabilities by name, profile and REST guards,
 * application passwords), the setup pass (site, expiry, single use, who may
 * grant) and the `wp vip-sso two-factor` commands.
 *
 * Two Factor is a stand-in (tests/shims/two-factor-core.php), pinned against
 * the real file by the e2e contract spec.
 *
 * @package WPVIP\SSO\Tests
 */

use PHPUnit\Framework\TestCase;

use function WPVIP\SSO\TwoFactor\outcome_for;
use function WPVIP\SSO\TwoFactor\serve_challenge;
use function WPVIP\SSO\TwoFactor\should_refuse_session;
use function WPVIP\SSO\TwoFactorSetup\consume_pass;
use function WPVIP\SSO\TwoFactorSetup\grant_pass;
use function WPVIP\SSO\TwoFactorSetup\guard_profile;
use function WPVIP\SSO\TwoFactorSetup\guard_rest_user;
use function WPVIP\SSO\TwoFactorSetup\email_change_attempted;
use function WPVIP\SSO\TwoFactorSetup\no_application_passwords;
use function WPVIP\SSO\TwoFactorSetup\pass_active;
use function WPVIP\SSO\TwoFactorSetup\pass_hours;
use function WPVIP\SSO\TwoFactorSetup\refuse_pending_email_confirmation;
use function WPVIP\SSO\TwoFactorSetup\refuse_profile_email_change;
use function WPVIP\SSO\TwoFactorSetup\refuse_rest_user_change;
use function WPVIP\SSO\TwoFactorSetup\restrict_setup_caps;
use function WPVIP\SSO\TwoFactorSetup\revoke_pass;
use function WPVIP\SSO\TwoFactorSetup\run_pass_operation;
use function WPVIP\SSO\TwoFactorSetup\session_is_two_factor;

require_once __DIR__ . '/shims/two-factor-core.php';
require_once __DIR__ . '/shims/wp-cli-recorder.php';
require_once dirname( __DIR__ ) . '/src/class-cli.php';
require_once dirname( __DIR__ ) . '/src/class-two-factor-cli.php';

class TwoFactorSetupTest extends TestCase {

	private const USER     = 10;
	private const ADMIN    = 30;
	private const TOTP     = 'Two_Factor_Totp';
	private const COOKIE   = '__Host-vip_sso_2fa_1';
	private const DEEPLINK = 'https://example.com/wp-admin/edit.php?post_type=page';
	private const PASS     = '_vip_sso_2fa_setup_pass';

	/** @var string */
	private $log_file = '';

	/** @var string|false */
	private $previous_log = false;

	protected function setUp(): void {
		$GLOBALS['__wp_filters']           = [];
		$GLOBALS['__wp_options']           = [];
		$GLOBALS['__wp_site_options']      = [];
		$GLOBALS['__wp_users']             = [];
		$GLOBALS['__wp_user_meta']         = [];
		$GLOBALS['__wp_sessions']          = [];
		$GLOBALS['__wp_cookies_set']       = [];
		$GLOBALS['__wp_auth_cookies_sent'] = [];
		$GLOBALS['__wp_object_cache']      = [];
		$GLOBALS['__wp_is_multisite']      = false;
		$GLOBALS['__wp_current_blog']      = 1;
		$GLOBALS['__wp_current_user_id']   = 0;
		$GLOBALS['__wp_session_token']     = '';
		$GLOBALS['__wp_cli_output']        = [];
		$GLOBALS['__saml_instance']        = new class() {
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
		$GLOBALS['__two_factor']           = [
			'providers'    => [],
			'codes'        => [ self::TOTP => '123456' ],
			'rate_limited' => [],
			'processed'    => [],
		];

		$_POST   = [];
		$_GET    = [];
		$_COOKIE = [];

		$this->log_file     = (string) tempnam( sys_get_temp_dir(), 'vip-sso-2fa-setup' );
		$this->previous_log = ini_set( 'error_log', $this->log_file );
	}

	protected function tearDown(): void {
		ini_set( 'error_log', (string) $this->previous_log );
		@unlink( $this->log_file ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		unset( $_SERVER['REQUEST_METHOD'], $GLOBALS['vip_sso_2fa_hold'], $GLOBALS['vip_sso_2fa_setup_form'], $GLOBALS['vip_simple_saml_authenticating'], $GLOBALS['vip_sso_cookie_tokens'] );
		$_POST   = [];
		$_GET     = [];
		$_REQUEST = [];
		$_COOKIE  = [];
		$GLOBALS['__wp_session_token'] = '';
		unset( $GLOBALS['__core_mail_sent'] );
		email_change_attempted( false );
	}

	// --- helpers --------------------------------------------------------------

	private function turn_on( array $extra = [] ): void {
		$GLOBALS['__wp_options'][ \WPVIP\SSO\OPTION_NAME ] = array_merge( [ 'require_2fa' => '1' ], $extra );
	}

	private function user( int $id = self::USER, array $providers = [], bool $admin = true ): WP_User {
		$user             = new WP_User( $id, 'u' . $id . '@example.test' );
		$user->user_login = 'u' . $id;

		if ( $admin ) {
			$user->caps['manage_options'] = true;
			$user->caps['edit_user']      = true;
		}

		$GLOBALS['__wp_users'][ $user->user_email ]  = $user;
		$GLOBALS['__two_factor']['providers'][ $id ] = $providers;

		return $user;
	}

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

	private function acs( WP_User $user, string $location = self::DEEPLINK ): string {
		$GLOBALS['vip_simple_saml_authenticating'] = true;

		wp_set_auth_cookie( $user->ID, true, true );
		unset( $GLOBALS['vip_simple_saml_authenticating'] );

		return apply_filters( 'wp_redirect', $location, 302 );
	}

	private function carry_cookie(): void {
		foreach ( array_reverse( $GLOBALS['__wp_cookies_set'] ) as $cookie ) {
			if ( self::COOKIE === $cookie['name'] && '' !== $cookie['value'] ) {
				$_COOKIE[ self::COOKIE ] = $cookie['value'];

				return;
			}
		}

		$this->fail( 'the ACS set no challenge cookie' );
	}

	private function get(): array {
		$_SERVER['REQUEST_METHOD'] = 'GET';

		return serve_challenge();
	}

	private function post( string $token ): array {
		$_SERVER['REQUEST_METHOD']  = 'POST';
		$_POST['vip_sso_2fa_token'] = $token;

		return serve_challenge();
	}

	private function form_token( array $response ): string {
		$this->assertSame( 1, preg_match( '/name="vip_sso_2fa_token" value="([^"]+)"/', $response['html'], $m ), 'the page carries its form token' );

		return $m[1];
	}

	/**
	 * Sign in at the ACS as a user with no factor and fetch the setup page.
	 *
	 * @param bool $pass Whether an administrator granted a pass first.
	 * @return array The page.
	 */
	private function setup_page( array $mode = [], bool $pass = true ): array {
		$this->turn_on( $mode );
		$user = $this->user( self::USER, [] );

		if ( $pass ) {
			$this->assertTrue( grant_pass( self::USER, 1, 72, 0 ) );
		}

		$this->real_hooks();
		$this->assertStringContainsString( 'action=vip_sso_2fa', $this->acs( $user ) );
		$this->carry_cookie();

		return $this->get();
	}

	private function log_text(): string {
		return (string) file_get_contents( $this->log_file );
	}

	/** Make the request a signed-in one under a session with these keys. */
	private function sign_in_as( int $user_id, array $session ): void {
		$GLOBALS['__wp_current_user_id']                = $user_id;
		$GLOBALS['__wp_session_token']                  = 'tok-' . $user_id;
		$GLOBALS['__wp_sessions'][ $user_id ]['tok-' . $user_id] = array_merge( [ 'login' => time() ], $session );
	}

	private function setup_session( int $user_id = self::USER, int $until = 0 ): void {
		$this->sign_in_as(
			$user_id,
			[
				'vip_saml'              => true,
				'vip_saml_site'         => 1,
				'vip_saml_2fa_setup'    => $until ?: time() + 3000,
			]
		);
	}

	private function pass_meta() {
		return get_user_meta( self::USER, self::PASS, true );
	}

	// --- the outcome table, the setup rows (3.5) -------------------------------

	public function test_mode_enroll_sends_a_user_without_a_factor_to_setup(): void {
		$this->turn_on( [ 'two_factor_unenrolled' => 'enroll' ] );

		$this->assertSame( 'setup', outcome_for( $this->user( self::USER, [] ) ) );
	}

	public function test_mode_refuse_needs_a_live_pass_for_this_site(): void {
		$this->turn_on();
		$user = $this->user( self::USER, [] );

		$this->assertSame( 'refuse', outcome_for( $user ), 'no pass' );

		grant_pass( self::USER, 1, 72, 0 );
		$this->assertSame( 'setup', outcome_for( $user ), 'a pass' );

		update_user_meta( self::USER, self::PASS, [ 'site' => 2, 'until' => time() + 100, 'granted_by' => 0 ] );
		$this->assertSame( 'refuse', outcome_for( $user ), 'a pass for another site' );

		update_user_meta( self::USER, self::PASS, [ 'site' => 1, 'until' => time() - 1, 'granted_by' => 0 ] );
		$this->assertSame( 'refuse', outcome_for( $user ), 'an expired pass' );
	}

	public function test_a_pass_does_not_replace_the_challenge_of_a_user_with_a_factor(): void {
		$this->turn_on();
		$user = $this->user( self::USER, [ self::TOTP ] );
		grant_pass( self::USER, 1, 72, 0 );

		$this->assertSame( 'challenge', outcome_for( $user ) );
	}

	// --- the setup page and the setup session ---------------------------------

	public function test_the_setup_page_shows_one_heading_one_button_and_cancel_and_creates_no_session(): void {
		$page = $this->setup_page();

		$this->assertSame( 200, $page['status'] );
		$this->assertStringContainsString( 'Set up two-factor authentication to continue', $page['html'] );
		$this->assertStringContainsString( 'Continue to set up', $page['html'] );
		$this->assertStringContainsString( 'Cancel sign-in', $page['html'] );
		$this->assertStringContainsString( 'method="post"', $page['html'] );
		$this->assertSame( [], $GLOBALS['__wp_auth_cookies_sent'], 'the ACS sent no cookie' );
		$this->assertSame( [], $GLOBALS['__wp_sessions'][ self::USER ] ?? [], 'a GET (or a prefetch) creates no session' );
		$this->assertNotEmpty( $this->pass_meta(), 'a page view does not spend the pass' );
	}

	public function test_posting_the_form_creates_the_setup_session_and_spends_the_pass(): void {
		$page = $this->setup_page();
		$out  = $this->post( $this->form_token( $page ) );

		$this->assertSame( 'https://example.com/wp-admin/profile.php#two-factor-options', $out['redirect'], 'the profile, not the deep link' );
		$this->assertEmpty( $this->pass_meta(), 'the pass is spent' );
		$this->assertCount( 1, $GLOBALS['__wp_auth_cookies_sent'] );

		$session = array_values( $GLOBALS['__wp_sessions'][ self::USER ] )[0];

		$this->assertTrue( $session['vip_saml'], 'SAML data kept for single logout' );
		$this->assertSame( 'name-id-10', $session['vip_saml_name_id'] );
		$this->assertSame( 'session-index-10', $session['vip_saml_session_index'] );
		$this->assertGreaterThanOrEqual( time() + 3500, $session['vip_saml_2fa_setup'] );
		$this->assertLessThanOrEqual( time() + 3600, $session['vip_saml_2fa_setup'] );
		$this->assertLessThanOrEqual( time() + 3600, $session['expiration'], 'one hour, not the remember-me fortnight' );
		$this->assertArrayNotHasKey( 'vip_saml_2fa', $session, 'never a two-factor session' );
		$this->assertArrayNotHasKey( 'two-factor-login', $session );
		$this->assertArrayNotHasKey( 'vip_saml_2fa_pending', $session );
		$this->assertEmpty( get_user_meta( self::USER, '_vip_sso_2fa_challenge', true ), 'the record is gone' );
	}

	public function test_the_setup_session_is_audited_and_its_login_line_is_not_a_two_factor_login(): void {
		$page = $this->setup_page();
		$this->post( $this->form_token( $page ) );

		$log = $this->log_text();

		$this->assertStringContainsString( '"event":"two_factor_setup_session"', $log );
		$this->assertStringContainsString( '"via":"pass"', $log );
		$this->assertStringContainsString( '"event":"login"', $log );
		$this->assertStringNotContainsString( '"two_factor":true', $log );
		$this->assertStringNotContainsString( 'name-id-10', $log, 'no NameID in the audit' );
	}

	public function test_mode_enroll_needs_no_pass_and_spends_none(): void {
		$this->turn_on( [ 'two_factor_unenrolled' => 'enroll' ] );
		$user = $this->user( self::USER, [] );
		$this->real_hooks();
		$this->acs( $user );
		$this->carry_cookie();
		grant_pass( self::USER, 1, 72, 0 );

		$page = $this->get();
		$out  = $this->post( $this->form_token( $page ) );

		$this->assertArrayHasKey( 'redirect', $out );
		$this->assertNotEmpty( $this->pass_meta(), 'enroll mode never consumes a pass' );
		$this->assertStringContainsString( '"via":"enroll"', $this->log_text() );
	}

	public function test_a_replayed_form_token_creates_no_second_session(): void {
		$page  = $this->setup_page();
		$token = $this->form_token( $page );

		$this->post( $token );
		$_COOKIE = [];
		$again   = $this->post( $token );

		$this->assertSame( 400, $again['status'] );
		$this->assertCount( 1, $GLOBALS['__wp_auth_cookies_sent'] );
	}

	public function test_a_wrong_or_missing_form_token_ends_the_sign_in(): void {
		$this->setup_page();

		$out = $this->post( 'not-the-token' );

		$this->assertSame( 400, $out['status'] );
		$this->assertSame( [], $GLOBALS['__wp_auth_cookies_sent'] );
		$this->assertNotEmpty( $this->pass_meta(), 'a refused post does not spend the pass' );
		$this->assertEmpty( get_user_meta( self::USER, '_vip_sso_2fa_challenge', true ) );
	}

	public function test_a_pass_spent_between_the_page_and_the_post_refuses_the_sign_in(): void {
		$page = $this->setup_page();
		$this->assertTrue( consume_pass( self::USER, 1 ) );

		$out = $this->post( $this->form_token( $page ) );

		$this->assertSame( 403, $out['status'], 'the second sign-in holding one pass loses' );
		$this->assertSame( [], $GLOBALS['__wp_auth_cookies_sent'] );
	}

	public function test_a_pass_revoked_after_the_acs_refuses_at_the_page(): void {
		$this->setup_page();
		$this->assertTrue( revoke_pass( self::USER ) );

		$out = $this->get();

		$this->assertSame( 403, $out['status'] );
		$this->assertStringContainsString( '"reason":"unenrolled"', $this->log_text() );
	}

	public function test_a_factor_enrolled_since_the_acs_ends_the_sign_in_so_the_next_one_is_challenged(): void {
		$page = $this->setup_page();
		$GLOBALS['__two_factor']['providers'][ self::USER ] = [ self::TOTP ];

		$out = $this->post( $this->form_token( $page ) );

		$this->assertSame( 400, $out['status'] );
		$this->assertSame( [], $GLOBALS['__wp_auth_cookies_sent'] );
		$this->assertNotEmpty( $this->pass_meta(), 'nothing spent' );
	}

	public function test_a_second_sign_in_voids_the_first_setup_page(): void {
		$this->turn_on();
		$user = $this->user( self::USER, [] );
		grant_pass( self::USER, 1, 72, 0 );
		$this->real_hooks();

		$this->acs( $user );
		$this->carry_cookie();
		$first = $_COOKIE[ self::COOKIE ];
		$page  = $this->get();

		$this->acs( $user );
		$this->carry_cookie();

		$_COOKIE[ self::COOKIE ] = $first;
		$out                     = $this->post( $this->form_token( $page ) );

		$this->assertSame( 400, $out['status'], 'latest wins: the old cookie no longer matches' );
		$this->assertSame( [], $GLOBALS['__wp_auth_cookies_sent'] );
	}

	public function test_cancel_leaves_the_pass_alone(): void {
		$page = $this->setup_page();

		$this->assertSame( 1, preg_match( '/cancel=([A-Za-z0-9_-]+)/', $page['html'], $m ) );
		$_GET['cancel'] = $m[1];

		$out = $this->get();

		$this->assertSame( 'https://example.com/', $out['redirect'] );
		$this->assertNotEmpty( $this->pass_meta() );
	}

	public function test_the_setup_session_is_never_a_two_factor_session_and_is_refused_after_its_hour(): void {
		$this->turn_on();
		$this->user( self::USER, [] );

		$this->setup_session( self::USER, time() + 600 );
		$GLOBALS['vip_sso_cookie_tokens'][ self::USER ] = [ 'tok-10' => true ];

		$this->assertFalse( session_is_two_factor( self::USER ), 'a setup session cannot grant a pass' );
		$this->assertFalse( should_refuse_session( self::USER ), 'accepted inside its hour' );

		$GLOBALS['__wp_sessions'][ self::USER ]['tok-10']['vip_saml_2fa_setup'] = time() - 1;
		$this->assertTrue( should_refuse_session( self::USER ), 'refused after it' );
	}

	// --- the limits of a setup session (D10, 3.6) --------------------------------

	public function test_a_setup_session_keeps_read_level_0_and_edit_user_on_itself_only(): void {
		$this->setup_session();

		$this->assertSame( [ 'read' ], restrict_setup_caps( [ 'read' ], 'read', self::USER, [] ) );
		$this->assertSame( [ 'level_0' ], restrict_setup_caps( [ 'level_0' ], 'level_0', self::USER, [] ) );
		$this->assertSame( [], restrict_setup_caps( [], 'edit_user', self::USER, [ self::USER ] ), 'oneself' );
		$this->assertSame( [], restrict_setup_caps( [], 'edit_user', self::USER, [ (string) self::USER ] ), 'oneself, as a string' );
	}

	/** @dataProvider refused_caps */
	public function test_a_setup_session_is_refused_everything_else_by_name( string $cap, array $args ): void {
		$this->setup_session();

		$this->assertSame( [ 'do_not_allow' ], restrict_setup_caps( [ $cap ], $cap, self::USER, $args ) );
	}

	public static function refused_caps(): array {
		return [
			'create_app_password'  => [ 'create_app_password', [ self::USER ] ],
			'edit_app_password'    => [ 'edit_app_password', [ self::USER, 'uuid' ] ],
			'delete_app_passwords' => [ 'delete_app_passwords', [ self::USER ] ],
			'edit_users'           => [ 'edit_users', [] ],
			'edit_user on another' => [ 'edit_user', [ 99 ] ],
			'edit_user, no target' => [ 'edit_user', [] ],
			'promote_user'         => [ 'promote_user', [ self::USER ] ],
			'promote_users'        => [ 'promote_users', [] ],
			'manage_options'       => [ 'manage_options', [] ],
			'edit_posts'           => [ 'edit_posts', [] ],
			'install_plugins'      => [ 'install_plugins', [] ],
			'delete_users'         => [ 'delete_users', [] ],
		];
	}

	public function test_the_cap_filter_leaves_other_users_other_sessions_and_a_lapsed_setup_alone(): void {
		$this->setup_session();
		$this->assertSame( [ 'edit_posts' ], restrict_setup_caps( [ 'edit_posts' ], 'edit_posts', 99, [] ), 'a check for another user' );

		$this->sign_in_as( self::USER, [ 'vip_saml' => true, 'vip_saml_2fa' => time() ] );
		$this->assertSame( [ 'edit_posts' ], restrict_setup_caps( [ 'edit_posts' ], 'edit_posts', self::USER, [] ), 'a challenged session keeps its caps' );

		$this->setup_session( self::USER, time() - 5 );
		$this->assertSame( [ 'edit_posts' ], restrict_setup_caps( [ 'edit_posts' ], 'edit_posts', self::USER, [] ), 'the gate refuses a lapsed one; the cap filter is not its job' );
	}

	public function test_the_cap_filter_is_hooked_first_by_the_real_bootstrap(): void {
		$GLOBALS['__wp_filters'] = [];
		\WPVIP\SSO\bootstrap();

		$this->assertSame( 0, has_filter( 'map_meta_cap', 'WPVIP\\SSO\\TwoFactorSetup\\restrict_setup_caps' ) );
		$this->assertSame( 0, has_filter( 'user_profile_update_errors', 'WPVIP\\SSO\\TwoFactorSetup\\guard_profile' ) );
		$this->assertSame( 10, has_filter( 'rest_pre_insert_user', 'WPVIP\\SSO\\TwoFactorSetup\\guard_rest_user' ) );
		$this->assertSame( 10, has_filter( 'wp_is_application_passwords_available_for_user', 'WPVIP\\SSO\\TwoFactorSetup\\no_application_passwords' ) );
		$this->assertSame( 10, has_filter( 'edit_user_profile', 'WPVIP\\SSO\\TwoFactorSetup\\render_pass_row' ) );
		$this->assertSame( 10, has_filter( 'admin_post_vip_sso_2fa_setup', 'WPVIP\\SSO\\TwoFactorSetup\\handle_pass_post' ) );
	}

	private function errors(): object {
		return new class() {
			public $added = [];
			public function add( $code, $message ) {
				$this->added[ $code ] = $message;
			}
		};
	}

	public function test_a_setup_session_cannot_change_the_password_or_email_on_the_profile(): void {
		$this->user( self::USER, [], false );
		$this->setup_session();

		$password = $this->errors();
		guard_profile( $password, true, (object) [ 'ID' => self::USER, 'user_pass' => 'new-secret', 'user_email' => 'u10@example.test' ] );
		$this->assertArrayHasKey( 'vip_sso_2fa_setup_restricted', $password->added );

		$email = $this->errors();
		guard_profile( $email, true, (object) [ 'ID' => self::USER, 'user_email' => 'other@example.test' ] );
		$this->assertArrayHasKey( 'vip_sso_2fa_setup_restricted', $email->added );

		$same = $this->errors();
		guard_profile( $same, true, (object) [ 'ID' => self::USER, 'user_pass' => '', 'user_email' => 'U10@example.test' ] );
		$this->assertSame( [], $same->added, 'an unchanged address (case aside) and no new password pass' );

		$this->assertStringContainsString( '"event":"two_factor_setup_restricted"', $this->log_text() );
		$this->assertStringNotContainsString( 'new-secret', $this->log_text() );
	}

	public function test_a_full_session_may_change_its_password_and_email(): void {
		$this->user( self::USER, [], false );
		$this->sign_in_as( self::USER, [ 'vip_saml' => true, 'vip_saml_2fa' => time() ] );

		$errors = $this->errors();
		guard_profile( $errors, true, (object) [ 'ID' => self::USER, 'user_pass' => 'x', 'user_email' => 'other@example.test' ] );

		$this->assertSame( [], $errors->added );
	}

	public function test_a_setup_session_cannot_change_the_password_or_email_over_rest(): void {
		$this->user( self::USER, [], false );
		$this->setup_session();

		$password = guard_rest_user( (object) [ 'ID' => self::USER, 'user_pass' => 'new-secret' ], null );
		$this->assertInstanceOf( WP_Error::class, $password );
		$this->assertSame( 403, $password->get_error_data()['status'] );

		$email = guard_rest_user( (object) [ 'ID' => self::USER, 'user_email' => 'other@example.test' ], null );
		$this->assertInstanceOf( WP_Error::class, $email );

		$ok = (object) [ 'ID' => self::USER, 'user_email' => 'u10@example.test', 'display_name' => 'Name' ];
		$this->assertSame( $ok, guard_rest_user( $ok, null ), 'a name change is not what the session guards' );

		$this->sign_in_as( self::USER, [ 'vip_saml' => true, 'vip_saml_2fa' => time() ] );
		$full = (object) [ 'ID' => self::USER, 'user_pass' => 'new-secret' ];
		$this->assertSame( $full, guard_rest_user( $full, null ), 'a full session' );
	}

	// --- Fix batch s8: REST and profile email flows (found by the e2e solo run) ---

	private function rest_request( string $method, string $route, array $params ): object {
		return new class( $method, $route, $params ) {
			public function __construct( private string $method, private string $route, private array $params ) {}
			public function get_method() {
				return $this->method;
			}
			public function get_route() {
				return $this->route;
			}
			public function get_param( $key ) {
				return $this->params[ $key ] ?? null;
			}
		};
	}

	public function test_rest_refuses_an_email_or_password_change_before_core_runs_403_rest_forbidden(): void {
		$this->user( self::USER, [], false );
		$this->setup_session();
		$untouched = new \stdClass();

		foreach ( [ '/wp/v2/users/me', '/wp/v2/users/' . self::USER ] as $route ) {
			foreach ( [ 'POST', 'PUT', 'PATCH' ] as $method ) {
				$email = refuse_rest_user_change( $untouched, [], $this->rest_request( $method, $route, [ 'email' => 'other@example.test' ] ) );
				$this->assertInstanceOf( WP_Error::class, $email, "{$method} {$route} email" );
				$this->assertSame( 'rest_forbidden', $email->get_error_code() );
				$this->assertSame( 403, $email->get_error_data()['status'] );

				$password = refuse_rest_user_change( $untouched, [], $this->rest_request( $method, $route, [ 'password' => 'new-secret-value' ] ) );
				$this->assertInstanceOf( WP_Error::class, $password, "{$method} {$route} password" );
				$this->assertSame( 'rest_forbidden', $password->get_error_code() );
			}
		}

		$log = $this->log_text();
		$this->assertStringContainsString( '"event":"two_factor_setup_restricted"', $log );
		$this->assertStringContainsString( '"action":"rest_email"', $log );
		$this->assertStringContainsString( '"action":"rest_password"', $log );
		$this->assertStringNotContainsString( 'new-secret-value', $log );
	}

	public function test_rest_leaves_other_requests_alone(): void {
		$this->user( self::USER, [], false );
		$this->setup_session();
		$untouched = new \stdClass();

		$cases = [
			'a name change'         => [ 'POST', '/wp/v2/users/me', [ 'name' => 'New Name' ] ],
			'the same email'        => [ 'POST', '/wp/v2/users/me', [ 'email' => 'U10@example.test' ] ],
			'an empty password'     => [ 'POST', '/wp/v2/users/me', [ 'password' => '' ] ],
			'a read'                => [ 'GET', '/wp/v2/users/me', [ 'email' => 'other@example.test' ] ],
			'another user'          => [ 'POST', '/wp/v2/users/99', [ 'email' => 'other@example.test' ] ],
			'another route'         => [ 'POST', '/wp/v2/posts/5', [ 'email' => 'other@example.test' ] ],
			'the two-factor routes' => [ 'POST', '/two-factor/1.0/totp', [ 'password' => 'x' ] ],
		];

		foreach ( $cases as $label => [ $method, $route, $params ] ) {
			$this->assertSame( $untouched, refuse_rest_user_change( $untouched, [], $this->rest_request( $method, $route, $params ) ), $label );
		}

		$this->sign_in_as( self::USER, [ 'vip_saml' => true, 'vip_saml_2fa' => time() ] );
		$this->assertSame( $untouched, refuse_rest_user_change( $untouched, [], $this->rest_request( 'POST', '/wp/v2/users/me', [ 'email' => 'other@example.test', 'password' => 'x' ] ) ), 'a full session' );
	}

	public function test_the_rest_guard_is_hooked_before_core_by_the_real_bootstrap(): void {
		$this->real_hooks();
		\WPVIP\SSO\TwoFactorSetup\bootstrap();

		$this->assertArrayHasKey( 0, $GLOBALS['__wp_filters']['rest_request_before_callbacks'], 'priority 0' );
		$this->assertArrayHasKey( 0, $GLOBALS['__wp_filters']['personal_options_update'], 'priority 0, before core at 10' );
		$this->assertArrayHasKey( 0, $GLOBALS['__wp_filters']['admin_init'], 'priority 0' );
	}

	/** Stand-in for core's send_confirmation_on_profile_email() (priority 10 on personal_options_update). */
	private function core_email_flow(): void {
		add_action(
			'personal_options_update',
			function ( $user_id ) {
				$current = get_userdata( (int) $user_id );

				if ( $current->user_email !== wp_unslash( $_POST['email'] ) ) {
					update_user_meta( (int) $user_id, '_new_email', array( 'hash' => 'h', 'newemail' => wp_unslash( $_POST['email'] ) ) );
					$GLOBALS['__core_mail_sent'][] = wp_unslash( $_POST['email'] );
					$_POST['email']                = $current->user_email;
				}
			},
			10
		);
	}

	public function test_a_setup_session_profile_email_change_stores_no_pending_address_and_sends_no_mail(): void {
		$this->user( self::USER, [], false );
		$this->setup_session();
		$this->core_email_flow();
		add_action( 'personal_options_update', '\\WPVIP\\SSO\\TwoFactorSetup\\refuse_profile_email_change', 0 );

		$_POST['email'] = 'attacker@idp.example';
		do_action( 'personal_options_update', self::USER );

		$this->assertSame( 'u10@example.test', $_POST['email'], 'the posted address is put back before core reads it' );
		$this->assertEmpty( get_user_meta( self::USER, '_new_email', true ), 'no _new_email is stored' );
		$this->assertSame( [], $GLOBALS['__core_mail_sent'] ?? [], 'no confirmation mail' );
		$this->assertTrue( email_change_attempted() );
		$this->assertStringContainsString( '"action":"email"', $this->log_text() );
		$this->assertStringContainsString( '"event":"two_factor_setup_restricted"', $this->log_text() );

		$errors = $this->errors();
		guard_profile( $errors, true, (object) [ 'ID' => self::USER, 'user_email' => 'u10@example.test' ] );
		$this->assertSame(
			[ 'vip_sso_2fa_setup_restricted' => 'The email address cannot be changed in a two-factor setup session. Finish setting up, then sign in again.' ],
			$errors->added,
			'the plugin message shows'
		);
	}

	public function test_a_full_session_still_gets_cores_pending_email_flow(): void {
		$this->user( self::USER, [], false );
		$this->sign_in_as( self::USER, [ 'vip_saml' => true, 'vip_saml_2fa' => time() ] );
		$this->core_email_flow();
		add_action( 'personal_options_update', '\\WPVIP\\SSO\\TwoFactorSetup\\refuse_profile_email_change', 0 );

		$_POST['email'] = 'new@example.test';
		do_action( 'personal_options_update', self::USER );

		$this->assertNotEmpty( get_user_meta( self::USER, '_new_email', true ) );
		$this->assertSame( [ 'new@example.test' ], $GLOBALS['__core_mail_sent'] );
		$this->assertFalse( email_change_attempted() );
	}

	public function test_a_setup_session_leaves_an_unchanged_email_post_alone(): void {
		$this->user( self::USER, [], false );
		$this->setup_session();

		$_POST['email'] = 'u10@example.test';
		refuse_profile_email_change( self::USER );

		$this->assertFalse( email_change_attempted() );
		$this->assertStringNotContainsString( 'two_factor_setup_restricted', $this->log_text() );
	}

	public function test_a_setup_session_cannot_confirm_a_pending_email_change(): void {
		$this->user( self::USER, [], false );
		update_user_meta( self::USER, '_new_email', array( 'hash' => 'stale', 'newemail' => 'attacker@idp.example' ) );
		$this->setup_session();

		$_GET     = [ 'newuseremail' => 'stale' ];
		$_REQUEST = [ 'newuseremail' => 'stale' ];
		refuse_pending_email_confirmation();

		$this->assertArrayNotHasKey( 'newuseremail', $_GET, 'core never sees the confirmation hash' );
		$this->assertArrayNotHasKey( 'newuseremail', $_REQUEST );
		$this->assertTrue( email_change_attempted() );
		$this->assertStringContainsString( '"action":"email_confirm"', $this->log_text() );
	}

	public function test_a_full_session_confirmation_link_is_left_to_core(): void {
		$this->user( self::USER, [], false );
		$this->sign_in_as( self::USER, [ 'vip_saml' => true, 'vip_saml_2fa' => time() ] );

		$_GET = [ 'newuseremail' => 'stale' ];
		refuse_pending_email_confirmation();

		$this->assertSame( 'stale', $_GET['newuseremail'] );
		$this->assertFalse( email_change_attempted() );
	}

	public function test_application_passwords_are_off_for_a_setup_session_only(): void {
		$this->setup_session();
		$this->assertFalse( no_application_passwords( true, null ) );

		$this->sign_in_as( self::USER, [ 'vip_saml' => true, 'vip_saml_2fa' => time() ] );
		$this->assertTrue( no_application_passwords( true, null ) );
		$this->assertFalse( no_application_passwords( false, null ), 'never turns one on' );
	}

	// --- the pass (3.5) --------------------------------------------------------

	public function test_a_pass_is_one_site_one_use_and_expires(): void {
		$this->user( self::USER, [] );
		$this->assertTrue( grant_pass( self::USER, 1, 72, 0 ) );

		$pass = $this->pass_meta();
		$this->assertSame( 1, $pass['site'] );
		$this->assertSame( 0, $pass['granted_by'] );
		$this->assertEqualsWithDelta( time() + 72 * 3600, $pass['until'], 5 );

		$this->assertTrue( pass_active( self::USER, 1 ) );
		$this->assertFalse( pass_active( self::USER, 2 ), 'honored on the site that granted it only' );
		$this->assertFalse( consume_pass( self::USER, 2 ), 'and spent on no other' );

		$this->assertTrue( consume_pass( self::USER, 1 ) );
		$this->assertFalse( consume_pass( self::USER, 1 ), 'one use' );
		$this->assertFalse( pass_active( self::USER, 1 ) );

		grant_pass( self::USER, 1, 1, 0 );
		update_user_meta( self::USER, self::PASS, [ 'site' => 1, 'until' => time() - 1, 'granted_by' => 0 ] );
		$this->assertFalse( pass_active( self::USER, 1 ), 'expired' );
		$this->assertFalse( consume_pass( self::USER, 1 ) );
	}

	public function test_the_pass_hours_default_filter_and_clamp(): void {
		$this->assertSame( 72, pass_hours() );
		$this->assertSame( 24, pass_hours( 24 ) );
		$this->assertSame( 168, pass_hours( 5000 ) );
		$this->assertSame( 1, pass_hours( 0 ) );

		add_filter( 'vip_sso_two_factor_setup_pass_hours', fn() => 12 );
		$this->assertSame( 12, pass_hours() );
		$this->assertSame( 24, pass_hours( 24 ), 'an explicit request wins inside the bounds' );

		$GLOBALS['__wp_filters'] = [];
		add_filter( 'vip_sso_two_factor_setup_pass_hours', fn() => 1000 );
		$this->assertSame( 168, pass_hours() );

		$GLOBALS['__wp_filters'] = [];
		add_filter( 'vip_sso_two_factor_setup_pass_hours', fn() => -4 );
		$this->assertSame( 1, pass_hours() );
	}

	public function test_a_grant_is_refused_to_oneself(): void {
		$this->user( self::USER, [] );
		$this->sign_in_as( self::USER, [ 'vip_saml' => true, 'vip_saml_2fa' => time() ] );

		$this->assertFalse( grant_pass( self::USER, 1, 72, self::USER ) );
		$this->assertEmpty( $this->pass_meta() );
		$this->assertStringContainsString( '"event":"two_factor_setup_pass_refused"', $this->log_text() );
		$this->assertStringContainsString( '"reason":"self"', $this->log_text() );
	}

	public function test_a_grant_is_refused_from_a_session_without_two_factor(): void {
		$this->user( self::USER, [] );
		$this->user( self::ADMIN, [ self::TOTP ] );

		$this->sign_in_as( self::ADMIN, [ 'vip_saml' => true, 'vip_saml_2fa_setup' => time() + 600 ] );
		$this->assertFalse( grant_pass( self::USER, 1, 72, self::ADMIN ), 'a setup session' );

		$this->sign_in_as( self::ADMIN, [ 'vip_saml' => true, 'vip_saml_2fa_exempt' => time() ] );
		$this->assertFalse( grant_pass( self::USER, 1, 72, self::ADMIN ), 'an exempt session' );

		$this->sign_in_as( self::ADMIN, [ 'vip_saml' => true ] );
		$this->assertFalse( grant_pass( self::USER, 1, 72, self::ADMIN ), 'an unchallenged one' );

		$GLOBALS['__wp_current_user_id'] = 0;
		$this->assertFalse( grant_pass( self::USER, 1, 72, self::ADMIN ), 'a request not signed in as the granting user' );

		$this->assertEmpty( $this->pass_meta() );
		$this->assertStringContainsString( '"reason":"session"', $this->log_text() );
	}

	public function test_a_grant_from_a_two_factor_session_with_the_capability_succeeds_and_is_audited(): void {
		$this->user( self::USER, [] );
		$this->user( self::ADMIN, [ self::TOTP ] );

		$this->sign_in_as( self::ADMIN, [ 'vip_saml' => true, 'vip_saml_2fa' => time() ] );
		$this->assertTrue( grant_pass( self::USER, 1, 72, self::ADMIN ), 'this plugin\'s challenge' );
		$this->assertSame( self::ADMIN, $this->pass_meta()['granted_by'] );

		revoke_pass( self::USER );

		$this->sign_in_as( self::ADMIN, [ 'two-factor-login' => time() ] );
		$this->assertTrue( grant_pass( self::USER, 1, 72, self::ADMIN ), 'Two Factor\'s own login' );

		$log = $this->log_text();
		$this->assertStringContainsString( '"event":"two_factor_setup_pass_granted"', $log );
		$this->assertStringContainsString( '"by":30', $log );
		$this->assertStringContainsString( '"hours":72', $log );
	}

	public function test_a_grant_needs_the_edit_user_capability_and_a_real_user(): void {
		$this->user( self::USER, [] );
		$this->user( self::ADMIN, [ self::TOTP ], false );
		$this->sign_in_as( self::ADMIN, [ 'vip_saml' => true, 'vip_saml_2fa' => time() ] );

		$this->assertFalse( grant_pass( self::USER, 1, 72, self::ADMIN ), 'no edit_user' );
		$this->assertFalse( grant_pass( 4040, 1, 72, 0 ), 'no such user' );
		$this->assertFalse( grant_pass( self::USER, 0, 72, 0 ), 'no site' );
		$this->assertStringContainsString( '"reason":"capability"', $this->log_text() );
	}

	public function test_revoking_deletes_the_pass_and_says_so(): void {
		$this->user( self::USER, [] );

		$this->assertFalse( revoke_pass( self::USER ), 'none to revoke' );

		grant_pass( self::USER, 1, 72, 0 );
		$this->assertTrue( revoke_pass( self::USER ) );
		$this->assertEmpty( $this->pass_meta() );
		$this->assertStringContainsString( '"event":"two_factor_setup_pass_revoked"', $this->log_text() );
	}

	public function test_the_user_edit_row_operations_check_the_requirement_the_session_and_the_capability(): void {
		$this->turn_on();
		$this->user( self::USER, [] );
		$this->user( self::ADMIN, [ self::TOTP ] );
		$this->sign_in_as( self::ADMIN, [ 'vip_saml' => true, 'vip_saml_2fa' => time() ] );

		$this->assertSame( 'granted', run_pass_operation( self::USER, 'grant' ) );
		$this->assertTrue( pass_active( self::USER, 1 ) );
		$this->assertSame( 'revoked', run_pass_operation( self::USER, 'revoke' ) );
		$this->assertSame( 'refused', run_pass_operation( self::USER, 'revoke' ), 'nothing to revoke' );
		$this->assertSame( 'refused', run_pass_operation( self::USER, 'delete' ), 'an unknown operation' );

		$this->sign_in_as( self::ADMIN, [ 'vip_saml' => true ] );
		$this->assertSame( 'refused', run_pass_operation( self::USER, 'grant' ), 'a session without two-factor' );

		$GLOBALS['__wp_options'] = [];
		$this->sign_in_as( self::ADMIN, [ 'vip_saml' => true, 'vip_saml_2fa' => time() ] );
		$this->assertSame( 'refused', run_pass_operation( self::USER, 'grant' ), 'the requirement is off' );

		$this->turn_on();
		$GLOBALS['__wp_current_user_id'] = 0;
		$this->assertSame( 'refused', run_pass_operation( self::USER, 'grant' ), 'not signed in' );
	}

	// --- WP-CLI: wp vip-sso two-factor ------------------------------------------

	/** @return array{out: array, error: ?string} */
	private function cli( callable $run ): array {
		$GLOBALS['__wp_cli_output'] = [];
		$error                      = null;

		try {
			$run( new \WPVIP\SSO\Two_Factor_CLI() );
		} catch ( WP_CLI_Recorder_Exit $e ) {
			$error = $e->getMessage();
		}

		return [
			'out'   => $GLOBALS['__wp_cli_output'],
			'error' => $error,
		];
	}

	public function test_cli_allow_setup_grants_a_pass_for_this_site(): void {
		$this->turn_on();
		$this->user( self::USER, [] );

		$result = $this->cli( fn( $c ) => $c->allow_setup( [ (string) self::USER ], [ 'hours' => '24' ] ) );

		$this->assertNull( $result['error'] );
		$this->assertTrue( pass_active( self::USER, 1 ) );
		$this->assertEqualsWithDelta( time() + 24 * 3600, $this->pass_meta()['until'], 5 );
		$this->assertSame( 'success', $result['out'][ count( $result['out'] ) - 1 ][0] );

		$by_login = $this->cli( fn( $c ) => $c->allow_setup( [ 'u10' ], [] ) );
		$this->assertNull( $by_login['error'] );
		$this->assertEqualsWithDelta( time() + 72 * 3600, $this->pass_meta()['until'], 5, 'the default' );
	}

	public function test_cli_allow_setup_refuses_bad_input(): void {
		$this->turn_on();
		$this->user( self::USER, [] );

		foreach ( [ '0', '169', 'abc', '-3', '1.5' ] as $hours ) {
			$this->assertNotNull( $this->cli( fn( $c ) => $c->allow_setup( [ (string) self::USER ], [ 'hours' => $hours ] ) )['error'], "hours {$hours}" );
		}

		$this->assertNotNull( $this->cli( fn( $c ) => $c->allow_setup( [ '9999' ], [] ) )['error'], 'no such user' );
		$this->assertNotNull( $this->cli( fn( $c ) => $c->allow_setup( [], [] ) )['error'], 'no user' );
		$this->assertEmpty( $this->pass_meta() );
	}

	public function test_cli_allow_setup_warns_when_it_changes_nothing(): void {
		$this->user( self::USER, [] );
		$off = $this->cli( fn( $c ) => $c->allow_setup( [ (string) self::USER ], [] ) );
		$this->assertContains( 'warning', array_column( $off['out'], 0 ), 'requirement off' );

		$this->turn_on( [ 'two_factor_unenrolled' => 'enroll' ] );
		$enroll = $this->cli( fn( $c ) => $c->allow_setup( [ (string) self::USER ], [] ) );
		$this->assertContains( 'warning', array_column( $enroll['out'], 0 ), 'enroll mode' );
	}

	public function test_cli_revoke_setup(): void {
		$this->user( self::USER, [] );

		$this->assertNotNull( $this->cli( fn( $c ) => $c->revoke_setup( [ (string) self::USER ] ) )['error'], 'none to revoke' );

		grant_pass( self::USER, 1, 72, 0 );
		$this->assertNull( $this->cli( fn( $c ) => $c->revoke_setup( [ (string) self::USER ] ) )['error'] );
		$this->assertEmpty( $this->pass_meta() );
	}

	public function test_cli_unenrolled_lists_in_scope_users_without_a_factor_and_never_a_login_or_email(): void {
		$this->turn_on( [ 'two_factor_scope' => 'admins' ] );
		$this->user( 11, [], true );
		$this->user( 12, [ self::TOTP ], true );
		$this->user( 13, [], false );
		grant_pass( 11, 1, 72, 0 );

		$result = $this->cli( fn( $c ) => $c->unenrolled( [], [ 'format' => 'json' ] ) );
		$items  = $result['out'][0][2];

		$this->assertNull( $result['error'] );
		$this->assertSame( [ 11 ], array_column( $items, 'user_id' ), 'out of scope (13) and enrolled (12) are not listed' );
		$this->assertStringContainsString( 'UTC', $items[0]['pass'] );
		$this->assertSame( [ 'user_id', 'roles', 'pass' ], $result['out'][0][3], 'no login or email column' );

		$ids = $this->cli( fn( $c ) => $c->unenrolled( [], [ 'format' => 'ids' ] ) );
		$this->assertSame( [ 'line', '11' ], $ids['out'][0] );

		$count = $this->cli( fn( $c ) => $c->unenrolled( [], [ 'format' => 'count' ] ) );
		$this->assertSame( [ 'line', '1' ], $count['out'][0] );

		$this->assertNotNull( $this->cli( fn( $c ) => $c->unenrolled( [], [ 'format' => 'xml' ] ) )['error'] );
	}

	public function test_cli_status_reports_the_state(): void {
		$this->turn_on( [ 'two_factor_scope' => 'admins' ] );

		$result = $this->cli( fn( $c ) => $c->status() );
		$rows   = array_column( $result['out'][0][2], 'value', 'key' );

		$this->assertSame( 'on', $rows['require_2fa'] );
		$this->assertSame( 'settings screen', $rows['require_2fa_source'] );
		$this->assertSame( 'admins', $rows['scope'] );
		$this->assertSame( 'refuse', $rows['unenrolled_mode'] );
		$this->assertSame( 'yes', $rows['two_factor_available'] );
		$this->assertSame( '72', $rows['setup_pass_hours'] );
	}
}
