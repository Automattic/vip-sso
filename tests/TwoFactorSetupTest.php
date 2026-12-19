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

use function WPVIP\SSO\Security\record_authenticating_cookie;
use function WPVIP\SSO\TwoFactor\is_setup_session;
use function WPVIP\SSO\TwoFactor\outcome_for;
use function WPVIP\SSO\TwoFactor\session_refusal;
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
use function WPVIP\SSO\TwoFactorSetup\restrict_setup_allcaps;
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

		if ( isset( $GLOBALS['wpdb'] ) && method_exists( $GLOBALS['wpdb'], 'reset' ) ) {
			$GLOBALS['wpdb']->reset(); // The setup POST spends a claim in the replay table; start each test with none.
		}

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

	/**
	 * The real bootstrap()'s hooks, cut down to the ones an ACS run needs. A test that
	 * exercises another real hook names it in $also.
	 *
	 * @param string[] $also More hook names to keep.
	 */
	private function real_hooks( array $also = [] ): void {
		$GLOBALS['__wp_filters'] = [];
		\WPVIP\SSO\bootstrap();

		$keep                    = array_merge( [ 'attach_session_information', 'send_auth_cookies', 'wp_redirect', 'set_logged_in_cookie' ], $also );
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

		// The cookie core validated for this request (what the setup limits and the gate read).
		$GLOBALS['vip_sso_cookie_tokens'][ $user_id ] = [ 'tok-' . $user_id => true ];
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

	public function test_two_requests_with_one_setup_form_token_make_one_session(): void {
		$page  = $this->setup_page();
		$token = $this->form_token( $page );

		// The second request reads the same record and passes the hash check while the first is mid-claim
		// (the token was cleared after being judged, so a parallel pair both found it).
		$inner = null;
		$GLOBALS['wpdb']->interleave(
			'store:insert_replay',
			function () use ( $token, &$inner ) {
				$inner = $this->post( $token );
			}
		);

		$outer = $this->post( $token );

		$this->assertArrayHasKey( 'redirect', $inner, 'the request that claims the token goes on' );
		$this->assertSame( 400, $outer['status'], 'the other finds it spent' );
		$this->assertCount( 1, $GLOBALS['__wp_auth_cookies_sent'], 'exactly one setup session' );
		$this->assertSame( 1, substr_count( $this->log_text(), '"event":"two_factor_setup_session"' ) );
		$this->assertEmpty( $this->pass_meta(), 'the pass was spent once, by the winner' );
	}

	public function test_the_setup_form_token_is_spent_in_the_claim_table(): void {
		$page  = $this->setup_page();
		$token = $this->form_token( $page );

		$this->post( $token );

		$this->assertCount( 1, array_filter( $GLOBALS['wpdb']->replay, fn( $row ) => \WPVIP\SSO\Store\KIND_2FA_FORM === (int) ( $row['kind'] ?? 0 ) ), 'one form-token claim row' );
	}

	public function test_an_unavailable_store_refuses_the_setup_post_and_creates_no_session(): void {
		$page  = $this->setup_page();
		$token = $this->form_token( $page );

		$GLOBALS['wpdb']->fault = 'false';
		$out                    = $this->post( $token );

		$this->assertSame( 403, $out['status'], 'the sign-in is refused' );
		$this->assertSame( [], $GLOBALS['__wp_auth_cookies_sent'] );
		$this->assertNotEmpty( $this->pass_meta(), 'a refused post does not spend the pass' );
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
		guard_profile( $same, true, (object) [ 'ID' => self::USER, 'user_pass' => '', 'user_email' => 'u10@example.test' ] );
		$this->assertSame( [], $same->added, 'an unchanged address and no new password pass' );

		$case = $this->errors();
		guard_profile( $case, true, (object) [ 'ID' => self::USER, 'user_email' => 'U10@example.test' ] );
		$this->assertArrayHasKey( 'vip_sso_2fa_setup_restricted', $case->added, 'a case-only difference is a change, as on profile.php (Q11)' );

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
			public function set_method( $method ) {
				$this->method = $method;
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
			'the same email'        => [ 'POST', '/wp/v2/users/me', [ 'email' => 'u10@example.test' ] ],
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


	// --- 0.17.0 fix batch r1a: the session token, the site, the pass, REST (RT-P-01, RT-P-07, Q6, Q7, Q11, CH-02) ---

	/**
	 * A request authenticated by one validated cookie while the LOGGED_IN
	 * cookie is missing, forged, or carries another of the user's sessions.
	 *
	 * @param string $scheme    The scheme core validated: `auth` or `secure_auth`.
	 * @param string $logged_in What wp_get_session_token() would parse from LOGGED_IN.
	 */
	private function setup_session_judged_by_cookie( string $scheme, string $logged_in ): WP_User {
		$user = $this->user( self::USER, [], false );

		$this->setup_session();
		$GLOBALS['__wp_sessions'][ self::USER ]['full-tok'] = [ 'login' => time(), 'vip_saml' => true, 'vip_saml_site' => 1, 'vip_saml_2fa' => time() ];
		unset( $GLOBALS['vip_sso_cookie_tokens'] );

		// wp_get_session_token() parses LOGGED_IN and validates nothing.
		$GLOBALS['__wp_session_token'] = $logged_in;
		record_authenticating_cookie( [ 'token' => 'tok-10', 'scheme' => $scheme ], $user );

		return $user;
	}

	/** @return array<string, array{string, string}> */
	public static function unvalidated_logged_in_cookies(): array {
		return [
			'SECURE_AUTH only'                                      => [ 'secure_auth', '' ],
			'AUTH only'                                             => [ 'auth', '' ],
			'a forged LOGGED_IN token'                              => [ 'secure_auth', 'forged-token' ],
			'a forged LOGGED_IN token, AUTH'                        => [ 'auth', 'forged-token' ],
			'the LOGGED_IN token of the same user\'s full session'  => [ 'secure_auth', 'full-tok' ],
		];
	}

	/** @dataProvider unvalidated_logged_in_cookies */
	public function test_a_setup_session_stays_read_level_whatever_the_logged_in_cookie_says( string $scheme, string $logged_in ): void {
		$this->turn_on();
		$this->setup_session_judged_by_cookie( $scheme, $logged_in );

		$this->assertTrue( is_setup_session(), 'the session that authenticated the request is the setup session' );
		$this->assertFalse( should_refuse_session( self::USER ), 'the gate judges the same token and accepts the live setup session' );

		$this->assertSame( [ 'read' ], restrict_setup_caps( [ 'read' ], 'read', self::USER, [] ) );
		foreach ( [ 'manage_options', 'edit_users', 'promote_users', 'install_plugins', 'create_app_password', 'edit_posts' ] as $cap ) {
			$this->assertSame( [ 'do_not_allow' ], restrict_setup_caps( [ $cap ], $cap, self::USER, [ self::USER ] ), $cap );
		}

		$password = $this->errors();
		guard_profile( $password, true, (object) [ 'ID' => self::USER, 'user_pass' => 'new-secret' ] );
		$this->assertArrayHasKey( 'vip_sso_2fa_setup_restricted', $password->added, 'password change over the profile' );

		$rest = guard_rest_user( (object) [ 'ID' => self::USER, 'user_email' => 'other@example.test' ], null );
		$this->assertInstanceOf( WP_Error::class, $rest, 'email change over REST' );

		$before = refuse_rest_user_change( new \stdClass(), [], $this->rest_request( 'POST', '/wp/v2/users/me', [ 'password' => 'new-secret-value' ] ) );
		$this->assertInstanceOf( WP_Error::class, $before );
		$this->assertSame( 403, $before->get_error_data()['status'] );

		$this->assertFalse( no_application_passwords( true, null ), 'no application passwords' );
	}

	public function test_a_setup_session_minted_through_the_acs_is_still_refused_with_only_the_auth_cookie(): void {
		// The red-team PoC 01 scenario: mint a real setup session, then drop the LOGGED_IN cookie.
		$page = $this->setup_page();
		$this->post( $this->form_token( $page ) );

		$tokens = array_keys( $GLOBALS['__wp_sessions'][ self::USER ] );
		$this->assertCount( 1, $tokens );

		$user = new WP_User( self::USER, 'u10@example.test' );
		$GLOBALS['__wp_current_user_id'] = self::USER;
		$GLOBALS['__wp_session_token']   = '';
		unset( $GLOBALS['vip_sso_cookie_tokens'] );
		record_authenticating_cookie( [ 'token' => (string) $tokens[0], 'scheme' => 'secure_auth' ], $user );

		$this->assertTrue( is_setup_session() );
		$this->assertSame( [ 'do_not_allow' ], restrict_setup_caps( [ 'manage_options' ], 'manage_options', self::USER, [] ) );
		$this->assertFalse( no_application_passwords( true, null ) );

		$errors = $this->errors();
		guard_profile( $errors, true, (object) [ 'ID' => self::USER, 'user_pass' => 'new-secret' ] );
		$this->assertArrayHasKey( 'vip_sso_2fa_setup_restricted', $errors->added );
	}

	public function test_a_signed_in_request_with_no_established_token_is_restricted_while_the_user_holds_a_live_setup_session(): void {
		$this->user( self::USER, [], false );
		$this->setup_session();
		unset( $GLOBALS['vip_sso_cookie_tokens'] );
		$GLOBALS['__wp_session_token'] = 'tok-10';

		$this->assertTrue( is_setup_session(), 'a LOGGED_IN token nothing validated does not establish a session' );
		$this->assertSame( [ 'do_not_allow' ], restrict_setup_caps( [ 'manage_options' ], 'manage_options', self::USER, [] ) );

		// An unvalidated marker (a cookie with no token) is the same.
		$GLOBALS['vip_sso_cookie_tokens'][ self::USER ] = [ '' => true ];
		$this->assertTrue( is_setup_session() );

		// A user with no live setup session is left alone, and so is a lapsed one.
		$this->sign_in_as( self::USER, [ 'vip_saml' => true, 'vip_saml_2fa' => time() ] );
		unset( $GLOBALS['vip_sso_cookie_tokens'] );
		$this->assertFalse( is_setup_session() );

		$this->setup_session( self::USER, time() - 5 );
		unset( $GLOBALS['vip_sso_cookie_tokens'] );
		$this->assertFalse( is_setup_session(), 'a lapsed setup session restricts nothing' );

		// The ACS request itself is not a signed-in request.
		$this->setup_session();
		unset( $GLOBALS['vip_sso_cookie_tokens'] );
		$GLOBALS['vip_simple_saml_authenticating'] = true;
		$this->assertFalse( is_setup_session() );
	}

	public function test_a_full_session_is_unaffected_even_when_the_user_holds_a_setup_session_elsewhere(): void {
		$this->user( self::USER, [], false );
		$this->setup_session();

		// Another browser's full session, the one that authenticated this request.
		$GLOBALS['__wp_sessions'][ self::USER ]['full-tok'] = [ 'login' => time(), 'vip_saml' => true, 'vip_saml_site' => 1, 'vip_saml_2fa' => time() ];
		$GLOBALS['vip_sso_cookie_tokens']                   = [ self::USER => [ 'full-tok' => true ] ];
		$GLOBALS['__wp_session_token']                      = 'full-tok';

		$this->assertFalse( is_setup_session() );
		$this->assertSame( [ 'manage_options' ], restrict_setup_caps( [ 'manage_options' ], 'manage_options', self::USER, [] ) );
		$this->assertTrue( no_application_passwords( true, null ) );

		$errors = $this->errors();
		guard_profile( $errors, true, (object) [ 'ID' => self::USER, 'user_pass' => 'new-secret', 'user_email' => 'other@example.test' ] );
		$this->assertSame( [], $errors->added );

		// A request authenticated by both cookies, one of them the setup session, is restricted (fail closed).
		$GLOBALS['vip_sso_cookie_tokens'][ self::USER ]['tok-10'] = true;
		$this->assertTrue( is_setup_session() );
	}

	public function test_the_grant_check_reads_the_validated_session_not_the_logged_in_cookie(): void {
		$this->user( self::USER, [] );
		$this->user( self::ADMIN, [ self::TOTP ] );

		// The administrator's request is authenticated by a password-only session; the LOGGED_IN cookie names a code session.
		$this->sign_in_as( self::ADMIN, [ 'vip_saml' => true ] );
		$GLOBALS['__wp_sessions'][ self::ADMIN ]['code-tok'] = [ 'login' => time(), 'vip_saml' => true, 'vip_saml_2fa' => time() ];
		$GLOBALS['__wp_session_token']                        = 'code-tok';

		$this->assertFalse( session_is_two_factor( self::ADMIN ) );
		$this->assertFalse( grant_pass( self::USER, 1, 72, self::ADMIN ) );
		$this->assertEmpty( $this->pass_meta() );

		// With no validated cookie there is no session to call a code session.
		unset( $GLOBALS['vip_sso_cookie_tokens'] );
		$GLOBALS['__wp_session_token'] = 'code-tok';
		$this->assertFalse( session_is_two_factor( self::ADMIN ) );
	}

	// --- RT-P-07: a setup session is valid on the site that granted it only ---

	public function test_a_setup_session_from_site_b_is_refused_on_site_c(): void {
		$session = [ 'vip_saml' => true, 'vip_saml_site' => 2, 'vip_saml_2fa_setup' => time() + 600 ];

		$GLOBALS['__wp_current_blog'] = 2;
		$this->assertNull( session_refusal( $session, self::USER ), 'the site that granted it' );

		$GLOBALS['__wp_current_blog'] = 3;
		$this->assertSame( 'setup_site', session_refusal( $session, self::USER ), 'a sibling site' );

		unset( $session['vip_saml_site'] );
		$GLOBALS['__wp_current_blog'] = 2;
		$this->assertSame( 'setup_site', session_refusal( $session, self::USER ), 'a session with no site fails closed' );

		$expired = [ 'vip_saml' => true, 'vip_saml_site' => 2, 'vip_saml_2fa_setup' => time() - 1 ];
		$this->assertSame( 'setup_expired', session_refusal( $expired, self::USER ), 'on its own site it still ends after its hour' );
	}

	public function test_the_gate_refuses_a_setup_session_on_a_sibling_site_and_logs_the_reason(): void {
		$this->turn_on();
		$this->user( self::USER, [] );
		$this->setup_session();
		$GLOBALS['__wp_current_blog'] = 3;

		$this->assertTrue( should_refuse_session( self::USER ) );

		$GLOBALS['__wp_current_blog'] = 1;
		unset( $GLOBALS['vip_sso_refused_sessions'] );
		$this->assertFalse( should_refuse_session( self::USER ), 'the granting site accepts it' );
	}

	// --- Q6: the handler refuses what the row would not offer ---

	public function test_a_grant_by_a_person_is_refused_for_a_user_with_an_accepted_factor(): void {
		$this->turn_on();
		$this->user( self::USER, [ self::TOTP ] );
		$this->user( self::ADMIN, [ self::TOTP ] );
		$this->sign_in_as( self::ADMIN, [ 'vip_saml' => true, 'vip_saml_2fa' => time() ] );

		$this->assertFalse( grant_pass( self::USER, 1, 72, self::ADMIN ) );
		$this->assertEmpty( $this->pass_meta(), 'no pass is stored for a user who has a factor' );
		$this->assertStringContainsString( '"event":"two_factor_setup_pass_refused"', $this->log_text() );
		$this->assertStringContainsString( '"reason":"has_factor"', $this->log_text() );
		$this->assertSame( 'refused', run_pass_operation( self::USER, 'grant' ), 'through the handler operation too' );
		$this->assertEmpty( $this->pass_meta() );
	}

	/**
	 * R2-04: a user whose factors this refuse site does not count is unenrolled here. Per-site mode: the factor
	 * was enabled after this site turned the requirement on, and only site 2 trusts it.
	 */
	private function all_stamped_user(): void {
		$GLOBALS['__wp_is_multisite'] = true;
		$GLOBALS['__wp_filters']['wpsimplesaml_network_activated'][10][] = '__return_false';
		$GLOBALS['__wp_options']['vip_sso_2fa_required_since']          = time() - 100;
		$this->user( self::USER, [ self::TOTP ] );
		add_user_meta( self::USER, '_vip_sso_2fa_trust', [ 'provider' => self::TOTP, 'sites' => [ 2 ], 'since' => time() ] );
	}

	public function test_r2_04_a_grant_to_a_user_whose_factors_are_all_stamped_succeeds(): void {
		$this->turn_on();
		$this->all_stamped_user();
		$this->user( self::ADMIN, [ self::TOTP ] );
		$this->sign_in_as( self::ADMIN, [ 'vip_saml' => true, 'vip_saml_2fa' => time() ] );

		$this->assertNull( \WPVIP\SSO\TwoFactorSetup\grant_refusal( self::USER, self::ADMIN ) );
		$this->assertNotFalse( grant_pass( self::USER, 1, 72, self::ADMIN ) );
		$this->assertNotEmpty( $this->pass_meta() );
	}

	public function test_r2_04_the_row_offers_a_pass_to_a_user_whose_factors_are_all_stamped(): void {
		$this->turn_on();
		$this->all_stamped_user();
		$this->user( self::ADMIN, [ self::TOTP ] );
		$this->sign_in_as( self::ADMIN, [ 'vip_saml' => true, 'vip_saml_2fa' => time() ] );

		ob_start();
		\WPVIP\SSO\TwoFactorSetup\render_pass_row( get_userdata( self::USER ) );
		$html = (string) ob_get_clean();

		$this->assertStringNotContainsString( 'so no pass is needed', $html );
		$this->assertStringContainsString( 'set up on another site of this network after two-factor was required here', $html );
		$this->assertStringContainsString( 'vip-sso-2fa-setup-form', $html, 'the grant button is offered' );
	}

	public function test_r2_04_cli_unenrolled_lists_a_user_whose_factors_are_all_stamped(): void {
		$this->turn_on();
		$this->all_stamped_user();
		$this->user( 12, [ self::TOTP ] );

		$result = $this->cli( fn( $c ) => $c->unenrolled( [], [ 'format' => 'ids' ] ) );

		$this->assertNull( $result['error'] );
		$this->assertSame( [ 'line', (string) self::USER ], $result['out'][0] );
	}

	public function test_a_grant_by_a_person_is_refused_while_the_site_is_in_enroll_mode(): void {
		$this->turn_on( [ 'two_factor_unenrolled' => 'enroll' ] );
		$this->user( self::USER, [] );
		$this->user( self::ADMIN, [ self::TOTP ] );
		$this->sign_in_as( self::ADMIN, [ 'vip_saml' => true, 'vip_saml_2fa' => time() ] );

		$this->assertFalse( grant_pass( self::USER, 1, 72, self::ADMIN ) );
		$this->assertEmpty( $this->pass_meta() );
		$this->assertStringContainsString( '"reason":"enroll_mode"', $this->log_text() );
		$this->assertSame( 'refused', run_pass_operation( self::USER, 'grant' ) );
	}

	public function test_a_grant_the_row_would_offer_still_succeeds(): void {
		$this->turn_on();
		$this->user( self::USER, [] );
		$this->user( self::ADMIN, [ self::TOTP ] );
		$this->sign_in_as( self::ADMIN, [ 'vip_saml' => true, 'vip_saml_2fa' => time() ] );

		$this->assertSame( 'granted', run_pass_operation( self::USER, 'grant' ) );
		$this->assertNotEmpty( $this->pass_meta() );
	}

	public function test_the_environment_may_still_grant_in_enroll_mode_or_to_a_user_with_a_factor(): void {
		// WP-CLI is the environment's own authority and warns instead (class-two-factor-cli.php).
		$this->turn_on( [ 'two_factor_unenrolled' => 'enroll' ] );
		$this->user( self::USER, [ self::TOTP ] );

		$this->assertTrue( grant_pass( self::USER, 1, 72, 0 ) );
	}

	// --- Q7: revoke needs no code session (accepted as is) ---

	public function test_a_revoke_from_a_session_without_a_code_is_allowed(): void {
		$this->turn_on();
		$this->user( self::USER, [] );
		$this->user( self::ADMIN, [ self::TOTP ] );
		$this->assertTrue( grant_pass( self::USER, 1, 72, 0 ) );

		$this->sign_in_as( self::ADMIN, [ 'vip_saml' => true ] );
		$this->assertFalse( session_is_two_factor( self::ADMIN ), 'precondition: no code in this session' );

		$this->assertSame( 'revoked', run_pass_operation( self::USER, 'revoke' ) );
		$this->assertEmpty( $this->pass_meta() );
		$this->assertStringContainsString( '"event":"two_factor_setup_pass_revoked"', $this->log_text() );
	}

	// --- Q11 and CH-02: exact email compare, batch and method override, route case ---

	public function test_a_case_only_email_change_over_rest_is_refused(): void {
		$this->user( self::USER, [], false );
		$this->setup_session();

		$refused = refuse_rest_user_change( new \stdClass(), [], $this->rest_request( 'POST', '/wp/v2/users/me', [ 'email' => 'U10@example.test' ] ) );
		$this->assertInstanceOf( WP_Error::class, $refused );

		$prepared = guard_rest_user( (object) [ 'ID' => self::USER, 'user_email' => 'U10@example.test' ], null );
		$this->assertInstanceOf( WP_Error::class, $prepared );
	}

	public function test_the_rest_route_is_matched_the_way_core_matches_it_ignoring_case(): void {
		$this->user( self::USER, [], false );
		$this->setup_session();

		foreach ( [ '/WP/V2/USERS/ME', '/wp/v2/Users/me/', '/wp/V2/users/' . self::USER, '/wp/v2/users/00' . self::USER ] as $route ) {
			$refused = refuse_rest_user_change( new \stdClass(), [], $this->rest_request( 'POST', $route, [ 'email' => 'other@example.test' ] ) );
			$this->assertInstanceOf( WP_Error::class, $refused, $route );
			$this->assertSame( 403, $refused->get_error_data()['status'] );
		}

		$other = new \stdClass();
		$this->assertSame( $other, refuse_rest_user_change( $other, [], $this->rest_request( 'POST', '/WP/V2/USERS/99', [ 'email' => 'other@example.test' ] ) ), 'another user stays alone' );
	}

	/**
	 * What core does for each sub-request of POST /batch/v1 (WP_REST_Server::serve_batch_request_v1()):
	 * a request for the path with the sub-request's own method and body, dispatched on its own, so
	 * rest_request_before_callbacks fires once per sub-request with the real route.
	 *
	 * @param array<int, array{method?: string, path: string, body?: array}> $items The batch.
	 * @return array<int, mixed> What the filter answers for each.
	 */
	private function dispatch_batch( array $items ): array {
		$out = [];

		foreach ( $items as $item ) {
			$parsed  = (array) parse_url( $item['path'] );
			$request = $this->rest_request( $item['method'] ?? 'POST', (string) ( $parsed['path'] ?? '' ), $item['body'] ?? [] );

			$out[] = apply_filters( 'rest_request_before_callbacks', new \stdClass(), [], $request );
		}

		return $out;
	}

	public function test_a_setup_session_cannot_change_email_or_password_through_batch_v1(): void {
		$this->user( self::USER, [], false );
		$this->setup_session();
		$this->real_hooks( [ 'rest_request_before_callbacks' ] );

		$answers = $this->dispatch_batch(
			[
				[ 'method' => 'POST', 'path' => '/wp/v2/users/me', 'body' => [ 'email' => 'other@example.test' ] ],
				[ 'method' => 'PUT', 'path' => '/wp/v2/users/' . self::USER, 'body' => [ 'password' => 'new-secret-value' ] ],
				[ 'method' => 'PATCH', 'path' => '/wp/v2/users/me?context=edit', 'body' => [ 'email' => 'other@example.test' ] ],
				[ 'method' => 'POST', 'path' => '/WP/V2/USERS/ME', 'body' => [ 'password' => 'new-secret-value' ] ],
			]
		);

		foreach ( $answers as $i => $answer ) {
			$this->assertInstanceOf( WP_Error::class, $answer, "batch item {$i}" );
			$this->assertSame( 'rest_forbidden', $answer->get_error_code() );
			$this->assertSame( 403, $answer->get_error_data()['status'] );
		}
	}

	public function test_a_full_session_is_not_refused_through_batch_v1(): void {
		$this->user( self::USER, [], false );
		$this->sign_in_as( self::USER, [ 'vip_saml' => true, 'vip_saml_2fa' => time() ] );
		$this->real_hooks();

		foreach ( $this->dispatch_batch( [ [ 'method' => 'POST', 'path' => '/wp/v2/users/me', 'body' => [ 'email' => 'other@example.test' ] ] ] ) as $answer ) {
			$this->assertNotInstanceOf( WP_Error::class, $answer );
		}
	}

	public function test_a_setup_session_cannot_change_email_or_password_through_the_method_override_header(): void {
		$this->user( self::USER, [], false );
		$this->setup_session();
		$this->real_hooks( [ 'rest_request_before_callbacks' ] );

		// core's serve_request() tunnels the verb: a POST with X-HTTP-Method-Override (or _method) becomes that verb
		// on the request object before dispatch.
		foreach ( [ 'PUT', 'PATCH', 'patch', 'POST' ] as $override ) {
			$request = $this->rest_request( 'POST', '/wp/v2/users/me', [ 'email' => 'other@example.test', 'password' => 'new-secret-value' ] );
			$request->set_method( $override );

			$answer = apply_filters( 'rest_request_before_callbacks', new \stdClass(), [], $request );

			$this->assertInstanceOf( WP_Error::class, $answer, "override {$override}" );
			$this->assertSame( 'rest_forbidden', $answer->get_error_code() );
			$this->assertSame( 403, $answer->get_error_data()['status'] );
		}
	}


	// --- verify r1 V-01, V-02, V-12: core's order, no recursion, a backstop ---

	/**
	 * Run determine_current_user the way core does: the user is unresolved
	 * (get_current_user_id() runs the filter again) until the chain ends. A
	 * callback at priority 10 stands in for the cookie validation, one at 20
	 * for the application-password check; the plugin's own hooks run around them.
	 *
	 * @param WP_User       $user     The user the request authenticates as.
	 * @param string|null   $token    The session token the validated cookie carries, or null for none.
	 * @param callable|null $during   Runs inside the chain, after the user is known.
	 * @return int The resolved user ID, 0 when the plugin's gate refused the session.
	 */
	private function core_resolves_user( WP_User $user, ?string $token, ?callable $during = null ): int {
		$GLOBALS['__wp_core_unresolved'] = true;
		$GLOBALS['__wp_core_depth']      = 0;
		$GLOBALS['__wp_current_user_id'] = 0;

		add_filter(
			'determine_current_user',
			function ( $id ) use ( $user, $token, $during ) {
				if ( null !== $token ) {
					record_authenticating_cookie( [ 'token' => $token, 'scheme' => 'auth' ], $user );
				}

				if ( $during ) {
					$during( $user );
				}

				return $user->ID;
			},
			10
		);

		try {
			$resolved = (int) apply_filters( 'determine_current_user', false );
		} finally {
			unset( $GLOBALS['__wp_core_unresolved'], $GLOBALS['__wp_core_depth'] );
		}

		$GLOBALS['__wp_current_user_id'] = $resolved;

		return $resolved;
	}

	public function test_an_application_password_check_inside_determine_current_user_does_not_recurse(): void {
		$user = $this->user( self::USER, [], false );
		$this->real_hooks();

		$answer = null;
		$id     = $this->core_resolves_user(
			$user,
			null,
			function ( $user ) use ( &$answer ) {
				// wp_authenticate_application_password() asks this, before the user is set.
				$answer = apply_filters( 'wp_is_application_passwords_available_for_user', true, $user );
			}
		);

		$this->assertSame( self::USER, $id, 'the application-password request resolves its user' );
		$this->assertTrue( $answer, 'application passwords are not touched while the user resolves' );
		$this->assertTrue( no_application_passwords( true, $user ), 'and still on afterwards for a user with no setup session' );
	}

	public function test_a_user_in_a_setup_session_still_resolves_over_an_application_password_and_is_restricted_after(): void {
		$user = $this->user( self::USER, [], false );
		$this->setup_session();
		unset( $GLOBALS['vip_sso_cookie_tokens'] );
		$this->real_hooks();

		$id = $this->core_resolves_user( $user, null, fn( $u ) => apply_filters( 'wp_is_application_passwords_available_for_user', true, $u ) );

		$this->assertSame( self::USER, $id );
		$this->assertTrue( is_setup_session(), 'no validated token and a live setup session: restricted once the user is set (fail closed)' );
		$this->assertFalse( no_application_passwords( true, $user ) );
	}

	public function test_an_out_of_scope_user_at_scope_admins_resolves_without_recursing(): void {
		$this->turn_on( [ 'two_factor_scope' => 'admins' ] );
		$user = $this->user( self::USER, [], false );
		$this->sign_in_as( self::USER, [ 'vip_saml' => true, 'vip_saml_site' => 1, 'vip_saml_2fa_exempt' => time() ] );
		unset( $GLOBALS['vip_sso_cookie_tokens'] );
		$GLOBALS['__wp_core_caps_pipeline'] = true;
		$this->real_hooks();

		// The gate (priority 99) judges the exempt session with user_can(), which runs map_meta_cap.
		$id = $this->core_resolves_user( $user, 'tok-10' );

		$this->assertSame( self::USER, $id, 'the exempt session of an out-of-scope user is accepted' );
		$this->assertFalse( \WPVIP\SSO\Security\user_is_resolving(), 'the resolving mark is cleared when the chain ends' );
	}

	public function test_the_cap_checks_skip_while_the_user_resolves_and_apply_after(): void {
		$this->setup_session();
		$GLOBALS['vip_sso_resolving_user'] = 1;
		$this->assertSame( [ 'manage_options' ], restrict_setup_caps( [ 'manage_options' ], 'manage_options', self::USER, [] ) );
		$this->assertSame( [ 'manage_options' => true ], restrict_setup_allcaps( [ 'manage_options' => true ], [ 'manage_options' ], [], $this->user( self::USER, [], false ) ) );

		unset( $GLOBALS['vip_sso_resolving_user'] );
		$this->assertSame( [ 'do_not_allow' ], restrict_setup_caps( [ 'manage_options' ], 'manage_options', self::USER, [] ) );
	}

	public function test_a_later_map_meta_cap_callback_cannot_grant_a_setup_session_a_capability(): void {
		$user = $this->user( self::USER, [], true );
		$user->caps['edit_posts']   = true;
		$user->caps['custom_thing'] = true;
		$this->setup_session();
		$GLOBALS['__wp_core_caps_pipeline'] = true;
		$this->real_hooks( [ 'map_meta_cap', 'user_has_cap' ] );

		// Site or plugin code maps a custom capability to a primitive the role holds, after ours at priority 0.
		add_filter( 'map_meta_cap', fn( $caps, $cap ) => 'custom_thing' === $cap ? [ 'edit_posts' ] : $caps, 10, 2 );

		$this->assertFalse( user_can( $user, 'custom_thing' ), 'the backstop removes the primitive the late callback granted' );
		$this->assertFalse( user_can( $user, 'edit_posts' ) );
		$this->assertFalse( user_can( $user, 'manage_options' ) );
		$this->assertTrue( user_can( $user, 'read' ) || ! $user->has_cap( 'read' ), 'read is not removed by the backstop' );

		$allcaps = restrict_setup_allcaps( [ 'read' => true, 'level_0' => true, 'edit_posts' => true ], [ 'edit_posts' ], [], $user );
		$this->assertSame( [ 'read' => true, 'level_0' => true, 'edit_posts' => false ], $allcaps );

		$this->sign_in_as( self::USER, [ 'vip_saml' => true, 'vip_saml_2fa' => time() ] );
		$this->assertTrue( user_can( $user, 'custom_thing' ), 'a full session keeps what the late callback maps' );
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

		$this->sign_in_as( self::ADMIN, [ 'two-factor-login' => time(), 'two-factor-provider' => self::TOTP ] );
		$this->assertTrue( grant_pass( self::USER, 1, 72, self::ADMIN ), 'Two Factor\'s own login with a provider that counts' );

		revoke_pass( self::USER );

		$this->sign_in_as( self::ADMIN, [ 'two-factor-login' => time(), 'two-factor-provider' => 'Two_Factor_Email' ] );
		$this->assertFalse( grant_pass( self::USER, 1, 72, self::ADMIN ), 'the Email provider is no factor (D5, V-11)' );

		$this->sign_in_as( self::ADMIN, [ 'two-factor-login' => time() ] );
		$this->assertFalse( grant_pass( self::USER, 1, 72, self::ADMIN ), 'a login that names no provider' );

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

	// --- PA-vip-sso-222: notices, flash and wording ---------------------------------

	private function notice( callable $show ): string {
		ob_start();
		$show();

		return (string) ob_get_clean();
	}

	public function test_the_setup_allowed_notice_needs_a_real_grant_and_shows_once(): void {
		$this->turn_on();
		$this->user( self::USER, [] );
		$this->user( self::ADMIN, [ self::TOTP ] );
		$this->sign_in_as( self::ADMIN, [ 'vip_saml' => true, 'vip_saml_2fa' => time() ] );

		$_GET['vip_sso_2fa_setup'] = 'granted';
		$_GET['user_id']           = self::USER;

		$this->assertSame( '', $this->notice( '\WPVIP\SSO\TwoFactorSetup\pass_result_notice' ), 'a query argument alone shows nothing' );

		$this->assertSame( 'granted', run_pass_operation( self::USER, 'grant' ) );

		$first = $this->notice( '\WPVIP\SSO\TwoFactorSetup\pass_result_notice' );

		$this->assertStringContainsString( 'Setup allowed.', $first, 'after a real grant' );
		$this->assertStringContainsString( 'notice-success', $first );
		$this->assertSame( '', $this->notice( '\WPVIP\SSO\TwoFactorSetup\pass_result_notice' ), 'one use: a reload shows nothing' );
	}

	public function test_the_setup_allowed_flash_belongs_to_the_person_who_granted_and_lapses(): void {
		$this->turn_on();
		$this->user( self::USER, [] );
		$this->user( self::ADMIN, [ self::TOTP ] );
		$this->user( 31, [ self::TOTP ] );
		$this->sign_in_as( self::ADMIN, [ 'vip_saml' => true, 'vip_saml_2fa' => time() ] );
		$this->assertSame( 'granted', run_pass_operation( self::USER, 'grant' ) );

		$_GET['vip_sso_2fa_setup'] = 'granted';
		$_GET['user_id']           = self::USER;
		$this->sign_in_as( 31, [ 'vip_saml' => true, 'vip_saml_2fa' => time() ] );

		$this->assertSame( '', $this->notice( '\WPVIP\SSO\TwoFactorSetup\pass_result_notice' ), 'another administrator never sees it' );

		$this->sign_in_as( self::ADMIN, [ 'vip_saml' => true, 'vip_saml_2fa' => time() ] );
		update_user_meta( self::ADMIN, '_vip_sso_2fa_setup_flash', [ 'user' => self::USER, 'by' => self::ADMIN, 'result' => 'granted', 'at' => time() - 3600 ] );

		$this->assertSame( '', $this->notice( '\WPVIP\SSO\TwoFactorSetup\pass_result_notice' ), 'a stale flash shows nothing' );
		$this->assertSame( '', (string) get_user_meta( self::ADMIN, '_vip_sso_2fa_setup_flash', true ), 'and is gone' );
	}

	public function test_the_setup_allowed_flash_names_the_user_the_administrator_and_the_result(): void {
		$this->turn_on();
		$this->user( self::USER, [] );
		$this->user( self::ADMIN, [ self::TOTP ] );
		$this->sign_in_as( self::ADMIN, [ 'vip_saml' => true, 'vip_saml_2fa' => time() ] );

		$this->assertSame( 'granted', run_pass_operation( self::USER, 'grant' ) );

		$flash = get_user_meta( self::ADMIN, '_vip_sso_2fa_setup_flash', true );

		$this->assertSame( self::USER, $flash['user'] );
		$this->assertSame( self::ADMIN, $flash['by'] );
		$this->assertSame( 'granted', $flash['result'] );
	}

	public function test_the_setup_allowed_notice_shows_only_on_the_screen_of_the_user_it_was_granted_for(): void {
		$this->turn_on();
		$this->user( self::USER, [] );
		$this->user( self::ADMIN, [ self::TOTP ] );
		$this->sign_in_as( self::ADMIN, [ 'vip_saml' => true, 'vip_saml_2fa' => time() ] );
		$this->assertSame( 'granted', run_pass_operation( self::USER, 'grant' ) );

		$_GET['vip_sso_2fa_setup'] = 'granted';

		foreach ( [ 31, self::ADMIN ] as $other_screen ) {
			$_GET['user_id'] = $other_screen;

			$this->assertSame( '', $this->notice( '\WPVIP\SSO\TwoFactorSetup\pass_result_notice' ), 'a link to the screen of user ' . $other_screen );
		}

		$_GET['vip_sso_2fa_setup'] = 'revoked';
		$_GET['user_id']           = self::USER;

		$this->assertSame( '', $this->notice( '\WPVIP\SSO\TwoFactorSetup\pass_result_notice' ), 'a granted flash never serves a revoked notice' );

		$_GET['vip_sso_2fa_setup'] = 'granted';

		$this->assertStringContainsString( 'Setup allowed.', $this->notice( '\WPVIP\SSO\TwoFactorSetup\pass_result_notice' ), 'the flash survived the wrong screens and serves the right one' );
	}

	public function test_the_setup_pass_revoked_notice_needs_a_real_revoke_by_this_administrator_on_this_screen(): void {
		$this->turn_on();
		$this->user( self::USER, [] );
		$this->user( self::ADMIN, [ self::TOTP ] );
		$this->user( 31, [ self::TOTP ] );
		$this->sign_in_as( self::ADMIN, [ 'vip_saml' => true, 'vip_saml_2fa' => time() ] );
		$this->assertSame( 'granted', run_pass_operation( self::USER, 'grant' ) );

		$_GET['vip_sso_2fa_setup'] = 'revoked';
		$_GET['user_id']           = self::USER;

		$this->assertSame( '', $this->notice( '\WPVIP\SSO\TwoFactorSetup\pass_result_notice' ), 'a query argument alone shows nothing, with a live pass' );

		$this->assertSame( 'revoked', run_pass_operation( self::USER, 'revoke' ) );

		$this->sign_in_as( 31, [ 'vip_saml' => true, 'vip_saml_2fa' => time() ] );

		$this->assertSame( '', $this->notice( '\WPVIP\SSO\TwoFactorSetup\pass_result_notice' ), 'another administrator never sees it' );

		$this->sign_in_as( self::ADMIN, [ 'vip_saml' => true, 'vip_saml_2fa' => time() ] );
		$_GET['user_id'] = 31;

		$this->assertSame( '', $this->notice( '\WPVIP\SSO\TwoFactorSetup\pass_result_notice' ), 'nor on another user\'s screen' );

		$_GET['user_id'] = self::USER;
		$shown           = $this->notice( '\WPVIP\SSO\TwoFactorSetup\pass_result_notice' );

		$this->assertStringContainsString( 'Setup pass revoked.', $shown );
		$this->assertSame( '', $this->notice( '\WPVIP\SSO\TwoFactorSetup\pass_result_notice' ), 'one use' );
	}

	public function test_a_refused_result_shows_only_against_a_flash_made_by_a_refusal(): void {
		$this->turn_on();
		$this->user( self::USER, [] );
		$this->user( self::ADMIN, [ self::TOTP ] );
		$this->sign_in_as( self::ADMIN, [ 'vip_saml' => true, 'vip_saml_2fa' => time() ] );

		$_GET['vip_sso_2fa_setup'] = 'refused';
		$_GET['user_id']           = self::USER;

		$this->assertSame( '', $this->notice( '\WPVIP\SSO\TwoFactorSetup\pass_result_notice' ), 'a query argument alone shows nothing (PR-182-06)' );

		$this->assertSame( 'refused', run_pass_operation( self::USER, 'bogus' ) );

		$this->assertSame( 'refused', get_user_meta( self::ADMIN, '_vip_sso_2fa_setup_flash', true )['result'] ?? '', 'a refused operation leaves a flash' );
		$this->assertStringContainsString( 'The setup pass was not changed.', $this->notice( '\WPVIP\SSO\TwoFactorSetup\pass_result_notice' ) );
		$this->assertSame( '', $this->notice( '\WPVIP\SSO\TwoFactorSetup\pass_result_notice' ), 'one use' );
	}

	public function test_a_pass_flash_made_on_one_site_never_shows_on_another_site_of_the_network(): void {
		$this->turn_on();
		$this->user( self::USER, [] );
		$this->user( self::ADMIN, [ self::TOTP ] );
		$GLOBALS['__wp_is_multisite'] = true;
		$GLOBALS['__wp_current_blog'] = 1;
		$this->sign_in_as( self::ADMIN, [ 'vip_saml' => true, 'vip_saml_2fa' => time() ] );
		$this->assertSame( 'granted', run_pass_operation( self::USER, 'grant' ) );
		$this->assertSame( 1, get_user_meta( self::ADMIN, '_vip_sso_2fa_setup_flash', true )['site'] ?? 0, 'the flash names the site' );

		$_GET['vip_sso_2fa_setup'] = 'granted';
		$_GET['user_id']           = self::USER;
		$GLOBALS['__wp_current_blog'] = 2;

		$this->assertSame( '', $this->notice( '\WPVIP\SSO\TwoFactorSetup\pass_result_notice' ), 'the same administrator on site 2 sees nothing' );

		$GLOBALS['__wp_current_blog'] = 1;

		$this->assertStringContainsString( 'Setup allowed.', $this->notice( '\WPVIP\SSO\TwoFactorSetup\pass_result_notice' ), 'the flash survived and serves site 1' );
	}

	public function test_a_flash_with_no_site_shows_nowhere(): void {
		$this->turn_on();
		$this->user( self::USER, [] );
		$this->user( self::ADMIN, [ self::TOTP ] );
		$this->sign_in_as( self::ADMIN, [ 'vip_saml' => true, 'vip_saml_2fa' => time() ] );
		update_user_meta( self::ADMIN, '_vip_sso_2fa_setup_flash', [ 'user' => self::USER, 'by' => self::ADMIN, 'result' => 'revoked', 'at' => time() ] );

		$_GET['vip_sso_2fa_setup'] = 'revoked';
		$_GET['user_id']           = self::USER;

		$this->assertSame( '', $this->notice( '\WPVIP\SSO\TwoFactorSetup\pass_result_notice' ) );
	}

	public function test_the_setup_session_notice_promises_no_duration_on_the_fail_closed_path(): void {
		$this->user( self::USER, [], false );
		$this->setup_session();
		unset( $GLOBALS['vip_sso_cookie_tokens'] );

		$this->assertTrue( is_setup_session(), 'no validated token and a live setup session: restricted (fail closed)' );

		$html = $this->notice( '\WPVIP\SSO\TwoFactorSetup\setup_session_notice' );

		$this->assertStringContainsString( 'This session only lets you change your own two-factor settings and ends soon.', $html );
		$this->assertStringNotContainsString( 'about', $html );
		$this->assertStringNotContainsString( 'minute', $html );
	}

	public function test_the_setup_session_notice_names_the_minutes_when_the_session_is_known(): void {
		$this->user( self::USER, [], false );
		$this->setup_session( self::USER, time() + 300 );

		$this->assertStringContainsString( 'ends in about 5 minutes.', $this->notice( '\WPVIP\SSO\TwoFactorSetup\setup_session_notice' ) );
	}

	public function test_the_refusal_text_is_one_sentence_for_every_reason(): void {
		$unenrolled  = \WPVIP\SSO\TwoFactor\refusal_message( 'unenrolled' );
		$unavailable = \WPVIP\SSO\TwoFactor\refusal_message( 'unavailable' );

		$this->assertSame( $unenrolled, $unavailable, 'the text does not say whether the account has a factor' );
		$this->assertSame( 'Two-factor authentication is required on this site and this sign-in could not be completed. Contact the site administrator.', $unenrolled );
		$this->assertStringNotContainsString( 'account', $unenrolled );
		$this->assertStringNotContainsString( 'none set up', $unenrolled );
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
