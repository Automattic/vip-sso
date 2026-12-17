<?php
/**
 * 0.17.0 red team RT-P-02: enrollment provenance.
 *
 * Two Factor keeps a user's enabled providers in network-wide user meta, so a
 * factor enrolled on one site counts on every site of a network. VIP SSO stamps
 * a provider that was enabled in a session that never passed a code
 * (TwoFactor\note_enrollment()), and a site in `refuse` mode does not count a
 * stamped provider (TwoFactor\challenge_providers()). The first test is the
 * red team's PoC 04, which is now refused; the rest pin who is stamped, who is
 * not, and what clears a stamp.
 *
 * The hooks are the real bootstrap's. Two Factor is the stand-in in
 * tests/shims/two-factor-core.php, which reads its providers from
 * $GLOBALS['__two_factor']['providers']; enroll() sets both that and the meta
 * the filter watches. Per-site mode: no `wpsimplesaml_network_activated`
 * callback, so setting() reads the site option.
 *
 * @package WPVIP\SSO\Tests
 */

use PHPUnit\Framework\TestCase;

use function WPVIP\SSO\TwoFactor\challenge_providers;
use function WPVIP\SSO\TwoFactor\complete;
use function WPVIP\SSO\TwoFactor\enrolled_without_code;
use function WPVIP\SSO\TwoFactor\outcome_for;
use function WPVIP\SSO\TwoFactor\serve_challenge;

require_once __DIR__ . '/shims/two-factor-core.php';

class TwoFactorProvenanceTest extends TestCase {

	private const USER   = 10;
	private const TOTP   = 'Two_Factor_Totp';
	private const BACKUP = 'Two_Factor_Backup_Codes';
	private const META   = '_two_factor_enabled_providers';

	/** @var string */
	private $log_file = '';

	/** @var string|false */
	private $previous_log = false;

	protected function setUp(): void {
		foreach ( [ '__wp_filters', '__wp_options', '__wp_site_options', '__wp_users', '__wp_user_meta', '__wp_sessions', '__wp_cookies_set', '__wp_auth_cookies_sent', '__wp_object_cache' ] as $global ) {
			$GLOBALS[ $global ] = [];
		}

		$GLOBALS['__wp_is_multisite']    = true;
		$GLOBALS['__wp_current_blog']    = 1;
		$GLOBALS['__wp_current_user_id'] = 0;
		$GLOBALS['__saml_instance']      = new class() {
			public function getNameId() {
				return 'nid';
			}
			public function getNameIdFormat() {
				return '';
			}
			public function getSessionIndex() {
				return 'sidx';
			}
		};
		$GLOBALS['__two_factor']         = [
			'providers'    => [ self::USER => [] ],
			'codes'        => [
				self::TOTP   => '424242',
				self::BACKUP => 'backup-1',
			],
			'rate_limited' => [],
			'processed'    => [],
		];
		$_POST = $_GET = $_COOKIE = $_REQUEST = [];

		if ( isset( $GLOBALS['wpdb'] ) && method_exists( $GLOBALS['wpdb'], 'reset' ) ) {
			$GLOBALS['wpdb']->reset();
		}

		$this->log_file     = (string) tempnam( sys_get_temp_dir(), 'vip-sso-2fa-prov' );
		$this->previous_log = ini_set( 'error_log', $this->log_file );

		$user                         = new WP_User( self::USER, 'u10@example.test' );
		$user->user_login             = 'u10';
		$user->caps['manage_options'] = true;

		$GLOBALS['__wp_users'][ $user->user_email ] = $user;
	}

	protected function tearDown(): void {
		ini_set( 'error_log', (string) $this->previous_log );
		@unlink( $this->log_file ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		unset( $GLOBALS['vip_sso_cookie_tokens'], $GLOBALS['vip_simple_saml_authenticating'], $GLOBALS['vip_sso_2fa_hold'], $_SERVER['REQUEST_METHOD'] );
	}

	// --- helpers --------------------------------------------------------------

	/** Be on a site whose per-site VIP SSO settings are these. */
	private function on_site( int $blog, array $settings ): void {
		$GLOBALS['__wp_current_blog']                      = $blog;
		$GLOBALS['__wp_options'][ \WPVIP\SSO\OPTION_NAME ] = $settings;
	}

	private function strict( int $blog = 3 ): void {
		$this->on_site( $blog, [ 'require_2fa' => '1', 'two_factor_unenrolled' => 'refuse' ] );
	}

	private function enrolling( int $blog = 3 ): void {
		$this->on_site( $blog, [ 'require_2fa' => '1', 'two_factor_unenrolled' => 'enroll' ] );
	}

	/** The real bootstrap()'s hooks, kept to the ones these tests need. */
	private function hooks(): void {
		$GLOBALS['__wp_filters'] = [];
		\WPVIP\SSO\bootstrap();

		$keep                    = [ 'attach_session_information', 'send_auth_cookies', 'wp_redirect', 'set_logged_in_cookie', 'update_user_metadata', 'add_user_metadata' ];
		$GLOBALS['__wp_filters'] = array_intersect_key( $GLOBALS['__wp_filters'], array_flip( $keep ) );

		foreach ( $GLOBALS['__wp_filters']['set_logged_in_cookie'] as $priority => $callbacks ) {
			$GLOBALS['__wp_filters']['set_logged_in_cookie'][ $priority ] = array_values(
				array_filter( $callbacks, fn( $cb ) => 'WPVIP\\SSO\\Security\\audit_login' === $cb )
			);
		}
	}

	/**
	 * Make the next requests this user's: a session with these keys, and the
	 * cookie that authenticated it as the session gate collects it.
	 */
	private function signed_in_with( array $session ): string {
		$token = 'tok-' . count( $GLOBALS['__wp_sessions'][ self::USER ] ?? [] );

		$GLOBALS['__wp_sessions'][ self::USER ][ $token ]        = array_merge( [ 'login' => time() ], $session );
		$GLOBALS['vip_sso_cookie_tokens'][ self::USER ][ $token ] = true;
		$GLOBALS['__wp_current_user_id']                         = self::USER;

		return $token;
	}

	/** A cookie whose session core cannot find: the token is unknown. */
	private function signed_in_with_unknown_session(): void {
		$GLOBALS['vip_sso_cookie_tokens'][ self::USER ]['forged'] = true;
		$GLOBALS['__wp_current_user_id']                         = self::USER;
	}

	private function request_ends(): void {
		unset( $GLOBALS['vip_sso_cookie_tokens'] );
		$GLOBALS['__wp_sessions']        = [];
		$GLOBALS['__wp_current_user_id'] = 0;
	}

	/** Enable these providers on the user, as Two Factor's profile screen does. */
	private function enroll( array $providers ): void {
		$GLOBALS['__two_factor']['providers'][ self::USER ] = $providers;

		$this->hooks();
		update_user_meta( self::USER, self::META, $providers );
	}

	private function user(): WP_User {
		return get_userdata( self::USER );
	}

	/** An SSO sign-in at this site's ACS through the real hooks. Returns where the browser goes, or the refusal. */
	private function acs(): string {
		$this->hooks();

		$GLOBALS['__wp_cookies_set']               = [];
		$GLOBALS['vip_simple_saml_authenticating'] = true;

		try {
			wp_set_auth_cookie( self::USER, true, true );

			return (string) apply_filters( 'wp_redirect', 'https://example.com/wp-admin/', 302 );
		} catch ( \RuntimeException $e ) { // The bootstrap's wp_die().
			return 'REFUSED: ' . $e->getMessage();
		} finally {
			unset( $GLOBALS['vip_simple_saml_authenticating'], $GLOBALS['vip_sso_2fa_hold'] );
		}
	}

	/** Carry the challenge cookie the ACS set to the challenge page, and fetch the form's token. */
	private function challenge_token(): string {
		$name = \WPVIP\SSO\TwoFactor\cookie_name();

		foreach ( array_reverse( $GLOBALS['__wp_cookies_set'] ) as $cookie ) {
			if ( $name === $cookie['name'] && '' !== $cookie['value'] ) {
				$_COOKIE[ $name ] = $cookie['value'];
				break;
			}
		}

		$_SERVER['REQUEST_METHOD'] = 'GET';
		$page                      = serve_challenge();

		$this->assertSame( 1, preg_match( '/name="vip_sso_2fa_token" value="([^"]+)"/', $page['html'], $m ), 'the challenge page has its form token' );

		return $m[1];
	}

	private function post_code( string $token, string $provider, string $code ): array {
		$_SERVER['REQUEST_METHOD'] = 'POST';
		$_POST                     = $_REQUEST = [
			'vip_sso_2fa_token' => $token,
			'provider'          => $provider,
			'authcode'          => $code,
		];

		return serve_challenge();
	}

	// --- RT-P-02, red team PoC 04 ----------------------------------------------

	public function test_poc_04_a_sibling_sites_enrollment_does_not_defeat_refuse_mode(): void {
		// Site 3 requires the factor, refuse mode: the user has none and is refused.
		$this->strict( 3 );
		$this->assertStringStartsWith( 'REFUSED', $this->acs() );

		// Site 2, the option off: an ordinary SAML session, where the user's own profile lets the holder of the account enroll.
		$this->on_site( 2, [] );
		$this->signed_in_with( [ 'vip_saml' => true, 'vip_saml_site' => 2 ] );
		$this->enroll( [ self::TOTP ] );
		$this->request_ends();

		$this->assertSame( [ self::TOTP ], enrolled_without_code( self::USER ), 'stamped, network-wide' );

		// Site 3 again: the factor does not count, so the user is refused, not challenged.
		$this->strict( 3 );
		$this->assertSame( [], challenge_providers( $this->user() ) );
		$this->assertSame( 'refuse', outcome_for( $this->user() ) );
		$this->assertStringStartsWith( 'REFUSED', $this->acs() );
		$this->assertSame( [], $GLOBALS['__wp_auth_cookies_sent'], 'no session was sent' );
	}

	public function test_a_sibling_in_enroll_mode_stamps_too_and_a_pass_still_lets_the_user_set_up(): void {
		$this->enrolling( 2 );
		$this->signed_in_with( [ 'vip_saml' => true, 'vip_saml_site' => 2, 'vip_saml_2fa_setup' => time() + 3000, 'vip_saml_2fa_setup_via' => 'enroll' ] );
		$this->enroll( [ self::TOTP ] );
		$this->request_ends();

		$this->strict( 3 );
		$this->assertSame( 'refuse', outcome_for( $this->user() ) );

		// An administrator's pass for site 3 turns the refusal into a setup session.
		update_user_meta( self::USER, '_vip_sso_2fa_setup_pass', [ 'site' => 3, 'until' => time() + 3600, 'granted_by' => 1 ] );

		$this->assertSame( 'setup', outcome_for( $this->user() ) );
	}

	// --- what counts as a code session ------------------------------------------

	/** @return array<string, array{0: array<string, mixed>}> */
	public static function code_sessions(): array {
		return [
			'this challenge'            => [ [ 'vip_saml' => true, 'vip_saml_2fa' => 1234 ] ],
			'two factors own login'     => [ [ 'two-factor-login' => 1234, 'two-factor-provider' => 'Two_Factor_Totp' ] ],
			'both'                      => [ [ 'vip_saml' => true, 'vip_saml_2fa' => 1234, 'two-factor-login' => 1234 ] ],
		];
	}

	/** @dataProvider code_sessions */
	public function test_a_factor_enrolled_from_a_code_session_is_never_stamped_and_counts( array $session ): void {
		$this->strict( 3 );
		$this->signed_in_with( $session );
		$this->enroll( [ self::TOTP ] );
		$this->request_ends();

		$this->assertSame( [], enrolled_without_code( self::USER ) );
		$this->assertSame( [ self::TOTP ], challenge_providers( $this->user() ) );
		$this->assertSame( 'challenge', outcome_for( $this->user() ) );
	}

	/** @dataProvider code_sessions */
	public function test_a_code_session_does_not_stamp_on_a_site_that_does_not_require_the_factor_either( array $session ): void {
		$this->on_site( 2, [] );
		$this->signed_in_with( $session );
		$this->enroll( [ self::TOTP ] );

		$this->assertSame( [], enrolled_without_code( self::USER ) );
	}

	public function test_no_session_at_all_is_not_stamped_wp_cli_cron_application_passwords(): void {
		$this->strict( 3 );
		$this->enroll( [ self::TOTP ] );

		$this->assertSame( [], enrolled_without_code( self::USER ) );
		$this->assertSame( 'challenge', outcome_for( $this->user() ) );

		$this->on_site( 2, [] );
		$this->enroll( [ self::TOTP, self::BACKUP ] );

		$this->assertSame( [], enrolled_without_code( self::USER ), 'a site that does not require the factor stamps sessions, not the absence of one' );
	}

	// --- who is stamped ----------------------------------------------------------

	public function test_any_session_without_a_code_stamps_on_a_site_that_does_not_require_the_factor(): void {
		$this->on_site( 2, [] );

		foreach ( [
			'saml'     => [ 'vip_saml' => true, 'vip_saml_site' => 2 ],
			'password' => [],
		] as $label => $session ) {
			$this->request_ends();
			$GLOBALS['__wp_user_meta'] = [];
			$this->signed_in_with( $session );
			$this->enroll( [ self::TOTP ] );

			$this->assertSame( [ self::TOTP ], enrolled_without_code( self::USER ), $label );
		}
	}

	public function test_on_a_site_that_requires_the_factor_a_setup_session_or_a_saml_session_without_a_code_stamps(): void {
		$this->strict( 3 );

		foreach ( [
			'setup, enroll mode'          => [ 'vip_saml' => true, 'vip_saml_2fa_setup' => time() + 3000, 'vip_saml_2fa_setup_via' => 'enroll' ],
			'setup, no recorded way'      => [ 'vip_saml' => true, 'vip_saml_2fa_setup' => time() + 3000 ],
			'setup that has expired'      => [ 'vip_saml' => true, 'vip_saml_2fa_setup' => time() - 5, 'vip_saml_2fa_setup_via' => 'pass' ],
			'saml, exempt'                => [ 'vip_saml' => true, 'vip_saml_2fa_exempt' => 1234 ],
			'saml, nothing else'          => [ 'vip_saml' => true ],
		] as $label => $session ) {
			$this->request_ends();
			$GLOBALS['__wp_user_meta'] = [];
			$this->signed_in_with( $session );
			$this->enroll( [ self::TOTP ] );

			$this->assertSame( [ self::TOTP ], enrolled_without_code( self::USER ), $label );
		}
	}

	public function test_a_session_that_cannot_be_read_stamps_on_a_site_that_requires_the_factor(): void {
		$this->strict( 3 );
		$this->signed_in_with_unknown_session();
		$this->enroll( [ self::TOTP ] );

		$this->assertSame( [ self::TOTP ], enrolled_without_code( self::USER ), 'a forged cookie cannot pick a kinder session' );
	}

	public function test_a_setup_session_an_administrators_pass_allowed_does_not_stamp(): void {
		$this->strict( 3 );
		$this->signed_in_with( [ 'vip_saml' => true, 'vip_saml_2fa_setup' => time() + 3000, 'vip_saml_2fa_setup_via' => 'pass' ] );
		$this->enroll( [ self::TOTP ] );
		$this->request_ends();

		$this->assertSame( [], enrolled_without_code( self::USER ) );
		$this->assertSame( 'challenge', outcome_for( $this->user() ), 'refuse mode would otherwise refuse the user for ever after setup' );
	}

	public function test_a_plain_password_session_on_a_site_that_requires_the_factor_is_not_stamped(): void {
		$this->strict( 3 );
		$this->signed_in_with( [] );
		$this->enroll( [ self::TOTP ] );

		$this->assertSame( [], enrolled_without_code( self::USER ) );
	}

	public function test_one_session_without_a_code_among_several_stamps(): void {
		$this->strict( 3 );
		$this->signed_in_with( [ 'vip_saml' => true, 'vip_saml_2fa' => 1234 ] );
		$this->signed_in_with( [ 'vip_saml' => true ] );
		$this->enroll( [ self::TOTP ] );

		$this->assertSame( [ self::TOTP ], enrolled_without_code( self::USER ) );
	}

	public function test_complete_records_how_a_setup_session_was_allowed(): void {
		$record = [
			'site'     => 3,
			'redirect' => 'https://example.com/wp-admin/profile.php',
			'saml'     => [],
		];

		$this->strict( 3 );
		complete( $this->user(), $record, null, [ 'vip_saml_2fa_setup' => time() + 3600 ], 3600 );
		$session = end( $GLOBALS['__wp_sessions'][ self::USER ] );

		$this->assertSame( 'pass', $session['vip_saml_2fa_setup_via'], 'refuse mode reaches setup only through a pass' );
		$this->assertArrayNotHasKey( 'vip_saml_2fa', $session );

		$GLOBALS['__wp_sessions'] = [];
		$this->enrolling( 3 );
		complete( $this->user(), $record, null, [ 'vip_saml_2fa_setup' => time() + 3600 ], 3600 );
		$session = end( $GLOBALS['__wp_sessions'][ self::USER ] );

		$this->assertSame( 'enroll', $session['vip_saml_2fa_setup_via'] );
	}

	// --- what a site in each mode counts -------------------------------------------

	public function test_refuse_mode_ignores_a_stamped_provider_even_beside_a_real_one(): void {
		// A real factor, enrolled by an operator; then the holder of the account adds a second from a sibling site's session.
		$this->enroll( [ self::BACKUP ] );
		$this->on_site( 2, [] );
		$this->signed_in_with( [ 'vip_saml' => true, 'vip_saml_site' => 2 ] );
		$this->enroll( [ self::BACKUP, self::TOTP ] );
		$this->request_ends();

		$this->assertSame( [ self::TOTP ], enrolled_without_code( self::USER ), 'only the new one' );

		$this->strict( 3 );
		$this->assertSame( [ self::BACKUP ], challenge_providers( $this->user() ) );

		// The challenge does not offer it and a code for it does not pass.
		$this->assertStringContainsString( 'action=vip_sso_2fa', $this->acs() );
		$token    = $this->challenge_token();
		$response = $this->post_code( $token, self::TOTP, '424242' );

		$this->assertArrayNotHasKey( 'redirect', $response, 'the stamped provider\'s code does not pass' );
		$this->assertSame( [], $GLOBALS['__wp_auth_cookies_sent'] );
		$this->assertSame( [ self::TOTP ], enrolled_without_code( self::USER ), 'and the stamp stays' );
	}

	public function test_enroll_mode_counts_a_stamped_provider(): void {
		$this->on_site( 2, [] );
		$this->signed_in_with( [ 'vip_saml' => true, 'vip_saml_site' => 2 ] );
		$this->enroll( [ self::TOTP ] );
		$this->request_ends();

		$this->enrolling( 3 );

		$this->assertSame( [ self::TOTP ], challenge_providers( $this->user() ) );
		$this->assertSame( 'challenge', outcome_for( $this->user() ) );
	}

	public function test_a_pass_on_an_enroll_site_leaves_the_stamp_and_a_pass_on_a_refuse_site_clears_it(): void {
		$this->enrolling( 2 );
		$this->signed_in_with( [ 'vip_saml' => true, 'vip_saml_site' => 2, 'vip_saml_2fa_setup' => time() + 3000, 'vip_saml_2fa_setup_via' => 'enroll' ] );
		$this->enroll( [ self::TOTP ] );
		$this->request_ends();

		$this->assertSame( [ self::TOTP ], enrolled_without_code( self::USER ) );

		// R2-02: a passed challenge on an enroll site leaves the stamp.
		$this->enrolling( 2 );
		$this->assertStringContainsString( 'action=vip_sso_2fa', $this->acs() );
		$response = $this->post_code( $this->challenge_token(), self::TOTP, '424242' );

		$this->assertArrayHasKey( 'redirect', $response, 'the code passes' );
		$this->assertSame( [ self::TOTP ], enrolled_without_code( self::USER ), 'and the stamp stays' );

		$session = end( $GLOBALS['__wp_sessions'][ self::USER ] );
		$this->assertArrayHasKey( 'vip_saml_2fa', $session );

		// So a refuse sibling still does not count the factor.
		$this->request_ends();
		$_COOKIE = [];
		$this->strict( 3 );
		$this->assertSame( 'refuse', outcome_for( $this->user() ) );
		$this->assertStringStartsWith( 'REFUSED', $this->acs() );

		// A pass on a refuse site clears the provider's stamp. A stamped provider is not offered there,
		// so a filter that hands it back is the only way to reach complete() with it.
		$GLOBALS['__wp_filters'] = [];
		$record                  = [ 'site' => 3, 'redirect' => 'https://example.com/wp-admin/', 'saml' => [] ];
		$provider                = new class() {
			public function get_key() {
				return 'Two_Factor_Totp';
			}
		};
		complete( $this->user(), $record, $provider );

		$this->assertSame( [], enrolled_without_code( self::USER ), 'a pass on a refuse site clears it' );
	}

	public function test_a_pass_on_a_site_that_does_not_require_the_factor_leaves_the_stamp(): void {
		$this->on_site( 2, [] );
		$this->signed_in_with( [ 'vip_saml' => true, 'vip_saml_site' => 2 ] );
		$this->enroll( [ self::TOTP ] );
		$this->request_ends();

		$record   = [ 'site' => 2, 'redirect' => 'https://example.com/wp-admin/', 'saml' => [] ];
		$provider = new class() {
			public function get_key() {
				return 'Two_Factor_Totp';
			}
		};
		$this->on_site( 2, [] );
		complete( $this->user(), $record, $provider );

		$this->assertSame( [ self::TOTP ], enrolled_without_code( self::USER ) );
	}

	// --- verify 0.17.0 r2: R2-01, the residuals ------------------------------------

	/**
	 * R2-01. Two Factor 0.14.2 gives the session `two-factor-login` with an empty
	 * provider, and no code, when 2FA is first enabled from a non-2FA session. Removing then
	 * re-adding a provider in that session must not look like a code session.
	 */
	public function test_r2_01_removing_then_re_adding_totp_in_an_option_off_session_keeps_the_stamp(): void {
		$this->on_site( 2, [] );
		$token = $this->signed_in_with( [ 'vip_saml' => true, 'vip_saml_site' => 2 ] );
		$this->enroll( [ self::TOTP, self::BACKUP ] );
		$this->assertEqualsCanonicalizing( [ self::TOTP, self::BACKUP ], enrolled_without_code( self::USER ) );

		// Two Factor's own session update after a first enable (class-two-factor-core.php 2131-2136).
		$GLOBALS['__wp_sessions'][ self::USER ][ $token ]['two-factor-provider'] = '';
		$GLOBALS['__wp_sessions'][ self::USER ][ $token ]['two-factor-login']    = time();

		$this->enroll( [ self::BACKUP ] );
		$this->enroll( [ self::TOTP, self::BACKUP ] );

		$this->assertEqualsCanonicalizing( [ self::TOTP, self::BACKUP ], enrolled_without_code( self::USER ), 'the stamp stays' );
		$this->request_ends();

		$this->strict( 3 );
		$this->assertSame( [], challenge_providers( $this->user() ) );
		$this->assertSame( 'refuse', outcome_for( $this->user() ) );
		$this->assertStringStartsWith( 'REFUSED', $this->acs() );
		$this->assertSame( [], $GLOBALS['__wp_auth_cookies_sent'], 'the refuse site refuses' );
	}

	public function test_r2_01_a_session_marker_with_an_excluded_provider_does_not_clear(): void {
		$this->on_site( 2, [] );
		$token = $this->signed_in_with( [ 'vip_saml' => true, 'vip_saml_site' => 2 ] );
		$this->enroll( [ self::TOTP ] );

		$GLOBALS['__wp_sessions'][ self::USER ][ $token ]['two-factor-provider'] = 'Two_Factor_Email';
		$GLOBALS['__wp_sessions'][ self::USER ][ $token ]['two-factor-login']    = time();

		$this->enroll( [ self::BACKUP ] );
		$this->enroll( [ self::TOTP, self::BACKUP ] );

		$this->assertContains( self::TOTP, enrolled_without_code( self::USER ), 'a marker with an excluded provider is not a code' );
	}

	/** The verifier's faithful PoC (verify 0.17.0 r2, VerifyR2Poc04ResidualTest), ported: the attack is now refused. */
	public function test_r2_poc_04_residual_a_is_refused(): void {
		$this->on_site( 2, [] );
		$token = $this->signed_in_with( [ 'vip_saml' => true, 'vip_saml_site' => 2 ] );
		$this->enroll( [ self::TOTP, self::BACKUP ] );
		$GLOBALS['__wp_sessions'][ self::USER ][ $token ]['two-factor-provider'] = '';
		$GLOBALS['__wp_sessions'][ self::USER ][ $token ]['two-factor-login']    = time();
		$this->enroll( [ self::BACKUP ] );
		$this->enroll( [ self::TOTP, self::BACKUP ] );
		$this->request_ends();

		$this->strict( 3 );
		$this->assertStringStartsWith( 'REFUSED', $this->acs() );
		$this->assertSame( [], $GLOBALS['__wp_auth_cookies_sent'] );
	}

	/** The verifier's residual B, ported: an enroll sibling's pass no longer launders the stamp. */
	public function test_r2_poc_04_residual_b_is_refused(): void {
		$this->enrolling( 2 );
		$this->signed_in_with( [ 'vip_saml' => true, 'vip_saml_site' => 2, 'vip_saml_2fa_setup' => time() + 3000, 'vip_saml_2fa_setup_via' => 'enroll' ] );
		$this->enroll( [ self::TOTP ] );
		$this->request_ends();

		$this->enrolling( 2 );
		$this->assertStringContainsString( 'action=vip_sso_2fa', $this->acs() );
		$this->post_code( $this->challenge_token(), self::TOTP, '424242' );
		$this->request_ends();
		$_COOKIE = [];

		$this->strict( 3 );
		$this->assertStringStartsWith( 'REFUSED', $this->acs() );
	}

	public function test_the_stamp_stays_after_a_failed_challenge(): void {
		$this->enrolling( 2 );
		$this->signed_in_with( [ 'vip_saml' => true, 'vip_saml_2fa_setup' => time() + 3000, 'vip_saml_2fa_setup_via' => 'enroll' ] );
		$this->enroll( [ self::TOTP ] );
		$this->request_ends();

		$this->assertStringContainsString( 'action=vip_sso_2fa', $this->acs() );
		$response = $this->post_code( $this->challenge_token(), self::TOTP, '000000' );

		$this->assertArrayNotHasKey( 'redirect', $response );
		$this->assertSame( [ self::TOTP ], enrolled_without_code( self::USER ) );
	}

	// --- housekeeping and the write itself -------------------------------------------

	public function test_removing_a_provider_removes_its_stamp(): void {
		$this->on_site( 2, [] );
		$this->signed_in_with( [ 'vip_saml' => true ] );
		$this->enroll( [ self::TOTP, self::BACKUP ] );

		$this->assertEqualsCanonicalizing( [ self::TOTP, self::BACKUP ], enrolled_without_code( self::USER ) );

		$this->request_ends();
		$this->signed_in_with( [ 'vip_saml' => true, 'vip_saml_2fa' => 1 ] );
		$this->enroll( [ self::BACKUP ] );

		$this->assertSame( [ self::BACKUP ], enrolled_without_code( self::USER ), 'the removed one lost its stamp' );

		// Added again from a code session, it counts.
		$this->enroll( [ self::BACKUP, self::TOTP ] );

		$this->assertSame( [ self::BACKUP ], enrolled_without_code( self::USER ) );
	}

	public function test_the_watched_write_is_never_blocked_or_changed(): void {
		$this->on_site( 2, [] );
		$this->signed_in_with( [ 'vip_saml' => true ] );
		$this->enroll( [ self::TOTP ] );

		$this->assertSame( [ self::TOTP ], get_user_meta( self::USER, self::META, true ) );

		// Other keys are not looked at.
		$this->hooks();
		update_user_meta( self::USER, '_two_factor_totp_key', 'KEY' );
		add_user_meta( self::USER, 'nickname', 'u' );

		$this->assertSame( [ self::TOTP ], enrolled_without_code( self::USER ) );
	}

	public function test_a_stamp_is_one_row_per_provider_and_never_twice(): void {
		$this->on_site( 2, [] );
		$this->signed_in_with( [ 'vip_saml' => true ] );
		$this->enroll( [ self::TOTP ] );
		$this->enroll( [ self::BACKUP ] );
		$this->enroll( [ self::TOTP, self::BACKUP ] );

		$rows = get_user_meta( self::USER, '_vip_sso_2fa_unverified', false );
		sort( $rows );

		$this->assertSame( [ self::BACKUP, self::TOTP ], $rows );
	}

	public function test_a_user_with_no_id_or_no_stamp_reads_as_empty(): void {
		$this->assertSame( [], enrolled_without_code( 0 ) );
		$this->assertSame( [], enrolled_without_code( 99 ) );
	}
}
