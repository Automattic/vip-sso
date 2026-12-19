<?php
/**
 * PA-vip-sso-220: per-site factor trust (replaces the 0.17.0 provenance stamp).
 *
 * Two Factor keeps a user's enabled providers in network-wide user meta, so on a
 * network in per-site mode a factor enabled on a sibling site is held on every
 * site (red team RT-P-02, verify r3 R3-01 and R3-02). There, and only there, a
 * site in `refuse` mode counts a provider only if the site is in the provider's
 * trust list (user meta _vip_sso_2fa_trust) or the provider was enabled before
 * the site turned the requirement on (option vip_sso_2fa_required_since). On a
 * single site and in network mode nothing is tracked.
 *
 * The hooks are the real bootstrap's. Two Factor is the stand-in in
 * tests/shims/two-factor-core.php. `$GLOBALS['__wp_options']` is shared by all
 * blogs in the shim, so on_site() clears the site's turn-on time and strict()
 * sets it. sync_requirement() (PA-vip-sso-221) records and clears it on a request.
 *
 * @package WPVIP\SSO\Tests
 */

use PHPUnit\Framework\TestCase;

use function WPVIP\SSO\TwoFactor\challenge_providers;
use function WPVIP\SSO\TwoFactor\outcome_for;
use function WPVIP\SSO\TwoFactor\required_since;
use function WPVIP\SSO\TwoFactor\serve_challenge;
use function WPVIP\SSO\TwoFactor\sync_requirement;
use function WPVIP\SSO\TwoFactorSetup\confirm_form_token;
use function WPVIP\SSO\TwoFactorSetup\run_confirm;

require_once __DIR__ . '/shims/two-factor-core.php';

class TwoFactorTrustTest extends TestCase {

	private const USER   = 10;
	private const TOTP   = 'Two_Factor_Totp';
	private const BACKUP = 'Two_Factor_Backup_Codes';
	private const META   = '_two_factor_enabled_providers';

	/** @var string */
	private $log_file = '';

	/** @var string|false */
	private $previous_log = false;

	/** @var string `per-site`, `network` or `single`. */
	private $mode = 'per-site';

	protected function setUp(): void {
		foreach ( [ '__wp_filters', '__wp_options', '__wp_site_options', '__wp_users', '__wp_user_meta', '__wp_sessions', '__wp_cookies_set', '__wp_auth_cookies_sent', '__wp_object_cache' ] as $global ) {
			$GLOBALS[ $global ] = [];
		}

		$this->mode                      = 'per-site';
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

		$this->use_mode( 'per-site' );
	}

	/** `per-site`, `network` or `single`: the network's mode, with the real hooks in place. */
	private function use_mode( string $mode ): void {
		$this->mode                   = $mode;
		$GLOBALS['__wp_is_multisite'] = 'single' !== $mode;
		$this->hooks();
	}

	protected function tearDown(): void {
		$GLOBALS['__vip_env'] = [];
		ini_set( 'error_log', (string) $this->previous_log );
		@unlink( $this->log_file ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		unset( $GLOBALS['vip_sso_2fa_confirm_forms'], $GLOBALS['vip_sso_cookie_tokens'], $GLOBALS['vip_sso_setup_verdicts'], $GLOBALS['__wp_core_unresolved'], $GLOBALS['__wp_core_depth'], $GLOBALS['vip_simple_saml_authenticating'], $GLOBALS['vip_sso_2fa_hold'], $_SERVER['REQUEST_METHOD'] );
	}

	// --- helpers --------------------------------------------------------------

	/** Be on a site whose per-site VIP SSO settings are these. */
	private function on_site( int $blog, array $settings ): void {
		$GLOBALS['__wp_current_blog']                      = $blog;
		$GLOBALS['__wp_options'][ \WPVIP\SSO\OPTION_NAME ] = $settings;
		unset( $GLOBALS['__wp_options']['vip_sso_2fa_required_since'], $GLOBALS['__wp_options']['vip_sso_2fa_requirement_fp'] );
	}

	/** A refuse site that turned the requirement on at this time (default: well before now). */
	private function strict( int $blog = 3, ?int $since = null ): void {
		$this->on_site( $blog, [ 'require_2fa' => '1', 'two_factor_unenrolled' => 'refuse' ] );
		$GLOBALS['__wp_options']['vip_sso_2fa_required_since'] = $since ?? time() - 100;
	}

	private function enrolling( int $blog = 3 ): void {
		$this->on_site( $blog, [ 'require_2fa' => '1', 'two_factor_unenrolled' => 'enroll' ] );
	}

	/** The real bootstrap()'s hooks, kept to the ones these tests need. */
	private function hooks(): void {
		$GLOBALS['__wp_filters'] = [];
		\WPVIP\SSO\bootstrap();

		$keep                    = [ 'init', 'attach_session_information', 'send_auth_cookies', 'wp_redirect', 'set_logged_in_cookie', 'update_user_metadata', 'add_user_metadata', 'add_option_vip_simple_saml_settings', 'update_option_vip_simple_saml_settings' ];
		$GLOBALS['__wp_filters'] = array_intersect_key( $GLOBALS['__wp_filters'], array_flip( $keep ) );

		// Per-site mode is the default here: each site is its own service provider.
		if ( 'network' === $this->mode ) {
			$GLOBALS['__wp_filters']['wpsimplesaml_network_activated'][10][] = '__return_true';
		} elseif ( 'per-site' === $this->mode ) {
			$GLOBALS['__wp_filters']['wpsimplesaml_network_activated'][10][] = '__return_false';
		}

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

	/**
	 * Enable these providers on the user in Two Factor 0.14.2's order: the
	 * `update_user_metadata` filter fires before the write, so while it runs
	 * the user's available providers are still the old list (Two Factor reads
	 * them from this meta); the new list is what it reads after the write.
	 * enable_provider_for_user(), disable_provider_for_user() and the profile
	 * screen all end in one update_user_meta() call.
	 */
	private function enroll( array $providers ): void {
		$this->hooks();
		update_user_meta( self::USER, self::META, $providers );

		$GLOBALS['__two_factor']['providers'][ self::USER ] = $providers;
	}

	/** Make a provider's trust row older by this many seconds (a factor enabled earlier). */
	private function backdate_trust( string $provider, int $seconds ): void {
		foreach ( \WPVIP\SSO\TwoFactor\trust_entries( self::USER ) as $entry ) {
			if ( $provider === $entry['provider'] ) {
				delete_user_meta( self::USER, '_vip_sso_2fa_trust', $entry['raw'] );
				add_user_meta( self::USER, '_vip_sso_2fa_trust', array_merge( $entry['raw'], [ 'since' => $entry['since'] - $seconds ] ) );
			}
		}
	}

	/** The trust row of a provider, or null. */
	private function trust( string $provider ): ?array {
		return \WPVIP\SSO\TwoFactor\trust_by_provider( self::USER )[ $provider ] ?? null;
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


	/** A pass setup session on site 3, as complete() writes it. Returns the token. */
	private function pass_setup_session( int $blog = 3 ): string {
		return $this->signed_in_with( [ 'vip_saml' => true, 'vip_saml_site' => $blog, 'vip_saml_2fa_setup' => time() + 3000, 'vip_saml_2fa_setup_via' => 'pass' ] );
	}

	/** Enable on option-off site 2 in an ordinary SSO session, the attacker's step. */
	private function enable_on_weak_sibling( array $providers ): void {
		$this->on_site( 2, [] );
		$this->signed_in_with( [ 'vip_saml' => true, 'vip_saml_site' => 2 ] );
		$this->enroll( $providers );
		$this->request_ends();
	}

	private function confirm( string $token, string $provider, string $code, ?string $form = null ): string {
		$_REQUEST = $_POST = [ 'authcode' => $code ];
		$form    ??= confirm_form_token( self::USER, hash( 'sha256', $token ) );

		return run_confirm( $this->user(), $provider, $form );
	}

	private function attacker_code_gets_in(): bool {
		$where = $this->acs();

		if ( false === strpos( $where, 'action=vip_sso_2fa' ) ) {
			return false;
		}

		$this->post_code( $this->challenge_token(), self::TOTP, '424242' );
		$session = end( $GLOBALS['__wp_sessions'][ self::USER ] );

		return ! empty( $session['vip_saml_2fa'] ) && 3 === (int) ( $session['vip_saml_site'] ?? 0 );
	}

	// --- RT-P-02 and the r2 residuals: all refused ------------------------------------

	/** Red team PoC 04, faithful (a meta write on an option-off sibling). */
	public function test_poc04_option_off_sibling_enrollment_is_refused_on_a_refuse_site(): void {
		$this->strict( 3 );
		$this->assertStringStartsWith( 'REFUSED', $this->acs() );
		$this->enable_on_weak_sibling( [ self::TOTP ] );
		$this->strict( 3 );

		$this->assertSame( [], $this->trust( self::TOTP )['sites'], 'trusted nowhere' );
		$this->assertStringStartsWith( 'REFUSED', $this->acs() );
	}

	/** r2 residual A: Two Factor's first-enable marker (two-factor-login, empty provider), then a toggle. */
	public function test_r2_residual_a_first_enable_marker_does_not_launder(): void {
		$this->on_site( 2, [] );
		$token = $this->signed_in_with( [ 'vip_saml' => true, 'vip_saml_site' => 2 ] );
		$this->enroll( [ self::TOTP, self::BACKUP ] );
		$GLOBALS['__wp_sessions'][ self::USER ][ $token ]['two-factor-provider'] = '';
		$GLOBALS['__wp_sessions'][ self::USER ][ $token ]['two-factor-login']    = time();
		$this->enroll( [ self::BACKUP ] );
		$this->enroll( [ self::TOTP, self::BACKUP ] );
		$this->request_ends();

		$this->strict( 3 );
		$this->assertSame( 'refuse', outcome_for( $this->user() ) );
		$this->assertStringStartsWith( 'REFUSED', $this->acs() );
	}

	/** r2 residual B: an `enroll` sibling's passed challenge does not give the factor to a refuse site. */
	public function test_r2_residual_b_enroll_sibling_pass_does_not_give_the_factor_to_a_refuse_site(): void {
		$this->enrolling( 2 );
		$this->signed_in_with( [ 'vip_saml' => true, 'vip_saml_site' => 2, 'vip_saml_2fa_setup' => time() + 3000, 'vip_saml_2fa_setup_via' => 'enroll' ] );
		$this->enroll( [ self::TOTP ] );
		$this->request_ends();
		$this->assertSame( [], $this->trust( self::TOTP )['sites'], 'an enroll-mode setup session trusts nothing' );

		$this->enrolling( 2 );
		$this->assertStringContainsString( 'action=vip_sso_2fa', $this->acs() );
		$this->post_code( $this->challenge_token(), self::TOTP, '424242' );
		$this->request_ends();
		$_COOKIE = [];

		$this->strict( 3 );
		$this->assertStringStartsWith( 'REFUSED', $this->acs() );
	}

	/** R3 route A: option-off sibling, Two Factor revalidation with the attacker's own code, then remove and re-add. */
	public function test_r3_route_a_revalidate_then_toggle_is_refused(): void {
		$this->on_site( 2, [] );
		$token = $this->signed_in_with( [ 'vip_saml' => true, 'vip_saml_site' => 2 ] );
		$this->enroll( [ self::TOTP, self::BACKUP ] );

		$GLOBALS['__wp_sessions'][ self::USER ][ $token ]['two-factor-provider'] = self::TOTP;
		$GLOBALS['__wp_sessions'][ self::USER ][ $token ]['two-factor-login']    = time();

		$this->enroll( [ self::BACKUP ] );
		$this->assertNull( $this->trust( self::TOTP ), 'a removed provider has no entry' );
		$this->enroll( [ self::TOTP, self::BACKUP ] );
		// PA-223 (b): a Two Factor-only session that reset a factor this site counts (the option-off
		// sibling, site 2) has the removal recorded, so the re-add is trusted on site 2 only, as any
		// factor added in that session is. Site 3 still refuses and the attacker's code still fails.
		$this->assertSame( [ 2 ], $this->trust( self::TOTP )['sites'], 'the counted removal in a Two Factor-only session lets the re-add count on site 2 (PA-223)' );
		$this->request_ends();

		$this->strict( 3 );
		$this->assertSame( 'refuse', outcome_for( $this->user() ) );
		$this->assertFalse( $this->attacker_code_gets_in() );
	}

	/** R3 route B: pass the `enroll` site's challenge, then remove and re-add in that code session. */
	public function test_r3_route_b_enroll_sibling_pass_then_toggle_is_refused(): void {
		$this->enrolling( 2 );
		$this->signed_in_with( [ 'vip_saml' => true, 'vip_saml_site' => 2, 'vip_saml_2fa_setup' => time() + 3000, 'vip_saml_2fa_setup_via' => 'enroll' ] );
		$this->enroll( [ self::TOTP ] );
		$this->request_ends();

		$this->enrolling( 2 );
		$this->assertStringContainsString( 'action=vip_sso_2fa', $this->acs() );
		$this->post_code( $this->challenge_token(), self::TOTP, '424242' );
		$tokens                           = array_keys( $GLOBALS['__wp_sessions'][ self::USER ] );
		$GLOBALS['vip_sso_cookie_tokens'] = [ self::USER => [ (string) end( $tokens ) => true ] ];
		$GLOBALS['__wp_current_user_id']  = self::USER;
		$_COOKIE                          = [];

		$this->enrolling( 2 );
		$this->enroll( [] );
		$this->enroll( [ self::TOTP ] );
		$this->request_ends();

		$this->strict( 3 );
		$this->assertSame( 'refuse', outcome_for( $this->user() ) );
		$this->assertFalse( $this->attacker_code_gets_in() );
	}

	/** A code from an untrusted provider adds no trust to a provider enabled in that session. */
	public function test_a_code_from_an_untrusted_provider_trusts_nothing(): void {
		$this->enable_on_weak_sibling( [ self::TOTP ] );
		$this->strict( 3 );

		// Two Factor's own login (no `vip_saml_2fa` record) with the untrusted provider.
		$this->signed_in_with( [ 'vip_saml' => true, 'vip_saml_site' => 3, 'two-factor-login' => time(), 'two-factor-provider' => self::TOTP ] );
		$this->enroll( [ self::TOTP, self::BACKUP ] );
		$this->request_ends();

		$this->assertSame( [], $this->trust( self::BACKUP )['sites'] );
		$this->assertSame( [], $this->trust( self::TOTP )['sites'] );
		$this->assertSame( 'refuse', outcome_for( $this->user() ) );
	}

	// --- Rollout grandfather ------------------------------------------------------------

	public function test_a_factor_enabled_before_the_site_turned_the_requirement_on_counts(): void {
		$this->enable_on_weak_sibling( [ self::TOTP ] );
		$this->strict( 3, time() + 100 );

		$this->assertSame( [ self::TOTP ], challenge_providers( $this->user() ) );
		$this->assertSame( 'challenge', outcome_for( $this->user() ) );
	}

	public function test_a_factor_enabled_after_the_turn_on_on_a_weak_sibling_does_not_count(): void {
		$this->enable_on_weak_sibling( [ self::TOTP ] );
		$this->strict( 3, time() - 100 );

		$this->assertSame( [], challenge_providers( $this->user() ) );
		$this->assertSame( 'refuse', outcome_for( $this->user() ) );
	}

	public function test_a_factor_with_no_trust_row_predates_tracking_and_counts(): void {
		$GLOBALS['__two_factor']['providers'][ self::USER ] = [ self::TOTP ];
		$this->strict( 3 );

		$this->assertSame( 'challenge', outcome_for( $this->user() ) );
	}

	public function test_a_site_that_trusts_the_factor_counts_it_whenever_it_was_enabled(): void {
		$this->enable_on_weak_sibling( [ self::TOTP ] );
		$this->strict( 3, time() - 100 );
		\WPVIP\SSO\TwoFactor\trust_add_site( self::USER, self::TOTP, 3 );

		$this->assertSame( 'challenge', outcome_for( $this->user() ) );
		$this->assertSame( 'refuse', ( function () { $this->strict( 4 ); return outcome_for( $this->user() ); } )(), 'another site still does not' );
	}

	// --- Single site and network mode: nothing tracked ----------------------------------

	public function test_single_site_tracks_nothing_and_an_option_off_enrollment_counts_after_turn_on(): void {
		$this->use_mode( 'single' );
		$this->on_site( 1, [] );
		$this->signed_in_with( [ 'vip_saml' => true, 'vip_saml_site' => 1 ] );
		$this->enroll( [ self::TOTP ] );
		$this->request_ends();

		$this->assertSame( [], get_user_meta( self::USER, '_vip_sso_2fa_trust', false ), 'no trust row' );

		$this->on_site( 1, [ 'require_2fa' => '1' ] );
		$this->assertSame( 'challenge', outcome_for( $this->user() ), 'R3-02: counted after turn-on' );
		$this->assertStringContainsString( 'action=vip_sso_2fa', $this->acs() );
		$this->assertArrayNotHasKey( 'vip_sso_2fa_required_since', $GLOBALS['__wp_options'], 'no turn-on time kept' );
	}

	public function test_network_mode_tracks_nothing_and_an_option_off_enrollment_counts_after_turn_on(): void {
		$this->use_mode( 'network' );
		$this->signed_in_with( [ 'vip_saml' => true, 'vip_saml_site' => 2 ] );
		$this->enroll( [ self::TOTP, self::BACKUP ] );
		$this->request_ends();

		$this->assertSame( [], get_user_meta( self::USER, '_vip_sso_2fa_trust', false ) );

		$GLOBALS['__wp_site_options'][ \WPVIP\SSO\OPTION_NAME ] = [ 'require_2fa' => '1' ];
		$this->assertSame( [ self::TOTP, self::BACKUP ], challenge_providers( $this->user() ) );
		$this->assertSame( 'challenge', outcome_for( $this->user() ) );
	}

	// --- Turn-on time -------------------------------------------------------------------

	public function test_saving_the_requirement_on_records_the_time_and_off_clears_it(): void {
		$this->on_site( 3, [] );
		update_option( \WPVIP\SSO\OPTION_NAME, [ 'require_2fa' => '1' ] );
		$at = (int) get_option( 'vip_sso_2fa_required_since', 0 );
		$this->assertGreaterThan( 0, $at );

		update_option( \WPVIP\SSO\OPTION_NAME, [ 'require_2fa' => '1', 'two_factor_scope' => 'admins' ] );
		$this->assertSame( $at, (int) get_option( 'vip_sso_2fa_required_since', 0 ), 'another change keeps it' );

		update_option( \WPVIP\SSO\OPTION_NAME, [ 'require_2fa' => '' ] );
		$this->assertSame( 0, (int) get_option( 'vip_sso_2fa_required_since', 0 ) );
	}

	public function test_a_plain_read_of_the_turn_on_time_never_writes_it(): void {
		$this->on_site( 3, [ 'require_2fa' => '1', 'two_factor_unenrolled' => 'refuse' ] );
		$GLOBALS['__wp_write_calls'] = [];

		$this->assertSame( 0, required_since(), 'PA-vip-sso-221: no first-read stamp' );
		$this->assertSame( [], $GLOBALS['__wp_write_calls'] );
		$this->assertSame( 0, (int) get_option( 'vip_sso_2fa_required_since', 0 ) );
	}

	public function test_r4_03_entering_refuse_mode_records_the_time_and_leaving_it_clears_it(): void {
		$this->on_site( 3, [] );
		update_option( \WPVIP\SSO\OPTION_NAME, [ 'require_2fa' => '1', 'two_factor_unenrolled' => 'enroll' ] );
		$this->assertSame( 0, (int) get_option( 'vip_sso_2fa_required_since', 0 ), 'requiring in enroll mode starts nothing' );

		update_option( \WPVIP\SSO\OPTION_NAME, [ 'require_2fa' => '1', 'two_factor_unenrolled' => 'refuse' ] );
		$at = (int) get_option( 'vip_sso_2fa_required_since', 0 );
		$this->assertGreaterThan( 0, $at );

		update_option( \WPVIP\SSO\OPTION_NAME, [ 'require_2fa' => '1', 'two_factor_unenrolled' => 'refuse', 'two_factor_scope' => 'admins' ] );
		$this->assertSame( $at, (int) get_option( 'vip_sso_2fa_required_since', 0 ), 'another change keeps it' );

		update_option( \WPVIP\SSO\OPTION_NAME, [ 'require_2fa' => '1', 'two_factor_unenrolled' => 'enroll' ] );
		$this->assertSame( 0, (int) get_option( 'vip_sso_2fa_required_since', 0 ), 'back to enroll clears it' );

		update_option( \WPVIP\SSO\OPTION_NAME, [ 'require_2fa' => '1', 'two_factor_unenrolled' => 'refuse' ] );
		$this->assertGreaterThan( 0, (int) get_option( 'vip_sso_2fa_required_since', 0 ), 'and a return to refuse starts it afresh' );

		update_option( \WPVIP\SSO\OPTION_NAME, [ 'require_2fa' => '', 'two_factor_unenrolled' => 'refuse' ] );
		$this->assertSame( 0, (int) get_option( 'vip_sso_2fa_required_since', 0 ), 'not required clears it' );
	}

	public function test_r4_03_enroll_mode_enrollments_count_after_a_switch_to_refuse(): void {
		$this->on_site( 3, [] );
		update_option( \WPVIP\SSO\OPTION_NAME, [ 'require_2fa' => '1', 'two_factor_unenrolled' => 'enroll' ] );

		// A user enrolls in a setup session enroll mode allowed: no site trusts the row.
		$this->signed_in_with( [ 'vip_saml' => true, 'vip_saml_site' => 3, 'vip_saml_2fa_setup' => time() + 3000, 'vip_saml_2fa_setup_via' => 'enroll' ] );
		$this->enroll( [ self::TOTP ] );
		$this->request_ends();
		$this->assertSame( [], $this->trust( self::TOTP )['sites'] );

		$this->backdate_trust( self::TOTP, 5 );
		update_option( \WPVIP\SSO\OPTION_NAME, [ 'require_2fa' => '1', 'two_factor_unenrolled' => 'refuse' ] );

		$this->assertSame( [ self::TOTP ], challenge_providers( $this->user() ) );
		$this->assertSame( 'challenge', outcome_for( $this->user() ) );
	}

	public function test_r4_03_a_weaker_sibling_enrollment_after_the_switch_does_not_count(): void {
		$this->on_site( 3, [] );
		update_option( \WPVIP\SSO\OPTION_NAME, [ 'require_2fa' => '1', 'two_factor_unenrolled' => 'enroll' ] );
		update_option( \WPVIP\SSO\OPTION_NAME, [ 'require_2fa' => '1', 'two_factor_unenrolled' => 'refuse' ] );
		$switched = (int) get_option( 'vip_sso_2fa_required_since', 0 );
		$this->assertGreaterThan( 0, $switched );

		$this->enable_on_weak_sibling( [ self::TOTP ] );
		$this->request_ends();

		// Back on the strict site: its recorded time is after nothing the sibling wrote.
		$this->on_site( 3, [ 'require_2fa' => '1', 'two_factor_unenrolled' => 'refuse' ] );
		$GLOBALS['__wp_options']['vip_sso_2fa_required_since'] = $switched;

		$this->assertSame( [], challenge_providers( $this->user() ) );
		$this->assertSame( 'refuse', outcome_for( $this->user() ) );
	}

	public function test_r4_03_a_sync_records_a_time_only_in_refuse_mode(): void {
		$this->on_site( 3, [ 'require_2fa' => '1', 'two_factor_unenrolled' => 'enroll' ] );
		sync_requirement();
		$this->assertSame( 0, required_since(), 'enroll mode: no time' );

		$this->on_site( 3, [ 'require_2fa' => '1', 'two_factor_unenrolled' => 'refuse' ] );
		sync_requirement();
		$this->assertGreaterThan( 0, required_since() );
	}

	// --- PA-vip-sso-221: the time is recorded when the requirement changes, not on first read ---

	/** Turn the requirement on through the Dashboard environment variable (no settings save). */
	private function env_on( bool $on = true ): void {
		$GLOBALS['__vip_env']['WPVIP_SSO_REQUIRE_2FA'] = $on ? 'true' : null;
	}

	public function test_221_the_real_bootstrap_syncs_on_init_before_anything_signs_in(): void {
		$this->hooks();
		$callbacks = $GLOBALS['__wp_filters']['init'][0] ?? [];

		$this->assertContains( 'WPVIP\\SSO\\TwoFactor\\sync_requirement', $callbacks );
	}

	public function test_221_an_env_variable_turning_the_requirement_on_is_stamped_on_the_next_request(): void {
		$this->on_site( 3, [ 'two_factor_unenrolled' => 'refuse' ] );
		$this->env_on();

		$before = time();
		sync_requirement();

		$this->assertGreaterThanOrEqual( $before, required_since() );
		$this->assertSame( 'refuse', get_option( 'vip_sso_2fa_requirement_fp' ) );
		$this->assertTrue( $GLOBALS['__wp_option_autoload']['vip_sso_2fa_requirement_fp'] ?? false, 'the fingerprint is autoloaded' );
	}

	public function test_221_a_config_source_turning_the_requirement_on_is_stamped_on_the_next_request(): void {
		add_filter(
			'vip_simple_saml_config_source',
			static fn( $value, $name ) => 'VIP_SAML_REQUIRE_2FA' === $name ? true : $value,
			10,
			2
		);
		$this->on_site( 3, [ 'two_factor_unenrolled' => 'refuse' ] );

		sync_requirement();

		$this->assertGreaterThan( 0, required_since() );
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_221_a_constant_turning_the_requirement_on_is_stamped_on_the_next_request(): void {
		define( 'VIP_SAML_REQUIRE_2FA', true );
		$this->on_site( 3, [ 'two_factor_unenrolled' => 'refuse' ] );

		sync_requirement();

		$this->assertGreaterThan( 0, required_since() );
	}

	public function test_221_the_stamp_is_judged_like_a_settings_screen_change_for_a_sibling_enrollment(): void {
		$this->on_site( 3, [ 'two_factor_unenrolled' => 'refuse' ] );
		$this->env_on();
		sync_requirement();
		$at = required_since();
		$this->assertGreaterThan( 0, $at );

		// A user enrolls on a weaker sibling after the requirement took effect.
		$this->enable_on_weak_sibling( [ self::TOTP ] );
		$this->request_ends();

		$this->on_site( 3, [ 'two_factor_unenrolled' => 'refuse' ] );
		$GLOBALS['__wp_options']['vip_sso_2fa_required_since'] = $at - 10;

		$this->assertSame( [], challenge_providers( $this->user() ) );
		$this->assertSame( 'refuse', outcome_for( $this->user() ) );
	}

	public function test_221_a_missing_stamp_fails_closed_and_a_read_cannot_stamp_after_an_enrollment(): void {
		$this->enable_on_weak_sibling( [ self::TOTP ] );
		$this->request_ends();

		// The sync never ran (or its write failed): the enrollment above predates any stamp a read could make.
		$this->on_site( 3, [ 'two_factor_unenrolled' => 'refuse' ] );
		$this->env_on();

		$this->assertSame( [], challenge_providers( $this->user() ) );
		$this->assertSame( 'refuse', outcome_for( $this->user() ) );
		$this->assertSame( 0, (int) get_option( 'vip_sso_2fa_required_since', 0 ), 'reading never writes' );
	}

	public function test_221_a_source_moving_the_site_off_refuse_keeps_the_stamp_until_a_full_day_off(): void {
		$this->on_site( 3, [ 'two_factor_unenrolled' => 'refuse' ] );
		$this->env_on();
		sync_requirement();
		$at = required_since();
		$this->assertGreaterThan( 0, $at );

		// PA-vip-sso-228: a non-settings source reading off keeps the time and records when it was first seen off.
		$this->env_on( false );
		sync_requirement();

		$this->assertSame( $at, required_since() );
		$this->assertStringStartsWith( 'off@', (string) get_option( 'vip_sso_2fa_requirement_fp' ) );

		// Off without a break for a day: cleared.
		$GLOBALS['__wp_options']['vip_sso_2fa_requirement_fp'] = 'off@' . ( time() - 86401 );
		sync_requirement();

		$this->assertSame( 0, required_since() );
		$this->assertSame( 'off', get_option( 'vip_sso_2fa_requirement_fp' ) );

		// ...and a later turn-on starts a new time.
		$this->env_on();
		sync_requirement();
		$this->assertGreaterThan( 0, required_since() );
	}

	public function test_221_an_unchanged_requirement_writes_nothing(): void {
		$this->on_site( 3, [ 'two_factor_unenrolled' => 'refuse' ] );
		$this->env_on();
		sync_requirement();
		$GLOBALS['__wp_options']['vip_sso_2fa_required_since'] = 12345;
		$GLOBALS['__wp_write_calls']                           = [];

		sync_requirement();
		sync_requirement();

		$this->assertSame( [], $GLOBALS['__wp_write_calls'] );
		$this->assertSame( 12345, required_since(), 'the recorded time is kept' );

		// An unchanged "off" site writes nothing either.
		$this->on_site( 4, [] );
		$this->env_on( false );
		sync_requirement();
		$GLOBALS['__wp_write_calls'] = [];
		sync_requirement();
		$this->assertSame( [], $GLOBALS['__wp_write_calls'] );
	}

	public function test_221_a_failed_stamp_write_leaves_the_fingerprint_so_the_next_request_retries(): void {
		$this->on_site( 3, [ 'two_factor_unenrolled' => 'refuse' ] );
		$this->env_on();
		// A row the stamp cannot replace and that reads as no time: add_option() reports false.
		$GLOBALS['__wp_options']['vip_sso_2fa_required_since'] = 0;

		sync_requirement();

		$this->assertSame( 0, required_since(), 'closed' );
		$this->assertArrayNotHasKey( 'vip_sso_2fa_requirement_fp', $GLOBALS['__wp_options'], 'retried on the next request' );

		unset( $GLOBALS['__wp_options']['vip_sso_2fa_required_since'] );
		sync_requirement();
		$this->assertGreaterThan( 0, required_since() );
		$this->assertSame( 'refuse', get_option( 'vip_sso_2fa_requirement_fp' ) );
	}

	public function test_221_network_mode_and_single_site_sync_nothing(): void {
		foreach ( [ 'network', 'single' ] as $mode ) {
			$this->use_mode( $mode );
			$this->env_on();
			$GLOBALS['__wp_write_calls'] = [];

			sync_requirement();

			$this->assertSame( [], $GLOBALS['__wp_write_calls'], $mode );
		}
	}

	public function test_network_mode_saves_record_no_turn_on_time(): void {
		$this->use_mode( 'network' );
		update_option( \WPVIP\SSO\OPTION_NAME, [ 'require_2fa' => '1' ] );

		$this->assertSame( 0, (int) get_option( 'vip_sso_2fa_required_since', 0 ) );
	}

	// --- Trust list rules ---------------------------------------------------------------

	public function test_removing_a_provider_deletes_its_entry_and_a_cli_enable_trusts_no_site(): void {
		$this->enroll( [ self::TOTP, self::BACKUP ] );
		$this->assertNotNull( $this->trust( self::TOTP ) );
		$this->assertSame( [], $this->trust( self::TOTP )['sites'], 'no session: trusted nowhere' );

		$this->enroll( [ self::BACKUP ] );
		$this->assertNull( $this->trust( self::TOTP ) );
		$this->assertNotNull( $this->trust( self::BACKUP ) );
	}

	public function test_a_provider_enabled_in_a_code_session_on_a_refuse_site_is_trusted_there_only(): void {
		$this->strict( 3 );
		$this->signed_in_with( [ 'vip_saml' => true, 'vip_saml_site' => 3, 'vip_saml_2fa' => time(), 'two-factor-login' => time(), 'two-factor-provider' => self::BACKUP ] );
		// Backup was enabled before trust was tracked: no entry.
		$GLOBALS['__two_factor']['providers'][ self::USER ] = [ self::BACKUP ];
		$GLOBALS['__wp_user_meta'][ self::USER ][ self::META ] = [ self::BACKUP ];

		$this->enroll( [ self::BACKUP, self::TOTP ] );
		$this->assertSame( [ 3 ], $this->trust( self::TOTP )['sites'] );

		$this->enroll( [ self::BACKUP ] );
		$this->enroll( [ self::BACKUP, self::TOTP ] );
		$this->assertSame( [ 3 ], $this->trust( self::TOTP )['sites'], 'a re-add in a code session is trusted here only' );
		$this->request_ends();

		$this->strict( 4, time() - 100 );
		$this->assertContains( self::BACKUP, challenge_providers( $this->user() ), 'no row: counts' );
		$this->assertNotContains( self::TOTP, challenge_providers( $this->user() ), 'site 4 does not trust it' );
	}

	/**
	 * R4-01: Two Factor's "Reset authenticator app" is a DELETE (the provider is
	 * disabled and its key deleted) and then a setup (the provider is enabled
	 * again), each its own update_user_meta() in Two Factor's order.
	 */
	private function reset_totp_in_session( array $others = [] ): void {
		$this->enroll( $others );
		$this->enroll( array_merge( $others, [ self::TOTP ] ) );
	}

	public function test_r4_01_resetting_totp_in_a_session_that_passed_totp_on_this_refuse_site_is_trusted_here(): void {
		$this->strict( 3 );
		$this->signed_in_with( [ 'vip_saml' => true, 'vip_saml_site' => 3, 'vip_saml_2fa' => time(), 'two-factor-login' => time(), 'two-factor-provider' => self::TOTP ] );
		$GLOBALS['__two_factor']['providers'][ self::USER ]    = [ self::TOTP ];
		$GLOBALS['__wp_user_meta'][ self::USER ][ self::META ] = [ self::TOTP ];

		$this->reset_totp_in_session();
		$this->assertSame( [ 3 ], $this->trust( self::TOTP )['sites'], 'the new key is trusted on the site the code was passed on' );
		$this->request_ends();

		$this->assertSame( [ self::TOTP ], challenge_providers( $this->user() ) );
		$this->assertSame( 'challenge', outcome_for( $this->user() ), 'the user is challenged, not refused' );
	}

	public function test_r4_01_the_stand_in_order_matches_two_factor_a_reset_reads_the_old_list_in_the_filter(): void {
		$this->strict( 3 );
		$this->enroll( [ self::TOTP ] );
		$seen = null;

		$GLOBALS['__wp_filters']['update_user_metadata'][0][] = function ( $check ) use ( &$seen ) {
			$seen = \Two_Factor_Core::get_available_providers_for_user( self::USER );

			return $check;
		};

		update_user_meta( self::USER, self::META, [] );
		$this->assertSame( [ self::TOTP ], array_keys( $seen ), 'the pre-write filter still sees the provider being removed' );
	}

	public function test_r4_01_the_same_reset_in_a_session_that_passed_on_a_weaker_sibling_is_not_trusted(): void {
		$this->strict( 3 );
		$this->signed_in_with( [ 'vip_saml' => true, 'vip_saml_site' => 2, 'vip_saml_2fa' => time(), 'two-factor-login' => time(), 'two-factor-provider' => self::TOTP ] );
		$GLOBALS['__two_factor']['providers'][ self::USER ]    = [ self::TOTP ];
		$GLOBALS['__wp_user_meta'][ self::USER ][ self::META ] = [ self::TOTP ];

		$this->reset_totp_in_session();
		$this->assertSame( [], $this->trust( self::TOTP )['sites'] );
		$this->request_ends();

		$this->assertSame( 'refuse', outcome_for( $this->user() ) );
	}

	public function test_r4_01_a_session_record_with_an_excluded_provider_trusts_nothing(): void {
		$this->strict( 3 );
		$this->signed_in_with( [ 'vip_saml' => true, 'vip_saml_site' => 3, 'vip_saml_2fa' => time(), 'two-factor-login' => time(), 'two-factor-provider' => 'Two_Factor_Email' ] );

		$this->reset_totp_in_session();
		$this->assertSame( [], $this->trust( self::TOTP )['sites'] );
	}

	public function test_r4_01_the_r3_routes_stay_refused_with_the_real_order(): void {
		// Route A: revalidate with an untrusted provider through Two Factor, uncheck, re-check.
		$this->enable_on_weak_sibling( [ self::TOTP, self::BACKUP ] );
		$this->request_ends();
		$this->strict( 3 );
		$this->signed_in_with( [ 'vip_saml' => true, 'vip_saml_site' => 3, 'two-factor-login' => time(), 'two-factor-provider' => self::TOTP ] );
		$this->enroll( [ self::BACKUP ] );
		$this->enroll( [ self::TOTP, self::BACKUP ] );
		$this->request_ends();
		$this->assertSame( [], $this->trust( self::TOTP )['sites'], 'route A' );
		$this->assertSame( 'refuse', outcome_for( $this->user() ) );

		// Route B: a pass from an enroll-mode sibling's setup session, then toggle on the strict site.
		$GLOBALS['__wp_user_meta'] = [];
		$GLOBALS['__two_factor']['providers'][ self::USER ] = [];
		$this->enrolling( 4 );
		$this->signed_in_with( [ 'vip_saml' => true, 'vip_saml_site' => 4, 'vip_saml_2fa_setup' => time() + 3000, 'vip_saml_2fa_setup_via' => 'enroll' ] );
		$this->enroll( [ self::TOTP ] );
		$this->request_ends();
		$this->strict( 3 );
		$this->signed_in_with( [ 'vip_saml' => true, 'vip_saml_site' => 3, 'vip_saml_2fa_setup' => time() + 3000, 'vip_saml_2fa_setup_via' => 'enroll' ] );
		$this->enroll( [] );
		$this->enroll( [ self::TOTP ] );
		$this->request_ends();
		$this->assertSame( [], $this->trust( self::TOTP )['sites'], 'route B' );
		$this->assertSame( 'refuse', outcome_for( $this->user() ) );
	}

	public function test_a_code_session_from_another_site_trusts_nothing_here(): void {
		$this->strict( 3 );
		$this->signed_in_with( [ 'vip_saml' => true, 'vip_saml_site' => 5, 'vip_saml_2fa' => time(), 'two-factor-login' => time(), 'two-factor-provider' => self::BACKUP ] );
		$GLOBALS['__two_factor']['providers'][ self::USER ] = [ self::BACKUP ];
		$this->enroll( [ self::BACKUP, self::TOTP ] );

		$this->assertSame( [], $this->trust( self::TOTP )['sites'] );
	}

	public function test_a_provider_enabled_in_a_pass_setup_session_is_trusted_on_that_site(): void {
		$this->strict( 3 );
		$this->pass_setup_session( 3 );
		$this->enroll( [ self::TOTP ] );
		$this->request_ends();

		$this->assertSame( [ 3 ], $this->trust( self::TOTP )['sites'] );
		$this->assertSame( 'challenge', outcome_for( $this->user() ) );
	}

	public function test_a_pass_setup_session_of_another_site_trusts_nothing_here(): void {
		$this->strict( 3 );
		$this->pass_setup_session( 5 );
		$this->enroll( [ self::TOTP ] );

		$this->assertSame( [], $this->trust( self::TOTP )['sites'] );
	}

	// --- Recovery: pass, setup session, confirm ------------------------------------------

	public function test_recovery_confirm_with_a_right_code_trusts_this_site_and_the_next_sign_in_passes(): void {
		$this->enable_on_weak_sibling( [ self::TOTP ] );
		$this->strict( 3 );
		$this->assertStringStartsWith( 'REFUSED', $this->acs() );

		$token = $this->pass_setup_session( 3 );
		$this->assertSame( 'confirmed', $this->confirm( $token, self::TOTP, '424242' ) );
		$this->assertSame( [ 3 ], $this->trust( self::TOTP )['sites'] );
		$this->assertStringContainsString( '"event":"two_factor_factor_confirmed"', (string) file_get_contents( $this->log_file ) );
		$this->request_ends();

		$this->strict( 3 );
		$this->assertStringContainsString( 'action=vip_sso_2fa', $this->acs(), 'challenged' );
		$response = $this->post_code( $this->challenge_token(), self::TOTP, '424242' );
		$this->assertArrayHasKey( 'redirect', $response );
		$this->assertNotEmpty( end( $GLOBALS['__wp_sessions'][ self::USER ] )['vip_saml_2fa'] );
	}

	public function test_recovery_confirm_with_a_wrong_code_trusts_nothing_and_counts_the_attempt(): void {
		$this->enable_on_weak_sibling( [ self::TOTP ] );
		$this->strict( 3 );
		$token = $this->pass_setup_session( 3 );

		$this->assertSame( 'failed', $this->confirm( $token, self::TOTP, '000000' ) );
		$this->assertSame( [], $this->trust( self::TOTP )['sites'] );
		$this->assertStringContainsString( '"event":"two_factor_failed"', (string) file_get_contents( $this->log_file ) );
		$this->assertStringNotContainsString( 'two_factor_factor_confirmed', (string) file_get_contents( $this->log_file ) );
		$this->assertCount( 1, array_filter( $GLOBALS['__two_factor']['processed'], fn( $p ) => true === $p[2] ), 'one judged attempt' );
	}

	public function test_a_rate_limited_confirm_judges_nothing_spends_no_attempt_and_then_passes(): void {
		$this->enable_on_weak_sibling( [ self::TOTP ] );
		$this->strict( 3 );
		$token                                     = $this->pass_setup_session( 3 );
		$GLOBALS['__two_factor']['rate_limited'][] = self::USER;
		$GLOBALS['__two_factor']['delay']          = 4;

		for ( $i = 1; $i <= \WPVIP\SSO\TwoFactor\MAX_ATTEMPTS + 2; $i++ ) {
			$this->assertSame( 'wait', $this->confirm( $token, self::TOTP, '424242' ), 'limited request ' . $i . ' is never judged and never ends it' );
		}

		$this->assertSame( [], array_filter( $GLOBALS['__two_factor']['processed'], fn( $p ) => true === $p[2] ), 'no code was judged' );
		$this->assertSame( [], $this->trust( self::TOTP )['sites'] );

		$_GET['vip_sso_2fa_confirm'] = 'wait';
		$notice                      = static function (): string {
			ob_start();
			\WPVIP\SSO\TwoFactorSetup\confirm_result_notice();

			return (string) ob_get_clean();
		};

		// PA-vip-sso-234: the address alone shows nothing; a confirm that earned it shows it once.
		$GLOBALS['__wp_current_user_id'] = self::USER;
		$this->assertSame( '', $notice(), 'the address alone shows no notice' );

		update_user_meta( self::USER, \WPVIP\SSO\TwoFactorSetup\CONFIRM_FLASH_META, [ 'result' => 'wait', 'site' => (int) get_current_blog_id(), 'at' => time() ] );
		$html = $notice();
		$this->assertStringContainsString( 'Too many attempts. Wait a few minutes and try again.', $html );
		$this->assertSame( '', $notice(), 'a reload shows it no more' );
		$_GET = [];

		$GLOBALS['__two_factor']['rate_limited'] = [];

		$this->assertSame( 'confirmed', $this->confirm( $token, self::TOTP, '424242' ), 'the right code after the wait passes: every attempt was still there' );
	}

	public function test_the_attempt_cap_ends_confirming_even_for_a_right_code(): void {
		$this->enable_on_weak_sibling( [ self::TOTP ] );
		$this->strict( 3 );
		$token = $this->pass_setup_session( 3 );

		for ( $i = 1; $i < \WPVIP\SSO\TwoFactor\MAX_ATTEMPTS; $i++ ) {
			$this->assertSame( 'failed', $this->confirm( $token, self::TOTP, '000000' ), 'attempt ' . $i );
		}

		$this->assertSame( 'ended', $this->confirm( $token, self::TOTP, '000000' ), 'the last attempt ends it' );
		$this->assertSame( 'ended', $this->confirm( $token, self::TOTP, '424242' ), 'a right code afterward is not judged' );
		$this->assertSame( [], $this->trust( self::TOTP )['sites'] );
		$this->assertCount( \WPVIP\SSO\TwoFactor\MAX_ATTEMPTS, array_filter( $GLOBALS['__two_factor']['processed'], fn( $p ) => true === $p[2] ) );
	}

	public function test_a_confirm_form_token_works_once(): void {
		$this->enable_on_weak_sibling( [ self::TOTP, self::BACKUP ] );
		$this->strict( 3 );
		$token = $this->pass_setup_session( 3 );
		$form  = confirm_form_token( self::USER, hash( 'sha256', $token ) );

		$this->assertSame( 'failed', $this->confirm( $token, self::TOTP, '000000', $form ) );
		$this->assertSame( 'refused', $this->confirm( $token, self::TOTP, '424242', $form ), 'replayed token' );
		$this->assertSame( 'refused', $this->confirm( $token, self::TOTP, '424242', 'forged.token' ) );
		$this->assertSame( [], $this->trust( self::TOTP )['sites'] );
	}

	public function test_confirm_is_refused_outside_a_pass_setup_session(): void {
		$this->enable_on_weak_sibling( [ self::TOTP ] );
		$this->strict( 3 );

		// An enroll-via setup session, an ordinary SSO session, and a pass session of another site.
		foreach ( [
			[ 'vip_saml' => true, 'vip_saml_site' => 3, 'vip_saml_2fa_setup' => time() + 3000, 'vip_saml_2fa_setup_via' => 'enroll' ],
			[ 'vip_saml' => true, 'vip_saml_site' => 3, 'vip_saml_2fa' => time(), 'two-factor-login' => time(), 'two-factor-provider' => self::BACKUP ],
			[ 'vip_saml' => true, 'vip_saml_site' => 5, 'vip_saml_2fa_setup' => time() + 3000, 'vip_saml_2fa_setup_via' => 'pass' ],
		] as $i => $session ) {
			$token = $this->signed_in_with( $session );
			$this->assertSame( 'refused', $this->confirm( $token, self::TOTP, '424242' ), 'case ' . $i );
			$this->request_ends();
		}

		$this->assertSame( [], $this->trust( self::TOTP )['sites'] );
	}

	public function test_confirm_never_runs_on_a_site_that_does_not_track_trust(): void {
		$this->enable_on_weak_sibling( [ self::TOTP ] );
		$this->use_mode( 'network' );
		$GLOBALS['__wp_site_options'][ \WPVIP\SSO\OPTION_NAME ] = [ 'require_2fa' => '1' ];
		$token = $this->pass_setup_session( 3 );

		$this->assertSame( 'refused', $this->confirm( $token, self::TOTP, '424242' ) );
	}

	public function test_the_profile_lists_only_providers_this_site_does_not_count(): void {
		$this->enable_on_weak_sibling( [ self::TOTP ] );
		$this->strict( 3 );
		$this->pass_setup_session( 3 );
		$GLOBALS['__two_factor']['providers'][ self::USER ] = [ self::TOTP, self::BACKUP ]; // Backup has no row: counted.

		ob_start();
		\WPVIP\SSO\TwoFactorSetup\render_confirm_forms( $this->user() );
		$html = (string) ob_get_clean();

		$this->assertStringContainsString( 'Confirm this authenticator for this site', $html );
		$this->assertStringContainsString( 'vip-sso-2fa-confirm-two_factor_totp', $html );
		$this->assertStringNotContainsString( 'two_factor_backup_codes', $html );
	}

	public function test_the_profile_lists_nothing_outside_a_pass_setup_session(): void {
		$this->enable_on_weak_sibling( [ self::TOTP ] );
		$this->strict( 3 );
		$this->signed_in_with( [ 'vip_saml' => true, 'vip_saml_site' => 3, 'vip_saml_2fa_setup' => time() + 3000, 'vip_saml_2fa_setup_via' => 'enroll' ] );

		ob_start();
		\WPVIP\SSO\TwoFactorSetup\render_confirm_forms( $this->user() );

		$this->assertSame( '', (string) ob_get_clean() );
	}

	// --- The stamp is gone ---------------------------------------------------------------

	public function test_the_provenance_stamp_is_removed(): void {
		$this->assertFalse( function_exists( 'WPVIP\\SSO\\TwoFactor\\enrolled_without_code' ) );
		$this->assertFalse( function_exists( 'WPVIP\\SSO\\TwoFactor\\enrollment_decision' ) );

		foreach ( [ '/src/two-factor.php', '/src/two-factor-setup.php', '/src/class-two-factor-cli.php', '/src/preflight.php', '/uninstall.php' ] as $file ) {
			$this->assertStringNotContainsString( '_vip_sso_2fa_unverified', (string) file_get_contents( dirname( __DIR__ ) . $file ), $file );
		}
	}

	// --- PA-vip-sso-223: trust edges (R4-06, the Two Factor-only reset, the setup cap cost) ----

	/** A pass session on site 3 that revalidated through Two Factor with a provider site 3 does not count. */
	private function pass_session_revalidated_with_untrusted_totp( int $blog = 3 ): void {
		$this->signed_in_with( [ 'vip_saml' => true, 'vip_saml_site' => $blog, 'vip_saml_2fa_setup' => time() + 3000, 'vip_saml_2fa_setup_via' => 'pass', 'two-factor-login' => time(), 'two-factor-provider' => self::TOTP ] );
	}

	public function test_r4_06_a_factor_added_in_a_pass_session_that_revalidated_untrusted_is_trusted_on_the_pass_site_only(): void {
		$this->enable_on_weak_sibling( [ self::TOTP ] );
		$this->strict( 3 );
		$this->assertNotContains( self::TOTP, challenge_providers( $this->user() ), 'TOTP is untrusted on site 3' );

		$this->pass_session_revalidated_with_untrusted_totp( 3 );
		$this->enroll( [ self::TOTP, self::BACKUP ] );

		$this->assertSame( [ 3 ], $this->trust( self::BACKUP )['sites'], 'the pass grants site 3, and no sibling' );
		$this->assertNotContains( 4, $this->trust( self::BACKUP )['sites'] );
	}

	public function test_r4_06_the_same_session_adds_trust_on_no_sibling_site(): void {
		$this->enable_on_weak_sibling( [ self::TOTP ] );
		$this->strict( 4 );

		// The auth cookie is shared across a subdirectory network: the pass session of site 3 reaches site 4.
		$this->pass_session_revalidated_with_untrusted_totp( 3 );
		$this->enroll( [ self::TOTP, self::BACKUP ] );

		$this->assertSame( [], $this->trust( self::BACKUP )['sites'] );
	}

	public function test_r4_06_an_expired_pass_session_that_revalidated_untrusted_still_trusts_nothing(): void {
		$this->enable_on_weak_sibling( [ self::TOTP ] );
		$this->strict( 3 );
		$this->signed_in_with( [ 'vip_saml' => true, 'vip_saml_site' => 3, 'vip_saml_2fa_setup' => time() - 5, 'vip_saml_2fa_setup_via' => 'pass', 'two-factor-login' => time(), 'two-factor-provider' => self::TOTP ] );
		$this->enroll( [ self::TOTP, self::BACKUP ] );

		$this->assertSame( [], $this->trust( self::BACKUP )['sites'] );
	}

	public function test_r4_06_an_enroll_mode_setup_session_that_revalidated_untrusted_still_trusts_nothing(): void {
		$this->enable_on_weak_sibling( [ self::TOTP ] );
		$this->strict( 3 );
		$this->signed_in_with( [ 'vip_saml' => true, 'vip_saml_site' => 3, 'vip_saml_2fa_setup' => time() + 3000, 'vip_saml_2fa_setup_via' => 'enroll', 'two-factor-login' => time(), 'two-factor-provider' => self::TOTP ] );
		$this->enroll( [ self::TOTP, self::BACKUP ] );

		$this->assertSame( [], $this->trust( self::BACKUP )['sites'] );
	}

	/** A user whose TOTP site 3 counts (enabled in a pass session there), then a Two Factor-only login. */
	private function totp_trusted_on_3_then_two_factor_only_session(): string {
		$this->strict( 3 );
		$this->pass_setup_session( 3 );
		$this->enroll( [ self::TOTP ] );
		$this->request_ends();
		$this->assertSame( [ 3 ], $this->trust( self::TOTP )['sites'] );

		return $this->signed_in_with( [ 'two-factor-login' => time(), 'two-factor-provider' => self::TOTP ] );
	}

	public function test_a_reset_in_a_two_factor_only_session_is_judged_on_the_sessions_record_when_this_site_counted_the_factor(): void {
		$token = $this->totp_trusted_on_3_then_two_factor_only_session();

		$this->enroll( [] );
		$record = $GLOBALS['__wp_sessions'][ self::USER ][ $token ]['vip_saml_2fa_counted'] ?? null;
		$this->assertSame( 3, $record['site'] ?? null, 'the removal left a record on the session' );
		$this->assertSame( self::TOTP, $record['provider'] ?? null );

		$this->enroll( [ self::TOTP ] );
		$this->assertSame( [ 3 ], $this->trust( self::TOTP )['sites'], 'the re-enable is trusted here, on the record' );
		$this->request_ends();

		$this->assertSame( 'challenge', outcome_for( $this->user() ), 'challenged, not refused' );
	}

	public function test_a_reset_in_a_two_factor_only_session_trusts_no_sibling(): void {
		$token = $this->totp_trusted_on_3_then_two_factor_only_session();
		$this->enroll( [] );

		// The record is for site 3: the same session on site 4 gets nothing from it.
		$this->strict( 4 );
		$this->enroll( [ self::TOTP ] );
		$this->assertSame( [], $this->trust( self::TOTP )['sites'] );
		$this->assertSame( 3, $GLOBALS['__wp_sessions'][ self::USER ][ $token ]['vip_saml_2fa_counted']['site'] );
	}

	public function test_a_reset_with_no_record_fails_closed_and_says_so(): void {
		$this->enable_on_weak_sibling( [ self::TOTP ] );
		$this->strict( 3 );
		$token = $this->signed_in_with( [ 'two-factor-login' => time(), 'two-factor-provider' => self::TOTP ] );

		$this->reset_totp_in_session();

		$this->assertArrayNotHasKey( 'vip_saml_2fa_counted', $GLOBALS['__wp_sessions'][ self::USER ][ $token ], 'a factor this site did not count leaves no record' );
		$this->assertSame( [], $this->trust( self::TOTP )['sites'], 'trusted nowhere' );
		$this->assertStringContainsString( 'two_factor_enrollment_untrusted', (string) file_get_contents( $this->log_file ) );

		ob_start();
		\WPVIP\SSO\TwoFactor\untrusted_enrollment_notice();
		$html = (string) ob_get_clean();
		$this->assertStringContainsString( 'not counted by this site yet', $html );

		ob_start();
		\WPVIP\SSO\TwoFactor\untrusted_enrollment_notice();
		$this->assertSame( '', (string) ob_get_clean(), 'shown once' );
	}

	public function test_an_enrollment_that_is_trusted_writes_no_untrusted_line_or_notice(): void {
		$this->strict( 3 );
		$this->pass_setup_session( 3 );
		$this->enroll( [ self::TOTP ] );

		$this->assertStringNotContainsString( 'two_factor_enrollment_untrusted', (string) file_get_contents( $this->log_file ) );
		ob_start();
		\WPVIP\SSO\TwoFactor\untrusted_enrollment_notice();
		$this->assertSame( '', (string) ob_get_clean() );
	}

	public function test_a_counted_record_stands_only_for_its_site_provider_and_time(): void {
		$this->strict( 3 );
		$record  = [ 'site' => 3, 'provider' => self::TOTP, 'until' => time() + 60 ];
		$session = [ 'two-factor-login' => time(), 'two-factor-provider' => self::TOTP, 'vip_saml_2fa_counted' => $record ];

		$this->assertTrue( \WPVIP\SSO\TwoFactor\counted_record_stands( $session ) );
		$this->assertFalse( \WPVIP\SSO\TwoFactor\counted_record_stands( array_merge( $session, [ 'two-factor-provider' => self::BACKUP ] ) ), 'another provider' );
		$this->assertFalse( \WPVIP\SSO\TwoFactor\counted_record_stands( array_merge( $session, [ 'vip_saml_2fa_counted' => array_merge( $record, [ 'until' => time() - 1 ] ) ] ) ), 'expired' );
		$this->assertFalse( \WPVIP\SSO\TwoFactor\counted_record_stands( array_merge( $session, [ 'vip_saml_2fa_counted' => array_merge( $record, [ 'site' => 4 ] ) ] ) ), 'another site' );
		$this->assertFalse( \WPVIP\SSO\TwoFactor\counted_record_stands( [ 'two-factor-provider' => self::TOTP ] ), 'no record' );
	}

	// --- PA-vip-sso-223 (c): the setup backstop returns before reading the current user --------

	private function arm_current_user_trap(): void {
		// While armed, get_current_user_id() in the stand-in throws: any read of the current user fails the test.
		$GLOBALS['__wp_core_unresolved'] = true;
		$GLOBALS['__wp_core_depth']      = 8;
	}

	private function disarm_current_user_trap(): void {
		unset( $GLOBALS['__wp_core_unresolved'], $GLOBALS['__wp_core_depth'] );
	}

	public function test_the_setup_backstop_returns_before_reading_the_current_user_when_the_cookie_sessions_are_not_setup_sessions(): void {
		$GLOBALS['__wp_sessions'][ self::USER ]['tok-a'] = [ 'login' => time(), 'vip_saml' => true, 'vip_saml_2fa' => time() ];
		$GLOBALS['vip_sso_cookie_tokens'][ self::USER ]  = [ 'tok-a' => true ];
		\WPVIP\SSO\TwoFactorSetup\note_cookie_setup_verdict( [ 'token' => 'tok-a' ], $this->user() );

		$caps = [ 'manage_options' => true, 'edit_posts' => true ];
		$this->arm_current_user_trap();

		try {
			$this->assertSame( $caps, \WPVIP\SSO\TwoFactorSetup\restrict_setup_allcaps( $caps, [ 'edit_posts' ], [], $this->user() ) );
		} finally {
			$this->disarm_current_user_trap();
		}
	}

	public function test_the_setup_backstop_still_reads_the_user_when_nothing_rules_a_setup_session_out(): void {
		$GLOBALS['vip_sso_cookie_tokens'][ self::USER ] = [ 'tok-a' => true ]; // A cookie, but no verdict noted.
		$this->arm_current_user_trap();

		try {
			$this->expectException( \RuntimeException::class );
			\WPVIP\SSO\TwoFactorSetup\restrict_setup_allcaps( [ 'manage_options' => true ], [ 'manage_options' ], [], $this->user() );
		} finally {
			$this->disarm_current_user_trap();
		}
	}

	public function test_a_live_setup_session_or_an_unreadable_one_leaves_no_ruled_out_verdict(): void {
		$GLOBALS['__wp_sessions'][ self::USER ]['tok-live'] = [ 'login' => time(), 'vip_saml' => true, 'vip_saml_2fa_setup' => time() + 3000 ];
		\WPVIP\SSO\TwoFactorSetup\note_cookie_setup_verdict( [ 'token' => 'tok-live' ], $this->user() );
		\WPVIP\SSO\TwoFactorSetup\note_cookie_setup_verdict( [ 'token' => 'tok-unknown' ], $this->user() );
		\WPVIP\SSO\TwoFactorSetup\note_cookie_setup_verdict( [ 'token' => '' ], $this->user() );

		$GLOBALS['vip_sso_cookie_tokens'][ self::USER ] = [ 'tok-live' => true ];
		$this->assertFalse( \WPVIP\SSO\TwoFactorSetup\setup_ruled_out( self::USER ), 'a live setup session is never ruled out' );

		$GLOBALS['vip_sso_cookie_tokens'][ self::USER ] = [ 'tok-unknown' => true ];
		$this->assertFalse( \WPVIP\SSO\TwoFactorSetup\setup_ruled_out( self::USER ), 'an unreadable session is never ruled out' );

		unset( $GLOBALS['vip_sso_cookie_tokens'][ self::USER ] );
		$this->assertFalse( \WPVIP\SSO\TwoFactorSetup\setup_ruled_out( self::USER ), 'no cookie (token authentication) is never ruled out' );
	}

	public function test_one_setup_session_among_the_cookies_keeps_the_restriction(): void {
		$GLOBALS['__wp_sessions'][ self::USER ]['tok-a'] = [ 'login' => time(), 'vip_saml' => true, 'vip_saml_2fa' => time() ];
		$GLOBALS['__wp_sessions'][ self::USER ]['tok-b'] = [ 'login' => time(), 'vip_saml' => true, 'vip_saml_2fa_setup' => time() + 3000 ];
		$GLOBALS['vip_sso_cookie_tokens'][ self::USER ]  = [ 'tok-a' => true, 'tok-b' => true ];
		\WPVIP\SSO\TwoFactorSetup\note_cookie_setup_verdict( [ 'token' => 'tok-a' ], $this->user() );
		\WPVIP\SSO\TwoFactorSetup\note_cookie_setup_verdict( [ 'token' => 'tok-b' ], $this->user() );

		$this->assertFalse( \WPVIP\SSO\TwoFactorSetup\setup_ruled_out( self::USER ) );
	}
}
