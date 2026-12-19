<?php
/**
 * PA-vip-sso-228: two-factor turn-on time (red team 0.18.1, PR-181-02, -03 and -04).
 *
 * PoC 01 A and B from the red team are the first two tests. Site state lives in
 * per-blog option rows (`__wp_option_rows`), because the shim's `__wp_options`
 * is shared by every blog and the sibling sync switches blogs.
 *
 * @package WPVIP\SSO\Tests
 */

use PHPUnit\Framework\TestCase;

use function WPVIP\SSO\TwoFactor\challenge_providers;
use function WPVIP\SSO\TwoFactor\required_since;
use function WPVIP\SSO\TwoFactor\serve_challenge;
use function WPVIP\SSO\TwoFactor\sync_requirement;

require_once __DIR__ . '/shims/two-factor-core.php';

class TwoFactorTurnOnTimeTest extends TestCase {
	private const USER = 10;
	private const TOTP = 'Two_Factor_Totp';
	private const META = '_two_factor_enabled_providers';
	private const FP   = 'vip_sso_2fa_requirement_fp';
	private const SINCE = 'vip_sso_2fa_required_since';

	/** @var string */
	private $log_file = '';

	/** @var string|false */
	private $previous_log = false;

	protected function setUp(): void {
		foreach ( array( '__wp_filters', '__wp_options', '__wp_option_rows', '__wp_notoptions', '__wp_site_options', '__wp_users', '__wp_user_meta', '__wp_sessions', '__wp_cookies_set', '__wp_auth_cookies_sent', '__wp_object_cache', '__wp_blogs_of_user', '__wp_blog_stack', '__wp_option_names_read', '__wp_write_calls' ) as $g ) {
			$GLOBALS[ $g ] = array();
		}
		$GLOBALS['__wp_is_multisite']    = true;
		$GLOBALS['__wp_current_blog']    = 1;
		$GLOBALS['__wp_current_user_id'] = 0;
		$GLOBALS['__wp_switch_count']    = 0;
		$GLOBALS['__vip_env']            = array();
		$GLOBALS['__saml_instance']      = new class() {
			public function getNameId() { return 'nid'; }
			public function getNameIdFormat() { return ''; }
			public function getSessionIndex() { return 'sidx'; }
		};
		$GLOBALS['__two_factor'] = array( 'providers' => array( self::USER => array() ), 'codes' => array( self::TOTP => '424242' ), 'rate_limited' => array(), 'processed' => array() );
		$_POST = $_GET = $_COOKIE = $_REQUEST = array();
		$user                         = new WP_User( self::USER, 'u10@example.test' );
		$user->user_login             = 'u10';
		$user->caps['manage_options'] = true;
		$GLOBALS['__wp_users'][ $user->user_email ] = $user;
		$GLOBALS['__wp_blogs_of_user'][ self::USER ] = array( 2 => (object) array(), 3 => (object) array() );

		$this->previous_log = ini_get( 'error_log' );
		$this->log_file     = tempnam( sys_get_temp_dir(), 'vipsso228' );
		ini_set( 'error_log', $this->log_file );

		$this->seed_site( 2, array( 'two_factor_unenrolled' => 'enroll' ) );
		$this->seed_site( 3, array( 'two_factor_unenrolled' => 'refuse' ), 'off' );
		$this->hooks();
	}

	protected function tearDown(): void {
		$GLOBALS['__vip_env'] = array();
		ini_set( 'error_log', (string) $this->previous_log );
		@unlink( $this->log_file ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		unset( $GLOBALS['vip_sso_cookie_tokens'], $GLOBALS['vip_sso_setup_verdicts'], $GLOBALS['vip_simple_saml_authenticating'], $GLOBALS['vip_sso_2fa_hold'], $_SERVER['REQUEST_METHOD'] );
	}

	private function hooks(): void {
		$GLOBALS['__wp_filters'] = array();
		\WPVIP\SSO\bootstrap();
		$keep = array( 'init', 'attach_session_information', 'send_auth_cookies', 'wp_redirect', 'set_logged_in_cookie', 'update_user_metadata', 'add_user_metadata', 'add_option_vip_simple_saml_settings', 'update_option_vip_simple_saml_settings' );
		$GLOBALS['__wp_filters'] = array_intersect_key( $GLOBALS['__wp_filters'], array_flip( $keep ) );
		$GLOBALS['__wp_filters']['wpsimplesaml_network_activated'][10][] = '__return_false'; // per-site mode
		foreach ( $GLOBALS['__wp_filters']['set_logged_in_cookie'] as $p => $cbs ) {
			$GLOBALS['__wp_filters']['set_logged_in_cookie'][ $p ] = array_values( array_filter( $cbs, fn( $cb ) => 'WPVIP\\SSO\\Security\\audit_login' === $cb ) );
		}
	}

	/** A site's own option rows: its settings and, optionally, its fingerprint. */
	private function seed_site( int $site, array $settings, ?string $fp = null ): void {
		$GLOBALS['__wp_option_rows'][ $site ][ \WPVIP\SSO\OPTION_NAME ] = array( 'value' => $settings, 'autoload' => true );

		if ( null !== $fp ) {
			$GLOBALS['__wp_option_rows'][ $site ][ self::FP ] = array( 'value' => $fp, 'autoload' => true );
		}
	}

	private function row( int $site, string $name ) {
		return $GLOBALS['__wp_option_rows'][ $site ][ $name ]['value'] ?? null;
	}

	private function since3(): int {
		return (int) $this->row( 3, self::SINCE );
	}

	private function env_on( bool $on = true ): void {
		$GLOBALS['__vip_env']['WPVIP_SSO_REQUIRE_2FA'] = $on ? 'true' : null;
	}

	private function enter_site3(): void {
		$GLOBALS['__wp_current_blog'] = 3;
	}

	/** One request on site 3: init fires first (sync_requirement at priority 0). */
	private function request_on_site3(): void {
		$this->enter_site3();
		do_action( 'init' );
	}

	/** The attacker enrolls their own TOTP on weaker sibling site 2 (enroll mode) in an SSO session there. */
	private function attacker_enrolls_on_sibling(): void {
		$GLOBALS['__wp_current_blog'] = 2;
		$GLOBALS['__wp_sessions'][ self::USER ]['tok-s2'] = array( 'login' => time(), 'vip_saml' => true, 'vip_saml_site' => 2 );
		$GLOBALS['vip_sso_cookie_tokens'][ self::USER ]['tok-s2'] = true;
		$GLOBALS['__wp_current_user_id'] = self::USER;
		update_user_meta( self::USER, self::META, array( self::TOTP ) );
		$GLOBALS['__two_factor']['providers'][ self::USER ] = array( self::TOTP );
		unset( $GLOBALS['vip_sso_cookie_tokens'] );
		$GLOBALS['__wp_sessions']        = array();
		$GLOBALS['__wp_current_user_id'] = 0;
	}

	/** The attacker's SSO sign-in on site 3, then their own TOTP code at the challenge. True when a full 2FA session results. */
	private function attacker_signs_in_on_site3(): bool {
		$this->enter_site3();
		do_action( 'init' );
		$GLOBALS['__wp_cookies_set']               = array();
		$GLOBALS['vip_simple_saml_authenticating'] = true;
		try {
			wp_set_auth_cookie( self::USER, true, true );
			$where = (string) apply_filters( 'wp_redirect', 'https://example.com/wp-admin/', 302 );
		} catch ( \RuntimeException $e ) {
			$where = 'REFUSED';
		} finally {
			unset( $GLOBALS['vip_simple_saml_authenticating'], $GLOBALS['vip_sso_2fa_hold'] );
		}
		if ( false === strpos( $where, 'action=vip_sso_2fa' ) ) {
			return false;
		}
		$name = \WPVIP\SSO\TwoFactor\cookie_name();
		foreach ( array_reverse( $GLOBALS['__wp_cookies_set'] ) as $c ) {
			if ( $name === $c['name'] && '' !== $c['value'] ) {
				$_COOKIE[ $name ] = $c['value'];
				break;
			}
		}
		$_SERVER['REQUEST_METHOD'] = 'GET';
		$page = serve_challenge();
		preg_match( '/name="vip_sso_2fa_token" value="([^"]+)"/', $page['html'], $m );
		$_SERVER['REQUEST_METHOD'] = 'POST';
		$_POST = $_REQUEST = array( 'vip_sso_2fa_token' => $m[1], 'provider' => self::TOTP, 'authcode' => '424242' );
		serve_challenge();
		$session = end( $GLOBALS['__wp_sessions'][ self::USER ] );
		return ! empty( $session['vip_saml_2fa'] ) && 3 === (int) ( $session['vip_saml_site'] ?? 0 );
	}


	/** A person with no factor signs in to site 3 while it reads `enroll` and sets up TOTP in that setup session (via `enroll`). */
	private function person_enrolls_on_site3_in_enroll_mode(): void {
		$this->enter_site3();
		$GLOBALS['__wp_sessions'][ self::USER ]['tok-s3'] = array(
			'login'                  => time(),
			'vip_saml'               => true,
			'vip_saml_site'          => 3,
			'vip_saml_2fa_setup'     => time() + 3600,
			'vip_saml_2fa_setup_via' => 'enroll',
		);
		$GLOBALS['vip_sso_cookie_tokens'][ self::USER ]['tok-s3'] = true;
		$GLOBALS['__wp_current_user_id'] = self::USER;
		update_user_meta( self::USER, self::META, array( self::TOTP ) );
		$GLOBALS['__two_factor']['providers'][ self::USER ] = array( self::TOTP );
		unset( $GLOBALS['vip_sso_cookie_tokens'] );
		$GLOBALS['__wp_sessions']        = array();
		$GLOBALS['__wp_current_user_id'] = 0;
	}

	private function counted_on_site3(): array {
		$this->enter_site3();

		return challenge_providers( get_userdata( self::USER ) );
	}

	// --- PoC 01 A and B ---

	public function test_poc_01_a_a_sibling_enrollment_before_the_first_request_is_stamped_first(): void {
		$this->request_on_site3(); // Env off: site 3 seen, fingerprint off.
		$this->assertSame( 0, $this->since3() );

		$this->env_on(); // The change lands; no request reaches site 3.
		sleep( 1 );
		$this->attacker_enrolls_on_sibling();
		$enrolled = (int) ( \WPVIP\SSO\TwoFactor\trust_by_provider( self::USER )[ self::TOTP ]['since'] ?? 0 );
		sleep( 1 );

		$this->assertGreaterThan( 0, $this->since3(), 'the enrollment stamped the strict sibling' );
		$this->assertLessThanOrEqual( $enrolled, $this->since3(), 'at or before the enrollment' );

		$this->assertFalse( $this->attacker_signs_in_on_site3(), 'the sibling factor is refused on site 3' );
		$this->assertSame( array(), $this->counted_on_site3() );
	}

	public function test_poc_01_b_one_request_that_reads_off_does_not_move_the_time(): void {
		$this->env_on();
		$this->request_on_site3();
		$first = $this->since3();
		$this->assertGreaterThan( 0, $first );
		sleep( 1 );

		$this->attacker_enrolls_on_sibling();
		$this->assertSame( array(), $this->counted_on_site3() );
		sleep( 1 );

		$this->env_on( false ); // One request on an old container.
		$this->request_on_site3();
		$this->env_on(); // The new value again.
		$this->request_on_site3();

		$this->assertSame( $first, $this->since3(), 'the time stays' );
		$this->assertSame( array(), $this->counted_on_site3(), 'the sibling factor still does not count' );
		$this->assertFalse( $this->attacker_signs_in_on_site3() );
	}

	// --- PR-181-03: the off reading ---

	public function test_an_off_reading_keeps_the_time_and_records_when_it_was_first_seen(): void {
		$this->env_on();
		$this->request_on_site3();
		$first = $this->since3();

		$this->env_on( false );
		$this->request_on_site3();

		$this->assertSame( $first, $this->since3() );
		$this->assertMatchesRegularExpression( '/^off@\d+$/', (string) $this->row( 3, self::FP ) );
		$this->assertStringContainsString( 'two_factor_requirement_off_pending', (string) file_get_contents( $this->log_file ) );
	}

	public function test_a_second_off_reading_inside_the_window_writes_nothing_and_keeps_the_first_off_time(): void {
		$this->env_on();
		$this->request_on_site3();
		$this->env_on( false );
		$this->request_on_site3();
		$pending = $this->row( 3, self::FP );
		$GLOBALS['__wp_write_calls'] = array();

		$this->request_on_site3();

		$this->assertSame( array(), $GLOBALS['__wp_write_calls'] );
		$this->assertSame( $pending, $this->row( 3, self::FP ) );
		$this->assertGreaterThan( 0, $this->since3() );
	}

	public function test_off_for_a_full_day_clears_the_time_and_a_later_turn_on_starts_a_new_one(): void {
		$this->env_on();
		$this->request_on_site3();
		$GLOBALS['__wp_option_rows'][3][ self::SINCE ]['value'] = 1000;

		$GLOBALS['__wp_option_rows'][3][ self::FP ]['value'] = 'off@' . ( time() - 86401 );
		$this->env_on( false );
		$this->request_on_site3();

		$this->assertSame( 0, $this->since3() );
		$this->assertSame( 'off', $this->row( 3, self::FP ) );

		$this->env_on();
		$this->request_on_site3();
		$this->assertGreaterThan( 1000, $this->since3() );
	}

	public function test_a_turn_back_on_inside_the_window_returns_to_refuse_with_the_original_time(): void {
		$this->env_on();
		$this->request_on_site3();
		$GLOBALS['__wp_option_rows'][3][ self::SINCE ]['value'] = 1000;
		$this->env_on( false );
		$this->request_on_site3();

		$this->env_on();
		$this->request_on_site3();

		$this->assertSame( 1000, $this->since3() );
		$this->assertSame( 'refuse', $this->row( 3, self::FP ) );
	}

	public function test_a_settings_screen_change_to_off_still_clears_at_once(): void {
		$this->enter_site3();
		update_option( \WPVIP\SSO\OPTION_NAME, array( 'require_2fa' => '1', 'two_factor_unenrolled' => 'refuse' ) );
		$this->assertGreaterThan( 0, $this->since3() );

		update_option( \WPVIP\SSO\OPTION_NAME, array( 'require_2fa' => '0', 'two_factor_unenrolled' => 'refuse' ) );

		$this->assertSame( 0, $this->since3() );
		$this->assertSame( 'off', $this->row( 3, self::FP ) );
	}

	// --- PR-181-04: a stale notoptions cache ---

	public function test_a_stale_notoptions_entry_never_moves_the_time_when_the_fingerprint_is_written(): void {
		$this->enter_site3();
		$GLOBALS['__wp_option_rows'][3][ self::SINCE ] = array( 'value' => 1234, 'autoload' => false );
		$GLOBALS['__wp_notoptions'][3][ self::SINCE ] = true; // The cache says "no such option".
		$this->env_on();

		sync_requirement();

		$this->assertSame( 1234, $this->since3() );
		$this->assertSame( 'refuse', $this->row( 3, self::FP ) );
	}

	// --- Query cost ---

	public function test_an_unchanged_request_reads_only_the_fingerprint_and_writes_nothing(): void {
		$this->env_on();
		$this->request_on_site3();
		$GLOBALS['__wp_write_calls']        = array();
		$GLOBALS['__wp_option_names_read'] = array();

		sync_requirement();

		$this->assertSame( array(), $GLOBALS['__wp_write_calls'] );
		// The settings option (already read on every request) and the autoloaded fingerprint; never the turn-on time row.
		$this->assertSame( array(), array_values( array_diff( $GLOBALS['__wp_option_names_read'], array( \WPVIP\SSO\OPTION_NAME, self::FP ) ) ) );
		$this->assertSame( 0, $GLOBALS['__wp_switch_count'], 'no blog switch on an ordinary request' );
	}

	// --- PR-181-02: scope of the sibling sync ---

	public function test_removing_a_factor_does_not_switch_blogs(): void {
		$GLOBALS['__wp_current_blog'] = 2;
		$GLOBALS['__two_factor']['providers'][ self::USER ] = array( self::TOTP );
		update_user_meta( self::USER, self::META, array( self::TOTP ) );
		$GLOBALS['__wp_switch_count'] = 0;

		update_user_meta( self::USER, self::META, array() );

		$this->assertSame( 0, $GLOBALS['__wp_switch_count'] );
	}

	public function test_the_sibling_sync_is_capped_at_one_hundred_sites(): void {
		$blogs = array();
		for ( $i = 2; $i <= 150; $i++ ) {
			$blogs[ $i ] = (object) array();
			$this->seed_site( $i, array(), 'off' );
		}
		$GLOBALS['__wp_blogs_of_user'][ self::USER ] = $blogs;
		$GLOBALS['__wp_current_blog']                = 2;
		$GLOBALS['__wp_switch_count']                = 0;

		update_user_meta( self::USER, self::META, array( self::TOTP ) );

		$this->assertLessThanOrEqual( 100, $GLOBALS['__wp_switch_count'] );
		$this->assertGreaterThan( 0, $GLOBALS['__wp_switch_count'] );
		$this->assertSame( 2, (int) $GLOBALS['__wp_current_blog'], 'the current blog is restored' );
	}

	// --- PR-182-02: the sites a sibling stamp reaches ---

	/** A site the user is not a member of yet (first SSO sign-in there) is stamped too. */
	public function test_a_strict_site_the_user_is_not_a_member_of_is_stamped(): void {
		$GLOBALS['__wp_blogs_of_user'][ self::USER ] = array( 2 => (object) array() );
		$GLOBALS['__wp_sites']                       = array( 2, 3 ); // Site 1 is left out: the shim keeps its options in the shared store.
		$this->request_on_site3();
		$this->assertSame( 0, $this->since3() );

		$this->env_on();
		sleep( 1 );
		$this->attacker_enrolls_on_sibling();
		$enrolled = (int) ( \WPVIP\SSO\TwoFactor\trust_by_provider( self::USER )[ self::TOTP ]['since'] ?? 0 );
		sleep( 1 );

		$this->assertGreaterThan( 0, $this->since3() );
		$this->assertLessThanOrEqual( $enrolled, $this->since3() );
		$this->assertFalse( $this->attacker_signs_in_on_site3() );
		$this->assertSame( array(), $this->counted_on_site3() );
	}

	/** A secret swap stamps the siblings as an enable does. */
	public function test_a_secret_swap_stamps_a_pending_change_first(): void {
		$this->request_on_site3(); // Env off, fingerprint off.
		$this->attacker_enrolls_on_sibling(); // Env still off: nothing to stamp.
		$this->assertSame( 0, $this->since3() );

		$this->env_on(); // The change lands; no request reaches site 3.
		sleep( 1 );
		$GLOBALS['__wp_current_blog'] = 2;
		update_user_meta( self::USER, '_two_factor_totp_key', 'SWAPPED' );
		$row = (int) ( \WPVIP\SSO\TwoFactor\trust_by_provider( self::USER )[ self::TOTP ]['since'] ?? 0 );
		sleep( 1 );

		$this->assertGreaterThan( 0, $this->since3() );
		$this->assertLessThanOrEqual( $row, $this->since3() );
		$this->assertFalse( $this->attacker_signs_in_on_site3() );
	}

	// --- PR-182-03: a sibling is only ever stamped ---

	/** A requirement that only site 3's own code supplies is not written off from site 2, and its time stays. */
	public function test_a_sibling_enrollment_never_writes_off_for_a_site_that_its_own_code_requires(): void {
		$GLOBALS['request_site'] = 3;
		add_filter(
			'vip_simple_saml_config_source',
			static function ( $value, $name ) {
				return ( 'VIP_SAML_REQUIRE_2FA' === $name && 3 === (int) $GLOBALS['request_site'] ) ? 'true' : $value;
			},
			10,
			2
		);
		$this->request_on_site3();
		$time = $this->since3();
		$this->assertGreaterThan( 0, $time );
		$this->assertSame( 'refuse', $this->row( 3, self::FP ) );

		$GLOBALS['request_site'] = 2;
		$this->attacker_enrolls_on_sibling();

		$this->assertSame( 'refuse', $this->row( 3, self::FP ), 'no off@ written from the sibling' );
		$this->assertSame( $time, $this->since3() );

		// A day passes without a request on site 3, then a second sibling enrollment: the time stays.
		$GLOBALS['__wp_option_rows'][3][ self::SINCE ]['value'] = $time;
		update_user_meta( self::USER, self::META, array() );
		$this->attacker_enrolls_on_sibling();

		$this->assertSame( 'refuse', $this->row( 3, self::FP ) );
		$this->assertSame( $time, $this->since3() );
		$this->assertStringNotContainsString( 'two_factor_requirement_off_pending', (string) file_get_contents( $this->log_file ) );
		unset( $GLOBALS['request_site'] );
	}

	// --- PR-182-04: refuse, enroll, refuse by environment ---

	public function test_a_factor_enrolled_in_an_env_driven_enroll_window_counts_after_the_switch_back(): void {
		$this->env_on();
		$this->request_on_site3();
		$first = $this->since3();
		$this->assertGreaterThan( 0, $first );

		$GLOBALS['__vip_env']['WPVIP_SSO_2FA_UNENROLLED'] = 'enroll';
		$this->request_on_site3();
		$this->assertMatchesRegularExpression( '/^enroll@\d+$/', (string) $this->row( 3, self::FP ), 'the first enroll reading opens the window (V2-01)' );
		$this->assertSame( $first, $this->since3(), 'inside the window the time stays (V2-01)' );

		sleep( 1 );
		$this->person_enrolls_on_site3_in_enroll_mode(); // The person enrolled in the window, on this site, in an enroll-mode request.
		sleep( 1 );

		unset( $GLOBALS['__vip_env']['WPVIP_SSO_2FA_UNENROLLED'] );
		$this->request_on_site3();

		$this->assertSame( 'refuse', $this->row( 3, self::FP ) );
		$this->assertGreaterThan( 0, $this->since3() );
		$this->assertSame( array( self::TOTP ), $this->counted_on_site3(), 'the enroll-window factor still counts' );
	}

	// --- PA-vip-sso-231 (V2-01): one enroll reading ---

	public function test_one_enroll_reading_keeps_the_time_and_sibling_factors_stay_refused(): void {
		$this->env_on();
		$this->request_on_site3();
		$first = $this->since3();
		$this->assertGreaterThan( 0, $first );
		sleep( 1 );

		$this->attacker_enrolls_on_sibling();
		unset( $GLOBALS['__wp_options'][ self::FP ], $GLOBALS['__wp_options'][ self::SINCE ] ); // The shim's global store is shared by every blog; site 3 reads its own rows.
		$this->assertSame( array(), $this->counted_on_site3() );
		sleep( 1 );

		$GLOBALS['__vip_env']['WPVIP_SSO_2FA_UNENROLLED'] = 'enroll'; // One request on an old container.
		$this->request_on_site3();
		$this->assertSame( $first, $this->since3(), 'the time is unchanged' );
		$this->assertMatchesRegularExpression( '/^enroll@\d+$/', (string) $this->row( 3, self::FP ) );
		$this->assertStringContainsString( 'two_factor_requirement_enroll_pending', (string) file_get_contents( $this->log_file ) );

		unset( $GLOBALS['__vip_env']['WPVIP_SSO_2FA_UNENROLLED'] ); // The new value again.
		$this->request_on_site3();

		$this->assertSame( $first, $this->since3() );
		$this->assertSame( 'refuse', $this->row( 3, self::FP ) );
		$this->assertSame( array(), $this->counted_on_site3(), 'the sibling factor still does not count' );
		$this->assertFalse( $this->attacker_signs_in_on_site3() );
	}

	public function test_a_second_enroll_reading_inside_the_window_writes_nothing(): void {
		$this->env_on();
		$this->request_on_site3();
		$GLOBALS['__vip_env']['WPVIP_SSO_2FA_UNENROLLED'] = 'enroll';
		$this->request_on_site3();
		$pending = $this->row( 3, self::FP );
		$GLOBALS['__wp_write_calls'] = array();

		$this->request_on_site3();

		$this->assertSame( array(), $GLOBALS['__wp_write_calls'] );
		$this->assertSame( $pending, $this->row( 3, self::FP ) );
		$this->assertGreaterThan( 0, $this->since3() );
	}

	public function test_a_settings_save_to_enroll_still_clears_at_once(): void {
		$this->enter_site3();
		update_option( \WPVIP\SSO\OPTION_NAME, array( 'require_2fa' => '1', 'two_factor_unenrolled' => 'refuse' ) );
		$this->assertGreaterThan( 0, $this->since3() );

		update_option( \WPVIP\SSO\OPTION_NAME, array( 'require_2fa' => '1', 'two_factor_unenrolled' => 'enroll' ) );

		$this->assertSame( 0, $this->since3() );
		$this->assertSame( 'enroll', $this->row( 3, self::FP ) );
	}

	// --- PR-183-01: the enroll mark, with the V2-01 grace ---

	/** PoC 01 (red team 0.18.3): a two-hour env-driven enroll window keeps its factors, and the person signs in. */
	public function test_pr_183_01_a_short_env_enroll_window_keeps_the_factor_set_up_here(): void {
		$this->env_on();
		$this->request_on_site3();
		$first = $this->since3();
		sleep( 1 );

		$GLOBALS['__vip_env']['WPVIP_SSO_2FA_UNENROLLED'] = 'enroll';
		$this->request_on_site3();
		$GLOBALS['__wp_option_rows'][3][ self::FP ]['value'] = 'enroll@' . ( time() - 7200 );
		$this->request_on_site3();
		$this->assertSame( $first, $this->since3(), 'under 24 hours the time stays' );
		sleep( 1 );

		$this->person_enrolls_on_site3_in_enroll_mode();
		$row = \WPVIP\SSO\TwoFactor\trust_by_provider( self::USER )[ self::TOTP ];
		$this->assertSame( array(), $row['sites'], 'an enroll setup session still proves no code' );
		$this->assertSame( array( 3 ), $row['raw']['enrolled'] ?? null, 'marked as enrolled on site 3 during enroll' );
		$this->assertGreaterThan( $first, $row['since'] );
		sleep( 1 );

		unset( $GLOBALS['__vip_env']['WPVIP_SSO_2FA_UNENROLLED'] );
		$this->request_on_site3();

		$this->assertSame( $first, $this->since3(), 'the time is still the original' );
		$this->assertSame( array( self::TOTP ), $this->counted_on_site3() );
		$this->assertTrue( $this->attacker_signs_in_on_site3(), 'the person who enrolled in the window signs in' );
	}

	public function test_pr_183_01_an_enroll_setup_session_after_the_switch_back_marks_nothing(): void {
		$this->env_on();
		$this->request_on_site3();
		sleep( 1 );

		// The setup session was granted while site 3 read `enroll`, but the enrollment lands after the switch back.
		$this->person_enrolls_on_site3_in_enroll_mode();
		$row = \WPVIP\SSO\TwoFactor\trust_by_provider( self::USER )[ self::TOTP ];
		$this->assertArrayNotHasKey( 'enrolled', $row['raw'] );
		$this->assertSame( array(), $this->counted_on_site3() );
	}

	public function test_pr_183_01_a_sibling_enrollment_inside_a_short_enroll_window_gets_no_mark(): void {
		$this->env_on();
		$this->request_on_site3();
		$first = $this->since3();
		sleep( 1 );

		$GLOBALS['__vip_env']['WPVIP_SSO_2FA_UNENROLLED'] = 'enroll';
		$this->request_on_site3();
		sleep( 1 );
		$this->attacker_enrolls_on_sibling(); // On site 2, while site 3 is in its window.
		unset( $GLOBALS['__wp_options'][ self::FP ], $GLOBALS['__wp_options'][ self::SINCE ] );
		$row = \WPVIP\SSO\TwoFactor\trust_by_provider( self::USER )[ self::TOTP ];
		$this->assertArrayNotHasKey( 'enrolled', $row['raw'], 'site 2 enrollment in an SSO session there marks nothing' );

		unset( $GLOBALS['__vip_env']['WPVIP_SSO_2FA_UNENROLLED'] );
		$this->request_on_site3();

		$this->assertSame( $first, $this->since3() );
		$this->assertSame( array(), $this->counted_on_site3() );
		$this->assertFalse( $this->attacker_signs_in_on_site3() );
	}

	public function test_pr_183_01_a_settings_driven_enroll_window_keeps_its_factor_too(): void {
		$this->enter_site3();
		update_option( \WPVIP\SSO\OPTION_NAME, array( 'require_2fa' => '1', 'two_factor_unenrolled' => 'refuse' ) );
		update_option( \WPVIP\SSO\OPTION_NAME, array( 'require_2fa' => '1', 'two_factor_unenrolled' => 'enroll' ) );
		sleep( 1 );
		$this->person_enrolls_on_site3_in_enroll_mode();
		sleep( 1 );
		$this->enter_site3();
		update_option( \WPVIP\SSO\OPTION_NAME, array( 'require_2fa' => '1', 'two_factor_unenrolled' => 'refuse' ) );

		$this->assertSame( array( self::TOTP ), $this->counted_on_site3() );
	}

	// --- verify 0.18.3 r2 V2-01: the secret-replace path writes and clears the mark ---

	/** A session set on site $site writes $meta = $value for USER, then the request ends. */
	private function write_in_sessions( int $site, array $sessions, string $meta, $value ): void {
		$GLOBALS['__wp_current_blog'] = $site;
		foreach ( $sessions as $tok => $session ) {
			$GLOBALS['__wp_sessions'][ self::USER ][ $tok ]         = $session;
			$GLOBALS['vip_sso_cookie_tokens'][ self::USER ][ $tok ] = true;
		}
		$GLOBALS['__wp_current_user_id'] = self::USER;
		update_user_meta( self::USER, $meta, $value );
		if ( self::META === $meta ) {
			$GLOBALS['__two_factor']['providers'][ self::USER ] = (array) $value;
		}
		unset( $GLOBALS['vip_sso_cookie_tokens'] );
		$GLOBALS['__wp_sessions']        = array();
		$GLOBALS['__wp_current_user_id'] = 0;
	}

	private function enroll_setup_session( int $site ): array {
		return array(
			'login'                  => time(),
			'vip_saml'               => true,
			'vip_saml_site'          => $site,
			'vip_saml_2fa_setup'     => time() + 3600,
			'vip_saml_2fa_setup_via' => 'enroll',
		);
	}

	private function sso_session( int $site ): array {
		return array( 'login' => time(), 'vip_saml' => true, 'vip_saml_site' => $site );
	}

	private function totp_raw(): array {
		return \WPVIP\SSO\TwoFactor\trust_by_provider( self::USER )[ self::TOTP ]['raw'] ?? array();
	}

	private function open_short_enroll_window(): int {
		$this->env_on();
		$this->request_on_site3();
		$first = $this->since3();
		sleep( 1 );
		$GLOBALS['__vip_env']['WPVIP_SSO_2FA_UNENROLLED'] = 'enroll';
		$this->request_on_site3();
		sleep( 1 );

		return $first;
	}

	public function test_v2_01_a_secret_replace_in_an_enroll_setup_session_here_marks_the_factor(): void {
		$first = $this->open_short_enroll_window();

		// Enabled from sibling site 2: no mark, so only the replace below can write one.
		$this->write_in_sessions( 2, array( 's2' => $this->sso_session( 2 ) ), self::META, array( self::TOTP ) );
		$this->assertArrayNotHasKey( 'enrolled', $this->totp_raw() );
		sleep( 1 );

		$this->write_in_sessions( 3, array( 's3' => $this->enroll_setup_session( 3 ) ), '_two_factor_totp_key', 'NEWKEY' );
		$this->assertSame( array( 3 ), $this->totp_raw()['enrolled'] ?? null, 'the replace in an enroll setup session on site 3 marks site 3' );
		sleep( 1 );

		unset( $GLOBALS['__vip_env']['WPVIP_SSO_2FA_UNENROLLED'] );
		$this->request_on_site3();

		$this->assertSame( $first, $this->since3() );
		$this->assertSame( array( self::TOTP ), $this->counted_on_site3() );
	}

	public function test_v2_01_a_secret_replace_from_a_sibling_site_clears_the_mark(): void {
		$this->open_short_enroll_window();
		$this->write_in_sessions( 3, array( 's3' => $this->enroll_setup_session( 3 ) ), self::META, array( self::TOTP ) );
		$this->assertSame( array( 3 ), $this->totp_raw()['enrolled'] ?? null );
		sleep( 1 );

		unset( $GLOBALS['__vip_env']['WPVIP_SSO_2FA_UNENROLLED'] );
		$this->request_on_site3();
		$this->assertSame( array( self::TOTP ), $this->counted_on_site3() );
		sleep( 1 );

		$this->write_in_sessions( 2, array( 's2' => $this->sso_session( 2 ) ), '_two_factor_totp_key', 'ATTACKERKEY' );

		$this->assertArrayNotHasKey( 'enrolled', $this->totp_raw(), 'a replace from site 2 rewrites the row without the mark' );
		$this->assertSame( array(), $this->counted_on_site3() );
		$this->assertFalse( $this->attacker_signs_in_on_site3() );
	}
}
