<?php
/**
 * PA-vip-sso-227: a changed provider secret is a new enrollment (red team 0.18.1 PR-181-01).
 *
 * Two Factor's REST setup routes replace a TOTP key or backup codes, and its key
 * registration adds a security key, without writing the enabled-providers list.
 * Trust is tied to that list, so a secret set on a weaker sibling kept the trust
 * the old secret had on a strict site. note_secret_write() and note_secret_delete()
 * judge a change of the secret meta like a remove-then-add of the provider.
 *
 * Built from reports/redteam-0.18.1-poc/poc-02-secret-swap-keeps-trust.php. The
 * hooks are the real bootstrap's; Two Factor is the stand-in in tests/shims/two-factor-core.php.
 *
 * @package WPVIP\SSO\Tests
 */

use PHPUnit\Framework\TestCase;

use function WPVIP\SSO\TwoFactor\challenge_providers;
use function WPVIP\SSO\TwoFactor\serve_challenge;

require_once __DIR__ . '/shims/two-factor-core.php';

class TwoFactorSecretTrustTest extends TestCase {

	private const USER  = 10;
	private const TOTP  = 'Two_Factor_Totp';
	private const BACKUP = 'Two_Factor_Backup_Codes';
	private const U2F   = 'Two_Factor_FIDO_U2F';
	private const EMAIL = 'Two_Factor_Email';
	private const META  = '_two_factor_enabled_providers';
	private const KEY   = '_two_factor_totp_key';
	private const CODES = '_two_factor_backup_codes';
	private const U2FK  = '_two_factor_fido_u2f_registered_key';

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

		$this->log_file     = (string) tempnam( sys_get_temp_dir(), 'vip-sso-2fa-secret' );
		$this->previous_log = ini_set( 'error_log', $this->log_file );

		$user                         = new WP_User( self::USER, 'u10@example.test' );
		$user->user_login             = 'u10';
		$user->caps['manage_options'] = true;

		$GLOBALS['__wp_users'][ $user->user_email ] = $user;

		$this->use_mode( 'per-site' );
	}

	protected function tearDown(): void {
		$GLOBALS['__vip_env'] = [];
		ini_set( 'error_log', (string) $this->previous_log );
		@unlink( $this->log_file ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		unset( $GLOBALS['vip_sso_cookie_tokens'], $GLOBALS['vip_sso_setup_verdicts'], $GLOBALS['vip_simple_saml_authenticating'], $GLOBALS['vip_sso_2fa_hold'], $_SERVER['REQUEST_METHOD'] );
	}

	// --- helpers --------------------------------------------------------------

	private function use_mode( string $mode ): void {
		$this->mode                   = $mode;
		$GLOBALS['__wp_is_multisite'] = 'single' !== $mode;
		$this->hooks();
	}

	private function hooks(): void {
		$GLOBALS['__wp_filters'] = [];
		\WPVIP\SSO\bootstrap();

		$keep                    = [ 'init', 'attach_session_information', 'send_auth_cookies', 'wp_redirect', 'set_logged_in_cookie', 'update_user_metadata', 'add_user_metadata', 'delete_user_metadata' ];
		$GLOBALS['__wp_filters'] = array_intersect_key( $GLOBALS['__wp_filters'], array_flip( $keep ) );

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

	private function on_site( int $blog, array $settings ): void {
		$GLOBALS['__wp_current_blog']                      = $blog;
		$GLOBALS['__wp_options'][ \WPVIP\SSO\OPTION_NAME ] = $settings;
		unset( $GLOBALS['__wp_options']['vip_sso_2fa_required_since'], $GLOBALS['__wp_options']['vip_sso_2fa_requirement_fp'] );
	}

	/** A refuse site that turned the requirement on well before now. */
	private function strict( int $blog = 3 ): void {
		$this->on_site( $blog, [ 'require_2fa' => '1', 'two_factor_unenrolled' => 'refuse' ] );
		$GLOBALS['__wp_options']['vip_sso_2fa_required_since'] = time() - 100;
	}

	private function signed_in_with( array $session ): void {
		$token = 'tok-' . count( $GLOBALS['__wp_sessions'][ self::USER ] ?? [] );

		$GLOBALS['__wp_sessions'][ self::USER ][ $token ]         = array_merge( [ 'login' => time() ], $session );
		$GLOBALS['vip_sso_cookie_tokens'][ self::USER ][ $token ] = true;
		$GLOBALS['__wp_current_user_id']                          = self::USER;
	}

	private function request_ends(): void {
		unset( $GLOBALS['vip_sso_cookie_tokens'] );
		$GLOBALS['__wp_sessions']        = [];
		$GLOBALS['__wp_current_user_id'] = 0;
	}

	private function enroll( array $providers ): void {
		$this->hooks();
		update_user_meta( self::USER, self::META, $providers );

		$GLOBALS['__two_factor']['providers'][ self::USER ] = $providers;
	}

	/** The victim's providers, set up in an administrator's pass on strict site 3: trusted on site 3 only. */
	private function victim_set_up_on_site3( array $providers ): void {
		$this->strict( 3 );
		$this->signed_in_with( [ 'vip_saml' => true, 'vip_saml_site' => 3, 'vip_saml_2fa_setup' => time() + 3000, 'vip_saml_2fa_setup_via' => 'pass' ] );
		$this->enroll( $providers );
		$this->request_ends();
	}

	/** Weaker sibling site 2: an SSO session revalidated with Email, which Two Factor accepts for its REST setup. */
	private function on_weak_sibling(): void {
		$this->on_site( 2, [] );
		$this->signed_in_with( [ 'vip_saml' => true, 'vip_saml_site' => 2, 'two-factor-login' => time(), 'two-factor-provider' => self::EMAIL ] );
		$this->hooks();
	}

	private function trust( string $provider ): ?array {
		return \WPVIP\SSO\TwoFactor\trust_by_provider( self::USER )[ $provider ] ?? null;
	}

	private function counted_on_site3(): array {
		$this->strict( 3 );

		return challenge_providers( get_userdata( self::USER ) );
	}

	private function audit_lines(): array {
		$lines = array_filter( (array) file( $this->log_file, FILE_IGNORE_NEW_LINES ), fn( $l ) => false !== strpos( (string) $l, 'two_factor_secret_changed' ) );

		return array_values( $lines );
	}

	/** The attacker's SSO sign-in on site 3, then a code at the challenge. True when a full 2FA session results. */
	private function code_gets_in_on_site3( string $provider, string $code ): bool {
		$this->strict( 3 );
		$this->hooks();

		$GLOBALS['__wp_cookies_set']               = [];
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

		foreach ( array_reverse( $GLOBALS['__wp_cookies_set'] ) as $cookie ) {
			if ( $name === $cookie['name'] && '' !== $cookie['value'] ) {
				$_COOKIE[ $name ] = $cookie['value'];
				break;
			}
		}

		$_SERVER['REQUEST_METHOD'] = 'GET';
		$page                      = serve_challenge();
		preg_match( '/name="vip_sso_2fa_token" value="([^"]+)"/', $page['html'], $m );

		$_SERVER['REQUEST_METHOD'] = 'POST';
		$_POST                     = $_REQUEST = [ 'vip_sso_2fa_token' => $m[1] ?? '', 'provider' => $provider, 'authcode' => $code ];
		serve_challenge();

		$session = end( $GLOBALS['__wp_sessions'][ self::USER ] );

		return ! empty( $session['vip_saml_2fa'] ) && 3 === (int) ( $session['vip_saml_site'] ?? 0 );
	}

	// --- the red team PoC, as a regression test -----------------------------------

	/** PoC 02: the strict site counts TOTP, a sibling writes a new key, the strict site refuses the new code. */
	public function test_a_totp_key_swapped_from_a_sibling_is_refused_on_the_strict_site(): void {
		$this->strict( 3 );
		update_user_meta( self::USER, self::KEY, 'VICTIMKEY' ); // Not enabled yet: first enrollment.
		$this->victim_set_up_on_site3( [ self::EMAIL, self::TOTP ] );
		$this->assertSame( [ 3 ], $this->trust( self::TOTP )['sites'] );
		$this->assertContains( self::TOTP, $this->counted_on_site3() );

		$this->on_weak_sibling();
		update_user_meta( self::USER, self::KEY, 'ATTACKERKEY' );
		$GLOBALS['__two_factor']['codes'][ self::TOTP ] = '133713'; // The attacker's key now answers.
		$this->request_ends();

		$this->assertSame( [], $this->trust( self::TOTP )['sites'], 'the new secret is trusted on no site' );
		$this->assertNotContains( self::TOTP, $this->counted_on_site3() );
		$this->assertFalse( $this->code_gets_in_on_site3( self::TOTP, '133713' ), 'the attacker code is refused on the strict site' );
		$this->assertCount( 1, $this->audit_lines(), 'one audit line for the change' );
		$this->assertStringContainsString( '"provider":"Two_Factor_Totp"', $this->audit_lines()[0] );
		$this->assertStringContainsString( '"site_id":2', $this->audit_lines()[0] );
		$this->assertStringNotContainsString( 'ATTACKERKEY', (string) file_get_contents( $this->log_file ), 'no secret in the log' );
	}

	/** Regenerated backup codes are a new enrollment too. */
	public function test_regenerated_backup_codes_from_a_sibling_are_refused_on_the_strict_site(): void {
		update_user_meta( self::USER, self::CODES, [ 'hash-a', 'hash-b' ] );
		$this->victim_set_up_on_site3( [ self::EMAIL, self::BACKUP ] );
		$this->assertContains( self::BACKUP, $this->counted_on_site3() );

		$this->on_weak_sibling();
		update_user_meta( self::USER, self::CODES, [ 'hash-x', 'hash-y' ] );
		$this->request_ends();

		$this->assertNotContains( self::BACKUP, $this->counted_on_site3() );
		$this->assertCount( 1, $this->audit_lines() );
	}

	/** Appending codes (Two Factor's `append` method) adds hashes: new. */
	public function test_appended_backup_codes_are_a_new_enrollment(): void {
		update_user_meta( self::USER, self::CODES, [ 'hash-a' ] );
		$this->victim_set_up_on_site3( [ self::EMAIL, self::BACKUP ] );

		$this->on_weak_sibling();
		update_user_meta( self::USER, self::CODES, [ 'hash-a', 'hash-z' ] );
		$this->request_ends();

		$this->assertNotContains( self::BACKUP, $this->counted_on_site3() );
	}

	/** A security key registered from a sibling is a new enrollment. */
	public function test_a_security_key_registered_from_a_sibling_is_refused_on_the_strict_site(): void {
		add_user_meta( self::USER, self::U2FK, [ 'keyHandle' => 'kh-1', 'publicKey' => 'pk-1', 'counter' => 1 ] );
		$this->victim_set_up_on_site3( [ self::EMAIL, self::U2F ] );
		$this->assertContains( self::U2F, $this->counted_on_site3() );

		$this->on_weak_sibling();
		add_user_meta( self::USER, self::U2FK, [ 'keyHandle' => 'kh-2', 'publicKey' => 'pk-2', 'counter' => 0 ] );
		$this->request_ends();

		$this->assertNotContains( self::U2F, $this->counted_on_site3() );
		$this->assertCount( 1, $this->audit_lines() );
	}

	// --- writes that are not a new secret -----------------------------------------

	public function test_an_identical_totp_value_resets_nothing_and_logs_nothing(): void {
		update_user_meta( self::USER, self::KEY, 'SAMEKEY' );
		$this->victim_set_up_on_site3( [ self::EMAIL, self::TOTP ] );
		$row = $this->trust( self::TOTP );

		$this->on_weak_sibling();
		update_user_meta( self::USER, self::KEY, 'SAMEKEY' );
		$this->request_ends();

		$this->assertSame( $row, $this->trust( self::TOTP ) );
		$this->assertContains( self::TOTP, $this->counted_on_site3() );
		$this->assertSame( [], $this->audit_lines() );
	}

	public function test_a_used_backup_code_keeps_trust(): void {
		update_user_meta( self::USER, self::CODES, [ 'hash-a', 'hash-b' ] );
		$this->victim_set_up_on_site3( [ self::EMAIL, self::BACKUP ] );

		$this->on_weak_sibling();
		update_user_meta( self::USER, self::CODES, [ 'hash-b' ] );
		$this->request_ends();

		$this->assertContains( self::BACKUP, $this->counted_on_site3() );
		$this->assertSame( [], $this->audit_lines() );
	}

	public function test_a_security_key_counter_update_keeps_trust(): void {
		$old = [ 'keyHandle' => 'kh-1', 'publicKey' => 'pk-1', 'counter' => 1 ];
		add_user_meta( self::USER, self::U2FK, $old );
		$this->victim_set_up_on_site3( [ self::EMAIL, self::U2F ] );

		$this->on_weak_sibling();
		update_user_meta( self::USER, self::U2FK, array_merge( $old, [ 'counter' => 2 ] ), $old );
		$this->request_ends();

		$this->assertContains( self::U2F, $this->counted_on_site3() );
		$this->assertSame( [], $this->audit_lines() );
	}

	/** First enrollment: Two Factor writes the key, then enables the provider. One row, no secret-change line. */
	public function test_first_enrollment_goes_through_the_enabled_list_only(): void {
		$this->strict( 3 );
		$this->signed_in_with( [ 'vip_saml' => true, 'vip_saml_site' => 3, 'vip_saml_2fa_setup' => time() + 3000, 'vip_saml_2fa_setup_via' => 'pass' ] );
		$this->hooks();
		update_user_meta( self::USER, self::KEY, 'FIRSTKEY' );
		$this->assertNull( $this->trust( self::TOTP ), 'nothing recorded while the provider is not enabled' );
		$this->enroll( [ self::TOTP ] );
		$this->request_ends();

		$this->assertSame( [ 3 ], $this->trust( self::TOTP )['sites'] );
		$this->assertSame( [], $this->audit_lines() );
		$this->assertCount( 1, \WPVIP\SSO\TwoFactor\trust_entries( self::USER ) );
	}

	/** A new key set in a code session that passed on the strict site itself is trusted there. */
	public function test_a_swap_in_a_code_session_on_the_strict_site_is_trusted_there(): void {
		update_user_meta( self::USER, self::KEY, 'OLD' );
		$this->victim_set_up_on_site3( [ self::TOTP ] );

		$this->strict( 3 );
		$this->signed_in_with( [ 'vip_saml' => true, 'vip_saml_site' => 3, 'vip_saml_2fa' => time(), 'two-factor-login' => time(), 'two-factor-provider' => self::TOTP ] );
		$this->hooks();
		update_user_meta( self::USER, self::KEY, 'NEW' );
		$this->request_ends();

		$this->assertSame( [ 3 ], $this->trust( self::TOTP )['sites'] );
		$this->assertContains( self::TOTP, $this->counted_on_site3() );
		$this->assertCount( 1, $this->audit_lines() );
	}

	// --- delete --------------------------------------------------------------------

	public function test_deleting_the_secret_forgets_the_row_and_a_new_secret_starts_afresh(): void {
		update_user_meta( self::USER, self::KEY, 'OLD' );
		$this->victim_set_up_on_site3( [ self::EMAIL, self::TOTP ] );

		$this->on_weak_sibling();
		delete_user_meta( self::USER, self::KEY );
		$this->assertSame( [], $this->trust( self::TOTP )['sites'], 'the provider is trusted on no site' );
		update_user_meta( self::USER, self::KEY, 'ATTACKERKEY' );
		$this->request_ends();

		$this->assertSame( [], $this->trust( self::TOTP )['sites'] );
		$this->assertNotContains( self::TOTP, $this->counted_on_site3() );
		$this->assertCount( 2, $this->audit_lines() );
		$this->assertStringContainsString( '"change":"removed"', $this->audit_lines()[0] );
	}

	public function test_deleting_one_of_several_security_keys_changes_nothing(): void {
		$one = [ 'keyHandle' => 'kh-1', 'publicKey' => 'pk-1', 'counter' => 1 ];
		$two = [ 'keyHandle' => 'kh-2', 'publicKey' => 'pk-2', 'counter' => 1 ];
		add_user_meta( self::USER, self::U2FK, $one );
		add_user_meta( self::USER, self::U2FK, $two );
		$this->victim_set_up_on_site3( [ self::EMAIL, self::U2F ] );

		$this->on_weak_sibling();
		delete_user_meta( self::USER, self::U2FK, $one );
		$this->request_ends();

		$this->assertNotNull( $this->trust( self::U2F ) );
		$this->assertSame( [], $this->audit_lines() );
	}

	/** PR-182-05: a delete that removes nothing keeps the trust row (a missing row would count on every site). */
	public function test_a_delete_that_removes_nothing_keeps_the_trust_row(): void {
		update_user_meta( self::USER, self::KEY, 'OLD' );
		$this->victim_set_up_on_site3( [ self::EMAIL, self::TOTP ] );
		$row = $this->trust( self::TOTP );

		$this->on_weak_sibling();
		delete_user_meta( self::USER, self::KEY, 'NOT-THE-STORED-KEY' );
		delete_user_meta( self::USER, self::CODES );
		$this->request_ends();

		$this->assertSame( $row, $this->trust( self::TOTP ) );
		$this->assertSame( [], $this->audit_lines() );
		$this->assertContains( self::TOTP, $this->counted_on_site3() );
	}

	/** PR-182-05: a real delete leaves a row that trusts no site, never "no row". */
	public function test_a_real_delete_leaves_an_empty_row_not_a_missing_one(): void {
		update_user_meta( self::USER, self::KEY, 'OLD' );
		$this->victim_set_up_on_site3( [ self::EMAIL, self::TOTP ] );

		$this->on_weak_sibling();
		delete_user_meta( self::USER, self::KEY, 'OLD' );
		$this->request_ends();

		$this->assertNotNull( $this->trust( self::TOTP ) );
		$this->assertSame( [], $this->trust( self::TOTP )['sites'] );
		$this->assertCount( 1, $this->audit_lines() );
	}

	// --- PR-182-01: the VIP SMS provider's phone number is a secret ---------------

	/** poc-02-sms-phone-swap-keeps-trust: a phone number replaced from a sibling is a new enrollment. */
	public function test_an_sms_phone_swapped_from_a_sibling_is_refused_on_the_strict_site(): void {
		$GLOBALS['__two_factor']['codes']['Two_Factor_SMS'] = '555001';
		update_user_meta( self::USER, '_vip_two_factor_phone', '+15550000001' );
		$this->victim_set_up_on_site3( [ self::EMAIL, 'Two_Factor_SMS' ] );
		$this->assertSame( [ 3 ], $this->trust( 'Two_Factor_SMS' )['sites'] );
		$this->assertContains( 'Two_Factor_SMS', $this->counted_on_site3() );

		$this->on_weak_sibling();
		update_user_meta( self::USER, '_vip_two_factor_phone', '+15550000002' ); // The attacker's phone: the code now goes there.
		$this->request_ends();

		$this->assertSame( [], $this->trust( 'Two_Factor_SMS' )['sites'] );
		$this->assertNotContains( 'Two_Factor_SMS', $this->counted_on_site3() );
		$this->assertFalse( $this->code_gets_in_on_site3( 'Two_Factor_SMS', '555001' ), 'the code sent to the new phone is refused on the strict site' );
		$this->assertCount( 1, $this->audit_lines(), 'one audit line for the change' );
		$this->assertStringContainsString( '"provider":"Two_Factor_SMS"', $this->audit_lines()[0] );
		$this->assertStringNotContainsString( '+15550000002', (string) file_get_contents( $this->log_file ), 'no phone number in the log' );
	}

	/** The same phone saved again is not a change. */
	public function test_the_same_sms_phone_changes_nothing(): void {
		update_user_meta( self::USER, '_vip_two_factor_phone', '+15550000001' );
		$this->victim_set_up_on_site3( [ self::EMAIL, 'Two_Factor_SMS' ] );

		$this->on_weak_sibling();
		update_user_meta( self::USER, '_vip_two_factor_phone', '+15550000001' );
		$this->request_ends();

		$this->assertContains( 'Two_Factor_SMS', $this->counted_on_site3() );
		$this->assertSame( [], $this->audit_lines() );
	}

	/** A site that loads another provider maps its secret meta on the filter. */
	public function test_the_secret_meta_filter_maps_another_provider(): void {
		update_user_meta( self::USER, '_acme_secret', 'one' );
		$this->victim_set_up_on_site3( [ self::EMAIL, 'Acme_Provider' ] );
		$this->assertContains( 'Acme_Provider', $this->counted_on_site3() );

		$this->on_weak_sibling();
		update_user_meta( self::USER, '_acme_secret', 'two' );
		$this->assertContains( 'Acme_Provider', $this->counted_on_site3(), 'unmapped: not noticed' );

		$this->on_weak_sibling();
		add_filter( 'vip_sso_2fa_secret_metas', fn( $m ) => $m + [ '_acme_secret' => 'Acme_Provider', '' => 'x', 'bad' => '' ] );
		update_user_meta( self::USER, '_acme_secret', 'three' );
		$this->request_ends();

		$this->assertSame( [], $this->trust( 'Acme_Provider' )['sites'] );
		$this->assertNotContains( 'Acme_Provider', $this->counted_on_site3() );
		$this->assertSame( [ '_acme_secret' => 'Acme_Provider' ], array_diff_key( \WPVIP\SSO\TwoFactor\secret_metas(), \WPVIP\SSO\TwoFactor\SECRET_METAS ) );
	}

	/** PA-vip-sso-231 (V2-02): a filter that maps the plugin's own metas is dropped, no recursion, real metas still map. */
	public function test_a_filter_cannot_map_the_plugins_own_metas(): void {
		add_filter(
			'vip_sso_2fa_secret_metas',
			fn( $m ) => $m + [
				'_vip_sso_2fa_trust'    => 'Two_Factor_Totp',
				'_vip_sso_anything'     => 'Acme_Provider',
				'_acme_secret'          => 'Acme_Provider',
			]
		);

		$metas = \WPVIP\SSO\TwoFactor\secret_metas();

		$this->assertArrayNotHasKey( \WPVIP\SSO\TwoFactor\TRUST_META, $metas );
		$this->assertArrayNotHasKey( '_vip_sso_anything', $metas );
		$this->assertSame( 'Acme_Provider', $metas['_acme_secret'] );
		$this->assertSame( 'Two_Factor_Totp', $metas[ self::KEY ] );

		// Writing the trust meta (what recursed) and a real secret both return.
		$this->victim_set_up_on_site3( [ self::EMAIL, self::TOTP ] );
		$this->on_weak_sibling();
		update_user_meta( self::USER, self::KEY, 'swapped' );
		$this->request_ends();

		$this->assertSame( [], $this->trust( self::TOTP )['sites'] );
	}

	/** Preflight warns when a counting provider has no secret meta mapped, and stops when it is mapped. */
	public function test_preflight_warns_for_a_provider_with_no_mapped_secret_meta(): void {
		$GLOBALS['__two_factor']['all_providers'] = [ self::EMAIL, self::TOTP, 'Two_Factor_SMS', 'Acme_Provider' ];
		$this->strict( 3 );
		$this->hooks();

		$check = \WPVIP\SSO\Preflight\check_two_factor();
		$this->assertSame( 'warn', $check['status'] );
		$this->assertSame( [ 'Acme_Provider' ], $check['detail']['unmapped_secret_providers'] );
		$this->assertStringContainsString( 'vip_sso_2fa_secret_metas', $check['message'] );

		add_filter( 'vip_sso_2fa_secret_metas', fn( $m ) => $m + [ '_acme_secret' => 'Acme_Provider' ] );
		$check = \WPVIP\SSO\Preflight\check_two_factor();
		$this->assertArrayNotHasKey( 'unmapped_secret_providers', $check['detail'] );
	}

	// --- modes -----------------------------------------------------------------------

	/** @dataProvider untracked_modes */
	public function test_single_site_and_network_mode_only_audit_the_change( string $mode ): void {
		$this->use_mode( $mode );
		update_user_meta( self::USER, self::KEY, 'OLD' );
		$this->enroll( [ self::TOTP ] );
		$this->assertSame( [], \WPVIP\SSO\TwoFactor\trust_entries( self::USER ), 'nothing is tracked in this mode' );

		update_user_meta( self::USER, self::KEY, 'NEW' );

		$this->assertSame( [], \WPVIP\SSO\TwoFactor\trust_entries( self::USER ) );
		$this->assertCount( 1, $this->audit_lines() );
	}

	public function untracked_modes(): array {
		return [ 'single' => [ 'single' ], 'network' => [ 'network' ] ];
	}
}
