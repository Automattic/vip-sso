<?php
/**
 * PA-vip-sso-207: Two Factor missing, or short of a method this code calls,
 * with the requirement on (plan 3.7, D6): fail closed.
 *
 * Each test runs in its own process because Two_Factor_Core cannot be
 * undefined or redefined once a class of that name exists; the stand-in is
 * not loaded as a class here (tests/shims/two-factor-core.php with
 * `__two_factor_no_class`).
 *
 * @package WPVIP\SSO\Tests
 */

use PHPUnit\Framework\TestCase;

use function WPVIP\SSO\TwoFactor\accepted_providers;
use function WPVIP\SSO\TwoFactor\available;
use function WPVIP\SSO\TwoFactor\outcome_for;
use function WPVIP\SSO\TwoFactor\serve_challenge;

class TwoFactorUnavailableTest extends TestCase {

	private const METHODS = [
		'get_available_providers_for_user',
		'get_provider_for_user',
		'process_provider',
		'maybe_show_last_login_failure_notice',
	];

	/** @var string */
	private $log_file = '';

	protected function setUp(): void {
		$GLOBALS['__two_factor_no_class'] = true;
		require_once __DIR__ . '/shims/two-factor-core.php';

		$GLOBALS['__wp_options']           = [ \WPVIP\SSO\OPTION_NAME => [ 'require_2fa' => '1' ] ];
		$GLOBALS['__wp_filters']           = [];
		$GLOBALS['__wp_users']             = [];
		$GLOBALS['__wp_user_meta']         = [];
		$GLOBALS['__wp_sessions']          = [];
		$GLOBALS['__wp_cookies_set']       = [];
		$GLOBALS['__wp_auth_cookies_sent'] = [];
		$GLOBALS['__wp_object_cache']      = [];

		$this->log_file = (string) tempnam( sys_get_temp_dir(), 'vip-sso-2fa-u' );
		ini_set( 'error_log', $this->log_file );
	}

	protected function tearDown(): void {
		@unlink( $this->log_file ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
	}

	/** A Two_Factor_Core with every method except one. */
	private function core_without( string $missing ): void {
		$body = '';

		foreach ( array_diff( self::METHODS, [ $missing ] ) as $method ) {
			$body .= 'public static function ' . $method . '() { return array(); } ';
		}

		eval( 'class Two_Factor_Core { ' . $body . '}' ); // phpcs:ignore Squiz.PHP.Eval.Discouraged -- a test double with one method missing.
	}

	private function admin(): WP_User {
		$user                         = new WP_User( 10, 'u10@example.test' );
		$user->user_login             = 'u10';
		$user->caps['manage_options'] = true;

		$GLOBALS['__wp_users'][ $user->user_email ] = $user;

		return $user;
	}

	private function log_text(): string {
		return (string) file_get_contents( $this->log_file );
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_with_two_factor_absent_the_requirement_refuses_everyone(): void {
		$user = $this->admin();

		$this->assertFalse( available() );
		$this->assertSame( [], accepted_providers( $user ) );
		$this->assertSame( 'refuse', outcome_for( $user ) );
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 * @dataProvider missing_methods
	 */
	public function test_each_missing_method_makes_it_unavailable( string $method ): void {
		$this->core_without( $method );

		$this->assertFalse( available(), $method );
		$this->assertSame( 'refuse', outcome_for( $this->admin() ) );
	}

	/** @return array<string, array{0: string}> */
	public static function missing_methods(): array {
		return array_combine( self::METHODS, array_map( fn( $m ) => [ $m ], self::METHODS ) );
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_the_acs_refuses_with_a_403_and_the_unavailable_reason_and_no_session(): void {
		$user = $this->admin();

		$GLOBALS['__wp_filters'] = [];
		\WPVIP\SSO\bootstrap();
		$GLOBALS['__wp_filters'] = array_intersect_key( $GLOBALS['__wp_filters'], array_flip( [ 'attach_session_information', 'send_auth_cookies', 'wp_redirect' ] ) );

		$GLOBALS['__saml_instance'] = new class() {
			public function getNameId() {
				return 'n';
			}
			public function getNameIdFormat() {
				return 'f';
			}
			public function getSessionIndex() {
				return 's';
			}
		};

		$GLOBALS['vip_simple_saml_authenticating'] = true;
		wp_set_auth_cookie( $user->ID, true, true );

		try {
			apply_filters( 'wp_redirect', 'https://example.com/wp-admin/', 302 );
			$this->fail( 'expected a refusal' );
		} catch ( RuntimeException $e ) {
			$this->assertSame( 403, $e->getCode() );
			$this->assertStringContainsString( 'this sign-in could not be completed', $e->getMessage() );
			$this->assertStringNotContainsString( 'not available', $e->getMessage(), 'the refusal text no longer names the reason (RT-P-06); the audit line keeps it' );
		}

		$this->assertSame( [], $GLOBALS['__wp_auth_cookies_sent'] );
		$this->assertSame( [], $GLOBALS['__wp_sessions'][ $user->ID ] ?? [] );
		$this->assertSame( [], $GLOBALS['__wp_cookies_set'], 'no challenge cookie either' );
		$this->assertStringContainsString( '"event":"two_factor_refused","reason":"unavailable"', $this->log_text() );
	}

	/**
	 * A challenge written before Two Factor went away is refused, and removed.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_an_open_challenge_is_refused_when_two_factor_goes_away(): void {
		$this->admin();

		$secret = str_repeat( 'B', 43 );

		update_user_meta(
			10,
			'_vip_sso_2fa_challenge',
			[
				'site'     => 1,
				'secret'   => hash( 'sha256', $secret ),
				'form'     => '',
				'cancel'   => '',
				'expires'  => time() + 300,
				'redirect' => 'https://example.com/wp-admin/',
				'saml'     => [],
				'outcome'  => 'challenge',
			]
		);
		$_COOKIE['__Host-vip_sso_2fa_1'] = '10.' . $secret;

		$response = serve_challenge();

		$this->assertSame( 403, $response['status'] );
		$this->assertStringContainsString( 'this sign-in could not be completed', $response['html'] );
		$this->assertStringNotContainsString( 'not available', $response['html'] );
		$this->assertSame( '', get_user_meta( 10, '_vip_sso_2fa_challenge', true ) );
	}
}
