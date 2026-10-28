<?php
/**
 * PA-vip-sso-105 (item 7A, PR-05): the per-site session gate also judges a
 * cookie session when the current user is set, and for a user resolved before
 * VIP SSO hooked determine_current_user.
 *
 * @package WPVIP\SSO\Tests
 */

namespace {

	use PHPUnit\Framework\TestCase;

	use function WPVIP\SSO\Security\attach_saml_session_flag;
	use function WPVIP\SSO\Security\judge_user_resolved_before_hooks;
	use function WPVIP\SSO\Security\record_authenticating_cookie;
	use function WPVIP\SSO\Security\refuse_non_saml_session_on_forced_site;
	use function WPVIP\SSO\Security\refuse_non_saml_session_when_user_set;

	if ( ! defined( 'LOGGED_IN_COOKIE' ) ) {
		define( 'LOGGED_IN_COOKIE', 'wordpress_logged_in_test' );
	}

	if ( ! function_exists( 'wp_validate_auth_cookie' ) ) {
		/** Core's validator, reduced to what the gate reads: it fires auth_cookie_valid. */
		function wp_validate_auth_cookie( $cookie = '', $scheme = '' ) {
			$GLOBALS['__validate_calls'] = ( $GLOBALS['__validate_calls'] ?? 0 ) + 1;
			$user                        = new \WP_User( SetCurrentUserGateTest::USER, 'u@example.test' );
			$token                       = SetCurrentUserGateTest::TOKEN;

			record_authenticating_cookie(
				[ 'username' => 'u', 'expiration' => time() + 100, 'token' => $token, 'hmac' => 'h', 'scheme' => $scheme ],
				$user
			);

			return SetCurrentUserGateTest::USER;
		}
	}

	class SetCurrentUserGateTest extends TestCase {

		public const USER   = 7;
		public const TOKEN  = 'tok-b';
		private const SITE_A = 2;
		private const SITE_B = 3;

		protected function setUp(): void {
			$GLOBALS['__wp_is_multisite']                        = true;
			$GLOBALS['__wp_current_blog']                        = self::SITE_A;
			$GLOBALS['__wp_filters']['wpsimplesaml_force'][20][] = '__return_true';
			$GLOBALS['__wp_current_user_id']                     = 0;
			$GLOBALS['__wp_session_token']                       = '';
			$GLOBALS['__wp_sessions']                            = [ self::USER => [ self::TOKEN => [ 'login' => time() ] ] ];
			$GLOBALS['__wp_object_cache']                        = [];
			unset(
				$GLOBALS['vip_sso_cookie_tokens'],
				$GLOBALS['vip_sso_refused_sessions'],
				$GLOBALS['vip_sso_determine_ran'],
				$GLOBALS['vip_sso_session_kept'],
				$GLOBALS['vip_sso_judging_current_user'],
				$GLOBALS['current_user'],
				$GLOBALS['__validate_calls'],
				$_COOKIE[ LOGGED_IN_COOKIE ]
			);
		}

		protected function tearDown(): void {
			unset(
				$GLOBALS['__wp_filters']['wpsimplesaml_force'],
				$GLOBALS['__wp_filters']['wpsimplesaml_network_activated'],
				$GLOBALS['__wp_filters']['set_current_user'],
				$GLOBALS['vip_sso_cookie_tokens'],
				$GLOBALS['vip_sso_refused_sessions'],
				$GLOBALS['vip_sso_determine_ran'],
				$GLOBALS['vip_sso_session_kept'],
				$GLOBALS['vip_sso_judging_current_user'],
				$GLOBALS['vip_simple_saml_authenticating'],
				$GLOBALS['current_user'],
				$GLOBALS['__validate_calls'],
				$_COOKIE[ LOGGED_IN_COOKIE ]
			);
			$GLOBALS['__wp_is_multisite']    = false;
			$GLOBALS['__wp_current_blog']    = 1;
			$GLOBALS['__wp_current_user_id'] = 0;
			$GLOBALS['__wp_sessions']        = [];
			$GLOBALS['__wp_object_cache']    = [];
		}

		private function cookie( string $token = self::TOKEN ): void {
			record_authenticating_cookie(
				[ 'username' => 'u', 'expiration' => time() + 100, 'token' => $token, 'hmac' => 'h', 'scheme' => 'logged_in' ],
				new \WP_User( self::USER, 'u@example.test' )
			);
		}

		/** The user is set the way core does it, after determine_current_user. */
		private function set_user( int $id ): void {
			wp_set_current_user( $id );
			$GLOBALS['current_user'] = new \WP_User( $id, 'u@example.test' );
		}

		private function audit_lines( callable $fn ): array {
			$file     = (string) tempnam( sys_get_temp_dir(), 'vip-sso-scu' );
			$previous = ini_set( 'error_log', $file );

			try {
				$fn();
			} finally {
				ini_set( 'error_log', (string) $previous );
			}

			$lines = [];
			foreach ( file( $file ) ?: [] as $line ) {
				if ( preg_match( '/vip-sso audit (\{.*\})\s*$/', $line, $m ) ) {
					$lines[] = json_decode( $m[1], true );
				}
			}
			@unlink( $file ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged

			return $lines;
		}

		public function test_the_callbacks_are_wired_in_bootstrap(): void {
			$src = (string) file_get_contents( dirname( __DIR__ ) . '/src/namespace.php' );

			$this->assertMatchesRegularExpression( "/add_action\( 'set_current_user', __NAMESPACE__ \. '\\\\\\\\Security\\\\\\\\refuse_non_saml_session_when_user_set'/", $src );
			$this->assertMatchesRegularExpression( "/add_action\( 'init', __NAMESPACE__ \. '\\\\\\\\Security\\\\\\\\judge_user_resolved_before_hooks', 0/", $src );
		}

		public function test_a_cookie_session_set_as_the_current_user_is_refused_on_the_forced_site(): void {
			$this->cookie();
			$this->set_user( self::USER );

			$lines = $this->audit_lines( fn() => refuse_non_saml_session_when_user_set() );

			$this->assertSame( 0, get_current_user_id(), 'logged out on this site' );
			$this->assertSame(
				[ [ 'event' => 'session_refused', 'reason' => 'not_saml_on_forced_site', 'user_id' => self::USER, 'site_id' => self::SITE_A ] ],
				$lines
			);
			$this->assertArrayHasKey( self::TOKEN, $GLOBALS['__wp_sessions'][ self::USER ], 'the session is not destroyed' );
		}

		public function test_a_session_flagged_for_the_forced_site_is_kept(): void {
			$GLOBALS['vip_simple_saml_authenticating'] = true;
			$GLOBALS['__wp_sessions'][ self::USER ][ self::TOKEN ] = attach_saml_session_flag( [ 'login' => time() ] );
			unset( $GLOBALS['vip_simple_saml_authenticating'] );
			$this->cookie();
			$this->set_user( self::USER );

			$lines = $this->audit_lines( fn() => refuse_non_saml_session_when_user_set() );

			$this->assertSame( self::USER, get_current_user_id() );
			$this->assertSame( [], $lines );
		}

		public function test_a_user_with_no_recorded_cookie_is_not_judged(): void {
			$this->set_user( self::USER ); // Token auth: no auth_cookie_valid fired.

			$lines = $this->audit_lines( fn() => refuse_non_saml_session_when_user_set() );

			$this->assertSame( self::USER, get_current_user_id() );
			$this->assertSame( [], $lines );
		}

		public function test_unchanged_for_an_unforced_site_network_mode_and_a_single_site(): void {
			$this->cookie();

			unset( $GLOBALS['__wp_filters']['wpsimplesaml_force'] );
			$this->set_user( self::USER );
			refuse_non_saml_session_when_user_set();
			$this->assertSame( self::USER, get_current_user_id(), 'not forced' );

			$GLOBALS['__wp_filters']['wpsimplesaml_force'][20][] = '__return_true';
			$GLOBALS['__wp_filters']['wpsimplesaml_network_activated'][20][] = '__return_true';
			refuse_non_saml_session_when_user_set();
			$this->assertSame( self::USER, get_current_user_id(), 'network mode' );

			unset( $GLOBALS['__wp_filters']['wpsimplesaml_network_activated'] );
			$GLOBALS['__wp_is_multisite'] = false;
			refuse_non_saml_session_when_user_set();
			$this->assertSame( self::USER, get_current_user_id(), 'single site' );
		}

		public function test_a_nested_set_current_user_while_judging_does_nothing(): void {
			// wp_set_current_user( 0 ) inside the refusal fires set_current_user again in core.
			$this->cookie();
			$this->set_user( self::USER );
			$GLOBALS['vip_sso_judging_current_user'] = true;

			$lines = $this->audit_lines( fn() => refuse_non_saml_session_when_user_set() );

			$this->assertSame( self::USER, get_current_user_id(), 'the guard stops the nested call' );
			$this->assertSame( [], $lines );
		}

		public function test_the_guard_is_released_after_a_refusal(): void {
			$this->cookie();
			$this->set_user( self::USER );
			$this->audit_lines( fn() => refuse_non_saml_session_when_user_set() );

			$this->assertArrayNotHasKey( 'vip_sso_judging_current_user', $GLOBALS );
		}

		public function test_a_session_the_determine_filter_kept_is_not_judged_a_second_time(): void {
			$GLOBALS['vip_simple_saml_authenticating'] = true;
			$GLOBALS['__wp_sessions'][ self::USER ][ self::TOKEN ] = attach_saml_session_flag( [ 'login' => time() ] );
			unset( $GLOBALS['vip_simple_saml_authenticating'] );
			$this->cookie();

			$this->assertSame( self::USER, refuse_non_saml_session_on_forced_site( self::USER ) );

			// Make the session fail judgement if it were asked again.
			$GLOBALS['__wp_sessions'][ self::USER ][ self::TOKEN ] = [ 'login' => time() ];
			$this->set_user( self::USER );
			refuse_non_saml_session_when_user_set();

			$this->assertSame( self::USER, get_current_user_id(), 'decided once per request' );
		}

		public function test_a_user_resolved_before_the_gate_hooked_is_refused_at_init(): void {
			// An earlier mu-plugin called wp_get_current_user(): the user is set, the gate never ran.
			$this->set_user( self::USER );
			$_COOKIE[ LOGGED_IN_COOKIE ] = 'cookie-value';

			$lines = $this->audit_lines( fn() => judge_user_resolved_before_hooks() );

			$this->assertSame( 1, $GLOBALS['__validate_calls'] );
			$this->assertSame( 0, get_current_user_id() );
			$this->assertCount( 1, $lines );
			$this->assertSame( 'not_saml_on_forced_site', $lines[0]['reason'] );
		}

		public function test_the_catch_up_does_nothing_when_the_gate_already_ran(): void {
			$this->set_user( self::USER );
			$_COOKIE[ LOGGED_IN_COOKIE ] = 'cookie-value';
			$GLOBALS['vip_sso_determine_ran'] = true;

			judge_user_resolved_before_hooks();

			$this->assertArrayNotHasKey( '__validate_calls', $GLOBALS );
			$this->assertSame( self::USER, get_current_user_id() );
		}

		public function test_the_catch_up_leaves_token_auth_and_anonymous_requests_alone(): void {
			judge_user_resolved_before_hooks();
			$this->assertArrayNotHasKey( '__validate_calls', $GLOBALS, 'no user set' );

			$this->set_user( self::USER ); // No sign-in cookie in the request.
			judge_user_resolved_before_hooks();
			$this->assertArrayNotHasKey( '__validate_calls', $GLOBALS );
			$this->assertSame( self::USER, get_current_user_id() );
		}

		public function test_the_catch_up_does_not_resolve_the_user_itself(): void {
			$source = (string) file_get_contents( dirname( __DIR__ ) . '/src/security.php' );
			preg_match( '/function judge_user_resolved_before_hooks\(\).*?\n\}\n/s', $source, $m );

			$this->assertNotEmpty( $m );
			$this->assertStringNotContainsString( 'wp_get_current_user', $m[0] );
			$this->assertStringNotContainsString( 'get_current_user_id', $m[0] );
		}
	}
}
