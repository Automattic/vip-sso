<?php
/**
 * (red-team 0.9.1 P-01): in per-site multisite mode a forced
 * site refuses a session that no SAML sign-in on that site started.
 *
 * Models the validator's PoC (poc-01-persite-session-origin.php): site A
 * forces SSO, a user holds a password session minted on non-forced sibling
 * B, and the shared LOGGED_IN cookie reaches A.
 *
 * @package WPVIP\SSO\Tests
 */

namespace {
	// The platform's proxy helper and vip-support mu-plugin, as SupportAccessTest stubs them.
	if ( ! function_exists( 'is_proxied_request' ) ) {
		function is_proxied_request() {
			return ! empty( $GLOBALS['__a8c_proxied'] );
		}
	}
}

namespace Automattic\VIP\Support_User {
	if ( ! class_exists( __NAMESPACE__ . '\\User' ) ) {
		class User {
			public static function has_vip_support_meta( $user_id ) {
				return ! empty( $GLOBALS['__wp_user_meta'][ $user_id ]['_vip_support_user'] );
			}
			public static function user_has_vip_support_role( $user_id ) {
				return in_array( $user_id, $GLOBALS['__support_active'] ?? [], true );
			}
			public static function is_verified_automattician( $user_id ) {
				return in_array( $user_id, $GLOBALS['__support_verified'] ?? [], true );
			}
		}
	}
}

namespace {

	use PHPUnit\Framework\TestCase;

	use function WPVIP\SSO\Security\attach_saml_session_flag;
	use function WPVIP\SSO\Security\note_saml_authentication;
	use function WPVIP\SSO\Security\record_authenticating_cookie;
	use function WPVIP\SSO\Security\redirect_refused_session_to_sign_in;
	use function WPVIP\SSO\Security\refuse_non_saml_session_on_forced_site;

	if ( ! function_exists( 'is_ssl' ) ) {
		function is_ssl() {
			return $GLOBALS['__is_ssl'] ?? true;
		}
	}

	if ( ! function_exists( 'wp_login_url' ) ) {
		function wp_login_url( $redirect = '', $force_reauth = false ) {
			// Same dispatch as tests/shims/two-factor-core.php, which may define it first.
			if ( isset( $GLOBALS['__wp_login_url_override'] ) ) {
				return ( $GLOBALS['__wp_login_url_override'] )( $redirect, $force_reauth );
			}

			return 'https://example.com/wp-login.php';
		}
	}

	class PerSiteSessionOriginTest extends TestCase {

		private const USER    = 7;
		private const TOKEN   = 'tok-b';
		private const SITE_A  = 2;
		private const SITE_B  = 3;

		protected function setUp(): void {
			// Per-site mode on a multisite; site A (blog 2) forces SSO.
			$GLOBALS['__wp_is_multisite']  = true;
			$GLOBALS['__wp_current_blog']  = self::SITE_A;
			$GLOBALS['__wp_filters']['wpsimplesaml_force'][20][] = '__return_true';
			$GLOBALS['__wp_current_user_id'] = 0; // determine_current_user runs before the user is set.
			$GLOBALS['__wp_session_token']   = '';
			$GLOBALS['__wp_sessions']        = [ self::USER => [ self::TOKEN => [ 'login' => time() ] ] ];
			// State other tests leave behind and these tests read (G-01).
			$GLOBALS['__wp_destroyed_all']   = [];
			$GLOBALS['__wp_redirects']       = [];
			unset( $GLOBALS['vip_sso_cookie_tokens'], $GLOBALS['vip_sso_refused_sessions'], $GLOBALS['__wp_current_session_destroyed'], $GLOBALS['__wp_cookie_cleared'] );
			// This file's sign-in URL is site A's, for the tests that read it back.
			$GLOBALS['__wp_login_url_override'] = static fn( $redirect = '' ) => 'https://a.example.test/wp-login.php?redirect_to=' . rawurlencode( (string) $redirect );
			// Default request: core's cookie check accepted a cookie carrying TOKEN.
			$this->cookie( self::TOKEN );
		}

		/** Core's wp_validate_auth_cookie() accepting a cookie (any scheme) with $token for the user. */
		private function cookie( string $token, string $scheme = 'logged_in', int $user_id = self::USER ): void {
			$user = new \WP_User( $user_id, 'u@example.test' );
			record_authenticating_cookie(
				[ 'username' => 'u', 'expiration' => time() + 100, 'token' => $token, 'hmac' => 'h', 'scheme' => $scheme ],
				$user
			);
		}

		protected function tearDown(): void {
			unset( $GLOBALS['__wp_login_url_override'] );

			foreach ( [ 'VIP_SAML_KILL_SWITCH', 'VIP_SAML_ALLOW_VIP_SUPPORT' ] as $name ) {
				putenv( $name );
				unset( $_ENV[ $name ] );
			}
			unset(
				$GLOBALS['__wp_filters']['wpsimplesaml_force'],
				$GLOBALS['__wp_filters']['wpsimplesaml_network_activated'],
				$GLOBALS['__wp_filters']['vip_sso_allow_alt_auth_when_forced'],
				$GLOBALS['vip_sso_refused_sessions'],
				$GLOBALS['vip_simple_saml_authenticating'],
				$GLOBALS['__wp_current_session_destroyed'],
				$GLOBALS['__wp_cookie_cleared'],
				$_SERVER['HTTP_HOST'],
				$_SERVER['REQUEST_URI']
			);
			$GLOBALS['__wp_is_multisite']    = false;
			$GLOBALS['__wp_current_blog']    = 1;
			$GLOBALS['__wp_current_user_id'] = 0;
			$GLOBALS['__wp_session_token']   = '';
			unset( $GLOBALS['vip_sso_cookie_tokens'] );
			$GLOBALS['__wp_destroyed_all']   = [];
			$GLOBALS['__wp_sessions']        = [];
			$GLOBALS['__wp_object_cache']    = [];
			$GLOBALS['__wp_redirects']       = [];
			$GLOBALS['__wp_user_meta']       = [];
			$GLOBALS['__a8c_proxied']        = false;
			$GLOBALS['__support_active']     = [];
			$GLOBALS['__support_verified']   = [];
			$GLOBALS['__wp_options']         = [];
		}

		/** Per-site mode is the default here; network mode is the opt-in filter. */
		private function network_mode(): void {
			$GLOBALS['__wp_filters']['wpsimplesaml_network_activated'][20][] = '__return_true';
		}

		/** @return array{0: mixed, 1: array} Result of $fn and the audit lines it wrote. */
		private function with_audit( callable $fn ): array {
			$file     = (string) tempnam( sys_get_temp_dir(), 'vip-sso-session' );
			$previous = ini_set( 'error_log', $file );

			try {
				$result = $fn();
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

			return [ $result, $lines ];
		}

		/** The session as a SAML sign-in on $site would store it. */
		private function saml_session_for_site( int $site ): array {
			$GLOBALS['__wp_current_blog']                   = $site;
			$GLOBALS['vip_simple_saml_authenticating'] = true;
			$session                                        = attach_saml_session_flag( [ 'login' => time() ] );
			unset( $GLOBALS['vip_simple_saml_authenticating'] );
			$GLOBALS['__wp_current_blog'] = self::SITE_A;

			return $session;
		}

		public function test_the_poc_session_is_refused_on_the_forced_site(): void {
			// Step 2 of the PoC: a password session minted on sibling B, cookie shared with A.
			[ $user, $lines ] = $this->with_audit( fn() => refuse_non_saml_session_on_forced_site( self::USER ) );

			$this->assertSame( 0, $user, 'the request is logged out on A' );
			$this->assertSame(
				[ [ 'event' => 'session_refused', 'reason' => 'not_saml_on_forced_site', 'user_id' => self::USER, 'site_id' => self::SITE_A ] ],
				$lines
			);
		}

		public function test_the_refusal_does_not_destroy_the_session(): void {
			$this->with_audit( fn() => refuse_non_saml_session_on_forced_site( self::USER ) );

			$this->assertArrayHasKey( self::TOKEN, $GLOBALS['__wp_sessions'][ self::USER ], 'still valid on the sibling site' );
			$this->assertArrayNotHasKey( '__wp_current_session_destroyed', $GLOBALS );
			$this->assertArrayNotHasKey( '__wp_cookie_cleared', $GLOBALS );
			$this->assertEmpty( $GLOBALS['__wp_destroyed_all'] ?? [] );
		}

		public function test_signing_in_through_the_forced_sites_idp_flags_the_session_and_it_is_accepted(): void {
			$GLOBALS['__wp_sessions'][ self::USER ][ self::TOKEN ] = $this->saml_session_for_site( self::SITE_A );

			$this->assertSame( self::SITE_A, $GLOBALS['__wp_sessions'][ self::USER ][ self::TOKEN ]['vip_saml_site'] );

			[ $user, $lines ] = $this->with_audit( fn() => refuse_non_saml_session_on_forced_site( self::USER ) );

			$this->assertSame( self::USER, $user );
			$this->assertSame( [], $lines );
		}

		public function test_a_session_started_by_saml_on_another_site_is_not_accepted_on_the_forced_site(): void {
			$GLOBALS['__wp_sessions'][ self::USER ][ self::TOKEN ] = $this->saml_session_for_site( self::SITE_B );

			[ $user, $lines ] = $this->with_audit( fn() => refuse_non_saml_session_on_forced_site( self::USER ) );

			$this->assertSame( 0, $user );
			$this->assertCount( 1, $lines );
			$this->assertSame( 'not_saml_on_forced_site', $lines[0]['reason'] );

			// And it is still accepted on its own site, if that site forces SSO too.
			$GLOBALS['__wp_current_blog'] = self::SITE_B;
			$this->assertSame( self::USER, refuse_non_saml_session_on_forced_site( self::USER ) );
		}

		public function test_a_saml_flag_without_a_site_fails_closed(): void {
			// Written before 0.9.1: vip_saml only.
			$GLOBALS['__wp_sessions'][ self::USER ][ self::TOKEN ] = [ 'login' => time(), 'vip_saml' => true ];

			[ $user, $lines ] = $this->with_audit( fn() => refuse_non_saml_session_on_forced_site( self::USER ) );

			$this->assertSame( 0, $user );
			$this->assertCount( 1, $lines );
		}

		public function test_the_sign_on_flag_records_the_blog_the_sign_in_ran_on(): void {
			$this->assertSame( [ 'login' => 1 ], attach_saml_session_flag( [ 'login' => 1 ] ), 'no flag before SAML authentication' );

			$GLOBALS['__wp_current_blog'] = 5;
			note_saml_authentication( null );
			$session = attach_saml_session_flag( [ 'login' => 1 ] );

			$this->assertTrue( $session['vip_saml'] );
			$this->assertSame( 5, $session['vip_saml_site'] );
		}

		public function test_one_audit_line_per_request_and_one_per_session_per_site(): void {
			[ , $lines ] = $this->with_audit( function () {
				refuse_non_saml_session_on_forced_site( self::USER );
				refuse_non_saml_session_on_forced_site( self::USER );
				redirect_refused_session_to_sign_in_safely();
			} );
			$this->assertCount( 1, $lines, 'determine_current_user and auth_redirect together write one line' );

			// A later request with the same stale cookie: the object cache remembers.
			unset( $GLOBALS['vip_sso_refused_sessions'] );
			[ , $again ] = $this->with_audit( fn() => refuse_non_saml_session_on_forced_site( self::USER ) );
			$this->assertSame( [], $again, 'same session, same site, within the hour' );

			// The same session on another forced site is its own line.
			unset( $GLOBALS['vip_sso_refused_sessions'] );
			$GLOBALS['__wp_current_blog'] = 4;
			[ , $other ] = $this->with_audit( fn() => refuse_non_saml_session_on_forced_site( self::USER ) );
			$this->assertCount( 1, $other );
			$this->assertSame( 4, $other[0]['site_id'] );
		}

		public function test_the_audit_line_carries_no_token_or_cookie(): void {
			[ , $lines ] = $this->with_audit( fn() => refuse_non_saml_session_on_forced_site( self::USER ) );

			$this->assertSame( [ 'event', 'reason', 'user_id', 'site_id' ], array_keys( $lines[0] ) );
			$this->assertStringNotContainsString( self::TOKEN, (string) json_encode( $lines ) );
		}

		public function test_auth_redirect_sends_a_refused_session_to_sign_in(): void {
			$_SERVER['HTTP_HOST']   = 'a.example.test';
			$_SERVER['REQUEST_URI'] = '/wp-admin/options-general.php';

			[ $message ] = $this->with_audit( function () {
				try {
					redirect_refused_session_to_sign_in( self::USER );
				} catch ( \RuntimeException $e ) {
					return $e->getMessage();
				}
				return '';
			} );

			$this->assertStringStartsWith( 'redirect:https://a.example.test/wp-login.php?redirect_to=', $message );
			$this->assertStringContainsString( rawurlencode( 'https://a.example.test/wp-admin/options-general.php' ), $message );
		}

		public function test_auth_redirect_leaves_an_accepted_session_alone(): void {
			$GLOBALS['__wp_sessions'][ self::USER ][ self::TOKEN ] = $this->saml_session_for_site( self::SITE_A );

			redirect_refused_session_to_sign_in( self::USER );

			$this->assertSame( [], $GLOBALS['__wp_redirects'] );
		}

		public function test_the_kill_switch_keeps_the_session(): void {
			putenv( 'VIP_SAML_KILL_SWITCH=true' );
			$_ENV['VIP_SAML_KILL_SWITCH'] = 'true';

			$this->assertSame( self::USER, refuse_non_saml_session_on_forced_site( self::USER ) );
		}

		public function test_the_alt_auth_filter_keeps_the_session(): void {
			$GLOBALS['__wp_filters']['vip_sso_allow_alt_auth_when_forced'][10][] = '__return_true';

			$this->assertSame( self::USER, refuse_non_saml_session_on_forced_site( self::USER ) );
		}

		public function test_an_active_verified_support_account_on_a_proxied_request_keeps_the_session(): void {
			$GLOBALS['__a8c_proxied']                            = true;
			$GLOBALS['__wp_user_meta'][ self::USER ]['_vip_support_user'] = 1;
			$GLOBALS['__support_active']                         = [ self::USER ];
			$GLOBALS['__support_verified']                       = [ self::USER ];

			[ $user, $lines ] = $this->with_audit( fn() => refuse_non_saml_session_on_forced_site( self::USER ) );
			$this->assertSame( self::USER, $user );
			$this->assertSame( [], $lines );
		}

		public function test_the_support_exception_needs_all_of_its_conditions(): void {
			$GLOBALS['__wp_user_meta'][ self::USER ]['_vip_support_user'] = 1;
			$GLOBALS['__support_active']                         = [ self::USER ];
			$GLOBALS['__support_verified']                       = [ self::USER ];

			// Not proxied.
			$GLOBALS['__a8c_proxied'] = false;
			$this->with_audit( fn() => $this->assertSame( 0, refuse_non_saml_session_on_forced_site( self::USER ), 'not proxied' ) );

			// Proxied, but support access is off.
			unset( $GLOBALS['vip_sso_refused_sessions'] );
			$GLOBALS['__a8c_proxied'] = true;
			putenv( 'VIP_SAML_ALLOW_VIP_SUPPORT=false' );
			$_ENV['VIP_SAML_ALLOW_VIP_SUPPORT'] = 'false';
			$this->with_audit( fn() => $this->assertSame( 0, refuse_non_saml_session_on_forced_site( self::USER ), 'support access off' ) );
			putenv( 'VIP_SAML_ALLOW_VIP_SUPPORT' );
			unset( $_ENV['VIP_SAML_ALLOW_VIP_SUPPORT'] );

			// Proxied, on, but the account is not verified.
			unset( $GLOBALS['vip_sso_refused_sessions'] );
			$GLOBALS['__support_verified'] = [];
			$this->with_audit( fn() => $this->assertSame( 0, refuse_non_saml_session_on_forced_site( self::USER ), 'unverified account' ) );

			// An ordinary user on a proxied request.
			unset( $GLOBALS['vip_sso_refused_sessions'] );
			$GLOBALS['__wp_user_meta'] = [];
			$this->with_audit( fn() => $this->assertSame( 0, refuse_non_saml_session_on_forced_site( self::USER ), 'not a support account' ) );
		}

		public function test_a_request_without_a_session_cookie_is_not_judged(): void {
			// WP-CLI, cron, application passwords: a user is set, no LOGGED_IN token.
			unset( $GLOBALS['vip_sso_cookie_tokens'] );

			[ $user, $lines ] = $this->with_audit( fn() => refuse_non_saml_session_on_forced_site( self::USER ) );
			$this->assertSame( self::USER, $user );
			$this->assertSame( [], $lines );
		}

		public function test_an_anonymous_request_passes_through(): void {
			$this->assertFalse( refuse_non_saml_session_on_forced_site( false ) );
			$this->assertSame( 0, refuse_non_saml_session_on_forced_site( 0 ) );
		}

		public function test_network_mode_single_site_and_an_unforced_site_are_unchanged(): void {
			// Network mode: forcing is network-wide.
			$this->network_mode();
			$this->assertSame( self::USER, refuse_non_saml_session_on_forced_site( self::USER ), 'network mode' );
			unset( $GLOBALS['__wp_filters']['wpsimplesaml_network_activated'] );

			// Single site.
			$GLOBALS['__wp_is_multisite'] = false;
			$this->assertSame( self::USER, refuse_non_saml_session_on_forced_site( self::USER ), 'single site' );
			$GLOBALS['__wp_is_multisite'] = true;

			// Site not forced.
			unset( $GLOBALS['__wp_filters']['wpsimplesaml_force'] );
			$this->assertSame( self::USER, refuse_non_saml_session_on_forced_site( self::USER ), 'unforced site' );
		}

		public function test_the_hot_path_stops_before_the_force_decision_when_there_is_nothing_to_judge(): void {
			$calls                                        = 0;
			$GLOBALS['__wp_filters']['wpsimplesaml_force'] = [ 10 => [ function ( $v ) use ( &$calls ) {
				++$calls;
				return true;
			} ] ];

			refuse_non_saml_session_on_forced_site( 0 );                 // anonymous
			unset( $GLOBALS['vip_sso_cookie_tokens'] );
			refuse_non_saml_session_on_forced_site( self::USER );        // no cookie token
			$this->cookie( self::TOKEN );
			$this->network_mode();
			refuse_non_saml_session_on_forced_site( self::USER );        // network mode
			unset( $GLOBALS['__wp_filters']['wpsimplesaml_network_activated'] );
			$GLOBALS['__wp_is_multisite'] = false;
			refuse_non_saml_session_on_forced_site( self::USER );        // single site

			$this->assertSame( 0, $calls );
		}

		/** Which scheme(s) carried the cookie, and which token each held. */
		public static function cookie_shapes(): array {
			return [
				'AUTH only'        => [ [ [ 'auth', 'tok-b' ] ] ],
				'LOGGED_IN only'   => [ [ [ 'logged_in', 'tok-b' ] ] ],
				'AUTH + LOGGED_IN' => [ [ [ 'auth', 'tok-b' ], [ 'logged_in', 'tok-b' ] ] ],
			];
		}

		/** @dataProvider cookie_shapes */
		public function test_a_non_saml_session_is_refused_whichever_cookie_authenticated_it( array $cookies ): void {
			unset( $GLOBALS['vip_sso_cookie_tokens'] );
			foreach ( $cookies as [ $scheme, $token ] ) {
				$this->cookie( $token, $scheme );
			}

			[ $user, $lines ] = $this->with_audit( fn() => refuse_non_saml_session_on_forced_site( self::USER ) );

			$this->assertSame( 0, $user );
			$this->assertCount( 1, $lines );
			$this->assertSame( 'not_saml_on_forced_site', $lines[0]['reason'] );
			$this->assertArrayHasKey( self::TOKEN, $GLOBALS['__wp_sessions'][ self::USER ], 'not destroyed' );
		}

		/** @dataProvider cookie_shapes */
		public function test_a_session_flagged_for_the_forced_site_is_accepted_whichever_cookie_authenticated_it( array $cookies ): void {
			$GLOBALS['__wp_sessions'][ self::USER ][ self::TOKEN ] = $this->saml_session_for_site( self::SITE_A );
			unset( $GLOBALS['vip_sso_cookie_tokens'] );
			foreach ( $cookies as [ $scheme, $token ] ) {
				$this->cookie( $token, $scheme );
			}

			[ $user, $lines ] = $this->with_audit( fn() => refuse_non_saml_session_on_forced_site( self::USER ) );

			$this->assertSame( self::USER, $user );
			$this->assertSame( [], $lines );
		}

		/** @dataProvider cookie_shapes */
		public function test_auth_redirect_refuses_a_non_saml_session_whichever_cookie_authenticated_it( array $cookies ): void {
			unset( $GLOBALS['vip_sso_cookie_tokens'] );
			foreach ( $cookies as [ $scheme, $token ] ) {
				$this->cookie( $token, $scheme );
			}
			$_SERVER['HTTP_HOST']   = 'a.example.test';
			$_SERVER['REQUEST_URI'] = '/wp-admin/profile.php';

			[ $message ] = $this->with_audit( function () {
				try {
					redirect_refused_session_to_sign_in( self::USER );
				} catch ( \RuntimeException $e ) {
					return $e->getMessage();
				}
				return '';
			} );

			$this->assertStringStartsWith( 'redirect:https://a.example.test/wp-login.php', $message, 'the request must be sent to sign in' );
		}

		public function test_a_flagged_cookie_does_not_launder_an_unflagged_one_in_the_same_request(): void {
			// AUTH carries the password session, LOGGED_IN a SAML session of the same user.
			$GLOBALS['__wp_sessions'][ self::USER ]['tok-saml'] = $this->saml_session_for_site( self::SITE_A );
			unset( $GLOBALS['vip_sso_cookie_tokens'] );
			$this->cookie( 'tok-saml', 'logged_in' );
			$this->cookie( self::TOKEN, 'auth' );

			$this->with_audit( fn() => $this->assertSame( 0, refuse_non_saml_session_on_forced_site( self::USER ) ) );
		}

		public function test_a_cookie_with_no_token_to_judge_fails_closed(): void {
			unset( $GLOBALS['vip_sso_cookie_tokens'] );
			$this->cookie( '' );

			$this->with_audit( fn() => $this->assertSame( 0, refuse_non_saml_session_on_forced_site( self::USER ) ) );
		}

		public function test_a_cookie_validated_for_another_user_is_not_judged_against_this_one(): void {
			unset( $GLOBALS['vip_sso_cookie_tokens'] );
			$this->cookie( 'someone-else', 'auth', 99 );

			$this->assertSame( self::USER, refuse_non_saml_session_on_forced_site( self::USER ), 'no cookie authenticated this user' );
		}

		public function test_the_cookie_recorder_is_wired_to_core_s_auth_cookie_valid_before_the_gate_runs(): void {
			$source = (string) file_get_contents( dirname( __DIR__ ) . '/src/namespace.php' );

			$this->assertStringContainsString( "add_action( 'auth_cookie_valid', __NAMESPACE__ . '\\\\Security\\\\record_authenticating_cookie', 10, 2 );", $source );
			$this->assertStringContainsString( "add_filter( 'determine_current_user', __NAMESPACE__ . '\\\\Security\\\\refuse_non_saml_session_on_forced_site', 99 );", $source );
			$this->assertStringContainsString( "add_action( 'auth_redirect', __NAMESPACE__ . '\\\\Security\\\\redirect_refused_session_to_sign_in', 1 );", $source );
		}
	}

	/** Run the auth_redirect callback, swallowing the shim's redirect exception. */
	function redirect_refused_session_to_sign_in_safely(): void {
		$_SERVER['HTTP_HOST']   = 'a.example.test';
		$_SERVER['REQUEST_URI'] = '/wp-admin/';
		try {
			redirect_refused_session_to_sign_in( 7 );
		} catch ( \RuntimeException $e ) {
			unset( $e );
		}
	}
}
