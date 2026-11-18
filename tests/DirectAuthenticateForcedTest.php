<?php
/**
 * Forced SSO and direct wp_authenticate() calls (red-team 0.8.0 V-03).
 *
 * Code that calls core's wp_authenticate( $user, $pass ) fires only the
 * `authenticate` filter, never the `wp_authenticate` action forced SSO hooks.
 * The tests run the filter chain the way core does: this plugin's gate at
 * priority 99 (after core's), a stand-in for core's password check at 20, and the
 * VIP Support restriction at 100 when the `wp_authenticate` action registered it.
 *
 * @package WPVIP\SSO\Tests
 */

namespace {
	// The platform's proxy helper and vip-support mu-plugin, as SupportAccessTest shims them.
	if ( ! function_exists( 'is_proxied_request' ) ) {
		function is_proxied_request() {
			return ! empty( $GLOBALS['__a8c_proxied'] );
		}
	}

	// Core's two password checks at `authenticate` 20, by their real names, so the code under test can take them
	// off the chain the way it does in WordPress. Each call is counted: a call is a password evaluated.
	if ( ! function_exists( 'wp_authenticate_username_password' ) ) {
		function wp_authenticate_username_password( $user, $username = '', $password = '' ) {
			$GLOBALS['__core_password_checks'][] = $username;

			return DirectAuthenticateForcedTest::core_password_check( $user, $username, $password );
		}
	}

	if ( ! function_exists( 'wp_authenticate_email_password' ) ) {
		function wp_authenticate_email_password( $user, $username = '', $password = '' ) {
			$GLOBALS['__core_password_checks'][] = $username;

			return $user;
		}
	}

	// Core's has_filter(): the priority a callback is registered at, or false.
	if ( ! function_exists( 'has_filter' ) ) {
		function has_filter( $hook, $callback = false ) {
			foreach ( $GLOBALS['__wp_filters'][ $hook ] ?? [] as $priority => $callbacks ) {
				if ( in_array( $callback, $callbacks, true ) ) {
					return $priority;
				}
			}

			return false;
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

	use function WPVIP\SSO\Support\allow_vip_support_login;

	require_once __DIR__ . '/shims/upstream-force-filter.php';

	class DirectAuthenticateForcedTest extends TestCase {

		private const GATE    = 'WPVIP\\SSO\\Security\\refuse_password_when_forced';
		private const SUPPORT = 'WPVIP\\SSO\\Support\\only_vip_support';

		protected function setUp(): void {
			$GLOBALS['__wp_filters']                           = [];
			$GLOBALS['__wp_filters']['wpsimplesaml_force'][20][] = '__return_true';
			$GLOBALS['__wp_filters']['authenticate'][20][]     = [ self::class, 'core_password_check' ];
			$GLOBALS['__wp_filters']['authenticate'][99][]     = self::GATE;
			$GLOBALS['__wp_users']                             = [];
			$GLOBALS['__wp_user_meta']                         = [];
		}

		protected function tearDown(): void {
			foreach ( [ 'VIP_SAML_KILL_SWITCH', 'VIP_SAML_ALLOW_VIP_SUPPORT', 'VIP_SAML_REJECT_UNSOLICITED' ] as $name ) {
				putenv( $name );
				unset( $_ENV[ $name ] );
			}
			$GLOBALS['__wp_filters']       = [];
			$GLOBALS['__a8c_proxied']      = false;
			$GLOBALS['__support_active']   = [];
			$GLOBALS['__support_verified'] = [];
			$GLOBALS['__wp_user_meta']     = [];
			$GLOBALS['__wp_users']         = [];
			$GLOBALS['__wp_options']       = [];
			$GLOBALS['__wp_removed_actions'] = [];
			$GLOBALS['__core_password_checks'] = [];
			$GLOBALS['__upstream_redirects']   = 0;
			unset( $GLOBALS['vip_sso_forced_credential_checks'] );
			$_POST = [];
		}

		/** Stand-in for core's wp_authenticate_username_password(): one known account. */
		public static function core_password_check( $user, $username = '', $password = '' ) {
			if ( $user instanceof WP_User ) {
				return $user;
			}

			foreach ( $GLOBALS['__wp_users'] as $account ) {
				if ( $account->user_login === $username ) {
					return 'right-password' === $password
						? $account
						: new WP_Error( 'incorrect_password', 'The password you entered is incorrect.' );
				}
			}

			return new WP_Error( 'invalid_username', 'Unknown username.' );
		}

		/** Core's wp_authenticate(): the `authenticate` filter and nothing else. */
		private function authenticate( string $username, string $password ) {
			return apply_filters( 'authenticate', null, $username, $password );
		}

		private function account( int $id, string $login ): WP_User {
			$user                                   = new WP_User( $id, "$login@customer.example" );
			$user->user_login                       = $login;
			$GLOBALS['__wp_users'][ $user->user_email ] = $user;

			return $user;
		}

		private function support_account( int $id ): WP_User {
			$user = $this->account( $id, "support$id" );
			$GLOBALS['__wp_user_meta'][ $id ]['_vip_support_user'] = time();
			$GLOBALS['__support_active'][]   = $id;
			$GLOBALS['__support_verified'][] = $id;

			return $user;
		}

		private static function audit_log_of( callable $fn ): string {
			$log      = (string) tempnam( sys_get_temp_dir(), 'vipsso' );
			$previous = ini_set( 'error_log', $log );

			try {
				$fn();
			} finally {
				ini_set( 'error_log', (string) $previous );
			}

			$text = (string) file_get_contents( $log );
			unlink( $log );

			return $text;
		}

		public function test_forced_sso_refuses_a_direct_password_sign_in_with_the_right_password(): void {
			$user = $this->account( 7, 'editor' );
			$result = null;

			$log = self::audit_log_of( function () use ( &$result ) {
				$result = $this->authenticate( 'editor', 'right-password' );
			} );

			$this->assertInstanceOf( WP_Error::class, $result );
			$this->assertSame( 'vip_sso_forced', $result->get_error_code() );
			$this->assertSame( 1, substr_count( $log, 'vip-sso audit ' ) );
			$this->assertStringContainsString( 'vip-sso audit {"event":"password_auth_refused","user_id":' . $user->ID . ',"reason":"sso_forced"}', $log );
			$this->assertStringNotContainsString( 'right-password', $log );
			$this->assertStringNotContainsString( 'editor@customer.example', $log );
		}

		public function test_a_right_and_a_wrong_password_get_the_identical_refusal(): void {
			$this->account( 7, 'editor' );
			$right = $this->authenticate( 'editor', 'right-password' );
			$wrong = $this->authenticate( 'editor', 'wrong-password' );
			$email = $this->authenticate( 'editor@customer.example', 'right-password' );

			foreach ( [ $right, $wrong, $email ] as $result ) {
				$this->assertInstanceOf( WP_Error::class, $result );
				$this->assertSame( 'vip_sso_forced', $result->get_error_code() );
			}
			$this->assertSame( $right->get_error_message(), $wrong->get_error_message() );
			$this->assertEquals( $right, $wrong );
		}

		public function test_the_refusal_is_the_same_for_a_wrong_password_and_an_unknown_account(): void {
			$this->account( 7, 'editor' );
			$known   = $this->authenticate( 'editor', 'wrong-password' );
			$unknown = $this->authenticate( 'nobody', 'right-password' );

			$this->assertSame( 'vip_sso_forced', $known->get_error_code() );
			$this->assertSame( 'vip_sso_forced', $unknown->get_error_code() );
			$this->assertSame( $known->get_error_message(), $unknown->get_error_message() );
		}

		public function test_an_unknown_account_is_logged_with_user_id_zero(): void {
			$log = self::audit_log_of( function () {
				$this->authenticate( 'nobody', 'right-password' );
			} );

			$this->assertStringContainsString( '"event":"password_auth_refused","user_id":0,"reason":"sso_forced"', $log );
		}

		public function test_an_email_address_resolves_to_the_account_id_in_the_audit_line(): void {
			$this->account( 9, 'editor' );
			$log = self::audit_log_of( function () {
				$this->authenticate( 'editor@customer.example', 'right-password' );
			} );

			$this->assertStringContainsString( '"user_id":9,"reason":"sso_forced"', $log );
		}

		public function test_the_kill_switch_returns_the_user_as_today(): void {
			$user = $this->account( 7, 'editor' );
			putenv( 'VIP_SAML_KILL_SWITCH=true' );

			$this->assertSame( $user, $this->authenticate( 'editor', 'right-password' ) );
		}

		public function test_the_alt_auth_filter_returns_the_user_as_today(): void {
			$user = $this->account( 7, 'editor' );
			$GLOBALS['__wp_filters']['vip_sso_allow_alt_auth_when_forced'][10][] = '__return_true';

			$this->assertSame( $user, $this->authenticate( 'editor', 'right-password' ) );
		}

		public function test_nothing_changes_when_sso_is_not_forced(): void {
			$user = $this->account( 7, 'editor' );
			unset( $GLOBALS['__wp_filters']['wpsimplesaml_force'] );

			$this->assertSame( $user, $this->authenticate( 'editor', 'right-password' ) );
			$this->assertSame( 'incorrect_password', $this->authenticate( 'editor', 'wrong' )->get_error_code() );
		}

		public function test_cookie_authentication_with_blank_credentials_is_left_alone(): void {
			$gate  = '\\' . self::GATE;
			$error = new WP_Error( 'empty_username', 'core message' );

			// Core's own result for blank fields comes through unchanged.
			$this->assertNull( $gate( null, '', '' ) );
			$this->assertSame( $error, $gate( $error, '', '' ) );
		}

		public function test_a_user_resolved_by_an_earlier_filter_is_refused_too(): void {
			$user = $this->account( 7, 'editor' );
			$gate = '\\' . self::GATE;

			// Core's check returns the user on a right password; the gate still refuses.
			$result = $gate( $user, 'editor', 'right-password' );

			$this->assertInstanceOf( WP_Error::class, $result );
			$this->assertSame( 'vip_sso_forced', $result->get_error_code() );
			$this->assertSame( $user, $gate( $user, 'editor', '' ) );
		}

		public function test_a_verified_support_account_on_a_proxied_request_still_signs_in(): void {
			$support                  = $this->support_account( 11 );
			$GLOBALS['__a8c_proxied'] = true;
			// What wp_signon() does first: the action registers the support restriction.
			allow_vip_support_login();

			$result = $this->authenticate( 'support11', 'right-password' );

			$this->assertSame( $support, $result );
		}

		public function test_an_ordinary_account_on_a_proxied_request_is_still_refused_by_the_support_gate(): void {
			$this->account( 8, 'editor' );
			$GLOBALS['__a8c_proxied'] = true;
			allow_vip_support_login();

			$result = $this->authenticate( 'editor', 'right-password' );

			$this->assertInstanceOf( WP_Error::class, $result );
			$this->assertSame( 'vip_sso_support_only', $result->get_error_code() );
		}

		public function test_a_direct_call_on_a_proxied_request_is_restricted_to_support_without_the_action(): void {
			$support = $this->support_account( 12 );
			$this->account( 8, 'editor' );
			$GLOBALS['__a8c_proxied'] = true;

			// No allow_vip_support_login() here: the caller never fired the action.
			$ordinary = $this->authenticate( 'editor', 'right-password' );

			$this->assertInstanceOf( WP_Error::class, $ordinary );
			$this->assertSame( 'vip_sso_support_only', $ordinary->get_error_code() );
			$this->assertSame( $support, $this->authenticate( 'support12', 'right-password' ) );
			// Run in place: no second copy is registered for the action to duplicate.
			$this->assertCount( 0, array_filter( $GLOBALS['__wp_filters']['authenticate'][100] ?? [], fn( $cb ) => self::SUPPORT === $cb ) );
		}

		public function test_a_proxied_request_with_support_access_off_is_refused(): void {
			$this->support_account( 13 );
			$GLOBALS['__a8c_proxied'] = true;
			putenv( 'VIP_SAML_ALLOW_VIP_SUPPORT=false' );

			$result = $this->authenticate( 'support13', 'right-password' );

			$this->assertInstanceOf( WP_Error::class, $result );
			$this->assertSame( 'vip_sso_forced', $result->get_error_code() );
		}

		public function test_a_site_forced_from_the_settings_screen_refuses_it_too(): void {
			unset( $GLOBALS['__wp_filters']['wpsimplesaml_force'] );
			$this->account( 7, 'editor' );
			$GLOBALS['__wp_options']['sso_enabled'] = 'force';
			vip_sso_test_force_chain();

			$result = $this->authenticate( 'editor', 'right-password' );

			$this->assertInstanceOf( WP_Error::class, $result );
			$this->assertSame( 'vip_sso_forced', $result->get_error_code() );
		}

		// --- verify 0.13.1 r2 V2-03: wp-login.php on a forced site, refused before the password check ---------

		/**
		 * wp_signon()'s order on a forced site with VIP_SAML_REJECT_UNSOLICITED on: the `wp_authenticate` action
		 * (kill switch at 1, VIP Support at 5, VIP's forced start at 9, upstream's redirect at 10), then core's
		 * wp_authenticate(): the `authenticate` filter with core's two password checks at 20 and the gate at 99.
		 */
		private function wire_wp_signon(): void {
			putenv( 'VIP_SAML_REJECT_UNSOLICITED=true' );
			$GLOBALS['__wp_removed_actions']   = [];
			$GLOBALS['__core_password_checks'] = [];
			$GLOBALS['__upstream_redirects']   = 0;

			$GLOBALS['__wp_filters']['wp_authenticate'] = [
				1  => [ 'WPVIP\\SSO\\Security\\block_sso_login_redirect_when_killed' ],
				5  => [ 'WPVIP\\SSO\\Support\\allow_vip_support_login' ],
				9  => [ 'WPVIP\\SSO\\Security\\start_bound_sign_in_from_forced_login' ],
				// Upstream's redirect, unless something unhooked it for the request (it exits in WordPress).
				10 => [ static function () {
					if ( false !== has_action( 'wp_authenticate', 'HumanMade\\SimpleSaml\\authenticate_with_sso' ) ) {
						++$GLOBALS['__upstream_redirects'];
					}
				} ],
			];
			$GLOBALS['__wp_filters']['authenticate'] = [
				20 => [ 'wp_authenticate_username_password', 'wp_authenticate_email_password' ],
				99 => [ self::GATE ],
			];
		}

		/** A wp-login.php POST: wp_signon() fires the action, then wp_authenticate() runs the filter on the trimmed password. */
		private function signon( string $login, string $password ) {
			$_POST = [ 'log' => $login, 'pwd' => $password ];
			do_action( 'wp_authenticate', $login, $password );

			if ( $GLOBALS['__upstream_redirects'] > 0 ) {
				return 'redirected';
			}

			return apply_filters( 'authenticate', null, $login, trim( $password ) );
		}

		/**
		 * The forced-site credential POST is refused at `authenticate` 1 and core's password check never runs: the same
		 * work for an account that exists (right or wrong password) as for one that does not, so no timing oracle and no
		 * hash per attempt. Same refusal, one audit line, nothing written. Red on c4f6c22: core's check ran on every POST.
		 */
		public function test_a_forced_credential_post_is_refused_before_core_checks_the_password(): void {
			$user = $this->account( 7, 'editor' );
			$results = [];

			foreach ( [ [ 'editor', 'right-password' ], [ 'editor', 'wrong-password' ], [ 'nobody', 'right-password' ], [ 'editor@customer.example', 'right-password' ] ] as [ $login, $password ] ) {
				$this->wire_wp_signon();
				$log = self::audit_log_of( function () use ( &$results, $login, $password ) {
					$results[] = $this->signon( $login, $password );
				} );

				$this->assertSame( [], $GLOBALS['__core_password_checks'], "$login: core's password check not reached" );
				$this->assertSame( 0, $GLOBALS['__upstream_redirects'], "$login: no redirect, no start" );
				$this->assertSame( 1, substr_count( $log, '"event":"password_auth_refused"' ), "$login: one audit line" );
				$this->assertStringNotContainsString( $password, $log );

				// The attempt put core's checks back when it ended, and took its own callbacks off.
				$this->assertSame( 20, has_filter( 'authenticate', 'wp_authenticate_username_password' ), "$login: core's check restored" );
				$this->assertSame( 20, has_filter( 'authenticate', 'wp_authenticate_email_password' ) );
				$this->assertFalse( has_filter( 'authenticate', 'WPVIP\\SSO\\Security\\refuse_forced_credentials_early' ) );
				$this->assertFalse( has_filter( 'authenticate', 'WPVIP\\SSO\\Security\\end_forced_credential_attempt' ) );
			}

			foreach ( $results as $result ) {
				$this->assertInstanceOf( WP_Error::class, $result );
				$this->assertSame( 'vip_sso_forced', $result->get_error_code() );
				$this->assertSame( 'This site requires single sign-on. Password sign-in is not available.', $result->get_error_message() );
			}
			$this->assertEquals( $results[0], $results[2], 'an existing and an unknown account get the identical refusal' );
		}

		/** Priority 1 means a filter between 1 and 99 already sees the refusal, and none after 99 can override it. */
		public function test_no_filter_after_the_gate_turns_the_refusal_into_a_sign_in(): void {
			$user = $this->account( 7, 'editor' );
			$this->wire_wp_signon();
			$seen = null;
			$GLOBALS['__wp_filters']['authenticate'][50][]  = static function ( $u ) use ( &$seen ) {
				$seen = $u;
				return $u;
			};
			$GLOBALS['__wp_filters']['authenticate'][150][] = static fn() => $user;

			$result = $this->signon( 'editor', 'right-password' );

			$this->assertInstanceOf( WP_Error::class, $seen );
			$this->assertSame( 'vip_sso_forced', $seen->get_error_code() );
			$this->assertInstanceOf( WP_Error::class, $result );
			$this->assertSame( 'vip_sso_forced', $result->get_error_code() );
		}

		/** A blank password is left to core, which answers "empty" without looking anyone up; the gate leaves it too. */
		public function test_a_blank_password_keeps_core_s_answer(): void {
			$this->account( 7, 'editor' );

			foreach ( [ '', '   ' ] as $blank ) {
				$this->wire_wp_signon();
				$this->signon( 'editor', $blank );

				$this->assertSame( 0, $GLOBALS['__upstream_redirects'], 'no start' );
				$this->assertFalse( has_filter( 'authenticate', 'WPVIP\\SSO\\Security\\refuse_forced_credentials_early' ), 'nothing added' );
				$this->assertSame( [ 'editor', 'editor' ], $GLOBALS['__core_password_checks'], 'core answers the blank field (both checks)' );
			}
		}

		/**
		 * Every exemption the gate at 99 honors still gets core's password check, exactly as before: the kill switch,
		 * `vip_sso_allow_alt_auth_when_forced`, a site that is not forced, the setting off (upstream's redirect as
		 * before), and VIP Support on a proxied request (support accounts in, others refused by the support gate).
		 */
		public function test_every_exemption_still_reaches_core_s_password_check(): void {
			$user    = $this->account( 7, 'editor' );
			$support = $this->support_account( 11 );
			$early   = 'WPVIP\\SSO\\Security\\refuse_forced_credentials_early';

			// Kill switch: upstream's redirect unhooked at 1, password sign-in works.
			$this->wire_wp_signon();
			putenv( 'VIP_SAML_KILL_SWITCH=true' );
			$this->assertSame( $user, $this->signon( 'editor', 'right-password' ), 'kill switch' );
			$this->assertSame( [ 'editor', 'editor' ], $GLOBALS['__core_password_checks'] );
			$this->assertFalse( has_filter( 'authenticate', $early ) );
			putenv( 'VIP_SAML_KILL_SWITCH' );

			// The alt-auth filter: the attempt is not refused (it starts a sign-in as before; with no IdP configured
			// here, upstream keeps the request), and on the direct path core's check decides.
			$this->wire_wp_signon();
			$GLOBALS['__wp_filters']['vip_sso_allow_alt_auth_when_forced'][10][] = '__return_true';
			$this->assertSame( 'redirected', $this->signon( 'editor', 'right-password' ), 'alt auth: the forced start as before' );
			$this->assertFalse( has_filter( 'authenticate', $early ) );
			$this->assertSame( $user, apply_filters( 'authenticate', null, 'editor', 'right-password' ), 'alt auth: core decides' );
			unset( $GLOBALS['__wp_filters']['vip_sso_allow_alt_auth_when_forced'] );

			// Not forced: upstream does nothing, core decides.
			$this->wire_wp_signon();
			unset( $GLOBALS['__wp_filters']['wpsimplesaml_force'] );
			$GLOBALS['__wp_filters']['wp_authenticate'][10] = [];
			$this->assertSame( $user, $this->signon( 'editor', 'right-password' ), 'not forced' );
			$this->assertFalse( has_filter( 'authenticate', $early ) );
			$GLOBALS['__wp_filters']['wpsimplesaml_force'][20][] = '__return_true';

			// Setting off: VIP stands down and upstream's redirect runs, as through 0.13.0.
			$this->wire_wp_signon();
			putenv( 'VIP_SAML_REJECT_UNSOLICITED' );
			$this->assertSame( 'redirected', $this->signon( 'editor', 'right-password' ), 'setting off' );
			$this->assertFalse( has_filter( 'authenticate', $early ) );

			// VIP Support on a proxied request: unhooked at 5, so VIP's start at 9 stands down; core's check runs and
			// the support gate at 100 decides.
			$GLOBALS['__a8c_proxied'] = true;
			$this->wire_wp_signon();
			$this->assertSame( $support, $this->signon( 'support11', 'right-password' ), 'VIP Support account' );
			$this->assertSame( [ 'support11', 'support11' ], $GLOBALS['__core_password_checks'] );
			$this->assertFalse( has_filter( 'authenticate', $early ) );

			$this->wire_wp_signon();
			$ordinary = $this->signon( 'editor', 'right-password' );
			$this->assertSame( 'vip_sso_support_only', $ordinary->get_error_code(), 'others refused by the support gate' );
			$this->assertFalse( has_filter( 'authenticate', $early ) );
		}

		public function test_the_gate_is_registered_after_core_s_password_check(): void {
			$source = (string) file_get_contents( dirname( __DIR__ ) . '/src/namespace.php' );

			$this->assertMatchesRegularExpression(
				"/add_filter\\(\\s*'authenticate',\\s*__NAMESPACE__ \\. '\\\\\\\\Security\\\\\\\\refuse_password_when_forced',\\s*99,\\s*3\\s*\\)/",
				$source
			);
		}
	}
}
