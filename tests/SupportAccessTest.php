<?php

namespace {
	// The platform's proxy helper (vip-helpers/vip-utils.php), test-controlled.
	if ( ! function_exists( 'is_proxied_request' ) ) {
		function is_proxied_request() {
			return ! empty( $GLOBALS['__a8c_proxied'] );
		}
	}
}

namespace Automattic\VIP\Support_User {
	// The platform's vip-support mu-plugin, reduced to the three checks used.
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
	use function WPVIP\SSO\Support\only_vip_support;
	use function WPVIP\SSO\Support\refuse_saml_into_support_account;
	use function WPVIP\SSO\Support\is_enabled;

	require_once __DIR__ . '/shims/upstream-force-filter.php';

	class SupportAccessTest extends TestCase {

		private const UPSTREAM = 'HumanMade\\SimpleSaml\\authenticate_with_sso';

		protected function setUp(): void {
			$GLOBALS['__wp_filters']['wpsimplesaml_force'][20][] = '__return_true';
		}

		protected function tearDown(): void {
			foreach ( [ 'VIP_SAML_ALLOW_VIP_SUPPORT', 'VIP_SAML_KILL_SWITCH' ] as $name ) {
				putenv( $name );
				unset( $_ENV[ $name ] );
			}
			unset( $GLOBALS['__wp_filters']['wpsimplesaml_force'], $GLOBALS['__wp_filters']['authenticate'], $_COOKIE['sso_debug'] );
			$GLOBALS['__a8c_proxied']        = false;
			$GLOBALS['__support_active']     = [];
			$GLOBALS['__support_verified']   = [];
			$GLOBALS['__wp_user_meta']       = [];
			$GLOBALS['__wp_users']           = [];
			$GLOBALS['__wp_options']         = [];
			$GLOBALS['__wp_removed_actions'] = [];
		}

		private function support_user( $id ): WP_User {
			$user             = new WP_User( $id, "vip-support+u{$id}@automattic.com" );
			$user->user_login = "support{$id}";
			$GLOBALS['__wp_user_meta'][ $id ]['_vip_support_user'] = time();
			$GLOBALS['__support_active'][]   = $id;
			$GLOBALS['__support_verified'][] = $id;
			return $user;
		}

		private function unhooked_upstream(): bool {
			foreach ( $GLOBALS['__wp_removed_actions'] as $removed ) {
				if ( 'wp_authenticate' === $removed[0] && self::UPSTREAM === $removed[1] ) {
					return true;
				}
			}
			return false;
		}

		public function test_enabled_by_default(): void {
			$this->assertTrue( is_enabled() );
		}

		public function test_settings_checkbox_turns_it_off(): void {
			$GLOBALS['__wp_options'][ \WPVIP\SSO\OPTION_NAME ] = [ 'allow_vip_support' => false ];
			$this->assertFalse( is_enabled() );
		}

		public function test_env_overrides_the_checkbox(): void {
			$GLOBALS['__wp_options'][ \WPVIP\SSO\OPTION_NAME ] = [ 'allow_vip_support' => true ];
			putenv( 'VIP_SAML_ALLOW_VIP_SUPPORT=false' );
			$this->assertFalse( is_enabled() );
		}

		public function test_proxied_request_under_forced_sso_skips_the_idp_redirect(): void {
			$GLOBALS['__a8c_proxied'] = true;
			allow_vip_support_login();

			$this->assertTrue( $this->unhooked_upstream() );
			$this->assertContains( 'WPVIP\\SSO\\Support\\only_vip_support', $GLOBALS['__wp_filters']['authenticate'][100] ?? [] );
		}

		public function test_unproxied_request_still_goes_to_the_idp(): void {
			allow_vip_support_login();
			$this->assertFalse( $this->unhooked_upstream() );
		}

		public function test_disabled_setting_sends_even_proxied_requests_to_the_idp(): void {
			$GLOBALS['__a8c_proxied'] = true;
			$GLOBALS['__wp_options'][ \WPVIP\SSO\OPTION_NAME ] = [ 'allow_vip_support' => false ];
			allow_vip_support_login();
			$this->assertFalse( $this->unhooked_upstream() );
		}

		public function test_nothing_changes_when_sso_is_not_forced(): void {
			$GLOBALS['__a8c_proxied'] = true;
			unset( $GLOBALS['__wp_filters']['wpsimplesaml_force'] );
			allow_vip_support_login();
			$this->assertFalse( $this->unhooked_upstream() );
		}

		public function test_kill_switch_leaves_login_alone(): void {
			$GLOBALS['__a8c_proxied'] = true;
			putenv( 'VIP_SAML_KILL_SWITCH=true' );
			allow_vip_support_login();
			$this->assertFalse( $this->unhooked_upstream() );
		}

		public function test_active_verified_support_user_is_let_in(): void {
			$user = $this->support_user( 7 );
			$this->assertSame( $user, only_vip_support( $user ) );
		}

		public function test_ordinary_account_with_correct_password_is_refused(): void {
			$user             = new WP_User( 8, 'editor@customer.example' );
			$user->user_login = 'editor';
			$result           = only_vip_support( $user );

			$this->assertInstanceOf( WP_Error::class, $result );
			$this->assertSame( 'vip_sso_support_only', $result->get_error_code() );
		}

		public function test_inactive_support_account_is_refused(): void {
			$user                        = $this->support_user( 9 );
			$GLOBALS['__support_active'] = [];
			$this->assertInstanceOf( WP_Error::class, only_vip_support( $user ) );
		}

		public function test_unverified_support_account_is_refused(): void {
			$user                          = $this->support_user( 10 );
			$GLOBALS['__support_verified'] = [];
			$this->assertInstanceOf( WP_Error::class, only_vip_support( $user ) );
		}

		public function test_failed_password_errors_pass_through(): void {
			$error = new WP_Error( 'incorrect_password', 'nope' );
			$this->assertSame( $error, only_vip_support( $error ) );
			$this->assertNull( only_vip_support( null ) );
		}

		public function test_saml_assertion_for_a_support_email_is_refused(): void {
			$user = $this->support_user( 11 );
			$GLOBALS['__wp_users'][ $user->user_email ] = $user;

			$this->expectException( RuntimeException::class );
			$this->expectExceptionCode( 403 );
			refuse_saml_into_support_account( null, $user->user_email );
		}

		public function test_saml_into_an_inactive_support_account_is_refused_too(): void {
			$user                        = $this->support_user( 12 );
			$GLOBALS['__support_active'] = [];

			$this->expectException( RuntimeException::class );
			refuse_saml_into_support_account( $user, $user->user_email );
		}

		public function test_saml_for_an_ordinary_account_passes_through(): void {
			$user = new WP_User( 13, 'person@customer.example' );
			$GLOBALS['__wp_users'][ $user->user_email ] = $user;

			$this->assertNull( refuse_saml_into_support_account( null, $user->user_email ) );
			$this->assertSame( $user, refuse_saml_into_support_account( $user, $user->user_email ) );
		}

		// --- a site forced from the settings screen (PA-vip-sso-024) -------

		/** A password account that is not VIP Support, findable by login and email. */
		private function ordinary_user( $id, $login ): WP_User {
			$user             = new WP_User( $id, "{$login}@customer.example" );
			$user->user_login = $login;
			$GLOBALS['__wp_users'][ $user->user_email ] = $user;
			return $user;
		}

		/** Upstream's callback at 10, VIP SSO's at 20, and the Force Redirect status saved. */
		private function ui_forced(): void {
			$GLOBALS['__wp_options']['sso_enabled'] = 'force';
			vip_sso_test_force_chain();
		}

		/** @return array{0: mixed, 1: array} Result of $fn and the audit lines it wrote. */
		private function with_audit( callable $fn ): array {
			$file     = (string) tempnam( sys_get_temp_dir(), 'vip-sso-support' );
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

		public function test_a_proxied_request_to_a_site_forced_from_the_settings_screen_gets_the_support_gate(): void {
			$this->ui_forced();
			$GLOBALS['__a8c_proxied'] = true;
			allow_vip_support_login();

			$this->assertTrue( $this->unhooked_upstream(), 'the IdP redirect is stepped aside for the support gate' );
			$this->assertContains( 'WPVIP\\SSO\\Support\\only_vip_support', $GLOBALS['__wp_filters']['authenticate'][100] ?? [] );
		}

		public function test_support_access_off_sends_every_proxied_login_to_the_idp_on_a_site_forced_from_the_settings_screen(): void {
			$this->ui_forced();
			$GLOBALS['__a8c_proxied']                           = true;
			$GLOBALS['__wp_options'][ \WPVIP\SSO\OPTION_NAME ] = [ 'allow_vip_support' => false ];
			allow_vip_support_login();

			$this->assertTrue( (bool) apply_filters( 'wpsimplesaml_force', false ), 'forced, so upstream redirects' );
			$this->assertFalse( $this->unhooked_upstream(), 'the IdP redirect stays for every account' );
			$this->assertArrayNotHasKey( 100, $GLOBALS['__wp_filters']['authenticate'] ?? [], 'no password gate either' );
		}

		public function test_the_debug_cookie_does_not_open_a_password_path_on_a_site_forced_from_the_settings_screen(): void {
			$this->ui_forced();
			$GLOBALS['__wp_options']['sso_debug'] = 1;
			$_COOKIE['sso_debug']                 = 'force';
			allow_vip_support_login();

			$this->assertTrue( (bool) apply_filters( 'wpsimplesaml_force', false ) );
			$this->assertFalse( $this->unhooked_upstream(), 'not proxied: the IdP redirect stays' );
		}

		public function test_a_site_filter_that_forces_at_priority_10_gets_the_support_gate_on_a_proxied_request(): void {
			$GLOBALS['__wp_options']['sso_enabled'] = '';
			$GLOBALS['__a8c_proxied']               = true;
			vip_sso_test_force_chain( [ 10 => [ '__return_true' ] ] );
			allow_vip_support_login();

			$this->assertTrue( (bool) apply_filters( 'wpsimplesaml_force', false ), 'the site filter keeps the site forced' );
			$this->assertTrue( $this->unhooked_upstream(), 'the IdP redirect is stepped aside for the support gate' );
			$this->assertContains( 'WPVIP\\SSO\\Support\\only_vip_support', $GLOBALS['__wp_filters']['authenticate'][100] ?? [] );
		}

		public function test_an_incoming_true_forces_a_site_that_is_not_forced_from_the_settings_screen(): void {
			$GLOBALS['__wp_options']['sso_enabled'] = 'link';
			$GLOBALS['__wp_options']['sso_debug']   = 1;
			$_COOKIE['sso_debug']                   = 'not-force';
			vip_sso_test_force_chain();
			allow_vip_support_login();

			$this->assertTrue( (bool) apply_filters( 'wpsimplesaml_force', false ) );
			$this->assertFalse( $this->unhooked_upstream(), 'not proxied: the IdP redirect stays' );
		}

		public function test_a_request_that_is_not_proxied_behaves_as_before(): void {
			$this->ui_forced();
			allow_vip_support_login();

			$this->assertFalse( $this->unhooked_upstream() );
		}

		public function test_the_password_gate_is_attached_with_the_username_and_password_arguments(): void {
			$source = (string) file_get_contents( dirname( __DIR__ ) . '/src/support.php' );

			$this->assertStringContainsString( "__NAMESPACE__ . '\\\\only_vip_support', 100, 3 )", $source );
		}

		public function test_every_refused_password_attempt_gets_the_same_error(): void {
			$ordinary = $this->ordinary_user( 21, 'editor21' );
			$wrong    = new WP_Error( 'incorrect_password', 'core: wrong password' );

			[ $cases ] = $this->with_audit( fn() => [
				'right password'   => only_vip_support( $ordinary, 'editor21', 'right' ),
				'wrong password'   => only_vip_support( $wrong, 'editor21', 'wrong' ),
				'wrong, by email'  => only_vip_support( $wrong, 'editor21@customer.example', 'wrong' ),
				'no such username' => only_vip_support( new WP_Error( 'invalid_username', 'core: unknown user' ), 'nobody-here', 'whatever' ),
				'no such email'    => only_vip_support( new WP_Error( 'invalid_email', 'core: unknown email' ), 'nobody@here.example', 'whatever' ),
			] );

			foreach ( $cases as $label => $result ) {
				$this->assertInstanceOf( WP_Error::class, $result, $label );
				$this->assertSame( 'vip_sso_support_only', $result->get_error_code(), $label );
				$this->assertEquals( $cases['right password'], $result, "{$label}: same error in every field" );
			}
		}

		public function test_a_support_account_with_a_wrong_password_keeps_the_core_error(): void {
			$support = $this->support_user( 22 );
			$GLOBALS['__wp_users'][ $support->user_email ] = $support;
			$error = new WP_Error( 'incorrect_password', 'core: wrong password' );

			$this->assertSame( $error, only_vip_support( $error, 'support22', 'wrong' ) );
			$this->assertSame( $error, only_vip_support( $error, $support->user_email, 'wrong' ), 'signing in by email' );
		}

		public function test_an_inactive_support_account_with_a_wrong_password_gets_the_shared_error(): void {
			$support                     = $this->support_user( 23 );
			$GLOBALS['__wp_users'][ $support->user_email ] = $support;
			$GLOBALS['__support_active'] = [];
			$error                       = new WP_Error( 'incorrect_password', 'core: wrong password' );

			[ $result ] = $this->with_audit( fn() => only_vip_support( $error, 'support23', 'wrong' ) );

			$this->assertSame( 'vip_sso_support_only', $result->get_error_code() );
		}

		public function test_blank_fields_keep_the_core_messages(): void {
			$this->ordinary_user( 24, 'editor24' );
			$error = new WP_Error( 'empty_password', 'core: blank' );

			$this->assertSame( $error, only_vip_support( $error, 'editor24', '' ) );
			$this->assertSame( $error, only_vip_support( $error, '', 'x' ) );
			$this->assertNull( only_vip_support( null, 'editor24', 'x' ) );
		}

		public function test_the_audit_lines_name_the_account_the_database_holds_and_never_echo_input(): void {
			$ordinary = $this->ordinary_user( 25, 'editor25' );
			$wrong    = new WP_Error( 'incorrect_password', 'core: wrong password' );
			$unknown  = new WP_Error( 'invalid_username', 'core: unknown user' );

			[ , $lines ] = $this->with_audit( function () use ( $ordinary, $wrong, $unknown ) {
				only_vip_support( $ordinary, 'editor25', 'typed-password-literal' );
				only_vip_support( $wrong, 'editor25', 'typed-password-literal' );
				only_vip_support( $unknown, 'typed-name-literal', 'typed-password-literal' );
			} );

			$this->assertSame(
				[
					[ 'event' => 'vip_support_login_refused', 'user_id' => 25 ],
					[ 'event' => 'vip_support_login_refused', 'user_id' => 25 ],
					[ 'event' => 'vip_support_login_refused', 'user_id' => 0 ],
				],
				$lines
			);
			foreach ( $lines as $line ) {
				$this->assertArrayNotHasKey( 'user_login', $line, 'the refused line never carries a login' );
			}
			$this->assertStringNotContainsString( 'editor25', (string) wp_json_encode( $lines ) );
			$this->assertStringNotContainsString( 'typed-', (string) wp_json_encode( $lines ) );
		}

		public function test_a_support_sign_in_is_still_logged_as_before(): void {
			$user = $this->support_user( 26 );

			[ $result, $lines ] = $this->with_audit( fn() => only_vip_support( $user, 'support26', 'right' ) );

			$this->assertSame( $user, $result );
			$this->assertSame( [ [ 'event' => 'vip_support_login', 'user_id' => 26, 'user_login' => 'support26' ] ], $lines );
		}
	}
}
