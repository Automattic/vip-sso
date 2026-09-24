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
			unset( $GLOBALS['__wp_filters']['wpsimplesaml_force'], $GLOBALS['__wp_filters']['authenticate'] );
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
	}
}
