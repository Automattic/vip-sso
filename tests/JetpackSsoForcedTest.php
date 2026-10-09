<?php
/**
 * Jetpack's "Log in with WordPress.com" under forced SSO (security review
 * 2026-09-28). Jetpack SSO answers wp-login.php?action=jetpack-sso on
 * login_init and sets the auth cookie itself, never firing wp_authenticate,
 * so with the module on it signed users in without the IdP.
 */

use PHPUnit\Framework\TestCase;

use function WPVIP\SSO\Security\block_jetpack_sso_when_forced;
use function WPVIP\SSO\Security\jetpack_sso_refused;

require_once __DIR__ . '/shims/upstream-force-filter.php';

class JetpackSsoForcedTest extends TestCase {

	protected function setUp(): void {
		$GLOBALS['__wp_filters'] = [];
		$GLOBALS['action']       = 'jetpack-sso';
	}

	protected function tearDown(): void {
		$GLOBALS['__wp_filters'] = [];
		unset( $GLOBALS['action'], $GLOBALS['__wp_options']['sso_enabled'], $GLOBALS['__wp_options']['sso_debug'], $_COOKIE['sso_debug'] );
		putenv( 'VIP_SAML_KILL_SWITCH' );
		$GLOBALS['__a8c_proxied'] = false;
	}

	private function force(): void {
		$GLOBALS['__wp_filters']['wpsimplesaml_force'][20][] = '__return_true';
	}

	public function test_wordpress_com_sign_in_is_refused_while_forced(): void {
		$this->force();

		$this->expectException( RuntimeException::class );
		$this->expectExceptionCode( 403 );
		block_jetpack_sso_when_forced();
	}

	public function test_it_is_left_alone_when_sso_is_not_forced(): void {
		block_jetpack_sso_when_forced();
		$this->addToAssertionCount( 1 );
	}

	public function test_other_login_actions_are_untouched(): void {
		$this->force();
		$GLOBALS['action'] = 'login';

		block_jetpack_sso_when_forced();
		$this->addToAssertionCount( 1 );
	}

	public function test_the_alt_auth_opt_out_reopens_it(): void {
		$this->force();
		$GLOBALS['__wp_filters']['vip_sso_allow_alt_auth_when_forced'][10][] = '__return_true';

		block_jetpack_sso_when_forced();
		$this->addToAssertionCount( 1 );
	}

	public function test_wordpress_com_sign_in_is_refused_on_a_proxied_request_to_a_site_forced_from_the_settings_screen(): void {
		$GLOBALS['__wp_options']['sso_enabled'] = 'force';
		$GLOBALS['__a8c_proxied']               = true;
		vip_sso_test_force_chain();

		$this->expectException( RuntimeException::class );
		$this->expectExceptionCode( 403 );
		block_jetpack_sso_when_forced();
	}

	public function test_wordpress_com_sign_in_is_refused_with_the_debug_cookie_on_a_site_forced_from_the_settings_screen(): void {
		$GLOBALS['__wp_options']['sso_enabled'] = 'force';
		$GLOBALS['__wp_options']['sso_debug']   = 1;
		$_COOKIE['sso_debug']                   = 'force';
		vip_sso_test_force_chain();

		$this->expectException( RuntimeException::class );
		$this->expectExceptionCode( 403 );
		block_jetpack_sso_when_forced();
	}

	public function test_wordpress_com_sign_in_is_refused_on_a_proxied_request_when_a_site_filter_forces_at_priority_10(): void {
		$GLOBALS['__a8c_proxied'] = true;
		vip_sso_test_force_chain( [ 10 => [ '__return_true' ] ] );

		$this->expectException( RuntimeException::class );
		$this->expectExceptionCode( 403 );
		block_jetpack_sso_when_forced();
	}

	public function test_wordpress_com_sign_in_is_refused_when_a_site_filter_forces_and_upstream_says_not_forced(): void {
		$GLOBALS['__wp_options']['sso_enabled'] = '';
		vip_sso_test_force_chain( [ 15 => [ '__return_true' ] ] );

		$this->assertFalse( vip_sso_test_upstream_force_filter(), 'sanity: upstream alone does not force' );

		$this->expectException( RuntimeException::class );
		$this->expectExceptionCode( 403 );
		block_jetpack_sso_when_forced();
	}

	public function test_a_proxied_request_to_a_site_that_is_not_forced_is_left_alone(): void {
		$GLOBALS['__a8c_proxied'] = true;
		vip_sso_test_force_chain();

		block_jetpack_sso_when_forced();
		$this->addToAssertionCount( 1 );
	}

	// --- The opt-in filter (PA-vip-sso-029) ----------------------------------

	public function test_the_opt_in_filter_refuses_it_on_a_site_that_is_not_forced(): void {
		$GLOBALS['__wp_filters']['vip_sso_refuse_jetpack_sso'][10][] = '__return_true';

		$this->assertTrue( jetpack_sso_refused() );

		$this->expectException( RuntimeException::class );
		$this->expectExceptionCode( 403 );
		block_jetpack_sso_when_forced();
	}

	public function test_it_is_not_refused_by_default_when_sso_is_not_forced(): void {
		$this->assertFalse( jetpack_sso_refused() );
	}

	public function test_the_opt_in_filter_does_not_outlive_the_kill_switch(): void {
		$GLOBALS['__wp_filters']['vip_sso_refuse_jetpack_sso'][10][] = '__return_true';
		putenv( 'VIP_SAML_KILL_SWITCH=true' );

		$this->assertFalse( jetpack_sso_refused() );

		block_jetpack_sso_when_forced();
		$this->addToAssertionCount( 1 );
	}

	public function test_the_explicit_opt_in_wins_over_reopened_alternative_sign_in(): void {
		$this->force();
		$GLOBALS['__wp_filters']['vip_sso_allow_alt_auth_when_forced'][10][] = '__return_true';
		$this->assertFalse( jetpack_sso_refused(), 'reopened for forced SSO' );

		$GLOBALS['__wp_filters']['vip_sso_refuse_jetpack_sso'][10][] = '__return_true';
		$this->assertTrue( jetpack_sso_refused(), 'the explicit opt-in wins' );
	}
}
