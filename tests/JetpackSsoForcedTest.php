<?php
/**
 * Jetpack's "Log in with WordPress.com" under forced SSO (security review
 * 2026-09-28). Jetpack SSO answers wp-login.php?action=jetpack-sso on
 * login_init and sets the auth cookie itself, never firing wp_authenticate,
 * so with the module on it signed users in without the IdP.
 */

use PHPUnit\Framework\TestCase;

use function WPVIP\SSO\Security\block_jetpack_sso_when_forced;

class JetpackSsoForcedTest extends TestCase {

	protected function setUp(): void {
		$GLOBALS['__wp_filters'] = [];
		$GLOBALS['action']       = 'jetpack-sso';
	}

	protected function tearDown(): void {
		$GLOBALS['__wp_filters'] = [];
		unset( $GLOBALS['action'] );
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
}
