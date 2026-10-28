<?php

use PHPUnit\Framework\TestCase;

use function WPVIP\SSO\Preflight\force_source;

/**
 * PA-vip-sso-112: the force_sso preflight check names the source that set
 * forced SSO. A constant and VIP_SSO_CONFIG cannot be undefined, so each runs
 * in its own process.
 */
class ForceSourceTest extends TestCase {

	protected function setUp(): void {
		putenv( 'VIP_SAML_FORCE' );
		putenv( 'WPVIP_SSO_FORCE' );

		$GLOBALS['__wp_options']  = [];
		$GLOBALS['__wp_filters']  = [];
		$GLOBALS['__vip_env']     = [];
		unset( $GLOBALS['wp_filter'] );
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_a_constant_is_named_as_a_constant(): void {
		define( 'VIP_SAML_FORCE', true );

		$this->assertSame( 'constant VIP_SAML_FORCE', force_source() );
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_vip_sso_config_wins_over_a_constant(): void {
		define( 'VIP_SSO_CONFIG', [ 'force' => true ] );
		define( 'VIP_SAML_FORCE', true );

		$this->assertSame( 'VIP_SSO_CONFIG[force]', force_source() );
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_nothing_set_is_the_settings_screen(): void {
		$this->assertSame( 'settings screen', force_source() );
	}
}
