<?php
/**
 * VIP Dashboard environment variables.
 *
 * VIP reserves the VIP_ prefix, so no VIP_SAML_* setting could be created
 * as a Dashboard environment variable, and the platform exposes those
 * variables to PHP through vip_get_env_var(), not getenv(). Every setting
 * now also answers to a WPVIP_SSO_* name read that way; the VIP_SAML_*
 * constants and VIP_SSO_CONFIG are unchanged and take precedence.
 */

use PHPUnit\Framework\TestCase;

use function WPVIP\SSO\env;
use function WPVIP\SSO\env_bool;
use function WPVIP\SSO\env_json;
use function WPVIP\SSO\env_source;
use function WPVIP\SSO\env_var_name;
use function WPVIP\SSO\Security\force_sso;

class DashboardEnvVarTest extends TestCase {

	protected function tearDown(): void {
		$GLOBALS['__vip_env'] = [];
		foreach ( [ 'WPVIP_SSO_ROLE_ATTRIBUTE', 'VIP_SAML_ROLE_ATTRIBUTE' ] as $n ) {
			putenv( $n );
		}
	}

	public function test_every_setting_has_a_non_reserved_name(): void {
		$this->assertSame( 'WPVIP_SSO_KILL_SWITCH', env_var_name( 'VIP_SAML_KILL_SWITCH' ) );
		$this->assertSame( 'WPVIP_SSO_DASHBOARD_TOKEN', env_var_name( 'VIP_SAML_DASHBOARD_TOKEN' ) );
		$this->assertNull( env_var_name( 'VIP_SSO_CONFIG' ), 'the config array is a constant only' );

		foreach ( array_merge( [ 'VIP_SAML_KILL_SWITCH' ], array_keys( \WPVIP\SSO\config_key_map() ) ) as $name ) {
			$this->assertDoesNotMatchRegularExpression( '/^(WPCOM_|VIP_|IS_VIP_)/', env_var_name( $name ), "$name maps to a name VIP reserves" );
		}
	}

	public function test_a_dashboard_variable_supplies_the_setting(): void {
		$GLOBALS['__vip_env']['WPVIP_SSO_ROLE_ATTRIBUTE'] = 'memberOf';

		$this->assertSame( 'memberOf', env( 'VIP_SAML_ROLE_ATTRIBUTE' ) );
		$this->assertSame( 'WPVIP_SSO_ROLE_ATTRIBUTE', env_source( 'VIP_SAML_ROLE_ATTRIBUTE' ) );
	}

	public function test_the_kill_switch_can_be_flipped_from_the_dashboard(): void {
		$GLOBALS['__wp_options']['sso_enabled'] = 'force';

		try {
			$this->assertTrue( force_sso( true ), 'forced before' );

			$GLOBALS['__vip_env']['WPVIP_SSO_KILL_SWITCH'] = 'true';

			$this->assertTrue( env_bool( 'VIP_SAML_KILL_SWITCH' ) );
			$this->assertFalse( force_sso( true ), 'the kill switch wins over force' );
		} finally {
			unset( $GLOBALS['__wp_options']['sso_enabled'] );
		}
	}

	public function test_values_arrive_as_strings_and_are_converted(): void {
		$GLOBALS['__vip_env']['WPVIP_SSO_FORCE']    = 'false';
		$GLOBALS['__vip_env']['WPVIP_SSO_ROLE_MAP'] = '{"CMS-Editors":"editor"}';

		$this->assertFalse( env_bool( 'VIP_SAML_FORCE', true ) );
		$this->assertSame( [ 'CMS-Editors' => 'editor' ], env_json( 'VIP_SAML_ROLE_MAP' ) );
	}

	public function test_an_empty_variable_counts_as_not_set(): void {
		$GLOBALS['__vip_env']['WPVIP_SSO_ROLE_ATTRIBUTE'] = '';

		$this->assertNull( env( 'VIP_SAML_ROLE_ATTRIBUTE' ) );
		$this->assertNull( env_source( 'VIP_SAML_ROLE_ATTRIBUTE' ) );
	}

	public function test_off_vip_the_same_name_is_read_from_the_process_environment(): void {
		putenv( 'WPVIP_SSO_ROLE_ATTRIBUTE=groups-from-env' );

		$this->assertSame( 'groups-from-env', env( 'VIP_SAML_ROLE_ATTRIBUTE' ) );
	}

	public function test_the_old_server_variable_name_still_works_and_loses_to_the_new_one(): void {
		putenv( 'VIP_SAML_ROLE_ATTRIBUTE=legacy' );
		$this->assertSame( 'legacy', env( 'VIP_SAML_ROLE_ATTRIBUTE' ), 'hosts that set VIP_SAML_* keep working' );

		$GLOBALS['__vip_env']['WPVIP_SSO_ROLE_ATTRIBUTE'] = 'dashboard';
		$this->assertSame( 'dashboard', env( 'VIP_SAML_ROLE_ATTRIBUTE' ) );
	}
}
