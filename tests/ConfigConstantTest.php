<?php

use PHPUnit\Framework\TestCase;

use function WPVIP\SimpleSaml\env;

/**
 * VIP_SIMPLE_SAML_CONFIG precedence. Constants cannot be undefined, so this
 * runs in its own process rather than leaking a defined config array into
 * every other test.
 */
class ConfigConstantTest extends TestCase {

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_delivered_values_win_but_empty_values_fall_through(): void {
		define( 'VIP_SIMPLE_SAML_CONFIG', [
			'nameid_format' => 'urn:from-config',
			'sp_entity_id'  => '',
			'force'         => null,
		] );
		putenv( 'VIP_SAML_SP_ENTITY_ID=https://from-env.example.com/' );
		putenv( 'VIP_SAML_NAMEID_FORMAT=urn:from-env' );

		$this->assertSame( 'urn:from-config', env( 'VIP_SAML_NAMEID_FORMAT' ), 'delivered value beats env' );
		$this->assertSame( 'https://from-env.example.com/', env( 'VIP_SAML_SP_ENTITY_ID' ), "'' is not delivered; env wins" );
		$this->assertNull( env( 'VIP_SAML_FORCE' ), 'null is not delivered and nothing else is set' );
		$this->assertNull( env( 'VIP_SAML_KILL_SWITCH' ), 'kill switch is never read from the config array' );
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_non_array_config_is_ignored(): void {
		define( 'VIP_SIMPLE_SAML_CONFIG', 'garbage' );
		putenv( 'VIP_SAML_NAMEID_FORMAT=urn:from-env' );

		$this->assertSame( 'urn:from-env', env( 'VIP_SAML_NAMEID_FORMAT' ) );
	}
}
