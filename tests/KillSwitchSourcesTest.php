<?php

use PHPUnit\Framework\TestCase;

use function WPVIP\SSO\kill_switch_on;
use function WPVIP\SSO\kill_switch_sources;

/**
 * PA-vip-sso-096 (ASR-01): the kill switch is on when any source turns it on
 * (the VIP_SAML_KILL_SWITCH constant, the WPVIP_SSO_KILL_SWITCH Dashboard
 * variable, a plain VIP_SAML_KILL_SWITCH environment variable), like the
 * one-way rule for VIP_SAML_FORCE. A constant cannot be undefined, so each
 * constant case runs in its own process.
 */
class KillSwitchSourcesTest extends TestCase {

	protected function setUp(): void {
		$this->clear();
	}

	protected function tearDown(): void {
		$this->clear();
	}

	private function clear(): void {
		putenv( 'VIP_SAML_KILL_SWITCH' );
		putenv( 'WPVIP_SSO_KILL_SWITCH' );
		unset( $_ENV['VIP_SAML_KILL_SWITCH'], $_ENV['WPVIP_SSO_KILL_SWITCH'] );
	}

	public function test_both_unset_is_off(): void {
		$this->assertFalse( kill_switch_on() );
		$this->assertSame( [], kill_switch_sources() );
	}

	public function test_the_dashboard_variable_alone_turns_it_on_and_is_named(): void {
		putenv( 'WPVIP_SSO_KILL_SWITCH=true' );

		$this->assertTrue( kill_switch_on() );
		$this->assertSame( [ 'WPVIP_SSO_KILL_SWITCH' ], kill_switch_sources() );
	}

	public function test_a_plain_environment_variable_alone_turns_it_on(): void {
		putenv( 'VIP_SAML_KILL_SWITCH=1' );

		$this->assertTrue( kill_switch_on() );
		$this->assertSame( [ 'VIP_SAML_KILL_SWITCH' ], kill_switch_sources() );
	}

	/**
	 * @dataProvider off_values
	 */
	public function test_a_variable_that_is_not_a_true_value_is_off( string $value ): void {
		putenv( 'WPVIP_SSO_KILL_SWITCH=' . $value );

		$this->assertFalse( kill_switch_on() );
	}

	public function off_values(): array {
		return [ 'false' => [ 'false' ], '0' => [ '0' ], 'empty' => [ '' ], 'no' => [ 'no' ], 'junk' => [ 'maybe' ] ];
	}

	/**
	 * @dataProvider on_values
	 */
	public function test_every_true_spelling_turns_it_on( string $value ): void {
		putenv( 'WPVIP_SSO_KILL_SWITCH=' . $value );

		$this->assertTrue( kill_switch_on() );
	}

	public function on_values(): array {
		return [ [ 'true' ], [ '1' ], [ 'yes' ], [ 'on' ], [ ' TRUE ' ] ];
	}

	/**
	 * Probe 02: a constant defined false no longer shadows the Dashboard variable.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_a_false_constant_does_not_shadow_the_dashboard_variable(): void {
		define( 'VIP_SAML_KILL_SWITCH', false );
		putenv( 'WPVIP_SSO_KILL_SWITCH=true' );

		$this->assertTrue( kill_switch_on() );
		$this->assertSame( [ 'WPVIP_SSO_KILL_SWITCH' ], kill_switch_sources() );
	}

	/**
	 * A legacy vip-config.php bridge defines the constant as ''.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_an_empty_constant_does_not_shadow_the_dashboard_variable(): void {
		define( 'VIP_SAML_KILL_SWITCH', '' );
		putenv( 'WPVIP_SSO_KILL_SWITCH=true' );

		$this->assertTrue( kill_switch_on() );
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_a_true_constant_wins_over_a_false_variable_and_is_named(): void {
		define( 'VIP_SAML_KILL_SWITCH', true );
		putenv( 'WPVIP_SSO_KILL_SWITCH=false' );

		$this->assertTrue( kill_switch_on() );
		$this->assertSame( [ 'VIP_SAML_KILL_SWITCH' ], kill_switch_sources() );
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_both_sources_on_name_both(): void {
		define( 'VIP_SAML_KILL_SWITCH', 'true' );
		putenv( 'WPVIP_SSO_KILL_SWITCH=1' );

		$this->assertSame( [ 'VIP_SAML_KILL_SWITCH', 'WPVIP_SSO_KILL_SWITCH' ], kill_switch_sources() );
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_a_false_constant_with_no_variable_is_off(): void {
		define( 'VIP_SAML_KILL_SWITCH', false );

		$this->assertFalse( kill_switch_on() );
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_vip_sso_config_is_never_a_source(): void {
		define( 'VIP_SSO_CONFIG', [ 'kill_switch' => true ] );

		$this->assertFalse( kill_switch_on() );
	}

	/** Every consumer reads kill_switch_on(); none reads env_bool() of the name. */
	public function test_no_consumer_reads_the_switch_through_env_bool(): void {
		foreach ( glob( dirname( __DIR__ ) . '/src/*.php' ) as $file ) {
			$this->assertStringNotContainsString( "env_bool( 'VIP_SAML_KILL_SWITCH' )", (string) file_get_contents( $file ), basename( $file ) );
		}
	}

	/** Preflight reports which source turned it on. */
	public function test_preflight_names_the_source(): void {
		putenv( 'WPVIP_SSO_KILL_SWITCH=true' );
		$report = \WPVIP\SSO\Preflight\run();
		$row    = array_values( array_filter( $report['checks'], static fn( $c ) => 'kill_switch' === $c['id'] ) )[0];

		$this->assertSame( 'fail', $row['status'] );
		$this->assertSame( 'WPVIP_SSO_KILL_SWITCH', $row['detail']['source'] ?? null );
	}
}
