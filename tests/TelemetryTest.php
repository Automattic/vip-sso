<?php

use PHPUnit\Framework\TestCase;

use function WPVIP\SimpleSaml\Telemetry\track_login;
use function WPVIP\SimpleSaml\Telemetry\track_user_provisioned;

class TelemetryTest extends TestCase {

	protected function setUp(): void {
		$GLOBALS['__telemetry_events']   = [];
		$GLOBALS['__wp_current_user_id'] = 0;
		$GLOBALS['__wp_filters']         = [];
		add_filter( 'wpsimplesaml_config', function () {
			return [ 'sp' => [ 'entityId' => 'x' ] ];
		} );
	}

	protected function tearDown(): void {
		$GLOBALS['__wp_current_user_id'] = 0;
		$GLOBALS['__wp_filters']         = [];
	}

	public function test_login_is_recorded_as_the_signing_in_user_then_context_is_restored(): void {
		track_login( 'cookie', 0, 0, 42 );

		$this->assertCount( 1, $GLOBALS['__telemetry_events'] );
		$this->assertSame( 'login', $GLOBALS['__telemetry_events'][0]['event'] );
		$this->assertSame( 42, $GLOBALS['__telemetry_events'][0]['user_id'], 'Tracks needs a current user to derive identity' );
		$this->assertSame( 0, get_current_user_id(), 'the sign-on request is left as it was' );
	}

	public function test_provisioning_is_recorded_as_the_new_user(): void {
		$user = new WP_User( 7, 'new@example.com' );
		track_user_provisioned( $user, [ 'groups' => [ 'CMS-Editors' ] ] );

		$this->assertSame( 7, $GLOBALS['__telemetry_events'][0]['user_id'] );
		$this->assertSame( [ 'multisite' => false ], $GLOBALS['__telemetry_events'][0]['props'], 'no attributes, no PII' );
	}

	public function test_a_cookie_refresh_records_nothing(): void {
		$GLOBALS['__wp_current_user_id'] = 42;
		track_login( 'cookie', 0, 0, 42 );

		$this->assertSame( [], $GLOBALS['__telemetry_events'] );
	}
}
