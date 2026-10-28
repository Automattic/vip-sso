<?php
/**
 * Four more settings a `vip_simple_saml_config_source` value may only move in
 * the safe direction (PA-vip-sso-104, human review item 6).
 *
 * VIP_SAML_SIGN_REQUESTS, VIP_SAML_WANT_MESSAGES_SIGNED and
 * VIP_SAML_WANT_ASSERTIONS_ENCRYPTED: on only. VIP_SAML_ALLOW_VIP_SUPPORT:
 * off only. PA-vip-sso-120 adds VIP_SAML_REQUIRE_AES_GCM: on only. A refused value is ignored, the next source applies, and one
 * `config_value_refused` line is written (name and source, never the value).
 */

use PHPUnit\Framework\TestCase;

use function WPVIP\SSO\env;
use function WPVIP\SSO\env_bool;
use function WPVIP\SSO\refuses_source_value;
use function WPVIP\SSO\Preflight\check_config_sources;
use function WPVIP\SSO\Support\is_enabled;

use const WPVIP\SSO\ONE_WAY_SOURCE_SETTINGS;

class OneWaySourceSettingsTest extends TestCase {

	// Config\log_once() keeps a per-process "already logged" set, so each
	// setting name's audit line is asserted in exactly one test.

	private const NAMES = [
		'VIP_SAML_SIGN_REQUESTS',
		'VIP_SAML_WANT_MESSAGES_SIGNED',
		'VIP_SAML_WANT_ASSERTIONS_ENCRYPTED',
		'VIP_SAML_ALLOW_VIP_SUPPORT',
		'VIP_SAML_REQUIRE_AES_GCM',
	];

	private string $log_file = '';

	protected function setUp(): void {
		$GLOBALS['__wp_filters'] = [];
		$GLOBALS['__wp_options'] = [];
		$this->clear_env();
	}

	protected function tearDown(): void {
		$GLOBALS['__wp_filters'] = [];
		$this->clear_env();
	}

	private function clear_env(): void {
		foreach ( self::NAMES as $name ) {
			putenv( $name );
			putenv( 'WPVIP_SSO_' . substr( $name, 9 ) );
		}
	}

	private function source( array $values ): void {
		add_filter(
			'vip_simple_saml_config_source',
			fn( $value, $name ) => array_key_exists( $name, $values ) ? $values[ $name ] : $value,
			10,
			2
		);
	}

	private function capture_log(): void {
		$this->log_file = (string) tempnam( sys_get_temp_dir(), 'vipsso104' );
		ini_set( 'error_log', $this->log_file );
	}

	private function log_text(): string {
		return (string) file_get_contents( $this->log_file );
	}

	public function test_the_names_are_on_the_one_way_list(): void {
		foreach ( self::NAMES as $name ) {
			$this->assertContains( $name, ONE_WAY_SOURCE_SETTINGS );
		}
	}

	public static function lowering_values(): array {
		return [
			'sign requests false'          => [ 'VIP_SAML_SIGN_REQUESTS', false ],
			'sign requests string off'     => [ 'VIP_SAML_SIGN_REQUESTS', 'off' ],
			'messages signed false'        => [ 'VIP_SAML_WANT_MESSAGES_SIGNED', false ],
			'messages signed string 0'     => [ 'VIP_SAML_WANT_MESSAGES_SIGNED', '0' ],
			'assertions encrypted no'      => [ 'VIP_SAML_WANT_ASSERTIONS_ENCRYPTED', 'no' ],
			'assertions encrypted typo'    => [ 'VIP_SAML_WANT_ASSERTIONS_ENCRYPTED', 'flase' ],
			'assertions encrypted array'   => [ 'VIP_SAML_WANT_ASSERTIONS_ENCRYPTED', [ 'true' ] ],
			'aes gcm false'                => [ 'VIP_SAML_REQUIRE_AES_GCM', false ],
			'aes gcm string off'           => [ 'VIP_SAML_REQUIRE_AES_GCM', 'off' ],
			'aes gcm typo'                 => [ 'VIP_SAML_REQUIRE_AES_GCM', 'flase' ],
			'vip support true'             => [ 'VIP_SAML_ALLOW_VIP_SUPPORT', true ],
			'vip support string yes'       => [ 'VIP_SAML_ALLOW_VIP_SUPPORT', 'Yes' ],
			'vip support string 1'         => [ 'VIP_SAML_ALLOW_VIP_SUPPORT', '1' ],
			'vip support string on, space' => [ 'VIP_SAML_ALLOW_VIP_SUPPORT', ' ON ' ],
		];
	}

	/** @dataProvider lowering_values */
	public function test_a_value_that_lowers_protection_is_refused( string $name, $value ): void {
		$this->assertTrue( refuses_source_value( $name, $value ) );
	}

	public static function raising_values(): array {
		return [
			'sign requests true'          => [ 'VIP_SAML_SIGN_REQUESTS', true ],
			'sign requests string 1'      => [ 'VIP_SAML_SIGN_REQUESTS', '1' ],
			'messages signed yes'         => [ 'VIP_SAML_WANT_MESSAGES_SIGNED', 'yes' ],
			'assertions encrypted true'   => [ 'VIP_SAML_WANT_ASSERTIONS_ENCRYPTED', 'TRUE' ],
			'aes gcm true'                => [ 'VIP_SAML_REQUIRE_AES_GCM', true ],
			'aes gcm string yes'          => [ 'VIP_SAML_REQUIRE_AES_GCM', 'Yes' ],
			'vip support false'           => [ 'VIP_SAML_ALLOW_VIP_SUPPORT', false ],
			'vip support string off'      => [ 'VIP_SAML_ALLOW_VIP_SUPPORT', 'off' ],
			'vip support string 0'        => [ 'VIP_SAML_ALLOW_VIP_SUPPORT', '0' ],
			'vip support unrecognized'    => [ 'VIP_SAML_ALLOW_VIP_SUPPORT', 'flase' ],
		];
	}

	/** @dataProvider raising_values */
	public function test_a_value_in_the_safe_direction_is_honored( string $name, $value ): void {
		$this->assertFalse( refuses_source_value( $name, $value ) );
	}

	public function test_a_sourced_off_sign_requests_is_ignored_and_audited(): void {
		$this->capture_log();
		$this->source( [ 'VIP_SAML_SIGN_REQUESTS' => 'false' ] );

		$this->assertTrue( env_bool( 'VIP_SAML_SIGN_REQUESTS', true ), 'the default (on) applies' );

		$log = $this->log_text();
		$this->assertSame( 1, substr_count( $log, 'config_value_refused' ) );
		$this->assertStringContainsString( 'VIP_SAML_SIGN_REQUESTS', $log );
		$this->assertStringContainsString( 'vip_simple_saml_config_source', $log );
	}

	public function test_a_sourced_off_messages_signed_is_ignored_and_audited(): void {
		$this->capture_log();
		$this->source( [ 'VIP_SAML_WANT_MESSAGES_SIGNED' => false ] );

		$this->assertNull( env( 'VIP_SAML_WANT_MESSAGES_SIGNED' ) );
		$this->assertFalse( env_bool( 'VIP_SAML_WANT_MESSAGES_SIGNED', false ) );
		$this->assertSame( 1, substr_count( $this->log_text(), 'config_value_refused' ) );
		$this->assertStringContainsString( 'VIP_SAML_WANT_MESSAGES_SIGNED', $this->log_text() );
	}

	public function test_a_sourced_off_assertions_encrypted_is_ignored_and_audited(): void {
		$this->capture_log();
		$this->source( [ 'VIP_SAML_WANT_ASSERTIONS_ENCRYPTED' => '0' ] );

		$this->assertNull( env( 'VIP_SAML_WANT_ASSERTIONS_ENCRYPTED' ) );
		$this->assertSame( 1, substr_count( $this->log_text(), 'config_value_refused' ) );
		$this->assertStringContainsString( 'VIP_SAML_WANT_ASSERTIONS_ENCRYPTED', $this->log_text() );
	}

	public function test_a_sourced_off_require_aes_gcm_is_ignored_and_audited(): void {
		$this->capture_log();
		$this->source( [ 'VIP_SAML_REQUIRE_AES_GCM' => 'false' ] );

		$this->assertNull( env( 'VIP_SAML_REQUIRE_AES_GCM' ) );
		$this->assertFalse( env_bool( 'VIP_SAML_REQUIRE_AES_GCM', false ) );
		$this->assertTrue( env_bool( 'VIP_SAML_REQUIRE_AES_GCM', true ), 'the default applies' );

		$log = $this->log_text();
		$this->assertSame( 1, substr_count( $log, 'config_value_refused' ) );
		$this->assertStringContainsString( 'VIP_SAML_REQUIRE_AES_GCM', $log );
		$this->assertStringContainsString( 'vip_simple_saml_config_source', $log );
	}

	public function test_a_sourced_on_require_aes_gcm_is_honored_without_an_audit_line(): void {
		$this->capture_log();
		$this->source( [ 'VIP_SAML_REQUIRE_AES_GCM' => true ] );

		$this->assertTrue( env_bool( 'VIP_SAML_REQUIRE_AES_GCM' ) );
		$this->assertStringNotContainsString( 'config_value_refused', $this->log_text() );
	}

	public function test_a_sourced_on_vip_support_is_ignored_and_the_settings_screen_applies(): void {
		$this->capture_log();
		$GLOBALS['__wp_options'] = [];
		$this->source( [ 'VIP_SAML_ALLOW_VIP_SUPPORT' => true ] );

		$this->assertNull( env( 'VIP_SAML_ALLOW_VIP_SUPPORT' ), 'refused, so the setting is not locked by the source' );

		$log = $this->log_text();
		$this->assertSame( 1, substr_count( $log, 'config_value_refused' ) );
		$this->assertStringContainsString( 'VIP_SAML_ALLOW_VIP_SUPPORT', $log );
		$this->assertStringContainsString( 'vip_simple_saml_config_source', $log );
	}

	public function test_a_sourced_on_vip_support_does_not_reopen_support_access(): void {
		$this->source( [ 'VIP_SAML_ALLOW_VIP_SUPPORT' => 'true' ] );
		$GLOBALS['__wp_options'][ \WPVIP\SSO\OPTION_NAME ] = [ 'allow_vip_support' => false ];

		$this->assertFalse( is_enabled(), 'the unticked box decides; the source cannot re-open support access' );
	}

	public function test_a_sourced_off_vip_support_is_honored_without_an_audit_line(): void {
		$this->capture_log();
		$this->source( [ 'VIP_SAML_ALLOW_VIP_SUPPORT' => 'false' ] );

		$this->assertFalse( env_bool( 'VIP_SAML_ALLOW_VIP_SUPPORT' ) );
		$this->assertFalse( is_enabled() );
		$this->assertStringNotContainsString( 'config_value_refused', $this->log_text() );
	}

	public function test_raising_values_for_the_on_only_settings_are_honored(): void {
		$this->capture_log();
		$this->source(
			[
				'VIP_SAML_WANT_MESSAGES_SIGNED'      => 'true',
				'VIP_SAML_WANT_ASSERTIONS_ENCRYPTED' => true,
			]
		);

		$this->assertTrue( env_bool( 'VIP_SAML_WANT_MESSAGES_SIGNED' ) );
		$this->assertTrue( env_bool( 'VIP_SAML_WANT_ASSERTIONS_ENCRYPTED' ) );
		$this->assertStringNotContainsString( 'config_value_refused', $this->log_text() );
	}

	public function test_a_pinned_value_is_never_asked_of_the_source(): void {
		$this->capture_log();
		putenv( 'VIP_SAML_ALLOW_VIP_SUPPORT=false' );
		$this->source( [ 'VIP_SAML_ALLOW_VIP_SUPPORT' => 'true' ] );

		$this->assertFalse( env_bool( 'VIP_SAML_ALLOW_VIP_SUPPORT' ) );
		$this->assertStringNotContainsString( 'config_value_refused', $this->log_text() );
	}

	public function test_preflight_lists_every_refused_name_in_detail_refused_source(): void {
		$this->capture_log();
		$this->source(
			[
				'VIP_SAML_SIGN_REQUESTS'             => 'false',
				'VIP_SAML_WANT_MESSAGES_SIGNED'      => 'false',
				'VIP_SAML_WANT_ASSERTIONS_ENCRYPTED' => 'false',
				'VIP_SAML_ALLOW_VIP_SUPPORT'         => 'true',
				'VIP_SAML_REQUIRE_AES_GCM'           => 'false',
			]
		);

		$check = check_config_sources( [ 'security' => [] ], static fn() => true );

		$this->assertSame( 'warn', $check['status'] );
		foreach ( self::NAMES as $name ) {
			$this->assertContains( $name, $check['detail']['refused_source'] );
		}
	}

	public function test_preflight_does_not_list_a_value_in_the_safe_direction(): void {
		$this->capture_log();
		$this->source(
			[
				'VIP_SAML_SIGN_REQUESTS'     => 'true',
				'VIP_SAML_ALLOW_VIP_SUPPORT' => 'false',
			]
		);

		$check = check_config_sources( [ 'security' => [] ], static fn() => true );

		$this->assertArrayNotHasKey( 'refused_source', $check['detail'] );
	}
}
