<?php

use PHPUnit\Framework\TestCase;

use const WPVIP\SSO\Preflight\CHECK_IDS;
use const WPVIP\SSO\Preflight\DEFAULT_EXPIRY_WARN_DAYS;

require_once __DIR__ . '/shims/abilities-recorder.php';
require_once __DIR__ . '/shims/wp-cli-recorder.php';
require_once __DIR__ . '/shims/legacy-status-7e05ba2.php';
require_once dirname( __DIR__ ) . '/src/abilities.php';
require_once dirname( __DIR__ ) . '/src/class-cli.php';

/** JSON exactly as `wp vip-sso preflight --format=json` encodes it. */
function vip_sso_test_report_json( $data ): string {
	return (string) json_encode( $data, JSON_UNESCAPED_SLASHES );
}

/**
 * src/abilities.php: the vip-sso/preflight ability, the permission gate it
 * shares with vip-sso/status, and REV-11, which moved `wp vip-sso status`
 * and the status ability onto Preflight\build_config().
 *
 * The refactor is held to "no output changed" by running each surface next
 * to its 7e05ba2 copy (tests/shims/legacy-status-7e05ba2.php) on the same
 * config. Core's Abilities API (schema validation, the permission error,
 * REST) is not shimmed beyond recording registrations; the e2e stack runs it
 * for real in tests/e2e/specs/cli-and-abilities.spec.js.
 */
class DiagnosticsAbilitiesTest extends TestCase {

	/** @var string|null A self-signed certificate body, shared across tests. */
	private static $cert = null;

	protected function setUp(): void {
		putenv( 'VIP_SAML_KILL_SWITCH' );
		putenv( 'VIP_SAML_ROLE_MAP' );
		putenv( 'VIP_SAML_IDENTITY_BINDING' );

		$GLOBALS['__wp_users']          = [];
		$GLOBALS['__wp_user_meta']      = [];
		$GLOBALS['__wp_super_admins']   = [];
		$GLOBALS['__wp_options']        = [];
		$GLOBALS['__wp_site_options']   = [];
		$GLOBALS['__wp_filters']        = [];
		$GLOBALS['__wp_cron']           = [];
		$GLOBALS['__wp_is_multisite']   = false;
		$GLOBALS['__wp_abilities']      = [];
		$GLOBALS['__wp_ability_category'] = [];
		$GLOBALS['__wp_user_caps']      = [];
		$GLOBALS['__wp_cli_output']     = [];
	}

	protected function tearDown(): void {
		putenv( 'VIP_SAML_KILL_SWITCH' );
		putenv( 'VIP_SAML_ROLE_MAP' );
		putenv( 'VIP_SAML_IDENTITY_BINDING' );
		$GLOBALS['__wp_filters']      = [];
		$GLOBALS['__wp_options']      = [];
		$GLOBALS['__wp_site_options'] = [];
		$GLOBALS['__wp_user_caps']    = [];
		$GLOBALS['__wp_cli_output']   = [];
	}

	// --- fixtures -------------------------------------------------------

	private static function cert(): string {
		if ( null === self::$cert ) {
			$pkey = openssl_pkey_new( [ 'private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA ] );
			$x509 = openssl_csr_sign( openssl_csr_new( [ 'CN' => 'diagnostics-test' ], $pkey ), null, $pkey, 365 );
			openssl_x509_export( $x509, $pem );
			self::$cert = implode( '', array_filter( explode( "\n", $pem ), fn( $l ) => false === strpos( $l, '-----' ) ) );
		}

		return self::$cert;
	}

	/** A config php-saml accepts. */
	private static function valid_config(): array {
		return [
			'strict' => true,
			'sp'     => [
				'entityId'                 => 'https://example.com/',
				'assertionConsumerService' => [ 'url' => 'https://example.com/sso/verify' ],
			],
			'idp'    => [
				'entityId'            => 'https://idp.example.gov/metadata',
				'singleSignOnService' => [ 'url' => 'https://idp.example.gov/sso' ],
				'x509cert'            => self::cert(),
			],
		];
	}

	/**
	 * Every config state the two status surfaces branch on. The filter value
	 * is what wpsimplesaml_config returns, so each state is reached the way
	 * upstream reaches it.
	 */
	public function config_states(): array {
		return [
			'valid'                       => [ 'valid' ],
			'valid and forced'            => [ 'forced' ],
			'upstream WP_Error'           => [ 'wp_error' ],
			'empty'                       => [ 'empty' ],
			'array php-saml rejects'      => [ 'invalid' ],
			'kill switch'                 => [ 'kill' ],
			'role map with three entries' => [ 'role_map' ],
		];
	}

	private function arrange( string $state ): void {
		$config = self::valid_config();
		$force  = false;

		switch ( $state ) {
			case 'forced':
				$force = true;
				break;
			case 'wp_error':
				$config = new WP_Error( 'wpsimplesaml_invalid_idp_metadata', 'Invalid IdP XML metadata' );
				break;
			case 'empty':
				$config = [];
				break;
			case 'invalid':
				$config = [ 'idp' => [ 'entityId' => 'https://idp.example.gov/metadata' ] ];
				break;
			case 'kill':
				putenv( 'VIP_SAML_KILL_SWITCH=1' );
				$config = [];
				break;
			case 'role_map':
				putenv( 'VIP_SAML_ROLE_MAP={"a":"editor","b":"author","c":"administrator"}' );
				break;
		}

		add_filter( 'wpsimplesaml_config', fn() => $config, 10 );
		add_filter( 'wpsimplesaml_force', fn() => $force, 10 );
	}

	/**
	 * The status ability output minus the identity_binding key,
	 *the one addition since 7e05ba2; the key is checked on
	 * its own below.
	 */
	private static function status_without_binding(): array {
		$status = \WPVIP\SSO\Abilities\status();
		unset( $status['identity_binding'] );
		// The SP key source and expiry, checked on their own in tests/SpKeyTest.php.
		unset( $status['sp_key_source'], $status['sp_key_expires'] );
		// The two-factor keys, checked on their own below.
		unset( $status['require_2fa'], $status['two_factor_scope'], $status['two_factor_unenrolled'], $status['two_factor_available'] );
		// The identity provider list, checked on its own in tests/IdpsStatusTest.php.
		unset( $status['idps'], $status['idps_rejected'] );

		return $status;
	}

	/** Everything a CLI method printed, in order. */
	private static function cli_output( callable $command ): array {
		$GLOBALS['__wp_cli_output'] = [];

		try {
			$command();
		} catch ( WP_CLI_Recorder_Exit $e ) {
			// error() and halt() end the command, as in WP-CLI.
			unset( $e );
		}

		return $GLOBALS['__wp_cli_output'];
	}

	/**
	 * Two reports are the same when they encode to the same JSON, the form
	 * both the CLI and REST deliver. (Detail can hold stdClass objects, which
	 * assertSame() compares by identity.)
	 */
	private function assertSameReport( array $expected, $actual, string $message = '' ): void {
		$this->assertIsArray( $actual, $message );
		$this->assertSame(
			vip_sso_test_report_json( $expected ),
			vip_sso_test_report_json( $actual ),
			$message
		);
	}

	private function register_all(): void {
		\WPVIP\SSO\Abilities\register_category();
		\WPVIP\SSO\Abilities\register();
	}

	// --- REV-11: no output changed ------------------------------------------

	/**
	 * @dataProvider config_states
	 */
	public function test_status_ability_output_is_unchanged_by_the_refactor( string $state ): void {
		$this->arrange( $state );

		$expected = \WPVIP\SSO\Tests\Legacy\ability_status_7e05ba2();

		// Deliberate changes since 7e05ba2 in this one key: '' while the kill
		// switch is on, and otherwise the one printed form,
		// no trailing slash.
		$this->assertSame( home_url( '/sso/metadata/' ), $expected['metadata_url'] );
		$expected['metadata_url'] = 'kill' === $state ? '' : home_url( '/sso/metadata' );

		$this->assertSame( $expected, self::status_without_binding() );
	}

	/**
	 * @dataProvider config_states
	 */
	public function test_cli_status_output_is_unchanged_by_the_refactor( string $state ): void {
		$this->arrange( $state );

		$before = self::cli_output( [ new \WPVIP\SSO\Tests\Legacy\CLI_7e05ba2(), 'status' ] );
		$after  = self::cli_output( [ new \WPVIP\SSO\CLI(), 'status' ] );

		$this->assertNotEmpty( $before, 'the reference printed something' );

		// The one deliberate addition since 7e05ba2 besides the kill-switch URL:
		//the identity_binding row, checked on its own in
		// tests/IdentityCliTest.php. The rest of the output must still match.
		$keys = array_column( $after[0][2], 'key' );
		$row  = array_search( 'identity_binding', $keys, true );
		$this->assertNotFalse( $row, 'status prints the identity_binding row' );
		$this->assertSame( 'strict (default)', $after[0][2][ $row ]['value'] );
		array_splice( $after[0][2], $row, 1 );

		// And the sp_key_source row, checked in tests/SpKeyTest.php: 'none' here, nothing is configured.
		$key_row = array_search( 'sp_key_source', array_column( $after[0][2], 'key' ), true );
		$this->assertNotFalse( $key_row, 'status prints the sp_key_source row' );
		$this->assertContains( $after[0][2][ $key_row ]['value'], [ 'none', 'env', 'filter', 'managed' ] );
		array_splice( $after[0][2], $key_row, 1 );

		// The four two-factor rows 0.17.0 added (tests/TwoFactorOperatorSurfaceTest.php covers their values). No state
		// turns the requirement on. The availability row follows whether the Two Factor stand-in class is loaded yet
		// (a single file run, a full run), so it is only checked for a value.
		foreach ( [
			'require_2fa'           => 'no',
			'two_factor_scope'      => 'all',
			'two_factor_unenrolled' => 'refuse',
			'two_factor_available'  => null,
		] as $key => $expected ) {
			$at = array_search( $key, array_column( $after[0][2], 'key' ), true );
			$this->assertNotFalse( $at, "status prints the {$key} row" );
			null === $expected ? $this->assertContains( $after[0][2][ $at ]['value'], [ 'yes', 'no' ], $key ) : $this->assertSame( $expected, $after[0][2][ $at ]['value'], $key );
			array_splice( $after[0][2], $at, 1 );
		}

		// Deliberate changes since 7e05ba2 in the metadata_url row: the kill
		// switch note, and otherwise the one printed form,
		// no trailing slash.
		$at = array_search( 'metadata_url', array_column( $before[0][2], 'key' ), true );
		$this->assertSame( home_url( '/sso/metadata/' ), $before[0][2][ $at ]['value'] );
		$before[0][2][ $at ]['value'] = 'kill' === $state ? '(answers 503 while the kill switch is on)' : home_url( '/sso/metadata' );

		$this->assertSame( $before, $after );
	}

	// --- identity_binding ---------------------------------

	public function test_status_ability_reports_identity_binding_like_the_cli_row(): void {
		foreach ( [ null, '', 'strict', 'first-login', 'off', ' OFF ', 'lenient' ] as $setting ) {
			putenv( null === $setting ? 'VIP_SAML_IDENTITY_BINDING' : 'VIP_SAML_IDENTITY_BINDING=' . $setting );

			$output = self::cli_output( [ new \WPVIP\SSO\CLI(), 'status' ] );
			$rows   = array_column( $output[0][2], 'value', 'key' );
			$status = \WPVIP\SSO\Abilities\status();

			$this->assertSame( $rows['identity_binding'], $status['identity_binding'], var_export( $setting, true ) );
		}
	}

	public function test_status_ability_identity_binding_values(): void {
		$this->assertSame( 'strict (default)', \WPVIP\SSO\Abilities\status()['identity_binding'] );

		putenv( 'VIP_SAML_IDENTITY_BINDING=first-login' );
		$this->assertSame( 'first-login', \WPVIP\SSO\Abilities\status()['identity_binding'] );

		putenv( 'VIP_SAML_IDENTITY_BINDING=lenient' );
		$status = \WPVIP\SSO\Abilities\status();
		$this->assertSame( 'strict (setting not recognized)', $status['identity_binding'] );
		$this->assertStringNotContainsString( 'lenient', (string) json_encode( $status ), 'the unrecognized value is not echoed' );
	}

	public function test_status_output_schema_declares_identity_binding_as_a_string(): void {
		$this->register_all();
		$props = $GLOBALS['__wp_abilities']['vip-sso/status']['output_schema']['properties'];

		$this->assertSame( 'string', $props['identity_binding']['type'] );
		$this->assertArrayHasKey( 'description', $props['identity_binding'] );
	}

	/** The equality above is not vacuous: the states really differ. */
	public function test_the_states_reach_every_status_branch(): void {
		$seen = [];

		foreach ( array_keys( $this->config_states() ) as $label ) {
			$this->setUp();
			$this->arrange( $this->config_states()[ $label ][0] );
			$status = \WPVIP\SSO\Abilities\status();
			$seen[] = sprintf( '%d%d%d%d%d', $status['configured'], $status['valid'], $status['forced'], $status['kill_switch'], '' !== $status['error'] );
		}

		$this->assertContains( '11000', $seen, 'valid' );
		$this->assertContains( '11100', $seen, 'valid and forced' );
		$this->assertContains( '00001', $seen, 'WP_Error: unconfigured, with the message' );
		$this->assertContains( '00000', $seen, 'empty' );
		$this->assertContains( '10001', $seen, 'configured but rejected, with the reason' );
		$this->assertContains( '00010', $seen, 'kill switch' );
	}

	/**
	 * SEC-P1: with the kill switch on, a filter at PHP_INT_MAX added after
	 * VIP SSO keeps its config through the filter chain. Neither status
	 * surface may report that config as present or valid: every SSO request
	 * refuses it. Before, `wp vip-sso status` printed config_valid yes next
	 * to kill_switch ON.
	 */
	public function test_both_status_surfaces_report_no_valid_config_while_the_kill_switch_is_on(): void {
		putenv( 'VIP_SAML_KILL_SWITCH=1' );
		add_filter( 'wpsimplesaml_config', fn() => self::valid_config(), PHP_INT_MAX );

		$status = \WPVIP\SSO\Abilities\status();

		$this->assertTrue( $status['kill_switch'] );
		$this->assertFalse( $status['configured'] );
		$this->assertFalse( $status['valid'] );
		$this->assertSame( '', $status['idp_entity_id'] );
		$this->assertSame( '', $status['acs_url'] );

		$output = self::cli_output( [ new \WPVIP\SSO\CLI(), 'status' ] );
		$rows   = array_column( $output[0][2], 'value', 'key' );

		$this->assertSame( 'ON (SSO disabled)', $rows['kill_switch'] );
		$this->assertSame( 'no', $rows['config_present'] );
		$this->assertSame( 'no', $rows['config_valid'] );
		$this->assertSame( '-', $rows['idp_sso_url'] );
		$this->assertContains( [ 'warning', 'Kill switch is on: SSO is fully disabled and local login is active.' ], $output );
		$this->assertNotContains( [ 'success', 'SAML configuration is structurally valid.' ], $output );

		// The control: the same filter with the kill switch off is valid.
		putenv( 'VIP_SAML_KILL_SWITCH' );
		$status = \WPVIP\SSO\Abilities\status();
		$this->assertTrue( $status['configured'] );
		$this->assertTrue( $status['valid'] );
		$rows = array_column( self::cli_output( [ new \WPVIP\SSO\CLI(), 'status' ] )[0][2], 'value', 'key' );
		$this->assertSame( 'yes', $rows['config_valid'] );
	}

	/**
	 * Under the kill switch the metadata endpoint answers
	 * 503, so neither status surface points at it. The ability returns ''
	 * and the CLI row says why; with the switch off both show the URL.
	 */
	public function test_neither_status_surface_shows_the_metadata_url_while_the_kill_switch_is_on(): void {
		putenv( 'VIP_SAML_KILL_SWITCH=1' );
		add_filter( 'wpsimplesaml_config', fn() => self::valid_config(), 10 );

		$this->assertSame( '', \WPVIP\SSO\Abilities\status()['metadata_url'] );
		$rows = array_column( self::cli_output( [ new \WPVIP\SSO\CLI(), 'status' ] )[0][2], 'value', 'key' );
		$this->assertSame( '(answers 503 while the kill switch is on)', $rows['metadata_url'] );

		putenv( 'VIP_SAML_KILL_SWITCH' );
		$this->assertSame( 'https://example.com/sso/metadata', \WPVIP\SSO\Abilities\status()['metadata_url'], 'the one printed form, no trailing slash' );
		$rows = array_column( self::cli_output( [ new \WPVIP\SSO\CLI(), 'status' ] )[0][2], 'value', 'key' );
		$this->assertSame( 'https://example.com/sso/metadata', $rows['metadata_url'] );
	}

	// --- metadata_url follows the SSO Base URL (0.12.1 fix batch 2 reconcile) ---

	/** Both status surfaces, as [ ability, CLI row ]. */
	private static function metadata_urls(): array {
		$rows = array_column( self::cli_output( [ new \WPVIP\SSO\CLI(), 'status' ] )[0][2], 'value', 'key' );

		return [ \WPVIP\SSO\Abilities\status()['metadata_url'], $rows['metadata_url'] ];
	}

	/**
	 * The settings screen prints the SP metadata URL from the SSO Base URL
	 * (Config\sp_endpoint_url()). Status printed home_url()
	 * of the current site, so with a custom base the two disagreed and status
	 * named a URL the identity provider does not know.
	 */
	public function test_both_status_surfaces_build_the_metadata_url_from_a_custom_sso_base_url(): void {
		add_filter( 'wpsimplesaml_config', fn() => self::valid_config(), 10 );
		$GLOBALS['__wp_options']['sso_sp_base'] = 'https://sso.customer.example/wp/';

		$expected = \WPVIP\SSO\Config\sp_endpoint_url( 'metadata' );

		$this->assertSame( 'https://sso.customer.example/wp/sso/metadata', $expected );
		$this->assertSame( [ $expected, $expected ], self::metadata_urls() );
	}

	/** Network mode, on a subsite: the main site is the SP for the whole network. */
	public function test_both_status_surfaces_print_the_main_sites_metadata_url_on_a_network_subsite(): void {
		add_filter( 'wpsimplesaml_config', fn() => self::valid_config(), 10 );
		add_filter( 'wpsimplesaml_network_activated', '__return_true' );
		$GLOBALS['__wp_is_multisite'] = true;
		$GLOBALS['__wp_current_blog'] = 5;
		$GLOBALS['__wp_home_url']     = 'https://sub.example.com';

		try {
			$this->assertSame(
				[ 'https://main.example.com/sso/metadata', 'https://main.example.com/sso/metadata' ],
				self::metadata_urls(),
				'not https://sub.example.com: the IdP only knows the main site'
			);
		} finally {
			$GLOBALS['__wp_is_multisite'] = false;
			$GLOBALS['__wp_current_blog'] = 1;
			unset( $GLOBALS['__wp_home_url'] );
		}
	}

	/** A base with credentials in it is redacted, like every other URL status prints. */
	public function test_the_metadata_url_is_redacted_like_the_other_status_urls(): void {
		add_filter( 'wpsimplesaml_config', fn() => self::valid_config(), 10 );
		$GLOBALS['__wp_options']['sso_sp_base'] = 'https://user:hunter2@sso.customer.example/';

		foreach ( self::metadata_urls() as $url ) {
			$this->assertStringNotContainsString( 'hunter2', $url );
			$this->assertSame( \WPVIP\SSO\Preflight\redact_userinfo( 'https://user:hunter2@sso.customer.example/sso/metadata' ), $url );
		}
	}

	public function test_status_reports_the_upstream_error_message(): void {
		$this->arrange( 'wp_error' );

		$this->assertSame( 'Invalid IdP XML metadata', \WPVIP\SSO\Abilities\status()['error'] );
	}

	/**
	 * Non-array filter returns that are not empty. The one deliberate
	 * difference from 7e05ba2 (REV-011-1): before, these read as configured
	 * with php-saml's TypeError text, which named a server file and line;
	 * stdClass was a fatal. Now they read as no config, and the error says
	 * why, naming only the type.
	 */
	public function non_array_configs(): array {
		return [
			'string'          => [ 'not an array', 'string' ],
			'true'            => [ true, 'bool' ],
			'int'             => [ 7, 'int' ],
			'stdClass'        => [ (object) [ 'idp' => [] ], 'stdClass' ],
			'ArrayObject'     => [ new ArrayObject( [ 'idp' => [] ] ), 'ArrayObject' ],
			'anonymous class' => [ new class() {}, 'class@anonymous' ],
		];
	}

	/**
	 * @dataProvider non_array_configs
	 */
	public function test_a_non_array_config_is_no_config_and_both_surfaces_say_why( $value, string $type ): void {
		add_filter( 'wpsimplesaml_config', fn() => $value, 10 );
		$reason = "a wpsimplesaml_config filter returned {$type}, not an array.";

		$built = \WPVIP\SSO\Preflight\build_config();
		$this->assertSame( [], $built['config'] );
		$this->assertSame( 'not_array', $built['error_code'] );
		$this->assertFalse( $built['upstream_error'] );

		$status = \WPVIP\SSO\Abilities\status();
		$this->assertFalse( $status['configured'] );
		$this->assertFalse( $status['valid'] );
		$this->assertSame( $reason, $status['error'] );

		$rows = array_column( self::cli_output( [ new \WPVIP\SSO\CLI(), 'status' ] )[0][2], 'value', 'key' );
		$this->assertSame( 'no', $rows['config_present'] );
		$this->assertSame( 'NO: ' . $reason, $rows['config_valid'] );

		$config = array_values( array_filter( \WPVIP\SSO\Preflight\run()['checks'], fn( $c ) => 'config' === $c['id'] ) )[0];
		$this->assertSame( 'fail', $config['status'] );
		$this->assertSame( 'The SSO configuration could not be built: ' . $reason, $config['message'] );
	}

	/** The reason never carries a file path, a line, or a NUL byte. */
	public function test_the_non_array_reason_names_no_path(): void {
		add_filter( 'wpsimplesaml_config', fn() => new class() {}, 10 );

		$error = \WPVIP\SSO\Abilities\status()['error'];
		$this->assertStringNotContainsString( __FILE__, $error );
		$this->assertStringNotContainsString( '/', $error );
		$this->assertStringNotContainsString( "\0", $error );
		$this->assertDoesNotMatchRegularExpression( '/\bline\b|\.php/i', $error );
	}

	/**
	 * false and null (and other empty values) still mean "nothing
	 * configured", with no error, exactly as at 7e05ba2.
	 *
	 * @testWith [false]
	 *           [null]
	 *           [""]
	 */
	public function test_an_empty_non_array_config_is_still_plain_no_config( $value ): void {
		add_filter( 'wpsimplesaml_config', fn() => $value, 10 );

		// 7e05ba2 printed the metadata URL with a trailing slash ( dropped it).
		$expected                 = \WPVIP\SSO\Tests\Legacy\ability_status_7e05ba2();
		$expected['metadata_url'] = home_url( '/sso/metadata' );

		$this->assertSame( $expected, self::status_without_binding() );
		$this->assertSame( '', \WPVIP\SSO\Abilities\status()['error'] );
		$this->assertSame( '', \WPVIP\SSO\Preflight\build_config()['error_code'] );
	}

	// --- SEC-2: status redacts URL credentials the way preflight does ------

	/**
	 * Credential-bearing shapes preflight already redacts: plain userinfo,
	 * an NBSP before the scheme (SEC-I1), and a scheme-relative URL.
	 */
	public function credential_urls(): array {
		return [
			'user:pass@'        => [ 'https://admin:SENTPW@idp.example.gov/metadata' ],
			'NBSP before scheme' => [ "\xC2\xA0https://admin:SENTPW@idp.example.gov/metadata" ],
			'scheme-relative'   => [ '//admin:SENTPW@idp.example.gov/metadata' ],
			// SEC-P3: an escaped @ in the authority.
			'&commat;'          => [ 'https://admin:SENTPW&commat;idp.example.gov/metadata' ],
			'%25%34%30'         => [ 'https://admin:SENTPW%25%34%30idp.example.gov/metadata' ],
			'\\u0040'           => [ 'https://admin:SENTPW\\u0040idp.example.gov/metadata' ],
			'\\x40'             => [ 'https://admin:SENTPW\\x40idp.example.gov/metadata' ],
			'overlong %C1%80'   => [ 'https://admin:SENTPW%C1%80idp.example.gov/metadata' ],
		];
	}

	/** A config php-saml accepts, with $url in every URL field status shows. */
	private static function config_with_url( string $url ): array {
		$config = self::valid_config();
		$config['sp']['entityId']                        = $url;
		$config['sp']['assertionConsumerService']['url'] = $url;
		$config['idp']['entityId']                       = $url;
		$config['idp']['singleSignOnService']['url']     = $url;

		return $config;
	}

	/**
	 * @dataProvider credential_urls
	 */
	public function test_the_status_ability_redacts_userinfo_in_every_url_field( string $url ): void {
		$config = self::config_with_url( $url );
		add_filter( 'wpsimplesaml_config', fn() => $config, 10 );

		$status   = \WPVIP\SSO\Abilities\status();
		$expected = \WPVIP\SSO\Preflight\redact_userinfo( $url );

		// The redacted form is preflight's to define ( redesigns it);
		// only require that preflight treats this shape as a credential.
		$this->assertStringNotContainsString( 'SENTPW', $expected, 'preflight redacts this shape' );
		$this->assertStringContainsString( '[redacted]', $expected );

		foreach ( [ 'idp_entity_id', 'sp_entity_id', 'acs_url' ] as $field ) {
			$this->assertSame( $expected, $status[ $field ], $field );
		}

		$this->assertArrayNotHasKey( 'dashboard', $status );
		$this->assertStringNotContainsString( 'SENTPW', (string) json_encode( $status ) );
	}

	/**
	 * @dataProvider credential_urls
	 */
	public function test_cli_status_redacts_userinfo_in_every_url_row( string $url ): void {
		$config = self::config_with_url( $url );
		add_filter( 'wpsimplesaml_config', fn() => $config, 10 );

		$output   = self::cli_output( [ new \WPVIP\SSO\CLI(), 'status' ] );
		$rows     = array_column( $output[0][2], 'value', 'key' );
		$expected = \WPVIP\SSO\Preflight\redact_userinfo( $url );

		$this->assertStringNotContainsString( 'SENTPW', $expected, 'preflight redacts this shape' );

		foreach ( [ 'sp_entity_id', 'acs_url', 'idp_entity_id', 'idp_sso_url' ] as $row ) {
			$this->assertSame( $expected, $rows[ $row ], $row );
		}

		$this->assertStringNotContainsString( 'SENTPW', (string) json_encode( $output ) );
	}

	/**
	 * Final polish (011 ruling): `wp vip-sso status` table rows go through
	 * preflight's terminal_safe(), so a value from a filter
	 * cannot send a terminal escape or hide text with an invisible
	 * character.
	 */
	public function test_cli_status_rows_are_terminal_safe(): void {
		$config = self::config_with_url( "https://idp.example.test/\e[2J\e]0;owned\x07x\u{202E}gpj.exe" );
		add_filter( 'wpsimplesaml_config', fn() => $config, 10 );

		$output = self::cli_output( [ new \WPVIP\SSO\CLI(), 'status' ] );
		$rows   = array_column( $output[0][2], 'value', 'key' );

		foreach ( $rows as $key => $value ) {
			$this->assertDoesNotMatchRegularExpression( '/[\x00-\x1F\x7F]/', (string) $value, "$key: no control character" );
			$this->assertStringNotContainsString( "\u{202E}", (string) $value, "$key: no bidi override" );
			$this->assertStringNotContainsString( "\u{200B}", (string) $value, "$key: no zero-width space" );
		}

		$this->assertSame( 'https://idp.example.test/[2J]0;ownedx<U+202E>gpj.exe', $rows['idp_entity_id'] );
		$this->assertSame( [], array_filter( array_keys( $rows ), fn( $key ) => 0 === strpos( $key, 'dashboard' ) ), 'no Dashboard rows' );
	}

	/**
	 * Both surfaces call preflight's helper rather than a copy of it, so the
	 * Redesign of redact_userinfo() reaches them unchanged.
	 */
	public function test_status_redaction_is_preflights_helper_not_a_copy(): void {
		$root = dirname( __DIR__ );

		$this->assertStringContainsString( 'Preflight\\redact_userinfo(', (string) file_get_contents( $root . '/src/abilities.php' ) );
		$this->assertStringContainsString( 'Abilities\\config_url(', (string) file_get_contents( $root . '/src/class-cli.php' ) );
		$this->assertMatchesRegularExpression( '/function config_url\(.*?return redacted_url\( \$value \);/s', (string) file_get_contents( $root . '/src/abilities.php' ), 'config_url() ends in redacted_url()' );

		foreach ( [ 'src/abilities.php', 'src/class-cli.php' ] as $file ) {
			$this->assertStringNotContainsString( 'preg_replace', (string) file_get_contents( $root . '/' . $file ), "$file has no redaction pattern of its own" );
		}
	}

	/**
	 * SEC-F1 changed the non-string case: it used to pass through (an array
	 * holding a credential URL reached JSON whole). It is now the type only.
	 */
	public function test_redacted_url_passes_text_and_dash_through_and_names_other_types(): void {
		$this->assertSame( '-', \WPVIP\SSO\Abilities\redacted_url( '-' ) );
		$this->assertSame( '', \WPVIP\SSO\Abilities\redacted_url( '' ) );
		$this->assertSame( '', \WPVIP\SSO\Abilities\redacted_url( null ) );
		$this->assertSame( '42', \WPVIP\SSO\Abilities\redacted_url( 42 ) );
		$this->assertSame( '(array)', \WPVIP\SSO\Abilities\redacted_url( [ 'https://u:SENTPW@idp.example.gov/' ] ) );
		$this->assertSame( '(bool)', \WPVIP\SSO\Abilities\redacted_url( true ) );
		$this->assertSame( '(stdClass)', \WPVIP\SSO\Abilities\redacted_url( new \stdClass() ) );
		$this->assertSame( 'https://idp.example.gov/sso', \WPVIP\SSO\Abilities\redacted_url( 'https://idp.example.gov/sso' ) );
		$this->assertSame( \WPVIP\SSO\Preflight\redact_userinfo( 'https://u:p@idp.example.gov/' ), \WPVIP\SSO\Abilities\redacted_url( 'https://u:p@idp.example.gov/' ) );
	}

	public function test_both_status_surfaces_build_the_config_through_preflight(): void {
		$root = dirname( __DIR__ );

		foreach ( [ 'src/abilities.php', 'src/class-cli.php' ] as $file ) {
			$code = (string) file_get_contents( $root . '/' . $file );
			$this->assertStringContainsString( 'Preflight\\build_config()', $code, "$file uses build_config()" );
			$this->assertStringNotContainsString( "apply_filters( 'wpsimplesaml_config'", $code, "$file has no config pipeline copy of its own" );
			$this->assertStringNotContainsString( 'new \\OneLogin\\Saml2\\Settings', $code, "$file has no php-saml validation copy of its own" );
		}
	}

	// --- registration -------------------------------------------------------

	public function test_registers_exactly_the_status_and_preflight_abilities(): void {
		$this->register_all();

		$this->assertSame( [ 'vip-sso/status', 'vip-sso/preflight' ], array_keys( $GLOBALS['__wp_abilities'] ) );
		$this->assertArrayHasKey( 'vip-sso', $GLOBALS['__wp_ability_category'] );
	}

	public function test_preflight_ability_registration(): void {
		$this->register_all();
		$args = $GLOBALS['__wp_abilities']['vip-sso/preflight'];

		$this->assertSame( 'SAML SSO preflight', $args['label'] );
		$this->assertSame( 'vip-sso', $args['category'] );
		$this->assertNotSame( '', $args['description'] );
		$this->assertSame( 'WPVIP\\SSO\\Abilities\\preflight', $args['execute_callback'] );
		$this->assertSame(
			[ 'readonly' => true, 'destructive' => false, 'idempotent' => true ],
			$args['meta']['annotations']
		);
		$this->assertTrue( $args['meta']['show_in_rest'] );
	}

	/**
	 * A REST run of the status ability with no body reaches core with null
	 * input. Core's WP_Ability::normalize_input() then uses the schema's
	 * top-level default, and an empty PHP array validates as an object; with
	 * no default, null fails "is not of type object".
	 */
	public function test_status_input_defaults_to_an_empty_object_so_no_input_validates(): void {
		$this->register_all();
		$schema = $GLOBALS['__wp_abilities']['vip-sso/status']['input_schema'];

		$this->assertSame( 'object', $schema['type'] );
		$this->assertArrayHasKey( 'default', $schema, 'a top-level default, as normalize_input() reads it' );
		$this->assertSame( [], $schema['default'] );
		$this->assertArrayNotHasKey( 'properties', $schema, 'no arguments, and no object where core expects an array' );
		$this->assertFalse( $schema['additionalProperties'], 'still takes no arguments: any key is refused by core' );
	}

	/**
	 * 011-R2-1: core's rest_validate_object_value_from_schema() runs
	 * `isset( $args['properties'][ $key ] )` for each input key, before the
	 * permission check. With `properties` as a stdClass that line is a fatal,
	 * so `{"input":{"x":1}}` from an anonymous caller was a 500. Every object
	 * node in both abilities' schemas must survive that line for any key.
	 */
	public function test_every_schema_object_node_survives_cores_property_lookup(): void {
		$this->register_all();
		$nodes = 0;

		$walk = function ( $schema, string $path ) use ( &$walk, &$nodes ) {
			if ( ! is_array( $schema ) ) {
				return;
			}

			if ( 'object' === ( $schema['type'] ?? null ) ) {
				$nodes++;

				try {
					$found = isset( $schema['properties']['x'] );
				} catch ( \Error $e ) {
					$this->fail( "$path: core's property lookup throws " . get_class( $e ) . ': ' . $e->getMessage() );
				}

				$this->assertTrue( ! isset( $schema['properties'] ) || is_array( $schema['properties'] ), "$path: properties must be an array" );
			}

			foreach ( $schema as $key => $child ) {
				$walk( $child, "$path.$key" );
			}
		};

		foreach ( [ 'vip-sso/status', 'vip-sso/preflight' ] as $name ) {
			foreach ( [ 'input_schema', 'output_schema' ] as $which ) {
				$walk( $GLOBALS['__wp_abilities'][ $name ][ $which ], "$name $which" );
			}
		}

		$this->assertGreaterThan( 4, $nodes, 'the walk found the object nodes' );
	}

	public function test_preflight_input_is_only_the_warning_window(): void {
		$this->register_all();
		$input = $GLOBALS['__wp_abilities']['vip-sso/preflight']['input_schema'];

		$this->assertSame( 'object', $input['type'] );
		$this->assertSame( [ 'expiry_warn_days' ], array_keys( $input['properties'] ), 'run()\'s now argument is never exposed' );
		$this->assertFalse( $input['additionalProperties'], 'any other key, now included, is refused by core' );
		$this->assertSame( [], $input['default'], 'a run with no input gets the defaults' );

		$days = $input['properties']['expiry_warn_days'];
		$this->assertSame( 'integer', $days['type'] );
		$this->assertSame( 0, $days['minimum'] );
		$this->assertSame( 3650, $days['maximum'] );
		$this->assertSame( 30, $days['default'] );
		$this->assertSame( DEFAULT_EXPIRY_WARN_DAYS, $days['default'] );
	}

	public function test_preflight_output_schema_matches_the_report_envelope(): void {
		$this->register_all();
		$schema = $GLOBALS['__wp_abilities']['vip-sso/preflight']['output_schema'];
		$report = \WPVIP\SSO\Preflight\run();

		$this->assertSame( 'object', $schema['type'] );
		$this->assertSame( array_keys( $report ), array_keys( $schema['properties'] ), 'every report key, in order, and no other' );
		$this->assertSame( array_keys( $report ), $schema['required'] );

		$types = [ 'string' => 'is_string', 'boolean' => 'is_bool', 'object' => 'is_array', 'array' => 'is_array' ];
		foreach ( $schema['properties'] as $key => $property ) {
			$this->assertTrue( $types[ $property['type'] ]( $report[ $key ] ), "$key is a {$property['type']}" );
		}

		$summary = $schema['properties']['summary'];
		$this->assertSame( [ 'pass', 'warn', 'fail', 'skip' ], $summary['required'] );
		foreach ( $summary['properties'] as $status => $property ) {
			$this->assertSame( 'integer', $property['type'] );
			$this->assertIsInt( $report['summary'][ $status ] );
		}

		$item = $schema['properties']['checks']['items'];
		$this->assertSame( array_values( CHECK_IDS ), $item['properties']['id']['enum'], 'id enum is read from CHECK_IDS' );
		$this->assertSame( [ 'pass', 'warn', 'fail', 'skip' ], $item['properties']['status']['enum'] );
		$this->assertSame( [ 'id', 'status', 'message' ], $item['required'] );
		$this->assertSame( 'object', $item['properties']['detail']['type'] );
		$this->assertArrayNotHasKey( 'properties', $item['properties']['detail'], 'detail has no fixed properties' );

		foreach ( $report['checks'] as $check ) {
			$this->assertContains( $check['id'], $item['properties']['id']['enum'] );
			$this->assertContains( $check['status'], $item['properties']['status']['enum'] );
			$this->assertIsString( $check['message'] );
			$this->assertSame( [], array_diff( array_keys( $check ), array_keys( $item['properties'] ) ), "{$check['id']} has no key outside the schema" );
		}
	}

	public function test_preflight_output_schema_follows_check_ids(): void {
		$schema = \WPVIP\SSO\Abilities\preflight_output_schema();

		$this->assertSame( array_values( CHECK_IDS ), $schema['properties']['checks']['items']['properties']['id']['enum'] );
	}

	// --- permission gate ------------------------------------------------------

	public function test_both_abilities_share_one_permission_gate(): void {
		$this->register_all();

		foreach ( $GLOBALS['__wp_abilities'] as $name => $args ) {
			$this->assertSame( 'WPVIP\\SSO\\Abilities\\can_read_sso_diagnostics', $args['permission_callback'], $name );
		}
	}

	public function test_gate_single_site_needs_manage_options(): void {
		$this->assertFalse( \WPVIP\SSO\Abilities\can_read_sso_diagnostics(), 'no capability' );

		$GLOBALS['__wp_user_caps'] = [ 'edit_posts', 'edit_others_posts', 'read' ];
		$this->assertFalse( \WPVIP\SSO\Abilities\can_read_sso_diagnostics(), 'an editor' );

		$GLOBALS['__wp_user_caps'] = [ 'manage_options' ];
		$this->assertTrue( \WPVIP\SSO\Abilities\can_read_sso_diagnostics(), 'an administrator' );
	}

	public function test_gate_network_mode_needs_manage_network_options(): void {
		add_filter( 'wpsimplesaml_network_activated', '__return_true', 10 );

		$GLOBALS['__wp_user_caps'] = [ 'manage_options' ];
		$this->assertFalse( \WPVIP\SSO\Abilities\can_read_sso_diagnostics(), 'a subsite administrator' );

		$GLOBALS['__wp_user_caps'] = [ 'manage_options', 'manage_network_options' ];
		$this->assertTrue( \WPVIP\SSO\Abilities\can_read_sso_diagnostics(), 'a network administrator' );
	}

	public function test_gate_ignores_the_input_core_passes_it(): void {
		$GLOBALS['__wp_user_caps'] = [ 'manage_options' ];

		$this->assertTrue( \WPVIP\SSO\Abilities\can_read_sso_diagnostics( [ 'expiry_warn_days' => 60 ] ) );
	}

	// --- execute callback -------------------------------------------------------

	/**
	 * @dataProvider config_states
	 */
	public function test_preflight_returns_exactly_the_cli_report( string $state ): void {
		$this->arrange( $state );

		// The ability reads the census snapshot where the CLI counts,
		// so the reports are identical but for the identity_binding check and the
		// summary that counts it; that check is compared in CensusReadersTest.
		$snapshot = [ 'census' => 'snapshot' ];

		$this->assertSameReport( \WPVIP\SSO\Preflight\run( [ 'expiry_warn_days' => 30 ] + $snapshot ), \WPVIP\SSO\Abilities\preflight( [] ) );
		$this->assertSameReport( \WPVIP\SSO\Preflight\run( [ 'expiry_warn_days' => 60 ] + $snapshot ), \WPVIP\SSO\Abilities\preflight( [ 'expiry_warn_days' => 60 ] ) );

		$output = self::cli_output( function () {
			( new \WPVIP\SSO\CLI() )->preflight( [], [ 'format' => 'json', 'expiry-warn-days' => '60' ] );
		} );
		$this->assertSame( 'line', $output[0][0] );

		$without_binding = static function ( array $report ): array {
			$report['checks'] = array_values( array_filter( $report['checks'], static fn( $c ) => 'identity_binding' !== $c['id'] ) );
			unset( $report['summary'] );

			return $report;
		};

		$this->assertSame(
			$without_binding( json_decode( $output[0][1], true ) ),
			$without_binding( json_decode( (string) wp_json_encode( \WPVIP\SSO\Abilities\preflight( [ 'expiry_warn_days' => 60 ] ) ), true ) ),
			'the ability result, decoded, is the CLI JSON, decoded, but for the census-backed check'
		);
	}

	public function test_preflight_warning_window_reaches_the_certificate_check(): void {
		$this->arrange( 'valid' );

		// The fixture certificate is valid for 365 days.
		$within = \WPVIP\SSO\Abilities\preflight( [ 'expiry_warn_days' => 400 ] );
		$beyond = \WPVIP\SSO\Abilities\preflight( [ 'expiry_warn_days' => 30 ] );
		$cert   = fn( $r ) => array_values( array_filter( $r['checks'], fn( $c ) => 'idp_certificate' === $c['id'] ) )[0]['status'];

		$this->assertSame( 'warn', $cert( $within ) );
		$this->assertSame( 'pass', $cert( $beyond ) );
	}

	public function test_preflight_with_no_input_uses_the_default_window(): void {
		$this->arrange( 'valid' );

		// The ability's identity_binding reads the census snapshot.
		$this->assertSameReport( \WPVIP\SSO\Preflight\run( [ 'census' => 'snapshot' ] ), \WPVIP\SSO\Abilities\preflight() );
		$this->assertSameReport( \WPVIP\SSO\Preflight\run( [ 'census' => 'snapshot' ] ), \WPVIP\SSO\Abilities\preflight( null ) );
	}

	public function test_preflight_never_passes_now_through(): void {
		$this->arrange( 'valid' );

		// Core refuses the key (additionalProperties: false); this is the
		// second line: a far-future `now` would fail the certificate.
		$report = \WPVIP\SSO\Abilities\preflight( [ 'expiry_warn_days' => 30, 'now' => time() + 10 * 365 * DAY_IN_SECONDS ] );

		$this->assertSameReport( \WPVIP\SSO\Preflight\run( [ 'expiry_warn_days' => 30, 'census' => 'snapshot' ] ), $report );
	}

	public function test_preflight_casts_a_numeric_string_from_a_query_string(): void {
		$this->arrange( 'valid' );

		// GET /run?input[expiry_warn_days]=60 arrives as a string; core's
		// integer validation accepts "60".
		$this->assertSameReport( \WPVIP\SSO\Preflight\run( [ 'expiry_warn_days' => 60, 'census' => 'snapshot' ] ), \WPVIP\SSO\Abilities\preflight( [ 'expiry_warn_days' => '60' ] ) );
	}

	public function test_preflight_on_the_kill_switch_is_the_kill_switch_report(): void {
		$this->arrange( 'kill' );
		$report = \WPVIP\SSO\Abilities\preflight( [] );

		$this->assertFalse( $report['ready'] );
		$this->assertSame( 'kill_switch', $report['checks'][0]['id'] );
		$this->assertSame( 'fail', $report['checks'][0]['status'] );
		foreach ( array_slice( $report['checks'], 1 ) as $check ) {
			$this->assertSame( 'skip', $check['status'], $check['id'] );
		}
	}

	public function test_registration_is_a_no_op_without_the_abilities_api_functions(): void {
		$code = (string) file_get_contents( dirname( __DIR__ ) . '/src/abilities.php' );

		$this->assertMatchesRegularExpression( "/function register\\(\\) \\{\\s*if \\( ! function_exists\\( 'wp_register_ability' \\) \\)/", $code );
		$this->assertMatchesRegularExpression( "/function register_category\\(\\) \\{\\s*if \\( ! function_exists\\( 'wp_register_ability_category' \\) \\)/", $code );
	}

	// --- SEC-F1: a non-string config value never reaches __toString() -------

	/**
	 * What a vip_simple_saml_settings filter (site code) can put where a
	 * status URL is read. SENTPW must never print, no case may end the
	 * command, and no __toString() may run.
	 */
	public function non_string_values(): array {
		return [
			'Stringable returning a credential URL' => [ 'tostring_cred', '(%s)' ],
			'__toString() that throws'              => [ 'throws', '(%s)' ],
			'object without __toString()'           => [ 'no_tostring', '(stdClass)' ],
			'ArrayObject holding a credential URL'  => [ 'array_object', '(ArrayObject)' ],
			'array holding a credential URL'        => [ 'array', '(array)' ],
		];
	}

	/** @var int __toString() calls made by the SEC-F1 fixtures. */
	public static $to_string_calls = 0;

	private static function non_string_value( string $mode ) {
		switch ( $mode ) {
			case 'tostring_cred':
				return new class() {
					public function __toString(): string {
						DiagnosticsAbilitiesTest::$to_string_calls++;
						return 'https://admin:SENTPW@idp.example.test/sso';
					}
				};
			case 'throws':
				return new class() {
					public function __toString(): string {
						DiagnosticsAbilitiesTest::$to_string_calls++;
						throw new \RuntimeException( 'SENTPW /srv/secret/path.php' );
					}
				};
			case 'no_tostring':
				return new \stdClass();
			case 'array_object':
				return new \ArrayObject( [ 'https://admin:SENTPW@idp.example.test/sso' ] );
			default:
				return [ 'https://admin:SENTPW@idp.example.test/sso' ];
		}
	}

	/** The real chain: a config at 10, finalize() at 20, which runs vip_simple_saml_settings. */
	private function settings_filter_sets( array $path, $value ): void {
		$config = self::valid_config();
		add_filter( 'wpsimplesaml_config', fn() => $config, 10 );
		add_filter( 'wpsimplesaml_config', 'WPVIP\\SSO\\Config\\finalize', 20 );
		add_filter( 'vip_simple_saml_settings', function ( $settings ) use ( $path, $value ) {
			$node = &$settings;
			foreach ( $path as $key ) {
				$node = &$node[ $key ];
			}
			$node = $value;
			return $settings;
		}, 50 );
	}

	/**
	 * @dataProvider non_string_values
	 */
	public function test_cli_status_shows_a_non_string_url_as_its_type_only( string $mode, string $shown ): void {
		self::$to_string_calls = 0;
		$value                 = self::non_string_value( $mode );
		$this->settings_filter_sets( [ 'idp', 'singleSignOnService', 'url' ], $value );

		// php-saml's own URL validation inside build_config() may cast the
		// value (preflight names only the exception class when that throws);
		// the rows must add no cast of their own.
		\WPVIP\SSO\Preflight\build_config();
		$validation            = self::$to_string_calls;
		self::$to_string_calls = 0;

		$output = self::cli_output( [ new \WPVIP\SSO\CLI(), 'status' ] );
		$rows   = array_column( $output[0][2], 'value', 'key' );

		$this->assertSame( sprintf( $shown, get_debug_type( $value ) ), $rows['idp_sso_url'] );
		$this->assertSame( 'https://idp.example.gov/metadata', $rows['idp_entity_id'], 'the other rows are unaffected' );
		$this->assertStringNotContainsString( 'SENTPW', (string) json_encode( $output ) );
		$this->assertStringNotContainsString( 'secret/path', (string) json_encode( $output ) );
		$this->assertSame( $validation, self::$to_string_calls, 'no __toString() ran outside php-saml validation' );
		$this->assertNotContains( 'error', array_column( $output, 0 ), 'the command did not end in an error' );
	}

	/**
	 * @dataProvider non_string_values
	 */
	public function test_the_status_ability_shows_a_non_string_url_as_its_type_only( string $mode, string $shown ): void {
		self::$to_string_calls = 0;
		$value                 = self::non_string_value( $mode );
		$this->settings_filter_sets( [ 'idp', 'entityId' ], $value );

		$status = \WPVIP\SSO\Abilities\status();

		$this->assertSame( sprintf( $shown, get_debug_type( $value ) ), $status['idp_entity_id'] );
		$this->assertIsString( $status['idp_entity_id'], 'the output schema says string' );
		$this->assertStringNotContainsString( 'SENTPW', (string) json_encode( $status ) );
		$this->assertSame( 0, self::$to_string_calls, 'no __toString() ran' );
	}

	/** An object where an array is expected (`sp`, `idp`) is not a fatal either. */
	public function test_status_survives_an_object_in_place_of_a_config_section(): void {
		$this->settings_filter_sets( [ 'idp' ], new \stdClass() );
		add_filter( 'vip_simple_saml_settings', function ( $settings ) {
			$settings['sp'] = new \stdClass();
			return $settings;
		}, 60 );

		$output = self::cli_output( [ new \WPVIP\SSO\CLI(), 'status' ] );
		$rows   = array_column( $output[0][2], 'value', 'key' );

		foreach ( [ 'sp_entity_id', 'acs_url', 'idp_entity_id', 'idp_sso_url' ] as $row ) {
			$this->assertSame( '-', $rows[ $row ], $row );
		}
		$this->assertSame( 'no', $rows['sp_cert_configured'] );

		$status = \WPVIP\SSO\Abilities\status();
		$this->assertSame( '', $status['idp_entity_id'] );
		$this->assertSame( '', $status['acs_url'] );
	}

	public function test_terminal_safe_never_casts_an_object_or_array(): void {
		self::$to_string_calls = 0;

		$this->assertSame( '(array)', \WPVIP\SSO\Preflight\terminal_safe( [ 'SENTPW' ] ) );
		$this->assertSame( '(stdClass)', \WPVIP\SSO\Preflight\terminal_safe( new \stdClass() ) );
		$this->assertStringNotContainsString( 'SENTPW', \WPVIP\SSO\Preflight\terminal_safe( self::non_string_value( 'tostring_cred' ) ) );
		$this->assertStringStartsWith( '(class@anonymous', \WPVIP\SSO\Preflight\terminal_safe( self::non_string_value( 'throws' ) ) );
		$this->assertSame( 0, self::$to_string_calls );
		$this->assertSame( '7', \WPVIP\SSO\Preflight\terminal_safe( 7 ) );
		$this->assertSame( '', \WPVIP\SSO\Preflight\terminal_safe( null ) );
	}

	// --- two-factor keys (0.17.0) ----------------------------

	public function test_status_ability_reports_the_two_factor_step_off_by_default(): void {
		$status = \WPVIP\SSO\Abilities\status();

		$this->assertFalse( $status['require_2fa'] );
		$this->assertSame( 'all', $status['two_factor_scope'] );
		$this->assertSame( 'refuse', $status['two_factor_unenrolled'] );
		$this->assertIsBool( $status['two_factor_available'] );
	}

	/**
	 * Runs whether or not the Two Factor stand-in is loaded: the ability, the
	 * TwoFactor namespace and preflight all answer from one API list.
	 */
	public function test_status_two_factor_availability_follows_the_shared_api_list(): void {
		$expected = ! \WPVIP\SSO\Preflight\two_factor_api_missing();

		$this->assertSame( $expected, \WPVIP\SSO\TwoFactor\available() );
		$this->assertSame( $expected, \WPVIP\SSO\Abilities\status()['two_factor_available'] );
	}

	public function test_status_two_factor_keys_come_from_the_two_factor_functions_when_loaded(): void {
		if ( ! function_exists( 'WPVIP\\SSO\\TwoFactor\\required' ) ) {
			$this->markTestSkipped( 'src/two-factor.php (PA-vip-sso-207) is not loaded.' );
		}

		$GLOBALS['__wp_options']['vip_simple_saml_settings'] = [ 'require_2fa' => true, 'two_factor_scope' => 'admins', 'two_factor_unenrolled' => 'enroll' ];

		$status = \WPVIP\SSO\Abilities\status();

		$this->assertTrue( $status['require_2fa'] );
		$this->assertSame( 'admins', $status['two_factor_scope'] );
		$this->assertSame( 'enroll', $status['two_factor_unenrolled'] );
	}

	public function test_status_two_factor_keys_carry_no_secret_and_match_the_schema_types(): void {
		$this->register_all();
		$properties = $GLOBALS['__wp_abilities']['vip-sso/status']['output_schema']['properties'];
		$status     = \WPVIP\SSO\Abilities\status();

		$this->assertSame( 'boolean', $properties['require_2fa']['type'] );
		$this->assertSame( 'string', $properties['two_factor_scope']['type'] );
		$this->assertSame( 'string', $properties['two_factor_unenrolled']['type'] );
		$this->assertSame( 'boolean', $properties['two_factor_available']['type'] );
		$this->assertIsBool( $status['require_2fa'] );
		$this->assertIsString( $status['two_factor_scope'] );
		$this->assertIsString( $status['two_factor_unenrolled'] );
		$this->assertIsBool( $status['two_factor_available'] );
	}
}
