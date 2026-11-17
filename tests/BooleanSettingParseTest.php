<?php
/**
 * Boolean settings are parsed strictly (red-team 0.12.1 PR-03, validated as
 * V-03 and V-08, PA-vip-sso-157).
 *
 * Before this, every boolean setting but VIP_SAML_FORCE and
 * VIP_SAML_WANT_ASSERTIONS_SIGNED was read with a parse where anything other
 * than true/1/yes/on meant off. For the two settings whose default is on,
 * VIP_SAML_NETWORK_MODE and VIP_SAML_SIGN_REQUESTS, a typo or a blank value
 * therefore turned the protection off without a trace: a network moved to the
 * per-site options (forced SSO and the lockdown lift) and requests stopped
 * being signed. Now only the eight recognized spellings decide. An empty or
 * unrecognized value is ignored, the default applies, one
 * `config_value_ignored` line names the setting, and preflight warns.
 *
 * These are the configuration cells the red team found no test exercised.
 */

use PHPUnit\Framework\TestCase;

use function WPVIP\SSO\Config\finalize;
use function WPVIP\SSO\Preflight\check_config_sources;
use function WPVIP\SSO\Security\block_alt_auth_when_forced;
use function WPVIP\SSO\Security\force_sso;
use function WPVIP\SSO\Users\add_users_to_site;
use function WPVIP\SSO\Users\manage_roles;
use function WPVIP\SSO\env_bool;
use function WPVIP\SSO\env_flag;
use function WPVIP\SSO\ignored_boolean_settings;
use function WPVIP\SSO\network_mode;
use function WPVIP\SSO\parse_flag;

use const WPVIP\SSO\BOOLEAN_SETTINGS;

class BooleanSettingParseTest extends TestCase {

	/** Values no boolean setting understands. The first two are blank. */
	private const UNREADABLE = [ '', ' ', 'enabled', 'network', 'ture', '2', 'null', 'disabled', 'y' ];

	private string $log_file = '';

	/** @var string|false */
	private $previous_log = false;

	protected function setUp(): void {
		$this->log_file     = (string) tempnam( sys_get_temp_dir(), 'vip-sso-bool' );
		$this->previous_log = ini_set( 'error_log', $this->log_file );
		$this->reset_state();
	}

	protected function tearDown(): void {
		$this->reset_state();
		ini_set( 'error_log', (string) $this->previous_log );

		if ( $this->log_file && file_exists( $this->log_file ) ) {
			unlink( $this->log_file );
		}
	}

	private function reset_state(): void {
		$names = array_merge( BOOLEAN_SETTINGS, [ 'VIP_SAML_FORCE', 'VIP_SAML_ROLE_MAP', 'VIP_SAML_IDP_ENTITY_ID', 'VIP_SAML_IDP_SSO_URL', 'VIP_SAML_IDP_CERT', 'VIP_SAML_SP_CERT', 'VIP_SAML_SP_KEY' ] );

		foreach ( $names as $name ) {
			foreach ( [ $name, (string) \WPVIP\SSO\env_var_name( $name ) ] as $var ) {
				putenv( $var );
				unset( $_ENV[ $var ] );
			}
		}

		$GLOBALS['__vip_env']         = [];
		$GLOBALS['__wp_filters']      = [];
		$GLOBALS['__wp_options']      = [];
		$GLOBALS['__wp_site_options'] = [];
		$GLOBALS['__wp_is_multisite'] = false;
		$GLOBALS['__wp_current_blog'] = 1;
	}

	/** A network-mode multisite with Force Redirect saved on Network Settings and nothing on the site. */
	private function forced_network(): void {
		$GLOBALS['__wp_is_multisite'] = true;
		$GLOBALS['__wp_site_options'] = [ 'sso_enabled' => 'force' ];
		$GLOBALS['__wp_options']      = [];
		add_filter( 'wpsimplesaml_network_activated', 'WPVIP\\SSO\\network_mode', 10 );
		add_filter( 'wpsimplesaml_force', 'WPVIP\\SSO\\Security\\force_sso', 20 );
	}

	/** @return string[] The `vip-sso audit` JSON of every line written so far. */
	private function audit(): array {
		$lines = [];

		foreach ( file( $this->log_file, FILE_IGNORE_NEW_LINES ) ?: [] as $line ) {
			$at = strpos( $line, 'vip-sso audit ' );

			if ( false !== $at ) {
				$lines[] = substr( $line, $at + 14 );
			}
		}

		return $lines;
	}

	private static function sp_keypair(): array {
		$pkey = openssl_pkey_new( [ 'private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA ] );
		$csr  = openssl_csr_new( [ 'CN' => 'unit-test-sp' ], $pkey );
		$x509 = openssl_csr_sign( $csr, null, $pkey, 1 );
		openssl_x509_export( $x509, $cert );
		openssl_pkey_export( $pkey, $key );
		$strip = fn( $pem ) => implode( '', array_filter( explode( "\n", $pem ), fn( $l ) => false === strpos( $l, '-----' ) ) );

		return [ $strip( $cert ), $strip( $key ) ];
	}

	public static function unreadable_values(): array {
		$cases = [];

		foreach ( self::UNREADABLE as $value ) {
			$cases[ var_export( $value, true ) ] = [ $value ];
		}

		return $cases;
	}

	// --- the parse -----------------------------------------------------------

	/** @dataProvider parsed_values */
	public function test_only_the_eight_spellings_and_real_booleans_are_recognized( $raw, ?bool $expected ): void {
		$this->assertSame( $expected, parse_flag( $raw ) );
		$this->assertSame( $expected, \WPVIP\SSO\Config\parse_force( $raw ), 'the same rule VIP_SAML_FORCE has had since PA-050' );
	}

	public static function parsed_values(): array {
		return [
			'true'          => [ 'true', true ],
			'1'             => [ '1', true ],
			'yes'           => [ 'yes', true ],
			'on'            => [ 'on', true ],
			'false'         => [ 'false', false ],
			'0'             => [ '0', false ],
			'no'            => [ 'no', false ],
			'off'           => [ 'off', false ],
			'case and space' => [ ' TRUE ', true ],
			'OFF'           => [ 'Off', false ],
			'boolean true'  => [ true, true ],
			'boolean false' => [ false, false ],
			'integer 1'     => [ 1, true ],
			'integer 0'     => [ 0, false ],
			'empty'         => [ '', null ],
			'blank'         => [ "  \t", null ],
			'enabled'       => [ 'enabled', null ],
			'ture'          => [ 'ture', null ],
			'2'             => [ '2', null ],
			'null'          => [ null, null ],
			'an array'      => [ [ 'true' ], null ],
		];
	}

	public function test_every_boolean_read_in_src_names_a_listed_setting(): void {
		$read = [];

		foreach ( glob( dirname( __DIR__ ) . '/src/*.php' ) as $file ) {
			preg_match_all( "/\\benv_(?:bool|flag)\\(\\s*'(VIP_SAML_[A-Z0-9_]+)'/", (string) file_get_contents( $file ), $m );
			$read = array_merge( $read, $m[1] );
		}

		$read   = array_values( array_unique( $read ) );
		$listed = BOOLEAN_SETTINGS;
		sort( $read );
		sort( $listed );

		$this->assertSame( $listed, $read, 'BOOLEAN_SETTINGS is every setting src/ reads as a boolean, so preflight warns for each' );
	}

	// --- VIP_SAML_NETWORK_MODE (PR-03, V-03) -----------------------------------

	/** @dataProvider unreadable_values */
	public function test_an_unrecognized_or_blank_network_mode_keeps_network_mode_and_forcing_on( string $raw ): void {
		$this->forced_network();
		putenv( 'VIP_SAML_NETWORK_MODE=' . $raw );

		$this->assertTrue( network_mode( false ), 'the default, network mode, applies' );
		$this->assertTrue( (bool) apply_filters( 'wpsimplesaml_network_activated', false ) );
		$this->assertTrue( force_sso( false ), 'Force Redirect saved on Network Settings still applies' );
		$this->assertFalse( block_alt_auth_when_forced( true ), 'application passwords and XML-RPC stay closed' );
	}

	/** @dataProvider recognized_false_values */
	public function test_a_recognized_false_still_selects_per_site_mode( string $raw ): void {
		$this->forced_network();
		putenv( 'VIP_SAML_NETWORK_MODE=' . $raw );

		$this->assertFalse( network_mode( true ) );
		$this->assertSame( [], $this->audit(), 'a recognized value is not an ignored one' );
	}

	public static function recognized_false_values(): array {
		return [ 'false' => [ 'false' ], '0' => [ '0' ], 'no' => [ 'no' ], 'off' => [ 'OFF ' ] ];
	}

	public function test_a_recognized_true_and_an_unset_value_are_network_mode_with_no_audit_line(): void {
		$this->forced_network();

		$this->assertTrue( network_mode( false ), 'not set' );

		putenv( 'VIP_SAML_NETWORK_MODE=yes' );
		$this->assertTrue( network_mode( false ) );
		$this->assertSame( [], $this->audit() );
	}

	public function test_a_single_site_is_never_asked(): void {
		putenv( 'VIP_SAML_NETWORK_MODE=enabled' );

		$this->assertFalse( network_mode( false ) );
		$this->assertTrue( network_mode( true ), 'upstream\'s own answer passes through' );
		$this->assertSame( [], $this->audit(), 'the setting is not read, so nothing is ignored' );
	}

	/**
	 * One process per value: log_once() keeps its once-per-request state in a static.
	 *
	 * @dataProvider unreadable_values
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_an_ignored_network_mode_writes_one_config_value_ignored_line_without_the_value( string $raw ): void {
		$this->forced_network();
		putenv( 'VIP_SAML_NETWORK_MODE=' . $raw );

		network_mode( false );
		network_mode( false );
		force_sso( false );

		$this->assertSame( [ '{"event":"config_value_ignored","name":"VIP_SAML_NETWORK_MODE","site_id":1}' ], $this->audit(), 'one line per request, the name only' );
	}

	/**
	 * A constant defined blank, the legacy vip-config.php bridge case (V-03).
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_a_constant_defined_blank_is_ignored_too(): void {
		define( 'VIP_SAML_NETWORK_MODE', '' );
		$this->forced_network();

		$this->assertTrue( network_mode( false ) );
		$this->assertTrue( force_sso( false ) );
		$this->assertSame( [ '{"event":"config_value_ignored","name":"VIP_SAML_NETWORK_MODE","site_id":1}' ], $this->audit() );
		$this->assertSame( [ 'VIP_SAML_NETWORK_MODE' ], ignored_boolean_settings() );
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_an_unrecognized_value_in_vip_sso_config_is_ignored_too(): void {
		define( 'VIP_SSO_CONFIG', [ 'network_mode' => 'enabled' ] );
		$this->forced_network();

		$this->assertSame( 'enabled', \WPVIP\SSO\env( 'VIP_SAML_NETWORK_MODE' ), 'the value is delivered' );
		$this->assertTrue( network_mode( false ) );
		$this->assertTrue( force_sso( false ) );
		$this->assertSame( [ '{"event":"config_value_ignored","name":"VIP_SAML_NETWORK_MODE","site_id":1}' ], $this->audit() );
	}

	public function test_an_unrecognized_dashboard_variable_is_ignored_too(): void {
		$this->forced_network();
		$GLOBALS['__vip_env']['WPVIP_SSO_NETWORK_MODE'] = 'ture';

		$this->assertSame( 'ture', \WPVIP\SSO\env( 'VIP_SAML_NETWORK_MODE' ) );
		$this->assertTrue( network_mode( false ) );
		$this->assertTrue( force_sso( false ) );
	}

	/** @dataProvider unreadable_values */
	public function test_preflight_warns_about_an_ignored_network_mode_by_name_only( string $raw ): void {
		$this->forced_network();
		putenv( 'VIP_SAML_NETWORK_MODE=' . $raw );

		$check = check_config_sources( [ 'idp' => [ 'entityId' => 'https://idp.example.test/' ] ] );

		$this->assertSame( 'warn', $check['status'] );
		$this->assertStringContainsString( 'VIP_SAML_NETWORK_MODE is empty or not a recognized value (use true or false) and is ignored, so the default applies and a config_value_ignored audit line is written. For VIP_SAML_NETWORK_MODE the default is network mode: SSO reads the Network Settings.', $check['message'] );
		$this->assertSame( [ 'VIP_SAML_NETWORK_MODE' ], $check['detail']['ignored_values'] );

		if ( '' !== trim( $raw ) ) {
			$this->assertStringNotContainsString( '"' . $raw . '"', (string) json_encode( $check ), 'never the value' );
		}
	}

	public function test_preflight_says_nothing_for_recognized_or_unset_values(): void {
		$this->forced_network();

		foreach ( [ null, 'true', 'false', '0', 'ON' ] as $raw ) {
			putenv( null === $raw ? 'VIP_SAML_NETWORK_MODE' : 'VIP_SAML_NETWORK_MODE=' . $raw );

			$check = check_config_sources( [ 'idp' => [ 'entityId' => 'https://idp.example.test/' ] ] );

			$this->assertStringNotContainsString( 'not a recognized value', $check['message'], var_export( $raw, true ) );
			$this->assertArrayNotHasKey( 'ignored_values', $check['detail'] );
		}

		$this->assertSame( [], $this->audit(), 'and preflight\'s own read writes no line' );
	}

	// --- VIP_SAML_SIGN_REQUESTS (V-08) -----------------------------------------

	/** @dataProvider unreadable_values */
	public function test_an_unrecognized_or_blank_sign_requests_keeps_request_signing_on( string $raw ): void {
		putenv( 'VIP_SAML_IDP_ENTITY_ID=https://idp.example.gov/metadata' );
		putenv( 'VIP_SAML_IDP_SSO_URL=https://idp.example.gov/sso' );
		putenv( 'VIP_SAML_IDP_CERT=MIICtestcert' );
		[ $cert, $key ] = self::sp_keypair();
		putenv( 'VIP_SAML_SP_CERT=' . $cert );
		putenv( 'VIP_SAML_SP_KEY=' . $key );
		putenv( 'VIP_SAML_SIGN_REQUESTS=' . $raw );

		$security = finalize( [] )['security'];

		$this->assertTrue( $security['authnRequestsSigned'], 'the default, signed, applies' );
		$this->assertTrue( $security['logoutRequestSigned'] );
		$this->assertTrue( $security['logoutResponseSigned'] );
		$this->assertSame( [ 'VIP_SAML_SIGN_REQUESTS' ], ignored_boolean_settings() );
	}

	public function test_a_recognized_false_still_turns_request_signing_off(): void {
		putenv( 'VIP_SAML_IDP_ENTITY_ID=https://idp.example.gov/metadata' );
		putenv( 'VIP_SAML_IDP_SSO_URL=https://idp.example.gov/sso' );
		putenv( 'VIP_SAML_IDP_CERT=MIICtestcert' );
		[ $cert, $key ] = self::sp_keypair();
		putenv( 'VIP_SAML_SP_CERT=' . $cert );
		putenv( 'VIP_SAML_SP_KEY=' . $key );
		putenv( 'VIP_SAML_SIGN_REQUESTS=off' );

		$security = finalize( [] )['security'];

		$this->assertFalse( $security['authnRequestsSigned'] );
		$this->assertFalse( $security['logoutRequestSigned'] );
		$this->assertFalse( $security['logoutResponseSigned'] );
		$this->assertSame( [], ignored_boolean_settings() );
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_an_ignored_sign_requests_writes_one_config_value_ignored_line(): void {
		putenv( 'VIP_SAML_SIGN_REQUESTS=ture' );

		$this->assertTrue( env_bool( 'VIP_SAML_SIGN_REQUESTS', true ) );
		$this->assertTrue( env_bool( 'VIP_SAML_SIGN_REQUESTS', true ) );
		$this->assertSame( [ '{"event":"config_value_ignored","name":"VIP_SAML_SIGN_REQUESTS"}' ], $this->audit() );
	}

	/**
	 * VIP_SAML_ALLOW_VIP_SUPPORT is the one boolean whose settings field is
	 * not consulted for an unrecognized value: VIP Support stays out, which is
	 * not the field's default (on). Preflight must not say "the default
	 * applies" and leave it there (0.12.1 fix batch 2 reconcile).
	 */
	public function test_preflight_says_vip_support_stays_off_for_an_ignored_allow_vip_support(): void {
		putenv( 'VIP_SAML_ALLOW_VIP_SUPPORT=ture' );
		$GLOBALS['__wp_options'][ \WPVIP\SSO\OPTION_NAME ] = [ 'allow_vip_support' => true ];

		try {
			$check = \WPVIP\SSO\Preflight\check_config_sources();

			$this->assertFalse( \WPVIP\SSO\Support\is_enabled(), 'what the site does' );
			$this->assertSame( 'warn', $check['status'] );
			$this->assertStringEndsWith( ' VIP_SAML_ALLOW_VIP_SUPPORT is the exception: VIP Support access stays off, whatever the settings screen says, until it is set to true or false or removed.', $check['message'] );
			$this->assertSame( [ 'VIP_SAML_ALLOW_VIP_SUPPORT' ], $check['detail']['ignored_values'] );
			$this->assertStringNotContainsString( 'ture', (string) json_encode( $check ) );

			putenv( 'VIP_SAML_ALLOW_VIP_SUPPORT=false' );
			$this->assertStringNotContainsString( 'is the exception', \WPVIP\SSO\Preflight\check_config_sources()['message'] );
		} finally {
			putenv( 'VIP_SAML_ALLOW_VIP_SUPPORT' );
			unset( $GLOBALS['__wp_options'][ \WPVIP\SSO\OPTION_NAME ] );
		}
	}

	public function test_preflight_warns_about_an_ignored_sign_requests_and_lists_several_names(): void {
		putenv( 'VIP_SAML_SIGN_REQUESTS=' );
		putenv( 'VIP_SAML_REJECT_UNSOLICITED=enabled' );

		$check = check_config_sources( [ 'idp' => [ 'entityId' => 'https://idp.example.test/' ] ] );

		$this->assertSame( 'warn', $check['status'] );
		$this->assertStringContainsString( 'VIP_SAML_SIGN_REQUESTS, VIP_SAML_REJECT_UNSOLICITED are empty or not a recognized value (use true or false) and are ignored, so the default applies', $check['message'] );
		$this->assertStringNotContainsString( 'the default is network mode', $check['message'] );
		$this->assertSame( [ 'VIP_SAML_SIGN_REQUESTS', 'VIP_SAML_REJECT_UNSOLICITED' ], $check['detail']['ignored_values'] );
	}

	// --- every other boolean setting -------------------------------------------

	/** @dataProvider every_boolean_setting_and_unreadable_value */
	public function test_an_unrecognized_or_blank_value_of_any_boolean_setting_is_ignored( string $name, string $raw ): void {
		putenv( $name . '=' . $raw );

		$this->assertNull( env_flag( $name, false ), 'it decides nothing' );
		$this->assertTrue( env_bool( $name, true ), 'so a default of on applies' );
		$this->assertFalse( env_bool( $name, false ), 'and a default of off applies' );
		$this->assertSame( [ $name ], ignored_boolean_settings(), 'and preflight is told the name' );
	}

	public static function every_boolean_setting_and_unreadable_value(): array {
		$cases = [];

		foreach ( BOOLEAN_SETTINGS as $name ) {
			foreach ( [ '', ' ', 'enabled', 'ture' ] as $raw ) {
				$cases[ $name . ' ' . var_export( $raw, true ) ] = [ $name, $raw ];
			}
		}

		return $cases;
	}

	/**
	 * @dataProvider every_boolean_setting
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_an_ignored_value_of_any_boolean_setting_writes_one_line_naming_it( string $name ): void {
		putenv( $name . '=enabled' );

		env_bool( $name );
		env_flag( $name );

		$this->assertSame( [ '{"event":"config_value_ignored","name":"' . $name . '"}' ], $this->audit() );
	}

	public static function every_boolean_setting(): array {
		return array_combine( BOOLEAN_SETTINGS, array_map( fn( $name ) => [ $name ], BOOLEAN_SETTINGS ) );
	}

	public function test_a_read_that_only_describes_the_setting_writes_no_line(): void {
		putenv( 'VIP_SAML_REJECT_UNSOLICITED=enabled' );

		$this->assertNull( env_flag( 'VIP_SAML_REJECT_UNSOLICITED', false ) );
		$this->assertSame( [ 'VIP_SAML_REJECT_UNSOLICITED' ], ignored_boolean_settings() );
		$this->assertSame( [], $this->audit() );
	}

	/** @dataProvider unreadable_values */
	public function test_an_ignored_manage_roles_leaves_the_role_map_and_the_screen_to_decide( string $raw ): void {
		putenv( 'VIP_SAML_MANAGE_ROLES=' . $raw );

		$this->assertFalse( manage_roles( false ), 'no role map, screen off: off' );
		$this->assertSame( 'forced', manage_roles( 'forced' ), 'the screen value passes through' );

		putenv( 'VIP_SAML_ROLE_MAP={"CMS-Editors":"editor"}' );
		$this->assertTrue( manage_roles( false ), 'a role map still turns role management on; before this a typo turned it off' );
	}

	public function test_a_recognized_manage_roles_still_decides(): void {
		putenv( 'VIP_SAML_ROLE_MAP={"CMS-Editors":"editor"}' );

		putenv( 'VIP_SAML_MANAGE_ROLES=false' );
		$this->assertFalse( manage_roles( true ) );

		putenv( 'VIP_SAML_MANAGE_ROLES=1' );
		$this->assertTrue( manage_roles( false ) );
	}

	/** @dataProvider unreadable_values */
	public function test_an_ignored_add_users_to_site_leaves_the_screen_to_decide( string $raw ): void {
		putenv( 'VIP_SAML_ADD_USERS_TO_SITE=' . $raw );

		$this->assertTrue( add_users_to_site( true ), 'upstream\'s value passes through' );

		$GLOBALS['__wp_options'][ \WPVIP\SSO\OPTION_NAME ] = [ 'add_users_to_site' => false ];
		$this->assertFalse( add_users_to_site( true ), 'the settings screen decides' );

		putenv( 'VIP_SAML_ADD_USERS_TO_SITE=true' );
		$this->assertTrue( add_users_to_site( false ), 'a recognized value still wins' );
	}
}
