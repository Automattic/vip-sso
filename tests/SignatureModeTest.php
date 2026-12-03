<?php
/**
 * VIP_SAML_WANT_ASSERTIONS_SIGNED as a signature mode (PA-vip-sso-177, plan
 * 3.1): every row of the mode table, the default, the audit lines for each
 * code layer, and where the setting can come from.
 *
 * | value                                      | mode      | php-saml wantAssertionsSigned |
 * | unset, empty, false, 0, no, off, covering  | covering  | false                         |
 * | true, 1, yes, on, assertion                | assertion | true                          |
 * | anything else                              | assertion | true, config_value_ignored    |
 *
 * The signature-acceptance behavior of each mode, with real crypto, is in
 * CoveringSignatureTest and AssertionSignatureWrappingTest; the config source
 * rules are in Acceptance/PA030ConfigSourceSigningDowngradeTest; preflight's
 * signature_policy is in PreflightTest.
 */

use PHPUnit\Framework\TestCase;

use function WPVIP\SSO\Config\finalize;
use function WPVIP\SSO\Config\harden;
use function WPVIP\SSO\Config\parse_want_assertions_signed;
use function WPVIP\SSO\Config\signature_mode;
use function WPVIP\SSO\Config\want_assertions_signed;

use const WPVIP\SSO\Config\SIGNATURE_MODE_ASSERTION;
use const WPVIP\SSO\Config\SIGNATURE_MODE_COVERING;

class SignatureModeTest extends TestCase {

	private string $log_file = '';
	private $previous_log    = false;

	protected function setUp(): void {
		$this->log_file     = (string) tempnam( sys_get_temp_dir(), 'vip-sso-mode' );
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
		foreach ( [ 'VIP_SAML_WANT_ASSERTIONS_SIGNED', 'WPVIP_SSO_WANT_ASSERTIONS_SIGNED', 'VIP_SAML_IDP_ENTITY_ID', 'VIP_SAML_IDP_SSO_URL', 'VIP_SAML_IDP_CERT' ] as $name ) {
			putenv( $name );
			unset( $_ENV[ $name ] );
		}

		$GLOBALS['__vip_env']         = [];
		$GLOBALS['__wp_options']      = [];
		$GLOBALS['__wp_site_options'] = [];
		$GLOBALS['__wp_is_multisite'] = false;
		$GLOBALS['__wp_filters']      = [];

		// The once-per-request memory and the once-an-hour claim of Config\log_once().
		$GLOBALS['vip_sso_config_audit_logged'] = [];
		$GLOBALS['__wp_object_cache']           = [];
		$GLOBALS['__wp_cache_adds']             = [];
	}

	private function configure_idp_env(): void {
		putenv( 'VIP_SAML_IDP_ENTITY_ID=https://idp.example.gov/metadata' );
		putenv( 'VIP_SAML_IDP_SSO_URL=https://idp.example.gov/sso' );
		putenv( 'VIP_SAML_IDP_CERT=MIICtestcert' );
	}

	/** Audit lines written while $build runs. */
	private static function audit_lines( callable $build ): array {
		$log      = (string) tempnam( sys_get_temp_dir(), 'vip-sso-mode-lines' );
		$previous = ini_set( 'error_log', $log );

		try {
			$build();
		} finally {
			ini_set( 'error_log', (string) $previous );
		}

		$lines = file( $log, FILE_IGNORE_NEW_LINES ) ?: [];
		unlink( $log );

		return $lines;
	}

	private static function events( array $lines, string $event ): array {
		return array_values( array_filter( $lines, static fn( $line ) => false !== strpos( $line, '"event":"' . $event . '"' ) ) );
	}

	// --- The mode table ------------------------------------------------------

	public static function table_rows(): array {
		return [
			'unset'               => [ null, SIGNATURE_MODE_COVERING ],
			'empty string'        => [ '', SIGNATURE_MODE_COVERING ],
			'bool false'          => [ false, SIGNATURE_MODE_COVERING ],
			'false'               => [ 'false', SIGNATURE_MODE_COVERING ],
			'FALSE'               => [ 'FALSE', SIGNATURE_MODE_COVERING ],
			'0'                   => [ '0', SIGNATURE_MODE_COVERING ],
			'int 0'               => [ 0, SIGNATURE_MODE_COVERING ],
			'no'                  => [ 'no', SIGNATURE_MODE_COVERING ],
			'off'                 => [ ' Off ', SIGNATURE_MODE_COVERING ],
			'covering'            => [ 'covering', SIGNATURE_MODE_COVERING ],
			'Covering'            => [ ' Covering ', SIGNATURE_MODE_COVERING ],
			'bool true'           => [ true, SIGNATURE_MODE_ASSERTION ],
			'true'                => [ 'true', SIGNATURE_MODE_ASSERTION ],
			'TRUE'                => [ 'TRUE', SIGNATURE_MODE_ASSERTION ],
			'1'                   => [ '1', SIGNATURE_MODE_ASSERTION ],
			'int 1'               => [ 1, SIGNATURE_MODE_ASSERTION ],
			'yes'                 => [ 'yes', SIGNATURE_MODE_ASSERTION ],
			'on'                  => [ 'on', SIGNATURE_MODE_ASSERTION ],
			'assertion'           => [ 'assertion', SIGNATURE_MODE_ASSERTION ],
			'Assertion'           => [ 'Assertion', SIGNATURE_MODE_ASSERTION ],
		];
	}

	/** @dataProvider table_rows */
	public function test_the_parse_reads_every_row_of_the_table( $value, string $mode ): void {
		$this->assertSame( $mode, parse_want_assertions_signed( $value ) );
	}

	public static function unrecognized_values(): array {
		return [
			'typo flase'         => [ 'flase' ],
			'typo ture'          => [ 'ture' ],
			'nope'               => [ 'nope' ],
			'disabled'           => [ 'disabled' ],
			'2'                  => [ '2' ],
			'blank'              => [ ' ' ],
			'either'             => [ 'either' ],
			'both'               => [ 'both' ],
			'response'           => [ 'response' ],
			'array'              => [ [ 'covering' ] ],
			'object'             => [ (object) [ 'mode' => 'covering' ] ],
			'float 1.5'          => [ 1.5 ],
		];
	}

	/** @dataProvider unrecognized_values */
	public function test_the_parse_does_not_understand_anything_else( $value ): void {
		$this->assertNull( parse_want_assertions_signed( $value ) );
	}

	/** @dataProvider table_rows */
	public function test_each_row_builds_the_php_saml_setting_it_names( $value, string $mode ): void {
		if ( null !== $value && '' !== $value ) {
			putenv( 'VIP_SAML_WANT_ASSERTIONS_SIGNED=' . ( is_bool( $value ) ? ( $value ? 'true' : 'false' ) : ( is_scalar( $value ) ? (string) $value : '' ) ) );
		} elseif ( '' === $value ) {
			putenv( 'VIP_SAML_WANT_ASSERTIONS_SIGNED=' );
		}

		$built = harden( [] );

		$this->assertSame( SIGNATURE_MODE_ASSERTION === $mode, $built['security']['wantAssertionsSigned'] );
		$this->assertSame( $mode, signature_mode() );
		$this->assertSame( SIGNATURE_MODE_ASSERTION === $mode, want_assertions_signed() );
	}

	/** @dataProvider unrecognized_values */
	public function test_an_unrecognized_value_keeps_the_strict_mode_and_is_reported_without_its_value( $value ): void {
		if ( ! is_scalar( $value ) ) {
			// The environment carries strings only; the typed values come from a constant or VIP_SSO_CONFIG.
			$this->assertNull( parse_want_assertions_signed( $value ) );
			return;
		}

		putenv( 'VIP_SAML_WANT_ASSERTIONS_SIGNED=' . $value );

		$lines = self::audit_lines(
			function () {
				$this->assertSame( SIGNATURE_MODE_ASSERTION, signature_mode() );
				$this->assertTrue( harden( [] )['security']['wantAssertionsSigned'] );
			}
		);

		$ignored = self::events( $lines, 'config_value_ignored' );

		$this->assertCount( 1, $ignored, 'once per request' );
		$this->assertStringContainsString( '"name":"VIP_SAML_WANT_ASSERTIONS_SIGNED"', $ignored[0] );
		$this->assertStringNotContainsString( (string) $value, implode( "\n", array_map( static fn( $l ) => (string) preg_replace( '/^.*?vip-sso audit /', '', $l ), $lines ) ) );
	}

	// --- The default --------------------------------------------------------------

	public function test_the_default_is_the_covering_mode_with_no_audit_line(): void {
		$this->configure_idp_env();
		$config = null;

		$lines = self::audit_lines(
			static function () use ( &$config ) {
				$config = finalize( [] );
			}
		);

		$this->assertFalse( $config['security']['wantAssertionsSigned'] );
		$this->assertSame( [], $lines );
		$this->assertSame( SIGNATURE_MODE_COVERING, signature_mode() );
	}

	public function test_covering_by_name_or_by_false_is_not_a_downgrade(): void {
		$this->configure_idp_env();

		foreach ( [ 'covering', 'false', '0', 'off', 'no' ] as $value ) {
			putenv( 'VIP_SAML_WANT_ASSERTIONS_SIGNED=' . $value );
			$lines = self::audit_lines( static fn() => finalize( [] ) );

			$this->assertSame( [], self::events( $lines, 'assertion_signing_disabled' ), $value );
		}
	}

	/** The strict mode, untouched by code, is silent too. */
	public function test_the_assertion_mode_untouched_logs_nothing(): void {
		$this->configure_idp_env();
		putenv( 'VIP_SAML_WANT_ASSERTIONS_SIGNED=assertion' );
		$config = null;

		$lines = self::audit_lines(
			static function () use ( &$config ) {
				$config = finalize( [] );
			}
		);

		$this->assertTrue( $config['security']['wantAssertionsSigned'] );
		$this->assertSame( [], $lines );
	}

	// --- The sources ------------------------------------------------------------------

	public function test_each_source_decides_the_mode(): void {
		$this->configure_idp_env();

		$GLOBALS['__vip_env']['WPVIP_SSO_WANT_ASSERTIONS_SIGNED'] = 'assertion';
		$this->assertTrue( finalize( [] )['security']['wantAssertionsSigned'], 'Dashboard variable' );

		$GLOBALS['__vip_env']['WPVIP_SSO_WANT_ASSERTIONS_SIGNED'] = 'covering';
		$this->assertFalse( finalize( [] )['security']['wantAssertionsSigned'], 'Dashboard variable, covering' );

		$GLOBALS['__vip_env'] = [];
		putenv( 'WPVIP_SSO_WANT_ASSERTIONS_SIGNED=assertion' );
		$this->assertTrue( finalize( [] )['security']['wantAssertionsSigned'], 'process variable under the WPVIP_SSO_ name' );
		putenv( 'WPVIP_SSO_WANT_ASSERTIONS_SIGNED' );

		putenv( 'VIP_SAML_WANT_ASSERTIONS_SIGNED=on' );
		$this->assertTrue( finalize( [] )['security']['wantAssertionsSigned'], 'legacy server variable' );
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_the_constant_decides_the_mode(): void {
		$this->configure_idp_env();
		define( 'VIP_SAML_WANT_ASSERTIONS_SIGNED', 'assertion' );
		putenv( 'VIP_SAML_WANT_ASSERTIONS_SIGNED=covering' );

		$this->assertTrue( finalize( [] )['security']['wantAssertionsSigned'], 'the constant outranks the server variable' );
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_vip_sso_config_decides_the_mode_by_name(): void {
		$this->configure_idp_env();
		define( 'VIP_SSO_CONFIG', [ 'want_assertions_signed' => 'assertion' ] );

		$this->assertTrue( finalize( [] )['security']['wantAssertionsSigned'] );
	}

	// --- Audit lines per layer ------------------------------------------------------------

	/** A code layer that leaves wantAssertionsSigned off when the setting chose the strict mode is the downgrade. */
	public function test_the_downgrade_is_audited_per_layer_only_from_the_assertion_mode(): void {
		$this->configure_idp_env();
		putenv( 'VIP_SAML_WANT_ASSERTIONS_SIGNED=assertion' );

		$ui = [
			'sp'       => [ 'entityId' => 'https://example.com/', 'assertionConsumerService' => [ 'url' => 'https://example.com/sso/verify' ] ],
			'idp'      => [ 'entityId' => 'https://ui-idp.example.org/metadata', 'singleSignOnService' => [ 'url' => 'https://ui-idp.example.org/sso' ], 'x509cert' => 'MIICuicert' ],
			'security' => [ 'wantAssertionsSigned' => false ],
		];

		$lines = self::audit_lines( static fn() => finalize( $ui ) );

		$this->assertCount( 1, self::events( $lines, 'assertion_signing_disabled' ) );
		$this->assertStringContainsString( '"name":"wpsimplesaml_config"', $lines[0] );

		// The same incoming key under the covering default is the default: no line.
		putenv( 'VIP_SAML_WANT_ASSERTIONS_SIGNED=covering' );
		$this->reset_state();
		$this->configure_idp_env();
		putenv( 'VIP_SAML_WANT_ASSERTIONS_SIGNED=covering' );
		$lines = self::audit_lines( static fn() => finalize( $ui ) );

		$this->assertSame( [], self::events( $lines, 'assertion_signing_disabled' ) );
	}

	public function test_a_layer_that_makes_the_covering_mode_stricter_is_silent(): void {
		$this->configure_idp_env();
		add_filter(
			'vip_simple_saml_settings',
			static function ( $config ) {
				$config['security']['wantAssertionsSigned'] = true;
				return $config;
			}
		);

		$config = null;
		$lines  = self::audit_lines(
			static function () use ( &$config ) {
				$config = finalize( [] );
			}
		);

		$this->assertTrue( $config['security']['wantAssertionsSigned'] );
		$this->assertSame( [], $lines );
	}

	/** Preflight reads the same model: the mode names what php-saml will apply. */
	public function test_the_integration_manifest_describes_a_mode_not_a_boolean(): void {
		$manifest = json_decode( (string) file_get_contents( dirname( __DIR__ ) . '/integration.json' ), true );
		$by_key   = array_column( $manifest['config']['keys'], null, 'key' );

		$this->assertSame( 'string', $by_key['want_assertions_signed']['type'] );
		$this->assertStringContainsString( '`covering`', $by_key['want_assertions_signed']['description'] );
		$this->assertStringContainsString( '`assertion`', $by_key['want_assertions_signed']['description'] );
		$this->assertStringContainsString( 'cannot be turned off', $by_key['want_assertions_signed']['description'] );
		$this->assertStringNotContainsString( "\u{2014}", $by_key['want_assertions_signed']['description'] );
	}

	/** SP metadata advertises what php-saml will apply. */
	public function test_sp_metadata_advertises_the_mode_php_saml_applies(): void {
		$this->assertFalse( harden( [] )['security']['wantAssertionsSigned'], 'covering, WantAssertionsSigned="false"' );

		putenv( 'VIP_SAML_WANT_ASSERTIONS_SIGNED=true' );
		$this->assertTrue( harden( [] )['security']['wantAssertionsSigned'], 'assertion, WantAssertionsSigned="true"' );
	}
}
