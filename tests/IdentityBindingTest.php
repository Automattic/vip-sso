<?php
/**
 * PA-vip-sso-026: an account is bound to the NameID that signed in to it
 * (src/identity.php), strict by default.
 *
 * Step 1: the VIP_SAML_IDENTITY_BINDING setting and its mode parsing.
 *
 * Tests that assert on a once-per-request audit line run in a separate
 * process, because Config\log_once() keeps its guard in a static, and tests
 * that define a constant do too, because a constant cannot be undone. Every
 * value below is a literal string.
 */

use PHPUnit\Framework\TestCase;

use function WPVIP\SSO\config_key_map;
use function WPVIP\SSO\env;
use function WPVIP\SSO\Identity\binding_mode;
use function WPVIP\SSO\Identity\parse_binding_mode;

class IdentityBindingTest extends TestCase {

	private const NAME = 'VIP_SAML_IDENTITY_BINDING';
	private const ALIAS = 'WPVIP_SSO_IDENTITY_BINDING';

	protected function setUp(): void {
		$this->reset_state();
	}

	protected function tearDown(): void {
		$this->reset_state();
	}

	private function reset_state(): void {
		putenv( self::NAME );
		putenv( self::ALIAS );
		unset( $_ENV[ self::NAME ], $_ENV[ self::ALIAS ] );
		$GLOBALS['__vip_env']         = [];
		$GLOBALS['__wp_filters']      = [];
		$GLOBALS['__wp_current_blog'] = 1;
	}

	/** Run $fn with error_log() pointed at a temp file; return what was logged. */
	private static function audit_log_of( callable $fn ): string {
		$log      = (string) tempnam( sys_get_temp_dir(), 'vipsso' );
		$previous = ini_set( 'error_log', $log );

		try {
			$fn();
		} finally {
			ini_set( 'error_log', (string) $previous );
		}

		$text = (string) file_get_contents( $log );
		unlink( $log );

		return $text;
	}

	/** Audit lines of one event in $log. */
	private static function lines_for( string $log, string $event ): array {
		return array_values( array_filter(
			explode( "\n", $log ),
			static fn( $line ) => false !== strpos( $line, '"event":"' . $event . '"' )
		) );
	}

	// --- the setting: parsing -------------------------------------------------

	/** @dataProvider provide_modes */
	public function test_parse_binding_mode( $raw, ?string $expected ): void {
		$this->assertSame( $expected, parse_binding_mode( $raw ) );
	}

	public static function provide_modes(): array {
		return [
			'not set'                 => [ null, 'strict' ],
			'empty'                   => [ '', 'strict' ],
			'blank'                   => [ "  \t", 'strict' ],
			'strict'                  => [ 'strict', 'strict' ],
			'first-login'             => [ 'first-login', 'first-login' ],
			'off'                     => [ 'off', 'off' ],
			'upper case'              => [ 'STRICT', 'strict' ],
			'mixed case'              => [ 'First-Login', 'first-login' ],
			'padded'                  => [ '  off ', 'off' ],
			'padded with a newline'   => [ "first-login\n", 'first-login' ],
			'underscore is not a mode' => [ 'first_login', null ],
			'typo'                    => [ 'stict', null ],
			'a boolean word'          => [ 'false', null ],
			'zero'                    => [ '0', null ],
			'boolean true'            => [ true, null ],
			'boolean false'           => [ false, null ],
			'integer'                 => [ 1, null ],
			'array'                   => [ [ 'off' ], null ],
		];
	}

	public function test_the_default_is_strict(): void {
		$this->assertSame( 'strict', binding_mode() );
	}

	public function test_each_mode_is_read_from_the_environment(): void {
		foreach ( [ 'strict', 'first-login', 'off' ] as $mode ) {
			putenv( self::NAME . '=' . $mode );
			$this->assertSame( $mode, binding_mode( false ), $mode );
		}
	}

	public function test_the_wpvip_sso_alias_is_read(): void {
		putenv( self::ALIAS . '=off' );

		$this->assertSame( 'off', binding_mode( false ) );
	}

	public function test_a_vip_dashboard_environment_variable_is_read(): void {
		$GLOBALS['__vip_env'][ self::ALIAS ] = 'first-login';

		$this->assertSame( 'first-login', binding_mode( false ) );
	}

	public function test_a_padded_mixed_case_value_is_understood(): void {
		putenv( self::NAME . '=  OFF ' );

		$this->assertSame( 'off', binding_mode( false ) );
	}

	public function test_the_key_is_in_the_config_key_map(): void {
		$this->assertSame( 'identity_binding', config_key_map()[ self::NAME ] ?? null );
	}

	public function test_a_config_source_filter_cannot_set_it(): void {
		// A plugin-added source answers for every other setting name here...
		add_filter( 'vip_simple_saml_config_source', static fn( $sourced, $name ) => 'off', 10 );

		$this->assertSame( 'off', env( 'VIP_SAML_SOME_OTHER_SETTING' ), 'the filter is live for ordinary settings' );
		// ...but never for this one: weakening the binding is a downgrade.
		$this->assertNull( env( self::NAME ) );
		$this->assertSame( 'strict', binding_mode( false ) );
	}

	/**
	 * Separate process: a constant cannot be undone.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_the_constant_beats_the_environment_variable(): void {
		putenv( self::ALIAS . '=strict' );
		define( self::NAME, 'off' );

		$this->assertSame( 'off', binding_mode( false ) );
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_the_vip_sso_config_key_beats_the_constant(): void {
		define( self::NAME, 'off' );
		define( 'VIP_SSO_CONFIG', [ 'identity_binding' => 'first-login' ] );

		$this->assertSame( 'first-login', binding_mode( false ) );
	}

	// --- the setting: audit ---------------------------------------------------

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_an_unrecognized_value_applies_strict_and_logs_the_name_once(): void {
		putenv( self::NAME . '=lax-secretish' );
		$modes = [];

		$log = self::audit_log_of( function () use ( &$modes ) {
			$modes[] = binding_mode();
			$modes[] = binding_mode();
			$modes[] = binding_mode();
		} );

		$this->assertSame( [ 'strict', 'strict', 'strict' ], $modes );
		$lines = self::lines_for( $log, 'config_value_ignored' );
		$this->assertCount( 1, $lines, 'once per request' );
		$this->assertStringContainsString( '"name":"' . self::NAME . '"', $lines[0] );
		$this->assertStringNotContainsString( 'secretish', $log, 'the value is never logged' );
		$this->assertSame( [], self::lines_for( $log, 'identity_binding_relaxed' ), 'strict applies, so nothing is relaxed' );
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_a_read_only_caller_writes_no_audit_line(): void {
		putenv( self::NAME . '=lax-secretish' );

		$log = self::audit_log_of( function () {
			binding_mode( false );
		} );

		$this->assertSame( '', $log );
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_off_leaves_one_relaxed_line_per_request(): void {
		putenv( self::NAME . '=off' );

		$log = self::audit_log_of( function () {
			binding_mode();
			binding_mode();
		} );

		$lines = self::lines_for( $log, 'identity_binding_relaxed' );
		$this->assertCount( 1, $lines );
		$this->assertStringContainsString( '"name":"off"', $lines[0] );
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_first_login_leaves_one_relaxed_line_per_request(): void {
		putenv( self::NAME . '=first-login' );

		$log = self::audit_log_of( function () {
			binding_mode();
			binding_mode();
		} );

		$lines = self::lines_for( $log, 'identity_binding_relaxed' );
		$this->assertCount( 1, $lines );
		$this->assertStringContainsString( '"name":"first-login"', $lines[0] );
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_strict_leaves_no_relaxed_line(): void {
		putenv( self::NAME . '=strict' );

		$log = self::audit_log_of( function () {
			binding_mode();
		} );

		$this->assertSame( '', $log );
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_on_multisite_the_relaxed_line_names_the_site(): void {
		$GLOBALS['__wp_is_multisite'] = true;
		$GLOBALS['__wp_current_blog'] = 4;
		putenv( self::NAME . '=off' );

		$log = self::audit_log_of( function () {
			binding_mode();
		} );

		$this->assertStringContainsString( '"site_id":4', $log );
		$GLOBALS['__wp_is_multisite'] = false;
	}
}
