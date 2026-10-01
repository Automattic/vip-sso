<?php
/**
 * PA-vip-sso-009 acceptance (PresAux QA): `wp vip-sso preflight` survives
 * bad filter values, prints safely, and redacts the two remaining userinfo
 * shapes, with no output change on a healthy site.
 *
 * Written from the ticket's Expected Output and Acceptance Criteria only,
 * not from the implementation. Configuration is driven the way
 * tests/PreflightTest.php drives it (real env vars, the shimmed option
 * store, Config\finalize() on wpsimplesaml_config behind a stand-in for
 * upstream's UI builder), so a vip_simple_saml_settings filter runs exactly
 * where it runs at sign-in.
 *
 * Expected Output 8 compares against a golden report captured from
 * release/0.5.0 at 7e05ba2 (tests/Acceptance/fixtures/pa009-golden-reports.json)
 * built from a public-only certificate fixture and a fixed clock. Only
 * plugin_version is normalized, so a version bump at release does not
 * break it. To recapture on the base commit only:
 * PA009_WRITE_GOLDEN=1 vendor/bin/phpunit --filter golden tests/Acceptance/PA009PreflightRobustnessTest.php
 *
 * Traceability: vault Projects/vip-sso/reports/qa-plan-followups.md.
 */

use PHPUnit\Framework\TestCase;

use function WPVIP\SSO\Preflight\redact_userinfo;
use function WPVIP\SSO\Preflight\run;
use function WPVIP\SSO\Preflight\table_rows;
use function WPVIP\SSO\Preflight\terminal_safe;

use const WPVIP\SSO\Preflight\CHECK_IDS;
use const WPVIP\SSO\Security\NAME_ID_INDEX_OPTION;

/** A custom exception class, so detail.error_class is checked as a name, not as "Exception". */
class PA009SentinelException extends \RuntimeException {}

class PA009PreflightRobustnessTest extends TestCase {

	private const NOT_TEXT_SUFFIX = ' in the final SAML settings is not a text value, usually set by a vip_simple_saml_settings filter.';
	private const GUARD_MESSAGE   = 'This check could not run: the SSO settings hold a value of an unexpected type. Review custom vip_simple_saml_settings and wpsimplesaml_config filter code.';
	private const SECRET_SENTINEL = 'pa009-exception-message-sentinel';
	private const GOLDEN          = __DIR__ . '/fixtures/pa009-golden-reports.json';
	private const GOLDEN_CERT     = __DIR__ . '/fixtures/pa009-golden-idp-cert.pem';

	/** @var array|null */
	private static $pair = null;

	/** @var string|null */
	private $previous_error_log = null;

	protected function setUp(): void {
		$this->clear_env();

		$GLOBALS['__wp_options']          = [];
		$GLOBALS['__wp_site_options']     = [];
		$GLOBALS['__wp_is_multisite']     = false;
		$GLOBALS['__wp_filters']          = [];
		$GLOBALS['__wp_current_blog']     = 1;
		$GLOBALS['__wp_cron']             = [];
		$GLOBALS['__wp_http_requests']    = [];
		$GLOBALS['__wp_http_responses']   = [];
		$GLOBALS['__wp_write_calls']      = [];
		$GLOBALS['__vip_env']             = [];
		$GLOBALS['__upstream_config']     = [];
		$GLOBALS['__wp_environment_type'] = 'production';
		unset( $GLOBALS['wp_filter'], $GLOBALS['__wp_home_url'] );

		$GLOBALS['__wp_roles'] = [
			'administrator' => [ 'manage_options' => true, 'edit_posts' => true, 'read' => true ],
			'editor'        => [ 'edit_posts' => true, 'edit_others_posts' => true, 'read' => true ],
			'author'        => [ 'edit_posts' => true, 'read' => true ],
			'subscriber'    => [ 'read' => true ],
		];

		add_filter( 'wpsimplesaml_config', function () {
			return $GLOBALS['__upstream_config'];
		}, 10 );
		add_filter( 'wpsimplesaml_config', 'WPVIP\\SSO\\Config\\finalize', 20 );
		add_filter( 'wpsimplesaml_force', 'WPVIP\\SSO\\Security\\force_sso', 20 );

		$GLOBALS['wp_filter']['wpcom_vip_use_custom_sso'] = (object) [
			'callbacks' => [ 10 => [ 'cb0' => [ 'function' => 'WPVIP\\SSO\\Security\\custom_sso_for_platform_2fa', 'accepted_args' => 1 ] ] ],
		];
		$GLOBALS['__wp_site_options'][ NAME_ID_INDEX_OPTION ] = [ 'cursor' => 10, 'done' => true ];

		// env_json() logs invalid JSON; keep the console clean.
		$this->previous_error_log = (string) ini_get( 'error_log' );
		ini_set( 'error_log', (string) tempnam( sys_get_temp_dir(), 'pa009' ) );
	}

	protected function tearDown(): void {
		$log = (string) ini_get( 'error_log' );
		ini_set( 'error_log', (string) $this->previous_error_log );
		@unlink( $log ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged

		$this->clear_env();
		unset( $GLOBALS['wp_filter'], $GLOBALS['__wp_home_url'], $GLOBALS['__wp_environment_type'] );
		$GLOBALS['__wp_filters']      = [];
		$GLOBALS['__wp_options']      = [];
		$GLOBALS['__wp_site_options'] = [];
		$GLOBALS['__wp_is_multisite'] = false;
		$GLOBALS['__wp_current_blog'] = 1;
	}

	private function clear_env(): void {
		$names = array_merge( [ 'VIP_SAML_KILL_SWITCH' ], array_keys( \WPVIP\SSO\config_key_map() ) );

		foreach ( $names as $name ) {
			foreach ( [ $name, \WPVIP\SSO\env_var_name( $name ) ] as $var ) {
				putenv( $var );
				unset( $_ENV[ $var ] );
			}
		}
	}

	// ------------------------------------------------------------------
	// Fixtures
	// ------------------------------------------------------------------

	/** A runtime throwaway keypair as bare base64 bodies. */
	private static function pair(): array {
		if ( null === self::$pair ) {
			$pkey = openssl_pkey_new( [ 'private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA ] );
			$csr  = openssl_csr_new( [ 'CN' => 'pa009' ], $pkey );
			$x509 = openssl_csr_sign( $csr, null, $pkey, 3650, [], random_int( 1, PHP_INT_MAX ) );
			openssl_x509_export( $x509, $cert );
			openssl_pkey_export( $pkey, $key );
			self::$pair = [ 'cert' => self::body( $cert ), 'key' => self::body( $key ) ];
		}
		return self::$pair;
	}

	private static function body( string $pem ): string {
		return implode( '', array_filter( explode( "\n", $pem ), fn( $l ) => false === strpos( $l, '-----' ) ) );
	}

	private function configure_idp_env( ?string $cert = null ): void {
		putenv( 'VIP_SAML_IDP_ENTITY_ID=https://idp.example.gov/metadata' );
		putenv( 'VIP_SAML_IDP_SSO_URL=https://idp.example.gov/sso' );
		putenv( 'VIP_SAML_IDP_SLO_URL=https://idp.example.gov/slo' );
		putenv( 'VIP_SAML_IDP_CERT=' . ( $cert ?? self::pair()['cert'] ) );
	}

	/** Register a vip_simple_saml_settings filter that sets one dotted path to $value. */
	private function settings_filter_sets( string $path, $value ): void {
		add_filter( 'vip_simple_saml_settings', function ( $config ) use ( $path, $value ) {
			$ref = &$config;
			foreach ( explode( '.', $path ) as $part ) {
				if ( ! isset( $ref[ $part ] ) || ! is_array( $ref[ $part ] ) ) {
					$ref[ $part ] = $ref[ $part ] ?? [];
				}
				$ref = &$ref[ $part ];
			}
			$ref = $value;
			return $config;
		}, 100 );
	}

	private function check( array $report, string $id ): array {
		foreach ( $report['checks'] as $check ) {
			if ( $id === $check['id'] ) {
				return $check;
			}
		}
		$this->fail( "no check with id {$id}" );
	}

	/** run(), plus the invariants every run must hold: no throw, every id once, in order. */
	private function run_ok( array $args = [] ): array {
		$report = run( $args );

		$this->assertSame( CHECK_IDS, array_column( $report['checks'], 'id' ), 'every CHECK_IDS id once, in order' );
		$this->assertSame( count( CHECK_IDS ), array_sum( $report['summary'] ), 'summary counts every check' );
		$this->assertNotFalse( json_encode( $report ), 'the report encodes as JSON' );

		return $report;
	}

	private static function out( array $report ): string {
		return json_encode( $report, JSON_UNESCAPED_SLASHES ) . "\n" . json_encode( table_rows( $report ), JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE );
	}

	// ------------------------------------------------------------------
	// Expected Output 1: an object as the ACS URL
	// ------------------------------------------------------------------

	public function test_eo1_object_acs_url_fails_only_sp_endpoints_with_the_not_text_message(): void {
		$this->configure_idp_env();
		$this->settings_filter_sets( 'sp.assertionConsumerService.url', new \stdClass() );

		$report = $this->run_ok();
		$sp     = $this->check( $report, 'sp_endpoints' );

		$this->assertSame( 'fail', $sp['status'] );
		$this->assertSame( 'The ACS URL' . self::NOT_TEXT_SUFFIX, $sp['message'] );
		$this->assertFalse( $report['ready'], 'exit 1, not 255' );
		$this->assertSame( 'pass', $this->check( $report, 'kill_switch' )['status'] );

		foreach ( $report['checks'] as $check ) {
			if ( 'sp_endpoints' !== $check['id'] ) {
				$this->assertNotSame( self::GUARD_MESSAGE, $check['message'], "{$check['id']} reports normally" );
			}
		}
	}

	// ------------------------------------------------------------------
	// Expected Output 2: arrays in the SLO URL, SP cert, SP key
	// ------------------------------------------------------------------

	/** @dataProvider provide_named_text_fields */
	public function test_eo2_array_in_a_named_field_fails_its_check_with_no_warning( string $path, string $check_id, string $label ): void {
		$this->configure_idp_env();
		$this->settings_filter_sets( $path, [ 'not', 'a', 'string' ] );

		$report = $this->run_ok();
		$check  = $this->check( $report, $check_id );

		$this->assertSame( 'fail', $check['status'], "{$path} as an array fails {$check_id}" );
		$this->assertStringContainsString( $label . self::NOT_TEXT_SUFFIX, $check['message'] );
	}

	public static function provide_named_text_fields(): array {
		return [
			'IdP SLO URL'    => [ 'idp.singleLogoutService.url', 'idp_endpoints', 'The IdP single logout URL' ],
			'SP certificate' => [ 'sp.x509cert', 'sp_keypair', 'The SP certificate' ],
			'SP private key' => [ 'sp.privateKey', 'sp_keypair', 'The SP private key' ],
			'ACS URL'        => [ 'sp.assertionConsumerService.url', 'sp_endpoints', 'The ACS URL' ],
		];
	}

	/**
	 * AC3: null for "anything else", which includes booleans, objects (even
	 * Stringable ones), and closures, in every field whose cast the AC lists.
	 *
	 * @dataProvider provide_non_text_values_in_every_cast_field
	 */
	public function test_ac3_non_text_values_in_every_cast_field_never_warn_or_throw( string $path, string $check_id, $value ): void {
		$this->configure_idp_env();
		$this->settings_filter_sets( $path, $value );

		$report = $this->run_ok();

		$this->assertSame( 'fail', $this->check( $report, $check_id )['status'], "{$path} non-text fails {$check_id}" );
		$this->assertFalse( $report['ready'] );
		$this->assertStringContainsString( 'is not a text value', json_encode( $report ), 'the not-text message names the field' );
	}

	public static function provide_non_text_values_in_every_cast_field(): array {
		$fields = [
			'idp.entityId'                    => 'config',
			'sp.entityId'                     => 'sp_endpoints',
			'idp.singleSignOnService.url'     => 'idp_endpoints',
			'idp.singleLogoutService.url'     => 'idp_endpoints',
			'sp.assertionConsumerService.url' => 'sp_endpoints',
			'sp.x509cert'                     => 'sp_keypair',
			'sp.privateKey'                   => 'sp_keypair',
		];
		$values = [
			'array'      => [ 'x' ],
			'stdClass'   => new \stdClass(),
			'true'       => true,
			'stringable' => new class() {
				public function __toString(): string {
					return 'https://example.com/sso/verify/';
				}
			},
		];

		$cases = [];
		foreach ( $fields as $path => $check ) {
			foreach ( $values as $type => $value ) {
				$cases[ "{$path} {$type}" ] = [ $path, $check, $value ];
			}
		}
		return $cases;
	}

	/** AC3: ints and floats are text (their string form), null is ''. */
	public function test_ac3_int_acs_url_is_stringified_and_reported_as_a_mismatch_not_as_non_text(): void {
		$this->configure_idp_env();
		$this->settings_filter_sets( 'sp.assertionConsumerService.url', 12345 );

		$sp = $this->check( $this->run_ok(), 'sp_endpoints' );

		$this->assertSame( 'fail', $sp['status'] );
		$this->assertStringNotContainsString( 'is not a text value', $sp['message'], 'an int has a string form' );
		$this->assertStringContainsString( '12345', $sp['message'], 'the mismatch names the ACS URL as text' );
	}

	public function test_ac3_null_slo_url_reads_as_empty_not_as_non_text(): void {
		$this->configure_idp_env();
		$this->settings_filter_sets( 'idp.singleLogoutService.url', null );

		$idp = $this->check( $this->run_ok(), 'idp_endpoints' );

		$this->assertStringNotContainsString( 'is not a text value', $idp['message'], 'null is treated as unset' );
		$this->assertStringContainsString( 'single logout URL is not configured', $idp['message'] );
	}

	// ------------------------------------------------------------------
	// Expected Output 3: a check that throws
	// ------------------------------------------------------------------

	/** @dataProvider provide_throwables */
	public function test_eo3_a_throwing_check_fails_alone_with_the_class_name_only( \Throwable $thrown, string $class ): void {
		$this->configure_idp_env();
		// check_force_sso() is the only check that applies wpsimplesaml_force.
		add_filter( 'wpsimplesaml_force', function () use ( $thrown ) {
			throw $thrown;
		}, 30 );

		$report = $this->run_ok();
		$force  = $this->check( $report, 'force_sso' );

		$this->assertSame( 'fail', $force['status'] );
		$this->assertSame( self::GUARD_MESSAGE, $force['message'] );
		$this->assertSame( $class, $force['detail']['error_class'] ?? null, 'detail.error_class is the class name' );
		$this->assertStringNotContainsString( self::SECRET_SENTINEL, self::out( $report ), 'the exception message is never printed (JSON or table)' );

		foreach ( [ 'kill_switch', 'config', 'idp_certificate', 'idp_endpoints', 'sp_endpoints', 'role_map', 'vip_support', 'two_factor', 'name_id_index' ] as $id ) {
			$this->assertNotSame( self::GUARD_MESSAGE, $this->check( $report, $id )['message'], "{$id} still ran" );
		}
		$this->assertSame( 'pass', $this->check( $report, 'config' )['status'], 'checks after a throwing one keep their real result' );
	}

	public static function provide_throwables(): array {
		return [
			'custom exception' => [ new PA009SentinelException( self::SECRET_SENTINEL ), 'PA009SentinelException' ],
			'TypeError'        => [ new \TypeError( self::SECRET_SENTINEL ), 'TypeError' ],
			'Error'            => [ new \Error( self::SECRET_SENTINEL ), 'Error' ],
		];
	}

	public function test_eo3_throw_from_get_role_path_fails_role_map_only(): void {
		$this->configure_idp_env();
		putenv( 'VIP_SAML_ROLE_MAP={"Editors":"editor"}' );
		// A role registry whose entry is not an array makes a role lookup blow up
		// in shim code exactly as a broken custom role registry would.
		$GLOBALS['__wp_roles']['editor'] = new class() {
			public function __get( $name ) {
				throw new PA009SentinelException( 'pa009-exception-message-sentinel' );
			}
		};
		add_filter( 'vip_simple_saml_settings', function ( $config ) {
			return $config;
		} );

		try {
			$report = $this->run_ok();
		} catch ( \Throwable $e ) {
			$this->fail( 'run() let a ' . get_class( $e ) . ' escape: one check must fail, not the run' );
		}

		$this->assertStringNotContainsString( self::SECRET_SENTINEL, self::out( $report ) );
		$this->assertSame( 'pass', $this->check( $report, 'kill_switch' )['status'] );
	}

	// ------------------------------------------------------------------
	// Expected Output 4: wpsimplesaml_config throws
	// ------------------------------------------------------------------

	public function test_eo4_a_throwing_config_filter_fails_config_and_skips_config_checks(): void {
		$this->configure_idp_env();
		add_filter( 'wpsimplesaml_config', function () {
			throw new PA009SentinelException( self::SECRET_SENTINEL );
		}, 15 );

		$report = $this->run_ok();
		$config = $this->check( $report, 'config' );

		$this->assertSame( 'fail', $config['status'] );
		$this->assertSame( 'The SSO configuration could not be built: a settings filter threw PA009SentinelException.', $config['message'] );
		foreach ( [ 'idp_certificate', 'idp_endpoints', 'sp_endpoints', 'name_id_index' ] as $id ) {
			$this->assertSame( 'skip', $this->check( $report, $id )['status'], "{$id} skips without a config" );
		}
		$this->assertStringNotContainsString( self::SECRET_SENTINEL, self::out( $report ) );
	}

	public function test_eo4_build_config_reports_filter_threw_not_an_upstream_error(): void {
		add_filter( 'wpsimplesaml_config', function () {
			throw new \LogicException( self::SECRET_SENTINEL );
		}, 15 );

		$built = \WPVIP\SSO\Preflight\build_config();

		$this->assertSame( [], $built['config'] );
		$this->assertSame( 'filter_threw', $built['error_code'] );
		$this->assertFalse( $built['upstream_error'] );
		$this->assertNull( $built['settings'] );
		$this->assertStringNotContainsString( self::SECRET_SENTINEL, (string) $built['error'] );
	}

	// ------------------------------------------------------------------
	// Expected Output 5: bidi and zero-width characters
	// ------------------------------------------------------------------

	public function test_eo5_bidi_and_zero_width_characters_are_stripped_from_table_rows_and_kept_in_json(): void {
		$this->configure_idp_env();
		$group = "Ops\u{202E}nimdA\u{200B}x\u{FEFF}y\u{2066}z\u{2028}w";
		putenv( 'VIP_SAML_ROLE_MAP=' . json_encode( [ $group => 'administrator' ] ) );

		$report = $this->run_ok();
		$role   = $this->check( $report, 'role_map' );
		$this->assertStringContainsString( $group, $role['message'], 'the report data is unchanged (precondition: the group is in the message)' );
		$this->assertStringContainsString( '\u202e', json_encode( $report ), 'JSON carries it escaped' );

		foreach ( table_rows( $report ) as $row ) {
			foreach ( $row as $cell ) {
				foreach ( [ "\u{202E}", "\u{200B}", "\u{FEFF}", "\u{2066}", "\u{2028}" ] as $char ) {
					$this->assertStringNotContainsString( $char, $cell, sprintf( 'U+%04X stripped from table rows', mb_ord( $char ) ) );
				}
			}
		}
	}

	/** @dataProvider provide_format_characters */
	public function test_ac4_terminal_safe_removes_every_format_character( string $char ): void {
		$this->assertSame( 'ab', terminal_safe( 'a' . $char . 'b' ), sprintf( 'U+%04X removed', mb_ord( $char ) ) );
	}

	public static function provide_format_characters(): array {
		$cases = [];
		foreach ( array_merge( range( 0x202A, 0x202E ), range( 0x2066, 0x2069 ), range( 0x200B, 0x200F ), [ 0xFEFF, 0x061C, 0x00AD, 0x2060 ] ) as $cp ) {
			$cases[ sprintf( 'U+%04X', $cp ) ] = [ mb_chr( $cp, 'UTF-8' ) ];
		}
		return $cases;
	}

	public function test_ac4_line_and_paragraph_separators_become_spaces(): void {
		$this->assertSame( 'a b c', terminal_safe( "a\u{2028}b\u{2029}c" ) );
		$this->assertSame( 'a b c d', terminal_safe( "a\nb\tc\r\nd" ), 'other line breaks still become spaces' );
	}

	public function test_ac4_ordinary_unicode_and_c0_c1_handling_are_unchanged(): void {
		$this->assertSame( "caf\u{00E9} \u{4E2D}\u{6587} \u{05E9}\u{05DC}\u{05D5}\u{05DD}", terminal_safe( "caf\u{00E9} \u{4E2D}\u{6587} \u{05E9}\u{05DC}\u{05D5}\u{05DD}" ), 'letters in any script survive' );
		$this->assertSame( '[31mred', terminal_safe( "\x1B[31mred" ), 'ESC still removed' );
		$this->assertSame( 'ab', terminal_safe( "a\u{009B}b" ), 'C1 CSI still removed' );
	}

	public function test_ac4_invalid_utf8_branch_is_unchanged(): void {
		// Measured on 7e05ba2: the invalid-UTF-8 branch drops C0, DEL and every byte >= 0x80, keeps ASCII.
		$this->assertSame( 'ok(abc', terminal_safe( "ok\xC3\x28abc\x1B\xE2\x80\xAE" ) );
	}

	// ------------------------------------------------------------------
	// Expected Output 6 and 7: redaction
	// ------------------------------------------------------------------

	/** @dataProvider provide_eo6_shapes */
	public function test_eo6_redact_userinfo_removes_the_password( string $url, string $password ): void {
		$out = redact_userinfo( $url );

		$this->assertStringNotContainsString( $password, $out );
		$this->assertStringContainsString( '[redacted]@', $out );
		$this->assertStringContainsString( 'idp.example.com', $out, 'the host stays visible' );
	}

	public static function provide_eo6_shapes(): array {
		return [
			'scheme-less, / in password'  => [ 'admin:se/cret@idp.example.com/sso', 'se/cret' ],
			'scheme-less, # in password'  => [ 'admin:se#cret@idp.example.com', 'se#cret' ],
			'five-digit password then /'  => [ 'https://u:12345/x@idp.example.com/', ':12345' ],
			'scheme-less, ? in password'  => [ 'admin:se?cret@idp.example.com/sso', 'se?cret' ],
			'scheme-less, \\ in password' => [ 'admin:se\\cret@idp.example.com/sso', 'se\\cret' ],
			'one-digit password then #'   => [ 'https://u:7#x@idp.example.com/', ':7#' ],
		];
	}

	/** @dataProvider provide_eo6_shapes */
	public function test_eo6_password_is_absent_from_json_and_table_end_to_end( string $url, string $password ): void {
		$this->configure_idp_env();
		putenv( 'VIP_SAML_IDP_SLO_URL=' . $url );

		$report = $this->run_ok();

		$this->assertStringNotContainsString( $password, self::out( $report ), 'not in JSON, not in the table' );
	}

	/** @dataProvider provide_eo7_controls */
	public function test_eo7_controls_are_unchanged( string $in, string $out ): void {
		$this->assertSame( $out, redact_userinfo( $in ) );
	}

	/** Every case of PreflightTest::provide_redaction_shapes() at 7e05ba2 (frozen copy), plus the two EO7 controls. */
	public static function provide_eo7_controls(): array {
		return [
			'plain'                     => [ 'https://u:p@h/', 'https://[redacted]@h/' ],
			'upper scheme'              => [ 'HTTPS://u:p@h/', 'HTTPS://[redacted]@h/' ],
			'multi @'                   => [ 'https://a@b@h/', 'https://[redacted]@h/' ],
			'leading space'             => [ '  https://u:p@h/', '  https://[redacted]@h/' ],
			'scheme-relative'           => [ '//u:p@h/', '//[redacted]@h/' ],
			'backslashes'               => [ 'https:\\\\u:p@h/', 'https:\\\\[redacted]@h/' ],
			'single slash'              => [ 'https:/u:p@h/', 'https:/[redacted]@h/' ],
			'no slashes'                => [ 'https:u:p@h/', 'https:[redacted]@h/' ],
			'nbsp prefix'               => [ "\xC2\xA0https://u:p@h/", "\xC2\xA0https://[redacted]@h/" ],
			'bom prefix'                => [ "\xEF\xBB\xBFhttps://u:p@h/", "\xEF\xBB\xBFhttps://[redacted]@h/" ],
			'zwsp prefix'               => [ "\xE2\x80\x8Bhttps://u:p@h/", "\xE2\x80\x8Bhttps://[redacted]@h/" ],
			'invalid utf-8'             => [ "\xC3https://u:p@h/", "\xC3https://[redacted]@h/" ],
			'quote prefix'              => [ '"https://u:p@h/', '"https://[redacted]@h/' ],
			'angle brackets'            => [ '<https://u:p@h/>', '<https://[redacted]@h/>' ],
			'space in slashes'          => [ 'https: //u:p@h/', 'https: //[redacted]@h/' ],
			'pw #'                      => [ 'https://u:se#cret@h/', 'https://[redacted]@h/' ],
			'pw /'                      => [ 'https://u:se/cret@h/', 'https://[redacted]@h/' ],
			'pw ?'                      => [ 'https://u:se?cret@h/', 'https://[redacted]@h/' ],
			'pw \\'                     => [ 'https://u:se\\cret@h/', 'https://[redacted]@h/' ],
			'pw @ and #'                => [ 'https://u:s@e#cret@h/', 'https://[redacted]@h/' ],
			'pw 6 digits /'             => [ 'https://u:123456/x@h/', 'https://[redacted]@h/' ],
			'pw, path @, over-redacted' => [ 'https://u:p@h/p@x', 'https://[redacted]@x' ],
			'pw # then path @'          => [ 'https://u:p#q@h/p@x', 'https://[redacted]@x' ],
			'path @'                    => [ '/srv/a@b/idp.xml', '/srv/a@b/idp.xml' ],
			'relative path @'           => [ 'srv/a@b/idp.xml', 'srv/a@b/idp.xml' ],
			'windows path @'            => [ 'C:\\srv\\a@b\\idp.xml', 'C:\\srv\\a@b\\idp.xml' ],
			'port, path @'              => [ 'https://h:8443/p@x', 'https://h:8443/p@x' ],
			'port, query @'             => [ 'https://h:8443?q=@x', 'https://h:8443?q=@x' ],
			'ipv6, path @'              => [ 'https://[::1]:8443/p@x', 'https://[::1]:8443/p@x' ],
			'urn'                       => [ 'urn:oasis:names:tc:SAML', 'urn:oasis:names:tc:SAML' ],
			'url path @'                => [ 'https://h/p@x', 'https://h/p@x' ],
			'query @'                   => [ 'https://h?q=@x', 'https://h?q=@x' ],
			'fragment @'                => [ 'https://h#@x', 'https://h#@x' ],
			'EO7 dotted host, port, path @' => [ 'https://idp.example.com:8443/p@team', 'https://idp.example.com:8443/p@team' ],
			'EO7 max port, path @'      => [ 'https://h:65535/p@x', 'https://h:65535/p@x' ],
			'edge: port, path @ dotted' => [ 'https://idp.example.com:443/realms/a@b.example', 'https://idp.example.com:443/realms/a@b.example' ],
		];
	}

	// ------------------------------------------------------------------
	// Expected Output 8: no output change on a healthy site
	// ------------------------------------------------------------------

	private function golden_reports(): array {
		$cert = (string) file_get_contents( self::GOLDEN_CERT );
		$info = openssl_x509_parse( $cert );
		$now  = (int) $info['validFrom_time_t'] + 86400;
		$out  = [];

		$this->configure_idp_env( self::body( $cert ) );
		$out['healthy'] = $this->normalized( run( [ 'now' => $now ] ) );

		// The custom SSO Base URL path exercises the untrailingslash refactor.
		$GLOBALS['__wp_options']['sso_sp_base'] = 'https://sso.customer.example/';
		$GLOBALS['__upstream_config']           = [
			'sp'  => [
				'entityId'                 => 'https://sso.customer.example/',
				'assertionConsumerService' => [ 'url' => 'https://sso.customer.example/sso/verify' ],
				'singleLogoutService'      => [ 'url' => 'https://sso.customer.example/sso/sls' ],
			],
			'idp' => [
				'entityId'            => 'https://ui-idp.example.org/metadata',
				'singleSignOnService' => [ 'url' => 'https://ui-idp.example.org/sso' ],
				'x509cert'            => self::body( $cert ),
			],
		];
		$this->clear_env();
		$out['custom_base'] = $this->normalized( run( [ 'now' => $now, 'expiry_warn_days' => 60 ] ) );

		return $out;
	}

	/** crypto_posture results taken out by normalized(), per golden case, in call order. */
	private array $crypto_posture = [];

	private function normalized( array $report ): array {
		$report['plugin_version'] = '<VERSION>';

		// PA-vip-sso-010 added crypto_posture after this golden was captured
		// (Chris's ruling, option a): compare the other checks byte for byte
		// without it, and assert it on its own in the test below.
		$index = array_search( 'crypto_posture', array_column( $report['checks'], 'id' ), true );
		if ( false !== $index ) {
			$this->crypto_posture[] = $report['checks'][ $index ];
			$report['summary'][ $report['checks'][ $index ]['status'] ]--;
			array_splice( $report['checks'], $index, 1 );
		}

		return [
			'json'  => json_encode( $report, JSON_UNESCAPED_SLASHES ),
			'table' => json_encode( table_rows( $report ), JSON_UNESCAPED_SLASHES ),
		];
	}

	public function test_eo8_golden_reports_are_byte_identical_to_7e05ba2(): void {
		$actual = $this->golden_reports();

		if ( getenv( 'PA009_WRITE_GOLDEN' ) ) {
			file_put_contents( self::GOLDEN, json_encode( $actual, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES ) . "\n" );
			$this->markTestSkipped( 'golden written' );
		}

		$golden = json_decode( (string) file_get_contents( self::GOLDEN ), true );
		$this->assertIsArray( $golden, 'golden fixture present' );

		foreach ( [ 'healthy', 'custom_base' ] as $case ) {
			$this->assertSame( $golden[ $case ]['json'], $actual[ $case ]['json'], "{$case}: JSON report byte-identical" );
			$this->assertSame( $golden[ $case ]['table'], $actual[ $case ]['table'], "{$case}: table rows unchanged" );
		}

		$this->assertCount( 2, $this->crypto_posture, 'crypto_posture present in both golden cases' );
		foreach ( $this->crypto_posture as $check ) {
			$this->assertSame( 'pass', $check['status'] );
			$this->assertSame( 'Signature and digest algorithms are SHA-256 or stronger.', $check['message'] );
			$this->assertSame( [ 'signature_algorithm', 'digest_algorithm', 'want_assertions_encrypted', 'want_name_id_encrypted', 'require_aes_gcm', 'reject_unsolicited_responses', 'idp_trust' ], array_keys( $check['detail'] ) );
		}
	}

	// ------------------------------------------------------------------
	// AC6, AC7: imports and untrailingslashit
	// ------------------------------------------------------------------

	public function test_ac6_preflight_calls_no_fully_qualified_plugin_function_or_constant(): void {
		$tokens = token_get_all( (string) file_get_contents( dirname( __DIR__, 2 ) . '/src/preflight.php' ) );
		$hits   = [];

		foreach ( $tokens as $token ) {
			if ( is_array( $token ) && T_NAME_FULLY_QUALIFIED === $token[0] && 0 === stripos( $token[1], '\\WPVIP\\SSO\\' ) ) {
				$hits[] = $token[1] . ' (line ' . $token[2] . ')';
			}
		}

		$this->assertSame( [], $hits, 'every plugin function and constant is imported with use function / use const' );
	}

	public function test_ac6_the_eight_calls_and_version_are_imported(): void {
		$code = (string) file_get_contents( dirname( __DIR__, 2 ) . '/src/preflight.php' );

		foreach ( [ 'Config\\sp_home_url', 'Users\\effective_role_map', 'Dashboard\\is_enabled', 'Users\\fallback_role', 'Support\\is_enabled', 'Dashboard\\status', 'Security\\name_id_index_complete' ] as $fn ) {
			$this->assertMatchesRegularExpression( '/^use function WPVIP\\\\SSO\\\\' . preg_quote( $fn, '/' ) . '( as \w+)?;$/m', $code, "use function for {$fn}" );
		}
		$this->assertMatchesRegularExpression( '/^use const WPVIP\\\\SSO\\\\VERSION( as \w+)?;$/m', $code, 'use const for VERSION' );
	}

	public function test_ac7_untrailingslash_copy_is_gone_and_core_shim_matches_core(): void {
		$this->assertFalse( function_exists( 'WPVIP\\SSO\\Preflight\\untrailingslash' ), 'the local untrailingslash() copy is removed' );
		$this->assertTrue( function_exists( 'untrailingslashit' ), 'the unit bootstrap shims core untrailingslashit()' );
		$this->assertSame( 'https://h/p', untrailingslashit( 'https://h/p///' ) );
		$this->assertSame( 'https://h/p', untrailingslashit( "https://h/p/\\/\\" ), 'core also strips backslashes' );
		$this->assertSame( '', untrailingslashit( '/' ) );
	}

	public function test_ac7_acs_with_or_without_trailing_slash_still_matches(): void {
		$this->configure_idp_env();
		foreach ( [ 'https://example.com/sso/verify', 'https://example.com/sso/verify/', 'https://example.com/sso/verify//' ] as $acs ) {
			$GLOBALS['__wp_filters']['vip_simple_saml_settings'] = [];
			$this->settings_filter_sets( 'sp.assertionConsumerService.url', $acs );

			$this->assertSame( 'pass', $this->check( $this->run_ok(), 'sp_endpoints' )['status'], $acs );
		}
	}

	// ------------------------------------------------------------------
	// AC8 / AC5: docs
	// ------------------------------------------------------------------

	public function test_ac8_both_guides_state_the_sign_in_only_filter_limit(): void {
		$sentence = 'Preflight sees the settings as WP-CLI builds them.';

		foreach ( [ 'docs/guides/wp-cli.md', 'docs/guides/roll-out.md' ] as $doc ) {
			$text = (string) file_get_contents( dirname( __DIR__, 2 ) . '/' . $doc );
			$this->assertStringContainsString( $sentence, $text, $doc );
			$this->assertMatchesRegularExpression( '/is not visible to it/', $text, $doc );
		}
	}

	public function test_ac5_wp_cli_doc_describes_the_new_redaction_limit(): void {
		$text = (string) file_get_contents( dirname( __DIR__, 2 ) . '/docs/guides/wp-cli.md' );
		preg_match( '/^`detail` holds public facts only.*$/m', $text, $m );

		$this->assertNotEmpty( $m, 'the redaction paragraph exists' );
		$this->assertMatchesRegularExpression( '/five digits/', $m[0] );
		$this->assertMatchesRegularExpression( '/\bdot\b/', $m[0], 'the limit names the host-shape condition (no dot in the host after the @)' );
	}
}
