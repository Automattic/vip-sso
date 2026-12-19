<?php
/**
 * Acceptance (PresAux QA): `wp vip-sso preflight` survives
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
 * Updated in verify round 1 to SecUnit's "009 redaction FINAL" ruling
 * (vault Projects/vip-sso/README.md): an @ anywhere prints only an
 * http(s):// scheme plus [redacted]; otherwise ?[redacted] / #[redacted];
 * table output shows invisible characters as <U+XXXX>; new guard wording.
 *
 * Traceability: vault Projects/vip-sso/reports/qa-plan-followups.md and
 * reports/qa--r1-update.md.
 */

use PHPUnit\Framework\TestCase;

use function WPVIP\SSO\Preflight\redact_userinfo;
use function WPVIP\SSO\Preflight\run;
use function WPVIP\SSO\Preflight\table_rows;
use function WPVIP\SSO\Preflight\terminal_safe;

use const WPVIP\SSO\Preflight\CHECK_IDS;

/** A custom exception class, so detail.error_class is checked as a name, not as "Exception". */
class PA009SentinelException extends \RuntimeException {}

class PA009PreflightRobustnessTest extends TestCase {

	private const NOT_TEXT_SUFFIX = ' in the final SAML settings is not a text value, usually set by a vip_simple_saml_settings filter.';
	// Wording per SecUnit's "009 redaction FINAL" ruling, taken from feat/ e7508db src/preflight.php.
	private const GUARD_MESSAGE    = 'This check could not run: it stopped with an error. The usual cause is a custom vip_simple_saml_settings, wpsimplesaml_config, or other SSO filter that sets a value of an unexpected type or throws; review that code. If there is none, report this to VIP Support.';
	private const INTERNAL_MESSAGE = 'This check could not run because of an internal error in VIP SSO, not because of the site\'s settings. Report this to VIP Support.';
	/** Everything an @-bearing value may print: an optional http(s):// scheme, then [redacted], nothing else. */
	private const AT_SHAPE = '~^(?:https?://)?\[redacted\]$~i';
	private const SECRET_SENTINEL = 'pa009-exception-message-sentinel';
	private const GOLDEN          = __DIR__ . '/fixtures/pa009-golden-reports.json';
	private const GOLDEN_CERT     = __DIR__ . '/fixtures/pa009-golden-idp-cert.pem';

	/** @var array|null */
	private static $pair = null;

	/** @var string|null */
	private $previous_error_log = null;

	protected function setUp(): void {
		$this->clear_env();

		$GLOBALS['__wp_users']            = [];
		$GLOBALS['__wp_user_meta']        = [];
		$GLOBALS['__wp_super_admins']     = [];
		$GLOBALS['wpdb']->reset();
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
				$this->assertNotSame( self::INTERNAL_MESSAGE, $check['message'], "{$check['id']} reports normally" );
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
		$this->assertSame( self::GUARD_MESSAGE, $force['message'], 'a throw from site filter code is not reported as an internal VIP SSO error' );
		$this->assertStringContainsString( 'This check could not run', $force['message'], 'the documented prefix' );
		$this->assertSame( $class, $force['detail']['error_class'] ?? null, 'detail.error_class is the class name' );
		$this->assertStringNotContainsString( self::SECRET_SENTINEL, self::out( $report ), 'the exception message is never printed (JSON or table)' );

		foreach ( [ 'kill_switch', 'config', 'idp_certificate', 'idp_endpoints', 'sp_endpoints', 'role_map', 'vip_support', 'two_factor' ] as $id ) {
			$this->assertStringNotContainsString( 'This check could not run', $this->check( $report, $id )['message'], "{$id} still ran" );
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
		foreach ( [ 'idp_certificate', 'idp_endpoints', 'sp_endpoints' ] as $id ) {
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

	public function test_eo5_bidi_and_zero_width_characters_are_escaped_in_table_rows_and_kept_in_json(): void {
		$this->configure_idp_env();
		$group = "Ops\u{202E}nimdA\u{200B}x\u{FEFF}y\u{2066}z\u{2028}w";
		putenv( 'VIP_SAML_ROLE_MAP=' . json_encode( [ $group => 'administrator' ] ) );

		$report = $this->run_ok();
		$role   = $this->check( $report, 'role_map' );
		$this->assertStringContainsString( $group, $role['message'], 'the report data is unchanged (precondition: the group is in the message)' );
		$this->assertStringContainsString( '\u202e', json_encode( $report ), 'JSON carries it escaped' );
		$this->assertStringNotContainsString( '<U+202E>', json_encode( $report, JSON_UNESCAPED_UNICODE ), 'JSON keeps the exact text, not the table escape' );

		$cells = implode( "\n", array_merge( ...array_map( 'array_values', table_rows( $report ) ) ) );
		foreach ( [ "\u{202E}", "\u{200B}", "\u{FEFF}", "\u{2066}", "\u{2028}" ] as $char ) {
			$this->assertStringNotContainsString( $char, $cells, sprintf( 'raw U+%04X never reaches table rows', mb_ord( $char ) ) );
		}
		$this->assertStringContainsString( 'Ops<U+202E>nimdA<U+200B>x<U+FEFF>y<U+2066>z<U+2028>w', $cells, 'every invisible character is shown as a visible <U+XXXX> escape, in place' );
	}

	/** @dataProvider provide_format_characters */
	public function test_ac4_terminal_safe_escapes_every_format_character( string $char ): void {
		$escape = sprintf( '<U+%04X>', mb_ord( $char, 'UTF-8' ) );
		$this->assertSame( 'a' . $escape . 'b', terminal_safe( 'a' . $char . 'b' ), "{$escape} shown, not removed" );
	}

	public static function provide_format_characters(): array {
		$cases = [];
		// Ruled set: \p{Cf} (bidi, zero-width, BOM, ALM, soft hyphen, word joiner, a tag
		// character outside the BMP), plus the Hangul fillers and CGJ named in wp-cli.md.
		foreach ( array_merge( range( 0x202A, 0x202E ), range( 0x2066, 0x2069 ), range( 0x200B, 0x200F ), [ 0xFEFF, 0x061C, 0x00AD, 0x2060, 0xE0001, 0x115F, 0x1160, 0x3164, 0xFFA0, 0x034F ] ) as $cp ) {
			$cases[ sprintf( 'U+%04X', $cp ) ] = [ mb_chr( $cp, 'UTF-8' ) ];
		}
		return $cases;
	}

	public function test_ac4_line_and_paragraph_separators_are_escaped(): void {
		$this->assertSame( 'a<U+2028>b<U+2029>c', terminal_safe( "a\u{2028}b\u{2029}c" ) );
		$this->assertSame( 'a b c d', terminal_safe( "a\nb\tc\r\nd" ), 'other line breaks still become spaces' );
	}

	public function test_ac4_escapes_are_one_per_character_and_ordinary_text_is_not_escaped(): void {
		$this->assertSame( '<U+200B><U+200B>', terminal_safe( "\u{200B}\u{200B}" ), 'two hidden characters, two escapes' );
		$this->assertSame( '<U+200B>', terminal_safe( "\u{200B}" ), 'an all-invisible value is not empty' );
		$this->assertSame( '', terminal_safe( '' ) );
		$this->assertSame( 'U+200B <b>', terminal_safe( 'U+200B <b>' ), 'look-alike ASCII passes through unchanged' );
		$this->assertSame( "\u{1F468}<U+200D>\u{1F469}", terminal_safe( "\u{1F468}\u{200D}\u{1F469}" ), 'a ZWJ inside an emoji sequence is shown, emoji kept' );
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
	public function test_eo6_redact_userinfo_removes_the_password_and_prints_no_host( string $url, string $password ): void {
		$out = redact_userinfo( $url );

		$this->assertStringNotContainsString( $password, $out );
		$this->assertStringNotContainsString( 'idp.example.com', $out, 'no host is printed when the value holds an @' );
		$this->assertStringNotContainsString( 'admin', $out, 'nor the user name' );
		$this->assertMatchesRegularExpression( self::AT_SHAPE, $out, 'only an http(s):// scheme and [redacted]' );
		$this->assertSame( 0 === strpos( $url, 'https://' ) ? 'https://[redacted]' : '[redacted]', $out );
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
		$this->assertStringNotContainsString( 'idp.example.com', self::out( $report ), 'no host read from an @-bearing value, JSON or table' );
		$this->assertSame(
			0 === strpos( $url, 'https://' ) ? 'https://[redacted]' : '[redacted]',
			$this->check( $report, 'idp_endpoints' )['detail']['slo_url'] ?? null,
			'detail.slo_url is the ruled redaction'
		);
	}

	/** @dataProvider provide_eo7_ruled_redaction */
	public function test_eo7_redaction_follows_the_final_ruling( string $in, string $out ): void {
		$this->assertSame( $out, redact_userinfo( $in ) );
	}

	/**
	 * Every value holding an @ prints at most an http(s):// scheme and
	 * [redacted]; every value without one never gains or loses an @ and never
	 * shows text after a ? or #.
	 *
	 * @dataProvider provide_eo7_ruled_redaction
	 */
	public function test_eo7_ruled_redaction_invariants( string $in ): void {
		$out = redact_userinfo( $in );

		if ( false !== strpos( $in, '@' ) ) {
			$this->assertMatchesRegularExpression( self::AT_SHAPE, $out, $in );
			return;
		}

		$this->assertStringNotContainsString( '@', $out );
		$this->assertDoesNotMatchRegularExpression( '~[?#](?!\[redacted\])~', $out, 'nothing after ? or # is shown' );
	}

	/**
	 * SecUnit "009 redaction FINAL": any @ anywhere prints only http:// or
	 * https:// (when the value starts with one) followed by [redacted];
	 * otherwise a query or fragment becomes ?[redacted] / #[redacted]; no
	 * port or dot heuristics. Inputs are the frozen 7e05ba2 shapes and the
	 * EO7 controls, re-expected under the ruling, plus no-@ query and
	 * fragment cases.
	 */
	public static function provide_eo7_ruled_redaction(): array {
		return [
			// @ present: scheme only, never a host.
			'plain'                         => [ 'https://u:p@h/', 'https://[redacted]' ],
			'http'                          => [ 'http://u:p@h/', 'http://[redacted]' ],
			'upper scheme'                  => [ 'HTTPS://u:p@h/', 'HTTPS://[redacted]' ],
			'multi @'                       => [ 'https://a@b@h/', 'https://[redacted]' ],
			'leading space'                 => [ '  https://u:p@h/', '[redacted]' ],
			'scheme-relative'               => [ '//u:p@h/', '[redacted]' ],
			'backslashes'                   => [ 'https:\\\\u:p@h/', '[redacted]' ],
			'single slash'                  => [ 'https:/u:p@h/', '[redacted]' ],
			'no slashes'                    => [ 'https:u:p@h/', '[redacted]' ],
			'ftp scheme not echoed'         => [ 'ftp://u:p@h/', '[redacted]' ],
			'nbsp prefix'                   => [ "\xC2\xA0https://u:p@h/", '[redacted]' ],
			'bom prefix'                    => [ "\xEF\xBB\xBFhttps://u:p@h/", '[redacted]' ],
			'zwsp prefix'                   => [ "\xE2\x80\x8Bhttps://u:p@h/", '[redacted]' ],
			'invalid utf-8'                 => [ "\xC3https://u:p@h/", '[redacted]' ],
			'quote prefix'                  => [ '"https://u:p@h/', '[redacted]' ],
			'angle brackets'                => [ '<https://u:p@h/>', '[redacted]' ],
			'space in slashes'              => [ 'https: //u:p@h/', '[redacted]' ],
			'pw #'                          => [ 'https://u:se#cret@h/', 'https://[redacted]' ],
			'pw /'                          => [ 'https://u:se/cret@h/', 'https://[redacted]' ],
			'pw ?'                          => [ 'https://u:se?cret@h/', 'https://[redacted]' ],
			'pw \\'                         => [ 'https://u:se\\cret@h/', 'https://[redacted]' ],
			'pw @ and #'                    => [ 'https://u:s@e#cret@h/', 'https://[redacted]' ],
			'pw 6 digits /'                 => [ 'https://u:123456/x@h/', 'https://[redacted]' ],
			'pw 5 digits /, dotless host'   => [ 'https://u:12345/x@h/', 'https://[redacted]' ],
			'pw 5 digits /, dotted user'    => [ 'https://a.b:12345/x@idp.example.com/', 'https://[redacted]' ],
			'pw, path @'                    => [ 'https://u:p@h/p@x', 'https://[redacted]' ],
			'pw # then path @'              => [ 'https://u:p#q@h/p@x', 'https://[redacted]' ],
			'path @'                        => [ '/srv/a@b/idp.xml', '[redacted]' ],
			'relative path @'               => [ 'srv/a@b/idp.xml', '[redacted]' ],
			'windows path @'                => [ 'C:\\srv\\a@b\\idp.xml', '[redacted]' ],
			'port, path @'                  => [ 'https://h:8443/p@x', 'https://[redacted]' ],
			'port, query @'                 => [ 'https://h:8443?q=@x', 'https://[redacted]' ],
			'ipv6, path @'                  => [ 'https://[::1]:8443/p@x', 'https://[redacted]' ],
			'url path @'                    => [ 'https://h/p@x', 'https://[redacted]' ],
			'query @'                       => [ 'https://h?q=@x', 'https://[redacted]' ],
			'fragment @'                    => [ 'https://h#@x', 'https://[redacted]' ],
			'EO7 dotted host, port, path @' => [ 'https://idp.example.com:8443/p@team', 'https://[redacted]' ],
			'EO7 max port, path @'          => [ 'https://h:65535/p@x', 'https://[redacted]' ],
			'edge: port, path @ dotted'     => [ 'https://idp.example.com:443/realms/a@b.example', 'https://[redacted]' ],
			'login hint email'              => [ 'https://idp.example.com/sso?login_hint=me@example.com', 'https://[redacted]' ],
			'lone @'                        => [ '@', '[redacted]' ],
			'unicode user'                  => [ "https://\u{00FC}ser:p\u{00E4}ss@h/", 'https://[redacted]' ],
			// No @: unchanged except query and fragment.
			'urn'                           => [ 'urn:oasis:names:tc:SAML', 'urn:oasis:names:tc:SAML' ],
			'empty'                         => [ '', '' ],
			'plain url'                     => [ 'https://idp.example.com/sso', 'https://idp.example.com/sso' ],
			'port kept'                     => [ 'https://h:8443/p', 'https://h:8443/p' ],
			'ipv6 port kept'                => [ 'https://[::1]:8443/sso', 'https://[::1]:8443/sso' ],
			'query'                         => [ 'https://h/sso?token=s3cr3t', 'https://h/sso?[redacted]' ],
			'fragment'                      => [ 'https://h/sso#s3cr3t', 'https://h/sso#[redacted]' ],
			'query and fragment'            => [ 'https://h/sso?a=1#b', 'https://h/sso?[redacted]#[redacted]' ],
			'? inside fragment'             => [ 'https://h/sso#a?b', 'https://h/sso#[redacted]' ],
			'empty query'                   => [ 'https://h/sso?', 'https://h/sso?[redacted]' ],
			'path only query'               => [ '/srv/idp.xml?v=2', '/srv/idp.xml?[redacted]' ],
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

	/** jetpack_sso results taken out by normalized(), per golden case, in call order. */
	private array $jetpack_sso = [];

	/** identity_binding results taken out by normalized(), per golden case, in call order. */
	private array $identity_binding = [];

	/** jetpack_connection results taken out by normalized(), per golden case, in call order. */
	private array $jetpack_connection = [];

	/** replay_store results taken out by normalized(), per golden case, in call order. */
	private array $replay_store = [];

	/** back_channel_logout results taken out by normalized(), per golden case, in call order. */
	private array $back_channel_logout = [];

	/** sp_endpoints detail as the code printed it, before normalized() put back the 7e05ba2 ACS form, per golden case. */
	private array $sp_endpoints = [];

	/** signature_policy as the code printed it, before normalized() put back the 7e05ba2 form, per golden case. */
	private array $signature_policy = [];

	/** The signature_policy check 7e05ba2 printed: the pre-0.15.0 default was the strict mode. */
	private const SIGNATURE_POLICY_7E05BA2 = [
		'id'      => 'signature_policy',
		'status'  => 'pass',
		'message' => 'Signed assertions are required (wantAssertionsSigned is true) and strict mode is on.',
		'detail'  => [
			'want_assertions_signed' => true,
			'want_messages_signed'   => false,
			'source'                 => 'default',
			'strict'                 => true,
			'debug'                  => false,
		],
	];

	private function normalized( array $report ): array {
		$report['plugin_version'] = '<VERSION>';

		// Added crypto_posture after this golden was captured
		// (Chris's ruling, option a): compare the other checks byte for byte
		// without it, and assert it on its own in the test below.
		$index = array_search( 'crypto_posture', array_column( $report['checks'], 'id' ), true );
		if ( false !== $index ) {
			$this->crypto_posture[] = $report['checks'][ $index ];
			$report['summary'][ $report['checks'][ $index ]['status'] ]--;
			array_splice( $report['checks'], $index, 1 );
		}

		// The three identity provider checks (0.18.0) are skipped rows on a
		// single-IdP site: set aside the same way, asserted on their own.
		foreach ( [ 'idps', 'idp_credentials', 'idp_roles' ] as $idp_check ) {
			$index = array_search( $idp_check, array_column( $report['checks'], 'id' ), true );
			if ( false !== $index ) {
				$this->assertSame( 'skip', $report['checks'][ $index ]['status'], "{$idp_check} skips on a single-IdP site" );
				$report['summary']['skip']--;
				array_splice( $report['checks'], $index, 1 );
			}
		}

		// Likewise jetpack_sso.
		$index = array_search( 'jetpack_sso', array_column( $report['checks'], 'id' ), true );
		if ( false !== $index ) {
			$this->jetpack_sso[] = $report['checks'][ $index ];
			$report['summary'][ $report['checks'][ $index ]['status'] ]--;
			array_splice( $report['checks'], $index, 1 );
		}

		// And jetpack_connection.
		$index = array_search( 'jetpack_connection', array_column( $report['checks'], 'id' ), true );
		if ( false !== $index ) {
			$this->jetpack_connection[] = $report['checks'][ $index ];
			$report['summary'][ $report['checks'][ $index ]['status'] ]--;
			array_splice( $report['checks'], $index, 1 );
		}

		// And identity_binding.
		$index = array_search( 'identity_binding', array_column( $report['checks'], 'id' ), true );
		if ( false !== $index ) {
			$this->identity_binding[] = $report['checks'][ $index ];
			$report['summary'][ $report['checks'][ $index ]['status'] ]--;
			array_splice( $report['checks'], $index, 1 );
		}

		// And replay_store.
		$index = array_search( 'replay_store', array_column( $report['checks'], 'id' ), true );
		if ( false !== $index ) {
			$this->replay_store[] = $report['checks'][ $index ];
			$report['summary'][ $report['checks'][ $index ]['status'] ]--;
			array_splice( $report['checks'], $index, 1 );
		}

		// And back_channel_logout.
		$index = array_search( 'back_channel_logout', array_column( $report['checks'], 'id' ), true );
		if ( false !== $index ) {
			$this->back_channel_logout[] = $report['checks'][ $index ];
			$report['summary'][ $report['checks'][ $index ]['status'] ]--;
			array_splice( $report['checks'], $index, 1 );
		}

		// Dropped the trailing slash from the ACS URL the env
		// builder advertises and preflight expects. The new form is kept
		// here for the test to assert, and the form 7e05ba2 printed is put
		// back in those two detail fields only, so every other byte is
		// still held to the golden.
		$index = array_search( 'sp_endpoints', array_column( $report['checks'], 'id' ), true );
		if ( false !== $index ) {
			$this->sp_endpoints[] = $report['checks'][ $index ]['detail'];

			foreach ( [ 'acs_url', 'expected_acs_url' ] as $field ) {
				if ( 'https://example.com/sso/verify' === $report['checks'][ $index ]['detail'][ $field ] ) {
					$report['checks'][ $index ]['detail'][ $field ] = 'https://example.com/sso/verify/';
				}
			}

			// Dropped the trailing slash from metadata_url
			// the same way (asserted through $this->sp_endpoints).
			if ( 'https://example.com/sso/metadata' === $report['checks'][ $index ]['detail']['metadata_url'] ) {
				$report['checks'][ $index ]['detail']['metadata_url'] = 'https://example.com/sso/metadata/';
			}
		}

		// Made `covering` the default signature mode, which
		// changes this check's message and adds two detail keys. The new form
		// is kept for the test to assert, and the 7e05ba2 form put back, so
		// every other byte is still held to the golden.
		$index = array_search( 'signature_policy', array_column( $report['checks'], 'id' ), true );
		if ( false !== $index ) {
			$this->signature_policy[]   = $report['checks'][ $index ];
			$report['checks'][ $index ] = self::SIGNATURE_POLICY_7E05BA2;
		}

		// Added the request the site sends to sp_endpoints;
		// The managed SP key status to sp_keypair;
		// Idp_profile hints to config. Each new form is
		// asserted, then the 7e05ba2 form put back, so every other byte is
		// still held to the golden.
		$index = array_search( 'sp_endpoints', array_column( $report['checks'], 'id' ), true );
		if ( false !== $index ) {
			$detail = $report['checks'][ $index ]['detail'];
			$this->assertSame( 'urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified', $detail['nameid_policy_format'] );
			$this->assertSame( 'none', $detail['requested_authn_context'] );
			unset(
				$report['checks'][ $index ]['detail']['nameid_policy_format'],
				$report['checks'][ $index ]['detail']['nameid_format_source'],
				$report['checks'][ $index ]['detail']['requested_authn_context'],
				$report['checks'][ $index ]['detail']['requested_authn_context_source']
			);
		}

		$index = array_search( 'sp_keypair', array_column( $report['checks'], 'id' ), true );
		if ( false !== $index && 'skip' === $report['checks'][ $index ]['status'] ) {
			$this->assertStringStartsWith( 'No SP certificate and key are set. VIP SSO makes an encryption keypair', $report['checks'][ $index ]['message'] );
			// The managed signing keypair is reported beside it.
			$this->assertSame( [ 'sp_key' => [ 'source' => 'none' ], 'sp_signing_key' => [ 'source' => 'none' ] ], $report['checks'][ $index ]['detail'] );
			$report['checks'][ $index ] = [
				'id'      => 'sp_keypair',
				'status'  => 'skip',
				'message' => 'No SP certificate and key are set, so sign-in requests are not signed and assertions cannot be encrypted.',
			];
		}

		$index = array_search( 'config', array_column( $report['checks'], 'id' ), true );
		if ( false !== $index && isset( $report['checks'][ $index ]['detail']['idp_profile'] ) ) {
			$this->assertSame( 'generic', $report['checks'][ $index ]['detail']['idp_profile']['idp'] );
			unset( $report['checks'][ $index ]['detail']['idp_profile'] );
		}

		// 0.17.0 added the two_factor check's requirement keys (require_2fa, scope,
		// unenrolled, two_factor_api, missing_api, site_filters). The golden stays
		// in the 7e05ba2 form: the new keys are asserted, then taken out. The two
		// Two Factor API keys follow whether another test file has loaded the
		// stand-in class yet (a single file run, a full run), so they are only
		// checked to be present.
		$index = array_search( 'two_factor', array_column( $report['checks'], 'id' ), true );
		if ( false !== $index ) {
			$detail = $report['checks'][ $index ]['detail'];
			$this->assertFalse( $detail['require_2fa'] );
			$this->assertSame( 'all', $detail['scope'] );
			$this->assertSame( 'refuse', $detail['unenrolled'] );
			$this->assertArrayHasKey( 'two_factor_api', $detail );
			$this->assertArrayHasKey( 'missing_api', $detail );
			$this->assertSame( [], $detail['site_filters'] );
			unset(
				$report['checks'][ $index ]['detail']['require_2fa'],
				$report['checks'][ $index ]['detail']['scope'],
				$report['checks'][ $index ]['detail']['unenrolled'],
				$report['checks'][ $index ]['detail']['two_factor_api'],
				$report['checks'][ $index ]['detail']['missing_api'],
				$report['checks'][ $index ]['detail']['site_filters']
			);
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

		// The default signature mode is covering, in both cases.
		$this->assertCount( 2, $this->signature_policy, 'signature_policy present in both golden cases' );
		foreach ( $this->signature_policy as $policy ) {
			$this->assertSame( 'pass', $policy['status'] );
			$this->assertStringStartsWith( 'Signature mode is covering', $policy['message'] );
			$this->assertFalse( $policy['detail']['want_assertions_signed'] );
			$this->assertSame( 'covering', $policy['detail']['signature_mode'] );
			$this->assertTrue( $policy['detail']['signature_floor'] );
			$this->assertSame( 'default', $policy['detail']['source'] );
		}

		// The ACS URL has no trailing slash, from the env
		// builder (healthy) and in what preflight expects (both cases).
		$this->assertCount( 2, $this->sp_endpoints, 'sp_endpoints present in both golden cases' );
		$this->assertSame( 'https://example.com/sso/verify', $this->sp_endpoints[0]['acs_url'], 'healthy: env-built ACS URL' );
		$this->assertSame( 'https://example.com/sso/verify', $this->sp_endpoints[0]['expected_acs_url'] );
		$this->assertSame( 'https://sso.customer.example/sso/verify', $this->sp_endpoints[1]['acs_url'], 'custom base: unchanged' );
		$this->assertSame( 'https://example.com/sso/verify', $this->sp_endpoints[1]['expected_acs_url'] );
		$this->assertSame( 'https://example.com/sso/metadata', $this->sp_endpoints[0]['metadata_url'], 'one printed form, no trailing slash' );
		$this->assertSame( 'https://example.com/sso/metadata', $this->sp_endpoints[1]['metadata_url'] );

		$this->assertCount( 2, $this->jetpack_sso, 'jetpack_sso present in both golden cases' );
		foreach ( $this->jetpack_sso as $check ) {
			$this->assertSame( [ 'id' => 'jetpack_sso', 'status' => 'pass', 'message' => 'Jetpack Log in with WordPress.com is not active.', 'detail' => [ 'module_active' => false ] ], $check );
		}

		$this->assertCount( 2, $this->jetpack_connection, 'jetpack_connection present in both golden cases' );
		foreach ( $this->jetpack_connection as $check ) {
			$this->assertSame( [ 'id' => 'jetpack_connection', 'status' => 'pass', 'message' => 'Jetpack is not active or not connected to WordPress.com.', 'detail' => [ 'reason' => 'jetpack_inactive' ] ], $check );
		}

		$this->assertCount( 2, $this->back_channel_logout, 'back_channel_logout present in both golden cases' );
		foreach ( $this->back_channel_logout as $check ) {
			$this->assertSame( 'back_channel_logout', $check['id'] );
			$this->assertSame( 'pass', $check['status'] );
			$this->assertFalse( $check['detail']['enabled'], 'the golden configs list no SOAP logout service' );
		}

		$this->assertCount( 2, $this->replay_store, 'replay_store present in both golden cases' );
		foreach ( $this->replay_store as $check ) {
			$this->assertSame( [ 'id' => 'replay_store', 'status' => 'pass', 'message' => 'Replay protection is on: the replay and NameID claim tables are installed.', 'detail' => [ 'installed' => true, 'oldest_expires_at' => null, 'reason' => '' ] ], $check );
		}

		$this->assertCount( 2, $this->identity_binding, 'identity_binding present in both golden cases' );
		foreach ( $this->identity_binding as $check ) {
			// 0.14.0: the CLI's live count says so and when it ran.
			$this->assertSame( 'live', $check['detail']['census_source'] );
			$this->assertIsInt( $check['detail']['computed_at'] );
			unset( $check['detail']['census_source'], $check['detail']['computed_at'] );

			$this->assertSame( [
				'id'      => 'identity_binding',
				'status'  => 'pass',
				'message' => 'There are no administrator-level accounts to bind.',
				'detail'  => [
					'mode'                       => 'strict',
					'requested_nameid_transient' => false,
					'total_admin_level'          => 0,
					'examined'                   => 0,
					'truncated'                  => false,
					'unbound_count'              => 0,
					'unbound_ids'                => [],
					'pending_count'              => 0,
					'legacy_count'               => 0,
				],
			], $check );
		}

		$this->assertCount( 2, $this->crypto_posture, 'crypto_posture present in both golden cases' );
		foreach ( $this->crypto_posture as $check ) {
			$this->assertSame( 'pass', $check['status'] );
			$this->assertSame( 'Signature and digest algorithms are SHA-256 or stronger.', $check['message'] );
			$this->assertSame( [ 'signature_algorithm', 'digest_algorithm', 'want_assertions_encrypted', 'want_name_id_encrypted', 'require_aes_gcm', 'reject_unsolicited_responses', 'reject_unsolicited_sign_in', 'allow_missing_audience', 'allow_unauthenticated_cbc', 'idp_trust', 'inbound_algorithm_floor' ], array_keys( $check['detail'] ) );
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

	public function test_ac6_the_calls_and_version_are_imported(): void {
		$code = (string) file_get_contents( dirname( __DIR__, 2 ) . '/src/preflight.php' );

		foreach ( [ 'Config\\sp_home_url', 'Users\\effective_role_map', 'Users\\fallback_role', 'Support\\is_enabled' ] as $fn ) {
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

	public function test_ac5_wp_cli_doc_describes_the_ruled_redaction_and_escapes(): void {
		$text = (string) file_get_contents( dirname( __DIR__, 2 ) . '/docs/guides/wp-cli.md' );
		preg_match( '/^`detail` holds public facts only.*$/m', $text, $m );

		$this->assertNotEmpty( $m, 'the redaction paragraph exists' );
		$p = $m[0];
		$this->assertMatchesRegularExpression( '/`@` anywhere/', $p, 'the rule triggers on an @ anywhere' );
		$this->assertStringContainsString( '`https://[redacted]`', $p, 'the documented output is scheme plus [redacted]' );
		$this->assertStringContainsString( '`?[redacted]`', $p );
		$this->assertStringContainsString( '`#[redacted]`', $p );
		$this->assertMatchesRegularExpression( '/never shows a host/i', $p, 'no guessed host' );
		$this->assertMatchesRegularExpression( '/<U\+[0-9A-F]{4}>/', $p, 'table escapes are documented' );
		$this->assertStringContainsString( 'This check could not run', $p );
		$this->assertDoesNotMatchRegularExpression( '/five digits|port number|\bdot\b/', $p, 'the old port and dot limit is gone' );
		$this->assertDoesNotMatchRegularExpression( '/removes bidirectional/', $p, 'table output no longer claims to remove characters' );
		$this->assertDoesNotMatchRegularExpression( '/five digits/', $text, 'no five-digit limit anywhere in the guide' );
	}
}
