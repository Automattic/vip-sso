<?php
/**
 * PA-vip-sso-030 acceptance tests: a `vip_simple_saml_config_source` value can
 * never lower VIP_SAML_WANT_ASSERTIONS_SIGNED, as amended by PA-vip-sso-177.
 *
 * PA-030 made a sourced false value refused so a plugin could not turn the
 * signed-assertion requirement off. PA-177 (0.15.0) made the setting a mode:
 * `covering` is the default, `assertion` is the strict one. The lowest mode
 * is now the default, so a sourced false (or `covering`) equals it and is
 * accepted with no audit line, a source can still choose `assertion`, and a
 * mode pinned by a constant, VIP_SSO_CONFIG or an environment variable is
 * never lowered because the source is not asked. That one changed case is
 * recorded in the CHANGELOG; everything else of PA-030 holds.
 *
 * Audit-line assertions run in a separate process: Config\log_once() dedupes
 * per process, so an earlier in-process test could hide a line. Constants
 * cannot be undefined, so the constant and VIP_SSO_CONFIG paths run in a
 * separate process too.
 */

use PHPUnit\Framework\TestCase;

use function WPVIP\SSO\env;
use function WPVIP\SSO\source_refused;

class PA030ConfigSourceSigningDowngradeTest extends TestCase {

	private const NAME = 'VIP_SAML_WANT_ASSERTIONS_SIGNED';

	private const REFUSED_LINE = 'vip-sso audit {"event":"config_value_refused","name":"VIP_SAML_WANT_ASSERTIONS_SIGNED","source":"vip_simple_saml_config_source"}';

	private const ENV_NAMES = [
		'VIP_SAML_KILL_SWITCH',
		'VIP_SAML_IDP_ENTITY_ID',
		'VIP_SAML_IDP_SSO_URL',
		'VIP_SAML_IDP_CERT',
		'VIP_SAML_WANT_ASSERTIONS_SIGNED',
		'WPVIP_SSO_WANT_ASSERTIONS_SIGNED',
	];

	private string $log_file = '';
	private $previous_log    = false;

	protected function setUp(): void {
		$this->reset_state();
		// Audit lines go to a file, never to stderr: a separate-process test
		// treats child stderr as an error.
		$this->log_file     = (string) tempnam( sys_get_temp_dir(), 'vip-sso-pa030' );
		$this->previous_log = ini_set( 'error_log', $this->log_file );
	}

	protected function tearDown(): void {
		ini_set( 'error_log', (string) $this->previous_log );
		if ( $this->log_file && file_exists( $this->log_file ) ) {
			unlink( $this->log_file );
		}
		$this->reset_state();
	}

	private function reset_state(): void {
		foreach ( self::ENV_NAMES as $name ) {
			putenv( $name );
			unset( $_ENV[ $name ] );
		}
		$GLOBALS['__vip_env']         = [];
		$GLOBALS['__wp_options']      = [];
		$GLOBALS['__wp_site_options'] = [];
		$GLOBALS['__wp_is_multisite'] = false;
		$GLOBALS['__wp_filters']      = [];
		\WPVIP\SSO\Config\set_signing_override( null );
	}

	/** An IdP from process env, then the config chain a sign-in builds. */
	private function chain(): void {
		putenv( 'VIP_SAML_IDP_ENTITY_ID=https://idp.example.gov/metadata' );
		putenv( 'VIP_SAML_IDP_SSO_URL=https://idp.example.gov/sso' );
		putenv( 'VIP_SAML_IDP_CERT=MIICtestcert' );
		add_filter( 'wpsimplesaml_config', 'WPVIP\\SSO\\Config\\finalize', 20 );
	}

	/** A plugin-added config source that answers only for this setting. */
	private function source( $value ): void {
		add_filter( 'vip_simple_saml_config_source', function ( $sourced, $name ) use ( $value ) {
			return self::NAME === $name ? $value : $sourced;
		}, 10, 2 );
	}

	/** Built config's wantAssertionsSigned and the audit lines it wrote. */
	private function build(): array {
		$config = apply_filters( 'wpsimplesaml_config', [] );
		$lines  = array_map( [ self::class, 'payload' ], file( $this->log_file, FILE_IGNORE_NEW_LINES ) ?: [] );

		return [ $config['security']['wantAssertionsSigned'] ?? null, $lines ];
	}

	private static function payload( string $line ): string {
		$at = strpos( $line, 'vip-sso audit ' );

		return false === $at ? $line : substr( $line, $at );
	}

	/** Every value parse_want_assertions_signed() reads as the covering mode. */
	public static function falsy_values(): array {
		return [
			"'false'"        => [ 'false' ],
			"'FALSE'"        => [ 'FALSE' ],
			"' Off '"        => [ ' Off ' ],
			"'off'"          => [ 'off' ],
			"'no'"           => [ 'no' ],
			"'0'"            => [ '0' ],
			'bool false'     => [ false ],
			'int 0'          => [ 0 ],
			'float 0.0'      => [ 0.0 ],
			"'covering'"     => [ 'covering' ],
		];
	}

	public static function truthy_values(): array {
		return [
			"'true'"    => [ 'true' ],
			"'1'"       => [ '1' ],
			"'yes'"     => [ 'yes' ],
			"'ON'"      => [ 'ON' ],
			'bool true' => [ true ],
			'int 1'     => [ 1 ],
			"'assertion'" => [ 'assertion' ],
		];
	}

	// --- EO1 / AC1: a sourced false value is the default mode, accepted ----

	/**
	 * Given no constant/env value and a config-source callback returning a
	 * false value, when the config is built, then the covering mode applies
	 * (wantAssertionsSigned false) and nothing is written: no refusal line,
	 * no downgrade line.
	 *
	 * @dataProvider falsy_values
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_eo1_a_sourced_false_value_is_the_covering_mode_and_writes_nothing( $value ): void {
		$this->chain();
		$this->source( $value );

		[ $signed, $lines ] = $this->build();

		$this->assertFalse( $signed, 'covering: php-saml does not require the assertion itself to be signed' );
		$this->assertSame( [], $lines, 'no config_value_refused, no assertion_signing_disabled' );
	}

	/**
	 * Multisite: the same, still nothing, so no site line either.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_ac2_multisite_writes_nothing_for_a_sourced_false(): void {
		$GLOBALS['__wp_is_multisite'] = true;
		$this->chain();
		$this->source( 'false' );

		[ $signed, $lines ] = $this->build();

		$this->assertFalse( $signed );
		$this->assertSame( [], $lines );
	}

	/** AC1: env() returns the sourced false, and nothing reads it as refused. */
	public function test_ac1_env_returns_a_sourced_false_value(): void {
		$this->source( 'false' );

		$this->assertSame( 'false', env( self::NAME ) );
		$this->assertFalse( source_refused( self::NAME ) );
		$this->assertFalse( \WPVIP\SSO\refuses_source_value( self::NAME, 'false' ) );
		$this->assertContains( self::NAME, \WPVIP\SSO\ONE_WAY_SOURCE_SETTINGS, 'still a one-way setting: a source can only tighten it' );
	}

	/** Other settings are not affected: a source still supplies 'false' for them. */
	public function test_ac1_other_settings_still_take_a_sourced_false_value(): void {
		add_filter( 'vip_simple_saml_config_source', fn( $sourced, $name ) => 'false', 10, 2 );

		// VIP_SAML_WANT_MESSAGES_SIGNED was the example here until PA-vip-sso-104
		// made it one-way; this setting is still not on ONE_WAY_SOURCE_SETTINGS.
		$this->assertSame( 'false', env( 'VIP_SAML_HIDE_LOGIN_LINK' ) );
		$this->assertFalse( source_refused( 'VIP_SAML_HIDE_LOGIN_LINK' ) );
	}

	// --- EO2 / AC1: a sourced truthy value chooses the strict mode ---------

	/**
	 * Given a config-source callback returning a truthy value, when the
	 * config is built, then the strict `assertion` mode applies and nothing
	 * is logged.
	 *
	 * @dataProvider truthy_values
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_eo2_a_sourced_truthy_value_chooses_the_strict_mode( $value ): void {
		$this->chain();
		$this->source( $value );

		$this->assertSame( $value, env( self::NAME ), 'the sourced value is returned unchanged' );
		$this->assertFalse( source_refused( self::NAME ) );

		[ $signed, $lines ] = $this->build();

		$this->assertTrue( $signed );
		$this->assertSame( [], $lines );
	}

	/** The mode names work from a source too. */
	public function test_a_sourced_mode_name_is_read_as_that_mode(): void {
		$this->source( 'assertion' );
		$this->assertSame( 'assertion', \WPVIP\SSO\Config\signature_mode() );

		$GLOBALS['__wp_filters'] = [];
		$this->source( 'covering' );
		$this->assertSame( 'covering', \WPVIP\SSO\Config\signature_mode() );
	}

	/**
	 * A sourced typo is not a downgrade: it keeps today's
	 * config_value_ignored line and the strict mode applies.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_a_sourced_typo_keeps_todays_ignored_line(): void {
		$this->chain();
		$this->source( 'flase' );

		[ $signed, $lines ] = $this->build();

		$this->assertTrue( $signed );
		$this->assertSame( [ 'vip-sso audit {"event":"config_value_ignored","name":"vip_simple_saml_config_source"}' ], $lines );
	}

	// --- EO3 / AC3: a pinned mode is never lowered by a source -------------

	/**
	 * A constant, VIP_SSO_CONFIG, the server environment or the Dashboard
	 * variable that chose `assertion` wins over a source that says false: the
	 * source is never asked, so nothing is lowered and nothing is written.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_eo3_the_constant_pins_the_strict_mode_over_a_source(): void {
		define( 'VIP_SAML_WANT_ASSERTIONS_SIGNED', true );
		$this->chain();
		$this->source( 'false' );

		[ $signed, $lines ] = $this->build();

		$this->assertTrue( $signed );
		$this->assertSame( [], $lines );
		$this->assertFalse( source_refused( self::NAME ) );
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_eo3_vip_sso_config_pins_the_strict_mode_over_a_source(): void {
		define( 'VIP_SSO_CONFIG', [ 'want_assertions_signed' => 'assertion' ] );
		$this->chain();
		$this->source( 'false' );

		[ $signed, $lines ] = $this->build();

		$this->assertTrue( $signed );
		$this->assertSame( [], $lines );
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_eo3_the_server_env_var_pins_the_strict_mode_over_a_source(): void {
		putenv( 'VIP_SAML_WANT_ASSERTIONS_SIGNED=true' );
		$this->chain();
		$this->source( 'false' );

		[ $signed, $lines ] = $this->build();

		$this->assertTrue( $signed );
		$this->assertSame( [], $lines );
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_eo3_the_vip_dashboard_env_var_pins_the_strict_mode_over_a_source(): void {
		$GLOBALS['__vip_env']['WPVIP_SSO_WANT_ASSERTIONS_SIGNED'] = 'assertion';
		$this->chain();
		$this->source( 'false' );

		[ $signed, $lines ] = $this->build();

		$this->assertTrue( $signed );
		$this->assertSame( [], $lines );
	}

	/**
	 * Code that leaves wantAssertionsSigned off after a source chose the
	 * strict mode is still the audited downgrade, named by its layer.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_a_filter_that_lowers_a_sourced_strict_mode_is_audited_by_layer(): void {
		$this->chain();
		$this->source( 'true' );
		add_filter(
			'vip_simple_saml_settings',
			function ( $config ) {
				$config['security']['wantAssertionsSigned'] = false;
				return $config;
			}
		);

		[ $signed, $lines ] = $this->build();

		$this->assertFalse( $signed );
		$this->assertSame( [ 'vip-sso audit {"event":"assertion_signing_disabled","name":"vip_simple_saml_settings"}' ], $lines );
	}

	// --- AC4: the rule is written down --------------------------------------

	/**
	 * The env() docblock itself (not another docblock in the file) states the
	 * one-way rule and names every setting in ONE_WAY_SOURCE_SETTINGS
	 * (PA-vip-sso-034 widened it from one name to three; release 0.7.0 item 4).
	 */
	public function test_ac4_env_docblock_states_the_rule(): void {
		$src = (string) file_get_contents( dirname( __DIR__, 2 ) . '/src/namespace.php' );

		$this->assertSame( 1, preg_match( '#/\*\*((?:(?!\*/).)*)\*/\s*function env\(#s', $src, $m ), 'env() has a docblock' );
		$doc = $m[1];

		$this->assertStringContainsString( 'ONE_WAY_SOURCE_SETTINGS', $doc );
		foreach ( \WPVIP\SSO\ONE_WAY_SOURCE_SETTINGS as $name ) {
			$this->assertStringContainsString( $name, $doc, $name . ' is named in the env() docblock' );
		}
		$this->assertMatchesRegularExpression( '/(keep|keeps)[^.]{0,80}on[^.]{0,200}never[^.]{0,40}(turn|turns)[^.]{0,20}off/is', $doc );
		$this->assertStringContainsString( 'config_value_refused', $doc );
		$this->assertDoesNotMatchRegularExpression( '/For VIP_SAML_WANT_ASSERTIONS_SIGNED a source/', $doc, 'the one-name wording is gone' );
	}

	public function test_ac4_configuration_reference_states_the_rule(): void {
		$doc = (string) file_get_contents( dirname( __DIR__, 2 ) . '/docs/guides/configuration-reference.md' );
		preg_match( '/^\| `VIP_SAML_WANT_ASSERTIONS_SIGNED` .*$/m', $doc, $m );
		$row = $m[0] ?? '';

		$this->assertStringContainsString( 'vip_simple_saml_config_source', $row );
		$this->assertStringContainsString( '`covering`', $row );
		$this->assertStringContainsString( '`assertion`', $row );
	}

	public function test_ac4_audit_log_documents_the_refusal_line(): void {
		$doc = (string) file_get_contents( dirname( __DIR__, 2 ) . '/docs/guides/audit-log.md' );

		$this->assertMatchesRegularExpression( '/^\| `config_value_refused` \| `name`, `source`[^\n]*VIP_SAML_WANT_ASSERTIONS_SIGNED/m', $doc );
	}

	public function test_changelog_unreleased_has_a_security_entry(): void {
		$log = (string) file_get_contents( dirname( __DIR__, 2 ) . '/CHANGELOG.md' );
		preg_match( '/^## 0\.7\.0 .*?(?=^## |\z)/ms', $log, $m ); // Unreleased until the 0.7.0 release.
		$section = $m[0] ?? '';

		$this->assertMatchesRegularExpression( '/^### Security$/m', $section );
		$this->assertStringContainsString( 'PA-vip-sso-030', $section );
		$this->assertStringNotContainsString( "\u{2014}", $section, 'no em dashes' );
	}
}
