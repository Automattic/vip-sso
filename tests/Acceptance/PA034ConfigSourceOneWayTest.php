<?php
/**
 * PA-vip-sso-034 acceptance tests: a `vip_simple_saml_config_source` value can
 * turn VIP_SAML_FORCE and VIP_SAML_REJECT_UNSOLICITED on, never off (red-team
 * gate 0.6.2, V-03). PA-vip-sso-030's one-way rule, extended to both names.
 *
 * Written from the ticket's Expected Output and Acceptance Criteria. Each
 * test name quotes the criterion it covers. Audit-line assertions run in a
 * separate process: Config\log_once() dedupes per process, so an earlier
 * in-process test could hide a line. Constants cannot be undefined, so the
 * constant and VIP_SSO_CONFIG paths run in a separate process too.
 */

use PHPUnit\Framework\TestCase;

use function WPVIP\SSO\env;
use function WPVIP\SSO\source_refused;
use function WPVIP\SSO\Security\force_sso;
use function WPVIP\SSO\Security\rejects_unsolicited;

use const WPVIP\SSO\ONE_WAY_SOURCE_SETTINGS;

class PA034ConfigSourceOneWayTest extends TestCase {

	private const FORCE  = 'VIP_SAML_FORCE';
	private const REJECT = 'VIP_SAML_REJECT_UNSOLICITED';
	private const JETPACK = 'VIP_SAML_REFUSE_JETPACK_USER_TOKENS';

	private const ENV_NAMES = [
		'VIP_SAML_KILL_SWITCH',
		'VIP_SAML_FORCE',
		'WPVIP_SSO_FORCE',
		'VIP_SAML_REJECT_UNSOLICITED',
		'WPVIP_SSO_REJECT_UNSOLICITED',
		'VIP_SAML_REFUSE_JETPACK_USER_TOKENS',
		'WPVIP_SSO_REFUSE_JETPACK_USER_TOKENS',
	];

	private string $log_file = '';
	private $previous_log    = false;

	protected function setUp(): void {
		$this->reset_state();
		// Audit lines go to a file, never to stderr: a separate-process test
		// treats child stderr as an error.
		$this->log_file     = (string) tempnam( sys_get_temp_dir(), 'vip-sso-pa034' );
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
	}

	private static function refused_line( string $name, string $suffix = '' ): string {
		return 'vip-sso audit {"event":"config_value_refused","name":"' . $name . '","source":"vip_simple_saml_config_source"' . $suffix . '}';
	}

	/** The operator chose Force Redirect on the settings screen. */
	private function forced_on_settings_screen(): void {
		$GLOBALS['__wp_options']['sso_enabled'] = 'force';
	}

	/** A plugin-added config source that answers only for one setting. */
	private function source( string $for, $value ): void {
		add_filter( 'vip_simple_saml_config_source', function ( $sourced, $name ) use ( $for, $value ) {
			return $for === $name ? $value : $sourced;
		}, 10, 2 );
	}

	private function lines(): array {
		$lines = file( $this->log_file, FILE_IGNORE_NEW_LINES ) ?: [];

		return array_map( function ( $line ) {
			$at = strpos( $line, 'vip-sso audit ' );

			return false === $at ? $line : substr( $line, $at );
		}, $lines );
	}

	/**
	 * Every value env_bool() reads as off, so every value that would lift
	 * forcing or the refusal. A typo is off to env_bool(), so it is refused
	 * too: the source may only say on.
	 */
	public static function off_values(): array {
		return [
			"'false'"    => [ 'false' ],
			"'FALSE'"    => [ 'FALSE' ],
			"' Off '"    => [ ' Off ' ],
			"'no'"       => [ 'no' ],
			"'0'"        => [ '0' ],
			'bool false' => [ false ],
			'int 0'      => [ 0 ],
			'float 0.0'  => [ 0.0 ],
			"typo 'ture'" => [ 'ture' ],
			'array'      => [ [ 'force' => true ] ],
		];
	}

	public static function on_values(): array {
		return [
			"'true'"    => [ 'true' ],
			"'1'"       => [ '1' ],
			"'yes'"     => [ 'yes' ],
			"' ON '"    => [ ' ON ' ],
			'bool true' => [ true ],
			'int 1'     => [ 1 ],
		];
	}

	// --- AC1: an explicit list ---------------------------------------------

	public function test_ac1_the_one_way_names_are_an_explicit_list(): void {
		$this->assertSame(
			[
				'VIP_SAML_WANT_ASSERTIONS_SIGNED',
				'VIP_SAML_FORCE',
				'VIP_SAML_REJECT_UNSOLICITED',
				'VIP_SAML_REFUSE_JETPACK_USER_TOKENS',
				// PA-vip-sso-104 added the next four.
				'VIP_SAML_SIGN_REQUESTS',
				'VIP_SAML_WANT_MESSAGES_SIGNED',
				'VIP_SAML_WANT_ASSERTIONS_ENCRYPTED',
				'VIP_SAML_ALLOW_VIP_SUPPORT',
				// PA-vip-sso-120 added the ninth.
				'VIP_SAML_REQUIRE_AES_GCM',
			],
			ONE_WAY_SOURCE_SETTINGS
		);
	}

	/** Other settings are not affected: a source still supplies 'false' for them. */
	public function test_ac1_other_settings_still_take_a_sourced_false_value(): void {
		add_filter( 'vip_simple_saml_config_source', fn( $sourced, $name ) => 'false', 10, 2 );

		foreach ( [ 'VIP_SAML_HIDE_LOGIN_LINK', 'VIP_SAML_MANAGE_ROLES', 'VIP_SAML_DEFAULT_ROLE' ] as $name ) {
			$this->assertSame( 'false', env( $name ), $name );
			$this->assertFalse( source_refused( $name ), $name );
		}
	}

	// --- EO1: VIP_SAML_FORCE, a sourced off value is refused ----------------

	/**
	 * Given a site forced from the settings screen and a config source that
	 * returns an off value for VIP_SAML_FORCE, then forcing holds and one
	 * config_value_refused line is written (the V-03 PoC, refused).
	 *
	 * @dataProvider off_values
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_eo1_a_sourced_off_value_cannot_lift_forced_sso( $value ): void {
		$this->forced_on_settings_screen();
		$this->source( self::FORCE, $value );

		$this->assertTrue( force_sso( false ), 'forced SSO holds' );
		$this->assertSame( [ self::refused_line( self::FORCE ) ], $this->lines() );
	}

	/** env() itself refuses it, so every reader (preflight, status) agrees. */
	public function test_eo1_env_does_not_return_a_sourced_off_force(): void {
		$this->source( self::FORCE, 'false' );

		$this->assertNull( env( self::FORCE ) );
		$this->assertSame( 'fallback', env( self::FORCE, 'fallback' ), 'the caller default applies, as with no source' );
		$this->assertTrue( source_refused( self::FORCE ) );
	}

	/**
	 * Not forced anywhere: the refusal changes nothing (off stays off), but
	 * the attempt is still recorded.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_eo1_a_refused_force_on_an_unforced_site_leaves_it_unforced(): void {
		$this->source( self::FORCE, 'false' );

		$this->assertFalse( force_sso( false ) );
		$this->assertSame( [ self::refused_line( self::FORCE ) ], $this->lines() );
	}

	/**
	 * AC2 pattern: once per request, name and source only, never the value.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_eo1_force_refusal_line_is_written_once_per_request_and_carries_no_value(): void {
		$this->forced_on_settings_screen();
		$this->source( self::FORCE, 'Off' );

		force_sso( false );
		force_sso( false );
		env( self::FORCE );

		$this->assertTrue( force_sso( false ) );
		$this->assertSame( [ self::refused_line( self::FORCE ) ], $this->lines() );
		$this->assertStringNotContainsStringIgnoringCase( '"off"', implode( "\n", $this->lines() ) );
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_eo1_multisite_force_refusal_line_names_the_site(): void {
		$GLOBALS['__wp_is_multisite'] = true;
		$this->forced_on_settings_screen();
		$this->source( self::FORCE, 'false' );

		$this->assertTrue( force_sso( false ) );
		$this->assertSame( [ self::refused_line( self::FORCE, ',"site_id":1' ) ], $this->lines() );
	}

	// --- EO1: VIP_SAML_REJECT_UNSOLICITED, a sourced off value is refused --

	/**
	 * @dataProvider off_values
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_eo1_a_sourced_off_value_for_reject_unsolicited_is_refused_and_logged_once( $value ): void {
		$this->source( self::REJECT, $value );

		$this->assertFalse( rejects_unsolicited(), 'off is the default, so it stays off' );
		$this->assertNull( env( self::REJECT ), 'the value is never returned' );
		$this->assertTrue( source_refused( self::REJECT ) );
		$this->assertSame( [ self::refused_line( self::REJECT ) ], $this->lines() );
	}

	/**
	 * PA-vip-sso-057: the opt-in Jetpack refusal is one way too. A sourced off
	 * value is ignored and logged once; a sourced on value applies.
	 *
	 * @dataProvider off_values
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_057_a_sourced_off_value_for_the_jetpack_refusal_is_refused_and_logged_once( $value ): void {
		$this->source( self::JETPACK, $value );

		$this->assertNull( env( self::JETPACK ), 'the value is never returned' );
		$this->assertTrue( source_refused( self::JETPACK ) );
		$this->assertSame( [ self::refused_line( self::JETPACK ) ], $this->lines() );
	}

	/**
	 * @dataProvider on_values
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_057_a_sourced_on_value_for_the_jetpack_refusal_applies( $value ): void {
		$this->source( self::JETPACK, $value );

		$this->assertSame( $value, env( self::JETPACK ) );
		$this->assertFalse( source_refused( self::JETPACK ) );
		$this->assertSame( [], $this->lines() );
	}

	// --- EO2: a sourced on value applies ------------------------------------

	/**
	 * @dataProvider on_values
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_eo2_a_sourced_on_value_forces_sso( $value ): void {
		$this->source( self::FORCE, $value );

		$this->assertSame( $value, env( self::FORCE ), 'the sourced value is returned unchanged' );
		$this->assertFalse( source_refused( self::FORCE ) );
		$this->assertTrue( force_sso( false ) );
		$this->assertSame( [], $this->lines() );
	}

	/**
	 * @dataProvider on_values
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_eo2_a_sourced_on_value_turns_on_reject_unsolicited( $value ): void {
		$this->source( self::REJECT, $value );

		$this->assertSame( $value, env( self::REJECT ) );
		$this->assertFalse( source_refused( self::REJECT ) );
		$this->assertTrue( rejects_unsolicited() );
		$this->assertSame( [], $this->lines() );
	}

	/**
	 * The bundled VIP Dashboard source supplies force only when the
	 * organization enforces SSO; that still forces the site.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_eo2_the_vip_dashboard_snapshot_still_forces_sso(): void {
		$GLOBALS['__wp_options'][ \WPVIP\SSO\Dashboard\SNAPSHOT_OPTION ] = [
			'fetched_at'      => time(),
			'organization_id' => 42,
			'idp'             => [ 'force' => true ],
		];
		add_filter( 'vip_simple_saml_config_source', 'WPVIP\\SSO\\Dashboard\\config_source', 10, 2 );

		$this->assertTrue( force_sso( false ) );
		$this->assertFalse( source_refused( self::FORCE ) );
		$this->assertSame( [], $this->lines() );
	}

	// --- EO3: constant, VIP_SSO_CONFIG and env paths unchanged -------------

	/**
	 * Each layer that may turn forcing off still does, on a site forced from
	 * the settings screen, with a competing sourced 'true' and 'false' alike:
	 * the source is never asked, so nothing is refused.
	 */
	public static function pinned_off_layers(): array {
		return [
			'constant'           => [ 'constant' ],
			'VIP_SSO_CONFIG'     => [ 'config' ],
			'server env var'     => [ 'server' ],
			'VIP Dashboard env'  => [ 'dashboard' ],
		];
	}

	private function pin_off( string $layer, string $name ): void {
		$keys = [ self::FORCE => 'force', self::REJECT => 'reject_unsolicited' ];
		$var  = \WPVIP\SSO\env_var_name( $name );

		switch ( $layer ) {
			case 'constant':
				define( $name, false );
				break;
			case 'config':
				define( 'VIP_SSO_CONFIG', [ $keys[ $name ] => 'false' ] );
				break;
			case 'server':
				putenv( $name . '=false' );
				break;
			case 'dashboard':
				$GLOBALS['__vip_env'][ $var ] = 'false';
				break;
		}
	}

	/**
	 * @dataProvider pinned_off_layers
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_eo3_a_pinned_false_still_turns_forcing_off( string $layer ): void {
		$this->pin_off( $layer, self::FORCE );
		$this->forced_on_settings_screen();
		$this->source( self::FORCE, 'false' );

		$this->assertFalse( force_sso( false ) );
		$this->assertFalse( source_refused( self::FORCE ) );
		$this->assertSame( [], $this->lines() );
	}

	/**
	 * @dataProvider pinned_off_layers
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_eo3_a_pinned_false_still_keeps_reject_unsolicited_off( string $layer ): void {
		$this->pin_off( $layer, self::REJECT );
		$this->source( self::REJECT, 'true' );

		$this->assertFalse( rejects_unsolicited(), 'the source is never asked' );
		$this->assertFalse( source_refused( self::REJECT ) );
		$this->assertSame( [], $this->lines() );
	}

	/**
	 * The kill switch still wins over a sourced on value.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_eo3_the_kill_switch_still_wins(): void {
		putenv( 'VIP_SAML_KILL_SWITCH=true' );
		$this->source( self::FORCE, 'true' );
		$this->source( self::REJECT, 'true' );

		$this->assertFalse( force_sso( true ) );
		$this->assertFalse( rejects_unsolicited() );
	}

	// --- AC3: the rule is written down --------------------------------------

	public function test_ac3_filter_docblock_lists_the_one_way_names(): void {
		$src = (string) file_get_contents( dirname( __DIR__, 2 ) . '/src/namespace.php' );
		// The documenting docblock sits on config_source_value(); sourced_credential_value() only points at it.
		$start = (int) strpos( $src, 'function config_source_value(' );
		preg_match( "/\\/\\*\\*(?:(?!\\*\\/).)*?\\*\\/\\s*\\\$sourced = apply_filters\\( 'vip_simple_saml_config_source'/s", substr( $src, $start ), $m );
		$doc = $m[0] ?? '';

		foreach ( ONE_WAY_SOURCE_SETTINGS as $name ) {
			$this->assertStringContainsString( $name, $doc, "{$name} is named in the filter docblock" );
		}
		$this->assertMatchesRegularExpression( '/never[^.]{0,40}off/i', $doc );
	}

	public function test_ac3_configuration_reference_states_the_rule(): void {
		$doc = (string) file_get_contents( dirname( __DIR__, 2 ) . '/docs/guides/configuration-reference.md' );

		foreach ( [ self::FORCE, self::REJECT ] as $name ) {
			preg_match( '/^\| `' . $name . '` .*$/m', $doc, $m );
			$row = $m[0] ?? '';

			$this->assertStringContainsString( 'vip_simple_saml_config_source', $row, $name );
			$this->assertStringContainsString( 'config_value_refused', $row, $name );
		}

		// The developer note on the filter lists every one-way name.
		preg_match( '/^[^\n]*`vip_simple_saml_config_source`[^\n]*never[^\n]*$/m', $doc, $note );
		foreach ( ONE_WAY_SOURCE_SETTINGS as $name ) {
			$this->assertStringContainsString( $name, $note[0] ?? '', "{$name} in the developer note" );
		}
	}

	public function test_ac3_audit_log_documents_the_refusal_line_for_every_name(): void {
		$doc = (string) file_get_contents( dirname( __DIR__, 2 ) . '/docs/guides/audit-log.md' );
		preg_match( '/^\| `config_value_refused` \|[^\n]*$/m', $doc, $m );

		foreach ( ONE_WAY_SOURCE_SETTINGS as $name ) {
			$this->assertStringContainsString( $name, $m[0] ?? '', $name );
		}
	}

	public function test_ac3_force_sso_guide_names_the_config_source_rule(): void {
		$doc = (string) file_get_contents( dirname( __DIR__, 2 ) . '/docs/guides/force-sso.md' );

		$this->assertMatchesRegularExpression( '/vip_simple_saml_config_source[^.]{0,200}never[^.]{0,40}off/i', $doc );
	}

	public function test_ac3_changelog_unreleased_folds_this_into_the_pa030_entry(): void {
		$log = (string) file_get_contents( dirname( __DIR__, 2 ) . '/CHANGELOG.md' );
		preg_match( '/^## 0\.7\.0 .*?(?=^## |\z)/ms', $log, $m ); // Unreleased until the 0.7.0 release.
		$section = $m[0] ?? '';
		preg_match( '/^- [^\n]*PA-vip-sso-030[^\n]*$/m', $section, $entry );
		$entry = $entry[0] ?? '';

		$this->assertStringContainsString( 'PA-vip-sso-034', $entry, 'one entry, not a second bullet' );
		$this->assertStringContainsString( self::FORCE, $entry );
		$this->assertStringContainsString( self::REJECT, $entry );
		$this->assertStringNotContainsString( "\u{2014}", $section, 'no em dashes' );
	}
}
