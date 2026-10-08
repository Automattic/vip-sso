<?php
/**
 * PA-vip-sso-026: an account is bound to the NameID that signed in to it
 * (src/identity.php), strict by default.
 *
 * The VIP_SAML_IDENTITY_BINDING setting and its mode parsing, then the
 * primitives the sign-in check is built from (the NameID, privilege, the
 * stored binding, writing and clearing it, the refusal).
 *
 * Tests that assert on a once-per-request audit line run in a separate
 * process, because Config\log_once() keeps its guard in a static, and tests
 * that define a constant do too, because a constant cannot be undone. Every
 * value below is a literal string.
 */

use PHPUnit\Framework\TestCase;

use function WPVIP\SSO\config_key_map;
use function WPVIP\SSO\env;
use function WPVIP\SSO\Identity\approve_next_sign_in;
use function WPVIP\SSO\Identity\asserted_name_id;
use function WPVIP\SSO\Identity\binding_mode;
use function WPVIP\SSO\Identity\clear_binding;
use function WPVIP\SSO\Identity\is_privileged;
use function WPVIP\SSO\Identity\is_transient_format;
use function WPVIP\SSO\Identity\parse_binding_mode;
use function WPVIP\SSO\Identity\pending_approval;
use function WPVIP\SSO\Identity\refuse;
use function WPVIP\SSO\Identity\reset_request_state;
use function WPVIP\SSO\Identity\stored_binding;
use function WPVIP\SSO\Identity\write_binding;
use function WPVIP\SSO\Security\name_id_hash;
use function WPVIP\SSO\Security\sign_in_refusal_code;

class IdentityBindingTest extends TestCase {

	private const NAME         = 'VIP_SAML_IDENTITY_BINDING';
	private const ALIAS        = 'WPVIP_SSO_IDENTITY_BINDING';
	private const EMAIL_FORMAT = 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress';
	private const PERSISTENT   = 'urn:oasis:names:tc:SAML:2.0:nameid-format:persistent';
	private const TRANSIENT    = 'urn:oasis:names:tc:SAML:2.0:nameid-format:transient';
	private const KEY          = '_vip_saml_name_id_hash';
	private const MESSAGE      = 'This sign-in could not be matched to an account.';

	/** @var array The harness's default role definitions, restored after a test edits them. */
	private static array $default_roles = [];

	public static function setUpBeforeClass(): void {
		self::$default_roles = $GLOBALS['__wp_roles'];
	}

	protected function setUp(): void {
		$this->reset_state();
	}

	protected function tearDown(): void {
		$this->reset_state();
	}

	private function reset_state(): void {
		putenv( self::NAME );
		putenv( self::ALIAS );
		unset( $_ENV[ self::NAME ], $_ENV[ self::ALIAS ], $GLOBALS['__meta_race'], $GLOBALS['__after_add_user_meta'], $GLOBALS['vip_simple_saml_authenticating'] );
		$GLOBALS['__vip_env']            = [];
		$GLOBALS['__wp_filters']         = [];
		$GLOBALS['__wp_current_blog']    = 1;
		$GLOBALS['__wp_current_user_id'] = 0;
		$GLOBALS['__wp_users']           = [];
		$GLOBALS['__wp_user_meta']       = [];
		$GLOBALS['__wp_super_admins']    = [];
		$GLOBALS['__wp_is_multisite']    = false;
		$GLOBALS['__wp_write_calls']     = [];
		$GLOBALS['__wp_roles']           = self::$default_roles ?: $GLOBALS['__wp_roles'];
		$GLOBALS['__saml_instance']      = false;
		reset_request_state();
	}

	/** An account the harness can find by email. */
	private function user( int $id, string $email, array $roles = [] ): WP_User {
		$user                            = new WP_User( $id, $email );
		$user->roles                     = $roles;
		$GLOBALS['__wp_users'][ $email ] = $user;

		return $user;
	}

	/** php-saml's instance after a response: the NameID and Format it holds. */
	private function asserting( string $value, ?string $format = self::EMAIL_FORMAT ): void {
		$GLOBALS['__saml_instance'] = new class( $value, $format ) {
			public function __construct( private $value, private $format ) {}
			public function getNameId() { return $this->value; }
			public function getNameIdFormat() { return $this->format; }
		};
	}

	/** Meta write calls since the last reset, by function name. */
	private function writes(): array {
		return array_values( array_filter(
			$GLOBALS['__wp_write_calls'],
			static fn( $call ) => in_array( $call, [ 'add_user_meta', 'update_user_meta', 'delete_user_meta' ], true )
		) );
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

	// --- the asserted NameID ----------------------------------------------------

	/** @dataProvider provide_formats */
	public function test_is_transient_format( $format, bool $expected ): void {
		$this->assertSame( $expected, is_transient_format( $format ) );
	}

	public static function provide_formats(): array {
		return [
			'transient'               => [ self::TRANSIENT, true ],
			'transient, other case'   => [ 'URN:OASIS:NAMES:TC:SAML:2.0:NAMEID-FORMAT:Transient', true ],
			'persistent'              => [ self::PERSISTENT, false ],
			'email'                   => [ self::EMAIL_FORMAT, false ],
			'unspecified'             => [ 'urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified', false ],
			'empty'                   => [ '', false ],
			'null'                    => [ null, false ],
			'array'                   => [ [ self::TRANSIENT ], false ],
		];
	}

	public function test_the_asserted_name_id_is_read_from_the_php_saml_instance_and_hashed_like_the_index(): void {
		$this->asserting( 'opaque-7', self::PERSISTENT );

		$this->assertSame(
			[ 'value' => 'opaque-7', 'format' => self::PERSISTENT, 'hash' => name_id_hash( 'opaque-7', self::PERSISTENT ) ],
			asserted_name_id()
		);
	}

	public function test_a_missing_format_hashes_as_none(): void {
		$this->asserting( 'opaque-7', null );

		$this->assertSame( name_id_hash( 'opaque-7', '' ), asserted_name_id()['hash'] );
		$this->assertSame( hash( 'sha256', '|opaque-7' ), asserted_name_id()['hash'] );
	}

	public function test_no_instance_or_no_value_is_empty(): void {
		$this->assertSame( [ 'value' => '', 'format' => '', 'hash' => '' ], asserted_name_id(), 'no php-saml instance' );

		$this->asserting( '', self::EMAIL_FORMAT );
		$this->assertSame( '', asserted_name_id()['hash'], 'an empty NameID has no hash' );
	}

	public function test_the_kill_switch_means_no_asserted_name_id(): void {
		$this->asserting( 'opaque-7' );
		putenv( 'VIP_SAML_KILL_SWITCH=true' );

		try {
			$this->assertSame( '', asserted_name_id()['value'] );
		} finally {
			putenv( 'VIP_SAML_KILL_SWITCH' );
		}
	}

	// --- privilege --------------------------------------------------------------

	public function test_an_administrator_is_privileged(): void {
		$this->assertTrue( is_privileged( $this->user( 3, 'a@corp.example', [ 'administrator' ] ) ) );
	}

	public function test_an_editor_and_a_subscriber_are_not(): void {
		$this->assertFalse( is_privileged( $this->user( 4, 'e@corp.example', [ 'editor' ] ) ) );
		$this->assertFalse( is_privileged( $this->user( 5, 's@corp.example', [ 'subscriber' ] ) ) );
		$this->assertFalse( is_privileged( $this->user( 6, 'n@corp.example', [] ) ), 'no role at all' );
	}

	public function test_a_custom_role_with_an_administrator_level_capability_is_privileged(): void {
		$GLOBALS['__wp_roles']['people_ops'] = [ 'read' => true, 'edit_users' => true ];

		$this->assertTrue( is_privileged( $this->user( 7, 'p@corp.example', [ 'people_ops' ] ) ) );
	}

	/** @dataProvider provide_admin_level_caps */
	public function test_every_administrator_level_capability_counts( string $cap ): void {
		$GLOBALS['__wp_roles']['custom'] = [ 'read' => true, $cap => true ];

		$this->assertTrue( is_privileged( $this->user( 7, 'p@corp.example', [ 'custom' ] ) ), $cap );
	}

	public static function provide_admin_level_caps(): array {
		return array_map(
			static fn( $cap ) => [ $cap ],
			\WPVIP\SSO\Preflight\ADMIN_LEVEL_CAPS
		);
	}

	public function test_a_user_level_capability_grant_is_privileged(): void {
		$user       = $this->user( 8, 'g@corp.example', [ 'editor' ] );
		$user->caps = [ 'manage_options' => true ];

		$this->assertTrue( is_privileged( $user ) );
	}

	public function test_a_revoked_user_level_grant_is_not(): void {
		$user       = $this->user( 8, 'g@corp.example', [ 'editor' ] );
		$user->caps = [ 'manage_options' => false ];

		$this->assertFalse( is_privileged( $user ) );
	}

	public function test_a_super_admin_is_privileged_on_multisite(): void {
		$GLOBALS['__wp_is_multisite'] = true;
		grant_super_admin( 9 );

		$this->assertTrue( is_privileged( $this->user( 9, 'sa@corp.example', [ 'subscriber' ] ) ) );
	}

	public function test_super_admin_state_is_not_read_on_a_single_site(): void {
		grant_super_admin( 9 );

		$this->assertFalse( is_privileged( $this->user( 9, 'sa@corp.example', [ 'subscriber' ] ) ) );
	}

	public function test_an_administrator_of_another_site_is_privileged_here(): void {
		$GLOBALS['__wp_is_multisite']                    = true;
		$GLOBALS['__wp_user_meta'][10]['wp_3_capabilities'] = [ 'administrator' => true ];
		$GLOBALS['__wp_user_meta'][10]['wp_3_user_level']   = 10;

		$this->assertTrue( is_privileged( $this->user( 10, 'b@corp.example', [ 'subscriber' ] ) ) );
	}

	public function test_an_administrator_of_the_main_site_is_privileged_on_a_subsite(): void {
		$GLOBALS['__wp_is_multisite']                  = true;
		$GLOBALS['__wp_current_blog']                  = 2;
		$GLOBALS['__wp_user_meta'][10]['wp_capabilities'] = [ 'administrator' => true ];

		$this->assertTrue( is_privileged( $this->user( 10, 'b@corp.example', [ 'subscriber' ] ) ) );
	}

	public function test_another_sites_custom_role_counts_when_this_site_defines_it_as_administrator_level(): void {
		$GLOBALS['__wp_is_multisite']                       = true;
		$GLOBALS['__wp_roles']['people_ops']                = [ 'read' => true, 'promote_users' => true ];
		$GLOBALS['__wp_user_meta'][10]['wp_3_capabilities'] = [ 'people_ops' => true ];

		$this->assertTrue( is_privileged( $this->user( 10, 'b@corp.example', [] ) ) );
	}

	public function test_another_sites_administrator_level_capability_grant_counts(): void {
		$GLOBALS['__wp_is_multisite']                       = true;
		$GLOBALS['__wp_user_meta'][10]['wp_3_capabilities'] = [ 'editor' => true, 'manage_options' => true ];

		$this->assertTrue( is_privileged( $this->user( 10, 'b@corp.example', [] ) ) );
	}

	public function test_an_editor_everywhere_and_a_revoked_role_elsewhere_are_not_privileged(): void {
		$GLOBALS['__wp_is_multisite']                       = true;
		$GLOBALS['__wp_user_meta'][10]['wp_3_capabilities'] = [ 'editor' => true, 'administrator' => false ];
		$GLOBALS['__wp_user_meta'][10]['wp_4_capabilities'] = [ 'subscriber' => true ];
		$GLOBALS['__wp_user_meta'][10]['wp_dashboard_prefs'] = [ 'administrator' => true ]; // not a capabilities key

		$this->assertFalse( is_privileged( $this->user( 10, 'b@corp.example', [ 'editor' ] ) ) );
	}

	public function test_other_sites_are_not_read_on_a_single_site(): void {
		$GLOBALS['__wp_user_meta'][10]['wp_3_capabilities'] = [ 'administrator' => true ];

		$this->assertFalse( is_privileged( $this->user( 10, 'b@corp.example', [ 'subscriber' ] ) ) );
	}

	public function test_a_malformed_capabilities_value_is_ignored(): void {
		$GLOBALS['__wp_is_multisite']                       = true;
		$GLOBALS['__wp_user_meta'][10]['wp_3_capabilities'] = 'administrator';

		$this->assertFalse( is_privileged( $this->user( 10, 'b@corp.example', [] ) ) );
	}

	public function test_the_filter_can_raise_privilege_and_cannot_lower_it(): void {
		$editor = $this->user( 4, 'e@corp.example', [ 'editor' ] );
		$admin  = $this->user( 3, 'a@corp.example', [ 'administrator' ] );

		add_filter( 'vip_sso_identity_is_privileged', static fn( $privileged, $user ) => 4 === $user->ID ? true : false, 10 );

		$this->assertTrue( is_privileged( $editor ), 'raised' );
		$this->assertTrue( is_privileged( $admin ), 'a callback returning false does not lower it' );
	}

	public function test_a_filter_returning_a_non_boolean_does_not_raise_privilege(): void {
		add_filter( 'vip_sso_identity_is_privileged', static fn() => 'yes', 10 );

		$this->assertFalse( is_privileged( $this->user( 4, 'e@corp.example', [ 'editor' ] ) ) );
	}

	// --- the stored binding -----------------------------------------------------

	private function hash( string $value = 'opaque-1', string $format = self::EMAIL_FORMAT ): string {
		return name_id_hash( $value, $format );
	}

	public function test_an_account_with_no_binding_is_none(): void {
		$this->assertSame( [ 'state' => 'none', 'hash' => '', 'source' => '', 'at' => 0 ], stored_binding( 5 ) );
	}

	public function test_a_binding_from_before_provenance_reads_as_legacy(): void {
		$hash = $this->hash();
		update_user_meta( 5, self::KEY, $hash );
		update_user_meta( 5, '_vip_saml_nid_' . $hash, '1' );

		$this->assertSame( [ 'state' => 'bound', 'hash' => $hash, 'source' => 'legacy', 'at' => 0 ], stored_binding( 5 ) );
	}

	public function test_a_binding_with_no_index_row_reads_as_legacy(): void {
		$hash = $this->hash();
		update_user_meta( 5, self::KEY, $hash );

		$this->assertSame( 'legacy', stored_binding( 5 )['source'] );
	}

	/** @dataProvider provide_sources */
	public function test_provenance_is_read_from_the_index_row( string $source ): void {
		$hash = $this->hash();
		update_user_meta( 5, self::KEY, $hash );
		update_user_meta( 5, '_vip_saml_nid_' . $hash, $source . ':1790000000' );

		$this->assertSame( [ 'state' => 'bound', 'hash' => $hash, 'source' => $source, 'at' => 1790000000 ], stored_binding( 5 ) );
	}

	public static function provide_sources(): array {
		return [ [ 'created' ], [ 'first_login' ], [ 'operator' ], [ 'approved' ] ];
	}

	/** @dataProvider provide_unparsed_index_values */
	public function test_an_index_value_that_is_not_provenance_reads_as_legacy( $value ): void {
		$hash = $this->hash();
		update_user_meta( 5, self::KEY, $hash );
		update_user_meta( 5, '_vip_saml_nid_' . $hash, $value );

		$this->assertSame( 'legacy', stored_binding( 5 )['source'] );
		$this->assertSame( 0, stored_binding( 5 )['at'] );
	}

	public static function provide_unparsed_index_values(): array {
		return [
			'older version'   => [ '1' ],
			'unknown source'  => [ 'imported:1790000000' ],
			'no time'         => [ 'operator:' ],
			'extra'           => [ 'operator:1790000000:x' ],
			'array'           => [ [ 'operator:1' ] ],
		];
	}

	public function test_two_binding_rows_are_a_conflict(): void {
		add_user_meta( 5, self::KEY, $this->hash( 'a' ) );
		add_user_meta( 5, self::KEY, $this->hash( 'b' ) );

		$this->assertSame( [ 'state' => 'conflict', 'hash' => '', 'source' => '', 'at' => 0 ], stored_binding( 5 ) );
	}

	// --- writing a binding ------------------------------------------------------

	public function test_the_first_binding_is_two_writes_and_one_audit_line(): void {
		$hash = $this->hash();

		$log = self::audit_log_of( function () use ( $hash, &$won ) {
			$won = write_binding( 5, $hash, 'first_login' );
		} );

		$this->assertTrue( $won );
		$this->assertSame( [ 'add_user_meta', 'update_user_meta' ], $this->writes(), 'the binding and its logout index row, as in 0.6.0' );
		$this->assertSame( $hash, get_user_meta( 5, self::KEY, true ) );
		$this->assertMatchesRegularExpression( '/^first_login:\d+$/', get_user_meta( 5, '_vip_saml_nid_' . $hash, true ) );
		$this->assertSame( 'first_login', stored_binding( 5 )['source'] );
		$this->assertStringContainsString( '"event":"identity_bound","user_id":5,"source":"first_login"}', $log );
		$this->assertStringNotContainsString( 'replaced', $log, 'only operator and approved bindings say whether they replaced one' );
		$this->assertStringNotContainsString( $hash, $log, 'the hash is never logged' );
	}

	/** @dataProvider provide_sources */
	public function test_every_source_is_accepted( string $source ): void {
		$this->assertTrue( write_binding( 5, $this->hash(), $source ) );
		$this->assertSame( $source, stored_binding( 5 )['source'] );
	}

	public function test_a_binding_never_overwrites_another(): void {
		$first  = $this->hash( 'first' );
		$second = $this->hash( 'second' );
		write_binding( 5, $first, 'first_login' );
		$GLOBALS['__wp_write_calls'] = [];

		$this->assertFalse( write_binding( 5, $second, 'first_login' ) );
		$this->assertSame( $first, get_user_meta( 5, self::KEY, true ) );
		$this->assertArrayNotHasKey( '_vip_saml_nid_' . $second, $GLOBALS['__wp_user_meta'][5] );
		$this->assertSame( [ 'add_user_meta' ], $this->writes(), 'the refused add is the only call' );
	}

	public function test_replace_swaps_the_binding_and_its_index_row(): void {
		$first  = $this->hash( 'first' );
		$second = $this->hash( 'second' );
		write_binding( 5, $first, 'first_login' );

		$log = self::audit_log_of( function () use ( $second, &$won ) {
			$won = write_binding( 5, $second, 'operator', true );
		} );

		$this->assertTrue( $won );
		$this->assertSame( $second, get_user_meta( 5, self::KEY, true ) );
		$this->assertArrayNotHasKey( '_vip_saml_nid_' . $first, $GLOBALS['__wp_user_meta'][5], 'the old index row goes' );
		$this->assertSame( 'operator', stored_binding( 5 )['source'] );
		$this->assertStringContainsString( '"event":"identity_bound","user_id":5,"source":"operator","replaced":true}', $log );
	}

	public function test_replace_on_an_unbound_account_says_it_replaced_nothing(): void {
		$log = self::audit_log_of( function () {
			write_binding( 5, $this->hash(), 'approved', true );
		} );

		$this->assertStringContainsString( '"source":"approved","replaced":false}', $log );
	}

	public function test_replace_clears_two_conflicting_rows_first(): void {
		add_user_meta( 5, self::KEY, $this->hash( 'a' ) );
		add_user_meta( 5, self::KEY, $this->hash( 'b' ) );

		$this->assertTrue( write_binding( 5, $this->hash( 'c' ), 'operator', true ) );
		$this->assertSame( 'bound', stored_binding( 5 )['state'] );
		$this->assertSame( $this->hash( 'c' ), stored_binding( 5 )['hash'] );
	}

	/** @dataProvider provide_bad_binding_arguments */
	public function test_a_malformed_hash_source_or_account_writes_nothing( $user_id, $hash, $source ): void {
		$this->assertFalse( write_binding( $user_id, $hash, $source ) );
		$this->assertSame( [], $this->writes() );
	}

	public static function provide_bad_binding_arguments(): array {
		$good = hash( 'sha256', 'x' );

		return [
			'no account'        => [ 0, $good, 'operator' ],
			'short hash'        => [ 5, 'abc', 'operator' ],
			'upper case hash'   => [ 5, strtoupper( $good ), 'operator' ],
			'not a string'      => [ 5, [ $good ], 'operator' ],
			'unknown source'    => [ 5, $good, 'imported' ],
			'legacy is not a source to write' => [ 5, $good, 'legacy' ],
		];
	}

	public function test_a_competing_binding_that_lands_first_makes_this_one_lose(): void {
		$mine   = $this->hash( 'mine' );
		$theirs = $this->hash( 'theirs' );
		add_user_meta( 5, self::KEY, $theirs );

		$this->assertFalse( write_binding( 5, $mine, 'first_login' ) );
		$this->assertSame( $theirs, stored_binding( 5 )['hash'] );
	}

	public function test_a_simultaneous_insert_leaves_two_rows_and_this_one_loses(): void {
		$mine   = $this->hash( 'mine' );
		$theirs = $this->hash( 'theirs' );
		$GLOBALS['__after_add_user_meta'] = [ self::KEY, function () use ( $theirs ) {
			add_user_meta( 5, self::KEY, $theirs );
		} ];

		$log = self::audit_log_of( function () use ( $mine, &$won ) {
			$won = write_binding( 5, $mine, 'first_login' );
		} );

		$this->assertFalse( $won, 'two rows: nobody won' );
		$this->assertSame( 'conflict', stored_binding( 5 )['state'] );
		$this->assertArrayNotHasKey( '_vip_saml_nid_' . $mine, $GLOBALS['__wp_user_meta'][5], 'no index row for a binding that did not win' );
		$this->assertSame( '', $log, 'and no identity_bound line' );
	}

	// --- clearing a binding -----------------------------------------------------

	public function test_clearing_removes_the_binding_its_index_row_and_the_approval(): void {
		$hash = $this->hash();
		write_binding( 5, $hash, 'operator' );
		approve_next_sign_in( 5, 15 );

		$this->assertTrue( clear_binding( 5 ) );
		$this->assertSame( 'none', stored_binding( 5 )['state'] );
		$this->assertArrayNotHasKey( '_vip_saml_nid_' . $hash, $GLOBALS['__wp_user_meta'][5] ?? [] );
		$this->assertSame( 0, pending_approval( 5 ) );
		$this->assertArrayNotHasKey( '_vip_saml_bind_next', $GLOBALS['__wp_user_meta'][5] ?? [] );
	}

	public function test_clearing_removes_every_conflicting_row_and_each_index_row(): void {
		$a = $this->hash( 'a' );
		$b = $this->hash( 'b' );
		add_user_meta( 5, self::KEY, $a );
		add_user_meta( 5, self::KEY, $b );
		update_user_meta( 5, '_vip_saml_nid_' . $a, '1' );
		update_user_meta( 5, '_vip_saml_nid_' . $b, '1' );

		$this->assertTrue( clear_binding( 5 ) );
		$this->assertSame( [], array_keys( $GLOBALS['__wp_user_meta'][5] ) );
	}

	public function test_clearing_only_an_approval_counts(): void {
		approve_next_sign_in( 5, 15 );

		$this->assertTrue( clear_binding( 5 ) );
		$this->assertSame( 0, pending_approval( 5 ) );
	}

	public function test_clearing_an_unbound_account_removes_nothing(): void {
		$this->assertFalse( clear_binding( 5 ) );
	}

	public function test_clearing_leaves_another_accounts_binding_alone(): void {
		write_binding( 5, $this->hash( 'a' ), 'operator' );
		write_binding( 6, $this->hash( 'b' ), 'operator' );

		clear_binding( 5 );

		$this->assertSame( 'bound', stored_binding( 6 )['state'] );
	}

	// --- approving the next sign-in ---------------------------------------------

	public function test_an_approval_stores_its_expiry_and_logs_fixed_fields(): void {
		$before = time();

		$log = self::audit_log_of( function () use ( &$expires ) {
			$expires = approve_next_sign_in( 5, 15 );
		} );

		$this->assertEqualsWithDelta( $before + 900, $expires, 2 );
		$this->assertSame( $expires, get_user_meta( 5, '_vip_saml_bind_next', true ) );
		$this->assertSame( $expires, pending_approval( 5 ) );
		$this->assertStringContainsString( '"event":"identity_bind_approved","user_id":5,"expires":' . $expires . ',"window_minutes":15}', $log );
	}

	/** @dataProvider provide_windows */
	public function test_the_window_is_clamped( int $asked, int $minutes ): void {
		$before  = time();
		$expires = approve_next_sign_in( 5, $asked );

		$this->assertEqualsWithDelta( $before + $minutes * 60, $expires, 2 );
	}

	public static function provide_windows(): array {
		return [ 'zero' => [ 0, 1 ], 'negative' => [ -5, 1 ], 'one' => [ 1, 1 ], 'a day' => [ 1440, 1440 ], 'a week' => [ 10080, 1440 ] ];
	}

	public function test_a_second_approval_replaces_the_first(): void {
		approve_next_sign_in( 5, 5 );
		$later = approve_next_sign_in( 5, 60 );

		$this->assertSame( $later, pending_approval( 5 ) );
	}

	/** @dataProvider provide_unusable_approvals */
	public function test_an_expired_or_malformed_approval_is_not_pending( $value ): void {
		update_user_meta( 5, '_vip_saml_bind_next', $value );

		$this->assertSame( 0, pending_approval( 5 ) );
	}

	public static function provide_unusable_approvals(): array {
		return [
			'expired'         => [ time() - 1 ],
			'expired string'  => [ (string) ( time() - 60 ) ],
			'text'            => [ 'tomorrow' ],
			'negative'        => [ '-100' ],
			'float text'      => [ '1.5e12' ],
			'array'           => [ [ time() + 600 ] ],
			'empty'           => [ '' ],
		];
	}

	public function test_a_numeric_string_expiry_is_read_as_the_database_returns_it(): void {
		$expires = time() + 600;
		update_user_meta( 5, '_vip_saml_bind_next', (string) $expires );

		$this->assertSame( $expires, pending_approval( 5 ) );
	}

	// --- the refusal ------------------------------------------------------------

	private function refusal_of( string $reason, int $user_id, array $extra = [] ): array {
		$error = null;
		$log   = self::audit_log_of( function () use ( &$error, $reason, $user_id, $extra ) {
			try {
				refuse( $reason, $user_id, $extra );
			} catch ( RuntimeException $e ) {
				$error = $e;
			}
		} );

		return [ $error, $log ];
	}

	/** @dataProvider provide_reasons */
	public function test_every_refusal_is_the_same_400_with_the_same_text( string $reason ): void {
		[ $error, $log ] = $this->refusal_of( $reason, 7 );

		$this->assertInstanceOf( RuntimeException::class, $error );
		$this->assertSame( 400, $error->getCode() );
		$this->assertSame( self::MESSAGE, $error->getMessage() );
		$this->assertStringContainsString( '"event":"identity_refused","reason":"' . $reason . '","user_id":7,"mode":"strict"}', $log );
	}

	public static function provide_reasons(): array {
		return [ [ 'email_mismatch' ], [ 'unbound_privileged' ], [ 'identity_mismatch' ], [ 'identity_unbindable' ] ];
	}

	public function test_the_refusal_text_maps_to_the_identity_refused_code(): void {
		[ $error ] = $this->refusal_of( 'identity_mismatch', 7 );

		$this->assertSame( [ 'error' => 'identity_refused' ], sign_in_refusal_code( $error->getMessage() ) );
	}

	public function test_a_detail_from_the_closed_list_is_kept(): void {
		foreach ( [ 'approval_expired', 'binding_conflict', 'transient', 'no_name_id' ] as $detail ) {
			[ , $log ] = $this->refusal_of( 'identity_unbindable', 7, [ 'detail' => $detail ] );

			$this->assertStringContainsString( '"user_id":7,"mode":"strict","detail":"' . $detail . '"}', $log );
		}
	}

	public function test_anything_else_in_extra_is_dropped(): void {
		[ , $log ] = $this->refusal_of( 'identity_mismatch', 7, [
			'detail'  => 'jane@corp.example',
			'name_id' => 'opaque-secret',
			'email'   => 'jane@corp.example',
		] );

		$this->assertStringNotContainsString( 'corp.example', $log );
		$this->assertStringNotContainsString( 'opaque-secret', $log );
		$this->assertStringNotContainsString( 'detail', $log );
		$this->assertStringContainsString( '"user_id":7,"mode":"strict"}', $log );
	}

	public function test_the_refusal_line_names_the_mode_in_force(): void {
		putenv( self::NAME . '=first-login' );

		[ , $log ] = $this->refusal_of( 'identity_mismatch', 7 );

		$this->assertStringContainsString( '"mode":"first-login"', $log );
	}
}
