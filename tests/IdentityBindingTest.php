<?php
/**
 * An account is bound to the NameID that signed in to it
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

// The static guard below reflects on SecretHygieneTest; load it so this file runs alone.
require_once __DIR__ . '/SecretHygieneTest.php';
// An Identity-namespace clock, so a claim can be aged past its grace without sleeping.
require_once __DIR__ . '/shims/identity-clock.php';

use function WPVIP\SSO\config_key_map;
use function WPVIP\SSO\env;
use function WPVIP\SSO\Identity\approve_next_sign_in;
use function WPVIP\SSO\Identity\asserted_name_id;
use function WPVIP\SSO\Identity\bind_created_account;
use function WPVIP\SSO\Identity\binding_mode;
use function WPVIP\SSO\Identity\clear_binding;
use function WPVIP\SSO\Identity\enforce_binding;
use function WPVIP\SSO\Identity\is_privileged;
use function WPVIP\SSO\Identity\last_write_failure;
use function WPVIP\SSO\Identity\idp_scoped;
use function WPVIP\SSO\Identity\record_idp;
use function WPVIP\SSO\Identity\release_deleted_user_claims;
use function WPVIP\SSO\Identity\release_lost_claim;
use function WPVIP\SSO\Identity\stale_claim;
use function WPVIP\SSO\Identity\is_transient_format;
use function WPVIP\SSO\Identity\parse_binding_mode;
use function WPVIP\SSO\Identity\pending_approval;
use function WPVIP\SSO\Identity\refuse;
use function WPVIP\SSO\Identity\reset_request_state;
use function WPVIP\SSO\Identity\stored_binding;
use function WPVIP\SSO\Identity\with_binding_lock;
use function WPVIP\SSO\Identity\write_binding;
use function WPVIP\SSO\Security\index_name_id;
use function WPVIP\SSO\Security\name_id_hash;
use function WPVIP\SSO\Security\sign_in_refusal_code;
use function WPVIP\SSO\Store\claim_name_id;
use function WPVIP\SSO\Store\lock_account;
use function WPVIP\SSO\Store\name_id_key;
use function WPVIP\SSO\Store\name_id_owner;
use function WPVIP\SSO\Store\unlock_account;

use const WPVIP\SSO\Store\ALREADY_OWNED;
use const WPVIP\SSO\Store\CLAIMED;
use const WPVIP\SSO\Store\DUPLICATE;
use const WPVIP\SSO\Store\KIND_BINDING_LOCK;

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

	/** @var mixed The `$wpdb` before the test; the store's stand-in is installed for its length. */
	private $saved_wpdb;

	protected function setUp(): void {
		$this->saved_wpdb = $GLOBALS['wpdb'] ?? null;
		$GLOBALS['wpdb']  = new VIP_SSO_Test_Store_Wpdb();
		$this->reset_state();
	}

	protected function tearDown(): void {
		$this->reset_state();
		$GLOBALS['wpdb'] = $this->saved_wpdb;
	}

	private function reset_state(): void {
		unset( $GLOBALS['__identity_clock_offset'] );
		putenv( self::NAME );
		putenv( self::ALIAS );
		unset( $_ENV[ self::NAME ], $_ENV[ self::ALIAS ], $GLOBALS['__meta_race'], $GLOBALS['__after_add_user_meta'], $GLOBALS['__before_add_user_meta'], $GLOBALS['__wp_meta_snapshot'], $GLOBALS['vip_simple_saml_authenticating'] );
		$GLOBALS['__vip_env']            = [];
		$GLOBALS['__wp_filters']         = [];
		$GLOBALS['__wp_current_blog']    = 1;
		$GLOBALS['__wp_current_user_id'] = 0;
		$GLOBALS['__wp_users']           = [];
		$GLOBALS['__wp_user_meta']       = [];
		$GLOBALS['__wp_super_admins']    = [];
		$GLOBALS['__wp_is_multisite']    = false;
		$GLOBALS['__wp_write_calls']     = [];
		$GLOBALS['__wp_mark_writes']     = 0;
		$GLOBALS['__wp_meta_value_scans'] = 0;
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

	/**
	 * Give an account the takeover mark without recording a write: the account
	 * models one the plugin has already seen sign in (_vip_sso_takeover). The
	 * tests that pin the exact writes of a sign-in are about the binding, not
	 * the one-time credential reset, which FirstLoginCredentialResetTest owns.
	 */
	private function settled( int $user_id ): void {
		$GLOBALS['__wp_user_meta'][ $user_id ]['_vip_sso_takeover'] = time();
	}

	/**
	 * The writes that are not the takeover mark. Only the mark's own update_user_meta() calls are dropped
	 * (the bootstrap counts them by key), so a stray update_user_meta() from the binding code still shows.
	 */
	private function binding_writes(): array {
		$marks = (int) $GLOBALS['__wp_mark_writes'];

		return array_values(
			array_filter(
				$this->writes(),
				static function ( $call ) use ( &$marks ) {
					if ( 'update_user_meta' === $call && $marks > 0 ) {
						--$marks;

						return false;
					}

					return true;
				}
			)
		);
	}

	/** Meta write calls since the last reset, by function name. */
	private function writes(): array {
		return array_values( array_filter(
			$GLOBALS['__wp_write_calls'],
			static fn( $call ) => in_array( $call, [ 'add_user_meta', 'update_user_meta', 'delete_user_meta' ], true )
		) );
	}

	/**
	 * What a second request of the account would do without holding its lock
	 * (the lock expired, or a writer that never took it): the claim, then the
	 * rows. The claim and write layers must still be right on their own.
	 */
	private function write_outside_the_lock( int $user_id, string $hash ): bool {
		$claim = claim_name_id( '', $hash, $user_id );

		if ( CLAIMED !== $claim && ALREADY_OWNED !== $claim ) {
			return false;
		}

		// Since a writer stops when it does not hold a lock inside its deadline, so the stale holder
		// is one whose own token still looks live to it (its row was reaped early): the token is all it has.
		$held = \WPVIP\SSO\Identity\held_binding_locks()[ $user_id ] ?? 0;
		\WPVIP\SSO\Identity\held_binding_locks( $user_id, time() + 30 );

		try {
			return \WPVIP\SSO\Identity\store_binding_rows( $user_id, $hash, 'first_login', false, '', '', name_id_key( '', $hash ) );
		} finally {
			\WPVIP\SSO\Identity\held_binding_locks( $user_id, $held );
		}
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

	/**
	 * Verify 0.14.0 r3 V3-01: WordPress takes roles from a capabilities row's keys whatever the value
	 * (WP_User::get_role_caps()), so a role stored as false or 0 is held and the account is privileged, as the
	 * census counts it. Red on bc49a42, which skipped an empty value.
	 */
	public function test_a_role_stored_empty_elsewhere_is_privileged_as_core_holds_it(): void {
		$GLOBALS['__wp_is_multisite'] = true;

		foreach ( [ false, 0, 1, '1' ] as $value ) {
			$GLOBALS['__wp_user_meta'][10]['wp_3_capabilities'] = [ 'editor' => true, 'administrator' => $value ];

			$this->assertTrue( is_privileged( $this->user( 10, 'b@corp.example', [ 'editor' ] ) ), var_export( $value, true ) );
		}
	}

	public function test_an_editor_everywhere_and_a_revoked_capability_elsewhere_are_not_privileged(): void {
		$GLOBALS['__wp_is_multisite']                       = true;
		$GLOBALS['__wp_user_meta'][10]['wp_3_capabilities'] = [ 'editor' => true, 'manage_options' => false, 'role' => 'administrator' ];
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
		$this->assertSame( [ 'state' => 'none', 'hash' => '', 'source' => '', 'at' => 0, 'idp' => '', 'cert' => '', 'certs' => [], 'indexed' => false ], stored_binding( 5 ) );
	}

	public function test_a_binding_from_before_provenance_reads_as_legacy(): void {
		$hash = $this->hash();
		update_user_meta( 5, self::KEY, $hash );
		update_user_meta( 5, '_vip_saml_nid_' . $hash, '1' );

		$this->assertSame( [ 'state' => 'bound', 'hash' => $hash, 'source' => 'legacy', 'at' => 0, 'idp' => '', 'cert' => '', 'certs' => [], 'indexed' => true ], stored_binding( 5 ) );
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

		$this->assertSame( [ 'state' => 'bound', 'hash' => $hash, 'source' => $source, 'at' => 1790000000, 'idp' => '', 'cert' => '', 'certs' => [], 'indexed' => true ], stored_binding( 5 ) );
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

		$this->assertSame( [ 'state' => 'conflict', 'hash' => '', 'source' => '', 'at' => 0, 'idp' => '', 'cert' => '', 'certs' => [], 'indexed' => false ], stored_binding( 5 ) );
	}

	// --- writing a binding ------------------------------------------------------

	// The logout index row of a new binding is added (Identity\set_row()), where 0.13.0 before the
	// fix batch wrote it with update_user_meta(). Still two writes, the same two rows; the add answers with the row's
	// meta ID, so a request that turns out to be late can take back exactly that row. The write lists in this file
	// that read `add, update` now read `add, add` for that reason alone.
	public function test_the_first_binding_is_two_writes_and_one_audit_line(): void {
		$hash = $this->hash();

		$log = self::audit_log_of( function () use ( $hash, &$won ) {
			$won = write_binding( 5, $hash, 'first_login' );
		} );

		$this->assertTrue( $won );
		$this->assertSame( [ 'add_user_meta', 'add_user_meta' ], $this->writes(), 'the binding and its logout index row, as in 0.6.0' );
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

	// --- the sign-in check -------------------------------------------------------
	//
	// These drive wpsimplesaml_match_user the way a sign-in does: VIP SSO's own
	// callbacks as bootstrap() registers them, applied through apply_filters().
	// On a branch without the check nothing refuses, so the refusal tests fail
	// on their assertions rather than on a missing function.

	private const ADMIN = 'admin@corp.example';

	/**
	 * VIP SSO's callbacks for a hook as bootstrap() registers them.
	 *
	 * @return array<int, string[]> priority => callbacks
	 */
	private static function registered( string $hook ): array {
		$filters                 = $GLOBALS['__wp_filters'];
		$removed                 = $GLOBALS['__wp_removed_actions'];
		$GLOBALS['__wp_filters'] = [];

		try {
			\WPVIP\SSO\bootstrap();
			$registered = $GLOBALS['__wp_filters'][ $hook ] ?? [];
		} finally {
			$GLOBALS['__wp_filters']         = $filters;
			$GLOBALS['__wp_removed_actions'] = $removed;
		}

		ksort( $registered );

		return $registered;
	}

	/** The account-selecting part of the chain: support guard, email check, support re-check, binding (twice), roles. */
	private function install_chain(): void {
		$registered = self::registered( 'wpsimplesaml_match_user' );

		$GLOBALS['__wp_filters']['wpsimplesaml_match_user'] = array_intersect_key( $registered, array_flip( [ 6, 7, 8, 18, 19, 20 ] ) );
	}

	/** Role re-application on, so a sign-in that gets past the check changes the account. */
	private function manage_roles_as_editor(): void {
		add_filter( 'wpsimplesaml_manage_roles', '__return_true' );
		add_filter( 'wpsimplesaml_map_role', static fn() => [ 'editor' ] );
	}

	/**
	 * One sign-in request: a fresh request state, php-saml holding this
	 * NameID, the filter applied.
	 *
	 * @return array{0: mixed, 1: ?RuntimeException, 2: string} result, refusal, audit log
	 */
	private function sign_in( string $email, string $name_id, string $format = self::EMAIL_FORMAT, array $attributes = [] ): array {
		reset_request_state();
		$this->asserting( $name_id, $format );
		$result = null;
		$error  = null;

		$log = self::audit_log_of( function () use ( $email, $name_id, $attributes, &$result, &$error ) {
			try {
				$result = apply_filters( 'wpsimplesaml_match_user', null, $email, $attributes, $name_id );
			} catch ( RuntimeException $e ) {
				$error = $e;
			}
		} );

		return [ $result, $error, $log ];
	}

	private function assert_refused( ?RuntimeException $error, string $log, string $reason, int $user_id, ?string $detail = null, string $mode = 'strict' ): void {
		$this->assertInstanceOf( RuntimeException::class, $error, 'the sign-in ends' );
		$this->assertSame( 400, $error->getCode() );
		$this->assertSame( self::MESSAGE, $error->getMessage(), 'one text for every refusal' );
		$this->assertStringContainsString(
			'"event":"identity_refused","reason":"' . $reason . '","user_id":' . $user_id . ',"mode":"' . $mode . '"' . ( null === $detail ? '}' : ',"detail":"' . $detail . '"}' ),
			$log
		);
	}

	private function assert_passed( ?RuntimeException $error, string $log ): void {
		$this->assertNull( $error, 'the sign-in goes on: ' . ( $error ? $error->getMessage() : '' ) );
		$this->assertSame( [], self::lines_for( $log, 'identity_refused' ) );
	}

	/** The binding row, read straight from the meta store. */
	private function bound_to( int $user_id ): ?string {
		return $GLOBALS['__wp_user_meta'][ $user_id ][ self::KEY ] ?? null;
	}

	/** Bind an account the way an earlier version, or an operator, left it. */
	private function bind_raw( int $user_id, string $name_id, string $format = self::EMAIL_FORMAT, string $index = 'operator:1790000000' ): string {
		$hash = name_id_hash( $name_id, $format );
		$GLOBALS['__wp_user_meta'][ $user_id ][ self::KEY ]                      = $hash;
		$GLOBALS['__wp_user_meta'][ $user_id ][ '_vip_saml_nid_' . $hash ] = $index;

		return $hash;
	}

	private function administrator(): WP_User {
		return $this->user( 3, self::ADMIN, [ 'administrator' ] );
	}

	// 1. strict, administrator, unbound

	public function test_strict_refuses_an_unbound_administrator_and_changes_nothing(): void {
		$this->install_chain();
		$this->manage_roles_as_editor();
		$admin = $this->administrator();

		[ , $error, $log ] = $this->sign_in( self::ADMIN, 'opaque-admin' );

		$this->assert_refused( $error, $log, 'unbound_privileged', 3 );
		$this->assertArrayNotHasKey( 3, $GLOBALS['__wp_user_meta'], 'no binding row, no index row' );
		$this->assertSame( [], $this->writes(), 'no meta write at all' );
		$this->assertSame( 0, $admin->writes, 'and no role change' );
	}

	public function test_the_refusal_comes_before_role_re_application_and_a_pass_reaches_it(): void {
		$this->install_chain();
		$this->manage_roles_as_editor();
		$admin = $this->administrator();
		$this->bind_raw( 3, 'opaque-admin' );

		[ , $error, $log ] = $this->sign_in( self::ADMIN, 'opaque-admin' );

		$this->assert_passed( $error, $log );
		$this->assertGreaterThan( 0, $admin->writes, 'the same chain re-applies roles for the bound identity' );
	}

	public function test_an_unbound_administrator_is_refused_on_a_default_install_with_no_setting_at_all(): void {
		$this->install_chain();
		$this->administrator();

		[ , $error, $log ] = $this->sign_in( self::ADMIN, 'opaque-admin' );

		$this->assert_refused( $error, $log, 'unbound_privileged', 3 );
	}

	// 2. bound accounts

	public function test_the_bound_identity_passes_with_no_write_and_no_user_query(): void {
		$this->install_chain();
		$this->administrator();
		$this->bind_raw( 3, 'opaque-admin' );
		$this->settled( 3 );
		$GLOBALS['__wp_write_calls']     = [];
		$GLOBALS['__wp_get_users_calls'] = 0;

		[ , $error, $log ] = $this->sign_in( self::ADMIN, 'opaque-admin' );

		$this->assert_passed( $error, $log );
		$this->assertSame( [], $this->writes(), 'zero meta writes on the normal sign-in' );
		$this->assertSame( 0, $GLOBALS['__wp_get_users_calls'], 'no query over the user table' );
		$this->assertSame( 0, $GLOBALS['__wp_meta_value_scans'], 'and no by-value meta scan' );
	}

	public function test_a_different_value_for_a_bound_account_is_refused_and_the_binding_stays(): void {
		$this->install_chain();
		$this->administrator();
		$hash = $this->bind_raw( 3, 'opaque-admin' );
		$meta = $GLOBALS['__wp_user_meta'][3];

		[ , $error, $log ] = $this->sign_in( self::ADMIN, 'opaque-impostor' );

		$this->assert_refused( $error, $log, 'identity_mismatch', 3 );
		$this->assertSame( $hash, $this->bound_to( 3 ) );
		$this->assertSame( $meta, $GLOBALS['__wp_user_meta'][3], 'no index change either' );
		$this->assertSame( [], $this->writes() );
	}

	public function test_the_same_value_in_another_format_is_a_different_identity(): void {
		$this->install_chain();
		$this->administrator();
		$this->bind_raw( 3, 'opaque-admin', self::EMAIL_FORMAT );

		[ , $error, $log ] = $this->sign_in( self::ADMIN, 'opaque-admin', self::PERSISTENT );

		$this->assert_refused( $error, $log, 'identity_mismatch', 3 );
	}

	public function test_a_case_only_difference_in_the_value_is_a_different_identity(): void {
		$this->install_chain();
		$this->administrator();
		$this->bind_raw( 3, 'admin@corp.example', self::EMAIL_FORMAT );

		[ , $error, $log ] = $this->sign_in( self::ADMIN, 'Admin@Corp.Example', self::EMAIL_FORMAT );

		$this->assert_refused( $error, $log, 'identity_mismatch', 3 );
	}

	public function test_a_value_with_surrounding_whitespace_is_a_different_identity(): void {
		$this->install_chain();
		$this->administrator();
		$this->bind_raw( 3, 'admin@corp.example' );

		[ , $error, $log ] = $this->sign_in( self::ADMIN, 'admin@corp.example ' );

		$this->assert_refused( $error, $log, 'identity_mismatch', 3 );
	}

	public function test_a_bound_account_with_no_format_attribute_matches_the_same_none(): void {
		$this->install_chain();
		$this->administrator();
		$this->bind_raw( 3, 'opaque-admin', '' );

		[ , $error, $log ] = $this->sign_in( self::ADMIN, 'opaque-admin', '' );
		$this->assert_passed( $error, $log );

		[ , $error, $log ] = $this->sign_in( self::ADMIN, 'opaque-admin', self::EMAIL_FORMAT );
		$this->assert_refused( $error, $log, 'identity_mismatch', 3 );
	}

	// 3. an operator's pre-bind

	public function test_an_operator_pre_bind_lets_exactly_that_identity_in(): void {
		$this->install_chain();
		$this->administrator();
		$this->assertTrue( write_binding( 3, name_id_hash( 'opaque-admin', self::PERSISTENT ), 'operator' ) );

		[ , $error, $log ] = $this->sign_in( self::ADMIN, 'opaque-admin', self::PERSISTENT );
		$this->assert_passed( $error, $log );

		[ , $error, $log ] = $this->sign_in( self::ADMIN, 'someone-else', self::PERSISTENT );
		$this->assert_refused( $error, $log, 'identity_mismatch', 3 );
	}

	// 4. an operator's approval of the next sign-in

	private function approve_raw( int $user_id, int $expires ): void {
		$GLOBALS['__wp_user_meta'][ $user_id ]['_vip_saml_bind_next'] = $expires;
	}

	public function test_an_approval_binds_whatever_arrives_inside_the_window_and_is_used_up(): void {
		$this->install_chain();
		$this->administrator();
		$this->approve_raw( 3, time() + 600 );

		[ , $error, $log ] = $this->sign_in( self::ADMIN, 'opaque-admin', self::PERSISTENT );

		$this->assert_passed( $error, $log );
		$this->assertSame( name_id_hash( 'opaque-admin', self::PERSISTENT ), $this->bound_to( 3 ) );
		$this->assertArrayNotHasKey( '_vip_saml_bind_next', $GLOBALS['__wp_user_meta'][3], 'the approval is used up' );
		$this->assertMatchesRegularExpression( '/^approved:\d+$/', $GLOBALS['__wp_user_meta'][3][ '_vip_saml_nid_' . $this->bound_to( 3 ) ] );
		$this->assertStringContainsString( '"event":"identity_bound","user_id":3,"source":"approved","replaced":false}', $log );

		[ , $error, $log ] = $this->sign_in( self::ADMIN, 'opaque-impostor', self::PERSISTENT );
		$this->assert_refused( $error, $log, 'identity_mismatch', 3 );
	}

	public function test_an_expired_approval_is_refused_as_unbound_and_removed(): void {
		$this->install_chain();
		$this->administrator();
		$this->approve_raw( 3, time() - 5 );

		[ , $error, $log ] = $this->sign_in( self::ADMIN, 'opaque-admin' );

		$this->assert_refused( $error, $log, 'unbound_privileged', 3, 'approval_expired' );
		$this->assertNull( $this->bound_to( 3 ) );
		$this->assertArrayNotHasKey( '_vip_saml_bind_next', $GLOBALS['__wp_user_meta'][3] ?? [] );

		[ , $error, $log ] = $this->sign_in( self::ADMIN, 'opaque-admin' );
		$this->assert_refused( $error, $log, 'unbound_privileged', 3 );
	}

	public function test_a_non_numeric_approval_is_ignored(): void {
		$this->install_chain();
		$this->administrator();
		$GLOBALS['__wp_user_meta'][3]['_vip_saml_bind_next'] = 'soon';

		[ , $error, $log ] = $this->sign_in( self::ADMIN, 'opaque-admin' );

		$this->assert_refused( $error, $log, 'unbound_privileged', 3 );
		$this->assertNull( $this->bound_to( 3 ) );
	}

	public function test_an_approval_replaces_an_existing_binding_at_the_next_sign_in(): void {
		$this->install_chain();
		$this->administrator();
		$old = $this->bind_raw( 3, 'old-identity' );
		$this->approve_raw( 3, time() + 600 );

		[ , $error, $log ] = $this->sign_in( self::ADMIN, 'new-identity' );

		$this->assert_passed( $error, $log );
		$this->assertSame( name_id_hash( 'new-identity', self::EMAIL_FORMAT ), $this->bound_to( 3 ) );
		$this->assertArrayNotHasKey( '_vip_saml_nid_' . $old, $GLOBALS['__wp_user_meta'][3], 'the old index row goes' );
		$this->assertStringContainsString( '"source":"approved","replaced":true}', $log );
	}

	public function test_an_approval_does_not_apply_to_another_account(): void {
		$this->install_chain();
		$this->administrator();
		$other = $this->user( 4, 'other.admin@corp.example', [ 'administrator' ] );
		$this->approve_raw( 4, time() + 600 );

		[ , $error, $log ] = $this->sign_in( self::ADMIN, 'opaque-admin' );

		$this->assert_refused( $error, $log, 'unbound_privileged', 3 );
		$this->assertSame( 0, $other->writes );
		$this->assertArrayHasKey( '_vip_saml_bind_next', $GLOBALS['__wp_user_meta'][4], 'the other approval is untouched' );
	}

	// 5. an account that is not administrator-level binds on its first sign-in

	public function test_a_non_administrator_binds_on_its_first_sign_in_and_a_later_different_identity_is_refused(): void {
		$this->install_chain();
		$this->user( 4, 'editor@corp.example', [ 'editor' ] );
		$this->settled( 4 );

		[ , $error, $log ] = $this->sign_in( 'editor@corp.example', 'opaque-editor' );

		$this->assert_passed( $error, $log );
		$this->assertSame( name_id_hash( 'opaque-editor', self::EMAIL_FORMAT ), $this->bound_to( 4 ) );
		$this->assertMatchesRegularExpression( '/^first_login:\d+$/', $GLOBALS['__wp_user_meta'][4][ '_vip_saml_nid_' . $this->bound_to( 4 ) ] );
		$this->assertStringContainsString( '"event":"identity_bound","user_id":4,"source":"first_login"}', $log );
		$this->assertSame( [ 'add_user_meta', 'add_user_meta' ], $this->writes(), 'two writes, as 0.6.0 made' );

		[ , $error, $log ] = $this->sign_in( 'editor@corp.example', 'opaque-editor' );
		$this->assert_passed( $error, $log );

		[ , $error, $log ] = $this->sign_in( 'editor@corp.example', 'opaque-impostor' );
		$this->assert_refused( $error, $log, 'identity_mismatch', 4 );
		$this->assertSame( name_id_hash( 'opaque-editor', self::EMAIL_FORMAT ), $this->bound_to( 4 ), 'never overwritten' );
	}

	public function test_a_refused_sign_in_binds_nothing_even_for_a_non_administrator_whose_roles_would_change(): void {
		$this->install_chain();
		$this->manage_roles_as_editor();
		$subscriber = $this->user( 5, 'sub@corp.example', [ 'subscriber' ] );
		$this->bind_raw( 5, 'opaque-sub' );

		[ , $error, $log ] = $this->sign_in( 'sub@corp.example', 'opaque-impostor' );

		$this->assert_refused( $error, $log, 'identity_mismatch', 5 );
		$this->assertSame( 0, $subscriber->writes, 'a refused sign-in changes no roles' );
	}

	// 6. transient and empty NameIDs

	public function test_a_transient_name_id_for_an_administrator_is_refused_as_unbindable_in_strict_and_first_login(): void {
		$this->install_chain();
		$this->administrator();

		[ , $error, $log ] = $this->sign_in( self::ADMIN, 'session-1', self::TRANSIENT );
		$this->assert_refused( $error, $log, 'identity_unbindable', 3, 'transient' );

		putenv( self::NAME . '=first-login' );
		[ , $error, $log ] = $this->sign_in( self::ADMIN, 'session-2', self::TRANSIENT );
		$this->assert_refused( $error, $log, 'identity_unbindable', 3, 'transient', 'first-login' );
		$this->assertNull( $this->bound_to( 3 ) );
	}

	public function test_a_transient_name_id_is_refused_for_a_bound_administrator_too(): void {
		$this->install_chain();
		$this->administrator();
		$this->bind_raw( 3, 'opaque-admin' );

		[ , $error, $log ] = $this->sign_in( self::ADMIN, 'session-1', self::TRANSIENT );

		$this->assert_refused( $error, $log, 'identity_unbindable', 3, 'transient' );
	}

	public function test_a_transient_name_id_for_a_non_administrator_signs_in_unbound_and_writes_nothing(): void {
		$this->install_chain();
		$this->user( 4, 'editor@corp.example', [ 'editor' ] );
		$this->settled( 4 );

		[ , $error, $log ] = $this->sign_in( 'editor@corp.example', 'session-1', self::TRANSIENT );

		$this->assert_passed( $error, $log );
		$this->assertSame( [ '_vip_sso_takeover' ], array_keys( $GLOBALS['__wp_user_meta'][4] ), 'nothing but the mark: a per-session value would lock the account out next time' );
		$this->assertSame( [], $this->writes() );
	}

	public function test_a_transient_name_id_under_off_is_not_checked(): void {
		$this->install_chain();
		$this->administrator();
		putenv( self::NAME . '=off' );

		[ , $error, $log ] = $this->sign_in( self::ADMIN, 'session-1', self::TRANSIENT );

		$this->assert_passed( $error, $log );
	}

	public function test_an_empty_name_id_is_refused_as_unbindable(): void {
		$this->install_chain();
		$this->user( 4, 'editor@corp.example', [ 'editor' ] );

		[ , $error, $log ] = $this->sign_in( 'editor@corp.example', '' );

		$this->assert_refused( $error, $log, 'identity_unbindable', 4, 'no_name_id' );
		$this->assertSame( [], $this->writes() );
	}

	public function test_no_php_saml_instance_is_refused_as_unbindable(): void {
		$this->install_chain();
		$this->user( 4, 'editor@corp.example', [ 'editor' ] );
		reset_request_state();
		$GLOBALS['__saml_instance'] = false;
		$error                      = null;

		$log = self::audit_log_of( function () use ( &$error ) {
			try {
				apply_filters( 'wpsimplesaml_match_user', null, 'editor@corp.example', [], 'x' );
			} catch ( RuntimeException $e ) {
				$error = $e;
			}
		} );

		$this->assert_refused( $error, $log, 'identity_unbindable', 4, 'no_name_id' );
	}

	// 7. first-login and off

	public function test_first_login_binds_an_unbound_administrator_on_its_first_sign_in(): void {
		$this->install_chain();
		$this->administrator();
		putenv( self::NAME . '=first-login' );

		[ , $error, $log ] = $this->sign_in( self::ADMIN, 'opaque-admin' );

		$this->assert_passed( $error, $log );
		$this->assertSame( name_id_hash( 'opaque-admin', self::EMAIL_FORMAT ), $this->bound_to( 3 ) );
		$this->assertStringContainsString( '"source":"first_login"', $log );

		[ , $error, $log ] = $this->sign_in( self::ADMIN, 'opaque-impostor' );
		$this->assert_refused( $error, $log, 'identity_mismatch', 3, null, 'first-login' );
	}

	public function test_off_runs_no_binding_check_at_all(): void {
		$this->install_chain();
		$this->administrator();
		$this->user( 4, 'editor@corp.example', [ 'editor' ] );
		$this->bind_raw( 4, 'opaque-editor' );
		$this->settled( 3 );
		$this->settled( 4 );
		putenv( self::NAME . '=off' );

		[ , $error, $log ] = $this->sign_in( self::ADMIN, 'opaque-admin' );
		$this->assert_passed( $error, $log );
		$this->assertNull( $this->bound_to( 3 ), 'the check binds nothing' );

		[ , $error, $log ] = $this->sign_in( 'editor@corp.example', 'opaque-impostor' );
		$this->assert_passed( $error, $log );
		$this->assertSame( name_id_hash( 'opaque-editor', self::EMAIL_FORMAT ), $this->bound_to( 4 ), 'and refuses nothing' );
		$this->assertSame( [], $this->writes() );
	}

	public function test_off_does_not_switch_off_the_email_check(): void {
		$this->install_chain();
		$this->administrator();
		putenv( self::NAME . '=off' );

		[ , $error, $log ] = $this->sign_in( 'admín@corp.example', 'opaque-admin' );

		$this->assert_refused( $error, $log, 'email_mismatch', 3, null, 'off' );
	}

	public function test_an_unrecognized_value_applies_strict(): void {
		$this->install_chain();
		$this->administrator();
		putenv( self::NAME . '=lax' );

		[ , $error, $log ] = $this->sign_in( self::ADMIN, 'opaque-admin' );

		$this->assert_refused( $error, $log, 'unbound_privileged', 3 );
	}

	// 9. accounts signed in before binding existed

	public function test_a_legacy_binding_keeps_signing_in_with_the_same_name_id_and_nothing_else(): void {
		$this->install_chain();
		$this->administrator();
		$hash = $this->bind_raw( 3, 'opaque-admin', self::EMAIL_FORMAT, '1' );
		$this->settled( 3 );
		$GLOBALS['__wp_write_calls'] = [];

		[ , $error, $log ] = $this->sign_in( self::ADMIN, 'opaque-admin' );
		$this->assert_passed( $error, $log );
		$this->assertSame( [], $this->writes() );
		$this->assertSame( 'legacy', stored_binding( 3 )['source'] );
		$this->assertSame( $hash, stored_binding( 3 )['hash'] );

		[ , $error, $log ] = $this->sign_in( self::ADMIN, 'opaque-impostor' );
		$this->assert_refused( $error, $log, 'identity_mismatch', 3 );
	}

	// 10. unbind

	public function test_after_an_unbind_the_account_follows_the_unbound_rules(): void {
		$this->install_chain();
		$this->administrator();
		$this->bind_raw( 3, 'opaque-admin' );
		$this->approve_raw( 3, time() + 600 );

		$this->assertTrue( clear_binding( 3 ) );
		[ , $error, $log ] = $this->sign_in( self::ADMIN, 'opaque-admin' );

		$this->assert_refused( $error, $log, 'unbound_privileged', 3 );
	}

	// 11. order

	public function test_the_priorities_are_1_2_3_4_5_6_7_8_9_18_19_20_21(): void {
		$registered = self::registered( 'wpsimplesaml_match_user' );

		// 2: the Audience and Recipient requirement, ahead of replay protection.
		// 3: the one-time claim of the sign-in answer, between the two.
		// 4: the NameID email fallback, before the checks that judge the account it names.
		// 9: the group overage refusal, after the binding at 8 and before roles at 18.
		// 21: the attributes-matched record, after every writer.
		$this->assertSame( [ 1, 2, 3, 4, 5, 6, 7, 8, 9, 18, 19, 20, 21 ], array_keys( $registered ) );
		$this->assertSame( [ 'WPVIP\\SSO\\Identity\\match_name_id_email_account' ], $registered[4] );
		$this->assertSame( [ 'WPVIP\\SSO\\Users\\refuse_group_overage' ], $registered[9] );
		$this->assertSame( [ 'WPVIP\\SSO\\Users\\record_attributes_matched' ], $registered[21] );
		// The covering floor runs first at 2, then the binding.
		$this->assertSame( [ 'WPVIP\\SSO\\Security\\require_covering_signature', 'WPVIP\\SSO\\Security\\require_assertion_binding' ], $registered[2] );
		$this->assertSame( [ 'WPVIP\\SSO\\Security\\claim_sign_in_answer' ], $registered[3] );
		// With several identity providers the asserted address must also be in the verifying IdP's domains, right after.
		$this->assertSame( [ 'WPVIP\\SSO\\Identity\\refuse_email_lookalike', 'WPVIP\\SSO\\Identity\\refuse_email_outside_idp' ], $registered[7] );
		$this->assertSame( [ 'WPVIP\\SSO\\Identity\\enforce_binding_early' ], $registered[8] );
		$this->assertSame( [ 'WPVIP\\SSO\\Identity\\recheck_swapped_account' ], $registered[18] );
		$this->assertSame( [ 'WPVIP\\SSO\\Identity\\enforce_binding' ], $registered[19] );
		$this->assertSame( [ 'WPVIP\\SSO\\Users\\reapply_roles_on_login', 'WPVIP\\SSO\\Users\\sync_profile_names_on_login' ], $registered[20] );
	}

	public function test_a_support_account_gets_the_support_403_before_binding_runs(): void {
		$this->install_chain();
		$support = $this->user( 11, 'vip-support+u11@automattic.com', [ 'administrator' ] );
		$GLOBALS['__wp_user_meta'][11]['_vip_support_user'] = time();

		[ , $error, $log ] = $this->sign_in( $support->user_email, 'opaque-support' );

		$this->assertSame( 403, $error->getCode() );
		$this->assertSame( [], self::lines_for( $log, 'identity_refused' ) );
	}

	public function test_the_email_check_refuses_a_look_alike_before_binding_is_consulted(): void {
		$this->install_chain();
		$this->administrator();

		[ , $error, $log ] = $this->sign_in( 'admín@corp.example', 'opaque-admin' );

		$this->assert_refused( $error, $log, 'email_mismatch', 3 );
		$this->assertCount( 1, self::lines_for( $log, 'identity_refused' ), 'one line, from the first check to refuse' );
	}

	public function test_an_account_an_earlier_matcher_chose_is_the_one_checked(): void {
		$this->install_chain();
		$chosen = new WP_User( 6, 'employee.six@corp.example' );
		$chosen->roles = [ 'administrator' ];
		add_filter( 'wpsimplesaml_match_user', static fn() => $chosen, 3 );

		[ , $error, $log ] = $this->sign_in( 'no.account@corp.example', 'employee-six' );

		$this->assert_refused( $error, $log, 'unbound_privileged', 6 );
	}

	public function test_a_customer_matcher_that_swaps_in_an_unbound_administrator_is_refused_at_19_before_roles(): void {
		$this->install_chain();
		$this->manage_roles_as_editor();
		$this->user( 4, 'editor@corp.example', [ 'editor' ] );
		$swapped        = new WP_User( 3, 'someone.else@corp.example' );
		$swapped->roles = [ 'administrator' ];
		add_filter( 'wpsimplesaml_match_user', static fn() => $swapped, 10 );

		[ , $error, $log ] = $this->sign_in( 'editor@corp.example', 'opaque-sub' );

		$this->assert_refused( $error, $log, 'unbound_privileged', 3 );
		$this->assertSame( 0, $swapped->writes, 'roles were never applied to the swapped-in account' );
		$this->assertNull( $this->bound_to( 3 ) );
	}

	public function test_a_customer_matcher_that_swaps_in_a_bound_account_passes_only_with_its_identity(): void {
		$this->install_chain();
		$this->user( 4, 'editor@corp.example', [ 'editor' ] );
		$swapped        = new WP_User( 3, 'someone.else@corp.example' );
		$swapped->roles = [ 'administrator' ];
		add_filter( 'wpsimplesaml_match_user', static fn() => $swapped, 10 );
		$this->bind_raw( 3, 'opaque-swapped' );

		// An address no account holds, so only the swapped-in account is in play.
		[ , $error, $log ] = $this->sign_in( 'employee.three@corp.example', 'opaque-swapped' );
		$this->assert_passed( $error, $log );

		[ , $error, $log ] = $this->sign_in( 'employee.three@corp.example', 'opaque-other' );
		$this->assert_refused( $error, $log, 'identity_mismatch', 3 );
	}

	public function test_the_second_registration_does_no_work_for_an_account_already_evaluated(): void {
		$this->install_chain();
		$this->user( 4, 'editor@corp.example', [ 'editor' ] );
		$this->settled( 4 );

		$log = self::audit_log_of( function () {
			reset_request_state();
			$this->asserting( 'opaque-editor' );
			apply_filters( 'wpsimplesaml_match_user', null, 'editor@corp.example', [], 'opaque-editor' );
		} );

		$this->assertCount( 1, self::lines_for( $log, 'identity_bound' ), 'bound once, not once per registration' );
		$this->assertSame( [ 'add_user_meta', 'add_user_meta' ], $this->writes() );
	}

	// the callback on its own

	public function test_a_sign_in_that_matches_no_account_is_left_to_account_creation(): void {
		$this->asserting( 'opaque-new' );

		$this->assertNull( enforce_binding( null, 'new.person@corp.example', [], 'opaque-new' ) );
		$this->assertFalse( enforce_binding( false, 'new.person@corp.example', [], 'opaque-new' ) );
		$this->assertSame( [], $this->writes() );
	}

	public function test_an_empty_or_non_string_email_with_no_user_is_left_alone(): void {
		$this->administrator();
		$this->asserting( 'opaque-admin' );

		$this->assertNull( enforce_binding( null, '', [], 'x' ) );
		$this->assertNull( enforce_binding( null, false, [], 'x' ) );
		$this->assertNull( enforce_binding( null, [ self::ADMIN ], [], 'x' ) );
		$this->assertNull( enforce_binding( null ) );
	}

	public function test_the_incoming_value_is_returned_unchanged(): void {
		$editor = $this->user( 4, 'editor@corp.example', [ 'editor' ] );
		$this->asserting( 'opaque-editor' );

		$this->assertSame( $editor, enforce_binding( $editor, 'unrelated@corp.example', [], 'x' ) );
		$this->assertNull( enforce_binding( null, 'editor@corp.example', [], 'x' ), 'the account is looked up, but $user is not replaced' );
	}

	// 13. concurrent requests

	public function test_a_competing_binding_that_lands_after_the_read_makes_this_sign_in_lose(): void {
		$this->install_chain();
		$this->user( 4, 'editor@corp.example', [ 'editor' ] );
		$theirs = name_id_hash( 'opaque-theirs', self::EMAIL_FORMAT );
		$GLOBALS['__meta_race'] = [ self::KEY, function () use ( $theirs ) {
			add_user_meta( 4, self::KEY, $theirs );
		} ];

		[ , $error, $log ] = $this->sign_in( 'editor@corp.example', 'opaque-mine' );

		$this->assert_refused( $error, $log, 'identity_mismatch', 4 );
		$this->assertSame( $theirs, $this->bound_to( 4 ), 'their binding is unchanged' );
		$this->assertSame( [], self::lines_for( $log, 'identity_bound' ) );
	}

	public function test_a_competing_binding_for_the_same_identity_is_not_a_refusal(): void {
		$this->install_chain();
		$this->user( 4, 'editor@corp.example', [ 'editor' ] );
		$same = name_id_hash( 'opaque-editor', self::EMAIL_FORMAT );
		$GLOBALS['__meta_race'] = [ self::KEY, function () use ( $same ) {
			add_user_meta( 4, self::KEY, $same );
		} ];

		[ , $error, $log ] = $this->sign_in( 'editor@corp.example', 'opaque-editor' );

		$this->assert_passed( $error, $log );
		$this->assertSame( $same, $this->bound_to( 4 ) );
	}

	public function test_two_simultaneous_inserts_are_cleared_and_the_sign_in_is_refused(): void {
		$this->install_chain();
		$this->user( 4, 'editor@corp.example', [ 'editor' ] );
		$theirs = name_id_hash( 'opaque-theirs', self::EMAIL_FORMAT );
		$GLOBALS['__after_add_user_meta'] = [ self::KEY, function () use ( $theirs ) {
			add_user_meta( 4, self::KEY, $theirs );
		} ];

		[ , $error, $log ] = $this->sign_in( 'editor@corp.example', 'opaque-mine' );

		$this->assert_refused( $error, $log, 'identity_mismatch', 4, 'binding_conflict' );
		$this->assertSame( 'none', stored_binding( 4 )['state'], 'back to unbound, not stuck on either' );
		$this->assertSame( [], array_filter( array_keys( $GLOBALS['__wp_user_meta'][4] ?? [] ), static fn( $k ) => 0 === strpos( $k, '_vip_saml_nid_' ) ), 'no stray index rows' );
	}

	public function test_an_approval_claimed_by_a_concurrent_request_is_not_used_twice(): void {
		$this->install_chain();
		$this->administrator();
		$this->approve_raw( 3, time() + 600 );
		$GLOBALS['__meta_race'] = [ '_vip_saml_bind_next', function () {
			delete_user_meta( 3, '_vip_saml_bind_next' ); // the other request claims it
		} ];

		[ , $error, $log ] = $this->sign_in( self::ADMIN, 'opaque-admin' );

		$this->assert_refused( $error, $log, 'unbound_privileged', 3 );
		$this->assertNull( $this->bound_to( 3 ) );
	}

	public function test_two_binding_rows_found_at_the_start_are_cleared_and_refused(): void {
		$this->install_chain();
		$this->user( 4, 'editor@corp.example', [ 'editor' ] );
		add_user_meta( 4, self::KEY, name_id_hash( 'a', self::EMAIL_FORMAT ) );
		add_user_meta( 4, self::KEY, name_id_hash( 'b', self::EMAIL_FORMAT ) );

		[ , $error, $log ] = $this->sign_in( 'editor@corp.example', 'a' );

		$this->assert_refused( $error, $log, 'identity_mismatch', 4, 'binding_conflict' );
		$this->assertSame( 'none', stored_binding( 4 )['state'] );
	}

	// 14. multisite

	public function test_a_binding_is_one_per_account_across_the_network(): void {
		$GLOBALS['__wp_is_multisite'] = true;
		$this->install_chain();
		$this->user( 4, 'editor@corp.example', [ 'editor' ] );

		$GLOBALS['__wp_current_blog'] = 1;
		[ , $error, $log ] = $this->sign_in( 'editor@corp.example', 'opaque-editor' );
		$this->assert_passed( $error, $log );

		$GLOBALS['__wp_current_blog'] = 2;
		[ , $error, $log ] = $this->sign_in( 'editor@corp.example', 'opaque-editor' );
		$this->assert_passed( $error, $log );

		[ , $error, $log ] = $this->sign_in( 'editor@corp.example', 'opaque-impostor' );
		$this->assert_refused( $error, $log, 'identity_mismatch', 4 );
	}

	public function test_an_administrator_of_another_site_is_refused_when_unbound_through_a_site_where_it_is_a_subscriber(): void {
		$GLOBALS['__wp_is_multisite'] = true;
		$GLOBALS['__wp_current_blog'] = 2;
		$this->install_chain();
		$this->user( 4, 'editor@corp.example', [ 'subscriber' ] );
		$GLOBALS['__wp_user_meta'][4]['wp_3_capabilities'] = [ 'administrator' => true ];

		[ , $error, $log ] = $this->sign_in( 'editor@corp.example', 'opaque-editor' );

		$this->assert_refused( $error, $log, 'unbound_privileged', 4 );
		$this->assertNull( $this->bound_to( 4 ) );
	}

	public function test_a_super_admin_is_refused_when_unbound(): void {
		$GLOBALS['__wp_is_multisite'] = true;
		$this->install_chain();
		$this->user( 4, 'super@corp.example', [ 'subscriber' ] );
		grant_super_admin( 4 );

		[ , $error, $log ] = $this->sign_in( 'super@corp.example', 'opaque-super' );

		$this->assert_refused( $error, $log, 'unbound_privileged', 4 );
	}

	// 15. privacy

	public function test_no_audit_line_carries_the_name_id_the_hash_the_address_or_the_login(): void {
		$this->install_chain();
		$this->manage_roles_as_editor();

		$secret_id    = 'SENTINEL-NAMEID-7f3a';
		$secret_email = 'sentinel.person@corp.example';
		$admin        = $this->user( 3, $secret_email, [ 'administrator' ] );
		$admin->user_login = 'sentinel_login';
		$editor       = $this->user( 4, 'sentinel.editor@corp.example', [ 'editor' ] );
		$editor->user_login = 'sentinel_editor';

		$logs  = [];
		$steps = [
			fn() => $this->sign_in( $secret_email, $secret_id ),                       // unbound administrator
			fn() => $this->sign_in( $secret_email, $secret_id, self::TRANSIENT ),     // transient administrator
			fn() => $this->sign_in( $secret_email, '' ),                                // no NameID
			fn() => $this->sign_in( 'sentinel.editor@corp.example', $secret_id ),     // first bind
			fn() => $this->sign_in( 'sentinel.editor@corp.example', $secret_id . 'x' ), // mismatch
			fn() => $this->sign_in( 'sentinel.editor@corp.example', $secret_id ),     // match
			fn() => $this->sign_in( "sentinel.p\u{00e9}rson@corp.example", $secret_id ), // look-alike
		];

		foreach ( $steps as $step ) {
			[ , $error, $log ] = $step();
			$logs[]            = $log;
			if ( $error ) {
				$this->assertSame( self::MESSAGE, $error->getMessage() );
			}
		}

		$this->approve_raw( 3, time() + 600 );
		$logs[] = $this->sign_in( $secret_email, $secret_id )[2];
		$this->approve_raw( 3, time() - 5 );
		$logs[] = $this->sign_in( $secret_email, $secret_id . 'y' )[2];

		$all = implode( "\n", $logs );
		$this->assertStringContainsString( 'identity_refused', $all );
		$this->assertStringContainsString( 'identity_bound', $all );

		foreach ( [ 'SENTINEL', 'sentinel', 'corp.example', name_id_hash( $secret_id, self::EMAIL_FORMAT ), name_id_hash( $secret_id, self::TRANSIENT ) ] as $needle ) {
			$this->assertStringNotContainsString( $needle, $all, 'the audit log never carries ' . ( 0 === strpos( $needle, 'S' ) ? 'the NameID' : 'identity data' ) );
		}
	}

	/** Static guard: no emitter call in the binding code names a NameID, hash, address or login. */
	public function test_no_log_call_in_the_binding_code_names_identity_data(): void {
		$scan    = new ReflectionMethod( SecretHygieneTest::class, 'emitter_calls' );
		$needles = [ '$email', '$name_id', '$hash', '$asserted', '$value', '$login', 'user_login', 'user_email', 'getNameId', '$rows', '$stored' ];
		$checked = 0;

		foreach ( [ 'identity.php', 'class-cli.php' ] as $name ) {
			$file = dirname( __DIR__ ) . '/src/' . $name;

			if ( ! file_exists( $file ) ) {
				continue;
			}

			foreach ( $scan->invoke( null, $file ) as $line => $call ) {
				++$checked;
				foreach ( $needles as $needle ) {
					$this->assertStringNotContainsString( $needle, $call, sprintf( '%s:%d logs identity data', $name, $line ) );
				}
			}
		}

		$this->assertGreaterThan( 3, $checked, 'the scan found the binding code\'s log calls' );
	}

	// --- accounts SSO creates ---------------------------------------------------

	/** Run an action's callbacks in priority order, each with the same arguments, as do_action() does. */
	private function fire( string $hook, ...$args ): void {
		$callbacks = $GLOBALS['__wp_filters'][ $hook ] ?? [];
		ksort( $callbacks );

		foreach ( $callbacks as $group ) {
			foreach ( $group as $callback ) {
				$callback( ...$args );
			}
		}
	}

	/** Role mapping and the creation hooks as bootstrap() registers them. */
	private function install_creation_chain(): void {
		$registered = self::registered( 'wpsimplesaml_user_created' );

		$GLOBALS['__wp_filters']['wpsimplesaml_user_created'] = array_intersect_key( $registered, array_flip( [ 10, 11 ] ) );
	}

	/**
	 * What upstream does when no account holds the address: the match filter
	 * finds nothing, wp_insert_user() makes the row, then the created hook.
	 *
	 * @return array{0: WP_User, 1: ?RuntimeException, 2: string}
	 */
	private function sign_in_as_new_user( int $id, string $email, string $name_id, string $format = self::EMAIL_FORMAT, array $roles = [ 'subscriber' ] ): array {
		reset_request_state();
		$this->asserting( $name_id, $format );
		$error = null;
		$user  = new WP_User( $id, $email );

		$log = self::audit_log_of( function () use ( $email, $name_id, $roles, &$error, &$user ) {
			try {
				apply_filters( 'wpsimplesaml_match_user', null, $email, [], $name_id );
				// The account now exists, with the role the mapping gives it.
				$GLOBALS['__wp_users'][ $email ] = $user;
				add_filter( 'wpsimplesaml_map_role', static fn() => $roles );
				$this->fire( 'wpsimplesaml_user_created', $user, [] );
			} catch ( RuntimeException $e ) {
				$error = $e;
			}
		} );

		return [ $user, $error, $log ];
	}

	public function test_the_priorities_of_the_creation_hooks_are_1_10_and_11(): void {
		$registered = self::registered( 'wpsimplesaml_user_created' );

		$this->assertSame( [ 1, 10, 11 ], array_keys( $registered ) );
		$this->assertSame( [ 'WPVIP\\SSO\\Security\\close_account_creation_window' ], $registered[1], 'the account-creation window is closed first' );
		$this->assertSame( [ 'WPVIP\\SSO\\Users\\on_user_created', 'WPVIP\\SSO\\Security\\audit_user_created' ], $registered[10] );
		$this->assertSame( [ 'WPVIP\\SSO\\Identity\\bind_created_account' ], $registered[11], 'after role mapping' );
	}

	public function test_a_new_account_is_bound_at_creation_and_its_second_sign_in_passes(): void {
		$this->install_chain();
		$this->install_creation_chain();
		add_filter( 'wpsimplesaml_manage_roles', '__return_true' );

		[ $user, $error, $log ] = $this->sign_in_as_new_user( 20, 'new.person@corp.example', 'opaque-new' );

		$this->assertNull( $error );
		$this->assertSame( name_id_hash( 'opaque-new', self::EMAIL_FORMAT ), $this->bound_to( 20 ) );
		$this->assertMatchesRegularExpression( '/^created:\d+$/', $GLOBALS['__wp_user_meta'][20][ '_vip_saml_nid_' . $this->bound_to( 20 ) ] );
		$this->assertStringContainsString( '"event":"identity_bound","user_id":20,"source":"created"}', $log );
		$this->assertSame( [ 'add_user_meta', 'add_user_meta' ], $this->binding_writes(), 'two binding writes, as 0.6.0 made at the cookie' );
		$this->assertGreaterThan( 0, (int) $GLOBALS['__wp_user_meta'][20]['_vip_sso_takeover'], 'and the account is marked at creation' );
		// Two mark writes, pinned as they are: bind_created_account() marks first, then the 'created' bind marks again (same key, same outcome).
		$this->assertSame( 2, $GLOBALS['__wp_mark_writes'], 'the mark is written twice at a bound creation' );

		[ , $error, $log ] = $this->sign_in( 'new.person@corp.example', 'opaque-new' );
		$this->assert_passed( $error, $log );

		[ , $error, $log ] = $this->sign_in( 'new.person@corp.example', 'opaque-impostor' );
		$this->assert_refused( $error, $log, 'identity_mismatch', 20 );
	}

	public function test_binding_runs_after_role_mapping(): void {
		$this->install_creation_chain();
		add_filter( 'wpsimplesaml_manage_roles', '__return_true' );
		$order = [];
		add_filter( 'wpsimplesaml_map_role', static function () use ( &$order ) {
			$order[] = 'roles';
			return [ 'editor' ];
		} );
		$this->asserting( 'opaque-new' );
		$user = new WP_User( 20, 'new.person@corp.example' );

		self::audit_log_of( function () use ( $user ) {
			$this->fire( 'wpsimplesaml_user_created', $user, [] );
		} );

		$this->assertSame( [ 'roles' ], $order );
		$this->assertSame( [ 'editor' ], $user->roles, 'roles were applied first' );
		$this->assertNotNull( $this->bound_to( 20 ) );
	}

	public function test_an_account_created_as_an_administrator_by_role_mapping_is_not_locked_out_on_its_second_sign_in(): void {
		$this->install_chain();
		$this->install_creation_chain();
		add_filter( 'wpsimplesaml_manage_roles', '__return_true' );

		[ $user, $error ] = $this->sign_in_as_new_user( 20, 'new.admin@corp.example', 'opaque-admin', self::EMAIL_FORMAT, [ 'administrator' ] );
		$this->assertNull( $error, 'created and signed in' );
		$this->assertSame( [ 'administrator' ], $user->roles );

		[ , $error, $log ] = $this->sign_in( 'new.admin@corp.example', 'opaque-admin' );

		$this->assert_passed( $error, $log );
	}

	public function test_a_transient_name_id_for_a_new_non_administrator_leaves_it_unbound_and_writes_nothing(): void {
		$this->install_chain();
		$this->install_creation_chain();
		add_filter( 'wpsimplesaml_manage_roles', '__return_true' );

		[ , $error ] = $this->sign_in_as_new_user( 20, 'new.person@corp.example', 'session-1', self::TRANSIENT );

		$this->assertNull( $error );
		$this->assertNull( $this->bound_to( 20 ) );
		$this->assertSame( [], $this->binding_writes() );
		$this->assertGreaterThan( 0, (int) $GLOBALS['__wp_user_meta'][20]['_vip_sso_takeover'], 'the mark is the only write: an account SSO created is never reset' );
		$this->assertSame( 1, $GLOBALS['__wp_mark_writes'], 'the mark is written once when nothing is bound' );
	}

	public function test_a_transient_name_id_for_a_new_account_mapped_to_administrator_is_refused_after_creation(): void {
		$this->install_chain();
		$this->install_creation_chain();
		add_filter( 'wpsimplesaml_manage_roles', '__return_true' );

		[ , $error, $log ] = $this->sign_in_as_new_user( 20, 'new.admin@corp.example', 'session-1', self::TRANSIENT, [ 'administrator' ] );

		$this->assert_refused( $error, $log, 'identity_unbindable', 20, 'transient' );
		$this->assertNull( $this->bound_to( 20 ) );
		$this->assertArrayHasKey( 'new.admin@corp.example', $GLOBALS['__wp_users'], 'the row exists; no session follows' );
	}

	public function test_an_empty_name_id_for_a_new_account_is_refused(): void {
		$this->install_creation_chain();
		$this->asserting( '' );

		$error = null;
		$log   = self::audit_log_of( function () use ( &$error ) {
			try {
				bind_created_account( new WP_User( 20, 'new.person@corp.example' ), [] );
			} catch ( RuntimeException $e ) {
				$error = $e;
			}
		} );

		$this->assert_refused( $error, $log, 'identity_unbindable', 20, 'no_name_id' );
	}

	public function test_first_login_binds_a_new_account_as_created(): void {
		$this->install_creation_chain();
		putenv( self::NAME . '=first-login' );
		$this->asserting( 'opaque-new' );

		self::audit_log_of( function () {
			bind_created_account( new WP_User( 20, 'new.person@corp.example' ), [] );
		} );

		$this->assertSame( 'created', stored_binding( 20 )['source'] );
	}

	public function test_off_binds_nothing_at_creation(): void {
		putenv( self::NAME . '=off' );
		$this->asserting( 'opaque-new' );

		bind_created_account( new WP_User( 20, 'new.person@corp.example' ), [] );

		$this->assertSame( [], $this->binding_writes() );
		$this->assertGreaterThan( 0, (int) $GLOBALS['__wp_user_meta'][20]['_vip_sso_takeover'], 'the mark is the only write, in every mode' );
		$this->assertSame( 1, $GLOBALS['__wp_mark_writes'], 'the mark is written once when nothing is bound' );
		$this->assertNull( $this->bound_to( 20 ) );
	}

	public function test_a_value_that_is_not_a_user_is_ignored(): void {
		$this->asserting( 'opaque-new' );

		bind_created_account( null, [] );
		bind_created_account( false, [] );

		$this->assertSame( [], $this->writes() );
	}

	// --- a whole sign-in: the check, then the cookie ---------------------------------

	/** The check, then Security\index_name_id() as set_logged_in_cookie runs it. */
	private function sign_in_through_the_cookie( string $email, string $name_id, int $user_id, string $format = self::EMAIL_FORMAT ): array {
		[ $result, $error, $log ] = $this->sign_in( $email, $name_id, $format );

		if ( ! $error ) {
			$GLOBALS['vip_simple_saml_authenticating'] = true;
			index_name_id( 'cookie', 0, 0, $user_id );
		}

		return [ $result, $error, $log ];
	}

	public function test_a_first_sign_in_is_two_writes_in_all_and_the_next_is_none(): void {
		$this->install_chain();
		$this->user( 4, 'editor@corp.example', [ 'editor' ] );
		$this->settled( 4 );

		$this->sign_in_through_the_cookie( 'editor@corp.example', 'opaque-editor', 4 );
		$this->assertSame( [ 'add_user_meta', 'add_user_meta' ], $this->writes(), 'the same two rows 0.6.0 wrote' );

		$GLOBALS['__wp_write_calls'] = [];
		$this->sign_in_through_the_cookie( 'editor@corp.example', 'opaque-editor', 4 );
		$this->assertSame( [], $this->writes(), 'a bound, matching sign-in writes nothing' );
	}

	public function test_a_refused_sign_in_leaves_the_stored_record_untouched_end_to_end(): void {
		$this->install_chain();
		$this->administrator();
		$this->bind_raw( 3, 'opaque-admin' );
		$before = $GLOBALS['__wp_user_meta'][3];

		[ , $error ] = $this->sign_in_through_the_cookie( self::ADMIN, 'opaque-impostor', 3 );

		$this->assertNotNull( $error );
		$this->assertSame( $before, $GLOBALS['__wp_user_meta'][3] );
	}

	public function test_a_legacy_account_gets_no_new_binding_and_an_index_row_if_it_lacked_one(): void {
		$this->install_chain();
		$this->user( 4, 'editor@corp.example', [ 'editor' ] );
		$this->settled( 4 );
		$hash = name_id_hash( 'opaque-editor', self::EMAIL_FORMAT );
		$GLOBALS['__wp_user_meta'][4][ self::KEY ] = $hash; // an earlier version, before the indexed key

		[ , $error ] = $this->sign_in_through_the_cookie( 'editor@corp.example', 'opaque-editor', 4 );

		$this->assertNull( $error );
		$this->assertSame( $hash, $this->bound_to( 4 ) );
		$this->assertSame( '1', $GLOBALS['__wp_user_meta'][4][ '_vip_saml_nid_' . $hash ] );
		$this->assertSame( [ 'add_user_meta' ], $this->writes() );
	}

	/**
	 * Verify 0.13.0 r2 V2-02. Through 16f4f23 this was the test above with an administrator, and it passed: the
	 * row got its index row. A binding row with no index row and no claim cannot be told from the one row a late
	 * request leaves on an account an operator unbound, so in strict mode an administrator-level account with such
	 * a row is unbound: the row goes and an operator binds the account again. With its claim it is made whole.
	 */
	public function test_strict_a_legacy_administrator_row_with_no_index_row_and_no_claim_is_removed_and_refused_as_unbound(): void {
		$this->install_chain();
		$this->administrator();
		$hash = name_id_hash( 'opaque-admin', self::EMAIL_FORMAT );
		$GLOBALS['__wp_user_meta'][3][ self::KEY ] = $hash;

		[ , $error ] = $this->sign_in_through_the_cookie( self::ADMIN, 'opaque-admin', 3 );

		$this->assertNotNull( $error );
		$this->assertNull( $this->bound_to( 3 ) );
		$this->assertArrayNotHasKey( '_vip_saml_nid_' . $hash, $GLOBALS['__wp_user_meta'][3] ?? [] );
		$this->assertSame( [ 'delete_user_meta' ], $this->writes() );
	}

	public function test_first_login_mode_a_legacy_administrator_row_gets_its_index_row(): void {
		putenv( 'VIP_SAML_IDENTITY_BINDING=first-login' );
		$this->install_chain();
		$this->administrator();
		$hash = name_id_hash( 'opaque-admin', self::EMAIL_FORMAT );
		$GLOBALS['__wp_user_meta'][3][ self::KEY ] = $hash;

		[ , $error ] = $this->sign_in_through_the_cookie( self::ADMIN, 'opaque-admin', 3 );

		$this->assertNull( $error );
		$this->assertSame( $hash, $this->bound_to( 3 ) );
		$this->assertSame( '1', $GLOBALS['__wp_user_meta'][3][ '_vip_saml_nid_' . $hash ] );
	}

	// 14. the first-login write is at 19; one identity, one account

	public function test_the_early_pass_judges_but_writes_no_first_login_binding(): void {
		$this->user( 4, 'editor@corp.example', [ 'editor' ] );
		reset_request_state();
		$this->asserting( 'opaque-editor' );

		$result = \WPVIP\SSO\Identity\enforce_binding_early( null, 'editor@corp.example', [], 'opaque-editor' );

		$this->assertNull( $result );
		$this->assertSame( [], $this->writes(), 'nothing written at priority 8' );
		$this->assertNull( $this->bound_to( 4 ) );
	}

	public function test_the_early_pass_still_refuses_an_unbound_administrator(): void {
		$this->administrator();
		reset_request_state();
		$this->asserting( 'opaque-admin' );

		$this->expectException( RuntimeException::class );
		\WPVIP\SSO\Identity\enforce_binding_early( null, self::ADMIN, [], 'opaque-admin' );
	}

	public function test_with_no_matcher_the_email_matched_account_is_bound_at_19(): void {
		$this->install_chain();
		$this->user( 4, 'editor@corp.example', [ 'editor' ] );
		$this->settled( 4 );

		[ , $error, $log ] = $this->sign_in( 'editor@corp.example', 'opaque-editor' );

		$this->assert_passed( $error, $log );
		$this->assertSame( name_id_hash( 'opaque-editor', self::EMAIL_FORMAT ), $this->bound_to( 4 ) );
		$this->assertCount( 1, self::lines_for( $log, 'identity_bound' ), 'bound once' );
		$this->assertSame( [ 'add_user_meta', 'add_user_meta' ], $this->writes() );
	}

	public function test_a_matcher_that_swaps_the_account_leaves_the_email_matched_account_unbound_and_binds_the_final_one(): void {
		$this->install_chain();
		$this->user( 4, 'editor@corp.example', [ 'editor' ] );
		$final = $this->user( 5, 'final@corp.example', [ 'author' ] );
		add_filter( 'wpsimplesaml_match_user', static fn() => $final, 10 );

		[ , $error, $log ] = $this->sign_in( 'editor@corp.example', 'opaque-swap' );

		$this->assert_passed( $error, $log );
		$this->assertNull( $this->bound_to( 4 ), 'the email-matched account is not bound' );
		$this->assertSame( name_id_hash( 'opaque-swap', self::EMAIL_FORMAT ), $this->bound_to( 5 ), 'the final account is' );
		$this->assertCount( 1, self::lines_for( $log, 'identity_bound' ) );
		$this->assertStringContainsString( '"user_id":5', self::lines_for( $log, 'identity_bound' )[0] );
	}

	public function test_a_matcher_that_swaps_in_a_bound_account_with_another_identity_binds_nothing(): void {
		$this->install_chain();
		$this->user( 4, 'editor@corp.example', [ 'editor' ] );
		$final = $this->user( 5, 'final@corp.example', [ 'author' ] );
		$this->bind_raw( 5, 'opaque-theirs' );
		add_filter( 'wpsimplesaml_match_user', static fn() => $final, 10 );

		[ , $error, $log ] = $this->sign_in( 'editor@corp.example', 'opaque-swap' );

		$this->assert_refused( $error, $log, 'identity_mismatch', 5 );
		$this->assertNull( $this->bound_to( 4 ) );
		$this->assertSame( name_id_hash( 'opaque-theirs', self::EMAIL_FORMAT ), $this->bound_to( 5 ) );
	}

	public function test_a_matcher_returning_false_for_account_creation_binds_neither_existing_account(): void {
		$this->install_chain();
		$this->user( 4, 'editor@corp.example', [ 'editor' ] );
		add_filter( 'wpsimplesaml_match_user', static fn() => false, 10 );

		[ , $error, $log ] = $this->sign_in( 'editor@corp.example', 'opaque-new' );

		$this->assert_passed( $error, $log );
		$this->assertNull( $this->bound_to( 4 ) );
		$this->assertSame( [], $this->writes() );
	}

	public function test_the_deferred_binding_is_forgotten_with_the_request_state(): void {
		$this->user( 4, 'editor@corp.example', [ 'editor' ] );
		reset_request_state();
		$this->asserting( 'opaque-editor' );
		\WPVIP\SSO\Identity\enforce_binding_early( null, 'editor@corp.example', [], 'opaque-editor' );
		$this->assertNotNull( \WPVIP\SSO\Identity\deferred_binding() );

		reset_request_state();

		$this->assertNull( \WPVIP\SSO\Identity\deferred_binding() );
	}

	public function test_a_second_account_cannot_be_bound_to_an_identity_another_account_holds(): void {
		$this->install_chain();
		$this->user( 4, 'editor@corp.example', [ 'editor' ] );
		$this->user( 5, 'author@corp.example', [ 'author' ] );
		$this->assertTrue( write_binding( 4, name_id_hash( 'opaque-shared', self::EMAIL_FORMAT ), 'operator' ) );

		[ , $error, $log ] = $this->sign_in( 'author@corp.example', 'opaque-shared' );

		$this->assert_refused( $error, $log, 'identity_mismatch', 5, 'binding_duplicate' );
		$this->assertNull( $this->bound_to( 5 ) );
		$this->assertSame( [], self::lines_for( $log, 'identity_bound' ) );
	}

	public function test_write_binding_refuses_a_duplicate_and_leaves_an_existing_binding_in_place(): void {
		$this->user( 4, 'editor@corp.example', [ 'editor' ] );
		$this->user( 5, 'author@corp.example', [ 'author' ] );
		$shared = name_id_hash( 'opaque-shared', self::EMAIL_FORMAT );
		$own    = name_id_hash( 'opaque-own', self::EMAIL_FORMAT );
		$this->assertTrue( write_binding( 4, $shared, 'operator' ) );
		$this->assertTrue( write_binding( 5, $own, 'operator' ) );

		$this->assertFalse( write_binding( 5, $shared, 'operator', true ), 'a replace onto a held identity is refused' );
		$this->assertSame( $own, $this->bound_to( 5 ), 'and the old binding survives' );
		$this->assertSame( $shared, $this->bound_to( 4 ) );
	}

	public function test_a_legacy_index_row_counts_as_a_holder(): void {
		$this->user( 4, 'editor@corp.example', [ 'editor' ] );
		$this->user( 5, 'author@corp.example', [ 'author' ] );
		$shared = $this->bind_raw( 4, 'opaque-shared', self::EMAIL_FORMAT, '1' );

		$this->assertFalse( write_binding( 5, $shared, 'first_login' ) );
	}

	public function test_an_account_rebinding_its_own_identity_is_not_a_duplicate(): void {
		$this->user( 4, 'editor@corp.example', [ 'editor' ] );
		$hash = name_id_hash( 'opaque-own', self::EMAIL_FORMAT );
		$this->assertTrue( write_binding( 4, $hash, 'operator' ) );

		$this->assertTrue( write_binding( 4, $hash, 'operator', true ) );
	}

	public function test_the_duplicate_check_costs_one_query_and_only_when_a_binding_is_written(): void {
		$this->install_chain();
		$this->user( 4, 'editor@corp.example', [ 'editor' ] );

		$GLOBALS['__wp_get_users_calls'] = 0;
		$this->sign_in( 'editor@corp.example', 'opaque-editor' );
		$this->assertSame( 1, $GLOBALS['__wp_get_users_calls'], 'first sign-in: one indexed lookup' );

		$GLOBALS['__wp_get_users_calls'] = 0;
		$this->sign_in( 'editor@corp.example', 'opaque-editor' );
		$this->assertSame( 0, $GLOBALS['__wp_get_users_calls'], 'a bound sign-in: none' );
	}

	public function test_an_account_created_by_sso_cannot_take_an_identity_another_account_holds(): void {
		$this->user( 4, 'editor@corp.example', [ 'editor' ] );
		$new = $this->user( 6, 'new@corp.example', [ 'subscriber' ] );
		$this->assertTrue( write_binding( 4, name_id_hash( 'opaque-shared', self::EMAIL_FORMAT ), 'operator' ) );
		reset_request_state();
		$this->asserting( 'opaque-shared' );

		$error = null;
		$log   = self::audit_log_of( function () use ( $new, &$error ) {
			try {
				bind_created_account( $new, [] );
			} catch ( RuntimeException $e ) {
				$error = $e;
			}
		} );

		$this->assert_refused( $error, $log, 'identity_mismatch', 6, 'binding_duplicate' );
		$this->assertNull( $this->bound_to( 6 ) );
	}

	// --- the NameID claim (V1-10) -------------------------------

	/** The account a NameID claim names, or null. */
	private function claim_owner( string $hash, string $scope = '' ): ?int {
		$owner = name_id_owner( $scope, $hash );

		return is_array( $owner ) ? (int) $owner['user_id'] : null;
	}

	/** The accounts among 1..12 whose binding row holds $hash. */
	private function holders_of( string $hash ): array {
		return array_values( array_filter( range( 1, 12 ), fn( $id ) => $hash === $this->bound_to( $id ) ) );
	}

	/** The store's database fails every statement: the claim table cannot decide. */
	private function store_down(): void {
		$GLOBALS['wpdb']->fault       = 'false';
		$GLOBALS['wpdb']->fault_match = null;
	}

	/**
	 * The forced interleaving. Account 4's write has passed the held check and is about to write
	 * its user meta; account 5's write for the same NameID lands in that gap. The first read of
	 * the binding key after the check fires the hook (the replace path reads it). On 0.10.0 the
	 * check is the only guard, so both accounts end up bound; with the claim exactly one does.
	 */
	public function test_two_accounts_racing_past_the_held_check_do_not_both_bind_one_nameid(): void {
		$this->user( 4, 'editor@corp.example', [ 'editor' ] );
		$this->user( 5, 'author@corp.example', [ 'author' ] );
		$hash   = name_id_hash( 'opaque-race', self::EMAIL_FORMAT );
		$b_won  = null;

		$GLOBALS['__meta_race'] = [
			self::KEY,
			function () use ( $hash, &$b_won ) {
				$b_won = write_binding( 5, $hash, 'first_login' );
			},
		];

		$a_won = write_binding( 4, $hash, 'approved', true );

		$this->assertArrayNotHasKey( '__meta_race', $GLOBALS, 'the interleaving happened' );
		$this->assertTrue( $a_won xor $b_won, 'exactly one of the two writes wins' );
		$this->assertCount( 1, $this->holders_of( $hash ), 'one NameID, one account' );
		$this->assertFalse( $b_won, 'the write that landed in the gap is the one refused' );
		$this->assertSame( 4, $this->claim_owner( $hash ) );
	}

	public function test_the_race_through_a_whole_sign_in_binds_one_account_and_refuses_the_other(): void {
		$this->install_chain();
		$this->user( 4, 'editor@corp.example', [ 'editor' ] );
		$this->user( 5, 'author@corp.example', [ 'author' ] );
		$hash   = name_id_hash( 'opaque-race', self::EMAIL_FORMAT );
		$b_won  = null;
		approve_next_sign_in( 4, 10 );

		$GLOBALS['__meta_race'] = [
			self::KEY,
			function () use ( $hash, &$b_won ) {
				$b_won = write_binding( 5, $hash, 'first_login' );
			},
		];

		[ , $error, $log ] = $this->sign_in( 'editor@corp.example', 'opaque-race' );

		$this->assert_passed( $error, $log );
		$this->assertFalse( $b_won );
		$this->assertSame( [ 4 ], $this->holders_of( $hash ) );
	}

	public function test_a_claim_taken_before_the_winners_user_meta_exists_refuses_the_loser_as_a_duplicate(): void {
		$this->install_chain();
		$this->user( 4, 'editor@corp.example', [ 'editor' ] );
		$this->user( 5, 'author@corp.example', [ 'author' ] );
		$hash = name_id_hash( 'opaque-race', self::EMAIL_FORMAT );
		$this->assertSame( CLAIMED, claim_name_id( '', $hash, 4 ), 'account 4 won the claim and has not written yet' );

		[ , $error, $log ] = $this->sign_in( 'author@corp.example', 'opaque-race' );

		$this->assert_refused( $error, $log, 'identity_mismatch', 5, 'binding_duplicate' );
		$this->assertSame( 'duplicate', last_write_failure() );
		$this->assertNull( $this->bound_to( 5 ) );
		$this->assertSame( [], self::lines_for( $log, 'identity_bound' ) );
		$this->assertSame( [], $this->writes(), 'nothing written for the loser' );
		$this->assertSame( 4, $this->claim_owner( $hash ), 'and the winner keeps the claim' );
	}

	public function test_a_write_takes_the_claim_and_an_owner_rebinding_its_own_identity_keeps_it(): void {
		$this->user( 4, 'editor@corp.example', [ 'editor' ] );
		$hash = name_id_hash( 'opaque-own', self::EMAIL_FORMAT );

		$this->assertTrue( write_binding( 4, $hash, 'operator' ) );
		$this->assertSame( 4, $this->claim_owner( $hash ) );

		$this->assertTrue( write_binding( 4, $hash, 'operator', true ), 'the same account claims again' );
		$this->assertSame( 4, $this->claim_owner( $hash ) );
		$this->assertSame( '', last_write_failure() );
	}

	public function test_a_write_that_fails_after_the_claim_gives_the_claim_back_and_keeps_the_binding_s_own(): void {
		$this->user( 5, 'author@corp.example', [ 'author' ] );
		$one = name_id_hash( 'opaque-one', self::EMAIL_FORMAT );
		$two = name_id_hash( 'opaque-two', self::EMAIL_FORMAT );
		$this->assertTrue( write_binding( 5, $one, 'operator' ) );

		// No replace: the account's binding row exists, so the unique add fails after the claim was taken.
		$this->assertFalse( write_binding( 5, $two, 'operator' ) );

		$this->assertNull( $this->claim_owner( $two ), 'the lost write holds no claim' );
		$this->assertSame( 5, $this->claim_owner( $one ), 'the binding keeps its claim' );
		$this->assertSame( $one, $this->bound_to( 5 ) );
	}

	/**
	 * (verify 0.11.0 V1-03). The loser's request cannot see the winner's user meta (its cache was primed
	 * before the winner wrote), so it reads no binding rows. The old release deleted every claim the account held,
	 * the winner's included. Red on b9b6ab1: the winner's claim is gone.
	 */
	public function test_a_lost_claim_by_the_same_account_releases_only_its_own_key_when_no_meta_is_visible(): void {
		$winner = name_id_hash( 'opaque-winner', self::EMAIL_FORMAT );
		$loser  = name_id_hash( 'opaque-loser', self::EMAIL_FORMAT );
		$this->assertSame( CLAIMED, claim_name_id( '', $winner, 77 ) );
		$this->assertSame( CLAIMED, claim_name_id( '', $loser, 77 ) );

		release_lost_claim( 77, $loser, '', CLAIMED );

		$this->assertNull( $this->claim_owner( $loser ), 'the loser gave its claim back' );
		$this->assertSame( 77, $this->claim_owner( $winner ), 'the winner keeps its claim' );
	}

	/**
	 * Red-team 0.11.0 F-03 (poc-03), per-site mode. Request 1 holds K(X,H1) and has inserted its binding row, but has
	 * not recorded the IdP yet, so bound_idp() is still empty. Request 2 (H2) loses the unique insert. The old release
	 * derived the claim to keep from that empty IdP and deleted request 1's claim. Red on b9b6ab1.
	 */
	public function test_per_site_a_losing_first_login_of_the_same_account_keeps_the_winner_s_claim(): void {
		$GLOBALS['__wp_is_multisite'] = true;
		$this->user( 7, 'pat@corp.example', [ 'subscriber' ] );
		$idp = 'https://idp.corp.example/x';
		$h1  = name_id_hash( 'opaque-h1', self::EMAIL_FORMAT );
		$h2  = name_id_hash( 'opaque-h2', self::EMAIL_FORMAT );
		$this->assertTrue( idp_scoped() );

		// Request 1, frozen between add_user_meta() and record_idp().
		$this->assertSame( CLAIMED, claim_name_id( $idp, $h1, 7 ) );
		add_user_meta( 7, self::KEY, $h1, true );

		$this->assertFalse( write_binding( 7, $h2, 'first_login', false, $idp ), 'request 2 loses the unique insert' );

		$this->assertNull( $this->claim_owner( $h2, $idp ), 'the loser gave its claim back' );
		$this->assertSame( 7, $this->claim_owner( $h1, $idp ), 'the winner keeps its claim' );
		$this->assertSame( $h1, $this->bound_to( 7 ) );

		// Request 1 finishes: the account is bound to H1 and exactly one claim stands behind it.
		record_idp( 7, $idp );
		$this->assertSame( 1, count( $GLOBALS['wpdb']->name_id ), 'S10 shape A: exactly one claim row for the account' );
	}

	/**
	 * (verify 0.11.0 r2 V2-01 a), the verify probe VerifySameHashLostClaimProbeTest. Same account, same
	 * NameID, two requests: the second one's claim finds the row already its account's, so it inserted nothing and has
	 * nothing to give back. Red on e3dad02: the second claim says CLAIMED and the release deletes the winner's row.
	 */
	public function test_a_request_that_found_the_claim_already_its_accounts_releases_nothing(): void {
		$hash = name_id_hash( 'same-nameid', self::EMAIL_FORMAT );

		$first  = claim_name_id( '', $hash, 77 );
		$second = claim_name_id( '', $hash, 77 );

		$this->assertSame( CLAIMED, $first, 'the request that inserted the row' );
		$this->assertSame( ALREADY_OWNED, $second, 'the request that found it its own inserted nothing' );

		release_lost_claim( 77, $hash, '', $second );
		release_lost_claim( 77, $hash );

		$this->assertSame( 77, $this->claim_owner( $hash ), 'the winner keeps its claim' );
		$this->assertSame( DUPLICATE, claim_name_id( '', $hash, 5 ), 'another account cannot take it' );
	}

	/**
	 * (V2-01 b), the verify probe VerifyConflictClearProbeTest. The binding_conflict cleanup of two
	 * rows frees those two NameIDs and no more: a third concurrent sign-in of the account holds its claim and has not
	 * written its row. Red on e3dad02: the cleanup released every claim of the account.
	 */
	public function test_a_binding_conflict_cleanup_releases_only_the_claims_of_the_rows_it_removed(): void {
		$h1 = name_id_hash( 'c1', self::EMAIL_FORMAT );
		$h2 = name_id_hash( 'c2', self::EMAIL_FORMAT );
		$h3 = name_id_hash( 'c3', self::EMAIL_FORMAT );
		foreach ( [ $h1, $h2, $h3 ] as $h ) {
			$this->assertSame( CLAIMED, claim_name_id( '', $h, 88 ) );
		}
		add_user_meta( 88, self::KEY, $h1 ); // requests 1 and 2: both inserts landed (the usermeta race).
		add_user_meta( 88, self::KEY, $h2 );

		clear_binding( 88 ); // Request 1 sees two rows: binding_conflict.
		$this->assertNull( $this->claim_owner( $h1 ), 'a removed row frees its claim' );
		$this->assertNull( $this->claim_owner( $h2 ), 'and so does the other' );

		// The shim answers with the new row's meta ID, as core's add_user_meta() does.
		$this->assertGreaterThan( 0, add_user_meta( 88, self::KEY, $h3, true ), 'request 3 now wins its unique insert' );
		$this->assertSame( 88, $this->claim_owner( $h3 ), 'request 3 is bound to H3 and keeps its claim' );
		$this->assertSame( DUPLICATE, claim_name_id( '', $h3, 5 ), 'another account cannot take it' );
	}

	/**
	 * V2-01 a through write_binding(). The winner of a same-account, same-NameID double sign-in inserted the claim and
	 * wrote the row; the loser's claim finds the row its account's, and its unique add loses. The loser's meta view
	 * was primed before the winner wrote. Red on e3dad02: the winner's claim is gone and the account is bound with none.
	 */
	public function test_the_loser_of_a_same_account_same_name_id_double_sign_in_leaves_the_winner_s_claim(): void {
		$this->user( 77, 'pat@corp.example', [ 'editor' ] );
		$this->user( 5, 'author@corp.example', [ 'author' ] );
		$hash   = name_id_hash( 'same-nameid', self::EMAIL_FORMAT );
		$winner = null;

		// The winner's whole write lands just before the loser's claim insert is decided. The account lock now keeps
		// two requests of one account apart, so this is a writer outside the lock (its lock expired): the claim layer
		// alone must still leave the winner's claim.
		$GLOBALS['wpdb']->before_insert = function ( $role ) use ( $hash, &$winner ) {
			if ( 'name_id' !== $role ) {
				return;
			}
			$GLOBALS['wpdb']->before_insert = null;
			$before                         = $GLOBALS['__wp_user_meta'][77] ?? [];
			$winner                         = $this->write_outside_the_lock( 77, $hash );
			$GLOBALS['__wp_meta_snapshot'][77] = $before;
		};

		$loser = write_binding( 77, $hash, 'first_login' );

		$this->assertTrue( $winner );
		$this->assertFalse( $loser, 'the unique add loses to the winner' );
		$this->assertSame( 77, $this->claim_owner( $hash ), 'the winner keeps its claim' );
		$this->assertSame( $hash, $this->bound_to( 77 ) );
		$this->assertSame( 1, count( $GLOBALS['wpdb']->name_id ) );
		$this->assertFalse( write_binding( 5, $hash, 'operator' ), 'another account cannot take the NameID' );
		$this->assertSame( 'duplicate', last_write_failure() );
		$this->assertSame( 77, $this->claim_owner( $hash ) );
	}

	/**
	 * The other order of the same race: the request that INSERTED the claim loses the unique add to the one that only
	 * found it. The release must not trust the loser's meta view (primed before the other request wrote); it reads
	 * fresh, sees the account holds the hash and keeps the claim. Red on e3dad02: the claim is deleted.
	 */
	public function test_the_request_that_inserted_the_claim_keeps_it_when_the_other_one_wrote_the_row(): void {
		$this->user( 77, 'pat@corp.example', [ 'editor' ] );
		$this->user( 5, 'author@corp.example', [ 'author' ] );
		$hash  = name_id_hash( 'same-nameid', self::EMAIL_FORMAT );
		$other = null;

		// Between the inserting request's claim and its add: the other request claims (already owned) and writes. A
		// writer outside the account lock (see the test above).
		$GLOBALS['__before_add_user_meta'] = [
			self::KEY,
			function () use ( $hash, &$other ) {
				$before = $GLOBALS['__wp_user_meta'][77] ?? [];
				$other  = $this->write_outside_the_lock( 77, $hash );
				$GLOBALS['__wp_meta_snapshot'][77] = $before;
			},
		];

		$inserter = write_binding( 77, $hash, 'first_login' );

		$this->assertTrue( $other );
		$this->assertFalse( $inserter );
		$this->assertSame( 77, $this->claim_owner( $hash ), 'the claim backs the binding' );
		$this->assertSame( $hash, $this->bound_to( 77 ) );
		$this->assertFalse( write_binding( 5, $hash, 'operator' ), 'another account cannot take the NameID' );
		$this->assertSame( 77, $this->claim_owner( $hash ) );
	}

	public function test_a_lost_claim_is_released_only_when_this_request_inserted_it(): void {
		$hash = name_id_hash( 'opaque-gate', self::EMAIL_FORMAT );
		$this->assertSame( CLAIMED, claim_name_id( '', $hash, 4 ) );

		foreach ( [ ALREADY_OWNED, DUPLICATE, 'store_unavailable', '' ] as $claim ) {
			release_lost_claim( 4, $hash, '', $claim );
			$this->assertSame( 4, $this->claim_owner( $hash ), "claim result '$claim' releases nothing" );
		}

		release_lost_claim( 4, $hash, '', CLAIMED );
		$this->assertNull( $this->claim_owner( $hash ), 'an inserted claim of a write that bound nothing is given back' );
	}

	public function test_a_lost_claim_is_kept_when_the_account_holds_the_hash_even_with_a_second_row(): void {
		$hash  = name_id_hash( 'opaque-held', self::EMAIL_FORMAT );
		$other = name_id_hash( 'opaque-extra', self::EMAIL_FORMAT );
		$this->assertSame( CLAIMED, claim_name_id( '', $hash, 4 ) );
		add_user_meta( 4, self::KEY, $hash );
		add_user_meta( 4, self::KEY, $other );

		release_lost_claim( 4, $hash, '', CLAIMED );

		$this->assertSame( 4, $this->claim_owner( $hash ), 'a row stands behind the claim; the conflict cleanup frees it' );
	}

	public function test_a_replace_releases_the_removed_row_s_claim_and_leaves_a_concurrent_claim_alone(): void {
		$this->user( 5, 'author@corp.example', [ 'author' ] );
		$old        = name_id_hash( 'opaque-old', self::EMAIL_FORMAT );
		$new        = name_id_hash( 'opaque-new', self::EMAIL_FORMAT );
		$concurrent = name_id_hash( 'opaque-concurrent', self::EMAIL_FORMAT );
		$this->assertTrue( write_binding( 5, $old, 'operator' ) );
		$this->assertSame( CLAIMED, claim_name_id( '', $concurrent, 5 ), 'another sign-in of the account, claim taken, row not written' );

		$this->assertTrue( write_binding( 5, $new, 'operator', true ) );

		$this->assertNull( $this->claim_owner( $old ) );
		$this->assertSame( 5, $this->claim_owner( $new ) );
		$this->assertSame( 5, $this->claim_owner( $concurrent ), 'a claim whose row was not removed is not this replace to release' );
	}

	public function test_per_site_clearing_a_binding_releases_the_claim_under_the_idp_it_was_made_for(): void {
		$GLOBALS['__wp_is_multisite'] = true;
		$this->user( 7, 'pat@corp.example', [ 'subscriber' ] );
		$idp   = 'https://idp.corp.example/x';
		$other = 'https://idp.corp.example/y';
		$hash  = name_id_hash( 'opaque-scoped', self::EMAIL_FORMAT );
		$this->assertTrue( idp_scoped() );
		$this->assertTrue( write_binding( 7, $hash, 'first_login', false, $idp ) );
		$this->assertSame( CLAIMED, claim_name_id( $other, $hash, 7 ), 'the same hash under another IdP is another claim' );

		clear_binding( 7 );

		$this->assertNull( $this->claim_owner( $hash, $idp ), 'the claim of the removed row is free' );
		$this->assertSame( 7, $this->claim_owner( $hash, $other ), 'a claim under another scope is not the removed row' );
	}

	public function test_a_lost_claim_release_never_touches_another_account_s_claim_on_the_same_identity(): void {
		$hash = name_id_hash( 'opaque-shared', self::EMAIL_FORMAT );
		$this->assertSame( CLAIMED, claim_name_id( '', $hash, 4 ) );

		release_lost_claim( 5, $hash, '', CLAIMED );

		$this->assertSame( 4, $this->claim_owner( $hash ), 'a release for account 5 cannot free the claim account 4 holds' );
	}

	public function test_two_rows_from_a_simultaneous_insert_leave_no_claim_once_the_binding_is_cleared(): void {
		$this->install_chain();
		$this->user( 5, 'author@corp.example', [ 'author' ] );
		$hash  = name_id_hash( 'opaque-two-rows', self::EMAIL_FORMAT );
		$other = name_id_hash( 'opaque-other-row', self::EMAIL_FORMAT );

		// Another request's insert lands right after this one's: two rows, the existing conflict path.
		$GLOBALS['__after_add_user_meta'] = [
			self::KEY,
			function () use ( $other ) {
				$GLOBALS['__wp_user_meta'][5]["\0extra\0" . self::KEY][] = $other;
			},
		];

		[ , $error, $log ] = $this->sign_in( 'author@corp.example', 'opaque-two-rows' );

		$this->assert_refused( $error, $log, 'identity_mismatch', 5, 'binding_conflict' );
		$this->assertNull( $this->bound_to( 5 ) );
		$this->assertNull( $this->claim_owner( $hash ), 'cleared with the binding' );
	}

	public function test_a_replace_releases_the_old_claim_and_keeps_the_new_one(): void {
		$this->user( 5, 'author@corp.example', [ 'author' ] );
		$old = name_id_hash( 'opaque-old', self::EMAIL_FORMAT );
		$new = name_id_hash( 'opaque-new', self::EMAIL_FORMAT );
		$this->assertTrue( write_binding( 5, $old, 'operator' ) );

		$this->assertTrue( write_binding( 5, $new, 'operator', true ) );

		$this->assertNull( $this->claim_owner( $old ), 'the old identity is free' );
		$this->assertSame( 5, $this->claim_owner( $new ) );
		$this->assertSame( $new, $this->bound_to( 5 ) );
	}

	public function test_a_refused_replace_onto_a_held_identity_leaves_both_claims_alone(): void {
		$this->user( 4, 'editor@corp.example', [ 'editor' ] );
		$this->user( 5, 'author@corp.example', [ 'author' ] );
		$shared = name_id_hash( 'opaque-shared', self::EMAIL_FORMAT );
		$own    = name_id_hash( 'opaque-own', self::EMAIL_FORMAT );
		$this->assertTrue( write_binding( 4, $shared, 'operator' ) );
		$this->assertTrue( write_binding( 5, $own, 'operator' ) );

		$this->assertFalse( write_binding( 5, $shared, 'operator', true ) );

		$this->assertSame( 'duplicate', last_write_failure() );
		$this->assertSame( 4, $this->claim_owner( $shared ) );
		$this->assertSame( 5, $this->claim_owner( $own ) );
	}

	public function test_clearing_a_binding_frees_the_identity_for_another_account(): void {
		$this->user( 4, 'editor@corp.example', [ 'editor' ] );
		$this->user( 5, 'author@corp.example', [ 'author' ] );
		$hash = name_id_hash( 'opaque-moves', self::EMAIL_FORMAT );
		$this->assertTrue( write_binding( 4, $hash, 'operator' ) );
		$this->assertFalse( write_binding( 5, $hash, 'operator' ), 'held while bound' );

		clear_binding( 4 );

		$this->assertNull( $this->claim_owner( $hash ) );
		$this->assertTrue( write_binding( 5, $hash, 'operator' ) );
		$this->assertSame( 5, $this->claim_owner( $hash ) );
	}

	public function test_a_claim_landing_between_the_held_check_and_the_claim_refuses_the_late_account(): void {
		$this->user( 4, 'editor@corp.example', [ 'editor' ] );
		$this->user( 5, 'author@corp.example', [ 'author' ] );
		$hash = name_id_hash( 'opaque-race', self::EMAIL_FORMAT );

		// Account 5 has passed its held check; account 4's claim lands just before 5's insert is decided.
		$GLOBALS['wpdb']->before_insert = function ( $role ) use ( $hash ) {
			if ( 'name_id' !== $role ) {
				return;
			}
			$GLOBALS['wpdb']->before_insert = null;
			claim_name_id( '', $hash, 4 );
		};

		$this->assertFalse( write_binding( 5, $hash, 'first_login' ) );

		$this->assertSame( 'duplicate', last_write_failure() );
		$this->assertNull( $this->bound_to( 5 ) );
		$this->assertSame( 4, $this->claim_owner( $hash ) );
		$this->assertSame( [], $this->writes(), 'the loser wrote no user meta' );
	}

	// stale claims

	public function test_a_leftover_claim_of_an_account_that_does_not_hold_the_identity_is_repaired_after_the_grace(): void {
		$this->user( 4, 'editor@corp.example', [ 'editor' ] );
		$this->user( 5, 'author@corp.example', [ 'author' ] );
		$hash = name_id_hash( 'opaque-leftover', self::EMAIL_FORMAT );
		$this->assertSame( CLAIMED, claim_name_id( '', $hash, 4 ), 'a write that died after its claim' );

		$GLOBALS['__identity_clock_offset'] = \WPVIP\SSO\Identity\NAME_ID_CLAIM_GRACE - 60;
		$this->assertFalse( write_binding( 5, $hash, 'operator' ), 'inside the grace the claim stands' );
		$this->assertSame( 4, $this->claim_owner( $hash ) );

		$GLOBALS['__identity_clock_offset'] = \WPVIP\SSO\Identity\NAME_ID_CLAIM_GRACE + 60;
		$this->assertTrue( write_binding( 5, $hash, 'operator' ), 'past it the leftover is released' );
		$this->assertSame( 5, $this->claim_owner( $hash ) );
		$this->assertSame( [ 5 ], $this->holders_of( $hash ) );
	}

	public function test_a_claim_of_a_deleted_account_is_repaired_only_after_the_grace(): void {
		$this->user( 5, 'author@corp.example', [ 'author' ] );
		$hash = name_id_hash( 'opaque-deleted', self::EMAIL_FORMAT );
		$this->assertSame( CLAIMED, claim_name_id( '', $hash, 9 ), 'account 9 does not exist' );

		$this->assertFalse( write_binding( 5, $hash, 'operator' ), 'a young claim is never released, whatever the owner lookup says' );

		$GLOBALS['__identity_clock_offset'] = \WPVIP\SSO\Identity\NAME_ID_CLAIM_GRACE + 60;
		$this->assertTrue( write_binding( 5, $hash, 'operator' ) );
		$this->assertSame( 5, $this->claim_owner( $hash ) );
	}

	public function test_a_claim_is_never_repaired_while_its_owner_holds_the_identity(): void {
		$this->user( 4, 'editor@corp.example', [ 'editor' ] );
		$this->user( 5, 'author@corp.example', [ 'author' ] );
		$hash = name_id_hash( 'opaque-held', self::EMAIL_FORMAT );
		$this->assertTrue( write_binding( 4, $hash, 'operator' ) );

		$GLOBALS['__identity_clock_offset'] = \WPVIP\SSO\Identity\NAME_ID_CLAIM_GRACE + 3600;

		$this->assertFalse( stale_claim( 4, $hash ), 'the owner holds the hash' );
		$this->assertFalse( write_binding( 5, $hash, 'operator' ) );
		$this->assertSame( 4, $this->claim_owner( $hash ) );
		$this->assertSame( [ 4 ], $this->holders_of( $hash ) );
	}

	public function test_an_owner_that_cannot_be_read_refuses_the_write(): void {
		$this->user( 5, 'author@corp.example', [ 'author' ] );
		$hash = name_id_hash( 'opaque-lag', self::EMAIL_FORMAT );
		$this->assertSame( CLAIMED, claim_name_id( '', $hash, 4 ) );
		$this->assertSame( DUPLICATE, claim_name_id( '', $hash, 5 ) );

		// A database that answers the insert but not the owner read (a lagging replica): the write is refused.
		$GLOBALS['wpdb']->fault       = 'false';
		$GLOBALS['wpdb']->fault_match = '/^SELECT user_id/';

		$GLOBALS['__identity_clock_offset'] = \WPVIP\SSO\Identity\NAME_ID_CLAIM_GRACE + 3600;
		$this->assertFalse( write_binding( 5, $hash, 'operator' ), 'a claim that cannot be read is not released' );
		$this->assertSame( 'duplicate', last_write_failure() );
		$this->assertNull( $this->bound_to( 5 ) );
	}

	// deleted users

	public function test_deleting_an_account_frees_its_claims(): void {
		$hash = name_id_hash( 'opaque-gone', self::EMAIL_FORMAT );
		$this->assertSame( CLAIMED, claim_name_id( '', $hash, 6 ) );

		release_deleted_user_claims( 6 );

		$this->assertNull( $this->claim_owner( $hash ) );
	}

	public function test_a_user_removed_from_one_site_keeps_the_claim_of_an_account_that_still_exists(): void {
		$this->user( 6, 'multi@corp.example', [ 'editor' ] );
		$hash = name_id_hash( 'opaque-stays', self::EMAIL_FORMAT );
		$this->assertSame( CLAIMED, claim_name_id( '', $hash, 6 ) );

		release_deleted_user_claims( 6 );

		$this->assertSame( 6, $this->claim_owner( $hash ) );
	}

	public function test_the_deleted_user_action_is_wired_to_the_release(): void {
		$source = (string) file_get_contents( dirname( __DIR__ ) . '/src/namespace.php' );

		$this->assertStringContainsString( "add_action( 'deleted_user', __NAMESPACE__ . '\\\\Identity\\\\release_deleted_user_claims' );", $source );
	}

	// the claim cannot decide

	public function test_without_a_claim_table_a_first_sign_in_is_refused_and_nothing_is_written(): void {
		$this->install_chain();
		$this->user( 5, 'author@corp.example', [ 'author' ] );
		$this->store_down();

		[ , $error, $log ] = $this->sign_in( 'author@corp.example', 'opaque-first' );

		$this->assert_refused( $error, $log, 'identity_mismatch', 5, 'store_unavailable' );
		$this->assertSame( 'store_unavailable', last_write_failure() );
		$this->assertNull( $this->bound_to( 5 ) );
		$this->assertSame( [], $this->writes() );
		$this->assertSame( [], self::lines_for( $log, 'identity_bound' ) );
	}

	public function test_without_a_claim_table_an_account_creation_and_the_cli_write_are_refused_too(): void {
		$this->user( 6, 'new@corp.example', [ 'subscriber' ] );
		$new = $GLOBALS['__wp_users']['new@corp.example'];
		$this->store_down();
		reset_request_state();
		$this->asserting( 'opaque-created' );

		$error = null;
		$log   = self::audit_log_of( function () use ( $new, &$error ) {
			try {
				bind_created_account( $new, [] );
			} catch ( RuntimeException $e ) {
				$error = $e;
			}
		} );

		$this->assert_refused( $error, $log, 'identity_mismatch', 6, 'store_unavailable' );
		$this->assertFalse( write_binding( 6, name_id_hash( 'opaque-cli', self::EMAIL_FORMAT ), 'operator' ) );
		$this->assertSame( 'store_unavailable', last_write_failure() );
		$this->assertNull( $this->bound_to( 6 ) );
	}

	public function test_a_bound_account_signs_in_without_the_claim_table(): void {
		$this->install_chain();
		$this->user( 4, 'editor@corp.example', [ 'editor' ] );
		$this->assertTrue( write_binding( 4, name_id_hash( 'opaque-editor', self::EMAIL_FORMAT ), 'operator' ) );
		$this->store_down();

		[ , $error, $log ] = $this->sign_in( 'editor@corp.example', 'opaque-editor' );

		$this->assert_passed( $error, $log );
	}

	public function test_a_store_that_answers_something_unexpected_refuses(): void {
		$this->user( 5, 'author@corp.example', [ 'author' ] );
		$GLOBALS['wpdb']->fault       = 'true'; // not an integer.
		$GLOBALS['wpdb']->fault_match = '/^INSERT IGNORE/';

		$this->assertFalse( write_binding( 5, name_id_hash( 'opaque-odd', self::EMAIL_FORMAT ), 'operator' ) );
		$this->assertSame( 'store_unavailable', last_write_failure() );
		$this->assertNull( $this->bound_to( 5 ) );
	}

	public function test_the_failure_reason_is_reset_by_every_write_and_by_the_request_state(): void {
		$this->user( 4, 'editor@corp.example', [ 'editor' ] );
		$this->user( 5, 'author@corp.example', [ 'author' ] );
		$hash = name_id_hash( 'opaque-reason', self::EMAIL_FORMAT );
		write_binding( 4, $hash, 'operator' );
		$this->assertFalse( write_binding( 5, $hash, 'operator' ) );
		$this->assertSame( 'duplicate', last_write_failure() );

		$this->assertTrue( write_binding( 5, name_id_hash( 'opaque-fine', self::EMAIL_FORMAT ), 'operator' ) );
		$this->assertSame( '', last_write_failure() );

		write_binding( 5, $hash, 'operator', true );
		reset_request_state();
		$this->assertSame( '', last_write_failure() );
	}

	public function test_store_unavailable_is_a_refusal_detail_and_is_documented(): void {
		$this->assertContains( 'store_unavailable', \WPVIP\SSO\Identity\REFUSAL_DETAILS );
		$this->assertStringContainsString( '`store_unavailable`', (string) file_get_contents( dirname( __DIR__ ) . '/docs/guides/audit-log.md' ) );
	}

	// scope

	public function test_a_claim_is_scoped_to_the_identity_provider_only_when_bindings_are_per_idp(): void {
		$hash = name_id_hash( 'opaque-scope', self::EMAIL_FORMAT );

		$this->assertNotSame( name_id_key( '', $hash ), name_id_key( 'https://idp-a.example/meta', $hash ) );
		$this->assertNotSame( name_id_key( 'https://idp-a.example/meta', $hash ), name_id_key( 'https://idp-b.example/meta', $hash ) );
		$this->assertSame( '', \WPVIP\SSO\Identity\claim_scope( 'https://idp-a.example/meta' ), 'one IdP: no scope' );

		$GLOBALS['__wp_is_multisite'] = true;
		$this->assertSame( 'https://idp-a.example/meta', \WPVIP\SSO\Identity\claim_scope( 'https://idp-a.example/meta' ) );
	}

	public function test_per_site_identity_providers_keep_one_identity_apart_and_one_idp_does_not_share_it(): void {
		$GLOBALS['__wp_is_multisite'] = true;
		$this->user( 4, 'editor@corp.example', [ 'editor' ] );
		$this->user( 5, 'author@corp.example', [ 'author' ] );
		$this->user( 6, 'third@corp.example', [ 'author' ] );
		$hash = name_id_hash( 'opaque-same-value', self::EMAIL_FORMAT );
		$a    = 'https://idp-a.example/meta';
		$b    = 'https://idp-b.example/meta';

		$this->assertTrue( write_binding( 4, $hash, 'operator', false, $a ) );
		$this->assertTrue( write_binding( 5, $hash, 'operator', false, $b ), 'the same value under another IdP is another identity' );
		$this->assertFalse( write_binding( 6, $hash, 'operator', false, $a ), 'and under the same IdP it is taken' );
		$this->assertSame( 4, $this->claim_owner( $hash, $a ) );
		$this->assertSame( 5, $this->claim_owner( $hash, $b ) );
	}

	// --- one binding write at a time per account (verify 0.11.0 r3 V3-01, V3-02) ---------------------

	/** Statements issued against the replay table since the last reset (the account lock lives there). */
	private function replay_statements(): array {
		return array_values( array_filter( $GLOBALS['wpdb']->queries, static fn( $sql ) => false !== strpos( $sql, '`wp_vip_sso_replay`' ) ) );
	}

	/** The lock rows in the replay table, by account's hex key. */
	private function lock_rows(): array {
		return $GLOBALS['wpdb']->replay_rows( KIND_BINDING_LOCK );
	}

	/** Another request holds the account's lock. Returns its token. */
	private function hold_lock( int $user_id ): int {
		$lock = lock_account( $user_id );
		$this->assertSame( CLAIMED, $lock['state'] );

		return $lock['token'];
	}

	public function test_a_first_login_write_takes_the_account_lock_and_gives_it_back_in_two_statements(): void {
		$this->install_chain();
		$this->user( 4, 'editor@corp.example', [ 'editor' ] );
		$GLOBALS['wpdb']->queries = [];

		[ , $error, $log ] = $this->sign_in( 'editor@corp.example', 'opaque-lock' );

		$this->assert_passed( $error, $log );
		$this->assertSame( name_id_hash( 'opaque-lock', self::EMAIL_FORMAT ), $this->bound_to( 4 ) );

		$statements = $this->replay_statements();
		$this->assertCount( 2, $statements, 'the whole cost of the lock on a first-login write: one insert, one delete' );
		$this->assertMatchesRegularExpression( '/^INSERT IGNORE INTO `wp_vip_sso_replay` \(claim_key, kind, expires_at\) VALUES \(UNHEX\(\'[0-9a-f]{64}\'\), 5, (\d+)\)$/', $statements[0] );
		$this->assertMatchesRegularExpression( '/^DELETE FROM `wp_vip_sso_replay` WHERE claim_key = UNHEX\(\'[0-9a-f]{64}\'\) AND kind = 5 AND expires_at = \d+ LIMIT 1$/', $statements[1] );

		preg_match( '/, 5, (\d+)\)$/', $statements[0], $m );
		$this->assertEqualsWithDelta( time() + 30, (int) $m[1], 2, 'the lock expires after 30 seconds' );
		$this->assertSame( [], $this->lock_rows(), 'released' );
		$this->assertSame( [], \WPVIP\SSO\Identity\held_binding_locks(), 'and forgotten' );
	}

	public function test_a_sign_in_of_an_already_bound_account_takes_no_lock_and_adds_no_query(): void {
		$this->install_chain();
		$this->user( 4, 'editor@corp.example', [ 'editor' ] );
		$this->bind_raw( 4, 'opaque-bound' );
		$GLOBALS['wpdb']->queries = [];

		[ , $error, $log ] = $this->sign_in( 'editor@corp.example', 'opaque-bound' );

		$this->assert_passed( $error, $log );
		$this->assertSame( [], $GLOBALS['wpdb']->queries, 'no statement of any kind' );
	}

	public function test_every_write_path_takes_the_lock_once(): void {
		$this->install_chain();
		$this->user( 3, self::ADMIN, [ 'administrator' ] );
		$this->user( 4, 'editor@corp.example', [ 'editor' ] );
		$this->user( 5, 'author@corp.example', [ 'author' ] );

		$paths = [
			'operator bind'  => fn() => write_binding( 4, name_id_hash( 'p-operator', self::EMAIL_FORMAT ), 'operator' ),
			'operator replace' => fn() => write_binding( 4, name_id_hash( 'p-replace', self::EMAIL_FORMAT ), 'operator', true ),
			'unbind'         => fn() => clear_binding( 4 ),
			'first login'    => fn() => $this->sign_in( 'author@corp.example', 'p-first' ),
			'conflict clear' => function () {
				add_user_meta( 5, self::KEY, name_id_hash( 'p-a', self::EMAIL_FORMAT ) );
				add_user_meta( 5, self::KEY, name_id_hash( 'p-b', self::EMAIL_FORMAT ) );
				return $this->sign_in( 'author@corp.example', 'p-a' );
			},
			'approved'       => function () {
				$this->approve_raw( 3, time() + 600 );
				return $this->sign_in( self::ADMIN, 'p-approved' );
			},
			'created'        => function () {
				reset_request_state();
				$this->asserting( 'p-created' );
				bind_created_account( $this->user( 6, 'new@corp.example', [ 'subscriber' ] ), [] );
			},
		];

		foreach ( $paths as $name => $run ) {
			$GLOBALS['wpdb']->queries = [];
			$run();
			$inserts = array_filter( $this->replay_statements(), static fn( $sql ) => 0 === strpos( $sql, 'INSERT IGNORE' ) && false !== strpos( $sql, ', 5, ' ) );
			$deletes = array_filter( $this->replay_statements(), static fn( $sql ) => 0 === strpos( $sql, 'DELETE' ) && false !== strpos( $sql, 'kind = 5 AND expires_at =' ) );
			$this->assertCount( 1, $inserts, "$name takes the lock once" );
			$this->assertCount( 1, $deletes, "$name gives it back once" );
			$this->assertSame( [], $this->lock_rows(), "$name leaves no lock row" );
		}
	}

	public function test_a_first_login_is_refused_binding_busy_while_another_request_holds_the_lock(): void {
		$this->install_chain();
		$this->user( 4, 'editor@corp.example', [ 'editor' ] );
		$token = $this->hold_lock( 4 );

		[ , $error, $log ] = $this->sign_in( 'editor@corp.example', 'opaque-busy' );

		$this->assert_refused( $error, $log, 'identity_mismatch', 4, 'binding_busy' );
		$this->assertSame( 'binding_busy', last_write_failure() );
		$this->assertNull( $this->bound_to( 4 ) );
		$this->assertSame( [], $this->writes(), 'a refused request writes no user meta' );
		$this->assertSame( [], $GLOBALS['wpdb']->name_id, 'and takes no NameID claim' );
		$this->assertSame( [], self::lines_for( $log, 'identity_bound' ) );
		$this->assertCount( 1, $this->lock_rows(), "the holder's lock is untouched" );
		$this->assertSame( $token, array_values( $this->lock_rows() )[0][1] );

		unlock_account( 4, $token );
		[ , $error, $log ] = $this->sign_in( 'editor@corp.example', 'opaque-busy' );
		$this->assert_passed( $error, $log );
		$this->assertSame( name_id_hash( 'opaque-busy', self::EMAIL_FORMAT ), $this->bound_to( 4 ), 'the person signs in again and it works' );
	}

	public function test_a_busy_refusal_is_the_uniform_refusal(): void {
		$this->install_chain();
		$this->user( 4, 'editor@corp.example', [ 'editor' ] );
		$this->hold_lock( 4 );

		[ , $busy ] = $this->sign_in( 'editor@corp.example', 'opaque-uniform' );
		[ , $other ] = $this->sign_in( 'nobody@corp.example', 'opaque-uniform' );

		$this->assertInstanceOf( RuntimeException::class, $busy );
		$this->assertSame( 400, $busy->getCode() );
		$this->assertSame( self::MESSAGE, $busy->getMessage() );
		$this->assertContains( 'binding_busy', \WPVIP\SSO\Identity\REFUSAL_DETAILS );
		$this->assertNull( $other, 'an email that matches no account is not refused here' );
	}

	public function test_busy_refuses_even_when_the_rows_already_show_this_name_id(): void {
		$this->user( 4, 'editor@corp.example', [ 'editor' ] );
		$hash = $this->bind_raw( 4, 'opaque-shown' );
		$this->hold_lock( 4 );

		$this->assertFalse( write_binding( 4, $hash, 'first_login' ) );
		$this->assertSame( 'binding_busy', last_write_failure() );

		$error = null;
		$log   = self::audit_log_of( function () use ( $hash, &$error ) {
			try {
				\WPVIP\SSO\Identity\settle_failed_write( 4, $hash );
			} catch ( RuntimeException $e ) {
				$error = $e;
			}
		} );

		$this->assert_refused( $error, $log, 'identity_mismatch', 4, 'binding_busy' );
	}

	public function test_the_lock_is_per_account(): void {
		$this->user( 4, 'editor@corp.example', [ 'editor' ] );
		$this->user( 5, 'author@corp.example', [ 'author' ] );
		$this->hold_lock( 4 );

		$this->assertTrue( write_binding( 5, name_id_hash( 'opaque-five', self::EMAIL_FORMAT ), 'operator' ) );
		$this->assertFalse( write_binding( 4, name_id_hash( 'opaque-four', self::EMAIL_FORMAT ), 'operator' ) );
		$this->assertSame( 'binding_busy', last_write_failure() );
		$this->assertCount( 1, $this->lock_rows(), 'only the other request\'s lock is left' );
	}

	public function test_the_lock_is_released_after_a_failed_write_and_after_an_exception(): void {
		$this->user( 5, 'author@corp.example', [ 'author' ] );
		$one = name_id_hash( 'opaque-one', self::EMAIL_FORMAT );
		$two = name_id_hash( 'opaque-two', self::EMAIL_FORMAT );
		$this->assertTrue( write_binding( 5, $one, 'operator' ) );

		$this->assertFalse( write_binding( 5, $two, 'operator' ), 'the unique add loses' );
		$this->assertSame( [], $this->lock_rows(), 'released after a failure' );

		try {
			with_binding_lock( 5, static function () {
				throw new RuntimeException( 'wp_die() in a hook' );
			} );
			$this->fail( 'the exception propagates' );
		} catch ( RuntimeException $e ) {
			$this->assertSame( 'wp_die() in a hook', $e->getMessage() );
		}

		$this->assertSame( [], $this->lock_rows(), 'released by finally' );
		$this->assertSame( [], \WPVIP\SSO\Identity\held_binding_locks() );
	}

	public function test_a_request_that_exits_inside_a_locked_section_is_released_by_the_shutdown_function(): void {
		$lock = lock_account( 5 );
		\WPVIP\SSO\Identity\held_binding_locks( 5, $lock['token'] );
		$this->assertCount( 1, $this->lock_rows() );

		\WPVIP\SSO\Identity\release_held_binding_locks();

		$this->assertSame( [], $this->lock_rows() );
		$this->assertSame( [], \WPVIP\SSO\Identity\held_binding_locks() );
		$source = (string) file_get_contents( dirname( __DIR__ ) . '/src/identity.php' );
		$this->assertStringContainsString( "register_shutdown_function( __NAMESPACE__ . '\\\\release_held_binding_locks' )", $source );
	}

	public function test_a_lock_left_by_a_dead_request_expires_by_itself(): void {
		$this->user( 4, 'editor@corp.example', [ 'editor' ] );
		$GLOBALS['wpdb']->seed_replay( KIND_BINDING_LOCK, '4', time() + 20 );

		$this->assertFalse( write_binding( 4, name_id_hash( 'opaque-dead', self::EMAIL_FORMAT ), 'operator' ), 'still inside its 30 seconds' );
		$this->assertSame( 'binding_busy', last_write_failure() );

		$GLOBALS['wpdb']->seed_replay( KIND_BINDING_LOCK, '4', time() - 1 );

		$this->assertTrue( write_binding( 4, name_id_hash( 'opaque-dead', self::EMAIL_FORMAT ), 'operator' ), 'past its expiry the next request takes the account over' );
		$this->assertSame( [], $this->lock_rows() );
	}

	public function test_a_nested_attempt_on_the_same_account_refuses_as_busy_and_cannot_deadlock(): void {
		$this->user( 4, 'editor@corp.example', [ 'editor' ] );
		$inner = null;

		$outer = with_binding_lock( 4, function () use ( &$inner ) {
			$inner = write_binding( 4, name_id_hash( 'opaque-nested', self::EMAIL_FORMAT ), 'operator' );

			return 'done';
		} );

		$this->assertSame( 'done', $outer, 'the outer section finishes' );
		$this->assertFalse( $inner, 'the nested one is refused at once, never waits' );
		$this->assertSame( 'binding_busy', last_write_failure() );
		$this->assertSame( [], $this->lock_rows(), 'and the outer release leaves nothing behind' );
	}

	/**
	 * V3-01 (verify 0.11.0 r3), the live three-request order through write_binding(). Same account, same NameID.
	 * R1 holds the lock inside its unique add. R2 and R3 arrive then: both are refused busy and write nothing, so
	 * no second row, no conflict cleanup, and the claim stays behind the binding. Red on 8a92e2c: R2 and R3 both
	 * got through, two rows landed, the cleanup freed the claim and R3 bound without one.
	 */
	public function test_three_concurrent_same_name_id_sign_ins_end_bound_with_exactly_its_claim(): void {
		$this->user( 88, 'pat@corp.example', [ 'editor' ] );
		$this->user( 5, 'author@corp.example', [ 'author' ] );
		$hash   = name_id_hash( 'triple', self::EMAIL_FORMAT );
		$others = [];

		$GLOBALS['__before_add_user_meta'] = [
			self::KEY,
			function () use ( $hash, &$others ) {
				$others[] = [ write_binding( 88, $hash, 'first_login' ), last_write_failure() ];
				$others[] = [ write_binding( 88, $hash, 'first_login' ), last_write_failure() ];
			},
		];

		$this->assertTrue( write_binding( 88, $hash, 'first_login' ), 'R1' );

		$this->assertSame( [ [ false, 'binding_busy' ], [ false, 'binding_busy' ] ], $others, 'R2 and R3 are refused busy' );
		$this->assertSame( $hash, $this->bound_to( 88 ) );
		$this->assertSame( 88, $this->claim_owner( $hash ), 'the binding has its claim' );
		$this->assertSame( 1, count( $GLOBALS['wpdb']->name_id ), 'exactly one claim row' );
		$this->assertSame( [], $GLOBALS['__wp_user_meta'][88]["\0extra\0" . self::KEY] ?? [], 'one binding row' );
		$this->assertFalse( write_binding( 5, $hash, 'operator' ), 'another account cannot take the NameID' );
		$this->assertSame( 'duplicate', last_write_failure() );
		$this->assertSame( [], $this->lock_rows() );
	}

	public function test_a_refused_busy_request_signs_in_again_to_the_bound_account(): void {
		$this->install_chain();
		$this->user( 88, 'pat@corp.example', [ 'editor' ] );
		$hash = name_id_hash( 'again', self::EMAIL_FORMAT );
		$token = $this->hold_lock( 88 );

		[ , $error, $log ] = $this->sign_in( 'pat@corp.example', 'again' );
		$this->assert_refused( $error, $log, 'identity_mismatch', 88, 'binding_busy' );

		// The holder finishes its write and lets go; the refused person signs in again.
		\WPVIP\SSO\Identity\held_binding_locks( 88, $token );
		$this->assertTrue( \WPVIP\SSO\Identity\write_binding_locked( 88, $hash, 'first_login', false, '', '' ) );
		\WPVIP\SSO\Identity\held_binding_locks( 88, 0 );
		unlock_account( 88, $token );

		[ , $error, $log ] = $this->sign_in( 'pat@corp.example', 'again' );
		$this->assert_passed( $error, $log );
		$this->assertSame( 88, $this->claim_owner( $hash ) );
	}

	/**
	 * V3-02 (verify 0.11.0 r3), the forced interleaving. R1 has passed its readback and is about to write the index
	 * and certificate rows; R2's binding_conflict cleanup lands exactly there. The cleanup needs the account lock R1
	 * holds, so it removes nothing and R1's rows stay whole. Red on 8a92e2c: the cleanup deleted the binding, the IdP
	 * row and the claim, and R1's late writes left an index row and a certificate row on an unbound account.
	 */
	public function test_a_cleanup_between_the_readback_and_the_index_and_cert_rows_cannot_orphan_them(): void {
		$this->user( 5, 'author@corp.example', [ 'author' ] );
		$hash = name_id_hash( 'v3-02', self::EMAIL_FORMAT );
		$cert = hash( 'sha256', 'cert' );
		$r2   = null;

		// The first read of the binding key after the add is the readback; the hook fires right after it.
		$GLOBALS['__meta_race'] = [
			self::KEY,
			function () use (&$r2 ) {
				$r2 = [ clear_binding( 5 ), last_write_failure() ];
			},
		];

		$this->assertTrue( write_binding( 5, $hash, 'first_login', false, '', $cert ), 'R1' );

		$this->assertSame( [ false, 'binding_busy' ], $r2, 'the cleanup was refused busy' );
		$this->assertSame( $hash, $this->bound_to( 5 ), 'bound' );
		$this->assertArrayHasKey( '_vip_saml_nid_' . $hash, $GLOBALS['__wp_user_meta'][5], 'with its index row' );
		$this->assertSame( [ $cert ], \WPVIP\SSO\Identity\bound_certs( 5 ), 'and its certificate row' );
		$this->assertSame( 5, $this->claim_owner( $hash ), 'and its claim' );
		$this->assertSame( [], $this->lock_rows() );
	}

	public function test_a_binding_conflict_cleanup_that_finds_the_lock_busy_removes_nothing_and_says_so(): void {
		$this->install_chain();
		$this->user( 5, 'author@corp.example', [ 'author' ] );
		add_user_meta( 5, self::KEY, name_id_hash( 'x', self::EMAIL_FORMAT ) );
		add_user_meta( 5, self::KEY, name_id_hash( 'y', self::EMAIL_FORMAT ) );
		$this->hold_lock( 5 );

		[ , $error, $log ] = $this->sign_in( 'author@corp.example', 'x' );

		$this->assert_refused( $error, $log, 'identity_mismatch', 5, 'binding_busy' );
		$this->assertCount( 2, \WPVIP\SSO\Identity\binding_rows( 5 ), 'the two rows are still there for the next cleanup' );
	}

	public function test_an_approved_sign_in_that_finds_the_lock_busy_leaves_the_approval_in_place(): void {
		$this->install_chain();
		$this->administrator();
		$this->approve_raw( 3, time() + 600 );
		$token = $this->hold_lock( 3 );

		[ , $error, $log ] = $this->sign_in( self::ADMIN, 'opaque-admin', self::PERSISTENT );

		$this->assert_refused( $error, $log, 'identity_mismatch', 3, 'binding_busy' );
		$this->assertNull( $this->bound_to( 3 ) );
		$this->assertGreaterThan( time(), pending_approval( 3 ), 'the approval was not used up' );

		unlock_account( 3, $token );
		[ , $error, $log ] = $this->sign_in( self::ADMIN, 'opaque-admin', self::PERSISTENT );
		$this->assert_passed( $error, $log );
		$this->assertSame( name_id_hash( 'opaque-admin', self::PERSISTENT ), $this->bound_to( 3 ) );
		$this->assertSame( 0, pending_approval( 3 ), 'and now it is' );
	}

	public function test_an_account_with_no_approval_row_takes_no_lock_in_the_approval_branch(): void {
		$this->install_chain();
		$this->administrator();
		$this->bind_raw( 3, 'opaque-admin' );
		$GLOBALS['__wp_user_meta'][3]['_vip_saml_bind_next'] = 'soon';
		$GLOBALS['wpdb']->queries = [];

		[ , $error, $log ] = $this->sign_in( self::ADMIN, 'opaque-admin' );

		$this->assert_passed( $error, $log );
		$this->assertSame( [], $GLOBALS['wpdb']->queries );
	}

	public function test_a_lock_the_store_cannot_decide_fails_closed_for_a_write_and_a_cleanup(): void {
		$this->user( 5, 'author@corp.example', [ 'author' ] );
		$this->bind_raw( 5, 'opaque-down' );
		$this->store_down();

		$this->assertFalse( clear_binding( 5 ) );
		$this->assertSame( 'store_unavailable', last_write_failure() );
		$this->assertCount( 1, \WPVIP\SSO\Identity\binding_rows( 5 ), 'nothing was removed' );
		$this->assertFalse( write_binding( 5, name_id_hash( 'other', self::EMAIL_FORMAT ), 'operator', true ) );
		$this->assertSame( 'store_unavailable', last_write_failure() );
	}
}
