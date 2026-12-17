<?php
/**
 * Lane B: the account-binding commands (`wp vip-sso bind`,
 * `unbind`, `bindings`) and the `identity_binding` row of `wp vip-sso status`
 * (src/class-cli.php).
 *
 * The commands run through tests/shims/wp-cli-recorder.php, which records what
 * WP-CLI would have printed. Binding and sign-in behavior itself is lane A's
 * (tests/IdentityBindingTest.php); here a bound or approved account is carried
 * into a sign-in only to prove the CLI wrote what the sign-in reads. Every
 * NameID, address and login below is a literal string.
 */

use PHPUnit\Framework\TestCase;

use WPVIP\SSO\Store;

use function WPVIP\SSO\Identity\binding_rows;
use function WPVIP\SSO\Identity\enforce_binding;
use function WPVIP\SSO\Identity\pending_approval;
use function WPVIP\SSO\Identity\reset_request_state;
use function WPVIP\SSO\Identity\stored_binding;
use function WPVIP\SSO\Identity\write_binding;
use function WPVIP\SSO\Store\claim_name_id;
use function WPVIP\SSO\Store\name_id_owner;
use function WPVIP\SSO\Security\name_id_hash;

require_once __DIR__ . '/shims/wp-cli-recorder.php';
require_once dirname( __DIR__ ) . '/src/class-cli.php';

/** The CLI with standard input supplied by the test. */
class IdentityCliTestCommand extends \WPVIP\SSO\CLI {

	/** @var string What `--name-id=-` reads. */
	public $stdin = '';

	/** @var bool Whether standard input is a terminal. */
	public $tty = true;

	protected function stdin_is_tty() {
		return $this->tty;
	}

	protected function stdin_stream() {
		$stream = fopen( 'php://memory', 'r+' );
		fwrite( $stream, $this->stdin );
		rewind( $stream );

		return $stream;
	}
}

class IdentityCliTest extends TestCase {

	private const NAME         = 'VIP_SAML_IDENTITY_BINDING';
	private const ALIAS        = 'WPVIP_SSO_IDENTITY_BINDING';
	private const FORMAT_ENV   = 'VIP_SAML_NAMEID_FORMAT';
	private const EMAIL_FORMAT = 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress';
	private const PERSISTENT   = 'urn:oasis:names:tc:SAML:2.0:nameid-format:persistent';
	private const TRANSIENT    = 'urn:oasis:names:tc:SAML:2.0:nameid-format:transient';
	private const KEY          = '_vip_saml_name_id_hash';
	private const APPROVAL     = '_vip_saml_bind_next';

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
		foreach ( [ self::NAME, self::ALIAS, self::FORMAT_ENV ] as $name ) {
			putenv( $name );
			unset( $_ENV[ $name ] );
		}

		unset( $GLOBALS['__meta_race'], $GLOBALS['__after_add_user_meta'], $GLOBALS['__wp_cli_confirm_answer'] );
		$GLOBALS['__vip_env']             = [];
		$GLOBALS['__wp_filters']          = [];
		$GLOBALS['__wp_current_blog']     = 1;
		$GLOBALS['__wp_users']            = [];
		$GLOBALS['__wp_user_meta']        = [];
		$GLOBALS['__wp_super_admins']     = [];
		$GLOBALS['__wp_is_multisite']     = false;
		$GLOBALS['__wp_write_calls']      = [];
		$GLOBALS['__wp_meta_value_scans'] = 0;
		$GLOBALS['__wp_user_queries']     = [];
		$GLOBALS['__wp_meta_cache_calls'] = [];
		$GLOBALS['__wp_roles']            = self::$default_roles ?: $GLOBALS['__wp_roles'];
		$GLOBALS['__saml_instance']       = false;
		$GLOBALS['__wp_cli_output']       = [];
		reset_request_state();
	}

	/** An account the harness can find by email, ID and login. */
	private function user( int $id, string $email, array $roles = [], string $login = '' ): WP_User {
		$user                            = new WP_User( $id, $email );
		$user->roles                     = $roles;
		// The capabilities row WordPress keeps for these roles: the census reads it (0.14.0).
		if ( $roles ) {
			$GLOBALS['__wp_user_meta'][ $id ][ \WPVIP\SSO\Store\capabilities_key( get_current_blog_id() ) ] = array_fill_keys( $roles, true );
		}
		$user->user_login                = '' === $login ? 'login' . $id : $login;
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
	 * Run a command; return what it printed, what it logged, and whether it ended in error().
	 *
	 * @return array{out: array, log: string, error: string|null, text: string}
	 */
	private function run_command( callable $command ): array {
		$GLOBALS['__wp_cli_output'] = [];
		$error                      = null;
		$log                        = (string) tempnam( sys_get_temp_dir(), 'vipsso' );
		$previous                   = ini_set( 'error_log', $log );

		try {
			$command();
		} catch ( WP_CLI_Recorder_Exit $e ) {
			$error = $e->getMessage();
		} finally {
			ini_set( 'error_log', (string) $previous );
		}

		$logged = (string) file_get_contents( $log );
		unlink( $log );

		return [
			'out'   => $GLOBALS['__wp_cli_output'],
			'log'   => $logged,
			'error' => $error,
			'text'  => (string) json_encode( $GLOBALS['__wp_cli_output'] ),
		];
	}

	private function bind( array $args, array $assoc = [], string $stdin = '' ): array {
		$cli        = new IdentityCliTestCommand();
		$cli->stdin = $stdin;

		return $this->run_command( fn() => $cli->bind( $args, $assoc ) );
	}

	private function unbind( array $args, array $assoc = [] ): array {
		return $this->run_command( fn() => ( new IdentityCliTestCommand() )->unbind( $args, $assoc ) );
	}

	private function bindings( array $assoc = [] ): array {
		return $this->run_command( fn() => ( new IdentityCliTestCommand() )->bindings( [], $assoc ) );
	}

	private function status_rows(): array {
		$run = $this->run_command( fn() => ( new IdentityCliTestCommand() )->status() );

		return array_column( $run['out'][0][2] ?? [], 'value', 'key' );
	}

	/** The audit events a run logged, in order. */
	private static function events( array $run ): array {
		$events = [];

		foreach ( explode( "\n", $run['log'] ) as $line ) {
			$at = strpos( $line, 'vip-sso audit ' );

			if ( false !== $at ) {
				$events[] = json_decode( substr( $line, $at + strlen( 'vip-sso audit ' ) ), true );
			}
		}

		return $events;
	}

	private static function event_names( array $run ): array {
		return array_column( self::events( $run ), 'event' );
	}

	/** The table or list a command handed to format_items(). */
	private static function items( array $run ): array {
		foreach ( $run['out'] as $entry ) {
			if ( 'items' === $entry[0] ) {
				return $entry[2];
			}
		}

		return [];
	}

	private static function last( array $run, string $type ): string {
		$found = '';

		foreach ( $run['out'] as $entry ) {
			if ( $type === $entry[0] ) {
				$found = (string) $entry[1];
			}
		}

		return $found;
	}

	/** A sign-in as lane A's check sees it: the NameID asserted, the account matched by email. */
	private function sign_in( string $email, string $value, ?string $format = self::EMAIL_FORMAT ): void {
		reset_request_state();
		$this->asserting( $value, $format );
		enforce_binding( null, $email, [], $value );
	}

	private function assert_refused( callable $fn ): void {
		try {
			$fn();
			$this->fail( 'the sign-in was not refused' );
		} catch ( RuntimeException $e ) {
			$this->assertSame( 400, $e->getCode() );
		}
	}

	private function admin( int $id = 12, string $email = 'boss@corp.example' ): WP_User {
		return $this->user( $id, $email, [ 'administrator' ] );
	}

	// --- bind: argument validation ----------------------------------------------

	public function test_bind_needs_exactly_one_user(): void {
		$this->admin();

		foreach ( [ [], [ '12', '13' ] ] as $args ) {
			$run = $this->bind( $args, [ 'next-sign-in' => true ] );

			$this->assertNotNull( $run['error'] );
			$this->assertStringContainsString( 'exactly one user', $run['error'] );
		}
	}

	public function test_bind_needs_exactly_one_of_name_id_and_next_sign_in(): void {
		$this->admin();

		$neither = $this->bind( [ '12' ] );
		$both    = $this->bind( [ '12' ], [ 'name-id' => 'x', 'next-sign-in' => true ] );

		$this->assertStringContainsString( 'exactly one of --name-id', (string) $neither['error'] );
		$this->assertStringContainsString( 'exactly one of --name-id', (string) $both['error'] );
		$this->assertSame( [], $this->writes_of( $neither, $both ), 'nothing was written' );
	}

	public function test_window_is_validated_and_belongs_to_next_sign_in(): void {
		$this->admin();

		$with_name_id = $this->bind( [ '12' ], [ 'name-id' => 'x', 'window' => '5' ] );
		$this->assertStringContainsString( '--window applies only with --next-sign-in', (string) $with_name_id['error'] );

		foreach ( [ '0', '1441', '-5', 'abc', '1.5', '', '15 ' ] as $bad ) {
			$run = $this->bind( [ '12' ], [ 'next-sign-in' => true, 'window' => $bad ] );

			$this->assertStringContainsString( 'Invalid --window', (string) $run['error'], 'window ' . var_export( $bad, true ) );
			$this->assertSame( 0, pending_approval( 12 ) );
		}

		foreach ( [ '1', '1440' ] as $ok ) {
			$run = $this->bind( [ '12' ], [ 'next-sign-in' => true, 'window' => $ok ] );

			$this->assertNull( $run['error'], 'window ' . $ok );
		}
	}

	public function test_format_belongs_to_name_id(): void {
		$this->admin();

		$run = $this->bind( [ '12' ], [ 'next-sign-in' => true, 'format' => self::PERSISTENT ] );

		$this->assertStringContainsString( '--format applies only with --name-id', (string) $run['error'] );
	}

	public function test_bad_formats_are_refused(): void {
		$this->admin();

		foreach ( [ '', 'not a uri', '123:abc', '://x', "urn:x\x00y", 'urn:' . str_repeat( 'a', 1100 ) ] as $format ) {
			$run = $this->bind( [ '12' ], [ 'name-id' => 'someone', 'format' => $format ] );

			$this->assertStringContainsString( 'Invalid --format', (string) $run['error'], var_export( substr( $format, 0, 20 ), true ) );
		}

		$this->assertSame( 'none', stored_binding( 12 )['state'] );
	}

	public function test_a_transient_format_cannot_be_bound(): void {
		$this->admin();

		foreach ( [ self::TRANSIENT, strtoupper( self::TRANSIENT ) ] as $format ) {
			$run = $this->bind( [ '12' ], [ 'name-id' => 'someone', 'format' => $format ] );

			$this->assertStringContainsString( 'transient NameID format cannot be bound', (string) $run['error'] );
		}

		$this->assertSame( 'none', stored_binding( 12 )['state'] );
	}

	public function test_a_transient_default_format_from_the_setting_cannot_be_bound(): void {
		$this->admin();
		putenv( self::FORMAT_ENV . '=' . self::TRANSIENT );

		$run = $this->bind( [ '12' ], [ 'name-id' => 'someone' ] );

		$this->assertStringContainsString( 'transient NameID format cannot be bound', (string) $run['error'] );
	}

	public function test_name_id_values_are_validated(): void {
		$this->admin();

		$bad = [
			'empty'          => '',
			'no value'       => true,
			'oversize'       => str_repeat( 'a', 1025 ),
			'newline'        => "a\nb",
			'tab'            => "a\tb",
			'escape'         => "a\x1Bb",
			'nul'            => "a\x00b",
			'delete'         => "a\x7Fb",
			'invalid utf-8'  => "a\xC3\x28b",
		];

		foreach ( $bad as $label => $value ) {
			$run = $this->bind( [ '12' ], [ 'name-id' => $value ] );

			$this->assertStringContainsString( 'Invalid --name-id', (string) $run['error'], $label );
		}

		$this->assertSame( 'none', stored_binding( 12 )['state'] );

		foreach ( [ 'exactly 1 byte' => 'a', 'exactly 1024 bytes' => str_repeat( 'a', 1024 ), 'unicode' => "u\xC3\xA9", 'padded' => ' padded ' ] as $label => $value ) {
			$this->reset_binding( 12 );
			$run = $this->bind( [ '12' ], [ 'name-id' => $value ] );

			$this->assertNull( $run['error'], $label );
		}
	}

	public function test_an_unknown_user_is_refused_without_echoing_the_argument(): void {
		$run = $this->bind( [ 'nobody@corp.example' ], [ 'next-sign-in' => true ] );

		$this->assertStringContainsString( 'No user matches', (string) $run['error'] );
		$this->assertStringNotContainsString( 'nobody', $run['text'] );
	}

	public function test_a_vip_support_account_is_not_bound(): void {
		$this->admin();
		update_user_meta( 12, '_vip_support_user', '1' );

		foreach ( [ [ 'next-sign-in' => true ], [ 'name-id' => 'someone' ] ] as $assoc ) {
			$run = $this->bind( [ '12' ], $assoc );

			$this->assertStringContainsString( 'VIP Support account', (string) $run['error'] );
		}

		$this->assertSame( 'none', stored_binding( 12 )['state'] );
		$this->assertSame( 0, pending_approval( 12 ) );
	}

	public function test_bind_name_id_refuses_an_identity_another_account_holds(): void {
		$this->admin();
		$this->user( 13, 'other@corp.example', [ 'editor' ] );
		write_binding( 13, name_id_hash( 'shared', self::EMAIL_FORMAT ), 'operator' );

		$run = $this->bind( [ '12' ], [ 'name-id' => 'shared' ] );

		$this->assertStringContainsString( 'User 13 is already bound to that NameID', (string) $run['error'] );
		$this->assertSame( 'none', stored_binding( 12 )['state'] );
		$this->assertSame( 'bound', stored_binding( 13 )['state'] );
	}

	public function test_bind_name_id_reports_a_claim_another_account_holds_before_it_has_written_its_binding(): void {
		$this->admin();
		$hash = name_id_hash( 'racing', self::EMAIL_FORMAT );
		$this->assertSame( 'claimed', claim_name_id( '', $hash, 13 ) );

		$run = $this->bind( [ '12' ], [ 'name-id' => 'racing' ] );

		// The message names the account the claim table says holds the NameID, and the remedy.
		$this->assertStringContainsString( 'User 13 holds the claim on that NameID and format', (string) $run['error'] );
		$this->assertStringContainsString( 'run wp vip-sso unbind 13 to free the NameID at once', (string) $run['error'] );
		$this->assertSame( 'none', stored_binding( 12 )['state'] );
		$this->assertSame( 13, name_id_owner( '', $hash )['user_id'] );
	}

	public function test_bind_name_id_says_when_the_claim_table_is_not_available(): void {
		$this->admin();
		$GLOBALS['wpdb']->fault = 'false';

		$run = $this->bind( [ '12' ], [ 'name-id' => 'anyone' ] );

		$this->assertStringContainsString( 'table that makes bindings unique is not available', (string) $run['error'] );
		$this->assertSame( 'none', stored_binding( 12 )['state'] );
	}

	public function test_bind_name_id_says_busy_retry_and_writes_nothing_while_the_account_lock_is_held(): void {
		$this->admin();
		$lock = Store\lock_account( 12 );

		$run = $this->bind( [ '12' ], [ 'name-id' => 'anyone' ] );

		$this->assertStringContainsString( 'Busy, retry', (string) $run['error'] );
		$this->assertStringContainsString( 'Nothing was written', (string) $run['error'] );
		$this->assertSame( 'none', stored_binding( 12 )['state'] );
		$this->assertSame( [], $GLOBALS['wpdb']->name_id, 'no claim was taken' );
		$this->assertSame( [], self::event_names( $run ), 'and no audit line written' );
		$this->assertCount( 1, $GLOBALS['wpdb']->replay_rows( Store\KIND_BINDING_LOCK ), "the holder's lock is untouched" );

		Store\unlock_account( 12, $lock['token'] );
		$run = $this->bind( [ '12' ], [ 'name-id' => 'anyone' ] );
		$this->assertNull( $run['error'], 'run again once the lock is free' );
		$this->assertSame( 'bound', stored_binding( 12 )['state'] );
	}

	public function test_unbind_reports_busy_accounts_removes_nothing_for_them_and_ends_in_error(): void {
		$this->user( 12, 'a@corp.example', [ 'administrator' ] );
		$this->user( 13, 'b@corp.example', [ 'administrator' ] );
		write_binding( 12, name_id_hash( 'a', self::EMAIL_FORMAT ), 'operator' );
		write_binding( 13, name_id_hash( 'b', self::EMAIL_FORMAT ), 'operator' );
		$lock = Store\lock_account( 12 );

		$run = $this->unbind( [ '12', '13' ], [ 'yes' => true ] );

		$this->assertSame( 'bound', stored_binding( 12 )['state'], 'the busy account keeps its binding' );
		$this->assertSame( 'none', stored_binding( 13 )['state'], 'the free one is unbound' );
		$this->assertSame( [ 'identity_unbound' ], self::event_names( $run ), 'one audit line, for the account that changed' );
		$this->assertStringContainsString( '1 not changed because another request is changing their binding right now (busy, retry): 12', (string) $run['error'] );
		$this->assertStringContainsString( 'Removed the binding of 1 account(s)', (string) $run['error'] );
		$this->assertNotNull( $run['error'], 'a non-zero exit, so a script notices' );

		Store\unlock_account( 12, $lock['token'] );
		$run = $this->unbind( [ '12' ], [ 'yes' => true ] );
		$this->assertNull( $run['error'] );
		$this->assertSame( 'none', stored_binding( 12 )['state'] );
	}

	public function test_unbind_with_an_account_that_has_nothing_to_remove_is_not_busy(): void {
		$this->user( 12, 'a@corp.example', [ 'administrator' ] );

		$run = $this->unbind( [ '12' ], [ 'yes' => true ] );

		$this->assertNull( $run['error'] );
		$this->assertSame( 'Removed the binding of 0 account(s); 1 had none.', self::last( $run, 'success' ) );
	}

	public function test_a_bound_account_needs_replace(): void {
		$this->admin();
		write_binding( 12, name_id_hash( 'first', self::EMAIL_FORMAT ), 'operator' );
		$before = stored_binding( 12 );

		foreach ( [ [ 'name-id' => 'second' ], [ 'next-sign-in' => true ] ] as $assoc ) {
			$run = $this->bind( [ '12' ], $assoc );

			$this->assertStringContainsString( 'already has a binding. Add --replace', (string) $run['error'] );
		}

		$this->assertSame( $before, stored_binding( 12 ), 'the binding is untouched' );
		$this->assertSame( 0, pending_approval( 12 ), 'no approval was stored' );
	}

	/** Whether a failed run wrote anything, by audit event. */
	private function writes_of( array ...$runs ): array {
		return array_merge( ...array_map( [ self::class, 'event_names' ], $runs ) );
	}

	private function reset_binding( int $id ): void {
		\WPVIP\SSO\Identity\clear_binding( $id );
	}

	// --- bind --name-id ----------------------------------------------------------

	public function test_the_name_id_form_binds_exactly_what_the_sign_in_hashes(): void {
		$this->admin();

		$run = $this->bind( [ '12' ], [ 'name-id' => 'boss@corp.example' ] );

		$this->assertNull( $run['error'] );
		$this->assertSame( [ name_id_hash( 'boss@corp.example', self::EMAIL_FORMAT ) ], binding_rows( 12 ), 'default format is emailAddress' );
		$this->assertSame( 'operator', stored_binding( 12 )['source'] );
		$this->assertSame(
			'Bound user 12. The next sign-in must present this NameID and format exactly, byte for byte.',
			self::last( $run, 'success' )
		);
	}

	public function test_the_default_format_follows_the_nameid_format_setting(): void {
		$this->admin();
		putenv( self::FORMAT_ENV . '=' . self::PERSISTENT );

		$this->bind( [ '12' ], [ 'name-id' => 'id-9001' ] );

		$this->assertSame( [ name_id_hash( 'id-9001', self::PERSISTENT ) ], binding_rows( 12 ) );
	}

	public function test_format_forms_hash_like_the_sign_in(): void {
		$this->admin();

		$this->bind( [ '12' ], [ 'name-id' => 'id-9001', 'format' => self::PERSISTENT ] );
		$this->assertSame( [ name_id_hash( 'id-9001', self::PERSISTENT ) ], binding_rows( 12 ) );

		$this->reset_binding( 12 );
		$this->bind( [ '12' ], [ 'name-id' => 'id-9001', 'format' => 'none' ] );
		$this->assertSame( [ name_id_hash( 'id-9001', '' ) ], binding_rows( 12 ), 'none is an assertion without a Format' );
		$this->assertSame( hash( 'sha256', '|id-9001' ), binding_rows( 12 )[0], 'the hash input starts with a bar' );
	}

	public function test_whitespace_in_the_name_id_is_kept(): void {
		$this->admin();

		$this->bind( [ '12' ], [ 'name-id' => ' padded ' ] );

		$this->assertSame( [ name_id_hash( ' padded ', self::EMAIL_FORMAT ) ], binding_rows( 12 ) );
	}

	public function test_a_name_id_can_come_from_standard_input(): void {
		$this->admin();

		$run = $this->bind( [ '12' ], [ 'name-id' => '-' ], 'from-stdin@corp.example' );

		$this->assertNull( $run['error'] );
		$this->assertSame( [ name_id_hash( 'from-stdin@corp.example', self::EMAIL_FORMAT ) ], binding_rows( 12 ) );
		$this->assertStringNotContainsString( 'from-stdin', $run['text'] );
	}

	public function test_empty_standard_input_is_not_a_name_id(): void {
		$this->admin();

		$run = $this->bind( [ '12' ], [ 'name-id' => '-' ], '' );

		$this->assertStringContainsString( 'Invalid --name-id', (string) $run['error'] );
	}

	public function test_standard_input_drops_one_trailing_line_break_and_nothing_else(): void {
		$this->admin();

		foreach ( [ "id-1\n" => 'id-1', "id-2\r\n" => 'id-2', " id-3 \n" => ' id-3 ' ] as $stdin => $expected ) {
			$this->reset_binding( 12 );
			$run = $this->bind( [ '12' ], [ 'name-id' => '-' ], (string) $stdin );

			$this->assertNull( $run['error'] );
			$this->assertSame( [ name_id_hash( $expected, self::EMAIL_FORMAT ) ], binding_rows( 12 ), var_export( $stdin, true ) );
		}

		$this->reset_binding( 12 );
		$two_lines = $this->bind( [ '12' ], [ 'name-id' => '-' ], "a\nb\n" );

		$this->assertStringContainsString( 'Invalid --name-id', (string) $two_lines['error'], 'a line break inside the value is a control character' );
	}

	public function test_a_bound_account_signs_in_with_that_name_id_and_no_other(): void {
		$this->admin();
		$this->bind( [ '12' ], [ 'name-id' => 'boss@corp.example' ] );

		$this->sign_in( 'boss@corp.example', 'boss@corp.example' );
		$this->assertSame( 'operator', stored_binding( 12 )['source'], 'the right NameID passes and moves nothing' );

		$this->assert_refused( fn() => $this->sign_in( 'boss@corp.example', 'Boss@corp.example' ) );
		$this->assert_refused( fn() => $this->sign_in( 'boss@corp.example', 'boss@corp.example', self::PERSISTENT ) );
		$this->assertSame( [ name_id_hash( 'boss@corp.example', self::EMAIL_FORMAT ) ], binding_rows( 12 ) );
	}

	public function test_replace_swaps_the_binding_and_logs_that_it_did(): void {
		$this->admin();
		write_binding( 12, name_id_hash( 'old-id', self::EMAIL_FORMAT ), 'first_login' );

		$run = $this->bind( [ '12' ], [ 'name-id' => 'new-id', 'replace' => true ] );

		$this->assertNull( $run['error'] );
		$this->assertSame( [ name_id_hash( 'new-id', self::EMAIL_FORMAT ) ], binding_rows( 12 ) );
		$this->assertSame( 'operator', stored_binding( 12 )['source'] );
		$this->assertSame(
			'' === (string) get_user_meta( 12, '_vip_saml_nid_' . name_id_hash( 'old-id', self::EMAIL_FORMAT ), true ),
			true,
			'the old logout index row went with the old binding'
		);

		$events = self::events( $run );

		$this->assertSame( [ 'identity_bound' ], array_column( $events, 'event' ), 'one audit line, written once' );
		$this->assertSame( [ 'event' => 'identity_bound', 'user_id' => 12, 'source' => 'operator', 'replaced' => true ], $events[0] );
	}

	public function test_a_first_bind_logs_not_replaced(): void {
		$this->admin();

		$events = self::events( $this->bind( [ '12' ], [ 'name-id' => 'boss@corp.example' ] ) );

		$this->assertSame( [ [ 'event' => 'identity_bound', 'user_id' => 12, 'source' => 'operator', 'replaced' => false ] ], $events );
	}

	public function test_an_explicit_bind_cancels_a_pending_approval(): void {
		$this->admin();
		$this->bind( [ '12' ], [ 'next-sign-in' => true ] );
		$this->assertGreaterThan( time(), pending_approval( 12 ) );

		$this->bind( [ '12' ], [ 'name-id' => 'boss@corp.example' ] );

		$this->assertSame( 0, pending_approval( 12 ) );
		$this->assertSame( '', (string) get_user_meta( 12, self::APPROVAL, true ), 'the approval row is gone' );
		$this->assert_refused( fn() => $this->sign_in( 'boss@corp.example', 'someone-else' ) );
	}

	public function test_a_lost_write_race_is_reported_not_swallowed(): void {
		$this->admin();
		$rival = name_id_hash( 'rival', self::EMAIL_FORMAT );

		$GLOBALS['__meta_race'] = [ self::KEY, function () use ( $rival ) {
			add_user_meta( 12, self::KEY, $rival, true );
		} ];

		$run = $this->bind( [ '12' ], [ 'name-id' => 'boss@corp.example' ], '' );

		$this->assertStringContainsString( 'could not be written', (string) $run['error'] );
		$this->assertNotContains( 'identity_bound', self::event_names( $run ) );
	}

	public function test_a_user_is_found_by_id_email_or_login(): void {
		$this->user( 12, 'boss@corp.example', [ 'administrator' ], 'theboss' );
		$this->user( 13, 'two@corp.example', [ 'administrator' ], 'second' );
		$this->user( 14, 'three@corp.example', [ 'administrator' ], '15' );

		$this->bind( [ '12' ], [ 'name-id' => 'a' ] );
		$this->bind( [ 'two@corp.example' ], [ 'name-id' => 'b' ] );
		$this->bind( [ 'theboss' ], [ 'name-id' => 'd', 'replace' => true ] );
		$this->bind( [ '15' ], [ 'name-id' => 'e' ] );

		$this->assertSame( [ name_id_hash( 'd', self::EMAIL_FORMAT ) ], binding_rows( 12 ), 'ID, then login (replace)' );
		$this->assertSame( [ name_id_hash( 'b', self::EMAIL_FORMAT ) ], binding_rows( 13 ), 'email' );
		$this->assertSame( [ name_id_hash( 'e', self::EMAIL_FORMAT ) ], binding_rows( 14 ), 'a numeric login that is no ID' );
	}

	public function test_off_mode_warns_that_the_binding_is_not_enforced(): void {
		$this->admin();
		putenv( self::NAME . '=off' );

		$name_id = $this->bind( [ '12' ], [ 'name-id' => 'boss@corp.example' ] );
		$next    = $this->bind( [ '12' ], [ 'next-sign-in' => true, 'replace' => true ] );

		foreach ( [ $name_id, $next ] as $run ) {
			$this->assertNull( $run['error'], 'a warning, not a refusal' );
			$this->assertStringContainsString( 'binding is stored but not enforced', self::last( $run, 'warning' ) );
		}

		$this->assertSame( 'operator', stored_binding( 12 )['source'], 'and it was stored' );
		$this->assertNotContains( 'identity_binding_relaxed', self::event_names( $name_id ), 'reading the mode writes no audit line' );
	}

	public function test_strict_mode_does_not_warn(): void {
		$this->admin();

		$run = $this->bind( [ '12' ], [ 'name-id' => 'boss@corp.example' ] );

		$this->assertSame( '', self::last( $run, 'warning' ) );
	}

	// --- bind --next-sign-in -----------------------------------------------------

	public function test_next_sign_in_approves_for_the_default_window(): void {
		$this->admin();

		$before = time();
		$run    = $this->bind( [ '12' ], [ 'next-sign-in' => true ] );
		$after  = time();

		$this->assertNull( $run['error'] );
		$expires = pending_approval( 12 );
		$this->assertGreaterThanOrEqual( $before + 15 * 60, $expires );
		$this->assertLessThanOrEqual( $after + 15 * 60, $expires );

		$this->assertSame(
			sprintf(
				'Approved the next sign-in for user 12 until %s. Ask the person to sign in now; anyone whose assertion matches this account can use the approval.',
				gmdate( 'Y-m-d\TH:i:s\Z', $expires )
			),
			self::last( $run, 'success' )
		);
		$this->assertSame( 'none', stored_binding( 12 )['state'], 'nothing is bound until the person signs in' );
	}

	public function test_next_sign_in_honors_the_window_and_logs_one_line(): void {
		$this->admin();

		$run = $this->bind( [ '12' ], [ 'next-sign-in' => true, 'window' => '90' ] );

		$this->assertGreaterThanOrEqual( time() + 89 * 60, pending_approval( 12 ) );
		$this->assertLessThanOrEqual( time() + 91 * 60, pending_approval( 12 ) );

		$events = self::events( $run );

		$this->assertSame( [ 'identity_bind_approved' ], array_column( $events, 'event' ), 'approve_next_sign_in() logs it; the CLI does not log it again' );
		$this->assertSame( 12, $events[0]['user_id'] );
		$this->assertSame( 90, $events[0]['window_minutes'] );
	}

	public function test_a_matching_sign_in_inside_the_window_binds_and_signs_in(): void {
		$this->admin();
		$this->bind( [ '12' ], [ 'next-sign-in' => true ] );

		$this->sign_in( 'boss@corp.example', 'whatever-arrives' );

		$this->assertSame( [ name_id_hash( 'whatever-arrives', self::EMAIL_FORMAT ) ], binding_rows( 12 ) );
		$this->assertSame( 'approved', stored_binding( 12 )['source'] );
		$this->assertSame( 0, pending_approval( 12 ), 'the approval is used up' );
	}

	public function test_a_sign_in_after_the_window_is_refused_as_unbound(): void {
		$this->admin();
		$this->bind( [ '12' ], [ 'next-sign-in' => true, 'window' => '1' ] );
		update_user_meta( 12, self::APPROVAL, time() - 1 );

		$this->assert_refused( fn() => $this->sign_in( 'boss@corp.example', 'late' ) );
		$this->assertSame( 'none', stored_binding( 12 )['state'] );
	}

	public function test_replace_with_next_sign_in_rebinds_at_the_next_sign_in(): void {
		$this->admin();
		write_binding( 12, name_id_hash( 'old-id', self::EMAIL_FORMAT ), 'first_login' );

		$run = $this->bind( [ '12' ], [ 'next-sign-in' => true, 'replace' => true ] );

		$this->assertNull( $run['error'] );
		$this->sign_in( 'boss@corp.example', 'new-id' );
		$this->assertSame( [ name_id_hash( 'new-id', self::EMAIL_FORMAT ) ], binding_rows( 12 ) );
	}

	// --- unbind ------------------------------------------------------------------

	public function test_unbind_removes_the_binding_the_index_row_and_the_approval(): void {
		$this->admin();
		write_binding( 12, name_id_hash( 'boss@corp.example', self::EMAIL_FORMAT ), 'operator' );
		update_user_meta( 12, self::APPROVAL, time() + 600 );
		$hash = name_id_hash( 'boss@corp.example', self::EMAIL_FORMAT );

		$run = $this->unbind( [ '12' ], [ 'yes' => true ] );

		$this->assertNull( $run['error'] );
		$this->assertSame( [], binding_rows( 12 ) );
		$this->assertSame( '', (string) get_user_meta( 12, '_vip_saml_nid_' . $hash, true ) );
		$this->assertSame( 0, pending_approval( 12 ) );
		$this->assertSame( '', (string) get_user_meta( 12, self::APPROVAL, true ) );
		$this->assertSame( 'Removed the binding of 1 account(s); 0 had none.', self::last( $run, 'success' ) );
	}

	public function test_unbind_logs_identity_unbound_once_per_account_that_had_a_binding(): void {
		$this->user( 12, 'a@corp.example', [ 'administrator' ] );
		$this->user( 13, 'b@corp.example', [ 'administrator' ] );
		$this->user( 14, 'c@corp.example', [ 'administrator' ] );
		write_binding( 12, name_id_hash( 'a', self::EMAIL_FORMAT ), 'operator' );
		write_binding( 14, name_id_hash( 'c', self::EMAIL_FORMAT ), 'first_login' );

		$run = $this->unbind( [ '12', '13', '14', '12', 'a@corp.example' ], [ 'yes' => true ] );

		$this->assertSame(
			[
				[ 'event' => 'identity_unbound', 'user_id' => 12, 'source' => 'operator' ],
				[ 'event' => 'identity_unbound', 'user_id' => 14, 'source' => 'operator' ],
			],
			self::events( $run ),
			'duplicates collapse; the account with nothing to remove writes nothing'
		);
		$this->assertSame( 'Removed the binding of 2 account(s); 1 had none.', self::last( $run, 'success' ) );
	}

	public function test_unbind_removes_an_approval_on_an_unbound_account(): void {
		$this->admin();
		$this->bind( [ '12' ], [ 'next-sign-in' => true ] );

		$run = $this->unbind( [ '12' ], [ 'yes' => true ] );

		$this->assertSame( 0, pending_approval( 12 ) );
		$this->assertSame( [ 'identity_unbound' ], self::event_names( $run ) );
	}

	public function test_unbind_asks_unless_yes_and_a_no_changes_nothing(): void {
		$this->admin();
		write_binding( 12, name_id_hash( 'x', self::EMAIL_FORMAT ), 'operator' );

		$asked = $this->unbind( [ '12' ], [ 'yes' => true ] );
		$this->assertContains( [ 'confirm', 'Remove the SSO binding of 1 account(s)?', 'skipped' ], $asked['out'] );

		write_binding( 12, name_id_hash( 'x', self::EMAIL_FORMAT ), 'operator' );
		$GLOBALS['__wp_cli_confirm_answer'] = false;

		$declined = $this->unbind( [ '12' ] );

		$this->assertContains( [ 'confirm', 'Remove the SSO binding of 1 account(s)?', 'asked' ], $declined['out'] );
		$this->assertSame( 'declined', $declined['error'] );
		$this->assertCount( 1, binding_rows( 12 ), 'a no leaves the binding' );
		$this->assertSame( [], self::event_names( $declined ) );
	}

	public function test_unbind_without_yes_and_without_a_terminal_refuses_and_changes_nothing(): void {
		$this->admin();
		write_binding( 12, name_id_hash( 'x', self::EMAIL_FORMAT ), 'operator' );

		$cli      = new IdentityCliTestCommand();
		$cli->tty = false;
		$run      = $this->run_command( fn() => $cli->unbind( [ '12' ], [] ) );

		$this->assertStringContainsString( 'no terminal', (string) $run['error'] );
		$this->assertStringContainsString( '--yes', (string) $run['error'] );
		$this->assertNotContains( [ 'confirm', 'Remove the SSO binding of 1 account(s)?', 'asked' ], $run['out'] );
		$this->assertCount( 1, binding_rows( 12 ), 'a refusal leaves the binding' );
		$this->assertSame( [], self::event_names( $run ) );

		$yes      = $this->run_command( fn() => $cli->unbind( [ '12' ], [ 'yes' => true ] ) );
		$this->assertNull( $yes['error'], '--yes still works without a terminal' );
		$this->assertSame( [], binding_rows( 12 ) );
	}

	public function test_unbind_with_an_unknown_argument_changes_nothing(): void {
		$this->admin();
		write_binding( 12, name_id_hash( 'x', self::EMAIL_FORMAT ), 'operator' );

		$run = $this->unbind( [ '12', '9999', 'ghost@corp.example' ], [ 'yes' => true ] );

		$this->assertSame( '2 argument(s) did not match a user. Nothing was changed.', $run['error'] );
		$this->assertCount( 1, binding_rows( 12 ) );
		$this->assertStringNotContainsString( 'ghost', $run['text'] );
		$this->assertSame( [], self::event_names( $run ) );
	}

	public function test_unbind_needs_a_user(): void {
		$run = $this->unbind( [], [ 'yes' => true ] );

		$this->assertSame( 'Give at least one user.', $run['error'] );
	}

	public function test_unbound_administrator_follows_the_unbound_rules_at_the_next_sign_in(): void {
		$this->admin();
		$this->bind( [ '12' ], [ 'name-id' => 'boss@corp.example' ] );
		$this->sign_in( 'boss@corp.example', 'boss@corp.example' );

		$this->unbind( [ '12' ], [ 'yes' => true ] );

		$this->assert_refused( fn() => $this->sign_in( 'boss@corp.example', 'boss@corp.example' ) );
	}

	public function test_unbind_works_on_a_vip_support_account(): void {
		$this->admin();
		update_user_meta( 12, '_vip_support_user', '1' );
		add_user_meta( 12, self::KEY, name_id_hash( 'x', self::EMAIL_FORMAT ), true );

		$run = $this->unbind( [ '12' ], [ 'yes' => true ] );

		$this->assertNull( $run['error'], 'removing is always allowed' );
		$this->assertSame( [], binding_rows( 12 ) );
	}

	public function test_a_migration_one_liner_unbinds_many(): void {
		for ( $id = 20; $id < 25; $id++ ) {
			$this->user( $id, "p{$id}@corp.example", [ 'editor' ] );
			write_binding( $id, name_id_hash( "p{$id}", self::EMAIL_FORMAT ), 'first_login' );
		}

		$run = $this->unbind( [ '20', '21', '22', '23', '24' ], [ 'yes' => true ] );

		$this->assertSame( 'Removed the binding of 5 account(s); 0 had none.', self::last( $run, 'success' ) );
		$this->assertCount( 5, self::events( $run ) );
	}

	// --- bindings ----------------------------------------------------------------

	/** Five administrator-level accounts in each state, one editor that must never list. */
	private function populate(): void {
		$this->user( 10, 'unbound@corp.example', [ 'administrator' ] );
		$this->user( 11, 'bound@corp.example', [ 'administrator' ] );
		$this->user( 12, 'legacy@corp.example', [ 'administrator', 'editor' ] );
		$this->user( 13, 'pending@corp.example', [ 'administrator' ] );
		$this->user( 14, 'replacing@corp.example', [ 'administrator' ] );
		$this->user( 15, 'editor@corp.example', [ 'editor' ] );
		$this->user( 16, 'unbound2@corp.example', [ 'administrator' ] );

		write_binding( 11, name_id_hash( 'bound', self::EMAIL_FORMAT ), 'operator' );
		add_user_meta( 12, self::KEY, name_id_hash( 'legacy', self::EMAIL_FORMAT ), true );
		update_user_meta( 12, '_vip_saml_nid_' . name_id_hash( 'legacy', self::EMAIL_FORMAT ), '1' );
		update_user_meta( 13, self::APPROVAL, time() + 600 );
		write_binding( 14, name_id_hash( 'replacing', self::EMAIL_FORMAT ), 'created' );
		update_user_meta( 14, self::APPROVAL, time() + 600 );
		write_binding( 15, name_id_hash( 'editor', self::EMAIL_FORMAT ), 'first_login' );
	}

	private static function ids_of( array $run ): array {
		return array_map( 'intval', array_column( self::items( $run ), 'ID' ) );
	}

	public function test_bindings_lists_unbound_administrators_by_default(): void {
		$this->populate();

		$run = $this->bindings();

		$this->assertNull( $run['error'] );
		$this->assertSame( [ 10, 16 ], self::ids_of( $run ) );
		$this->assertSame( [ 'ID', 'roles', 'status', 'source', 'bound_at', 'pending_until', 'idp', 'entity_id', 'cert' ], $run['out'][0][3] );
		$this->assertSame( 'table', $run['out'][0][1] );
	}

	public function test_bindings_filters_by_status(): void {
		$this->populate();

		$this->assertSame( [ 10, 16 ], self::ids_of( $this->bindings( [ 'status' => 'unbound' ] ) ) );
		$this->assertSame( [ 11, 14 ], self::ids_of( $this->bindings( [ 'status' => 'bound' ] ) ) );
		$this->assertSame( [ 12 ], self::ids_of( $this->bindings( [ 'status' => 'legacy' ] ) ) );
		$this->assertSame( [ 13, 14 ], self::ids_of( $this->bindings( [ 'status' => 'pending' ] ) ), 'pending lists an approval waiting to replace a binding too' );
		$this->assertSame( [ 10, 11, 12, 13, 14, 16 ], self::ids_of( $this->bindings( [ 'status' => 'all' ] ) ), 'administrator-level only: the editor is never listed' );
	}

	public function test_bindings_entity_id_column_is_redacted_and_terminal_safe(): void {
		$this->populate();
		update_user_meta( 11, '_vip_saml_name_id_idp', "https://user:secret@idp.corp.example/realm\x1b[31m\u{202E}evil" );

		$rows = array_column( self::items( $this->bindings( [ 'status' => 'all' ] ) ), null, 'ID' );
		$idp  = $rows[11]['entity_id'];

		$this->assertStringNotContainsString( 'secret', $idp, 'userinfo is redacted' );
		$this->assertStringNotContainsString( "\x1b", $idp, 'no terminal escape reaches the table' );
		$this->assertStringNotContainsString( "\u{202E}", $idp, 'no bidi override reaches the table' );
		$this->assertSame( \WPVIP\SSO\Preflight\terminal_safe( $idp ), $idp, 'already safe: the same step bind uses' );
		$this->assertSame( '-', $rows[10]['entity_id'] );
		$this->assertSame( '-', $rows[10]['idp'] );
		$this->assertStringNotContainsString( 'secret', $rows[11]['idp'], 'the idp column is a key, never the entity ID' );
	}

	public function test_bindings_rows_carry_status_source_and_dates_only(): void {
		$this->populate();

		$rows = array_column( self::items( $this->bindings( [ 'status' => 'all' ] ) ), null, 'ID' );

		$this->assertSame( 'unbound', $rows[10]['status'] );
		$this->assertSame( '-', $rows[10]['source'] );
		$this->assertSame( '-', $rows[10]['bound_at'] );
		$this->assertSame( '-', $rows[10]['pending_until'] );

		$this->assertSame( 'bound', $rows[11]['status'] );
		$this->assertSame( 'operator', $rows[11]['source'] );
		$this->assertMatchesRegularExpression( '/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/', $rows[11]['bound_at'] );

		$this->assertSame( 'legacy', $rows[12]['status'] );
		$this->assertSame( 'legacy', $rows[12]['source'] );
		$this->assertSame( '-', $rows[12]['bound_at'], 'a legacy binding has no date' );
		$this->assertSame( 'administrator, editor', $rows[12]['roles'] );

		$this->assertSame( 'pending', $rows[13]['status'] );
		$this->assertMatchesRegularExpression( '/^\d{4}-/', $rows[13]['pending_until'] );

		$this->assertSame( 'bound', $rows[14]['status'], 'a bound account with an approval waiting stays bound' );
		$this->assertSame( 'created', $rows[14]['source'] );
		$this->assertMatchesRegularExpression( '/^\d{4}-/', $rows[14]['pending_until'] );
	}

	public function test_an_expired_approval_is_unbound_again(): void {
		$this->user( 10, 'a@corp.example', [ 'administrator' ] );
		update_user_meta( 10, self::APPROVAL, time() - 5 );

		$this->assertSame( [ 10 ], self::ids_of( $this->bindings() ) );
		$this->assertSame( [], self::ids_of( $this->bindings( [ 'status' => 'pending' ] ) ) );
	}

	public function test_a_duplicate_row_conflict_lists_as_unbound(): void {
		$this->user( 10, 'a@corp.example', [ 'administrator' ] );
		add_user_meta( 10, self::KEY, name_id_hash( 'one', self::EMAIL_FORMAT ) );
		add_user_meta( 10, self::KEY, name_id_hash( 'two', self::EMAIL_FORMAT ) );

		$this->assertSame( [ 10 ], self::ids_of( $this->bindings() ) );
	}

	public function test_bindings_limit_caps_the_rows_and_the_summary_gives_the_true_total(): void {
		for ( $id = 100; $id < 110; $id++ ) {
			$this->user( $id, "a{$id}@corp.example", [ 'administrator' ] );
		}

		$run = $this->bindings( [ 'limit' => '3' ] );

		$this->assertSame( [ 100, 101, 102 ], self::ids_of( $run ) );
		$this->assertSame( '10 account(s) match; showing 3. 10 administrator-level account(s) in all.', self::last( $run, 'log' ) );
	}

	public function test_bindings_validates_status_format_and_limit(): void {
		foreach ( [
			[ 'status' => 'everything' ],
			[ 'status' => '' ],
			[ 'format' => 'yaml' ],
			[ 'limit' => '0' ],
			[ 'limit' => '1001' ],
			[ 'limit' => '-1' ],
			[ 'limit' => 'many' ],
		] as $assoc ) {
			$run = $this->bindings( $assoc );

			$this->assertStringContainsString( 'Invalid --', (string) $run['error'], json_encode( $assoc ) );
		}

		$this->assertNull( $this->bindings( [ 'limit' => '1000' ] )['error'] );
		$this->assertNull( $this->bindings( [ 'limit' => '1' ] )['error'] );
	}

	public function test_bindings_formats(): void {
		$this->populate();

		$count = $this->bindings( [ 'format' => 'count' ] );
		$this->assertSame( '2', self::last( $count, 'line' ) );
		$this->assertSame( [], self::items( $count ), 'count prints the number only' );

		$all = $this->bindings( [ 'format' => 'count', 'status' => 'all', 'limit' => '1' ] );
		$this->assertSame( '6', self::last( $all, 'line' ), 'count ignores --limit' );

		$ids = $this->bindings( [ 'format' => 'ids', 'status' => 'all' ] );
		$this->assertSame( '10 11 12 13 14 16', self::last( $ids, 'line' ) );

		foreach ( [ 'json', 'csv' ] as $format ) {
			$run = $this->bindings( [ 'format' => $format ] );

			$this->assertSame( $format, $run['out'][0][1] );
			$this->assertSame( [ 10, 16 ], self::ids_of( $run ) );
			$this->assertSame( [], array_filter( $run['out'], fn( $e ) => in_array( $e[0], [ 'log', 'success' ], true ) ), $format . ' output is machine output only' );
		}
	}

	public function test_bindings_prints_nothing_when_nobody_matches(): void {
		$this->user( 10, 'a@corp.example', [ 'administrator' ] );
		write_binding( 10, name_id_hash( 'a', self::EMAIL_FORMAT ), 'operator' );

		$run = $this->bindings();

		$this->assertNull( $run['error'] );
		$this->assertSame( [], self::items( $run ) );
		$this->assertStringContainsString( '0 account(s) match', self::last( $run, 'log' ) );
	}

	public function test_bindings_lists_a_custom_role_with_an_administrator_level_capability(): void {
		$GLOBALS['__wp_roles']['site_manager'] = [ 'edit_users' => true, 'read' => true ];
		$this->user( 10, 'a@corp.example', [ 'site_manager' ] );
		$this->user( 11, 'b@corp.example', [ 'author' ] );

		$this->assertSame( [ 10 ], self::ids_of( $this->bindings() ) );
	}

	public function test_bindings_on_multisite_adds_super_admins(): void {
		$GLOBALS['__wp_is_multisite'] = true;
		$this->user( 10, 'a@corp.example', [ 'administrator' ], 'adm' );
		$this->user( 11, 'root@corp.example', [], 'root' );
		$this->user( 12, 'sub@corp.example', [ 'subscriber' ], 'sub' );
		grant_super_admin( 11 );

		$rows = array_column( self::items( $this->bindings( [ 'status' => 'all' ] ) ), null, 'ID' );

		$this->assertSame( [ 10, 11 ], array_map( 'intval', array_keys( $rows ) ) );
		$this->assertSame( 'super-admin', $rows[11]['roles'] );
		$this->assertSame( 'administrator', $rows[10]['roles'] );
	}

	public function test_a_super_admin_who_is_also_a_site_administrator_is_listed_once(): void {
		$GLOBALS['__wp_is_multisite'] = true;
		$this->user( 10, 'a@corp.example', [ 'administrator' ], 'adm' );
		grant_super_admin( 10 );

		$run = $this->bindings( [ 'status' => 'all' ] );

		$this->assertSame( [ 10 ], self::ids_of( $run ) );
		$this->assertSame( 'administrator, super-admin', self::items( $run )[0]['roles'] );
		$this->assertStringContainsString( '1 administrator-level account(s) in all', self::last( $run, 'log' ) );
	}

	/**
	 * Red on faa6940 (verify 0.12.1 r4 V4-04): a failed network read said
	 * "Only 1 of 1 administrator-level accounts were examined", which is not
	 * what happened.
	 */
	public function test_bindings_on_a_failed_network_read_says_the_network_could_not_be_read(): void {
		$GLOBALS['__wp_is_multisite'] = true;
		add_filter( 'wpsimplesaml_network_activated', '__return_true' );
		$this->user( 10, 'a@corp.example', [ 'administrator' ] );
		$GLOBALS['wpdb']->fault       = 'false';
		$GLOBALS['wpdb']->fault_match = '/^SELECT user_id FROM `wp_usermeta` FORCE INDEX/';

		$run = $this->bindings( [ 'status' => 'all' ] );

		// 0.14.0: the walk stops at the failed page, with no fallback count.
		$this->assertNull( $run['error'] );
		$this->assertSame( 'The network\'s administrator-level accounts could not be read in full (0 of 1 sites examined); the list is incomplete. Run the command again.', self::last( $run, 'warning' ) );
		$this->assertStringNotContainsString( 'second budget', $run['text'], 'a failed read is not a budget that ran out' );
	}

	public function test_bindings_counts_through_the_budgeted_live_read(): void {
		$source = (string) file_get_contents( dirname( __DIR__ ) . '/src/class-cli.php' );

		$this->assertStringContainsString( 'Census\\count_live( Census\\CENSUS_CLI_SECONDS )', $source );
		$this->assertStringContainsString( "reached its %d-second budget with %d of %d sites examined", $source, 'past the budget it warns with the sites examined' );
		$this->assertSame( 120, \WPVIP\SSO\Census\CENSUS_CLI_SECONDS );
	}

	public function test_bindings_never_queries_the_whole_user_table(): void {
		$this->populate();
		$calls = $GLOBALS['__wp_get_users_calls'];

		$this->bindings( [ 'status' => 'all' ] );

		$queries = $GLOBALS['__wp_user_queries'];
		$this->assertSame( $calls, $GLOBALS['__wp_get_users_calls'], 'no get_users() call' );

		// 0.14.0: one capped Store\role_holders() statement, no WP_User_Query.
		$this->assertSame( [], $queries, 'no WP_User_Query on a single site' );
		$roles = array_values( array_filter( $GLOBALS['wpdb']->queries, static fn( $sql ) => str_contains( $sql, 'FORCE INDEX (meta_key)' ) ) );
		$this->assertCount( 1, $roles, 'one role statement on a single site' );
		$this->assertStringContainsString( "IN ('wp_capabilities', 'wp_capabilities'", $roles[0], 'the current site only, by exact key' );
		$this->assertStringEndsWith( ' LIMIT ' . ( \WPVIP\SSO\Identity\MAX_EXAMINED + 1 ), $roles[0] );
		$this->assertSame( 0, $GLOBALS['__wp_meta_value_scans'], 'no scan by meta value' );
	}

	// --- status row --------------------------------------------------------------

	public function test_status_shows_strict_default_when_nothing_is_set(): void {
		$this->assertSame( 'strict (default)', $this->status_rows()['identity_binding'] );
	}

	public function test_status_shows_each_mode(): void {
		foreach ( [ 'strict' => 'strict', 'first-login' => 'first-login', 'off' => 'off', ' OFF ' => 'off' ] as $setting => $shown ) {
			putenv( self::NAME . '=' . $setting );

			$this->assertSame( $shown, $this->status_rows()['identity_binding'], 'setting ' . var_export( $setting, true ) );
		}
	}

	public function test_status_says_a_setting_was_not_recognized_and_strict_applies(): void {
		putenv( self::NAME . '=lenient' );

		$rows = $this->status_rows();

		$this->assertSame( 'strict (setting not recognized)', $rows['identity_binding'] );
		$this->assertStringNotContainsString( 'lenient', json_encode( $rows ), 'the value is not echoed' );
	}

	public function test_status_reads_the_dashboard_alias(): void {
		putenv( self::ALIAS . '=first-login' );

		$this->assertSame( 'first-login', $this->status_rows()['identity_binding'] );
	}

	public function test_status_writes_no_audit_line_for_a_relaxed_or_unrecognized_mode(): void {
		foreach ( [ 'off', 'first-login', 'lenient' ] as $setting ) {
			putenv( self::NAME . '=' . $setting );

			$run = $this->run_command( fn() => ( new IdentityCliTestCommand() )->status() );

			$this->assertSame( [], array_values( array_filter( self::event_names( $run ), fn( $e ) => in_array( $e, [ 'identity_binding_relaxed', 'config_value_ignored' ], true ) ) ), $setting );
		}
	}

	// --- privacy -----------------------------------------------------------------

	public function test_no_command_output_or_log_line_carries_a_name_id_address_or_login(): void {
		$this->user( 12, 'sentinel.person@sentinel-corp.example', [ 'administrator' ], 'sentinel_login' );
		$this->user( 13, 'sentinel.two@sentinel-corp.example', [ 'administrator' ], 'sentinel_two' );
		$this->user( 14, 'sentinel.three@sentinel-corp.example', [ 'administrator' ], 'sentinel_three' );

		$runs = [
			$this->bind( [ 'sentinel.person@sentinel-corp.example' ], [ 'name-id' => 'SENTINEL-NAME-ID-1' ] ),
			$this->bind( [ 'sentinel_login' ], [ 'name-id' => 'SENTINEL-NAME-ID-2', 'replace' => true ] ),
			$this->bind( [ '12' ], [ 'name-id' => '-', 'replace' => true ], 'SENTINEL-NAME-ID-3' ),
			$this->bind( [ 'sentinel_two' ], [ 'next-sign-in' => true ] ),
			$this->bind( [ 'sentinel.nobody@sentinel-corp.example' ], [ 'name-id' => 'SENTINEL-NAME-ID-4' ] ),
			$this->bind( [ 'sentinel_three' ], [ 'name-id' => "SENTINEL\x00BAD" ] ),
			$this->bind( [ 'sentinel_three' ], [ 'name-id' => 'x', 'format' => 'SENTINEL bad format' ] ),
			$this->bindings( [ 'status' => 'all' ] ),
			$this->bindings( [ 'status' => 'all', 'format' => 'json' ] ),
			$this->bindings( [ 'status' => 'sentinel' ] ),
			$this->unbind( [ 'sentinel_login', 'sentinel.two@sentinel-corp.example' ], [ 'yes' => true ] ),
			$this->unbind( [ 'sentinel_ghost' ], [ 'yes' => true ] ),
			$this->run_command( fn() => ( new IdentityCliTestCommand() )->status() ),
		];

		$all = '';

		foreach ( $runs as $run ) {
			$all .= $run['text'] . "\n" . $run['log'] . "\n" . (string) $run['error'] . "\n";
		}

		$this->assertStringContainsString( 'identity_bound', $all, 'the paths ran' );
		$this->assertStringContainsString( 'identity_unbound', $all );

		foreach ( [ 'SENTINEL', 'sentinel', 'corp.example' ] as $needle ) {
			$this->assertStringNotContainsString( $needle, $all );
		}

		foreach ( [ 'SENTINEL-NAME-ID-1', 'SENTINEL-NAME-ID-2', 'SENTINEL-NAME-ID-3' ] as $secret ) {
			foreach ( [ self::EMAIL_FORMAT, '' ] as $format ) {
				$this->assertStringNotContainsString( name_id_hash( $secret, $format ), $all, 'no hash either' );
			}
		}
	}

	// --- registration ------------------------------------------------------------

	public function test_the_commands_are_public_methods_and_the_helpers_are_not(): void {
		$public = array_map(
			fn( $m ) => $m->getName(),
			( new ReflectionClass( \WPVIP\SSO\CLI::class ) )->getMethods( ReflectionMethod::IS_PUBLIC )
		);

		foreach ( [ 'bind', 'unbind', 'bindings', 'status', 'preflight', 'install_tables', 'sp_key' ] as $command ) {
			$this->assertContains( $command, $public );
		}

		// sp_key is `wp vip-sso sp-key`.
		$this->assertSame(
			[ 'bind', 'bindings', 'install_tables', 'preflight', 'sp_key', 'status', 'unbind' ],
			array_values( array_diff( $this->sorted( $public ), [ '__construct' ] ) ),
			'WP-CLI turns every public method into a subcommand: a new helper must not be public'
		);
	}

	private function sorted( array $names ): array {
		sort( $names );

		return $names;
	}

	public function test_every_command_declares_its_subcommand_name(): void {
		$source = (string) file_get_contents( dirname( __DIR__ ) . '/src/class-cli.php' );

		foreach ( [ 'bind', 'unbind', 'bindings' ] as $name ) {
			$this->assertSame( 1, preg_match( '/@subcommand ' . $name . '\n/', $source ), $name );
		}
	}
}
