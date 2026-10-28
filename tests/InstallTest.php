<?php
/**
 * PA-vip-sso-125: the install path of the replay and NameID claim tables
 * (src/store.php, PA-vip-sso-124).
 *
 * Four triggers create the tables, none of them in a sign-in request:
 * activation, `wp vip-sso install-tables`, the main site's `init`, and the
 * `vip_sso_install_tables` cron event that a claim finding a table missing
 * schedules. The store's own installer is replaced here by a closure through
 * the seam install_store() offers, so these tests pin what the wiring does
 * with the result (audit lines, retry, the CLI messages) without a database.
 * The installer itself, with the pinned DDL and the self-test, is
 * tests/StoreTest.php's; the drop-and-heal round trip against a real
 * database is tests/e2e/specs/store-install.spec.js.
 */

use PHPUnit\Framework\TestCase;

use function WPVIP\SSO\install_store;
use function WPVIP\SSO\run_scheduled_store_install;
use function WPVIP\SSO\schedule_store_install;
use function WPVIP\SSO\schedule_store_install_when_missing;
use function WPVIP\SSO\store_install_is_current;

use const WPVIP\SSO\STORE_INSTALL_RETRY;
use const WPVIP\SSO\Store\INSTALL_HOOK;
use const WPVIP\SSO\Store\SCHEMA_VERSION;
use const WPVIP\SSO\Store\VERSION_OPTION;

require_once __DIR__ . '/shims/wp-cli-recorder.php';
require_once dirname( __DIR__ ) . '/src/class-cli.php';

/** The CLI with the table installer supplied by the test. */
class InstallTestCommand extends \WPVIP\SSO\CLI {

	/** @var callable|null */
	public $installer;

	protected function store_installer() {
		return $this->installer;
	}
}

class InstallTest extends TestCase {

	/** @var string Audit log file the test reads back. */
	private string $log = '';

	/** @var string|false The error_log setting before the test. */
	private $previous_log = false;

	protected function setUp(): void {
		$this->reset_state();
		$this->log          = (string) tempnam( sys_get_temp_dir(), 'vip-sso-125' );
		$this->previous_log = ini_set( 'error_log', $this->log );
	}

	protected function tearDown(): void {
		ini_set( 'error_log', (string) $this->previous_log );
		if ( '' !== $this->log && file_exists( $this->log ) ) {
			unlink( $this->log );
		}
		wp_installing( false );
		$this->reset_state();
	}

	private function reset_state(): void {
		$GLOBALS['__wp_options']      = [];
		$GLOBALS['__wp_option_rows']  = [];
		$GLOBALS['__wp_cron']         = [];
		$GLOBALS['__wp_cron_blog']    = [];
		$GLOBALS['__wp_is_multisite'] = false;
		$GLOBALS['__wp_current_blog'] = 1;
		$GLOBALS['__wp_blog_stack']   = [];
		$GLOBALS['__wp_switch_count'] = 0;
		$GLOBALS['__wp_write_calls']  = [];
		$GLOBALS['__wp_cli_output']   = [];
	}

	private function mark_installed(): void {
		$GLOBALS['__wp_options'][ VERSION_OPTION ] = SCHEMA_VERSION;
	}

	/** @return array<int, array> Decoded audit lines written so far. */
	private function audit(): array {
		$lines = [];
		foreach ( (array) file( $this->log ) as $line ) {
			if ( preg_match( '/vip-sso audit (\{.*\})/', (string) $line, $m ) ) {
				$lines[] = json_decode( $m[1], true );
			}
		}
		return $lines;
	}

	/** An installer double that records its calls and returns $result. */
	private function installer( array $result, array &$calls = [] ): Closure {
		return function ( $force = false ) use ( $result, &$calls ) {
			$calls[] = $force;
			return $result;
		};
	}

	private function source( string $relative ): string {
		return (string) file_get_contents( dirname( __DIR__ ) . '/' . $relative );
	}

	/** A file's code with comments removed, so a docblock mention is not a call. */
	private function code( string $relative ): string {
		$code = '';
		foreach ( token_get_all( $this->source( $relative ) ) as $token ) {
			if ( is_array( $token ) && in_array( $token[0], [ T_COMMENT, T_DOC_COMMENT ], true ) ) {
				continue;
			}
			$code .= is_array( $token ) ? $token[1] : $token;
		}
		return $code;
	}

	// --- install_store(): the audit lines ----------------------------------

	public function test_a_first_install_writes_store_installed(): void {
		$calls  = [];
		$result = install_store( 'cron', false, $this->installer( [ 'ok' => true, 'reason' => 'installed' ], $calls ) );

		$this->assertSame( [ 'ok' => true, 'reason' => 'installed', 'ran' => true ], $result );
		$this->assertSame( [ false ], $calls, 'the force flag reaches the store' );
		$this->assertSame(
			[ [ 'event' => 'store_installed', 'schema_version' => SCHEMA_VERSION, 'trigger' => 'cron' ] ],
			$this->audit()
		);
	}

	public function test_a_second_install_does_nothing_and_writes_no_line(): void {
		$this->mark_installed();

		$result = install_store( 'cli', false, $this->installer( [ 'ok' => true, 'reason' => 'installed' ] ) );

		$this->assertTrue( $result['ok'] );
		$this->assertFalse( $result['ran'], 'the marker was current: nothing was asked of the database' );
		$this->assertSame( [], $this->audit() );
	}

	public function test_force_runs_again_and_says_so(): void {
		$this->mark_installed();
		$calls = [];

		$result = install_store( 'cli', true, $this->installer( [ 'ok' => true, 'reason' => 'installed' ], $calls ) );

		$this->assertTrue( $result['ran'] );
		$this->assertSame( [ true ], $calls );
		$this->assertSame( 'store_installed', $this->audit()[0]['event'] );
	}

	public function test_a_failed_install_writes_store_install_failed_with_the_reason(): void {
		foreach ( [ 'create_failed', 'self_test_failed' ] as $reason ) {
			$result = install_store( 'activation', true, $this->installer( [ 'ok' => false, 'reason' => $reason ] ) );

			$this->assertFalse( $result['ok'] );
			$this->assertSame( $reason, $result['reason'] );
		}

		$this->assertSame(
			[
				[ 'event' => 'store_install_failed', 'reason' => 'create_failed', 'trigger' => 'activation' ],
				[ 'event' => 'store_install_failed', 'reason' => 'self_test_failed', 'trigger' => 'activation' ],
			],
			$this->audit(),
			'a failure never also writes store_installed'
		);
	}

	public function test_a_result_that_is_not_an_array_counts_as_a_failure(): void {
		$result = install_store( 'cron', true, fn() => null );

		$this->assertFalse( $result['ok'] );
		$this->assertSame( 'create_failed', $result['reason'] );
		$this->assertSame( 'store_install_failed', $this->audit()[0]['event'] );
	}

	// --- The cron event ----------------------------------------------------

	public function test_the_cron_event_installs_with_force_so_it_can_heal_a_dropped_table(): void {
		$this->mark_installed(); // The marker survives a dropped table; that is the case this heals.
		$calls = [];

		run_scheduled_store_install( $this->installer( [ 'ok' => true, 'reason' => 'installed' ], $calls ) );

		$this->assertSame( [ true ], $calls );
		$this->assertSame( 'store_installed', $this->audit()[0]['event'] );
		$this->assertSame( 'cron', $this->audit()[0]['trigger'] );
		$this->assertArrayNotHasKey( INSTALL_HOOK, $GLOBALS['__wp_cron'], 'success schedules nothing more' );
	}

	public function test_a_failed_cron_install_is_retried_later_not_at_once(): void {
		$before = time();

		run_scheduled_store_install( $this->installer( [ 'ok' => false, 'reason' => 'create_failed' ] ) );

		$this->assertArrayHasKey( INSTALL_HOOK, $GLOBALS['__wp_cron'] );
		$this->assertGreaterThanOrEqual( $before + STORE_INSTALL_RETRY, $GLOBALS['__wp_cron'][ INSTALL_HOOK ] );
		$this->assertSame( 'store_install_failed', $this->audit()[0]['event'] );
	}

	public function test_the_cron_event_ignores_a_non_closure_argument(): void {
		// A hook argument never names a function to call.
		$this->assertStringContainsString( '$installer instanceof \\Closure', $this->source( 'src/namespace.php' ) );
	}

	// --- Scheduling --------------------------------------------------------

	public function test_the_main_site_schedules_one_due_now_event_when_the_marker_is_missing(): void {
		$before = time();

		schedule_store_install_when_missing();
		schedule_store_install_when_missing();

		$this->assertArrayHasKey( INSTALL_HOOK, $GLOBALS['__wp_cron'] );
		$this->assertGreaterThanOrEqual( $before, $GLOBALS['__wp_cron'][ INSTALL_HOOK ] );
		$this->assertLessThanOrEqual( time(), $GLOBALS['__wp_cron'][ INSTALL_HOOK ], 'due now' );
		$this->assertSame( [ 'wp_schedule_single_event' ], $GLOBALS['__wp_write_calls'], 'once, and the only write is the cron entry' );
	}

	public function test_a_current_marker_schedules_no_install_and_keeps_the_purge_booked(): void {
		$this->mark_installed();

		schedule_store_install_when_missing();
		schedule_store_install_when_missing();

		$this->assertArrayNotHasKey( INSTALL_HOOK, $GLOBALS['__wp_cron'] );
		$this->assertSame( [ \WPVIP\SSO\Security\REPLAY_PURGE_HOOK ], array_keys( $GLOBALS['__wp_cron'] ), 'PA-vip-sso-133: the purge, once' );
		$this->assertSame( [ 'wp_schedule_event' ], $GLOBALS['__wp_write_calls'], 'one cron write, then the scheduled event is left alone' );
	}

	public function test_an_outdated_marker_schedules(): void {
		$GLOBALS['__wp_options'][ VERSION_OPTION ] = SCHEMA_VERSION - 1;

		schedule_store_install_when_missing();

		$this->assertArrayHasKey( INSTALL_HOOK, $GLOBALS['__wp_cron'] );
	}

	public function test_a_sub_site_request_does_not_schedule_from_init(): void {
		$GLOBALS['__wp_is_multisite'] = true;
		$GLOBALS['__wp_current_blog'] = 2;

		schedule_store_install_when_missing();

		$this->assertSame( [], $GLOBALS['__wp_cron'], 'the main site starts the install; a sub-site request does not' );
	}

	public function test_nothing_is_scheduled_while_wordpress_is_installing(): void {
		wp_installing( true );

		schedule_store_install_when_missing();

		$this->assertSame( [], $GLOBALS['__wp_cron'] );
	}

	public function test_the_failure_path_entry_schedules_once_on_any_site(): void {
		$GLOBALS['__wp_is_multisite'] = true;
		$GLOBALS['__wp_current_blog'] = 3;

		schedule_store_install();
		$first = $GLOBALS['__wp_cron'][ INSTALL_HOOK ];
		schedule_store_install();

		$this->assertSame( $first, $GLOBALS['__wp_cron'][ INSTALL_HOOK ] );
		$this->assertSame( [ 'wp_schedule_single_event' ], $GLOBALS['__wp_write_calls'] );
		$this->assertSame( 3, $GLOBALS['__wp_cron_blog'][ INSTALL_HOOK ], 'cron dedupes per site; the event runs wherever it was scheduled' );
	}

	public function test_the_marker_is_read_from_the_main_site_and_the_site_is_restored(): void {
		$GLOBALS['__wp_is_multisite']                             = true;
		$GLOBALS['__wp_current_blog']                             = 2;
		$GLOBALS['__wp_option_rows'][1][ VERSION_OPTION ]['value'] = SCHEMA_VERSION;

		$this->assertTrue( store_install_is_current() );
		$this->assertSame( 2, $GLOBALS['__wp_current_blog'] );
		$this->assertSame( 1, $GLOBALS['__wp_switch_count'] );
	}

	public function test_the_marker_read_on_the_main_site_does_not_switch(): void {
		$this->mark_installed();
		$GLOBALS['__wp_is_multisite'] = true;

		$this->assertTrue( store_install_is_current() );
		$this->assertSame( 0, $GLOBALS['__wp_switch_count'] );
	}

	// --- wp vip-sso install-tables -----------------------------------------

	private function run_cli( ?Closure $installer, array $assoc = [] ): array {
		$command            = new InstallTestCommand();
		$command->installer = $installer;
		$GLOBALS['__wp_cli_output'] = [];
		$error              = null;

		try {
			$command->install_tables( [], $assoc );
		} catch ( WP_CLI_Recorder_Exit $e ) {
			$error = $e->getMessage();
		}

		return [ 'output' => $GLOBALS['__wp_cli_output'], 'error' => $error ];
	}

	public function test_the_command_reports_a_first_install(): void {
		$run = $this->run_cli( $this->installer( [ 'ok' => true, 'reason' => 'installed' ] ) );

		$this->assertNull( $run['error'] );
		$this->assertSame( [ [ 'success', 'Installed the VIP SSO tables (schema ' . SCHEMA_VERSION . ').' ] ], $run['output'] );
		$this->assertSame( 'cli', $this->audit()[0]['trigger'] );
	}

	public function test_the_second_run_says_so_and_writes_no_audit_line(): void {
		$this->mark_installed();

		$run = $this->run_cli( $this->installer( [ 'ok' => true, 'reason' => 'installed' ] ) );

		$this->assertNull( $run['error'] );
		$this->assertStringContainsString( 'already installed', $run['output'][0][1] );
		$this->assertStringContainsString( '--force', $run['output'][0][1] );
		$this->assertSame( [], $this->audit() );
	}

	public function test_force_passes_through_and_installs_again(): void {
		$this->mark_installed();
		$calls = [];

		$run = $this->run_cli( $this->installer( [ 'ok' => true, 'reason' => 'installed' ], $calls ), [ 'force' => true ] );

		$this->assertSame( [ true ], $calls );
		$this->assertStringStartsWith( 'Installed the VIP SSO tables', $run['output'][0][1] );
	}

	public function test_a_failure_ends_the_command_with_the_reason_and_a_hint(): void {
		$run = $this->run_cli( $this->installer( [ 'ok' => false, 'reason' => 'create_failed' ] ) );

		$this->assertNotNull( $run['error'] );
		$this->assertStringContainsString( 'create_failed', $run['error'] );
		$this->assertStringContainsString( 'may create tables', $run['error'] );
		$this->assertSame( 'store_install_failed', $this->audit()[0]['event'] );
	}

	public function test_the_failure_message_carries_no_terminal_control_characters(): void {
		$run = $this->run_cli( $this->installer( [ 'ok' => false, 'reason' => "bad\x1b[31m\x9breason\r\n" ] ) );

		$this->assertNotNull( $run['error'] );
		$this->assertDoesNotMatchRegularExpression( '/[\x00-\x08\x0b-\x1f\x7f]/', $run['error'] );
		$this->assertStringNotContainsString( "\x1b", $run['error'] );
	}

	// --- Wiring pins (static) ----------------------------------------------

	public function test_the_plugin_file_registers_the_activation_hook(): void {
		$main = $this->source( 'vip-sso.php' );

		$this->assertMatchesRegularExpression( "/register_activation_hook\\(\\s*__FILE__,\\s*__NAMESPACE__ \\. '\\\\\\\\activate'\\s*\\)/", $main );
		$this->assertTrue( function_exists( 'WPVIP\\SSO\\activate' ) );
	}

	public function test_bootstrap_hooks_the_cron_event_and_the_main_site_scheduler(): void {
		$namespace = $this->source( 'src/namespace.php' );

		$this->assertStringContainsString( "add_action( Store\\INSTALL_HOOK, __NAMESPACE__ . '\\\\run_scheduled_store_install' );", $namespace );
		$this->assertStringContainsString( "add_action( 'init', __NAMESPACE__ . '\\\\schedule_store_install_when_missing' );", $namespace );
	}

	public function test_only_the_activation_cron_and_cli_wiring_installs_and_nothing_on_a_request_path_does(): void {
		// R13 pin 6 (tests/StaticGuardsTest.php) states this for the whole layer;
		// this one names this ticket's files.
		foreach ( glob( dirname( __DIR__ ) . '/src/*.php' ) as $file ) {
			$name = basename( $file );
			if ( in_array( $name, [ 'store.php', 'namespace.php' ], true ) ) {
				continue;
			}
			$this->assertDoesNotMatchRegularExpression( '/Store\\\\+(un)?install\b|\bdbDelta\s*\(/', $this->code( 'src/' . $name ), "src/$name must not install or drop the tables" );
		}

		$namespace = $this->source( 'src/namespace.php' );
		$this->assertSame( 1, preg_match_all( '/Store\\\\+install\b/', $this->code( 'src/namespace.php' ) ), 'one reference to the store installer, inside install_store()' );

		// The init scheduler only schedules.
		preg_match( '/function schedule_store_install_when_missing\(\) \{(.*?)\n\}/s', $namespace, $body );
		$this->assertNotEmpty( $body );
		$this->assertStringNotContainsString( 'install_store(', $body[1] );
		$this->assertStringContainsString( 'schedule_store_install()', $body[1] );
	}

	public function test_the_cli_command_is_flat_like_index_name_ids(): void {
		$cli = $this->source( 'src/class-cli.php' );

		$this->assertStringContainsString( '@subcommand install-tables', $cli );
		$this->assertStringContainsString( '[--force]', $cli );
		$this->assertTrue( method_exists( \WPVIP\SSO\CLI::class, 'install_tables' ) );
	}

	// --- uninstall.php (Decision 5) ----------------------------------------

	public function test_uninstall_is_guarded_and_drops_through_the_store(): void {
		$uninstall = $this->source( 'uninstall.php' );

		$this->assertStringContainsString( "defined( 'WP_UNINSTALL_PLUGIN' )", $uninstall );
		$this->assertLessThan( strpos( $uninstall, 'Store\\uninstall()' ), strpos( $uninstall, "defined( 'WP_UNINSTALL_PLUGIN' )" ), 'the guard comes first' );
		$this->assertStringContainsString( "require_once __DIR__ . '/src/store.php';", $uninstall );
		$this->assertStringContainsString( 'Store\\uninstall();', $uninstall );
		$this->assertStringContainsString( 'delete_option( Store\\VERSION_OPTION )', $uninstall );
	}

	public function test_uninstall_holds_no_database_access_of_its_own(): void {
		$this->assertDoesNotMatchRegularExpression( '/wpdb|DROP\s+TABLE|dbDelta|mysqli_/i', $this->code( 'uninstall.php' ) );
	}

	public function test_uninstall_is_a_tracked_file_the_build_checks_for(): void {
		$this->assertFileExists( dirname( __DIR__ ) . '/uninstall.php' );

		$build = $this->source( 'bin/build.sh' );
		$this->assertStringContainsString( 'uninstall.php src/store.php', $build, 'the build fails when the zip loses either file' );
		$this->assertStringNotContainsString( '"$BUILD_DIR/uninstall.php"', $build, 'the strip list does not remove it' );
	}
}
