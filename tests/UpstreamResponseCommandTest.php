<?php
/**
 * PA-vip-sso-041 (review item I-5): VIP SSO removes upstream's
 * `wp simple-saml response` WP-CLI command, whose `decode` subcommand loads
 * pasted XML with a bare DOMDocument::loadXML() (src/upstream-cli.php).
 *
 * Each test runs in its own process with tests/shims/wp-cli-commands.php, a
 * model of WP-CLI 2.12's command registry, and registers upstream's commands
 * with the names and classes read from upstream's own plugin.php, so a change
 * upstream shows here as well as in bin/check-upstream-contract.php.
 */

use PHPUnit\Framework\TestCase;

class UpstreamResponseCommandTest extends TestCase {

	private const UPSTREAM = __DIR__ . '/../vendor/humanmade/wp-simple-saml';

	/**
	 * The WP_CLI::add_command() calls in upstream's plugin.php, in order.
	 *
	 * @return array<int, array{0: string, 1: string}> [ name, class ].
	 */
	private static function upstream_registrations(): array {
		$source = (string) file_get_contents( self::UPSTREAM . '/plugin.php' );

		preg_match_all( "/WP_CLI::add_command\\(\\s*'([^']+)',\\s*'([^']+)'\\s*\\)/", $source, $m, PREG_SET_ORDER );

		return array_map( fn( $match ) => [ $match[1], str_replace( '\\\\', '\\', $match[2] ) ], $m );
	}

	/** Load upstream's command classes and register them the way plugin.php does. */
	private static function register_upstream_commands(): void {
		require_once self::UPSTREAM . '/inc/class-simple-saml-command.php';
		require_once self::UPSTREAM . '/inc/class-response-command.php';

		foreach ( self::upstream_registrations() as [ $name, $class ] ) {
			\WP_CLI::add_command( $name, $class );
		}
	}

	private static function load_vip_hooks(): void {
		require_once dirname( __DIR__ ) . '/src/upstream-cli.php';
		\WPVIP\SSO\UpstreamCli\bootstrap();
	}

	private static function find( string $command ) {
		$path = preg_split( '/\s+/', $command );

		return \WP_CLI::get_root_command()->find_subcommand( $path );
	}

	private static function subcommands( string $command ): array {
		$found = self::find( $command );

		return $found ? array_keys( $found->get_subcommands() ) : [];
	}

	/** @var string[] Temp copies of upstream to remove after each test. */
	private array $copies = [];

	protected function tearDown(): void {
		foreach ( $this->copies as $dir ) {
			$files = new RecursiveIteratorIterator( new RecursiveDirectoryIterator( $dir, FilesystemIterator::SKIP_DOTS ), RecursiveIteratorIterator::CHILD_FIRST );

			foreach ( $files as $file ) {
				$file->isDir() ? rmdir( $file->getPathname() ) : unlink( $file->getPathname() );
			}

			rmdir( $dir );
		}
	}

	/** A temp copy of upstream's plugin.php and inc/ (the contract skips its vendor/). */
	private function upstream_copy(): string {
		$dir = sys_get_temp_dir() . '/vip-sso-041-' . bin2hex( random_bytes( 6 ) );
		mkdir( $dir );
		$this->copies[] = $dir;

		copy( self::UPSTREAM . '/plugin.php', $dir . '/plugin.php' );

		$inc = realpath( self::UPSTREAM . '/inc' );

		foreach ( new RecursiveIteratorIterator( new RecursiveDirectoryIterator( $inc, FilesystemIterator::SKIP_DOTS ), RecursiveIteratorIterator::SELF_FIRST ) as $file ) {
			$target = $dir . '/inc' . substr( $file->getPathname(), strlen( $inc ) );

			if ( ! is_dir( dirname( $target ) ) ) {
				mkdir( dirname( $target ), 0777, true );
			}

			$file->isDir() ? ( is_dir( $target ) || mkdir( $target ) ) : copy( $file->getPathname(), $target );
		}

		return $dir;
	}

	/** @return array{0: int, 1: string} Exit code and stdout+stderr of the contract check. */
	private static function run_contract( string $upstream ): array {
		$proc = proc_open(
			[ PHP_BINARY, dirname( __DIR__ ) . '/bin/check-upstream-contract.php', $upstream ],
			[ 1 => [ 'pipe', 'w' ], 2 => [ 'pipe', 'w' ] ],
			$pipes
		);
		$out = stream_get_contents( $pipes[1] ) . stream_get_contents( $pipes[2] );
		fclose( $pipes[1] );
		fclose( $pipes[2] );

		return [ proc_close( $proc ), $out ];
	}

	public function test_contract_passes_on_an_unchanged_copy_of_upstream(): void {
		[ $code, $out ] = self::run_contract( $this->upstream_copy() );

		$this->assertSame( 0, $code, $out );
		$this->assertStringContainsString( '2 CLI removal checks', $out );
	}

	public function test_contract_fails_naming_the_path_when_upstream_moves_the_response_command_file(): void {
		$copy = $this->upstream_copy();
		rename( $copy . '/inc/class-response-command.php', $copy . '/inc/class-saml-response-command.php' );

		[ $code, $out ] = self::run_contract( $copy );

		$this->assertSame( 1, $code, $out );
		$this->assertStringContainsString( $copy . '/inc/class-response-command.php is missing', $out );
	}

	public function test_contract_fails_when_upstream_renames_the_response_command_registration(): void {
		$copy   = $this->upstream_copy();
		$plugin = (string) file_get_contents( $copy . '/plugin.php' );
		file_put_contents( $copy . '/plugin.php', str_replace( "'simple-saml response'", "'simple-saml saml-response'", $plugin ) );

		[ $code, $out ] = self::run_contract( $copy );

		$this->assertSame( 1, $code, $out );
		$this->assertStringContainsString( $copy . "/plugin.php no longer calls WP_CLI::add_command( 'simple-saml response'", $out );
	}

	public function test_upstream_still_registers_the_response_command_this_test_removes(): void {
		$this->assertSame(
			[
				[ 'simple-saml', 'HumanMade\\SimpleSaml\\Simple_Saml_Command' ],
				[ 'simple-saml response', 'HumanMade\\SimpleSaml\\Response_Command' ],
			],
			self::upstream_registrations(),
			'the registrations in vendor/humanmade/wp-simple-saml/plugin.php'
		);
	}

	public function test_vip_sso_hooks_the_removal_before_it_loads_upstream(): void {
		$source = (string) file_get_contents( dirname( __DIR__ ) . '/vip-sso.php' );

		$hooks    = strpos( $source, 'UpstreamCli\\bootstrap();' );
		$upstream = strpos( $source, 'require_once $vip_sso_upstream;' );

		$this->assertNotFalse( $hooks, 'vip-sso.php calls UpstreamCli\\bootstrap()' );
		$this->assertNotFalse( $upstream, 'vip-sso.php loads upstream' );
		$this->assertLessThan( $upstream, $hooks, 'the hooks are added before upstream registers its commands' );
		$this->assertMatchesRegularExpression(
			"/if \\( defined\\( 'WP_CLI' \\) && WP_CLI \\) \\{\\s*require_once __DIR__ \\. '\\/src\\/upstream-cli\\.php';\\s*UpstreamCli\\\\bootstrap\\(\\);/",
			$source,
			'only under WP-CLI'
		);
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_without_vip_sso_upstream_registers_the_response_command(): void {
		require __DIR__ . '/shims/wp-cli-commands.php';

		self::register_upstream_commands();

		$this->assertNotFalse( self::find( 'simple-saml response decode' ), 'control: the shim registers what upstream adds' );
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_with_vip_sso_loaded_first_the_response_command_is_not_registered(): void {
		require __DIR__ . '/shims/wp-cli-commands.php';
		$GLOBALS['__wp_cli_output'] = [];

		self::load_vip_hooks();
		self::register_upstream_commands();

		$this->assertFalse( self::find( 'simple-saml response' ), 'wp simple-saml response is gone' );
		$this->assertFalse( self::find( 'simple-saml response decode' ), 'so decode, the bare loadXML(), cannot run' );
		$this->assertNotContains( 'response', self::subcommands( 'simple-saml' ) );
		$this->assertSame( [], $GLOBALS['__wp_cli_output'], 'nothing printed on every wp run' );
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_the_other_simple_saml_subcommands_stay(): void {
		require __DIR__ . '/shims/wp-cli-commands.php';

		self::load_vip_hooks();
		self::register_upstream_commands();

		$this->assertNotFalse( self::find( 'simple-saml' ), 'wp simple-saml is still registered' );
		$this->assertSame( [ 'attribute-mapping', 'metadata' ], self::subcommands( 'simple-saml' ), 'Simple_Saml_Command subcommands, unchanged (as real WP-CLI 2.12 lists them)' );
	}

	/**
	 * Upstream loaded before VIP SSO (for example as its own plugin): WP-CLI
	 * calls a hook added after its event at once, so the command still goes.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_with_upstream_registered_first_the_response_command_is_still_removed(): void {
		require __DIR__ . '/shims/wp-cli-commands.php';

		self::register_upstream_commands();
		$this->assertNotFalse( self::find( 'simple-saml response' ), 'registered before the hooks' );

		self::load_vip_hooks();

		$this->assertFalse( self::find( 'simple-saml response' ) );
		$this->assertNotFalse( self::find( 'simple-saml metadata' ) );
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_on_a_wp_cli_without_remove_subcommand_the_addition_is_aborted(): void {
		$GLOBALS['__wp_cli_no_remove_subcommand'] = true;
		require __DIR__ . '/shims/wp-cli-commands.php';
		$GLOBALS['__wp_cli_output'] = [];

		self::load_vip_hooks();
		$this->assertFalse( \WPVIP\SSO\UpstreamCli\can_remove_subcommands() );

		self::register_upstream_commands();

		$this->assertFalse( self::find( 'simple-saml response' ), 'never added' );
		$this->assertNotFalse( self::find( 'simple-saml metadata' ), 'the rest of wp simple-saml stays' );
		$this->assertCount( 1, $GLOBALS['__wp_cli_output'] );
		$this->assertSame( 'warning', $GLOBALS['__wp_cli_output'][0][0] );
		$this->assertStringContainsString( "'simple-saml response'", $GLOBALS['__wp_cli_output'][0][1] );
		$this->assertStringContainsString( 'wp vip-sso preflight', $GLOBALS['__wp_cli_output'][0][1], 'points the operator to preflight' );
	}
}
