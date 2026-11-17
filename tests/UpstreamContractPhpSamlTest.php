<?php
/**
 * bin/check-upstream-contract.php pins the php-saml method the VIP layer
 * calls on upstream's Auth instance (PA-vip-sso-158).
 *
 * Auth::getLastResponseXML() has been relied on since PA-vip-sso-150: the
 * Recipient check, replay protection, identity binding and the logout
 * handlers read the message php-saml just validated through it. php-saml is
 * upstream's dependency, so an upstream bump can move it; the contract run
 * must go red when the method is gone.
 */

use PHPUnit\Framework\TestCase;

class UpstreamContractPhpSamlTest extends TestCase {

	private const UPSTREAM = __DIR__ . '/../vendor/humanmade/wp-simple-saml';
	private const PHP_SAML = __DIR__ . '/../vendor/onelogin/php-saml';

	/** How many Auth methods the contract pins: every one src/ calls. */
	private const PINNED = 16;

	/** @var string[] Temp directories to remove. */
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

	/**
	 * A temp copy of upstream's plugin.php and inc/, with php-saml's Auth.php
	 * nested under it the way a built zip nests it.
	 *
	 * @param callable|null $edit Changes the Auth.php source; null leaves it out.
	 */
	private function upstream_copy( ?callable $edit ): string {
		$dir = sys_get_temp_dir() . '/vip-sso-158-contract-' . bin2hex( random_bytes( 6 ) );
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

		if ( null !== $edit ) {
			mkdir( $dir . '/vendor/onelogin/php-saml/src/Saml2', 0777, true );
			file_put_contents(
				$dir . '/vendor/onelogin/php-saml/src/Saml2/Auth.php',
				$edit( (string) file_get_contents( self::PHP_SAML . '/src/Saml2/Auth.php' ) )
			);
		}

		return $dir;
	}

	/** @return array{0: int, 1: string} Exit code and stdout+stderr of the contract check. */
	private static function run_contract( ?string $upstream = null ): array {
		$command = [ PHP_BINARY, dirname( __DIR__ ) . '/bin/check-upstream-contract.php' ];

		if ( null !== $upstream ) {
			$command[] = $upstream;
		}

		$proc = proc_open( $command, [ 1 => [ 'pipe', 'w' ], 2 => [ 'pipe', 'w' ] ], $pipes );
		$out  = stream_get_contents( $pipes[1] ) . stream_get_contents( $pipes[2] );
		fclose( $pipes[1] );
		fclose( $pipes[2] );

		return [ proc_close( $proc ), $out ];
	}

	public function test_the_pinned_method_exists_in_the_vendored_php_saml(): void {
		$this->assertTrue( method_exists( \OneLogin\Saml2\Auth::class, 'getLastResponseXML' ) );
	}

	public function test_the_default_run_checks_the_php_saml_method_and_passes(): void {
		[ $code, $out ] = self::run_contract();

		$this->assertSame( 0, $code, $out );
		$this->assertStringContainsString( self::PINNED . ' php-saml method checks', $out );
	}

	public function test_the_contract_passes_with_an_unchanged_php_saml_nested_under_upstream(): void {
		[ $code, $out ] = self::run_contract( $this->upstream_copy( fn( $source ) => $source ) );

		$this->assertSame( 0, $code, $out );
		$this->assertStringContainsString( self::PINNED . ' php-saml method checks', $out );
	}

	public function test_the_contract_fails_naming_the_method_when_php_saml_renames_it(): void {
		$copy = $this->upstream_copy( fn( $source ) => str_replace( 'function getLastResponseXML(', 'function getLastResponseDocument(', $source ) );

		[ $code, $out ] = self::run_contract( $copy );

		$this->assertSame( 1, $code, $out );
		$this->assertStringContainsString( 'php-saml: OneLogin\\Saml2\\Auth::getLastResponseXML()', $out );
		$this->assertStringContainsString( $copy . '/vendor/onelogin/php-saml/src/Saml2/Auth.php', $out );
	}

	// --- every Auth method the plugin calls (0.12.1 fix batch 2 reconcile) -----

	/** The Auth methods src/ calls on the instance upstream builds: `$auth->name(`. */
	private static function auth_methods_called(): array {
		$called = [];

		foreach ( glob( dirname( __DIR__ ) . '/src/*.php' ) as $file ) {
			preg_match_all( '/\$auth->([A-Za-z_][A-Za-z0-9_]*)\(/', (string) file_get_contents( $file ), $m );
			$called = array_merge( $called, $m[1] );
		}

		$called = array_values( array_unique( $called ) );
		sort( $called );

		return $called;
	}

	public function test_every_auth_method_src_calls_is_pinned_and_exists(): void {
		$called   = self::auth_methods_called();
		$contract = (string) file_get_contents( dirname( __DIR__ ) . '/bin/check-upstream-contract.php' );

		$this->assertContains( 'getLastRequestXML', $called );
		$this->assertContains( 'getLastRequestID', $called );
		$this->assertContains( 'getLastAssertionId', $called );
		$this->assertContains( 'getLastAssertionNotOnOrAfter', $called );
		$this->assertContains( 'getLastErrorException', $called );
		$this->assertCount( self::PINNED, $called, 'a new $auth-> call in src/ needs a pin in bin/check-upstream-contract.php (and this count)' );

		foreach ( $called as $method ) {
			$this->assertTrue( method_exists( \OneLogin\Saml2\Auth::class, $method ), $method . ' exists in the vendored php-saml' );
			$this->assertStringContainsString( "'public function {$method}('", $contract, $method . ' is pinned' );
		}
	}

	public static function pinned_methods(): array {
		return array_combine( self::auth_methods_called(), array_map( fn( $m ) => [ $m ], self::auth_methods_called() ) );
	}

	/** @dataProvider pinned_methods */
	public function test_the_contract_fails_naming_each_method_php_saml_renames( string $method ): void {
		$copy = $this->upstream_copy( fn( $source ) => str_replace( "public function {$method}(", "public function {$method}Renamed(", $source ) );

		[ $code, $out ] = self::run_contract( $copy );

		$this->assertSame( 1, $code, $out );
		$this->assertStringContainsString( "php-saml: OneLogin\\Saml2\\Auth::{$method}()", $out );
		$this->assertSame( 1, substr_count( $out, 'php-saml: ' ), 'only the renamed method is reported' );
	}

	/**
	 * An upstream tree with no php-saml of its own is checked against this
	 * project's vendor/, all pins included. (With none there either, a bare
	 * clone gets the "php-saml method checks skipped" note and still passes:
	 * that branch is unchanged, and unreachable from a checkout that can run
	 * this test.)
	 */
	public function test_an_upstream_tree_without_php_saml_is_checked_against_this_projects(): void {
		[ $code, $out ] = self::run_contract( $this->upstream_copy( null ) );

		$this->assertSame( 0, $code, $out );
		$this->assertStringContainsString( self::PINNED . ' php-saml method checks', $out );
		$this->assertStringContainsString( 'php-saml method checks skipped', (string) file_get_contents( dirname( __DIR__ ) . '/bin/check-upstream-contract.php' ), 'the note for a bare clone is still there' );
	}

	public function test_the_contract_fails_when_php_saml_drops_the_method(): void {
		$copy = $this->upstream_copy( fn( $source ) => preg_replace( '/public function getLastResponseXML\(\).*?\n    }\n/s', '', $source, 1 ) );

		[ $code, $out ] = self::run_contract( $copy );

		$this->assertSame( 1, $code, $out );
		$this->assertStringContainsString( 'getLastResponseXML()', $out );
	}
}
