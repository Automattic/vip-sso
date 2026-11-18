<?php
/**
 * PA-vip-sso-109 (redteam 0.9.2 PR-07): no PHP file under tests/e2e/fixtures or
 * tests/load can run unless its own test stack asked for it.
 *
 * A git clone of the plugin brings tests/ along. If that copy is committed and
 * PHP under plugin directories is executable over HTTP, an unguarded fixture
 * (an e2e fixture can write request data to /tmp) works for
 * whoever finds its URL. So every PHP file in both trees returns or exits in
 * its first 40 lines of code unless VIP_SSO_E2E or VIP_SSO_LOAD is set, and
 * the harnesses are pinned to set the marker where they invoke the files.
 * Static reads only; nothing is executed.
 */

use PHPUnit\Framework\TestCase;

class FixtureGuardTest extends TestCase {

	private function root(): string {
		return dirname( __DIR__ );
	}

	/**
	 * Every PHP file in the fixture trees (absolute paths). Skipped: node_modules, and the platform code
	 * bin/stack-up.sh fetches into tests/load/stack/.vip-mu-plugins (gitignored, not ours; verify 0.14.0 r2 V2-08).
	 *
	 * @param string|null $root Checkout root; the plugin's own by default.
	 * @return array<int, string>
	 */
	private function fixtures( ?string $root = null ): array {
		$root  = $root ?? $this->root();
		$found = [];
		foreach ( [ 'tests/e2e/fixtures', 'tests/load' ] as $dir ) {
			if ( ! is_dir( $root . '/' . $dir ) ) {
				continue;
			}
			$it = new RecursiveIteratorIterator(
				new RecursiveDirectoryIterator( $root . '/' . $dir, FilesystemIterator::SKIP_DOTS )
			);
			foreach ( $it as $file ) {
				$path = $file->getPathname();
				if ( 'php' === strtolower( $file->getExtension() ) && false === strpos( $path, '/node_modules/' ) && 0 !== strpos( $path, $root . '/tests/load/stack/.vip-mu-plugins/' ) ) {
					$found[] = $path;
				}
			}
		}
		sort( $found );
		return $found;
	}

	/** Code (comments dropped) of a file's first $lines lines. */
	private function code_in_first_lines( string $file, int $lines ): string {
		$code = '';
		$line = 1;
		foreach ( token_get_all( (string) file_get_contents( $file ) ) as $token ) {
			$text = is_array( $token ) ? $token[1] : $token;
			if ( $line > $lines ) {
				break;
			}
			$line += substr_count( $text, "\n" );
			if ( is_array( $token ) && in_array( $token[0], [ T_COMMENT, T_DOC_COMMENT ], true ) ) {
				continue;
			}
			$code .= $text;
		}
		return $code;
	}

	private function read( string $relative ): string {
		return (string) file_get_contents( $this->root() . '/' . $relative );
	}

	public function test_the_fixture_trees_are_found(): void {
		$names = array_map( fn( $f ) => str_replace( $this->root() . '/', '', $f ), $this->fixtures() );

		foreach ( [ 'tests/load/minter/mint.php', 'tests/load/stack/wp/wp-config.php', 'tests/load/seed/preflight-metrics.php', 'tests/load/seed/replay-survivors.php' ] as $expected ) {
			$this->assertContains( $expected, $names, 'the fixture trees moved; update this test so the guard check still finds them' );
		}
	}

	/**
	 * Verify 0.14.0 r2 V2-08: the fetched platform code is skipped, and only it. A copy of the trees with an
	 * unguarded file in the fetched folder and one beside it: the scan finds the second and not the first. Red on
	 * 50b3319: the fetched file was scanned too.
	 */
	public function test_the_fetched_platform_code_is_skipped_and_the_rest_of_tests_load_is_scanned(): void {
		$root = sys_get_temp_dir() . '/vip-sso-fixture-guard-' . bin2hex( random_bytes( 6 ) );
		$made = [
			'tests/load/stack/.vip-mu-plugins/000-vip-init.php',
			'tests/load/stack/.vip-mu-plugins/lib/deep.php',
			'tests/load/stack/wp/new-fixture.php',
			'tests/load/seed/new-seed.php',
			'tests/load/stack/vip-mu-plugins-lookalike/x.php',
		];

		try {
			foreach ( $made as $relative ) {
				mkdir( dirname( $root . '/' . $relative ), 0700, true );
				file_put_contents( $root . '/' . $relative, "<?php\necho 'unguarded';\n" );
			}

			$names = array_map( fn( $f ) => str_replace( $root . '/', '', $f ), $this->fixtures( $root ) );

			$this->assertSame( [ 'tests/load/seed/new-seed.php', 'tests/load/stack/vip-mu-plugins-lookalike/x.php', 'tests/load/stack/wp/new-fixture.php' ], $names );
		} finally {
			foreach ( array_reverse( $made ) as $relative ) {
				@unlink( $root . '/' . $relative ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- test cleanup of files this test made.
			}
			foreach ( [ 'tests/load/stack/.vip-mu-plugins/lib', 'tests/load/stack/.vip-mu-plugins', 'tests/load/stack/wp', 'tests/load/stack/vip-mu-plugins-lookalike', 'tests/load/stack', 'tests/load/seed', 'tests/load', 'tests', '' ] as $dir ) {
				@rmdir( rtrim( $root . '/' . $dir, '/' ) ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- test cleanup of directories this test made.
			}
		}
	}

	public function test_every_php_file_under_the_fixture_trees_is_guarded(): void {
		$unguarded = [];

		foreach ( $this->fixtures() as $file ) {
			$code = $this->code_in_first_lines( $file, 40 );
			if ( ! preg_match( '/if\s*\(.*?\bVIP_SSO_(?:E2E|LOAD)\b.*?\)\s*\{\s*(?:return|exit|die)\b/s', $code ) ) {
				$unguarded[] = str_replace( $this->root() . '/', '', $file );
			}
		}

		$this->assertSame(
			[],
			$unguarded,
			'these files run on any request: return or exit early unless VIP_SSO_E2E / VIP_SSO_LOAD is set, within the first 40 lines'
		);
	}

	/** The e2e harness defines the marker for the WordPress instances. */
	public function test_the_e2e_harness_sets_the_marker(): void {
		$this->assertStringContainsString( "define( 'VIP_SSO_E2E', true );", $this->read( 'tests/e2e/run.sh' ), 'run.sh defines the marker for the WordPress instances' );
	}

	public function test_the_load_stack_sets_the_marker_for_the_minter_and_wp_config(): void {
		$compose = $this->read( 'tests/load/stack/docker-compose.yml' );

		$this->assertMatchesRegularExpression( '/^x-php: &php\n(?:(?!\n\S).)*?environment:\s*\n(?:(?!\n  \w).)*?VIP_SSO_LOAD:\s*"1"/ms', $compose, 'the shared php service environment (minter and WP-CLI run in it) sets VIP_SSO_LOAD=1' );
		$this->assertStringContainsString( "define( 'VIP_SSO_LOAD', true );", $this->read( 'tests/load/stack/wp/wp-config.php' ) );
		$this->assertStringContainsString( 'mint.php', $this->read( 'tests/load/bin/mint.sh' ), 'the minter is still started through mint.sh, inside the php service' );
	}
}
