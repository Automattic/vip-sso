<?php
/**
 * PA-vip-sso-109 (redteam 0.9.2 PR-07): no PHP file under tests/e2e/fixtures or
 * tests/load can run unless its own test stack asked for it.
 *
 * A git clone of the plugin brings tests/ along. If that copy is committed and
 * PHP under plugin directories is executable over HTTP, an unguarded fixture
 * (the e2e Dashboard mock appends every request's headers to /tmp) works for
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

	/** @return array<int, string> every PHP file in the fixture trees (absolute paths) */
	private function fixtures(): array {
		$found = [];
		foreach ( [ 'tests/e2e/fixtures', 'tests/load' ] as $dir ) {
			$it = new RecursiveIteratorIterator(
				new RecursiveDirectoryIterator( $this->root() . '/' . $dir, FilesystemIterator::SKIP_DOTS )
			);
			foreach ( $it as $file ) {
				$path = $file->getPathname();
				if ( 'php' === strtolower( $file->getExtension() ) && false === strpos( $path, '/node_modules/' ) ) {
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

		foreach ( [ 'tests/e2e/fixtures/dashboard-mock.php', 'tests/load/minter/mint.php', 'tests/load/stack/wp/wp-config.php', 'tests/load/seed/preflight-metrics.php', 'tests/load/seed/replay-survivors.php' ] as $expected ) {
			$this->assertContains( $expected, $names, 'the fixture trees moved; update this test so the guard check still finds them' );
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

	/** A standalone fixture reads the marker from its environment, so the harness must put it there. */
	public function test_the_harnesses_set_the_marker_the_standalone_fixtures_read(): void {
		$this->assertMatchesRegularExpression( '/getenv\(\s*\'VIP_SSO_E2E\'\s*\)/', $this->code_in_first_lines( $this->root() . '/tests/e2e/fixtures/dashboard-mock.php', 40 ) );
		$this->assertMatchesRegularExpression(
			'/dashboard-mock:\s*\n(?:(?!\n  \w).)*?environment:\s*\n(?:(?!\n  \w).)*?VIP_SSO_E2E:\s*"1"/s',
			$this->read( 'tests/e2e/docker-compose.yml' ),
			'the e2e dashboard-mock service must set VIP_SSO_E2E=1'
		);
		$this->assertStringContainsString( "define( 'VIP_SSO_E2E', true );", $this->read( 'tests/e2e/run.sh' ), 'run.sh defines the marker for the WordPress instances' );
	}

	public function test_the_load_stack_sets_the_marker_for_the_minter_and_wp_config(): void {
		$compose = $this->read( 'tests/load/stack/docker-compose.yml' );

		$this->assertMatchesRegularExpression( '/^x-php: &php\n(?:(?!\n\S).)*?environment:\s*\n(?:(?!\n  \w).)*?VIP_SSO_LOAD:\s*"1"/ms', $compose, 'the shared php service environment (minter and WP-CLI run in it) sets VIP_SSO_LOAD=1' );
		$this->assertMatchesRegularExpression( '/dashboard-mock:\s*\n(?:(?!\n  \w).)*?VIP_SSO_LOAD:\s*"1"/s', $compose, 'the load dashboard-mock service sets VIP_SSO_LOAD=1' );
		$this->assertStringContainsString( "define( 'VIP_SSO_LOAD', true );", $this->read( 'tests/load/stack/wp/wp-config.php' ) );
		$this->assertStringContainsString( 'mint.php', $this->read( 'tests/load/bin/mint.sh' ), 'the minter is still started through mint.sh, inside the php service' );
	}
}
