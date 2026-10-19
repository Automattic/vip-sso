<?php
/**
 * PA-vip-sso-063: bin/check-e2e-check-ids.php (run by `composer contract`)
 * fails when any e2e spec's copy of the preflight check ids differs from the
 * CHECK_IDS constant in src/preflight.php, naming the spec and the diff.
 *
 * The script runs in a child process against a throwaway project root built
 * in the system temp dir, so the real specs and the real CHECK_IDS are never
 * edited. A final test runs it against the real project root: it is the
 * guard that fails the day a new check reaches src/preflight.php without
 * reaching the specs.
 */

use PHPUnit\Framework\TestCase;

class E2eCheckIdsContractTest extends TestCase {

	private const SCRIPT = __DIR__ . '/../bin/check-e2e-check-ids.php';

	/** @var string[] */
	private array $roots = [];

	protected function tearDown(): void {
		foreach ( $this->roots as $root ) {
			foreach ( glob( $root . '/tests/e2e/specs/*' ) ?: [] as $file ) {
				unlink( $file );
			}
			foreach ( [ '/tests/e2e/specs', '/tests/e2e', '/tests', '/src' ] as $dir ) {
				if ( is_dir( $root . $dir ) ) {
					if ( '/src' === $dir && is_file( $root . '/src/preflight.php' ) ) {
						unlink( $root . '/src/preflight.php' );
					}
					rmdir( $root . $dir );
				}
			}
			rmdir( $root );
		}
		$this->roots = [];
	}

	/**
	 * Build a project root with a preflight source and specs.
	 *
	 * @param string[]               $ids   CHECK_IDS in the fake preflight.php.
	 * @param array<string, string>  $specs spec file name => contents.
	 */
	private function root( array $ids, array $specs ): string {
		$root = sys_get_temp_dir() . '/vipsso-063-' . bin2hex( random_bytes( 6 ) );
		mkdir( $root . '/src', 0777, true );
		mkdir( $root . '/tests/e2e/specs', 0777, true );
		$this->roots[] = $root;

		$list = implode( ",\n\t", array_map( fn( $id ) => "'" . $id . "'", $ids ) );
		file_put_contents( $root . '/src/preflight.php', "<?php\nnamespace WPVIP\\SSO\\Preflight;\n\nconst CHECK_IDS = [\n\t{$list},\n];\n" );

		foreach ( $specs as $name => $body ) {
			file_put_contents( $root . '/tests/e2e/specs/' . $name, $body );
		}

		return $root;
	}

	private function spec_with( array $ids ): string {
		$list = implode( ', ', array_map( fn( $id ) => "'" . $id . "'", $ids ) );
		return "const IDS = [\n\t{$list},\n];\nconst OTHER = [ 'config', 'role_map' ];\n";
	}

	/** @return array{0:int,1:string} exit status and combined output */
	private function run_script( string $root ): array {
		$out = [];
		$rc  = 0;
		exec( escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( self::SCRIPT ) . ' ' . escapeshellarg( $root ) . ' 2>&1', $out, $rc );
		return [ $rc, implode( "\n", $out ) ];
	}

	public function test_matching_copies_pass(): void {
		$ids  = [ 'kill_switch', 'config', 'replay_store' ];
		$root = $this->root( $ids, [ 'a.spec.js' => $this->spec_with( $ids ), 'b.spec.js' => $this->spec_with( $ids ) ] );

		[ $rc, $out ] = $this->run_script( $root );

		$this->assertSame( 0, $rc, $out );
		$this->assertStringContainsString( '2 spec copies match', $out );
	}

	public function test_a_new_check_missing_from_a_spec_fails_naming_the_spec_and_the_id(): void {
		$old  = [ 'kill_switch', 'config', 'replay_store' ];
		$new  = [ 'kill_switch', 'config', 'replay_store', 'brand_new_check' ];
		$root = $this->root( $new, [ 'fresh.spec.js' => $this->spec_with( $new ), 'stale.spec.js' => $this->spec_with( $old ) ] );

		[ $rc, $out ] = $this->run_script( $root );

		$this->assertSame( 1, $rc, $out );
		$this->assertStringContainsString( 'stale.spec.js', $out );
		$this->assertStringContainsString( 'missing from the spec: brand_new_check', $out );
		$this->assertStringNotContainsString( 'fresh.spec.js', $out, 'only the stale spec is named' );
	}

	public function test_a_removed_check_still_in_a_spec_fails(): void {
		$root = $this->root(
			[ 'kill_switch', 'config' ],
			[ 'a.spec.js' => $this->spec_with( [ 'kill_switch', 'config', 'gone_check' ] ) ]
		);

		[ $rc, $out ] = $this->run_script( $root );

		$this->assertSame( 1, $rc, $out );
		$this->assertStringContainsString( 'not registered by src/preflight.php: gone_check', $out );
	}

	public function test_a_reordered_copy_fails(): void {
		$root = $this->root(
			[ 'kill_switch', 'config', 'role_map' ],
			[ 'a.spec.js' => $this->spec_with( [ 'kill_switch', 'role_map', 'config' ] ) ]
		);

		[ $rc, $out ] = $this->run_script( $root );

		$this->assertSame( 1, $rc, $out );
		$this->assertStringContainsString( 'different order', $out );
	}

	public function test_the_list_is_read_from_preflight_not_hard_coded(): void {
		// Same spec text, two different source lists: the verdict flips.
		$spec = $this->spec_with( [ 'kill_switch', 'config' ] );

		$this->assertSame( 0, $this->run_script( $this->root( [ 'kill_switch', 'config' ], [ 'a.spec.js' => $spec ] ) )[0] );
		$this->assertSame( 1, $this->run_script( $this->root( [ 'kill_switch', 'config', 'extra' ], [ 'a.spec.js' => $spec ] ) )[0] );
	}

	public function test_no_spec_copy_found_is_an_error_not_a_pass(): void {
		$root = $this->root( [ 'kill_switch', 'config' ], [ 'a.spec.js' => "const X = [ 'config' ];\n" ] );

		[ $rc, $out ] = $this->run_script( $root );

		$this->assertSame( 2, $rc, $out );
	}

	public function test_the_real_specs_match_the_real_preflight_list(): void {
		[ $rc, $out ] = $this->run_script( dirname( __DIR__ ) );

		$this->assertSame( 0, $rc, $out );
	}

	public function test_the_contract_script_runs_the_check(): void {
		$contract = (string) file_get_contents( __DIR__ . '/../bin/check-upstream-contract.php' );

		$this->assertStringContainsString( 'check-e2e-check-ids.php', $contract );
		$this->assertStringNotContainsString( "'kill_switch'", $contract, 'the id list is never copied into the contract script' );
	}

	public function test_the_pa009_title_does_not_hard_code_a_count(): void {
		$spec = (string) file_get_contents( __DIR__ . '/e2e/specs/acceptance-pa-009-preflight-robustness.spec.js' );

		$this->assertDoesNotMatchRegularExpression( '/all (?:fifteen|sixteen|seventeen|eighteen|nineteen|twenty|\d+) checks/i', $spec );
	}
}
