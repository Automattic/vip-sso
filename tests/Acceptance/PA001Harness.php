<?php
/**
 * PA-vip-sso-001 acceptance harness (QA, written from the ticket only).
 *
 * Runs the real `bin/check-upstream-drift.php` CLI as a black box against
 * fixture inputs, with no network:
 *
 * - A sandbox copy of the repo layout (bin/, src/, composer.json, a vendor
 *   symlink) gets a fixture `composer.lock` and `.github/upstream-drift.json`.
 * - Stub `composer` and `git` executables (tests/Acceptance/stubs) sit first
 *   on PATH and replay the ticket's recorded resolver and ls-remote output.
 *   They log every call, so tests can assert exact probe arguments, the temp
 *   probe project, and call budgets.
 * - RUNNER_TEMP, TMPDIR, HOME, COMPOSER_HOME, and GITHUB_STEP_SUMMARY all
 *   point inside the sandbox.
 *
 * Interface assumptions (the ticket does not name function signatures):
 * the script shells out to `composer` and `git` resolved through PATH (or
 * `php $COMPOSER_BINARY`), and finds composer.lock and the acknowledgement
 * file at the repo root (dirname of bin/) or the working directory; both are
 * the sandbox root here.
 */

use PHPUnit\Framework\Assert;

final class PA001Harness {

	public const SCRIPT_REL = 'bin/check-upstream-drift.php';

	/** Today's php-saml release list, newest first, as `composer show -a` returns it. */
	public const TODAY_VERSIONS = [
		'dev-master',
		'4.x-dev',
		'4.3.2',
		'4.3.1',
		'4.3.0',
		'4.2.0',
		'4.1.0',
		'4.0.1',
		'4.0.0',
		'3.x-dev',
		'3.8.2',
		'3.8.1',
		'3.8.0',
		'3.7.0',
		'3.6.1',
		'3.6.0',
		'3.5.1',
		'3.5.0',
		'2.20.0',
	];

	/** Releases whose constraint admits xmlseclibs 4.0.0 today (the open-ended `>=` ones). */
	public const TODAY_ALLOWED = [ '4.3.1', '4.1.0', '4.0.1', '4.0.0', '3.8.1', '3.8.0', '3.7.0', '3.6.1', '3.6.0', '3.5.1', '3.5.0' ];

	/** humanmade/wp-simple-saml tags as of 2026-10-01. */
	public const TODAY_TAGS = [
		'0.2', '0.2.1', '0.3', '0.3-no-vendor', '0.4', '0.4-beta1', '0.4.1', '0.4.2', '0.4.3',
		'0.5.0', '0.5.1', '0.5.2', '0.5.3', '0.5.4', '0.5.5',
	];

	public const BLOCKED_TODAY = 'blocked: php-saml 3.8.2 (humanmade line) and 4.3.2 (newest) require robrichards/xmlseclibs ^3.1.5';

	public const ERR = '::error title=Upstream drift::';
	public const WARN = '::warning title=Upstream drift::';

	/** @var string */
	public $root;
	/** @var string */
	public $repo;
	/** @var string */
	public $runner_temp;
	/** @var string */
	public $tmpdir;
	/** @var string */
	public $summary_file;
	/** @var string */
	private $stub_dir;
	/** @var string */
	private $log;

	public static function repo_root(): string {
		return dirname( __DIR__, 2 );
	}

	public static function script_exists(): bool {
		return is_file( self::repo_root() . '/' . self::SCRIPT_REL );
	}

	/** Today's real upstream state; tests override pieces of it. */
	public static function today(): array {
		return [
			'versions'       => self::TODAY_VERSIONS,
			'allowed'        => self::TODAY_ALLOWED,
			'resolve_to'     => '3.8.2',
			'tags'           => self::TODAY_TAGS,
			'probe_override' => (object) [],
			'lock'           => self::lock(),
			'ack'            => '{}',
			'summary'        => true,
			'runner_temp'    => true,
			'composer_json'  => null,
		];
	}

	/** A composer.lock shaped like the repo's, with the humanmade entry adjustable. */
	public static function lock( string $humanmade_version = '0.5.5', ?string $saml_constraint = '^3.8.1', bool $with_humanmade = true ): string {
		$packages = [];
		if ( $with_humanmade ) {
			$hm = [
				'name'    => 'humanmade/wp-simple-saml',
				'version' => $humanmade_version,
				'source'  => [
					'type'      => 'git',
					'url'       => 'https://github.com/humanmade/wp-simple-saml.git',
					'reference' => str_repeat( 'a', 40 ),
				],
				'type'    => 'wordpress-plugin',
			];
			if ( null !== $saml_constraint ) {
				$hm['require'] = [ 'onelogin/php-saml' => $saml_constraint ];
			}
			$packages[] = $hm;
		}
		$packages[] = [
			'name'    => 'onelogin/php-saml',
			'version' => '3.8.2',
			'require' => [
				'php'                    => '>=7.2',
				'robrichards/xmlseclibs' => '^3.1.5',
			],
		];
		$packages[] = [
			'name'    => 'robrichards/xmlseclibs',
			'version' => '3.1.5',
			'require' => [
				'ext-openssl' => '*',
				'php'         => '>= 5.4',
			],
		];
		return json_encode(
			[
				'_readme'          => [ 'fixture for PA-vip-sso-001 acceptance tests' ],
				'content-hash'     => str_repeat( '0', 32 ),
				'packages'         => $packages,
				'packages-dev'     => [],
				'platform'         => [ 'php' => '>=8.2' ],
				'platform-overrides' => [ 'php' => '8.2.24' ],
			],
			JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES
		);
	}

	public function __construct() {
		Assert::assertFileExists(
			self::repo_root() . '/' . self::SCRIPT_REL,
			'PA-vip-sso-001: ' . self::SCRIPT_REL . ' does not exist yet.'
		);

		$base       = realpath( sys_get_temp_dir() );
		$this->root = $base . '/pa001-' . bin2hex( random_bytes( 6 ) );
		$this->repo        = $this->root . '/repo';
		$this->runner_temp = $this->root . '/runner-temp';
		$this->tmpdir      = $this->root . '/tmp';
		$this->stub_dir    = $this->root . '/stubs';
		$this->log         = $this->root . '/calls.jsonl';
		$this->summary_file = $this->root . '/step-summary.md';

		foreach ( [ $this->repo, $this->repo . '/.github', $this->runner_temp, $this->tmpdir, $this->stub_dir, $this->root . '/home' ] as $dir ) {
			mkdir( $dir, 0777, true );
		}

		$src = self::repo_root();
		self::copy_tree( $src . '/bin', $this->repo . '/bin' );
		if ( is_dir( $src . '/src' ) ) {
			self::copy_tree( $src . '/src', $this->repo . '/src' );
		}
		symlink( $src . '/vendor', $this->repo . '/vendor' );
		copy( $src . '/composer.json', $this->repo . '/composer.json' );

		// Stub executables first on PATH, plus php itself.
		$php = PHP_BINARY;
		symlink( $php, $this->stub_dir . '/php' );
		foreach ( [ 'composer' => 'pa001-composer.php', 'git' => 'pa001-git.php' ] as $name => $file ) {
			$wrapper = $this->stub_dir . '/' . $name;
			file_put_contents(
				$wrapper,
				"#!/bin/sh\nexec " . escapeshellarg( $php ) . ' ' . escapeshellarg( __DIR__ . '/stubs/' . $file ) . " \"\$@\"\n"
			);
			chmod( $wrapper, 0755 );
		}
		touch( $this->log );
	}

	public function cleanup(): void {
		if ( $this->root && is_dir( $this->root ) ) {
			self::rm_tree( $this->root );
		}
	}

	/**
	 * Run the checker against a scenario.
	 *
	 * @return array{exit:int,stdout:string,stderr:string,output:string,lines:string[],summary:?string,calls:array}
	 */
	public function run( array $scenario ): array {
		$scenario = array_merge( self::today(), $scenario );

		if ( null === $scenario['lock'] ) {
			@unlink( $this->repo . '/composer.lock' );
		} else {
			file_put_contents( $this->repo . '/composer.lock', $scenario['lock'] );
		}
		if ( null === $scenario['ack'] ) {
			@unlink( $this->repo . '/.github/upstream-drift.json' );
		} else {
			file_put_contents( $this->repo . '/.github/upstream-drift.json', $scenario['ack'] );
		}

		// The checker reads config.platform.php from the repo's composer.json.
		// null keeps the real repo copy; a string replaces it.
		if ( is_string( $scenario['composer_json'] ) ) {
			file_put_contents( $this->repo . '/composer.json', $scenario['composer_json'] );
		} else {
			copy( self::repo_root() . '/composer.json', $this->repo . '/composer.json' );
		}

		$scenario_file = $this->root . '/scenario.json';
		file_put_contents( $scenario_file, json_encode( $scenario ) );
		file_put_contents( $this->log, '' );
		@unlink( $this->summary_file );

		$env = [
			'PATH'                    => $this->stub_dir . ':/usr/bin:/bin',
			'HOME'                    => $this->root . '/home',
			'COMPOSER_HOME'           => $this->root . '/home/.composer',
			'COMPOSER_BINARY'         => __DIR__ . '/stubs/pa001-composer.php',
			'COMPOSER_DISABLE_NETWORK' => '1',
			'TMPDIR'                  => $this->tmpdir,
			'PA001_STUB_SCENARIO'     => $scenario_file,
			'PA001_STUB_LOG'          => $this->log,
		];
		if ( $scenario['runner_temp'] ) {
			$env['RUNNER_TEMP'] = $this->runner_temp;
		}
		if ( $scenario['summary'] ) {
			// A string seeds the file, as earlier steps in the same job would.
			file_put_contents( $this->summary_file, is_string( $scenario['summary'] ) ? $scenario['summary'] : '' );
			$env['GITHUB_STEP_SUMMARY'] = $this->summary_file;
		}
		if ( isset( $scenario['env'] ) ) {
			$env = array_merge( $env, $scenario['env'] );
		}

		$proc = proc_open(
			[ PHP_BINARY, $this->repo . '/' . self::SCRIPT_REL ],
			[ 1 => [ 'pipe', 'w' ], 2 => [ 'pipe', 'w' ] ],
			$pipes,
			$this->repo,
			$env
		);
		Assert::assertIsResource( $proc, 'could not start the drift checker' );
		$stdout = stream_get_contents( $pipes[1] );
		$stderr = stream_get_contents( $pipes[2] );
		fclose( $pipes[1] );
		fclose( $pipes[2] );
		$exit = proc_close( $proc );

		$calls = [];
		foreach ( file( $this->log, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES ) as $line ) {
			$calls[] = json_decode( $line, true );
		}

		$output = $stdout . "\n" . $stderr;
		return [
			'exit'    => $exit,
			'stdout'  => $stdout,
			'stderr'  => $stderr,
			'output'  => $output,
			'lines'   => array_map( 'trim', preg_split( '/\R/', $output ) ),
			'summary' => ( $scenario['summary'] && is_file( $this->summary_file ) ) ? (string) file_get_contents( $this->summary_file ) : null,
			'calls'   => $calls,
		];
	}

	/** Composer `require` calls that probe xmlseclibs ^4. */
	public static function probes( array $r ): array {
		$out = [];
		foreach ( $r['calls'] as $c ) {
			if ( 'composer' !== $c['tool'] || ! in_array( 'require', $c['argv'], true ) ) {
				continue;
			}
			$joined = implode( ' ', $c['argv'] );
			if ( false === stripos( $joined, 'robrichards/xmlseclibs' ) ) {
				continue;
			}
			$out[] = [ 'call' => $c, 'saml' => self::saml_requirement( $c['argv'] ) ];
		}
		return $out;
	}

	/** The php-saml constraint a composer argv asks for, in any of Composer's accepted spellings. */
	public static function saml_requirement( array $argv ): ?string {
		foreach ( $argv as $i => $a ) {
			if ( preg_match( '#^onelogin/php-saml[:=](.*)$#i', $a, $m ) ) {
				return $m[1];
			}
			if ( 'onelogin/php-saml' === strtolower( $a ) ) {
				return $argv[ $i + 1 ] ?? '';
			}
		}
		return null;
	}

	public static function probed_versions( array $r ): array {
		return array_map( static fn( $p ) => ltrim( (string) $p['saml'], 'v' ), self::probes( $r ) );
	}

	public static function composer_calls( array $r ): array {
		return array_values(
			array_filter(
				$r['calls'],
				static fn( $c ) => 'composer' === $c['tool'] && ( in_array( 'show', $c['argv'], true ) || in_array( 'require', $c['argv'], true ) )
			)
		);
	}

	public static function git_calls( array $r ): array {
		return array_values( array_filter( $r['calls'], static fn( $c ) => 'git' === $c['tool'] ) );
	}

	/** Lines that are GitHub workflow commands with the given prefix. */
	public static function lines_with( array $r, string $prefix ): array {
		return array_values( array_filter( $r['lines'], static fn( $l ) => 0 === strpos( $l, $prefix ) ) );
	}

	public static function describe( array $r ): string {
		return "exit {$r['exit']}\n--- stdout\n{$r['stdout']}\n--- stderr\n{$r['stderr']}\n--- summary\n" . ( $r['summary'] ?? '(GITHUB_STEP_SUMMARY not written)' )
			. "\n--- calls\n" . implode( "\n", array_map( static fn( $c ) => $c['tool'] . ' ' . implode( ' ', $c['argv'] ), $r['calls'] ) );
	}

	/** A Markdown table row in the summary containing both the label and the cell text. */
	public static function assert_summary_row( array $r, string $label, string $cell ): void {
		Assert::assertNotNull( $r['summary'], 'job summary was not written' . "\n" . self::describe( $r ) );
		foreach ( preg_split( '/\R/', $r['summary'] ) as $line ) {
			if ( 0 === strpos( ltrim( $line ), '|' ) && false !== strpos( $line, $label ) && false !== strpos( $line, $cell ) ) {
				Assert::assertTrue( true );
				return;
			}
		}
		Assert::fail( "job summary has no table row with `{$label}` and `{$cell}`\n" . self::describe( $r ) );
	}

	/** Count of "acknowledged" not preceded by "un". */
	public static function acknowledged_count( string $text ): int {
		return preg_match_all( '/(?<!un)acknowledged/i', $text );
	}

	private static function copy_tree( string $from, string $to ): void {
		mkdir( $to, 0777, true );
		$it = new RecursiveIteratorIterator( new RecursiveDirectoryIterator( $from, FilesystemIterator::SKIP_DOTS ), RecursiveIteratorIterator::SELF_FIRST );
		foreach ( $it as $item ) {
			$dest = $to . '/' . $it->getSubPathName();
			if ( $item->isDir() ) {
				@mkdir( $dest, 0777, true );
			} else {
				copy( $item->getPathname(), $dest );
				chmod( $dest, fileperms( $item->getPathname() ) & 0777 );
			}
		}
	}

	private static function rm_tree( string $dir ): void {
		$it = new RecursiveIteratorIterator( new RecursiveDirectoryIterator( $dir, FilesystemIterator::SKIP_DOTS ), RecursiveIteratorIterator::CHILD_FIRST );
		foreach ( $it as $item ) {
			if ( $item->isLink() || ! $item->isDir() ) {
				unlink( $item->getPathname() );
			} else {
				rmdir( $item->getPathname() );
			}
		}
		rmdir( $dir );
	}
}

/**
 * Base class: one sandbox per test.
 */
abstract class PA001TestCase extends \PHPUnit\Framework\TestCase {

	/** @var PA001Harness */
	protected $h;

	protected function setUp(): void {
		$this->h = new PA001Harness();
	}

	protected function tearDown(): void {
		if ( $this->h ) {
			$this->h->cleanup();
		}
	}

	protected function run_check( array $scenario = [] ): array {
		return $this->h->run( $scenario );
	}

	protected function assertExit( int $expected, array $r ): void {
		$this->assertSame( $expected, $r['exit'], PA001Harness::describe( $r ) );
	}

	protected function assertLine( string $line, array $r ): void {
		$this->assertContains( $line, $r['lines'], "expected output line:\n{$line}\n" . PA001Harness::describe( $r ) );
	}
}
