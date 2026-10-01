<?php
/**
 * PA-vip-sso-001 acceptance: static deliverables. The workflow file, the
 * acknowledgement file, the composer script, docs pointers, files that must
 * stay unchanged, and the "pure functions are namespaced and loadable without
 * running the CLI" amendment. Written from the ticket only.
 */

require_once __DIR__ . '/PA001Harness.php';

use PHPUnit\Framework\TestCase;

class PA001StaticContractTest extends TestCase {

	private const WORKFLOW = '.github/workflows/upstream-drift.yml';

	private const CI = '.github/workflows/ci.yml';

	private const DEPENDABOT = '.github/dependabot.yml';

	/** The composer entry of .github/dependabot.yml as of 0.4.2; PA-vip-sso-006 keeps it verbatim. */
	private const DEPENDABOT_COMPOSER = <<<'YAML'
  - package-ecosystem: composer
    directory: "/"
    schedule:
      interval: weekly
    # Upstream bumps arrive as PRs; CI's lint + contract + unit gauntlet
    # decides whether the new base is safe. Never merge red.

YAML;

	private static function root(): string {
		return PA001Harness::repo_root();
	}

	/** Parse a YAML file (default: the upstream-drift workflow) with Ruby's Psych (YAML 1.1; `on:` becomes the key `true`). */
	private function workflow( string $rel = self::WORKFLOW ): array {
		$path = self::root() . '/' . $rel;
		$this->assertFileExists( $path, $rel . ' does not exist yet.' );
		$cmd  = 'ruby -ryaml -rjson -e ' . escapeshellarg( 'print JSON.generate(YAML.safe_load(File.read(ARGV[0])))' ) . ' ' . escapeshellarg( $path ) . ' 2>&1';
		$json = shell_exec( $cmd );
		$data = json_decode( (string) $json, true );
		$this->assertIsArray( $data, "could not parse the workflow as YAML (needs ruby): {$json}" );
		return $data;
	}

	private function triggers( array $wf ): array {
		$on = $wf['on'] ?? $wf['true'] ?? null;
		$this->assertNotNull( $on, 'workflow has no `on:` block' );
		if ( is_string( $on ) ) {
			return [ $on => null ];
		}
		if ( array_is_list( $on ) ) {
			return array_fill_keys( $on, null );
		}
		return $on;
	}

	// AC workflow: triggers only on schedule and workflow_dispatch (EO-15: never push or pull request).
	public function test_ac_workflow_triggers_only_schedule_and_workflow_dispatch(): void {
		$on   = $this->triggers( $this->workflow() );
		$keys = array_keys( $on );
		sort( $keys );
		$this->assertSame( [ 'schedule', 'workflow_dispatch' ], $keys );
		$this->assertArrayNotHasKey( 'push', $on );
		$this->assertArrayNotHasKey( 'pull_request', $on );
		$this->assertArrayNotHasKey( 'pull_request_target', $on );
	}

	// AC workflow: weekly on Monday, not ci.yml's minute.
	public function test_ac_workflow_schedule_is_weekly_monday_not_ci_minute(): void {
		$on = $this->triggers( $this->workflow() );
		$this->assertIsArray( $on['schedule'] ?? null );
		$this->assertCount( 1, $on['schedule'], 'exactly one weekly cron' );
		$cron = trim( (string) ( $on['schedule'][0]['cron'] ?? '' ) );
		$parts = preg_split( '/\s+/', $cron );
		$this->assertCount( 5, $parts, "cron `{$cron}`" );
		[ $min, $hour, $dom, $month, $dow ] = $parts;
		$this->assertMatchesRegularExpression( '/^\d{1,2}$/', $min, "cron `{$cron}` minute must be a single fixed minute" );
		$this->assertMatchesRegularExpression( '/^\d{1,2}$/', $hour, "cron `{$cron}` hour must be a single fixed hour" );
		$this->assertSame( '*', $dom );
		$this->assertSame( '*', $month );
		$this->assertMatchesRegularExpression( '/^(1|mon)$/i', $dow, "cron `{$cron}` must run on Monday" );
		$this->assertNotSame( '17 6 * * 1', preg_replace( '/\s+/', ' ', $cron ) );
		$this->assertFalse( (int) $min === 17 && (int) $hour === 6, "cron `{$cron}` collides with ci.yml's 17 6 * * 1" );
	}

	// AC workflow: permissions contents: read and nothing else, at workflow and job level.
	public function test_ac_workflow_permissions_contents_read_only(): void {
		$wf = $this->workflow();
		$this->assertSame( [ 'contents' => 'read' ], $wf['permissions'] ?? null, 'top-level permissions must be exactly contents: read' );
		foreach ( $wf['jobs'] ?? [] as $id => $job ) {
			if ( array_key_exists( 'permissions', $job ) ) {
				$this->assertSame( [ 'contents' => 'read' ], $job['permissions'], "job {$id} widens permissions" );
			}
		}
	}

	// AC workflow: no continue-on-error, so unacknowledged drift fails the run.
	public function test_ac_workflow_has_no_continue_on_error(): void {
		$wf = $this->workflow();
		$this->assertNotEmpty( $wf['jobs'] ?? [] );
		foreach ( $wf['jobs'] as $id => $job ) {
			$this->assertArrayNotHasKey( 'continue-on-error', $job, "job {$id} has continue-on-error" );
			foreach ( $job['steps'] ?? [] as $i => $step ) {
				$this->assertEmpty( $step['continue-on-error'] ?? false, "job {$id} step {$i} has continue-on-error" );
			}
		}
	}

	// AC workflow: actually runs the checker.
	public function test_ac_workflow_runs_the_drift_checker(): void {
		$wf   = $this->workflow();
		$runs = [];
		foreach ( $wf['jobs'] ?? [] as $job ) {
			foreach ( $job['steps'] ?? [] as $step ) {
				$runs[] = (string) ( $step['run'] ?? '' );
			}
		}
		$this->assertMatchesRegularExpression( '#(bin/check-upstream-drift\.php|composer\s+(run(-script)?\s+)?drift\b)#', implode( "\n", $runs ) );
	}

	// NFR security: no secrets, no write-capable tokens, ubuntu-latest runner.
	public function test_nfr_workflow_uses_no_secrets_and_runs_on_ubuntu_latest(): void {
		$this->assertFileExists( self::root() . '/' . self::WORKFLOW );
		$raw = (string) file_get_contents( self::root() . '/' . self::WORKFLOW );
		// Ignore YAML comment lines so an explanatory comment cannot trip the check.
		$code = preg_replace( '/^\s*#.*$/m', '', $raw );
		$this->assertStringNotContainsString( 'secrets.', $code );
		$this->assertDoesNotMatchRegularExpression( '/:\s*write\b/', $code );
		foreach ( $this->workflow()['jobs'] ?? [] as $id => $job ) {
			$this->assertSame( 'ubuntu-latest', $job['runs-on'] ?? null, "job {$id} runs-on" );
		}
	}

	// Scope: acknowledgement file exists, containing `{}`.
	public function test_scope_ack_file_exists_and_is_empty_object(): void {
		$path = self::root() . '/.github/upstream-drift.json';
		$this->assertFileExists( $path );
		$raw = trim( (string) file_get_contents( $path ) );
		$decoded = json_decode( $raw );
		$this->assertInstanceOf( stdClass::class, $decoded, '.github/upstream-drift.json must be a JSON object' );
		$this->assertSame( [], get_object_vars( $decoded ), '.github/upstream-drift.json must ship as {}' );
	}

	// Scope: `composer drift` script runs the checker.
	public function test_scope_composer_drift_script_runs_checker(): void {
		$composer = json_decode( (string) file_get_contents( self::root() . '/composer.json' ), true );
		$this->assertArrayHasKey( 'drift', $composer['scripts'] ?? [], 'composer.json has no `drift` script' );
		$this->assertStringContainsString( 'check-upstream-drift.php', implode( ' ', (array) $composer['scripts']['drift'] ) );
	}

	// Scope: README composer command block mentions `composer drift`.
	public function test_scope_readme_lists_composer_drift(): void {
		$this->assertMatchesRegularExpression( '/^composer drift\b/m', (string) file_get_contents( self::root() . '/README.md' ) );
	}

	// Scope: playbook has an "Upstream drift" section with the four points the ticket requires.
	public function test_scope_playbook_has_upstream_drift_section(): void {
		$doc = (string) file_get_contents( self::root() . '/docs/CVE-RESPONSE-PLAYBOOK.md' );
		$this->assertSame( 1, preg_match( '/^#{2,4} .*Upstream drift/mi', $doc ), 'docs/CVE-RESPONSE-PLAYBOOK.md has no "Upstream drift" heading' );
		preg_match( '/^(#{2,4}) [^\n]*Upstream drift[^\n]*\n(.*?)(?=^#{2,4} |\z)/msi', $doc, $m );
		$section = strtolower( $m[2] ?? '' );
		$this->assertStringContainsString( 'not reachable', $section );
		$this->assertStringContainsString( 'reachable', str_replace( 'not reachable', '', $section ) );
		$this->assertStringContainsString( 'upstream-drift.json', $section, 'section must say how to acknowledge' );
		$this->assertStringContainsString( 'decision', $section, 'section must say acknowledging is a decision' );
		$this->assertStringNotContainsString( "\u{2014}", $m[0] ?? '', 'no em dashes' );
	}

	/** Every workflow file, relative to the repo root. */
	private static function workflow_files(): array {
		$files = array_merge( glob( self::root() . '/.github/workflows/*.yml' ), glob( self::root() . '/.github/workflows/*.yaml' ) );
		sort( $files );
		return array_map( static fn( $f ) => substr( $f, strlen( self::root() ) + 1 ), $files );
	}

	// PA-vip-sso-006 EO-6: every uses: is a full commit SHA plus a comment naming the tag; checkouts do not persist the token.
	public function test_pa006_actions_are_pinned_to_commits_and_checkouts_drop_the_token(): void {
		$files = self::workflow_files();
		$this->assertContains( self::CI, $files );
		$this->assertContains( self::WORKFLOW, $files );
		$uses      = 0;
		$checkouts = 0;
		foreach ( $files as $rel ) {
			// Raw lines: the SHA and the tag comment (YAML drops comments).
			foreach ( explode( "\n", (string) file_get_contents( self::root() . '/' . $rel ) ) as $i => $line ) {
				if ( 1 === preg_match( '/^\s*(-\s+)?uses:/', $line ) ) {
					++$uses;
					$this->assertMatchesRegularExpression(
						'/^\s*(-\s+)?uses: [A-Za-z0-9_.-]+\/[A-Za-z0-9_.\/-]+@[0-9a-f]{40} # v?\d+\.\d+\.\d+$/',
						$line,
						"{$rel}:" . ( $i + 1 ) . ' is not pinned to a commit SHA with a # vX.Y.Z tag comment'
					);
				}
			}
			// Parsed steps: every step's uses is a SHA, and every checkout sets persist-credentials: false.
			foreach ( $this->workflow( $rel )['jobs'] ?? [] as $id => $job ) {
				foreach ( $job['steps'] ?? [] as $n => $step ) {
					if ( ! isset( $step['uses'] ) ) {
						continue;
					}
					$this->assertMatchesRegularExpression( '/@[0-9a-f]{40}$/', $step['uses'], "{$rel} job {$id} step {$n}" );
					if ( str_starts_with( $step['uses'], 'actions/checkout@' ) ) {
						++$checkouts;
						$this->assertFalse( $step['with']['persist-credentials'] ?? null, "{$rel} job {$id} step {$n}: checkout must set persist-credentials: false" );
					}
				}
			}
		}
		$this->assertSame( 12, $uses, 'ci.yml has 10 uses: lines and upstream-drift.yml 2' );
		$this->assertSame( 4, $checkouts, 'three checkouts in ci.yml, one in upstream-drift.yml' );
	}

	// PA-vip-sso-006 EO-7: the composer entry is unchanged and a weekly github-actions entry covers /.
	public function test_pa006_dependabot_keeps_composer_and_adds_github_actions(): void {
		$raw = (string) file_get_contents( self::root() . '/' . self::DEPENDABOT );
		$this->assertStringContainsString( self::DEPENDABOT_COMPOSER, $raw, 'the composer entry changed' );
		$data    = $this->workflow( self::DEPENDABOT );
		$this->assertSame( 2, $data['version'] ?? null );
		$entries = [];
		foreach ( $data['updates'] ?? [] as $u ) {
			$entries[ $u['package-ecosystem'] ?? '' ] = $u;
		}
		$this->assertSame( [ 'composer', 'github-actions' ], array_keys( $entries ) );
		foreach ( $entries as $eco => $u ) {
			$this->assertSame( '/', $u['directory'] ?? null, "{$eco} directory" );
			$this->assertSame( 'weekly', $u['schedule']['interval'] ?? null, "{$eco} schedule" );
		}
	}

	// PA-vip-sso-006 EO-8: ci.yml grants contents: read at the top level and no job widens it.
	public function test_pa006_ci_permissions_are_contents_read(): void {
		$wf = $this->workflow( self::CI );
		$this->assertSame( [ 'contents' => 'read' ], $wf['permissions'] ?? null, 'ci.yml top-level permissions must be exactly contents: read' );
		foreach ( $wf['jobs'] ?? [] as $id => $job ) {
			$this->assertArrayNotHasKey( 'permissions', $job, "ci.yml job {$id} sets its own permissions" );
		}
	}

	// PA-vip-sso-006 EO-9: upstream-drift.yml has no line over 100 characters.
	public function test_pa006_upstream_drift_workflow_lines_fit_100_columns(): void {
		foreach ( explode( "\n", (string) file_get_contents( self::root() . '/' . self::WORKFLOW ) ) as $i => $line ) {
			$this->assertLessThanOrEqual( 100, strlen( $line ), self::WORKFLOW . ':' . ( $i + 1 ) . ' is longer than 100 characters' );
		}
	}

	// AC: the dev's own fixture suite exists.
	public function test_ac_dev_unit_suite_exists(): void {
		$this->assertFileExists( self::root() . '/tests/UpstreamDriftTest.php' );
	}

	// Amendment + Technical Notes: pure functions loadable without running the CLI, namespaced, no clash with bootstrap shims.
	public function test_amendment_pure_functions_are_namespaced_and_require_safe(): void {
		$root   = self::root();
		$script = $root . '/' . PA001Harness::SCRIPT_REL;
		$this->assertFileExists( $script );

		$candidates = [ $script ];
		foreach ( glob( $root . '/bin/*.php' ) as $f ) {
			if ( ! in_array( basename( $f ), [ 'check-upstream-contract.php', 'check-upstream-drift.php' ], true ) ) {
				$candidates[] = $f;
			}
		}

		$stub_log = tempnam( sys_get_temp_dir(), 'pa001log' );
		$found    = [];
		$report   = [];
		foreach ( $candidates as $file ) {
			$code = 'require ' . var_export( $root . '/tests/bootstrap.php', true ) . ';'
				. '$before = get_defined_functions()["user"];'
				. 'require ' . var_export( $file, true ) . ';'
				. 'echo "\nPA001-FUNCS:" . json_encode( array_values( array_diff( get_defined_functions()["user"], $before ) ) );';
			$proc = proc_open(
				[ PHP_BINARY, '-d', 'display_errors=stderr', '-r', $code ],
				[ 1 => [ 'pipe', 'w' ], 2 => [ 'pipe', 'w' ] ],
				$pipes,
				$root,
				[
					'PATH'           => '/nonexistent',
					'PA001_STUB_LOG' => $stub_log,
				]
			);
			$out  = stream_get_contents( $pipes[1] );
			$err  = stream_get_contents( $pipes[2] );
			fclose( $pipes[1] );
			fclose( $pipes[2] );
			$exit = proc_close( $proc );

			$rel = substr( $file, strlen( $root ) + 1 );
			if ( 0 !== $exit || ! preg_match( '/PA001-FUNCS:(\[.*\])\s*$/s', $out, $m ) ) {
				$report[] = "{$rel}: requiring it ran or died (exit {$exit}): " . trim( $out . ' ' . $err );
				continue;
			}
			$funcs   = json_decode( $m[1], true );
			$globals = array_filter( $funcs, static fn( $f ) => false === strpos( $f, '\\' ) );
			$this->assertSame( [], array_values( $globals ), "{$rel} declares global functions; the amendment requires a namespace" );
			$this->assertSame( '', trim( substr( $out, 0, strpos( $out, 'PA001-FUNCS:' ) ) ), "{$rel} printed output when required (the CLI ran)" );
			if ( $funcs ) {
				$found[ $rel ] = $funcs;
			}
		}
		@unlink( $stub_log );

		$this->assertNotEmpty(
			$found,
			"no file in bin/ can be required to load the drift checker's pure functions without running the CLI:\n" . implode( "\n", $report )
		);
	}
}
