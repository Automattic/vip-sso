<?php
/**
 * PA-vip-sso-001 acceptance: how the checker drives Composer and git.
 * Exact-version probes, the temp probe project, probe N selection, the call
 * budget from the performance NFR, and the security NFR (no fixture or
 * acknowledgement value reaches a shell). Written from the ticket only.
 */

require_once __DIR__ . '/PA001Harness.php';

class PA001ProbeContractTest extends PA001TestCase {

	private const RANGE_CHARS = [ '^', '~', '>', '<', '*', '|', ' ', ',' ];

	private function assert_all_probes_exact( array $r ): void {
		$probes = PA001Harness::probes( $r );
		$this->assertNotEmpty( $probes, 'no xmlseclibs ^4 probe was run' . "\n" . PA001Harness::describe( $r ) );
		foreach ( $probes as $p ) {
			$saml = (string) $p['saml'];
			$this->assertMatchesRegularExpression( '/^v?\d+\.\d+\.\d+$/', $saml, 'probe php-saml requirement must be an exact version' . "\n" . PA001Harness::describe( $r ) );
			foreach ( self::RANGE_CHARS as $ch ) {
				$this->assertStringNotContainsString( $ch, $saml, "probe php-saml requirement contains `{$ch}`" );
			}
			$argv  = $p['call']['argv'];
			$xml   = null;
			foreach ( $argv as $i => $a ) {
				if ( preg_match( '#^robrichards/xmlseclibs[:=](.*)$#i', $a, $m ) ) {
					$xml = $m[1];
				} elseif ( 'robrichards/xmlseclibs' === strtolower( $a ) ) {
					$xml = $argv[ $i + 1 ] ?? '';
				}
			}
			$this->assertSame( '^4', $xml, 'probe must require robrichards/xmlseclibs:^4: ' . implode( ' ', $argv ) );
		}
	}

	// AC exact probes: never a range alongside xmlseclibs ^4 (today and in every drift shape).
	public function test_ac_probe_php_saml_requirement_is_always_exact_today(): void {
		$r = $this->run_check();
		$this->assertExit( 0, $r );
		$this->assert_all_probes_exact( $r );
	}

	public function test_ac_probe_php_saml_requirement_is_always_exact_under_drift(): void {
		$r = $this->run_check(
			[
				'versions'   => array_merge( [ '4.4.0', '3.8.3' ], PA001Harness::TODAY_VERSIONS ),
				'allowed'    => array_merge( [ '4.4.0', '3.8.3' ], PA001Harness::TODAY_ALLOWED ),
				'resolve_to' => '3.8.3',
			]
		);
		$this->assertExit( 1, $r );
		$this->assert_all_probes_exact( $r );
	}

	// AC dry-run flags on every require; the repo's own composer files untouched.
	public function test_ac_every_require_is_dry_run_no_interaction_no_audit(): void {
		$r = $this->run_check();
		$requires = array_filter( $r['calls'], static fn( $c ) => 'composer' === $c['tool'] && in_array( 'require', $c['argv'], true ) );
		$this->assertNotEmpty( $requires, PA001Harness::describe( $r ) );
		foreach ( $requires as $c ) {
			foreach ( [ '--dry-run', '--no-interaction', '--no-audit' ] as $flag ) {
				$this->assertContains( $flag, $c['argv'], "require call lacks {$flag}: " . implode( ' ', $c['argv'] ) );
			}
		}
	}

	// AC probe L version: resolve the lock's constraint, then probe the version Composer locked.
	public function test_ac_probe_l_resolves_lock_constraint_then_probes_locked_version(): void {
		$r = $this->run_check( [ 'resolve_to' => '3.8.2' ] );
		// Reconciled in verify r1 (REV-1 fix, SecUnit ruling): probe N's version
		// is now also a resolve (`onelogin/php-saml:*` under the pinned
		// platform), so filter it out and count probe-L resolves only.
		$resolves = array_values(
			array_filter(
				$r['calls'],
				static fn( $c ) => 'composer' === $c['tool'] && in_array( 'require', $c['argv'], true ) && false === stripos( implode( ' ', $c['argv'] ), 'xmlseclibs' )
					&& '*' !== PA001Harness::saml_requirement( $c['argv'] )
			)
		);
		$this->assertCount( 1, $resolves, 'exactly one probe-L version resolve' . "\n" . PA001Harness::describe( $r ) );
		$this->assertSame( '^3.8.1', PA001Harness::saml_requirement( $resolves[0]['argv'] ), 'probe L must resolve the composer.lock constraint' );
		$this->assertContains( '--dry-run', $resolves[0]['argv'] );
		$this->assertContains( '3.8.2', PA001Harness::probed_versions( $r ), PA001Harness::describe( $r ) );
	}

	// AC probe L: constraint is read from the lock, not hard-coded.
	public function test_ac_probe_l_constraint_comes_from_composer_lock(): void {
		$r = $this->run_check(
			[
				'lock'       => PA001Harness::lock( '0.5.5', '^3.8.2' ),
				'resolve_to' => '3.8.2',
			]
		);
		$this->assertExit( 0, $r );
		$resolve = array_values(
			array_filter(
				$r['calls'],
				static fn( $c ) => 'composer' === $c['tool'] && in_array( 'require', $c['argv'], true ) && false === stripos( implode( ' ', $c['argv'] ), 'xmlseclibs' )
			)
		);
		$this->assertSame( '^3.8.2', PA001Harness::saml_requirement( $resolve[0]['argv'] ?? [] ), PA001Harness::describe( $r ) );
	}

	// AC probe N: pre-release, .x-dev, dev- dropped; max by version_compare, not list position.
	public function test_ac_probe_n_ignores_prereleases_and_dev_versions(): void {
		$versions = array_merge(
			[ 'dev-master', 'dev-feature/xmlseclibs-4', '5.x-dev', '5.0.0-alpha1', '5.0.0-beta2', '4.4.0-RC1', '4.4.0-rc2', '5.0.0.x-dev' ],
			PA001Harness::TODAY_VERSIONS
		);
		$allowed  = array_merge( [ '5.0.0-alpha1', '5.0.0-beta2', '4.4.0-RC1', '4.4.0-rc2' ], PA001Harness::TODAY_ALLOWED );
		$r = $this->run_check(
			[
				'versions' => $versions,
				'allowed'  => $allowed,
			]
		);
		$this->assertExit( 0, $r );
		$probed = PA001Harness::probed_versions( $r );
		sort( $probed );
		$this->assertSame( [ '3.8.2', '4.3.2' ], $probed, PA001Harness::describe( $r ) );
	}

	public function test_ac_probe_n_is_max_by_version_compare_not_list_order(): void {
		$versions = array_merge( array_reverse( PA001Harness::TODAY_VERSIONS ), [ '4.9.0', '4.10.0' ] );
		shuffle( $versions );
		$r = $this->run_check(
			[
				'versions' => $versions,
				'allowed'  => array_merge( [ '4.10.0' ], PA001Harness::TODAY_ALLOWED ),
			]
		);
		$this->assertExit( 1, $r );
		$this->assertContains( '4.10.0', PA001Harness::probed_versions( $r ), PA001Harness::describe( $r ) );
		$this->assertNotContains( '4.9.0', PA001Harness::probed_versions( $r ) );
	}

	// AC: if L and N are the same, one probe.
	public function test_ac_one_probe_when_l_equals_n(): void {
		$r = $this->run_check(
			[
				'lock'       => PA001Harness::lock( '0.5.5', '^4.3' ),
				'resolve_to' => '4.3.2',
			]
		);
		$this->assertExit( 0, $r );
		$this->assertSame( [ '4.3.2' ], PA001Harness::probed_versions( $r ), PA001Harness::describe( $r ) );
	}

	// AC temp project: under RUNNER_TEMP, composer.json is exactly the platform pin.
	public function test_ac_probes_run_in_temp_project_under_runner_temp_with_platform_pin(): void {
		$r = $this->run_check();
		$this->assertExit( 0, $r );
		$requires = array_filter( $r['calls'], static fn( $c ) => 'composer' === $c['tool'] && in_array( 'require', $c['argv'], true ) );
		$this->assertNotEmpty( $requires );
		foreach ( $requires as $c ) {
			$dir = realpath( $c['workdir'] ) ?: $c['workdir'];
			$this->assertStringStartsWith( $this->h->runner_temp . '/', $dir . '/', 'probe project must live under $RUNNER_TEMP: ' . $dir );
			$this->assertStringStartsNotWith( $this->h->repo, $dir, 'probe must not run inside the checkout' );
			$this->assertNotNull( $c['composer_json'], 'probe project has no composer.json at ' . $dir );
			$this->assertSame(
				[ 'config' => [ 'platform' => [ 'php' => '8.2.24' ] ] ],
				json_decode( (string) $c['composer_json'], true ),
				'probe project composer.json must be {"config":{"platform":{"php":"8.2.24"}}}'
			);
		}
	}

	// AC temp project: falls back to sys_get_temp_dir() when RUNNER_TEMP is unset.
	public function test_ac_probes_use_system_temp_when_runner_temp_unset(): void {
		$r = $this->run_check( [ 'runner_temp' => false ] );
		$this->assertExit( 0, $r );
		foreach ( array_filter( $r['calls'], static fn( $c ) => 'composer' === $c['tool'] && in_array( 'require', $c['argv'], true ) ) as $c ) {
			$dir = realpath( $c['workdir'] ) ?: $c['workdir'];
			$this->assertStringStartsWith( $this->h->tmpdir . '/', $dir . '/', 'probe project must live under sys_get_temp_dir(): ' . $dir );
		}
	}

	// NFR security: the repo's composer.json and composer.lock are never touched.
	public function test_nfr_repo_composer_files_unchanged_after_run(): void {
		$lock = PA001Harness::lock();
		$before_json = hash_file( 'sha256', $this->h->repo . '/composer.json' );
		$r = $this->run_check( [ 'lock' => $lock ] );
		$this->assertExit( 0, $r );
		$this->assertSame( $before_json, hash_file( 'sha256', $this->h->repo . '/composer.json' ) );
		$this->assertSame( hash( 'sha256', $lock ), hash_file( 'sha256', $this->h->repo . '/composer.lock' ) );
	}

	// NFR performance: at most five Composer calls and one git ls-remote.
	// Reconciled in verify r1: the ticket's "at most four" is superseded by
	// the SecUnit ruling after fix round 1 (5 calls normally, 6 when a newer
	// php-saml needs a higher PHP; see PA001FixRoundTest for the 6 case).
	public function test_nfr_call_budget_five_composer_calls_one_ls_remote(): void {
		$r = $this->run_check(
			[
				'versions'   => array_merge( [ '4.4.0', '3.8.3' ], PA001Harness::TODAY_VERSIONS ),
				'allowed'    => array_merge( [ '4.4.0', '3.8.3' ], PA001Harness::TODAY_ALLOWED ),
				'resolve_to' => '3.8.3',
			]
		);
		$this->assertLessThanOrEqual( 5, count( PA001Harness::composer_calls( $r ) ), PA001Harness::describe( $r ) );
		$git = PA001Harness::git_calls( $r );
		$this->assertCount( 1, $git, PA001Harness::describe( $r ) );
	}

	// AC humanmade tags: exactly `git ls-remote --tags --refs <humanmade url>`.
	public function test_ac_tags_read_with_ls_remote_tags_refs_on_humanmade_repo(): void {
		$r = $this->run_check();
		$git = PA001Harness::git_calls( $r );
		$this->assertCount( 1, $git, PA001Harness::describe( $r ) );
		$argv = $git[0]['argv'];
		$this->assertContains( 'ls-remote', $argv );
		$this->assertContains( '--tags', $argv );
		$this->assertContains( '--refs', $argv );
		$this->assertContains( 'https://github.com/humanmade/wp-simple-saml.git', $argv );
	}

	// NFR security: acknowledgement values never reach a shell command.
	public function test_nfr_ack_values_never_reach_a_command(): void {
		$marker = $this->h->root . '/PWNED';
		$evil   = '3.8.3"; touch ' . $marker . '; echo "';
		$r = $this->run_check(
			[
				'ack' => json_encode(
					[
						'php_saml_ack'       => [ $evil, '$(touch ' . $marker . ')' ],
						'wp_simple_saml_ack' => '`touch ' . $marker . '`',
					]
				),
			]
		);
		$this->assertFileDoesNotExist( $marker, PA001Harness::describe( $r ) );
		foreach ( $r['calls'] as $c ) {
			$this->assertStringNotContainsString( 'PWNED', implode( ' ', $c['argv'] ), 'an acknowledgement value reached a command' );
		}
		$this->assertNotSame( 1, $r['exit'], 'unmatched acknowledgements are not drift' . "\n" . PA001Harness::describe( $r ) );
	}

	// NFR security: a hostile Packagist version string is filtered, never probed or shelled.
	public function test_nfr_hostile_version_strings_from_packagist_are_never_probed(): void {
		$marker = $this->h->root . '/PWNED';
		$r = $this->run_check(
			[
				'versions' => array_merge(
					[ '9.9.9; touch ' . $marker, '9.9.9 && touch ' . $marker, '$(touch ' . $marker . ')', "9.9.9\ntouch " . $marker, '9.9.9|9' ],
					PA001Harness::TODAY_VERSIONS
				),
			]
		);
		$this->assertExit( 0, $r );
		$this->assertFileDoesNotExist( $marker );
		$probed = PA001Harness::probed_versions( $r );
		sort( $probed );
		$this->assertSame( [ '3.8.2', '4.3.2' ], $probed, PA001Harness::describe( $r ) );
	}

	// NFR security: a hostile "Locking" version from the resolve is rejected, not probed.
	public function test_nfr_hostile_probe_l_version_is_rejected(): void {
		$marker = $this->h->root . '/PWNED';
		$r = $this->run_check( [ 'resolve_to' => '3.8.2; touch ' . $marker ] );
		$this->assertFileDoesNotExist( $marker );
		foreach ( PA001Harness::probes( $r ) as $p ) {
			$this->assertMatchesRegularExpression( '/^v?\d+\.\d+\.\d+$/', (string) $p['saml'] );
		}
		$this->assertSame( 2, $r['exit'], 'an unparseable probe-L version means the check could not run' . "\n" . PA001Harness::describe( $r ) );
	}
}
