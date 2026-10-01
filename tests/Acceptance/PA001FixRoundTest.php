<?php
/**
 * PA-vip-sso-001 acceptance, verify round 1: regression tests for the design
 * changes made in fix round 1 and accepted by SecUnit (SEC-1, SEC-2, REV-1,
 * REV-2), plus the annotation-stream requirement (A4 in the QA plan).
 *
 * Still black box: the real CLI runs against the stub composer/git on PATH.
 */

require_once __DIR__ . '/PA001Harness.php';

class PA001FixRoundTest extends PA001TestCase {

	private const W = PA001Harness::WARN;
	private const E = PA001Harness::ERR;

	/** Hostile Composer transport error text, as security Repro 1 used. */
	private const HOSTILE_TRANSPORT = "\n  In CurlDownloader.php line 1:\n\n  bad ##[warning title=Pwned]fake ##[add-mask]x ::error::y\n  next %0A line\n\n";

	/** Today plus a php-saml 5.0.0 that needs a PHP above the 8.2.24 floor. */
	private function above_floor( array $extra = [] ): array {
		return array_merge(
			[
				'versions'     => array_merge( [ '5.0.0' ], PA001Harness::TODAY_VERSIONS ),
				'above_floor'  => [ '5.0.0' ],
				'requires_php' => [ '5.0.0' => '>=8.3' ],
			],
			$extra
		);
	}

	/** stdout lines that start a workflow command must be ours, with no second command inside. */
	private function assert_only_our_commands( string $stdout, array $r ): void {
		$this->assertStringNotContainsString( '##[', $stdout, 'legacy ##[ command reached stdout' . "\n" . PA001Harness::describe( $r ) );
		foreach ( preg_split( '/\R/', $stdout ) as $line ) {
			if ( false === strpos( $line, '::' ) ) {
				continue;
			}
			$this->assertMatchesRegularExpression( '/^::(warning|error) title=Upstream drift::/', $line, 'a `::` sequence outside our own annotation prefix' . "\n" . PA001Harness::describe( $r ) );
			$data = (string) preg_replace( '/^::(warning|error) title=Upstream drift::/', '', $line );
			$this->assertStringNotContainsString( '::', $data, 'annotation data carries a `::` sequence' . "\n" . PA001Harness::describe( $r ) );
		}
	}

	// A4: annotations must be on stdout (the runner parses workflow commands there).
	public function test_a4_warning_annotations_go_to_stdout_under_actions(): void {
		$r = $this->run_check(
			[
				'versions'   => array_merge( [ '3.8.3' ], PA001Harness::TODAY_VERSIONS ),
				'allowed'    => array_merge( [ '3.8.3' ], PA001Harness::TODAY_ALLOWED ),
				'resolve_to' => '3.8.3',
			]
		);
		$this->assertExit( 1, $r );
		$this->assertStringContainsString( self::W . 'onelogin/php-saml 3.8.3 allows robrichards/xmlseclibs ^4; reachable', $r['stdout'], PA001Harness::describe( $r ) );
		$this->assertStringStartsWith( 'Upstream drift: unacknowledged drift found; see the warnings.', $r['stdout'], PA001Harness::describe( $r ) );
		$this->assertStringNotContainsString( '::', $r['stderr'], PA001Harness::describe( $r ) );
	}

	// A4: error annotations on stdout too, locally and under Actions.
	public function test_a4_error_annotations_go_to_stdout_in_both_modes(): void {
		foreach ( [ true, false ] as $summary ) {
			$r = $this->run_check( [ 'git' => [ 'exit' => 128 ], 'summary' => $summary ] );
			$this->assertExit( 2, $r );
			$this->assertMatchesRegularExpression( '/^::error title=Upstream drift::could not reach /m', $r['stdout'], PA001Harness::describe( $r ) );
			$this->assertStringNotContainsString( '::', $r['stderr'], PA001Harness::describe( $r ) );
		}
	}

	// SEC-1: hostile upstream text cannot inject workflow commands under Actions.
	public function test_sec1_hostile_transport_error_cannot_inject_commands_under_actions(): void {
		$r = $this->run_check( [ 'show' => [ 'exit' => 100, 'stderr' => self::HOSTILE_TRANSPORT ] ] );
		$this->assertExit( 2, $r );
		$lines = preg_split( '/\R/', trim( $r['stdout'] ) );
		$this->assertSame( 'Upstream drift: the check could not run; see the errors. Details are in the job summary.', $lines[0], PA001Harness::describe( $r ) );
		$this->assert_only_our_commands( $r['stdout'], $r );
		$this->assertStringNotContainsString( '| ', $r['stdout'], 'the table must go only to the job summary under Actions' . "\n" . PA001Harness::describe( $r ) );
		$this->assertStringContainsString( 'could not reach repo.packagist.org', $r['stdout'], PA001Harness::describe( $r ) );
	}

	// SEC-1: the same text printed locally in the table is neutralized too.
	public function test_sec1_hostile_transport_error_is_neutralized_in_local_table(): void {
		$r = $this->run_check( [ 'show' => [ 'exit' => 100, 'stderr' => self::HOSTILE_TRANSPORT ], 'summary' => false ] );
		$this->assertExit( 2, $r );
		$this->assertStringContainsString( '| xmlseclibs ^4 via php-saml |', $r['stdout'], PA001Harness::describe( $r ) );
		$this->assert_only_our_commands( $r['stdout'], $r );
	}

	// SEC-1 and SEC-4: hostile resolver text in a blocked constraint reaches
	// neither stdout nor the summary's Markdown as live syntax.
	public function test_sec1_sec4_hostile_blocked_constraint_is_escaped_everywhere(): void {
		$hostile = '^3.1.5 |x| [link](http://127.0.0.1/) <img src=x> `c` ##[add-mask]y ::error::z';
		$r = $this->run_check(
			[
				'probe_override' => [
					'3.8.2' => [
						'exit'   => 2,
						'stderr' => "Your requirements could not be resolved to an installable set of packages.\n\n  Problem 1\n    - onelogin/php-saml 3.8.2 requires robrichards/xmlseclibs {$hostile} -> found robrichards/xmlseclibs[3.1.5] but it conflicts with your root composer.json require (^4).\n",
					],
				],
			]
		);
		$this->assertExit( 0, $r );
		$this->assertSame( "Upstream drift: no unacknowledged drift. Details are in the job summary.\n", $r['stdout'], PA001Harness::describe( $r ) );
		$rows = array_values(
			array_filter(
				preg_split( '/\R/', (string) $r['summary'] ),
				static fn( $l ) => 0 === strpos( $l, '| xmlseclibs ^4 via php-saml' )
			)
		);
		$this->assertCount( 1, $rows, PA001Harness::describe( $r ) );
		$row = $rows[0];
		$this->assertSame( 4, substr_count( $row, '|' ), 'an upstream pipe split the Markdown cell' . "\n" . $row );
		foreach ( [ '<img', '[link]', '`c`', '##[', '::error' ] as $raw ) {
			$this->assertStringNotContainsString( $raw, $row, "raw `{$raw}` in a summary cell\n{$row}" );
		}
		// Local mode: same text, terminal table, neutralized.
		$local = $this->run_check(
			[
				'summary'        => false,
				'probe_override' => [
					'3.8.2' => [
						'exit'   => 2,
						'stderr' => "  Problem 1\n    - onelogin/php-saml 3.8.2 requires robrichards/xmlseclibs {$hostile} -> found robrichards/xmlseclibs[3.1.5]\n",
					],
				],
			]
		);
		$this->assertExit( 0, $local );
		$this->assert_only_our_commands( $local['stdout'], $local );
	}

	// SEC-2: Composer runs with a fresh COMPOSER_HOME inside the probe project
	// and a scrubbed COMPOSER_* environment.
	public function test_sec2_composer_environment_is_isolated(): void {
		$r = $this->run_check(
			[
				'env' => [
					'COMPOSER'                      => $this->h->repo . '/composer.json',
					'COMPOSER_AUTH'                 => '{"http-basic":{}}',
					'COMPOSER_IGNORE_PLATFORM_REQS' => '1',
					'COMPOSER_PREFER_LOWEST'        => '1',
				],
			]
		);
		$this->assertExit( 0, $r );
		$calls = PA001Harness::composer_calls( $r );
		$this->assertNotEmpty( $calls );
		foreach ( $calls as $c ) {
			$env = $c['composer_env'] ?? [];
			foreach ( [ 'COMPOSER', 'COMPOSER_AUTH', 'COMPOSER_IGNORE_PLATFORM_REQS', 'COMPOSER_PREFER_LOWEST' ] as $gone ) {
				$this->assertArrayNotHasKey( $gone, $env, "{$gone} reached Composer\n" . PA001Harness::describe( $r ) );
			}
			$this->assertArrayHasKey( 'COMPOSER_HOME', $env );
			$this->assertStringStartsWith( rtrim( $c['workdir'], '/' ) . '/', $env['COMPOSER_HOME'], 'COMPOSER_HOME must be a fresh dir inside the probe project' );
			$this->assertStringStartsWith( $this->h->runner_temp . '/', $c['workdir'] );
		}
		$this->assertSame( [], glob( $this->h->runner_temp . '/vip-sso-drift-*' ), 'probe project left behind' );
	}

	// REV-2: the probe platform PHP comes from composer.json config.platform.php.
	public function test_rev2_probe_platform_tracks_composer_json(): void {
		$manifest = json_decode( (string) file_get_contents( PA001Harness::repo_root() . '/composer.json' ), true );
		$manifest['config']['platform']['php'] = '8.3.11';
		$r = $this->run_check( [ 'composer_json' => json_encode( $manifest, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES ) ] );
		$this->assertExit( 0, $r );
		foreach ( PA001Harness::composer_calls( $r ) as $c ) {
			$this->assertSame( [ 'config' => [ 'platform' => [ 'php' => '8.3.11' ] ] ], json_decode( (string) $c['composer_json'], true ), PA001Harness::describe( $r ) );
		}
	}

	// REV-2: no usable config.platform.php is a check failure, not an unpinned probe.
	public function test_rev2_missing_platform_php_exits_2(): void {
		$r = $this->run_check( [ 'composer_json' => '{"name":"x/y"}' ] );
		$this->assertExit( 2, $r );
		$this->assertStringContainsString( self::E . 'composer.json has no usable config.platform.php', $r['stdout'], PA001Harness::describe( $r ) );
		$this->assertSame( [], PA001Harness::composer_calls( $r ), 'no probe may run without the platform pin' );
	}

	// REV-1: a newer release above our PHP floor is its own warning; probe N
	// is the newest installable, never the uninstallable one. 6 Composer calls.
	public function test_rev1_release_above_php_floor_warns_and_probes_newest_installable(): void {
		$r = $this->run_check( $this->above_floor() );
		$this->assertExit( 1, $r );
		$probed = PA001Harness::probed_versions( $r );
		sort( $probed );
		$this->assertSame( [ '3.8.2', '4.3.2' ], $probed, PA001Harness::describe( $r ) );
		$warnings = PA001Harness::lines_with( $r, self::W );
		$this->assertCount( 1, $warnings, PA001Harness::describe( $r ) );
		$this->assertStringContainsString( 'onelogin/php-saml 5.0.0 requires PHP >=8.3, above our PHP floor 8.2.24', $warnings[0] );
		PA001Harness::assert_summary_row( $r, 'php-saml above our PHP floor', 'warn' );
		$this->assertCount( 6, PA001Harness::composer_calls( $r ), 'ruling: 6 Composer calls when a newer php-saml needs a higher PHP' . "\n" . PA001Harness::describe( $r ) );
	}

	// REV-1: php_saml_platform_ack acknowledges exactly that release.
	public function test_rev1_platform_ack_covers_only_that_release(): void {
		$r = $this->run_check( $this->above_floor( [ 'ack' => '{"php_saml_platform_ack": ["5.0.0"]}' ] ) );
		$this->assertExit( 0, $r );
		PA001Harness::assert_summary_row( $r, 'php-saml above our PHP floor', 'acknowledged' );

		$r = $this->run_check(
			$this->above_floor(
				[
					'versions'     => array_merge( [ '5.1.0', '5.0.0' ], PA001Harness::TODAY_VERSIONS ),
					'above_floor'  => [ '5.1.0', '5.0.0' ],
					'requires_php' => [ '5.1.0' => '>=8.3' ],
					'ack'          => '{"php_saml_platform_ack": ["5.0.0"]}',
				]
			)
		);
		$this->assertExit( 1, $r );
		$this->assertStringContainsString( 'onelogin/php-saml 5.1.0 requires PHP', implode( "\n", PA001Harness::lines_with( $r, self::W ) ), PA001Harness::describe( $r ) );
	}

	// REV-1: the two php-saml ack keys never silence each other.
	public function test_rev1_php_saml_ack_does_not_cover_platform_warning(): void {
		$r = $this->run_check( $this->above_floor( [ 'ack' => '{"php_saml_ack": ["5.0.0"]}' ] ) );
		$this->assertExit( 1, $r );
		$this->assertCount( 1, PA001Harness::lines_with( $r, self::W ), PA001Harness::describe( $r ) );
	}

	// REV-1 (b): drift in the newest installable line is still seen while a
	// newer release needs a higher PHP, and the platform ack does not hide it.
	public function test_rev1_installable_drift_is_seen_behind_an_acknowledged_php_floor_release(): void {
		$r = $this->run_check(
			$this->above_floor(
				[
					'versions' => array_merge( [ '5.0.0', '4.4.0' ], PA001Harness::TODAY_VERSIONS ),
					'allowed'  => array_merge( [ '4.4.0' ], PA001Harness::TODAY_ALLOWED ),
					'ack'      => '{"php_saml_platform_ack": ["5.0.0"]}',
				]
			)
		);
		$this->assertExit( 1, $r );
		$warnings = PA001Harness::lines_with( $r, self::W );
		$this->assertCount( 1, $warnings, PA001Harness::describe( $r ) );
		$this->assertStringContainsString( 'onelogin/php-saml 4.4.0 allows robrichards/xmlseclibs ^4; not reachable', $warnings[0] );
		$this->assertNotContains( '5.0.0', PA001Harness::probed_versions( $r ) );
	}

	// REV-1: php_saml_platform_ack must be an array of strings.
	public function test_rev1_platform_ack_wrong_type_exits_2(): void {
		$r = $this->run_check( [ 'ack' => '{"php_saml_platform_ack": "5.0.0"}' ] );
		$this->assertExit( 2, $r );
		$this->assertStringContainsString( self::E . '.github/upstream-drift.json: php_saml_platform_ack has the wrong type', $r['stdout'], PA001Harness::describe( $r ) );
	}

	// REV-1: the platform message must not claim a PHP constraint is above our
	// floor when 8.2.24 satisfies it (the release is uninstallable for another
	// reason, for example a dependency or extension).
	public function test_rev1_platform_message_is_truthful_when_stated_php_is_satisfied(): void {
		$r = $this->run_check( $this->above_floor( [ 'requires_php' => [ '5.0.0' => '>=7.3' ] ] ) );
		$this->assertExit( 1, $r );
		$warnings = implode( "\n", PA001Harness::lines_with( $r, self::W ) );
		$this->assertStringContainsString( 'onelogin/php-saml 5.0.0', $warnings, PA001Harness::describe( $r ) );
		$this->assertStringNotContainsString( 'requires PHP >=7.3, above our PHP floor', $warnings, 'false claim: 8.2.24 satisfies >=7.3' . "\n" . PA001Harness::describe( $r ) );
	}

	// REV-1: the probe-N resolve failing is a check failure (exit 2).
	public function test_rev1_probe_n_resolve_transport_error_exits_2(): void {
		$r = $this->run_check( [ 'resolve_n' => [ 'exit' => 100, 'stderr' => "\n  In CurlDownloader.php line 1:\n\n  curl error 6: Could not resolve host: repo.packagist.org\n\n" ] ] );
		$this->assertExit( 2, $r );
		$this->assertStringContainsString( self::E . 'could not reach repo.packagist.org: curl error 6', $r['stdout'], PA001Harness::describe( $r ) );
		$this->assertSame( [], PA001Harness::lines_with( $r, '::warning' ) );
	}

	// REV-1: the probe-N resolve without a Locking line cannot pick a version.
	public function test_rev1_probe_n_resolve_without_locking_line_exits_2(): void {
		$r = $this->run_check( [ 'resolve_n' => [ 'exit' => 0, 'stderr' => "Nothing to modify in lock file\n" ] ] );
		$this->assertExit( 2, $r );
		$this->assertStringContainsString( self::E . 'could not resolve onelogin/php-saml * to one release', $r['stdout'], PA001Harness::describe( $r ) );
	}
}
