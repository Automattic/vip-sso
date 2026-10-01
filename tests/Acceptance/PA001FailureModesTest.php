<?php
/**
 * PA-vip-sso-001 acceptance: every "the check itself could not run" path
 * exits 2 with the ticket's `::error` text, distinguishable from drift (1),
 * and still writes the job summary table. Written from the ticket only.
 */

require_once __DIR__ . '/PA001Harness.php';

class PA001FailureModesTest extends PA001TestCase {

	private const E = PA001Harness::ERR;

	private function assert_check_failed( array $r ): void {
		$this->assertExit( 2, $r );
		$this->assertSame( [], PA001Harness::lines_with( $r, '::warning' ), 'a failed check must not also claim drift' . "\n" . PA001Harness::describe( $r ) );
		$this->assertNotEmpty( PA001Harness::lines_with( $r, self::E ), PA001Harness::describe( $r ) );
	}

	private function assert_summary_table( array $r ): void {
		$this->assertNotNull( $r['summary'], PA001Harness::describe( $r ) );
		$this->assertMatchesRegularExpression( '/^\s*\|.*\|\s*$/m', (string) $r['summary'], 'exit 2 must still write the job summary table' . "\n" . PA001Harness::describe( $r ) );
	}

	// EO-11: Packagist unreachable (composer show exits 100).
	public function test_eo11_packagist_unreachable_exits_2_could_not_reach(): void {
		$r = $this->run_check( [ 'show' => [ 'exit' => 100 ] ] );
		$this->assert_check_failed( $r );
		$errors = PA001Harness::lines_with( $r, self::E );
		$this->assertMatchesRegularExpression( '/^::error title=Upstream drift::could not reach \S.*: \S.*$/', $errors[0], PA001Harness::describe( $r ) );
		$this->assert_summary_table( $r );
	}

	// EO-11: GitHub unreachable (git ls-remote exits 128).
	public function test_eo11_github_unreachable_exits_2_could_not_reach(): void {
		$r = $this->run_check( [ 'git' => [ 'exit' => 128 ] ] );
		$this->assert_check_failed( $r );
		$this->assertNotEmpty(
			array_filter( PA001Harness::lines_with( $r, self::E ), static fn( $l ) => (bool) preg_match( '/^::error title=Upstream drift::could not reach \S.*: \S.*$/', $l ) ),
			PA001Harness::describe( $r )
		);
		$this->assert_summary_table( $r );
	}

	// EO-11: GitHub unreachable never masks real php-saml drift as success, and is still exit 2.
	public function test_eo11_unreachable_source_wins_over_drift_exit_code(): void {
		$r = $this->run_check(
			[
				'versions' => array_merge( [ '4.4.0' ], PA001Harness::TODAY_VERSIONS ),
				'allowed'  => array_merge( [ '4.4.0' ], PA001Harness::TODAY_ALLOWED ),
				'git'      => [ 'exit' => 128 ],
			]
		);
		$this->assertExit( 2, $r );
	}

	// EO-11: a probe exits 100 (transport error).
	public function test_eo11_probe_transport_error_exits_2(): void {
		$r = $this->run_check(
			[
				'probe_override' => [
					'4.3.2' => [
						'exit'   => 100,
						'stderr' => "\n  [Composer\\Downloader\\TransportException]\n  curl error 6 while downloading https://repo.packagist.org/p2/onelogin/php-saml.json: Could not resolve host: repo.packagist.org\n",
					],
				],
			]
		);
		$this->assert_check_failed( $r );
		$errors = PA001Harness::lines_with( $r, self::E );
		$this->assertNotEmpty(
			array_filter(
				$errors,
				static fn( $l ) => '::error title=Upstream drift::probe for onelogin/php-saml 4.3.2 failed: composer exit 100' === $l
					|| (bool) preg_match( '/^::error title=Upstream drift::could not reach \S.*: \S.*$/', $l )
			),
			PA001Harness::describe( $r )
		);
		$this->assert_summary_table( $r );
	}

	// EO-11: any other non-0, non-resolver exit (1) is a check failure naming the exit code.
	public function test_eo11_probe_other_exit_code_names_composer_exit(): void {
		$r = $this->run_check(
			[
				'probe_override' => [
					'3.8.2' => [
						'exit'   => 1,
						'stderr' => "In Factory.php line 320:\n  Composer could not find a composer.json file\n",
					],
				],
			]
		);
		$this->assert_check_failed( $r );
		$this->assertLine( self::E . 'probe for onelogin/php-saml 3.8.2 failed: composer exit 1', $r );
	}

	// EO-12: exit 2 without `requires robrichards/xmlseclibs` is a failure, not blocked.
	public function test_eo12_exit_2_without_xmlseclibs_line_is_unexpected_resolver_output(): void {
		$r = $this->run_check(
			[
				'probe_override' => [
					'4.3.2' => [
						'exit'   => 2,
						'stderr' => "Your requirements could not be resolved to an installable set of packages.\n\n  Problem 1\n    - Root composer.json requires onelogin/php-saml 4.3.2, it could not be found in any version, there may be a typo in the package name.\n",
					],
				],
			]
		);
		$this->assert_check_failed( $r );
		$this->assertLine( self::E . 'probe for onelogin/php-saml 4.3.2 failed: unexpected resolver output', $r );
		$this->assert_summary_table( $r );
	}

	// EO-12: blocked output on stdout instead of stderr is still classified as blocked.
	public function test_eo12_blocked_text_is_recognized_on_either_stream(): void {
		$blocked = "Your requirements could not be resolved to an installable set of packages.\n\n  Problem 1\n    - onelogin/php-saml 4.3.2 requires robrichards/xmlseclibs ^3.1.5 -> found robrichards/xmlseclibs[3.1.5] but it conflicts with your root composer.json require (^4).\n";
		$r = $this->run_check( [ 'probe_override' => [ '4.3.2' => [ 'exit' => 2, 'stdout' => $blocked ] ] ] );
		$this->assertExit( 0, $r );
	}

	// Amendment: a php-saml release needing newer PHP than 8.2.24 quotes Composer's `requires php` line.
	public function test_amendment_php_platform_failure_quotes_requires_php_line(): void {
		$requires_php = 'onelogin/php-saml 4.4.0 requires php >=8.3 -> your php version (8.2.24; overridden via config.platform, actual: 8.5.8) does not satisfy that requirement.';
		$r = $this->run_check(
			[
				'versions'       => array_merge( [ '4.4.0' ], PA001Harness::TODAY_VERSIONS ),
				'probe_override' => [
					'4.4.0' => [
						'exit'   => 2,
						'stderr' => "Your requirements could not be resolved to an installable set of packages.\n\n  Problem 1\n    - Root composer.json requires onelogin/php-saml 4.4.0 -> satisfiable by onelogin/php-saml[4.4.0].\n    - {$requires_php}\n",
					],
				],
			]
		);
		$this->assert_check_failed( $r );
		$errors = implode( "\n", PA001Harness::lines_with( $r, self::E ) );
		$this->assertStringContainsString( 'probe for onelogin/php-saml 4.4.0 failed', $errors, PA001Harness::describe( $r ) );
		$this->assertStringContainsString( 'onelogin/php-saml 4.4.0 requires php >=8.3', $r['output'], 'the failure output must quote Composer\'s `requires php` line' . "\n" . PA001Harness::describe( $r ) );
	}

	// Implied by EO-11 and AC probe L: the probe-L resolve cannot reach Packagist.
	public function test_implied_probe_l_resolve_transport_error_exits_2(): void {
		$r = $this->run_check( [ 'resolve' => [ 'exit' => 100, 'stderr' => "curl error 6 while downloading https://repo.packagist.org/packages.json: Could not resolve host\n" ] ] );
		$this->assert_check_failed( $r );
	}

	// Implied by AC probe L: no `Locking onelogin/php-saml (...)` line means the check cannot run.
	public function test_implied_probe_l_without_locking_line_exits_2(): void {
		$r = $this->run_check( [ 'resolve' => [ 'exit' => 0, 'stderr' => "Loading composer repositories with package information\nNothing to modify in lock file\n" ] ] );
		$this->assert_check_failed( $r );
	}

	// Implied: composer show returns something that is not JSON.
	public function test_implied_unparseable_show_output_exits_2(): void {
		$r = $this->run_check( [ 'show' => [ 'exit' => 0, 'stdout' => "<html>502 Bad Gateway</html>\n" ] ] );
		$this->assert_check_failed( $r );
	}

	// Implied: Packagist lists no stable php-saml release, so probe N has no version.
	public function test_implied_no_stable_php_saml_release_exits_2(): void {
		$r = $this->run_check( [ 'versions' => [ 'dev-master', '5.0.0-beta1', '4.x-dev' ] ] );
		$this->assert_check_failed( $r );
	}

	// EO-13: ack file is not valid JSON.
	public function test_eo13_invalid_ack_json_exits_2(): void {
		foreach ( [ '{"php_saml_ack": [', '', 'not json', "{\"php_saml_ack\": [\"3.8.3\",]}" ] as $raw ) {
			$r = $this->run_check( [ 'ack' => $raw ] );
			$this->assert_check_failed( $r );
			$this->assertLine( self::E . '.github/upstream-drift.json is not valid JSON', $r );
			$this->assert_summary_table( $r );
		}
	}

	/**
	 * EO-13: wrong types.
	 *
	 * @dataProvider wrong_type_provider
	 */
	public function test_eo13_wrong_typed_ack_key_exits_2( string $raw, string $key ): void {
		$r = $this->run_check( [ 'ack' => $raw ] );
		$this->assert_check_failed( $r );
		$this->assertLine( self::E . ".github/upstream-drift.json: {$key} has the wrong type", $r );
	}

	public function wrong_type_provider(): array {
		return [
			'php_saml_ack string'          => [ '{"php_saml_ack": "3.8.3"}', 'php_saml_ack' ],
			'php_saml_ack ints'            => [ '{"php_saml_ack": [3, 8]}', 'php_saml_ack' ],
			'php_saml_ack mixed'           => [ '{"php_saml_ack": ["3.8.3", null]}', 'php_saml_ack' ],
			'php_saml_ack object'          => [ '{"php_saml_ack": {"a": "3.8.3"}}', 'php_saml_ack' ],
			'php_saml_ack nested'          => [ '{"php_saml_ack": [["3.8.3"]]}', 'php_saml_ack' ],
			'wp_simple_saml_ack number'    => [ '{"wp_simple_saml_ack": 0.6}', 'wp_simple_saml_ack' ],
			'wp_simple_saml_ack array'     => [ '{"wp_simple_saml_ack": ["0.5.6"]}', 'wp_simple_saml_ack' ],
			'wp_simple_saml_ack null'      => [ '{"wp_simple_saml_ack": null}', 'wp_simple_saml_ack' ],
			'wp_simple_saml_ack bool'      => [ '{"wp_simple_saml_ack": true}', 'wp_simple_saml_ack' ],
		];
	}

	// EO-13 boundary: an empty php_saml_ack array is the right type.
	public function test_eo13_empty_ack_array_is_valid(): void {
		$r = $this->run_check( [ 'ack' => '{"php_saml_ack": []}' ] );
		$this->assertExit( 0, $r );
	}

	// EO-14: composer.lock has no humanmade entry.
	public function test_eo14_lock_without_humanmade_exits_2(): void {
		$r = $this->run_check( [ 'lock' => PA001Harness::lock( '0.5.5', '^3.8.1', false ) ] );
		$this->assert_check_failed( $r );
		$this->assertLine( self::E . "composer.lock does not pin humanmade/wp-simple-saml's onelogin/php-saml constraint", $r );
		$this->assert_summary_table( $r );
	}

	// PA-vip-sso-006 EO-1: a lock constraint the resolve guard rejects is exit 2, not a fatal (255).
	public function test_pa006_odd_lock_constraint_exits_2_without_a_fatal(): void {
		$r = $this->run_check( [ 'lock' => PA001Harness::lock( '0.5.5', '^3.8.1 --repository={"type":"path"}' ) ] );
		$this->assert_check_failed( $r );
		$this->assertLine( self::E . 'unexpected characters in php-saml constraint', $r );
		foreach ( [ 'Fatal error', 'Uncaught', 'Stack trace' ] as $bad ) {
			$this->assertStringNotContainsString( $bad, $r['stdout'] . $r['stderr'], PA001Harness::describe( $r ) );
		}
		$this->assert_summary_table( $r );
		// The tags check still ran: its row is evaluated, not "not run".
		$this->assertMatchesRegularExpression( '/^\| wp-simple-saml tags \| no drift \|/m', (string) $r['summary'], PA001Harness::describe( $r ) );
		foreach ( $r['calls'] as $c ) {
			$this->assertStringNotContainsString( '--repository', implode( ' ', $c['argv'] ), 'the odd constraint reached a command' );
		}
	}

	// EO-14: humanmade entry has no php-saml requirement.
	public function test_eo14_lock_humanmade_without_php_saml_requirement_exits_2(): void {
		$r = $this->run_check( [ 'lock' => PA001Harness::lock( '0.5.5', null ) ] );
		$this->assert_check_failed( $r );
		$this->assertLine( self::E . "composer.lock does not pin humanmade/wp-simple-saml's onelogin/php-saml constraint", $r );
	}

	// Implied by EO-14: no composer.lock at all.
	public function test_implied_missing_composer_lock_exits_2(): void {
		$r = $this->run_check( [ 'lock' => null ] );
		$this->assert_check_failed( $r );
	}

	// AC exit codes: summary written for exit 0 and exit 1 too, and the script runs without GITHUB_STEP_SUMMARY.
	public function test_ac_summary_written_on_exit_1(): void {
		$r = $this->run_check( [ 'tags' => array_merge( PA001Harness::TODAY_TAGS, [ '0.5.6' ] ) ] );
		$this->assertExit( 1, $r );
		$this->assert_summary_table( $r );
	}

	public function test_ac_runs_without_github_step_summary(): void {
		$r = $this->run_check( [ 'summary' => false ] );
		$this->assertExit( 0, $r );
		$this->assertStringContainsString( PA001Harness::BLOCKED_TODAY, $r['output'], PA001Harness::describe( $r ) );
	}

	// Implied by GitHub's GITHUB_STEP_SUMMARY semantics: append, never truncate earlier steps' content.
	public function test_implied_summary_is_appended_not_overwritten(): void {
		$r = $this->run_check( [ 'summary' => "## earlier step\n" ] );
		$this->assertExit( 0, $r );
		$this->assertStringStartsWith( "## earlier step\n", (string) $r['summary'], 'GITHUB_STEP_SUMMARY must be appended to' . "\n" . PA001Harness::describe( $r ) );
		PA001Harness::assert_summary_row( $r, 'wp-simple-saml tags', 'latest 0.5.5, locked 0.5.5' );
	}
}
