<?php
/**
 * bin/check-upstream-drift.php decision logic, against fixtures only. No
 * test here touches the network or runs Composer or git: probe outputs are
 * captured from real Composer 2.10 runs (2026-10-01) in a scratch project
 * with config.platform.php 8.2.24, and edited only to simulate a future
 * release.
 */

use PHPUnit\Framework\TestCase;
use VipSso\UpstreamDrift as D;

require_once dirname( __DIR__ ) . '/bin/check-upstream-drift.php';

class UpstreamDriftTest extends TestCase {

	private const LOCK = [ 'locked' => '0.5.5', 'constraint' => '^3.8.1' ];

	private const UNDER = 'under humanmade/wp-simple-saml 0.5.5 (onelogin/php-saml ^3.8.1)';

	/** Today's humanmade tags, as `git ls-remote --tags --refs` lists them. */
	private const TODAY_TAGS = [ '0.2', '0.2.1', '0.3', '0.3-no-vendor', '0.4', '0.4-beta1', '0.4.1', '0.4.2', '0.4.3', '0.5.0', '0.5.1', '0.5.2', '0.5.3', '0.5.4', '0.5.5' ];

	/** Real: composer require "onelogin/php-saml:3.8.2" "robrichards/xmlseclibs:^4" --dry-run (exit 2). */
	private static function blocked_output( string $version, string $constraint = '^3.1.5' ): string {
		return <<<OUT
./composer.json has been updated
Running composer update onelogin/php-saml robrichards/xmlseclibs
Loading composer repositories with package information
Updating dependencies
Your requirements could not be resolved to an installable set of packages.

  Problem 1
    - Root composer.json requires onelogin/php-saml {$version} -> satisfiable by onelogin/php-saml[{$version}].
    - onelogin/php-saml {$version} requires robrichards/xmlseclibs {$constraint} -> found robrichards/xmlseclibs[3.1.5] but it conflicts with your root composer.json require (^4).


Installation failed, reverting ./composer.json to its original content.
OUT;
	}

	/** Real: composer require "onelogin/php-saml:3.8.1" "robrichards/xmlseclibs:^4" --dry-run (exit 0). */
	private static function allowed_output( string $version ): string {
		return <<<OUT
./composer.json has been updated
Running composer update onelogin/php-saml robrichards/xmlseclibs
Loading composer repositories with package information
Updating dependencies
Lock file operations: 5 installs, 0 updates, 0 removals
  - Locking onelogin/php-saml ({$version})
  - Locking paragonie/constant_time_encoding (v3.1.3)
  - Locking paragonie/random_compat (v9.99.100)
  - Locking phpseclib/phpseclib (3.0.57)
  - Locking robrichards/xmlseclibs (4.0.0)
OUT;
	}

	/** Real: composer require "onelogin/php-saml:9.9.9" "robrichards/xmlseclibs:^4" --dry-run (exit 2). */
	private const MISSING_VERSION_OUTPUT = <<<'OUT'
Your requirements could not be resolved to an installable set of packages.

  Problem 1
    - Root composer.json requires onelogin/php-saml 9.9.9 (exact version match: 9.9.9 or 9.9.9.0), found onelogin/php-saml[dev-improve_ignore_valid_until_master, ..., 3.8.2, 4.0.0, ..., 4.3.2] but it does not match the constraint.


Installation failed, reverting ./composer.json to its original content.
OUT;

	/** Shape of real output for a release whose PHP floor is above the pinned 8.2.24. */
	private const NEEDS_NEWER_PHP_OUTPUT = <<<'OUT'
Your requirements could not be resolved to an installable set of packages.

  Problem 1
    - Root composer.json requires onelogin/php-saml 5.0.0 -> satisfiable by onelogin/php-saml[5.0.0].
    - onelogin/php-saml 5.0.0 requires php >=8.3 -> your php version (8.2.24; overridden via config.platform, actual: 8.5.8) does not satisfy that requirement.


Installation failed, reverting ./composer.json to its original content.
OUT;

	/** Real: COMPOSER_DISABLE_NETWORK=1 with an empty cache, COLUMNS=1000 (exit 100). */
	private const TRANSPORT_OUTPUT = <<<'OUT'
./composer.json has been updated
Running composer update onelogin/php-saml robrichards/xmlseclibs
Loading composer repositories with package information

Installation failed, reverting ./composer.json to its original content.

In HttpDownloader.php line 332:

  Network disabled, request canceled: https://repo.packagist.org/packages.json


require [--dev] [--dry-run] [--prefer-source] [--] [<packages>...]
OUT;

	private function today_probes(): array {
		return [
			'3.8.2' => [ 2, self::blocked_output( '3.8.2' ) ],
			'4.3.2' => [ 2, self::blocked_output( '4.3.2' ) ],
		];
	}

	/* ---------------------------------------------------------------
	 * Versions
	 * ------------------------------------------------------------- */

	public function test_normalize_strips_v_and_pads_to_three_parts(): void {
		$this->assertSame( '0.6.0', D\normalize_version( 'v0.6' ) );
		$this->assertSame( '0.6.0', D\normalize_version( '0.6' ) );
		$this->assertSame( '4.4.0', D\normalize_version( 'v4.4.0' ) );
		$this->assertSame( '3.8.2', D\normalize_version( '3.8.2' ) );
		$this->assertSame( '0.4-beta1', D\normalize_version( '0.4-beta1' ) );
	}

	public function test_newest_stable_is_picked_by_version_not_list_order_and_skips_unstable(): void {
		// Real head of `composer show -a onelogin/php-saml --format=json` versions, shuffled.
		$versions = [ '3.8.2', '4.0.0.x-dev', '4.3.1', 'v3.1.0', '4.3.2', '4.0.0', '3.6.1.x-dev', 'dev-master', '4.4.0-RC1', '5.0.0-beta1', '4.3.0', '4.x-dev' ];
		$this->assertSame( '4.3.2', D\pick_newest_stable( $versions ) );
	}

	public function test_v_prefixed_newest_release_wins_over_unprefixed(): void {
		$this->assertSame( '4.4.0', D\pick_newest_stable( [ '4.3.2', 'v4.4.0', '3.8.2' ] ) );
	}

	public function test_no_stable_versions_gives_null(): void {
		$this->assertNull( D\pick_newest_stable( [ 'dev-master', '4.0.0.x-dev', '4.4.0-beta2' ] ) );
	}

	public function test_show_output_is_parsed_and_garbage_is_a_check_error(): void {
		$this->assertSame( [ '4.3.2', '4.3.1' ], D\parse_show_versions( '{"name":"onelogin/php-saml","versions":["4.3.2","4.3.1"]}' ) );
		$this->expectException( D\CheckError::class );
		D\parse_show_versions( 'Warning: something' );
	}

	public function test_probe_l_version_is_read_from_the_locking_line(): void {
		$stderr = "Lock file operations: 2 installs, 0 updates, 0 removals\n  - Locking onelogin/php-saml (3.8.2)\n  - Locking robrichards/xmlseclibs (3.1.5)\n";
		$this->assertSame( '3.8.2', D\parse_locked_version( $stderr, 'onelogin/php-saml' ) );
		$this->assertSame( '3.1.0', D\parse_locked_version( '  - Locking onelogin/php-saml (v3.1.0)', 'onelogin/php-saml' ) );
		$this->assertNull( D\parse_locked_version( 'nothing locked', 'onelogin/php-saml' ) );
	}

	/* ---------------------------------------------------------------
	 * Commands
	 * ------------------------------------------------------------- */

	/** @dataProvider exact_versions */
	public function test_probe_command_never_carries_a_php_saml_range( string $version ): void {
		$argv = D\build_probe_command( $version, '/tmp/probe' );
		$req  = array_values( array_filter( $argv, static fn( $a ) => str_starts_with( $a, 'onelogin/php-saml:' ) ) );
		$this->assertCount( 1, $req );
		$this->assertDoesNotMatchRegularExpression( '/[\^~><*|]/', $req[0] );
		$this->assertContains( 'robrichards/xmlseclibs:^4', $argv );
		$this->assertContains( '--dry-run', $argv );
		$this->assertContains( '--working-dir=/tmp/probe', $argv );
		$this->assertSame( 'composer', $argv[0] );
	}

	public function exact_versions(): array {
		return [ [ '3.8.2' ], [ '4.3.2' ], [ 'v4.4.0' ], [ '10.20.30' ] ];
	}

	/** @dataProvider ranges */
	public function test_probe_command_refuses_anything_but_one_exact_version( string $range ): void {
		$this->expectException( \InvalidArgumentException::class );
		D\build_probe_command( $range, '/tmp/probe' );
	}

	public function ranges(): array {
		return [ [ '^3.8.1' ], [ '~4.3' ], [ '>=4.3.1' ], [ '<5' ], [ '4.*' ], [ '3.8.2|4.3.2' ], [ '4.3' ], [ '4.4.0-RC1' ], [ "3.8.2'; rm -rf /" ], [ '' ] ];
	}

	public function test_probe_command_strips_v(): void {
		$this->assertContains( 'onelogin/php-saml:4.4.0', D\build_probe_command( 'v4.4.0', '/tmp/probe' ) );
	}

	public function test_resolve_command_uses_the_lock_constraint_and_rejects_odd_characters(): void {
		$this->assertContains( 'onelogin/php-saml:^3.8.1', D\build_resolve_command( '^3.8.1', '/tmp/probe' ) );
		$this->expectException( \InvalidArgumentException::class );
		D\build_resolve_command( '^3.8.1; curl evil', '/tmp/probe' );
	}

	/* ---------------------------------------------------------------
	 * Probe classification
	 * ------------------------------------------------------------- */

	public function test_classify_allowed(): void {
		$this->assertSame( [ 'status' => 'allowed' ], D\classify_probe( '3.8.1', 0, self::allowed_output( '3.8.1' ) ) );
	}

	public function test_classify_blocked_reads_the_constraint(): void {
		$this->assertSame( [ 'status' => 'blocked', 'constraint' => '^3.1.5' ], D\classify_probe( '3.8.2', 2, self::blocked_output( '3.8.2' ) ) );
		$this->assertSame( [ 'status' => 'blocked', 'constraint' => '>=3.1 <4.0' ], D\classify_probe( '4.3.2', 2, self::blocked_output( '4.3.2', '>=3.1 <4.0' ) ) );
	}

	public function test_classify_exit_2_without_xmlseclibs_requirement_is_a_failure_not_blocked(): void {
		$r = D\classify_probe( '9.9.9', 2, self::MISSING_VERSION_OUTPUT );
		$this->assertSame( 'failed', $r['status'] );
		$this->assertSame( 'probe for onelogin/php-saml 9.9.9 failed: unexpected resolver output', $r['message'] );
	}

	public function test_classify_xmlseclibs_line_for_another_version_is_not_blocked(): void {
		// Another package's xmlseclibs requirement does not say anything about 4.4.0.
		$r = D\classify_probe( '4.4.0', 2, self::blocked_output( '3.8.2' ) );
		$this->assertSame( 'failed', $r['status'] );
	}

	public function test_classify_newer_php_requirement_quotes_composer(): void {
		$r = D\classify_probe( '5.0.0', 2, self::NEEDS_NEWER_PHP_OUTPUT );
		$this->assertSame( 'failed', $r['status'] );
		$this->assertStringStartsWith( 'probe for onelogin/php-saml 5.0.0 failed: unexpected resolver output', $r['message'] );
		$this->assertStringContainsString( '"onelogin/php-saml 5.0.0 requires php >=8.3 -> your php version (8.2.24;', $r['message'] );
	}

	public function test_classify_transport_failure(): void {
		$r = D\classify_probe( '4.3.2', 100, self::TRANSPORT_OUTPUT );
		$this->assertSame( 'failed', $r['status'] );
		$this->assertSame( 'could not reach repo.packagist.org: Network disabled, request canceled: https://repo.packagist.org/packages.json', $r['message'] );
	}

	public function test_classify_other_exit_code(): void {
		$r = D\classify_probe( '4.3.2', 255, 'PHP Fatal error' );
		$this->assertSame( 'probe for onelogin/php-saml 4.3.2 failed: composer exit 255', $r['message'] );
	}

	/* ---------------------------------------------------------------
	 * php-saml decision
	 * ------------------------------------------------------------- */

	public function test_today_no_drift_and_the_permissive_older_release_is_never_probed(): void {
		// 3.8.1 admits ^4 today; giving it an "allowed" result must not matter,
		// because only L (3.8.2) and N (4.3.2) are evaluated.
		$probes          = $this->today_probes();
		$probes['3.8.1'] = [ 0, self::allowed_output( '3.8.1' ) ];
		$probes['4.3.1'] = [ 0, self::allowed_output( '4.3.1' ) ];

		$r = D\evaluate_php_saml( '3.8.2', '4.3.2', $probes, [], self::LOCK );
		$this->assertSame( [], $r['warnings'] );
		$this->assertSame( [], $r['errors'] );
		$this->assertSame(
			[ [ 'xmlseclibs ^4 via php-saml', 'no drift', 'blocked: php-saml 3.8.2 (humanmade line) and 4.3.2 (newest) require robrichards/xmlseclibs ^3.1.5' ] ],
			$r['rows']
		);
	}

	public function test_humanmade_line_drift_is_reachable(): void {
		$r = D\evaluate_php_saml(
			'3.8.3',
			'4.3.2',
			[ '3.8.3' => [ 0, self::allowed_output( '3.8.3' ) ], '4.3.2' => [ 2, self::blocked_output( '4.3.2' ) ] ],
			[],
			self::LOCK
		);
		$this->assertSame( [ 'onelogin/php-saml 3.8.3 allows robrichards/xmlseclibs ^4; reachable ' . self::UNDER ], $r['warnings'] );
		$this->assertSame( [], $r['errors'] );
		$this->assertSame( 'drift', $r['rows'][0][1] );
		$this->assertSame( 'no drift', $r['rows'][1][1] );
	}

	public function test_newest_line_drift_is_not_reachable(): void {
		$r = D\evaluate_php_saml(
			'3.8.2',
			'4.4.0',
			[ '3.8.2' => [ 2, self::blocked_output( '3.8.2' ) ], '4.4.0' => [ 0, self::allowed_output( '4.4.0' ) ] ],
			[],
			self::LOCK
		);
		$this->assertSame( [ 'onelogin/php-saml 4.4.0 allows robrichards/xmlseclibs ^4; not reachable ' . self::UNDER ], $r['warnings'] );
	}

	public function test_v_prefixed_newest_release_is_flagged(): void {
		$newest = D\pick_newest_stable( [ 'v4.4.0', '4.3.2', '3.8.2' ] );
		$r      = D\evaluate_php_saml(
			'3.8.2',
			$newest,
			[ '3.8.2' => [ 2, self::blocked_output( '3.8.2' ) ], '4.4.0' => [ 0, self::allowed_output( 'v4.4.0' ) ] ],
			[],
			self::LOCK
		);
		$this->assertSame( [ 'onelogin/php-saml 4.4.0 allows robrichards/xmlseclibs ^4; not reachable ' . self::UNDER ], $r['warnings'] );
	}

	public function test_both_lines_drift_warn_once_each(): void {
		$r = D\evaluate_php_saml(
			'3.8.3',
			'4.4.0',
			[ '3.8.3' => [ 0, self::allowed_output( '3.8.3' ) ], '4.4.0' => [ 0, self::allowed_output( '4.4.0' ) ] ],
			[],
			self::LOCK
		);
		$this->assertSame(
			[
				'onelogin/php-saml 3.8.3 allows robrichards/xmlseclibs ^4; reachable ' . self::UNDER,
				'onelogin/php-saml 4.4.0 allows robrichards/xmlseclibs ^4; not reachable ' . self::UNDER,
			],
			$r['warnings']
		);
	}

	public function test_same_version_in_both_lines_is_one_probe_and_reachable(): void {
		$lock = [ 'locked' => '0.5.5', 'constraint' => '^4.4' ];
		$r    = D\evaluate_php_saml( '4.4.0', '4.4.0', [ '4.4.0' => [ 0, self::allowed_output( '4.4.0' ) ] ], [], $lock );
		$this->assertCount( 1, $r['rows'] );
		$this->assertSame( [ 'onelogin/php-saml 4.4.0 allows robrichards/xmlseclibs ^4; reachable under humanmade/wp-simple-saml 0.5.5 (onelogin/php-saml ^4.4)' ], $r['warnings'] );

		$blocked = D\evaluate_php_saml( '4.4.0', '4.4.0', [ '4.4.0' => [ 2, self::blocked_output( '4.4.0' ) ] ], [], $lock );
		$this->assertSame( 'blocked: php-saml 4.4.0 (humanmade line and newest) requires robrichards/xmlseclibs ^3.1.5', $blocked['rows'][0][2] );
	}

	public function test_acknowledged_versions_do_not_warn_and_only_exact_versions_match(): void {
		$probes = [ '3.8.3' => [ 0, self::allowed_output( '3.8.3' ) ], '4.4.0' => [ 0, self::allowed_output( '4.4.0' ) ] ];

		$both = D\evaluate_php_saml( '3.8.3', '4.4.0', $probes, [ '3.8.3', '4.4.0' ], self::LOCK );
		$this->assertSame( [], $both['warnings'] );
		$this->assertSame( [ 'acknowledged', 'acknowledged' ], array_column( $both['rows'], 1 ) );

		// Acknowledging the 3.8.x drift never silences a 4.x one.
		$one = D\evaluate_php_saml( '3.8.3', '4.4.0', $probes, [ '3.8.3' ], self::LOCK );
		$this->assertSame( [ 'acknowledged', 'drift' ], array_column( $one['rows'], 1 ) );
		$this->assertCount( 1, $one['warnings'] );
		$this->assertStringContainsString( '4.4.0', $one['warnings'][0] );

		// A newer 3.8.x is a new event even with 3.8.3 acknowledged.
		$newer = D\evaluate_php_saml( '3.8.4', '4.3.2', [ '3.8.4' => [ 0, self::allowed_output( '3.8.4' ) ], '4.3.2' => [ 2, self::blocked_output( '4.3.2' ) ] ], [ '3.8.3' ], self::LOCK );
		$this->assertSame( [ 'onelogin/php-saml 3.8.4 allows robrichards/xmlseclibs ^4; reachable ' . self::UNDER ], $newer['warnings'] );
	}

	public function test_failed_probe_is_an_error_and_drift_beside_it_still_warns(): void {
		$r = D\evaluate_php_saml(
			'3.8.3',
			'9.9.9',
			[ '3.8.3' => [ 0, self::allowed_output( '3.8.3' ) ], '9.9.9' => [ 2, self::MISSING_VERSION_OUTPUT ] ],
			[],
			self::LOCK
		);
		$this->assertSame( [ 'probe for onelogin/php-saml 9.9.9 failed: unexpected resolver output' ], $r['errors'] );
		$this->assertCount( 1, $r['warnings'] );
		$this->assertSame( [ 'drift', 'error' ], array_column( $r['rows'], 1 ) );
	}

	public function test_newest_drift_with_failed_humanmade_probe_does_not_claim_not_reachable(): void {
		$r = D\evaluate_php_saml(
			'3.8.2',
			'4.4.0',
			[ '3.8.2' => [ 255, '' ], '4.4.0' => [ 0, self::allowed_output( '4.4.0' ) ] ],
			[],
			self::LOCK
		);
		$this->assertSame( [ 'probe for onelogin/php-saml 3.8.2 failed: composer exit 255' ], $r['errors'] );
		$this->assertStringContainsString( 'unknown (the humanmade-line probe failed)', $r['warnings'][0] );
		$this->assertStringNotContainsString( 'not reachable', $r['warnings'][0] );
	}

	public function test_missing_probe_result_is_an_error_not_no_drift(): void {
		$r = D\evaluate_php_saml( '3.8.2', '4.3.2', [ '3.8.2' => [ 2, self::blocked_output( '3.8.2' ) ] ], [], self::LOCK );
		$this->assertNotEmpty( $r['errors'] );
	}

	/* ---------------------------------------------------------------
	 * Tags
	 * ------------------------------------------------------------- */

	public function test_ls_remote_output_is_parsed(): void {
		$out = "f7152cb1af76a56b422964450c30d6da085b7e0d\trefs/tags/0.5.5\nd9b0583aac5cf90b8d082930014fe9f02e4fe885\trefs/tags/0.4-beta1\n";
		$this->assertSame( [ '0.5.5', '0.4-beta1' ], D\parse_ls_remote( $out ) );
	}

	public function test_release_tag_filter(): void {
		$tags = array_merge( self::TODAY_TAGS, [ '0.6-beta1', '0.5.6-rc1', 'v0.7', 'latest' ] );
		$kept = D\release_tags( $tags );
		$this->assertContains( '0.4', $kept );
		$this->assertContains( 'v0.7', $kept );
		foreach ( [ '0.3-no-vendor', '0.4-beta1', '0.6-beta1', '0.5.6-rc1', 'latest' ] as $dropped ) {
			$this->assertNotContains( $dropped, $kept );
		}
	}

	public function test_today_tags_no_drift(): void {
		$r = D\evaluate_tags( self::TODAY_TAGS, '0.5.5', null );
		$this->assertSame( [ [ 'wp-simple-saml tags', 'no drift', 'latest 0.5.5, locked 0.5.5' ] ], $r['rows'] );
		$this->assertSame( [], $r['warnings'] );
	}

	public function test_suffixed_tags_are_ignored(): void {
		$r = D\evaluate_tags( array_merge( self::TODAY_TAGS, [ '0.6-beta1', '0.5.6-rc1' ] ), '0.5.5', null );
		$this->assertSame( 'no drift', $r['rows'][0][1] );
		$this->assertSame( [], $r['warnings'] );
	}

	/** @dataProvider newer_tags */
	public function test_newer_tag_is_drift( string $tag ): void {
		$r = D\evaluate_tags( array_merge( self::TODAY_TAGS, [ $tag ] ), '0.5.5', null );
		$this->assertSame( [ 'humanmade/wp-simple-saml ' . $tag . ' is newer than the locked 0.5.5' ], $r['warnings'] );
		$this->assertSame( 'drift', $r['rows'][0][1] );
	}

	public function newer_tags(): array {
		return [ [ '0.5.6' ], [ '0.6' ], [ 'v0.6' ], [ '1.0.0' ] ];
	}

	public function test_tag_acknowledgement_covers_that_tag_and_older(): void {
		$acked = D\evaluate_tags( array_merge( self::TODAY_TAGS, [ '0.5.6' ] ), '0.5.5', '0.5.6' );
		$this->assertSame( [ [ 'wp-simple-saml tags', 'acknowledged', 'latest 0.5.6, locked 0.5.5, acknowledged 0.5.6' ] ], $acked['rows'] );
		$this->assertSame( [], $acked['warnings'] );

		$newer = D\evaluate_tags( array_merge( self::TODAY_TAGS, [ '0.5.6', '0.5.7' ] ), '0.5.5', '0.5.6' );
		$this->assertSame( [ 'humanmade/wp-simple-saml 0.5.7 is newer than the locked 0.5.5' ], $newer['warnings'] );
	}

	public function test_two_part_acknowledgement_covers_three_part_tag(): void {
		$ack = D\parse_ack( '{"wp_simple_saml_ack": "0.6"}' )['wp_simple_saml'];
		$r   = D\evaluate_tags( array_merge( self::TODAY_TAGS, [ '0.6', '0.6.0' ] ), '0.5.5', $ack );
		$this->assertSame( 'acknowledged', $r['rows'][0][1] );
		$this->assertSame( [], $r['warnings'] );
	}

	public function test_three_part_tag_equal_to_locked_two_part_is_not_drift(): void {
		$r = D\evaluate_tags( [ '0.5', '0.6', '0.6.0' ], '0.6', null );
		$this->assertSame( 'no drift', $r['rows'][0][1] );
	}

	public function test_no_release_tags_is_an_error(): void {
		$r = D\evaluate_tags( [ '0.3-no-vendor' ], '0.5.5', null );
		$this->assertSame( 'error', $r['rows'][0][1] );
		$this->assertNotEmpty( $r['errors'] );
	}

	/* ---------------------------------------------------------------
	 * Input files
	 * ------------------------------------------------------------- */

	public function test_lock_is_parsed_from_the_real_composer_lock(): void {
		$lock = D\parse_lock( (string) file_get_contents( dirname( __DIR__ ) . '/composer.lock' ) );
		$this->assertSame( [ 'locked' => '0.5.5', 'constraint' => '^3.8.1' ], $lock );
	}

	/** @dataProvider broken_locks */
	public function test_lock_without_the_constraint_is_a_check_error( string $json ): void {
		$this->expectException( D\CheckError::class );
		$this->expectExceptionMessage( "composer.lock does not pin humanmade/wp-simple-saml's onelogin/php-saml constraint" );
		D\parse_lock( $json );
	}

	public function broken_locks(): array {
		return [
			'no humanmade package'  => [ '{"packages":[{"name":"onelogin/php-saml","version":"3.8.2"}]}' ],
			'no php-saml require'   => [ '{"packages":[{"name":"humanmade/wp-simple-saml","version":"0.5.5","require":{"php":">=7"}}]}' ],
			'no require at all'     => [ '{"packages":[{"name":"humanmade/wp-simple-saml","version":"0.5.5"}]}' ],
			'no packages key'       => [ '{"packages-dev":[]}' ],
		];
	}

	public function test_lock_invalid_json(): void {
		$this->expectException( D\CheckError::class );
		$this->expectExceptionMessage( 'composer.lock is not valid JSON' );
		D\parse_lock( '{' );
	}

	public function test_ack_missing_or_empty_means_nothing_acknowledged(): void {
		$none = [ 'php_saml' => [], 'php_saml_platform' => [], 'wp_simple_saml' => null ];
		$this->assertSame( $none, D\parse_ack( null ) );
		$this->assertSame( $none, D\parse_ack( '{}' ) );
	}

	public function test_ack_values_are_normalized(): void {
		$this->assertSame(
			[ 'php_saml' => [ '3.8.3', '4.4.0' ], 'php_saml_platform' => [ '5.0.0' ], 'wp_simple_saml' => '0.6.0' ],
			D\parse_ack( '{"php_saml_ack": ["3.8.3", "v4.4.0"], "php_saml_platform_ack": ["v5.0"], "wp_simple_saml_ack": "v0.6"}' )
		);
	}

	/** @dataProvider broken_acks */
	public function test_bad_ack_file_is_a_check_error( string $json, string $message ): void {
		$this->expectException( D\CheckError::class );
		$this->expectExceptionMessage( $message );
		D\parse_ack( $json );
	}

	public function broken_acks(): array {
		return [
			'not json'              => [ '{"php_saml_ack": [', '.github/upstream-drift.json is not valid JSON' ],
			'empty file'            => [ '', '.github/upstream-drift.json is not valid JSON' ],
			'php_saml_ack string'   => [ '{"php_saml_ack": "3.8.3"}', '.github/upstream-drift.json: php_saml_ack has the wrong type' ],
			'php_saml_ack numbers'  => [ '{"php_saml_ack": [3.8]}', '.github/upstream-drift.json: php_saml_ack has the wrong type' ],
			'php_saml_ack object'   => [ '{"php_saml_ack": {"a": "3.8.3"}}', '.github/upstream-drift.json: php_saml_ack has the wrong type' ],
			'platform ack string'   => [ '{"php_saml_platform_ack": "5.0.0"}', '.github/upstream-drift.json: php_saml_platform_ack has the wrong type' ],
			'platform ack numbers'  => [ '{"php_saml_platform_ack": [5]}', '.github/upstream-drift.json: php_saml_platform_ack has the wrong type' ],
			'wp ack array'          => [ '{"wp_simple_saml_ack": ["0.5.6"]}', '.github/upstream-drift.json: wp_simple_saml_ack has the wrong type' ],
			'wp ack null'           => [ '{"wp_simple_saml_ack": null}', '.github/upstream-drift.json: wp_simple_saml_ack has the wrong type' ],
			'top level array'       => [ '["3.8.3"]', '.github/upstream-drift.json: top level has the wrong type' ],
			'unknown key'           => [ '{"php_saml_acks": ["4.4.0"]}', '.github/upstream-drift.json: unknown key php_saml_acks (expected php_saml_ack, php_saml_platform_ack, wp_simple_saml_ack)' ],
			'unknown beside known'  => [ '{"php_saml_ack": ["3.8.3"], "wp_simple_saml_ack": "0.6", "wp_simple_saml": "0.6"}', '.github/upstream-drift.json: unknown key wp_simple_saml (expected php_saml_ack, php_saml_platform_ack, wp_simple_saml_ack)' ],
			'unknown key is data'   => [ '{"x::error::y": []}', '.github/upstream-drift.json: unknown key x: :error: :y (expected php_saml_ack, php_saml_platform_ack, wp_simple_saml_ack)' ],
		];
	}

	public function test_the_three_known_ack_keys_are_accepted_together(): void {
		$this->assertSame(
			[ 'php_saml' => [], 'php_saml_platform' => [], 'wp_simple_saml' => '0.5.5' ],
			D\parse_ack( '{"php_saml_ack": [], "php_saml_platform_ack": [], "wp_simple_saml_ack": "0.5.5"}' )
		);
	}

	public function test_checked_in_ack_file_acknowledges_nothing(): void {
		$json = (string) file_get_contents( dirname( __DIR__ ) . '/.github/upstream-drift.json' );
		$this->assertSame( [ 'php_saml' => [], 'php_saml_platform' => [], 'wp_simple_saml' => null ], D\parse_ack( $json ) );
	}

	/* ---------------------------------------------------------------
	 * Output and exit codes
	 * ------------------------------------------------------------- */

	public function test_today_end_to_end_exit_0_with_two_rows(): void {
		$done = D\finish(
			[
				D\evaluate_php_saml( '3.8.2', '4.3.2', $this->today_probes(), [], self::LOCK ),
				D\evaluate_tags( self::TODAY_TAGS, '0.5.5', null ),
			]
		);
		$this->assertSame( 0, $done['exit'] );
		$this->assertStringContainsString( '| xmlseclibs ^4 via php-saml | no drift | blocked: php-saml 3.8.2 (humanmade line) and 4.3.2 (newest) require robrichards/xmlseclibs ^3.1.5 |', $done['stdout'] );
		$this->assertStringContainsString( '| wp-simple-saml tags | no drift | latest 0.5.5, locked 0.5.5 |', $done['stdout'] );
		$this->assertStringNotContainsString( '::', $done['stdout'] );
		$this->assertStringContainsString( '| wp-simple-saml tags | no drift |', $done['summary'] );
	}

	public function test_drift_exit_1_with_annotation_in_stdout_and_summary(): void {
		$done = D\finish(
			[
				D\evaluate_php_saml( '3.8.3', '4.3.2', [ '3.8.3' => [ 0, self::allowed_output( '3.8.3' ) ], '4.3.2' => [ 2, self::blocked_output( '4.3.2' ) ] ], [], self::LOCK ),
				D\evaluate_tags( array_merge( self::TODAY_TAGS, [ '0.5.6' ] ), '0.5.5', null ),
			]
		);
		$this->assertSame( 1, $done['exit'] );
		$line = '::warning title=Upstream drift::onelogin/php-saml 3.8.3 allows robrichards/xmlseclibs ^4; reachable ' . self::UNDER;
		$this->assertStringContainsString( "\n" . $line . "\n", $done['stdout'] );
		$this->assertStringContainsString( $line, $done['summary'] );
		$this->assertStringContainsString( "\n::warning title=Upstream drift::humanmade/wp-simple-saml 0.5.6 is newer than the locked 0.5.5\n", $done['stdout'] );
	}

	public function test_all_acknowledged_exit_0(): void {
		$ack  = D\parse_ack( '{"php_saml_ack": ["3.8.3"], "wp_simple_saml_ack": "0.5.6"}' );
		$done = D\finish(
			[
				D\evaluate_php_saml( '3.8.3', '4.3.2', [ '3.8.3' => [ 0, self::allowed_output( '3.8.3' ) ], '4.3.2' => [ 2, self::blocked_output( '4.3.2' ) ] ], $ack['php_saml'], self::LOCK ),
				D\evaluate_tags( array_merge( self::TODAY_TAGS, [ '0.5.6' ] ), '0.5.5', $ack['wp_simple_saml'] ),
			]
		);
		$this->assertSame( 0, $done['exit'] );
		$this->assertSame( 2, substr_count( $done['summary'], '| acknowledged |' ) );
		$this->assertStringNotContainsString( '::warning', $done['stdout'] );
	}

	public function test_error_exit_2_wins_over_drift(): void {
		$done = D\finish(
			[
				D\error_result( 'xmlseclibs ^4 via php-saml', 'could not reach repo.packagist.org: Network disabled' ),
				D\evaluate_tags( array_merge( self::TODAY_TAGS, [ '0.5.6' ] ), '0.5.5', null ),
			]
		);
		$this->assertSame( 2, $done['exit'] );
		$this->assertStringContainsString( '::error title=Upstream drift::could not reach repo.packagist.org: Network disabled', $done['stdout'] );
		$this->assertStringContainsString( '::warning title=Upstream drift::humanmade/wp-simple-saml 0.5.6', $done['stdout'] );
		$this->assertStringContainsString( '| xmlseclibs ^4 via php-saml | error |', $done['summary'] );
		$this->assertStringContainsString( '::error title=Upstream drift::could not reach repo.packagist.org', $done['summary'] );
	}

	public function test_annotation_data_cannot_inject_a_second_command(): void {
		$line = D\annotation( 'error', "bad\n::add-mask::x 100%" );
		// The newline is escaped (one command per line), and the "::" inside
		// the data is broken too, so the text cannot read as a command.
		$this->assertSame( '::error title=Upstream drift::bad%0A: :add-mask: :x 100%25', $line );
		$this->assertStringNotContainsString( "\n", $line );
	}

	public function test_table_cells_escape_pipes_and_newlines(): void {
		$table = D\render_table( [ [ 'a', 'b', "^3.1 || ^4\nnext" ] ] );
		$this->assertStringContainsString( '| a | b | ^3.1 \|\| ^4 next |', $table );
	}

	/* ---------------------------------------------------------------
	 * Probe N under the PHP floor (check_php_saml with canned commands)
	 * ------------------------------------------------------------- */

	private const FLOOR_MESSAGE = 'newer onelogin/php-saml 5.0.0 requires PHP >=8.3, above our PHP floor 8.2.24; probed 4.3.2, the newest installable, instead';

	/** `composer show -a onelogin/php-saml --format=json`, trimmed to what the script reads. */
	private static function show_json( array $versions ): string {
		return (string) json_encode( [ 'name' => 'onelogin/php-saml', 'versions' => $versions ] );
	}

	/** `composer show -a onelogin/php-saml <v> --format=json`, trimmed (real 4.3.2 output has requires.php ">=7.3"). */
	private static function show_version_json( string $version, ?string $php ): string {
		$requires = [ 'robrichards/xmlseclibs' => '^3.1.5' ];
		if ( null !== $php ) {
			$requires = [ 'php' => $php ] + $requires;
		}
		return (string) json_encode( [ 'name' => 'onelogin/php-saml', 'versions' => [ $version ], 'requires' => $requires ] );
	}

	/** Real stderr of `composer require "onelogin/php-saml:<c>" --dry-run`, trimmed to the line the script parses. */
	private static function locking_output( string $version ): string {
		return "Lock file operations: 2 installs, 0 updates, 0 removals\n  - Locking onelogin/php-saml ({$version})\n  - Locking robrichards/xmlseclibs (3.1.5)\n";
	}

	/**
	 * A runner that answers from $answers, keyed by the argv after the
	 * Composer base options (or the full argv for git), and records calls.
	 */
	private function fake_runner( array $answers, array &$calls ): callable {
		return static function ( array $argv, string $cwd, array $env = [] ) use ( $answers, &$calls ): array {
			$calls[] = [ 'argv' => $argv, 'cwd' => $cwd, 'env' => $env ];
			$key     = 'composer' === $argv[0] ? implode( ' ', array_slice( $argv, 5 ) ) : implode( ' ', $argv );
			return $answers[ $key ] ?? [ 1, '', 'unexpected command: ' . $key ];
		};
	}

	/** Answers for today's upstream, plus $extra overrides. */
	private static function answers( array $versions, array $extra = [] ): array {
		return array_merge(
			[
				'show -a onelogin/php-saml --format=json'                    => [ 0, self::show_json( $versions ), '' ],
				'require onelogin/php-saml:^3.8.1 --dry-run --no-audit'      => [ 0, '', self::locking_output( '3.8.2' ) ],
				'require onelogin/php-saml:* --dry-run --no-audit'           => [ 0, '', self::locking_output( '4.3.2' ) ],
				'require onelogin/php-saml:3.8.2 robrichards/xmlseclibs:^4 --dry-run --no-audit' => [ 2, '', self::blocked_output( '3.8.2' ) ],
				'require onelogin/php-saml:4.3.2 robrichards/xmlseclibs:^4 --dry-run --no-audit' => [ 2, '', self::blocked_output( '4.3.2' ) ],
			],
			$extra
		);
	}

	private const NO_ACK = [ 'php_saml' => [], 'php_saml_platform' => [], 'wp_simple_saml' => null ];

	private static function probed_versions( array $calls ): array {
		$probed = [];
		foreach ( $calls as $call ) {
			if ( in_array( 'robrichards/xmlseclibs:^4', $call['argv'], true ) ) {
				$probed[] = $call['argv'][6];
			}
		}
		return $probed;
	}

	public function test_check_today_runs_the_same_two_probes_and_no_platform_row(): void {
		$calls = [];
		$r     = D\check_php_saml( '/tmp/w', self::LOCK, self::NO_ACK, '8.2.24', $this->fake_runner( self::answers( [ '4.3.2', '4.3.1', '3.8.2', '3.8.1' ] ), $calls ) );
		$this->assertSame( [], $r['errors'] );
		$this->assertSame( [], $r['warnings'] );
		$this->assertSame(
			[ [ 'xmlseclibs ^4 via php-saml', 'no drift', 'blocked: php-saml 3.8.2 (humanmade line) and 4.3.2 (newest) require robrichards/xmlseclibs ^3.1.5' ] ],
			$r['rows']
		);
		$this->assertSame( [ 'onelogin/php-saml:3.8.2', 'onelogin/php-saml:4.3.2' ], self::probed_versions( $calls ) );
		foreach ( $calls as $call ) {
			$this->assertSame( '/tmp/w', $call['cwd'] );
			$this->assertSame( '--working-dir=/tmp/w', $call['argv'][4] );
		}
	}

	public function test_release_above_the_php_floor_is_a_warning_and_never_probed(): void {
		$calls   = [];
		$answers = self::answers(
			[ '5.0.0', '4.3.2', '3.8.2' ],
			[ 'show -a onelogin/php-saml 5.0.0 --format=json' => [ 0, self::show_version_json( '5.0.0', '>=8.3' ), '' ] ]
		);
		$r = D\check_php_saml( '/tmp/w', self::LOCK, self::NO_ACK, '8.2.24', $this->fake_runner( $answers, $calls ) );

		$this->assertSame( [], $r['errors'], 'a PHP-floor bump upstream must not be a failed check (exit 2)' );
		$this->assertSame( [ self::FLOOR_MESSAGE ], $r['warnings'] );
		$this->assertSame(
			[
				[ 'xmlseclibs ^4 via php-saml', 'no drift', 'blocked: php-saml 3.8.2 (humanmade line) and 4.3.2 (newest on PHP 8.2.24) require robrichards/xmlseclibs ^3.1.5' ],
				[ 'php-saml above our PHP floor', 'warn', self::FLOOR_MESSAGE ],
			],
			$r['rows']
		);
		$this->assertSame( [ 'onelogin/php-saml:3.8.2', 'onelogin/php-saml:4.3.2' ], self::probed_versions( $calls ) );
	}

	public function test_release_above_the_php_floor_is_acknowledgeable_and_exits_0(): void {
		$ack     = D\parse_ack( '{"php_saml_platform_ack": ["5.0.0"]}' );
		$calls   = [];
		$answers = self::answers(
			[ '5.0.0', '4.3.2', '3.8.2' ],
			[ 'show -a onelogin/php-saml 5.0.0 --format=json' => [ 0, self::show_version_json( '5.0.0', '>=8.3' ), '' ] ]
		);
		$r    = D\check_php_saml( '/tmp/w', self::LOCK, $ack, '8.2.24', $this->fake_runner( $answers, $calls ) );
		$done = D\finish( [ $r, D\evaluate_tags( self::TODAY_TAGS, '0.5.5', null ) ] );
		$this->assertSame( 0, $done['exit'] );
		$this->assertSame( [ 'php-saml above our PHP floor', 'acknowledged', self::FLOOR_MESSAGE ], $r['rows'][1] );
	}

	public function test_php_floor_ack_and_xmlseclibs_ack_do_not_cover_each_other(): void {
		// A php_saml_ack for 5.0.0 is about xmlseclibs ^4, not the PHP floor.
		$r = D\evaluate_platform( '5.0.0', '4.3.2', '>=8.3', '8.2.24', [] );
		$this->assertSame( [ self::FLOOR_MESSAGE ], $r['warnings'] );
		$ack = D\parse_ack( '{"php_saml_ack": ["5.0.0"], "php_saml_platform_ack": ["4.4.0"]}' );
		$r   = D\evaluate_platform( '5.0.0', '4.3.2', '>=8.3', '8.2.24', $ack['php_saml_platform'] );
		$this->assertSame( [ self::FLOOR_MESSAGE ], $r['warnings'], 'acknowledging 4.4.0 above the floor must not silence 5.0.0' );
		$r = D\evaluate_php_saml( '3.8.2', '5.0.0', [ '3.8.2' => [ 2, self::blocked_output( '3.8.2' ) ], '5.0.0' => [ 0, self::allowed_output( '5.0.0' ) ] ], D\parse_ack( '{"php_saml_platform_ack": ["5.0.0"]}' )['php_saml'], self::LOCK );
		$this->assertCount( 1, $r['warnings'], 'once the floor rises, 5.0.0 allowing ^4 is new drift even if its PHP floor was acknowledged' );
	}

	public function test_later_installable_release_is_still_probed_while_a_newer_one_is_above_the_floor(): void {
		$calls   = [];
		$answers = self::answers(
			[ '5.0.0', '4.4.0', '4.3.2', '3.8.2' ],
			[
				'require onelogin/php-saml:* --dry-run --no-audit' => [ 0, '', self::locking_output( '4.4.0' ) ],
				'show -a onelogin/php-saml 5.0.0 --format=json'    => [ 0, self::show_version_json( '5.0.0', '^8.3' ), '' ],
				'require onelogin/php-saml:4.4.0 robrichards/xmlseclibs:^4 --dry-run --no-audit' => [ 0, self::allowed_output( '4.4.0' ), '' ],
			]
		);
		$r = D\check_php_saml( '/tmp/w', self::LOCK, self::NO_ACK, '8.2.24', $this->fake_runner( $answers, $calls ) );
		$this->assertSame( [], $r['errors'] );
		$this->assertSame(
			[
				'onelogin/php-saml 4.4.0 allows robrichards/xmlseclibs ^4; not reachable ' . self::UNDER,
				'newer onelogin/php-saml 5.0.0 requires PHP ^8.3, above our PHP floor 8.2.24; probed 4.4.0, the newest installable, instead',
			],
			$r['warnings']
		);
		$this->assertSame( 'xmlseclibs ^4 via php-saml 4.4.0 (newest on PHP 8.2.24)', $r['rows'][1][0] );
		$this->assertSame( [ 'onelogin/php-saml:3.8.2', 'onelogin/php-saml:4.4.0' ], self::probed_versions( $calls ) );
	}

	public function test_newer_release_without_a_php_requirement_still_warns_not_errors(): void {
		$r = D\evaluate_platform( '5.0.0', '4.3.2', null, '8.2.24', [] );
		$this->assertSame( [], $r['errors'] );
		$this->assertSame( [ 'newer onelogin/php-saml 5.0.0 is not installable on our PHP floor 8.2.24 (it states no PHP requirement, so check its other requirements); probed 4.3.2, the newest installable, instead' ], $r['warnings'] );
	}

	// QA-1: name the PHP requirement as the cause only when it excludes the floor.
	public function test_satisfied_php_requirement_is_not_blamed(): void {
		$r = D\evaluate_platform( '5.0.0', '4.3.2', '>=7.3', '8.2.24', [] );
		$this->assertSame( [ 'newer onelogin/php-saml 5.0.0 is not installable on our PHP floor 8.2.24 (its PHP requirement >=7.3 is met, so check its other requirements); probed 4.3.2, the newest installable, instead' ], $r['warnings'] );
		$this->assertSame( 'warn', $r['rows'][0][1] );
	}

	public function test_satisfied_php_requirement_end_to_end_with_fake_runner(): void {
		$calls   = [];
		$answers = self::answers(
			[ '5.0.0', '4.3.2', '3.8.2' ],
			[ 'show -a onelogin/php-saml 5.0.0 --format=json' => [ 0, self::show_version_json( '5.0.0', '>=7.3' ), '' ] ]
		);
		$r = D\check_php_saml( '/tmp/w', self::LOCK, self::NO_ACK, '8.2.24', $this->fake_runner( $answers, $calls ) );
		$this->assertSame( [], $r['errors'] );
		$this->assertCount( 1, $r['warnings'] );
		$this->assertStringNotContainsString( 'above our PHP floor', $r['warnings'][0] );
		$this->assertStringContainsString( 'is not installable on our PHP floor 8.2.24', $r['warnings'][0] );
		$this->assertCount( 6, $calls, 'the semver check adds no Composer call' );
	}

	/** @dataProvider floor_constraints */
	public function test_php_floor_excluded_uses_composer_semver( ?string $constraint, ?bool $expected ): void {
		$this->assertSame( $expected, D\php_floor_excluded( $constraint, '8.2.24' ) );
	}

	public static function floor_constraints(): array {
		return [
			'above'             => [ '>=8.3', true ],
			'caret above'       => [ '^8.3', true ],
			'tilde patch above' => [ '~8.2.25', true ],
			'met'               => [ '>=7.3', false ],
			'or met'            => [ '^7.3 || ^8.0', false ],
			'range met'         => [ '>=8.2 <8.4', false ],
			'comma range met'   => [ '>=8.1,<8.3', false ],
			'upper bound below' => [ '<8.2', true ],
			'none stated'       => [ null, null ],
			'unparseable'       => [ 'not a constraint !!', null ],
		];
	}

	public function test_unknown_php_verdict_asserts_no_cause(): void {
		$r = D\evaluate_platform( '5.0.0', '4.3.2', 'not a constraint !!', '8.2.24', [] );
		$this->assertSame( [ 'newer onelogin/php-saml 5.0.0 is not installable on our PHP floor 8.2.24 (it states PHP not a constraint !!; check its requirements); probed 4.3.2, the newest installable, instead' ], $r['warnings'] );
	}

	public function test_composer_phar_lookup_rejects_a_composer_that_is_not_a_phar(): void {
		$dir  = sys_get_temp_dir() . '/vip-sso-drift-path-' . bin2hex( random_bytes( 4 ) );
		$path = getenv( 'PATH' );
		mkdir( $dir );
		file_put_contents( $dir . '/composer', "#!/bin/sh\necho not composer\n" );
		chmod( $dir . '/composer', 0700 );
		try {
			putenv( 'PATH=' . $dir . ':/usr/bin:/bin' );
			$this->assertNull( D\composer_phar_semver_dir() );
		} finally {
			putenv( 'PATH=' . $path );
			unlink( $dir . '/composer' );
			rmdir( $dir );
		}
	}

	public function test_no_newer_release_means_no_platform_row(): void {
		$this->assertSame( [ 'rows' => [], 'warnings' => [], 'errors' => [] ], D\evaluate_platform( '4.3.2', 'v4.3.2', '>=7.3', '8.2.24', [] ) );
	}

	public function test_odd_lock_constraint_is_an_error_row_not_a_fatal(): void {
		$calls = [];
		$lock  = [ 'locked' => '0.5.5', 'constraint' => '^3.8.1 --repository={"type":"path"}' ];
		$r     = D\check_php_saml( '/tmp/w', $lock, self::NO_ACK, '8.2.24', $this->fake_runner( self::answers( [ '4.3.2', '3.8.2' ] ), $calls ) );
		$this->assertSame( [ 'unexpected characters in php-saml constraint' ], $r['errors'] );
		$this->assertSame( [ [ 'xmlseclibs ^4 via php-saml', 'error', 'unexpected characters in php-saml constraint' ] ], $r['rows'] );
		$this->assertSame( [], $r['warnings'] );
		foreach ( $calls as $call ) {
			$this->assertStringNotContainsString( '--repository', implode( ' ', $call['argv'] ), 'the odd constraint never reached Composer' );
		}
	}

	public function test_check_fails_when_probe_n_cannot_be_resolved(): void {
		$calls   = [];
		$answers = self::answers( [ '4.3.2' ], [ 'require onelogin/php-saml:* --dry-run --no-audit' => [ 2, '', 'Your requirements could not be resolved' ] ] );
		$r       = D\check_php_saml( '/tmp/w', self::LOCK, self::NO_ACK, '8.2.24', $this->fake_runner( $answers, $calls ) );
		$this->assertSame( [ 'could not resolve onelogin/php-saml * to one release: composer exit 2' ], $r['errors'] );
	}

	public function test_check_reports_transport_failure_on_the_floor_lookup(): void {
		$calls   = [];
		$answers = self::answers( [ '5.0.0', '4.3.2' ], [ 'show -a onelogin/php-saml 5.0.0 --format=json' => [ 100, '', self::TRANSPORT_OUTPUT ] ] );
		$r       = D\check_php_saml( '/tmp/w', self::LOCK, self::NO_ACK, '8.2.24', $this->fake_runner( $answers, $calls ) );
		$this->assertSame( [ 'could not reach repo.packagist.org: Network disabled, request canceled: https://repo.packagist.org/packages.json' ], $r['errors'] );
	}

	// SEC-7: git ls-remote gets no inherited GIT_* and reads no system or global config.
	public function test_git_ls_remote_env_is_isolated(): void {
		$calls = [];
		$run   = $this->fake_runner( [ 'git ls-remote --tags --refs https://github.com/humanmade/wp-simple-saml.git' => [ 0, '', '' ] ], $calls );
		D\check_tags( '/tmp/vip-sso-drift-abc', self::LOCK, self::NO_ACK, $run, self::HOSTILE_GIT_ENV );
		$this->assertCount( 1, $calls );
		$env = $calls[0]['env'];
		foreach ( [ 'GIT_CONFIG_COUNT', 'GIT_CONFIG_KEY_0', 'GIT_CONFIG_VALUE_0', 'GIT_CONFIG_SYSTEM', 'GIT_DIR' ] as $name ) {
			$this->assertArrayNotHasKey( $name, $env, $name . ' must not reach git' );
		}
		$this->assertSame( '1', $env['GIT_CONFIG_NOSYSTEM'] );
		$this->assertSame( '/dev/null', $env['GIT_CONFIG_GLOBAL'] );
		$this->assertSame( '0', $env['GIT_TERMINAL_PROMPT'] );
		$this->assertSame( 'ssh -o BatchMode=yes', $env['GIT_SSH_COMMAND'] );
		$this->assertSame( '/tmp', $env['GIT_CEILING_DIRECTORIES'] );
		$this->assertSame( '/usr/bin:/bin', $env['PATH'] );
		$git_vars = array_values( array_filter( array_keys( $env ), static fn( $k ) => str_starts_with( $k, 'GIT_' ) ) );
		sort( $git_vars );
		$this->assertSame( [ 'GIT_CEILING_DIRECTORIES', 'GIT_CONFIG_GLOBAL', 'GIT_CONFIG_NOSYSTEM', 'GIT_SSH_COMMAND', 'GIT_TERMINAL_PROMPT' ], $git_vars );
	}

	public function test_real_git_sees_no_inherited_url_rewrite(): void {
		$dir = D\make_probe_project( '8.2.24' );
		try {
			$hostile = array_merge( self::HOSTILE_GIT_ENV, [ 'PATH' => (string) getenv( 'PATH' ), 'HOME' => $dir ] );
			unset( $hostile['GIT_DIR'] );
			// Control: the hostile env really does rewrite the remote.
			[ $exit, $stdout ] = D\run_command( [ 'git', 'config', '--get-regexp', '^url\\.' ], $dir, $hostile );
			$this->assertSame( 0, $exit );
			$this->assertStringContainsString( 'url./tmp/mirror.git.insteadof', $stdout );
			[ $exit, $stdout ] = D\run_command( [ 'git', 'config', '--get-regexp', '^url\\.' ], $dir, D\git_env( $hostile, $dir ) );
			$this->assertSame( 1, $exit, 'git config must find no url.* rewrite' );
			$this->assertSame( '', $stdout );
		} finally {
			D\remove_probe_project( $dir );
		}
	}

	public function test_check_tags_reports_git_failure(): void {
		$calls = [];
		$run   = $this->fake_runner( [ 'git ls-remote --tags --refs https://github.com/humanmade/wp-simple-saml.git' => [ 128, '', "fatal: unable to access\nmore" ] ], $calls );
		$r     = D\check_tags( '/tmp/w', self::LOCK, self::NO_ACK, $run );
		$this->assertSame( [ 'could not reach github.com/humanmade/wp-simple-saml: git ls-remote exit 128: fatal: unable to access' ], $r['errors'] );
	}

	public function test_show_version_requires_php_is_parsed(): void {
		$this->assertSame( '>=8.3', D\parse_show_requires_php( self::show_version_json( '5.0.0', '>=8.3' ) ) );
		$this->assertNull( D\parse_show_requires_php( self::show_version_json( '5.0.0', null ) ) );
		$this->expectException( D\CheckError::class );
		D\parse_show_requires_php( 'not json' );
	}

	public function test_show_version_command_needs_one_exact_version(): void {
		$this->assertSame( [ 'show', '-a', 'onelogin/php-saml', '5.0.0', '--format=json' ], array_slice( D\build_show_version_command( 'v5.0.0', '/tmp/w' ), 5 ) );
		$this->expectException( \InvalidArgumentException::class );
		D\build_show_version_command( '^5.0', '/tmp/w' );
	}

	/* ---------------------------------------------------------------
	 * PHP floor from composer.json
	 * ------------------------------------------------------------- */

	public function test_platform_php_is_read_from_the_real_composer_json(): void {
		$json = (string) file_get_contents( dirname( __DIR__ ) . '/composer.json' );
		$this->assertSame( json_decode( $json, true )['config']['platform']['php'], D\parse_platform_php( $json ) );
		$this->assertSame( '8.2.24', D\parse_platform_php( $json ) );
	}

	/** @dataProvider broken_manifests */
	public function test_missing_or_odd_platform_php_is_a_check_error( string $json, string $message ): void {
		$this->expectException( D\CheckError::class );
		$this->expectExceptionMessage( $message );
		D\parse_platform_php( $json );
	}

	public function broken_manifests(): array {
		return [
			'not json'     => [ '{', 'composer.json is not valid JSON' ],
			'no platform'  => [ '{"config": {}}', 'composer.json has no usable config.platform.php' ],
			'range'        => [ '{"config": {"platform": {"php": ">=8.2"}}}', 'composer.json has no usable config.platform.php' ],
			'not a string' => [ '{"config": {"platform": {"php": 8.2}}}', 'composer.json has no usable config.platform.php' ],
		];
	}

	public function test_probe_project_pins_the_given_platform(): void {
		$dir = D\make_probe_project( '8.1.7' );
		try {
			$this->assertSame( [ 'config' => [ 'platform' => [ 'php' => '8.1.7' ] ] ], json_decode( (string) file_get_contents( $dir . '/composer.json' ), true ) );
		} finally {
			D\remove_probe_project( $dir );
		}
		$this->assertDirectoryDoesNotExist( $dir );
	}

	/* ---------------------------------------------------------------
	 * Composer environment isolation
	 * ------------------------------------------------------------- */

	/** A maintainer laptop or runner environment that would steer Composer. */
	private const HOSTILE_ENV = [
		'PATH'                          => '/usr/bin:/bin',
		'HOME'                          => '/home/me',
		'COMPOSER'                      => '/repo/composer.json',
		'COMPOSER_HOME'                 => '/home/me/.composer',
		'COMPOSER_AUTH'                 => '{"http-basic":{"repo.example":{"username":"u","password":"p"}}}',
		'COMPOSER_IGNORE_PLATFORM_REQS' => '1',
		'COMPOSER_PREFER_LOWEST'        => '1',
		'COMPOSER_MIRROR_PATH_REPOS'    => '1',
		'COMPOSER_ROOT_VERSION'         => '9.9.9',
		'COMPOSER_CACHE_DIR'            => '/cache',
		'COMPOSER_DISABLE_NETWORK'      => '1',
		'COMPOSER_CAFILE'               => '/evil-ca.pem',
	];

	/** An environment that would point git ls-remote somewhere else (SEC-7). */
	private const HOSTILE_GIT_ENV = [
		'PATH'               => '/usr/bin:/bin',
		'HOME'               => '/home/me',
		'GIT_CONFIG_COUNT'   => '1',
		'GIT_CONFIG_KEY_0'   => 'url./tmp/mirror.git.insteadOf',
		'GIT_CONFIG_VALUE_0' => 'https://github.com/humanmade/wp-simple-saml.git',
		'GIT_CONFIG_GLOBAL'  => '/home/me/.gitconfig-evil',
		'GIT_CONFIG_SYSTEM'  => '/etc/evil',
		'GIT_DIR'            => '/repo/.git',
		'GIT_SSH_COMMAND'    => 'ssh -i /home/me/key',
		'GIT_TERMINAL_PROMPT' => '1',
	];

	public function test_composer_env_has_a_fresh_home_and_no_steering_variables(): void {
		$env = D\composer_env( self::HOSTILE_ENV, '/tmp/vip-sso-drift-abc' );
		$this->assertSame( '/tmp/vip-sso-drift-abc/.composer-home', $env['COMPOSER_HOME'] );
		foreach ( [ 'COMPOSER', 'COMPOSER_AUTH', 'COMPOSER_IGNORE_PLATFORM_REQS', 'COMPOSER_PREFER_LOWEST', 'COMPOSER_MIRROR_PATH_REPOS', 'COMPOSER_ROOT_VERSION' ] as $name ) {
			$this->assertArrayNotHasKey( $name, $env, $name . ' must not reach Composer' );
		}
		// SEC-6: an inherited cache, offline mode, or CA file never reaches Composer.
		$this->assertSame( '/tmp/vip-sso-drift-abc/.composer-home/cache', $env['COMPOSER_CACHE_DIR'] );
		$this->assertArrayNotHasKey( 'COMPOSER_DISABLE_NETWORK', $env );
		$this->assertArrayNotHasKey( 'COMPOSER_CAFILE', $env );
		$this->assertSame( [ 'COMPOSER_ALLOW_SUPERUSER', 'COMPOSER_IPRESOLVE', 'COMPOSER_MAX_PARALLEL_HTTP', 'COMPOSER_PROCESS_TIMEOUT' ], D\COMPOSER_ENV_ALLOW );
		$this->assertSame( '/usr/bin:/bin', $env['PATH'] );
		$this->assertSame( '1000', $env['COLUMNS'] );
		$composer_vars = array_filter( array_keys( $env ), static fn( $k ) => str_starts_with( $k, 'COMPOSER' ) );
		$this->assertSame( [], array_diff( $composer_vars, array_merge( D\COMPOSER_ENV_ALLOW, [ 'COMPOSER_HOME', 'COMPOSER_CACHE_DIR' ] ) ) );
	}

	public function test_every_composer_call_gets_the_isolated_env(): void {
		$calls   = [];
		$answers = self::answers(
			[ '5.0.0', '4.3.2', '3.8.2' ],
			[ 'show -a onelogin/php-saml 5.0.0 --format=json' => [ 0, self::show_version_json( '5.0.0', '>=8.3' ), '' ] ]
		);
		D\check_php_saml( '/tmp/w', self::LOCK, self::NO_ACK, '8.2.24', $this->fake_runner( $answers, $calls ), self::HOSTILE_ENV );
		$this->assertCount( 6, $calls, 'show, two resolves, floor lookup, two probes' );
		foreach ( $calls as $call ) {
			$this->assertSame( 'composer', $call['argv'][0] );
			$this->assertSame( '/tmp/w/.composer-home', $call['env']['COMPOSER_HOME'] );
			$this->assertArrayNotHasKey( 'COMPOSER_AUTH', $call['env'] );
			$this->assertArrayNotHasKey( 'COMPOSER', $call['env'] );
		}
	}

	public function test_child_process_sees_only_the_given_env(): void {
		$dir = D\make_probe_project( '8.2.24' );
		try {
			$this->assertDirectoryExists( D\composer_home( $dir ) );
			[ $exit, $stdout ] = D\run_command( [ 'env' ], $dir, D\composer_env( self::HOSTILE_ENV, $dir ) );
			$this->assertSame( 0, $exit );
			$this->assertStringContainsString( "\nCOMPOSER_HOME=" . $dir . "/.composer-home\n", "\n" . $stdout );
			$this->assertStringNotContainsString( 'COMPOSER_AUTH=', $stdout );
			$this->assertStringNotContainsString( 'COMPOSER_IGNORE_PLATFORM_REQS=', $stdout );
			$this->assertStringNotContainsString( "\nCOMPOSER=", "\n" . $stdout );
		} finally {
			D\remove_probe_project( $dir );
		}
	}

	/* ---------------------------------------------------------------
	 * Hostile upstream text in output
	 * ------------------------------------------------------------- */

	/** Upstream-derived text an attacker on Packagist, the network, or GitHub might shape. */
	private const HOSTILE = "bad ##[warning title=Pwned]fake ###[add-mask]x ##[stop-commands]tok\n::error::y ::: | col <img src=x> [link](http://127.0.0.1/) `code` \\| %0A";

	private function hostile_results(): array {
		return [
			D\error_result( 'xmlseclibs ^4 via php-saml', 'could not reach repo.packagist.org: ' . self::HOSTILE ),
			[ 'rows' => [ [ 'wp-simple-saml tags', 'drift', 'latest ' . self::HOSTILE ] ], 'warnings' => [ 'tag ' . self::HOSTILE ], 'errors' => [] ],
		];
	}

	/** Every stdout line is the fixed status line, blank, or one of our escaped commands. */
	public function test_actions_stdout_carries_no_upstream_text_outside_escaped_commands(): void {
		$done  = D\finish( $this->hostile_results(), true );
		$lines = explode( "\n", rtrim( $done['stdout'], "\n" ) );
		$this->assertSame( 'Upstream drift: the check could not run; see the errors. Details are in the job summary.', $lines[0] );
		$this->assertSame( '', $lines[1] );
		$this->assertCount( 4, $lines );
		foreach ( array_slice( $lines, 2 ) as $line ) {
			$this->assertMatchesRegularExpression( '/^::(error|warning) title=Upstream drift::/', $line );
			$data = substr( $line, strlen( '::error title=Upstream drift::' ) + ( str_starts_with( $line, '::warning' ) ? 2 : 0 ) );
			$this->assertStringNotContainsString( '::', $data );
		}
		$this->assertStringNotContainsString( '##[', $done['stdout'] );
		$this->assertDoesNotMatchRegularExpression( '/^\|/m', $done['stdout'], 'no table on stdout when the summary file exists' );
	}

	public function test_local_stdout_table_is_neutralized(): void {
		$done = D\finish( $this->hostile_results() );
		$this->assertStringNotContainsString( '##[', $done['stdout'] );
		foreach ( explode( "\n", $done['stdout'] ) as $line ) {
			if ( str_starts_with( ltrim( $line ), '::' ) ) {
				$this->assertMatchesRegularExpression( '/^::(error|warning) title=Upstream drift::/', $line );
			} elseif ( str_starts_with( $line, '| ' ) && ! str_starts_with( $line, '| Check' ) ) {
				$this->assertStringNotContainsString( '::', $line );
				$this->assertSame( 4, preg_match_all( '/(?<!\\\\)\|/', $line ), 'three cells, no extra cell break: ' . $line );
			}
		}
	}

	public function test_summary_cells_cannot_break_the_table_or_render_markup(): void {
		$done = D\finish( $this->hostile_results(), true );
		$rows = array_filter( explode( "\n", $done['summary'] ), static fn( $l ) => str_starts_with( $l, '| ' ) );
		$this->assertCount( 3, $rows );
		foreach ( $rows as $row ) {
			$this->assertSame( 4, substr_count( $row, '|' ), 'pipes in data are entities, so each row keeps three cells: ' . $row );
			foreach ( [ '##[', '::', '<img', '](', '`', '[link', "\\" ] as $bad ) {
				$this->assertStringNotContainsString( $bad, $row );
			}
			$this->assertStringNotContainsString( 'http://', $row );
		}
		$this->assertStringContainsString( '&#124; col &lt;img src=x&gt; &#91;link&#93;(http&#58;//127.0.0.1/)', $done['summary'] );
	}

	/** @dataProvider autolink_cells */
	public function test_summary_cells_do_not_autolink( string $in, string $out ): void {
		$this->assertSame( $out, D\table_cell( $in, true ) );
	}

	public function autolink_cells(): array {
		return [
			'ticket example'    => [
				'see https://evil.example/x and www.evil.example, HTTPS://b.example, php 4.4.0 on 127.0.0.1',
				'see https&#58;//evil.example/x and www&#46;evil.example, HTTPS&#58;//b.example, php 4.4.0 on 127.0.0.1',
			],
			'http'              => [ 'http://a.example/', 'http&#58;//a.example/' ],
			'https'             => [ 'https://a.example/', 'https&#58;//a.example/' ],
			'HTTPS'             => [ 'HTTPS://a.example/', 'HTTPS&#58;//a.example/' ],
			'ftp'               => [ 'ftp://a.example/', 'ftp&#58;//a.example/' ],
			'www'               => [ 'www.a.example', 'www&#46;a.example' ],
			'WWW'               => [ 'WWW.a.example', 'WWW&#46;a.example' ],
			'mid-word xwww.'    => [ 'xwww.a.example', 'xwww.a.example' ],
			'host a.www.b'      => [ 'a.www.b', 'a.www.b' ],
			'version'           => [ '4.4.0', '4.4.0' ],
			'ip'                => [ '127.0.0.1', '127.0.0.1' ],
			'constraint colons' => [ 'onelogin/php-saml:^3.8.1', 'onelogin/php-saml:^3.8.1' ],
			'bare email'        => [ 'x@evil.example', 'x&#64;evil.example' ],
			'mailto email'      => [ 'mailto:x@evil.example', 'mailto:x&#64;evil.example' ],
			'xmpp email'        => [ 'xmpp:x@evil.example', 'xmpp:x&#64;evil.example' ],
			'stability flag'    => [ 'onelogin/php-saml:^3.8@dev', 'onelogin/php-saml:^3.8&#64;dev' ],
		];
	}

	/** Entities change the source, not what a reader sees. */
	public function test_summary_email_encoding_keeps_visible_text(): void {
		foreach ( [ '^3.8@dev', 'x@evil.example', 'mailto:x@evil.example' ] as $in ) {
			$this->assertSame( $in, html_entity_decode( D\table_cell( $in, true ), ENT_QUOTES | ENT_HTML5, 'UTF-8' ) );
		}
	}

	public function test_terminal_cells_keep_schemes_and_www(): void {
		$this->assertSame( 'see https://a.example and www.a.example', D\table_cell( 'see https://a.example and www.a.example', false ) );
	}

	public function test_terminal_cells_keep_at_signs(): void {
		$this->assertSame( 'mailto:x@evil.example ^3.8@dev', D\table_cell( 'mailto:x@evil.example ^3.8@dev', false ) );
	}

	public function test_summary_annotation_copies_are_fenced_and_escaped(): void {
		$done = D\finish( $this->hostile_results(), true );
		$this->assertMatchesRegularExpression( '/\n```text\n::error title=Upstream drift::[^\n]+\n::warning title=Upstream drift::[^\n]+\n```\n/', $done['summary'] );
		$this->assertStringNotContainsString( '##[', $done['summary'] );
	}

	/** @dataProvider command_sequences */
	public function test_neutralize_commands( string $in, string $out ): void {
		$this->assertSame( $out, D\neutralize_commands( $in ) );
		$this->assertStringNotContainsString( '##[', D\neutralize_commands( $in ) );
		$this->assertStringNotContainsString( '::', D\neutralize_commands( $in ) );
	}

	public function command_sequences(): array {
		return [
			'v2'          => [ '::error::x', ': :error: :x' ],
			'triple'      => [ 'a:::b', 'a: : :b' ],
			'v1'          => [ '##[add-mask]x', '# #[add-mask]x' ],
			'v1 extra #'  => [ '###[group]x', '## #[group]x' ],
			'plain'       => [ 'could not reach repo.packagist.org: timeout', 'could not reach repo.packagist.org: timeout' ],
			'hash alone'  => [ '## heading [x]', '## heading [x]' ],
		];
	}
}
