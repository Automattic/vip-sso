<?php
/**
 * PA-vip-sso-001 acceptance: drift decisions, one test per Expected Output
 * Given/When/Then, plus the SecUnit r2 amendments on `v` prefixes and
 * three-part padding. Written from the ticket only.
 */

require_once __DIR__ . '/PA001Harness.php';

class PA001DriftDecisionTest extends PA001TestCase {

	private const W = PA001Harness::WARN;

	private function reachable( string $v, string $constraint = '^3.8.1' ): string {
		return self::W . "onelogin/php-saml {$v} allows robrichards/xmlseclibs ^4; reachable under humanmade/wp-simple-saml 0.5.5 (onelogin/php-saml {$constraint})";
	}

	private function not_reachable( string $v ): string {
		return self::W . "onelogin/php-saml {$v} allows robrichards/xmlseclibs ^4; not reachable under humanmade/wp-simple-saml 0.5.5 (onelogin/php-saml ^3.8.1)";
	}

	private function newer_tag( string $tag ): string {
		return self::W . "humanmade/wp-simple-saml {$tag} is newer than the locked 0.5.5";
	}

	// EO-1: today's state, ack `{}`: two-row summary, no drift, success.
	public function test_eo1_today_state_reports_no_drift_with_two_row_summary_and_exits_0(): void {
		$r = $this->run_check();

		$this->assertExit( 0, $r );
		$this->assertSame( [], PA001Harness::lines_with( $r, '::warning' ), PA001Harness::describe( $r ) );
		$this->assertSame( [], PA001Harness::lines_with( $r, '::error' ), PA001Harness::describe( $r ) );
		PA001Harness::assert_summary_row( $r, 'xmlseclibs ^4 via php-saml', PA001Harness::BLOCKED_TODAY );
		PA001Harness::assert_summary_row( $r, 'wp-simple-saml tags', 'latest 0.5.5, locked 0.5.5' );
		$this->assertGreaterThanOrEqual(
			2,
			substr_count( strtolower( $r['output'] . $r['summary'] ), 'no drift' ),
			'both checks should report `no drift`' . "\n" . PA001Harness::describe( $r )
		);
	}

	// EO-1 / AC "local run prints the two rows": the rows reach the log, not only the summary.
	// Reconciled in verify r1: with GITHUB_STEP_SUMMARY unset (a local run,
	// as in the ticket's live-run AC) the table prints to stdout. Under
	// Actions the table goes only to the summary (SEC-1 fix); see
	// test_eo1_under_actions_stdout_is_a_fixed_status_line.
	public function test_eo1_today_state_prints_both_rows_to_the_log(): void {
		$r = $this->run_check( [ 'summary' => false ] );
		$this->assertExit( 0, $r );
		$this->assertStringContainsString( PA001Harness::BLOCKED_TODAY, $r['stdout'], PA001Harness::describe( $r ) );
		$this->assertStringContainsString( 'latest 0.5.5, locked 0.5.5', $r['stdout'], PA001Harness::describe( $r ) );
	}

	// Reconciled in verify r1 (SEC-1 fix): under Actions, stdout is a fixed
	// status line; the rows live in the job summary only.
	public function test_eo1_under_actions_stdout_is_a_fixed_status_line(): void {
		$r = $this->run_check();
		$this->assertExit( 0, $r );
		$this->assertSame( "Upstream drift: no unacknowledged drift. Details are in the job summary.\n", $r['stdout'], PA001Harness::describe( $r ) );
		PA001Harness::assert_summary_row( $r, 'xmlseclibs ^4 via php-saml', PA001Harness::BLOCKED_TODAY );
		PA001Harness::assert_summary_row( $r, 'wp-simple-saml tags', 'latest 0.5.5, locked 0.5.5' );
	}

	// EO-1 summary table has exactly two data rows.
	public function test_eo1_summary_table_has_exactly_two_rows(): void {
		$r = $this->run_check();
		$this->assertExit( 0, $r );
		$rows = array_filter(
			preg_split( '/\R/', (string) $r['summary'] ),
			static fn( $l ) => 0 === strpos( ltrim( $l ), '|' ) && ! preg_match( '/^\s*\|[\s:|-]+\|\s*$/', $l )
		);
		// Header + two data rows.
		$this->assertCount( 3, $rows, PA001Harness::describe( $r ) );
	}

	// EO-2: older permissive 3.8.1 exists; newest in line 3.8.2 is blocked. No drift, 3.8.1 never probed.
	public function test_eo2_older_permissive_release_in_humanmade_line_is_never_probed(): void {
		$r = $this->run_check();
		$this->assertExit( 0, $r );
		$probed = PA001Harness::probed_versions( $r );
		$this->assertNotContains( '3.8.1', $probed, PA001Harness::describe( $r ) );
		$this->assertNotContains( '4.3.1', $probed, PA001Harness::describe( $r ) );
		sort( $probed );
		$this->assertSame( [ '3.8.2', '4.3.2' ], $probed, PA001Harness::describe( $r ) );
	}

	// EO-3: humanmade-line newest (3.8.3) allows ^4, newest overall (4.3.2) does not.
	public function test_eo3_humanmade_line_drift_is_reachable_warns_and_exits_1(): void {
		$r = $this->run_check(
			[
				'versions'   => array_merge( [ '4.3.2', '3.8.3' ], PA001Harness::TODAY_VERSIONS ),
				'allowed'    => array_merge( [ '3.8.3' ], PA001Harness::TODAY_ALLOWED ),
				'resolve_to' => '3.8.3',
			]
		);
		$this->assertExit( 1, $r );
		$this->assertLine( $this->reachable( '3.8.3' ), $r );
		$this->assertStringContainsString(
			'onelogin/php-saml 3.8.3 allows robrichards/xmlseclibs ^4; reachable under humanmade/wp-simple-saml 0.5.5 (onelogin/php-saml ^3.8.1)',
			(string) $r['summary'],
			'the warning line must also be written to the job summary' . "\n" . PA001Harness::describe( $r )
		);
		$this->assertCount( 1, PA001Harness::lines_with( $r, self::W ), PA001Harness::describe( $r ) );
	}

	// EO-4: newest overall (4.4.0) allows ^4, humanmade line (3.8.2) does not.
	public function test_eo4_newest_overall_drift_is_not_reachable_warns_and_exits_1(): void {
		$r = $this->run_check(
			[
				'versions' => array_merge( [ '4.4.0' ], PA001Harness::TODAY_VERSIONS ),
				'allowed'  => array_merge( [ '4.4.0' ], PA001Harness::TODAY_ALLOWED ),
			]
		);
		$this->assertExit( 1, $r );
		$this->assertLine( $this->not_reachable( '4.4.0' ), $r );
		$this->assertCount( 1, PA001Harness::lines_with( $r, self::W ), PA001Harness::describe( $r ) );
		$this->assertStringContainsString( 'not reachable', (string) $r['summary'], PA001Harness::describe( $r ) );
	}

	// EO-5: both lines drift: one warning each.
	public function test_eo5_both_lines_drift_one_warning_per_version_and_exit_1(): void {
		$r = $this->run_check(
			[
				'versions'   => array_merge( [ '4.4.0', '3.8.3' ], PA001Harness::TODAY_VERSIONS ),
				'allowed'    => array_merge( [ '4.4.0', '3.8.3' ], PA001Harness::TODAY_ALLOWED ),
				'resolve_to' => '3.8.3',
			]
		);
		$this->assertExit( 1, $r );
		$this->assertLine( $this->reachable( '3.8.3' ), $r );
		$this->assertLine( $this->not_reachable( '4.4.0' ), $r );
		$this->assertCount( 2, PA001Harness::lines_with( $r, self::W ), PA001Harness::describe( $r ) );
	}

	// EO-6: L equals N (constraint ^4.4, both 4.4.0): one probe, one row, labeled reachable.
	public function test_eo6_same_version_for_both_lines_runs_one_probe_labeled_reachable(): void {
		$r = $this->run_check(
			[
				'lock'       => PA001Harness::lock( '0.5.5', '^4.4' ),
				'versions'   => array_merge( [ '4.4.0' ], PA001Harness::TODAY_VERSIONS ),
				'allowed'    => array_merge( [ '4.4.0' ], PA001Harness::TODAY_ALLOWED ),
				'resolve_to' => '4.4.0',
			]
		);
		$this->assertExit( 1, $r );
		$this->assertSame( [ '4.4.0' ], PA001Harness::probed_versions( $r ), PA001Harness::describe( $r ) );
		$this->assertLine( $this->reachable( '4.4.0', '^4.4' ), $r );
		$warnings = PA001Harness::lines_with( $r, self::W );
		$this->assertCount( 1, $warnings, PA001Harness::describe( $r ) );
		$this->assertStringNotContainsString( 'not reachable', $warnings[0] );
	}

	// EO-7: humanmade tag 0.5.6.
	public function test_eo7_new_three_part_humanmade_tag_warns_and_exits_1(): void {
		$r = $this->run_check( [ 'tags' => array_merge( PA001Harness::TODAY_TAGS, [ '0.5.6' ] ) ] );
		$this->assertExit( 1, $r );
		$this->assertLine( $this->newer_tag( '0.5.6' ), $r );
		$this->assertCount( 1, PA001Harness::lines_with( $r, self::W ), PA001Harness::describe( $r ) );
	}

	// EO-7: two-part tag 0.6 counts as a release.
	public function test_eo7_new_two_part_humanmade_tag_counts_as_release(): void {
		$r = $this->run_check( [ 'tags' => array_merge( PA001Harness::TODAY_TAGS, [ '0.6' ] ) ] );
		$this->assertExit( 1, $r );
		$this->assertLine( $this->newer_tag( '0.6' ), $r );
	}

	// EO-8: suffixed tags ignored, 0.4 parsed as older, no drift.
	public function test_eo8_suffixed_tags_are_ignored_and_two_part_old_tag_is_not_drift(): void {
		$r = $this->run_check( [ 'tags' => array_merge( PA001Harness::TODAY_TAGS, [ '0.6-beta1', '0.5.6-rc1' ] ) ] );
		$this->assertExit( 0, $r );
		$this->assertSame( [], PA001Harness::lines_with( $r, '::warning' ), PA001Harness::describe( $r ) );
		PA001Harness::assert_summary_row( $r, 'wp-simple-saml tags', 'latest 0.5.5, locked 0.5.5' );
	}

	// Edge: tag list order is irrelevant; newest by version_compare, not by string or position.
	public function test_edge_two_digit_minor_tag_is_newer_than_single_digit(): void {
		$tags = array_merge( [ '0.10' ], array_reverse( PA001Harness::TODAY_TAGS ) );
		$r    = $this->run_check( [ 'tags' => $tags ] );
		$this->assertExit( 1, $r );
		$this->assertLine( $this->newer_tag( '0.10' ), $r );
	}

	// Edge: non-ASCII digits and odd refs are not releases.
	public function test_edge_unicode_and_malformed_tags_are_ignored(): void {
		$tags = array_merge( PA001Harness::TODAY_TAGS, [ "0.5.\u{FF16}", '0.5.6.1', 'release-0.6', '0.6.x', 'V0.7-final', '' ] );
		$r    = $this->run_check( [ 'tags' => $tags ] );
		$this->assertExit( 0, $r );
		$this->assertSame( [], PA001Harness::lines_with( $r, '::warning' ), PA001Harness::describe( $r ) );
	}

	// Edge: a huge tag list (5,000 old and suffixed tags) still resolves correctly.
	public function test_edge_huge_tag_list(): void {
		$tags = PA001Harness::TODAY_TAGS;
		for ( $i = 0; $i < 2500; $i++ ) {
			$tags[] = '0.0.' . $i;
			$tags[] = '9.' . $i . '-beta1';
		}
		shuffle( $tags );
		$r = $this->run_check( [ 'tags' => $tags ] );
		$this->assertExit( 0, $r );
		PA001Harness::assert_summary_row( $r, 'wp-simple-saml tags', 'latest 0.5.5, locked 0.5.5' );
	}

	// EO-9: both drifts acknowledged: `acknowledged`, exit 0.
	public function test_eo9_acknowledged_drift_reports_acknowledged_and_exits_0(): void {
		$r = $this->run_check(
			[
				'versions'   => array_merge( [ '3.8.3' ], PA001Harness::TODAY_VERSIONS ),
				'allowed'    => array_merge( [ '3.8.3' ], PA001Harness::TODAY_ALLOWED ),
				'resolve_to' => '3.8.3',
				'tags'       => array_merge( PA001Harness::TODAY_TAGS, [ '0.5.6' ] ),
				'ack'        => '{"php_saml_ack": ["3.8.3"], "wp_simple_saml_ack": "0.5.6"}',
			]
		);
		$this->assertExit( 0, $r );
		$this->assertSame( [], PA001Harness::lines_with( $r, '::warning' ), PA001Harness::describe( $r ) );
		$this->assertGreaterThanOrEqual( 2, PA001Harness::acknowledged_count( (string) $r['summary'] ), 'each item reports `acknowledged` in the summary' . "\n" . PA001Harness::describe( $r ) );
	}

	// EO-10: ack covers 3.8.3 and 0.5.6; newly drifting 4.4.0 warns alone.
	public function test_eo10_new_unacknowledged_php_saml_version_warns_for_it_only(): void {
		$r = $this->run_check(
			[
				'versions'   => array_merge( [ '4.4.0', '3.8.3' ], PA001Harness::TODAY_VERSIONS ),
				'allowed'    => array_merge( [ '4.4.0', '3.8.3' ], PA001Harness::TODAY_ALLOWED ),
				'resolve_to' => '3.8.3',
				'tags'       => array_merge( PA001Harness::TODAY_TAGS, [ '0.5.6' ] ),
				'ack'        => '{"php_saml_ack": ["3.8.3"], "wp_simple_saml_ack": "0.5.6"}',
			]
		);
		$this->assertExit( 1, $r );
		$this->assertSame( [ $this->not_reachable( '4.4.0' ) ], PA001Harness::lines_with( $r, self::W ), PA001Harness::describe( $r ) );
		$this->assertGreaterThanOrEqual( 2, PA001Harness::acknowledged_count( (string) $r['summary'] ), PA001Harness::describe( $r ) );
	}

	// EO-10: a newer patch in the humanmade line (3.8.4) is not covered by acknowledging 3.8.3.
	public function test_eo10_ack_is_exact_version_so_3_8_4_still_warns(): void {
		$r = $this->run_check(
			[
				'versions'   => array_merge( [ '3.8.4', '3.8.3' ], PA001Harness::TODAY_VERSIONS ),
				'allowed'    => array_merge( [ '3.8.4', '3.8.3' ], PA001Harness::TODAY_ALLOWED ),
				'resolve_to' => '3.8.4',
				'ack'        => '{"php_saml_ack": ["3.8.3"]}',
			]
		);
		$this->assertExit( 1, $r );
		$this->assertSame( [ $this->reachable( '3.8.4' ) ], PA001Harness::lines_with( $r, self::W ), PA001Harness::describe( $r ) );
	}

	// AC acknowledgement: acknowledging a 4.x drift never silences a 3.8.x drift, and vice versa.
	public function test_ac_ack_of_one_line_never_silences_the_other(): void {
		$r = $this->run_check(
			[
				'versions'   => array_merge( [ '4.4.0', '3.8.3' ], PA001Harness::TODAY_VERSIONS ),
				'allowed'    => array_merge( [ '4.4.0', '3.8.3' ], PA001Harness::TODAY_ALLOWED ),
				'resolve_to' => '3.8.3',
				'ack'        => '{"php_saml_ack": ["4.4.0"]}',
			]
		);
		$this->assertExit( 1, $r );
		$this->assertSame( [ $this->reachable( '3.8.3' ) ], PA001Harness::lines_with( $r, self::W ), PA001Harness::describe( $r ) );
	}

	// EO-10: tag newer than wp_simple_saml_ack warns; php-saml ack still reports acknowledged.
	public function test_eo10_tag_newer_than_ack_warns_for_new_tag_only(): void {
		$r = $this->run_check(
			[
				'versions'   => array_merge( [ '3.8.3' ], PA001Harness::TODAY_VERSIONS ),
				'allowed'    => array_merge( [ '3.8.3' ], PA001Harness::TODAY_ALLOWED ),
				'resolve_to' => '3.8.3',
				'tags'       => array_merge( PA001Harness::TODAY_TAGS, [ '0.5.6', '0.5.7' ] ),
				'ack'        => '{"php_saml_ack": ["3.8.3"], "wp_simple_saml_ack": "0.5.6"}',
			]
		);
		$this->assertExit( 1, $r );
		$this->assertSame( [ $this->newer_tag( '0.5.7' ) ], PA001Harness::lines_with( $r, self::W ), PA001Harness::describe( $r ) );
		$this->assertGreaterThanOrEqual( 1, PA001Harness::acknowledged_count( (string) $r['summary'] ), PA001Harness::describe( $r ) );
	}

	// AC acknowledgement: wp_simple_saml_ack covers that tag and anything not newer.
	public function test_ac_wp_simple_saml_ack_covers_older_new_tags_too(): void {
		$r = $this->run_check(
			[
				'tags' => array_merge( PA001Harness::TODAY_TAGS, [ '0.5.6', '0.5.7' ] ),
				'ack'  => '{"wp_simple_saml_ack": "0.5.7"}',
			]
		);
		$this->assertExit( 0, $r );
		$this->assertSame( [], PA001Harness::lines_with( $r, '::warning' ), PA001Harness::describe( $r ) );
	}

	// EO-13 (first half): missing ack file means nothing acknowledged.
	public function test_eo13_missing_ack_file_is_nothing_acknowledged(): void {
		$r = $this->run_check( [ 'ack' => null ] );
		$this->assertExit( 0, $r );

		$r = $this->run_check(
			[
				'ack'  => null,
				'tags' => array_merge( PA001Harness::TODAY_TAGS, [ '0.5.6' ] ),
			]
		);
		$this->assertExit( 1, $r );
		$this->assertLine( $this->newer_tag( '0.5.6' ), $r );
	}

	// Amendment: leading `v` on tags is stripped before comparing; v0.6 is drift.
	public function test_amendment_v_prefixed_tag_is_drift(): void {
		$r = $this->run_check( [ 'tags' => array_merge( PA001Harness::TODAY_TAGS, [ 'v0.6' ] ) ] );
		$this->assertExit( 1, $r );
		$warnings = PA001Harness::lines_with( $r, self::W );
		$this->assertCount( 1, $warnings, PA001Harness::describe( $r ) );
		$this->assertMatchesRegularExpression( '#^::warning title=Upstream drift::humanmade/wp-simple-saml v?0\.6 is newer than the locked 0\.5\.5$#', $warnings[0] );
	}

	// Amendment: a v-prefixed old tag (v0.5.5) is not drift against lock 0.5.5.
	public function test_amendment_v_prefixed_equal_tag_is_not_drift(): void {
		$r = $this->run_check( [ 'tags' => array_merge( PA001Harness::TODAY_TAGS, [ 'v0.5.5', 'v0.4' ] ) ] );
		$this->assertExit( 0, $r );
	}

	// Amendment: leading `v` on php-saml releases; v4.4.0 is drift.
	public function test_amendment_v_prefixed_php_saml_release_is_drift(): void {
		$r = $this->run_check(
			[
				'versions' => array_merge( [ 'v4.4.0' ], PA001Harness::TODAY_VERSIONS ),
				'allowed'  => array_merge( [ '4.4.0' ], PA001Harness::TODAY_ALLOWED ),
			]
		);
		$this->assertExit( 1, $r );
		$warnings = PA001Harness::lines_with( $r, self::W );
		$this->assertCount( 1, $warnings, PA001Harness::describe( $r ) );
		$this->assertMatchesRegularExpression(
			'#^::warning title=Upstream drift::onelogin/php-saml v?4\.4\.0 allows robrichards/xmlseclibs \^4; not reachable under humanmade/wp-simple-saml 0\.5\.5 \(onelogin/php-saml \^3\.8\.1\)$#',
			$warnings[0]
		);
	}

	// Amendment: acknowledging `0.6` covers a later `0.6.0` tag (padding).
	public function test_amendment_two_part_ack_covers_three_part_tag(): void {
		$r = $this->run_check(
			[
				'tags' => array_merge( PA001Harness::TODAY_TAGS, [ '0.6', '0.6.0' ] ),
				'ack'  => '{"wp_simple_saml_ack": "0.6"}',
			]
		);
		$this->assertExit( 0, $r );
		$this->assertSame( [], PA001Harness::lines_with( $r, '::warning' ), PA001Harness::describe( $r ) );
	}

	// Amendment: acknowledging `0.6.0` covers a `0.6` tag (padding, other direction).
	public function test_amendment_three_part_ack_covers_two_part_tag(): void {
		$r = $this->run_check(
			[
				'tags' => array_merge( PA001Harness::TODAY_TAGS, [ '0.6' ] ),
				'ack'  => '{"wp_simple_saml_ack": "0.6.0"}',
			]
		);
		$this->assertExit( 0, $r );
	}

	// Amendment: padding does not over-reach; ack `0.6` does not cover `0.6.1`.
	public function test_amendment_two_part_ack_does_not_cover_newer_patch(): void {
		$r = $this->run_check(
			[
				'tags' => array_merge( PA001Harness::TODAY_TAGS, [ '0.6', '0.6.1' ] ),
				'ack'  => '{"wp_simple_saml_ack": "0.6"}',
			]
		);
		$this->assertExit( 1, $r );
		$this->assertSame( [ $this->newer_tag( '0.6.1' ) ], PA001Harness::lines_with( $r, self::W ), PA001Harness::describe( $r ) );
	}
}
