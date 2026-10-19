<?php
/**
 * PA-vip-sso-064 (verify 0.8.0 V-03 and V-04): the load harness stays in step
 * with the plugin. Static reads of tests/load/bin/run.sh; nothing is executed.
 *
 * - The PHP log files the harness empties must end up owned by www-data, or
 *   the FPM workers cannot write them and the S5 `audit` health check fails.
 * - The replay-row SQL must use the option names the replay store writes now
 *   (REPLAY_PREFIX in src/security.php), not the pre-0.6 site transients.
 */

use PHPUnit\Framework\TestCase;

class LoadHarnessTest extends TestCase {

	private function run_sh(): string {
		return (string) file_get_contents( dirname( __DIR__ ) . '/tests/load/bin/run.sh' );
	}

	private function security_php(): string {
		return (string) file_get_contents( dirname( __DIR__ ) . '/src/security.php' );
	}

	/** The harness SQL fragment, as MySQL receives it (shell `\\` becomes `\`). */
	private function sql_pattern( string $var ): string {
		$this->assertSame( 1, preg_match( '/^' . $var . '="(.*)"$/m', $this->run_sh(), $m ), "run.sh does not define $var" );
		$sql = str_replace( '\\\\', '\\', $m[1] );
		if ( false !== strpos( $sql, '$REPLAY_CLAIMS' ) ) {
			$sql = str_replace( '$REPLAY_CLAIMS', $this->sql_pattern( 'REPLAY_CLAIMS' ), $sql );
		}
		return $sql;
	}

	/** @return array<int, string> the LIKE patterns of a SQL fragment, as regexes over option names */
	private function like_regexes( string $sql ): array {
		preg_match_all( "/LIKE '([^']+)'/", $sql, $m );
		$out = [];
		foreach ( $m[1] as $like ) {
			$re = '';
			for ( $i = 0, $n = strlen( $like ); $i < $n; $i++ ) {
				$c = $like[ $i ];
				if ( '\\' === $c && $i + 1 < $n ) {
					$re .= preg_quote( $like[ ++$i ], '/' );
				} elseif ( '%' === $c ) {
					$re .= '.*';
				} else {
					$re .= preg_quote( $c, '/' );
				}
			}
			$out[] = '/^' . $re . '$/';
		}
		return $out;
	}

	private function matches_any( array $regexes, string $name ): bool {
		foreach ( $regexes as $re ) {
			if ( preg_match( $re, $name ) ) {
				return true;
			}
		}
		return false;
	}

	public function test_log_files_are_handed_to_www_data_before_fpm_writes_them(): void {
		$run = $this->run_sh();

		foreach ( [ '/var/log/probe/probe.log', '/var/log/probe/php.log', '/var/log/fpm-slow/slow.log' ] as $log ) {
			$this->assertStringContainsString( $log, $run, "run.sh no longer prepares $log" );
		}
		$this->assertMatchesRegularExpression( '/chown www-data:www-data "\$f"/', $run, 'emptied log files must be chowned to www-data' );
		$this->assertMatchesRegularExpression( '/chmod 0?66[24] "\$f"/', $run, 'emptied log files must stay group or world writable' );
	}

	public function test_replay_sql_uses_the_current_option_names(): void {
		$security = $this->security_php();
		$this->assertSame( 1, preg_match( "/const REPLAY_PREFIX = '([^']+)';/", $security, $p ), 'REPLAY_PREFIX not found in src/security.php' );
		$key = $p[1] . str_repeat( 'a', 32 );

		$claims = $this->like_regexes( $this->sql_pattern( 'REPLAY_CLAIMS' ) );
		$rows   = $this->like_regexes( $this->sql_pattern( 'REPLAY_ROWS' ) );

		// The claim row add_replay_row() writes, and its expiry row.
		$this->assertTrue( $this->matches_any( $claims, '_transient_' . $key ), 'REPLAY_CLAIMS misses the claim row' );
		$this->assertFalse( $this->matches_any( $claims, '_transient_timeout_' . $key ), 'REPLAY_CLAIMS counts expiry rows too' );
		$this->assertTrue( $this->matches_any( $rows, '_transient_' . $key ), 'REPLAY_ROWS misses the claim row' );
		$this->assertTrue( $this->matches_any( $rows, '_transient_timeout_' . $key ), 'REPLAY_ROWS misses the expiry row' );
		// Leftovers of the pre-0.6 store are still cleaned up.
		$this->assertTrue( $this->matches_any( $rows, '_site_transient_vip_saml_seen_' . str_repeat( 'a', 32 ) ), 'REPLAY_ROWS misses legacy rows' );
		// Unrelated options are not touched.
		$this->assertFalse( $this->matches_any( $rows, 'vip_simple_saml_dashboard_snapshot' ), 'REPLAY_ROWS is too broad' );
		$this->assertFalse( $this->matches_any( $rows, '_transient_vip_sso_slo_seen_' . str_repeat( 'a', 32 ) ), 'REPLAY_ROWS reaches the logout store' );
	}

	public function test_scenarios_query_replay_rows_only_through_the_shared_fragments(): void {
		$run = $this->run_sh();

		$this->assertDoesNotMatchRegularExpression( "/LIKE '[^']*saml[^']*seen/", preg_replace( '/^REPLAY_ROWS=.*$/m', '', $run ), 'a scenario hard-codes a pre-0.6 replay option name' );
		$this->assertStringContainsString( 'DELETE FROM wps_options WHERE $REPLAY_ROWS', $run );
		$this->assertSame( 2, substr_count( $run, 'WHERE $REPLAY_CLAIMS' ), 'S1/S2 and S5 should both count claim rows' );
	}
}
