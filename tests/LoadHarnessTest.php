<?php
/**
 * PA-vip-sso-064 (verify 0.8.0 V-03 and V-04), PA-vip-sso-128 (0.11.0): the
 * load harness stays in step with the plugin. Static reads of tests/load and
 * of the plugin source; nothing is executed.
 *
 * - The PHP log files the harness empties must end up owned by www-data, or
 *   the FPM workers cannot write them and the S5 `audit` health check fails.
 * - The replay claims the harness counts, fills and purges are rows of the
 *   plugin's own tables (src/store.php), with its table names, columns and
 *   claim kinds, not the pre-0.11.0 option rows.
 * - The race, preflight-timing and seeding scenarios exist with the shapes
 *   the 0.11.0 plan (7.3 and 7.4) promises verify.
 * - No file of the harness runs a database maintenance statement (HOUSE-RULES,
 *   2026-10-27): a 1M-user seed once ran one.
 */

use PHPUnit\Framework\TestCase;

class LoadHarnessTest extends TestCase {

	private function root(): string {
		return dirname( __DIR__ );
	}

	private function read( string $relative ): string {
		$path = $this->root() . '/' . $relative;
		$this->assertFileExists( $path, "$relative is missing" );
		return (string) file_get_contents( $path );
	}

	private function run_sh(): string {
		return $this->read( 'tests/load/bin/run.sh' );
	}

	/** @return string the value of a plain `NAME=value` line of a shell script */
	private function shell_value( string $script, string $name ): string {
		$this->assertSame( 1, preg_match( '/^' . preg_quote( $name, '/' ) . '=(\S+)$/m', $script, $m ), "$name is not assigned in the script" );
		return $m[1];
	}

	/** @return array<string, int> the claim kinds src/store.php defines, by constant name */
	private function store_kinds(): array {
		$store = $this->read( 'src/store.php' );
		preg_match_all( '/^\s*const (KIND_[A-Z_]+)\s*=\s*(\d+);/m', $store, $m, PREG_SET_ORDER );
		$kinds = [];
		foreach ( $m as $row ) {
			$kinds[ $row[1] ] = (int) $row[2];
		}
		$this->assertArrayHasKey( 'KIND_ASSERTION', $kinds, 'src/store.php defines no KIND_ASSERTION' );
		return $kinds;
	}

	public function test_log_files_are_handed_to_www_data_before_fpm_writes_them(): void {
		$run = $this->run_sh();

		foreach ( [ '/var/log/probe/probe.log', '/var/log/probe/php.log', '/var/log/fpm-slow/slow.log' ] as $log ) {
			$this->assertStringContainsString( $log, $run, "run.sh no longer prepares $log" );
		}
		$this->assertMatchesRegularExpression( '/chown www-data:www-data "\$f"/', $run, 'emptied log files must be chowned to www-data' );
		$this->assertMatchesRegularExpression( '/chmod 0?66[24] "\$f"/', $run, 'emptied log files must stay group or world writable' );
	}

	public function test_the_harness_names_the_plugins_store_tables(): void {
		$store  = $this->read( 'src/store.php' );
		$run    = $this->run_sh();
		$config = $this->read( 'tests/load/stack/wp/wp-config.php' );

		$this->assertStringContainsString( "'vip_sso_replay'", $store, 'the store no longer names the replay table vip_sso_replay' );
		$this->assertStringContainsString( "'vip_sso_name_id'", $store, 'the store no longer names the NameID claim table vip_sso_name_id' );

		// base_prefix of each install (wp-config.php), then the store's suffix.
		$this->assertStringContainsString( "\$table_prefix = 'wps_';", $config );
		$this->assertStringContainsString( "\$table_prefix = 'wpm_';", $config );
		$this->assertSame( 'wps_vip_sso_replay', $this->shell_value( $run, 'REPLAY_TABLE' ) );
		$this->assertSame( 'wps_vip_sso_name_id', $this->shell_value( $run, 'NAME_ID_TABLE' ) );

		$seed = $this->read( 'tests/load/bin/seed.sh' );
		$this->assertStringContainsString( '${p}vip_sso_replay', $seed, 'seed.sh store does not fill the replay table by its prefix' );
		$this->assertStringContainsString( '${p}vip_sso_name_id', $seed, 'seed.sh does not fill the NameID claim table by its prefix' );
	}

	public function test_the_harness_uses_the_stores_columns_and_key_derivation(): void {
		$store = $this->read( 'src/store.php' );
		$seed  = $this->read( 'tests/load/bin/seed.sh' );

		foreach ( [ 'claim_key binary(32)', 'expires_at', 'kind', 'user_id', 'created_at' ] as $column ) {
			$this->assertStringContainsString( $column, $store, "the store's tables no longer have $column" );
		}
		// LOAD DATA column lists, key given as hex and unhexed.
		$this->assertStringContainsString( '(@k, kind, expires_at) SET claim_key = UNHEX(@k)', $seed );
		$this->assertStringContainsString( '(@k, user_id, created_at) SET claim_key = UNHEX(@k)', $seed );

		// The NameID claim key the seed computes in Python is the one the plugin computes in PHP.
		$this->assertStringContainsString( "'nid:'", $store, 'name_id_key() no longer prefixes nid:' );
		$this->assertStringContainsString( 'f"nid::{h}"', $this->read( 'tests/load/seed/generate.py' ), 'generate.py nameid no longer derives sha256( nid: + scope + : + hash ) for the empty scope' );
		$this->assertStringContainsString( 'Store\name_id_key(', $seed, 'seed.sh store no longer compares a seeded claim key with the plugin\'s own' );
	}

	public function test_the_claim_kinds_the_harness_counts_and_fills_with(): void {
		$run   = $this->run_sh();
		$kinds = $this->store_kinds();

		$this->assertSame( $kinds['KIND_ASSERTION'], (int) $this->shell_value( $run, 'KIND_ASSERTION' ), 'run.sh counts sign-in claims by the wrong kind' );
		$this->assertSame( 'kind = $KIND_ASSERTION', trim( $this->shell_value_quoted( $run, 'REPLAY_CLAIMS' ) ) );

		$filler = (int) $this->shell_value( $run, 'KIND_FILLER' );
		$this->assertNotContains( $filler, $kinds, 'the harness filler kind is a kind the plugin writes; S5 would count it as a sign-in' );
		$this->assertSame( 254, $filler );
		$this->assertStringContainsString( 'flag --kind 254', $this->read( 'tests/load/bin/seed.sh' ), 'seed.sh store no longer defaults to the filler kind' );
		$this->assertStringContainsString( '--kind "$KIND_FILLER"', $run, 'S5 seeds its expired rows with a kind of its own' );
	}

	/** @return string the value of a double-quoted `NAME="..."` line */
	private function shell_value_quoted( string $script, string $name ): string {
		$this->assertSame( 1, preg_match( '/^' . preg_quote( $name, '/' ) . '="([^"]*)"$/m', $script, $m ), "$name is not assigned in the script" );
		return $m[1];
	}

	public function test_scenarios_do_not_touch_the_pre_0_11_0_option_rows(): void {
		$run = $this->run_sh();

		foreach ( [ '_transient_vip_sso_seen_', '_transient_timeout_vip_sso', '_site_transient', 'vip_saml_seen', 'REPLAY_ROWS', 'wps_options WHERE $REPLAY' ] as $old ) {
			$this->assertStringNotContainsString( $old, $run, "run.sh still refers to $old; replay claims are table rows now" );
		}
		$this->assertStringContainsString( 'DELETE FROM $REPLAY_TABLE', $run, 'S5 does not start each mode from an empty replay table' );
		$this->assertStringContainsString( 'WHERE $REPLAY_CLAIMS', $run, 'S1, S2 and S5 count claims through the shared fragment' );

		$survivors = $this->read( 'tests/load/seed/replay-survivors.php' );
		$this->assertStringContainsString( 'Store\is_claimed(', $survivors, 'replay-survivors.php must ask the store, not an option' );
		$this->assertStringNotContainsString( 'get_option', $survivors );
		$this->assertStringNotContainsString( 'get_site_transient', $survivors );
	}

	public function test_s5_forces_a_purge_and_watches_for_lock_trouble_in_every_mode(): void {
		$run = $this->run_sh();

		$this->assertStringContainsString( 'do_action( \WPVIP\SSO\Security\REPLAY_PURGE_HOOK )', $run, 'S5 must run the purge hook the plugin schedules' );
		$this->assertStringContainsString( 'const REPLAY_PURGE_HOOK', $this->read( 'src/security.php' ), 'the purge hook constant S5 runs is gone' );
		$this->assertMatchesRegularExpression( '/force_purge_at\s+\$\(\(\s*\$\(secs "\$DURATION"\)\s*\/\s*2\s*\)\)/', $run, 'the purge runs halfway through the load' );
		foreach ( [ 'cache', 'small-cache', 'no-cache', 'found-rows' ] as $mode ) {
			$this->assertStringContainsString( $mode, $run, "S5 lost its $mode mode" );
		}
		$this->assertStringContainsString( 'LOAD_FOUND_ROWS=1', $run );
		foreach ( [ 'rows_match', 'purge_expired_emptied', 'lock_delta', 'Innodb_row_lock_waits', 'deadlock' ] as $evidence ) {
			$this->assertStringContainsString( $evidence, $run, "S5 no longer records $evidence" );
		}
	}

	public function test_the_race_accounts_sit_above_every_seeded_user(): void {
		$run  = $this->run_sh();
		$seed = $this->read( 'tests/load/bin/seed.sh' );
		$gen  = $this->read( 'tests/load/seed/generate.py' );

		$this->assertSame( 1, preg_match( '/^UNBOUND_FIRST_ID = (\d+)$/m', $gen, $m ), 'generate.py UNBOUND_FIRST_ID not found' );
		$first = (int) $m[1];
		foreach ( [ $run, $seed ] as $script ) {
			$this->assertSame( $first, (int) $this->shell_value( $script, 'FIRST_UNBOUND_ID' ) );
			$this->assertLessThan( $first, (int) $this->shell_value( $script, 'LAST_USER_ID' ), 'the last seeded user must sit below the first race account' );
		}
		$this->assertGreaterThan( 1000000 + 1001, $first, 'a 1M-user seed would reach the race accounts' );
	}

	public function test_s10_and_p1_exist_with_the_plans_shapes(): void {
		$run = $this->run_sh();
		$k6  = $this->read( 'tests/load/k6/main.js' );

		$this->assertMatchesRegularExpression( '/^S10\)$/m', $run );
		$this->assertMatchesRegularExpression( '/^P1\)$/m', $run );
		$this->assertStringContainsString( 'bin/run.sh S10', $run, 'the usage header does not list S10' );
		$this->assertStringContainsString( 'bin/run.sh P1', $run, 'the usage header does not list P1' );

		// 7.4: 100 groups of 4; shapes B (one NameID, several accounts) and A (one account, several NameIDs);
		// single and multisite, with and without the object cache, and once with CLIENT_FOUND_ROWS.
		$this->assertStringContainsString( '${S10_GROUPS:-100}', $run );
		$this->assertStringContainsString( '${S10_COPIES:-4}', $run );
		$this->assertStringContainsString( '${S10_SHAPES:-B A}', $run );
		$this->assertStringContainsString( '${S10_MODES:-single-cache single-nocache multi-cache multi-nocache single-foundrows}', $run );
		$this->assertStringContainsString( '--name-id-format=persistent', $run );
		$this->assertStringContainsString( '--pairs=', $run );
		$this->assertStringContainsString( 'binding_duplicate', $run, 'S10 shape B must count the binding_duplicate refusals' );

		// 7.3: 1M users with 50 and with 25,000 administrators, 200k replay rows, 100 sites.
		$this->assertStringContainsString( '${P1_USERS:-1000000}', $run );
		$this->assertStringContainsString( '"${@:-50 25000}"', $run );
		$this->assertStringContainsString( '${P1_REPLAY:-200000}', $run );
		$this->assertStringContainsString( '${P1_MULTI_SITES:-100}', $run );
		$this->assertStringContainsString( 'bin/p1.py', str_replace( '$B/p1.py', 'bin/p1.py', $run ) );

		$this->assertStringContainsString( 'export function bindrace()', $k6 );
		$this->assertStringContainsString( "SCENARIO=bindrace", $k6 );
		$this->assertStringContainsString( 'exactly one response accepted per group', $k6 );
		$this->assertStringContainsString( 'every loser refused 400', $k6 );
	}

	/**
	 * PA-vip-sso-132: S10 shape A is judged on the claim invariant, not on one accepted sign-in per group.
	 * PA-vip-sso-136: with the account lock the index bar holds by design, and orphan rows are a bar of their own.
	 */
	public function test_s10_shape_a_bar_is_the_claim_invariant_not_one_accepted_per_group(): void {
		$run    = $this->run_sh();
		$k6     = $this->read( 'tests/load/k6/main.js' );
		$readme = $this->read( 'tests/load/README.md' );

		$this->assertStringContainsString( 'expect_bound', $run, 'shape A compares claims with the accounts that stayed bound' );
		$this->assertStringContainsString( 'never a fail', $run );
		$this->assertMatchesRegularExpression( '/if \( \( __ENV\.SHAPE \|\| \x27B\x27 \) === \x27B\x27 \) \{\s*check\( accepted, \{ \x27bindrace: exactly one response accepted per group\x27/', $k6, 'the one-accepted check is shape B only' );
		$this->assertStringContainsString( 'one NameID binds one account, every bound', $readme );
		$this->assertStringContainsString( 'Every binding write and removal of one account runs under that', $readme );
		$this->assertStringContainsString( 'orphan_binding_rows', $readme );
		$this->assertStringContainsString( 'orphan_binding_rows="$orphans"', $run );
		$this->assertStringContainsString( '[ "$orphans" = 0 ]', $run, 'an orphan index, IdP or certificate row fails the run' );
		$this->assertStringNotContainsString( 'pre-existing usermeta add-unique race', $run, 'the lock closed that race; the comment must not claim it' );
	}

	public function test_p1_bars_and_cutoffs_match_the_plan_and_the_plugin(): void {
		$p1 = $this->read( 'tests/load/bin/p1.py' );

		// The truncation path runs above the plugin's own cap.
		$this->assertSame( 1, preg_match( '/^const MAX_EXAMINED = (\d+);/m', $this->read( 'src/identity.php' ), $m ), 'MAX_EXAMINED not found in src/identity.php' );
		$this->assertStringContainsString( '"--max-examined", type=int, default=' . $m[1], $p1, 'p1.py disagrees with MAX_EXAMINED' );
		$this->assertStringContainsString( 'p50 >= 2', $p1, 'warm p50 bar is 2 s' );
		$this->assertStringContainsString( "verdict[\"max_s\"] >= 5", $p1, 'every run bar is 5 s' );
		$this->assertStringContainsString( '--cold", type=int, default=3', $p1 );
		$this->assertStringContainsString( '--warm", type=int, default=5', $p1 );
		$this->assertStringContainsString( 'EXPLAIN FORMAT=TRADITIONAL', $p1 );

		// P1-C's 200-site cell (SecUnit 0.14.0, verify r1 V1-03): within 30% of 0.13.1 on the same seed, every run
		// inside the CLI's 120 s census budget; the run script passes both.
		$this->assertStringContainsString( 'BASELINE_FACTOR = 1.3', $p1 );
		$this->assertStringContainsString( '"--run-budget", type=float, default=120.0', $p1 );
		$this->assertSame( 1, preg_match( '/^const CENSUS_CLI_SECONDS = (\d+);/m', $this->read( 'src/census.php' ), $c ), 'CENSUS_CLI_SECONDS not found' );
		$this->assertSame( '120', $c[1], 'the run budget is the CLI census budget' );
		$this->assertStringContainsString( '--baseline-p50 "${P1C_BASE_P50:-none}" --run-budget 120', $this->read( 'tests/load/bin/run.sh' ) );
		$this->assertStringContainsString( 'within 30% of 0.13.1', $this->read( 'tests/load/README.md' ) );

		$metrics = $this->read( 'tests/load/seed/preflight-metrics.php' );
		$this->assertStringContainsString( 'P1_METRICS', $metrics );
		$this->assertStringContainsString( 'vip_sso_replay', $metrics );
		$this->assertStringContainsString( 'vip_sso_name_id', $metrics );
		$this->assertStringContainsString( 'P1_METRICS', $p1 );
	}

	public function test_the_minter_can_name_a_subject_apart_from_the_account(): void {
		$mint = $this->read( 'tests/load/minter/mint.php' );

		$this->assertStringContainsString( "'pairs::'", $mint );
		$this->assertStringContainsString( "'name-id-format::'", $mint );
		$this->assertStringContainsString( 'urn:oasis:names:tc:SAML:2.0:nameid-format:persistent', $mint );

		$seed = $this->read( 'tests/load/bin/seed.sh' );
		foreach ( [ 'users)', 'unbound)', 'store)', '--admins' ] as $mode ) {
			$this->assertStringContainsString( $mode, $seed, "seed.sh lost $mode" );
		}
		$gen = $this->read( 'tests/load/seed/generate.py' );
		$this->assertStringContainsString( '--admins', $gen );
		$this->assertStringContainsString( 'CAPS_ADMIN', $gen );
	}

	/** @return array<int, string> every harness file worth scanning, relative to the repository root */
	private function harness_files(): array {
		$files = [];
		$base  = $this->root() . '/tests/load';
		$it    = new RecursiveIteratorIterator(
			new RecursiveCallbackFilterIterator(
				new RecursiveDirectoryIterator( $base, FilesystemIterator::SKIP_DOTS ),
				static function ( $current ) {
					$name = $current->getFilename();
					// Run output, the seed's data, keys and the fetched mu-plugins are not the harness.
					return '.' !== $name[0] && ! in_array( $name, [ 'results', 'out', 'node_modules' ], true );
				}
			)
		);

		foreach ( $it as $file ) {
			if ( $file->isFile() && $file->getSize() < 1048576 ) {
				$files[] = str_replace( $this->root() . '/', '', $file->getPathname() );
			}
		}
		sort( $files );
		return $files;
	}

	public function test_no_file_of_the_harness_runs_a_database_maintenance_statement(): void {
		$files = $this->harness_files();
		$this->assertContains( 'tests/load/bin/seed.sh', $files, 'the harness moved; update this test so the scan still finds it' );
		$this->assertContains( 'tests/load/bin/run.sh', $files );

		$forbidden = [
			'/\b(?:ANALYZE|OPTIMIZE|REPAIR)\s+(?:NO_WRITE_TO_BINLOG\s+|LOCAL\s+)?TABLE/i'  => 'ANALYZE, OPTIMIZE or REPAIR TABLE',
			'/\bCHECK\s+TABLE\b/i'                                                          => 'CHECK TABLE',
			'/\bmysqlcheck\b/i'                                                             => 'mysqlcheck',
			'/\bFLUSH\s+(?:NO_WRITE_TO_BINLOG\s+|LOCAL\s+)?TABLES?\b/i'                     => 'FLUSH TABLES',
			'/\bSET\s+(?:GLOBAL|PERSIST|PERSIST_ONLY)\s+innodb_/i'                          => 'SET GLOBAL innodb_*',
			'/\bwp\s+db\s+(?:optimize|repair|check)\b/i'                                    => 'wp db optimize, repair or check',
		];
		$found     = [];

		foreach ( $files as $file ) {
			$text = $this->read( $file );
			foreach ( $forbidden as $pattern => $what ) {
				if ( preg_match( $pattern, $text ) ) {
					$found[] = "$file: $what";
				}
			}
		}

		$this->assertSame( [], $found, 'the harness must not run database maintenance (HOUSE-RULES, 2026-10-27); a 1M-user seed ran ANALYZE TABLE once' );
	}
}
