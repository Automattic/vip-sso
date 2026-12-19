<?php
/**
 * Static-analysis guards for three vip-workflows finding classes that are
 * best defended structurally rather than case-by-case:
 *
 *   R13 - no raw `$wpdb` in the VIP layer outside `src/store.php`. That file
 *         is the plugin's only database access: prepared statements on its
 *         two tables, nothing else. Approved by Chris 2026-10-28 (open-items
 *         item 8) to replace the property exception. The pins
 *         below are the fence: the allowlisted `$wpdb` members, every
 *         statement prepared from one string literal, the exact statement
 *         list, the exact schema, no DDL reachable from a request handler,
 *         no request input, and PHPCS ignores limited to the direct-query
 *         sniffs. A new or edited statement fails until the pin is changed
 *         on purpose.
 *   R14 - no include/require whose path comes from request input (the
 *         MU-plugin file-inclusion blast-radius class).
 *   R15 - exactly two Abilities-API registrations, vip-sso/status and
 *         vip-sso/preflight, both read-only and both behind the one shared
 *         permission gate; the answer to "any invocation path that reaches a
 *         mutation" is that no mutating ability exists, and this asserts it
 *         stays that way. A third ability is a new authorization surface:
 *         review it, then change this test on purpose.
 */

use PHPUnit\Framework\TestCase;

class StaticGuardsTest extends TestCase {

	/** Every PHP file in the loaded VIP layer. */
	private function layer_files(): array {
		$root  = dirname( __DIR__ );
		$files = array_merge(
			glob( $root . '/src/*.php' ),
			glob( $root . '/platform/*.php' ),
			[ $root . '/vip-sso.php', $root . '/uninstall.php' ]
		);
		return array_filter( $files, 'is_file' );
	}

	private function source_without_comments( string $file ): string {
		$code = '';
		foreach ( token_get_all( (string) file_get_contents( $file ) ) as $token ) {
			if ( is_array( $token ) && in_array( $token[0], [ T_COMMENT, T_DOC_COMMENT ], true ) ) {
				continue;
			}
			$code .= is_array( $token ) ? $token[1] : $token;
		}
		return $code;
	}

	// ---- R13: the store is the only file that touches the database ----

	/** The `$wpdb` members the store may use. */
	private const STORE_WPDB_MEMBERS = array( 'prepare', 'query', 'get_var', 'get_row', 'get_col', 'last_error', 'usermeta', 'get_charset_collate', 'base_prefix', 'esc_like', 'send_reads_to_masters' );

	/**
	 * The one read outside the plugin's own tables (red-team 0.12.1 PR-02,
	 * SecUnit ruling 2026-11-17): Store\role_holders() reads
	 * the capabilities rows of WordPress's user meta table, read-only, through
	 * an exact `meta_key IN (...)` list of 200 keys (Store\ROLE_HOLDER_SITES)
	 * and the table's `meta_key` index, which the statement names: without
	 * `FORCE INDEX`, and with the DISTINCT and ORDER BY it used to carry, MySQL
	 * 8.0 scanned the whole table (verify 0.12.1 r3 V3-03). One statement; the
	 * count statement is gone. `get_col`, `last_error` and `usermeta` are
	 * allowlisted for it and nothing else.
	 */
	private const ROLE_HOLDER_KEYS = '%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s';


	/**
	 * The statements the store may prepare (plan 5.3 item 4), verbatim. The two
	 * `kind = %d AND expires_at` deletes are the per-account binding lock's reap
	 * of an expired row and its exact-row release.
	 */
	private const STORE_STATEMENTS = array(
		'INSERT IGNORE INTO %i (claim_key, kind, expires_at) VALUES (UNHEX(%s), %d, %d)',
		'SELECT COUNT(*) FROM %i WHERE claim_key = UNHEX(%s)',
		'DELETE FROM %i WHERE expires_at < %d ORDER BY expires_at LIMIT %d',
		'SELECT ( SELECT MIN( expires_at ) FROM %i ) AS oldest, ( SELECT 1 FROM %i LIMIT 1 ) AS name_id_probe',
		'SHOW TABLES LIKE %s',
		'INSERT IGNORE INTO %i (claim_key, user_id, created_at) VALUES (UNHEX(%s), %d, %d)',
		'SELECT user_id, created_at FROM %i WHERE claim_key = UNHEX(%s)',
		'DELETE FROM %i WHERE claim_key = UNHEX(%s) AND user_id = %d AND created_at < %d LIMIT 1',
		'DELETE FROM %i WHERE user_id = %d LIMIT %d',
		'DELETE FROM %i WHERE user_id = %d AND claim_key <> UNHEX(%s) LIMIT %d',
		'DELETE FROM %i WHERE claim_key = UNHEX(%s) AND kind = %d LIMIT 1',
		'DELETE FROM %i WHERE claim_key = UNHEX(%s) AND kind = %d AND expires_at < %d LIMIT 1',
		'DELETE FROM %i WHERE claim_key = UNHEX(%s) AND kind = %d AND expires_at = %d LIMIT 1',
		'DROP TABLE IF EXISTS %i',
		'SELECT user_id FROM %i FORCE INDEX (meta_key) WHERE meta_key IN (' . self::ROLE_HOLDER_KEYS . ') AND meta_value REGEXP %s LIMIT %d',
		'SELECT 1 FROM %i FORCE INDEX (meta_key) WHERE meta_key = %s AND meta_value = %s LIMIT 1',
		'SELECT COUNT(*) AS scanned, COALESCE( SUM( INSTR( %s, CONCAT( CHAR(10), t.meta_value, CHAR(10) ) ) = 0 ), 0 ) AS outside FROM ( SELECT meta_value FROM %i FORCE INDEX (meta_key) WHERE meta_key = %s ORDER BY umeta_id LIMIT %d ) AS t',
	);

	/** The section 4.1 schema, byte for byte, as the store's source holds it. */
	private const STORE_SCHEMA = array(
		"CREATE TABLE {\$replay} (\n  claim_key binary(32) NOT NULL,\n  kind tinyint(3) unsigned NOT NULL,\n  expires_at int(10) unsigned NOT NULL,\n  PRIMARY KEY  (claim_key),\n  KEY expires_at (expires_at)\n) ENGINE=InnoDB {\$charset_collate};",
		"CREATE TABLE {\$name_id} (\n  claim_key binary(32) NOT NULL,\n  user_id bigint(20) unsigned NOT NULL,\n  created_at int(10) unsigned NOT NULL,\n  PRIMARY KEY  (claim_key),\n  KEY user_id (user_id)\n) ENGINE=InnoDB {\$charset_collate};",
	);

	private function store_file(): string {
		return dirname( __DIR__ ) . '/src/store.php';
	}

	private function is_store( string $file ): bool {
		return realpath( $file ) === realpath( $this->store_file() );
	}

	/**
	 * What a file outside the store must not contain (comments already
	 * stripped): any database access at all.
	 *
	 * @return string[] The violations found.
	 */
	private function outside_store_violations( string $code ): array {
		$found = array();

		foreach ( array( '$wpdb', 'dbDelta(', 'mysqli_', 'rows_affected' ) as $needle ) {
			if ( false !== strpos( $code, $needle ) ) {
				$found[] = $needle;
			}
		}

		if ( 1 === preg_match( '/\bwpdb\b[\'"]|[\'"]wpdb\b/', $code ) ) {
			$found[] = 'wpdb through $GLOBALS or a variable name';
		}

		return $found;
	}

	/** The next token that is not whitespace, from $i (exclusive), as [ index, token ]. */
	private function next_token( array $tokens, int $i ): array {
		for ( $j = $i + 1, $n = count( $tokens ); $j < $n; $j++ ) {
			if ( is_array( $tokens[ $j ] ) && T_WHITESPACE === $tokens[ $j ][0] ) {
				continue;
			}
			return array( $j, $tokens[ $j ] );
		}
		return array( $n, null );
	}

	/**
	 * Every `$wpdb->member` use in a store source, as [ member, token index ].
	 */
	private function wpdb_uses( array $tokens ): array {
		$uses = array();

		foreach ( $tokens as $i => $token ) {
			if ( ! is_array( $token ) || T_VARIABLE !== $token[0] || '$wpdb' !== $token[1] ) {
				continue;
			}
			list( $j, $arrow ) = $this->next_token( $tokens, $i );
			if ( is_array( $arrow ) && in_array( $arrow[0], array( T_OBJECT_OPERATOR, T_NULLSAFE_OBJECT_OPERATOR ), true ) ) {
				list( $k, $member ) = $this->next_token( $tokens, $j );
				$uses[]             = array( is_array( $member ) ? $member[1] : '?', $k );
			}
		}

		return $uses;
	}

	/** Test 2: members outside the allowlist, and $GLOBALS. */
	private function store_member_violations( string $code ): array {
		$found = array();

		foreach ( $this->wpdb_uses( token_get_all( $code ) ) as $use ) {
			if ( ! in_array( $use[0], self::STORE_WPDB_MEMBERS, true ) ) {
				$found[] = '$wpdb->' . $use[0];
			}
		}

		if ( false !== strpos( $code, '$GLOBALS' ) ) {
			$found[] = '$GLOBALS';
		}

		return $found;
	}

	/** Test 3: query, get_var and get_row not wrapping prepare(), and prepare() with anything but one string literal first. */
	private function store_prepared_violations( string $code ): array {
		$tokens = token_get_all( $code );
		$found  = array();

		foreach ( $this->wpdb_uses( $tokens ) as $use ) {
			list( $member, $at ) = $use;
			list( $open, $paren ) = $this->next_token( $tokens, $at );

			if ( '(' !== $paren ) {
				continue;
			}

			list( $first, $token ) = $this->next_token( $tokens, $open );

			if ( in_array( $member, array( 'query', 'get_var', 'get_row', 'get_col' ), true ) ) {
				$ok = is_array( $token ) && T_VARIABLE === $token[0] && '$wpdb' === $token[1];
				if ( $ok ) {
					list( $j, $arrow )  = $this->next_token( $tokens, $first );
					list( $k, $method ) = $this->next_token( $tokens, $j );
					list( $l, $paren2 ) = $this->next_token( $tokens, $k );
					$ok                 = is_array( $arrow ) && T_OBJECT_OPERATOR === $arrow[0] && is_array( $method ) && 'prepare' === $method[1] && '(' === $paren2;
				}
				if ( ! $ok ) {
					$found[] = "\$wpdb->{$member}() is not given \$wpdb->prepare() directly";
				}
			}

			if ( 'prepare' === $member ) {
				list( $after, $next ) = $this->next_token( $tokens, $first );
				$literal              = is_array( $token ) && T_CONSTANT_ENCAPSED_STRING === $token[0] && ( ',' === $next || ')' === $next );
				if ( ! $literal ) {
					$found[] = 'prepare() first argument is not a single string literal';
				}
			}
		}

		return $found;
	}

	/** The first-argument string literals of every prepare() call in the store. */
	private function store_templates( string $code ): array {
		$tokens    = token_get_all( $code );
		$templates = array();

		foreach ( $this->wpdb_uses( $tokens ) as $use ) {
			if ( 'prepare' !== $use[0] ) {
				continue;
			}
			list( $open )  = $this->next_token( $tokens, $use[1] );
			list( , $str ) = $this->next_token( $tokens, $open );
			if ( is_array( $str ) && T_CONSTANT_ENCAPSED_STRING === $str[0] ) {
				$templates[] = substr( $str[1], 1, -1 );
			}
		}

		return $templates;
	}

	/** Test 4: templates the pin does not list. */
	private function store_statement_violations( string $code ): array {
		return array_values( array_diff( $this->store_templates( $code ), self::STORE_STATEMENTS ) );
	}

	public function test_only_the_store_touches_the_database(): void {
		$holders = array();

		foreach ( $this->layer_files() as $file ) {
			$code = $this->source_without_comments( $file );

			if ( false !== strpos( $code, '$wpdb' ) ) {
				$holders[] = basename( $file );
			}

			if ( $this->is_store( $file ) ) {
				continue;
			}

			$this->assertSame(
				array(),
				$this->outside_store_violations( $code ),
				basename( $file ) . ' touches the database outside src/store.php (R13)'
			);
		}

		$this->assertSame( array( 'store.php' ), $holders, 'exactly one file in the layer holds $wpdb, and it is src/store.php (R13)' );
	}

	public function test_the_store_uses_only_allowlisted_wpdb_members(): void {
		$code = $this->source_without_comments( $this->store_file() );

		$this->assertSame( array(), $this->store_member_violations( $code ), 'src/store.php uses a $wpdb member that is not allowlisted, or $GLOBALS (R13)' );
		$this->assertNotEmpty( $this->wpdb_uses( token_get_all( $code ) ), 'the store does use $wpdb; the scanner would otherwise pass anything' );
	}

	public function test_every_store_statement_is_prepared(): void {
		$code = $this->source_without_comments( $this->store_file() );

		$this->assertSame( array(), $this->store_prepared_violations( $code ), 'every statement in src/store.php is $wpdb->prepare() of one string literal (R13)' );

		foreach ( $this->store_templates( $code ) as $template ) {
			$this->assertStringNotContainsString( '`', $template, 'table names go in as %i, never inline' );
			$this->assertStringNotContainsString( 'vip_sso', $template, 'table names go in as %i, never inline' );
			$this->assertStringNotContainsString( '$', $template );
			$this->assertStringNotContainsString( '{', $template );
		}
	}

	public function test_the_store_statements_are_exactly_these(): void {
		$code      = $this->source_without_comments( $this->store_file() );
		$templates = $this->store_templates( $code );

		$this->assertSame( array(), $this->store_statement_violations( $code ), 'a statement was added or edited; change the pin on purpose (R13)' );

		$listed = array_unique( $templates );
		sort( $listed );
		$pinned = self::STORE_STATEMENTS;
		sort( $pinned );
		$this->assertSame( $pinned, $listed, 'the store prepares exactly the pinned statements, each at least once' );

		foreach ( $templates as $template ) {
			$this->assertDoesNotMatchRegularExpression( '/SELECT\s+\*/i', $template, 'no SELECT *' );
			$this->assertDoesNotMatchRegularExpression( '/\b(UPDATE|REPLACE|TRUNCATE|ALTER)\b/i', $template );
			$this->assertStringNotContainsString( 'ON DUPLICATE KEY', $template );

			if ( 0 === strpos( $template, 'DELETE' ) ) {
				$this->assertStringContainsString( ' WHERE ', $template, 'every DELETE has a WHERE' );
				$this->assertStringContainsString( ' LIMIT ', $template, 'every DELETE has a LIMIT' );
			}
		}
	}

	public function test_status_issues_exactly_one_statement(): void {
		$code = $this->source_without_comments( $this->store_file() );

		preg_match( '/\nfunction status\(.*?\n\}\n/s', $code, $status );
		$body = $status[0] ?? '';

		$this->assertNotSame( '', $body, 'status() is in src/store.php' );
		$this->assertSame( 1, preg_match_all( '/->(?:get_var|get_row|get_results|query)\(/', $body ), 'status() issues one statement (plan 5.1)' );
		$this->assertSame( 0, substr_count( $body, 'table_exists(' ), 'no SHOW TABLES on the healthy path' );
		$this->assertSame( 1, substr_count( $body, 'unavailable_reason(' ), 'a failed statement is named by the failure-path helper only' );
	}

	public function test_the_schema_is_pinned(): void {
		$source = (string) file_get_contents( $this->store_file() );

		foreach ( self::STORE_SCHEMA as $ddl ) {
			$this->assertStringContainsString( $ddl, $source, 'the CREATE TABLE text differs from plan section 4.1 (byte for byte)' );
		}

		$code = $this->source_without_comments( $this->store_file() );
		$this->assertSame( 1, substr_count( $code, 'dbDelta(' ), 'dbDelta() is called exactly once' );

		preg_match( '/\nfunction install\(.*?\n\}\n/s', $code, $install );
		$this->assertSame( 1, substr_count( $install[0] ?? '', 'dbDelta(' ), 'and that call is inside install()' );
	}

	public function test_no_ddl_is_reachable_from_a_request_handler(): void {
		// Calls to the installer are allowed only in the activation hook (vip-sso.php),
		// the WP-CLI command, the cron action's registration (namespace.php) and uninstall.php.
		$allowed = array( 'vip-sso.php', 'uninstall.php', 'class-cli.php', 'namespace.php' );

		foreach ( $this->layer_files() as $file ) {
			$code = $this->source_without_comments( $file );

			if ( $this->is_store( $file ) ) {
				$this->assertDoesNotMatchRegularExpression( '/(?<!function )\b(un)?install\s*\(/', $code, 'the store never calls its own installer' );
				continue;
			}

			if ( 1 === preg_match( '/\bStore\\\\(un)?install\s*\(/', $code ) ) {
				$this->assertContains( basename( $file ), $allowed, basename( $file ) . ' calls Store\install() or Store\uninstall(); DDL must not be reachable from a request handler (R13)' );
			}
		}
	}

	public function test_store_input_is_not_request_input(): void {
		$this->assertDoesNotMatchRegularExpression(
			'/\$_(GET|POST|REQUEST|COOKIE|SERVER|FILES|ENV)\b/',
			$this->source_without_comments( $this->store_file() ),
			'src/store.php reads request input (R13)'
		);
	}

	public function test_store_phpcs_ignores_are_only_direct_query_sniffs(): void {
		$allowed = array( 'WordPress.DB.DirectDatabaseQuery.DirectQuery', 'WordPress.DB.DirectDatabaseQuery.NoCaching', 'WordPress.DB.DirectDatabaseQuery.SchemaChange' );

		foreach ( $this->layer_files() as $file ) {
			$source = (string) file_get_contents( $file );
			$this->assertStringNotContainsString( 'WordPress.DB.PreparedSQL', $source, basename( $file ) . ' ignores a PreparedSQL sniff (R13)' );

			if ( ! $this->is_store( $file ) ) {
				continue;
			}

			$this->assertStringNotContainsString( 'phpcs:disable', $source, 'the store disables PHPCS' );
			$this->assertStringNotContainsString( 'phpcs:ignoreFile', $source, 'the store ignores a whole file' );

			$count = preg_match_all( '#//\s*phpcs:ignore\s+(.*)$#m', $source, $matches );
			$this->assertGreaterThan( 0, $count );

			foreach ( $matches[1] as $ignore ) {
				$parts = explode( ' -- ', $ignore, 2 );
				$this->assertCount( 2, $parts, "a phpcs:ignore without a justification: $ignore" );
				$this->assertGreaterThan( 20, strlen( trim( $parts[1] ) ), "the justification is too short to be one: $ignore" );

				foreach ( array_map( 'trim', explode( ',', $parts[0] ) ) as $sniff ) {
					$this->assertContains( $sniff, $allowed, "the store ignores $sniff; only the direct-query sniffs are allowed (R13)" );
				}
			}
		}
	}

	public function test_the_r13_guards_catch_what_they_are_meant_to(): void {
		// Outside the store: any database access.
		$code = $this->source_without_comments( dirname( __DIR__ ) . '/src/config.php' );
		$this->assertSame( array(), $this->outside_store_violations( $code ), 'config.php is clean, so the probes below prove the detector' );

		foreach ( array( '$wpdb->query( "DELETE" );', 'global $wpdb;', "\$GLOBALS['wpdb']->get_var( 'x' );", 'dbDelta( $sql );', '$x = $wpdb->rows_affected;', 'mysqli_query( $l, "x" );' ) as $smuggled ) {
			$this->assertNotEmpty( $this->outside_store_violations( $code . "\n" . $smuggled ), "caught outside the store: {$smuggled}" );
		}

		// Inside the store: the fence rules.
		$store = $this->source_without_comments( $this->store_file() );
		$this->assertSame( array(), $this->store_member_violations( $store ) );
		$this->assertSame( array(), $this->store_prepared_violations( $store ) );
		$this->assertSame( array(), $this->store_statement_violations( $store ) );

		$smuggled_members = array( '$wpdb->get_results( $wpdb->prepare( \'SELECT 1\' ) );', '$wpdb->insert( "t", array() );', "\$GLOBALS['wpdb']->query( 'x' );" );
		foreach ( $smuggled_members as $smuggled ) {
			$this->assertNotEmpty( $this->store_member_violations( $store . "\n" . $smuggled ), "member caught in the store: {$smuggled}" );
		}

		$smuggled_unprepared = array( '$wpdb->query( "DELETE FROM $t" );', '$wpdb->query( $sql );', '$wpdb->get_var( $x );', '$wpdb->prepare( "SELECT $x" );', "\$wpdb->prepare( 'SELECT ' . \$x );", '$wpdb->prepare( $sql );' );
		foreach ( $smuggled_unprepared as $smuggled ) {
			$this->assertNotEmpty( $this->store_prepared_violations( $store . "\n" . $smuggled ), "unprepared SQL caught in the store: {$smuggled}" );
		}

		$smuggled_statements = array( '$wpdb->query( $wpdb->prepare( \'UPDATE %i SET a = 1 WHERE b = %d\', $t, 1 ) );', '$wpdb->query( $wpdb->prepare( \'DELETE FROM %i\', $t ) );', '$wpdb->get_var( $wpdb->prepare( \'SELECT * FROM %i\', $t ) );' );
		foreach ( $smuggled_statements as $smuggled ) {
			$this->assertNotEmpty( $this->store_statement_violations( $store . "\n" . $smuggled ), "unlisted statement caught in the store: {$smuggled}" );
		}
	}

	// ---- every binding row is written under the account lock ----

	/** The constants that name a binding or approval user meta key, and the literal prefixes behind them. */
	private const BINDING_META_KEYS     = array( 'NAME_ID_META_KEY', 'NAME_ID_KEY_PREFIX', 'NAME_ID_IDP_META_KEY', 'NAME_ID_CERT_META_KEY', 'APPROVAL_META', 'APPROVAL_IDP_META' );
	private const BINDING_META_LITERALS = array( '_vip_saml_name_id', '_vip_saml_nid_', '_vip_saml_bind_next' );

	/**
	 * The functions that may write a binding or approval row, or call one that
	 * does: each runs only while the request holds the account's lock. Every
	 * one must be called only from the closure given to
	 * Identity\with_binding_lock(), or from another function on this list.
	 * Adding a name here is a claim that it is locked-only; the human review
	 * of each release reads the list (plan 0.13.0, "Human review", item 4).
	 */
	private const BINDING_WRITERS = array(
		'record_idp',
		'record_cert',
		'apply_cert_set',
		'apply_refresh',
		'store_binding_rows',
		'write_binding_locked',
		'remove_binding_rows',
		'claim_approval',
		// The row helpers every value-scoped or tracked write goes through, and the reconcile's accept path.
		'add_binding_row',
		'take_back_rows',
		'delete_rows_read',
		'set_row',
		'restore_unbound_row',
		'accept_late_binding',
	);

	/**
	 * The census (src/census.php) reads the user meta table
	 * through Store\role_holders() only: it is in the R13 scan, holds no
	 * `$wpdb`, and the store's statement list is unchanged by it.
	 */
	public function test_the_census_file_is_scanned_and_reaches_the_database_only_through_the_store(): void {
		$file = dirname( __DIR__ ) . '/src/census.php';

		$this->assertContains( $file, $this->layer_files(), 'src/census.php is in the R13 scan' );

		$code = $this->source_without_comments( $file );

		$this->assertStringNotContainsString( '$wpdb', $code );
		$this->assertSame( array(), $this->outside_store_violations( $code ) );
		$this->assertStringContainsString( 'role_holders(', $code, 'the one read of the user meta table it makes' );
	}

	/**
	 * Core functions that change a user meta row named by its meta ID. The
	 * call carries no key, so every call counts as a binding write and must be
	 * under the lock (Identity\take_back_rows() deletes the
	 * rows a late request added by meta ID).
	 */
	private const META_ID_WRITERS = array( 'delete_metadata_by_mid', 'update_metadata_by_mid' );

	/** Every shipped PHP file the writer pin reads: src/, and the uninstaller, the platform class and the plugin file. */
	private function binding_writer_files(): array {
		$root  = dirname( __DIR__ );
		$files = array();

		foreach ( array_merge( (array) glob( $root . '/src/*.php' ), (array) glob( $root . '/platform/*.php' ), array( $root . '/uninstall.php', $root . '/vip-sso.php' ) ) as $file ) {
			$files[ substr( (string) $file, strlen( $root ) + 1 ) ] = (string) $file;
		}

		return $files;
	}

	/** The last segment of a name token (`\WPVIP\SSO\Identity\record_idp` is `record_idp`), or '' for any other token. */
	private function name_of( $token ): string {
		if ( ! is_array( $token ) || ! in_array( $token[0], array( T_STRING, T_NAME_QUALIFIED, T_NAME_FULLY_QUALIFIED ), true ) ) {
			return '';
		}

		$parts = explode( '\\', $token[1] );

		return (string) end( $parts );
	}

	/**
	 * Where a file writes a binding or approval row, or calls a locked-only
	 * function, outside the lock: neither inside a function on
	 * BINDING_WRITERS nor inside the argument list of a with_binding_lock()
	 * call. A token match, not a proof: a call through a variable or a string
	 * callable is not seen (red team 0.11.0 F-06 says the same of the R13
	 * pins). It exists so that an eighth writer cannot appear unnoticed.
	 *
	 * @return string[] One line per violation.
	 */
	private function binding_writer_violations( string $code, string $label ): array {
		$tokens = array();

		foreach ( token_get_all( $code ) as $token ) {
			if ( is_array( $token ) && in_array( $token[0], array( T_WHITESPACE, T_COMMENT, T_DOC_COMMENT ), true ) ) {
				continue;
			}

			$tokens[] = $token;
		}

		$found     = array();
		$function  = '';      // The named function or method the walk is inside.
		$body_at   = null;    // The brace depth at which that function's body closes.
		$pending   = '';      // A function name seen, whose body has not opened yet.
		$braces    = 0;
		$parens    = 0;
		$locks     = array(); // Paren depths at which a with_binding_lock() argument list closes.
		$count     = count( $tokens );
		// Core's generic forms too: add_metadata( 'user', $id, <key>, ... ) writes the same row.
		$meta_call = array( 'add_user_meta', 'update_user_meta', 'delete_user_meta', 'add_metadata', 'update_metadata', 'delete_metadata' );

		for ( $i = 0; $i < $count; $i++ ) {
			$token = $tokens[ $i ];
			$text  = is_array( $token ) ? $token[1] : $token;
			$prev  = $i > 0 ? $tokens[ $i - 1 ] : null;
			$next  = $tokens[ $i + 1 ] ?? null;

			if ( is_array( $token ) && T_FUNCTION === $token[0] && '' !== $this->name_of( $next ) ) {
				$pending = $this->name_of( $next );
				continue;
			}

			if ( '{' === $text || ( is_array( $token ) && in_array( $token[0], array( T_CURLY_OPEN, T_DOLLAR_OPEN_CURLY_BRACES ), true ) ) ) {
				if ( '' !== $pending && null === $body_at ) {
					$function = $pending;
					$body_at  = $braces;
				}

				$pending = '';
				++$braces;
				continue;
			}

			if ( '}' === $text ) {
				--$braces;

				if ( null !== $body_at && $braces === $body_at ) {
					$function = '';
					$body_at  = null;
				}

				continue;
			}

			if ( ';' === $text && 0 === $parens ) {
				$pending = ''; // An abstract or interface method: no body.
			}

			if ( '(' === $text ) {
				++$parens;
				continue;
			}

			if ( ')' === $text ) {
				--$parens;

				if ( $locks && end( $locks ) === $parens ) {
					array_pop( $locks );
				}

				continue;
			}

			$name = $this->name_of( $token );

			if ( '' === $name || '(' !== $next ) {
				continue;
			}

			// A declaration, a method call or a static call is not a call of the plugin's function.
			if ( is_array( $prev ) && in_array( $prev[0], array( T_FUNCTION, T_OBJECT_OPERATOR, T_NULLSAFE_OBJECT_OPERATOR, T_DOUBLE_COLON, T_NEW ), true ) ) {
				continue;
			}

			$locked = (bool) $locks || in_array( $function, self::BINDING_WRITERS, true );

			if ( 'with_binding_lock' === $name ) {
				$locks[] = $parens;
				continue;
			}

			if ( in_array( $name, self::BINDING_WRITERS, true ) ) {
				if ( ! $locked ) {
					$found[] = sprintf( '%s: %s() calls %s() outside the account lock', $label, '' === $function ? '(file scope)' : $function, $name );
				}

				continue;
			}

			if ( in_array( $name, self::META_ID_WRITERS, true ) ) {
				if ( ! $locked ) {
					$found[] = sprintf( '%s: %s() calls %s() outside the account lock', $label, '' === $function ? '(file scope)' : $function, $name );
				}

				continue;
			}

			if ( ! in_array( $name, $meta_call, true ) ) {
				continue;
			}

			// The call's arguments: does one name a binding or approval key?
			$depth   = 0;
			$binding = false;

			for ( $j = $i + 1; $j < $count; $j++ ) {
				$arg  = $tokens[ $j ];
				$text = is_array( $arg ) ? $arg[1] : $arg;

				if ( '(' === $text ) {
					++$depth;
				} elseif ( ')' === $text ) {
					if ( 0 === --$depth ) {
						break;
					}
				} elseif ( in_array( $this->name_of( $arg ), self::BINDING_META_KEYS, true ) ) {
					$binding = true;
				} elseif ( is_array( $arg ) && in_array( $arg[0], array( T_CONSTANT_ENCAPSED_STRING, T_ENCAPSED_AND_WHITESPACE ), true ) ) {
					foreach ( self::BINDING_META_LITERALS as $literal ) {
						if ( false !== strpos( $arg[1], $literal ) ) {
							$binding = true;
						}
					}
				}
			}

			if ( $binding && ! $locked ) {
				$found[] = sprintf( '%s: %s() calls %s() on a binding or approval key outside the account lock', $label, '' === $function ? '(file scope)' : $function, $name );
			}
		}

		return $found;
	}

	public function test_every_binding_and_approval_row_is_written_under_the_account_lock(): void {
		$found = array();

		foreach ( $this->binding_writer_files() as $label => $file ) {
			$found = array_merge( $found, $this->binding_writer_violations( (string) file_get_contents( $file ), $label ) );
		}

		$this->assertSame( array(), $found, 'a binding or approval row is written, or a locked-only function is called, outside Identity\\with_binding_lock()' );
	}

	/** Review 0.13.0 Q4: the pin reads every shipped PHP file, not only src/. */
	public function test_the_binding_writer_pin_reads_the_uninstaller_the_platform_class_and_the_plugin_file(): void {
		$files = $this->binding_writer_files();

		foreach ( array( 'uninstall.php', 'vip-sso.php', 'platform/class-vip-sso-integration.php', 'src/identity.php', 'src/class-cli.php', 'src/census.php' ) as $expected ) {
			$this->assertArrayHasKey( $expected, $files, "$expected is scanned by the binding writer pin" );
			$this->assertFileExists( $files[ $expected ] );
		}

		foreach ( (array) glob( dirname( __DIR__ ) . '/platform/*.php' ) as $file ) {
			$this->assertContains( (string) $file, $files, 'every file under platform/ is scanned' );
		}

		// The same planted writes are caught under each new label, so a write in one of those files cannot hide.
		foreach ( array( 'uninstall.php', 'vip-sso.php', 'platform/class-vip-sso-integration.php' ) as $label ) {
			$code = (string) file_get_contents( $files[ $label ] );

			$this->assertSame( array(), $this->binding_writer_violations( $code, $label ), "$label writes no binding or approval row" );
			$this->assertNotEmpty( $this->binding_writer_violations( $code . "\n" . 'delete_user_meta( 1, "_vip_saml_name_id_hash" );', $label ), "an unlocked delete in $label is caught" );
			$this->assertNotEmpty( $this->binding_writer_violations( $code . "\n" . 'function planted_cleanup( $id ) { delete_user_meta( $id, \\WPVIP\\SSO\\Identity\\APPROVAL_META ); }', $label ), "an unlocked approval delete in $label is caught" );
		}
	}

	public function test_every_function_on_the_binding_writer_list_exists(): void {
		foreach ( self::BINDING_WRITERS as $name ) {
			$this->assertTrue( function_exists( 'WPVIP\\SSO\\Identity\\' . $name ), "$name is on the locked-only list and must exist; remove a name with its function" );
		}
	}

	public function test_the_binding_writer_pin_catches_what_it_is_meant_to(): void {
		$file  = dirname( __DIR__ ) . '/src/identity.php';
		$code  = (string) file_get_contents( $file );
		$label = 'src/identity.php';

		$this->assertSame( array(), $this->binding_writer_violations( $code, $label ), 'identity.php is clean, so the probes below prove the detector' );

		$planted = array(
			'an unlocked write through the constant'       => 'function planted( $id ) { update_user_meta( $id, NAME_ID_CERT_META_KEY, "x" ); }',
			'an unlocked add'                              => 'function planted( $id ) { add_user_meta( $id, NAME_ID_META_KEY, "x", true ); }',
			'an unlocked delete'                           => 'function planted( $id ) { delete_user_meta( $id, APPROVAL_META ); }',
			'an index key built from the prefix'           => 'function planted( $id, $hash ) { update_user_meta( $id, NAME_ID_KEY_PREFIX . $hash, "1" ); }',
			'a fully qualified call and constant'          => 'function planted( $id ) { \\update_user_meta( $id, \\WPVIP\\SSO\\Security\\NAME_ID_IDP_META_KEY, "x" ); }',
			'the key as a literal'                         => 'function planted( $id ) { update_user_meta( $id, "_vip_saml_name_id_hash", "x" ); }',
			'the index key as a literal'                   => 'function planted( $id, $hash ) { add_user_meta( $id, "_vip_saml_nid_" . $hash, "1", true ); }',
			'a write in a closure that is not the lock\'s' => 'function planted( $id ) { $run = static function () use ( $id ) { delete_user_meta( $id, APPROVAL_IDP_META ); }; $run(); }',
			'a write after the locked closure has closed'  => 'function planted( $id ) { with_binding_lock( $id, static function () { return true; } ); update_user_meta( $id, APPROVAL_META, 1 ); }',
			'a locked-only function called unlocked'       => 'function planted( $id ) { record_cert( $id, "x" ); }',
			'another locked-only function called unlocked' => 'function planted( $id ) { return \\WPVIP\\SSO\\Identity\\write_binding_locked( $id, "h", "operator", false, "", "" ); }',
			'a write at file scope'                        => 'update_user_meta( 1, NAME_ID_META_KEY, "x" );',
			'a delete by meta ID outside the lock'         => 'function planted( $mid ) { delete_metadata_by_mid( "user", $mid ); }',
			'an unlocked add_metadata on a binding key'    => 'function planted( $id ) { add_metadata( "user", $id, NAME_ID_META_KEY, "x", true ); }',
			'an unlocked update_metadata on a literal key' => 'function planted( $id ) { update_metadata( "user", $id, "_vip_saml_bind_next", 1 ); }',
			'an unlocked delete_metadata for every user'   => 'function planted() { delete_metadata( "user", 0, NAME_ID_CERT_META_KEY, "", true ); }',
			'a subject-hash index row written unlocked'    => 'function planted( $id, $v ) { update_user_meta( $id, NAME_ID_KEY_PREFIX . \\WPVIP\\SSO\\Security\\subject_hash( "a", $v ), "1" ); }',
			'a subject-hash binding row written unlocked'  => 'function planted( $id, $v ) { add_user_meta( $id, NAME_ID_META_KEY, \\WPVIP\\SSO\\Security\\subject_hash( "a", $v ), true ); }',
			'a tracked add called unlocked'                => 'function planted( $id ) { add_binding_row( $id, "any", "x", true ); }',
			'a value-scoped delete called unlocked'        => 'function planted( $id ) { delete_rows_read( $id, "any" ); }',
			'a take-back called unlocked'                  => 'function planted( $id ) { take_back_rows( $id, array(), array() ); }',
		);

		foreach ( $planted as $what => $smuggled ) {
			$this->assertNotEmpty( $this->binding_writer_violations( $code . "\n" . $smuggled, $label ), "caught: {$what}" );
		}

		$allowed = array(
			'a write inside the locked closure'              => 'function planted( $id ) { with_binding_lock( $id, static function () use ( $id ) { update_user_meta( $id, APPROVAL_META, 1 ); return true; } ); }',
			'a locked-only function inside the locked closure' => 'function planted( $id ) { return with_binding_lock( $id, static function () use ( $id ) { return record_cert( $id, "x" ); } ); }',
			'a write to another key'                         => 'function planted( $id ) { update_user_meta( $id, "first_name", "x" ); }',
			'a read of a binding key'                        => 'function planted( $id ) { return get_user_meta( $id, NAME_ID_META_KEY, true ); }',
			'delete_metadata on another key'                 => 'function planted( $id ) { delete_metadata( "user", $id, "first_name" ); }',
			'a delete by meta ID inside the locked closure'  => 'function planted( $id, $mid ) { with_binding_lock( $id, static function () use ( $mid ) { return delete_metadata_by_mid( "user", $mid ); } ); }',
		);

		foreach ( $allowed as $what => $fine ) {
			$this->assertSame( array(), $this->binding_writer_violations( $code . "\n" . $fine, $label ), "not flagged: {$what}" );
		}
	}

	/**
	 * Reading a binding subject from the assertion writes
	 * nothing. The subject only decides which hash the existing, locked
	 * writers (write_binding(), the approval claim, the CLI) are handed, so
	 * every binding write keeps its per-account lock.
	 */
	public function test_the_subject_read_functions_write_nothing(): void {
		$writes = '/\b(add|update|delete)_(user_)?meta(data)?(_by_mid)?\s*\(|\$wpdb|\b(set_row|add_binding_row|delete_rows_read|take_back_rows|write_binding(_locked)?|claim_name_id|lock_account|update_option|add_option|set_transient)\s*\(/';

		foreach ( [
			'WPVIP\\SSO\\Identity\\asserted_subject',
			'WPVIP\\SSO\\Identity\\subject_from_attributes',
			'WPVIP\\SSO\\Identity\\subject_attribute_names',
			'WPVIP\\SSO\\Identity\\canonical_subject_value',
			'WPVIP\\SSO\\Security\\subject_hash',
		] as $name ) {
			$this->assertTrue( function_exists( $name ), "$name exists" );

			$function = new ReflectionFunction( $name );
			$lines    = array_slice( (array) file( (string) $function->getFileName() ), $function->getStartLine() - 1, $function->getEndLine() - $function->getStartLine() + 1 );
			$code     = '';

			foreach ( token_get_all( '<?php ' . implode( '', $lines ) ) as $token ) {
				if ( is_array( $token ) && in_array( $token[0], [ T_COMMENT, T_DOC_COMMENT ], true ) ) {
					continue;
				}
				$code .= is_array( $token ) ? $token[1] : $token;
			}

			$this->assertSame( 0, preg_match( $writes, $code ), "$name is read-only" );
		}
	}

	public function test_no_include_or_require_path_comes_from_request_input(): void {
		$pattern = '/\b(include|require)(_once)?\b[^;]*\$_(GET|POST|REQUEST|COOKIE|SERVER|FILES)\b/';

		foreach ( $this->layer_files() as $file ) {
			$this->assertSame(
				0,
				preg_match( $pattern, $this->source_without_comments( $file ) ),
				basename( $file ) . ' builds an include path from request input (R14)'
			);
		}
	}

	public function test_exactly_two_read_only_abilities_are_registered(): void {
		$code = $this->source_without_comments( dirname( __DIR__ ) . '/src/abilities.php' );

		$this->assertSame(
			2,
			substr_count( $code, 'wp_register_ability(' ),
			'an ability was added or removed; every new one is a new authz surface to review (R15)'
		);

		preg_match_all( "/wp_register_ability\\(\\s*'([^']+)'/", $code, $names );
		$this->assertSame( [ 'vip-sso/status', 'vip-sso/preflight' ], $names[1], 'the two abilities are status and preflight' );

		// Each registration, from its name to the end of its argument array.
		$blocks = preg_split( '/(?=wp_register_ability\()/', $code );
		array_shift( $blocks );
		$this->assertCount( 2, $blocks );

		foreach ( $blocks as $block ) {
			$name = $names[1][ array_search( $block, $blocks, true ) ];

			// Both use the one shared gate, never an inline or open callback.
			$this->assertMatchesRegularExpression(
				"/'permission_callback'\\s*=>\\s*__NAMESPACE__ \\. '\\\\\\\\can_read_sso_diagnostics',/",
				$block,
				"$name uses the shared permission gate (R15)"
			);
			$this->assertDoesNotMatchRegularExpression( '/__return_true/', $block, "$name is not open" );
			$this->assertMatchesRegularExpression( "/'show_in_rest'\\s*=>\\s*true/", $block, "$name is exposed over REST" );

			// Label of each ability: no mutating verb in it or in the id.
			preg_match( "/'label'\\s*=>\\s*__\\(\\s*'([^']+)'/", $block, $label );
			$this->assertNotEmpty( $label[1] ?? '', "$name has a label" );
			foreach ( [ 'set', 'update', 'delete', 'enable', 'disable', 'force', 'sync', 'write', 'create', 'remove', 'rotate' ] as $verb ) {
				$this->assertDoesNotMatchRegularExpression( '/\\b' . $verb . '/i', $name, "a mutating verb in the id $name (R15)" );
				$this->assertDoesNotMatchRegularExpression( '/\\b' . $verb . '/i', $label[1] ?? '', "a mutating verb in the label of $name (R15)" );
			}
		}

		// The preflight ability declares itself read-only to core, which then
		// serves its run endpoint over GET only.
		$this->assertMatchesRegularExpression(
			"/'readonly'\\s*=>\\s*true,\\s*'destructive'\\s*=>\\s*false,/",
			$blocks[1],
			'vip-sso/preflight is annotated read-only and non-destructive'
		);

		// The shared gate is a capability check on a manage_* capability
		// (site or network, per install mode), not open.
		preg_match( '/function can_read_sso_diagnostics\\(\\) \\{(.*?)\\n\\}/s', $code, $gate );
		$gate = $gate[1] ?? '';
		$this->assertMatchesRegularExpression( '/current_user_can\\(/', $gate, 'the gate is a capability check' );
		$this->assertStringContainsString( 'manage_network_options', $gate, 'network-mode installs gate on network admin' );
		$this->assertStringContainsString( 'manage_options', $gate, 'single-site installs gate on site admin' );
	}

	/**
	 * Code (comments dropped) of a file's first $lines lines, so a guard named
	 * only in the docblock does not count.
	 */
	private function code_in_first_lines( string $file, int $lines ): string {
		$code = '';
		$line = 1;
		foreach ( token_get_all( (string) file_get_contents( $file ) ) as $token ) {
			$text = is_array( $token ) ? $token[1] : $token;
			if ( $line > $lines ) {
				break;
			}
			$line += substr_count( $text, "\n" );
			if ( is_array( $token ) && in_array( $token[0], [ T_COMMENT, T_DOC_COMMENT ], true ) ) {
				continue;
			}
			$code .= $text;
		}
		return $code;
	}

	/**
	 * I-12: a test fixture is inert unless it runs in its own stack. The e2e
	 * mu-plugin fixtures (which set auth cookies, write files, flip security
	 * switches) return early unless VIP_SSO_E2E is true, which tests/e2e/run.sh
	 * defines; the load-harness seed scripts do the same on VIP_SSO_LOAD, which
	 * tests/load/stack/wp/wp-config.php defines (the standalone Dashboard mock
	 * reads it from its container environment). A new fixture without the
	 * guard fails here, by name.
	 */
	public function test_test_fixtures_are_guarded_to_their_own_stack(): void {
		$root     = dirname( __DIR__ );
		$fixtures = array_merge(
			glob( $root . '/tests/e2e/fixtures/client-mu-*.php' ),
			glob( $root . '/tests/load/seed/*.php' )
		);

		$this->assertGreaterThanOrEqual( 6, count( $fixtures ), 'the fixture directories moved; update this test so the guard check still finds them' );

		$unguarded = [];

		foreach ( $fixtures as $file ) {
			if ( ! preg_match( '/if\s*\(.*?\b(?:VIP_SSO_E2E|VIP_SSO_LOAD)\b.*?\)\s*\{\s*(?:return|exit|die)\b/s', $this->code_in_first_lines( $file, 40 ) ) ) {
				$unguarded[] = str_replace( $root . '/', '', $file );
			}
		}

		$this->assertSame(
			[],
			$unguarded,
			'these fixtures act on any request: return early unless VIP_SSO_E2E (e2e fixtures) or VIP_SSO_LOAD (load seed scripts) is true, within the first 40 lines (I-12)'
		);
	}

	/**
	 * The wordpress.org slug `vip-sso` is unclaimed. Without this header, anyone
	 * who publishes a plugin under it there would be offered to every install as
	 * an "update" that replaces this auth layer (the MiniOrange lesson: the slug
	 * is the identity scanners and updaters trust).
	 */
	public function test_wordpress_org_updates_are_opted_out(): void {
		$this->assertMatchesRegularExpression( '/^ \* Update URI: false$/m', file_get_contents( dirname( __DIR__ ) . '/vip-sso.php' ) );
	}

	/**
	 * The token-based VIP Dashboard organization sync is gone
	 * and must stay gone. No file in the loaded layer names the VIP Public API
	 * or declares or uses a Dashboard namespace, src/dashboard.php does not
	 * exist, and nothing in the layer can send an HTTP request, so no code path
	 * could carry an Organization Admin token anywhere. The one place the old
	 * names still appear is the warning that tells an operator to delete them
	 * (src/preflight.php) and the cleanup that deletes the stored data
	 * (src/legacy-cleanup.php).
	 */
	public function test_the_vip_dashboard_sync_is_gone_and_stays_gone(): void {
		$root = dirname( __DIR__ );

		$this->assertFileDoesNotExist( $root . '/src/dashboard.php' );

		$files = array_merge( $this->layer_files(), glob( $root . '/src/*/*.php' ) ?: [] );
		$this->assertGreaterThan( 20, count( $files ), 'the scan found the layer' );

		foreach ( $files as $file ) {
			$name = str_replace( $root . '/', '', $file );
			$text = (string) file_get_contents( $file );
			$code = $this->source_without_comments( $file );

			$this->assertStringNotContainsString( 'api.wpvip.com', $text, "$name names the VIP Public API" );
			$this->assertDoesNotMatchRegularExpression( '/^\s*namespace\s+(?:[\w]+\\\\)*Dashboard\b/mi', $code, "$name declares a Dashboard namespace" );
			$this->assertDoesNotMatchRegularExpression( '/\\\\SSO\\\\Dashboard\\\\/i', $code, "$name uses a Dashboard namespace" );
			$this->assertDoesNotMatchRegularExpression( '/\b(?:wp_remote_\w+|wp_safe_remote_\w+|curl_init|fsockopen|stream_socket_client)\s*\(/', $code, "$name can send a request" );
			$this->assertStringNotContainsString( "'src/dashboard.php'", $code );
		}

		$this->assertStringNotContainsString( 'dashboard.php', (string) file_get_contents( $root . '/vip-sso.php' ), 'nothing requires the removed file' );
	}

	/** The cron event is only ever unscheduled, never booked. */
	public function test_nothing_schedules_the_removed_sync_event(): void {
		foreach ( $this->layer_files() as $file ) {
			$code = $this->source_without_comments( $file );

			$this->assertDoesNotMatchRegularExpression(
				'/wp_schedule_(?:single_)?event\s*\([^;]*(?:dashboard_sync|CRON_HOOK)/s',
				$code,
				basename( $file ) . ' books the removed sync event'
			);
		}
	}

	/** the NameID index migration is gone; only uninstall.php still names its cron hook, to clear a leftover event. */
	public function test_nothing_in_src_schedules_or_registers_the_removed_name_id_index_event(): void {
		foreach ( $this->layer_files() as $file ) {
			if ( 'uninstall.php' === basename( $file ) ) {
				continue;
			}

			$code = $this->source_without_comments( $file );

			$this->assertStringNotContainsString( 'vip_sso_index_name_ids', $code, basename( $file ) . ' names the removed cron hook' );
			$this->assertDoesNotMatchRegularExpression( '/NAME_ID_INDEX_|name_id_index|migrate_name_id|find_user_by_name_id_value/', $code, basename( $file ) . ' still has the NameID index migration' );
		}

		$uninstall = (string) file_get_contents( dirname( __DIR__ ) . '/uninstall.php' );
		$this->assertStringContainsString( "'vip_sso_index_name_ids'", $uninstall, 'uninstall still clears a leftover event' );
	}

	// ---- R13 for the managed SP encryption keypair ----

	/** The options API functions that read or write a stored option. */
	private const OPTION_FUNCTIONS = '/\b(get_option|add_option|update_option|delete_option|get_site_option|add_site_option|update_site_option|delete_site_option|get_network_option|add_network_option|update_network_option|delete_network_option)\s*\(/';

	/** The row is named in the store and nowhere else; everyone else goes through Store\sp_keypair_*(). */
	public function test_the_sp_keypair_option_is_named_only_in_the_store(): void {
		$store = $this->source_without_comments( dirname( __DIR__ ) . '/src/store.php' );

		$this->assertSame( 1, substr_count( $store, "'vip_sso_sp_keypair'" ), 'one definition' );
		$this->assertSame( 1, substr_count( $store, "'vip_sso_sp_signing_keypair'" ), 'one definition of the signing keypair option' );

		foreach ( $this->layer_files() as $file ) {
			$code = $this->source_without_comments( $file );

			if ( 'store.php' !== basename( $file ) ) {
				$this->assertStringNotContainsString( 'vip_sso_sp_keypair', $code, basename( $file ) . ' names the keypair option' );
				$this->assertStringNotContainsString( 'vip_sso_sp_signing_keypair', $code, basename( $file ) . ' names the signing keypair option' );
				$this->assertStringNotContainsString( 'SP_KEYPAIR_OPTION', $code, basename( $file ) . ' reads the option constant' );
				$this->assertStringNotContainsString( 'SP_SIGNING_KEYPAIR_OPTION', $code, basename( $file ) . ' reads the signing option constant' );
			}
		}
	}

	/** Exactly these store functions touch the row, with exactly these option calls, and none issues a statement. */
	public function test_the_store_keypair_functions_are_exactly_these(): void {
		$code = $this->source_without_comments( dirname( __DIR__ ) . '/src/store.php' );

		preg_match_all( '/function (sp_keypair_[a-z_]+)\(/', $code, $names );
		$this->assertSame(
			// The three generation-marker functions (red team 0.15.0 V-05) touch transients only, never an option.
			[ 'sp_keypair_is_network', 'sp_keypair_read', 'sp_keypair_add', 'sp_keypair_replace', 'sp_keypair_delete', 'sp_keypair_generation_marker', 'sp_keypair_set_generation_marker', 'sp_keypair_clear_generation_marker', 'sp_keypair_delete_everywhere' ],
			$names[1]
		);

		preg_match( '/function sp_keypair_is_network.*\z/s', $code, $block );

		$this->assertDoesNotMatchRegularExpression( '/\$wpdb|dbDelta|->query\(|->get_(var|row|col|results)\(/', $block[0], 'the keypair functions issue no statement' );

		preg_match_all( self::OPTION_FUNCTIONS, $block[0], $calls );
		$counts = array_count_values( $calls[1] );
		ksort( $counts );

		$this->assertSame(
			[
				'add_option'         => 1,
				'add_site_option'    => 1,
				'delete_option'      => 2,
				'delete_site_option' => 2,
				'get_option'         => 2,
				'get_site_option'    => 2,
				'update_option'      => 1,
				'update_site_option' => 1,
			],
			$counts
		);

		// Added without autoload (a site option has none), and updated without it too.
		// The option is the one sp_key_option() names for the keypair's purpose.
		$this->assertStringContainsString( "add_option( sp_key_option( \$purpose ), \$record, '', false )", $block[0] );
		$this->assertStringContainsString( 'update_option( $option, $record, false )', $block[0] );
		$this->assertStringContainsString( '$option = sp_key_option( $purpose );', $block[0] );
	}

	/** The keypair module holds no storage, no statement, and nothing that could sign. */
	public function test_the_sp_key_module_stores_nothing_and_signs_nothing(): void {
		$code = $this->source_without_comments( dirname( __DIR__ ) . '/src/sp-key.php' );

		$this->assertDoesNotMatchRegularExpression( self::OPTION_FUNCTIONS, $code, 'storage goes through the store' );
		$this->assertDoesNotMatchRegularExpression( '/\$wpdb|dbDelta|set_transient|set_site_transient|wp_cache_set/', $code );
		$this->assertDoesNotMatchRegularExpression( '/openssl_sign|openssl_private_encrypt|addSign|signData|signMetadata\(|buildMessageSignature|XMLSecurityDSig|->sign\(/', $code, 'the key decrypts and never signs' );

		// It puts the private key into the settings and never a certificate beside it.
		$this->assertDoesNotMatchRegularExpression( "/\\['sp'\\]\\['x509cert'\\]\\s*=[^=]/", $code );
		$this->assertDoesNotMatchRegularExpression( "/'x509cert'\\s*=>/", $code );
		$this->assertSame( 1, preg_match_all( "/\\['privateKey'\\]\\s*=\\s*\\\$pem/", $code ), 'one place sets the private key' );
	}

	/** The managed key reaches the settings from one place: the end of finalize(), after the operator's filter. */
	public function test_the_managed_key_is_applied_in_one_place(): void {
		$calls = 0;

		foreach ( $this->layer_files() as $file ) {
			$calls += substr_count( $this->source_without_comments( $file ), 'SpKey\\apply_to_config(' );
		}

		$this->assertSame( 1, $calls );

		$config = $this->source_without_comments( dirname( __DIR__ ) . '/src/config.php' );

		$this->assertLessThan(
			strpos( $config, 'SpKey\\apply_to_config(' ),
			strpos( $config, "apply_filters( 'vip_simple_saml_settings', \$hardened )" ),
			'after vip_simple_saml_settings, so an operator keypair wins'
		);
	}

	/** Only the CLI writes a rotated or deleted keypair; the one request path that writes is the first metadata request. */
	public function test_only_metadata_and_the_cli_write_the_keypair(): void {
		$writers = [];

		foreach ( $this->layer_files() as $file ) {
			$code = $this->source_without_comments( $file );

			if ( 'store.php' === basename( $file ) ) {
				continue;
			}

			foreach ( [ 'sp_keypair_add', 'sp_keypair_replace', 'sp_keypair_delete', 'SpKey\\rotate', 'SpKey\\delete_keypair', 'SpKey\\ensure' ] as $function ) {
				if ( preg_match( '/\b' . preg_quote( $function, '/' ) . '\(/', $code ) ) {
					$writers[ basename( $file ) ][] = $function;
				}
			}
		}

		ksort( $writers );

		$this->assertSame(
			[
				'class-cli.php' => [ 'SpKey\\rotate', 'SpKey\\delete_keypair' ],
				'sp-key.php'    => [ 'sp_keypair_add', 'sp_keypair_replace', 'sp_keypair_delete' ],
			],
			$writers
		);

		$this->assertArrayNotHasKey( 'config.php', $writers );
		$this->assertArrayNotHasKey( 'abilities.php', $writers );
		$this->assertArrayNotHasKey( 'preflight.php', $writers, 'preflight and the status commands never write' );
	}
}
