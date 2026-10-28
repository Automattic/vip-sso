<?php
/**
 * Test stand-in for `$wpdb`, as far as the CALLERS of the replay table need
 * it (PA-vip-sso-126). It is not the store's own shim: src/store.php and its
 * tests (PA-vip-sso-124) have theirs. This one speaks only the contract the
 * callers see (docs: plan section 5.1) through the `$wpdb` members the R13
 * fence allows (`prepare`, `query`, `get_var`, `get_row`, `esc_like`,
 * `get_charset_collate`, `base_prefix`), so Security\claim_replay(), the
 * sign-in answer, the forwarder and the preflight check run against the real
 * Store functions with a real "first INSERT wins" table behind them.
 *
 * The statements are recognized by shape, not by exact text:
 *
 * - `INSERT IGNORE INTO <table> ... VALUES ( UNHEX('<64 hex>'), <int>, <int> )`:
 *   1 for a new key, 0 for a duplicate. Rows are kept per table as
 *   hex key => [ kind or user_id, expires_at or created_at ].
 * - `DELETE FROM <table> WHERE expires_at < N ... LIMIT M`: removes up to M
 *   expired rows and returns the count.
 * - `SHOW TABLES LIKE ...` (get_var): the table name, or null while the tables
 *   are "missing".
 * - A key lookup (get_var, any statement carrying UNHEX('<hex>') that is not
 *   an INSERT or DELETE): `EXISTS`-style statements answer '1' or '0', others
 *   '1' or null.
 * - The status statement (get_row): `$status_row`, as set by the test.
 *
 * Fault injection, all through `$mode`: 'ok'; 'table_missing' (every query
 * false, SHOW TABLES empty); 'query_failed' (every query false, SHOW TABLES
 * finds the table); 'non_int' (INSERT answers `true`); 'odd_count' (INSERT
 * answers 2). `$before_insert` runs right before an INSERT is applied, for
 * interleaving tests. Test-only, never shipped.
 */

class VIP_SSO_Test_Replay_Wpdb {

	/** @var string Matches wp-config's default; the table names are base_prefix . 'vip_sso_replay'. */
	public $base_prefix = 'wp_';

	/** @var string 'ok', 'table_missing', 'query_failed', 'non_int' or 'odd_count'. */
	public $mode = 'ok';

	/** @var array<string,array<string,array>> table => hex key => [ column 2, column 3 ]. */
	public $rows = array();

	/** @var string[] Every prepared statement the store ran, in order. */
	public $queries = array();

	/** @var callable|null Called as ( string $table, string $hex ) before an INSERT is applied. */
	public $before_insert = null;

	/** @var mixed What get_row() answers for the status statement. */
	public $status_row = array( null, 1 );

	/** @var int Rows the purge removed, in total. */
	public $purged = 0;

	/** @var int Last affected-row count, as wpdb sets it. */
	public $rows_affected = 0;

	public function reset() {
		$this->mode          = 'ok';
		$this->rows          = array();
		$this->queries       = array();
		$this->before_insert = null;
		$this->status_row    = array( null, 1 );
		$this->purged        = 0;
		$this->rows_affected = 0;
	}

	public function esc_like( $text ) {
		return addcslashes( (string) $text, '_%\\' );
	}

	public function get_charset_collate() {
		return 'DEFAULT CHARACTER SET utf8mb4';
	}

	/** wpdb::prepare() for the placeholders the store uses: %i, %s, %d. */
	public function prepare( $query, ...$args ) {
		if ( 1 === count( $args ) && is_array( $args[0] ) ) {
			$args = $args[0];
		}

		$index = 0;

		return preg_replace_callback(
			'/%[isd]/',
			static function ( $m ) use ( &$args, &$index ) {
				$value = $args[ $index++ ] ?? '';
				switch ( $m[0] ) {
					case '%i':
						return '`' . str_replace( '`', '``', (string) $value ) . '`';
					case '%d':
						return (string) (int) $value;
					default:
						return "'" . addslashes( (string) $value ) . "'";
				}
			},
			(string) $query
		);
	}

	public function query( $sql ) {
		$this->queries[] = $sql;

		if ( in_array( $this->mode, array( 'table_missing', 'query_failed' ), true ) ) {
			return false;
		}

		if ( 1 === preg_match( '/\AINSERT\s+IGNORE\s+INTO\s+`([^`]+)`/i', $sql, $t ) ) {
			return $this->insert_ignore( $t[1], $sql );
		}

		if ( 1 === preg_match( '/\ADELETE\s+FROM\s+`([^`]+)`\s+WHERE\s+expires_at\s*<\s*(\d+).*?LIMIT\s+(\d+)/is', $sql, $m ) ) {
			return $this->purge( $m[1], (int) $m[2], (int) $m[3] );
		}

		return 0;
	}

	public function get_var( $sql ) {
		$this->queries[] = $sql;

		if ( 1 === preg_match( '/\ASHOW\s+TABLES/i', $sql ) ) {
			return 'table_missing' === $this->mode ? null : 'vip_sso_table';
		}

		if ( in_array( $this->mode, array( 'table_missing', 'query_failed' ), true ) ) {
			return null;
		}

		if ( 1 === preg_match( '/`([^`]+)`/', $sql, $t ) && 1 === preg_match( "/UNHEX\('([0-9a-f]{64})'\)/", $sql, $k ) ) {
			$found = isset( $this->rows[ $t[1] ][ $k[1] ] );

			return false !== stripos( $sql, 'EXISTS' ) ? ( $found ? '1' : '0' ) : ( $found ? '1' : null );
		}

		return null;
	}

	public function get_row( $sql, $output = OBJECT ) {
		$this->queries[] = $sql;

		if ( in_array( $this->mode, array( 'table_missing', 'query_failed' ), true ) ) {
			return null;
		}

		return $this->status_row;
	}

	/**
	 * Rows in the replay table, as hex key => [ kind, expires_at ], optionally
	 * only one kind.
	 *
	 * @param int|null $kind A Store\KIND_* constant.
	 * @return array<string,array>
	 */
	public function replay_rows( $kind = null ) {
		$rows = $this->rows[ $this->base_prefix . 'vip_sso_replay' ] ?? array();

		return null === $kind ? $rows : array_filter( $rows, static fn( $row ) => $row[0] === $kind );
	}

	/**
	 * The stored row for a claim, or null: [ kind, expires_at ].
	 *
	 * @param int    $kind A Store\KIND_* constant.
	 * @param string $id   The claimed ID.
	 * @return array|null
	 */
	public function replay_row( $kind, $id ) {
		return $this->replay_rows()[ \WPVIP\SSO\Store\replay_key( $kind, $id ) ] ?? null;
	}

	/** Put a claim in the table without going through the store (an earlier request's). */
	public function seed_replay( $kind, $id, $expires_at ) {
		$this->rows[ $this->base_prefix . 'vip_sso_replay' ][ \WPVIP\SSO\Store\replay_key( $kind, $id ) ] = array( $kind, $expires_at );
	}

	private function insert_ignore( $table, $sql ) {
		if ( 1 !== preg_match( "/UNHEX\('([0-9a-f]{64})'\)\s*,\s*(\d+)\s*,\s*(\d+)\s*\)/i", $sql, $m ) ) {
			return 0;
		}

		if ( null !== $this->before_insert ) {
			( $this->before_insert )( $table, $m[1] );
		}

		if ( 'non_int' === $this->mode ) {
			return true;
		}

		if ( 'odd_count' === $this->mode ) {
			return 2;
		}

		if ( isset( $this->rows[ $table ][ $m[1] ] ) ) {
			$this->rows_affected = 0;
			return 0;
		}

		$this->rows[ $table ][ $m[1] ] = array( (int) $m[2], (int) $m[3] );
		$this->rows_affected           = 1;

		return 1;
	}

	private function purge( $table, $before, $limit ) {
		$removed = 0;

		foreach ( $this->rows[ $table ] ?? array() as $hex => $row ) {
			if ( $removed >= $limit ) {
				break;
			}

			if ( $row[1] < $before ) {
				unset( $this->rows[ $table ][ $hex ] );
				++$removed;
			}
		}

		$this->purged += $removed;

		return $removed;
	}
}

$GLOBALS['wpdb'] = new VIP_SSO_Test_Replay_Wpdb();
