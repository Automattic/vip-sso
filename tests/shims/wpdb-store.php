<?php
/**
 * Test stand-in for `$wpdb` as the store (src/store.php) uses it:
 *two in-memory tables with a unique key, and exactly the
 * statements StaticGuardsTest pins. A prepared statement it does not
 * recognize throws, so a new or edited query in the store cannot slip past a
 * unit test unnoticed; so does a key that is not 64 lowercase hex.
 *
 * Fault injection, for the fail-closed paths:
 *
 *  - `$fault` = 'false' (query() returns false, get_var()/get_row() null, as
 *    on a database error), 'true' (query() returns true) or 'string'
 *    (query() returns "1"); `$fault_match` limits it to statements matching a
 *    regex, null = all.
 *  - drop_table( 'replay'|'name_id' ): the table is gone; statements against
 *    it fail like MySQL error 1146.
 *  - `$create_fails`: dbDelta() creates nothing.
 *  - `$duplicate_reports_one`: a duplicate INSERT IGNORE reports 1 (a broken
 *    unique key), for the installer's self-test.
 *  - `$before_insert`: callable( 'replay'|'name_id', string $hex ), run just
 *    before an INSERT IGNORE is decided, so a test can interleave another
 *    writer between a caller's check and its claim.
 *
 * Interleave and stall hooks, for the race matrix of the binding lock
 * (plan 0.13.0 section 3.2):
 *
 *  - interleave( $point, $run, $skip = 0 ): one shot. When the request under
 *    test reaches $point, $run runs first: another request's whole sign-in or
 *    command, landed between two steps of this one.
 *  - stall( $point, $seconds, $during = null, $skip = 0 ): one shot. At
 *    $point the clock moves forward by $seconds (both the Store and the
 *    Identity clock), then $during runs (the takeover), then the stalled
 *    request goes on. A stall longer than Store\BINDING_LOCK_TTL is a holder
 *    whose lock expired under it.
 *  - advance_clock( $seconds ): move both clocks; reset() puts the Store clock
 *    back, a test that moved the Identity clock unsets
 *    $GLOBALS['__identity_clock_offset'] itself.
 *
 * Points. A store statement, before it is decided: `store:<kind>`, and after:
 * `store:<kind>:after`, with <kind> one of insert_replay (a replay claim or a
 * lock insert), insert_name_id, owner, release_stale, release_user,
 * release_user_except, reap_lock, unlock. A user meta access (fired by the
 * bootstrap's user meta functions through vip_sso_test_point()):
 * `meta:read:<key>`, `meta:add:<key>`, `meta:insert:<key>` (inside the insert:
 * the unique check passed, the row lands after the hook), `meta:added:<key>`,
 * `meta:update:<key>`, `meta:delete:<key>` (the delete lands after the hook).
 * Armed hooks fire in the order they were armed; a hook is disarmed before it
 * runs, so the request it lands does not fire it again.
 *
 * The bootstrap installs one instance in $GLOBALS['wpdb']; the callers of the
 * tables (Security, the sign-in answer, the preflight) read it through the
 * helpers below, and a test calls reset() in setUp(). A test that wants its own
 * instance installs it and restores the old one in tearDown(). Test-only,
 * never shipped.
 *
 * Caller-level helpers (folded in from the
 * stand-in): set_mode( 'ok'|'table_missing'|'query_failed'|'non_int'|'odd_count' ),
 * replay_rows( $kind ), replay_row( $kind, $id ), seed_replay( $kind, $id, $expires_at )
 * and $purged.
 */

if ( ! defined( 'ARRAY_A' ) ) {
	define( 'ARRAY_A', 'ARRAY_A' );
}

class VIP_SSO_Test_Store_Wpdb {

	/** @var string */
	public $base_prefix = 'wp_';

	/**
	 * WordPress's user meta table, for Store\role_holders(). Its rows are the
	 * harness users: `$GLOBALS['__wp_user_meta'][ id ][ key ]`, plus each
	 * account's roles on the current site as the main site's capabilities row.
	 *
	 * @var string
	 */
	public $usermeta = 'wp_usermeta';

	/** @var string wpdb::$last_error, set by get_col() and get_row(). */
	public $last_error = '';

	/**
	 * Whether the user meta table has the `meta_key` index WordPress core
	 * creates. Set false to model a database where it was dropped or renamed:
	 * a statement that names it with FORCE INDEX then fails, as MySQL fails it
	 * ("Key 'meta_key' doesn't exist in table").
	 *
	 * @var bool
	 */
	public $usermeta_meta_key_index = true;

	/** @var bool The last statement failed on the missing `meta_key` index (sets last_error's text). */
	private $index_missing_hit = false;

	/** @var array<string,bool> Existing tables, by full name. */
	public $tables = array();

	/** @var array<string,array{kind:int,expires_at:int}> Replay rows by hex key. */
	public $replay = array();

	/** @var array<string,array{user_id:int,created_at:int}> NameID claims by hex key. */
	public $name_id = array();

	/** @var string[] Every statement issued, prepared text, in order. */
	public $queries = array();

	/** @var string[][] Every dbDelta() argument list. */
	public $dbdelta_calls = array();

	/** @var string|null 'false'|'true'|'string' */
	public $fault = null;

	/** @var string|null Regex limiting $fault. */
	public $fault_match = null;

	/** @var bool */
	public $create_fails = false;

	/** @var bool */
	public $duplicate_reports_one = false;

	/** @var callable|null */
	public $before_insert = null;

	/** @var int Replay rows the purge removed, in total. */
	public $purged = 0;

	/** @var array<int,array{0:string,1:callable,2:int}> Armed one-shot hooks: point, callable, accesses to skip first. */
	public $points = array();

	/** @var string[] Every point reached while at least one hook was armed, in order (for a test's own assertions). */
	public $reached = array();

	public function __construct() {
		$this->tables = array(
			$this->base_prefix . 'vip_sso_replay'  => true,
			$this->base_prefix . 'vip_sso_name_id' => true,
		);
	}

	/** Back to a healthy, empty database. */
	public function reset() {
		$this->tables                = array(
			$this->base_prefix . 'vip_sso_replay'  => true,
			$this->base_prefix . 'vip_sso_name_id' => true,
		);
		$this->replay                = array();
		$this->name_id               = array();
		$this->queries               = array();
		$this->dbdelta_calls         = array();
		$this->fault                 = null;
		$this->fault_match           = null;
		$this->create_fails          = false;
		$this->duplicate_reports_one = false;
		$this->before_insert         = null;
		$this->purged                = 0;
		$this->points                = array();
		$this->reached               = array();
		unset( $GLOBALS['__store_clock_offset'] );
		$this->last_error            = '';
		$this->usermeta_meta_key_index = true;
	}

	/**
	 * A failure mode for the callers' tests: 'ok'; 'table_missing' (both tables
	 * gone, SHOW TABLES finds nothing); 'query_failed' (every statement but
	 * SHOW TABLES returns false, as on a database error); 'non_int' (an INSERT
	 * answers true); 'odd_count' (an INSERT answers 2).
	 *
	 * @param string $mode One of the above.
	 */
	public function set_mode( $mode ) {
		$this->fault       = null;
		$this->fault_match = null;

		switch ( $mode ) {
			case 'table_missing':
				$this->drop_table( 'replay' );
				$this->drop_table( 'name_id' );
				break;
			case 'query_failed':
				$this->fault       = 'false';
				$this->fault_match = '/^(?!SHOW TABLES)/';
				break;
			case 'non_int':
				$this->fault       = 'true';
				$this->fault_match = '/^INSERT IGNORE/';
				break;
			case 'odd_count':
				$this->fault       = 'two';
				$this->fault_match = '/^INSERT IGNORE/';
				break;
			case 'ok':
				break;
			default:
				throw new LogicException( 'wpdb-store shim: unknown mode ' . $mode );
		}
	}

	/**
	 * Replay rows as hex key => [ kind, expires_at ], optionally one kind.
	 *
	 * @param int|null $kind A Store\KIND_* constant.
	 * @return array<string,array>
	 */
	public function replay_rows( $kind = null ) {
		$rows = array();
		foreach ( $this->replay as $hex => $row ) {
			if ( null === $kind || $row['kind'] === $kind ) {
				$rows[ $hex ] = array( $row['kind'], $row['expires_at'] );
			}
		}

		return $rows;
	}

	/** The stored row for a claim, [ kind, expires_at ], or null. */
	public function replay_row( $kind, $id ) {
		return $this->replay_rows()[ \WPVIP\SSO\Store\replay_key( $kind, $id ) ] ?? null;
	}

	/** Put a claim in the table without going through the store (an earlier request's). */
	public function seed_replay( $kind, $id, $expires_at ) {
		$this->replay[ \WPVIP\SSO\Store\replay_key( $kind, $id ) ] = array(
			'kind'       => $kind,
			'expires_at' => $expires_at,
		);
	}

	/**
	 * Land another request at a point of the request under test, once.
	 *
	 * @param string   $point See the file header.
	 * @param callable $run   The other request.
	 * @param int      $skip  Times the point is reached before the hook fires.
	 */
	public function interleave( $point, callable $run, $skip = 0 ) {
		$this->points[] = array( (string) $point, $run, (int) $skip );
	}

	/**
	 * Stall the request under test at a point, once: the clock moves forward
	 * by $seconds, then $during (a takeover by another request) runs.
	 *
	 * @param string        $point   See the file header.
	 * @param int           $seconds How long the request stalls.
	 * @param callable|null $during  What happens meanwhile.
	 * @param int           $skip    Times the point is reached before the hook fires.
	 */
	public function stall( $point, $seconds, ?callable $during = null, $skip = 0 ) {
		$this->interleave(
			$point,
			static function () use ( $seconds, $during ) {
				self::advance_clock( (int) $seconds );

				if ( null !== $during ) {
					$during();
				}
			},
			$skip
		);
	}

	/** Move the Store clock and the Identity clock forward together. */
	public static function advance_clock( $seconds ) {
		$GLOBALS['__identity_clock_offset'] = (int) ( $GLOBALS['__identity_clock_offset'] ?? 0 ) + (int) $seconds;

		// A Store offset set on its own (a node whose clock differs) moves too; unset, it follows the Identity clock.
		if ( isset( $GLOBALS['__store_clock_offset'] ) ) {
			$GLOBALS['__store_clock_offset'] = (int) $GLOBALS['__store_clock_offset'] + (int) $seconds;
		}
	}

	/**
	 * The request under test reached a point: fire the first hook armed for it.
	 *
	 * @param string $point See the file header.
	 */
	public function at( $point ) {
		if ( ! $this->points ) {
			return;
		}

		$this->reached[] = (string) $point;

		foreach ( $this->points as $i => $armed ) {
			if ( $armed[0] !== $point ) {
				continue;
			}

			if ( $armed[2] > 0 ) {
				--$this->points[ $i ][2];
				return;
			}

			unset( $this->points[ $i ] );
			$this->points = array_values( $this->points );
			$armed[1]();
			return;
		}
	}

	public function role_table( $role ) {
		return $this->base_prefix . ( 'replay' === $role ? 'vip_sso_replay' : 'vip_sso_name_id' );
	}

	public function drop_table( $role ) {
		unset( $this->tables[ $this->role_table( $role ) ] );
		if ( 'replay' === $role ) {
			$this->replay = array();
		} else {
			$this->name_id = array();
		}
	}

	public function get_charset_collate() {
		return 'DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_520_ci';
	}

	public function esc_like( $text ) {
		return addcslashes( $text, '_%\\' );
	}

	/**
	 * wpdb::prepare() for %i, %s and %d, in order; anything else throws.
	 */
	public function prepare( $query, ...$args ) {
		if ( 1 === count( $args ) && is_array( $args[0] ) ) {
			$args = $args[0];
		}

		$next = 0;
		$out  = preg_replace_callback(
			'/%([isd])/',
			function ( $m ) use ( &$next, $args ) {
				if ( ! array_key_exists( $next, $args ) ) {
					throw new LogicException( 'prepare(): too few arguments for ' . $m[0] );
				}
				$arg = $args[ $next++ ];
				if ( 'i' === $m[1] ) {
					return '`' . str_replace( '`', '``', (string) $arg ) . '`';
				}
				if ( 's' === $m[1] ) {
					return "'" . addslashes( (string) $arg ) . "'";
				}
				return (string) (int) $arg;
			},
			$query
		);

		if ( $next !== count( $args ) ) {
			throw new LogicException( 'prepare(): wrong number of arguments' );
		}

		return $out;
	}

	public function query( $sql ) {
		$this->queries[] = $sql;
		return $this->run( $sql, 'query' );
	}

	public function get_var( $sql ) {
		$this->queries[] = $sql;
		$result          = $this->run( $sql, 'get_var' );

		return false === $result ? null : $result;
	}

	public function get_col( $sql ) {
		$this->queries[] = $sql;
		$result           = $this->run( $sql, 'get_col' );
		// MySQL's own text for a FORCE INDEX on a missing index (error 1176), else a generic failure.
		$this->last_error = is_array( $result ) ? '' : ( $this->index_missing_hit ? "Key 'meta_key' doesn't exist in table 'wp_usermeta'" : 'query failed' );
		$this->index_missing_hit = false;

		// Like wpdb::get_col(): an empty list on an error, which last_error tells apart.
		return is_array( $result ) ? $result : array();
	}

	/** Capabilities rows as [ user_id, meta_key, serialized value ]. */
	private function capabilities_rows() {
		$rows = array();

		foreach ( (array) ( $GLOBALS['__wp_users'] ?? array() ) as $user ) {
			$meta = (array) ( $GLOBALS['__wp_user_meta'][ $user->ID ] ?? array() );

			if ( ! isset( $meta[ $this->base_prefix . 'capabilities' ] ) && ! empty( $user->roles ) ) {
				$meta[ $this->base_prefix . 'capabilities' ] = array_fill_keys( (array) $user->roles, true );
			}

			foreach ( $meta as $key => $value ) {
				if ( is_array( $value ) && 'capabilities' === substr( (string) $key, -12 ) ) {
					$rows[] = array( (int) $user->ID, (string) $key, serialize( $value ) );
				}
			}
		}

		return $rows;
	}

	/**
	 * The user ID of every capabilities row on one of the keys whose value
	 * matches the pattern: one per row, so an account that matches on two
	 * sites is there twice, in the order a walk of the meta_key index gives
	 * them (by key), which is not ID order. The statement has no DISTINCT and
	 * no ORDER BY; the caller de-duplicates and sorts.
	 */
	private function role_holder_rows( $keys_sql, $pattern_sql ) {
		preg_match_all( "/'((?:[^'\\\\]|\\\\.)*)'/", $keys_sql, $k );
		$keys    = array_map( 'stripslashes', $k[1] );
		$pattern = stripslashes( $pattern_sql );
		$rows    = array();

		foreach ( $this->capabilities_rows() as $row ) {
			if ( in_array( $row[1], $keys, true ) && 1 === preg_match( '/' . str_replace( '/', '\\/', $pattern ) . '/i', $row[2] ) ) {
				$rows[] = $row;
			}
		}

		// By key, then by ID descending: never the order the caller returns.
		usort(
			$rows,
			static function ( $a, $b ) {
				return array( $a[1], $b[0] ) <=> array( $b[1], $a[0] );
			}
		);

		return array_column( $rows, 0 );
	}

	public function get_row( $sql, $output = ARRAY_A ) {
		$this->queries[] = $sql;
		$result          = $this->run( $sql, 'get_row' );

		// Like wpdb::get_row(): null for no row and for an error, which last_error tells apart.
		$this->last_error = false === $result ? 'query failed' : '';

		return false === $result ? null : $result;
	}

	/** dbDelta(): creates each table named in a CREATE TABLE statement. */
	public function dbdelta( array $queries ) {
		$this->dbdelta_calls[] = $queries;

		if ( $this->create_fails ) {
			return array();
		}

		foreach ( $queries as $sql ) {
			if ( preg_match( '/^CREATE TABLE (\S+) \(/', $sql, $m ) ) {
				$this->tables[ $m[1] ] = true;
			}
		}

		return array();
	}

	private function faulted( $sql, $method ) {
		if ( null === $this->fault ) {
			return false;
		}
		return null === $this->fault_match || 1 === preg_match( $this->fault_match, $sql );
	}

	private function run( $sql, $method ) {
		$replay_t  = $this->base_prefix . 'vip_sso_replay';
		$name_id_t = $this->base_prefix . 'vip_sso_name_id';
		$hex       = '([0-9a-f]{64})';
		$m         = array();

		// Which statement is it? Unknown text throws.
		if ( preg_match( "/^INSERT IGNORE INTO `(\\w+)` \\(claim_key, kind, expires_at\\) VALUES \\(UNHEX\\('$hex'\\), (\\d+), (\\d+)\\)$/", $sql, $m ) ) {
			$kind = 'insert_replay';
		} elseif ( preg_match( "/^INSERT IGNORE INTO `(\\w+)` \\(claim_key, user_id, created_at\\) VALUES \\(UNHEX\\('$hex'\\), (\\d+), (\\d+)\\)$/", $sql, $m ) ) {
			$kind = 'insert_name_id';
		} elseif ( preg_match( "/^SELECT COUNT\\(\\*\\) FROM `(\\w+)` WHERE claim_key = UNHEX\\('$hex'\\)$/", $sql, $m ) ) {
			$kind = 'count';
		} elseif ( preg_match( '/^DELETE FROM `(\w+)` WHERE expires_at < (\d+) ORDER BY expires_at LIMIT (\d+)$/', $sql, $m ) ) {
			$kind = 'purge';
		} elseif ( preg_match( '/^SELECT \( SELECT MIN\( expires_at \) FROM `(\w+)` \) AS oldest, \( SELECT 1 FROM `(\w+)` LIMIT 1 \) AS name_id_probe$/', $sql, $m ) ) {
			$kind = 'oldest';
		} elseif ( preg_match( "/^SHOW TABLES LIKE '(.*)'$/", $sql, $m ) ) {
			$kind = 'show';
		} elseif ( preg_match( "/^SELECT user_id, created_at FROM `(\\w+)` WHERE claim_key = UNHEX\\('$hex'\\)$/", $sql, $m ) ) {
			$kind = 'owner';
		} elseif ( preg_match( "/^DELETE FROM `(\\w+)` WHERE claim_key = UNHEX\\('$hex'\\) AND user_id = (\\d+) AND created_at < (\\d+) LIMIT 1$/", $sql, $m ) ) {
			$kind = 'release_stale';
		} elseif ( preg_match( '/^DELETE FROM `(\w+)` WHERE user_id = (\d+) LIMIT (\d+)$/', $sql, $m ) ) {
			$kind = 'release_user';
		} elseif ( preg_match( "/^DELETE FROM `(\\w+)` WHERE user_id = (\\d+) AND claim_key <> UNHEX\\('$hex'\\) LIMIT (\\d+)$/", $sql, $m ) ) {
			$kind = 'release_user_except';
		} elseif ( preg_match( "/^DELETE FROM `(\\w+)` WHERE claim_key = UNHEX\\('$hex'\\) AND kind = (\\d+) LIMIT 1$/", $sql, $m ) ) {
			$kind = 'self_test_delete';
		} elseif ( preg_match( "/^DELETE FROM `(\\w+)` WHERE claim_key = UNHEX\\('$hex'\\) AND kind = (\\d+) AND expires_at < (\\d+) LIMIT 1$/", $sql, $m ) ) {
			$kind = 'reap_lock';
		} elseif ( preg_match( "/^DELETE FROM `(\\w+)` WHERE claim_key = UNHEX\\('$hex'\\) AND kind = (\\d+) AND expires_at = (\\d+) LIMIT 1$/", $sql, $m ) ) {
			$kind = 'unlock';
		} elseif ( preg_match( '/^DROP TABLE IF EXISTS `(\w+)`$/', $sql, $m ) ) {
			$kind = 'drop';
		} elseif ( preg_match( "/^SELECT user_id FROM `(\\w+)` FORCE INDEX \\(meta_key\\) WHERE meta_key IN \\(((?:'(?:[^'\\\\]|\\\\.)*'(?:, )?){200})\\) AND meta_value REGEXP '((?:[^'\\\\]|\\\\.)*)' LIMIT (\\d+)$/", $sql, $m ) ) {
			$kind = 'role_holders';
		} elseif ( preg_match( "/^SELECT 1 FROM `(\\w+)` FORCE INDEX \\(meta_key\\) WHERE meta_key = '((?:[^'\\\\]|\\\\.)*)' AND meta_value = '((?:[^'\\\\]|\\\\.)*)' LIMIT 1$/", $sql, $m ) ) {
			$kind = 'meta_holder';
		} elseif ( preg_match( "/^SELECT COUNT\\(\\*\\) AS scanned, COALESCE\\( SUM\\( INSTR\\( '((?:[^'\\\\]|\\\\.)*)', CONCAT\\( CHAR\\(10\\), t\\.meta_value, CHAR\\(10\\) \\) \\) = 0 \\), 0 \\) AS outside FROM \\( SELECT meta_value FROM `(\\w+)` FORCE INDEX \\(meta_key\\) WHERE meta_key = '((?:[^'\\\\]|\\\\.)*)' ORDER BY umeta_id LIMIT (\\d+) \\) AS t$/", $sql, $m ) ) {
			$kind = 'meta_outside';
		} else {
			throw new LogicException( 'wpdb-store shim: unrecognized statement: ' . $sql );
		}

		if ( $this->faulted( $sql, $method ) ) {
			if ( 'true' === $this->fault ) {
				return true;
			}
			if ( 'string' === $this->fault ) {
				return '1';
			}
			return 'two' === $this->fault ? 2 : false;
		}

		if ( 'role_holders' === $kind ) {
			if ( $m[1] !== $this->usermeta ) {
				throw new LogicException( 'wpdb-store shim: statement on the wrong table: ' . $sql );
			}

			// The statement names the index: without it the query fails.
			if ( ! $this->usermeta_meta_key_index ) {
				$this->index_missing_hit = true;
				return false;
			}

			return array_map( 'strval', array_slice( $this->role_holder_rows( $m[2], $m[3] ), 0, (int) $m[4] ) );
		}

		if ( 'meta_holder' === $kind ) {
			if ( $m[1] !== $this->usermeta ) {
				throw new LogicException( 'wpdb-store shim: statement on the wrong table: ' . $sql );
			}

			if ( ! $this->usermeta_meta_key_index ) {
				$this->index_missing_hit = true;
				return false;
			}

			// One row at most (LIMIT 1): an account whose meta under the key has the value (a case-insensitive match, as the column's collation).
			$key    = stripslashes( $m[2] );
			$value  = stripslashes( $m[3] );
			$result = array();

			$this->at( 'store:meta_holder' );

			foreach ( (array) ( $GLOBALS['__wp_user_meta'] ?? array() ) as $meta ) {
				if ( isset( $meta[ $key ] ) && is_string( $meta[ $key ] ) && 0 === strcasecmp( $meta[ $key ], $value ) ) {
					$result = array( '1' );
					break;
				}
			}

			$this->at( 'store:meta_holder:after' );

			return $result;
		}

		if ( 'meta_outside' === $kind ) {
			if ( $m[2] !== $this->usermeta ) {
				throw new LogicException( 'wpdb-store shim: statement on the wrong table: ' . $sql );
			}

			// The statement names the index: without it the query fails.
			if ( ! $this->usermeta_meta_key_index ) {
				$this->index_missing_hit = true;
				return false;
			}

			// The derived table: the first LIMIT rows of the key in umeta_id order (here, the order the harness lists them); the outer part counts them and those whose value is not a line of the list (a case-insensitive match, as the column's collation).
			$list    = stripslashes( $m[1] );
			$key     = stripslashes( $m[3] );
			$scanned = 0;
			$outside = 0;

			foreach ( (array) ( $GLOBALS['__wp_user_meta'] ?? array() ) as $meta ) {
				if ( $scanned >= (int) $m[4] ) {
					break;
				}

				if ( isset( $meta[ $key ] ) && is_string( $meta[ $key ] ) ) {
					++$scanned;

					if ( false === stripos( $list, "\n" . $meta[ $key ] . "\n" ) ) {
						++$outside;
					}
				}
			}

			return array(
				'scanned' => (string) $scanned,
				'outside' => (string) $outside,
			);
		}

		if ( 'show' === $kind ) {
			$name = preg_replace( '/\\\\([_%\\\\])/', '$1', stripslashes( $m[1] ) );
			return isset( $this->tables[ $name ] ) ? $name : null;
		}

		if ( 'drop' === $kind ) {
			unset( $this->tables[ $m[1] ] );
			if ( $m[1] === $replay_t ) {
				$this->replay = array();
			}
			if ( $m[1] === $name_id_t ) {
				$this->name_id = array();
			}
			return 0;
		}

		if ( ! isset( $this->tables[ $m[1] ] ) ) {
			return false; // MySQL error 1146.
		}

		$on_replay = $m[1] === $replay_t;

		$this->at( 'store:' . $kind );
		$result = $this->decide( $kind, $m, $sql, $on_replay );
		$this->at( 'store:' . $kind . ':after' );

		return $result;
	}

	/** The answer of one recognized statement on an existing table. */
	private function decide( $kind, array $m, $sql, $on_replay ) {
		switch ( $kind ) {
			case 'insert_replay':
			case 'insert_name_id':
				if ( ( 'insert_replay' === $kind ) !== $on_replay ) {
					throw new LogicException( 'wpdb-store shim: statement on the wrong table: ' . $sql );
				}
				if ( null !== $this->before_insert ) {
					( $this->before_insert )( $on_replay ? 'replay' : 'name_id', $m[2] );
				}
				if ( $on_replay ) {
					$exists = isset( $this->replay[ $m[2] ] );
					if ( ! $exists ) {
						$this->replay[ $m[2] ] = array(
							'kind'       => (int) $m[3],
							'expires_at' => (int) $m[4],
						);
					}
				} else {
					$exists = isset( $this->name_id[ $m[2] ] );
					if ( ! $exists ) {
						$this->name_id[ $m[2] ] = array(
							'user_id'    => (int) $m[3],
							'created_at' => (int) $m[4],
						);
					}
				}
				return $exists ? ( $this->duplicate_reports_one ? 1 : 0 ) : 1;

			case 'count':
				return (string) ( isset( $this->replay[ $m[2] ] ) ? 1 : 0 );

			case 'purge':
				$due = array();
				foreach ( $this->replay as $key => $row ) {
					if ( $row['expires_at'] < (int) $m[2] ) {
						$due[ $key ] = $row['expires_at'];
					}
				}
				asort( $due );
				$gone = array_slice( array_keys( $due ), 0, (int) $m[3] );
				foreach ( $gone as $key ) {
					unset( $this->replay[ $key ] );
				}
				$this->purged += count( $gone );
				return count( $gone );

			case 'oldest':
				if ( ! isset( $this->tables[ $m[2] ] ) ) {
					return false; // MySQL error 1146, on the second table.
				}
				$times = array_column( $this->replay, 'expires_at' );
				return array(
					'oldest'        => $times ? (string) min( $times ) : null,
					'name_id_probe' => $this->name_id ? '1' : null,
				);

			case 'owner':
				if ( ! isset( $this->name_id[ $m[2] ] ) ) {
					return null;
				}
				return array(
					'user_id'    => (string) $this->name_id[ $m[2] ]['user_id'],
					'created_at' => (string) $this->name_id[ $m[2] ]['created_at'],
				);

			case 'release_stale':
				$row = $this->name_id[ $m[2] ] ?? null;
				if ( null !== $row && $row['user_id'] === (int) $m[3] && $row['created_at'] < (int) $m[4] ) {
					unset( $this->name_id[ $m[2] ] );
					return 1;
				}
				return 0;

			case 'release_user':
			case 'release_user_except':
				$except = 'release_user_except' === $kind ? $m[3] : null;
				$limit  = (int) ( 'release_user_except' === $kind ? $m[4] : $m[3] );
				$gone   = 0;
				foreach ( array_keys( $this->name_id ) as $key ) {
					if ( $gone >= $limit ) {
						break;
					}
					if ( $this->name_id[ $key ]['user_id'] === (int) $m[2] && $key !== $except ) {
						unset( $this->name_id[ $key ] );
						++$gone;
					}
				}
				return $gone;

			case 'self_test_delete':
				if ( isset( $this->replay[ $m[2] ] ) && $this->replay[ $m[2] ]['kind'] === (int) $m[3] ) {
					unset( $this->replay[ $m[2] ] );
					return 1;
				}
				return 0;

			case 'reap_lock':
			case 'unlock':
				$row = $this->replay[ $m[2] ] ?? null;
				$hit = null !== $row && $row['kind'] === (int) $m[3] && ( 'reap_lock' === $kind ? $row['expires_at'] < (int) $m[4] : $row['expires_at'] === (int) $m[4] );
				if ( $hit ) {
					unset( $this->replay[ $m[2] ] );
					return 1;
				}
				return 0;
		}

		throw new LogicException( 'wpdb-store shim: unhandled statement kind ' . $kind );
	}
}

if ( ! function_exists( 'dbDelta' ) ) {
	/** Core's dbDelta(), for the store's installer. */
	function dbDelta( $queries = '' ) {
		$wpdb = $GLOBALS['wpdb'] ?? null;

		return $wpdb instanceof VIP_SSO_Test_Store_Wpdb ? $wpdb->dbdelta( (array) $queries ) : array();
	}
}
