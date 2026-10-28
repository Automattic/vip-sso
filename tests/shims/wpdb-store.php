<?php
/**
 * Test stand-in for `$wpdb` as the store (src/store.php) uses it
 * (PA-vip-sso-124): two in-memory tables with a unique key, and exactly the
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
 * Install an instance in $GLOBALS['wpdb'] in setUp(); restore the old one in
 * tearDown(). Test-only, never shipped.
 */

if ( ! defined( 'ARRAY_A' ) ) {
	define( 'ARRAY_A', 'ARRAY_A' );
}

class VIP_SSO_Test_Store_Wpdb {

	/** @var string */
	public $base_prefix = 'wp_';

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

	public function __construct() {
		$this->tables = array(
			$this->base_prefix . 'vip_sso_replay'  => true,
			$this->base_prefix . 'vip_sso_name_id' => true,
		);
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

	public function get_row( $sql, $output = ARRAY_A ) {
		$this->queries[] = $sql;
		$result          = $this->run( $sql, 'get_row' );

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
		} elseif ( preg_match( '/^SELECT COALESCE\( MIN\( expires_at \), 0 \) FROM `(\w+)`$/', $sql, $m ) ) {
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
		} elseif ( preg_match( '/^DROP TABLE IF EXISTS `(\w+)`$/', $sql, $m ) ) {
			$kind = 'drop';
		} else {
			throw new LogicException( 'wpdb-store shim: unrecognized statement: ' . $sql );
		}

		if ( $this->faulted( $sql, $method ) ) {
			return 'true' === $this->fault ? true : ( 'string' === $this->fault ? '1' : false );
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
				return count( $gone );

			case 'oldest':
				$times = array_column( $this->replay, 'expires_at' );
				return (string) ( $times ? min( $times ) : 0 );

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
