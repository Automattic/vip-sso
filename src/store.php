<?php
/**
 * The plugin's only database access (R13 fence, PA-vip-sso-124).
 *
 * Two plugin-owned tables, both on `base_prefix` so there is one copy per
 * WordPress install (never per site):
 *
 *  - `vip_sso_replay`: single-use claims (assertion ID, LogoutRequest ID,
 *    LogoutResponse InResponseTo, answer to a bound sign-in). One
 *    `INSERT IGNORE` per claim; the primary key is the arbiter. Exactly one
 *    affected row wins, exactly zero is a replay, anything else fails closed.
 *    The same table holds the per-account binding lock (KIND_BINDING_LOCK):
 *    one row per account, taken by the same `INSERT IGNORE`, expiring after
 *    BINDING_LOCK_TTL seconds and removed by an exact-key delete.
 *  - `vip_sso_name_id`: a permanent unique claim of (IdP scope, NameID hash)
 *    by one user ID, taken before the usermeta write so one NameID cannot
 *    bind two accounts (V1-10).
 *
 * THE FENCE. This file holds every `$wpdb` and `dbDelta()` use in the plugin.
 * `tests/StaticGuardsTest.php` pins it: only allowlisted `$wpdb` members,
 * every statement prepared from a single string literal, the exact statement
 * list, the exact schema, no request input. Arguments are 64-hex keys and
 * ints only; every hash is computed in PHP before it gets here, so no request
 * text reaches SQL. Table names go in as `%i`.
 *
 * This file logs nothing and schedules nothing. Callers write the audit line
 * and book the cron events. It never fails open: invalid input, a missing
 * table, a query error or an unexpected return value is UNAVAILABLE (or
 * false, null, 0), never CLAIMED.
 *
 * Claims are deliberately uncached: durability is the point, and a claim
 * must reach the primary.
 *
 * @package WPVIP\SSO
 */

namespace WPVIP\SSO\Store;

const SCHEMA_VERSION       = 1;
const VERSION_OPTION       = 'vip_sso_db_version';
const INSTALL_HOOK         = 'vip_sso_install_tables';
const KIND_ASSERTION       = 1;
const KIND_LOGOUT_REQUEST  = 2;
const KIND_LOGOUT_RESPONSE = 3;
const KIND_SIGN_IN_ANSWER  = 4;
const KIND_BINDING_LOCK    = 5;
const KIND_SELF_TEST       = 255;
const CLAIMED              = 'claimed';
const ALREADY_OWNED        = 'owned';
const DUPLICATE            = 'duplicate';
const UNAVAILABLE          = 'unavailable';

/** Network option holding the installer's last self-test result: 'ok' or 'failed' (status() reads it, install() writes it; a network option so a sub-site read never switches sites). */
const SELF_TEST_OPTION = 'vip_sso_store_self_test';

/** Rows deleted per statement by release_user(), and the most statements one call issues. */
const RELEASE_BATCH       = 100;
const RELEASE_MAX_BATCHES = 10;

/** Seconds a binding lock lives if its holder dies before releasing it. */
const BINDING_LOCK_TTL = 30;

/** Largest value of the unsigned int time columns. */
const MAX_TIME = 4294967295;

/**
 * Name of the replay table (network-wide).
 *
 * @return string
 */
function replay_table(): string {
	global $wpdb;

	return $wpdb->base_prefix . 'vip_sso_replay';
}

/**
 * Name of the NameID claim table (network-wide).
 *
 * @return string
 */
function name_id_table(): string {
	global $wpdb;

	return $wpdb->base_prefix . 'vip_sso_name_id';
}

/**
 * The replay claim key: SHA-256 of "<kind>:<id>" as 64 lowercase hex.
 * Pure; takes no input validation, claim() does that.
 *
 * @param int    $kind One of the KIND_* constants.
 * @param string $id   The assertion, request or response ID.
 * @return string
 */
function replay_key( int $kind, string $id ): string {
	return hash( 'sha256', $kind . ':' . $id );
}

/**
 * The NameID claim key: SHA-256 of "nid:<scope>:<hash>" as 64 lowercase hex.
 * Pure. `$scope` is the verifying IdP entityId in per-site mode and '' otherwise.
 *
 * @param string $scope IdP scope.
 * @param string $hash  The NameID hash (Security\name_id_hash()).
 * @return string
 */
function name_id_key( string $scope, string $hash ): string {
	return hash( 'sha256', 'nid:' . $scope . ':' . $hash );
}

/**
 * Whether a string is a key this file may hand to SQL: 64 lowercase hex.
 *
 * @internal
 * @param string $key Candidate key.
 * @return bool
 */
function valid_key( string $key ): bool {
	return 1 === preg_match( '/\A[0-9a-f]{64}\z/', $key );
}

/**
 * Whether a claim kind is one this file knows.
 *
 * @internal
 * @param int $kind Candidate kind.
 * @return bool
 */
function valid_kind( int $kind ): bool {
	return in_array( $kind, array( KIND_ASSERTION, KIND_LOGOUT_REQUEST, KIND_LOGOUT_RESPONSE, KIND_SIGN_IN_ANSWER, KIND_BINDING_LOCK, KIND_SELF_TEST ), true );
}

/**
 * Claim a replay key once.
 *
 * @param int    $kind       A KIND_* constant.
 * @param string $id         The ID being claimed; never empty.
 * @param int    $expires_at Unix time the purge may remove the row.
 * @return string CLAIMED (this call won), DUPLICATE (already claimed) or UNAVAILABLE.
 */
function claim( int $kind, string $id, int $expires_at ): string {
	global $wpdb;

	if ( ! is_object( $wpdb ) || ! valid_kind( $kind ) || '' === $id || $expires_at < 1 || $expires_at > MAX_TIME ) {
		return UNAVAILABLE;
	}

	$key = replay_key( $kind, $id );

	// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- plugin-owned replay table; a claim must reach the primary and must never be cached (R13 fence).
	$result = $wpdb->query( $wpdb->prepare( 'INSERT IGNORE INTO %i (claim_key, kind, expires_at) VALUES (UNHEX(%s), %d, %d)', replay_table(), $key, $kind, $expires_at ) );

	if ( 1 === $result ) {
		return CLAIMED;
	}

	if ( 0 === $result ) {
		return DUPLICATE;
	}

	return UNAVAILABLE;
}

/**
 * Take the binding lock of one account: the one try-lock that serializes every
 * write and removal of that account's binding rows (PA-vip-sso-136).
 *
 * One `INSERT IGNORE` of a KIND_BINDING_LOCK row keyed by the user ID. It never
 * waits: CLAIMED means this call holds the lock and must release it with the
 * returned token; DUPLICATE means another request holds it. A row that has
 * outlived its expiry (the holder died) is deleted first and the insert tried
 * once more, so a dead holder blocks the account for BINDING_LOCK_TTL seconds,
 * not until the hourly purge.
 *
 * @param int $user_id The account; positive.
 * @return array array( 'state' => CLAIMED|DUPLICATE|UNAVAILABLE, 'token' => int ). `token` is the expiry this call wrote, 0 unless CLAIMED.
 */
function lock_account( int $user_id ): array {
	$none = array(
		'state' => UNAVAILABLE,
		'token' => 0,
	);

	if ( $user_id < 1 ) {
		return $none;
	}

	$expires = time() + BINDING_LOCK_TTL;
	$state   = claim( KIND_BINDING_LOCK, (string) $user_id, $expires );

	if ( DUPLICATE === $state && reap_account_lock( $user_id ) ) {
		$state = claim( KIND_BINDING_LOCK, (string) $user_id, $expires );
	}

	return array(
		'state' => $state,
		'token' => CLAIMED === $state ? $expires : 0,
	);
}

/**
 * Delete an account's binding lock if it has expired. The takeover half of
 * lock_account(): of two requests that both see a dead lock, the unique key
 * lets exactly one insert after the delete.
 *
 * @internal
 * @param int $user_id The account.
 * @return bool True when an expired lock row was deleted.
 */
function reap_account_lock( int $user_id ): bool {
	global $wpdb;

	if ( ! is_object( $wpdb ) || $user_id < 1 ) {
		return false;
	}

	// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- plugin-owned replay table; removes one expired lock row from the primary (R13 fence).
	$result = $wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE claim_key = UNHEX(%s) AND kind = %d AND expires_at < %d LIMIT 1', replay_table(), replay_key( KIND_BINDING_LOCK, (string) $user_id ), KIND_BINDING_LOCK, time() ) );

	return 1 === $result;
}

/**
 * Release an account's binding lock: the exact row this holder wrote. The
 * token is the expiry lock_account() returned, so a holder whose lock expired
 * and was taken by another request deletes nothing of the new holder's (the
 * new row's expiry is later than any expired one).
 *
 * @param int $user_id The account.
 * @param int $token   The token lock_account() returned; positive.
 * @return bool True when that row was deleted.
 */
function unlock_account( int $user_id, int $token ): bool {
	global $wpdb;

	if ( ! is_object( $wpdb ) || $user_id < 1 || $token < 1 ) {
		return false;
	}

	// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- plugin-owned replay table; a lock release must reach the primary and must never be cached (R13 fence).
	$result = $wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE claim_key = UNHEX(%s) AND kind = %d AND expires_at = %d LIMIT 1', replay_table(), replay_key( KIND_BINDING_LOCK, (string) $user_id ), KIND_BINDING_LOCK, $token ) );

	return 1 === $result;
}

/**
 * Whether a replay key has been claimed. A read that can hit a lagging
 * replica: advisory only, never the decision.
 *
 * @param int    $kind A KIND_* constant.
 * @param string $id   The ID.
 * @return bool|null Null on invalid input or any error.
 */
function is_claimed( int $kind, string $id ): ?bool {
	global $wpdb;

	if ( ! is_object( $wpdb ) || ! valid_kind( $kind ) || '' === $id ) {
		return null;
	}

	// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- plugin-owned replay table; an advisory read that must see the newest row, so it is not cached (R13 fence).
	$count = $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM %i WHERE claim_key = UNHEX(%s)', replay_table(), replay_key( $kind, $id ) ) );

	if ( '1' === $count ) {
		return true;
	}

	if ( '0' === $count ) {
		return false;
	}

	return null;
}

/**
 * Claim a NameID for one user.
 *
 * CLAIMED means this call inserted the row, and only that. ALREADY_OWNED means
 * the row exists and this user holds it: a success for the caller, but this
 * call took nothing, so it has nothing to give back. A caller that releases a
 * claim on failure releases only after CLAIMED.
 *
 * @param string $scope   IdP scope ('' unless per-site identity providers).
 * @param string $hash    The NameID hash; never empty.
 * @param int    $user_id The account taking the claim; positive.
 * @return string CLAIMED (this call inserted the row), ALREADY_OWNED (this user already held it), DUPLICATE (another account holds it, or the owner could not be read) or UNAVAILABLE.
 */
function claim_name_id( string $scope, string $hash, int $user_id ): string {
	global $wpdb;

	if ( ! is_object( $wpdb ) || '' === $hash || $user_id < 1 ) {
		return UNAVAILABLE;
	}

	$key = name_id_key( $scope, $hash );

	// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- plugin-owned NameID claim table; a claim must reach the primary and must never be cached (R13 fence).
	$result = $wpdb->query( $wpdb->prepare( 'INSERT IGNORE INTO %i (claim_key, user_id, created_at) VALUES (UNHEX(%s), %d, %d)', name_id_table(), $key, $user_id, time() ) );

	if ( 1 === $result ) {
		return CLAIMED;
	}

	if ( 0 !== $result ) {
		return UNAVAILABLE;
	}

	// The row exists. Held by this user already is a success that inserted
	// nothing; held by anyone else, or not readable now (replica lag, a
	// release in between), refuses.
	$owner = name_id_owner( $scope, $hash );

	if ( null !== $owner && $owner['user_id'] === $user_id ) {
		return ALREADY_OWNED;
	}

	return DUPLICATE;
}

/**
 * Who holds a NameID claim.
 *
 * @param string $scope IdP scope.
 * @param string $hash  The NameID hash.
 * @return array|null array( 'user_id' => int, 'created_at' => int ), or null for no row, invalid input or any error.
 */
function name_id_owner( string $scope, string $hash ): ?array {
	global $wpdb;

	if ( ! is_object( $wpdb ) || '' === $hash ) {
		return null;
	}

	// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- plugin-owned NameID claim table; the owner must be read fresh, so it is not cached (R13 fence).
	$row = $wpdb->get_row( $wpdb->prepare( 'SELECT user_id, created_at FROM %i WHERE claim_key = UNHEX(%s)', name_id_table(), name_id_key( $scope, $hash ) ), ARRAY_A );

	if ( ! is_array( $row ) || ! isset( $row['user_id'], $row['created_at'] ) ) {
		return null;
	}

	if ( ! is_scalar( $row['user_id'] ) || ! is_scalar( $row['created_at'] ) || ! ctype_digit( (string) $row['user_id'] ) || ! ctype_digit( (string) $row['created_at'] ) ) {
		return null;
	}

	$user_id = (int) $row['user_id'];

	if ( $user_id < 1 ) {
		return null;
	}

	return array(
		'user_id'    => $user_id,
		'created_at' => (int) $row['created_at'],
	);
}

/**
 * Delete one NameID claim only if it is still held by `$owner` and was
 * created before `$older_than`. The stale-claim repair is this with a cutoff
 * of "now minus the grace"; releasing a claim the caller just took (a failed
 * write) is this with a cutoff in the future (for example time() + 1).
 *
 * @param string $scope      IdP scope.
 * @param string $hash       The NameID hash.
 * @param int    $owner      The user ID that must still hold the row.
 * @param int    $older_than Unix time; the row must be strictly older.
 * @return bool True when exactly that row was deleted.
 */
function release_stale_name_id( string $scope, string $hash, int $owner, int $older_than ): bool {
	global $wpdb;

	if ( ! is_object( $wpdb ) || '' === $hash || $owner < 1 || $older_than < 1 ) {
		return false;
	}

	// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- plugin-owned NameID claim table; a release must reach the primary and must never be cached (R13 fence).
	$result = $wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE claim_key = UNHEX(%s) AND user_id = %d AND created_at < %d LIMIT 1', name_id_table(), name_id_key( $scope, $hash ), $owner, $older_than ) );

	return 1 === $result;
}

/**
 * Delete every NameID claim a user holds, optionally keeping one.
 *
 * @param int    $user_id    The account; positive.
 * @param string $except_key A claim key (name_id_key()) to keep, or ''. A non-empty value that is not 64 lowercase hex deletes nothing.
 * @return int Rows deleted.
 */
function release_user( int $user_id, string $except_key = '' ): int {
	global $wpdb;

	if ( ! is_object( $wpdb ) || $user_id < 1 || ( '' !== $except_key && ! valid_key( $except_key ) ) ) {
		return 0;
	}

	$total = 0;

	for ( $i = 0; $i < RELEASE_MAX_BATCHES; $i++ ) {
		if ( '' === $except_key ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- plugin-owned NameID claim table; a release must reach the primary and must never be cached (R13 fence).
			$result = $wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE user_id = %d LIMIT %d', name_id_table(), $user_id, RELEASE_BATCH ) );
		} else {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- plugin-owned NameID claim table; a release must reach the primary and must never be cached (R13 fence).
			$result = $wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE user_id = %d AND claim_key <> UNHEX(%s) LIMIT %d', name_id_table(), $user_id, $except_key, RELEASE_BATCH ) );
		}

		if ( ! is_int( $result ) || $result < 1 ) {
			break;
		}

		$total += $result;

		if ( $result < RELEASE_BATCH ) {
			break;
		}
	}

	return $total;
}

/**
 * Delete expired replay rows in small batches, oldest first. NameID claims
 * are never purged.
 *
 * @param int   $now    Unix time; rows with expires_at below it go.
 * @param int   $batch  Rows per statement.
 * @param float $budget Seconds; no new batch starts once this much has elapsed.
 * @return int Rows deleted.
 */
function purge( int $now, int $batch = 1000, float $budget = 20.0 ): int {
	global $wpdb;

	if ( ! is_object( $wpdb ) || $now < 1 || $batch < 1 ) {
		return 0;
	}

	$deleted = 0;
	$started = microtime( true );

	do {
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- plugin-owned replay table; the purge is a write to the primary and is never cached (R13 fence).
		$result = $wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE expires_at < %d ORDER BY expires_at LIMIT %d', replay_table(), $now, $batch ) );

		if ( ! is_int( $result ) || $result < 1 ) {
			break;
		}

		$deleted += $result;
	} while ( $result >= $batch && ( microtime( true ) - $started ) < $budget );

	return $deleted;
}

/**
 * Whether a table exists. A failed query reads as missing.
 *
 * @internal
 * @param string $table Full table name.
 * @return bool
 */
function table_exists( string $table ): bool {
	global $wpdb;

	if ( ! is_object( $wpdb ) ) {
		return false;
	}

	// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- plugin-owned tables; an existence check must see the live schema, so it is not cached (R13 fence).
	$found = $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $wpdb->esc_like( $table ) ) );

	return is_string( $found ) && '' !== $found;
}

/**
 * Run a callback on the main site (switching once from a sub-site) and
 * restore the current site afterward.
 *
 * @internal
 * @param callable $callback What to run.
 * @return mixed The callback's return value.
 */
function on_main_site( callable $callback ) {
	$switch = is_multisite() && get_current_blog_id() !== get_main_site_id();

	if ( $switch ) {
		switch_to_blog( get_main_site_id() );
	}

	try {
		return $callback();
	} finally {
		if ( $switch ) {
			restore_current_blog();
		}
	}
}

/**
 * Create the tables, prove they work, and record the schema version.
 * Idempotent: with the version current it returns at once; `$force` re-runs
 * dbDelta() and the self-test. Called only from the activation hook, the
 * WP-CLI command and the cron action (never from a sign-in request).
 *
 * @param bool $force Re-run even when the version option is current.
 * @return array array( 'ok' => bool, 'reason' => 'installed'|'create_failed'|'self_test_failed' ).
 */
function install( bool $force = false ): array {
	global $wpdb;

	if ( ! $force && SCHEMA_VERSION <= (int) on_main_site( static fn() => get_option( VERSION_OPTION, 0 ) ) ) {
		return array(
			'ok'     => true,
			'reason' => 'installed',
		);
	}

	if ( ! is_object( $wpdb ) ) {
		return array(
			'ok'     => false,
			'reason' => 'create_failed',
		);
	}

	if ( ! function_exists( 'dbDelta' ) ) {
		require_once ABSPATH . 'wp-admin/includes/upgrade.php';
	}

	$replay          = replay_table();
	$name_id         = name_id_table();
	$charset_collate = $wpdb->get_charset_collate();

	// The statements are pinned byte for byte by StaticGuardsTest. The body
	// stays at column 0 so the source text is the SQL. The integer columns
	// carry the display widths MariaDB and MySQL 5.7 report from DESCRIBE
	// (tinyint(3), int(10), bigint(20)); dbDelta() compares that text
	// verbatim and would otherwise ALTER intact tables on every forced run.
	// MySQL 8.0.17+ drops the widths and dbDelta() ignores that difference.
	$replay_sql = <<<SQL
CREATE TABLE {$replay} (
  claim_key binary(32) NOT NULL,
  kind tinyint(3) unsigned NOT NULL,
  expires_at int(10) unsigned NOT NULL,
  PRIMARY KEY  (claim_key),
  KEY expires_at (expires_at)
) ENGINE=InnoDB {$charset_collate};
SQL;

	$name_id_sql = <<<SQL
CREATE TABLE {$name_id} (
  claim_key binary(32) NOT NULL,
  user_id bigint(20) unsigned NOT NULL,
  created_at int(10) unsigned NOT NULL,
  PRIMARY KEY  (claim_key),
  KEY user_id (user_id)
) ENGINE=InnoDB {$charset_collate};
SQL;

	dbDelta( array( $replay_sql, $name_id_sql ) );

	if ( ! table_exists( $replay ) || ! table_exists( $name_id ) ) {
		return array(
			'ok'     => false,
			'reason' => 'create_failed',
		);
	}

	if ( ! self_test() ) {
		// Recorded so preflight can fail with the reason (status() reads it).
		update_site_option( SELF_TEST_OPTION, 'failed' );

		return array(
			'ok'     => false,
			'reason' => 'self_test_failed',
		);
	}

	update_site_option( SELF_TEST_OPTION, 'ok' );

	on_main_site(
		static function () {
			update_option( VERSION_OPTION, SCHEMA_VERSION, true );
		}
	);

	return array(
		'ok'     => true,
		'reason' => 'installed',
	);
}

/**
 * Claim a random self-test key: it must be CLAIMED, then DUPLICATE. The row
 * is deleted afterward (the purge removes it anyway if that fails).
 *
 * @internal
 * @return bool
 */
function self_test(): bool {
	global $wpdb;

	$id      = bin2hex( random_bytes( 16 ) );
	$expires = time() + 300;
	$first   = claim( KIND_SELF_TEST, $id, $expires );
	$second  = claim( KIND_SELF_TEST, $id, $expires );

	if ( is_object( $wpdb ) ) {
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- plugin-owned replay table; removes the installer's own test row from the primary (R13 fence).
		$wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE claim_key = UNHEX(%s) AND kind = %d LIMIT 1', replay_table(), replay_key( KIND_SELF_TEST, $id ), KIND_SELF_TEST ) );
	}

	return CLAIMED === $first && DUPLICATE === $second;
}

/**
 * Read-only state of the store, straight from the tables (the version option
 * is not trusted). One statement on the healthy path: it reads the oldest
 * expiry from the replay table's index and probes the NameID table, and it
 * errors when either table is missing. A failed statement is then classified
 * by unavailable_reason() (two SHOW TABLES, failure path only). Installed
 * tables whose installer self-test failed report 'self_test_failed': the
 * result install() recorded is a network option, so reading it switches no
 * site and, on a warm options cache, issues no query.
 *
 * @return array array( 'installed' => bool, 'oldest_expires_at' => int|null, 'reason' => '' | 'table_missing' | 'query_failed' | 'self_test_failed' ).
 */
function status(): array {
	global $wpdb;

	$state = array(
		'installed'         => false,
		'oldest_expires_at' => null,
		'reason'            => 'query_failed',
	);

	if ( ! is_object( $wpdb ) ) {
		return $state;
	}

	// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- plugin-owned claim tables; a diagnostic that must see the live rows, so it is not cached (R13 fence).
	$row = $wpdb->get_row( $wpdb->prepare( 'SELECT ( SELECT MIN( expires_at ) FROM %i ) AS oldest, ( SELECT 1 FROM %i LIMIT 1 ) AS name_id_probe', replay_table(), name_id_table() ), ARRAY_A );

	if ( ! is_array( $row ) || ! array_key_exists( 'oldest', $row ) ) {
		$state['reason'] = unavailable_reason();
		return $state;
	}

	$oldest = $row['oldest'];

	if ( null !== $oldest && ( ! is_string( $oldest ) || ! ctype_digit( $oldest ) ) ) {
		return $state;
	}

	$state['oldest_expires_at'] = null !== $oldest && (int) $oldest > 0 ? (int) $oldest : null;

	if ( 'failed' === get_site_option( SELF_TEST_OPTION, '' ) ) {
		$state['reason'] = 'self_test_failed';
		return $state;
	}

	$state['installed'] = true;
	$state['reason']    = '';

	return $state;
}

/**
 * Why a claim came back UNAVAILABLE: one SHOW TABLES per table, failure path
 * only. A failed SHOW reads as missing.
 *
 * @return string 'table_missing' or 'query_failed'.
 */
function unavailable_reason(): string {
	global $wpdb;

	if ( ! is_object( $wpdb ) ) {
		return 'query_failed';
	}

	if ( ! table_exists( replay_table() ) || ! table_exists( name_id_table() ) ) {
		return 'table_missing';
	}

	return 'query_failed';
}

/**
 * Drop both tables, the version option and the self-test record (plugin deleted from wp-admin).
 * Called only from uninstall.php.
 *
 * @return void
 */
function uninstall(): void {
	global $wpdb;

	if ( is_object( $wpdb ) ) {
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.DirectDatabaseQuery.SchemaChange -- removes the plugin-owned replay table when the plugin is deleted; runs only from uninstall.php (R13 fence).
		$wpdb->query( $wpdb->prepare( 'DROP TABLE IF EXISTS %i', replay_table() ) );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.DirectDatabaseQuery.SchemaChange -- removes the plugin-owned NameID claim table when the plugin is deleted; runs only from uninstall.php (R13 fence).
		$wpdb->query( $wpdb->prepare( 'DROP TABLE IF EXISTS %i', name_id_table() ) );
	}

	on_main_site(
		static function () {
			delete_option( VERSION_OPTION );
		}
	);
	delete_site_option( SELF_TEST_OPTION );
}
