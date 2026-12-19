<?php
/**
 * The plugin's only database access (R13 fence).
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
 *    KIND_REGISTRY_LOCK (8) is the try-lock on the bound-IdP registry option
 *    (key `bound-idps`, same TTL and exact-token release): Identity takes it
 *    around every read-modify-write of that option.
 *    The two-factor challenge also claims here (0.17.0 red team RT-P-03):
 *    KIND_2FA_FORM spends a challenge form token once, KIND_2FA_ATTEMPT
 *    takes one of a challenge's few code attempts, both until the
 *    challenge's own expiry.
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
 * One read reaches outside those two tables: role_holders(), a read-only
 * SELECT on WordPress's own user meta table for the network-wide
 * administrator count (red-team 0.12.1 PR-02). WP_User_Query
 * can match roles on one site only, and matching every site's capabilities
 * row through it needs a pattern on `meta_key`. This statement names the
 * keys exactly, for a bounded list of sites, and reads them through the
 * table's `meta_key` index, which it names (`FORCE INDEX`): left to choose,
 * MySQL 8.0 scanned the whole table instead (verify 0.12.1 r3 V3-03). It
 * still reads every capabilities row of those sites, so its cost follows
 * the number of accounts on them: see role_holders(). Its arguments are the
 * table name, meta keys built here from `base_prefix` and integer site IDs,
 * a pattern built here from role names (the site's role definitions,
 * escaped), and an integer limit. No request text.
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
const KIND_2FA_FORM        = 6;
const KIND_2FA_ATTEMPT     = 7;
const KIND_REGISTRY_LOCK   = 8;
const KIND_SELF_TEST       = 255;
const CLAIMED              = 'claimed';
const ALREADY_OWNED        = 'owned';
const DUPLICATE            = 'duplicate';
const UNAVAILABLE          = 'unavailable';

/** Network option holding the installer's last self-test result: 'ok' or 'failed' (status() reads it, install() writes it; a network option so a sub-site read never switches sites). */
const SELF_TEST_OPTION = 'vip_sso_store_self_test';

/**
 * The managed SP encryption keypair (SpKey in src/sp-key.php):
 * one option holding the certificate and the private key sealed at rest. Not
 * autoloaded. A site option when the plugin runs in network mode, a site's own
 * option in per-site mode and on a single site. No statement of its own: the
 * options API only, kept here with the plugin's other storage (R13).
 */
const SP_KEYPAIR_OPTION = 'vip_sso_sp_keypair';

/** Transient marking a managed keypair generation in the keypair's scope (SpKey\ensure(), red team 0.15.0 V-05). */
const SP_KEYPAIR_GENERATION_TRANSIENT = 'vip_sso_sp_key_generation';

/**
 * The managed SP signing keypair (SpKey with USE_SIGNING and
 * SpSigningKey in src/sp-signing-key.php): a second record of the same shape,
 * in its own option, so no key ever serves both jobs. Same scope and autoload
 * rules as SP_KEYPAIR_OPTION.
 */
const SP_SIGNING_KEYPAIR_OPTION = 'vip_sso_sp_signing_keypair';

/** Transient marking a managed signing keypair generation in the keypair's scope. */
const SP_SIGNING_KEYPAIR_GENERATION_TRANSIENT = 'vip_sso_sp_signing_key_generation';

/** Rows deleted per statement by release_user(), and the most statements one call issues. */
const RELEASE_BATCH       = 100;
const RELEASE_MAX_BATCHES = 10;

/** Seconds a binding lock lives if its holder dies before releasing it. */
const BINDING_LOCK_TTL = 30;

/**
 * Sites role_holders() matches in one statement: the number of meta key
 * placeholders in its statement, which is a string literal and so of a
 * fixed size. The same page size the network role fan-out uses
 * (Users\FANOUT_PAGE); tests/StoreRoleHoldersTest.php pins the three together.
 */
const ROLE_HOLDER_SITES = 200;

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
	return in_array( $kind, array( KIND_ASSERTION, KIND_LOGOUT_REQUEST, KIND_LOGOUT_RESPONSE, KIND_SIGN_IN_ANSWER, KIND_BINDING_LOCK, KIND_2FA_FORM, KIND_2FA_ATTEMPT, KIND_REGISTRY_LOCK, KIND_SELF_TEST ), true );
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
 * write and removal of that account's binding rows.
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
	if ( $user_id < 1 ) {
		return array(
			'state' => UNAVAILABLE,
			'token' => 0,
		);
	}

	return take_lock( KIND_BINDING_LOCK, (string) $user_id );
}

/**
 * Take the try-lock of one kind and id (lock_account(), lock_registry()): one
 * `INSERT IGNORE`, an expired row of a dead holder deleted first.
 *
 * @internal
 * @param int    $kind A lock KIND_* constant.
 * @param string $id   What is locked.
 * @return array array( 'state' => CLAIMED|DUPLICATE|UNAVAILABLE, 'token' => int ).
 */
function take_lock( int $kind, string $id ): array {
	$expires = time() + BINDING_LOCK_TTL;
	$state   = claim( $kind, $id, $expires );

	if ( DUPLICATE === $state && reap_lock( $kind, $id ) ) {
		$state = claim( $kind, $id, $expires );
	}

	return array(
		'state' => $state,
		'token' => CLAIMED === $state ? $expires : 0,
	);
}

/**
 * Take the lock that serializes read-modify-write of the bound-IdP registry
 * option (`vip_sso_idp_bound`, Identity\update_bound_idp_registry(), verify
 * 0.18.0 r2 R2-04). A try-lock like lock_account(): it never waits.
 *
 * @return array array( 'state' => CLAIMED|DUPLICATE|UNAVAILABLE, 'token' => int ).
 */
function lock_registry(): array {
	return take_lock( KIND_REGISTRY_LOCK, 'bound-idps' );
}

/**
 * Release the registry lock: the exact row this holder wrote (unlock_account()).
 *
 * @param int $token The token lock_registry() returned; positive.
 * @return bool True when that row was deleted.
 */
function unlock_registry( int $token ): bool {
	return release_lock( KIND_REGISTRY_LOCK, 'bound-idps', $token );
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
	return $user_id >= 1 && reap_lock( KIND_BINDING_LOCK, (string) $user_id );
}

/**
 * Delete a lock of one kind and id if it has expired.
 *
 * @internal
 * @param int    $kind A lock KIND_* constant.
 * @param string $id   What is locked.
 * @return bool True when an expired lock row was deleted.
 */
function reap_lock( int $kind, string $id ): bool {
	global $wpdb;

	if ( ! is_object( $wpdb ) || ! valid_kind( $kind ) || '' === $id ) {
		return false;
	}

	// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- plugin-owned replay table; removes one expired lock row from the primary (R13 fence).
	$result = $wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE claim_key = UNHEX(%s) AND kind = %d AND expires_at < %d LIMIT 1', replay_table(), replay_key( $kind, $id ), $kind, time() ) );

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
	return $user_id >= 1 && release_lock( KIND_BINDING_LOCK, (string) $user_id, $token );
}

/**
 * Release a lock of one kind and id: the exact row the holder wrote.
 *
 * @internal
 * @param int    $kind  A lock KIND_* constant.
 * @param string $id    What is locked.
 * @param int    $token The expiry take_lock() returned; positive.
 * @return bool True when that row was deleted.
 */
function release_lock( int $kind, string $id, int $token ): bool {
	global $wpdb;

	if ( ! is_object( $wpdb ) || ! valid_kind( $kind ) || '' === $id || $token < 1 ) {
		return false;
	}

	// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- plugin-owned replay table; a lock release must reach the primary and must never be cached (R13 fence).
	$result = $wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE claim_key = UNHEX(%s) AND kind = %d AND expires_at = %d LIMIT 1', replay_table(), replay_key( $kind, $id ), $kind, $token ) );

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
 * Null alone does not say why: no row, invalid input and an error all answer
 * it. A caller that must tell "nobody holds it" from "the store could not
 * say" passes $readable (verify 0.13.0 r3 V3-01): it is true
 * only when the statement ran without an error and answered either no row
 * or a well-formed one. The statement is the same one.
 *
 * @param string    $scope    IdP scope.
 * @param string    $hash     The NameID hash.
 * @param bool|null $readable Set to whether the claim could be read. False for invalid input, a failed
 *                            statement and a row that is not well formed.
 * @return array|null array( 'user_id' => int, 'created_at' => int ), or null for no row, invalid input or any error.
 */
function name_id_owner( string $scope, string $hash, &$readable = null ): ?array {
	global $wpdb;

	$readable = false;

	if ( ! is_object( $wpdb ) || '' === $hash ) {
		return null;
	}

	// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- plugin-owned NameID claim table; the owner must be read fresh, so it is not cached (R13 fence).
	$row = $wpdb->get_row( $wpdb->prepare( 'SELECT user_id, created_at FROM %i WHERE claim_key = UNHEX(%s)', name_id_table(), name_id_key( $scope, $hash ) ), ARRAY_A );

	// wpdb::get_row() answers null for no row and for a failed statement; the error text tells the two apart.
	if ( null === $row ) {
		$readable = '' === (string) $wpdb->last_error;

		return null;
	}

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

	$readable = true;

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
 * The user meta key that holds an account's roles on a site, as
 * wpdb::get_blog_prefix() builds it on a multisite: the base prefix for the
 * main site (ID 1), the base prefix and `{id}_` for every other.
 *
 * @param int $site_id Site ID.
 * @return string
 */
function capabilities_key( int $site_id ): string {
	global $wpdb;

	return $wpdb->base_prefix . ( $site_id > 1 ? $site_id . '_' : '' ) . 'capabilities';
}

/**
 * The pattern that finds a candidate row: a serialized capabilities row
 * with one of the names as a key, `"<name>";` followed by a value of any
 * type (`b:`, `i:`, `d:`, `s:`, `N;`, ...). The database prefilters on it;
 * PHP decides (Census\confirms_admin_level()), as WordPress reads the row: a
 * role key holds the role whatever its value (WP_User::get_role_caps()), a
 * capability key grants when its value is not empty (WP_User::has_cap()).
 * A string value equal to a name also matches here and is dropped by the
 * PHP confirm. Through verify 0.14.0 r3 the pattern was `"<name>";b:1;`, so
 * a row stored with `1`, `'1'` or `false` was never a candidate (V3-01).
 * Every character of a name that is not a letter, digit or underscore is
 * escaped, so a name is always matched literally.
 *
 * @param string[] $roles Role names.
 * @return string Empty when no usable role name is given.
 */
function role_pattern( array $roles ): string {
	$names = array();

	foreach ( $roles as $role ) {
		if ( is_string( $role ) && '' !== $role ) {
			$names[] = (string) preg_replace( '/[^A-Za-z0-9_]/', '\\\\$0', $role );
		}
	}

	$names = array_values( array_unique( $names ) );

	return $names ? '"(' . implode( '|', $names ) . ')";[A-Za-z]' : '';
}

/**
 * The accounts that hold one of these roles on any of these sites, read from
 * the capabilities rows of WordPress's user meta table. Read-only.
 *
 * One statement, no second one: an exact `meta_key IN (...)` list read
 * through the table's `meta_key` index, the role pattern on the value, and
 * at most one row more than $limit. No DISTINCT and no ORDER BY in the
 * statement: with either, MySQL 8.0 walked the whole `user_id` index in
 * order instead (every row of the table; verify 0.12.1 r3 V3-03), so the
 * rows are de-duplicated and sorted here in PHP.
 *
 * THE INDEX. `FORCE INDEX (meta_key)` names the index WordPress core creates
 * on this table on every install, single site or multisite
 * (wp-admin/includes/schema.php: `KEY meta_key (meta_key($max_index_length))`
 * in the one definition of `$wpdb->usermeta`), and that dbDelta() keeps under
 * that name on upgrade. Without the hint the optimizer may still choose a
 * full table scan when the listed keys hold a large share of the rows (it
 * did for the count statement this function used to run). On a database
 * where that index was dropped or renamed the statement fails, and a failed
 * statement is null here: the caller counts the current site and says the
 * network could not be read.
 *
 * WHAT IT COSTS. The database reads every capabilities row of the listed
 * sites (the index is a prefix of the key, and the pattern is on the value)
 * until $limit + 1 rows matched: one row per account per site, so the cost
 * grows with the number of accounts on those sites, not with the size of the
 * table. Measured by verify 0.12.1 r4 on its test database, as shipped:
 * about 1.1 s for one site that holds 1,000,000 accounts, and 2.4 to 2.7 s
 * for 200 sites that hold them. Callers on a page load cache the answer
 * (Admin\unbound_admins_notice()).
 *
 * THE LIMIT counts matching rows, not accounts: an account that holds a role
 * on several listed sites has one row for each. `more` is true when more
 * than $limit rows matched; `ids` may then be some of the accounts, not all,
 * and whether more exist is not counted.
 *
 * At most ROLE_HOLDER_SITES sites: the statement is a string literal with
 * that many key placeholders, and a shorter list repeats its first key, which
 * changes nothing in an IN list. Further site IDs are ignored; the caller
 * says so.
 *
 * @param int[]    $site_ids Site IDs, at most ROLE_HOLDER_SITES used.
 * @param string[] $roles    Role names.
 * @param int      $limit    Most matching rows to use, at least 1.
 * @return array{ids: int[], more: bool}|null `ids` ascending, each once, at
 *         most $limit; `more` true when more rows matched than $limit, so
 *         accounts may be missing from `ids`. Null for invalid input or any
 *         error.
 */
function role_holders( array $site_ids, array $roles, int $limit ): ?array {
	global $wpdb;

	$pattern = role_pattern( $roles );
	$keys    = array();

	foreach ( array_slice( array_values( $site_ids ), 0, ROLE_HOLDER_SITES ) as $site_id ) {
		if ( is_int( $site_id ) && $site_id > 0 ) {
			$keys[] = capabilities_key( $site_id );
		}
	}

	if ( ! is_object( $wpdb ) || '' === $pattern || ! $keys || $limit < 1 || ! is_string( $wpdb->usermeta ?? null ) || '' === $wpdb->usermeta ) {
		return null;
	}

	// Each key is its own argument, written out, so PHPCS can count the
	// replacements against the placeholders (the PreparedSQL sniffs are never
	// ignored in this plugin).
	$k = array_pad( $keys, ROLE_HOLDER_SITES, $keys[0] );

	// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- read-only count of administrator-level accounts across a network for preflight and the Network Settings notice; WP_User_Query cannot name several sites' capabilities keys exactly; the settings screen caches the count it shows (Admin\unbound_admins_notice()), preflight and the CLI need the current answer (R13 fence).
	$rows = $wpdb->get_col( $wpdb->prepare( 'SELECT user_id FROM %i FORCE INDEX (meta_key) WHERE meta_key IN (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s) AND meta_value REGEXP %s LIMIT %d', $wpdb->usermeta, $k[0], $k[1], $k[2], $k[3], $k[4], $k[5], $k[6], $k[7], $k[8], $k[9], $k[10], $k[11], $k[12], $k[13], $k[14], $k[15], $k[16], $k[17], $k[18], $k[19], $k[20], $k[21], $k[22], $k[23], $k[24], $k[25], $k[26], $k[27], $k[28], $k[29], $k[30], $k[31], $k[32], $k[33], $k[34], $k[35], $k[36], $k[37], $k[38], $k[39], $k[40], $k[41], $k[42], $k[43], $k[44], $k[45], $k[46], $k[47], $k[48], $k[49], $k[50], $k[51], $k[52], $k[53], $k[54], $k[55], $k[56], $k[57], $k[58], $k[59], $k[60], $k[61], $k[62], $k[63], $k[64], $k[65], $k[66], $k[67], $k[68], $k[69], $k[70], $k[71], $k[72], $k[73], $k[74], $k[75], $k[76], $k[77], $k[78], $k[79], $k[80], $k[81], $k[82], $k[83], $k[84], $k[85], $k[86], $k[87], $k[88], $k[89], $k[90], $k[91], $k[92], $k[93], $k[94], $k[95], $k[96], $k[97], $k[98], $k[99], $k[100], $k[101], $k[102], $k[103], $k[104], $k[105], $k[106], $k[107], $k[108], $k[109], $k[110], $k[111], $k[112], $k[113], $k[114], $k[115], $k[116], $k[117], $k[118], $k[119], $k[120], $k[121], $k[122], $k[123], $k[124], $k[125], $k[126], $k[127], $k[128], $k[129], $k[130], $k[131], $k[132], $k[133], $k[134], $k[135], $k[136], $k[137], $k[138], $k[139], $k[140], $k[141], $k[142], $k[143], $k[144], $k[145], $k[146], $k[147], $k[148], $k[149], $k[150], $k[151], $k[152], $k[153], $k[154], $k[155], $k[156], $k[157], $k[158], $k[159], $k[160], $k[161], $k[162], $k[163], $k[164], $k[165], $k[166], $k[167], $k[168], $k[169], $k[170], $k[171], $k[172], $k[173], $k[174], $k[175], $k[176], $k[177], $k[178], $k[179], $k[180], $k[181], $k[182], $k[183], $k[184], $k[185], $k[186], $k[187], $k[188], $k[189], $k[190], $k[191], $k[192], $k[193], $k[194], $k[195], $k[196], $k[197], $k[198], $k[199], $pattern, $limit + 1 ) );

	// wpdb::get_col() answers an empty list for a failed query too; the error
	// text tells the two apart. An error is never read as "no accounts".
	if ( ! is_array( $rows ) || '' !== (string) $wpdb->last_error ) {
		return null;
	}

	$ids = array();

	foreach ( $rows as $row ) {
		if ( ! is_scalar( $row ) || ! ctype_digit( (string) $row ) || (int) $row < 1 ) {
			return null;
		}

		$ids[ (int) $row ] = (int) $row;
	}

	$ids = array_values( $ids );
	sort( $ids );

	return array(
		'ids'  => array_slice( $ids, 0, $limit ),
		'more' => count( $rows ) > $limit,
	);
}

/**
 * The database's error text for the last statement, '' when it succeeded.
 * No statement: it reads `wpdb::$last_error`, so the census can tell a
 * missing `meta_key` index from a passing error right after role_holders()
 * returned null (Census\read_error_kind()). Read it before any other query.
 *
 * @return string
 */
function last_read_error(): string {
	global $wpdb;

	return is_object( $wpdb ) ? (string) ( $wpdb->last_error ?? '' ) : '';
}

/**
 * Send this request's later reads to the primary database when the drop-in
 * offers it (VIP's HyperDB: `send_reads_to_masters()`); nothing elsewhere.
 * Used before a read that must be current, the registry's fresh read and the
 * holder lookup (verify 0.18.0 r3 R3-02). Rare paths only.
 *
 * @return void
 */
function reads_to_primary(): void {
	global $wpdb;

	if ( is_object( $wpdb ) && method_exists( $wpdb, 'send_reads_to_masters' ) ) {
		$wpdb->send_reads_to_masters();
	}
}

/**
 * Whether any account has a user meta row with this key and value: one
 * `SELECT 1 ... LIMIT 1` on the table's `meta_key` index, which the statement
 * names (as role_holders() does). No SQL_CALC_FOUND_ROWS, no ORDER BY, no
 * user query, so a `pre_get_users` filter cannot hide a holder (verify 0.18.0
 * r2 R2-04, R2-05). For Identity\unloaded_bound_idps(): the entity ID of an
 * additional IdP an account was bound under. Arguments are two strings from
 * the plugin's own registry, never request text.
 *
 * @param string $meta_key   Meta key; non-empty.
 * @param string $meta_value Meta value; non-empty.
 * @return bool|null True when a row exists, false when none, null on invalid input or any error (a caller treats null as "still held").
 */
function meta_value_held( string $meta_key, string $meta_value ): ?bool {
	global $wpdb;

	reads_to_primary();

	if ( ! is_object( $wpdb ) || '' === $meta_key || '' === $meta_value || ! is_string( $wpdb->usermeta ?? null ) || '' === $wpdb->usermeta ) {
		return null;
	}

	// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- read-only existence check on WordPress's user meta table; WP_User_Query adds found-rows counting and ordering and runs user filters, and the answer must be current (R13 fence).
	$rows = $wpdb->get_col( $wpdb->prepare( 'SELECT 1 FROM %i FORCE INDEX (meta_key) WHERE meta_key = %s AND meta_value = %s LIMIT 1', $wpdb->usermeta, $meta_key, $meta_value ) );

	if ( ! is_array( $rows ) || '' !== (string) $wpdb->last_error ) {
		return null;
	}

	return array() !== $rows;
}

/**
 * How many accounts have a user meta row with this key whose value is not one
 * of the given values, from a bounded look: one statement whose derived table
 * reads at most `$scan` rows of the `meta_key` index range (named with FORCE
 * INDEX, in index order: no sort, so the rows read stay capped), and whose outer part counts how many of those
 * rows were read and how many hold a value outside the list. The values go in
 * as one newline-delimited string the statement looks the row's value up in
 * (an entity ID is trimmed text with no line break), so the statement text is
 * fixed whatever the list's length. Rows examined are bounded, not only rows
 * returned. For Preflight\stale_primary_bindings(). Arguments come from the
 * plugin's own configuration, never request text.
 *
 * @param string   $meta_key Meta key; non-empty.
 * @param string[] $known    Values that do not count; non-empty, none empty or holding a line break.
 * @param int      $scan     Most rows to examine; at least 1.
 * @return array{found: int, scanned: int, truncated: bool}|null Null on invalid input or any error. `truncated`: the scan reached its row limit, so later rows were not looked at.
 */
function meta_values_outside( string $meta_key, array $known, int $scan ): ?array {
	global $wpdb;

	reads_to_primary();

	$known = array_values( array_unique( array_map( 'strval', $known ) ) );

	if ( ! is_object( $wpdb ) || '' === $meta_key || array() === $known || $scan < 1 || ! is_string( $wpdb->usermeta ?? null ) || '' === $wpdb->usermeta ) {
		return null;
	}

	foreach ( $known as $value ) {
		if ( '' === $value || false !== strpbrk( $value, "\r\n" ) ) {
			return null;
		}
	}

	$list = "\n" . implode( "\n", $known ) . "\n";

	// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- read-only, bounded count on WordPress's user meta table for a preflight warning; WP_User_Query adds found-rows counting and ordering and runs user filters, and the answer must be current (R13 fence).
	$row = $wpdb->get_row( $wpdb->prepare( 'SELECT COUNT(*) AS scanned, COALESCE( SUM( INSTR( %s, CONCAT( CHAR(10), t.meta_value, CHAR(10) ) ) = 0 ), 0 ) AS outside FROM ( SELECT meta_value FROM %i FORCE INDEX (meta_key) WHERE meta_key = %s LIMIT %d ) AS t', $list, $wpdb->usermeta, $meta_key, $scan ), ARRAY_A );

	if ( ! is_array( $row ) || '' !== (string) $wpdb->last_error || ! isset( $row['scanned'], $row['outside'] ) || ! ctype_digit( (string) $row['scanned'] ) || ! ctype_digit( (string) $row['outside'] ) ) {
		return null;
	}

	return array(
		'found'     => (int) $row['outside'],
		'scanned'   => (int) $row['scanned'],
		'truncated' => (int) $row['scanned'] >= $scan,
	);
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

/**
 * Whether the managed SP keypair lives in a site option (network mode on a
 * multisite) rather than in the current site's own option. The same switch
 * setting() reads.
 *
 * @internal
 * @return bool
 */
function sp_keypair_is_network(): bool {
	return is_multisite() && (bool) apply_filters( 'wpsimplesaml_network_activated', false );
}

/**
 * The option holding a managed SP keypair: the encryption one, or with
 * `signing` the signing one. Nothing else names either option.
 *
 * @internal
 * @param string $purpose `encryption` or `signing`.
 * @return string
 */
function sp_key_option( string $purpose ): string {
	return 'signing' === $purpose ? SP_SIGNING_KEYPAIR_OPTION : SP_KEYPAIR_OPTION;
}

/**
 * The generation-marker transient of a managed SP keypair.
 *
 * @internal
 * @param string $purpose `encryption` or `signing`.
 * @return string
 */
function sp_key_generation_transient( string $purpose ): string {
	return 'signing' === $purpose ? SP_SIGNING_KEYPAIR_GENERATION_TRANSIENT : SP_KEYPAIR_GENERATION_TRANSIENT;
}

/**
 * Read the managed SP keypair option.
 *
 * A miss is never cached (the peek_sign_in_row() pattern): with `$fresh`, the
 * row is read from the database itself, so a request that has just lost a
 * generation race, or runs on a replica that has not caught up, does not
 * trust a cached "no such option". Without it, core's cached read.
 *
 * @internal
 * @param bool   $fresh Read past the options cache.
 * @param string $purpose   `encryption` (the default) or `signing`.
 * @return mixed The stored value, null when there is no row.
 */
function sp_keypair_read( bool $fresh = false, string $purpose = 'encryption' ) {
	if ( sp_keypair_is_network() ) {
		if ( $fresh && function_exists( 'get_current_network_id' ) ) {
			wp_cache_delete( get_current_network_id() . ':notoptions', 'site-options' );
		}

		return get_site_option( sp_key_option( $purpose ), null );
	}

	$installing = null;

	try {
		if ( $fresh ) {
			// While core is "installing", get_option() reads the row straight from the table and caches nothing.
			$installing = wp_installing( true );
		}

		return get_option( sp_key_option( $purpose ), null );
	} finally {
		if ( null !== $installing ) {
			wp_installing( $installing );
		}
	}
}

/**
 * Add the managed SP keypair option when there is none. Add-only: an existing
 * row is never replaced here, so two requests that generated a keypair at once
 * cannot each keep their own; the caller reads the row back and uses what is
 * stored (SpKey\ensure()).
 *
 * @internal
 * @param array  $record The record (SpKey\record()).
 * @param string $purpose    `encryption` (the default) or `signing`.
 * @return bool True when this call wrote the row.
 */
function sp_keypair_add( array $record, string $purpose = 'encryption' ): bool {
	if ( sp_keypair_is_network() ) {
		return (bool) add_site_option( sp_key_option( $purpose ), $record );
	}

	return (bool) add_option( sp_key_option( $purpose ), $record, '', false );
}

/**
 * Replace the managed SP keypair option: rotation only (`wp vip-sso sp-key
 * rotate`), which runs in WP-CLI and never in a request that anybody can make.
 *
 * @internal
 * @param array  $record The record.
 * @param string $purpose    `encryption` (the default) or `signing`.
 * @return bool True when the row now holds the record.
 */
function sp_keypair_replace( array $record, string $purpose = 'encryption' ): bool {
	$option = sp_key_option( $purpose );

	if ( sp_keypair_is_network() ) {
		update_site_option( $option, $record );

		return get_site_option( $option, null ) === $record;
	}

	update_option( $option, $record, false );

	return get_option( $option, null ) === $record;
}

/**
 * Delete the managed SP keypair option in the scope the plugin runs in.
 *
 * @internal
 * @param string $purpose `encryption` (the default) or `signing`.
 * @return void
 */
function sp_keypair_delete( string $purpose = 'encryption' ): void {
	if ( sp_keypair_is_network() ) {
		delete_site_option( sp_key_option( $purpose ) );

		return;
	}

	delete_option( sp_key_option( $purpose ) );
}

/**
 * Network options of the store that Preflight\run() primes with the rest in
 * one query (Preflight\network_options_to_prime(), verify 0.15.0 r1 F-02):
 * the managed SP keypair, read through get_site_option() in network mode.
 *
 * @internal
 * @return string[]
 */
function network_options_to_prime(): array {
	return array( SP_KEYPAIR_OPTION, SP_SIGNING_KEYPAIR_OPTION );
}

/**
 * The managed keypair's generation marker (SpKey\ensure()) in the keypair's
 * scope: a site transient in network mode, the site's own transient otherwise.
 *
 * @internal
 * @param string $purpose `encryption` (the default) or `signing`.
 * @return string|false `generating`, `failed`, or false when none.
 */
function sp_keypair_generation_marker( string $purpose = 'encryption' ) {
	$name  = sp_key_generation_transient( $purpose );
	$value = sp_keypair_is_network() ? get_site_transient( $name ) : get_transient( $name );

	return is_string( $value ) ? $value : false;
}

/**
 * Set the managed keypair's generation marker for $seconds.
 *
 * @internal
 * @param string $value   `generating` or `failed`.
 * @param int    $seconds Lifetime.
 * @param string $purpose     `encryption` (the default) or `signing`.
 * @return void
 */
function sp_keypair_set_generation_marker( string $value, int $seconds, string $purpose = 'encryption' ): void {
	if ( sp_keypair_is_network() ) {
		set_site_transient( sp_key_generation_transient( $purpose ), $value, $seconds );

		return;
	}

	set_transient( sp_key_generation_transient( $purpose ), $value, $seconds );
}

/**
 * Remove the managed keypair's generation marker.
 *
 * @internal
 * @param string $purpose `encryption` (the default) or `signing`.
 * @return void
 */
function sp_keypair_clear_generation_marker( string $purpose = 'encryption' ): void {
	if ( sp_keypair_is_network() ) {
		delete_site_transient( sp_key_generation_transient( $purpose ) );

		return;
	}

	delete_transient( sp_key_generation_transient( $purpose ) );
}

/**
 * Delete both managed SP keypair options (encryption and signing) of the
 * current site, and on a network the site options too. Plugin uninstall only,
 * which clears every site.
 *
 * @internal
 * @param bool $network Also delete the network's site option.
 * @return void
 */
function sp_keypair_delete_everywhere( bool $network = false ): void {
	foreach ( array( 'encryption', 'signing' ) as $purpose ) {
		delete_option( sp_key_option( $purpose ) );

		if ( $network ) {
			delete_site_option( sp_key_option( $purpose ) );
		}
	}
}
