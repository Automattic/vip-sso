<?php
/**
 * Administrator census: how many administrator-level accounts are not bound,
 * counted by a cron job and kept as a snapshot, so no page load counts
 * (PA-vip-sso-172, 0.14.0 plan section 3.1).
 *
 * THE SNAPSHOT. One value per scope, numbers only (no account ID, login or
 * email): `{v, unbound, total, scope, sites_examined, sites_total, complete,
 * more, read_error, computed_at, generation}`. In network mode (a multisite
 * whose settings live on Network Settings) it is the site option
 * SNAPSHOT_OPTION and counts the whole network; on a single site and on a
 * multisite in per-site mode it is that site's option, not autoloaded, and
 * counts that site. A run's cursor and partial counts live in
 * PROGRESS_OPTION in the same store and are deleted when the run completes.
 *
 * THE GENERATION TOKEN, not a counter. GENERATION_OPTION (a site option on
 * any multisite, so per-site snapshots go stale together; an option on a
 * single site) is a random token written again by every bump(). A job
 * records the token it read at its start and writes its snapshot only when
 * the token is still that one, so a bump can never be lost to a concurrent
 * increment: any change after the job started leaves its result stale. A
 * snapshot is stale too after CENSUS_MAX_AGE (a direct capability grant
 * removed is not seen by any hook), when its read failed, and whenever the
 * token reads as absent: '' never vouches for a snapshot. The first job run
 * writes a token when there is none, so the steady state always has one.
 *
 * CORE'S `notoptions` RACE (verify 0.14.0 r1 V1-05). Core keeps one
 * `notoptions` cache entry per site (per network for site options) and
 * writes it back whole on every miss. A request that read it while it still
 * listed the token, then missed another option after a bump had added the
 * token and dropped it from the list, writes the old list back: on a
 * persistent cache the token then reads as absent although its row and its
 * cache entry hold it, and the next update_site_option() takes core's add
 * path and inserts a second row. So every read and write of the census
 * options here first drops the name from `notoptions` when a persistent
 * cache lists it (reveal()), which costs one cache read and no statement.
 *
 * THE COUNT. One pager for the job (run_job()) and for the CLI
 * (count_live()): the main site alone first (network mode) or the current
 * site (otherwise), then the other sites 200 at a time by ID, each page one
 * Store\role_holders() statement with the administrator-level role names and
 * capability names (a direct `manage_options` grant is found), at most
 * MAX_EXAMINED matching rows in all. Each new candidate is confirmed in PHP
 * by confirms_admin_level(), so a serialized string that only looks like a
 * grant is not counted, and the answer is the one sign-in gives
 * (Identity\holds_admin_role_elsewhere()). Then the Super Admins, once.
 * No new statement: role_holders(), the Super Admin query and the binding
 * meta chunks are the existing ones, on more pages.
 *
 * INVALIDATION. bump() on a binding change of an administrator-level account
 * (Identity's five binding writers), on a role change that has an
 * administrator-level role on either side, on a capabilities row written
 * with an administrator-level role or capability granted (an importer, or
 * `wp user meta update`, writes roles this way), and on Super Admin, account
 * and site changes. A subscriber created at sign-in writes no token.
 *
 * ONE COUNT AT A TIME, AND IT FINISHES (verify 0.14.0 r1 V1-06). A run claims
 * the stored progress until CLAIM_GRACE seconds past its budget; a second
 * runner that finds a live claim leaves it alone and only books a run for
 * when the claim lapses (in case its holder died). A bump during a count
 * does not send it back to the start: the count finishes under the token it
 * began with, its snapshot is stale on arrival (the old numbers are never
 * shown as current), and one more run counts under the new token. So a
 * network that changes more often than a full count takes still gets a
 * snapshot at most one count old.
 *
 * Reads tolerate replica lag: the next bump corrects it. The cross-process
 * guarantees (a concurrent bump seen by a running job, a second run seen by
 * the first) hold with a persistent object cache, as on VIP.
 *
 * @package WPVIP\SSO
 */

namespace WPVIP\SSO\Census;

use function WPVIP\SSO\Identity\binding_overview;
use function WPVIP\SSO\Identity\counts_network_wide;
use function WPVIP\SSO\Identity\is_privileged;
use function WPVIP\SSO\Identity\network_admin_role_names;
use function WPVIP\SSO\Identity\super_admin_ids;
use function WPVIP\SSO\Preflight\grants_admin;
use function WPVIP\SSO\Store\capabilities_key;
use function WPVIP\SSO\Store\last_read_error;
use function WPVIP\SSO\Store\on_main_site;
use function WPVIP\SSO\Store\role_holders;

use const WPVIP\SSO\Identity\MAX_EXAMINED;
use const WPVIP\SSO\Preflight\ADMIN_LEVEL_CAPS;
use const WPVIP\SSO\Store\ROLE_HOLDER_SITES;

/** The snapshot: a site option in network mode, else an option (autoload off). */
const SNAPSHOT_OPTION = 'vip_sso_census';

/** A run's cursor and partial counts, in the snapshot's store; deleted when a run completes. */
const PROGRESS_OPTION = 'vip_sso_census_progress';

/** The generation token: a site option on a multisite (any mode), else an option. */
const GENERATION_OPTION = 'vip_sso_census_generation';

/** The census job (a single event that books itself again while it pages). */
const JOB_HOOK = 'vip_sso_census';

/** The snapshot and progress shape version. */
const SNAPSHOT_VERSION = 1;

/** Seconds one job run pages for: the network role fan-out's budget (Users\FANOUT_JOB_SECONDS). */
const CENSUS_JOB_SECONDS = 20.0;

/** Seconds `wp vip-sso preflight` and `bindings` count live for (count_live()). */
const CENSUS_CLI_SECONDS = 120;

/** Seconds after which a snapshot is stale whatever its token (24 hours). */
const CENSUS_MAX_AGE = 86400;

/** Seconds out a bump books the job, so a burst of changes is counted once. */
const BUMP_DELAY = 60;

/** Seconds past its budget a run's claim on the progress lasts (one statement can run past the budget). */
const CLAIM_GRACE = 60;

/** Account IDs per binding meta chunk (Identity\binding_overview() reads 500 per query). */
const CHUNK = 500;

/** The capabilities meta key shape Identity\holds_admin_role_elsewhere() reads. */
const CAPABILITIES_KEY_PATTERN = '/^[A-Za-z0-9_]+capabilities$/';

/**
 * Whether the census counts the whole network (network mode on a multisite).
 *
 * @return bool
 */
function network_scope() {
	return counts_network_wide();
}

/**
 * Read a value from the snapshot's store.
 *
 * @param string $name Option name.
 * @return mixed False when absent.
 */
function read_value( $name ) {
	$network = network_scope();

	reveal( $name, $network );

	return $network ? get_site_option( $name, false ) : get_option( $name, false );
}

/**
 * Write a value to the snapshot's store, never autoloaded.
 *
 * @param string $name  Option name.
 * @param mixed  $value Value.
 */
function write_value( $name, $value ) {
	reveal( $name, network_scope() );

	if ( network_scope() ) {
		update_site_option( $name, $value );
	} else {
		update_option( $name, $value, false );
	}
}

/**
 * Delete a value from the snapshot's store.
 *
 * @param string $name Option name.
 */
function delete_value( $name ) {
	reveal( $name, network_scope() );

	if ( network_scope() ) {
		delete_site_option( $name );
	} else {
		delete_option( $name );
	}
}

/**
 * Drop an option name from core's `notoptions` cache entry when a persistent
 * object cache lists it, so core reads the row (or its cache entry) instead
 * of answering "absent" from a list another request wrote back stale (see
 * the file header). Without a persistent cache the list lives in this
 * request only and cannot be stale, so nothing is read. One cache read; a
 * cache write only when the name is listed.
 *
 * @param string $name    Option name.
 * @param bool   $network A site option (the network's list) or an option (the site's).
 */
function reveal( $name, $network ) {
	if ( ! wp_using_ext_object_cache() ) {
		return;
	}

	$key        = $network ? get_current_network_id() . ':notoptions' : 'notoptions';
	$group      = $network ? 'site-options' : 'options';
	$notoptions = wp_cache_get( $key, $group );

	if ( is_array( $notoptions ) && isset( $notoptions[ $name ] ) ) {
		unset( $notoptions[ $name ] );
		wp_cache_set( $key, $notoptions, $group );
	}
}

/**
 * The current generation token, '' when there is none yet.
 *
 * @return string
 */
function generation() {
	$network = is_multisite();

	reveal( GENERATION_OPTION, $network );

	$token = $network ? get_site_option( GENERATION_OPTION, '' ) : get_option( GENERATION_OPTION, '' );

	return is_string( $token ) && 1 === preg_match( '/\A[0-9a-f]{32}\z/', $token ) ? $token : '';
}

/**
 * Write a new generation token (a site option on a multisite, else an
 * option, never autoloaded). reveal() first, so core updates the row it has
 * instead of inserting a second one.
 *
 * @return string The token written.
 */
function write_generation() {
	$token   = bin2hex( random_bytes( 16 ) );
	$network = is_multisite();

	reveal( GENERATION_OPTION, $network );

	if ( $network ) {
		update_site_option( GENERATION_OPTION, $token );
	} else {
		update_option( GENERATION_OPTION, $token, false );
	}

	return $token;
}

/**
 * Mark every snapshot stale and book one job if none is booked: one token
 * write, then a cron read (and a cron write when no job is booked).
 */
function bump() {
	write_generation();

	book( BUMP_DELAY );
}

/**
 * Book one job if none is booked: on the main site in network mode, else on
 * the current site.
 *
 * @param int $delay Seconds from now.
 * @return bool True when a job is booked (now or already).
 */
function book( $delay = BUMP_DELAY ) {
	$book = static function () use ( $delay ) {
		if ( wp_next_scheduled( JOB_HOOK ) ) {
			return true;
		}

		return true === wp_schedule_single_event( time() + max( 0, (int) $delay ), JOB_HOOK );
	};

	return (bool) ( network_scope() ? on_main_site( $book ) : $book() );
}

/**
 * Book the job if none is booked, with no token write: for a settings screen
 * that finds no snapshot or a stale one (PA-vip-sso-173). The caller checks
 * the capability.
 *
 * @return bool
 */
function ensure_booked() {
	return book( 0 );
}

/**
 * A stored snapshot in its exact shape, or null for anything else.
 *
 * @param mixed $stored Stored value.
 * @return array|null
 */
function valid_snapshot( $stored ) {
	if ( ! is_array( $stored ) || SNAPSHOT_VERSION !== ( $stored['v'] ?? null ) ) {
		return null;
	}

	foreach ( array( 'unbound', 'total', 'sites_examined', 'sites_total', 'computed_at' ) as $key ) {
		if ( ! is_int( $stored[ $key ] ?? null ) || $stored[ $key ] < 0 ) {
			return null;
		}
	}

	foreach ( array( 'complete', 'more' ) as $key ) {
		if ( ! is_bool( $stored[ $key ] ?? null ) ) {
			return null;
		}
	}

	if ( ! in_array( $stored['scope'] ?? null, array( 'network', 'site' ), true ) || ! in_array( $stored['read_error'] ?? null, array( '', 'permanent', 'transient' ), true ) || ! is_string( $stored['generation'] ?? null ) ) {
		return null;
	}

	return array(
		'v'              => SNAPSHOT_VERSION,
		'unbound'        => $stored['unbound'],
		'total'          => $stored['total'],
		'scope'          => $stored['scope'],
		'sites_examined' => $stored['sites_examined'],
		'sites_total'    => $stored['sites_total'],
		'complete'       => $stored['complete'],
		'more'           => $stored['more'],
		'read_error'     => $stored['read_error'],
		'computed_at'    => $stored['computed_at'],
		'generation'     => $stored['generation'],
	);
}

/**
 * The stored snapshot for the current scope, or null when there is none (or
 * it is of another shape or scope). One option read; nothing is counted.
 *
 * @return array|null
 */
function snapshot() {
	$snapshot = valid_snapshot( read_value( SNAPSHOT_OPTION ) );

	if ( null === $snapshot || ( network_scope() ? 'network' : 'site' ) !== $snapshot['scope'] ) {
		return null;
	}

	return $snapshot;
}

/**
 * Whether a snapshot no longer says how things stand: written under another
 * generation token, read while the token reads as absent ('' vouches for
 * nothing, V1-05), older than CENSUS_MAX_AGE, or from a read that failed.
 *
 * @param array $snapshot A snapshot() value.
 * @return bool
 */
function is_stale( array $snapshot ) {
	$token = generation();

	return '' === $token
		|| ( $snapshot['generation'] ?? null ) !== $token
		|| time() - (int) ( $snapshot['computed_at'] ?? 0 ) > CENSUS_MAX_AGE
		|| '' !== ( $snapshot['read_error'] ?? '' );
}

/**
 * Whether a reader that found this snapshot should book a run: it is stale,
 * and not only because its read failed for good. A `permanent` read error
 * (the `meta_key` index is missing) under the current token and inside
 * CENSUS_MAX_AGE books nothing, since the job would fail the same way; the
 * next bump or the age books one. Pure apart from the token read.
 *
 * @param array $snapshot A snapshot() value.
 * @return bool
 */
function needs_recount( array $snapshot ) {
	if ( ! is_stale( $snapshot ) ) {
		return false;
	}

	return 'permanent' !== ( $snapshot['read_error'] ?? '' ) || is_stale( array( 'read_error' => '' ) + $snapshot );
}

/**
 * Whether a failed read can succeed on a retry: `permanent` when the
 * database says the `meta_key` index Store\role_holders() names is missing
 * (MySQL error 1176), else `transient`. Pure.
 *
 * @param string $last_error The database's error text.
 * @return string
 */
function read_error_kind( $last_error ) {
	return 1 === preg_match( '/Key .* doesn\'t exist in table|\b1176\b/i', (string) $last_error ) ? 'permanent' : 'transient';
}

/**
 * Whether an account's capabilities rows make it administrator-level, by
 * WordPress core's rule, the one Identity\holds_admin_role_elsewhere() uses
 * at sign-in: a row on one of $site_keys holds a role of $role_names when
 * the role is a key, whatever its value (WP_User::get_role_caps()), and
 * grants an ADMIN_LEVEL_CAPS capability when its value is not empty
 * (WP_User::has_cap(): `1` and `'1'` grant, `false`, `0`, `'0'` and `''` do
 * not). A string value equal to a role name, a value that is not an array
 * and a key not in $site_keys do not count. Through verify 0.14.0 r3 a role
 * stored as `false` or `0` did not count here (V3-01). Pure.
 *
 * @param array    $meta       Capabilities meta key => decoded value.
 * @param string[] $role_names Administrator-level role names.
 * @param string[] $site_keys  The capabilities keys to judge.
 * @return bool
 */
function confirms_admin_level( array $meta, array $role_names, array $site_keys ) {
	foreach ( $site_keys as $key ) {
		$caps = $meta[ $key ] ?? null;

		if ( ! is_array( $caps ) || 1 !== preg_match( CAPABILITIES_KEY_PATTERN, (string) $key ) ) {
			continue;
		}

		foreach ( $caps as $name => $granted ) {
			if ( in_array( (string) $name, $role_names, true ) || ( ! empty( $granted ) && in_array( (string) $name, ADMIN_LEVEL_CAPS, true ) ) ) {
				return true;
			}
		}
	}

	return false;
}

/**
 * A fresh count for the current scope.
 *
 * @param string $generation The token it is counted under.
 * @param int    $cap        Most matching capabilities rows to read.
 * @return array
 */
function new_state( $generation, $cap ) {
	$network = network_scope();

	return array(
		'v'              => SNAPSHOT_VERSION,
		'generation'     => (string) $generation,
		'run'            => '',
		'scope'          => $network ? 'network' : 'site',
		'site'           => (int) ( $network ? get_main_site_id() : get_current_blog_id() ),
		'phase'          => 'first',
		'offset'         => 0,
		'rows_left'      => max( 1, min( MAX_EXAMINED, (int) $cap ) ),
		'seen'           => array(),
		'total'          => 0,
		'unbound'        => 0,
		'sites_examined' => 0,
		'more'           => false,
		'read_error'     => '',
	);
}

/**
 * Count one account, already confirmed administrator-level.
 *
 * @param array      $state    Count.
 * @param int        $id       Account.
 * @param array      $row      Its Identity\binding_overview() row.
 * @param array|null $overview Collected rows (count_live()), or null.
 * @return array
 */
function count_account( array $state, $id, array $row, ?array &$overview ) {
	$state['seen'][ (int) $id ] = true;
	++$state['total'];

	if ( 'unbound' === ( $row['status'] ?? '' ) ) {
		++$state['unbound'];
	}

	if ( null !== $overview ) {
		$overview[ (int) $id ] = $row;
	}

	return $state;
}

/**
 * One page of sites: one role_holders() statement, then the new candidates'
 * meta in chunks, each confirmed before it is counted.
 *
 * @param array      $state    Count.
 * @param int[]      $site_ids At most ROLE_HOLDER_SITES sites.
 * @param array|null $overview Collected rows, or null.
 * @return array
 */
function examine_sites( array $state, array $site_ids, ?array &$overview ) {
	if ( $state['rows_left'] < 1 ) {
		$state['more'] = true;
		return $state;
	}

	$roles   = network_admin_role_names();
	$holders = role_holders( $site_ids, array_values( array_unique( array_merge( $roles, ADMIN_LEVEL_CAPS ) ) ), $state['rows_left'] );

	if ( null === $holders ) {
		// Read before any other query can replace the error text.
		$state['read_error'] = read_error_kind( last_read_error() );
		return $state;
	}

	$state['sites_examined'] += count( $site_ids );
	$state['rows_left']      -= count( $holders['ids'] );
	$state['more']            = $state['more'] || $holders['more'];

	$keys = array();

	foreach ( $site_ids as $site_id ) {
		$keys[ capabilities_key( (int) $site_id ) ] = true;
	}

	$new = array_values( array_filter( $holders['ids'], static fn( $id ) => ! isset( $state['seen'][ $id ] ) ) );

	foreach ( array_chunk( $new, CHUNK ) as $chunk ) {
		$rows = binding_overview( $chunk );

		foreach ( $chunk as $id ) {
			$meta = array();

			foreach ( array_keys( (array) get_user_meta( $id ) ) as $key ) {
				if ( isset( $keys[ $key ] ) ) {
					$meta[ $key ] = get_user_meta( $id, $key, true );
				}
			}

			if ( isset( $rows[ $id ] ) && confirms_admin_level( $meta, $roles, array_keys( $keys ) ) ) {
				$state = count_account( $state, $id, $rows[ $id ], $overview );
			}
		}
	}

	return $state;
}

/**
 * One step of a count: a page of sites, or the Super Admins.
 *
 * @param array      $state    Count.
 * @param array|null $overview Collected rows, or null.
 * @return array
 */
function step( array $state, ?array &$overview ) {
	if ( 'first' === $state['phase'] ) {
		$state          = examine_sites( $state, array( $state['site'] ), $overview );
		$state['phase'] = 'network' === $state['scope'] ? 'others' : 'super';
	} elseif ( 'others' === $state['phase'] ) {
		$requested = ROLE_HOLDER_SITES + 1;
		$raw       = array_map(
			'intval',
			(array) get_sites(
				array(
					'network_id' => get_current_network_id(),
					'fields'     => 'ids',
					'number'     => $requested,
					'offset'     => $state['offset'],
					'orderby'    => 'id',
					'order'      => 'ASC',
				)
			)
		);
		$sites     = array();
		$used      = 0;

		foreach ( $raw as $site_id ) {
			++$used;

			if ( $site_id !== $state['site'] ) {
				$sites[] = $site_id;
			}

			if ( count( $sites ) === ROLE_HOLDER_SITES ) {
				break;
			}
		}

		if ( $sites ) {
			$state = examine_sites( $state, $sites, $overview );
		}

		$state['offset'] += $used;

		// A short page is the last one; a full page may have more after it.
		if ( count( $raw ) < $requested && count( $raw ) === $used ) {
			$state['phase'] = 'super';
		}
	} else {
		$new = array_values( array_filter( super_admin_ids(), static fn( $id ) => ! isset( $state['seen'][ $id ] ) ) );

		foreach ( array_chunk( $new, CHUNK ) as $chunk ) {
			foreach ( binding_overview( $chunk ) as $id => $row ) {
				$state = count_account( $state, $id, $row, $overview );
			}
		}

		$state['phase'] = 'done';
	}

	// A failed read or the row cap ends the walk of the sites.
	if ( '' !== $state['read_error'] ) {
		$state['phase'] = 'done';
	} elseif ( $state['more'] && in_array( $state['phase'], array( 'first', 'others' ), true ) ) {
		$state['phase'] = 'super';
	}

	return $state;
}

/**
 * Step a count until it is done or $budget seconds have passed; at least one
 * step, so every run moves.
 *
 * @param array      $state    Count.
 * @param float      $budget   Seconds.
 * @param array|null $overview Collected rows, or null.
 * @return array
 */
function advance( array $state, $budget, ?array &$overview = null ) {
	$start = microtime( true );

	do {
		$state = step( $state, $overview );
	} while ( 'done' !== $state['phase'] && microtime( true ) - $start < $budget );

	return $state;
}

/**
 * The snapshot fields of a count.
 *
 * @param array $state Count.
 * @return array
 */
function summary( array $state ) {
	$done        = 'done' === $state['phase'] && '' === $state['read_error'];
	$sites_total = $state['sites_examined'];

	// Counted only when the walk did not reach the last site.
	if ( 'network' === $state['scope'] && ( ! $done || $state['more'] ) ) {
		$sites_total = max(
			$sites_total,
			(int) get_sites(
				array(
					'network_id' => get_current_network_id(),
					'count'      => true,
				)
			)
		);
	}

	return array(
		'v'              => SNAPSHOT_VERSION,
		'unbound'        => (int) $state['unbound'],
		'total'          => (int) $state['total'],
		'scope'          => $state['scope'],
		'sites_examined' => (int) $state['sites_examined'],
		'sites_total'    => (int) $sites_total,
		'complete'       => $done,
		'more'           => (bool) $state['more'],
		'read_error'     => $state['read_error'],
		'computed_at'    => time(),
		'generation'     => $state['generation'],
	);
}

/**
 * The stored progress of a run, or null.
 *
 * @return array|null
 */
function load_progress() {
	$stored = read_value( PROGRESS_OPTION );

	if ( ! is_array( $stored ) || SNAPSHOT_VERSION !== ( $stored['v'] ?? null ) || ! is_string( $stored['seen'] ?? null ) || ! in_array( $stored['phase'] ?? null, array( 'first', 'others', 'super' ), true ) ) {
		return null;
	}

	$packed = base64_decode( $stored['seen'], true );

	if ( false === $packed || 0 !== strlen( $packed ) % 4 ) {
		return null;
	}

	$stored['seen'] = '' === $packed ? array() : array_fill_keys( array_values( (array) unpack( 'N*', $packed ) ), true );

	return $stored;
}

/**
 * Store a run's progress: the IDs seen as packed 32-bit ints.
 *
 * @param array $state Count.
 */
function save_progress( array $state ) {
	$state['seen'] = base64_encode( pack( 'N*', ...array_keys( $state['seen'] ) ) );

	write_value( PROGRESS_OPTION, $state );
}

/**
 * Whether stored progress is claimed by a run that may still be paging: its
 * claim lasts until `claim_until` (the run's budget plus CLAIM_GRACE). A run
 * releases its claim when it stores progress at its end. Pure apart from the
 * clock.
 *
 * @param array $progress A load_progress() value.
 * @return bool
 */
function claim_is_live( array $progress ) {
	return '' !== (string) ( $progress['run'] ?? '' ) && (int) ( $progress['claim_until'] ?? 0 ) > time();
}

/**
 * Cron: one run of the census job.
 *
 * - No token yet (a new install, before any bump): writes one first, so the
 *   snapshot is counted under a real token ('' vouches for nothing).
 * - Stored progress claimed by a live run: leaves it alone and books a run
 *   for when that claim lapses (if its holder died); the live run books the
 *   next one itself (V1-06).
 * - No progress and a snapshot that is not stale: nothing to count.
 * - Otherwise continues the stored progress (counted under whichever token
 *   it began with) or starts a count under the current token, claims it,
 *   pages for up to $budget seconds, then:
 *   - lost its claim meanwhile (it ran past the claim and another run took
 *     over): writes nothing (that run writes);
 *   - done: writes the snapshot under the token the count began with and
 *     deletes the progress; when the token has moved since, that snapshot is
 *     stale on arrival and one more run is booked;
 *   - not done: stores the progress with the claim released, writes a
 *     partial snapshot when no complete one is stored, and books the next
 *     run now.
 *
 * @param mixed $budget Seconds; anything not numeric is CENSUS_JOB_SECONDS.
 */
function run_job( $budget = null ) {
	$budget = is_numeric( $budget ) ? max( 0.0, (float) $budget ) : CENSUS_JOB_SECONDS;
	$token  = generation();

	if ( '' === $token ) {
		write_generation();
		$token = generation();
	}

	$scope = network_scope() ? 'network' : 'site';
	$state = load_progress();

	if ( null !== $state && ( $state['scope'] ?? null ) === $scope && claim_is_live( $state ) ) {
		book( (int) $state['claim_until'] - time() );
		return;
	}

	if ( null === $state || ( $state['scope'] ?? null ) !== $scope || ! is_string( $state['generation'] ?? null ) ) {
		$stored = snapshot();

		if ( null !== $stored && ! is_stale( $stored ) ) {
			return;
		}

		$state = new_state( $token, MAX_EXAMINED );
	}

	$run                  = bin2hex( random_bytes( 8 ) );
	$state['run']         = $run;
	$state['claim_until'] = time() + (int) ceil( $budget ) + CLAIM_GRACE;
	save_progress( $state );

	$state = advance( $state, $budget );
	$held  = load_progress();

	if ( null === $held || ( $held['run'] ?? '' ) !== $run ) {
		return;
	}

	$current = '' !== $state['generation'] && generation() === $state['generation'];

	if ( 'done' === $state['phase'] ) {
		delete_value( PROGRESS_OPTION );
		write_value( SNAPSHOT_OPTION, summary( $state ) );

		if ( ! $current ) {
			book( 0 );
		}

		return;
	}

	$state['run']         = '';
	$state['claim_until'] = 0;
	save_progress( $state );

	$stored = snapshot();

	if ( null === $stored || ! $stored['complete'] ) {
		write_value( SNAPSHOT_OPTION, summary( $state ) );
	}

	book( 0 );
}

/**
 * Count now, for `wp vip-sso preflight` and `bindings`: the same pager as the
 * job, for up to $budget seconds, and nothing written (no snapshot, no
 * progress, no token). It reads no token either.
 *
 * @param float|int $budget Seconds (at least one page is read).
 * @param int|null  $cap    Most matching capabilities rows to read; null is MAX_EXAMINED.
 * @return array{accounts: array, overview: array<int, array>, unbound: int[]}
 *         The Identity\binding_census() shape. `accounts` adds
 *         `sites_examined`, `sites_total`, `complete` (false when the budget
 *         ran out or the read failed) and `read_error` ('', `permanent` or
 *         `transient`); `truncated` is true when anything was left out.
 */
function count_live( $budget = CENSUS_CLI_SECONDS, $cap = null ) {
	$overview = array();

	// No token: only the job compares one, and reading it is a statement on a
	// cache miss (verify 0.14.0 r1 V1-02, the 28-query preflight ceiling).
	$state   = advance( new_state( '', null === $cap ? MAX_EXAMINED : (int) $cap ), (float) $budget, $overview );
	$summary = summary( $state );

	ksort( $overview );

	$ids     = array_keys( $overview );
	$unbound = array_keys( array_filter( $overview, static fn( $row ) => 'unbound' === ( $row['status'] ?? '' ) ) );

	return array(
		'accounts' => array(
			'ids'             => $ids,
			'total'           => $summary['total'],
			'truncated'       => ! $summary['complete'] || $summary['more'] || $summary['sites_examined'] < $summary['sites_total'],
			'scope'           => $summary['scope'],
			'sites_truncated' => $summary['sites_examined'] < $summary['sites_total'],
			'more'            => $summary['more'],
			'sites_examined'  => $summary['sites_examined'],
			'sites_total'     => $summary['sites_total'],
			'complete'        => $summary['complete'],
			'read_error'      => $summary['read_error'],
		),
		'overview' => $overview,
		'unbound'  => $unbound,
	);
}

/**
 * Whether a role is administrator-level: `administrator`, or a role whose
 * definition here grants an ADMIN_LEVEL_CAPS capability.
 *
 * @param mixed $role Role name.
 * @return bool
 */
function is_admin_level_role( $role ) {
	return is_string( $role ) && '' !== $role && ( 'administrator' === $role || grants_admin( array( $role ) ) );
}

/**
 * Bump when a binding of an administrator-level account changed (Identity's
 * binding writers). Another account's binding is not in the count: a
 * subscriber bound at sign-in writes no token.
 *
 * @param int $user_id Account.
 */
function bump_for_account( $user_id ) {
	$user = get_userdata( (int) $user_id );

	if ( $user instanceof \WP_User && is_privileged( $user ) ) {
		bump();
	}
}

/**
 * Hook: set_user_role. Bumps when the new role or one of the old ones is
 * administrator-level (an account created with the default role writes no
 * token).
 *
 * @param int      $user_id   Account.
 * @param string   $role      New role.
 * @param string[] $old_roles Roles before.
 */
function on_set_user_role( $user_id, $role = '', $old_roles = array() ) {
	unset( $user_id );

	foreach ( array_merge( array( $role ), (array) $old_roles ) as $name ) {
		if ( is_admin_level_role( $name ) ) {
			bump();
			return;
		}
	}
}

/**
 * Hook: add_user_role, remove_user_role. Bumps for an administrator-level role.
 *
 * @param int    $user_id Account.
 * @param string $role    Role.
 */
function on_role_change( $user_id, $role = '' ) {
	unset( $user_id );

	if ( is_admin_level_role( $role ) ) {
		bump();
	}
}

/**
 * Hook: add_user_to_blog. Bumps for an administrator-level role.
 *
 * @param int    $user_id Account.
 * @param string $role    Role.
 */
function on_add_user_to_blog( $user_id, $role = '' ) {
	on_role_change( $user_id, $role );
}

/**
 * Hook: added_user_meta, updated_user_meta. Bumps when a capabilities row's
 * new value holds an administrator-level role or grants an ADMIN_LEVEL_CAPS
 * capability (WP_User::add_cap() fires no role hook). A role written straight
 * into the row (an importer, `wp user meta update`,
 * update_user_meta( $id, '<prefix>capabilities', array( 'administrator' => 1 ) ))
 * fires no role hook either (verify 0.14.0 r1 V1-04). WP_User::set_role()
 * writes the row and then fires set_user_role, so a promotion through it
 * writes the token twice and books one job.
 *
 * Judged as WordPress judges the row (verify 0.14.0 r2 V2-03): a role is held
 * whenever its key is in the row, whatever the value, `false` included
 * (WP_User::get_role_caps() takes roles from the keys alone), and a capability
 * is granted when its value is not empty (WP_User::has_cap() tests
 * `! empty()`, so `1` and `'1'` grant and `false`, `0` and `'0'` do not).
 * Through r2 only `=> true` bumped. A bump that was not needed costs one
 * count; a missed one leaves the snapshot current for up to CENSUS_MAX_AGE.
 *
 * @param int    $meta_id  Meta ID.
 * @param int    $user_id  Account.
 * @param string $meta_key Key.
 * @param mixed  $value    New value.
 */
function on_capabilities_meta( $meta_id, $user_id = 0, $meta_key = '', $value = null ) {
	unset( $meta_id, $user_id );

	if ( ! is_array( $value ) || 1 !== preg_match( CAPABILITIES_KEY_PATTERN, (string) $meta_key ) ) {
		return;
	}

	foreach ( $value as $name => $granted ) {
		if ( is_admin_level_role( (string) $name ) || ( ! empty( $granted ) && in_array( (string) $name, ADMIN_LEVEL_CAPS, true ) ) ) {
			bump();
			return;
		}
	}
}
