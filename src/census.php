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
 * removed is not seen by any hook) and when its read failed.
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
 * administrator-level role on either side, on a direct grant of an
 * administrator-level capability, and on Super Admin, account and site
 * changes. A subscriber created at sign-in writes no token.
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
	return network_scope() ? get_site_option( $name, false ) : get_option( $name, false );
}

/**
 * Write a value to the snapshot's store, never autoloaded.
 *
 * @param string $name  Option name.
 * @param mixed  $value Value.
 */
function write_value( $name, $value ) {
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
	if ( network_scope() ) {
		delete_site_option( $name );
	} else {
		delete_option( $name );
	}
}

/**
 * The current generation token, '' before the first bump.
 *
 * @return string
 */
function generation() {
	$token = is_multisite() ? get_site_option( GENERATION_OPTION, '' ) : get_option( GENERATION_OPTION, '' );

	return is_string( $token ) && 1 === preg_match( '/\A[0-9a-f]{32}\z/', $token ) ? $token : '';
}

/**
 * Mark every snapshot stale and book one job if none is booked: one token
 * write, then a cron read (and a cron write when no job is booked).
 */
function bump() {
	$token = bin2hex( random_bytes( 16 ) );

	if ( is_multisite() ) {
		update_site_option( GENERATION_OPTION, $token );
	} else {
		update_option( GENERATION_OPTION, $token, false );
	}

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
 * generation token, older than CENSUS_MAX_AGE, or from a read that failed.
 *
 * @param array $snapshot A snapshot() value.
 * @return bool
 */
function is_stale( array $snapshot ) {
	return ( $snapshot['generation'] ?? null ) !== generation()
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
 * Whether an account's capabilities rows make it administrator-level, as
 * Identity\holds_admin_role_elsewhere() judges it at sign-in: a row on one
 * of $site_keys that grants, as boolean true, a role of $role_names or an
 * ADMIN_LEVEL_CAPS capability (a direct grant). A role or capability stored
 * as false, a value that is not an array (a serialized string that contains
 * the pattern) and a key not in $site_keys do not count. Pure.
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
			if ( true === $granted && ( in_array( (string) $name, $role_names, true ) || in_array( (string) $name, ADMIN_LEVEL_CAPS, true ) ) ) {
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
 * Cron: one run of the census job. Takes over the stored progress when it
 * was counted under the current token (else starts over), claims it with a
 * run ID, pages for up to $budget seconds, then:
 *
 * - another run claimed the progress meanwhile: writes nothing (that run
 *   writes);
 * - done, token unchanged: writes the snapshot, deletes the progress;
 * - done, token changed: discards the count and books another run;
 * - not done: stores the progress, writes a partial snapshot when no
 *   complete one is stored, and books the next run now.
 *
 * @param mixed $budget Seconds; anything not numeric is CENSUS_JOB_SECONDS.
 */
function run_job( $budget = null ) {
	$budget = is_numeric( $budget ) ? (float) $budget : CENSUS_JOB_SECONDS;
	$token  = generation();
	$state  = load_progress();

	if ( null === $state || ( $state['generation'] ?? null ) !== $token || ( $state['scope'] ?? null ) !== ( network_scope() ? 'network' : 'site' ) ) {
		$state = new_state( $token, MAX_EXAMINED );
	}

	$run          = bin2hex( random_bytes( 8 ) );
	$state['run'] = $run;
	save_progress( $state );

	$state = advance( $state, $budget );
	$held  = load_progress();

	if ( null === $held || ( $held['run'] ?? '' ) !== $run ) {
		return;
	}

	$current = generation() === $state['generation'];

	if ( 'done' === $state['phase'] ) {
		delete_value( PROGRESS_OPTION );

		if ( $current ) {
			write_value( SNAPSHOT_OPTION, summary( $state ) );
		} else {
			book( 0 );
		}

		return;
	}

	save_progress( $state );

	$stored = snapshot();

	if ( $current && ( null === $stored || ! $stored['complete'] ) ) {
		write_value( SNAPSHOT_OPTION, summary( $state ) );
	}

	book( 0 );
}

/**
 * Count now, for `wp vip-sso preflight` and `bindings`: the same pager as the
 * job, for up to $budget seconds, and nothing written (no snapshot, no
 * progress, no token).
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
	$state    = advance( new_state( generation(), null === $cap ? MAX_EXAMINED : (int) $cap ), (float) $budget, $overview );
	$summary  = summary( $state );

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
 * new value grants an ADMIN_LEVEL_CAPS capability directly (WP_User::add_cap()
 * fires no role hook). A role written this way goes through set_user_role.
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

	foreach ( ADMIN_LEVEL_CAPS as $cap ) {
		if ( true === ( $value[ $cap ] ?? null ) ) {
			bump();
			return;
		}
	}
}
