<?php
/**
 * Administrator census: the count of administrator-level accounts that are
 * not bound, kept as a snapshot written by a cron job instead of counted on
 * a page load (PA-vip-sso-172, 0.14.0 plan section 3.1).
 *
 * Skeleton: every public name the readers (PA-vip-sso-173) and the load
 * cells (PA-vip-sso-175) code against, with minimal bodies.
 *
 * @package WPVIP\SSO
 */

namespace WPVIP\SSO\Census;

use const WPVIP\SSO\Identity\MAX_EXAMINED;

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

/**
 * Mark every snapshot stale and book one job if none is booked.
 */
function bump() {
}

/**
 * Book one job if none is booked.
 *
 * @param int $delay Seconds from now.
 * @return bool True when a job is booked (now or already).
 */
function book( $delay = BUMP_DELAY ) {
	unset( $delay );
	return false;
}

/**
 * The current generation token, '' before the first bump.
 *
 * @return string
 */
function generation() {
	return '';
}

/**
 * The stored snapshot for the current scope, or null when there is none.
 *
 * @return array|null
 */
function snapshot() {
	return null;
}

/**
 * Cron: one run of the census job.
 *
 * @param mixed $budget Seconds; anything not numeric is CENSUS_JOB_SECONDS.
 */
function run_job( $budget = null ) {
	unset( $budget );
}

/**
 * Count now, without writing anything.
 *
 * @param float|int $budget Seconds.
 * @param int       $cap    Most matching capabilities rows to read.
 * @return array
 */
function count_live( $budget = CENSUS_CLI_SECONDS, $cap = MAX_EXAMINED ) {
	unset( $budget, $cap );
	return array();
}

/**
 * Whether an account's capabilities rows make it administrator-level.
 *
 * @param array    $meta       Capabilities meta key => decoded value.
 * @param string[] $role_names Administrator-level role names.
 * @param string[] $site_keys  The capabilities keys to judge.
 * @return bool
 */
function confirms_admin_level( array $meta, array $role_names, array $site_keys ) {
	unset( $meta, $role_names, $site_keys );
	return false;
}

/**
 * Bump when a binding of an administrator-level account changed.
 *
 * @param int $user_id Account.
 */
function bump_for_account( $user_id ) {
	unset( $user_id );
}

/**
 * Hook: set_user_role.
 *
 * @param int      $user_id   Account.
 * @param string   $role      New role.
 * @param string[] $old_roles Roles before.
 */
function on_set_user_role( $user_id, $role = '', $old_roles = array() ) {
	unset( $user_id, $role, $old_roles );
}

/**
 * Hook: add_user_role, remove_user_role.
 *
 * @param int    $user_id Account.
 * @param string $role    Role.
 */
function on_role_change( $user_id, $role = '' ) {
	unset( $user_id, $role );
}

/**
 * Hook: add_user_to_blog.
 *
 * @param int    $user_id Account.
 * @param string $role    Role.
 */
function on_add_user_to_blog( $user_id, $role = '' ) {
	unset( $user_id, $role );
}

/**
 * Hook: added_user_meta, updated_user_meta.
 *
 * @param int    $meta_id   Meta ID.
 * @param int    $user_id   Account.
 * @param string $meta_key  Key.
 * @param mixed  $value     New value.
 */
function on_capabilities_meta( $meta_id, $user_id = 0, $meta_key = '', $value = null ) {
	unset( $meta_id, $user_id, $meta_key, $value );
}
