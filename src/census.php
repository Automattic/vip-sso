<?php
/**
 * STUB for PA-vip-sso-173. PA-vip-sso-172 owns this file; its real src/census.php
 * replaces this one on rebase (keep 172's whole file, drop this one).
 *
 * It exists only so the readers in src/admin.php, src/preflight.php,
 * src/class-cli.php and src/abilities.php call real symbols until 172's
 * skeleton lands. The contract the readers rely on:
 *
 * - snapshot(): ?array, the stored value of plan section 3.1
 *   `{v, unbound, total, scope, sites_examined, sites_total, complete, more,
 *   computed_at, generation}`, or null when none was written.
 * - is_stale( $snapshot ): bool, true when its generation is not the current
 *   token or it is older than CENSUS_MAX_AGE.
 * - ensure_booked(): book the single `vip_sso_census` event if none is
 *   booked. No token write, no census statement.
 * - count_live( $budget, $cap ): the binding_census() shape with these extra
 *   keys under `accounts`: `sites_examined`, `sites_total` (ints), `complete`
 *   (bool, false when the budget ran out) and `read_error` ('' , 'permanent'
 *   or 'transient', set from read_error_kind() right after a failed
 *   role_holders()). Read-only: no snapshot write.
 * - read_error_kind( $last_error ): 'permanent' when the database says the
 *   meta_key index is missing, else 'transient'.
 *
 * @package WPVIP\SSO
 */

namespace WPVIP\SSO\Census;

/** Seconds `wp vip-sso preflight` and `bindings` may spend counting. */
const CENSUS_CLI_SECONDS = 120;

/** A snapshot older than this is stale whatever its generation. */
const CENSUS_MAX_AGE = 86400;

/**
 * The stored snapshot, or null.
 *
 * @return array|null
 */
function snapshot() {
	$site_wide = \WPVIP\SSO\Identity\counts_network_wide() && \WPVIP\SSO\Admin\is_network_mode();
	$value     = $site_wide ? get_site_option( 'vip_sso_census', false ) : get_option( 'vip_sso_census', false );

	return is_array( $value ) && isset( $value['unbound'], $value['computed_at'] ) ? $value : null;
}

/**
 * Whether a snapshot no longer matches the accounts.
 *
 * @param array $snapshot Snapshot.
 * @return bool
 */
function is_stale( array $snapshot ) {
	$site_wide = \WPVIP\SSO\Identity\counts_network_wide() && \WPVIP\SSO\Admin\is_network_mode();
	$token     = $site_wide ? get_site_option( 'vip_sso_census_generation', '' ) : get_option( 'vip_sso_census_generation', '' );

	return ( $snapshot['generation'] ?? '' ) !== $token || time() - (int) $snapshot['computed_at'] > CENSUS_MAX_AGE;
}

/**
 * Book the census job if none is booked.
 */
function ensure_booked() {
	if ( ! wp_next_scheduled( 'vip_sso_census' ) ) {
		wp_schedule_single_event( time() + 60, 'vip_sso_census' );
	}
}

/**
 * Count now, read-only (the stub counts through Identity\binding_census()).
 *
 * @param float $budget Seconds.
 * @param int   $cap    Most role-matched rows, for tests.
 * @return array
 */
function count_live( $budget = CENSUS_CLI_SECONDS, $cap = \WPVIP\SSO\Identity\MAX_EXAMINED ) {
	$census = \WPVIP\SSO\Identity\binding_census( $cap );

	$census['accounts']['sites_examined'] = 0;
	$census['accounts']['sites_total']    = 0;
	$census['accounts']['complete']       = true;
	// A network count that fell back to this site: the read failed (the stub cannot tell why).
	$census['accounts']['read_error'] = \WPVIP\SSO\Identity\counts_network_wide() && 'network' !== $census['accounts']['scope'] ? 'transient' : '';

	return $census;
}

/**
 * Whether a failed role_holders() read can succeed on a retry.
 *
 * @param string $last_error The database's error text.
 * @return string `permanent` or `transient`.
 */
function read_error_kind( $last_error ) {
	return 1 === preg_match( '/Key .* doesn\'t exist in table|\b1176\b/i', (string) $last_error ) ? 'permanent' : 'transient';
}
