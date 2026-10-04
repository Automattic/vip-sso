<?php
/**
 * WP-CLI diagnostics: `wp vip-sso status` and `wp vip-sso preflight`.
 *
 * Prints configuration state without ever printing secrets. Useful over
 * `vip cli` when a customer says "SSO is broken" and you need to know in
 * thirty seconds whether it is config, certs, or the IdP.
 */

namespace WPVIP\SSO;

use WP_CLI;

class CLI {

	/**
	 * Show SSO configuration status for the current site.
	 *
	 * ## EXAMPLES
	 *
	 *     wp vip-sso status
	 *
	 * @subcommand status
	 */
	public function status() {
		$kill = env_bool( 'VIP_SAML_KILL_SWITCH' );

		// Upstream's builder returns WP_Error when the pasted metadata is
		// missing or unparseable and nothing in env rescues it - the exact
		// state this command exists to diagnose. build_config() unwraps it
		// to an empty config and its message, the same way preflight does,
		// and names the type when a filter returned a non-array, so
		// config_valid says why there is no config.
		$built  = Preflight\build_config();
		$config = $built['config'];
		$valid  = null !== $built['settings'];
		$error  = $built['error'];

		$rows = [
			[ 'key' => 'kill_switch', 'value' => $kill ? 'ON (SSO disabled)' : 'off' ],
			[ 'key' => 'config_present', 'value' => empty( $config ) ? 'no' : 'yes' ],
			[ 'key' => 'config_valid', 'value' => $valid ? 'yes' : ( $error ? 'NO: ' . $error : 'no' ) ],
			[ 'key' => 'force_sso', 'value' => apply_filters( 'wpsimplesaml_force', false ) ? 'yes' : 'no' ],
			// URLs from settings can carry user:pass@; redacted as in preflight.
			// A non-text value shows its type only, never its __toString().
			[ 'key' => 'sp_entity_id', 'value' => Abilities\config_url( $config, [ 'sp', 'entityId' ], '-' ) ],
			[ 'key' => 'acs_url', 'value' => Abilities\config_url( $config, [ 'sp', 'assertionConsumerService', 'url' ], '-' ) ],
			[ 'key' => 'idp_entity_id', 'value' => Abilities\config_url( $config, [ 'idp', 'entityId' ], '-' ) ],
			[ 'key' => 'idp_sso_url', 'value' => Abilities\config_url( $config, [ 'idp', 'singleSignOnService', 'url' ], '-' ) ],
			[ 'key' => 'sp_cert_configured', 'value' => is_array( $config['sp'] ?? null ) && ! empty( $config['sp']['x509cert'] ) ? 'yes' : 'no' ],
			[ 'key' => 'role_map_entries', 'value' => (string) count( env_json( 'VIP_SAML_ROLE_MAP' ) ) ],
			// The metadata endpoint answers 503 while the kill switch is on.
			[ 'key' => 'metadata_url', 'value' => $kill ? '(kill switch on)' : home_url( '/sso/metadata/' ) ],
		];

		$dashboard = Dashboard\status();

		$rows[] = [ 'key' => 'dashboard_sync', 'value' => $dashboard['enabled'] ? 'on' : 'off' ];

		if ( $dashboard['enabled'] || $dashboard['last_sync'] ) {
			$rows[] = [ 'key' => 'dashboard_org_id', 'value' => (string) $dashboard['organization_id'] ?: '-' ];
			$rows[] = [ 'key' => 'dashboard_app_id', 'value' => (string) $dashboard['application_id'] ?: '-' ];
			$rows[] = [ 'key' => 'dashboard_idp', 'value' => $dashboard['idp_name'] ?: '-' ];
			$rows[] = [ 'key' => 'dashboard_enforce_sso', 'value' => $dashboard['enforce_sso'] ? 'yes' : 'no' ];
			$rows[] = [ 'key' => 'dashboard_users_indexed', 'value' => (string) $dashboard['users_indexed'] ];
			$rows[] = [ 'key' => 'dashboard_last_sync', 'value' => $dashboard['last_sync'] ?: 'never' ];
			$rows[] = [ 'key' => 'dashboard_next_sync', 'value' => $dashboard['next_sync'] ?: '-' ];
		}

		// Values can carry text a filter or the VIP Dashboard supplied (an
		// entity ID, an error message, the IdP name): no terminal escapes or
		// invisible characters reach the table, as in preflight.
		foreach ( $rows as &$row ) {
			$row['value'] = Preflight\terminal_safe( $row['value'] );
		}
		unset( $row );

		WP_CLI\Utils\format_items( 'table', $rows, [ 'key', 'value' ] );

		if ( $kill ) {
			WP_CLI::warning( 'Kill switch is on: SSO is fully disabled and local login is active.' );
		} elseif ( $valid ) {
			WP_CLI::success( 'SAML configuration is structurally valid.' );
		} else {
			WP_CLI::warning( 'SSO is not active on this site.' );
		}

		if ( $dashboard['roles_truncated'] ) {
			WP_CLI::warning( 'Dashboard role index is truncated: the organization has more members than the sync will page through. Users beyond the cap fall back to the default role.' );
		}

		if ( $dashboard['enabled'] && null !== $dashboard['age_seconds'] && $dashboard['age_seconds'] > DAY_IN_SECONDS ) {
			WP_CLI::warning( sprintf( 'Dashboard snapshot is %d hours old; roles may be stale. Run `wp vip-sso sync`.', (int) floor( $dashboard['age_seconds'] / HOUR_IN_SECONDS ) ) );
		}
	}

	/**
	 * Check whether this site is ready for SSO, one check at a time.
	 *
	 * Each check reports pass, warn, fail, or skip: certificates, endpoints,
	 * role mapping, VIP Support access, two-factor, config sources, VIP
	 * Dashboard sync, and the logout index. Read-only: nothing is written and
	 * no request leaves the site. Exits 1 when any check fails, 0 otherwise
	 * (warnings allowed), so it can gate a deploy pipeline.
	 *
	 * ## OPTIONS
	 *
	 * [--format=<format>]
	 * : Output format: table or json.
	 * ---
	 * default: table
	 * ---
	 *
	 * [--expiry-warn-days=<days>]
	 * : Warn when a certificate expires within this many days.
	 * ---
	 * default: 30
	 * ---
	 *
	 * ## EXAMPLES
	 *
	 *     wp vip-sso preflight
	 *     wp vip-sso preflight --format=json
	 *     wp vip-sso preflight --expiry-warn-days=60
	 *
	 * @subcommand preflight
	 *
	 * @param array $args       Positional arguments (none).
	 * @param array $assoc_args Options.
	 */
	public function preflight( $args, $assoc_args ) {
		$format = (string) ( $assoc_args['format'] ?? 'table' );
		$days   = (string) ( $assoc_args['expiry-warn-days'] ?? (string) Preflight\DEFAULT_EXPIRY_WARN_DAYS );

		// Validated here rather than with a docblock `options:` list, whose
		// own error does not say which formats are accepted.
		if ( ! in_array( $format, [ 'table', 'json' ], true ) ) {
			WP_CLI::error( sprintf( 'Invalid format "%s". Use table or json.', $format ) );
		}

		if ( ! ctype_digit( $days ) ) {
			WP_CLI::error( sprintf( 'Invalid --expiry-warn-days "%s". Use a whole number of days, 0 or more.', $days ) );
		}

		$report = Preflight\run( [ 'expiry_warn_days' => (int) $days ] );

		if ( 'json' === $format ) {
			WP_CLI::line( (string) wp_json_encode( $report, JSON_UNESCAPED_SLASHES ) );
			WP_CLI::halt( $report['ready'] ? 0 : 1 );
		}

		// Messages carry admin-controlled text; strip terminal controls.
		WP_CLI\Utils\format_items( 'table', Preflight\table_rows( $report ), [ 'id', 'status', 'message' ] );

		$summary = sprintf(
			'%d passed, %d warning(s), %d failed, %d skipped.',
			$report['summary']['pass'],
			$report['summary']['warn'],
			$report['summary']['fail'],
			$report['summary']['skip']
		);

		if ( ! $report['ready'] ) {
			WP_CLI::error( 'Not ready: ' . $summary );
		}

		WP_CLI::success( 'Ready: ' . $summary );
	}

	/**
	 * Refresh the VIP Dashboard snapshot: the organization's identity
	 * provider and its members' role assignments.
	 *
	 * Read-only against the VIP Public API. On failure the previous snapshot
	 * is left in place, so a bad sync never takes SSO down with it.
	 *
	 * ## EXAMPLES
	 *
	 *     wp vip-sso sync
	 *
	 * @subcommand sync
	 */
	public function sync() {
		$result = Dashboard\refresh();

		if ( is_wp_error( $result ) ) {
			WP_CLI::error( sprintf( '%s (%s)', $result->get_error_message(), $result->get_error_code() ) );
		}

		WP_CLI::success( sprintf(
			'Synced organization %d: identity provider "%s", %d member(s) indexed.%s',
			(int) $result['organization_id'],
			$result['idp']['idp_name'] ?? '',
			count( $result['roles'] ),
			! empty( $result['roles_truncated'] ) ? ' Membership was truncated at the page cap.' : ''
		) );
	}

	/**
	 * Give every user indexed for back-channel logout before the indexed
	 * NameID key existed that key, now instead of in the background. Safe to
	 * run while the background migration runs; resumes where it stopped.
	 *
	 * ## EXAMPLES
	 *
	 *     wp vip-sso index-name-ids
	 *
	 * @subcommand index-name-ids
	 */
	public function index_name_ids() {
		$start = microtime( true );

		while ( ! Security\migrate_name_id_index( 30.0 ) ) {
			$state = get_site_option( Security\NAME_ID_INDEX_OPTION, [] );
			WP_CLI::log( sprintf( 'Indexed through user ID %d...', (int) ( $state['cursor'] ?? 0 ) ) );
		}

		WP_CLI::success( sprintf( 'NameID index complete in %.1f s.', microtime( true ) - $start ) );
	}
}
