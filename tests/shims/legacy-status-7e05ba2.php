<?php
/**
 * `wp vip-sso status` and the vip-sso/status ability exactly as they were at
 * 7e05ba2, before REV-11 moved both onto Preflight\build_config(). Copied
 * verbatim (only the names changed) so tests/DiagnosticsAbilitiesTest.php
 * can run old and new side by side and prove the refactor changed no output.
 * Reference code for that comparison only: nothing in src/ loads it.
 *
 * A one-release equivalence check (REV-011-2). Never edit the copies below
 * to make a status change pass: that defeats them. The comparison holds only
 * for the states DiagnosticsAbilitiesTest::config_states() builds. States
 * whose output changed on purpose since 7e05ba2 (a non-array filter return,
 * a credential in a URL) have direct expectations of their own. When the
 * next status change touches one of those states, replace the side-by-side
 * cases with direct expectations per state and delete this file.
 */

namespace WPVIP\SSO\Tests\Legacy {

	use WP_CLI;

	use function WPVIP\SSO\env_bool;
	use function WPVIP\SSO\env_json;

	class CLI_7e05ba2 {

		public function status() {
			$kill   = env_bool( 'VIP_SAML_KILL_SWITCH' );
			$config = apply_filters( 'wpsimplesaml_config', [] );
			$valid  = false;
			$error  = '';

			// Upstream's builder returns WP_Error when the pasted metadata is
			// missing or unparseable and nothing in env rescues it - the exact
			// state this command exists to diagnose.
			if ( is_wp_error( $config ) ) {
				$error  = $config->get_error_message();
				$config = [];
			}

			if ( ! empty( $config ) ) {
				try {
					new \OneLogin\Saml2\Settings( $config );
					$valid = true;
				} catch ( \Throwable $e ) {
					$error = $e->getMessage();
				}
			}

			$rows = [
				[ 'key' => 'kill_switch', 'value' => $kill ? 'ON (SSO disabled)' : 'off' ],
				[ 'key' => 'config_present', 'value' => empty( $config ) ? 'no' : 'yes' ],
				[ 'key' => 'config_valid', 'value' => $valid ? 'yes' : ( $error ? 'NO: ' . $error : 'no' ) ],
				[ 'key' => 'force_sso', 'value' => apply_filters( 'wpsimplesaml_force', false ) ? 'yes' : 'no' ],
				[ 'key' => 'sp_entity_id', 'value' => $config['sp']['entityId'] ?? '-' ],
				[ 'key' => 'acs_url', 'value' => $config['sp']['assertionConsumerService']['url'] ?? '-' ],
				[ 'key' => 'idp_entity_id', 'value' => $config['idp']['entityId'] ?? '-' ],
				[ 'key' => 'idp_sso_url', 'value' => $config['idp']['singleSignOnService']['url'] ?? '-' ],
				[ 'key' => 'sp_cert_configured', 'value' => empty( $config['sp']['x509cert'] ) ? 'no' : 'yes' ],
				[ 'key' => 'role_map_entries', 'value' => (string) count( env_json( 'VIP_SAML_ROLE_MAP' ) ) ],
				[ 'key' => 'metadata_url', 'value' => home_url( '/sso/metadata/' ) ],
			];

			$dashboard = \WPVIP\SSO\Dashboard\status();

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
	}

	/** Abilities\status() at 7e05ba2. */
	function ability_status_7e05ba2() {
		$config = apply_filters( 'wpsimplesaml_config', [] );
		$error  = '';
		$valid  = false;

		if ( is_wp_error( $config ) ) {
			$error  = $config->get_error_message();
			$config = [];
		} elseif ( ! empty( $config ) && class_exists( '\\OneLogin\\Saml2\\Settings' ) ) {
			try {
				new \OneLogin\Saml2\Settings( $config );
				$valid = true;
			} catch ( \Throwable $e ) {
				$error = $e->getMessage();
			}
		}

		return [
			'configured'    => ! empty( $config ),
			'valid'         => $valid,
			'forced'        => (bool) apply_filters( 'wpsimplesaml_force', false ),
			'kill_switch'   => env_bool( 'VIP_SAML_KILL_SWITCH' ),
			'idp_entity_id' => $config['idp']['entityId'] ?? '',
			'sp_entity_id'  => $config['sp']['entityId'] ?? '',
			'acs_url'       => $config['sp']['assertionConsumerService']['url'] ?? '',
			'metadata_url'  => home_url( '/sso/metadata/' ),
			'error'         => $error,
			// Snapshot-only, like everything else here: reporting status must not
			// be the thing that calls the Public API.
			'dashboard'     => \WPVIP\SSO\Dashboard\status(),
		];
	}
}
