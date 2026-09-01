<?php
/**
 * WP-CLI diagnostics: `wp vip-saml status`.
 *
 * Prints configuration state without ever printing secrets. Useful over
 * `vip cli` when a customer says "SSO is broken" and you need to know in
 * thirty seconds whether it is config, certs, or the IdP.
 */

namespace WPVIP\SimpleSaml;

use WP_CLI;

class CLI {

	/**
	 * Show SSO configuration status for the current site.
	 *
	 * ## EXAMPLES
	 *
	 *     wp vip-saml status
	 *
	 * @subcommand status
	 */
	public function status() {
		$kill   = env_bool( 'VIP_SAML_KILL_SWITCH' );
		$config = apply_filters( 'wpsimplesaml_config', [] );
		$valid  = false;
		$error  = '';

		// Upstream's builder returns WP_Error when the pasted metadata is
		// missing or unparseable and nothing in env rescues it. Indexing
		// that as an array fataled this command on exactly the sites it is
		// meant to diagnose; abilities.php already handled it, this didn't.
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

		WP_CLI\Utils\format_items( 'table', $rows, [ 'key', 'value' ] );

		if ( $kill ) {
			WP_CLI::warning( 'Kill switch is on: SSO is fully disabled and local login is active.' );
		} elseif ( $valid ) {
			WP_CLI::success( 'SAML configuration is structurally valid.' );
		} else {
			WP_CLI::warning( 'SSO is not active on this site.' );
		}
	}
}
