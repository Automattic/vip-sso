<?php
/**
 * e2e allowance for the Dashboard mock under wp_safe_remote_post().
 *
 * Dashboard\graphql() posts with wp_safe_remote_post() (PA-vip-sso-053),
 * which refuses a host that resolves to a private address. The mock runs in a
 * compose container (`dashboard-mock`), which does. This marks that one host
 * as external for the safe-HTTP check and nothing else. Test fixture only -
 * never deployed, and never in src/: it acts only on the e2e stack
 * (VIP_SSO_E2E, set by run.sh).
 */
if ( ! defined( 'VIP_SSO_E2E' ) || true !== VIP_SSO_E2E ) {
	return;
}

add_filter(
	'http_request_host_is_external',
	static function ( $external, $host ) {
		return 'dashboard-mock' === $host ? true : $external;
	},
	10,
	2
);
