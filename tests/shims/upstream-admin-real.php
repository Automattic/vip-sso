<?php
/**
 * Loads upstream's real admin layer (vendor/humanmade/wp-simple-saml/inc/admin/namespace.php),
 * so a test can call the real HumanMade\SimpleSaml\Admin\get_config(): the
 * builder on `wpsimplesaml_config`, and the function upstream's
 * process_response() calls directly at /sso/verify.
 *
 * Only for a test in a separate process: the file declares
 * Admin\get_config_from_db(), which tests/shims/upstream-paste-box.php also
 * stands in for, and the two cannot share a process.
 */

namespace HumanMade\SimpleSaml {
	if ( ! function_exists( __NAMESPACE__ . '\\is_sso_enabled_network_wide' ) ) {
		// Upstream's own answer once the plugin has filtered it: VIP SSO decides network mode on this hook.
		function is_sso_enabled_network_wide() {
			return (bool) apply_filters( 'wpsimplesaml_network_activated', false );
		}
	}
}

namespace {
	if ( ! function_exists( 'trailingslashit' ) ) {
		function trailingslashit( $value ) {
			return untrailingslashit( $value ) . '/';
		}
	}

	require_once dirname( __DIR__, 2 ) . '/vendor/humanmade/wp-simple-saml/inc/admin/namespace.php';
}
