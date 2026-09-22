<?php
/**
 * Plugin Name: e2e environment-variable override
 *
 * The Dashboard instance takes its VIP_SAML_DASHBOARD_* settings as real
 * container environment variables (not constants), the way the platform
 * delivers them. A spec that needs a different value for one request (the
 * authoritative role source, the kill switch, sync switched off) cannot
 * restart Apache per test, so this puts `e2e_env_overrides` (an option
 * holding name => value) into the process environment with putenv() before
 * any plugin runs. The plugin then reads it through its ordinary getenv()
 * path in WPVIP\SSO\env(); nothing in the plugin is bypassed. PHP restores
 * the environment at request end, so an override never outlives the option.
 * Only VIP_SAML_* names are honoured. Test fixture only - never deployed.
 */

$e2e_env_overrides = get_option( 'e2e_env_overrides' );

if ( is_array( $e2e_env_overrides ) ) {
	foreach ( $e2e_env_overrides as $name => $value ) {
		if ( is_string( $name ) && 0 === strpos( $name, 'VIP_SAML_' ) && is_scalar( $value ) ) {
			putenv( $name . '=' . $value );
		}
	}
}

unset( $e2e_env_overrides );
