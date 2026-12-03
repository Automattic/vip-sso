<?php
/**
 * Plugin Name: e2e environment-variable override
 *
 * The 8097 instance takes its VIP_SAML_* settings as real container
 * environment variables (not constants), the way the platform delivers
 * them. A spec that needs a different value for one request (role
 * management, the kill switch) cannot
 * restart Apache per test, so this puts `e2e_env_overrides` (an option
 * holding name => value) into the process environment with putenv() before
 * any plugin runs. The plugin then reads it through its ordinary getenv()
 * path in WPVIP\SSO\env(); nothing in the plugin is bypassed. PHP restores
 * the environment at request end, so an override never outlives the option.
 * Only VIP_SAML_* names are honored. The default instance mounts it too,
 * so kill-switch.spec.js can turn VIP_SAML_KILL_SWITCH on under a live SSO
 * session. The forced and multisite instances mount it so
 * unsolicited-response.spec.js can turn VIP_SAML_REJECT_UNSOLICITED on (on
 * multisite the option is per site, so the spec sets it on each site it
 * uses). The shared-cookie instance (8101) mounts it so
 * sign-in-start-cap-and-audit-lines.spec.js can do the same on its two
 * subdirectory sites. `e2e_reuse_sign_in_start` (an option; any truthy value)
 * turns the reuse of an outstanding sign-in request on through its filter,
 * `vip_sso_reuse_sign_in_start`, which defaults to false since 0.15.0
 * (PA-vip-sso-181): the specs that exercise the reuse set it for their run
 * and delete it after, so the rest of the suite sees the default. Acts only when VIP_SSO_E2E is defined (run.sh sets it on every
 * instance), because an override can turn SSO off. Test fixture only -
 * never deployed.
 */

if ( ! defined( 'VIP_SSO_E2E' ) || ! VIP_SSO_E2E ) {
	return;
}

$e2e_env_overrides = get_option( 'e2e_env_overrides' );

if ( is_array( $e2e_env_overrides ) ) {
	foreach ( $e2e_env_overrides as $name => $value ) {
		if ( is_string( $name ) && 0 === strpos( $name, 'VIP_SAML_' ) && is_scalar( $value ) ) {
			putenv( $name . '=' . $value );
		}
	}
}

unset( $e2e_env_overrides );

if ( get_option( 'e2e_reuse_sign_in_start' ) ) {
	add_filter( 'vip_sso_reuse_sign_in_start', '__return_true' );
}
