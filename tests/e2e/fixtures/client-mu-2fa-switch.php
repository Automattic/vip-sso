<?php
/**
 * Plugin Name: e2e 2FA local-testing switch
 *
 * VIP's real two-factor.php (mounted from vip-go-mu-plugins-built) never
 * forces 2FA outside a VIP environment unless the
 * `wpcom_vip_is_two_factor_local_testing` filter says so. This flips that
 * filter on when the `e2e_2fa_enforce` option is set, and offers the
 * documented customer off-switch (`wpcom_vip_is_two_factor_forced` => false)
 * behind `e2e_2fa_filter_off`. Everything else - the enforcement scope, the
 * capability downgrade, the notice, the SimpleSaml exemption - is the
 * platform's own code. Off by default; 2fa-interplay.spec.js resets it.
 * Test fixture only - never deployed. Acts only on the e2e stack
 * (VIP_SSO_E2E, set by run.sh), because it can switch forced 2FA off.
 */

if ( ! defined( 'VIP_SSO_E2E' ) || true !== VIP_SSO_E2E ) {
	return;
}

add_filter( 'wpcom_vip_is_two_factor_local_testing', function ( $testing ) {
	return '1' === get_option( 'e2e_2fa_enforce' ) ? true : $testing;
} );

add_filter( 'wpcom_vip_is_two_factor_forced', function ( $forced ) {
	return '1' === get_option( 'e2e_2fa_filter_off' ) ? false : $forced;
} );
