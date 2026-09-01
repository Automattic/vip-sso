<?php
/**
 * Plugin Name: e2e 2FA enforcement stub
 *
 * A minimal model of the mechanism docs.wpvip.com documents (and
 * docs/2FA-INTERPLAY.md describes): VIP enforces two-factor for Editor+ on
 * every wp-admin request, and `wpcom_vip_is_two_factor_forced` returning
 * false is the documented way to switch that enforcement off. Not VIP's
 * real mu-plugin - it models the observable contract so the plugin's
 * interplay claims can be asserted against a real login. Off by default;
 * the 2fa-interplay spec turns it on via wp-cli and resets it after.
 * Test fixture only - never deployed.
 */

add_filter( 'wpcom_vip_is_two_factor_forced', function ( $forced ) {
	return '1' === get_option( 'e2e_2fa_filter_off' ) ? false : $forced;
} );

add_action( 'admin_init', function () {
	if ( '1' !== get_option( 'e2e_2fa_enforce' ) || ! is_user_logged_in() || wp_doing_ajax() ) {
		return;
	}
	if ( ! apply_filters( 'wpcom_vip_is_two_factor_forced', true ) ) {
		return;
	}
	if ( ! current_user_can( 'edit_posts' ) ) {
		return;
	}
	wp_die( 'E2E 2FA CHALLENGE: two-factor setup required before wp-admin' );
} );
