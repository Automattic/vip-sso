<?php
/**
 * e2e stand-in for Jetpack SSO's login handler (the harness sets
 * VIP_JETPACK_SKIP_LOAD). Mirrors the two things that make the real one a
 * forced-SSO bypass: it registers `login_form_jetpack-sso`, so wp-login.php
 * keeps the action instead of falling back to `login`, and on `login_init`
 * at priority 10 it issues the auth cookie itself, never reaching
 * wp_authenticate (Jetpack's SSO::handle_login() -> wp_set_auth_cookie()).
 *
 * Test fixture only - never deployed. It issues an administrator cookie, so
 * it acts only on the e2e stack (VIP_SSO_E2E, set by run.sh).
 */
if ( ! defined( 'VIP_SSO_E2E' ) || true !== VIP_SSO_E2E ) {
	return;
}

add_action( 'login_form_jetpack-sso', '__return_true' );

add_action( 'login_init', function () {
	global $action;

	if ( 'jetpack-sso' !== $action ) {
		return;
	}

	$user = get_user_by( 'login', 'e2e-admin' );

	if ( $user ) {
		wp_set_auth_cookie( $user->ID, true );
		wp_safe_redirect( admin_url() );
		exit;
	}
} );
