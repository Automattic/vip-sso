<?php
/**
 * e2e stand-in for Jetpack's signed REST authentication (the harness sets
 * VIP_JETPACK_SKIP_LOAD). Mirrors the shape that makes the real one a
 * forced-SSO bypass (PA-vip-sso-044, I-13):
 *
 * - on `plugins_loaded` priority 2, where Connection Manager::configure()
 *   makes and memoizes the request's first signature verification, it
 *   passes the array Jetpack builds for a verified user token through
 *   `jetpack_signature_check_token`;
 * - on `determine_current_user` (10, Jetpack's Rest_Authentication) it
 *   returns that user when the result is still a user token, and on
 *   `rest_authentication_errors` it answers as Jetpack does: true, or a 400
 *   `rest_invalid_signature` when the result is false.
 *
 * No signature is made or checked: `?_for=jetpack&e2e_jetpack_user=<login>`
 * stands for "WordPress.com signed this with that user's token". There is no
 * connection owner (no Connection Manager class), so every user is refused
 * while SSO is forced. VIP SSO loads as a plugin here, after this file, so a
 * pass on the forced instance would mean its filter was not in place by
 * plugins_loaded 2.
 *
 * Test fixture only - never deployed. It authenticates as any user, so it
 * acts only on the e2e stack (VIP_SSO_E2E, set by run.sh).
 */
if ( ! defined( 'VIP_SSO_E2E' ) || true !== VIP_SSO_E2E ) {
	return;
}

add_action( 'plugins_loaded', function () {
	// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- test fixture.
	if ( ! isset( $_GET['_for'], $_GET['e2e_jetpack_user'] ) || 'jetpack' !== $_GET['_for'] ) {
		return;
	}

	$user = get_user_by( 'login', sanitize_user( wp_unslash( $_GET['e2e_jetpack_user'] ) ) );

	if ( ! $user ) {
		return;
	}

	$GLOBALS['e2e_jetpack_verified'] = apply_filters(
		'jetpack_signature_check_token',
		[
			'type'      => 'user',
			'token_key' => 'e2e',
			'user_id'   => $user->ID,
		],
		null,
		''
	);
}, 2 );

add_filter( 'determine_current_user', function ( $user ) {
	if ( ! empty( $user ) || ! isset( $GLOBALS['e2e_jetpack_verified'] ) ) {
		return $user;
	}

	$verified = $GLOBALS['e2e_jetpack_verified'];

	return is_array( $verified ) && 'user' === ( $verified['type'] ?? '' ) ? (int) $verified['user_id'] : $user;
} );

add_filter( 'rest_authentication_errors', function ( $result ) {
	if ( ! empty( $result ) || ! array_key_exists( 'e2e_jetpack_verified', $GLOBALS ) ) {
		return $result;
	}

	return $GLOBALS['e2e_jetpack_verified']
		? true
		: new WP_Error( 'rest_invalid_signature', 'The request is not signed correctly.', [ 'status' => 400 ] );
} );
