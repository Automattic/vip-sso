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
 * PA-vip-sso-061 adds the XML-RPC side, still without a signature:
 *
 * - `e2e_jetpack_token=blog` stands for a request signed with the site's blog
 *   token (the default is a user token; a user token needs `e2e_jetpack_user`);
 * - on `xmlrpc_methods`, when the verification was not refused, it exposes
 *   `jetpack.e2eEcho` and `jetpack.jsonAPI` (the latter passed through
 *   `jetpack_xmlrpc_unauthenticated_methods`, where VIP SSO puts its guard).
 *   A refused user-token request exposes neither, so the call faults, as an
 *   unsigned request to a Jetpack method does;
 * - `e2e_late_force=1` adds `wpsimplesaml_force` => true on
 *   `after_setup_theme`, as a theme that forces SSO would: after
 *   `plugins_loaded` 2 has already made the verification (PA-vip-sso-049).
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

// Forcing a theme adds: after plugins_loaded 2, so the first verification saw an unforced site.
// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- test fixture.
if ( isset( $_GET['e2e_late_force'] ) && '1' === $_GET['e2e_late_force'] ) {
	add_action( 'after_setup_theme', function () {
		add_filter( 'wpsimplesaml_force', '__return_true', 30 );
	} );
}

/** XML-RPC stand-in for a Jetpack method: reports which token verified. */
function e2e_jetpack_echo() {
	$verified = $GLOBALS['e2e_jetpack_verified'] ?? null;

	return 'e2e-jetpack-ok:' . ( is_array( $verified ) ? $verified['type'] . ':' . (int) $verified['user_id'] : 'none' );
}

/**
 * XML-RPC stand-in for Jetpack's `jetpack.jsonAPI`, which serves the
 * WordPress.com REST API as the user its second argument names.
 *
 * @param mixed $args XML-RPC arguments.
 */
function e2e_jetpack_json_api( $args = [] ) {
	$user = is_array( $args ) && isset( $args[1][1] ) ? (int) $args[1][1] : 0;

	return 'e2e-json-api-ok:' . $user;
}

add_action( 'plugins_loaded', function () {
	// phpcs:disable WordPress.Security.NonceVerification.Recommended -- test fixture.
	$blog = isset( $_GET['e2e_jetpack_token'] ) && 'blog' === $_GET['e2e_jetpack_token'];

	// `_for` marks Jetpack's REST requests, `for` its alternate XML-RPC endpoint.
	$for = $_GET['_for'] ?? $_GET['for'] ?? '';

	if ( 'jetpack' !== $for ) {
		return;
	}

	if ( $blog ) {
		$verified = [
			'type'      => 'blog',
			'token_key' => 'e2e',
			'user_id'   => 0,
		];
	} else {
		if ( ! isset( $_GET['e2e_jetpack_user'] ) ) {
			return;
		}

		$user = get_user_by( 'login', sanitize_user( wp_unslash( $_GET['e2e_jetpack_user'] ) ) );

		if ( ! $user ) {
			return;
		}

		$verified = [
			'type'      => 'user',
			'token_key' => 'e2e',
			'user_id'   => $user->ID,
		];
	}
	// phpcs:enable

	$GLOBALS['e2e_jetpack_verified'] = apply_filters( 'jetpack_signature_check_token', $verified, null, '' );
}, 2 );

add_filter( 'xmlrpc_methods', function ( $methods ) {
	// A refused (false) or absent verification exposes nothing, like an unsigned request.
	if ( empty( $GLOBALS['e2e_jetpack_verified'] ) ) {
		return $methods;
	}

	$verified = $GLOBALS['e2e_jetpack_verified'];
	$user     = is_array( $verified ) && 'user' === ( $verified['type'] ?? '' ) ? get_user_by( 'id', (int) $verified['user_id'] ) : false;

	// Like Jetpack's xmlrpc_methods(): the Jetpack methods (here the echo and
	// jsonAPI stand-ins) go through jetpack_xmlrpc_unauthenticated_methods last,
	// with ( methods, core methods, user ). The user is false for a blog token.
	$jetpack_methods = [
		'jetpack.e2eEcho' => 'e2e_jetpack_echo',
		'jetpack.jsonAPI' => 'e2e_jetpack_json_api',
	];

	return array_merge( $methods, apply_filters( 'jetpack_xmlrpc_unauthenticated_methods', $jetpack_methods, $methods, $user ) );
} );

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
