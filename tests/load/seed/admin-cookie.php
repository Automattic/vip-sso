<?php
/**
 * Mint a signed-in cookie for the harness administrator (perf-admin, a Super
 * Admin on the multisite), for P1-C's page timings: Settings > General and
 * Network Settings. The session carries the plugin's `vip_saml` flag, as a real
 * SAML sign-in leaves it (see seed/cookies.php), so forced SSO accepts it.
 *
 *   SITE=multi bin/wp eval-file /seed/admin-cookie.php
 *
 * Prints one line, the Cookie header value.
 *
 * Test fixture only - never deployed. It mints auth cookies, so it acts only on
 * the load stack (VIP_SSO_LOAD, defined by stack/wp/wp-config.php).
 */

if ( ! defined( 'VIP_SSO_LOAD' ) || true !== VIP_SSO_LOAD ) {
	return;
}

add_filter(
	'attach_session_information',
	static function ( $session ) {
		$session['vip_saml'] = true;
		return $session;
	}
);

$user = get_user_by( 'login', 'perf-admin' );

if ( ! $user ) {
	fwrite( STDERR, "no perf-admin user\n" );
	exit( 1 );
}

$exp   = time() + DAY_IN_SECONDS;
$token = WP_Session_Tokens::get_instance( $user->ID )->create( $exp );

echo LOGGED_IN_COOKIE . '=' . rawurlencode( wp_generate_auth_cookie( $user->ID, $exp, 'logged_in', $token ) )
	. '; ' . AUTH_COOKIE . '=' . rawurlencode( wp_generate_auth_cookie( $user->ID, $exp, 'auth', $token ) ) . "\n";
