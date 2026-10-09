<?php
/**
 * Mint signed-in cookies for S7 (signed-in browsing), without a sign-in per
 * VU. Each session is created the way a real SAML sign-in leaves it: a
 * session token carrying the plugin's `vip_saml` flag (see
 * Security\attach_saml_session_flag()), so the per-request 2FA interplay code
 * reads a SAML session, not a password one.
 *
 *   bin/wp eval-file /seed/cookies.php <count> [first_user_n=1]
 *
 * Prints JSON: [{ "user": id, "cookie": "name=value; name=value" }, ...]
 * with both the logged-in and the wp-admin auth cookie.
 *
 * Test fixture only - never deployed. It mints auth cookies, so it acts only
 * on the load stack (VIP_SSO_LOAD, defined by stack/wp/wp-config.php).
 */

if ( ! defined( 'VIP_SSO_LOAD' ) || true !== VIP_SSO_LOAD ) {
	return;
}

$count = (int) ( $args[0] ?? 100 );
$first = (int) ( $args[1] ?? 1 );
$out   = [];

add_filter(
	'attach_session_information',
	static function ( $session ) {
		$session['vip_saml'] = true;
		return $session;
	}
);

for ( $n = $first; $n < $first + $count; $n++ ) {
	$user = get_user_by( 'email', "user{$n}@perf.test" );
	if ( ! $user ) {
		continue;
	}

	// Editor on this site, like a mapped perf-editors sign-in, so wp-admin opens.
	if ( ! in_array( 'editor', (array) $user->roles, true ) ) {
		$user->set_role( 'editor' );
	}

	$exp   = time() + 7 * DAY_IN_SECONDS;
	$token = WP_Session_Tokens::get_instance( $user->ID )->create( $exp );

	$out[] = [
		'user'   => $user->ID,
		'cookie' => LOGGED_IN_COOKIE . '=' . rawurlencode( wp_generate_auth_cookie( $user->ID, $exp, 'logged_in', $token ) )
			. '; ' . AUTH_COOKIE . '=' . rawurlencode( wp_generate_auth_cookie( $user->ID, $exp, 'auth', $token ) ),
	];
}

echo wp_json_encode( $out );
