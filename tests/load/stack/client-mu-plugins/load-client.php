<?php
/**
 * VIP SSO load harness: many client keys from one machine (S11, PA-vip-sso-175,
 * 0.14.0 plan section 7).
 *
 * The plugin's per-client sign-in start budget keys on REMOTE_ADDR, and k6 runs
 * on one address. To drive the options table's ceiling (6,000 starts a minute)
 * without the per-client budget (120 a minute) stopping it first, a request
 * names its client in X-Load-Client (1 to 999) and this puts that into
 * REMOTE_ADDR as 10.77.<n / 256>.<n % 256> before any plugin reads it. The
 * plugin is not changed or told: it sees a client address, as behind VIP's edge.
 *
 * Test fixture only - never deployed. It does nothing unless every one of
 * these holds, each checked on its own:
 *  - VIP_SSO_LOAD is defined (stack/wp/wp-config.php; PA-vip-sso-109),
 *  - the stack was started with LOAD_CLIENT_HEADER=1 (bin/run.sh S11 sets it
 *    and puts it back to 0),
 *  - the request is a web request carrying a one to three digit X-Load-Client.
 * tests/FixtureGuardTest.php pins the guard below.
 */

if ( ! defined( 'VIP_SSO_LOAD' ) || true !== VIP_SSO_LOAD ) {
	return;
}

if ( '1' !== getenv( 'LOAD_CLIENT_HEADER' ) || 'cli' === PHP_SAPI ) {
	return;
}

$vipsso_load_client = isset( $_SERVER['HTTP_X_LOAD_CLIENT'] ) ? (string) $_SERVER['HTTP_X_LOAD_CLIENT'] : '';

if ( 1 === preg_match( '/^[0-9]{1,3}$/', $vipsso_load_client ) ) {
	$_SERVER['REMOTE_ADDR'] = sprintf( '10.77.%d.%d', intdiv( (int) $vipsso_load_client, 256 ), (int) $vipsso_load_client % 256 );
}

unset( $vipsso_load_client );
