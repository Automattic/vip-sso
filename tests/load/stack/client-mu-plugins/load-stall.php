<?php
/**
 * VIP SSO load harness: the stalled lock holder of S10 shape D (PA-vip-sso-165,
 * 0.13.0 plan section 10).
 *
 * Makes one request sleep inside its binding insert, so the account lock it
 * holds (30 seconds) expires under it and a second request can take the account
 * over, the way verify 0.11.0 r4 reproduced by hand (race matrix case 4). The
 * request then resumes and its insert lands late; what the plugin does about
 * that is what shape D measures.
 *
 * Test fixture only - never deployed. It does nothing unless every one of
 * these holds, and each is checked on its own:
 *  - VIP_SSO_LOAD is defined (stack/wp/wp-config.php; PA-vip-sso-109),
 *  - the stack was started with LOAD_STALL=1 (bin/run.sh S10 sets it for shape D
 *    and puts it back to 0),
 *  - the request carries X-Load-Stall: <seconds> (k6 sends it on the first
 *    request of a group only),
 *  - the account is a race account (ID from 5,000,001, bin/seed.sh unbound).
 *
 * The sleep happens once per request, is capped, and is logged to the PHP log so
 * the run can count that it really happened. tests/FixtureGuardTest.php pins
 * the guard below.
 */

if ( ! defined( 'VIP_SSO_LOAD' ) || true !== VIP_SSO_LOAD ) {
	return;
}

if ( '1' !== getenv( 'LOAD_STALL' ) ) {
	return;
}

add_action(
	'add_user_meta',
	static function ( $user_id, $meta_key ) {
		static $done = false;

		// The binding row: the first write a first-login bind makes after it has claimed the NameID.
		if ( $done || '_vip_saml_name_id_hash' !== $meta_key || (int) $user_id < 5000001 ) {
			return;
		}

		$header = isset( $_SERVER['HTTP_X_LOAD_STALL'] ) ? (string) $_SERVER['HTTP_X_LOAD_STALL'] : '';

		if ( 1 !== preg_match( '/^[0-9]{1,2}$/', $header ) ) {
			return;
		}

		$seconds = min( 45, (int) $header );

		if ( $seconds < 1 ) {
			return;
		}

		$done = true;

		// phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- the run counts these lines.
		error_log( sprintf( 'vip-sso-load stall user_id=%d seconds=%d', (int) $user_id, $seconds ) );
		sleep( $seconds ); // phpcs:ignore WordPress.WP.AlternativeFunctions.sleep_sleep -- the point of the fixture.
	},
	10,
	2
);
