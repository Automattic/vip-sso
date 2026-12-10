<?php
/**
 * Test-only: forget what one test left behind, after every test
 * (PA-vip-sso-201, verify 0.15.2 V3-01).
 *
 * The suite passed in its default order and failed under --order-by=random
 * because state leaked from one test to the next. Most classes reset the
 * globals they know they touch, and each missed a few they did not know a
 * neighbor wrote. This hook is the one shared reset for the state that
 * crosses classes, run after every test's own tearDown():
 *
 * - `__wp_option_rows`, `__wp_notoptions` and `__wp_object_cache`: rows that
 *   add_option() and the managed SP keypair write. Classes reset
 *   `__wp_options` and `__wp_site_options`, which are not the same store, so
 *   a keypair made in one class was still there in the next (PreflightTest's
 *   "no SP keypair" cases).
 * - `vip_sso_config_audit_logged`: config_audit() logs a given event once
 *   per site and name per request; a second test expecting the line found
 *   it already logged (NetworkModeSourceTest).
 * - Multisite mode (`__wp_is_multisite`), which every class sets for itself
 *   in setUp() and a few turned on without turning off again (ConfigTest's
 *   ACS URL case read the main site's home URL).
 * - `__wp_sites`, the site IDs get_sites() returns: a multisite data set
 *   that listed three sites made the next class's site count read 3
 *   (verify 0.15.3 V-01).
 * - The metadata-SLO-dropped memo (a per-blog static in Config), for every
 *   blog a test can make current (verify 0.15.3 V-06).
 * - The own-keys and main-home memos, through the existing
 *   slo_own_keys( true ) seam (which also clears sp_main_home_root()).
 * - The identity layer's per-request state, through its own
 *   reset_request_state().
 *
 * It never touches `__wp_options`, `__wp_site_options`, filters, the
 * environment or the current blog: a test's own setUp() decides those.
 */

use PHPUnit\Runner\AfterTestHook;

final class VipSsoResetBetweenTests implements AfterTestHook {

	public function executeAfterTest( string $test, float $time ): void {
		$GLOBALS['__wp_option_rows']              = [];
		$GLOBALS['__wp_notoptions']               = [];
		$GLOBALS['__wp_object_cache']             = [];
		$GLOBALS['vip_sso_config_audit_logged']   = [];

		$GLOBALS['__wp_is_multisite']             = false;
		$GLOBALS['__wp_sites']                    = [];

		$blog = $GLOBALS['__wp_current_blog'] ?? 1;
		for ( $id = 0; $id <= 10; $id++ ) {
			$GLOBALS['__wp_current_blog'] = $id;
			\WPVIP\SSO\Config\metadata_slo_dropped( false );
		}
		$GLOBALS['__wp_current_blog'] = $blog;

		\WPVIP\SSO\Config\slo_own_keys( true );
		\WPVIP\SSO\Identity\reset_request_state();
	}
}
