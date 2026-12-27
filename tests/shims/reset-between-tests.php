<?php
/**
 * Test-only: forget what one test left behind, after every test
 * (verify 0.15.2 V3-01).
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
 * - The request context, back to the bootstrap defaults: the current blog
 *   (1) and the switch stack, the current user (0), and the admin, cron,
 *   network-admin, environment-type and home-URL overrides. NetworkModeSourceTest
 *   set blog 2 and never put it back, and the V-06 loop above used to save and
 *   restore the leaked value, so SecurityTest ran on blog 2 under some orders
 *   (verify 0.15.3 r2 V2-01).
 *
 * - The in-memory option, filter, user, session, cron and write-call stores.
 * - The stand-in SAML auth object (`__saml_instance`) and the sign-in-in-progress flag.
 * - The role definitions (`__wp_roles`), back to the bootstrap's.
 * - The plugin's process environment (`VIP_SAML_*`, `WPVIP_SSO_*`) and the
 *   Dashboard env-var shim (`__vip_env`).
 *
 * It never touches constants: a test's own setUp() decides what it needs.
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

		for ( $id = 0; $id <= 10; $id++ ) {
			$GLOBALS['__wp_current_blog'] = $id;
			\WPVIP\SSO\Config\metadata_slo_dropped( false );
		}

		// Request context back to the bootstrap defaults (verify 0.15.3 r2 V2-01).
		$GLOBALS['__wp_current_blog']    = 1;
		$GLOBALS['__wp_blog_stack']      = [];
		$GLOBALS['__wp_current_user_id'] = 0;
		unset(
			$GLOBALS['__wp_is_admin'],
			$GLOBALS['__wp_doing_cron'],
			$GLOBALS['__wp_is_network_admin'],
			$GLOBALS['__wp_environment_type'],
			$GLOBALS['__wp_home_url']
		);

		// Process environment a test set with putenv() and did not clear: the
		// plugin's own names only (verify 0.15.3 r2: a pinned IdP left by one
		// class showed up in IdpMetadataReasonTest's settings field).
		foreach ( array_keys( array_merge( (array) getenv(), $_ENV ) ) as $name ) {
			if ( 0 === strpos( (string) $name, 'VIP_SAML_' ) || 0 === strpos( (string) $name, 'WPVIP_SSO_' ) ) {
				putenv( (string) $name );
				unset( $_ENV[ $name ] );
			}
		}
		$GLOBALS['__vip_env'] = [];

		// The in-memory stores every class resets for itself in setUp(), and a
		// few did not reset in tearDown(): a filter such as
		// `wpsimplesaml_network_activated` left on by PA012SoapLogoutFollowupsTest
		// turned network mode on for SignInCookieBindingTest (seed 123456789).
		// Back to the bootstrap defaults; nothing registers any of them at load
		// time or in setUpBeforeClass().
		foreach ( [ '__wp_filters', '__wp_removed_actions', '__wp_options', '__wp_site_options', '__wp_users', '__wp_super_admins', '__wp_blogs_of_user', '__wp_user_meta', '__wp_site_transients', '__wp_transients', '__wp_sessions', '__wp_redirects', '__wp_cookies_set', '__wp_write_calls', '__wp_cron', '__wp_cron_blog', '__wp_get_home_url_calls', '__wp_destroyed_all', '__reset_fail', '__meta_delete_blocked', '__wp_password_sets', '__wp_app_passwords_deleted', '__wc_sessions_deleted' ] as $store ) {
			$GLOBALS[ $store ] = [];
		}

		// The stand-in SAML auth object and the "sign-in in progress" flag a
		// test installed (SetCurrentUserGateTest met a neighbor's stub that
		// had no getSessionIndex(), seed 42).
		$GLOBALS['__saml_instance'] = false;
		unset( $GLOBALS['vip_simple_saml_authenticating'] );

		// The two-factor layer's per-request state, the cookie jar its challenge
		// reads, the Two Factor shim's state and the test knobs (src/two-factor.php).
		unset(
			$GLOBALS['vip_sso_2fa_hold'],
			$GLOBALS['vip_sso_2fa_completing'],
			$GLOBALS['vip_sso_refused_sessions'],
			$GLOBALS['vip_sso_cookie_tokens'],
			$GLOBALS['vip_sso_session_kept'],
			$GLOBALS['vip_sso_resolving_user'],
			$GLOBALS['vip_sso_judging_current_user'],
			$GLOBALS['vip_sso_determine_ran'],
			$GLOBALS['__wp_core_unresolved'],
			$GLOBALS['__wp_core_depth'],
			$GLOBALS['__wp_core_caps_pipeline'],
			$GLOBALS['__wp_setcookie_fails'],
			$GLOBALS['__two_factor'],
			$GLOBALS['__is_ssl'],
			$GLOBALS['__wp_auth_cookies_sent'],
			$GLOBALS['__two_factor_no_class']
		);
		$_COOKIE  = [];
		$_POST    = [];
		$_GET     = [];
		$_REQUEST = [];
		unset( $_SERVER['REQUEST_METHOD'] );

		// The upstream redirection shim's URL. SpSigningKeyTest sets it to
		// sp.example.com and never put it back, which changed the redirect in
		// LoginChooserTest's byte-identical login form under CI seed 1797600257.
		unset( $GLOBALS['__saml_redirect_url'] );

		// The HTTP request log. A test that sends requests to example.org and
		// never cleared the log failed SoapLogoutAdvertisedTest's "no outbound
		// request" check under CI seed 1797647953.
		$GLOBALS['__wp_http_requests'] = [];

		// The role definitions. PreflightTest's throwing-role-lookup case sets
		// one to an object and several classes add roles without putting the
		// table back; a class that snapshots the table in setUpBeforeClass()
		// then restored the broken copy before every test (124 errors under
		// seed 1797515732, 4 under 1797515714).
		$GLOBALS['__wp_roles'] = VIP_SSO_TEST_DEFAULT_ROLES;

		\WPVIP\SSO\Config\slo_own_keys( true );
		\WPVIP\SSO\Identity\reset_request_state();
		\WPVIP\SSO\Idps\reset_request_state();
		VIP_SSO_Test_Idps::reset_request();
	}
}
