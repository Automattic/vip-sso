<?php
/**
 * A clock for the Store namespace: time() plus $GLOBALS['__store_clock_offset'] seconds,
 * or, when that is not set, plus $GLOBALS['__identity_clock_offset'] (a
 * request has one clock, so a test that ages the Identity clock ages this one
 * with it). Setting the Store offset alone models a node whose clock differs.
 *
 * PHP resolves an unqualified time() inside WPVIP\SSO\Store to this function
 * when it is defined, so a test can move a request past its binding lock's
 * expiry (Store\BINDING_LOCK_TTL) without sleeping. With no offset it is
 * time(). The bootstrap loads it before src/store.php runs. The store shim's
 * stall hook (VIP_SSO_Test_Store_Wpdb::stall()) moves this clock and the
 * Identity one (tests/shims/identity-clock.php) together. Test-only.
 */

namespace WPVIP\SSO\Store {
	if ( ! function_exists( __NAMESPACE__ . '\\time' ) ) {
		/**
		 * The current time, moved by the test's offset.
		 *
		 * @return int
		 */
		function time() {
			return \time() + (int) ( $GLOBALS['__store_clock_offset'] ?? $GLOBALS['__identity_clock_offset'] ?? 0 );
		}
	}
}
