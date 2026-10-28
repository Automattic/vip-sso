<?php
/**
 * A clock for the Identity namespace: time() plus $GLOBALS['__identity_clock_offset'] seconds.
 *
 * PHP resolves an unqualified time() inside WPVIP\SSO\Identity to this
 * function when it is defined, so a test can age a NameID claim past
 * NAME_ID_CLAIM_GRACE without sleeping. With no offset it is time(). Load it
 * before any Identity code runs (the test file requires it at the top).
 */

namespace WPVIP\SSO\Identity {
	if ( ! function_exists( __NAMESPACE__ . '\\time' ) ) {
		/**
		 * The current time, moved by the test's offset.
		 *
		 * @return int
		 */
		function time() {
			return \time() + (int) ( $GLOBALS['__identity_clock_offset'] ?? 0 );
		}
	}
}
