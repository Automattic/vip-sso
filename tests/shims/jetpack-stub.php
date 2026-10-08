<?php
/**
 * A stand-in for the one Jetpack method VIP SSO's preflight calls. Loaded by
 * the tests that need Jetpack present; every other test sees no Jetpack, or
 * (after one of these has run in the same process) a Jetpack whose modules
 * are all inactive. Test-only, never shipped.
 */

if ( ! class_exists( 'Jetpack', false ) ) {
	class Jetpack {

		/** @var string[] Module slugs that count as active. */
		public static $active_modules = [];

		public static function is_module_active( $module ) {
			return in_array( $module, self::$active_modules, true );
		}
	}
}
