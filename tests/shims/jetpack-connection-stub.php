<?php
/**
 * A stand-in for the parts of Jetpack's connection manager that VIP SSO's
 * jetpack_connection preflight check calls (jetpack-connection package,
 * Automattic\Jetpack\Connection\Manager). Loaded by the tests that need a
 * connected Jetpack; Jetpack is not loaded in the test harnesses. State is
 * static so a test sets it before run() and resets it in tearDown().
 * Test-only, never shipped. No tokens, signatures or secrets: the token
 * store holds placeholder strings keyed by user ID, as Jetpack keys it.
 */

namespace Automattic\Jetpack\Connection;

if ( ! class_exists( __NAMESPACE__ . '\\Manager', false ) ) {
	class Manager {

		/** @var bool What is_connected() returns. */
		public static $connected = false;

		/** @var int|false What get_connection_owner_id() returns. */
		public static $owner_id = false;

		/** @var array|false The user_tokens option: user ID => token. */
		public static $user_tokens = [];

		/** @var \Throwable|null Thrown by is_connected() when set. */
		public static $throw = null;

		/** @var int Calls to get_connected_users(), which the check must not need. */
		public static $connected_users_calls = 0;

		public static function reset(): void {
			self::$connected             = false;
			self::$owner_id              = false;
			self::$user_tokens           = [];
			self::$throw                 = null;
			self::$connected_users_calls = 0;
		}

		public function is_connected() {
			if ( self::$throw ) {
				throw self::$throw;
			}

			return self::$connected;
		}

		public function get_connection_owner_id() {
			return self::$owner_id;
		}

		public function get_tokens() {
			return new Tokens();
		}

		public function get_connected_users( $capability = 'any', $limit = null ) {
			++self::$connected_users_calls;

			return array_values( array_filter( array_map( 'get_userdata', array_keys( (array) self::$user_tokens ) ) ) );
		}
	}

	class Tokens {

		public function get_user_tokens() {
			return Manager::$user_tokens;
		}
	}
}
