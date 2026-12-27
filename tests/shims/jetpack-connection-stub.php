<?php
/**
 * Stand-ins for the parts of Jetpack's connection manager that VIP SSO
 * calls (jetpack-connection package, Automattic\Jetpack\Connection\Manager),
 * and core's IXR_Error, for two consumers:
 *
 * - the jetpack_connection preflight check: is_connected(),
 *   get_connection_owner_id(), get_tokens()->get_user_tokens(),
 *   get_connected_users();
 * - src/jetpack.php: get_connection_owner_id() for the owner
 *   exemption, and IXR_Error for the jetpack.jsonAPI guard.
 *
 * Jetpack is not loaded in the test harnesses. State is static so a test sets
 * it before the code under test runs and resets it in tearDown(). Test-only,
 * never shipped. No tokens, signatures, HMACs or secrets: the token store
 * holds placeholder strings keyed by user ID, as Jetpack keys it.
 */

namespace Automattic\Jetpack\Connection {

	if ( ! class_exists( __NAMESPACE__ . '\\Manager', false ) ) {
		class Manager {

			/** @var bool What is_connected() returns. */
			public static $connected = false;

			/** @var int|false Owner for the preflight tests. */
			public static $owner_id = false;

			/** @var int|false Owner for the token refusal tests. */
			public static $vip_sso_test_owner_id = false;

			/** @var array|false The user_tokens option: user ID => token. */
			public static $user_tokens = [];

			/** @var \Throwable|null Thrown by is_connected() when set. */
			public static $throw = null;

			/** @var int Calls to get_connected_users(), which the check must not need. */
			public static $connected_users_calls = 0;

			/** @var int[] User IDs disconnect_user() was called for (src/identity.php reset step). */
			public static $disconnected = [];

			public static function reset(): void {
				self::$disconnected          = [];
				self::$connected             = false;
				self::$owner_id              = false;
				self::$vip_sso_test_owner_id = false;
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
				return false !== self::$owner_id ? self::$owner_id : self::$vip_sso_test_owner_id;
			}

			public function get_tokens() {
				return new Tokens();
			}

			public function is_connection_owner( $user_id = false ) {
				return (int) $user_id === (int) $this->get_connection_owner_id();
			}

			public function is_user_connected( $user_id = false ) {
				return isset( self::$user_tokens[ (int) $user_id ] );
			}

			/** Removes the token locally, as Jetpack's does with the third argument; a test can leave it linked (`__reset_fail`). */
			public function disconnect_user( $user_id = null, $can_overwrite_primary_user = false, $force_disconnect_locally = false ) {
				self::$disconnected[] = (int) $user_id;

				if ( ! empty( $GLOBALS['__reset_fail']['jetpack'] ) ) {
					return false;
				}

				unset( self::$user_tokens[ (int) $user_id ] );

				return true;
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
}

namespace {

	if ( ! class_exists( 'IXR_Error', false ) ) {
		class IXR_Error {

			public $code;
			public $message;

			public function __construct( $code, $message ) {
				$this->code    = $code;
				$this->message = $message;
			}
		}
	}
}
