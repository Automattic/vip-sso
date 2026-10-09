<?php
/**
 * Stand-ins for the two Jetpack and core classes src/jetpack.php touches:
 * Jetpack's Connection Manager (only get_connection_owner_id(), which the
 * owner exemption reads) and core's IXR_Error (what the jetpack.jsonAPI
 * guard returns). Loaded by JetpackTokenTest only. No signature, token or
 * HMAC is ever built: the tests hand the filter the array Jetpack passes it
 * after a signature has verified. Test-only, never shipped.
 */

namespace Automattic\Jetpack\Connection {

	if ( ! class_exists( Manager::class, false ) ) {
		class Manager {

			/** @var int|false What get_connection_owner_id() returns. */
			public static $vip_sso_test_owner_id = false;

			public function get_connection_owner_id() {
				return self::$vip_sso_test_owner_id;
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
