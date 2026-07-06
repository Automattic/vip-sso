<?php
/**
 * Minimal WP shims so the Config/Users/Security logic can be unit tested
 * without a WordPress install. Only what the code under test touches.
 * src/admin.php is intentionally not loaded; it is exercised in the
 * dev-env / e2e phase, not in unit tests.
 */

// In-memory option stores, settable from tests.
$GLOBALS['__wp_options']      = [];
$GLOBALS['__wp_site_options'] = [];
$GLOBALS['__wp_is_multisite'] = false;
$GLOBALS['__wp_filters']      = [];

if ( ! function_exists( 'home_url' ) ) {
	function home_url( $path = '' ) {
		return 'https://example.com' . $path;
	}
}

if ( ! function_exists( 'get_option' ) ) {
	function get_option( $name, $default = false ) {
		return $GLOBALS['__wp_options'][ $name ] ?? $default;
	}
}

if ( ! function_exists( 'get_site_option' ) ) {
	function get_site_option( $name, $default = false ) {
		return $GLOBALS['__wp_site_options'][ $name ] ?? $default;
	}
}

if ( ! function_exists( 'is_multisite' ) ) {
	function is_multisite() {
		return $GLOBALS['__wp_is_multisite'];
	}
}

if ( ! function_exists( 'is_wp_error' ) ) {
	function is_wp_error( $thing ) {
		return $thing instanceof WP_Error;
	}
}

if ( ! class_exists( 'WP_Error' ) ) {
	class WP_Error {
		public $code;
		public function __construct( $code = '', $message = '' ) {
			$this->code = $code;
		}
	}
}

if ( ! function_exists( 'apply_filters' ) ) {
	// Just enough of the hook API for the code under test: registered
	// test callbacks run in priority order, mimicking the upstream chain.
	function apply_filters( $hook, $value, ...$args ) {
		$callbacks = $GLOBALS['__wp_filters'][ $hook ] ?? [];
		ksort( $callbacks );

		foreach ( $callbacks as $priority_group ) {
			foreach ( $priority_group as $callback ) {
				$value = $callback( $value, ...$args );
			}
		}

		return $value;
	}
}

if ( ! function_exists( 'add_filter' ) ) {
	function add_filter( $hook, $callback, $priority = 10 ) {
		$GLOBALS['__wp_filters'][ $hook ][ $priority ][] = $callback;
		return true;
	}
}

if ( ! function_exists( 'wp_json_encode' ) ) {
	function wp_json_encode( $data ) {
		return json_encode( $data );
	}
}

require_once dirname( __DIR__ ) . '/src/namespace.php';
require_once dirname( __DIR__ ) . '/src/config.php';
require_once dirname( __DIR__ ) . '/src/users.php';
require_once dirname( __DIR__ ) . '/src/security.php';
