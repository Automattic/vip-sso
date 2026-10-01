<?php
/**
 * PA-vip-sso-011 acceptance shims (PresAux QA). Loaded ONLY inside
 * @runInSeparateProcess children of PA011PreflightAbilityTest, never by the
 * parent process, so the global function and class definitions here cannot
 * leak into other tests (src/abilities.php checks function_exists(), and
 * other code may check for WP_CLI).
 *
 * Records:
 *   $GLOBALS['__pa011_abilities'][ name ] = args passed to wp_register_ability()
 *   $GLOBALS['__pa011_categories'][ slug ] = args passed to wp_register_ability_category()
 *   $GLOBALS['__pa011_caps']              = capabilities current_user_can() grants
 *   $GLOBALS['__pa011_cli']               = WP_CLI calls, in order
 *
 * Not a test case (no "Test" suffix).
 */

namespace {
	$GLOBALS['__pa011_abilities']  = [];
	$GLOBALS['__pa011_categories'] = [];
	$GLOBALS['__pa011_caps']       = [];
	$GLOBALS['__pa011_cli']        = [];

	if ( ! function_exists( 'wp_register_ability' ) ) {
		function wp_register_ability( $name, $args ) {
			$GLOBALS['__pa011_abilities'][ $name ] = $args;
			return true;
		}
	}

	if ( ! function_exists( 'wp_register_ability_category' ) ) {
		function wp_register_ability_category( $slug, $args ) {
			$GLOBALS['__pa011_categories'][ $slug ] = $args;
			return true;
		}
	}

	if ( ! function_exists( 'current_user_can' ) ) {
		function current_user_can( $cap ) {
			return in_array( $cap, $GLOBALS['__pa011_caps'], true );
		}
	}

	if ( ! class_exists( 'WP_CLI' ) ) {
		class WP_CLI {
			public static function success( $m ) {
				$GLOBALS['__pa011_cli'][] = [ 'success', $m ];
			}
			public static function warning( $m ) {
				$GLOBALS['__pa011_cli'][] = [ 'warning', $m ];
			}
			public static function line( $m = '' ) {
				$GLOBALS['__pa011_cli'][] = [ 'line', $m ];
			}
			public static function log( $m ) {
				$GLOBALS['__pa011_cli'][] = [ 'log', $m ];
			}
			public static function error( $m ) {
				$GLOBALS['__pa011_cli'][] = [ 'error', $m ];
				throw new \RuntimeException( 'WP_CLI::error: ' . $m );
			}
			public static function halt( $code ) {
				$GLOBALS['__pa011_cli'][] = [ 'halt', $code ];
			}
		}
	}
}

namespace WP_CLI\Utils {
	if ( ! function_exists( 'WP_CLI\\Utils\\format_items' ) ) {
		function format_items( $format, $items, $fields ) {
			$GLOBALS['__pa011_cli'][] = [ 'format_items', $format, $items, $fields ];
		}
	}
}
