<?php
/**
 * Just enough of WP-CLI to run a CLI command method in a unit test and see
 * what it printed: format_items() and the WP_CLI message methods record
 * into $GLOBALS['__wp_cli_output'] instead of writing to a terminal.
 * WP_CLI::error() and halt() throw, the way the real ones end the command.
 *
 * Loaded by the tests that need it, not by tests/bootstrap.php, so no other
 * test sees a WP_CLI class.
 */

namespace WP_CLI\Utils {

	if ( ! function_exists( __NAMESPACE__ . '\\format_items' ) ) {
		function format_items( $format, $items, $fields ) {
			$GLOBALS['__wp_cli_output'][] = [ 'items', $format, $items, $fields ];
		}
	}
}

namespace {

	if ( ! class_exists( 'WP_CLI_Recorder_Exit' ) ) {
		class WP_CLI_Recorder_Exit extends \RuntimeException {}
	}

	if ( ! class_exists( 'WP_CLI' ) ) {
		class WP_CLI {
			public static function success( $message ) {
				$GLOBALS['__wp_cli_output'][] = [ 'success', $message ];
			}

			public static function warning( $message ) {
				$GLOBALS['__wp_cli_output'][] = [ 'warning', $message ];
			}

			public static function line( $message = '' ) {
				$GLOBALS['__wp_cli_output'][] = [ 'line', $message ];
			}

			public static function log( $message ) {
				$GLOBALS['__wp_cli_output'][] = [ 'log', $message ];
			}

			public static function error( $message ) {
				$GLOBALS['__wp_cli_output'][] = [ 'error', $message ];
				throw new WP_CLI_Recorder_Exit( (string) $message );
			}

			public static function halt( $code ) {
				$GLOBALS['__wp_cli_output'][] = [ 'halt', $code ];
				throw new WP_CLI_Recorder_Exit( 'halt ' . (int) $code );
			}
		}
	}
}
