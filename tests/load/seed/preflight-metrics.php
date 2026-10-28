<?php
/**
 * P1: measure one `wp vip-sso preflight` run from inside WP-CLI. Loaded with
 * --exec by bin/p1.py, the same way the e2e budget specs measure the command
 * (tests/e2e/specs/acceptance-pa-003-preflight.spec.js METRICS_EXEC): queries,
 * wall time, switch_to_blog events, and the text of every query that names
 * the user tables or the plugin's two store tables. Also the slowest query.
 * One JSON line on stderr, prefixed P1_METRICS.
 *
 *   bin/wp "--exec=require '/seed/preflight-metrics.php';" vip-sso preflight --format=json
 *
 * Test fixture only - never deployed. Does nothing outside the load stack
 * (VIP_SSO_LOAD=1 in the php service environment).
 */
if ( '1' !== getenv( 'VIP_SSO_LOAD' ) ) {
	return;
}

define( 'SAVEQUERIES', true );

WP_CLI::add_hook(
	'before_invoke:vip-sso preflight',
	static function () {
		global $wpdb;
		$GLOBALS['p1_metrics'] = array(
			'q'      => $wpdb->num_queries,
			'i'      => count( (array) $wpdb->queries ),
			't'      => microtime( true ),
			'switch' => 0,
			'off'    => 0,
			'main'   => get_main_site_id(),
			'home'   => get_current_blog_id(),
		);
		add_action(
			'switch_blog',
			static function ( $new ) {
				$m = &$GLOBALS['p1_metrics'];
				++$m['switch'];
				if ( ! in_array( (int) $new, array( $m['main'], $m['home'] ), true ) ) {
					++$m['off'];
				}
			}
		);
	}
);

register_shutdown_function(
	static function () {
		global $wpdb;
		if ( empty( $GLOBALS['p1_metrics'] ) ) {
			return;
		}
		$m       = $GLOBALS['p1_metrics'];
		$rows    = array_slice( (array) $wpdb->queries, $m['i'] );
		$sql     = array_map( static fn( $q ) => is_array( $q ) ? (string) $q[0] : (string) $q, $rows );
		$users   = implode( '|', array_map( 'preg_quote', array_filter( array( $wpdb->users, $wpdb->usermeta, (string) $wpdb->blogs ) ) ) );
		$store   = preg_quote( $wpdb->base_prefix . 'vip_sso_replay' ) . '|' . preg_quote( $wpdb->base_prefix . 'vip_sso_name_id' );
		$slowest = array( 'ms' => 0, 'sql' => '' );
		foreach ( $rows as $q ) {
			$ms = is_array( $q ) ? (float) $q[1] * 1000 : 0;
			if ( $ms > $slowest['ms'] ) {
				$slowest = array( 'ms' => round( $ms, 2 ), 'sql' => substr( (string) $q[0], 0, 400 ) );
			}
		}
		fwrite(
			STDERR,
			'P1_METRICS ' . wp_json_encode(
				array(
					'queries'        => $wpdb->num_queries - $m['q'],
					'seconds'        => round( microtime( true ) - $m['t'], 3 ),
					'switch'         => $m['switch'],
					'off'            => $m['off'],
					'slowest'        => $slowest,
					'user_queries'   => array_values( array_filter( $sql, static fn( $s ) => (bool) preg_match( '/\b(' . $users . ')\b/', $s ) ) ),
					'store_queries'  => array_values( array_filter( $sql, static fn( $s ) => (bool) preg_match( '/\b(' . $store . ')\b/', $s ) ) ),
				)
			) . "\n"
		);
	}
);
