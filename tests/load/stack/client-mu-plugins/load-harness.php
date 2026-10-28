<?php
/**
 * VIP SSO load harness client mu-plugin. Loaded by the VIP mu-plugins loader
 * from client-mu-plugins, as customer code is on VIP.
 *
 * Per-request probe (LOAD_PROBE=1): one JSON line per PHP request to
 * /var/log/probe/probe.log with wall time, peak memory, SQL count and the
 * counters each hypothesis in the plan is about:
 *   switch_blog        H1  network-role fan-out (switch_to_blog calls)
 *   role_writes        H1  capability writes (set_role / add_role)
 *   saml_config_builds H7  wpsimplesaml_config pipeline runs (metadata parse)
 *   transient_sets     H3  site transients written (the 0.10.0 replay store; 0 once claims are table rows)
 *   replay_claims      H3  INSERT IGNORE statements on the plugin's replay table (0.11.0 replay store)
 *   usermeta_scans     H2  get_users() meta_value lookups
 * k6 tags each request with X-Load-Tag (scenario:checkpoint) so
 * bin/analyze.py can join the probe to latency.
 *
 * Test fixture only - never deployed. It lifts VIP's login limiter, so it acts
 * only on the load stack (VIP_SSO_LOAD, defined by stack/wp/wp-config.php;
 * PA-vip-sso-109).
 */

if ( ! defined( 'VIP_SSO_LOAD' ) || true !== VIP_SSO_LOAD ) {
	return;
}

add_filter( 'wpcom_vip_qm_enable', '__return_false', 1000 );

// One IP for every k6 VU; keep VIP's login limiter out of the measurement.
foreach ( array( 'wpcom_vip_ip_username_login_threshold', 'wpcom_vip_ip_login_threshold', 'wpcom_vip_username_login_threshold' ) as $vipsso_load_f ) {
	add_filter( $vipsso_load_f, fn() => 100000 );
}

if ( '1' !== getenv( 'LOAD_PROBE' ) ) {
	return;
}

$GLOBALS['vipsso_probe'] = array(
	't0'                 => $_SERVER['REQUEST_TIME_FLOAT'] ?? microtime( true ),
	'queries'            => 0,
	'switch_blog'        => 0,
	'role_writes'        => 0,
	'saml_config_builds' => 0,
	'transient_sets'     => 0,
	'replay_claims'      => 0,
	'usermeta_scans'     => 0,
);

// Phase timestamps (ms since request start), to attribute per-request cost
// to a stage of the WordPress load: plugin files, init hooks, the rest.
foreach ( array( 'plugins_loaded', 'init', 'wp_loaded', 'wp' ) as $vipsso_load_phase ) {
	add_action(
		$vipsso_load_phase,
		static function () use ( $vipsso_load_phase ) {
			$GLOBALS['vipsso_probe']['phase'][ $vipsso_load_phase ] = round( ( microtime( true ) - $GLOBALS['vipsso_probe']['t0'] ) * 1000, 1 );
		},
		PHP_INT_MIN
	);
}

add_filter(
	'query',
	static function ( $sql ) {
		++$GLOBALS['vipsso_probe']['queries'];
		if ( 0 === strncasecmp( ltrim( $sql ), 'INSERT IGNORE', 13 ) && false !== strpos( $sql, 'vip_sso_replay' ) ) {
			++$GLOBALS['vipsso_probe']['replay_claims'];
		}
		return $sql;
	}
);

add_action(
	'switch_blog',
	static function ( $new, $prev ) {
		if ( (int) $new !== (int) $prev ) {
			++$GLOBALS['vipsso_probe']['switch_blog'];
		}
	},
	10,
	2
);

add_action(
	'set_user_role',
	static function () {
		++$GLOBALS['vipsso_probe']['role_writes'];
	}
);
add_action(
	'add_user_role',
	static function () {
		++$GLOBALS['vipsso_probe']['role_writes'];
	}
);

// Priority 1: counts every build of the config, before VIP SSO's filters.
add_filter(
	'wpsimplesaml_config',
	static function ( $config ) {
		++$GLOBALS['vipsso_probe']['saml_config_builds'];
		return $config;
	},
	1
);

add_action(
	'setted_site_transient',
	static function () {
		++$GLOBALS['vipsso_probe']['transient_sets'];
	}
);

add_action(
	'pre_get_users',
	static function ( $query ) {
		if ( '' !== (string) $query->get( 'meta_value' ) ) {
			++$GLOBALS['vipsso_probe']['usermeta_scans'];
		}
	}
);

register_shutdown_function(
	static function () {
		$p   = $GLOBALS['vipsso_probe'];
		$e   = error_get_last();
		$row = array(
			'ts'     => round( microtime( true ), 3 ),
			'tag'    => $_SERVER['HTTP_X_LOAD_TAG'] ?? '',
			'host'   => $_SERVER['HTTP_HOST'] ?? 'cli',
			'uri'    => strtok( (string) ( $_SERVER['REQUEST_URI'] ?? '' ), '?' ),
			'status' => http_response_code(),
			'ms'     => round( ( microtime( true ) - $p['t0'] ) * 1000, 1 ),
			'mem_kb' => (int) ( memory_get_peak_usage( true ) / 1024 ),
			'user'   => function_exists( 'get_current_user_id' ) ? get_current_user_id() : 0,
		) + array_diff_key( $p, array( 't0' => 1 ) );

		if ( $e && in_array( $e['type'], array( E_ERROR, E_CORE_ERROR, E_COMPILE_ERROR ), true ) ) {
			$row['fatal'] = $e['message'];
		}

		if ( 'cli' === PHP_SAPI ) {
			return;
		}

		// phpcs:ignore WordPress.WP.AlternativeFunctions -- probe output, not site I/O.
		@file_put_contents( '/var/log/probe/probe.log', json_encode( $row ) . "\n", FILE_APPEND | LOCK_EX );
	}
);
