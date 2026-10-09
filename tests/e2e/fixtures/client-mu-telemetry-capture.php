<?php
/**
 * Plugin Name: e2e telemetry capture
 *
 * The real VIP Telemetry library (mounted from vip-go-mu-plugins-built)
 * batches events and posts them to Tracks on shutdown through WP_Http. This
 * intercepts that request at `pre_http_request`, appends the decoded body
 * to a log the spec reads, and answers 200 so nothing leaves the container.
 * Test fixture only - never deployed. It writes a file, so it acts only on
 * the e2e stack (VIP_SSO_E2E, set by run.sh).
 */

if ( ! defined( 'VIP_SSO_E2E' ) || true !== VIP_SSO_E2E ) {
	return;
}

add_filter( 'pre_http_request', function ( $pre, $args, $url ) {
	if ( false === strpos( $url, 'tracks/record' ) && false === stripos( $url, 'pendo' ) ) {
		return $pre;
	}

	file_put_contents(
		WP_CONTENT_DIR . '/telemetry-e2e.log',
		wp_json_encode( [ 'url' => $url, 'body' => json_decode( (string) ( $args['body'] ?? '' ), true ) ] ) . "\n",
		FILE_APPEND
	);

	return [
		'headers'  => [],
		'body'     => '{}',
		'response' => [ 'code' => 200, 'message' => 'OK' ],
		'cookies'  => [],
		'filename' => null,
	];
}, 10, 3 );
