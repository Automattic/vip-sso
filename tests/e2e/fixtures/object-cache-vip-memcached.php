<?php
/**
 * Plugin Name: e2e persistent object cache (VIP's memcached drop-in)
 *
 * The cache instance (wordpress-cache and cli-cache, port 8103, PA-vip-sso-175)
 * mounts this file as wp-content/object-cache.php, so WordPress loads it the
 * way it loads a platform drop-in. It does what VIP's own symlink does and
 * nothing else: it points the drop-in at the stack's memcached service and
 * loads VIP's drop-in from the pinned mu-plugins checkout (the one
 * run.sh fetches). The start budgets, the ceiling and the kill switch line
 * limit count in the object cache and need a persistent one; this is the only
 * instance that has one.
 *
 * The key salt is the table prefix, so the web container and its WP-CLI
 * sidecar share every key and another instance's cache (there is none: the
 * memcached service belongs to this instance) could not be read by mistake.
 *
 * Test fixture only - never deployed; inert unless run.sh's VIP_SSO_E2E marker
 * is defined (tests/FixtureGuardTest.php pins the guard below).
 */

if ( ! defined( 'VIP_SSO_E2E' ) || true !== VIP_SSO_E2E ) {
	return;
}

global $memcached_servers;
$memcached_servers = array( 'default' => array( 'memcached:11211' ) );

if ( ! defined( 'WP_CACHE_KEY_SALT' ) ) {
	define( 'WP_CACHE_KEY_SALT', $GLOBALS['table_prefix'] . ':' );
}

require_once __DIR__ . '/mu-plugins/drop-ins/object-cache.php';
