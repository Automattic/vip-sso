<?php
/**
 * Plugin Name: e2e multisite port shim
 *
 * Test-environment artifact, not a plugin concern. This network's sites live
 * at "localhost:8094" and "sub.localhost:8094" (WordPress keeps a non-80/443
 * port in the site domain), but upstream's cross-site delegation resolves
 * redirect targets with wp_parse_url(), whose host carries no port. Without
 * this, get_site_by_path( "localhost", ... ) never matches, every login is
 * misread as cross-site, and /sso/verify dies with "not a whitelisted
 * cross-network SSO site". Real VIP hostnames never carry a port. Retries a
 * bare-host lookup with the port appended; the retry carries a port, so the
 * filter passes it straight through (no recursion). Test fixture only -
 * never deployed; acts only on the e2e stack (VIP_SSO_E2E, set by run.sh).
 */

if ( ! defined( 'VIP_SSO_E2E' ) || true !== VIP_SSO_E2E ) {
	return;
}

add_filter( 'pre_get_site_by_path', function ( $site, $domain, $path, $segments ) {
	if ( false !== strpos( $domain, ':' ) ) {
		return $site;
	}

	// The port of the network's own domain (localhost:8094 on the multisite
	// instance, localhost:8100 on the per-site instance); 8094 when unknown.
	$port = '8094';
	if ( defined( 'DOMAIN_CURRENT_SITE' ) && 1 === preg_match( '/:(\d+)$/', (string) DOMAIN_CURRENT_SITE, $m ) ) {
		$port = $m[1];
	}

	$with_port = get_site_by_path( $domain . ':' . $port, $path, $segments );

	return $with_port ? $with_port : $site;
}, 10, 4 );
