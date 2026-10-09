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

	$with_port = get_site_by_path( $domain . ':8094', $path, $segments );

	return $with_port ? $with_port : $site;
}, 10, 4 );
