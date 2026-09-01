<?php
/**
 * Plugin Name: e2e multisite port shim
 *
 * Test-environment artifact, not a plugin concern. This network's main site
 * lives at "localhost:8094" (WordPress keeps the port in the site domain when
 * it is not 80/443), but upstream's cross-site delegation check resolves the
 * redirect target with wp_parse_url(), whose host is "localhost" without the
 * port. get_site_by_path( "localhost", ... ) therefore never matches, the
 * flow is misread as cross-site, and /sso/verify dies with "not a
 * whitelisted cross-network SSO site". Real VIP hostnames never carry a
 * port, so map the bare host back to the main site here and nowhere else.
 */

add_filter( 'pre_get_site_by_path', function ( $site, $domain ) {
	return 'localhost' === $domain ? get_site( 1 ) : $site;
}, 10, 2 );
