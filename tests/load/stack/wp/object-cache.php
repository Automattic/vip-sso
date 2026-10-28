<?php
// Object-cache shim for the VIP SSO load stack. Loads VIP's own drop-in from
// the pinned mu-plugins checkout, the way the platform symlinks it, unless
// LOAD_OBJECT_CACHE=0 (bin/cache.sh off). Without it WordPress falls back to
// its in-memory cache, like a site with no persistent cache: H3 and H4 in
// the plan are measured both ways. Test fixture only - never deployed: inert
// unless VIP_SSO_LOAD (wp-config.php of this stack) is true (PA-vip-sso-109).
if ( ! defined( 'VIP_SSO_LOAD' ) || true !== VIP_SSO_LOAD ) {
	return;
}

if ( '0' !== getenv( 'LOAD_OBJECT_CACHE' ) ) {
	require_once __DIR__ . '/mu-plugins/drop-ins/object-cache.php';
}
