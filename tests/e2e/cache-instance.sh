#!/usr/bin/env bash
# The cache instance (wordpress-cache / cli-cache, port 8103), PA-vip-sso-175.
# Kept out of run.sh, like persite-instance.sh and sharedcookie-instance.sh.
# Sourced by run.sh after VIP_CONFIG, wait_for_wp and wpcli are defined; it
# defines WORDPRESS_CONFIG_EXTRA_CACHE and setup_cache() and runs nothing itself.
#
# What it is for: the specs whose limits count in the object cache. The sign-in
# start budgets (120 a client a minute), the ceiling (6,000 a minute on the
# options table) and the kill switch's hourly line limit need a PERSISTENT
# object cache, and so does the signed-cookie path past the ceiling. No other
# instance has one, so those blocks skipped (verify 0.13.1 r3: "10 passed, 3
# skipped"). This instance has memcached through VIP's own drop-in
# (fixtures/object-cache-vip-memcached.php, the image in cache/Dockerfile).
#
# Shape: a SUBDIRECTORY multisite in per-site mode, like 8101. The main site
# (localhost:8103/) and the second site (localhost:8103/second/) share the host
# and so the browser's one `__Host-` sign-in cookie, which the "a token made on
# one site is refused on its sibling" case needs; per-site mode gives each site
# its own identity provider (so the two sites' sign-in contexts differ) and a
# sign-in start context of its own. There are no IdP constants: the specs store
# each site's IdP metadata from the realm's live descriptor, like
# sign-in-start-cap-and-audit-lines.spec.js did for 8101, and make the Keycloak
# client for a site from its own SP metadata (persite-session-origin.spec.js).
# COOKIE_DOMAIN is not defined, as on 8101.
#
# VIP_SAML_REJECT_UNSOLICITED is a constant: the rows (or, past the ceiling, the
# token) are what the specs are about, on every site, without a per-spec switch.
# VIP_SAML_KILL_SWITCH stays an environment variable the env-override fixture
# can set per request (the kill switch line limit case).

# shellcheck disable=SC2034
export WORDPRESS_CONFIG_EXTRA_CACHE="
${VIP_CONFIG}
define( 'WP_ALLOW_MULTISITE', true );
define( 'VIP_SAML_NETWORK_MODE', false );
define( 'VIP_SAML_REJECT_UNSOLICITED', true );
define( 'VIP_SAML_ROLE_MAP', '{\"CMS-Editors\":\"editor\"}' );
define( 'VIP_SAML_MANAGE_ROLES', true );
"

setup_cache() {
	wait_for_wp 8103
	wpcli cli-cache core install --url="http://localhost:8103" --title="vip-sso e2e cache" \
		--admin_user=e2e-admin --admin_password=e2e-admin-pass --admin_email=e2e-admin@example.test --skip-email
	if ! wpcli cli-cache core is-installed --network 2>/dev/null; then
		# Same conversion as setup_sharedcookie(): a subdirectory network, so no
		# --subdomains and SUBDOMAIN_INSTALL false.
		wpcli cli-cache core multisite-convert --title="vip-sso e2e cache network"
		docker compose exec -T -u root cli-cache sed -i \
			"s|require_once ABSPATH . 'wp-settings.php';|define( 'MULTISITE', true );\ndefine( 'SUBDOMAIN_INSTALL', false );\n\$base = '/';\ndefine( 'DOMAIN_CURRENT_SITE', 'localhost:8103' );\ndefine( 'PATH_CURRENT_SITE', '/' );\ndefine( 'SITE_ID_CURRENT_SITE', 1 );\ndefine( 'BLOG_ID_CURRENT_SITE', 1 );\nrequire_once ABSPATH . 'wp-settings.php';|" \
			/var/www/html/wp-config.php
		docker compose restart wordpress-cache
		wait_for_wp 8103
	fi
	wpcli cli-cache rewrite flush --hard
	wpcli cli-cache plugin activate vip-sso --network
	if ! wpcli cli-cache site list --field=path | grep -q '^/second/$'; then
		wpcli cli-cache site create --slug=second --title="e2e second site"
	fi
	wpcli cli-cache --url=http://localhost:8103/second/ rewrite flush --hard
	# The standard WordPress subdirectory multisite rules, written last so no
	# flush overwrites them (see setup_sharedcookie(), PA-vip-sso-090).
	docker compose exec -T -u root cli-cache sh -c 'cat > /var/www/html/.htaccess && chmod 644 /var/www/html/.htaccess' <<'HTACCESS'
# BEGIN WordPress
RewriteEngine On
RewriteRule .* - [E=HTTP_AUTHORIZATION:%{HTTP:Authorization}]
RewriteBase /
RewriteRule ^index\.php$ - [L]

# add a trailing slash to /wp-admin
RewriteRule ^([_0-9a-zA-Z-]+/)?wp-admin$ $1wp-admin/ [R=301,L]

RewriteCond %{REQUEST_FILENAME} -f [OR]
RewriteCond %{REQUEST_FILENAME} -d
RewriteRule ^ - [L]
RewriteRule ^([_0-9a-zA-Z-]+/)?(wp-(content|admin|includes).*) $2 [L]
RewriteRule ^([_0-9a-zA-Z-]+/)?(.*\.php)$ $2 [L]
RewriteRule . index.php [L]
# END WordPress
HTACCESS
	# The one thing this instance exists for: the sidecar and the web container
	# must both have a persistent cache. A silent fallback to the in-memory cache
	# would turn every limit spec back into a skip (or a false pass), so fail the
	# setup here, naming the cause.
	local ext
	ext=$(wpcli cli-cache eval 'echo "EXT:" . ( wp_using_ext_object_cache() ? "yes" : "no" );' 2>&1 | tr -d '\r' | sed -n 's/^EXT://p' | tail -1)
	if [ "$ext" != "yes" ]; then
		echo "cache instance: wp_using_ext_object_cache() is '${ext:-unknown}' in the sidecar; the memcached extension or VIP's drop-in did not load" >&2
		return 1
	fi
}
