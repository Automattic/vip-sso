#!/usr/bin/env bash
# The shared-cookie per-site multisite instance (wordpress-sharedcookie /
# cli-sharedcookie, port 8101), PA-vip-sso-082. Kept out of run.sh, like
# persite-instance.sh. Sourced by run.sh after VIP_CONFIG, wait_for_wp and
# wpcli are defined; it defines WORDPRESS_CONFIG_EXTRA_SHAREDCOOKIE and
# setup_sharedcookie() and runs nothing itself.
#
# SUBDIRECTORY network: main site http://localhost:8101/ (never forced) and
# http://localhost:8101/forced/ (forced by persite-session-origin.spec.js).
# VIP_SAML_NETWORK_MODE is false, so each site decides its own forcing.
# COOKIE_DOMAIN is deliberately NOT defined: WordPress leaves it unset on a
# subdirectory network, so the two sites share the LOGGED_IN and auth cookies
# (the subdomain persite instance defines it empty and shares nothing). There
# are no IdP constants (they are network-wide); the spec stores the forced
# site's IdP metadata itself.

# shellcheck disable=SC2034
export WORDPRESS_CONFIG_EXTRA_SHAREDCOOKIE="
${VIP_CONFIG}
define( 'WP_ALLOW_MULTISITE', true );
define( 'VIP_SAML_NETWORK_MODE', false );
define( 'VIP_SAML_ROLE_MAP', '{\"CMS-Editors\":\"editor\"}' );
define( 'VIP_SAML_MANAGE_ROLES', true );
"

setup_sharedcookie() {
	wait_for_wp 8101
	wpcli cli-sharedcookie core install --url="http://localhost:8101" --title="vip-sso e2e shared cookie" \
		--admin_user=e2e-admin --admin_password=e2e-admin-pass --admin_email=e2e-admin@example.test --skip-email
	if ! wpcli cli-sharedcookie core is-installed --network 2>/dev/null; then
		# Same conversion as setup_multisite() in run.sh (see the comment there),
		# but a subdirectory network: no --subdomains, SUBDOMAIN_INSTALL false.
		wpcli cli-sharedcookie core multisite-convert --title="vip-sso e2e shared cookie network"
		docker compose exec -T -u root cli-sharedcookie sed -i \
			"s|require_once ABSPATH . 'wp-settings.php';|define( 'MULTISITE', true );\ndefine( 'SUBDOMAIN_INSTALL', false );\n\$base = '/';\ndefine( 'DOMAIN_CURRENT_SITE', 'localhost:8101' );\ndefine( 'PATH_CURRENT_SITE', '/' );\ndefine( 'SITE_ID_CURRENT_SITE', 1 );\ndefine( 'BLOG_ID_CURRENT_SITE', 1 );\nrequire_once ABSPATH . 'wp-settings.php';|" \
			/var/www/html/wp-config.php
		docker compose restart wordpress-sharedcookie
		wait_for_wp 8101
	fi
	wpcli cli-sharedcookie rewrite flush --hard
	wpcli cli-sharedcookie plugin activate vip-sso --network
	if ! wpcli cli-sharedcookie site list --field=path | grep -q '^/forced/$'; then
		wpcli cli-sharedcookie site create --slug=forced --title="e2e forced site"
	fi
	wpcli cli-sharedcookie --url=http://localhost:8101/forced/ rewrite flush --hard
	# WP-CLI's `rewrite flush --hard` only ever writes the single-site
	# .htaccess block, so /forced/wp-admin/ would fall through to index.php and
	# redirect to itself. Write the standard WordPress subdirectory multisite
	# rules last, after both flushes, so nothing overwrites them (PA-vip-sso-090).
	docker compose exec -T -u root cli-sharedcookie sh -c 'cat > /var/www/html/.htaccess && chmod 644 /var/www/html/.htaccess' <<'HTACCESS'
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
}
