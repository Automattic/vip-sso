#!/usr/bin/env bash
# The per-site multisite instance (wordpress-persite / cli-persite, port 8100),
# kept out of run.sh so lanes that edit run.sh do not collide with it. Sourced
# by run.sh after VIP_CONFIG, wait_for_wp and wpcli are defined; it defines
# WORDPRESS_CONFIG_EXTRA_PERSITE and setup_persite() and runs nothing itself.
#
# Subdomain network: main site localhost:8100, subsite sub.localhost:8100
# (Chromium resolves *.localhost to loopback natively). VIP_SAML_NETWORK_MODE
# is false, so each site trusts its own identity provider; there are no IdP
# constants because a constant would be network-wide. The spec stores each
# site's IdP metadata (cross-idp-refusal.spec.js): the main site trusts the
# vip-e2e realm, the subsite the vip-e2e-b realm. The port shim fixture
# (client-mu-multisite-port-shim.php) reads the port from DOMAIN_CURRENT_SITE.

# shellcheck disable=SC2034
export WORDPRESS_CONFIG_EXTRA_PERSITE="
${VIP_CONFIG}
define( 'WP_ALLOW_MULTISITE', true );
define( 'COOKIE_DOMAIN', '' );
define( 'VIP_SAML_NETWORK_MODE', false );
define( 'VIP_SAML_ROLE_MAP', '{\"CMS-Editors\":\"editor\",\"CMS-Reviewers\":\"subscriber\"}' );
define( 'VIP_SAML_MANAGE_ROLES', true );
define( 'VIP_SAML_ALLOWED_HOSTS', 'sub.localhost' );
"

setup_persite() {
	wait_for_wp 8100
	wpcli cli-persite core install --url="http://localhost:8100" --title="vip-sso e2e per-site" \
		--admin_user=e2e-admin --admin_password=e2e-admin-pass --admin_email=e2e-admin@example.test --skip-email
	if ! wpcli cli-persite core is-installed --network 2>/dev/null; then
		# Same conversion as setup_multisite() in run.sh (see the comment there).
		wpcli cli-persite core multisite-convert --subdomains --title="vip-sso e2e per-site network"
		docker compose exec -T -u root cli-persite sed -i \
			"s|require_once ABSPATH . 'wp-settings.php';|define( 'MULTISITE', true );\ndefine( 'SUBDOMAIN_INSTALL', true );\n\$base = '/';\ndefine( 'DOMAIN_CURRENT_SITE', 'localhost:8100' );\ndefine( 'PATH_CURRENT_SITE', '/' );\ndefine( 'SITE_ID_CURRENT_SITE', 1 );\ndefine( 'BLOG_ID_CURRENT_SITE', 1 );\nrequire_once ABSPATH . 'wp-settings.php';|" \
			/var/www/html/wp-config.php
		docker compose restart wordpress-persite
		wait_for_wp 8100
	fi
	wpcli cli-persite rewrite flush --hard
	wpcli cli-persite plugin activate vip-sso --network
	if ! wpcli cli-persite site list --field=domain | grep -q '^sub\.localhost'; then
		wpcli cli-persite site create --slug=sub --title="e2e per-site subsite"
	fi
	wpcli cli-persite --url=http://sub.localhost:8100/ rewrite flush --hard
}
