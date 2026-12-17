#!/usr/bin/env bash
# The multi-IdP instance (wordpress-multiidp / cli-multiidp, port 8107), kept out of
# run.sh like persite-instance.sh. Sourced by run.sh after VIP_CONFIG and IDP_CONFIG
# are defined; it defines WORDPRESS_CONFIG_EXTRA_MULTIIDP and runs nothing itself.
#
# A single site whose PRIMARY IdP is Keycloak realm vip-e2e (A), through the same
# VIP_SAML_IDP_* constants the other instances use. Additional IdPs (realm vip-e2e-b,
# the Shibboleth IdP) are never constants here: the specs store them in the
# vip_sso_idps option through WP-CLI, except the one case that proves the code
# source, which uses a flag file (the 0.15.3 pattern: a constant cannot be
# undefined, so the instance defines it only while a spec has made the file).
#
# Flag files, all in wp-content, made and removed by the multi-idp-*.spec.js files:
#   e2e-multiidp-idps.json  its content is the whole VIP_SAML_IDPS list (code source)
#   e2e-multiidp-force      the site forces SSO (VIP_SAML_FORCE)
# Absent, neither constant is defined.
#
# The look-alike IdP's "spoof" virtual host (lookalike/) has this instance as its
# relying party (http://localhost:8107/), and the Shibboleth IdP lists it as a second
# service provider (shibboleth-instance.sh), so both can sign in here.

# shellcheck disable=SC2034
export WORDPRESS_CONFIG_EXTRA_MULTIIDP="
${VIP_CONFIG}
${IDP_CONFIG}
define( 'VIP_SAML_ROLE_MAP', '{\"CMS-Editors\":\"editor\",\"CMS-Admins\":\"administrator\"}' );
define( 'VIP_SAML_MANAGE_ROLES', true );
if ( file_exists( '/var/www/html/wp-content/e2e-multiidp-idps.json' ) ) {
	define( 'VIP_SAML_IDPS', file_get_contents( '/var/www/html/wp-content/e2e-multiidp-idps.json' ) );
}
if ( file_exists( '/var/www/html/wp-content/e2e-multiidp-force' ) ) {
	define( 'VIP_SAML_FORCE', true );
}
"
