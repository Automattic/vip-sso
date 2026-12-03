#!/usr/bin/env bash
# The look-alike IdP and its four WordPress instances, PA-vip-sso-186. Kept out of
# run.sh, like cache-instance.sh. Sourced by run.sh after VIP_CONFIG and WORK are
# defined; it defines functions and runs nothing itself. wait_for_wp, wpcli and
# setup_single_site come from run.sh and are only called later.
#
# What it is for: "works with the IdP's own defaults" proven by a real sign-in, with
# no network at run time. One SimpleSAMLphp container (idp-lookalike, port 8220) hosts
# four IdPs on four virtual hosts (entra.localhost, adfs.localhost, google.localhost,
# auth0.localhost), each configured as its vendor's IdP is by default; one WordPress
# instance per IdP (8210 to 8213) points at it. See tests/e2e/lookalike/README.md.
#
# Keys: the container generates one throwaway signing key per IdP at every start; the
# certificates are read from it here, as run.sh reads Keycloak's, so nothing is
# committed. The AD FS-like instance also gets a throwaway SP keypair, so the IdP
# encrypts to it.

LOOKALIKE_PORT=8220

# GET a path on one hosted IdP's virtual host without relying on the host's resolver.
lookalike_get() {
	curl -sf --resolve "$1.localhost:${LOOKALIKE_PORT}:127.0.0.1" "http://$1.localhost:${LOOKALIKE_PORT}$2"
}

# The IdP's certificate body (no PEM lines), straight from the container.
lookalike_cert() {
	docker compose exec -T idp-lookalike cat "/var/simplesaml/cert/$1.crt" | grep -v CERTIFICATE | tr -d '\n\r'
}

# The Redirect-binding SSO URL from the IdP's own metadata. Fails when the entity ID is
# not the one the hosted IdP should have (the virtual host picked the wrong IdP).
lookalike_metadata() {
	local name=$1 expected=$2
	lookalike_get "$name" "/simplesaml/module.php/saml/idp/metadata" > "$WORK/lookalike-$name.xml" \
		|| { echo "look-alike IdP '$name' served no metadata" >&2; return 1; }
	python3 - "$WORK/lookalike-$name.xml" "$expected" << 'PY'
import sys, xml.etree.ElementTree as ET
root = ET.parse(sys.argv[1]).getroot()
if root.get('entityID') != sys.argv[2]:
    sys.exit('entity ID is %r, expected %r' % (root.get('entityID'), sys.argv[2]))
md = '{urn:oasis:names:tc:SAML:2.0:metadata}'
for s in root.iter(md + 'SingleSignOnService'):
    if s.get('Binding', '').endswith('HTTP-Redirect'):
        print(s.get('Location'))
        break
else:
    sys.exit('no HTTP-Redirect SingleSignOnService')
PY
}

# The IdP constants a WordPress instance needs. Args: entity ID, SSO URL, cert body, SLO URL (optional).
lookalike_idp_config() {
	echo "define( 'VIP_SAML_IDP_ENTITY_ID', '$1' );"
	echo "define( 'VIP_SAML_IDP_SSO_URL', '$2' );"
	echo "define( 'VIP_SAML_IDP_CERT', '$3' );"
	if [ -n "${4:-}" ]; then
		echo "define( 'VIP_SAML_IDP_SLO_URL', '$4' );"
	fi
	return 0
}

# Build and start the look-alike IdP, wait for it, read its certificates and SSO URLs
# and export WORDPRESS_CONFIG_EXTRA_{ENTRA,ADFS,GOOGLE,AUTH0}. THE BUILD NEEDS NETWORK
# ONCE (the SimpleSAMLphp tarball named in tests/e2e/lookalike/ssp.pin); see the README.
start_lookalike_idp() {
	openssl req -x509 -newkey rsa:2048 -keyout "$WORK/adfs-sp.key" -out "$WORK/adfs-sp.crt" -days 1 -nodes \
		-subj "/CN=vip-sso-e2e-adfs-sp" >/dev/null 2>&1
	LOOKALIKE_SP_ADFS_CERT=$(grep -v CERTIFICATE "$WORK/adfs-sp.crt" | tr -d '\n')
	local adfs_sp_key
	adfs_sp_key=$(grep -v "PRIVATE KEY" "$WORK/adfs-sp.key" | tr -d '\n')
	export LOOKALIKE_SP_ADFS_CERT

	docker compose build idp-lookalike
	docker compose up -d idp-lookalike

	local container health
	container=$(docker compose ps -q idp-lookalike)
	for i in $(seq 1 40); do
		health=$(docker inspect --format='{{.State.Health.Status}}' "$container" 2>/dev/null || echo "")
		[ "$health" = "healthy" ] && break
		if [ "$i" -eq 40 ]; then
			echo "the look-alike IdP never became healthy" >&2
			docker compose logs idp-lookalike 2>&1 | tail -50
			return 1
		fi
		sleep 2
	done

	local entra_id="https://sts.windows.net/7c0b1a52-3d8e-4f6a-9b21-5e4d8c0a6f13/"
	local adfs_id="http://adfs.example.test/adfs/services/trust"
	local google_id="https://accounts.google.com/o/saml2?idpid=C0e2elook"
	local auth0_id="urn:e2e-lookalike.auth0.com"
	local entra_sso adfs_sso google_sso auth0_sso
	entra_sso=$(lookalike_metadata entra "$entra_id")
	adfs_sso=$(lookalike_metadata adfs "$adfs_id")
	google_sso=$(lookalike_metadata google "$google_id")
	auth0_sso=$(lookalike_metadata auth0 "$auth0_id")
	echo "look-alike SSO URL (entra): $entra_sso"

	WORDPRESS_CONFIG_EXTRA_ENTRA="
${VIP_CONFIG}
$(lookalike_idp_config "$entra_id" "$entra_sso" "$(lookalike_cert entra)" "http://entra.localhost:${LOOKALIKE_PORT}/lookalike/entra-slo.php")
define( 'VIP_SAML_ROLE_MAP', '{\"c4a8e1b0-2f3d-4a57-8d96-1b7c5e9a0d42\":\"editor\"}' );
define( 'VIP_SAML_MANAGE_ROLES', true );
"
	WORDPRESS_CONFIG_EXTRA_ADFS="
${VIP_CONFIG}
$(lookalike_idp_config "$adfs_id" "$adfs_sso" "$(lookalike_cert adfs)" "http://adfs.localhost:${LOOKALIKE_PORT}/lookalike/adfs-slo.php")
define( 'VIP_SAML_SP_CERT', '${LOOKALIKE_SP_ADFS_CERT}' );
define( 'VIP_SAML_SP_KEY', '${adfs_sp_key}' );
define( 'VIP_SAML_ROLE_MAP', '{\"CMS-Editors\":\"editor\"}' );
define( 'VIP_SAML_MANAGE_ROLES', true );
"
	# Google Workspace SAML apps have no single logout URL, so no VIP_SAML_IDP_SLO_URL
	# here; and Google sends no groups, so a default role instead of a role map.
	WORDPRESS_CONFIG_EXTRA_GOOGLE="
${VIP_CONFIG}
$(lookalike_idp_config "$google_id" "$google_sso" "$(lookalike_cert google)")
define( 'VIP_SAML_MANAGE_ROLES', true );
define( 'VIP_SAML_DEFAULT_ROLE', 'contributor' );
"
	WORDPRESS_CONFIG_EXTRA_AUTH0="
${VIP_CONFIG}
$(lookalike_idp_config "$auth0_id" "$auth0_sso" "$(lookalike_cert auth0)")
define( 'VIP_SAML_MANAGE_ROLES', true );
define( 'VIP_SAML_DEFAULT_ROLE', 'author' );
"
	export WORDPRESS_CONFIG_EXTRA_ENTRA WORDPRESS_CONFIG_EXTRA_ADFS WORDPRESS_CONFIG_EXTRA_GOOGLE WORDPRESS_CONFIG_EXTRA_AUTH0
}
