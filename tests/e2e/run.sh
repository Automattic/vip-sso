#!/usr/bin/env bash
# End-to-end SAML SSO coverage against a real Keycloak IdP and real WordPress
# instances, one per config scenario (env config is compile-time PHP
# constants, so each variant is its own container and volume). Keycloak's
# realm signing keys and the SP signing keypair are generated fresh every
# run and never committed.
#
# Usage: tests/e2e/run.sh [--keep | --no-tests]
#   --keep      leaves the stack running after the suite
#   --no-tests  brings the stack up and stops before the suite (implies
#               --keep); used by `composer docs:screenshots`
#
# Honored env: PLAYWRIGHT_SKIP_BROWSER_INSTALL=1 skips `playwright install`
# (CI restores the browser from cache).
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$SCRIPT_DIR"

KC=http://localhost:8091
REALM=vip-e2e
KEEP=0
NO_TESTS=0
[ "${1:-}" = "--keep" ] && KEEP=1
if [ "${1:-}" = "--no-tests" ]; then KEEP=1; NO_TESTS=1; fi

# The look-alike IdP image builds only from a pinned SimpleSAMLphp release. Fail
# before anything starts, not halfway through the stack, when the pin has not been made.
if grep -q '^SSP_SHA256=UNPINNED' "$SCRIPT_DIR/lookalike/ssp.pin"; then
	echo "SimpleSAMLphp is not pinned: run tests/e2e/lookalike/pin-simplesamlphp.sh once, online, and commit lookalike/ssp.pin" >&2
	exit 1
fi

# The shop instance's WooCommerce is fetched at stack build from a pinned release; fail before
# anything starts when the pin has not been made (woocommerce/pin-woocommerce.sh, once, online).
if grep -q '^WC_SHA256=UNPINNED' "$SCRIPT_DIR/woocommerce/woocommerce.pin"; then
	echo "WooCommerce is not pinned: run tests/e2e/woocommerce/pin-woocommerce.sh once, online, and commit woocommerce/woocommerce.pin" >&2
	exit 1
fi

WORK=$(mktemp -d)

# VIP's real mu-plugins, pinned. The built repo resolves upstream's
# submodules, which is what actually deploys on the platform.
VIP_MU_PLUGINS_REPO=https://github.com/Automattic/vip-go-mu-plugins-built.git
VIP_MU_PLUGINS_REF=b40595c94866ca57a043be03b440c41e2524c2f9
VIP_MU_PLUGINS_DIR="$SCRIPT_DIR/.vip-mu-plugins" # fixed path: docker-compose.yml mounts ./.vip-mu-plugins
SIGNED_DESCRIPTOR="$SCRIPT_DIR/.idp-descriptor-signed.xml" # mounted with the plugin (../../) into wordpress-signed
cleanup() {
	rm -rf "$WORK"
	if [ "$KEEP" -eq 0 ]; then
		rm -f "$SIGNED_DESCRIPTOR"
		rm -rf "$SCRIPT_DIR/shibboleth/generated" "$SCRIPT_DIR/.shib-idp-metadata.xml"
		echo "--- tearing down ---"
		( cd "$SCRIPT_DIR" && docker compose down -v --remove-orphans >/dev/null 2>&1 ) || true
	fi
}
trap cleanup EXIT

echo "--- fetching VIP mu-plugins @ ${VIP_MU_PLUGINS_REF:0:12} ---"
if [ "$(git -C "$VIP_MU_PLUGINS_DIR" rev-parse HEAD 2>/dev/null || true)" != "$VIP_MU_PLUGINS_REF" ]; then
	rm -rf "$VIP_MU_PLUGINS_DIR"
	git init -q "$VIP_MU_PLUGINS_DIR"
	git -C "$VIP_MU_PLUGINS_DIR" fetch -q --depth 1 "$VIP_MU_PLUGINS_REPO" "$VIP_MU_PLUGINS_REF"
	git -C "$VIP_MU_PLUGINS_DIR" checkout -q FETCH_HEAD
fi

echo "--- starting mysql + keycloak ---"
docker compose up -d mysql keycloak

echo "--- waiting for keycloak ---"
KC_CONTAINER=$(docker compose ps -q keycloak)
for i in $(seq 1 40); do
	kc_health=$(docker inspect --format='{{.State.Health.Status}}' "$KC_CONTAINER" 2>/dev/null || echo "")
	[ "$kc_health" = "healthy" ] && break
	if [ "$i" -eq 40 ]; then
		echo "keycloak never became healthy" >&2
		docker compose logs keycloak 2>&1 | tail -50
		exit 1
	fi
	sleep 3
done

echo "--- keycloak admin token ---"
KC_ADMIN_TOKEN=$(curl -sf -X POST "$KC/realms/master/protocol/openid-connect/token" \
	-d "grant_type=password" -d "client_id=admin-cli" -d "username=admin" -d "password=admin" \
	| python3 -c "import json,sys; print(json.load(sys.stdin)['access_token'])")
kc_api() {
	curl -sf -H "Authorization: Bearer $KC_ADMIN_TOKEN" -H "Content-Type: application/json" "$@"
}

echo "--- staging a second realm signing key (lower priority, so not yet active) for the rotation scenario ---"
# Idempotent against a --keep stack: create only when absent.
if ! kc_api "$KC/admin/realms/$REALM/components?type=org.keycloak.keys.KeyProvider" | grep -q '"name":"e2e-rotation"'; then
	kc_api -X POST "$KC/admin/realms/$REALM/components" --data-binary \
		'{"name":"e2e-rotation","providerId":"rsa-generated","providerType":"org.keycloak.keys.KeyProvider","config":{"priority":["50"],"enabled":["true"],"active":["true"],"algorithm":["RS256"],"keySize":["2048"]}}'
fi

echo "--- extracting IdP settings (active + staged signing certs, SSO URL) ---"
# The realm keys endpoint says which key is active; the descriptor lists
# every key without saying so. Data goes through files, never shell
# interpolation into Python source.
kc_api "$KC/admin/realms/$REALM/keys" > "$WORK/keys.json"
curl -sf "$KC/realms/$REALM/protocol/saml/descriptor" > "$WORK/descriptor.xml"
cp "$WORK/descriptor.xml" "$SIGNED_DESCRIPTOR"
IDP_CERT=$(python3 - "$WORK/keys.json" active << 'PY'
import json, sys
d = json.load(open(sys.argv[1]))
active = d['active']['RS256']
sig = [k for k in d['keys'] if k.get('algorithm') == 'RS256' and k.get('use', 'SIG') == 'SIG' and k.get('certificate')]
if sys.argv[2] == 'active':
    print(next(k['certificate'] for k in sig if k['kid'] == active))
else:
    print(next(k['certificate'] for k in sig if k['kid'] != active))
PY
)
IDP_CERT_NEW=$(python3 - "$WORK/keys.json" staged << 'PY'
import json, sys
d = json.load(open(sys.argv[1]))
active = d['active']['RS256']
sig = [k for k in d['keys'] if k.get('algorithm') == 'RS256' and k.get('use', 'SIG') == 'SIG' and k.get('certificate')]
print(next(k['certificate'] for k in sig if k['kid'] != active))
PY
)
IDP_SSO_URL=$(python3 - "$WORK/descriptor.xml" << 'PY'
import re, sys
d = open(sys.argv[1]).read()
print(re.search(r'<md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="([^"]+)"', d).group(1))
PY
)
IDP_SLO_URL=$(python3 - "$WORK/descriptor.xml" << 'PY'
import re, sys
d = open(sys.argv[1]).read()
print(re.search(r'<md:SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="([^"]+)"', d).group(1))
PY
)
IDP_ENTITY_ID="$KC/realms/$REALM"
if [ -z "$IDP_CERT" ] || [ -z "$IDP_CERT_NEW" ] || [ -z "$IDP_SSO_URL" ] || [ -z "$IDP_SLO_URL" ]; then
	echo "failed to extract IdP settings" >&2
	exit 1
fi
echo "IdP SSO URL: $IDP_SSO_URL"

echo "--- generating the SP signing keypair for the signed-AuthnRequest scenario ---"
openssl req -x509 -newkey rsa:2048 -keyout "$WORK/sp.key" -out "$WORK/sp.crt" -days 1 -nodes -subj "/CN=vip-sso-e2e-sp" >/dev/null 2>&1
SP_CERT_BODY=$(grep -v CERTIFICATE "$WORK/sp.crt" | tr -d '\n')
SP_KEY_BODY=$(grep -v "PRIVATE KEY" "$WORK/sp.key" | tr -d '\n')

echo "--- registering the SP cert with the signed-requests Keycloak client ---"
SIGNED_CLIENT_UUID=$(kc_api "$KC/admin/realms/$REALM/clients?clientId=http%3A%2F%2Flocalhost%3A8096%2F" \
	| python3 -c "import json,sys; print(json.load(sys.stdin)[0]['id'])")
kc_api "$KC/admin/realms/$REALM/clients/$SIGNED_CLIENT_UUID" > "$WORK/client.json"
python3 - "$WORK/client.json" "$WORK/sp.crt" "$WORK/client-updated.json" << 'PY'
import json, sys
client = json.load(open(sys.argv[1]))
cert = ''.join(l for l in open(sys.argv[2]).read().splitlines() if 'CERTIFICATE' not in l)
client['attributes']['saml.signing.certificate'] = cert
# Encrypt assertions to the same SP certificate: encrypted-assertions.spec.js
client['attributes']['saml.encrypt'] = 'true'
client['attributes']['saml.encryption.certificate'] = cert
json.dump(client, open(sys.argv[3], 'w'))
PY
kc_api -X PUT "$KC/admin/realms/$REALM/clients/$SIGNED_CLIENT_UUID" --data-binary "@$WORK/client-updated.json"

# Platform bootstrap every instance gets. On VIP, wp-config.php loads
# mu-plugins/000-pre-vip-config/requires.php before vip-config; the helpers
# it defines (wpvip_get_app_name() etc.) are assumed everywhere else in the
# mu-plugins, so this fragment does the same. Then a local VIP environment
# (WP_ENVIRONMENT_TYPE derives from it; forced 2FA stays off until the
# local-testing filter says otherwise) without Jetpack, which FedRAMP sites
# skip by default too. VIP_SSO_E2E marks this stack: fixtures that act on
# request headers do nothing without it, so reusing a fixture on a dev-env
# or demo site (also VIP_GO_APP_ENVIRONMENT=local) cannot open them up.
VIP_CONFIG="
if ( file_exists( '/var/www/html/wp-content/mu-plugins/000-pre-vip-config/requires.php' ) ) {
	require_once '/var/www/html/wp-content/mu-plugins/000-pre-vip-config/requires.php';
}
define( 'VIP_GO_APP_ENVIRONMENT', 'local' );
define( 'VIP_GO_ENV', 'local' );
define( 'VIP_JETPACK_SKIP_LOAD', true );
define( 'VIP_SSO_E2E', true );
"

# Shared config fragment every instance needing IdP settings includes.
IDP_CONFIG="
define( 'VIP_SAML_IDP_ENTITY_ID', '${IDP_ENTITY_ID}' );
define( 'VIP_SAML_IDP_SSO_URL', '${IDP_SSO_URL}' );
define( 'VIP_SAML_IDP_CERT', '${IDP_CERT}' );
define( 'VIP_SAML_IDP_SLO_URL', '${IDP_SLO_URL}' );
"

# Default instance also carries the staged cert: cert-rotation.spec.js flips
# Keycloak to it and expects this instance to keep working while the forced
# instance (active cert only) stops validating.
export WORDPRESS_CONFIG_EXTRA="
${VIP_CONFIG}
${IDP_CONFIG}
define( 'VIP_SAML_IDP_CERT_NEW', '${IDP_CERT_NEW}' );
define( 'VIP_SAML_ROLE_MAP', '{\"CMS-Editors\":\"editor\",\"CMS-Reviewers\":\"subscriber\",\"CMS-Admins\":\"administrator\"}' );
define( 'VIP_SAML_MANAGE_ROLES', true );
"

# A8C_PROXIED_REQUEST is set by VIP's edge for Automattic-proxy traffic and is
# never client-controllable in production. Here a test-only request header
# stands in for the edge so support-access.spec.js can play both sides.
export WORDPRESS_CONFIG_EXTRA_FORCED="
${VIP_CONFIG}
${IDP_CONFIG}
define( 'VIP_SAML_FORCE', true );
define( 'A8C_PROXIED_REQUEST', ! empty( \$_SERVER['HTTP_X_E2E_A8C_PROXIED'] ) );
"

export WORDPRESS_CONFIG_EXTRA_KILLSWITCH="
${VIP_CONFIG}
${IDP_CONFIG}
define( 'VIP_SAML_KILL_SWITCH', true );
"

# Subdomain multisite: main site localhost:8094, subsite sub.localhost:8094
# (Chromium resolves *.localhost to loopback natively). COOKIE_DOMAIN: WP
# would otherwise derive ".localhost:8094", which browsers reject.
# VIP_SAML_ALLOWED_HOSTS: the cross-site delegation allowlist the subsite
# forwarding needs; the delegation spec also proves an unlisted host is
# refused.
export WORDPRESS_CONFIG_EXTRA_MULTISITE="
${VIP_CONFIG}
define( 'WP_ALLOW_MULTISITE', true );
define( 'COOKIE_DOMAIN', '' );
${IDP_CONFIG}
// role-map-sites.spec.js unlocks the Role mapping table by creating this
// flag file for its run (a constant cannot be undefined at runtime) and
// deletes it after. Absent, the constant is defined exactly as before.
if ( ! file_exists( '/var/www/html/wp-content/e2e-role-map-unlocked' ) ) {
	define( 'VIP_SAML_ROLE_MAP', '{\"CMS-Editors\":\"editor\",\"CMS-Super\":{\"network\":[\"superadmin\"]}}' );
}
define( 'VIP_SAML_MANAGE_ROLES', true );
define( 'VIP_SAML_ALLOWED_HOSTS', 'sub.localhost' );
"

# Table install instance (port 8102): the spec drops the claim
# tables and heals them through cron, so cron is off and runs only when told.
export WORDPRESS_CONFIG_EXTRA_STORE="
${VIP_CONFIG}
${IDP_CONFIG}
define( 'DISABLE_WP_CRON', true );
define( 'VIP_SAML_ROLE_MAP', '{\"CMS-Editors\":\"editor\"}' );
define( 'VIP_SAML_MANAGE_ROLES', true );
"

# Per-site multisite instance (port 8100) and its setup function; see the file.
. "$SCRIPT_DIR/persite-instance.sh"

# Shared-cookie per-site instance (port 8101), a subdirectory network; see the file.
. "$SCRIPT_DIR/sharedcookie-instance.sh"

# Multi-IdP instance (port 8107; primary realm vip-e2e by constants, additional IdPs stored by the specs); see the file.
. "$SCRIPT_DIR/multiidp-instance.sh"

# Cache instance (port 8103, memcached through VIP's drop-in), a subdirectory network; see the file.
. "$SCRIPT_DIR/cache-instance.sh"

# Keycloak-defaults instance (port 8106; its client keeps Keycloak's defaults); see the file.
. "$SCRIPT_DIR/defaults-instance.sh"

# Shibboleth instance (port 8104, IdP on 8105: the InCommon TAP Shibboleth IdP image); see the file.
. "$SCRIPT_DIR/shibboleth-instance.sh"

# Look-alike IdPs (8220) and their four WordPress instances (8210 to 8213); see the file.
. "$SCRIPT_DIR/lookalike-instance.sh"

# Shop instance (port 8108, WooCommerce account registration on); see the file.
. "$SCRIPT_DIR/woocommerce-instance.sh"

# The same test-only header stands in for the edge here, so ui-force-redirect.spec.js
# can send proxied requests to a site forced from the settings screen.
export WORDPRESS_CONFIG_EXTRA_UICONFIG="
${VIP_CONFIG}
define( 'A8C_PROXIED_REQUEST', ! empty( \$_SERVER['HTTP_X_E2E_A8C_PROXIED'] ) );
"

# SOAP back-channel logout (slo-backchannel.spec.js) needs IdP
# metadata that lists a SOAP SingleLogoutService. The IdP itself stays the
# VIP_SAML_IDP_* constants (idp_metadata() replaces the parsed IdP section
# with them); the metadata file only carries the SOAP advertisement.
export WORDPRESS_CONFIG_EXTRA_SIGNED="
${VIP_CONFIG}
${IDP_CONFIG}
define( 'VIP_SAML_SP_CERT', '${SP_CERT_BODY}' );
define( 'VIP_SAML_SP_KEY', '${SP_KEY_BODY}' );
define( 'VIP_SAML_WANT_ASSERTIONS_ENCRYPTED', true );
define( 'VIP_SAML_IDP_METADATA_XML_PATH', '/var/www/html/wp-content/plugins/vip-sso/tests/e2e/.idp-descriptor-signed.xml' );
"

# Leftover-settings instance (8097): nothing IdP-related in config at all.
# The leftover VIP_SAML_DASHBOARD_* settings (the Dashboard sync was removed
# in 0.12.0) are container env vars in docker-compose.yml (x-dashboard-env).
export WORDPRESS_CONFIG_EXTRA_DASHBOARD="
${VIP_CONFIG}
"

# VIP_SSO_CONFIG instance: the IdP comes from the individual constants (the
# array does not carry it: partial arrays fall through key by key), while
# every value the array does carry disagrees with a constant, so a login
# shows which one won. nameid_format is delivered empty, which counts as
# not delivered: the constant applies.
export WORDPRESS_CONFIG_EXTRA_CONFIG="
${VIP_CONFIG}
${IDP_CONFIG}
define( 'VIP_SAML_ROLE_MAP', '{\"CMS-Editors\":\"editor\",\"CMS-Reviewers\":\"subscriber\"}' );
define( 'VIP_SAML_DEFAULT_ROLE', 'subscriber' );
define( 'VIP_SAML_ATTRIBUTE_MAP', '{\"first_name\":\"not-sent\"}' );
define( 'VIP_SAML_NAMEID_FORMAT', 'urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified' );
define( 'VIP_SSO_CONFIG', array(
	'role_map'      => array( 'CMS-Editors' => 'author' ),
	'default_role'  => 'contributor',
	'attribute_map' => array( 'user_email' => 'mail', 'first_name' => 'givenName', 'last_name' => 'surname' ),
	'nameid_format' => '',
	'manage_roles'  => true,
) );
"

# The look-alike IdP is built locally (lookalike/Dockerfile). It runs before the
# WordPress instances start because their IdP constants come from it, like Keycloak's above.
echo "--- building and starting the look-alike IdP (SimpleSAMLphp 4 IdPs; the build needs network once) ---"
start_lookalike_idp

# Fails here, before any WordPress instance starts, when the pinned Shibboleth IdP image
# has not been pulled (the one network step: shibboleth/pull.sh), and makes the
# IdP keys and metadata the Shibboleth WordPress instance is pointed at.
prepare_shibboleth

# The cache instance's image is built from the pinned WordPress image with the memcached extension
# (cache/Dockerfile). Its own step, so a build failure is named.
echo "--- building the cache instance image (the pinned WordPress image + the memcached extension) ---"
docker compose build wordpress-cache cli-cache

# The one WooCommerce download of the run (cached in tests/e2e/.woocommerce); the shop instance mounts it.
fetch_woocommerce

echo "--- starting all wordpress instances ---"
docker compose up -d wordpress wordpress-forced wordpress-killswitch wordpress-multisite wordpress-uiconfig wordpress-signed wordpress-dashboard wordpress-config wordpress-persite wordpress-sharedcookie wordpress-store wordpress-cache wordpress-defaults wordpress-shib wordpress-entra wordpress-adfs wordpress-google wordpress-auth0 wordpress-multiidp wordpress-shop
docker compose up -d cli cli-forced cli-killswitch cli-multisite cli-uiconfig cli-signed cli-dashboard cli-config cli-persite cli-sharedcookie cli-store cli-cache cli-defaults cli-shib cli-entra cli-adfs cli-google cli-auth0 cli-multiidp cli-shop

# The local administrator is "e2e-admin", not "admin": VIP's security.php
# refuses logins for the username "admin" outright.
wait_for_wp() {
	local port=$1
	for i in $(seq 1 30); do
		curl -sf -o /dev/null "http://localhost:${port}/wp-login.php" && return 0
		sleep 2
	done
	echo "wordpress on port ${port} never came up" >&2
	return 1
}

wpcli() {
	local service=$1; shift
	docker compose exec -T "$service" wp --path=/var/www/html --allow-root "$@"
}

setup_single_site() {
	local service=$1 port=$2
	wait_for_wp "$port"
	wpcli "$service" core install --url="http://localhost:${port}" --title="vip-sso e2e" \
		--admin_user=e2e-admin --admin_password=e2e-admin-pass --admin_email=e2e-admin@example.test --skip-email
	wpcli "$service" rewrite structure '/%postname%/'
	wpcli "$service" rewrite flush --hard
	wpcli "$service" plugin activate vip-sso
}

setup_multisite() {
	wait_for_wp 8094
	wpcli cli-multisite core install --url="http://localhost:8094" --title="vip-sso e2e" \
		--admin_user=e2e-admin --admin_password=e2e-admin-pass --admin_email=e2e-admin@example.test --skip-email
	if ! wpcli cli-multisite core is-installed --network 2>/dev/null; then
		# multisite-convert creates the network tables but cannot patch this
		# image's wp-config.php (no "stop editing" marker: the official image
		# injects WORDPRESS_CONFIG_EXTRA via eval), so the constants go in by
		# sed (as root: the cli user cannot write /var/www/html) and Apache
		# restarts to pick them up.
		wpcli cli-multisite core multisite-convert --subdomains --title="vip-sso e2e network"
		docker compose exec -T -u root cli-multisite sed -i \
			"s|require_once ABSPATH . 'wp-settings.php';|define( 'MULTISITE', true );\ndefine( 'SUBDOMAIN_INSTALL', true );\n\$base = '/';\ndefine( 'DOMAIN_CURRENT_SITE', 'localhost:8094' );\ndefine( 'PATH_CURRENT_SITE', '/' );\ndefine( 'SITE_ID_CURRENT_SITE', 1 );\ndefine( 'BLOG_ID_CURRENT_SITE', 1 );\nrequire_once ABSPATH . 'wp-settings.php';|" \
			/var/www/html/wp-config.php
		docker compose restart wordpress-multisite
		wait_for_wp 8094
	fi
	wpcli cli-multisite rewrite flush --hard
	wpcli cli-multisite plugin activate vip-sso --network
	if ! wpcli cli-multisite site list --field=domain | grep -q '^sub\.localhost'; then
		wpcli cli-multisite site create --slug=sub --title="e2e subsite"
	fi
	wpcli cli-multisite --url=http://sub.localhost:8094/ rewrite flush --hard
}

echo "--- installing WordPress + activating the plugin on every instance (in parallel) ---"
pids=()
names=()
for pair in "cli 8090" "cli-forced 8092" "cli-killswitch 8093" "cli-uiconfig 8095" "cli-signed 8096" "cli-dashboard 8097" "cli-config 8098" "cli-store 8102" "cli-defaults 8106" "cli-shib 8104" "cli-entra 8210" "cli-adfs 8211" "cli-google 8212" "cli-auth0 8213" "cli-multiidp 8107"; do
	set -- $pair
	setup_single_site "$1" "$2" > "$WORK/setup-$1.log" 2>&1 &
	pids+=($!); names+=("$1")
done
setup_multisite > "$WORK/setup-cli-multisite.log" 2>&1 &
pids+=($!); names+=("cli-multisite")
setup_persite > "$WORK/setup-cli-persite.log" 2>&1 &
pids+=($!); names+=("cli-persite")
setup_sharedcookie > "$WORK/setup-cli-sharedcookie.log" 2>&1 &
pids+=($!); names+=("cli-sharedcookie")
setup_cache > "$WORK/setup-cli-cache.log" 2>&1 &
pids+=($!); names+=("cli-cache")
setup_shop > "$WORK/setup-cli-shop.log" 2>&1 &
pids+=($!); names+=("cli-shop")
failed=0
for i in "${!pids[@]}"; do
	if ! wait "${pids[$i]}"; then
		echo "setup failed for ${names[$i]}:" >&2
		cat "$WORK/setup-${names[$i]}.log" >&2
		failed=1
	fi
done
[ "$failed" -eq 0 ] || exit 1

# No instance may reach for an outside host (verify 0.12.1 r2 V2-06): with
# show_avatars on, WordPress prints secure.gravatar.com image URLs in the
# admin bar and on user screens, and a browser fetches them. Off on every
# instance, and on the second site of each network (the URLs the setup
# functions above already address); sso-login.spec.js checks it.
echo "--- turning avatars off on every instance (no gravatar host in wp-admin) ---"
for target in "cli" "cli-forced" "cli-killswitch" "cli-uiconfig" "cli-signed" "cli-dashboard" "cli-config" "cli-store" "cli-defaults" \
	"cli-entra" "cli-adfs" "cli-google" "cli-auth0" "cli-multiidp" "cli-shop" \
	"cli-multisite" "cli-multisite --url=http://sub.localhost:8094/" \
	"cli-persite" "cli-persite --url=http://sub.localhost:8100/" \
	"cli-sharedcookie" "cli-sharedcookie --url=http://localhost:8101/forced/" \
	"cli-cache" "cli-cache --url=http://localhost:8103/second/" "cli-shib"; do
	set -- $target
	wpcli "$@" option update show_avatars 0 > "$WORK/avatars.log" 2>&1 \
		|| { echo "could not turn avatars off for ${target}:" >&2; cat "$WORK/avatars.log" >&2; exit 1; }
done

# The managed signing key exists once the plugin is active; the Keycloak-defaults client
# needs its certificate before any sign-in (defaults-instance.sh).
register_defaults_client_cert

# The Shibboleth IdP trusts the SP metadata wordpress-shib publishes, so it
# starts after the plugin is active there (shibboleth-instance.sh).
start_shibboleth_idp

echo "--- verifying SP metadata endpoints respond ---"
# 8095 (uiconfig) starts with zero IdP config on purpose; its metadata
# endpoint only works once ui-configured-idp.spec.js configures it. 8097
# (leftover Dashboard settings) has no IdP at all, and neither do the per-site
# instances (8100, 8101, 8103: the specs store each site's IdP).
for port in 8090 8092 8094 8096 8098 8102 8106 8210 8211 8212 8213 8107 8108; do
	# Read the whole body first: with pipefail, `curl | grep -q` fails when grep
	# exits on its first match and curl is still writing (SIGPIPE, exit 23).
	sp_metadata="$(curl -sf "http://localhost:${port}/sso/metadata/" || true)"
	[[ "$sp_metadata" == *EntityDescriptor* ]] \
		&& echo "SP metadata OK on ${port}" \
		|| {
			echo "SP metadata endpoint did not respond as expected on ${port}" >&2
			echo "--- response ---" >&2
			curl -s -i "http://localhost:${port}/sso/metadata/" 2>&1 | head -40 >&2 || true
			echo "--- container log ---" >&2
			docker compose logs --tail 40 "$(docker compose ps --format '{{.Service}} {{.Ports}}' | awk -v p=":${port}->" 'index($0, p) { print $1; exit }')" >&2 || true
			exit 1
		}
done

cd "$SCRIPT_DIR"
if [ ! -d node_modules ]; then
	npm install --no-audit --no-fund
fi
if [ -z "${PLAYWRIGHT_SKIP_BROWSER_INSTALL:-}" ]; then
	npx playwright install --with-deps chromium
fi
if [ "$NO_TESTS" -eq 1 ]; then
	echo "--- stack is up (--no-tests); tear down with: docker compose -f tests/e2e/docker-compose.yml down -v ---"
	exit 0
fi

echo "--- running Playwright e2e suite ---"
cd ../..
# Direct invocation: `composer run` would apply its 300s process-timeout to
# the whole suite. `composer test:e2e` stays for running against a --keep stack.
tests/e2e/node_modules/.bin/playwright test --config=tests/e2e/playwright.config.js

echo "--- done ---"
