#!/usr/bin/env bash
# End-to-end SAML SSO coverage against a real Keycloak IdP and real
# WordPress instances (one per config scenario - env config can't be
# toggled at runtime, so each variant is its own container/volume).
# Keycloak's SAML signing cert is generated fresh on every realm import (no
# persistent volume, deliberate), so it's extracted live every run, not
# baked in. Same for the SP signing keypair used by the signed-AuthnRequest
# scenario - generated fresh, never committed.
#
# Usage: tests/e2e/run.sh [--keep]  (--keep leaves containers running after)
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$SCRIPT_DIR"

KEEP=0
[ "${1:-}" = "--keep" ] && KEEP=1

cleanup() {
	if [ "$KEEP" -eq 0 ]; then
		echo "--- tearing down ---"
		( cd "$SCRIPT_DIR" && docker compose down -v --remove-orphans >/dev/null 2>&1 ) || true
	fi
}
trap cleanup EXIT

echo "--- starting mysql + keycloak ---"
docker compose up -d mysql keycloak

echo "--- waiting for keycloak ---"
# Resolve the container through compose, not a hardcoded "e2e-keycloak-1":
# the project name is the directory basename unless COMPOSE_PROJECT_NAME or
# a `name:` key overrides it, and every other docker call here is already
# name-agnostic.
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

echo "--- extracting IdP metadata (entity ID, SSO URL, signing cert) ---"
DESCRIPTOR=$(curl -sf http://localhost:8091/realms/vip-e2e/protocol/saml/descriptor)
IDP_CERT=$(python3 -c "
import sys, re
d = '''$DESCRIPTOR'''
m = re.search(r'<ds:X509Certificate>(.*?)</ds:X509Certificate>', d)
print(m.group(1))
")
IDP_SSO_URL=$(python3 -c "
import sys, re
d = '''$DESCRIPTOR'''
m = re.search(r'<md:SingleSignOnService Binding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect\" Location=\"([^\"]+)\"', d)
print(m.group(1))
")
IDP_ENTITY_ID="http://localhost:8091/realms/vip-e2e"

if [ -z "$IDP_CERT" ] || [ -z "$IDP_SSO_URL" ]; then
	echo "failed to extract IdP metadata from descriptor" >&2
	exit 1
fi
echo "IdP SSO URL: $IDP_SSO_URL"

echo "--- getting keycloak admin token ---"
KC_ADMIN_TOKEN=$(curl -sf -X POST http://localhost:8091/realms/master/protocol/openid-connect/token \
	-d "grant_type=password" -d "client_id=admin-cli" -d "username=admin" -d "password=admin" \
	| python3 -c "import json,sys; print(json.load(sys.stdin)['access_token'])")

echo "--- generating SP signing keypair for the signed-AuthnRequest scenario ---"
SP_DIR=$(mktemp -d)
openssl req -x509 -newkey rsa:2048 -keyout "$SP_DIR/sp.key" -out "$SP_DIR/sp.crt" -days 1 -nodes -subj "/CN=vip-simple-saml-e2e-sp" >/dev/null 2>&1
SP_CERT_BODY=$(grep -v CERTIFICATE "$SP_DIR/sp.crt" | tr -d '\n')
SP_KEY_BODY=$(grep -v "PRIVATE KEY" "$SP_DIR/sp.key" | tr -d '\n')

echo "--- registering the SP cert with the signed-requests Keycloak client ---"
SIGNED_CLIENT_UUID=$(curl -sf "http://localhost:8091/admin/realms/vip-e2e/clients?clientId=http%3A%2F%2Flocalhost%3A8096%2F" \
	-H "Authorization: Bearer $KC_ADMIN_TOKEN" | python3 -c "import json,sys; print(json.load(sys.stdin)[0]['id'])")
curl -sf "http://localhost:8091/admin/realms/vip-e2e/clients/$SIGNED_CLIENT_UUID" \
	-H "Authorization: Bearer $KC_ADMIN_TOKEN" > "$SP_DIR/client.json"
python3 -c "
import json
with open('$SP_DIR/client.json') as f:
    client = json.load(f)
client['attributes']['saml.signing.certificate'] = '''$SP_CERT_BODY'''
with open('$SP_DIR/client-updated.json', 'w') as f:
    json.dump(client, f)
"
curl -sf -X PUT "http://localhost:8091/admin/realms/vip-e2e/clients/$SIGNED_CLIENT_UUID" \
	-H "Authorization: Bearer $KC_ADMIN_TOKEN" -H "Content-Type: application/json" \
	--data-binary "@$SP_DIR/client-updated.json"

# Shared config fragment every instance needing IdP settings includes.
IDP_CONFIG="
define( 'VIP_SAML_IDP_ENTITY_ID', '${IDP_ENTITY_ID}' );
define( 'VIP_SAML_IDP_SSO_URL', '${IDP_SSO_URL}' );
define( 'VIP_SAML_IDP_CERT', '${IDP_CERT}' );
"

export WORDPRESS_CONFIG_EXTRA="
${IDP_CONFIG}
define( 'VIP_SAML_ROLE_MAP', '{\"CMS-Editors\":\"editor\",\"CMS-Reviewers\":\"subscriber\"}' );
define( 'VIP_SAML_MANAGE_ROLES', true );
"

export WORDPRESS_CONFIG_EXTRA_FORCED="
${IDP_CONFIG}
define( 'VIP_SAML_FORCE', true );
"

export WORDPRESS_CONFIG_EXTRA_KILLSWITCH="
${IDP_CONFIG}
define( 'VIP_SAML_KILL_SWITCH', true );
"

export WORDPRESS_CONFIG_EXTRA_MULTISITE="
define( 'WP_ALLOW_MULTISITE', true );
${IDP_CONFIG}
define( 'VIP_SAML_ROLE_MAP', '{\"CMS-Editors\":\"editor\",\"CMS-Super\":{\"network\":[\"superadmin\"]}}' );
define( 'VIP_SAML_MANAGE_ROLES', true );
"

export WORDPRESS_CONFIG_EXTRA_SIGNED="
${IDP_CONFIG}
define( 'VIP_SAML_SP_CERT', '${SP_CERT_BODY}' );
define( 'VIP_SAML_SP_KEY', '${SP_KEY_BODY}' );
"

echo "--- starting all wordpress instances ---"
docker compose up -d wordpress wordpress-forced wordpress-killswitch wordpress-multisite wordpress-uiconfig wordpress-signed

wait_for_wp() {
	local port=$1
	for i in $(seq 1 30); do
		curl -sf -o /dev/null "http://localhost:${port}/wp-login.php" && return 0
		sleep 2
	done
	echo "wordpress on port ${port} never came up" >&2
	return 1
}

echo "--- waiting for wordpress instances ---"
wait_for_wp 8090
wait_for_wp 8092
wait_for_wp 8093
wait_for_wp 8094
wait_for_wp 8095
wait_for_wp 8096

echo "--- installing WordPress core + activating the plugin on each instance ---"
docker compose up -d cli cli-forced cli-killswitch cli-multisite cli-uiconfig cli-signed

setup_single_site() {
	local service=$1 port=$2
	local CLI="docker compose exec -T $service wp --path=/var/www/html --allow-root"
	$CLI core install --url="http://localhost:${port}" --title="vip-simple-saml e2e" \
		--admin_user=admin --admin_password=admin --admin_email=admin@example.test --skip-email
	$CLI rewrite structure '/%postname%/'
	$CLI rewrite flush --hard
	$CLI plugin activate vip-simple-saml
}

setup_single_site cli 8090
setup_single_site cli-forced 8092
setup_single_site cli-killswitch 8093
setup_single_site cli-uiconfig 8095
setup_single_site cli-signed 8096

echo "--- multisite install ---"
CLI_MS="docker compose exec -T cli-multisite wp --path=/var/www/html --allow-root"
$CLI_MS core install --url="http://localhost:8094" --title="vip-simple-saml e2e" \
	--admin_user=admin --admin_password=admin --admin_email=admin@example.test --skip-email
# core multisite-convert can create the network DB tables/rows but can't
# patch wp-config.php on this image (the official wordpress image's
# wp-config.php has no literal "stop editing" marker for wp-cli's
# auto-patcher to find - it injects WORDPRESS_CONFIG_EXTRA via eval()
# instead), so it always prints "constants could not be written" and
# leaves MULTISITE etc. undefined at runtime. Patch them in directly,
# same technique already proven for WP_DEBUG earlier in this file's
# history, then restart so Apache picks up the change.
$CLI_MS core multisite-convert --title="vip-simple-saml e2e network"
# -u root: the cli image's default user lacks write permission on
# /var/www/html to create sed -i's temp file (found by hitting "Permission
# denied" the first time this ran, not by assuming root was needed).
docker compose exec -T -u root cli-multisite sed -i \
	"s|require_once ABSPATH . 'wp-settings.php';|define( 'MULTISITE', true );\ndefine( 'SUBDOMAIN_INSTALL', false );\n\$base = '/';\ndefine( 'DOMAIN_CURRENT_SITE', 'localhost:8094' );\ndefine( 'PATH_CURRENT_SITE', '/' );\ndefine( 'SITE_ID_CURRENT_SITE', 1 );\ndefine( 'BLOG_ID_CURRENT_SITE', 1 );\nrequire_once ABSPATH . 'wp-settings.php';|" \
	/var/www/html/wp-config.php
docker compose restart wordpress-multisite
wait_for_wp 8094
$CLI_MS rewrite flush --hard
$CLI_MS plugin activate vip-simple-saml --network

echo "--- verifying SP metadata endpoints respond ---"
# 8095 (uiconfig) is deliberately excluded: it starts with zero IdP config
# on purpose (that instance's whole point is testing the UI paste-box path),
# so /sso/metadata/ 500s until ui-configured-idp.spec.js configures it.
for port in 8090 8092 8094 8096; do
	curl -sf "http://localhost:${port}/sso/metadata/" | grep -q 'EntityDescriptor' \
		&& echo "SP metadata OK on ${port}" \
		|| { echo "SP metadata endpoint did not respond as expected on ${port}" >&2; exit 1; }
done

echo "--- running Playwright e2e suite ---"
cd "$SCRIPT_DIR"
if [ ! -d node_modules ]; then
	npm install --no-audit --no-fund
fi
npx playwright install --with-deps chromium
cd ../..
# Direct invocation, not `composer run test:e2e`: Composer applies its
# default 300s process-timeout to shell scripts, and a growing serial suite
# on a slow runner would be killed mid-run with no test failure in the
# report. `composer test:e2e` stays for running against an already-up stack.
tests/e2e/node_modules/.bin/playwright test --config=tests/e2e/playwright.config.js

echo "--- done ---"
