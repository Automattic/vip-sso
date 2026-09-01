#!/usr/bin/env bash
# End-to-end SSO round trip against a real Keycloak IdP and a real WordPress
# instance running this plugin. Keycloak's SAML signing cert is generated
# fresh on every realm import (no persistent volume - deliberate, so this
# script is reproducible from nothing every run), so it's extracted live
# from the running IdP and fed to WordPress at startup, not baked in
# statically.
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
		# Absolute path: this trap can fire after the script has since cd'd
		# elsewhere (it does, to run `composer test:e2e` from the repo root) -
		# a bare `docker compose down` from the wrong cwd fails to find
		# docker-compose.yml and no-ops silently under the `|| true` below,
		# which is exactly what happened the first time this script existed.
		( cd "$SCRIPT_DIR" && docker compose down -v --remove-orphans >/dev/null 2>&1 ) || true
	fi
}
trap cleanup EXIT

echo "--- starting mysql + keycloak ---"
docker compose up -d mysql keycloak

echo "--- waiting for keycloak ---"
for i in $(seq 1 40); do
	kc_health=$(docker inspect --format='{{.State.Health.Status}}' e2e-keycloak-1 2>/dev/null || echo "")
	[ "$kc_health" = "healthy" ] && break
	if [ "$i" -eq 40 ]; then
		echo "keycloak never became healthy" >&2
		docker logs e2e-keycloak-1 2>&1 | tail -50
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

if [ -z "$IDP_CERT" ] || [ -z "$IDP_SSO_URL" ]; then
	echo "failed to extract IdP metadata from descriptor" >&2
	exit 1
fi
echo "IdP SSO URL: $IDP_SSO_URL"

echo "--- starting wordpress ---"
export WORDPRESS_CONFIG_EXTRA="
define( 'VIP_SAML_ROLE_MAP', '{\"CMS-Editors\":\"editor\",\"CMS-Reviewers\":\"subscriber\"}' );
define( 'VIP_SAML_MANAGE_ROLES', true );
define( 'VIP_SAML_IDP_ENTITY_ID', 'http://localhost:8091/realms/vip-e2e' );
define( 'VIP_SAML_IDP_SSO_URL', '${IDP_SSO_URL}' );
define( 'VIP_SAML_IDP_CERT', '${IDP_CERT}' );
"
docker compose up -d wordpress

echo "--- waiting for wordpress ---"
for i in $(seq 1 30); do
	if curl -sf -o /dev/null http://localhost:8090/wp-login.php; then
		break
	fi
	if [ "$i" -eq 30 ]; then
		echo "wordpress never came up" >&2
		docker compose logs wordpress | tail -50
		exit 1
	fi
	sleep 2
done

echo "--- installing WordPress core + activating the plugin ---"
docker compose up -d cli
CLI="docker compose exec -T cli wp --path=/var/www/html --allow-root"

$CLI core install \
	--url="http://localhost:8090" \
	--title="vip-simple-saml e2e" \
	--admin_user=admin \
	--admin_password=admin \
	--admin_email=admin@example.test \
	--skip-email

$CLI rewrite structure '/%postname%/'
$CLI rewrite flush --hard

$CLI plugin activate vip-simple-saml

echo "--- verifying SP metadata endpoint responds ---"
curl -sf http://localhost:8090/sso/metadata/ | grep -q 'EntityDescriptor' && echo "SP metadata OK" || { echo "SP metadata endpoint did not respond as expected" >&2; exit 1; }

echo "--- running Playwright e2e test ---"
cd "$(dirname "$0")"
if [ ! -d node_modules ]; then
	npm install --no-audit --no-fund
fi
npx playwright install --with-deps chromium
cd ../..
composer run test:e2e

echo "--- done ---"
