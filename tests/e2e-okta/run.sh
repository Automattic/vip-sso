#!/usr/bin/env bash
# Opt-in Okta e2e suite (PA-vip-sso-141): the real sign-in flows against an Okta
# org, on local WordPress instances. Never part of composer test, tests/e2e/run.sh
# or CI. Compose project `e2e-okta`, ports 8190 (single), 8194 (network),
# 8200 (per-site); no Keycloak.
#
# Needs OKTA_ORG_HOST and the PA-vip-sso-140 state file
# (tests/e2e-okta/.state/okta.json, from `bin/okta.mjs setup`). OKTA_API_TOKEN is
# optional: without it the cases that change Okta objects (group moves, key
# rotation) skip. Fill both with `source tests/e2e-okta/bin/env.sh` first.
#
# Usage: tests/e2e-okta/run.sh [--keep | --no-tests | --gen-sp]
#   --keep      leaves the stack running after the suite
#   --no-tests  brings the stack up and stops (implies --keep)
#   --gen-sp    only creates the SP keypair in .state/ (sp.crt, sp.key) and exits.
#               Run it before `okta.mjs setup`: with sp.crt present, setup sends it
#               to every app (SLO) and asks for assertion encryption on `single`
#
# PA-vip-sso-155 specs 10-14 need no extra flag: forced SSO and name sync use the
# env-override fixture and the Okta Users API. Run `okta.mjs setup` again first so
# the apps send the name attributes and register the canonical ACS (no slash).
#
# Honored env: OKTA_ENCRYPTION_ON=1 runs the encrypted-assertion case (also run
# when the state file says setup/refresh saw encryption on for `single`);
# PLAYWRIGHT_SKIP_BROWSER_INSTALL=1 skips `playwright install`.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
E2E_DIR="$REPO_ROOT/tests/e2e"
STATE_DIR="$SCRIPT_DIR/.state"
STATE_FILE="${OKTA_E2E_STATE:-$STATE_DIR/okta.json}"
export OKTA_E2E_STATE="$STATE_FILE"
COMPOSE=(docker compose -p e2e-okta -f "$SCRIPT_DIR/docker-compose.yml")

KEEP=0
NO_TESTS=0
GEN_SP=0
case "${1:-}" in
	--keep) KEEP=1 ;;
	--no-tests) KEEP=1; NO_TESTS=1 ;;
	--gen-sp) GEN_SP=1 ;;
	"") ;;
	*) echo "usage: $0 [--keep | --no-tests | --gen-sp]" >&2; exit 2 ;;
esac

if [ -n "${CI:-}" ]; then
	echo "the Okta e2e suite is opt-in and never runs in CI" >&2
	exit 1
fi

gen_sp() {
	mkdir -p "$STATE_DIR"
	chmod 700 "$STATE_DIR"
	if [ ! -f "$STATE_DIR/sp.crt" ] || [ ! -f "$STATE_DIR/sp.key" ]; then
		( umask 077 && openssl req -x509 -newkey rsa:2048 -keyout "$STATE_DIR/sp.key" -out "$STATE_DIR/sp.crt" -days 30 -nodes -subj "/CN=vip-sso-e2e-okta-sp" >/dev/null 2>&1 )
		echo "created the SP keypair in $STATE_DIR (sp.crt, sp.key)"
	fi
}
if [ "$GEN_SP" -eq 1 ]; then
	gen_sp
	exit 0
fi

# --- preconditions -----------------------------------------------------------
if [ -z "${OKTA_ORG_HOST:-}" ]; then
	echo "OKTA_ORG_HOST is not set (source tests/e2e-okta/bin/env.sh)" >&2
	exit 1
fi
if ! printf '%s' "$OKTA_ORG_HOST" | grep -Eq '^([a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?\.)+(okta|oktapreview)\.com$'; then
	echo "OKTA_ORG_HOST must be an okta.com or oktapreview.com host" >&2
	exit 1
fi
if [ ! -f "$STATE_FILE" ]; then
	echo "no state file at $STATE_FILE (run: node tests/e2e-okta/bin/okta.mjs setup)" >&2
	exit 1
fi
gen_sp

cleanup() {
	if [ "$KEEP" -eq 0 ]; then
		echo "--- tearing down ---"
		"${COMPOSE[@]}" down -v --remove-orphans >/dev/null 2>&1 || true
	fi
}
trap cleanup EXIT

# --- VIP mu-plugins: the clone tests/e2e uses, same pin -----------------------
VIP_MU_PLUGINS_REPO=$(sed -n 's/^VIP_MU_PLUGINS_REPO=\([^ ]*\).*/\1/p' "$E2E_DIR/run.sh")
VIP_MU_PLUGINS_REF=$(sed -n 's/^VIP_MU_PLUGINS_REF=\([^ ]*\).*/\1/p' "$E2E_DIR/run.sh")
VIP_MU_PLUGINS_DIR="$E2E_DIR/.vip-mu-plugins"
if [ -z "$VIP_MU_PLUGINS_REPO" ] || [ -z "$VIP_MU_PLUGINS_REF" ]; then
	echo "could not read the mu-plugins pin from tests/e2e/run.sh" >&2
	exit 1
fi
echo "--- VIP mu-plugins @ ${VIP_MU_PLUGINS_REF:0:12} ---"
if [ "$(git -C "$VIP_MU_PLUGINS_DIR" rev-parse HEAD 2>/dev/null || true)" != "$VIP_MU_PLUGINS_REF" ]; then
	rm -rf "$VIP_MU_PLUGINS_DIR"
	git init -q "$VIP_MU_PLUGINS_DIR"
	git -C "$VIP_MU_PLUGINS_DIR" fetch -q --depth 1 "$VIP_MU_PLUGINS_REPO" "$VIP_MU_PLUGINS_REF"
	git -C "$VIP_MU_PLUGINS_DIR" checkout -q FETCH_HEAD
fi

# --- instance configuration, from the state file ------------------------------
FRAG="$SCRIPT_DIR/lib/config-fragment.js"
VIP_CONFIG="
if ( file_exists( '/var/www/html/wp-content/mu-plugins/000-pre-vip-config/requires.php' ) ) {
	require_once '/var/www/html/wp-content/mu-plugins/000-pre-vip-config/requires.php';
}
define( 'VIP_GO_APP_ENVIRONMENT', 'local' );
define( 'VIP_GO_ENV', 'local' );
define( 'VIP_JETPACK_SKIP_LOAD', true );
define( 'VIP_SSO_E2E', true );
"
IDP_SINGLE=$(node "$FRAG" idp single)
IDP_NETWORK=$(node "$FRAG" idp network)
ROLES_SINGLE=$(node "$FRAG" rolemap single)
ROLES_NETWORK=$(node "$FRAG" rolemap network)
ROLES_PERSITE=$(node "$FRAG" rolemap persite)
SP_KEYPAIR=$(node "$FRAG" sp)

export WORDPRESS_CONFIG_EXTRA_SINGLE="
${VIP_CONFIG}
${IDP_SINGLE}
${ROLES_SINGLE}
${SP_KEYPAIR}
"

# Subdomain network on localhost:8194 / sub.localhost:8194 (see tests/e2e/run.sh).
export WORDPRESS_CONFIG_EXTRA_NETWORK="
${VIP_CONFIG}
define( 'WP_ALLOW_MULTISITE', true );
define( 'COOKIE_DOMAIN', '' );
${IDP_NETWORK}
${ROLES_NETWORK}
${SP_KEYPAIR}
define( 'VIP_SAML_ALLOWED_HOSTS', 'sub.localhost' );
"

# Per-site mode: no IdP constants (they would be network-wide); the specs store each site's IdP metadata.
# Every instance gets the SP keypair (PA-vip-sso-149) so it signs its LogoutRequest.
export WORDPRESS_CONFIG_EXTRA_PERSITE="
${VIP_CONFIG}
define( 'WP_ALLOW_MULTISITE', true );
define( 'COOKIE_DOMAIN', '' );
define( 'VIP_SAML_NETWORK_MODE', false );
${ROLES_PERSITE}
${SP_KEYPAIR}
define( 'VIP_SAML_ALLOWED_HOSTS', 'sub.localhost' );
"

echo "--- starting the e2e-okta stack ---"
"${COMPOSE[@]}" up -d mysql wordpress-single wordpress-network wordpress-persite
"${COMPOSE[@]}" up -d cli-single cli-network cli-persite

wait_for_wp() {
	local port=$1
	for _ in $(seq 1 30); do
		curl -sf -o /dev/null "http://localhost:${port}/wp-login.php" && return 0
		sleep 2
	done
	echo "wordpress on port ${port} never came up" >&2
	return 1
}

wpcli() {
	local service=$1; shift
	"${COMPOSE[@]}" exec -T "$service" wp --path=/var/www/html --allow-root "$@"
}

setup_single_site() {
	wait_for_wp 8190
	wpcli cli-single core install --url="http://localhost:8190" --title="vip-sso okta e2e" \
		--admin_user=e2e-admin --admin_password=e2e-admin-pass --admin_email=e2e-admin@example.test --skip-email
	wpcli cli-single rewrite structure '/%postname%/'
	wpcli cli-single rewrite flush --hard
	wpcli cli-single plugin activate vip-sso
}

# Subdomain network; same conversion as setup_multisite() in tests/e2e/run.sh.
# $1 cli service, $2 web service, $3 port, $4 title
setup_subdomain_network() {
	local cli=$1 web=$2 port=$3 title=$4
	wait_for_wp "$port"
	wpcli "$cli" core install --url="http://localhost:${port}" --title="$title" \
		--admin_user=e2e-admin --admin_password=e2e-admin-pass --admin_email=e2e-admin@example.test --skip-email
	if ! wpcli "$cli" core is-installed --network 2>/dev/null; then
		wpcli "$cli" core multisite-convert --subdomains --title="$title network"
		"${COMPOSE[@]}" exec -T -u root "$cli" sed -i \
			"s|require_once ABSPATH . 'wp-settings.php';|define( 'MULTISITE', true );\ndefine( 'SUBDOMAIN_INSTALL', true );\n\$base = '/';\ndefine( 'DOMAIN_CURRENT_SITE', 'localhost:${port}' );\ndefine( 'PATH_CURRENT_SITE', '/' );\ndefine( 'SITE_ID_CURRENT_SITE', 1 );\ndefine( 'BLOG_ID_CURRENT_SITE', 1 );\nrequire_once ABSPATH . 'wp-settings.php';|" \
			/var/www/html/wp-config.php
		"${COMPOSE[@]}" restart "$web"
		wait_for_wp "$port"
	fi
	wpcli "$cli" rewrite flush --hard
	wpcli "$cli" plugin activate vip-sso --network
	if ! wpcli "$cli" site list --field=domain | grep -q '^sub\.localhost'; then
		wpcli "$cli" site create --slug=sub --title="$title subsite"
	fi
	wpcli "$cli" --url="http://sub.localhost:${port}/" rewrite flush --hard
}

echo "--- installing WordPress + activating the plugin (in parallel) ---"
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"; cleanup' EXIT
pids=(); names=()
setup_single_site > "$WORK/single.log" 2>&1 & pids+=($!); names+=(single)
setup_subdomain_network cli-network wordpress-network 8194 "vip-sso okta e2e network" > "$WORK/network.log" 2>&1 & pids+=($!); names+=(network)
setup_subdomain_network cli-persite wordpress-persite 8200 "vip-sso okta e2e per-site" > "$WORK/persite.log" 2>&1 & pids+=($!); names+=(persite)
failed=0
for i in "${!pids[@]}"; do
	if ! wait "${pids[$i]}"; then
		echo "setup failed for ${names[$i]}:" >&2
		cat "$WORK/${names[$i]}.log" >&2
		failed=1
	fi
done
[ "$failed" -eq 0 ] || exit 1

echo "--- checking the SP metadata against the Okta apps ---"
node "$SCRIPT_DIR/lib/check-sp-metadata.js" single http://localhost:8190
node "$SCRIPT_DIR/lib/check-sp-metadata.js" network http://localhost:8194

# Playwright comes from tests/e2e; the suite has no dependencies of its own.
if [ ! -d "$E2E_DIR/node_modules" ]; then
	( cd "$E2E_DIR" && npm install --no-audit --no-fund )
fi
if [ -z "${PLAYWRIGHT_SKIP_BROWSER_INSTALL:-}" ]; then
	( cd "$E2E_DIR" && npx playwright install --with-deps chromium )
fi
if [ "$NO_TESTS" -eq 1 ]; then
	echo "--- stack is up (--no-tests); tear down with: docker compose -p e2e-okta -f tests/e2e-okta/docker-compose.yml down -v ---"
	exit 0
fi

echo "--- running the Okta Playwright suite ---"
cd "$REPO_ROOT"
"$E2E_DIR/node_modules/.bin/playwright" test --config=tests/e2e-okta/playwright.config.js
echo "--- done ---"
