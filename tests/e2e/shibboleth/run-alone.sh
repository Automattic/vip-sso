#!/usr/bin/env bash
# Runs only the Shibboleth instance and its spec on a stack of its own
# (PA-vip-sso-188): mysql, wordpress-shib, cli-shib and shib-idp, under its own
# compose project name, then specs/shibboleth-idp.spec.js. For a throwaway
# worktree, before the full run.sh: the lessons say a new instance's specs run
# alone as soon as their target is committed.
#
#   bash tests/e2e/shibboleth/run-alone.sh [--keep]
#
# Needs the pinned IdP image already pulled (shibboleth/pull.sh), the pinned
# mu-plugins clone at tests/e2e/.vip-mu-plugins (run.sh makes it; copy it here
# instead of cloning offline), tests/e2e/node_modules and the plugin's vendor/.
# Everything it starts is in the compose project below and goes down with it;
# nothing outside that project is touched.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$SCRIPT_DIR"
export COMPOSE_PROJECT_NAME="${COMPOSE_PROJECT_NAME:-vipsso-shib188}"
KEEP=0
[ "${1:-}" = "--keep" ] && KEEP=1

for need in .vip-mu-plugins node_modules ../../vendor/autoload.php; do
	[ -e "$need" ] || { echo "missing tests/e2e/$need (see the header of this script)" >&2; exit 1; }
done

cleanup() {
	if [ "$KEEP" -eq 0 ]; then
		echo "--- tearing down ---"
		docker compose down -v --remove-orphans >/dev/null 2>&1 || true
		rm -rf "$SCRIPT_DIR/shibboleth/generated" "$SCRIPT_DIR/.shib-idp-metadata.xml"
	fi
}
trap cleanup EXIT

# The same platform bootstrap run.sh gives every instance.
VIP_CONFIG="
if ( file_exists( '/var/www/html/wp-content/mu-plugins/000-pre-vip-config/requires.php' ) ) {
	require_once '/var/www/html/wp-content/mu-plugins/000-pre-vip-config/requires.php';
}
define( 'VIP_GO_APP_ENVIRONMENT', 'local' );
define( 'VIP_GO_ENV', 'local' );
define( 'VIP_JETPACK_SKIP_LOAD', true );
define( 'VIP_SSO_E2E', true );
"

wait_for_wp() {
	local port=$1 i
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

# shellcheck source=../shibboleth-instance.sh
. "$SCRIPT_DIR/shibboleth-instance.sh"

prepare_shibboleth

docker compose up -d mysql wordpress-shib cli-shib
wait_for_wp 8104
wpcli cli-shib core install --url="http://localhost:8104" --title="vip-sso e2e" \
	--admin_user=e2e-admin --admin_password=e2e-admin-pass --admin_email=e2e-admin@example.test --skip-email
wpcli cli-shib rewrite structure '/%postname%/'
wpcli cli-shib rewrite flush --hard
wpcli cli-shib plugin activate vip-sso
wpcli cli-shib option update show_avatars 0

start_shibboleth_idp

if [ ! -d node_modules/@playwright ]; then
	echo "playwright is not installed in tests/e2e/node_modules" >&2
	exit 1
fi
cd ../..
tests/e2e/node_modules/.bin/playwright test --config=tests/e2e/playwright.config.js tests/e2e/specs/shibboleth-idp.spec.js
