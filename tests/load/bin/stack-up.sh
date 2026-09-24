#!/usr/bin/env bash
# Fetch the pinned platform code, make the test keys, build the PHP image,
# start the stack. Idempotent. Extra args pass through to `compose up`.
set -euo pipefail
HERE="$(cd "$(dirname "$0")/.." && pwd)"
# Same platform commit as the e2e suite (tests/e2e/run.sh).
VIP_MU_REF=b40595c94866ca57a043be03b440c41e2524c2f9
cd "$HERE/stack"
if [ "$(git -C .vip-mu-plugins rev-parse HEAD 2>/dev/null || true)" != "$VIP_MU_REF" ]; then
	rm -rf .vip-mu-plugins
	git init -q .vip-mu-plugins
	git -C .vip-mu-plugins fetch -q --depth 1 https://github.com/Automattic/vip-go-mu-plugins-built.git "$VIP_MU_REF"
	git -C .vip-mu-plugins checkout -q FETCH_HEAD
fi
[ -f "$HERE/../../vendor/autoload.php" ] || (cd "$HERE/../.." && composer install -q --no-dev)
"$HERE/bin/keys.sh"
mkdir -p "$HERE/.pools"
docker compose build php
docker compose up -d "$@"
