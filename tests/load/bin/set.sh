#!/usr/bin/env bash
# Set stack toggles (persisted in stack/.env so every later `compose up`
# keeps them), recreate php + dashboard-mock, flush memcached so the next run
# starts cold. With no arguments, prints the current toggles.
#
#   bin/set.sh LOAD_OBJECT_CACHE=0            # no persistent object cache
#   bin/set.sh LOAD_CRYPTO=1                  # S2: SP certs + encrypted assertions
#   bin/set.sh LOAD_ROLE_SOURCE=dashboard LOAD_DASHBOARD_USERS=5000   # S6
#   bin/set.sh FPM_MAX_CHILDREN=24 PHP_CPUS=4
set -euo pipefail
ENV="$(cd "$(dirname "$0")/../stack" && pwd)/.env"
touch "$ENV"
if [ $# -eq 0 ]; then cat "$ENV"; exit 0; fi
for kv in "$@"; do
	k="${kv%%=*}"
	grep -v "^${k}=" "$ENV" > "$ENV.tmp" || true
	echo "$kv" >> "$ENV.tmp"
	mv "$ENV.tmp" "$ENV"
done
(cd "$(dirname "$ENV")" && docker compose up -d --no-deps --force-recreate php nginx dashboard-mock >/dev/null 2>&1)
printf 'flush_all\r\nquit\r\n' | nc -w 2 127.0.0.1 11411 >/dev/null || true
cat "$ENV"
