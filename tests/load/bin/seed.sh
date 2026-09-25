#!/usr/bin/env bash
# Seed the load stack. Each command is idempotent and sized by argument, so a
# checkpoint ramp just re-runs it with a bigger number.
#
#   bin/seed.sh users  <single|multi> <count>   # replaces all seeded users
#   bin/seed.sh sites  <count>                  # multisite: grow to <count> sites total
#   bin/seed.sh cookies <single|multi> <count>  # -> seed/out/cookies-<site>.json
set -euo pipefail
HERE="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$HERE/seed/out"
mkdir -p "$OUT"
my() { "$HERE/bin/mysql" "$@"; }
prefix() { [ "$1" = multi ] && echo wpm_ || echo wps_; }

case "${1:-}" in
users)
	site="${2:?site}"; count="${3:?count}"; p=$(prefix "$site")
	python3 "$HERE/seed/generate.py" users --prefix "$p" --count "$count" --out "$OUT"
	t0=$(date +%s)
	my <<SQL
SET foreign_key_checks=0, unique_checks=0;
DELETE FROM ${p}usermeta WHERE user_id >= 1001;
DELETE FROM ${p}users WHERE ID >= 1001;
LOAD DATA LOCAL INFILE '/seed/out/users.tsv' INTO TABLE ${p}users
	(ID, user_login, user_pass, user_nicename, user_email, user_registered, display_name);
LOAD DATA LOCAL INFILE '/seed/out/usermeta.tsv' INTO TABLE ${p}usermeta (user_id, meta_key, meta_value);
SET foreign_key_checks=1, unique_checks=1;
ANALYZE TABLE ${p}users, ${p}usermeta;
SQL
	echo "loaded $count users into ${p}users in $(( $(date +%s) - t0 ))s"
	# Seeded rows bypassed WordPress; drop anything cached about users.
	printf 'flush_all\r\nquit\r\n' | nc -w 2 127.0.0.1 11411 >/dev/null || true
	;;
sites)
	count="${2:?count}"
	have=$(my -N -e "SELECT COUNT(*) FROM wpm_blogs" | tr -d '\r')
	if [ "$have" -ge "$count" ]; then echo "already $have sites"; exit 0; fi
	python3 "$HERE/seed/generate.py" sites --prefix wpm_ --from $(( have + 1 )) --to "$count" --out "$OUT"
	t0=$(date +%s)
	my < "$OUT/sites.sql"
	echo "grew network to $count sites in $(( $(date +%s) - t0 ))s"
	# SQL bypasses wp_initialize_site; tell VIP SSO the network changed, as
	# creating a site through WordPress would.
	SITE=multi "$HERE/bin/wp" eval 'update_site_option( "vip_sso_network_sites_version", (int) get_site_option( "vip_sso_network_sites_version", 0 ) + 1 );' >/dev/null 2>&1 || true
	printf 'flush_all\r\nquit\r\n' | nc -w 2 127.0.0.1 11411 >/dev/null || true
	;;
cookies)
	site="${2:?site}"; count="${3:?count}"
	SITE="$site" "$HERE/bin/wp" eval-file /seed/cookies.php "$count" > "$OUT/cookies-$site.json"
	echo "cookies: $(python3 -c "import json,sys; print(len(json.load(open(sys.argv[1]))))" "$OUT/cookies-$site.json") -> seed/out/cookies-$site.json"
	;;
*)
	sed -n '2,8p' "$0"; exit 2 ;;
esac
