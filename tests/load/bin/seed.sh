#!/usr/bin/env bash
# Seed the load stack. Each command is idempotent and sized by argument, so a
# checkpoint ramp just re-runs it with a bigger number.
#
#   bin/seed.sh users  <single|multi> <count> [--admins N]   # replaces all seeded users (IDs 1001..), the first N are administrators
#                      [--direct-grants N] [--site-caps K --sites S] [--unbound-admin-level]
#                                               # P1-C (0.14.0 census): N subscribers holding manage_options as a direct
#                                               # grant, K more capability rows per user across sites 2..S (multi), and no
#                                               # binding for administrator-level accounts, so the census has accounts to
#                                               # count. Writes seed/out/expect-census-<prefix>.env (the count it should reach).
#   bin/seed.sh sites  <count>                  # multisite: grow to <count> sites total
#   bin/seed.sh cookies <single|multi> <count>  # -> seed/out/cookies-<site>.json
#   bin/seed.sh unbound <single|multi> <A|B|C|D> [--groups 100] [--copies 4]
#                                               # S10: accounts (IDs 5,000,001..) and
#                                               # seed/out/pairs-<shape>.tsv for `mint.sh --pairs`.
#                                               # A, B: no binding. C: bound, source operator (binding, index
#                                               # row and claim, no IdP or certificate rows). D: no binding,
#                                               # two NameIDs for the stalled-holder run
#   bin/seed.sh complete <single|multi> [--users N]
#                                               # give seeded users 1001..1000+N the rows a bound sign-in
#                                               # leaves (IdP, certificate, logout index), so a sign-in has
#                                               # nothing to record (S5's no-lock-statement bar)
#   bin/seed.sh store  <single|multi> [--replay N] [--expired-share F] [--kind K] [--name-id]
#                                               # fill the plugin's replay table with N filler rows
#                                               # (kind 254) and/or one NameID claim per seeded user
#
# No database maintenance statements are run here or anywhere in the harness
# (HOUSE-RULES, 2026-10-27): InnoDB recalculates its own statistics after a
# 10 percent change, which a bulk load is.
set -euo pipefail
HERE="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$HERE/seed/out"
mkdir -p "$OUT"
my() { "$HERE/bin/mysql" "$@"; }
prefix() { [ "$1" = multi ] && echo wpm_ || echo wps_; }
# Seeded users are IDs 1001..4999999; the S10 accounts start here (generate.py UNBOUND_FIRST_ID).
LAST_USER_ID=4999999
FIRST_UNBOUND_ID=5000001
flush_cache() { printf 'flush_all\r\nquit\r\n' | nc -w 2 127.0.0.1 11411 >/dev/null || true; }
# The plugin creates its two tables on activation (bin/install.sh); 0.10.0 has neither.
table_exists() { [ -n "$(my -N -e "SHOW TABLES LIKE '$1'" 2>/dev/null | tr -d '\r')" ]; }

# Flags after the positional arguments: --name value pairs only.
flag() { # name default args...
	local name="$1" default="$2"; shift 2
	while [ $# -gt 0 ]; do
		if [ "$1" = "$name" ] && [ $# -gt 1 ]; then echo "$2"; return; fi
		shift
	done
	echo "$default"
}
has_flag() { local name="$1"; shift; for a in "$@"; do [ "$a" = "$name" ] && return 0; done; return 1; }

case "${1:-}" in
users)
	site="${2:?site}"; count="${3:?count}"; p=$(prefix "$site"); shift 3
	admins=$(flag --admins 0 "$@")
	extra=(--direct-grants "$(flag --direct-grants 0 "$@")" --site-caps "$(flag --site-caps 0 "$@")" --sites "$(flag --sites 0 "$@")")
	has_flag --unbound-admin-level "$@" && extra+=(--unbound-admin-level)
	python3 -I "$HERE/seed/generate.py" users --prefix "$p" --count "$count" --admins "$admins" "${extra[@]}" --out "$OUT"
	t0=$(date +%s)
	# The seeded users are about to be replaced, so their NameID claims go with them.
	claims=""
	if table_exists "${p}vip_sso_name_id"; then
		claims="DELETE FROM ${p}vip_sso_name_id WHERE user_id BETWEEN 1001 AND ${LAST_USER_ID};"
	fi
	my <<SQL
SET foreign_key_checks=0, unique_checks=0;
${claims}
DELETE FROM ${p}usermeta WHERE user_id BETWEEN 1001 AND ${LAST_USER_ID};
DELETE FROM ${p}users WHERE ID BETWEEN 1001 AND ${LAST_USER_ID};
LOAD DATA LOCAL INFILE '/seed/out/users.tsv' INTO TABLE ${p}users
	(ID, user_login, user_pass, user_nicename, user_email, user_registered, display_name);
LOAD DATA LOCAL INFILE '/seed/out/usermeta.tsv' INTO TABLE ${p}usermeta (user_id, meta_key, meta_value);
SET foreign_key_checks=1, unique_checks=1;
SQL
	echo "loaded $count users ($admins administrators) into ${p}users in $(( $(date +%s) - t0 ))s"
	# What is in the database now, for bin/run.sh to compare with what a scenario asks for.
	printf 'users=%s\nadmins=%s\n' "$count" "$admins" > "$OUT/state-$site.env"
	# A P1 cell must not reuse a P1-C seed (its extra capability rows and unbound administrators change what P1 measures).
	if [ "${extra[*]}" != "--direct-grants 0 --site-caps 0 --sites 0" ] || has_flag --unbound-admin-level "$@"; then echo "census_seed=1" >> "$OUT/state-$site.env"; fi
	# Seeded rows bypassed WordPress; drop anything cached about users.
	flush_cache
	;;
sites)
	count="${2:?count}"
	have=$(my -N -e "SELECT COUNT(*) FROM wpm_blogs" | tr -d '\r')
	if [ "$have" -ge "$count" ]; then echo "already $have sites"; exit 0; fi
	python3 -I "$HERE/seed/generate.py" sites --prefix wpm_ --from $(( have + 1 )) --to "$count" --out "$OUT"
	t0=$(date +%s)
	my < "$OUT/sites.sql"
	echo "grew network to $count sites in $(( $(date +%s) - t0 ))s"
	# SQL bypasses wp_initialize_site; tell VIP SSO the network changed, as
	# creating a site through WordPress would.
	SITE=multi "$HERE/bin/wp" eval 'update_site_option( "vip_sso_network_sites_version", (int) get_site_option( "vip_sso_network_sites_version", 0 ) + 1 );' >/dev/null 2>&1 || true
	flush_cache
	;;
cookies)
	site="${2:?site}"; count="${3:?count}"
	SITE="$site" "$HERE/bin/wp" eval-file /seed/cookies.php "$count" > "$OUT/cookies-$site.json"
	echo "cookies: $(python3 -c "import json,sys; print(len(json.load(open(sys.argv[1]))))" "$OUT/cookies-$site.json") -> seed/out/cookies-$site.json"
	;;
unbound)
	site="${2:?site}"; shape="${3:?shape A or B}"; p=$(prefix "$site"); shift 3
	case "$shape" in A | B | C | D) ;; *) echo "shape must be A, B, C or D" >&2; exit 2 ;; esac
	groups=$(flag --groups 100 "$@"); copies=$(flag --copies 4 "$@")
	# NameIDs are new for every run, so a claim left by an earlier one can never be the one under test.
	token="race$(date +%s)"
	python3 -I "$HERE/seed/generate.py" unbound --prefix "$p" --shape "$shape" --groups "$groups" --copies "$copies" --token "$token" --out "$OUT"
	claims=""
	if table_exists "${p}vip_sso_name_id"; then
		claims="DELETE FROM ${p}vip_sso_name_id WHERE user_id >= ${FIRST_UNBOUND_ID};"
	fi
	my <<SQL
SET foreign_key_checks=0, unique_checks=0;
${claims}
DELETE FROM ${p}usermeta WHERE user_id >= ${FIRST_UNBOUND_ID};
DELETE FROM ${p}users WHERE ID >= ${FIRST_UNBOUND_ID};
LOAD DATA LOCAL INFILE '/seed/out/unbound-users.tsv' INTO TABLE ${p}users
	(ID, user_login, user_pass, user_nicename, user_email, user_registered, display_name);
LOAD DATA LOCAL INFILE '/seed/out/unbound-usermeta.tsv' INTO TABLE ${p}usermeta (user_id, meta_key, meta_value);
SET foreign_key_checks=1, unique_checks=1;
SQL
	# Shape C accounts are bound (source operator), so each holds its NameID claim (unscoped: single site and network mode).
	if [ "$shape" = C ]; then
		table_exists "${p}vip_sso_name_id" || { echo "${p}vip_sso_name_id does not exist: activate the plugin first (bin/install.sh)" >&2; exit 1; }
		my <<SQL
LOAD DATA LOCAL INFILE '/seed/out/unbound-claims.tsv' INTO TABLE ${p}vip_sso_name_id (@k, user_id, created_at) SET claim_key = UNHEX(@k);
SQL
	fi
	echo "unbound: shape $shape, $groups groups of $copies -> seed/out/pairs-$shape.tsv"
	flush_cache
	;;
complete)
	# The rows a bound sign-in leaves, for the seeded users that a scenario signs in: the IdP the harness
	# trusts, the harness IdP certificate's SHA-256 fingerprint (the one certificate the site configures, so the
	# set a sign-in would hold) and the logout index row. With them a sign-in has nothing to record and takes
	# no account lock. `users` replaces every row of the range, so a later `users` undoes this.
	site="${2:?site}"; p=$(prefix "$site"); shift 2
	n=$(flag --users 10000 "$@")
	last=$(( 1000 + n ))
	[ "$last" -le "$LAST_USER_ID" ] || { echo "--users $n reaches the race accounts" >&2; exit 2; }
	fp=$(openssl x509 -in "$HERE/.keys/idp.crt" -outform DER | openssl dgst -sha256 -r | cut -d' ' -f1)
	[ "${#fp}" = 64 ] || { echo "could not fingerprint $HERE/.keys/idp.crt (run bin/keys.sh)" >&2; exit 1; }
	t0=$(date +%s)
	my <<SQL
DELETE FROM ${p}usermeta WHERE user_id BETWEEN 1001 AND ${LAST_USER_ID} AND (meta_key IN ('_vip_saml_name_id_cert', '_vip_saml_name_id_idp') OR meta_key LIKE '\_vip\_saml\_nid\_%');
INSERT INTO ${p}usermeta (user_id, meta_key, meta_value) SELECT user_id, '_vip_saml_name_id_idp', 'https://idp.perf.test/' FROM ${p}usermeta WHERE meta_key = '_vip_saml_name_id_hash' AND user_id BETWEEN 1001 AND ${last};
INSERT INTO ${p}usermeta (user_id, meta_key, meta_value) SELECT user_id, '_vip_saml_name_id_cert', '${fp}' FROM ${p}usermeta WHERE meta_key = '_vip_saml_name_id_hash' AND user_id BETWEEN 1001 AND ${last};
INSERT INTO ${p}usermeta (user_id, meta_key, meta_value) SELECT user_id, CONCAT('_vip_saml_nid_', meta_value), '1' FROM ${p}usermeta WHERE meta_key = '_vip_saml_name_id_hash' AND user_id BETWEEN 1001 AND ${last};
SQL
	echo "complete: $n users hold an IdP, certificate and index row in $(( $(date +%s) - t0 ))s"
	# A hint for bin/run.sh P1, which must not measure a seed with these extra rows.
	if [ -f "$OUT/state-$site.env" ]; then
		sed -i.bak '/^bound_rows=/d' "$OUT/state-$site.env" && rm -f "$OUT/state-$site.env.bak"
	fi
	echo "bound_rows=1" >> "$OUT/state-$site.env"
	flush_cache
	;;
store)
	site="${2:?site}"; p=$(prefix "$site"); shift 2
	replay=$(flag --replay 0 "$@"); share=$(flag --expired-share 0.5 "$@"); kind=$(flag --kind 254 "$@")
	for t in replay name_id; do
		table_exists "${p}vip_sso_$t" || { echo "${p}vip_sso_$t does not exist: activate the plugin first (bin/install.sh); 0.10.0 has no store tables" >&2; exit 1; }
	done
	t0=$(date +%s)
	if [ "$replay" -gt 0 ]; then
		python3 -I "$HERE/seed/generate.py" replay --count "$replay" --expired-share "$share" --kind "$kind" --out "$OUT"
		my <<SQL
DELETE FROM ${p}vip_sso_replay WHERE kind = ${kind};
LOAD DATA LOCAL INFILE '/seed/out/replay.tsv' INTO TABLE ${p}vip_sso_replay (@k, kind, expires_at) SET claim_key = UNHEX(@k);
SQL
		echo "replay table: $replay rows of kind $kind in $(( $(date +%s) - t0 ))s"
	fi
	if has_flag --name-id "$@"; then
		users=$(my -N -e "SELECT COUNT(*) FROM ${p}users WHERE ID BETWEEN 1001 AND ${LAST_USER_ID}" | tr -d '\r')
		python3 -I "$HERE/seed/generate.py" nameid --count "$users" --out "$OUT"
		my <<SQL
DELETE FROM ${p}vip_sso_name_id WHERE user_id BETWEEN 1001 AND ${LAST_USER_ID};
LOAD DATA LOCAL INFILE '/seed/out/name_id.tsv' INTO TABLE ${p}vip_sso_name_id (@k, user_id, created_at) SET claim_key = UNHEX(@k);
SQL
		echo "name_id table: $users claims in $(( $(date +%s) - t0 ))s"
		# The claims are only worth anything if their keys are the ones the plugin derives: compare one.
		want=$(SITE="$site" "$HERE/bin/wp" eval 'echo \WPVIP\SSO\Store\name_id_key( "", hash( "sha256", "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress|user1@perf.test" ) );' 2>/dev/null | tr -d '\r\n')
		have=$(my -N -e "SELECT LOWER(HEX(claim_key)) FROM ${p}vip_sso_name_id WHERE user_id = 1001" | tr -d '\r\n')
		if [ -z "$want" ] || [ "$want" != "$have" ]; then
			echo "seeded NameID claim key differs from Store\\name_id_key() (plugin: '${want}', seeded: '${have}'); fix seed/generate.py nameid" >&2
			exit 1
		fi
		[ -f "$OUT/state-$site.env" ] && sed -i.bak '/^name_id=/d' "$OUT/state-$site.env" && rm -f "$OUT/state-$site.env.bak"
		echo "name_id=$users" >> "$OUT/state-$site.env"
	fi
	if [ "$replay" -gt 0 ] && [ -f "$OUT/state-$site.env" ]; then
		sed -i.bak '/^replay=/d' "$OUT/state-$site.env" && rm -f "$OUT/state-$site.env.bak"
		echo "replay=$replay" >> "$OUT/state-$site.env"
	fi
	;;
*)
	sed -n '2,22p' "$0"; exit 2 ;;
esac
