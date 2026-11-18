#!/usr/bin/env bash
# Run one plan scenario across its checkpoints, with evidence capture and a
# correctness health check halfway through every checkpoint.
#
#   bin/run.sh S1 [checkpoints...]    sign-in storm, sign-ins/s     (default 1 5 10 20 50)
#   bin/run.sh S2 [checkpoints...]    S1 with SP certs + encrypted assertions
#   bin/run.sh S3 [checkpoints...]    multisite network roles, sites (default 1 100 1000 5000)
#   bin/run.sh S4 [checkpoints...]    SOAP back-channel logout, users (default 1000 10000 100000 1000000)
#   bin/run.sh S5                     replay table: growth, eviction, concurrent duplicates, forced purge
#                                     (modes: S5_MODES="cache small-cache no-cache found-rows")
#   bin/run.sh S7 [checkpoints...]    signed-in browsing, req/s, plugin on vs off (default 10 50 100)
#   bin/run.sh S8                     VIP Support access alongside an S1 storm
#   bin/run.sh S9                     soak (SOAK=45m, SOAK_RATE, BROWSE_RATE)
#   bin/run.sh S10                    two-principal binding races (V1-10): shape B, one NameID for four
#                                     accounts, and shape A, one account for four NameIDs, 100 groups each
#                                     (S10_MODES="single-cache single-nocache multi-cache multi-nocache
#                                     single-foundrows", S10_SHAPES="B A", S10_GROUPS=100, S10_COPIES=4)
#                                     Bar: one NameID binds one account, every bound account holds exactly its
#                                     claim, and no orphan index, IdP or certificate row. Shape B also needs exactly
#                                     one accepted per group. Shape A reports, and does not fail, how many were accepted.
#                                     Shapes C and D (PA-vip-sso-165, 0.13.0) are listed in S10_SHAPES to run:
#                                     S10_SHAPES="B A C D" bin/run.sh S10 (the default stays "B A").
#                                       C  refresh contention: one operator-bound account per group, four identical sign-ins at once.
#                                          Bar: at least one accepted per group, every refusal a binding_busy one, each account ends
#                                          with the configured certificate set, its index row and claim, no orphan and no lock row.
#                                       D  stalled holder (S10_D_GROUPS=20, S10_D_WAVE=5): the first sign-in of an unbound account
#                                          sleeps 36 s inside its binding insert (tests/load/stack/client-mu-plugins/load-stall.php,
#                                          LOAD_STALL=1), a second one with another NameID arrives at 33 s. Bar: the second is accepted
#                                          and stays bound with exactly its claim, the first is refused binding_busy, no orphan.
#   bin/run.sh S11                    sign-in start flood past the ceiling (PA-vip-sso-175, 0.14.0): CLIENTS=100 client keys
#                                     (S11_CLIENTS) start sign-ins cookie-less at S11_RATE=150/s for S11_SECONDS=50 inside one 60 s
#                                     window, with VIP_SAML_REJECT_UNSOLICITED on. Bar: no 429, exactly 6,000 starts write rows
#                                     (4 each), every later start gets a signed `v1.` cookie and writes none, 0 deadlocks, start
#                                     p95 reported; then one client key over 120 starts a minute still gets 429.
#   bin/run.sh P1C [admin counts...]  census cell (PA-vip-sso-175, 0.14.0; default 50 25000): 1M users, 1,000-site network,
#                                     about 10M capability rows, 100 direct manage_options grants, unbound administrators.
#                                     The census job to a complete snapshot (each run within 20 s + one statement), counts equal a
#                                     reference SQL count, page loads under 0.1 s with no role_holders() statement, the preflight
#                                     cells, promotion and 10,000 subscriber creations. P1C_USERS, P1C_SITES, P1C_SITE_CAPS,
#                                     P1C_DIRECT, P1C_CREATES, P1C_RESEED=1, P1C_BASE_P50 (0.13.1's warm p50 on the same seed: the
#                                     200-site preflight bar is within 30% of it, every run under the 120 s CLI budget)
#   bin/run.sh P1 [admin counts...]   `wp vip-sso preflight` timing on a large site (default 50 25000;
#                                     P1_USERS=1000000, P1_SITES="single multi", P1_REPLAY=200000,
#                                     P1_MULTI_SITES=100, P1_RESEED=1 to ignore the recorded seed state)
#
# Tunables (env): DURATION (per checkpoint, default 60s), USERS (seeded users
# for S1/S2/S5/S7/S8, default 10000), HEALTH=0 to skip the health check.
#
# Output: results/<timestamp>-<scenario>/
#   <tag>.k6.json      k6 summary per checkpoint
#   probe.jsonl        server-side probe lines for the whole run (tagged)
#   health.jsonl       health check results per checkpoint
#   checkpoints.jsonl  per-checkpoint facts (DB rows, memcached, sync times, S5/S10 verdicts)
#   p1.jsonl           P1: one row per preflight run, then a verdict row per cell
#   p1-explain-<site>-<admins>.txt   P1: EXPLAIN of the user and store table queries
#   purge-<mode>.txt   S5: seconds the forced purge took
#   containers.csv fpm.csv memcached.csv mysql.csv   saturation samples (5s)
#   mysql-slow.log  digests.tsv  php.log  summary.md (bin/analyze.py)
set -euo pipefail
HERE="$(cd "$(dirname "$0")/.." && pwd)"
B="$HERE/bin"
S="${1:?scenario (S1..S10, P1)}"; shift || true
RUN="$HERE/results/$(date +%Y%m%d-%H%M%S)-$S"
mkdir -p "$RUN"
DURATION="${DURATION:-60s}"
USERS="${USERS:-10000}"
# The plugin's replay table and NameID claim table (src/store.php, on base_prefix:
# wps_ for the single site, wpm_ for the multisite). The harness counts
# assertion claims by kind and fills the table with filler of its own kind;
# neither is ever a kind the plugin writes (Store\KIND_*).
REPLAY_TABLE=wps_vip_sso_replay
NAME_ID_TABLE=wps_vip_sso_name_id
KIND_ASSERTION=1
KIND_BINDING_LOCK=5
KIND_FILLER=254
REPLAY_CLAIMS="kind = $KIND_ASSERTION"
# S10 accounts (seed/generate.py UNBOUND_FIRST_ID); seeded users are below it.
FIRST_UNBOUND_ID=5000001
LAST_USER_ID=4999999
pfx() { [ "$1" = multi ] && echo wpm_ || echo wps_; }
secs() { local d="$1"; case "$d" in *m) echo $(( ${d%m} * 60 ));; *s) echo "${d%s}";; *) echo "$d";; esac; }
my() { "$B/mysql" -N "$@" 2>/dev/null | tr -d '\r'; }
fact() { python3 -c 'import json,sys; print(json.dumps(dict(a.split("=",1) for a in sys.argv[1:])))' "$@" >> "$RUN/checkpoints.jsonl"; }
mc_stat() { printf 'stats\r\nquit\r\n' | nc -w 2 127.0.0.1 11411 | tr -d '\r' | awk -v k="$1" '$2==k{print $3}'; }

echo "run dir: $RUN"
"$B/set.sh" > "$RUN/toggles.env"
git -C "$HERE" rev-parse HEAD > "$RUN/commit.txt"

# Evidence sources start empty for this run.
my -e "SET GLOBAL slow_query_log=OFF;"
"$B/dc" exec -T mysql sh -c ': > /var/lib/mysql-slow/slow.log'
my -e "SET GLOBAL slow_query_log=ON; TRUNCATE performance_schema.events_statements_summary_by_digest; FLUSH STATUS;"
# Created (or kept) owned by www-data before they are emptied: the FPM workers
# run as www-data and cannot write a root-owned file, so PHP would log to FPM
# stderr and the health check's `audit` probe would find nothing (verify 0.8.0 V-03).
"$B/dc" exec -T php sh -c 'for f in /var/log/probe/probe.log /var/log/probe/php.log /var/log/fpm-slow/slow.log; do : > "$f"; chown www-data:www-data "$f"; chmod 0664 "$f"; done' || true
printf 'stats reset\r\nquit\r\n' | nc -w 2 127.0.0.1 11411 >/dev/null || true
START=$(date -u +%Y-%m-%dT%H:%M:%SZ)
python3 "$B/sample-metrics.py" "$RUN" 5 2> "$RUN/sampler.err" &
SAMPLER=$!

finish() {
	kill "$SAMPLER" 2>/dev/null || true
	"$B/dc" exec -T php cat /var/log/probe/probe.log > "$RUN/probe.jsonl" 2>/dev/null || true
	"$B/dc" exec -T mysql cat /var/lib/mysql-slow/slow.log > "$RUN/mysql-slow.log" 2>/dev/null || true
	my -e "SELECT COUNT_STAR, ROUND(SUM_TIMER_WAIT/1e9,1) AS total_ms, ROUND(AVG_TIMER_WAIT/1e9,2) AS avg_ms, SUM_ROWS_EXAMINED, LEFT(DIGEST_TEXT,300) FROM performance_schema.events_statements_summary_by_digest ORDER BY SUM_TIMER_WAIT DESC LIMIT 40" > "$RUN/digests.tsv" || true
	"$B/dc" exec -T php cat /var/log/probe/php.log > "$RUN/php.log" 2>/dev/null || true
	python3 "$B/analyze.py" "$RUN" > "$RUN/summary.md" || true
	echo "summary: $RUN/summary.md"
}
trap finish EXIT

# k6 at one checkpoint, with the health check halfway through (in parallel,
# so it runs under the load it is checking). STEP_DURATION overrides DURATION
# for one step. (Not K6_DURATION: k6 reads that itself and replaces the
# scenarios with a default-function run.)
k6run() {
	local tag="$1" site="$2"; shift 2
	echo "--- $tag"
	local dur; dur=$(secs "${STEP_DURATION:-$DURATION}")
	local hp=""
	if [ "${HEALTH:-1}" = "1" ] && [ "${NO_HEALTH_THIS:-0}" != "1" ]; then
		( sleep $(( dur / 2 )); "$B/health.py" "$site" "$tag" "$RUN/health.jsonl" || true ) &
		hp=$!
	fi
	(cd "$HERE/k6" && k6 run --quiet -e POOLS="$HERE/.pools" -e SEED_OUT="$HERE/seed/out" -e SITE="$site" -e TAG="$tag" -e DURATION="${STEP_DURATION:-$DURATION}" \
		-e SUMMARY="$RUN/$tag.k6.json" "$@" main.js) || echo "k6 exited non-zero at $tag (thresholds/checks); continuing"
	# Only the health check: a bare `wait` would also wait on the sampler.
	[ -n "$hp" ] && wait "$hp" || true
}

mint_login() { # site count users [extra minter args]
	local site="$1" count="$2" users="$3"; shift 3
	# Users 2..users (user1 is the health check's); every one exists in the seed.
	"$B/mint.sh" --kind=login --site="$site" --out="/pools/run-$site.txt" --count="$count" --users=$(( users - 1 )) --start=2 "$@"
}

ensure_users() { # site count
	local p; p=$(pfx "$1")
	local have; have=$(my -e "SELECT COUNT(*) FROM ${p}users WHERE ID BETWEEN 1001 AND $LAST_USER_ID")
	[ "$have" = "$2" ] || "$B/seed.sh" users "$1" "$2"
}

# Messages the SP accepted in one k6 step: sign-ins sent minus the ones that failed a check.
k6_metric() { # tag metric -> count (0 when k6 recorded none)
	python3 -c 'import json,sys; m=json.load(open(sys.argv[1])).get("metrics",{}).get(sys.argv[2],{}).get("values",{}); print(int(m.get("count",0)))' "$RUN/$1.k6.json" "$2" 2>/dev/null || echo 0
}
k6_accepted() { echo $(( $(k6_metric "$1" sso_signin_ms) - $(k6_metric "$1" sso_refused) )); }

# InnoDB lock evidence for a window: row lock waits (a global counter, so a
# difference), the time of the longest wait, and MySQL deadlocks (the stack
# runs with innodb_print_all_deadlocks, which writes each one to the server log).
lock_facts() {
	local waits maxms dead
	waits=$(my -e "SHOW GLOBAL STATUS LIKE 'Innodb_row_lock_waits'" | awk '{print $2}')
	maxms=$(my -e "SHOW GLOBAL STATUS LIKE 'Innodb_row_lock_time_max'" | awk '{print $2}')
	dead=$("$B/dc" logs --no-color mysql 2>&1 | grep -ci 'deadlock' || true)
	echo "${waits:-0} ${maxms:-0} ${dead:-0}"
}
lock_delta() { # before after -> key=value facts
	set -- $1 $2
	echo "row_lock_waits=$(( $4 - $1 )) row_lock_time_max_ms=$5 deadlocks=$(( $6 - $3 ))"
}

# The php container's audit/error log, by line, so a step can read only its own lines.
php_log_lines() { "$B/dc" exec -T php sh -c 'wc -l < /var/log/probe/php.log' | tr -d ' \r'; }
php_log_since() { "$B/dc" exec -T php tail -n "+$(( $1 + 1 ))" /var/log/probe/php.log | tr -d '\r'; }

# Run the plugin's purge once, after N seconds, as cron would: the hook
# callback, timed. Result in $RUN/purge-<label>.txt.
force_purge_at() { # seconds label
	sleep "$1"
	local t0 t1
	t0=$(python3 -c 'import time; print(time.time())')
	SITE=single "$B/wp" eval 'do_action( \WPVIP\SSO\Security\REPLAY_PURGE_HOOK );' >/dev/null 2>&1 || true
	t1=$(python3 -c 'import time; print(time.time())')
	python3 -c "print(round($t1 - $t0, 2))" > "$RUN/purge-$2.txt"
}

# The harness IdP's certificate as the plugin records it: the SHA-256 of its DER (src/security.php signing_cert_fingerprint()).
idp_cert_fingerprint() { openssl x509 -in "$HERE/.keys/idp.crt" -outform DER | openssl dgst -sha256 -r | cut -d' ' -f1; }

# Statements that release a binding lock (Store\unlock_account(): a DELETE of the replay table by claim_key, kind AND an
# exact expires_at; the purge and the takeover both use `expires_at <`). A bound sign-in with nothing to record must
# issue none. Read from the digest table, which this run truncated at its start, so callers use a difference.
lock_release_statements() {
	local bt='`'
	my -e "SELECT COALESCE(SUM(COUNT_STAR), 0) FROM performance_schema.events_statements_summary_by_digest WHERE DIGEST_TEXT LIKE 'DELETE FROM %' AND DIGEST_TEXT LIKE '%vip\\_sso\\_replay%' AND DIGEST_TEXT LIKE '%${bt}expires\\_at${bt} = ?%'"
}

# What every S10 shape asserts about the usermeta and claim rows of the race accounts, as key=value facts plus
# `ok=yes|NO`. $1 prefix, $2 expected bound accounts. Sets S10_DB_FACTS and S10_DB_OK.
s10_db_state() {
	local p="$1" expect="$2" bound rebound nid_rows nid_shared orphans claims claim_over claim_match locks
	S10_DB_OK=yes
	bound=$(my -e "SELECT COUNT(DISTINCT user_id) FROM ${p}usermeta WHERE user_id >= $FIRST_UNBOUND_ID AND meta_key = '_vip_saml_name_id_hash'")
	rebound=$(my -e "SELECT COUNT(*) FROM (SELECT user_id FROM ${p}usermeta WHERE user_id >= $FIRST_UNBOUND_ID AND meta_key = '_vip_saml_name_id_hash' GROUP BY user_id HAVING COUNT(*) > 1) t")
	nid_rows=$(my -e "SELECT COUNT(*) FROM ${p}usermeta WHERE user_id >= $FIRST_UNBOUND_ID AND meta_key LIKE '\\_vip\\_saml\\_nid\\_%'")
	nid_shared=$(my -e "SELECT COUNT(*) FROM (SELECT meta_key FROM ${p}usermeta WHERE user_id >= $FIRST_UNBOUND_ID AND meta_key LIKE '\\_vip\\_saml\\_nid\\_%' GROUP BY meta_key HAVING COUNT(*) > 1) t")
	orphans=$(my -e "SELECT COUNT(*) FROM ${p}usermeta m WHERE m.user_id >= $FIRST_UNBOUND_ID AND (m.meta_key LIKE '\\_vip\\_saml\\_nid\\_%' OR m.meta_key IN ('_vip_saml_name_id_idp', '_vip_saml_name_id_cert')) AND NOT EXISTS (SELECT 1 FROM ${p}usermeta b WHERE b.user_id = m.user_id AND b.meta_key = '_vip_saml_name_id_hash')")
	claims=$(my -e "SELECT COUNT(*) FROM ${p}vip_sso_name_id WHERE user_id >= $FIRST_UNBOUND_ID")
	claim_over=$(my -e "SELECT COUNT(*) FROM (SELECT user_id FROM ${p}vip_sso_name_id WHERE user_id >= $FIRST_UNBOUND_ID GROUP BY user_id HAVING COUNT(*) > 1) t")
	claim_match=$(my -e "SELECT COUNT(*) FROM ${p}vip_sso_name_id n JOIN ${p}usermeta m ON m.user_id = n.user_id AND m.meta_key = '_vip_saml_name_id_hash' WHERE n.user_id >= $FIRST_UNBOUND_ID AND n.claim_key = UNHEX(SHA2(CONCAT('nid::', m.meta_value), 256))")
	locks=$(my -e "SELECT COUNT(*) FROM ${p}vip_sso_replay WHERE kind = $KIND_BINDING_LOCK")
	[ "$bound" = "$expect" ] && [ "$rebound" = 0 ] && [ "$nid_rows" = "$expect" ] && [ "$nid_shared" = 0 ] && [ "$orphans" = 0 ] \
		&& [ "$claims" = "$expect" ] && [ "$claim_over" = 0 ] && [ "$claim_match" = "$expect" ] && [ "$locks" = 0 ] || S10_DB_OK=NO
	S10_DB_FACTS="bound_accounts=$bound accounts_with_two_bindings=$rebound nid_index_rows=$nid_rows nid_index_keys_on_two_accounts=$nid_shared orphan_binding_rows=$orphans name_id_claims=$claims accounts_with_two_claims=$claim_over claims_matching_binding=$claim_match lock_rows_left=$locks"
}

# S10 shape C, refresh contention (PA-vip-sso-165, 0.13.0 plan section 10). 100 operator-bound accounts (a binding row,
# its index row and claim; no IdP or certificate row, which is what `bind --name-id` leaves on a site with no IdP
# configured yet: on a configured site it records the IdP row too), the same sign-in presented four times at once. Whoever
# takes the account lock records the IdP and the certificate set; a request that finds the lock held is refused
# binding_busy (D2). Uses $n_groups, $n_copies, $mode, $site, $p, $tag of the S10 loop.
s10_shape_c() {
	local lock0 lock1 log0 groups_none refused400 refused_other busy_lines refusal_lines accepted fp ok=yes certs_ok certs_wrong idp_rows total
	"$B/seed.sh" unbound "$site" C --groups "$n_groups" --copies "$n_copies" >/dev/null
	# A lock row left by an earlier run must not read as this one's.
	my -e "DELETE FROM ${p}vip_sso_replay WHERE kind = $KIND_BINDING_LOCK"
	"$B/mint.sh" --kind=login --site="$site" --out="/pools/bind-C.txt" --pairs="/seed/out/pairs-C.tsv" --name-id-format=persistent
	lock0=$(lock_facts); log0=$(php_log_lines)
	NO_HEALTH_THIS=1 k6run "$tag" "$site" -e SCENARIO=bindrace -e POOL="bind-C.txt" -e GROUP="$n_copies" -e RACE_GROUPS="$n_groups" -e SHAPE=C
	lock1=$(lock_facts)
	accepted=$(k6_metric "$tag" sso_bind_accepted); refused400=$(k6_metric "$tag" sso_bind_refused_400); refused_other=$(k6_metric "$tag" sso_bind_refused_other)
	groups_none=$(k6_metric "$tag" sso_refresh_groups_none_accepted)
	total=$(( n_groups * n_copies ))
	refusal_lines=$(php_log_since "$log0" | grep '"event":"identity_refused"' | grep -c . || true)
	busy_lines=$(php_log_since "$log0" | grep '"event":"identity_refused"' | grep -c 'binding_busy' || true)
	fp=$(idp_cert_fingerprint)
	certs_ok=$(my -e "SELECT COUNT(*) FROM (SELECT user_id FROM ${p}usermeta WHERE user_id >= $FIRST_UNBOUND_ID AND meta_key = '_vip_saml_name_id_cert' GROUP BY user_id HAVING COUNT(*) = 1 AND MIN(meta_value) = '$fp') t")
	certs_wrong=$(my -e "SELECT COUNT(*) FROM ${p}usermeta WHERE user_id >= $FIRST_UNBOUND_ID AND meta_key = '_vip_saml_name_id_cert' AND meta_value <> '$fp'")
	idp_rows=$(my -e "SELECT COUNT(*) FROM ${p}usermeta WHERE user_id >= $FIRST_UNBOUND_ID AND meta_key = '_vip_saml_name_id_idp' AND meta_value = 'https://idp.perf.test/'")
	s10_db_state "$p" "$n_groups"
	[ "$S10_DB_OK" = yes ] || ok=NO
	# Every group got at least one sign-in through, and every other answer is a 400 that the audit log calls binding_busy.
	[ "$groups_none" = 0 ] && [ "$refused_other" = 0 ] && [ "$(( accepted + refused400 ))" = "$total" ] || ok=NO
	[ "$busy_lines" = "$refused400" ] && [ "$refusal_lines" = "$refused400" ] || ok=NO
	# The configured certificate set, exactly: one row per account, the harness IdP's fingerprint (the site configures that one certificate).
	[ "$certs_ok" = "$n_groups" ] && [ "$certs_wrong" = 0 ] || ok=NO
	[ "$(echo "$(lock_delta "$lock0" "$lock1")" | sed -n 's/.*deadlocks=\([0-9]*\).*/\1/p')" = 0 ] || ok=NO
	fact tag="$tag" shape=C groups="$n_groups" per_group="$n_copies" accepted="$accepted" groups_with_none_accepted="$groups_none" refused_400="$refused400" refused_other="$refused_other" \
		binding_busy_refusals="$busy_lines" other_refusal_lines="$(( refusal_lines - busy_lines ))" accounts_with_the_configured_cert_set="$certs_ok" cert_rows_of_another_certificate="$certs_wrong" \
		accounts_with_the_idp_row="$idp_rows" $S10_DB_FACTS $(lock_delta "$lock0" "$lock1") verdict="$([ "$ok" = yes ] && echo PASS || echo FAIL)"
}

# S10 shape D, stalled holder (PA-vip-sso-165; verify 0.11.0 r4 live case 4 made repeatable). 20 unbound accounts. The
# first sign-in of each sleeps 36 s inside its binding insert (the lock lives 30 s); a second sign-in, another NameID,
# arrives at 33 s and takes the account over. When the first resumes, its late write must not undo the takeover.
# Waves of S10_D_WAVE groups keep the stalled workers below the FPM pool (24). Pass: the second accepted and bound with
# exactly its claim, the first refused binding_busy, no orphan, no lock row, and the fixture really slept for every group.
s10_shape_d() {
	local groups="${S10_D_GROUPS:-20}" wave="${S10_D_WAVE:-5}" lock0 lock1 log0 ok=yes first_acc first_400 first_other second_acc second_other busy_lines stall_lines matching want
	"$B/set.sh" LOAD_STALL=1 >/dev/null
	"$B/seed.sh" unbound "$site" D --groups "$groups" --copies 2 >/dev/null
	my -e "DELETE FROM ${p}vip_sso_replay WHERE kind = $KIND_BINDING_LOCK"
	"$B/mint.sh" --kind=login --site="$site" --out="/pools/bind-D.txt" --pairs="/seed/out/pairs-D.tsv" --name-id-format=persistent
	lock0=$(lock_facts); log0=$(php_log_lines)
	NO_HEALTH_THIS=1 k6run "$tag" "$site" -e SCENARIO=stall -e POOL="bind-D.txt" -e STALL_GROUPS="$groups" -e STALL_WAVE="$wave"
	lock1=$(lock_facts)
	"$B/set.sh" LOAD_STALL=0 >/dev/null
	first_acc=$(k6_metric "$tag" sso_stall_first_accepted); first_400=$(k6_metric "$tag" sso_stall_first_refused_400); first_other=$(k6_metric "$tag" sso_stall_first_other)
	second_acc=$(k6_metric "$tag" sso_stall_second_accepted); second_other=$(k6_metric "$tag" sso_stall_second_other)
	busy_lines=$(php_log_since "$log0" | grep '"event":"identity_refused"' | grep -c 'binding_busy' || true)
	stall_lines=$(php_log_since "$log0" | grep -c 'vip-sso-load stall ' || true)
	# The binding each account ended with is the takeover's: user ID and binding hash against seed/out/expect-D.tsv.
	want=$(LC_ALL=C sort "$HERE/seed/out/expect-D.tsv")
	matching=$(comm -12 <(echo "$want") <(my -e "SELECT user_id, meta_value FROM ${p}usermeta WHERE user_id >= $FIRST_UNBOUND_ID AND meta_key = '_vip_saml_name_id_hash'" | LC_ALL=C sort) | grep -c . || true)
	s10_db_state "$p" "$groups"
	[ "$S10_DB_OK" = yes ] || ok=NO
	[ "$stall_lines" = "$groups" ] || ok=NO # a fixture that did not fire proves nothing
	[ "$second_acc" = "$groups" ] && [ "$second_other" = 0 ] || ok=NO
	[ "$first_acc" = 0 ] && [ "$first_400" = "$groups" ] && [ "$first_other" = 0 ] && [ "$busy_lines" = "$groups" ] || ok=NO
	[ "$matching" = "$groups" ] || ok=NO
	[ "$(echo "$(lock_delta "$lock0" "$lock1")" | sed -n 's/.*deadlocks=\([0-9]*\).*/\1/p')" = 0 ] || ok=NO
	fact tag="$tag" shape=D groups="$groups" wave="$wave" stalls_fired="$stall_lines" first_accepted="$first_acc" first_refused_400="$first_400" first_other="$first_other" binding_busy_refusals="$busy_lines" \
		second_accepted="$second_acc" second_other="$second_other" accounts_bound_to_the_takeover="$matching" $S10_DB_FACTS $(lock_delta "$lock0" "$lock1") verdict="$([ "$ok" = yes ] && echo PASS || echo FAIL)"
}

pool_for() { echo $(( $1 * $(secs "$DURATION") * 11 / 10 + 20 )); } # rate -> messages with headroom

case "$S" in
S1 | S2)
	CPS=("${@:-1 5 10 20 50}"); CPS=(${CPS[*]})
	extra=()
	if [ "$S" = S2 ]; then "$B/set.sh" LOAD_CRYPTO=1 >/dev/null; extra=(--encrypt); export LOAD_CRYPTO=1; else "$B/set.sh" LOAD_CRYPTO=0 >/dev/null; fi
	ensure_users single "$USERS"
	for r in "${CPS[@]}"; do
		mint_login single "$(pool_for "$r")" "$USERS" ${extra[@]+"${extra[@]}"}
		k6run "$S-$r" single -e SCENARIO=login -e POOL=run-single.txt -e RATE="$r"
		fact tag="$S-$r" replay_rows="$(my -e "SELECT COUNT(*) FROM $REPLAY_TABLE WHERE $REPLAY_CLAIMS")"
	done
	[ "$S" = S2 ] && "$B/set.sh" LOAD_CRYPTO=0 >/dev/null
	;;

S3)
	CPS=("${@:-1 100 1000 5000}"); CPS=(${CPS[*]})
	ensure_users multi 2000
	start=100
	for n in "${CPS[@]}"; do
		"$B/seed.sh" sites "$n"
		t0=$(date +%s)
		# First sign-in for 30 users who have never signed in (user + role on every site)...
		"$B/mint.sh" --kind=login --site=multi --out=/pools/run-multi.txt --count=30 --users=30 --start="$start"
		STEP_DURATION=30s NO_HEALTH_THIS=1 k6run "S3-$n-first" multi -e SCENARIO=login -e POOL=run-multi.txt -e RATE=1 -e ITERATIONS=30
		# ...then the same 30 again: the steady-state cost of every later sign-in.
		"$B/mint.sh" --kind=login --site=multi --out=/pools/run-multi.txt --count=30 --users=30 --start="$start"
		STEP_DURATION=30s k6run "S3-$n-repeat" multi -e SCENARIO=login -e POOL=run-multi.txt -e RATE=1 -e ITERATIONS=30
		fact tag="S3-$n" sites="$(my -e "SELECT COUNT(*) FROM wpm_blogs")" seconds="$(( $(date +%s) - t0 ))"
		start=$(( start + 30 ))
	done
	;;

S4)
	CPS=("${@:-1000 10000 100000 1000000}"); CPS=(${CPS[*]})
	RATE="${RATE:-5}"
	for n in "${CPS[@]}"; do
		"$B/seed.sh" users single "$n"
		"$B/mint.sh" --kind=logout --site=single --out=/pools/run-logout.txt --count="$(pool_for "$RATE")" --users=$(( n - 1 )) --start=2
		k6run "S4-$n" single -e SCENARIO=logout -e POOL=run-logout.txt -e RATE="$RATE"
		fact tag="S4-$n" usermeta_rows="$(my -e "SELECT COUNT(*) FROM wps_usermeta")" \
			explain="$(my -e "EXPLAIN FORMAT=TRADITIONAL SELECT user_id FROM wps_usermeta WHERE meta_key='_vip_saml_name_id_hash' AND meta_value='x'" | tr '\t\n' ' ,')"
	done
	;;

S5)
	RATE="${RATE:-20}"
	ensure_users single "$USERS"
	# 0.13.0 (PA-vip-sso-165): a bound sign-in with nothing to record takes no account lock. The seeded users are bound
	# but hold no IdP, certificate or index row, so their first sign-in would record them (and rightly lock); give them
	# the rows so every S5 sign-in is an ordinary one. P1 reseeds when it finds this (state-single.env bound_rows).
	"$B/seed.sh" complete single --users "$USERS" >/dev/null
	for mode in ${S5_MODES:-cache small-cache no-cache found-rows}; do
		case "$mode" in
			cache) "$B/set.sh" LOAD_OBJECT_CACHE=1 MEMCACHED_MB=256 LOAD_FOUND_ROWS=0 >/dev/null; "$B/dc" up -d --force-recreate memcached >/dev/null ;;
			small-cache) "$B/set.sh" LOAD_OBJECT_CACHE=1 MEMCACHED_MB="${EVICT_MB:-8}" LOAD_FOUND_ROWS=0 >/dev/null; "$B/dc" up -d --force-recreate memcached >/dev/null ;;
			no-cache) "$B/set.sh" LOAD_OBJECT_CACHE=0 LOAD_FOUND_ROWS=0 >/dev/null ;;
			# A connection that reports a duplicate insert as a found row (PA-vip-sso-040). INSERT IGNORE counts 0 or 1 whatever the flag says.
			found-rows) "$B/set.sh" LOAD_OBJECT_CACHE=1 MEMCACHED_MB=256 LOAD_FOUND_ROWS=1 >/dev/null; "$B/dc" up -d --force-recreate memcached >/dev/null ;;
		esac
		# Start from an empty table, then give the purge expired rows to remove: filler of its own kind
		# that expired an hour ago, so the claims of the run stay countable by kind.
		my -e "DELETE FROM $REPLAY_TABLE"
		"$B/seed.sh" store single --replay "${PURGE_ROWS:-100000}" --expired-share 1 --kind "$KIND_FILLER" >/dev/null
		lock0=$(lock_facts)
		release0=$(lock_release_statements)
		mint_login single "$(pool_for "$RATE")" "$USERS"
		# The purge runs halfway through the load, so its range delete overlaps live INSERT IGNOREs.
		force_purge_at $(( $(secs "$DURATION") / 2 )) "$mode" &
		purge_pid=$!
		k6run "S5-$mode" single -e SCENARIO=login -e POOL=run-single.txt -e RATE="$RATE"
		wait "$purge_pid" || true
		accepted_load=$(k6_accepted "S5-$mode")
		rows_load=$(my -e "SELECT COUNT(*) FROM $REPLAY_TABLE WHERE $REPLAY_CLAIMS")
		# Assertion IDs of the replay sample, to count their records directly.
		python3 -c 'import base64,re,sys; [print(re.search(r"<saml:Assertion[^>]* ID=\"([^\"]+)\"", base64.b64decode(l).decode()).group(1)) for l in open(sys.argv[1]) if l.strip()]' \
			<(head -50 "$HERE/.pools/run-single.txt") > "$HERE/.pools/replay-ids.txt"
		before=$("$B/wp" eval-file /seed/replay-survivors.php 2>/dev/null)
		# Memory pressure: on the small cache, push enough filler through
		# memcached that the LRU evicts whatever the run cached. The claims are
		# rows in the database, so none may be lost.
		[ "$mode" = small-cache ] && python3 "$B/mc-fill.py" "${FILL_MB:-64}"
		after=$("$B/wp" eval-file /seed/replay-survivors.php 2>/dev/null)
		fact tag="S5-$mode-records" replay_claims_before_fill="$before" replay_claims_after_fill="$after"
		# Old replays: re-post the first 50 messages of the run. All must be refused.
		head -50 "$HERE/.pools/run-single.txt" > "$HERE/.pools/replay-old.txt"
		NO_HEALTH_THIS=1 STEP_DURATION=10s k6run "S5-$mode-oldreplay" single -e SCENARIO=login -e POOL=replay-old.txt -e RATE=5 -e ITERATIONS=50
		# Concurrent duplicates: 100 fresh messages, each posted 8 times at once.
		mint_login single 100 "$USERS"
		cp "$HERE/.pools/run-single.txt" "$HERE/.pools/race.txt"
		NO_HEALTH_THIS=1 k6run "S5-$mode-race" single -e SCENARIO=race -e POOL=race.txt -e COPIES="${COPIES:-8}" -e RACES=100
		race_accepted=$(k6_metric "S5-$mode-race" sso_race_accepted)
		rows=$(my -e "SELECT COUNT(*) FROM $REPLAY_TABLE WHERE $REPLAY_CLAIMS")
		# One claim per accepted sign-in, and the health check's own sign-in is one more.
		health_signins=0; [ "${HEALTH:-1}" = "1" ] && health_signins=1
		expected=$(( accepted_load + health_signins + race_accepted ))
		expired_left=$(my -e "SELECT COUNT(*) FROM $REPLAY_TABLE WHERE expires_at < UNIX_TIMESTAMP()")
		lock1=$(lock_facts)
		# The bar: not one binding-lock release in the mode (the load, the health check, the old replays and the race).
		lock_releases=$(( $(lock_release_statements) - release0 ))
		fact tag="S5-$mode" lock_release_statements="$lock_releases" no_lock_statements="$([ "$lock_releases" = 0 ] && echo yes || echo NO)" replay_rows_after_load="$rows_load" replay_rows="$rows" accepted_signins="$accepted_load" race_accepted="$race_accepted" expected_rows="$expected" \
			rows_match="$([ "$rows" = "$expected" ] && echo yes || echo NO)" \
			expired_rows_left="$expired_left" purge_expired_emptied="$([ "$expired_left" = 0 ] && echo yes || echo NO)" purge_seconds="$(cat "$RUN/purge-$mode.txt" 2>/dev/null || echo na)" \
			$(lock_delta "$lock0" "$lock1") \
			mc_evictions="$(mc_stat evictions)" mc_items="$(mc_stat curr_items)" mc_limit_mb="$(( $(mc_stat limit_maxbytes) / 1048576 ))"
	done
	"$B/set.sh" LOAD_OBJECT_CACHE=1 MEMCACHED_MB=256 LOAD_FOUND_ROWS=0 >/dev/null; "$B/dc" up -d --force-recreate memcached >/dev/null
	;;

S7)
	CPS=("${@:-10 50 100}"); CPS=(${CPS[*]})
	ensure_users single "$USERS"
	SITE=single "$B/wp" eval-file /seed/cookies.php 500 101 > "$HERE/seed/out/cookies-single.json"
	for r in "${CPS[@]}"; do
		k6run "S7-$r-on" single -e SCENARIO=browse -e COOKIES=cookies-single.json -e RATE="$r"
	done
	"$B/wp" plugin deactivate vip-sso >/dev/null
	for r in "${CPS[@]}"; do
		NO_HEALTH_THIS=1 k6run "S7-$r-off" single -e SCENARIO=browse -e COOKIES=cookies-single.json -e RATE="$r"
	done
	"$B/wp" plugin activate vip-sso >/dev/null
	;;

S8)
	RATE="${RATE:-20}"
	ensure_users single "$USERS"
	mint_login single "$(pool_for "$RATE")" "$USERS"
	k6run "S8-$RATE" single -e SCENARIO=support -e POOL=run-single.txt -e RATE="$RATE"
	;;

S9)
	SOAK="${SOAK:-45m}"; RATE="${SOAK_RATE:-10}"
	ensure_users single "$USERS"
	SITE=single "$B/wp" eval-file /seed/cookies.php 500 101 > "$HERE/seed/out/cookies-single.json"
	mint_login single $(( RATE * $(secs "$SOAK") * 105 / 100 + 50 )) "$USERS" --validity=$(( $(secs "$SOAK") + 3600 ))
	# Health every 5 minutes instead of once.
	( for i in $(seq 1 $(( $(secs "$SOAK") / 300 ))); do sleep 300; "$B/health.py" single "S9-${i}x5m" "$RUN/health.jsonl" || true; done ) &
	HEALTH_LOOP=$!
	NO_HEALTH_THIS=1 STEP_DURATION="$SOAK" k6run "S9" single -e SCENARIO=soak -e POOL=run-single.txt -e RATE="$RATE" \
		-e COOKIES=cookies-single.json -e BROWSE_RATE="${BROWSE_RATE:-20}"
	kill "$HEALTH_LOOP" 2>/dev/null || true
	;;

S10)
	# Two principals, one binding (PA-vip-sso-127, V1-10). A "principal" is an IdP subject, a NameID.
	# Shape B: one NameID presented for several accounts. Shape A: several NameIDs presented for one account.
	# Every group is posted at once; the groups run one after another.
	n_groups="${S10_GROUPS:-100}"; n_copies="${S10_COPIES:-4}"
	for mode in ${S10_MODES:-single-cache single-nocache multi-cache multi-nocache single-foundrows}; do
		site="${mode%%-*}"; variant="${mode#*-}"; p=$(pfx "$site")
		case "$variant" in
			cache) "$B/set.sh" LOAD_OBJECT_CACHE=1 MEMCACHED_MB=256 LOAD_FOUND_ROWS=0 >/dev/null ;;
			nocache) "$B/set.sh" LOAD_OBJECT_CACHE=0 LOAD_FOUND_ROWS=0 >/dev/null ;;
			foundrows) "$B/set.sh" LOAD_OBJECT_CACHE=1 MEMCACHED_MB=256 LOAD_FOUND_ROWS=1 >/dev/null ;;
			*) echo "unknown S10 mode $mode (<single|multi>-<cache|nocache|foundrows>)" >&2; exit 2 ;;
		esac
		"$B/dc" up -d --force-recreate memcached >/dev/null
		for shape in ${S10_SHAPES:-B A}; do
			tag="S10-$mode-$shape"
			# PA-vip-sso-165: shapes C and D have bars of their own.
			case "$shape" in
				C) s10_shape_c; continue ;;
				D) s10_shape_d; continue ;;
			esac
			"$B/seed.sh" unbound "$site" "$shape" --groups "$n_groups" --copies "$n_copies" >/dev/null
			"$B/mint.sh" --kind=login --site="$site" --out="/pools/bind-$shape.txt" --pairs="/seed/out/pairs-$shape.tsv" --name-id-format=persistent
			lock0=$(lock_facts); log0=$(php_log_lines)
			NO_HEALTH_THIS=1 k6run "$tag" "$site" -e SCENARIO=bindrace -e POOL="bind-$shape.txt" -e GROUP="$n_copies" -e RACE_GROUPS="$n_groups" -e SHAPE="$shape"
			lock1=$(lock_facts)
			not_one=$(k6_metric "$tag" sso_bind_groups_not_one); doubles=$(k6_metric "$tag" sso_bind_double_accept)
			duplicate_lines=$(php_log_since "$log0" | grep '"event":"identity_refused"' | grep -c 'binding_duplicate' || true)
			ok=yes
			# The bar (PA-vip-sso-132, plan 7.4 shape A restated; PA-vip-sso-136 adds the account lock). Shape B: exactly one
			# response accepted per group, one bound account per group. Shape A: the property is that one NameID binds one
			# account, every bound account holds exactly its claim, and no account is left with an index, IdP or certificate
			# row it has no binding for (orphan_binding_rows). The account lock serializes the binding writes and cleanups
			# of one account, so none of these can break by an interleaving; how many of the four sign-ins were accepted
			# is reported in groups_not_exactly_one_accepted and double_binds, never a fail.
			expect_bound="$n_groups"
			if [ "$shape" = B ]; then
				[ "$not_one" = 0 ] || ok=NO
			else
				expect_bound=$(my -e "SELECT COUNT(DISTINCT user_id) FROM ${p}usermeta WHERE user_id >= $FIRST_UNBOUND_ID AND meta_key = '_vip_saml_name_id_hash'")
			fi
			# What the database holds for the race accounts: shape B one binding per group; shape A at most one per group.
			bound=$(my -e "SELECT COUNT(DISTINCT user_id) FROM ${p}usermeta WHERE user_id >= $FIRST_UNBOUND_ID AND meta_key = '_vip_saml_name_id_hash'")
			rebound=$(my -e "SELECT COUNT(*) FROM (SELECT user_id FROM ${p}usermeta WHERE user_id >= $FIRST_UNBOUND_ID AND meta_key = '_vip_saml_name_id_hash' GROUP BY user_id HAVING COUNT(*) > 1) t")
			nid_rows=$(my -e "SELECT COUNT(*) FROM ${p}usermeta WHERE user_id >= $FIRST_UNBOUND_ID AND meta_key LIKE '\\_vip\\_saml\\_nid\\_%'")
			nid_shared=$(my -e "SELECT COUNT(*) FROM (SELECT meta_key FROM ${p}usermeta WHERE user_id >= $FIRST_UNBOUND_ID AND meta_key LIKE '\\_vip\\_saml\\_nid\\_%' GROUP BY meta_key HAVING COUNT(*) > 1) t")
			# Index, IdP and certificate rows of an account that has no binding row (verify 0.11.0 r3 V3-02).
			orphans=$(my -e "SELECT COUNT(*) FROM ${p}usermeta m WHERE m.user_id >= $FIRST_UNBOUND_ID AND (m.meta_key LIKE '\\_vip\\_saml\\_nid\\_%' OR m.meta_key IN ('_vip_saml_name_id_idp', '_vip_saml_name_id_cert')) AND NOT EXISTS (SELECT 1 FROM ${p}usermeta b WHERE b.user_id = m.user_id AND b.meta_key = '_vip_saml_name_id_hash')")
			[ "$bound" = "$expect_bound" ] && [ "$rebound" = 0 ] && [ "$nid_rows" = "$expect_bound" ] && [ "$nid_shared" = 0 ] && [ "$orphans" = 0 ] || ok=NO
			[ "$shape" = B ] || [ "$bound" -le "$n_groups" ] || ok=NO
			claims=absent; claim_users_over_one=na; claims_matching=na
			if [ -n "$(my -e "SHOW TABLES LIKE '${p}vip_sso_name_id'")" ]; then
				claims=$(my -e "SELECT COUNT(*) FROM ${p}vip_sso_name_id WHERE user_id >= $FIRST_UNBOUND_ID")
				claim_users_over_one=$(my -e "SELECT COUNT(*) FROM (SELECT user_id FROM ${p}vip_sso_name_id WHERE user_id >= $FIRST_UNBOUND_ID GROUP BY user_id HAVING COUNT(*) > 1) t")
				# A claim is the right one when it is the claim key of the hash its owner is bound to (unscoped: sha256('nid::' + hash)).
				claims_matching=$(my -e "SELECT COUNT(*) FROM ${p}vip_sso_name_id n JOIN ${p}usermeta m ON m.user_id = n.user_id AND m.meta_key = '_vip_saml_name_id_hash' WHERE n.user_id >= $FIRST_UNBOUND_ID AND n.claim_key = UNHEX(SHA2(CONCAT('nid::', m.meta_value), 256))")
				[ "$claims" = "$expect_bound" ] && [ "$claim_users_over_one" = 0 ] && [ "$claims_matching" = "$expect_bound" ] || ok=NO
			fi
			facts=$(lock_delta "$lock0" "$lock1")
			[ "$(echo "$facts" | sed -n 's/.*deadlocks=\([0-9]*\).*/\1/p')" = 0 ] || ok=NO
			# Shape B: every loser is told binding_duplicate.
			[ "$shape" = B ] && { [ "$duplicate_lines" = $(( n_groups * (n_copies - 1) )) ] || ok=NO; }
			fact tag="$tag" shape="$shape" groups="$n_groups" per_group="$n_copies" groups_not_exactly_one_accepted="$not_one" double_binds="$doubles" \
				bound_accounts="$bound" accounts_with_two_bindings="$rebound" nid_index_rows="$nid_rows" nid_index_keys_on_two_accounts="$nid_shared" orphan_binding_rows="$orphans" \
				name_id_claims="$claims" accounts_with_two_claims="$claim_users_over_one" claims_matching_binding="$claims_matching" \
				binding_duplicate_refusals="$duplicate_lines" $facts verdict="$([ "$ok" = yes ] && echo PASS || echo FAIL)"
		done
	done
	"$B/set.sh" LOAD_OBJECT_CACHE=1 MEMCACHED_MB=256 LOAD_FOUND_ROWS=0 LOAD_STALL=0 >/dev/null; "$B/dc" up -d --force-recreate memcached >/dev/null
	;;

S11)
	# The ceiling flood (PA-vip-sso-175, 0.14.0 plan section 7). Past 6,000 row-writing starts a minute on an options table a
	# start must not get the 429 of 0.13.1: it binds with a signed cookie and writes nothing. 100 client keys (X-Load-Client,
	# stack/client-mu-plugins/load-client.php) keep every key under its own 120 a minute, so the ceiling is what bites.
	p=wps_; site=single; tag=S11-flood
	rate="${S11_RATE:-150}"; clients="${S11_CLIENTS:-100}"; seconds="${S11_SECONDS:-50}"; cap=6000
	[ $(( rate * seconds )) -gt $(( cap + 500 )) ] || { echo "S11: S11_RATE x S11_SECONDS must pass the ceiling (6,000) with room to spare" >&2; exit 2; }
	[ $(( rate * 60 / clients )) -lt 120 ] || { echo "S11: $rate/s over $clients keys is over each key's 120 a minute; raise S11_CLIENTS" >&2; exit 2; }
	"$B/set.sh" LOAD_OBJECT_CACHE=1 LOAD_REJECT_UNSOLICITED=1 LOAD_CLIENT_HEADER=1 LOAD_FOUND_ROWS=0 >/dev/null
	start_rows() { my -e "SELECT COUNT(*) FROM ${p}options WHERE option_name REGEXP '^_transient_(timeout_)?vip_sso_authn_'"; }
	# Start in the second second of a minute, so the run sits inside one counting window (the count is per 60 s window).
	align() { local s; s=$(date +%S); s=$(( 10#$s )); [ "$s" -le 2 ] || sleep $(( 61 - s )); }
	reset_starts() { my -e "DELETE FROM ${p}options WHERE option_name REGEXP '^_transient_(timeout_)?vip_sso_authn_'"; printf 'flush_all\r\nquit\r\n' | nc -w 2 127.0.0.1 11411 >/dev/null || true; }

	reset_starts; align
	lock0=$(lock_facts); log0=$(php_log_lines)
	NO_HEALTH_THIS=1 STEP_DURATION="${seconds}s" k6run "$tag" "$site" -e SCENARIO=flood -e RATE="$rate" -e CLIENTS="$clients"
	lock1=$(lock_facts)
	rows=$(start_rows)
	n302=$(k6_metric "$tag" sso_flood_302); n429=$(k6_metric "$tag" sso_flood_429); nother=$(k6_metric "$tag" sso_flood_other)
	nonce=$(k6_metric "$tag" sso_flood_nonce_cookie); token=$(k6_metric "$tag" sso_flood_token_cookie); nocookie=$(k6_metric "$tag" sso_flood_no_cookie)
	p95=$(python3 -c 'import json,sys; print(round(json.load(open(sys.argv[1]))["metrics"]["sso_flood_ms"]["values"]["p(95)"],1))' "$RUN/$tag.k6.json" 2>/dev/null || echo na)
	bound_lines=$(php_log_since "$log0" | grep '"event":"sign_in_start_cookie_bound"' | grep -c . || true)
	ceiling_429_lines=$(php_log_since "$log0" | grep '"event":"sign_in_start_capped"' | grep -c '"cap":"ceiling"' || true)
	ok=yes
	# No 429 for the ceiling and nothing unexpected; the ceiling was crossed; the rows are exactly the starts under it, four each.
	[ "$n429" = 0 ] && [ "$nother" = 0 ] && [ "$nocookie" = 0 ] || ok=NO
	[ "$token" -ge 1 ] && [ "$nonce" = "$cap" ] || ok=NO
	[ "$rows" = $(( nonce * 4 )) ] || ok=NO # zero option rows written past the ceiling
	[ "$(( nonce + token ))" = "$n302" ] || ok=NO
	[ "$ceiling_429_lines" = 0 ] && [ "$bound_lines" = 1 ] || ok=NO # one line an hour for the site
	[ "$(echo "$(lock_delta "$lock0" "$lock1")" | sed -n 's/.*deadlocks=\([0-9]*\).*/\1/p')" = 0 ] || ok=NO
	fact tag="$tag" rate="$rate" clients="$clients" seconds="$seconds" starts_302="$n302" starts_429="$n429" starts_other="$nother" row_starts_nonce="$nonce" token_starts="$token" starts_no_cookie="$nocookie" \
		option_rows="$rows" rows_past_the_ceiling="$(( rows - nonce * 4 ))" cookie_bound_lines="$bound_lines" ceiling_429_lines="$ceiling_429_lines" start_p95_ms="$p95" $(lock_delta "$lock0" "$lock1") verdict="$([ "$ok" = yes ] && echo PASS || echo FAIL)"

	# One client key over its 120 a minute still gets the 429 (the budget also caps request building and signing). The ceiling
	# is spent again first by a short run of the flood's own shape, so this is the client budget at the ceiling.
	tag=S11-client
	reset_starts; align
	NO_HEALTH_THIS=1 STEP_DURATION=45s k6run "$tag" "$site" -e SCENARIO=flood -e RATE=3 -e CLIENTS=1
	one302=$(k6_metric "$tag" sso_flood_302); one429=$(k6_metric "$tag" sso_flood_429)
	ok=yes
	[ "$one429" -ge 1 ] && [ "$one302" -le 120 ] || ok=NO
	fact tag="$tag" client_keys=1 starts_302="$one302" starts_429="$one429" budget=120 verdict="$([ "$ok" = yes ] && echo PASS || echo FAIL)"
	reset_starts
	"$B/set.sh" LOAD_REJECT_UNSOLICITED=0 LOAD_CLIENT_HEADER=0 >/dev/null
	;;

P1C | P1-C)
	# The census cell (PA-vip-sso-175, 0.14.0 plan section 7). Network mode, so the multisite install (wpm_).
	CPS=("${@:-50 25000}"); CPS=(${CPS[*]})
	users="${P1C_USERS:-1000000}"; sites="${P1C_SITES:-1000}"; site_caps="${P1C_SITE_CAPS:-10}"; direct="${P1C_DIRECT:-100}"
	creates="${P1C_CREATES:-10000}"; slack="${P1C_STATEMENT_SLACK:-5}"; max_examined="${P1C_MAX_EXAMINED:-20000}"
	p=wpm_; site=multi; base=http://127.0.0.1:8580; host=sso-multi.test
	"$B/set.sh" LOAD_OBJECT_CACHE=1 MEMCACHED_MB=256 LOAD_FOUND_ROWS=0 >/dev/null; "$B/dc" up -d --force-recreate memcached >/dev/null
	wpm() { SITE=multi "$B/wp" "$@"; }
	census_reset() { wpm eval 'foreach ( array( \WPVIP\SSO\Census\SNAPSHOT_OPTION, \WPVIP\SSO\Census\PROGRESS_OPTION, \WPVIP\SSO\Census\GENERATION_OPTION ) as $o ) { delete_site_option( $o ); } wp_clear_scheduled_hook( \WPVIP\SSO\Census\JOB_HOOK );' >/dev/null; }
	token() { wpm eval 'echo "TOKEN:" . get_site_option( \WPVIP\SSO\Census\GENERATION_OPTION, "" );' | sed -n 's/^TOKEN://p' | tail -1; }
	jobs() { wpm eval 'echo "JOBS:" . count( array_filter( _get_cron_array() ?: array(), function ( $at ) { return isset( $at[ \WPVIP\SSO\Census\JOB_HOOK ] ); } ) );' | sed -n 's/^JOBS://p' | tail -1; }
	snap() { wpm eval 'echo "SNAP:" . wp_json_encode( get_site_option( \WPVIP\SSO\Census\SNAPSHOT_OPTION, array() ) );' | sed -n 's/^SNAP://p' | tail -1; }
	snap_field() { python3 -c 'import json,sys; d=json.loads(sys.argv[1] or "{}"); d=d if isinstance(d,dict) else {}; v=d.get(sys.argv[2]); print("" if v is None else (str(v).lower() if isinstance(v,bool) else v))' "$1" "$2"; }
	# One run of the job, timed inside the process (the WP-CLI boot is not the job's).
	job_run() { wpm eval '$t = microtime( true ); \WPVIP\SSO\Census\run_job(); echo "RUN:" . round( microtime( true ) - $t, 2 );' | sed -n 's/^RUN://p' | tail -1; }
	median() { python3 -c 'import statistics,sys; print(round(statistics.median(float(x) for x in sys.argv[1:]), 3))' "$@"; }

	for admins in "${CPS[@]}"; do
		tag="P1C-$admins"
		state="$HERE/seed/out/state-$site.env"
		rec() { sed -n "s/^$1=//p" "$state" 2>/dev/null | tail -1; }
		"$B/seed.sh" sites "$(( sites < 200 ? sites : 200 ))" >/dev/null
		if [ "${P1C_RESEED:-0}" = 1 ] || [ "$(rec users)" != "$users" ] || [ "$(rec admins)" != "$admins" ] || [ "$(rec census_seed)" != 1 ]; then
			"$B/seed.sh" users "$site" "$users" --admins "$admins" --direct-grants "$direct" --site-caps "$site_caps" --sites "$sites" --unbound-admin-level
			"$B/seed.sh" store "$site" --replay "${P1_REPLAY:-200000}" --expired-share 0.5
		fi
		expect_file="$HERE/seed/out/expect-census-$p.env"
		exp() { sed -n "s/^$1=//p" "$expect_file" | tail -1; }
		cap_rows=$(my -e "SELECT COUNT(*) FROM ${p}usermeta WHERE meta_key REGEXP '^${p}([0-9]+_)?capabilities\$'")
		have_sites=$(my -e "SELECT COUNT(*) FROM ${p}blogs")

		# 1. The preflight cell at 200 sites (while the network is still that size), then grow to the full network.
		if [ "$have_sites" -le 200 ]; then
			# The bar is relative (SecUnit 0.14.0, verify r1 V1-03): within 30% of 0.13.1's warm p50 on this seed
			# (P1C_BASE_P50, measured by verify on a 0.13.1 worktree) and every run inside the 120 s CLI budget.
			python3 "$B/p1.py" "$site" "$admins" "$RUN" --query-budget "${P1_QUERY_BUDGET_MULTI:-28}" ${P1_SWITCH_BUDGET_MULTI:+--switch-budget "$P1_SWITCH_BUDGET_MULTI"} --baseline-p50 "${P1C_BASE_P50:-none}" --run-budget 120 || echo "P1-C preflight bars not met at $have_sites sites, $admins administrators (see summary.md)"
		else
			echo "P1-C: the network already has $have_sites sites; the 200-site preflight cell needs a reset stack, so it is skipped"
		fi
		"$B/seed.sh" sites "$sites" >/dev/null

		# 2. The census job, from nothing to a complete snapshot.
		census_reset
		runs=0; worst=0; complete=false; run_secs=""
		while [ "$runs" -lt "${P1C_MAX_RUNS:-60}" ]; do
			secs=$(job_run); runs=$(( runs + 1 )); run_secs="$run_secs $secs"
			worst=$(python3 -c 'import sys; print(max(float(sys.argv[1]), float(sys.argv[2])))' "$worst" "${secs:-0}")
			sn=$(snap); complete=$(snap_field "$sn" complete)
			[ "$complete" = true ] && break
			# A run that ends because the cap bites (more accounts than MAX_EXAMINED) is complete with more=true.
		done
		sn=$(snap)
		unbound=$(snap_field "$sn" unbound); more=$(snap_field "$sn" more); sites_examined=$(snap_field "$sn" sites_examined); sites_total=$(snap_field "$sn" sites_total)
		job_budget=$(python3 -c 'import sys; print(20 + float(sys.argv[1]))' "$slack")
		ok=yes
		[ "$complete" = true ] || ok=NO
		python3 -c 'import sys; sys.exit(0 if float(sys.argv[1]) <= float(sys.argv[2]) else 1)' "$worst" "$job_budget" || ok=NO
		ref_total="na"; main_admins=$(my -e "SELECT COUNT(*) FROM ${p}usermeta WHERE user_id BETWEEN 1001 AND $LAST_USER_ID AND meta_key = '${p}capabilities' AND meta_value LIKE '%\"administrator\";b:1;%'")
		direct_grants=$(my -e "SELECT COUNT(*) FROM ${p}usermeta WHERE user_id BETWEEN 1001 AND $LAST_USER_ID AND meta_key = '${p}capabilities' AND meta_value LIKE '%\"manage_options\";b:1;%' AND meta_value NOT LIKE '%\"administrator\";b:1;%'")
		if [ "$admins" -le "$max_examined" ]; then
			# The reference: administrator or manage_options in any capabilities row of the network, no binding row. Plain SQL,
			# independent of the plugin's own lists (the seed uses exactly these two).
			ref_sql="SELECT COUNT(DISTINCT m.user_id) FROM ${p}usermeta m WHERE m.meta_key REGEXP '^${p}([0-9]+_)?capabilities\$' AND (m.meta_value LIKE '%\"administrator\";b:1;%' OR m.meta_value LIKE '%\"manage_options\";b:1;%') AND NOT EXISTS (SELECT 1 FROM ${p}usermeta b WHERE b.user_id = m.user_id AND b.meta_key = '_vip_saml_name_id_hash')"
			ref_total=$(my -e "$ref_sql")
			ref_seeded=$(my -e "$ref_sql AND m.user_id BETWEEN 1001 AND $LAST_USER_ID")
			# The census equals the reference over the whole network (the harness administrator and any other account outside the seed are in both), and the seed's own accounts are all in it.
			[ "$unbound" = "$ref_total" ] && [ "$ref_seeded" = "$(exp unbound_admin_level)" ] || ok=NO
			[ "$main_admins" = "$(exp administrators)" ] && [ "$direct_grants" = "$(exp direct_grants)" ] || ok=NO # the main-site administrators and the direct grants are all in the count
			[ "$more" = false ] || ok=NO
		else
			[ "$more" = true ] || ok=NO # more accounts than the census examines: it says so
		fi
		fact tag="$tag-job" admins="$admins" users="$users" capability_rows="$cap_rows" sites="$have_sites" runs_to_complete="$runs" run_seconds="$(echo $run_secs | tr ' ' ,)" worst_run_s="$worst" run_bar_s="$job_budget" \
			complete="$complete" unbound="$unbound" reference_sql_count="$ref_total" reference_seeded_accounts="${ref_seeded:-na}" seeded_unbound="$(exp unbound_admin_level)" main_site_administrators="$main_admins" direct_grants="$direct_grants" more="$more" \
			sites_examined="$sites_examined" sites_total="$sites_total" verdict="$([ "$ok" = yes ] && echo PASS || echo FAIL)"

		# 3. Page loads: no census statement from any web request, and fast. Cookie of the harness super admin.
		cookie=$(wpm eval-file /seed/admin-cookie.php | tail -1)
		my -e "TRUNCATE performance_schema.events_statements_summary_by_digest"
		general=(); network=()
		for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
			general+=("$(curl -s -o /dev/null -w '%{time_total}' -H "Host: $host" -H "Cookie: $cookie" "$base/wp-admin/options-general.php")")
			network+=("$(curl -s -o /dev/null -w '%{time_total}' -H "Host: $host" -H "Cookie: $cookie" "$base/wp-admin/network/settings.php")")
		done
		general_p50=$(median "${general[@]:3}"); network_p50=$(median "${network[@]:3}") # the first three are warm-up
		holders=$(my -e "SELECT COALESCE(SUM(COUNT_STAR), 0) FROM performance_schema.events_statements_summary_by_digest WHERE DIGEST_TEXT LIKE '%FORCE INDEX%meta%key%'")
		ok=yes
		python3 -c 'import sys; sys.exit(0 if max(float(sys.argv[1]), float(sys.argv[2])) < 0.1 else 1)' "$general_p50" "$network_p50" || ok=NO
		[ "$holders" = 0 ] || ok=NO
		fact tag="$tag-pages" settings_general_p50_s="$general_p50" network_settings_p50_s="$network_p50" bar_s=0.1 role_holders_statements_from_web="$holders" verdict="$([ "$ok" = yes ] && echo PASS || echo FAIL)"

		# 4. The preflight cell at the full network: reported, no bar.
		python3 "$B/p1.py" "$site" "$admins" "$RUN" --report-only || true

		# 5. Invalidation. Promote one account that has no binding: one token write, one job, the old count with "Updating.", then right.
		if [ "$admins" -le "$max_examined" ]; then
			uid=$(my -e "SELECT user_id FROM ${p}usermeta WHERE meta_key = '${p}capabilities' AND meta_value = 'a:1:{s:10:\"subscriber\";b:1;}' AND user_id BETWEEN $(( 1001 + admins + direct + 5 )) AND $(( 1001 + admins + direct + 500 )) LIMIT 1")
			my -e "DELETE FROM ${p}usermeta WHERE user_id = $uid AND meta_key = '_vip_saml_name_id_hash'"
			census_reset; while [ "$(snap_field "$(snap)" complete)" != true ]; do job_run >/dev/null; done # a current snapshot with no job booked
			wpm eval 'wp_clear_scheduled_hook( \WPVIP\SSO\Census\JOB_HOOK );'
			before_unbound=$(snap_field "$(snap)" unbound); t0=$(token)
			wpm user set-role "$uid" administrator >/dev/null
			t1=$(token); j1=$(jobs)
			updating=$(curl -s -H "Host: $host" -H "Cookie: $cookie" "$base/wp-admin/network/settings.php" | grep -c 'Updating' || true)
			while [ "$(snap_field "$(snap)" generation)" != "$t1" ]; do job_run >/dev/null; done
			after_unbound=$(snap_field "$(snap)" unbound)
			ok=yes
			[ "$t0" != "$t1" ] && [ "$j1" = 1 ] && [ "$updating" -ge 1 ] && [ "$after_unbound" = $(( before_unbound + 1 )) ] || ok=NO
			fact tag="$tag-promote" user="$uid" token_changed="$([ "$t0" != "$t1" ] && echo yes || echo NO)" jobs_booked="$j1" updating_in_notice="$updating" unbound_before="$before_unbound" unbound_after="$after_unbound" verdict="$([ "$ok" = yes ] && echo PASS || echo FAIL)"
			# Subscriber creations rewrite nothing and book nothing.
			wpm eval 'wp_clear_scheduled_hook( \WPVIP\SSO\Census\JOB_HOOK );'
			t2=$(token)
			wpm eval "\$n = ${creates}; for ( \$i = 0; \$i < \$n; \$i++ ) { wp_insert_user( array( 'user_login' => 'p1c-new-' . \$i, 'user_email' => 'p1c-new-' . \$i . '@perf.test', 'user_pass' => wp_generate_password(), 'role' => 'subscriber' ) ); }" >/dev/null 2>&1 || true
			t3=$(token); j3=$(jobs)
			made=$(my -e "SELECT COUNT(*) FROM ${p}users WHERE user_login LIKE 'p1c-new-%'")
			ok=yes
			[ "$t2" = "$t3" ] && [ "$j3" = 0 ] && [ "$made" -gt 0 ] || ok=NO
			my -e "DELETE m FROM ${p}usermeta m JOIN ${p}users u ON u.ID = m.user_id WHERE u.user_login LIKE 'p1c-new-%'; DELETE FROM ${p}users WHERE user_login LIKE 'p1c-new-%'"
			fact tag="$tag-creates" requested="$creates" created="$made" token_writes="$([ "$t2" = "$t3" ] && echo 0 || echo ">0")" jobs_booked="$j3" verdict="$([ "$ok" = yes ] && echo PASS || echo FAIL)"
		fi
	done
	;;

P1)
	# `wp vip-sso preflight` on a large site (PLAN 0.11.0 section 7.3). Needs the object cache and nothing else running.
	CPS=("${@:-50 25000}"); CPS=(${CPS[*]})
	p1_users="${P1_USERS:-1000000}"
	"$B/set.sh" LOAD_OBJECT_CACHE=1 MEMCACHED_MB=256 LOAD_FOUND_ROWS=0 >/dev/null; "$B/dc" up -d --force-recreate memcached >/dev/null
	for admins in "${CPS[@]}"; do
		for site in ${P1_SITES:-single multi}; do
			p=$(pfx "$site")
			[ "$site" = multi ] && "$B/seed.sh" sites "${P1_MULTI_SITES:-100}"
			# Seed the cell unless the recorded seed state already is it (seed.sh writes seed/out/state-<site>.env).
			state="$HERE/seed/out/state-$site.env"
			rec() { sed -n "s/^$1=//p" "$state" 2>/dev/null | tail -1; }
			if [ "${P1_RESEED:-0}" = 1 ] || [ "$(rec users)" != "$p1_users" ] || [ "$(rec admins)" != "$admins" ] || [ "$(rec bound_rows)" = 1 ] || [ "$(rec census_seed)" = 1 ]; then
				"$B/seed.sh" users "$site" "$p1_users" --admins "$admins"
				"$B/seed.sh" store "$site" --replay "${P1_REPLAY:-200000}" --expired-share 0.5 --name-id
			fi
			if [ "$site" = multi ]; then budget="${P1_QUERY_BUDGET_MULTI:-28}"; switch_args=(${P1_SWITCH_BUDGET_MULTI:+--switch-budget "$P1_SWITCH_BUDGET_MULTI"}); else budget="${P1_QUERY_BUDGET_SINGLE:-25}"; switch_args=(); fi
			fact tag="P1-$site-$admins" users="$(my -e "SELECT COUNT(*) FROM ${p}users WHERE ID BETWEEN 1001 AND $LAST_USER_ID")" administrators="$admins" \
				replay_rows="$(my -e "SELECT COUNT(*) FROM ${p}vip_sso_replay")" name_id_claims="$(my -e "SELECT COUNT(*) FROM ${p}vip_sso_name_id")" \
				sites="$([ "$site" = multi ] && my -e "SELECT COUNT(*) FROM wpm_blogs" || echo 1)" query_budget="$budget"
			python3 "$B/p1.py" "$site" "$admins" "$RUN" --query-budget "$budget" ${switch_args[@]+"${switch_args[@]}"} || echo "P1 bars not met: $site, $admins administrators (see summary.md)"
		done
	done
	;;

*)
	sed -n '2,/^# Output:/{/^# Output:/!p;}' "$0"; exit 2 ;;
esac
