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
#   bin/run.sh S6 [checkpoints...]    Dashboard org size (default 50 500 5000)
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
		fact tag="S5-$mode" replay_rows_after_load="$rows_load" replay_rows="$rows" accepted_signins="$accepted_load" race_accepted="$race_accepted" expected_rows="$expected" \
			rows_match="$([ "$rows" = "$expected" ] && echo yes || echo NO)" \
			expired_rows_left="$expired_left" purge_expired_emptied="$([ "$expired_left" = 0 ] && echo yes || echo NO)" purge_seconds="$(cat "$RUN/purge-$mode.txt" 2>/dev/null || echo na)" \
			$(lock_delta "$lock0" "$lock1") \
			mc_evictions="$(mc_stat evictions)" mc_items="$(mc_stat curr_items)" mc_limit_mb="$(( $(mc_stat limit_maxbytes) / 1048576 ))"
	done
	"$B/set.sh" LOAD_OBJECT_CACHE=1 MEMCACHED_MB=256 LOAD_FOUND_ROWS=0 >/dev/null; "$B/dc" up -d --force-recreate memcached >/dev/null
	;;

S6)
	CPS=("${@:-50 500 5000}"); CPS=(${CPS[*]})
	ensure_users single "$USERS"
	for n in "${CPS[@]}"; do
		"$B/set.sh" LOAD_ROLE_SOURCE=dashboard LOAD_DASHBOARD_USERS="$n" >/dev/null
		t0=$(python3 -c 'import time; print(time.time())')
		sync_out=$("$B/wp" vip-sso sync 2>&1 | tail -1)
		sync_s=$(python3 -c "import time; print(round(time.time() - $t0, 2))")
		bytes=$(my -e "SELECT LENGTH(option_value) FROM wps_options WHERE option_name='vip_simple_saml_dashboard_snapshot'")
		# Prime in one process, read the cache in another: a miss means memcached refused the item.
		"$B/wp" eval 'get_option( "vip_simple_saml_dashboard_snapshot" );' >/dev/null
		cached=$("$B/wp" eval 'echo false === wp_cache_get( "vip_simple_saml_dashboard_snapshot", "options" ) ? "miss" : "hit";')
		fact tag="S6-$n" sync_seconds="$sync_s" snapshot_bytes="$bytes" cache="$cached" sync="$sync_out"
		mint_login single "$(pool_for 10)" "$n"
		k6run "S6-$n" single -e SCENARIO=login -e POOL=run-single.txt -e RATE=10
	done
	"$B/set.sh" LOAD_ROLE_SOURCE=idp >/dev/null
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
	"$B/set.sh" LOAD_OBJECT_CACHE=1 MEMCACHED_MB=256 LOAD_FOUND_ROWS=0 >/dev/null; "$B/dc" up -d --force-recreate memcached >/dev/null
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
			if [ "${P1_RESEED:-0}" = 1 ] || [ "$(rec users)" != "$p1_users" ] || [ "$(rec admins)" != "$admins" ]; then
				"$B/seed.sh" users "$site" "$p1_users" --admins "$admins"
				"$B/seed.sh" store "$site" --replay "${P1_REPLAY:-200000}" --expired-share 0.5 --name-id
			fi
			if [ "$site" = multi ]; then budget="${P1_QUERY_BUDGET_MULTI:-27}"; switch_args=(${P1_SWITCH_BUDGET_MULTI:+--switch-budget "$P1_SWITCH_BUDGET_MULTI"}); else budget="${P1_QUERY_BUDGET_SINGLE:-25}"; switch_args=(); fi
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
