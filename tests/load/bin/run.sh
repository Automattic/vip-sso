#!/usr/bin/env bash
# Run one plan scenario across its checkpoints, with evidence capture and a
# correctness health check halfway through every checkpoint.
#
#   bin/run.sh S1 [checkpoints...]    sign-in storm, sign-ins/s     (default 1 5 10 20 50)
#   bin/run.sh S2 [checkpoints...]    S1 with SP certs + encrypted assertions
#   bin/run.sh S3 [checkpoints...]    multisite network roles, sites (default 1 100 1000 5000)
#   bin/run.sh S4 [checkpoints...]    SOAP back-channel logout, users (default 1000 10000 100000 1000000)
#   bin/run.sh S5                     replay store: growth, eviction, concurrent duplicates
#   bin/run.sh S6 [checkpoints...]    Dashboard org size (default 50 500 5000)
#   bin/run.sh S7 [checkpoints...]    signed-in browsing, req/s, plugin on vs off (default 10 50 100)
#   bin/run.sh S8                     VIP Support access alongside an S1 storm
#   bin/run.sh S9                     soak (SOAK=45m, SOAK_RATE, BROWSE_RATE)
#
# Tunables (env): DURATION (per checkpoint, default 60s), USERS (seeded users
# for S1/S2/S5/S7/S8, default 10000), HEALTH=0 to skip the health check.
#
# Output: results/<timestamp>-<scenario>/
#   <tag>.k6.json      k6 summary per checkpoint
#   probe.jsonl        server-side probe lines for the whole run (tagged)
#   health.jsonl       health check results per checkpoint
#   checkpoints.jsonl  per-checkpoint facts (DB rows, memcached, sync times)
#   containers.csv fpm.csv memcached.csv mysql.csv   saturation samples (5s)
#   mysql-slow.log  digests.tsv  php.log  summary.md (bin/analyze.py)
set -euo pipefail
HERE="$(cd "$(dirname "$0")/.." && pwd)"
B="$HERE/bin"
S="${1:?scenario (S1..S9)}"; shift || true
RUN="$HERE/results/$(date +%Y%m%d-%H%M%S)-$S"
mkdir -p "$RUN"
DURATION="${DURATION:-60s}"
USERS="${USERS:-10000}"
# The replay store's option rows (src/security.php REPLAY_PREFIX): the claim
# row `_transient_vip_sso_seen_<md5>` and its expiry row `_transient_timeout_...`.
# LEGACY_REPLAY_PREFIX rows (`_site_transient_vip_saml_seen_`) are only read, never written.
REPLAY_CLAIMS="option_name LIKE '\\_transient\\_vip\\_sso\\_seen\\_%'"
REPLAY_ROWS="$REPLAY_CLAIMS OR option_name LIKE '\\_transient\\_timeout\\_vip\\_sso\\_seen\\_%' OR option_name LIKE '\\_site\\_transient%vip\\_saml\\_seen%'"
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
	local p=wps_; [ "$1" = multi ] && p=wpm_
	local have; have=$(my -e "SELECT COUNT(*) FROM ${p}users WHERE ID >= 1001")
	[ "$have" = "$2" ] || "$B/seed.sh" users "$1" "$2"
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
		fact tag="$S-$r" transients="$(my -e "SELECT COUNT(*) FROM wps_options WHERE $REPLAY_CLAIMS")"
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
	for mode in cache small-cache no-cache; do
		case "$mode" in
			cache) "$B/set.sh" LOAD_OBJECT_CACHE=1 MEMCACHED_MB=256 >/dev/null; "$B/dc" up -d --force-recreate memcached >/dev/null ;;
			small-cache) "$B/set.sh" LOAD_OBJECT_CACHE=1 MEMCACHED_MB="${EVICT_MB:-8}" >/dev/null; "$B/dc" up -d --force-recreate memcached >/dev/null ;;
			no-cache) "$B/set.sh" LOAD_OBJECT_CACHE=0 >/dev/null ;;
		esac
		my -e "DELETE FROM wps_options WHERE $REPLAY_ROWS"
		mint_login single "$(pool_for "$RATE")" "$USERS"
		k6run "S5-$mode" single -e SCENARIO=login -e POOL=run-single.txt -e RATE="$RATE"
		# Assertion IDs of the replay sample, to count their records directly.
		python3 -c 'import base64,re,sys; [print(re.search(r"<saml:Assertion[^>]* ID=\"([^\"]+)\"", base64.b64decode(l).decode()).group(1)) for l in open(sys.argv[1]) if l.strip()]' \
			<(head -50 "$HERE/.pools/run-single.txt") > "$HERE/.pools/replay-ids.txt"
		before=$("$B/wp" eval-file /seed/replay-survivors.php 2>/dev/null)
		# Memory pressure: on the small cache, push enough filler through
		# memcached that the LRU evicts the run's replay records.
		[ "$mode" = small-cache ] && python3 "$B/mc-fill.py" "${FILL_MB:-64}"
		after=$("$B/wp" eval-file /seed/replay-survivors.php 2>/dev/null)
		fact tag="S5-$mode-records" replay_records_before_fill="$before" replay_records_after_fill="$after"
		# Old replays: re-post the first 50 messages of the run. All must be refused.
		head -50 "$HERE/.pools/run-single.txt" > "$HERE/.pools/replay-old.txt"
		NO_HEALTH_THIS=1 STEP_DURATION=10s k6run "S5-$mode-oldreplay" single -e SCENARIO=login -e POOL=replay-old.txt -e RATE=5 -e ITERATIONS=50
		# Concurrent duplicates: 100 fresh messages, each posted 8 times at once.
		mint_login single 100 "$USERS"
		cp "$HERE/.pools/run-single.txt" "$HERE/.pools/race.txt"
		NO_HEALTH_THIS=1 k6run "S5-$mode-race" single -e SCENARIO=race -e POOL=race.txt -e COPIES="${COPIES:-8}" -e RACES=100
		fact tag="S5-$mode" transient_rows="$(my -e "SELECT COUNT(*) FROM wps_options WHERE $REPLAY_CLAIMS")" \
			mc_evictions="$(mc_stat evictions)" mc_items="$(mc_stat curr_items)" mc_limit_mb="$(( $(mc_stat limit_maxbytes) / 1048576 ))"
	done
	"$B/set.sh" LOAD_OBJECT_CACHE=1 MEMCACHED_MB=256 >/dev/null; "$B/dc" up -d --force-recreate memcached >/dev/null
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

*)
	sed -n '2,24p' "$0"; exit 2 ;;
esac
