#!/usr/bin/env python3
"""
P1: how long `wp vip-sso preflight` takes on a large site, and what it asks
the database. One call measures one (site, administrator count) cell of the
seeded stack; bin/run.sh P1 seeds each cell and calls this for it.

  bin/p1.py <single|multi> <admins> <run-dir> [--cold 3] [--warm 5]
            [--query-budget N] [--switch-budget N] [--max-examined 20000]

Per cell: --cold runs with memcached flushed before each, then --warm runs.
Every run is `wp --exec=<seed/preflight-metrics.php> vip-sso preflight
--format=json`: outer wall seconds (docker exec and WordPress boot included),
the command's own seconds, query count, switch_to_blog events, the slowest
query, and the text of every query that names the user tables or the plugin's
two store tables. Then EXPLAIN of each distinct SELECT among those.

Appends to <run-dir>/p1.jsonl (one row per run, then one "verdict" row) and
writes <run-dir>/p1-explain-<site>-<admins>.txt. bin/analyze.py prints them.

Bars (PLAN 0.11.0 section 7.3 and Decision 4):
  admins <= max-examined (the realistic cell):
    p50 of the warm runs under 2 s; every run under 5 s; warm query count at
    or under --query-budget and the same on every warm run; warm switch count
    equal to --switch-budget when given, else the same on every warm run;
    no type=ALL on usermeta or either store table; status() resolved from
    the index.
  admins > max-examined: report only, plus every run under 5 s and
    identity_binding reporting truncation.
  --baseline-p50 S (P1-C's 200-site cell, SecUnit 0.14.0 on verify r1 V1-03):
    the 2 s and 5 s bars do not apply, since 0.13.1 itself takes about 7.8 s
    on the P1-C seed. Instead: warm p50 at most BASELINE_FACTOR (1.3) times S,
    0.13.1's warm p50 on the same seed and stack, and every run, cold ones
    included, under --run-budget (120, the CLI's census budget). The other
    realistic-cell bars (queries, switches, EXPLAIN, truncation) still apply.
"""
import argparse
import json
import os
import socket
import statistics
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))

ap = argparse.ArgumentParser()
ap.add_argument("site", choices=["single", "multi"])
ap.add_argument("admins", type=int)
ap.add_argument("run_dir")
ap.add_argument("--cold", type=int, default=3)
ap.add_argument("--warm", type=int, default=5)
ap.add_argument("--query-budget", type=int, default=None)
ap.add_argument("--switch-budget", type=int, default=None)
ap.add_argument("--max-examined", type=int, default=20000)
ap.add_argument("--baseline-p50", default=None, help="0.13.1's warm p50 in seconds on the same seed (P1-C 200-site cell); 'none' when it was not measured")
ap.add_argument("--run-budget", type=float, default=120.0, help="with --baseline-p50: every run under this many seconds (Census\\CENSUS_CLI_SECONDS)")
ap.add_argument("--report-only", action="store_true", help="measure and report, judge nothing (P1-C: the 1,000-site cell has no bar)")
a = ap.parse_args()

PREFIX = "wpm_" if a.site == "multi" else "wps_"
EXEC = "--exec=require '/seed/preflight-metrics.php';"
BIG = (PREFIX + "usermeta", PREFIX + "vip_sso_replay", PREFIX + "vip_sso_name_id")
realistic = a.admins <= a.max_examined
BASELINE_FACTOR = 1.3
relative = a.baseline_p50 is not None


def flush_cache():
    try:
        with socket.create_connection(("127.0.0.1", 11411), timeout=2) as s:
            s.sendall(b"flush_all\r\nquit\r\n")
            s.recv(64)
    except OSError:
        pass


def one(kind, n):
    if kind == "cold":
        flush_cache()
    t0 = time.time()
    env = dict(os.environ, SITE=a.site)
    p = subprocess.run([os.path.join(HERE, "wp"), EXEC, "vip-sso", "preflight", "--format=json"],
                       capture_output=True, text=True, env=env)
    wall = time.time() - t0
    metrics = {}
    for line in (p.stderr + "\n" + p.stdout).splitlines():
        if line.startswith("P1_METRICS "):
            metrics = json.loads(line[len("P1_METRICS "):])
    report = {}
    for line in p.stdout.splitlines():
        if line.startswith("{"):
            try:
                report = json.loads(line)
            except ValueError:
                pass
    checks = {c.get("id"): c for c in report.get("checks", [])}
    binding = checks.get("identity_binding", {})
    store = checks.get("replay_store", {})
    return {
        "row": "run", "site": a.site, "admins": a.admins, "kind": kind, "n": n,
        "wall_s": round(wall, 2), "seconds": metrics.get("seconds"), "queries": metrics.get("queries"),
        "switch": metrics.get("switch"), "off": metrics.get("off"), "exit": p.returncode,
        "ready": report.get("ready"), "replay_store": store.get("status"),
        "identity_binding": binding.get("status"), "truncated": (binding.get("detail") or {}).get("truncated"),
        "total_admin_level": (binding.get("detail") or {}).get("total_admin_level"),
        "slowest_ms": (metrics.get("slowest") or {}).get("ms"), "slowest_sql": (metrics.get("slowest") or {}).get("sql"),
        "user_queries": metrics.get("user_queries", []), "store_queries": metrics.get("store_queries", []),
        "metrics_seen": bool(metrics),
    }


def explain(sql):
    """EXPLAIN one captured SELECT; rows as dicts, or None when it cannot be explained."""
    text = sql.strip().rstrip(";")
    if not text.upper().startswith(("SELECT", "(SELECT")):
        return None
    p = subprocess.run([os.path.join(HERE, "mysql"), "--batch"], input="EXPLAIN FORMAT=TRADITIONAL " + text + ";",
                       capture_output=True, text=True)
    lines = [l for l in p.stdout.splitlines() if l.strip()]
    if p.returncode != 0 or len(lines) < 2:
        return None
    head = lines[0].split("\t")
    return [dict(zip(head, l.split("\t"))) for l in lines[1:]]


os.makedirs(a.run_dir, exist_ok=True)
runs = []
for kind, count in (("cold", a.cold), ("warm", a.warm)):
    for n in range(1, count + 1):
        r = one(kind, n)
        runs.append(r)
        print(f"P1 {a.site} admins={a.admins} {kind} {n}: {r['wall_s']}s wall, {r['seconds']}s command, {r['queries']} queries, {r['switch']} switches, exit {r['exit']}", flush=True)

with open(os.path.join(a.run_dir, "p1.jsonl"), "a") as f:
    for r in runs:
        f.write(json.dumps({k: v for k, v in r.items() if k not in ("user_queries", "store_queries")}) + "\n")

# EXPLAIN every distinct SELECT of the last warm run that names a user or store table.
last = runs[-1]
seen = []
for sql in last["user_queries"] + last["store_queries"]:
    if sql not in seen:
        seen.append(sql)
scans = []
status_ok = None
status_seen = False
out = []
for sql in seen:
    rows = explain(sql)
    out.append("-- " + sql.replace("\n", " ")[:600])
    if rows is None:
        out.append("   (not explained)")
        continue
    for row in rows:
        out.append("   " + "  ".join(f"{k}={row.get(k)}" for k in ("select_type", "table", "type", "key", "rows", "Extra")))
        if row.get("type") == "ALL" and row.get("table") in BIG:
            scans.append({"table": row.get("table"), "sql": sql[:200]})
    if "MIN(" in sql.upper() and (PREFIX + "vip_sso_replay") in sql:
        status_seen = True
        ok = any("optimized away" in (r.get("Extra") or "") or (r.get("table") == PREFIX + "vip_sso_replay" and (r.get("key") or "") not in ("", "NULL")) for r in rows)
        status_ok = ok if status_ok is None else (status_ok and ok)
with open(os.path.join(a.run_dir, f"p1-explain-{a.site}-{a.admins}.txt"), "w") as f:
    f.write("\n".join(out) + "\n")

warm = [r for r in runs if r["kind"] == "warm"]
walls = [r["wall_s"] for r in runs]
p50 = statistics.median([r["wall_s"] for r in warm]) if warm else None
queries = sorted({r["queries"] for r in warm})
switches = sorted({r["switch"] for r in warm})
verdict = {
    "row": "verdict", "site": a.site, "admins": a.admins, "realistic": realistic,
    "runs": len(runs), "warm_p50_s": p50, "max_s": max(walls) if walls else None,
    "queries_warm": queries, "switch_warm": switches,
    "all_scans": scans, "status_seen": status_seen, "status_from_index": status_ok,
    "truncated": sorted({str(r["truncated"]) for r in runs}),
    "metrics_missing": [r["kind"] + str(r["n"]) for r in runs if not r["metrics_seen"]],
}
problems = []
if a.report_only:
    # PA-vip-sso-175 (P1-C): the 1,000-site preflight is reported, not judged.
    verdict["report_only"] = True
    if verdict["metrics_missing"]:
        problems.append("the metrics hook did not report on " + ", ".join(verdict["metrics_missing"]))
    verdict["problems"] = problems
    verdict["pass"] = not problems
    with open(os.path.join(a.run_dir, "p1.jsonl"), "a") as f:
        f.write(json.dumps(verdict) + "\n")
    print(f"P1 REPORT ({a.site}, {a.admins} administrators): warm p50 {p50} s, max {verdict['max_s']} s, queries {queries}, switches {switches}")
    sys.exit(0 if not problems else 1)
if verdict["metrics_missing"]:
    problems.append("the metrics hook did not report on " + ", ".join(verdict["metrics_missing"]))
baseline = None
if relative:
    try:
        baseline = float(a.baseline_p50)
    except ValueError:
        problems.append("no 0.13.1 baseline for the relative bar (set P1C_BASE_P50 to 0.13.1's warm p50 on this seed)")
    verdict["baseline_p50_s"] = baseline
    verdict["p50_bar_s"] = round(baseline * BASELINE_FACTOR, 3) if baseline else None
    if verdict["max_s"] is None or verdict["max_s"] >= a.run_budget:
        problems.append(f"a run took {verdict['max_s']} s (bar: every run under the {a.run_budget} s CLI budget)")
elif verdict["max_s"] is None or verdict["max_s"] >= 5:
    problems.append(f"a run took {verdict['max_s']} s (bar: every run under 5 s)")
if realistic:
    if relative:
        if baseline and (p50 is None or p50 > baseline * BASELINE_FACTOR):
            problems.append(f"warm p50 {p50} s (bar: within 30% of 0.13.1's {baseline} s, at most {round(baseline * BASELINE_FACTOR, 3)} s)")
    elif p50 is None or p50 >= 2:
        problems.append(f"warm p50 {p50} s (bar: under 2 s)")
    if len(queries) != 1:
        problems.append(f"warm query count is not constant: {queries}")
    elif a.query_budget is not None and queries[0] > a.query_budget:
        problems.append(f"{queries[0]} queries, over the budget of {a.query_budget}")
    if len(switches) != 1:
        problems.append(f"warm switch count is not constant: {switches}")
    elif a.switch_budget is not None and switches[0] != a.switch_budget:
        problems.append(f"{switches[0]} switches, budget {a.switch_budget}")
    if scans:
        problems.append("type=ALL on " + ", ".join(sorted({s['table'] for s in scans})))
    if not status_seen:
        problems.append("the status() query was not captured (no MIN(expires_at) on the replay table)")
    elif not status_ok:
        problems.append("status() is not resolved from the index")
    if verdict["truncated"] != ["False"]:
        problems.append(f"identity_binding truncated={verdict['truncated']} with {a.admins} administrators (bar: not truncated)")
else:
    if verdict["truncated"] != ["True"]:
        problems.append(f"identity_binding truncated={verdict['truncated']} with {a.admins} administrators (bar: reports truncation)")
verdict["problems"] = problems
verdict["pass"] = not problems
with open(os.path.join(a.run_dir, "p1.jsonl"), "a") as f:
    f.write(json.dumps(verdict) + "\n")
print(("P1 PASS" if not problems else "P1 FAIL: " + "; ".join(problems)) + f"  ({a.site}, {a.admins} administrators)")
sys.exit(0 if not problems else 1)
