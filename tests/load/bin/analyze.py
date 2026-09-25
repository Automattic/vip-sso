#!/usr/bin/env python3
"""
Summarize one bin/run.sh result directory as Markdown (stdout).

For every checkpoint (k6 summary file <tag>.k6.json):
  - client latency (p50/p95/p99 of the scenario's own trend), throughput,
    failed checks
  - server-side medians and p95 from the probe lines with the same tag:
    PHP wall ms, SQL queries, peak memory, and the hypothesis counters
    (switch_blog, role_writes, saml_config_builds, transient_sets,
    usermeta_scans)
  - the health check result (x/y, and which checks failed)
  - per-checkpoint facts from checkpoints.jsonl
Then a curve line per scenario: how p95 changes from the first checkpoint to
the last against how the checkpoint value changes, marked LINEAR (p95 grows
no faster than the axis) or THRESHOLD (p95 grows faster, or errors appear),
with the checkpoint where it bends. The cause is for the report to name;
this only says where to look.

  bin/analyze.py results/<run>
"""
import glob
import json
import os
import re
import statistics
import sys

RUN = sys.argv[1]
TRENDS = ["sso_signin_ms", "sso_logout_ms", "sso_browse_ms", "sso_support_login_ms", "http_req_duration"]
COUNTERS = ["switch_blog", "role_writes", "saml_config_builds", "transient_sets", "usermeta_scans"]


def pct(values, p):
    if not values:
        return None
    s = sorted(values)
    return s[min(len(s) - 1, int(round(p / 100 * (len(s) - 1))))]


def fmt(v, digits=0):
    if v is None:
        return "-"
    return f"{v:,.{digits}f}"


probe = {}
path = os.path.join(RUN, "probe.jsonl")
if os.path.exists(path):
    for line in open(path):
        try:
            row = json.loads(line)
        except ValueError:
            continue
        tag = row.get("tag", "")
        if tag.endswith(":health"):
            continue
        probe.setdefault(tag, []).append(row)

health = {}
path = os.path.join(RUN, "health.jsonl")
if os.path.exists(path):
    for line in open(path):
        h = json.loads(line)
        health[h["tag"]] = h

facts = {}
path = os.path.join(RUN, "checkpoints.jsonl")
if os.path.exists(path):
    for line in open(path):
        f = json.loads(line)
        facts[f.pop("tag")] = f


def ordering(tag):
    nums = [int(n) for n in re.findall(r"\d+", tag.split("-", 1)[-1])]
    return (tag.split("-")[0], nums[0] if nums else 0, tag)


rows = []
for f in sorted(glob.glob(os.path.join(RUN, "*.k6.json")), key=lambda p: ordering(os.path.basename(p)[:-8])):
    tag = os.path.basename(f)[:-8]
    d = json.load(open(f))
    m = d.get("metrics", {})
    trend = next((t for t in TRENDS if t in m and m[t].get("values", {}).get("count")), "http_req_duration")
    tv = m.get(trend, {}).get("values", {})
    checks = m.get("checks", {}).get("values", {})
    reqs = m.get("http_reqs", {}).get("values", {})
    pr = probe.get(tag, [])
    srv = {k: statistics.median([r.get(k, 0) for r in pr]) if pr else None for k in ["ms", "queries", "mem_kb", *COUNTERS]}
    srv_p95 = pct([r.get("ms", 0) for r in pr], 95)
    status = {}
    for r in pr:
        status[r.get("status")] = status.get(r.get("status"), 0) + 1
    rows.append({
        "tag": tag, "trend": trend,
        "p50": tv.get("med"), "p95": tv.get("p(95)"), "p99": tv.get("p(99)"), "n": tv.get("count"),
        "rps": reqs.get("rate"), "check_fail": checks.get("fails", 0), "check_pass": checks.get("passes", 0),
        "srv": srv, "srv_p95": srv_p95, "status": status,
        "race_double": m.get("sso_race_double_accept", {}).get("values", {}).get("count", 0),
        "race_accepted": m.get("sso_race_accepted", {}).get("values", {}).get("count"),
        "health": health.get(tag), "facts": facts.get(tag) or facts.get(tag.rsplit("-", 1)[0]),
    })

print(f"# {os.path.basename(RUN)}\n")
for name in ("commit.txt", "toggles.env"):
    p = os.path.join(RUN, name)
    if os.path.exists(p):
        print(f"- {name}: `{open(p).read().strip().replace(chr(10), ' ')}`")
print()

print("| Checkpoint | n | req/s | p50 ms | p95 ms | p99 ms | failed checks | PHP ms (med / p95) | SQL | mem MB | switch_blog | role writes | config builds | transients | usermeta scans | health |")
print("|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|")
for r in rows:
    s = r["srv"]
    h = r["health"]
    hs = "-" if not h else f"{h['passed']}/{h['total']}" + ("" if h["passed"] == h["total"] else " FAIL: " + ",".join(k for k, v in h["checks"].items() if not v))
    print(f"| {r['tag']} | {fmt(r['n'])} | {fmt(r['rps'], 1)} | {fmt(r['p50'])} | {fmt(r['p95'])} | {fmt(r['p99'])} | "
          f"{r['check_fail']} | {fmt(s['ms'])} / {fmt(r['srv_p95'])} | {fmt(s['queries'])} | {fmt((s['mem_kb'] or 0) / 1024, 1) if s['mem_kb'] else '-'} | "
          f"{fmt(s['switch_blog'])} | {fmt(s['role_writes'])} | {fmt(s['saml_config_builds'])} | {fmt(s['transient_sets'])} | {fmt(s['usermeta_scans'])} | {hs} |")

replays = [r for r in rows if "oldreplay" in r["tag"]]
if replays:
    print("\n## Old replays (every one must be refused)\n")
    for r in replays:
        accepted = r["check_pass"] // 2  # two checks per sign-in; both pass only when accepted
        print(f"- {r['tag']}: {accepted} of {r['n']} accepted" + ("  **REPLAY ACCEPTED**" if accepted else ""))

races = [r for r in rows if r["race_accepted"] is not None]
if races:
    print("\n## Concurrent duplicates\n")
    for r in races:
        print(f"- {r['tag']}: {r['race_double']} of the responses were accepted more than once "
              f"({r['race_accepted']} acceptances in total)" + ("  **REPLAY ACCEPTED**" if r["race_double"] else ""))

if facts:
    print("\n## Checkpoint facts\n")
    for tag, f in facts.items():
        print(f"- {tag}: " + ", ".join(f"{k}={v}" for k, v in f.items()))

print("\n## Curves\n")
groups = {}
for r in rows:
    if r["race_accepted"] is not None or "oldreplay" in r["tag"]:
        continue
    key = re.sub(r"-\d+(?=-|$)", "-N", r["tag"], count=1)
    groups.setdefault(key, []).append(r)
for key, rs in groups.items():
    pts = []
    for r in rs:
        nums = re.findall(r"\d+", r["tag"].split("-", 1)[-1])
        if nums and r["p95"] is not None:
            pts.append((int(nums[0]), r["p95"], r["check_fail"], r["health"]))
    if len(pts) < 2:
        continue
    pts.sort()
    bend = None
    for (x0, y0, _, _), (x1, y1, f1, h1) in zip(pts, pts[1:]):
        grew_faster = y0 > 0 and x0 > 0 and (y1 / y0) > max(2.0, (x1 / x0))
        broke = f1 > 0 or (h1 and h1["passed"] < h1["total"])
        if grew_faster or broke:
            bend = x1
            break
    shape = f"THRESHOLD at {bend:,}" if bend else "LINEAR (or flat)"
    series = ", ".join(f"{x:,}: {y:,.0f} ms" for x, y, _, _ in pts)
    print(f"- **{key}**: {shape}. p95 by checkpoint: {series}")

print("\n_Probe counters are per request medians. Name the cause of every threshold in the report from digests.tsv, mysql-slow.log and fpm-slow.log._")
