#!/usr/bin/env python3
"""
Saturation sampler for the local load stack. Every INTERVAL seconds, appends
one CSV row per source to OUT_DIR:

  containers.csv  ts, container, cpu_pct, mem_mb           (docker stats)
  fpm.csv         ts, active, idle, total, listen_queue, max_listen_queue,
                  max_children_reached, slow_requests, accepted
  memcached.csv   ts, get_hits, get_misses, evictions, curr_items, bytes, conns
  mysql.csv       ts, threads_running, threads_connected, questions,
                  slow_queries, row_lock_waits, row_lock_time_ms,
                  buffer_pool_reads, buffer_pool_read_requests, created_tmp_disk_tables, vm_disk_free_gb

Counters are raw (monotonic); analyze.py turns them into rates. Stops on
SIGTERM/SIGINT. Usage: sample-metrics.py OUT_DIR [INTERVAL]
"""
import csv
import json
import os
import signal
import socket
import subprocess
import sys
import time
import urllib.request

OUT = sys.argv[1]
INTERVAL = float(sys.argv[2]) if len(sys.argv) > 2 else 5.0
STACK = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "stack")
FPM_URL = os.environ.get("FPM_STATUS_URL", "http://127.0.0.1:8581/fpm-status?json")
MC = ("127.0.0.1", int(os.environ.get("MEMCACHED_PORT", "11411")))
os.makedirs(OUT, exist_ok=True)
running = True


def stop(*_):
    global running
    running = False


signal.signal(signal.SIGTERM, stop)
signal.signal(signal.SIGINT, stop)


def writer(name, header):
    path = os.path.join(OUT, name)
    new = not os.path.exists(path)
    f = open(path, "a", newline="")
    w = csv.writer(f)
    if new:
        w.writerow(header)
    return f, w


files = {
    "c": writer("containers.csv", ["ts", "container", "cpu_pct", "mem_mb"]),
    "f": writer("fpm.csv", ["ts", "active", "idle", "total", "listen_queue", "max_listen_queue",
                            "max_children_reached", "slow_requests", "accepted"]),
    "m": writer("memcached.csv", ["ts", "get_hits", "get_misses", "evictions", "curr_items", "bytes", "conns"]),
    "y": writer("mysql.csv", ["ts", "threads_running", "threads_connected", "questions", "slow_queries",
                              "row_lock_waits", "row_lock_time_ms", "buffer_pool_reads",
                              "buffer_pool_read_requests", "created_tmp_disk_tables", "vm_disk_free_gb"]),
}


def mem_mb(s):
    s = s.split("/")[0].strip()
    for unit, mul in (("GiB", 1024), ("MiB", 1), ("KiB", 1 / 1024), ("B", 1 / 1048576)):
        if s.endswith(unit):
            return round(float(s[: -len(unit)]) * mul, 1)
    return 0


def sample(ts):
    try:
        out = subprocess.run(["docker", "stats", "--no-stream", "--format", "{{json .}}"],
                             capture_output=True, text=True, timeout=20).stdout
        other_cpu, other_mem = 0.0, 0.0
        for line in out.splitlines():
            d = json.loads(line)
            if d["Name"].startswith("vipsso-load-"):
                files["c"][1].writerow([ts, d["Name"].replace("vipsso-load-", "").rsplit("-", 1)[0],
                                        d["CPUPerc"].rstrip("%"), mem_mb(d["MemUsage"])])
            else:
                # Everything else on the shared VM (other stacks): noise floor.
                other_cpu += float(d["CPUPerc"].rstrip("%") or 0)
                other_mem += mem_mb(d["MemUsage"])
        files["c"][1].writerow([ts, "other", round(other_cpu, 1), round(other_mem, 1)])
    except Exception as e:  # noqa: BLE001
        print("docker stats:", e, file=sys.stderr)
    try:
        d = json.load(urllib.request.urlopen(FPM_URL, timeout=5))
        files["f"][1].writerow([ts, d["active processes"], d["idle processes"], d["total processes"],
                                d["listen queue"], d["max listen queue"], d["max children reached"],
                                d["slow requests"], d["accepted conn"]])
    except Exception as e:  # noqa: BLE001
        files["f"][1].writerow([ts, "", "", "", "", "", "", "", ""])
        print("fpm:", e, file=sys.stderr)
    try:
        s = socket.create_connection(MC, timeout=3)
        s.sendall(b"stats\r\n")
        buf = b""
        while not buf.endswith(b"END\r\n"):
            buf += s.recv(65536)
        s.close()
        st = dict(l.split(" ")[1:3] for l in buf.decode().splitlines() if l.startswith("STAT"))
        files["m"][1].writerow([ts, st["get_hits"], st["get_misses"], st["evictions"], st["curr_items"],
                                st["bytes"], st["curr_connections"]])
    except Exception as e:  # noqa: BLE001
        print("memcached:", e, file=sys.stderr)
    try:
        q = ("SHOW GLOBAL STATUS WHERE Variable_name IN ('Threads_running','Threads_connected','Questions',"
             "'Slow_queries','Innodb_row_lock_waits','Innodb_row_lock_time','Innodb_buffer_pool_reads',"
             "'Innodb_buffer_pool_read_requests','Created_tmp_disk_tables')")
        out = subprocess.run(["docker", "compose", "exec", "-T", "mysql", "mysql", "-uroot", "-proot", "-N", "-e", q],
                             cwd=STACK, capture_output=True, text=True, timeout=20).stdout
        st = dict(l.split("\t") for l in out.splitlines() if "\t" in l)
        # VM disk: on-disk temp tables of concurrent sorts can fill it.
        df = subprocess.run(["docker", "compose", "exec", "-T", "mysql", "df", "-k", "/var/lib/mysql"],
                            cwd=STACK, capture_output=True, text=True, timeout=20).stdout.splitlines()
        free_gb = round(int(df[-1].split()[3]) / 1048576, 2) if len(df) > 1 else ""
        files["y"][1].writerow([ts, st.get("Threads_running"), st.get("Threads_connected"), st.get("Questions"),
                                st.get("Slow_queries"), st.get("Innodb_row_lock_waits"), st.get("Innodb_row_lock_time"),
                                st.get("Innodb_buffer_pool_reads"), st.get("Innodb_buffer_pool_read_requests"),
                                st.get("Created_tmp_disk_tables"), free_gb])
    except Exception as e:  # noqa: BLE001
        print("mysql:", e, file=sys.stderr)
    for f, _ in files.values():
        f.flush()


while running:
    t = time.time()
    sample(int(t))
    time.sleep(max(0.5, INTERVAL - (time.time() - t)))
