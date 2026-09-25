#!/usr/bin/env python3
"""
Put memory pressure on the stack's memcached: write MB megabytes of small
filler items under their own keys. memcached evicts per slab class, so the
filler is sized like a replay-protection record (a few hundred bytes with
the drop-in's key and flags); 100 KB filler only ever evicted other filler.
S5 then checks whether those records survived.

  bin/mc-fill.py [MB=64]
"""
import os
import socket
import sys

mb = int(sys.argv[1]) if len(sys.argv) > 1 else 64
# Cycle 16..512-byte values so every small slab class, whatever size the
# drop-in's replay records land in, sees the pressure.
sizes = [16, 32, 48, 64, 96, 128, 192, 256, 384, 512]
s = socket.create_connection(("127.0.0.1", int(os.environ.get("MEMCACHED_PORT", "11411"))))
f = s.makefile("rb")
n = mb * 1024 * 1024 // (sum(sizes) // len(sizes) + 60)
batch = []
for i in range(n):
    blob = b"x" * sizes[i % len(sizes)]
    batch.append(b"set loadfill:%d 0 0 %d noreply\r\n" % (i, len(blob)) + blob + b"\r\n")
    if len(batch) == 2000:
        s.sendall(b"".join(batch))
        batch = []
s.sendall(b"".join(batch))
s.sendall(b"stats\r\n")
stats = {}
while True:
    line = f.readline().decode().strip()
    if line == "END":
        break
    parts = line.split()
    if len(parts) == 3:
        stats[parts[1]] = parts[2]
print(f"filled {mb} MB; evictions={stats.get('evictions')} curr_items={stats.get('curr_items')}")
