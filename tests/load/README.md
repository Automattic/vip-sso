# VIP SSO load harness

Runs the scenarios in the VIP SSO performance test plan
(`~/Obsidian/SecondBrain/Plans/VIP-SSO-Performance-Test-Plan-2026-09-24.md`)
against a VIP-shaped local stack. It measures the WordPress side, the SP: the
IdP is replaced by a test-only minter so the plugin's own ceiling is what
gets measured, not Keycloak's.

This is not the e2e suite. `tests/e2e/` proves behavior one request at a time
against real Keycloak; this harness measures what happens under many
sign-ins, many users, many sites, and long runs, and fails a checkpoint that
is fast but wrong.

```
tests/load/
  stack/    docker-compose stack (nginx, PHP-FPM 8.2, MySQL 8.0, memcached through
            VIP's drop-in, a VIP Dashboard API mock), wp-config, probe mu-plugin
  minter/   mint.php: the test IdP. Signs fresh SAML responses and SOAP logouts
  seed/     generate.py (bulk users and sites), cookies.php, dashboard-mock.php
  k6/       main.js + lib/env.js: login, race, logout, browse, support, soak
  bin/      stack-up, install, seed, mint, set (toggles), run, health, analyze
```

## Requirements

Docker (Rancher Desktop works), `k6` (`brew install k6`), Python 3, `nc`,
`openssl`, and `composer` for the plugin's vendor directory. Give the VM at
least 8 GB and 6 CPUs, and **stop other stacks while measuring**: every
container on the VM competes for the same CPUs, and numbers taken next to
another load test are not comparable.

## 1. Stack

```sh
tests/load/bin/stack-up.sh     # fetch pinned VIP mu-plugins, make test keys, build, start
tests/load/bin/install.sh      # install both sites, activate VIP SSO, record SP identity
```

| Piece | Setting |
|---|---|
| WordPress | wordpress:php8.2-fpm image (the plugin's PHP baseline) |
| PHP-FPM | `pm = static`, 24 workers (`FPM_MAX_CHILDREN`), opcache on, 60 s timeout, slowlog at 3 s. 4 CPU / 4 GB |
| nginx | 60 s upstream timeout, as VIP's edge |
| MySQL | 8.0, 2 CPU / 4 GB, 2 GB buffer pool, slow log at 0.5 s, performance_schema digests |
| Object cache | memcached 1.6 (256 MB, 1 MB item limit like VIP) through VIP's own drop-in; switchable |
| Platform code | `Automattic/vip-go-mu-plugins-built` at the same commit as the e2e suite |
| Sites | `sso-single.test` (single site, `wps_`) and `sso-multi.test` (subdirectory multisite, `wpm_`), one database, picked by Host header |
| SSO | Forced on both. IdP = the harness minter (`/keys/idp.crt`). Role map `perf-editors -> editor`, `perf-authors -> author`, default `subscriber` |

The same resource caps as the VIP DAM 1M harness, so the two reports compare.
Numbers are relative, not VIP capacity figures.

Toggles live in `stack/.env` and survive restarts. `bin/set.sh` changes them,
recreates php, and flushes memcached:

```sh
bin/set.sh                                    # show
bin/set.sh LOAD_OBJECT_CACHE=0                # no persistent object cache
bin/set.sh LOAD_CRYPTO=1                      # SP certs + encrypted assertions (S2)
bin/set.sh LOAD_ROLE_SOURCE=dashboard LOAD_DASHBOARD_USERS=5000   # roles from the Dashboard mock (S6)
bin/set.sh PLUGIN_DIR=$HOME/vip-sso-fix       # measure a fix in another worktree (default: this checkout)
```

## 2. The minter (test IdP)

`minter/mint.php` signs responses with a test key the SP trusts. Each message
has its own ID, NameID and timestamps, so the SP's replay protection treats
every one as a new sign-in; each is used once, exactly like the browser POST
it stands in for. Pools are minted before each checkpoint:

```sh
bin/mint.sh --kind=login  --site=single --out=/pools/x.txt --count=5000 --users=9999 --start=2
bin/mint.sh --kind=login  --site=single ... --encrypt          # encrypted to the SP cert
bin/mint.sh --kind=logout --site=single --out=/pools/y.txt --count=500 --users=99999
```

The SP identity it signs for (entity ID, ACS, SLS) is read from
`.pools/sp-<site>.json`, which `install.sh` takes from the running plugin, so
the minter cannot disagree with what the SP validates. The key is generated
by `bin/keys.sh` into `.keys/` (gitignored) and never leaves the stack.

## 3. Seed

```sh
bin/seed.sh users single 100000     # user<n>@perf.test, IDs from 1001, subscriber
bin/seed.sh sites 1000              # grow the network to 1,000 sites
bin/seed.sh cookies single 500      # signed-in cookies for S7 (SAML session flag set)
```

Users are loaded with `LOAD DATA`, with the plugin's NameID index row
(`_vip_saml_name_id_hash`, `sha256("<format>|<email>")`) already present, so
the back-channel logout lookup scans a table of realistic size. 1M users load
in a few minutes.

### What the seed leaves out

Seeded network sites have a `wp_blogs` row and their own options table
(roles and URLs cloned from the main site), which is everything role
mapping reads when it switches to a site. They have no posts tables and no
content: nothing in the sign-in path queries them. The users have no
posts either.

### Fixture guard

The scripts in `seed/` mint auth cookies and answer as the VIP API, so they do
nothing unless `VIP_SSO_LOAD` is true. `stack/wp/wp-config.php` defines it for
the WP-CLI scripts (`cookies.php`, `replay-survivors.php`); `dashboard-mock.php`
runs standalone, so `stack/docker-compose.yml` gives its container
`VIP_SSO_LOAD=1`. A new script added to `seed/` needs the same guard in its
first 40 lines; `tests/StaticGuardsTest.php` fails by file name if it is missing.

Every other PHP file under `tests/load/` is guarded the same way
(PA-vip-sso-109): `stack/wp/wp-config.php` and `minter/mint.php` exit unless the
environment carries `VIP_SSO_LOAD=1` (the `php` service in
`stack/docker-compose.yml` sets it, so `bin/mint.sh` and `bin/wp` need nothing
extra; `mint.php` also exits outside the CLI), and `stack/wp/object-cache.php`
and `stack/client-mu-plugins/load-harness.php` return unless `wp-config.php` has
defined the constant. `tests/FixtureGuardTest.php` pins every PHP file under
`tests/e2e/fixtures` and `tests/load`.

## 4. Run

```sh
bin/run.sh S1                        # sign-in storm at 1 5 10 20 50 sign-ins/s
bin/run.sh S1 80 120 160             # keep ramping to break
bin/run.sh S2                        # S1 with encrypted assertions
bin/run.sh S3                        # multisite: 1 100 1000 5000 sites, first vs repeat sign-in
bin/run.sh S4                        # SOAP logout: 1k 10k 100k 1M users
bin/run.sh S5                        # replay store with cache, small cache (evictions), no cache
bin/run.sh S6                        # Dashboard org 50 500 5000
bin/run.sh S7                        # signed-in browsing 10 50 100 req/s, plugin on and off
bin/run.sh S8                        # VIP Support access during an S1 storm
SOAK=45m SOAK_RATE=10 bin/run.sh S9  # soak
```

`DURATION` sets each checkpoint's length (default 60s). Each run writes
`results/<timestamp>-<scenario>/`:

| File | What |
|---|---|
| `summary.md` | `analyze.py`: per checkpoint latency, server-side medians, hypothesis counters, health; one curve line per scenario marked LINEAR or THRESHOLD |
| `<tag>.k6.json` | k6 summary per checkpoint |
| `probe.jsonl` | one line per PHP request: wall ms, SQL count, peak memory, and the counters below |
| `health.jsonl` | the health check at every checkpoint |
| `checkpoints.jsonl` | per checkpoint facts: transient rows, memcached evictions, snapshot size, sync time, EXPLAIN |
| `containers.csv fpm.csv memcached.csv mysql.csv` | saturation every 5 s |
| `mysql-slow.log digests.tsv php.log` | where the time went |

### Probe counters (one per hypothesis)

| Counter | Hypothesis |
|---|---|
| `switch_blog` | H1: network-role fan-out, `switch_to_blog()` per sign-in |
| `role_writes` | H1: capability writes per sign-in |
| `usermeta_scans` | H2: NameID lookups by `meta_value` |
| `transient_sets` | H3: replay store writes |
| `saml_config_builds` | H7: SAML config (and IdP metadata) builds per request |

### Health check at every checkpoint

`bin/health.py` runs halfway through each checkpoint, under the load: a
fresh sign-in works and gets the mapped role (on multisite, also on the
newest site), the same response replayed is refused, a tampered response is
refused, `wp-login.php` redirects to the IdP, a correct password does not
sign in, an application password is refused, the sign-in is audited, and a
signed back-channel logout ends the user's sessions. A checkpoint that is
fast but fails a check has failed.

S5 adds two correctness measurements of its own: 50 responses from the start
of the run replayed at the end (all must be refused, including after
memcached evictions), and 100 responses each posted 8 times in parallel (each
must be accepted exactly once).

To check the replay store on a connection that reports a duplicate insert as
a found row (PA-vip-sso-040), run S5 again with `bin/set.sh LOAD_FOUND_ROWS=1`
(which defines `MYSQL_CLIENT_FLAGS` as `MYSQLI_CLIENT_FOUND_ROWS`), then
`bin/set.sh LOAD_FOUND_ROWS=0` afterwards. The pass condition is the same in
every mode, with and without it: `summary.md` reports 0 of the 100 race
responses accepted more than once (no `REPLAY ACCEPTED`) and 100 acceptances
in total, and all 50 old replays are refused. On 0.7.1 the found-rows run is
expected to accept duplicates. `wp vip-sso preflight` reports
`replay_store` `pass` with `detail.client_found_rows` true while it is set.

## Caveats

- Everything shares one VM and k6 runs on the host: relative numbers only.
- The minter stands in for the IdP. Validate its numbers against real
  Keycloak sign-ins at low rate with the e2e stack before trusting a
  threshold that depends on the SAML payload (size, attributes).
- The multisite is subdirectory; subdomain networks behave the same for
  role mapping, which never resolves a site by host.
