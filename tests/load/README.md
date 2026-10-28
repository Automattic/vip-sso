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
  seed/     generate.py (bulk users, sites, race accounts, store rows), cookies.php,
            dashboard-mock.php, replay-survivors.php, preflight-metrics.php
  k6/       main.js + lib/env.js: login, race, bindrace, logout, browse, support, soak
  bin/      stack-up, install, seed, mint, set (toggles), run, p1, health, analyze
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
bin/mint.sh --kind=login  --site=single --out=/pools/z.txt --pairs=/seed/out/pairs-B.tsv --name-id-format=persistent
```

`--pairs=FILE` mints one response per line of FILE, `<email><TAB><NameID>`, in
file order: the email attribute names the account, the NameID names the
subject. `--name-id-format=persistent` (or `email`, the default, or any URN)
sets the NameID Format. S10 uses the two together to present one NameID for
several accounts, or several NameIDs for one account.

The SP identity it signs for (entity ID, ACS, SLS) is read from
`.pools/sp-<site>.json`, which `install.sh` takes from the running plugin, so
the minter cannot disagree with what the SP validates. The key is generated
by `bin/keys.sh` into `.keys/` (gitignored) and never leaves the stack.

## 3. Seed

```sh
bin/seed.sh users single 100000     # user<n>@perf.test, IDs from 1001, subscriber
bin/seed.sh users single 1000000 --admins 50   # the first 50 users are administrators
bin/seed.sh sites 1000              # grow the network to 1,000 sites
bin/seed.sh cookies single 500      # signed-in cookies for S7 (SAML session flag set)
bin/seed.sh unbound single B        # S10: 100 groups of 4 accounts with no binding (IDs from 5,000,001)
bin/seed.sh store single --replay 200000 --name-id   # fill the plugin's two tables
```

`unbound <site> <A|B> [--groups 100] [--copies 4]` replaces the race accounts
(`race<g>-<k>@perf.test`, subscribers with no binding rows and no claims) and
writes `seed/out/pairs-<shape>.tsv` for the minter. Shape B: one NameID per
group, `--copies` accounts. Shape A: one account per group, `--copies` NameIDs.
Every run uses new NameIDs. The race accounts sit above every seeded user, so a
1M-user seed never reaches them, and `users` leaves them alone.

`store <site>` needs the plugin's tables (the plugin creates them on
activation, `bin/install.sh`). `--replay N` replaces the rows of the harness
filler kind (254, a kind the plugin never writes) with N rows, half expired by
default (`--expired-share`): a purge that has fallen behind a peak. `--name-id`
replaces the claims of the seeded users with one claim per user, keyed as
`Store\name_id_key()` keys an unscoped NameID (network mode and single site; the
seed compares one key with the plugin's own and stops if they differ).

The seed runs no database maintenance statement of any kind (no table analyze,
optimize, repair or check, no table flush, no InnoDB global setting). InnoDB
recalculates its statistics after a 10 percent change, which a bulk load is, and
`tests/LoadHarnessTest.php` fails if any file under `tests/load/` carries one.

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
bin/run.sh S5                        # replay table: cache, small cache (evictions), no cache, found rows
bin/run.sh S6                        # Dashboard org 50 500 5000
bin/run.sh S7                        # signed-in browsing 10 50 100 req/s, plugin on and off
bin/run.sh S8                        # VIP Support access during an S1 storm
SOAK=45m SOAK_RATE=10 bin/run.sh S9  # soak
bin/run.sh S10                       # two-principal binding races (V1-10)
bin/run.sh P1                        # preflight timing at 1M users (administrators 50, then 25,000)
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
| `transient_sets` | H3: site transients written (the 0.10.0 replay store; 0 once claims are table rows) |
| `replay_claims` | H3: `INSERT IGNORE` statements on the replay table (one per claim) |
| `saml_config_builds` | H7: SAML config (and IdP metadata) builds per request |

### Health check at every checkpoint

`bin/health.py` runs halfway through each checkpoint, under the load: a
fresh sign-in works and gets the mapped role (on multisite, also on the
newest site), the same response replayed is refused, a tampered response is
refused, `wp-login.php` redirects to the IdP, a correct password does not
sign in, an application password is refused, the sign-in is audited, and a
signed back-channel logout ends the user's sessions. A checkpoint that is
fast but fails a check has failed.

S5, the replay table, adds correctness measurements of its own, in each mode
(`S5_MODES`, default `cache small-cache no-cache found-rows`; `found-rows`
connects with `MYSQLI_CLIENT_FOUND_ROWS`, `LOAD_FOUND_ROWS=1`):

- 50 responses from the start of the run replayed at the end (all must be
  refused, also after memcached evictions), and 100 responses each posted 8
  times in parallel (each must be accepted exactly once).
- Before the load, the table is emptied and given `PURGE_ROWS` (100,000)
  expired filler rows. Halfway through the load the plugin's purge hook runs
  once (`do_action( Security\REPLAY_PURGE_HOOK )`), so its range delete overlaps
  live claims. `purge-<mode>.txt` holds the seconds it took.
- Afterwards the table is counted: one assertion-kind row per accepted sign-in
  (the load's, the health check's one, and the race's 100).

Pass, every mode (`summary.md` marks a failed bar with `FAILED A BAR`):

| Bar | Where |
|---|---|
| 0 of the 100 race responses accepted more than once, 100 acceptances in total | "Concurrent duplicates" |
| 50 of 50 old replays refused | "Old replays" |
| `rows_match=yes`: table rows of kind 1 equal accepted sign-ins | checkpoint facts, `S5-<mode>` |
| `purge_expired_emptied=yes`: no row is left with `expires_at` in the past | same |
| `deadlocks=0` (MySQL logs every deadlock, `innodb_print_all_deadlocks`); `row_lock_waits` and `row_lock_time_max_ms` are reported | same |
| `replay_claims_after_fill` equals `replay_claims_before_fill` (claims are database rows, not cache) | `S5-<mode>-records` |
| health check passes at the checkpoint | health column |

`wp vip-sso preflight` should report `replay_store` as `pass` in every mode.

Expected time: about 4 to 6 minutes a mode at the default 60 s and 20/s (minting
about 1,300 responses, the load, the replay step, the 100-race step, a memcached
and php restart between modes), so 16 to 24 minutes for the four modes. This is
an estimate, not a measurement.

## S10: two principals, one binding

A "principal" is an IdP subject, a NameID. Two shapes, 100 groups each (`S10_GROUPS`),
4 responses to a group (`S10_COPIES`), each group posted at once with `http.batch`,
the groups one after another:

- **Shape B (V1-10): one NameID, several accounts.** Each group has 4 unbound
  subscriber accounts and 4 responses with the same persistent NameID and each
  account's email.
- **Shape A: one account, several NameIDs.** Each group has 1 unbound account and
  4 responses with different persistent NameIDs for it.

```sh
bin/run.sh S10                                  # five modes, both shapes
S10_MODES="single-cache multi-nocache" S10_SHAPES=B bin/run.sh S10
```

Modes are `<single|multi>-<cache|nocache|foundrows>`; the default is
`single-cache single-nocache multi-cache multi-nocache single-foundrows`. The
multisite is in network mode, so claims are unscoped. Each shape reseeds its
accounts (`bin/seed.sh unbound`), mints the pool from the pairs file, runs k6 `bindrace`, then reads the
database. Pass, per run (`verdict=PASS` in the checkpoint facts, and the
"Two-principal binding races" table):

The property under test is the same in both shapes: **one NameID binds one account, every bound
account holds exactly its claim, and no account keeps an index, IdP or certificate row without a
binding.** `bound_accounts` is the groups in shape B and at most the groups in shape A.

| Bar | Shape |
|---|---|
| no account has two binding rows | both: `accounts_with_two_bindings` = 0 |
| one `_vip_saml_nid_<hash>` row per bound account, none on two accounts | both: `nid_index_rows` = `bound_accounts`, `nid_index_keys_on_two_accounts` = 0 |
| no index, IdP or certificate row on an account with no binding row (the orphans of verify 0.11.0 r3 V3-02) | both: `orphan_binding_rows` = 0 |
| one NameID claim per bound account, owned by that account and made for its hash, no account with two, none orphaned | both: `name_id_claims` = `claims_matching_binding` = `bound_accounts`, `accounts_with_two_claims` = 0 |
| no MySQL deadlock | both: `deadlocks=0` |
| exactly 1 response accepted in every group, none in two | shape B only: k6 `sso_bind_groups_not_one` and `sso_bind_double_accept` are 0 |
| one bound account per group | shape B only: `bound_accounts` = groups |
| every loser refused 400, and told `binding_duplicate` | shape B only: k6 check; `binding_duplicate_refusals` = groups x (copies - 1) |

Shape A does not fail on how many of an account's four sign-ins were accepted (the plan 7.4
wording that PA-vip-sso-132 restated). Every binding write and removal of one account runs under that
account's lock (PA-vip-sso-136), so the writes are one at a time and the first to take the lock wins;
a request that finds the lock held is refused `binding_busy`, which is a legitimate loser here. The
count is reported in `groups_not_exactly_one_accepted` and `double_binds` and is expected to be 0 by
design; the bars above are what must hold in every interleaving. Before the lock, one account
answering several NameIDs at once could accept more than one sign-in, or none: `add_user_meta()` with
`$unique` holds no database constraint, so both inserts could land and `binding_conflict` cleared
the account (0.10.0 accepted none in 87 to 98 of 100 groups). What a shape A run must never show is a
bound account with no claim, a claim for a hash the account is not bound to, an account with two
claims, or an orphan index, IdP or certificate row.

Red-on-base: a race window of milliseconds may stay shut in 100 groups, so a green
run on 0.10.0 proves nothing, and a red one shows the bug. Point the stack at a
0.10.0 checkout (`bin/set.sh PLUGIN_DIR=<checkout>`) and run
`S10_MODES=single-cache S10_SHAPES=B bin/run.sh S10`: with no claim table the claim
rows read `absent` and only the usermeta bars apply, and `double_binds` counts the
groups where two accounts won. The mechanism proof is the deterministic unit test.
Put `PLUGIN_DIR` back afterwards.

Expected time: per mode, each shape takes about 2 to 4 minutes (reseed, mint 400
or 100 responses, 100 sequential batches of 4), so 4 to 8 minutes a mode and 20 to
40 minutes for the default five. An estimate, not a measurement.

## P1: preflight at 1M users

```sh
bin/run.sh P1                       # administrators 50, then 25,000; single and multi
bin/run.sh P1 50                    # the realistic cell only
P1_USERS=10000 P1_SITES=single bin/run.sh P1 50     # smoke test of the harness
```

Needs the persistent object cache on (`run.sh P1` sets it) and every other stack
stopped. For each administrator count and site it seeds `P1_USERS` (1,000,000)
users with that many administrators, 200,000 replay rows (`P1_REPLAY`, half
expired) and one NameID claim per user, grows the multisite to `P1_MULTI_SITES`
(100) sites, and calls `bin/p1.py`: 3 cold runs (memcached flushed before each) and 5 warm
runs of `wp vip-sso preflight --format=json`, with the metrics hook
`seed/preflight-metrics.php` (the e2e budget specs' hook): outer wall seconds, the
command's own seconds, queries, `switch_to_blog` events, the slowest query, the
queries that name the user or store tables, and `EXPLAIN` of each (`p1-explain-*.txt`).
The MySQL slow log runs at 0.5 s as in every scenario. A seed is skipped when
`seed/out/state-<site>.env` already records the same users and administrators;
`P1_RESEED=1` seeds anyway. The seed state file is a hint, not a check: drop the
volumes and the file goes stale, so reseed after a stack reset.

Pass (Decision 4 of the 0.11.0 plan), 50 administrators:

| Bar | Where |
|---|---|
| warm p50 under 2 s (wall, container exec and WordPress boot included) and every run under 5 s | P1 tables |
| warm query count at most the budget and the same on every warm run: `P1_QUERY_BUDGET_SINGLE` (25) and `P1_QUERY_BUDGET_MULTI` (27), the plan's 24 + 1 and 26 + 1; verify passes the values the e2e budget specs measure | verdict |
| warm switch count the same on every warm run, and equal to `P1_SWITCH_BUDGET_MULTI` when set (the e2e-measured 20; a 100-site network may differ, so it is not defaulted) | verdict |
| no `type=ALL` on `usermeta` or either store table | EXPLAIN |
| `status()` (`MIN(expires_at)` on the replay table) resolved from the index | EXPLAIN |
| `identity_binding` not truncated | P1 table |

With 25,000 administrators (above the 20,000 the check examines): report only,
every run under 5 s, and `identity_binding` must report the truncation. Missing the
2 s bar there is the existing `identity_binding` check, not this release (a
follow-up, not a blocker).

Expected time: 25 to 40 minutes, mostly seeding (four cells, each about 5 to 8
minutes for the users, the NameID claims and the replay rows; 1M users load in a
few minutes); the 32 preflight runs are a few minutes together. An estimate, not
a measurement.

## Caveats

- Everything shares one VM and k6 runs on the host: relative numbers only.
- The minter stands in for the IdP. Validate its numbers against real
  Keycloak sign-ins at low rate with the e2e stack before trusting a
  threshold that depends on the SAML payload (size, attributes).
- The multisite is subdirectory; subdomain networks behave the same for
  role mapping, which never resolves a site by host.
