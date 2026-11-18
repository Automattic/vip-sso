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
            VIP's drop-in), wp-config, probe mu-plugin, the S10 shape D stall fixture
  minter/   mint.php: the test IdP. Signs fresh SAML responses and SOAP logouts
  seed/     generate.py (bulk users, sites, race accounts, store rows), cookies.php,
            replay-survivors.php, preflight-metrics.php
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
bin/seed.sh complete single --users 10000   # S5: give the seeded users the IdP, certificate and index rows a sign-in records
bin/seed.sh store single --replay 200000 --name-id   # fill the plugin's two tables
```

`unbound <site> <A|B> [--groups 100] [--copies 4]` replaces the race accounts
(`race<g>-<k>@perf.test`, subscribers with no binding rows and no claims) and
writes `seed/out/pairs-<shape>.tsv` for the minter. Shape B: one NameID per
group, `--copies` accounts. Shape A: one account per group, `--copies` NameIDs.
Every run uses new NameIDs. The race accounts sit above every seeded user, so a
1M-user seed never reaches them, and `users` leaves them alone.

Shapes C and D (0.13.0, PA-vip-sso-165) are seeded the same way, one account per group:

- **C, operator-bound.** The account has a binding row, its logout index row (source `operator`) and
  its NameID claim, and no IdP and no certificate row, so its first sign-in has both to record. That is
  what `wp vip-sso bind --name-id` leaves on a site with no identity provider configured yet; on a
  configured site the command records the IdP row too, and the first sign-in records the certificate
  set alone. The seed keeps the wider case. `--copies` responses for its one NameID go in the pairs file.
- **D, two NameIDs.** The account has no binding. The pairs file lists, group by group, the NameID that
  will stall and the NameID that takes over; `seed/out/expect-D.tsv` holds the binding hash each account
  must end with (the takeover's).

`complete <site> [--users N]` is for S5: the seeded users are bound but hold no IdP, certificate or
index row, so the first sign-in of each would record them (and take the account lock). `complete` gives
users 1001..1000+N those three rows (the harness IdP's entity ID and certificate fingerprint, the one
certificate the site configures), after which a sign-in has nothing to record. It writes `bound_rows=1`
to `seed/out/state-<site>.env`, so `bin/run.sh P1` reseeds instead of measuring a seed with the extra rows.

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

The scripts in `seed/` mint auth cookies and read replay and preflight state, so they do
nothing unless `VIP_SSO_LOAD` is true. `stack/wp/wp-config.php` defines it for
the WP-CLI scripts (`cookies.php`, `replay-survivors.php`,
`preflight-metrics.php`). A new script added to `seed/` needs the same guard in its
first 40 lines; `tests/StaticGuardsTest.php` fails by file name if it is missing.

Every other PHP file under `tests/load/` is guarded the same way
(PA-vip-sso-109): `stack/wp/wp-config.php` and `minter/mint.php` exit unless the
environment carries `VIP_SSO_LOAD=1` (the `php` service in
`stack/docker-compose.yml` sets it, so `bin/mint.sh` and `bin/wp` need nothing
extra; `mint.php` also exits outside the CLI), and `stack/wp/object-cache.php`
and `stack/client-mu-plugins/load-harness.php` return unless `wp-config.php` has
defined the constant. `tests/FixtureGuardTest.php` pins every PHP file under
`tests/e2e/fixtures` and `tests/load`.

The S10 shape D fixture, `stack/client-mu-plugins/load-stall.php`, is guarded the
same way and three more: it also returns unless the stack runs with `LOAD_STALL=1`
(`bin/run.sh` sets it for shape D and puts it back to 0), and it sleeps only for a
request that carries `X-Load-Stall: <seconds>` (k6 sends it on the first request of
a group) and writes the binding row of a race account (user ID from 5,000,001).
It sleeps once per request, at most 45 seconds, and logs `vip-sso-load stall` to the
PHP log so the run can count that it fired.

## 4. Run

```sh
bin/run.sh S1                        # sign-in storm at 1 5 10 20 50 sign-ins/s
bin/run.sh S1 80 120 160             # keep ramping to break
bin/run.sh S2                        # S1 with encrypted assertions
bin/run.sh S3                        # multisite: 1 100 1000 5000 sites, first vs repeat sign-in
bin/run.sh S4                        # SOAP logout: 1k 10k 100k 1M users
bin/run.sh S5                        # replay table: cache, small cache (evictions), no cache, found rows
bin/run.sh S7                        # signed-in browsing 10 50 100 req/s, plugin on and off
bin/run.sh S8                        # VIP Support access during an S1 storm
SOAK=45m SOAK_RATE=10 bin/run.sh S9  # soak
bin/run.sh S10                       # two-principal binding races (V1-10)
bin/run.sh P1                        # preflight timing at 1M users (administrators 50, then 25,000)
bin/run.sh P1C                       # the administrator census at 1M users, 1,000 sites (0.14.0)
bin/run.sh S11                       # the ceiling flood: past 6,000 starts a minute nobody gets a 429 (0.14.0)
```

`DURATION` sets each checkpoint's length (default 60s). Each run writes
`results/<timestamp>-<scenario>/`:

| File | What |
|---|---|
| `summary.md` | `analyze.py`: per checkpoint latency, server-side medians, hypothesis counters, health; one curve line per scenario marked LINEAR or THRESHOLD |
| `<tag>.k6.json` | k6 summary per checkpoint |
| `probe.jsonl` | one line per PHP request: wall ms, SQL count, peak memory, and the counters below |
| `health.jsonl` | the health check at every checkpoint |
| `checkpoints.jsonl` | per checkpoint facts: transient rows, memcached evictions, EXPLAIN |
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
| `no_lock_statements=yes`: no binding-lock release (`DELETE FROM` the replay table `AND kind = ? AND expires_at = ?`, `Store\unlock_account()`) in the mode, read from the MySQL digest table. Needs `seed.sh complete`, which `run.sh S5` runs first (0.13.0: a bound sign-in with nothing to record takes no lock) | checkpoint facts, `S5-<mode>` |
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

### S10 shapes C and D (0.13.0)

Not in the default `S10_SHAPES` (`B A`); list them: `S10_SHAPES="B A C D" bin/run.sh S10`, or
`S10_SHAPES="C D" S10_MODES="single-cache" bin/run.sh S10` for these two alone. They need the 0.13.0
plugin; on 0.12.1 they show what the release fixes.

- **C, refresh contention.** 100 groups; each is one operator-bound account (binding row, index row and
  claim, no IdP row, no certificate row: the seed described under "3. Seed") and four identical sign-ins
  posted at once. The winner of the
  account lock records the IdP and the certificate set; a request that finds the lock held is refused
  `binding_busy` (decision D2). Pass (`verdict=PASS`):

  | Bar | Where |
  |---|---|
  | at least one sign-in accepted in every group | `groups_with_none_accepted` = 0 |
  | every other answer is a 400, and every refusal in the audit log is `binding_busy` | `refused_other` = 0, `binding_busy_refusals` = `refused_400`, `other_refusal_lines` = 0 |
  | every account ends with exactly the configured certificate set (the harness IdP's one certificate) | `accounts_with_the_configured_cert_set` = groups, `cert_rows_of_another_certificate` = 0 |
  | the rows of the S10 invariant, plus no lock row left | `bound_accounts`, `accounts_with_two_bindings`, `nid_index_rows`, `orphan_binding_rows`, `name_id_claims`, `claims_matching_binding` and `lock_rows_left` as listed above |
  | no MySQL deadlock | `deadlocks=0` |

  `accounts_with_the_idp_row` is reported, not a bar.

- **D, stalled holder.** 20 groups (`S10_D_GROUPS`) in waves of 5 (`S10_D_WAVE`: every stalled request holds
  a PHP-FPM worker for 36 s, and the pool is 24). The first sign-in of each unbound account sleeps 36 s inside its
  binding insert; the load-only fixture does that for the requests k6 flags. The lock lives 30 s, so a second
  sign-in with another NameID, sent at 33 s, takes the account over and binds it. The first request then resumes and
  its insert lands late. The takeover has 2 s of margin past the lock's 30 s (`STALL_SECOND_AT=33`) because the lock is
  timed in whole seconds and is taken over only once `expires_at < now`: sent at 31 s it can arrive while the lock is
  still live, is then refused `binding_busy`, and the cell fails its bar with the product behaving as designed. The
  stall (`STALL_SECONDS=36`) outlasts the takeover by 3 s, and stays under the 40 s between waves. This is verify 0.11.0 r4's live case 4 (race matrix case 4, plan 3.2) made repeatable.
  Pass (`verdict=PASS`):

  | Bar | Where |
  |---|---|
  | the fixture really slept for every group | `stalls_fired` = groups (a run where it did not fire proves nothing) |
  | the takeover is accepted in every group, and every account ends bound to the takeover's NameID | `second_accepted` = groups, `accounts_bound_to_the_takeover` = groups |
  | the stalled first sign-in is refused 400, and the audit log says `binding_busy` | `first_accepted` = 0, `first_refused_400` = `binding_busy_refusals` = groups |
  | every account holds exactly its claim, one binding row, one index row, no orphan row, no lock row | the S10 invariant facts and `lock_rows_left` = 0 |
  | no MySQL deadlock | `deadlocks=0` |

  Red-on-base evidence: point the stack at a 0.12.1 checkout (`bin/set.sh PLUGIN_DIR=<checkout>`) and run
  `S10_SHAPES=D S10_MODES=single-cache bin/run.sh S10`. There the late first request finds two binding rows,
  clears the account, and the takeover's NameID is free: `accounts_bound_to_the_takeover` falls below the groups.
  Put `PLUGIN_DIR` back afterwards. Matrix cases 6, 7 and 8 (a stalled `unbind`, a node whose clock runs fast, a third
  request at reconcile time) need a clock or a request the harness cannot place; they are unit tests only.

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
| warm query count at most the budget and the same on every warm run: `P1_QUERY_BUDGET_SINGLE` (25) and `P1_QUERY_BUDGET_MULTI` (28 since 0.14.0, plan D7: the main site's own `role_holders()` statement; 27 before), the plan's 24 + 1 and 27 + 1; verify passes the values the e2e budget specs measure | verdict |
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

## P1-C: the administrator census at 1M users (0.14.0)

```sh
bin/run.sh P1C                       # administrators 50, then 25,000
bin/run.sh P1C 50                    # the realistic cell only
P1C_USERS=20000 P1C_SITES=60 P1C_SITE_CAPS=3 P1C_CREATES=200 bin/run.sh P1C 50   # smoke test of the harness
```

Network mode, so the multisite install. Per cell it seeds (`seed.sh users multi 1000000 --admins N
--direct-grants 100 --site-caps 10 --sites 1000 --unbound-admin-level`: about 10M capability rows spread over
1,000 sites, N administrators on the main site, 100 subscribers that hold `manage_options` as a direct grant
and no administrator role, one administrator on a site per 1,000 users, and no binding row for any
administrator-level account, so the census has accounts to count) and writes `seed/out/expect-census-wpm_.env`.
It then measures, in this order, each as a row of `checkpoints.jsonl` (`P1C-<n>-...`) with a `verdict`:

| Cell | Bar |
|---|---|
| preflight at the 200-site network (`p1.py --baseline-p50`, only when the stack still has at most 200 sites) | 28 queries (`P1_QUERY_BUDGET_MULTI`), 20 switches, warm p50 within 30% of 0.13.1's warm p50 on the same seed and stack (`P1C_BASE_P50`), and every run, cold ones included, inside the 120 s CLI budget (`Census\CENSUS_CLI_SECONDS`) |
| `-job`: `Census\run_job()` from no snapshot to a complete one | each run within 20 s plus one statement (`P1C_STATEMENT_SLACK`, 5 s), the snapshot complete, the runs counted; with at most 20,000 administrators `unbound` equals the plain-SQL reference count and the seed's own count (the 50 main-site administrators and the 100 direct grants are in it), `more` false; with 25,000 `more` true |
| `-pages`: 17 requests each of Settings > General and Network Settings as the harness Super Admin | p50 under 0.1 s, and 0 `role_holders()` statements from any web request (`performance_schema` digests, truncated just before) |
| preflight at the full network | reported, no bar (`p1.py --report-only`) |
| `-promote`: one account without a binding is promoted | the token changes, one job is booked, the network notice says "Updating" at once, the snapshot is the old count plus one after the job |
| `-creates`: 10,000 (`P1C_CREATES`) subscriber creations | the token is unchanged and no job is booked |

**Why the 200-site bar is relative (SecUnit, 0.14.0, verify r1 V1-03).** The plan's "warm p50 under 2 s" for this
cell was carried over from the P1 seed. On the P1-C seed (1M users, about 11M capability rows), 0.13.1's own preflight
takes 7.79 s warm (it reads the first 200 sites), so no version meets 2 s there; 0.14.0 measured 9.86 s (+27%: the main site's own
statement over its 1M capabilities rows, decision D7). The 2 s bar is withdrawn for P1-C. The bar is now: within 30% of
0.13.1 on the same data, and always inside the 120 s budget the CLI gives the live count. Measure 0.13.1 first, on a
0.13.1 worktree against the same seeded stack (the stack mounts the plugin from `PLUGIN_DIR`, so point it at the 0.13.1
worktree and run `bin/p1.py multi 50 <run-dir> --report-only`; 0.13.1 reads only the first 200 sites, so the network's size
does not change its number), and pass its warm p50
as `P1C_BASE_P50`. Without it the cell fails and says the baseline is missing. The plain P1 cell keeps its 2 s and 5 s
bars on the P1 seed at 200 sites; run on a larger network (verify r1 ran it at 1,000 sites, 2.64 s) it is not that cell.

The 200-site preflight cell needs a stack whose network is still 200 sites or fewer (the cell grows it to the
full size and a network cannot shrink): reset the stack, or the cell is skipped and says so. The seed is large
(about 13M usermeta rows for 1M users) and takes a while; `seed/out/state-multi.env` records it (`census_seed=1`),
and a later `P1` run reseeds instead of measuring it.

## S11: the ceiling flood (0.14.0)

```sh
bin/run.sh S11                       # 100 client keys, 150 starts a second for 50 s, one minute window
S11_RATE=200 S11_SECONDS=45 S11_CLIENTS=150 bin/run.sh S11
```

Sets `LOAD_REJECT_UNSOLICITED=1` (every `/sso/login` start writes rows, `VIP_SAML_REJECT_UNSOLICITED`) and
`LOAD_CLIENT_HEADER=1`: `stack/client-mu-plugins/load-client.php` turns the `X-Load-Client` header into
`REMOTE_ADDR` (10.77.x.y) for the request, so the plugin's per-client budget sees 100 clients and the table's
ceiling (6,000 row-writing starts a minute) is what bites. Both go back to 0 at the end. The run starts in the
second second of a minute so it sits in one counting window, k6 starts each request with no cookie, and the
result is read from the k6 counters, the options table and the PHP log. Pass (`verdict=PASS`, `S11-flood`):

| Bar | Where |
|---|---|
| no 429 and nothing but 302 | `starts_429` = 0, `starts_other` = 0 |
| the ceiling was crossed and held: exactly 6,000 starts wrote rows, the rest got a signed `v1.` cookie | `row_starts_nonce` = 6000, `token_starts` at least 1, `starts_no_cookie` = 0 |
| zero option rows past the ceiling: every row is one of the 6,000 starts' four | `option_rows` = 4 x `row_starts_nonce`, `rows_past_the_ceiling` = 0 |
| one `sign_in_start_cookie_bound` line for the site, no `sign_in_start_capped` for the ceiling | `cookie_bound_lines` = 1, `ceiling_429_lines` = 0 |
| no MySQL deadlock | `deadlocks=0` |

The start p95 (`start_p95_ms`) is reported, not judged. `S11-client`: one client key at 3 starts a second for
45 s (135 starts) still gets the per-client 429 (`starts_429` at least 1, `starts_302` at most 120).

## Caveats

- Everything shares one VM and k6 runs on the host: relative numbers only.
- The minter stands in for the IdP. Validate its numbers against real
  Keycloak sign-ins at low rate with the e2e stack before trusting a
  threshold that depends on the SAML payload (size, attributes).
- The multisite is subdirectory; subdomain networks behave the same for
  role mapping, which never resolves a site by host.
