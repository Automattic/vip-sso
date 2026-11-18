#!/usr/bin/env python3
"""
Bulk data for the VIP SSO load harness, written as TSVs for LOAD DATA.

  generate.py users --prefix wps_ --count 100000 [--admins 50] [--direct-grants 100]
                    [--site-caps 10 --sites 1000] [--unbound-admin-level] --out seed/out
      users.tsv     wp_users rows, IDs 1001..1000+count, user<n>@perf.test
      usermeta.tsv  per user: capabilities (subscriber, main site; the first
                    --admins users get administrator and user_level 10, in ID
                    order), user_level, and _vip_saml_name_id_hash exactly as
                    the plugin writes it (sha256 of "<format>|<nameid>",
                    src/security.php), so the back-channel logout lookup (H2)
                    scans a realistic table.
      0.14.0 census cell (P1-C, PA-vip-sso-175; all optional):
        --direct-grants N   the N users after the administrators hold `manage_options` as a direct
                            grant on the main site and no administrator role (a subscriber with a cap)
        --site-caps K --sites S   K more `<prefix><site>_capabilities` rows per user (subscriber) on sites
                            2..S, spread so every site holds about count*K/S of them (10M rows for
                            1M users and K=10); the first --site-admins users also administrator on one site
        --unbound-admin-level   no `_vip_saml_name_id_hash` row for an administrator-level account
                            (administrators and direct grants), so the census has accounts to count
      expect-census-<prefix>.env   what the seed made: administrators, direct_grants, site_admins,
                            unbound_admin_level (the count a correct census reaches)

  generate.py unbound --prefix wps_ --shape B --groups 100 --copies 4 --token t1 --out seed/out
      unbound-users.tsv, unbound-usermeta.tsv   subscriber accounts with NO binding rows,
                    IDs from UNBOUND_FIRST_ID (5,000,001), user names race<g>-<k>
      pairs-<shape>.tsv   "<email><TAB><NameID>" per sign-in response to mint, group by group
                    (minter --pairs). Shape B (PA-vip-sso-127, V1-10): one NameID in each group,
                    <copies> accounts. Shape A: one account in each group, <copies> NameIDs.
      Shapes C and D (PA-vip-sso-165, 0.13.0; --shape C|D):
        C  refresh contention: one account in each group, bound the way `wp vip-sso bind --name-id`
           binds it on a site with no IdP configured yet (binding row, logout index row, NameID
           claim; no IdP row and no certificate rows; on a configured site the command records the
           IdP row too), <copies> responses for the one NameID. unbound-claims.tsv holds the claims.
        D  stalled holder: one unbound account in each group, two responses with different
           NameIDs (first the one that will stall, then the one that takes over). expect-D.tsv
           holds "<user id><TAB><binding hash of the takeover NameID>" for the run's check.

  generate.py replay --count 200000 --expired-share 0.5 --kind 254 --out seed/out
      replay.tsv    "<64 hex claim_key><TAB><kind><TAB><expires_at>" for the replay table
  generate.py nameid --count 1000000 --out seed/out
      name_id.tsv   "<64 hex claim_key><TAB><user_id><TAB><created_at>": one NameID claim for
                    each seeded user, the key derived as src/store.php name_id_key() does
                    for an unscoped (single site, network mode) install.

  generate.py sites --prefix wpm_ --from 2 --to 1001 --out seed/out
      sites.sql     network sites (subdirectory /s<id>/) with their own options
                    table, cloned from the main site's roles and settings, so
                    switch_to_blog() + for_site() behave as on a real network.
                    Only the options table is created per site: role mapping
                    reads nothing else (see README, "What the seed leaves out").
"""
import argparse
import hashlib
import os
import time

EMAIL_FORMAT = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"
# The NameID Format bin/run.sh S10 mints with (--name-id-format=persistent); a binding hashes "<format>|<NameID>".
PERSISTENT_FORMAT = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent"
FIRST_ID = 1001
# Accounts for the two-principal races (S10) live above every seeded user, so a
# 1M-user seed and the race accounts never share an ID. bin/seed.sh and
# bin/run.sh use the same boundary.
UNBOUND_FIRST_ID = 5000001
CAPS_SUBSCRIBER = 'a:1:{s:10:"subscriber";b:1;}'
CAPS_ADMIN = 'a:1:{s:13:"administrator";b:1;}'
# A direct grant: a subscriber that holds `manage_options` itself (WP_User::add_cap()), no administrator role.
CAPS_DIRECT = 'a:2:{s:10:"subscriber";b:1;s:14:"manage_options";b:1;}'


def users(a):
    os.makedirs(a.out, exist_ok=True)
    admins = min(a.admins, a.count)
    direct = min(a.direct_grants, a.count - admins)
    site_admins = 0
    with open(os.path.join(a.out, "users.tsv"), "w") as u, open(os.path.join(a.out, "usermeta.tsv"), "w") as m:
        for n in range(1, a.count + 1):
            uid = FIRST_ID + n - 1
            email = f"user{n}@{a.domain}"
            u.write(f"{uid}\tuser{n}\t*\tuser{n}\t{email}\t2026-09-01 00:00:00\tUser {n}\n")
            h = hashlib.sha256(f"{EMAIL_FORMAT}|{email}".encode()).hexdigest()
            admin = n <= admins
            grant = admins < n <= admins + direct
            caps = CAPS_ADMIN if admin else (CAPS_DIRECT if grant else CAPS_SUBSCRIBER)
            m.write(f"{uid}\t{a.prefix}capabilities\t{caps}\n")
            m.write(f"{uid}\t{a.prefix}user_level\t{10 if admin else 0}\n")
            # One administrator on one site per 1,000 users (census cell), never one of the accounts above.
            site_admin = bool( a.site_caps and a.sites > 1 and n % 1000 == 0 and not ( admin or grant ) )
            site_admins += 1 if site_admin else 0
            # The census cell needs accounts that are not bound; every other cell keeps the binding of every user.
            if not ( a.unbound_admin_level and ( admin or grant or site_admin ) ):
                m.write(f"{uid}\t_vip_saml_name_id_hash\t{h}\n")
            if a.site_caps and a.sites > 1:
                # K sites per user, deterministic and spread over 2..sites.
                for k in range(a.site_caps):
                    sid = 2 + (n * 7 + k * 101) % (a.sites - 1)
                    m.write(f"{uid}\t{a.prefix}{sid}_capabilities\t{CAPS_ADMIN if (site_admin and k == 0) else CAPS_SUBSCRIBER}\n")
    # What a correct census reaches on this seed: administrators, direct grants and the site administrators (all unbound
    # when --unbound-admin-level). One account holds one site row per k, so a duplicate site for a user cannot double count it.
    unbound = (admins + direct + site_admins) if a.unbound_admin_level else 0
    with open(os.path.join(a.out, f"expect-census-{a.prefix}.env"), "w") as f:
        f.write(f"administrators={admins}\ndirect_grants={direct}\nsite_admins={site_admins}\nunbound_admin_level={unbound}\n")
    print(f"users: {a.count} ({FIRST_ID}..{FIRST_ID + a.count - 1}), {admins} administrators, {direct} direct grants, {site_admins} site administrators")


def binding_hash(name_id, fmt=PERSISTENT_FORMAT):
    """src/security.php name_id_hash(): sha256 of "<format>|<NameID>"."""
    return hashlib.sha256(f"{fmt}|{name_id}".encode()).hexdigest()


def unbound(a):
    os.makedirs(a.out, exist_ok=True)
    accounts_per_group = a.copies if a.shape == "B" else 1
    now = int(time.time())
    ids = []
    expect = []
    with open(os.path.join(a.out, "unbound-users.tsv"), "w") as u, open(os.path.join(a.out, "unbound-usermeta.tsv"), "w") as m, \
            open(os.path.join(a.out, f"pairs-{a.shape}.tsv"), "w") as pairs, \
            open(os.path.join(a.out, "unbound-claims.tsv"), "w") as claims:
        uid = UNBOUND_FIRST_ID
        for g in range(1, a.groups + 1):
            emails = []
            for k in range(1, accounts_per_group + 1):
                login = f"race{g}-{k}"
                email = f"{login}@{a.domain}"
                emails.append(email)
                u.write(f"{uid}\t{login}\t*\t{login}\t{email}\t2026-09-01 00:00:00\tRace {g}-{k}\n")
                m.write(f"{uid}\t{a.prefix}capabilities\t{CAPS_SUBSCRIBER}\n")
                m.write(f"{uid}\t{a.prefix}user_level\t0\n")
                ids.append(uid)
                if a.shape == "C":
                    # Bound by an operator before the site had an IdP: the binding, its logout index row and its
                    # NameID claim (an unscoped one: single site and network mode), and nothing else. The first
                    # sign-in has the IdP and the certificate set to record.
                    h = binding_hash(f"{a.token}-g{g}")
                    m.write(f"{uid}\t_vip_saml_name_id_hash\t{h}\n")
                    m.write(f"{uid}\t_vip_saml_nid_{h}\toperator:{now}\n")
                    claims.write(f"{hashlib.sha256(f'nid::{h}'.encode()).hexdigest()}\t{uid}\t{now}\n")
                if a.shape == "D":
                    expect.append((uid, binding_hash(f"{a.token}-g{g}-b")))
                uid += 1
            if a.shape == "B":
                # One NameID, <copies> accounts: every response names the same subject for a different account.
                for email in emails:
                    pairs.write(f"{email}\t{a.token}-g{g}\n")
            elif a.shape == "C":
                # One account, one NameID, <copies> responses: the same sign-in presented <copies> times at once.
                for _ in range(a.copies):
                    pairs.write(f"{emails[0]}\t{a.token}-g{g}\n")
            elif a.shape == "D":
                # One account, two NameIDs, in the order the run sends them: -a stalls, -b takes over.
                pairs.write(f"{emails[0]}\t{a.token}-g{g}-a\n")
                pairs.write(f"{emails[0]}\t{a.token}-g{g}-b\n")
            else:
                # One account, <copies> NameIDs: every response names the same account for a different subject.
                for k in range(1, a.copies + 1):
                    pairs.write(f"{emails[0]}\t{a.token}-g{g}-{k}\n")
    if a.shape == "D":
        with open(os.path.join(a.out, "expect-D.tsv"), "w") as f:
            for uid, h in expect:
                f.write(f"{uid}\t{h}\n")
    print(f"unbound shape {a.shape}: {len(ids)} accounts ({ids[0]}..{ids[-1]}), {a.groups} groups of {a.copies} responses")


def replay(a):
    os.makedirs(a.out, exist_ok=True)
    now = int(time.time())
    expired = int(a.count * a.expired_share)
    with open(os.path.join(a.out, "replay.tsv"), "w") as f:
        for i in range(a.count):
            # Expired rows are the purge's work (a purge that lags a peak); live rows must survive it.
            expires = now - 3600 - (i % 600) if i < expired else now + 3600 + (i % 600)
            key = hashlib.sha256(f"{a.kind}:seed-{now}-{i}".encode()).hexdigest()
            f.write(f"{key}\t{a.kind}\t{expires}\n")
    print(f"replay: {a.count} rows of kind {a.kind}, {expired} expired")


def nameid(a):
    os.makedirs(a.out, exist_ok=True)
    now = int(time.time())
    with open(os.path.join(a.out, "name_id.tsv"), "w") as f:
        for n in range(1, a.count + 1):
            email = f"user{n}@{a.domain}"
            h = hashlib.sha256(f"{EMAIL_FORMAT}|{email}".encode()).hexdigest()
            # src/store.php name_id_key(): sha256( 'nid:' . $scope . ':' . $hash ), scope '' outside per-site SSO.
            key = hashlib.sha256(f"nid::{h}".encode()).hexdigest()
            f.write(f"{key}\t{FIRST_ID + n - 1}\t{now}\n")
    print(f"name_id: {a.count} claims ({FIRST_ID}..{FIRST_ID + a.count - 1})")


def sites(a):
    os.makedirs(a.out, exist_ok=True)
    p = a.prefix
    with open(os.path.join(a.out, "sites.sql"), "w") as f:
        f.write("SET autocommit=0;\n")
        for sid in range(a.frm, a.to + 1):
            f.write(
                f"INSERT IGNORE INTO {p}blogs (blog_id, site_id, domain, path, registered, last_updated, public)"
                f" VALUES ({sid}, 1, 'sso-multi.test', '/s{sid}/', NOW(), NOW(), 1);\n"
                f"CREATE TABLE IF NOT EXISTS {p}{sid}_options LIKE {p}options;\n"
                f"INSERT IGNORE INTO {p}{sid}_options (option_name, option_value, autoload)"
                f" SELECT IF(option_name = '{p}user_roles', '{p}{sid}_user_roles', option_name),"
                f" CASE option_name WHEN 'siteurl' THEN 'http://sso-multi.test/s{sid}'"
                f" WHEN 'home' THEN 'http://sso-multi.test/s{sid}'"
                f" WHEN 'blogname' THEN 'Site {sid}' ELSE option_value END, autoload"
                f" FROM {p}options WHERE option_name IN"
                f" ('siteurl','home','blogname','{p}user_roles','default_role','permalink_structure','db_version','WPLANG','blog_public');\n"
            )
            if sid % 200 == 0:
                f.write("COMMIT;\n")
        f.write("COMMIT;\n")
    print(f"sites: {a.frm}..{a.to}")


ap = argparse.ArgumentParser()
sub = ap.add_subparsers(dest="cmd", required=True)
pu = sub.add_parser("users")
pu.add_argument("--prefix", required=True)
pu.add_argument("--count", type=int, required=True)
pu.add_argument("--domain", default="perf.test")
pu.add_argument("--admins", type=int, default=0)
pu.add_argument("--direct-grants", dest="direct_grants", type=int, default=0)
pu.add_argument("--site-caps", dest="site_caps", type=int, default=0)
pu.add_argument("--sites", type=int, default=0)
pu.add_argument("--unbound-admin-level", dest="unbound_admin_level", action="store_true")
pu.add_argument("--out", required=True)
pb = sub.add_parser("unbound")
pb.add_argument("--prefix", required=True)
pb.add_argument("--shape", choices=["A", "B", "C", "D"], required=True)
pb.add_argument("--groups", type=int, default=100)
pb.add_argument("--copies", type=int, default=4)
pb.add_argument("--token", required=True)
pb.add_argument("--domain", default="perf.test")
pb.add_argument("--out", required=True)
pr = sub.add_parser("replay")
pr.add_argument("--count", type=int, required=True)
pr.add_argument("--expired-share", dest="expired_share", type=float, default=0.5)
pr.add_argument("--kind", type=int, default=254)
pr.add_argument("--out", required=True)
pn = sub.add_parser("nameid")
pn.add_argument("--count", type=int, required=True)
pn.add_argument("--domain", default="perf.test")
pn.add_argument("--out", required=True)
ps = sub.add_parser("sites")
ps.add_argument("--prefix", required=True)
ps.add_argument("--from", dest="frm", type=int, required=True)
ps.add_argument("--to", type=int, required=True)
ps.add_argument("--out", required=True)
a = ap.parse_args()
{"users": users, "unbound": unbound, "replay": replay, "nameid": nameid, "sites": sites}[a.cmd](a)
