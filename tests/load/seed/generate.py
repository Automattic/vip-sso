#!/usr/bin/env python3
"""
Bulk data for the VIP SSO load harness, written as TSVs for LOAD DATA.

  generate.py users --prefix wps_ --count 100000 --out seed/out
      users.tsv     wp_users rows, IDs 1001..1000+count, user<n>@perf.test
      usermeta.tsv  per user: capabilities (subscriber, main site), user_level,
                    and _vip_saml_name_id_hash exactly as the plugin writes it
                    (sha256 of "<format>|<nameid>", src/security.php), so the
                    back-channel logout lookup (H2) scans a realistic table.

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

EMAIL_FORMAT = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"
FIRST_ID = 1001


def users(a):
    os.makedirs(a.out, exist_ok=True)
    caps = 'a:1:{s:10:"subscriber";b:1;}'
    with open(os.path.join(a.out, "users.tsv"), "w") as u, open(os.path.join(a.out, "usermeta.tsv"), "w") as m:
        for n in range(1, a.count + 1):
            uid = FIRST_ID + n - 1
            email = f"user{n}@{a.domain}"
            u.write(f"{uid}\tuser{n}\t*\tuser{n}\t{email}\t2026-09-01 00:00:00\tUser {n}\n")
            h = hashlib.sha256(f"{EMAIL_FORMAT}|{email}".encode()).hexdigest()
            m.write(f"{uid}\t{a.prefix}capabilities\t{caps}\n")
            m.write(f"{uid}\t{a.prefix}user_level\t0\n")
            m.write(f"{uid}\t_vip_saml_name_id_hash\t{h}\n")
    print(f"users: {a.count} ({FIRST_ID}..{FIRST_ID + a.count - 1})")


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
pu.add_argument("--out", required=True)
ps = sub.add_parser("sites")
ps.add_argument("--prefix", required=True)
ps.add_argument("--from", dest="frm", type=int, required=True)
ps.add_argument("--to", type=int, required=True)
ps.add_argument("--out", required=True)
a = ap.parse_args()
{"users": users, "sites": sites}[a.cmd](a)
