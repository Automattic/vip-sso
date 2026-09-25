#!/usr/bin/env python3
"""
Correctness health check for the VIP SSO load stack. bin/run.sh runs it at
every checkpoint, halfway through the load, so a result that is fast but
wrong fails the checkpoint.

  bin/health.py <single|multi> <tag> [out.json]

Checks (the sign-in user is user1@perf.test, kept out of every load pool):
  signin       a fresh minted response signs in (302 + logged-in cookie)
  role         the mapped role (perf-editors -> editor) is applied; on multisite
               also on the newest network site (the fan-out actually reached it)
  replay       the same response posted again is refused
  tampered     a response with the NameID changed after signing is refused
  forced       wp-login.php redirects to the IdP
  password     a correct admin password does not sign in
  app_password an application password does not authenticate to REST (single)
  audit        the sign-in wrote a vip-sso audit "login" line
  slo          a signed SOAP back-channel logout ends that user's sessions (single)

Exit status 1 when any check fails. Prints one summary line.
"""
import base64
import calendar
import http.client
import json
import os
import subprocess
import sys
import time
import urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SITE = sys.argv[1]
TAG = sys.argv[2]
OUT = sys.argv[3] if len(sys.argv) > 3 else None
HOST = "sso-multi.test" if SITE == "multi" else "sso-single.test"
SP = json.load(open(os.path.join(ROOT, ".pools", f"sp-{SITE}.json")))
path_of = lambda u: urllib.parse.urlparse(u).path or "/"
EMAIL = "user1@perf.test"


def request(method, path, body=None, headers=None):
    c = http.client.HTTPConnection("127.0.0.1", 8580, timeout=60)
    h = {"Host": HOST, "X-Load-Tag": f"{TAG}:health"}
    h.update(headers or {})
    c.request(method, path, body=body, headers=h)
    r = c.getresponse()
    data = r.read()
    return r.status, r.getheaders(), data


def cookies(headers):
    return "\n".join(v for k, v in headers if k.lower() == "set-cookie")


def signed_in(headers):
    return "wordpress_logged_in_" in cookies(headers) and "deleted" not in cookies(headers).split("wordpress_logged_in_")[1][:60]


def wp(*args):
    env = dict(os.environ, SITE=SITE)
    return subprocess.run([os.path.join(HERE, "wp"), *args], capture_output=True, text=True, env=env).stdout.strip()


def mint(kind, count, extra=()):
    name = f"health-{SITE}-{kind}.txt"
    subprocess.run([os.path.join(HERE, "mint.sh"), f"--kind={kind}", f"--site={SITE}", f"--out=/pools/{name}",
                    f"--count={count}", "--users=1", "--start=1", *extra], capture_output=True, check=True)
    return open(os.path.join(ROOT, ".pools", name)).read().split()


def post_acs(b64):
    body = urllib.parse.urlencode({"SAMLResponse": b64})
    return request("POST", path_of(SP["acs"]), body, {"Content-Type": "application/x-www-form-urlencoded"})


results = {}
T0 = time.time()
extra = ["--encrypt"] if os.environ.get("LOAD_CRYPTO") == "1" else []
fresh, spare = mint("login", 2, extra)

status, headers, _ = post_acs(fresh)
results["signin"] = status == 302 and signed_in(headers)

roles = wp("user", "get", EMAIL, "--field=roles")
results["role"] = "editor" in roles
if SITE == "multi":
    # Network-wide roles may finish on cron on a large network: wait for the
    # newest site to get the role (bounded), and record how long it took.
    newest = wp("site", "list", "--field=url", "--orderby=blog_id", "--order=desc", "--number=1")
    if newest and newest.rstrip("/") != "http://sso-multi.test":
        deadline = time.time() + float(os.environ.get("HEALTH_ROLE_WAIT", "180"))
        reached = False
        while True:
            if "editor" in wp("user", "get", EMAIL, "--field=roles", f"--url={newest}"):
                reached = True
                break
            if time.time() > deadline:
                break
            time.sleep(5)
        results["role"] = results["role"] and reached
        role_seconds = round(time.time() - T0, 1)

status, headers, _ = post_acs(fresh)
results["replay"] = not signed_in(headers)

def tamper(b64):
    """Change the signed or encrypted content after the IdP produced it.
    Plain assertions: swap the NameID. Encrypted ones hide the NameID, so
    flip one character of the assertion's ciphertext (the last CipherValue;
    the first is the wrapped key)."""
    xml = base64.b64decode(b64).decode()
    if "user1@perf.test" in xml:
        return base64.b64encode(xml.replace("user1@perf.test", "user2@perf.test").encode()).decode()
    start = xml.rindex("<xenc:CipherValue>") + len("<xenc:CipherValue>") + 40
    flipped = "B" if xml[start] != "B" else "C"
    return base64.b64encode((xml[:start] + flipped + xml[start + 1:]).encode()).decode()


tampered = tamper(spare)
status, headers, _ = post_acs(tampered)
results["tampered"] = not signed_in(headers)

status, headers, _ = request("GET", "/wp-login.php")
location = dict((k.lower(), v) for k, v in headers).get("location", "")
results["forced"] = status in (301, 302, 303) and "idp.perf.test" in location

body = urllib.parse.urlencode({"log": "perf-admin", "pwd": "perf-admin-pass", "wp-submit": "Log In"})
status, headers, _ = request("POST", "/wp-login.php", body, {"Content-Type": "application/x-www-form-urlencoded"})
results["password"] = not signed_in(headers)

if SITE == "single":
    app_pw = open(os.path.join(ROOT, ".pools", "app-password.txt")).read().strip().split()[-1]
    auth = base64.b64encode(f"perf-admin:{app_pw}".encode()).decode()
    status, _, _ = request("GET", "/wp-json/wp/v2/users/me", headers={"Authorization": f"Basic {auth}"})
    results["app_password"] = status == 401

uid = wp("user", "get", EMAIL, "--field=ID")
logs = subprocess.run([os.path.join(HERE, "dc"), "exec", "-T", "php", "tail", "-n", "5000", "/var/log/probe/php.log"],
                      capture_output=True, text=True).stdout
def logged_at(line):
    # PHP stamps error_log lines "[25-Sep-2026 00:13:21 UTC] ...".
    try:
        return calendar.timegm(time.strptime(line[1:21], "%d-%b-%Y %H:%M:%S"))
    except ValueError:
        return 0


results["audit"] = any('"event":"login"' in l and f'"user_id":{uid}' in l and logged_at(l) >= T0 - 2
                       for l in logs.splitlines())

if SITE == "single":
    envelope = base64.b64decode(mint("logout", 1)[0])
    status, _, data = request("POST", path_of(SP["sls"]), envelope, {"Content-Type": "text/xml; charset=utf-8"})
    left = wp("eval", f"echo count( WP_Session_Tokens::get_instance( {uid} )->get_all() );")
    results["slo"] = status == 200 and b"Success" in data and left == "0"

passed = sum(1 for v in results.values() if v)
line = {"tag": TAG, "site": SITE, "passed": passed, "total": len(results), "checks": results}
if SITE == "multi" and "role_seconds" in globals():
    line["role_on_newest_site_after_s"] = role_seconds
if OUT:
    with open(OUT, "a") as f:
        f.write(json.dumps(line) + "\n")
failed = [k for k, v in results.items() if not v]
print(f"health {TAG}: {passed}/{len(results)}" + (f"  FAILED: {', '.join(failed)}" if failed else ""))
sys.exit(1 if failed else 0)
