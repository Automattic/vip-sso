#!/usr/bin/env bash
# One-time network step for the e2e Shibboleth IdP (PA-vip-sso-188): pull the
# pinned InCommon TAP Shibboleth IdP image by digest, prove the digest is what
# the tag resolves to today, and print the layout facts the image build in
# tests/e2e/shibboleth/Dockerfile assumes, so a mismatch is read here and not
# in a failed build.
#
#   bash tests/e2e/shibboleth/pull.sh
#
# This is the only part of the Shibboleth instance that needs the network, and
# it is not run by run.sh. Every run after it uses the local image.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
BASE=$(sed -n 's/^x-shib-image: &shib-image \([^ ]*\).*$/\1/p' "$SCRIPT_DIR/docker-compose.yml")
[ -n "$BASE" ] || { echo "x-shib-image is missing from docker-compose.yml" >&2; exit 1; }
TAG=${BASE%%@*}
DIGEST=${BASE##*@}

echo "--- the tag today ---"
# Read-only registry query, no pull. A different digest here is not an error:
# TAP re-publishes tags. The pin below stays; bump it on purpose (README).
today=$(docker buildx imagetools inspect "$TAG" 2>/dev/null | sed -n 's/^Digest: *//p' | head -1 || true)
echo "pinned: $DIGEST"
echo "today:  ${today:-unknown}"

echo "--- pulling by digest ---"
docker pull "$BASE"

echo "--- image facts (read, nothing is started beyond a throwaway sh) ---"
docker image inspect "$BASE" --format 'created {{.Created}}  user={{.Config.User}}  entrypoint={{json .Config.Entrypoint}}  cmd={{json .Config.Cmd}}  exposed={{json .Config.ExposedPorts}}  labels={{json .Config.Labels}}'
docker run --rm --entrypoint sh "$BASE" -c '
	set +e
	echo "== idp home"; ls /opt/shibboleth-idp 2>&1 | head -20
	echo "== idp version"; ls /opt/shibboleth-idp/war 2>&1; cat /opt/shibboleth-idp/VERSION 2>/dev/null
	echo "== conf"; ls /opt/shibboleth-idp/conf /opt/shibboleth-idp/conf/authn 2>&1 | head -60
	echo "== password validators (Dockerfile replaces the one active LDAPValidator line)"; grep -n "Validator" /opt/shibboleth-idp/conf/authn/password-authn-config.xml 2>&1
	echo "== idp.properties keys the Dockerfile appends to"; grep -n "^idp\.\(entityID\|scope\|cookie\|sealer\)" /opt/shibboleth-idp/conf/idp.properties 2>&1
	echo "== relying-party.xml present and untouched by this harness"; ls -l /opt/shibboleth-idp/conf/relying-party.xml 2>&1
	echo "== tomcat (kept as the image has it)"; ls /usr/local/tomcat/conf /usr/local/tomcat/webapps 2>&1 | head -40
	echo "== tomcat server.xml connectors"; grep -n "Connector\|certificate" /usr/local/tomcat/conf/server.xml 2>&1
	echo "== usage beacon the Dockerfile replaces"; cat /usr/bin/sendtierbeacon.sh 2>&1 | head -30; grep -n "beacon" /usr/bin/startup.sh /usr/bin/setupcron.sh 2>&1
'
echo "--- done. Next: bash tests/e2e/run.sh (the Shibboleth instance builds on this image, offline). ---"
