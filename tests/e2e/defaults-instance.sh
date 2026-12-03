#!/usr/bin/env bash
# The Keycloak-defaults instance (wordpress-defaults / cli-defaults on 8106),
# PA-vip-sso-192. Kept out of run.sh, like shibboleth-instance.sh. Sourced by
# run.sh after VIP_CONFIG, IDP_CONFIG and WORK are defined; it defines
# WORDPRESS_CONFIG_EXTRA_DEFAULTS and register_defaults_client_cert() and runs
# nothing itself.
#
# What it is for: "works with the IdP's defaults" proven for Keycloak, the IdP
# the whole suite uses. Every other Keycloak client in the realm turns client
# signature checking off (README, "Keycloak client audit"); this one leaves it
# on, as Keycloak 26.0.8 creates a SAML client. WordPress has the IdP
# constants and nothing else: no SP certificate or key, no role map, no
# signature or reuse setting, so the plugin signs requests with the key it
# manages (PA-vip-sso-191).
#
# The SP signing certificate is generated per stack (the plugin makes the
# managed key on the first SP metadata request), so it cannot be in
# realm-export.json. register_defaults_client_cert() does what an admin does
# once the SP gives them its metadata: reads the signing certificate from the
# metadata and puts it on the client (the Keys tab's certificate field, which
# is the client attribute saml.signing.certificate), through Keycloak's admin
# API. It changes that one attribute and nothing else. Keycloak's metadata
# import is not used: it derives other client attributes from the metadata,
# and this client is meant to stay at the defaults.

# shellcheck disable=SC2034
export WORDPRESS_CONFIG_EXTRA_DEFAULTS="
${VIP_CONFIG}
${IDP_CONFIG}
"

register_defaults_client_cert() {
	local port=8106
	local client_id="http://localhost:${port}/"
	local token

	echo "--- registering the SP signing certificate with the Keycloak-defaults client ---"
	curl -sf "http://localhost:${port}/sso/metadata/" > "$WORK/defaults-sp-metadata.xml" \
		|| { echo "no SP metadata from port ${port}" >&2; return 1; }

	local rc=0
	python3 - "$WORK/defaults-sp-metadata.xml" "$WORK/defaults-sp-signing.crt" << 'PY' || rc=$?
import sys
import xml.etree.ElementTree as ET

MD = '{urn:oasis:names:tc:SAML:2.0:metadata}'
DS = '{http://www.w3.org/2000/09/xmldsig#}'
root = ET.parse(sys.argv[1]).getroot()
certs = [
    ''.join((c.text or '').split())
    for kd in root.iter(MD + 'KeyDescriptor') if kd.get('use') == 'signing'
    for c in kd.iter(DS + 'X509Certificate')
]
if not certs:
    # Not an error here: without the managed signing key (PA-vip-sso-191) there is nothing to register,
    # and the other specs still run. keycloak-defaults.spec.js fails on this with its own message.
    sys.exit(3)
open(sys.argv[2], 'w').write(certs[0])
PY
	if [ "$rc" -eq 3 ]; then
		echo "WARNING: the SP metadata on port ${port} publishes no use=\"signing\" certificate; keycloak-defaults.spec.js will fail" >&2
		return 0
	fi
	[ "$rc" -eq 0 ] || return "$rc"

	# A fresh token: the one from the start of the run is long expired (master realm tokens last 60 seconds).
	token=$(curl -sf -X POST "$KC/realms/master/protocol/openid-connect/token" \
		-d "grant_type=password" -d "client_id=admin-cli" -d "username=admin" -d "password=admin" \
		| python3 -c "import json,sys; print(json.load(sys.stdin)['access_token'])")
	local uuid
	uuid=$(curl -sf -H "Authorization: Bearer $token" "$KC/admin/realms/$REALM/clients?clientId=http%3A%2F%2Flocalhost%3A${port}%2F" \
		| python3 -c "import json,sys; print(json.load(sys.stdin)[0]['id'])")
	curl -sf -H "Authorization: Bearer $token" "$KC/admin/realms/$REALM/clients/$uuid" > "$WORK/defaults-client.json"
	python3 - "$WORK/defaults-client.json" "$WORK/defaults-sp-signing.crt" "$WORK/defaults-client-updated.json" << 'PY'
import json, sys

client = json.load(open(sys.argv[1]))
# The point of the client: Keycloak's default stays on. A realm import that lost it would make the
# whole scenario vacuous, so stop the run rather than register a certificate on a client that ignores it.
if client['attributes'].get('saml.client.signature') != 'true':
    sys.exit('the Keycloak-defaults client does not require client signatures: ' + repr(client['attributes'].get('saml.client.signature')))
client['attributes']['saml.signing.certificate'] = open(sys.argv[2]).read().strip()
json.dump(client, open(sys.argv[3], 'w'))
PY
	curl -sf -X PUT -H "Authorization: Bearer $token" -H "Content-Type: application/json" \
		"$KC/admin/realms/$REALM/clients/$uuid" --data-binary "@$WORK/defaults-client-updated.json" \
		|| { echo "could not register the SP signing certificate on ${client_id}" >&2; return 1; }
	echo "SP signing certificate registered on ${client_id}"
}
