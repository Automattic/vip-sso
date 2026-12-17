#!/usr/bin/env bash
# The Shibboleth instance (wordpress-shib / cli-shib on 8104, shib-idp on 8105),
# Kept out of run.sh, like cache-instance.sh. Sourced by run.sh
# after VIP_CONFIG, wait_for_wp and wpcli are defined; it defines
# WORDPRESS_CONFIG_EXTRA_SHIB, prepare_shibboleth() and start_shibboleth_idp()
# and runs nothing itself.
#
# What it is for: "works with the identity provider's defaults" proven by a real
# sign-in through the InCommon TAP Shibboleth IdP image, configured with
# Shibboleth's out-of-the-box relying-party defaults (relying-party.xml is not
# touched) and one SP: this WordPress, with nothing set on it beyond the
# IdP's published metadata. See README "The Shibboleth IdP instance".
#
# Order matters, and is why this is two functions:
#   1. prepare_shibboleth (before any WordPress container starts): checks the
#      pinned IdP image is already pulled, makes the IdP's keys, its metadata
#      (the file WordPress is pointed at) and the static users.
#   2. WordPress comes up, the plugin is activated (run.sh).
#   3. start_shibboleth_idp: fetches WordPress's SP metadata exactly as
#      /sso/metadata publishes it (the managed encryption key is made by that
#      first request), builds the IdP image with it, starts it.

SHIB_DIR="$SCRIPT_DIR/shibboleth"
SHIB_GEN="$SHIB_DIR/generated"
SHIB_IDP_METADATA_FILE="$SCRIPT_DIR/.shib-idp-metadata.xml" # mounted with the plugin (../../) into wordpress-shib
SHIB_IDP_ORIGIN="https://localhost:8105"
SHIB_IDP_ENTITY_ID="${SHIB_IDP_ORIGIN}/idp/shibboleth"
SHIB_USERS="shibuser1 shibuser2 shibuser3 shibadmin shibreplay"
# A test password for static test users that exist only inside this throwaway
# IdP (the realm export's "editor-pass" is the same kind of value).
SHIB_PASSWORD="shib-e2e-pass"

# shellcheck disable=SC2034
export WORDPRESS_CONFIG_EXTRA_SHIB="
${VIP_CONFIG}
define( 'VIP_SAML_IDP_METADATA_XML_PATH', '/var/www/html/wp-content/plugins/vip-sso/tests/e2e/.shib-idp-metadata.xml' );
"

shib_base_image() {
	sed -n 's/^x-shib-image: &shib-image \([^ ]*\).*$/\1/p' "$SCRIPT_DIR/docker-compose.yml"
}

prepare_shibboleth() {
	local base
	base=$(shib_base_image)
	if [ -z "$base" ]; then
		echo "x-shib-image is missing from docker-compose.yml" >&2
		return 1
	fi
	if ! docker image inspect "$base" >/dev/null 2>&1; then
		echo "The Shibboleth IdP base image is not on this machine:" >&2
		echo "  $base" >&2
		echo "Pull it once, while online, with: bash tests/e2e/shibboleth/pull.sh" >&2
		echo "(every run after that needs no network; see tests/e2e/README.md, The Shibboleth IdP instance)" >&2
		return 1
	fi

	echo "--- generating the Shibboleth IdP keys, metadata and static users ---"
	rm -rf "$SHIB_GEN"
	mkdir -p "$SHIB_GEN"
	local name
	for name in signing encryption; do
		openssl req -x509 -newkey rsa:3072 -nodes -days 2 -subj "/CN=localhost-idp-${name}" \
			-keyout "$SHIB_GEN/idp-${name}.key.raw" -out "$SHIB_GEN/idp-${name}.crt" >/dev/null 2>&1
		# The IdP reads PKCS#8; some openssl builds write PKCS#1 from `req`.
		openssl pkcs8 -topk8 -nocrypt -in "$SHIB_GEN/idp-${name}.key.raw" -out "$SHIB_GEN/idp-${name}.key"
		rm -f "$SHIB_GEN/idp-${name}.key.raw"
	done
	local sign_body enc_body
	sign_body=$(grep -v CERTIFICATE "$SHIB_GEN/idp-signing.crt" | tr -d '\n')
	enc_body=$(grep -v CERTIFICATE "$SHIB_GEN/idp-encryption.crt" | tr -d '\n')

	# The IdP's metadata as an IdP publishes it: signing and encryption keys as
	# separate descriptors, a Scope extension, both NameID formats, two SSO
	# bindings. WordPress is pointed at this file; the IdP serves the same bytes
	# at /idp/shibboleth.
	cat > "$SHIB_GEN/idp-metadata.xml" <<XML
<?xml version="1.0" encoding="UTF-8"?>
<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" xmlns:shibmd="urn:mace:shibboleth:metadata:1.0" entityID="${SHIB_IDP_ENTITY_ID}">
  <IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <Extensions>
      <shibmd:Scope regexp="false">e2e.example.test</shibmd:Scope>
    </Extensions>
    <KeyDescriptor use="signing">
      <ds:KeyInfo><ds:X509Data><ds:X509Certificate>${sign_body}</ds:X509Certificate></ds:X509Data></ds:KeyInfo>
    </KeyDescriptor>
    <KeyDescriptor use="encryption">
      <ds:KeyInfo><ds:X509Data><ds:X509Certificate>${enc_body}</ds:X509Certificate></ds:X509Data></ds:KeyInfo>
    </KeyDescriptor>
    <NameIDFormat>urn:oasis:names:tc:SAML:2.0:nameid-format:transient</NameIDFormat>
    <NameIDFormat>urn:oasis:names:tc:SAML:2.0:nameid-format:persistent</NameIDFormat>
    <SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="${SHIB_IDP_ORIGIN}/idp/profile/SAML2/POST/SSO"/>
    <SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="${SHIB_IDP_ORIGIN}/idp/profile/SAML2/Redirect/SSO"/>
  </IDPSSODescriptor>
</EntityDescriptor>
XML
	cp "$SHIB_GEN/idp-metadata.xml" "$SHIB_IDP_METADATA_FILE"

	# Apache htpasswd {SHA} entries: Shibboleth's HTPasswdCredentialValidator reads them.
	local sha user
	sha=$(printf '%s' "$SHIB_PASSWORD" | openssl dgst -sha1 -binary | openssl base64)
	: > "$SHIB_GEN/htpasswd.txt"
	for user in $SHIB_USERS; do
		printf '%s:{SHA}%s\n' "$user" "$sha" >> "$SHIB_GEN/htpasswd.txt"
	done
}

wait_for_shib_idp() {
	local i
	for i in $(seq 1 60); do
		curl -skf "$SHIB_IDP_ENTITY_ID" 2>/dev/null | grep -q "$SHIB_IDP_ENTITY_ID" && return 0
		sleep 3
	done
	echo "the Shibboleth IdP never published its metadata at $SHIB_IDP_ENTITY_ID" >&2
	docker compose logs --no-color --tail=120 shib-idp >&2 || true
	return 1
}

start_shibboleth_idp() {
	echo "--- fetching wordpress-shib's SP metadata for the Shibboleth IdP ---"
	curl -sf "http://localhost:8104/sso/metadata/" > "$SHIB_GEN/sp-metadata.xml"
	grep -q 'EntityDescriptor' "$SHIB_GEN/sp-metadata.xml" \
		|| { echo "wordpress-shib did not publish SP metadata" >&2; return 1; }
	# The managed keypair is made by that first request and
	# published as an encryption key: the IdP encrypts only because of it.
	grep -q 'use="encryption"' "$SHIB_GEN/sp-metadata.xml" \
		|| { echo "the SP metadata carries no encryption key (managed SP keypair)" >&2; return 1; }

	# The multi-IdP instance (8107) is a second service provider of this IdP: the
	# Shibboleth IdP is an additional IdP there (multi-idp-shibboleth.spec.js).
	# shibboleth/run-alone.sh starts no 8107: a bare descriptor stands in so the image still builds.
	if curl -sf "http://localhost:8107/sso/metadata/" > "$SHIB_GEN/sp-metadata-multiidp.xml" 2>/dev/null; then
		grep -q 'use="encryption"' "$SHIB_GEN/sp-metadata-multiidp.xml" \
			|| { echo "wordpress-multiidp's SP metadata carries no encryption key" >&2; return 1; }
	else
		echo "(no wordpress-multiidp on 8107: the second service provider is a placeholder)"
		printf '%s\n' '<?xml version="1.0"?><EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="http://localhost:8107/"><SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"/></EntityDescriptor>' > "$SHIB_GEN/sp-metadata-multiidp.xml"
	fi

	echo "--- building and starting the Shibboleth IdP ---"
	docker compose build shib-idp
	docker compose up -d shib-idp
	wait_for_shib_idp
}
