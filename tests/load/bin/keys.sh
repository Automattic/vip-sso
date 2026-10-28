#!/usr/bin/env bash
# Test-only keypairs: the harness IdP's signing key (minter/) and the SP's
# cert and key (S2, encrypted assertions). Kept in tests/load/.keys
# (gitignored), created once.
set -euo pipefail
K="$(cd "$(dirname "$0")/.." && pwd)/.keys"
mkdir -p "$K"
for who in idp sp; do
	[ -f "$K/$who.key" ] && continue
	openssl req -x509 -newkey rsa:2048 -sha256 -nodes -days 3650 \
		-keyout "$K/$who.key" -out "$K/$who.crt" -subj "/CN=vip-sso-load-$who" >/dev/null 2>&1
	echo "generated $who keypair"
done
chmod 644 "$K"/*

# The harness IdP's metadata document. It lists the SOAP SingleLogoutService
# the way a back-channel IdP does, so the plugin's 0.9.2 gate (the SOAP branch
# of /sso/sls runs only when the IdP advertises it) lets health.py's `slo`
# check through. Regenerated every run from the current idp.crt; wp-config.php
# points VIP_SAML_IDP_METADATA_XML_PATH at it.
IDP_CERT="$(grep -v -- '-----' "$K/idp.crt" | tr -d '\n\r ')"
cat > "$K/idp-metadata.xml" <<XML
<?xml version="1.0"?>
<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="https://idp.perf.test/">
  <md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <md:KeyDescriptor use="signing">
      <ds:KeyInfo><ds:X509Data><ds:X509Certificate>${IDP_CERT}</ds:X509Certificate></ds:X509Data></ds:KeyInfo>
    </md:KeyDescriptor>
    <md:SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.perf.test/slo"/>
    <md:SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:SOAP" Location="https://idp.perf.test/slo-soap"/>
    <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.perf.test/sso"/>
  </md:IDPSSODescriptor>
</md:EntityDescriptor>
XML
chmod 644 "$K/idp-metadata.xml"
