#!/bin/sh
# Look-alike IdP entrypoint (PA-vip-sso-186). Generates one throwaway signing key and
# certificate per hosted IdP at every start, the way Keycloak regenerates its realm
# keys, so no key is ever committed. run.sh reads the certificates from here. Then
# serves SimpleSAMLphp and the test-only scripts on 8220 with PHP's built-in server;
# every virtual host name (entra.localhost, ...) reaches it, and SimpleSAMLphp picks
# the hosted IdP from the Host header.
set -eu
CERT=/var/simplesaml/cert
for idp in entra adfs google auth0; do
	if [ ! -f "$CERT/$idp.key" ]; then
		openssl req -x509 -newkey rsa:2048 -keyout "$CERT/$idp.key" -out "$CERT/$idp.crt" \
			-days 2 -nodes -subj "/CN=lookalike-$idp" >/dev/null 2>&1
	fi
done
chmod 600 "$CERT"/*.key
exec php -S 0.0.0.0:8220 -t /srv/www
