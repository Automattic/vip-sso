#!/bin/sh
# Look-alike IdP entrypoint (PA-vip-sso-186). Generates one throwaway signing key and
# certificate per hosted IdP at every start, the way Keycloak regenerates its realm
# keys, so no key is ever committed. run.sh reads the certificates from here.
set -eu
CERT=/var/simplesaml/cert
mkdir -p "$CERT" /var/lookalike/modes /tmp/simplesaml
for idp in entra adfs google auth0; do
	if [ ! -f "$CERT/$idp.key" ]; then
		openssl req -x509 -newkey rsa:2048 -keyout "$CERT/$idp.key" -out "$CERT/$idp.crt" \
			-days 2 -nodes -subj "/CN=lookalike-$idp" >/dev/null 2>&1
	fi
done
# Apache (www-data) reads the keys and writes the mode files.
chown -R www-data:www-data "$CERT" /var/lookalike/modes /tmp/simplesaml
chmod 600 "$CERT"/*.key
exec docker-php-entrypoint "$@"
