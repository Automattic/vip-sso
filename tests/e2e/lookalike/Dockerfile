# The look-alike IdP image (PA-vip-sso-186): one SimpleSAMLphp, four hosted IdPs.
#
# Base: the pinned WP-CLI image already in the stack's cache (build argument BASE, the
# x-idp-base anchor in docker-compose.yml): PHP 8.4 CLI on Alpine with dom, openssl,
# mbstring, intl, curl and zlib. SimpleSAMLphp 2.5 needs PHP 8.3 or newer (typed class
# constants), which the stack's PHP 8.2 WordPress image cannot run. The server is PHP's
# built-in one, which is plenty for a test IdP and needs no Apache.
#
# SimpleSAMLphp: the official "-full" release tarball (vendor included), fetched by
# version and verified against the SHA-256 in ssp.pin. No third-party SimpleSAMLphp
# image. THIS BUILD NEEDS NETWORK ONCE (the tarball download); afterwards Docker's
# build cache serves it, and no run reaches out. Bump the pin on purpose with
# pin-simplesamlphp.sh, after a green run.
ARG BASE
FROM ${BASE}

USER root
COPY ssp.pin /tmp/ssp.pin
RUN set -eu; \
	. /tmp/ssp.pin; \
	if [ "${SSP_SHA256}" = "UNPINNED" ]; then \
		echo "SimpleSAMLphp is not pinned: run tests/e2e/lookalike/pin-simplesamlphp.sh once, online, and commit ssp.pin" >&2; \
		exit 1; \
	fi; \
	curl -fsSL -o /tmp/ssp.tgz "https://github.com/simplesamlphp/simplesamlphp/releases/download/v${SSP_VERSION}/simplesamlphp-${SSP_VERSION}-full.tar.gz"; \
	echo "${SSP_SHA256}  /tmp/ssp.tgz" | sha256sum -c -; \
	mkdir -p /var/simplesaml; \
	tar -xzf /tmp/ssp.tgz -C /var/simplesaml --strip-components=1; \
	rm -f /tmp/ssp.tgz /tmp/ssp.pin; \
	test -f /var/simplesaml/public/module.php

# Test configuration. Nothing here is a secret: the keys are generated at start.
COPY ssp/config/ /var/simplesaml/config/
COPY ssp/metadata/ /var/simplesaml/metadata/
COPY lib/ /var/lookalike/lib/
COPY web/ /var/lookalike/web/
COPY entrypoint.sh /usr/local/bin/lookalike-entrypoint

# The server's document root holds two links: /simplesaml (SimpleSAMLphp's public
# directory) and /lookalike (the test-only scripts). PHP's built-in server resolves
# /simplesaml/module.php/<path> to module.php with PATH_INFO, as Apache does.
RUN set -eu; \
	chmod +x /usr/local/bin/lookalike-entrypoint; \
	mkdir -p /srv/www /var/lookalike/modes /var/simplesaml/cert /tmp/simplesaml; \
	ln -s /var/simplesaml/public /srv/www/simplesaml; \
	ln -s /var/lookalike/web /srv/www/lookalike; \
	chown -R www-data:www-data /var/lookalike/modes /var/simplesaml/cert /tmp/simplesaml

USER www-data
ENV SIMPLESAMLPHP_CONFIG_DIR=/var/simplesaml/config PHP_CLI_SERVER_WORKERS=4
EXPOSE 8220
ENTRYPOINT ["/usr/local/bin/lookalike-entrypoint"]
