# The look-alike IdP image (PA-vip-sso-186): one SimpleSAMLphp, four hosted IdPs.
#
# Base: the stack's own pinned WordPress image (build argument BASE, from the
# x-wp-image anchor in docker-compose.yml). It already carries Apache, PHP 8.2 and
# the extensions SimpleSAMLphp needs (dom, mbstring, openssl, intl, curl), so no
# second base image is pulled and no package is installed. WordPress itself is never
# started: the entrypoint below replaces the WordPress one.
#
# SimpleSAMLphp: the official "-full" release tarball (vendor included), fetched by
# version and verified against the SHA-256 in ssp.pin. No third-party SimpleSAMLphp
# image. THIS BUILD NEEDS NETWORK ONCE (the tarball download); afterwards Docker's
# build cache serves it, and no run reaches out. Bump the pin on purpose with
# pin-simplesamlphp.sh, after a green run.
ARG BASE
FROM ${BASE}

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
COPY apache.conf /etc/apache2/sites-available/lookalike.conf
COPY entrypoint.sh /usr/local/bin/lookalike-entrypoint

RUN set -eu; \
	sed -i 's/^Listen 80$/Listen 8220/' /etc/apache2/ports.conf; \
	a2dissite 000-default; \
	a2ensite lookalike; \
	chmod +x /usr/local/bin/lookalike-entrypoint; \
	mkdir -p /var/lookalike/modes /var/simplesaml/cert /tmp/simplesaml; \
	chown -R www-data:www-data /var/lookalike/modes /tmp/simplesaml

EXPOSE 8220
ENTRYPOINT ["/usr/local/bin/lookalike-entrypoint"]
CMD ["apache2-foreground"]
