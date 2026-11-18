# The e2e cache instance's image (wordpress-cache and cli-cache, PA-vip-sso-175).
#
# Why a build and not an image: VIP's object-cache drop-in uses the memcached
# PHP extension, which neither pinned WordPress image carries. An extension
# built on another PHP patch release does not load (verify 0.13.1 r3 V3-07: a
# memcached.so built on PHP 8.2.35 fails on 8.2.33 with `undefined symbol:
# smart_str_ferealloc`). So the extension is compiled here, on the same pinned
# base the other instances run, and cannot disagree with it.
#
# Both images come from docker-compose.yml as build arguments, so the digests
# live in one place (the x-wp-image and x-cli-image anchors). The memcached
# extension version is pinned below. Debian's libmemcached comes from the
# base image's own release, as of the build.
#
# WP-CLI is copied from the pinned cli image, so the web container and the
# sidecar run the same PHP and the same extension. The sidecar needs it: a
# WP-CLI process that cannot load the extension has no persistent cache, which
# is the one thing this instance exists to have.
ARG BASE
ARG CLI

FROM ${CLI} AS wpcli

FROM ${BASE}
RUN set -eux; \
	apt-get update; \
	apt-get install -y --no-install-recommends libmemcached-dev zlib1g-dev; \
	pecl install memcached-3.3.0; \
	docker-php-ext-enable memcached; \
	rm -rf /var/lib/apt/lists/* /tmp/pear; \
	php -r 'exit( extension_loaded( "memcached" ) && class_exists( "Memcached" ) ? 0 : 1 );'
COPY --from=wpcli /usr/local/bin/wp /usr/local/bin/wp
RUN wp --allow-root --info >/dev/null
