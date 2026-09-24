# PHP-FPM image for the VIP SSO load stack. Base: official WordPress FPM image
# (PHP 8.3 + opcache + gd + imagick + mysqli). Adds what VIP runs and the
# official image lacks: the memcached PECL extension (the VIP object-cache
# drop-in uses it), APCu, and WP-CLI for seeding and the cron runner.
ARG BASE=wordpress:php8.2-fpm
FROM ${BASE}
RUN set -eux; \
    apt-get update; \
    apt-get install -y --no-install-recommends libmemcached-dev zlib1g-dev libssl-dev default-mysql-client procps less; \
    pecl install memcached-3.3.0 apcu-5.1.24; \
    docker-php-ext-enable memcached apcu; \
    curl -fsSL -o /usr/local/bin/wp https://github.com/wp-cli/wp-cli/releases/download/v2.12.0/wp-cli-2.12.0.phar; \
    chmod +x /usr/local/bin/wp; \
    rm -rf /var/lib/apt/lists/* /tmp/pear
COPY php.ini /usr/local/etc/php/conf.d/zz-load.ini
COPY www.conf /usr/local/etc/php-fpm.d/zz-www.conf
