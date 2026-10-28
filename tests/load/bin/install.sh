#!/usr/bin/env bash
# Install both WordPress sites, activate VIP SSO, and record each SP's
# identity (entity ID, ACS and SLS URLs) from the running plugin into
# .pools/sp-<site>.json for the minter. Idempotent.
set -euo pipefail
HERE="$(cd "$(dirname "$0")/.." && pwd)"
W="$HERE/bin/wp"
POOLS="$HERE/.pools"
mkdir -p "$POOLS"

# MySQL's first boot restarts its server after init, and the healthcheck can
# pass in between; wait for a real connection as WordPress will make it.
for i in $(seq 1 90); do
	"$HERE/bin/dc" exec -T php php -r 'exit( @mysqli_connect( "mysql", "wordpress", "wordpress", "wordpress" ) ? 0 : 1 );' 2>/dev/null && break
	sleep 2
done

# WP-CLI runs as root in the php container, and its first error_log line would
# create php.log root-owned and unwritable for FPM (www-data), which fails
# health.py `audit` on a fresh stack (verify 0.9.6 V1-07). Create the logs first.
"$HERE/bin/dc" exec -T php sh -c 'for f in /var/log/probe/probe.log /var/log/probe/php.log; do touch "$f"; chown www-data:www-data "$f"; chmod 0664 "$f"; done'

if ! SITE=single "$W" core is-installed 2>/dev/null; then
	SITE=single "$W" core install --url=http://sso-single.test --title="SSO load single" \
		--admin_user=perf-admin --admin_password=perf-admin-pass --admin_email=perf-admin@perf.test --skip-email
fi
SITE=single "$W" plugin activate vip-sso >/dev/null
SITE=single "$W" rewrite structure '/%postname%/' --hard >/dev/null
# S8: a VIP Support account made the platform's way (vip-support mu-plugin).
SITE=single "$W" vipsupport remove-user vip-support+perf@automattic.com >/dev/null 2>&1 || true
SITE=single "$W" vipsupport create-user vip_perf_support vip-support+perf@automattic.com perf-support-pass >/dev/null
# Health check: an admin application password that must stay refused under forced SSO.
SITE=single "$W" user application-password delete perf-admin --all >/dev/null 2>&1 || true
SITE=single "$W" user application-password create perf-admin health --porcelain > "$POOLS/app-password.txt"

if [ ! -f "$POOLS/.multisite-installed" ]; then
	SITE=multi "$W" core multisite-install --url=http://sso-multi.test --title="SSO load network" \
		--admin_user=perf-admin --admin_password=perf-admin-pass --admin_email=perf-admin@perf.test \
		--skip-email --skip-config
	touch "$POOLS/.multisite-installed"
fi
SITE=multi "$W" plugin activate vip-sso --network >/dev/null
SITE=multi "$W" rewrite structure '/%postname%/' --hard >/dev/null

for site in single multi; do
	SITE=$site "$W" eval '
		$auth = \HumanMade\SimpleSaml\instance();
		if ( ! $auth ) { fwrite( STDERR, "no SAML instance\n" ); exit( 1 ); }
		$sp = $auth->getSettings()->getSPData();
		echo json_encode( [
			"entityId" => $sp["entityId"],
			"acs"      => $sp["assertionConsumerService"]["url"],
			"sls"      => $sp["singleLogoutService"]["url"] ?? "",
		] );
	' > "$POOLS/sp-$site.json"
	echo "$site SP: $(cat "$POOLS/sp-$site.json")"
done
