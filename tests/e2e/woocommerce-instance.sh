#!/usr/bin/env bash
# The shop instance (wordpress-shop / cli-shop on 8108), kept out of run.sh like
# defaults-instance.sh. Sourced by run.sh after VIP_CONFIG, IDP_CONFIG, SCRIPT_DIR and
# WORK are defined; it defines WORDPRESS_CONFIG_EXTRA_SHOP, fetch_woocommerce() and
# setup_shop() and runs nothing itself.
#
# What it is for: a site that lets people make WordPress accounts outside SSO. WooCommerce
# is active with "Allow customers to create an account on the 'My account' page" on, the
# password chosen by the customer at registration (so the customer is signed in at once
# and the spec knows the password), and account creation at checkout on. SSO is the
# optional "SSO Login" link with one role mapping (CMS-Editors to editor), binding mode
# at its default. shop-first-sign-in-bind.spec.js (PA-vip-sso-234) registers an
# employee's address as a stranger, then signs the employee in with SSO.
#
# WooCommerce itself: the release pinned in woocommerce/woocommerce.pin (version and the
# SHA-256 of the zip from downloads.wordpress.org). It is fetched ONCE, at stack build,
# by fetch_woocommerce() into tests/e2e/.woocommerce (gitignored) and mounted read-only
# into the web container and its sidecar. No test makes an outbound request: the
# instance blocks external HTTP (WP_HTTP_BLOCK_EXTERNAL) except localhost, WooCommerce's
# tracking and marketplace suggestions are off, and WP-Cron is off (no loopback spawn,
# no Action Scheduler queue runner), so mail and background jobs never run.

WC_DIR="$SCRIPT_DIR/.woocommerce"

# shellcheck disable=SC2034
export WORDPRESS_CONFIG_EXTRA_SHOP="
${VIP_CONFIG}
${IDP_CONFIG}
define( 'VIP_SAML_ROLE_MAP', '{\"CMS-Editors\":\"editor\"}' );
define( 'VIP_SAML_MANAGE_ROLES', true );
define( 'DISABLE_WP_CRON', true );
define( 'WP_HTTP_BLOCK_EXTERNAL', true );
define( 'WP_ACCESSIBLE_HOSTS', 'localhost,*.localhost' );
"

# Stack build step (network, once per pin): download the pinned zip, refuse it unless its
# SHA-256 is the committed one, unpack it. A later run with the same pin finds the unpacked
# copy and downloads nothing.
fetch_woocommerce() {
	# shellcheck disable=SC1091
	. "$SCRIPT_DIR/woocommerce/woocommerce.pin"
	echo "--- WooCommerce ${WC_VERSION} (pinned, SHA-256 ${WC_SHA256:0:12}) ---"
	if [ "$(cat "$WC_DIR/.sha256" 2>/dev/null || true)" = "$WC_SHA256" ] && [ -f "$WC_DIR/woocommerce/woocommerce.php" ]; then
		echo "already unpacked in tests/e2e/.woocommerce"
		return 0
	fi
	local zip="$WORK/woocommerce.zip" got
	curl -fsSL -o "$zip" "https://downloads.wordpress.org/plugin/woocommerce.${WC_VERSION}.zip" \
		|| { echo "could not download WooCommerce ${WC_VERSION}; build the stack where wordpress.org is reachable once" >&2; return 1; }
	got=$(python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest())' "$zip")
	if [ "$got" != "$WC_SHA256" ]; then
		echo "WooCommerce ${WC_VERSION} zip has SHA-256 ${got}, not the pinned ${WC_SHA256}; refusing it" >&2
		return 1
	fi
	rm -rf "$WC_DIR"
	mkdir -p "$WC_DIR/extract"
	python3 -m zipfile -e "$zip" "$WC_DIR/extract"
	[ -f "$WC_DIR/extract/woocommerce/woocommerce.php" ] || { echo "the WooCommerce zip has no woocommerce/woocommerce.php" >&2; return 1; }
	mv "$WC_DIR/extract/woocommerce" "$WC_DIR/woocommerce"
	rmdir "$WC_DIR/extract"
	printf '%s\n' "$WC_SHA256" > "$WC_DIR/.sha256"
}

# WordPress core and the plugin through the shared single-site setup, then WooCommerce
# and the settings the spec relies on. Runs in the parallel install step.
setup_shop() {
	setup_single_site cli-shop 8108
	# WooCommerce states the oldest WordPress it runs on. On an older core (the CI floor leg)
	# the shop cannot exist: record why, so the spec skips with that reason, and stop here.
	local wc_needs wp_has
	wc_needs=$(sed -n 's/^[ *]*Requires at least: *\([0-9.]*\).*/\1/p' "$WC_DIR/woocommerce/woocommerce.php" | head -n 1)
	wp_has=$(wpcli cli-shop core version | tr -d '\r\n')
	if [ -n "$wc_needs" ] && [ "$(printf '%s\n%s\n' "$wc_needs" "$wp_has" | sort -V | head -n 1)" != "$wc_needs" ]; then
		echo "WooCommerce ${WC_VERSION} requires WordPress ${wc_needs}; this core is ${wp_has}. The shop spec skips."
		wpcli cli-shop option update vip_sso_e2e_shop_unsupported "WooCommerce ${WC_VERSION} requires WordPress ${wc_needs}; this core is ${wp_has}"
		return 0
	fi
	wpcli cli-shop plugin activate woocommerce
	# The store pages (My account, Cart, Checkout, Shop); a no-op for any that exist.
	wpcli cli-shop eval 'WC_Install::create_pages();'
	# Classic checkout: the shortcode page, not the block checkout (the spec fills the form's fields).
	local checkout_id
	checkout_id=$(wpcli cli-shop option get woocommerce_checkout_page_id | tr -d '\r\n')
	wpcli cli-shop post update "$checkout_id" --post_content='[woocommerce_checkout]'

	# A new store starts in "coming soon" mode, which hides the pages from visitors.
	wpcli cli-shop option update woocommerce_coming_soon no
	wpcli cli-shop option update woocommerce_store_pages_only no
	# Nothing phones home, and no onboarding screen sits in front of wp-admin.
	wpcli cli-shop option update woocommerce_allow_tracking no
	wpcli cli-shop option update woocommerce_show_marketplace_suggestions no
	wpcli cli-shop option update woocommerce_onboarding_profile '{"skipped":true}' --format=json
	# WooCommerce 11.4.1 deprecated woocommerce_task_list_hidden (updating it errors on a clean install);
	# it keeps the hidden lists in woocommerce_task_list_hidden_lists. Non-fatal: it only hides a wp-admin banner.
	wpcli cli-shop option update woocommerce_task_list_hidden_lists '["setup"]' --format=json || true
	wpcli cli-shop transient delete _wc_activation_redirect || true
	# One country without a required state field keeps the checkout form short.
	wpcli cli-shop option update woocommerce_default_country GB
	wpcli cli-shop option update woocommerce_allowed_countries specific
	wpcli cli-shop option update woocommerce_specific_allowed_countries '["GB"]' --format=json
	# The two routes under test: account creation on My account (the customer sets the password
	# and is signed in at once) and at checkout (guest checkout stays on).
	wpcli cli-shop option update woocommerce_enable_myaccount_registration yes
	wpcli cli-shop option update woocommerce_registration_generate_password no
	wpcli cli-shop option update woocommerce_registration_generate_username yes
	wpcli cli-shop option update woocommerce_enable_signup_and_login_from_checkout yes
	wpcli cli-shop option update woocommerce_enable_guest_checkout yes
	# Check payments: needs no shipping method and no outside service.
	wpcli cli-shop option update woocommerce_cheque_settings '{"enabled":"yes","title":"Check payments"}' --format=json
	# One virtual product, so checkout asks for no shipping address.
	if [ "$(wpcli cli-shop post list --post_type=product --name=e2e-widget --format=count | tr -d '\r\n')" = "0" ]; then
		wpcli cli-shop wc product create --name="E2E widget" --slug=e2e-widget --type=simple \
			--regular_price=5 --virtual=true --status=publish --user=e2e-admin --porcelain
	fi
	wpcli cli-shop rewrite flush --hard
}
