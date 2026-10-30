<?php
/**
 * Removes what the VIP Dashboard organization sync left behind.
 *
 * The sync was removed in 0.12.0 (PA-vip-sso-137): it needed an Organization
 * Admin token and stored every member's email and roles. Nothing reads or
 * writes these any more, so activation and uninstall delete them. Options go
 * through the options API; this file holds no database access of its own
 * (tests/StaticGuardsTest.php keeps raw SQL in src/store.php).
 *
 * Loaded by vip-sso.php and uninstall.php, so it must define functions only.
 *
 * @package WPVIP\SSO
 */

namespace WPVIP\SSO\LegacyCleanup;

/** The stored organization snapshot (IdP record and enforce_sso). */
const SNAPSHOT_OPTION = 'vip_simple_saml_dashboard_snapshot';

/** The stored member role index (emails with organization and app roles). */
const ROLES_OPTION = 'vip_simple_saml_dashboard_roles';

/** The hourly sync cron event. */
const CRON_HOOK = 'vip_simple_saml_dashboard_sync';

/**
 * Delete both options, as site options and as network options, and unschedule
 * the sync event. Safe to run any number of times.
 */
function remove_dashboard_sync_data() {
	foreach ( array( SNAPSHOT_OPTION, ROLES_OPTION ) as $option ) {
		delete_option( $option );
		delete_site_option( $option );
	}

	wp_clear_scheduled_hook( CRON_HOOK );
}
