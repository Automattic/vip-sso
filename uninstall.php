<?php
/**
 * Runs when the plugin is deleted from wp-admin (a `plugins/` install; a
 * `client-mu-plugins` copy is never "deleted", so nothing runs there).
 *
 * Drops the replay and NameID claim tables and the schema marker, and the
 * stored data of the removed VIP Dashboard sync. The plugin
 * is gone, so there is nothing left for the claims to protect. The table
 * statements live in src/store.php, the plugin's only database access; this
 * file holds none (tests/StaticGuardsTest.php).
 *
 * @package WPVIP\SSO
 */

namespace WPVIP\SSO;

if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
	exit;
}

require_once __DIR__ . '/src/store.php';
require_once __DIR__ . '/src/legacy-cleanup.php';

Store\uninstall();

// The schema marker is a main-site option.
$vip_sso_switched = is_multisite() && ! is_main_site();

if ( $vip_sso_switched ) {
	switch_to_blog( get_main_site_id() );
}

delete_option( Store\VERSION_OPTION );

// The removed VIP Dashboard sync's options and cron event.
LegacyCleanup\remove_dashboard_sync_data();

if ( $vip_sso_switched ) {
	restore_current_blog();
}

wp_clear_scheduled_hook( Store\INSTALL_HOOK );
