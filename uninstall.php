<?php
/**
 * Runs when the plugin is deleted from wp-admin (a `plugins/` install; a
 * `client-mu-plugins` copy is never "deleted", so nothing runs there).
 *
 * Drops the replay and NameID claim tables and the schema marker, the managed
 * SP encryption keypair, the additional identity provider list (src/idps.php,
 * the only file that names its option), and the
 * stored data of the removed VIP Dashboard sync, and clears the plugin's
 * cron events, the cached administrator count and the census on every site of a network. The plugin
 * is gone, so there is nothing left for the claims to protect. The table
 * statements live in src/store.php, the plugin's only database access; this
 * file holds none (tests/StaticGuardsTest.php).
 *
 * Two copies (red-team 0.11.0 F-09). WordPress only deletes an inactive
 * plugin, so when the plugin's functions are already defined from other
 * files, a second copy (a `client-mu-plugins` one, say) is running on this
 * site. Loading this copy's files would then stop the request with "Cannot
 * redeclare", and the tables, options and cron events belong to the copy
 * that is still running: nothing is loaded and nothing is removed.
 *
 * @package WPVIP\SSO
 */

namespace WPVIP\SSO;

if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
	exit;
}

// Each file this script loads, with a function it defines.
$vip_sso_files = array(
	__DIR__ . '/src/store.php'          => __NAMESPACE__ . '\\Store\\uninstall',
	__DIR__ . '/src/legacy-cleanup.php' => __NAMESPACE__ . '\\LegacyCleanup\\remove_dashboard_sync_data',
	__DIR__ . '/src/idps.php'           => __NAMESPACE__ . '\\Idps\\delete_everywhere',
);

foreach ( $vip_sso_files as $vip_sso_file => $vip_sso_function ) {
	if ( ! function_exists( $vip_sso_function ) ) {
		continue;
	}

	// Defined by this copy's own file (already loaded): nothing to guard.
	if ( realpath( (string) ( new \ReflectionFunction( $vip_sso_function ) )->getFileName() ) === realpath( $vip_sso_file ) ) {
		continue;
	}

	// Another copy of the plugin is running. Its data stays.
	return;
}

require_once __DIR__ . '/src/store.php';
require_once __DIR__ . '/src/legacy-cleanup.php';
require_once __DIR__ . '/src/idps.php';

/**
 * Every cron hook the plugin schedules, by name: the files that define the
 * constants (src/security.php, src/users.php) cannot be loaded here on
 * their own. tests/UninstallTest.php fails when a hook is added to src/ and
 * not to this list.
 */
const UNINSTALL_CRON_HOOKS = array(
	'vip_sso_install_tables',         // Store\INSTALL_HOOK.
	'vip_sso_purge_replay_records',   // Security\REPLAY_PURGE_HOOK.
	'vip_sso_index_name_ids',         // Removed in 0.13.0, the NameID index migration. Kept so a leftover event is cleared.
	'vip_sso_apply_network_roles',    // Users\FANOUT_HOOK (scheduled with a user ID argument).
	'vip_simple_saml_dashboard_sync', // LegacyCleanup\CRON_HOOK.
	'vip_sso_census',                 // Census\JOB_HOOK.
);

/**
 * The 0.13.x cached count behind the settings screen notice, by name. 0.14.0
 * retired it (the notice reads the census snapshot), so nothing writes it now;
 * an upgraded site may still hold one until it expires. A transient on each
 * site in per-site mode and a site transient in network mode.
 */
const UNINSTALL_CENSUS_TRANSIENT = 'vip_sso_unbound_admins';

/**
 * The census options, by name (Census\SNAPSHOT_OPTION, PROGRESS_OPTION and
 * GENERATION_OPTION; src/census.php cannot be loaded here on its own): an
 * option on each site, and site options on a network. tests/UninstallTest.php
 * fails when the names differ.
 */
const UNINSTALL_CENSUS_OPTIONS = array( 'vip_sso_census', 'vip_sso_census_progress', 'vip_sso_census_generation' );

/**
 * The matched attribute names option (Users\ATTRIBUTES_MATCHED_OPTION),
 * an option on each site. tests/UninstallTest.php fails when
 * the names differ.
 */
const UNINSTALL_ATTRIBUTES_MATCHED_OPTION = 'vip_sso_attributes_matched';

/**
 * The rewrite self-heal marker (REWRITE_HEALED_OPTION in src/namespace.php),
 * an option on each site that healed. tests/UninstallTest.php
 * fails when the names differ.
 */
const UNINSTALL_REWRITE_HEALED_OPTION = 'vip_sso_rewrite_healed';

/**
 * The network option mirroring the main site's default role
 * (Users\MAIN_DEFAULT_ROLE_OPTION). tests/UninstallTest.php
 * fails when the names differ.
 */
const UNINSTALL_MAIN_DEFAULT_ROLE_OPTION = 'vip_sso_main_default_role';

/**
 * The user meta keys of the opt-in two-factor step (0.17.0): the pending
 * challenge record and the single-use setup pass. Written by
 * src/two-factor.php and src/two-factor-setup.php, which cannot be loaded
 * here on their own; tests/UninstallTest.php fails when the names differ.
 * User meta is one table for a whole network, so one call covers every site.
 */
const UNINSTALL_USER_META_KEYS = array( '_vip_sso_2fa_challenge', '_vip_sso_2fa_setup_pass', '_vip_sso_2fa_trust', '_vip_sso_2fa_setup_flash', '_vip_sso_2fa_confirm_flash' );

/**
 * The per-site option holding the time a site first required two-factor
 * (TwoFactor\REQUIRED_SINCE_OPTION), deleted on every site.
 * tests/UninstallTest.php fails when the names differ.
 */
const UNINSTALL_REQUIRED_SINCE_OPTION = 'vip_sso_2fa_required_since';

/** The per-site requirement fingerprint (TwoFactor\REQUIREMENT_FINGERPRINT_OPTION), deleted on every site. */
const UNINSTALL_REQUIREMENT_FP_OPTION = 'vip_sso_2fa_requirement_fp';

/** Sites per query, and the most queries, while clearing cron events on a network. */
const UNINSTALL_SITES_PAGE      = 200;
const UNINSTALL_SITES_MAX_PAGES = 50;

/**
 * Remove every event of the plugin's cron hooks on the current site,
 * whatever arguments it was scheduled with.
 */
function uninstall_clear_cron_events() {
	foreach ( UNINSTALL_CRON_HOOKS as $hook ) {
		wp_unschedule_hook( $hook );
	}
}

/**
 * Remove the two-factor step's user meta for every user: no meta_query, one
 * delete per key (the whole key, whatever the value).
 */
function uninstall_delete_two_factor_user_meta() {
	foreach ( UNINSTALL_USER_META_KEYS as $key ) {
		delete_metadata( 'user', 0, $key, '', true );
	}
}

/**
 * Remove the cached administrator count and the census: the current site's
 * transient and options, and on a network the site transient and site
 * options. Other sites of a network get
 * uninstall_delete_site_census() as their cron events are cleared.
 */
function uninstall_delete_census_transient() {
	uninstall_delete_site_census();

	if ( is_multisite() ) {
		delete_site_transient( UNINSTALL_CENSUS_TRANSIENT );

		foreach ( UNINSTALL_CENSUS_OPTIONS as $option ) {
			delete_site_option( $option );
		}

		delete_site_option( UNINSTALL_MAIN_DEFAULT_ROLE_OPTION );

		// The managed SP keypair of a network in network mode.
		Store\sp_keypair_delete_everywhere( true );

		// The additional identity providers of a network in network mode.
		Idps\delete_everywhere( true );
	}
}

/**
 * Remove the current site's census data: the 0.13.x transient and the census
 * options, plus the matched attribute names and the rewrite
 * self-heal marker, which every site of a network gets here.
 */
function uninstall_delete_site_census() {
	delete_transient( UNINSTALL_CENSUS_TRANSIENT );

	foreach ( UNINSTALL_CENSUS_OPTIONS as $option ) {
		delete_option( $option );
	}

	delete_option( UNINSTALL_ATTRIBUTES_MATCHED_OPTION );
	delete_option( UNINSTALL_REWRITE_HEALED_OPTION );
	delete_option( UNINSTALL_REQUIRED_SINCE_OPTION );
	delete_option( UNINSTALL_REQUIREMENT_FP_OPTION );

	// The managed SP keypair of this site (per-site mode and single sites).
	Store\sp_keypair_delete_everywhere();

	// The additional identity providers of this site (per-site mode and single sites).
	Idps\delete_everywhere();
}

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

// Cron events are per site: this one first, then every other site of the
// network, a page at a time and no more than UNINSTALL_SITES_MAX_PAGES
// pages (10,000 sites), so the delete request stays bounded. On a larger
// network the sites past the cap keep their events; with the plugin gone
// an event there finds no callback when it runs, which does nothing.
uninstall_clear_cron_events();
uninstall_delete_census_transient();
uninstall_delete_two_factor_user_meta();

if ( is_multisite() ) {
	$vip_sso_this_site = (int) get_current_blog_id();

	for ( $vip_sso_page = 0; $vip_sso_page < UNINSTALL_SITES_MAX_PAGES; $vip_sso_page++ ) {
		$vip_sso_sites = (array) get_sites(
			array(
				'network_id' => get_current_network_id(),
				'fields'     => 'ids',
				'number'     => UNINSTALL_SITES_PAGE,
				'offset'     => $vip_sso_page * UNINSTALL_SITES_PAGE,
				'orderby'    => 'id',
				'order'      => 'ASC',
			)
		);

		foreach ( $vip_sso_sites as $vip_sso_site ) {
			if ( (int) $vip_sso_site === $vip_sso_this_site ) {
				continue;
			}

			switch_to_blog( (int) $vip_sso_site );
			uninstall_clear_cron_events();
			uninstall_delete_site_census();
			restore_current_blog();
		}

		if ( count( $vip_sso_sites ) < UNINSTALL_SITES_PAGE ) {
			break;
		}
	}
}
