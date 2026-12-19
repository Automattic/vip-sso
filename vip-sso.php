<?php
/**
 * Plugin Name: VIP SSO
 * Description: WordPress VIP integration layer for Human Made's WP Simple SAML. All configuration via environment variables or constants; zero modifications to the upstream plugin.
 * Version: 0.18.1
 * Author: WordPress VIP
 * License: GPL-3.0-or-later
 * Requires PHP: 8.2
 * Requires at least: 6.9
 * Update URI: false
 *
 * Loads the vendored upstream plugin (humanmade/wp-simple-saml) and then the
 * VIP layer, which drives upstream exclusively through its public filters.
 * Upstream code under vendor/ must never be edited; see docs/DESIGN.md.
 */

namespace WPVIP\SSO;

const VERSION    = '0.18.1';
const PLUGIN_DIR = __DIR__;

// Detection constant for the Integrations Center: the platform-side
// integration class (platform/class-vip-sso-integration.php) uses
// this in is_loaded() to avoid double-loading when the package is already
// present in customer code. Mirrors the SAFE_PUBLISH_LOADED pattern.
if ( ! defined( 'VIP_SSO_LOADED' ) ) {
	define( 'VIP_SSO_LOADED', true );
}

if ( file_exists( __DIR__ . '/vendor/autoload.php' ) ) {
	require_once __DIR__ . '/vendor/autoload.php';
}

$vip_sso_upstream = __DIR__ . '/vendor/humanmade/wp-simple-saml/plugin.php';

if ( ! file_exists( $vip_sso_upstream ) ) {
	error_log( 'vip-sso: upstream plugin missing. Run `composer install` in ' . __DIR__ ); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- operator notice before the plugin's own code (log_event()) is loaded.
	return;
}

// Before upstream registers its WP-CLI commands: `wp simple-saml response`
// parses pasted XML unsafely and is removed (src/upstream-cli.php).
if ( defined( 'WP_CLI' ) && WP_CLI ) {
	require_once __DIR__ . '/src/upstream-cli.php';
	UpstreamCli\bootstrap();
}

require_once $vip_sso_upstream;

require_once __DIR__ . '/src/namespace.php';
require_once __DIR__ . '/src/config.php';
require_once __DIR__ . '/src/sp-metadata.php';
require_once __DIR__ . '/src/store.php';
require_once __DIR__ . '/src/sp-key.php';
require_once __DIR__ . '/src/sp-signing-key.php';
require_once __DIR__ . '/src/security.php';
require_once __DIR__ . '/src/two-factor.php';
require_once __DIR__ . '/src/two-factor-setup.php';
require_once __DIR__ . '/src/sign-in-binding.php';
require_once __DIR__ . '/src/audience-binding.php';
require_once __DIR__ . '/src/covering-signature.php';
require_once __DIR__ . '/src/support.php';
require_once __DIR__ . '/src/login.php';
require_once __DIR__ . '/src/delegation.php';
require_once __DIR__ . '/src/users.php';
require_once __DIR__ . '/src/identity.php';
require_once __DIR__ . '/src/idps.php';
require_once __DIR__ . '/src/census.php';
require_once __DIR__ . '/src/admin.php';
require_once __DIR__ . '/src/idp-trust.php';
require_once __DIR__ . '/src/admin-idps.php';
require_once __DIR__ . '/src/settings-fields.php';
require_once __DIR__ . '/src/upstream-settings.php';
require_once __DIR__ . '/src/telemetry.php';
require_once __DIR__ . '/src/abilities.php';
require_once __DIR__ . '/src/legacy-cleanup.php';
require_once __DIR__ . '/src/preflight.php';
require_once __DIR__ . '/src/jetpack.php';

if ( defined( 'WP_CLI' ) && WP_CLI ) {
	require_once __DIR__ . '/src/class-cli.php';
	require_once __DIR__ . '/src/class-two-factor-cli.php';
	\WP_CLI::add_command( 'vip-sso', __NAMESPACE__ . '\\CLI' );
	require_once __DIR__ . '/src/class-cli-idp.php';
	\WP_CLI::add_command( 'vip-sso idp', __NAMESPACE__ . '\\CLI_Idp' );
	\WP_CLI::add_command( 'vip-sso two-factor', __NAMESPACE__ . '\\Two_Factor_CLI' );
}

// Creates the replay and NameID claim tables (src/store.php). Not enough on
// its own: a client-mu-plugins install never fires it, so the main site's
// init and `wp vip-sso install-tables` cover that.
register_activation_hook( __FILE__, __NAMESPACE__ . '\\activate' );

bootstrap();
Admin\admin_bootstrap();
IdpTrust\bootstrap();
AdminIdps\bootstrap();
UpstreamSettings\bootstrap();
Delegation\bootstrap();
Telemetry\bootstrap();
Abilities\bootstrap();
SpKey\bootstrap();
// At file load, ahead of Jetpack's first signature check (plugins_loaded 2).
Jetpack\bootstrap();
