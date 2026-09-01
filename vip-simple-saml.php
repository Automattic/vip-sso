<?php
/**
 * Plugin Name: VIP Simple SAML
 * Description: WordPress VIP integration layer for Human Made's WP Simple SAML. All configuration via environment variables or constants; zero modifications to the upstream plugin.
 * Version: 0.1.0
 * Author: WordPress VIP
 * License: GPL-3.0-or-later
 * Requires PHP: 8.2
 * Requires at least: 6.9
 *
 * Loads the vendored upstream plugin (humanmade/wp-simple-saml) and then the
 * VIP layer, which drives upstream exclusively through its public filters.
 * Upstream code under vendor/ must never be edited; see docs/DESIGN.md.
 */

namespace WPVIP\SimpleSaml;

const VERSION    = '0.1.0';
const PLUGIN_DIR = __DIR__;

// Detection constant for the Integrations Center: the platform-side
// integration class (platform/class-vip-simple-saml-integration.php) uses
// this in is_loaded() to avoid double-loading when the package is already
// present in customer code. Mirrors the SAFE_PUBLISH_LOADED pattern.
if ( ! defined( 'VIP_SIMPLE_SAML_LOADED' ) ) {
	define( 'VIP_SIMPLE_SAML_LOADED', true );
}

if ( file_exists( __DIR__ . '/vendor/autoload.php' ) ) {
	require_once __DIR__ . '/vendor/autoload.php';
}

$upstream = __DIR__ . '/vendor/humanmade/wp-simple-saml/plugin.php';

if ( ! file_exists( $upstream ) ) {
	error_log( 'vip-simple-saml: upstream plugin missing. Run `composer install` in ' . __DIR__ );
	return;
}

require_once $upstream;

require_once __DIR__ . '/src/namespace.php';
require_once __DIR__ . '/src/config.php';
require_once __DIR__ . '/src/security.php';
require_once __DIR__ . '/src/users.php';
require_once __DIR__ . '/src/admin.php';
require_once __DIR__ . '/src/telemetry.php';
require_once __DIR__ . '/src/abilities.php';

if ( defined( 'WP_CLI' ) && WP_CLI ) {
	require_once __DIR__ . '/src/class-cli.php';
	\WP_CLI::add_command( 'vip-saml', __NAMESPACE__ . '\\CLI' );
}

bootstrap();
Admin\admin_bootstrap();
Telemetry\bootstrap();
Abilities\bootstrap();
