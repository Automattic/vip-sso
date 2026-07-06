<?php
/**
 * Plugin Name: VIP Simple SAML
 * Description: WordPress VIP integration layer for Human Made's WP Simple SAML. All configuration via environment variables or constants; zero modifications to the upstream plugin.
 * Version: 0.1.0
 * Author: WordPress VIP
 * License: GPL-3.0-or-later
 *
 * Loads the vendored upstream plugin (humanmade/wp-simple-saml) and then the
 * VIP layer, which drives upstream exclusively through its public filters.
 * Upstream code under vendor/ must never be edited; see docs/DESIGN.md.
 */

namespace WPVIP\SimpleSaml;

const VERSION    = '0.1.0';
const PLUGIN_DIR = __DIR__;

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

if ( defined( 'WP_CLI' ) && WP_CLI ) {
	require_once __DIR__ . '/src/class-cli.php';
	\WP_CLI::add_command( 'vip-saml', __NAMESPACE__ . '\\CLI' );
}

bootstrap();
Admin\admin_bootstrap();
