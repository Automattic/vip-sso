<?php
/**
 * wp-config for the VIP SSO load stack. VIP-shaped: the platform's pre-config
 * requires, a local VIP environment, memcached object cache through the VIP
 * drop-in (switchable, see object-cache.php), production debug settings.
 *
 * Two installs, one database. The site is chosen by Host header for web
 * requests and by LOAD_SITE for WP-CLI (bin/wp sets it):
 *   sso-single.test / single  -> prefix wps_, single site
 *   sso-multi.test  / multi   -> prefix wpm_, subdirectory multisite
 *
 * SSO is forced on both, against the harness's own test IdP: minter/ signs
 * responses with the key whose certificate is read from /keys/idp.crt here.
 * Test-only; this key never leaves the stack.
 *
 * Mounted read-only at /var/www/wp-config.php (one level above ABSPATH,
 * which WordPress checks).
 *
 * Test fixture only - never deployed. Exits unless the stack's php service
 * environment carries VIP_SSO_LOAD=1 (PA-vip-sso-109, redteam PR-07).
 */

if ( '1' !== getenv( 'VIP_SSO_LOAD' ) ) {
	exit;
}

define( 'DB_NAME', 'wordpress' );
define( 'DB_USER', 'wordpress' );
define( 'DB_PASSWORD', 'wordpress' );
define( 'DB_HOST', 'mysql' );
define( 'DB_CHARSET', 'utf8mb4' );
define( 'DB_COLLATE', '' );

// S5 with LOAD_FOUND_ROWS=1 (PA-vip-sso-040): connect with CLIENT_FOUND_ROWS,
// the driver setting under which add_option() reports a duplicate insert as
// a success. Core's wpdb passes MYSQL_CLIENT_FLAGS to mysqli_real_connect().
if ( '1' === getenv( 'LOAD_FOUND_ROWS' ) ) {
	define( 'MYSQL_CLIENT_FLAGS', MYSQLI_CLIENT_FOUND_ROWS );
}

// Fixed, test-only salts. This stack is local and disposable.
foreach ( array( 'AUTH_KEY', 'SECURE_AUTH_KEY', 'LOGGED_IN_KEY', 'NONCE_KEY', 'AUTH_SALT', 'SECURE_AUTH_SALT', 'LOGGED_IN_SALT', 'NONCE_SALT' ) as $vipsso_load_k ) {
	define( $vipsso_load_k, 'vip-sso-load-' . $vipsso_load_k );
}

$vipsso_load_host = strtolower( (string) ( $_SERVER['HTTP_HOST'] ?? '' ) );
$vipsso_load_site = '' !== $vipsso_load_host
	? ( 0 === strpos( $vipsso_load_host, 'sso-multi.test' ) ? 'multi' : 'single' )
	: ( getenv( 'LOAD_SITE' ) ?: 'single' );

if ( 'multi' === $vipsso_load_site ) {
	$table_prefix = 'wpm_';
	define( 'WP_ALLOW_MULTISITE', true );
	// MULTISITE turns on only once bin/install.sh has created the network
	// tables (wp core multisite-install writes them, then this flag file).
	if ( file_exists( '/pools/.multisite-installed' ) ) {
		define( 'MULTISITE', true );
		define( 'SUBDOMAIN_INSTALL', false );
		define( 'DOMAIN_CURRENT_SITE', 'sso-multi.test' );
		define( 'PATH_CURRENT_SITE', '/' );
		define( 'SITE_ID_CURRENT_SITE', 1 );
		define( 'BLOG_ID_CURRENT_SITE', 1 );
	}
	// The object cache is shared by both installs; keep their keys apart.
	define( 'WP_CACHE_KEY_SALT', 'multi:' );
} else {
	$table_prefix = 'wps_';
	define( 'WP_HOME', 'http://sso-single.test' );
	define( 'WP_SITEURL', 'http://sso-single.test' );
	define( 'WP_CACHE_KEY_SALT', 'single:' );
}

// VIP platform bootstrap, as wp-config does on VIP.
if ( file_exists( '/var/www/html/wp-content/mu-plugins/000-pre-vip-config/requires.php' ) ) {
	require_once '/var/www/html/wp-content/mu-plugins/000-pre-vip-config/requires.php';
}
define( 'VIP_GO_APP_ENVIRONMENT', 'local' );
define( 'VIP_GO_ENV', 'local' );
define( 'WP_ENVIRONMENT_TYPE', 'local' );
define( 'VIP_JETPACK_SKIP_LOAD', true );
// Marks this stack for code running inside WordPress: the seed scripts in seed/,
// the client mu-plugin and the object-cache shim do nothing without it, so a
// copy loaded on any other site stays inert (the e2e stack's VIP_SSO_E2E, same idea).
define( 'VIP_SSO_LOAD', true );
// S8: stand-in for VIP's edge marking Automattic-proxy traffic (it is never
// client-controllable on VIP). Same approach as tests/e2e/run.sh.
define( 'A8C_PROXIED_REQUEST', ! empty( $_SERVER['HTTP_X_LOAD_A8C_PROXIED'] ) );
define( 'WPCOM_VIP_CLIENT_MU_PLUGIN_DIR', '/var/www/html/wp-content/client-mu-plugins' );

// Memcached pool for the VIP object-cache drop-in.
$memcached_servers = array( 'default' => array( 'memcached:11211' ) );

define( 'WP_DEBUG', false );
define( 'WP_DEBUG_DISPLAY', false );
define( 'SCRIPT_DEBUG', false );
define( 'DISABLE_WP_CRON', true );
define( 'AUTOMATIC_UPDATER_DISABLED', true );
define( 'WP_AUTO_UPDATE_CORE', false );
define( 'WP_MEMORY_LIMIT', '256M' );
define( 'WP_MAX_MEMORY_LIMIT', '512M' );

/*
 * VIP SSO, forced, against the harness IdP. Identity values are fixed; the
 * certificate is whatever bin/keys.sh generated.
 */
$vipsso_load_pem = static function ( $file ) {
	$pem = @file_get_contents( $file );
	return $pem ? preg_replace( '/-----[^-]+-----|\s+/', '', $pem ) : '';
};

define( 'VIP_SAML_IDP_ENTITY_ID', 'https://idp.perf.test/' );
define( 'VIP_SAML_IDP_SSO_URL', 'https://idp.perf.test/sso' );
define( 'VIP_SAML_IDP_SLO_URL', 'https://idp.perf.test/slo' );
// Metadata that advertises the SOAP SLO binding (bin/keys.sh writes it); health.py `slo` needs it (verify 0.9.6 V1-08).
if ( is_file( '/keys/idp-metadata.xml' ) ) {
	define( 'VIP_SAML_IDP_METADATA_XML_PATH', '/keys/idp-metadata.xml' );
}
define( 'VIP_SAML_IDP_CERT', $vipsso_load_pem( '/keys/idp.crt' ) );
define( 'VIP_SAML_FORCE', true );
define( 'VIP_SAML_NAMEID_FORMAT', 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress' );
define( 'VIP_SAML_ROLE_ATTRIBUTE', 'groups' );
define( 'VIP_SAML_ROLE_MAP', '{"perf-editors":"editor","perf-authors":"author"}' );
define( 'VIP_SAML_DEFAULT_ROLE', 'subscriber' );

// S2: signed + encrypted. The IdP encrypts assertions to this SP cert.
if ( '1' === getenv( 'LOAD_CRYPTO' ) ) {
	define( 'VIP_SAML_SP_CERT', $vipsso_load_pem( '/keys/sp.crt' ) );
	define( 'VIP_SAML_SP_KEY', $vipsso_load_pem( '/keys/sp.key' ) );
	define( 'VIP_SAML_WANT_ASSERTIONS_ENCRYPTED', true );
}

// S6: roles from the VIP Dashboard (dashboard-mock), authoritative.
if ( 'dashboard' === getenv( 'LOAD_ROLE_SOURCE' ) ) {
	define( 'VIP_SAML_DASHBOARD_SYNC', true );
	define( 'VIP_SAML_DASHBOARD_API_URL', 'http://dashboard-mock:8080/graphql' );
	define( 'VIP_SAML_DASHBOARD_TOKEN', 'load-dashboard-token' );
	define( 'VIP_SAML_DASHBOARD_ORG_ID', '4242' );
	define( 'VIP_SAML_DASHBOARD_APP_ID', '77' );
	define( 'VIP_SAML_DASHBOARD_ROLE_MAP', '{"org:admin":"editor","org:member":"author"}' );
	define( 'VIP_SAML_DASHBOARD_ROLE_SOURCE', 'authoritative' );
}

if ( ! defined( 'ABSPATH' ) ) {
	define( 'ABSPATH', '/var/www/html/' );
}
require_once ABSPATH . 'wp-settings.php';
