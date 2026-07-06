<?php
/**
 * Upstream contract check.
 *
 * The VIP layer talks to wp-simple-saml exclusively through the hooks and
 * entry points listed here. This script scans the vendored upstream source
 * and fails (exit 1) if any of them disappear, so a version bump of
 * humanmade/wp-simple-saml turns into a red CI run instead of a broken
 * login flow in production.
 *
 * Run: php bin/check-upstream-contract.php [path-to-upstream]
 */

$upstream = $argv[1] ?? dirname( __DIR__ ) . '/vendor/humanmade/wp-simple-saml';

if ( ! is_dir( $upstream ) ) {
	fwrite( STDERR, "Upstream not found at {$upstream}. Run composer install first.\n" );
	exit( 2 );
}

// Hooks the VIP layer attaches to (filters and actions).
$required_hooks = [
	'wpsimplesaml_config',
	'wpsimplesaml_force',
	'wpsimplesaml_log_in_link',
	'wpsimplesaml_allowed_hosts',
	'wpsimplesaml_attribute_mapping',
	'wpsimplesaml_manage_roles',
	'wpsimplesaml_map_role',
	'wpsimplesaml_add_users_to_site',
	'wpsimplesaml_user_created',
	'wpsimplesaml_idp_metadata_xml_path',
	'wpsimplesaml_idp_metadata',
	'wpsimplesaml_network_activated',
];

// Structural expectations: endpoint registration and bootstrap entry.
$required_strings = [
	"add_rewrite_endpoint( 'sso'"     => 'sso rewrite endpoint registration',
	'function instance('              => 'HumanMade\\SimpleSaml\\instance() factory',
	'function bootstrap('             => 'HumanMade\\SimpleSaml\\bootstrap() entry',
	'wpsimplesaml_action_'            => 'dynamic sso action dispatch',
];

$source = '';

// Skip upstream's own nested vendor dir (php-saml etc.), but only that one;
// the upstream package itself legitimately lives under OUR vendor/.
$upstream_vendor = rtrim( $upstream, '/' ) . '/vendor/';

$iterator = new RecursiveIteratorIterator( new RecursiveDirectoryIterator( $upstream ) );

foreach ( $iterator as $file ) {
	if ( $file->isFile()
		&& 'php' === $file->getExtension()
		&& 0 !== strpos( $file->getPathname(), $upstream_vendor )
	) {
		$source .= file_get_contents( $file->getPathname() );
	}
}

if ( '' === $source ) {
	fwrite( STDERR, "No upstream PHP source found under {$upstream}.\n" );
	exit( 2 );
}

$missing = [];

foreach ( $required_hooks as $hook ) {
	if ( false === strpos( $source, "'" . $hook . "'" ) && false === strpos( $source, '"' . $hook . '"' ) ) {
		$missing[] = "hook: {$hook}";
	}
}

foreach ( $required_strings as $needle => $label ) {
	if ( false === strpos( $source, $needle ) ) {
		$missing[] = "structure: {$label}";
	}
}

if ( $missing ) {
	fwrite( STDERR, "Upstream contract BROKEN. Missing:\n  - " . implode( "\n  - ", $missing ) . "\n" );
	fwrite( STDERR, "Do not patch vendor/. Adapt src/ or contribute the hook back upstream.\n" );
	exit( 1 );
}

echo 'Upstream contract OK (' . count( $required_hooks ) . ' hooks, ' . count( $required_strings ) . " structural checks).\n";
exit( 0 );
