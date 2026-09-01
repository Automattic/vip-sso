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
	'wpsimplesaml_idp_metadata_xml',
	'wpsimplesaml_idp_metadata',
	'wpsimplesaml_network_activated',
	'wpsimplesaml_match_user',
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

// Users\reapply_roles_on_login() (src/users.php) depends on
// wpsimplesaml_match_user firing unconditionally on every authentication,
// before the new-user-creation branch - not just on the hook existing, but
// on it running early enough to reach existing users too. A hook-name scan
// alone can't tell "moved inside the creation branch" from "unchanged"; this
// approximates it by requiring the actual DISPATCH call sites (apply_filters
// / do_action - not the add_action() registration in bootstrap(), which
// always textually precedes both and would make any ordering check here
// meaningless) to stay in the same relative order they're in today.
// Heuristic, not proof - same honesty level as the rest of this script -
// but it catches the specific regression this shim is exposed to that a
// bare existence check would miss.
$match_user_call   = strpos( $source, "apply_filters( 'wpsimplesaml_match_user'" );
$user_created_call = strpos( $source, "do_action( 'wpsimplesaml_user_created'" );

if ( false !== $match_user_call && false !== $user_created_call && $match_user_call > $user_created_call ) {
	$missing[] = 'order: wpsimplesaml_match_user now dispatches after wpsimplesaml_user_created - Users\\reapply_roles_on_login() (src/users.php) assumes it fires first, unconditionally, for every login';
}

if ( $missing ) {
	fwrite( STDERR, "Upstream contract BROKEN. Missing:\n  - " . implode( "\n  - ", $missing ) . "\n" );
	fwrite( STDERR, "Do not patch vendor/. Adapt src/ or contribute the hook back upstream.\n" );
	exit( 1 );
}

echo 'Upstream contract OK (' . count( $required_hooks ) . ' hooks, ' . count( $required_strings ) . " structural checks, 1 ordering check).\n";
exit( 0 );
