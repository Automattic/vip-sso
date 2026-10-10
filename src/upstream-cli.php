<?php
/**
 * Removes upstream's `wp simple-saml response` WP-CLI command.
 *
 * wp-simple-saml registers `wp simple-saml response` (inc/class-response-command.php),
 * whose `decode` subcommand loads operator-supplied XML with a bare
 * DOMDocument::loadXML(), so a DOCTYPE with internal entities in a pasted
 * response is expanded on the container. VIP SSO does not replace it:
 * `wp vip-sso status`, `wp vip-sso preflight` and the audit log cover what
 * support needs, and php-saml parses real responses with DOCTYPE refusal.
 *
 * The rest of `wp simple-saml` (`attribute_map`, `metadata`) is left as is.
 *
 * Removal happens after WP-CLI adds the command, through the public
 * CompositeCommand::remove_subcommand(), so nothing is printed on every
 * `wp` run. On a WP-CLI without that method the addition is aborted instead,
 * which WP-CLI reports with a warning; the command is unavailable either way.
 * Both hooks must be added before upstream's plugin.php runs (vip-sso.php
 * loads this file first). If upstream was loaded earlier, WP-CLI runs a hook
 * added for an event that already fired at once, so the removal still holds.
 *
 * bin/check-upstream-contract.php fails if upstream moves the command file or
 * its registration, so a rename cannot quietly bring the command back.
 */

namespace WPVIP\SSO\UpstreamCli;

/** The upstream command this file removes, as upstream registers it. */
const RESPONSE_COMMAND = 'simple-saml response';

/** Why the command is unavailable, for WP-CLI's abort warning. */
const REMOVED_REASON = 'VIP SSO removes it because it parses pasted XML without refusing a DOCTYPE; use `wp vip-sso preflight` and `wp vip-sso status`';

/**
 * Hook the removal into WP-CLI. Call before upstream's plugin.php is loaded.
 */
function bootstrap() {
	\WP_CLI::add_hook( 'before_add_command:' . RESPONSE_COMMAND, __NAMESPACE__ . '\\abort_without_removal_api' );
	\WP_CLI::add_hook( 'after_add_command:' . RESPONSE_COMMAND, __NAMESPACE__ . '\\remove_response_command' );
}

/**
 * Whether this WP-CLI can remove a registered subcommand.
 */
function can_remove_subcommands(): bool {
	return method_exists( '\\WP_CLI\\Dispatcher\\CompositeCommand', 'remove_subcommand' );
}

/**
 * before_add_command: abort the addition when it could not be removed later.
 *
 * @param object $addition WP_CLI\Dispatcher\CommandAddition.
 */
function abort_without_removal_api( $addition ) {
	if ( ! can_remove_subcommands() && is_object( $addition ) && method_exists( $addition, 'abort' ) ) {
		$addition->abort( REMOVED_REASON );
	}
}

/**
 * after_add_command: take `response` out of `wp simple-saml`.
 */
function remove_response_command() {
	$path   = preg_split( '/\s+/', RESPONSE_COMMAND );
	$leaf   = array_pop( $path );
	$parent = \WP_CLI::get_root_command()->find_subcommand( $path );

	if ( $parent && method_exists( $parent, 'remove_subcommand' ) ) {
		$parent->remove_subcommand( $leaf );
	}
}
