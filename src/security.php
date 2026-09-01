<?php
/**
 * Security posture: force-SSO, kill switch semantics, cross-site host
 * allowlist, and audit logging.
 *
 * All filters attach at priority 20, after upstream's admin-UI callbacks, so
 * the semantics are: env var set -> env wins; env var absent -> whatever the
 * point-and-click UI decided passes through untouched.
 *
 * Deliberate non-feature: there is no token/query-string backdoor around
 * forced SSO. The break-glass path is operational, not in-band; flip
 * VIP_SAML_KILL_SWITCH or VIP_SAML_FORCE in the VIP Dashboard, which
 * authenticates independently of WordPress. An SSO plugin aimed at public
 * sector customers does not get a secret side door. See docs/DESIGN.md.
 */

namespace WPVIP\SimpleSaml\Security;

use function WPVIP\SimpleSaml\env;
use function WPVIP\SimpleSaml\env_bool;
use function WPVIP\SimpleSaml\setting;

/**
 * Filter callback for `wpsimplesaml_force`. Upstream's UI (SSO Status =
 * "Force Redirect") arrives as the incoming value; an env var, when present,
 * overrides it in either direction. Kill switch wins over everything.
 *
 * @param bool $force Value decided by upstream / the admin UI.
 * @return bool
 */
function force_sso( $force ) {
	if ( env_bool( 'VIP_SAML_KILL_SWITCH' ) ) {
		return false;
	}

	if ( null === env( 'VIP_SAML_FORCE' ) ) {
		return $force;
	}

	return env_bool( 'VIP_SAML_FORCE' );
}

/**
 * Filter callback for `wpsimplesaml_log_in_link` - whether to render the
 * "SSO Login" link on wp-login.php when SSO is not forced. Env overrides
 * the VIP settings checkbox, which overrides upstream's default (show).
 *
 * @param bool $show Value from earlier filters.
 * @return bool
 */
function show_login_link( $show ) {
	if ( env_bool( 'VIP_SAML_KILL_SWITCH' ) ) {
		return false;
	}

	if ( null !== env( 'VIP_SAML_HIDE_LOGIN_LINK' ) ) {
		return ! env_bool( 'VIP_SAML_HIDE_LOGIN_LINK' );
	}

	if ( setting( 'hide_login_link' ) ) {
		return false;
	}

	return $show;
}

/**
 * Filter callback for `wpsimplesaml_allowed_hosts` - hosts the cross-site
 * (multisite) SSO delegation flow may redirect SAMLResponses to. Upstream
 * already allows network-site hosts and its own UI's whitelist field; this
 * appends any extra hosts from VIP_SAML_ALLOWED_HOSTS (comma-separated).
 *
 * @param array  $allowed_hosts Hosts allowed so far.
 * @param string $host          Host being validated.
 * @param string $url           Full redirection URL.
 * @return array
 */
function allowed_hosts( $allowed_hosts, $host = '', $url = '' ) {
	$extra = env( 'VIP_SAML_ALLOWED_HOSTS' );

	if ( empty( $extra ) ) {
		return $allowed_hosts;
	}

	// Normalize each entry to a bare host: if someone pastes a full URL
	// instead of a hostname, comparison against $host (already a bare host
	// from wp_parse_url()) would otherwise never match - fails loud via a
	// broken redirect rather than silently not-matching what looks like a
	// correctly configured host.
	$extra_hosts = array_map( function ( $entry ) {
		$entry = trim( $entry );
		$host  = wp_parse_url( $entry, PHP_URL_HOST );

		return $host ? $host : $entry;
	}, explode( ',', (string) $extra ) );

	$extra_hosts = array_filter( $extra_hosts );

	return array_unique( array_merge( (array) $allowed_hosts, $extra_hosts ) );
}

/**
 * Audit log: user provisioned via SSO (JIT creation).
 *
 * Emits a single structured line to PHP error output, which lands in VIP
 * Logstash. Intentionally excludes SAML attributes; they can carry PII.
 *
 * @param \WP_User $user       Newly created user.
 * @param array    $attributes SAML attributes (not logged).
 */
function audit_user_created( $user, array $attributes = [] ) {
	log_event( 'user_provisioned', [
		'user_id'    => $user->ID,
		'user_login' => $user->user_login,
	] );
}

/**
 * Audit log: any login, SSO or local. Recording all of them gives PubSec
 * customers the accountability trail they keep asking for.
 *
 * Hooked on `set_logged_in_cookie`, NOT `wp_login`: upstream's signon()
 * calls wp_set_auth_cookie() directly and never fires wp_login, so a
 * wp_login hook only ever recorded LOCAL password logins - the one kind an
 * SSO plugin's audit trail is not about. Found by asserting the telemetry
 * twin of this line in e2e (user_provisioned fired, login never did).
 * set_logged_in_cookie fires once per login on both paths (before wp_login
 * on the local one). It also fires when a password change refreshes the
 * cookie - an over-count preferable to missing every SSO login.
 *
 * @param string $logged_in_cookie Cookie value (unused, never logged).
 * @param int    $expire           Unused.
 * @param int    $expiration       Unused.
 * @param int    $user_id          User being signed in.
 */
function audit_login( $logged_in_cookie, $expire, $expiration, $user_id ) {
	$user = get_userdata( $user_id );

	log_event( 'login', [
		'user_id'    => (int) $user_id,
		'user_login' => $user ? $user->user_login : '',
		'forced_sso' => (bool) apply_filters( 'wpsimplesaml_force', false ),
	] );
}

/**
 * Emit one structured audit line.
 *
 * @param string $event Event name.
 * @param array  $data  Scalar context values only.
 */
function log_event( $event, array $data ) {
	error_log( 'vip-simple-saml audit ' . wp_json_encode( array_merge( [ 'event' => $event ], $data ) ) );
}
