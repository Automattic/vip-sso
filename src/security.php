<?php
/**
 * Security posture: force-SSO, kill switch semantics, cross-site host
 * allowlist, assertion replay protection, platform 2FA interplay, and
 * audit logging.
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
 * Replay protection. php-saml validates signature, audience, destination and
 * time window, but keeps no record of assertions it has already accepted,
 * and upstream adds none: within the assertion's validity window (minutes)
 * a captured SAMLResponse posted again opens a second session. Every
 * accepted assertion ID is recorded until its NotOnOrAfter; a repeat is
 * refused here, before upstream matches or creates a user and before any
 * sign-in. Hooked on `wpsimplesaml_match_user` at priority 5, which upstream
 * applies only after processResponse() succeeded.
 *
 * Storage is a site transient (network-wide on multisite, since the network
 * is one SP). On VIP that is the object cache, so an eviction inside the
 * validity window reopens the replay window for that one assertion; against
 * a minutes-long window that is accepted, and noted in docs/SECURITY-REVIEW.md.
 *
 * @param \WP_User|null $user       User resolved by an earlier callback, passed through.
 * @param string        $email      Unused.
 * @param array         $attributes Unused.
 * @param string        $name_id    Unused.
 * @return \WP_User|null
 */
function reject_replayed_assertion( $user, $email = '', $attributes = [], $name_id = '' ) {
	$auth    = function_exists( '\\HumanMade\\SimpleSaml\\instance' ) ? \HumanMade\SimpleSaml\instance() : false;
	$id      = $auth ? (string) $auth->getLastAssertionId() : '';
	$expires = $auth ? (int) $auth->getLastAssertionNotOnOrAfter() : 0;

	if ( is_replayed_assertion( $id, $expires ) ) {
		log_event( 'assertion_replayed', [ 'assertion' => substr( md5( $id ), 0, 12 ) ] );
		wp_die(
			esc_html__( 'This sign-in response has already been used. Start the login again.', 'vip-simple-saml' ),
			'',
			[ 'response' => 403 ]
		);
	}

	return $user;
}

/**
 * Record an assertion ID as consumed; report whether it already was. An
 * empty ID fails closed: a valid SAML 2.0 assertion always carries one, so
 * its absence means something upstream changed and this check would be
 * silently blind.
 *
 * @param string $id      Assertion ID from php-saml.
 * @param int    $expires Assertion NotOnOrAfter as a Unix timestamp, 0 if unknown.
 * @return bool True when the ID was already consumed (or unusable).
 */
function is_replayed_assertion( $id, $expires ) {
	if ( '' === $id ) {
		return true;
	}

	$key = 'vip_saml_seen_' . md5( $id );

	if ( get_site_transient( $key ) ) {
		return true;
	}

	$ttl = $expires > time() ? $expires - time() : 300;
	set_site_transient( $key, 1, (int) min( max( $ttl, 60 ), DAY_IN_SECONDS ) );

	return false;
}

/**
 * Platform 2FA interplay. VIP's mu-plugins (two-factor.php) exempt a site
 * from forced two-factor whenever `HumanMade\SimpleSaml\instance()` is
 * truthy - the whole site, every session, including password logins when
 * SSO is optional. That silently removes a platform control for exactly the
 * users the IdP never saw. These callbacks narrow the exemption to sessions
 * that actually authenticated through SAML:
 *
 * - note_saml_authentication() runs on `wpsimplesaml_match_user` (every
 *   SAML authentication, before sign-on) and flags the request;
 * - attach_saml_session_flag() stores that flag in the WordPress session
 *   token created by upstream's wp_set_auth_cookie();
 * - custom_sso_for_platform_2fa() answers the platform's
 *   `wpcom_vip_use_custom_sso` question per session: true (exempt) only for
 *   a SAML session, false (enforce) otherwise. A value an earlier callback
 *   already decided passes through, so a customer can still override at a
 *   lower priority.
 *
 * With the kill switch on, instance() is false and the platform enforces
 * 2FA on its own; these callbacks change nothing there.
 */
function note_saml_authentication( $user ) {
	$GLOBALS['vip_simple_saml_authenticating'] = true;

	return $user;
}

/**
 * Filter callback for `attach_session_information`.
 *
 * @param array $session Session data about to be stored.
 * @return array
 */
function attach_saml_session_flag( $session ) {
	if ( ! empty( $GLOBALS['vip_simple_saml_authenticating'] ) ) {
		$session['vip_saml'] = true;
	}

	return $session;
}

/**
 * Whether the current request runs under a session that authenticated
 * through SAML (or is the SAML sign-on request itself).
 *
 * @return bool
 */
function is_saml_session() {
	if ( ! empty( $GLOBALS['vip_simple_saml_authenticating'] ) ) {
		return true;
	}

	if ( ! function_exists( 'wp_get_session_token' ) || ! class_exists( 'WP_Session_Tokens' ) ) {
		return false;
	}

	$user_id = get_current_user_id();
	$token   = wp_get_session_token();

	if ( ! $user_id || ! $token ) {
		return false;
	}

	$session = \WP_Session_Tokens::get_instance( $user_id )->get( $token );

	return ! empty( $session['vip_saml'] );
}

/**
 * Filter callback for the platform's `wpcom_vip_use_custom_sso`.
 *
 * @param bool|null $use_custom_sso Decision from an earlier callback, or null.
 * @return bool|null
 */
function custom_sso_for_platform_2fa( $use_custom_sso ) {
	if ( null !== $use_custom_sso ) {
		return $use_custom_sso;
	}

	return is_saml_session();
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
 * Whether a set_logged_in_cookie dispatch is a fresh sign-in rather than a
 * cookie refresh for the already-signed-in user (password change, session
 * extension). Both paths call wp_set_auth_cookie(); only the fresh one has
 * no current user yet.
 *
 * @param int $user_id User the cookie is being set for.
 * @return bool
 */
function is_fresh_login( $user_id ) {
	return (int) get_current_user_id() !== (int) $user_id;
}

/**
 * Audit log: any login, SSO or local. Hooked on `set_logged_in_cookie`, not
 * `wp_login`: upstream's SSO sign-on calls wp_set_auth_cookie() directly and
 * never fires wp_login, so wp_login only ever sees local password logins.
 *
 * @param string $logged_in_cookie Cookie value (never logged).
 * @param int    $expire           Unused.
 * @param int    $expiration       Unused.
 * @param int    $user_id          User being signed in.
 */
function audit_login( $logged_in_cookie, $expire, $expiration, $user_id ) {
	if ( ! is_fresh_login( $user_id ) ) {
		return;
	}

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
