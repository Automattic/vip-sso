<?php
/**
 * Security posture: force-SSO, kill switch semantics, cross-site host
 * allowlist, assertion replay protection, platform 2FA interplay, single
 * logout, and audit logging.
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
 * Upstream's php-saml Auth instance for this request, or false when SSO is
 * not configured (kill switch, no config).
 *
 * @return \OneLogin\Saml2\Auth|false
 */
function saml_auth() {
	return function_exists( '\\HumanMade\\SimpleSaml\\instance' ) ? \HumanMade\SimpleSaml\instance() : false;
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
	$auth    = saml_auth();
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
	if ( empty( $GLOBALS['vip_simple_saml_authenticating'] ) ) {
		return $session;
	}

	$session['vip_saml'] = true;

	// What a LogoutRequest to the IdP must name later (single_logout_at_idp()).
	$auth = saml_auth();

	if ( $auth ) {
		$session['vip_saml_name_id']        = (string) $auth->getNameId();
		$session['vip_saml_name_id_format'] = (string) $auth->getNameIdFormat();
		$session['vip_saml_session_index']  = (string) $auth->getSessionIndex();
	}

	return $session;
}

/**
 * The current request's session data when it is a SAML session, else null.
 *
 * @return array|null
 */
function current_saml_session() {
	if ( ! function_exists( 'wp_get_session_token' ) || ! class_exists( 'WP_Session_Tokens' ) ) {
		return null;
	}

	$user_id = get_current_user_id();
	$token   = wp_get_session_token();

	if ( ! $user_id || ! $token ) {
		return null;
	}

	$session = \WP_Session_Tokens::get_instance( $user_id )->get( $token );

	return ( $session && ! empty( $session['vip_saml'] ) ) ? $session : null;
}

/**
 * Whether the current request runs under a session that authenticated
 * through SAML (or is the SAML sign-on request itself).
 *
 * @return bool
 */
function is_saml_session() {
	return ! empty( $GLOBALS['vip_simple_saml_authenticating'] ) || null !== current_saml_session();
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
 * Single logout, SP-initiated, step 1. wp-login.php fires login_form_logout
 * before wp_logout() destroys the session, so this is the last moment the
 * SAML session data (NameID, SessionIndex) can be read.
 */
function remember_saml_session_for_logout() {
	$session = current_saml_session();

	if ( $session ) {
		$GLOBALS['vip_simple_saml_logout_session'] = $session;
	}
}

/**
 * Single logout, SP-initiated, step 2. Action callback for `wp_logout` at
 * priority 5, ahead of upstream's go_home(). The local session is already
 * gone; if it was a SAML session and the IdP advertises a single logout
 * URL, send it a LogoutRequest so the IdP session ends too. The IdP answers
 * with a LogoutResponse at /sso/sls (action_sls()), which lands on home.
 * Anything short of that (no SAML session, IdP without SLO, builder error)
 * leaves upstream's local logout untouched.
 *
 * @param int $user_id User that logged out.
 */
function single_logout_at_idp( $user_id = 0 ) {
	$session = $GLOBALS['vip_simple_saml_logout_session'] ?? null;
	unset( $GLOBALS['vip_simple_saml_logout_session'] );

	$url = idp_logout_url( $session );

	if ( ! $url ) {
		return;
	}

	log_event( 'slo_request_sent', [ 'user_id' => (int) $user_id ] );
	wp_redirect( $url ); // phpcs:ignore WordPress.Security.SafeRedirect.wp_redirect_wp_redirect -- the configured IdP's own SLO endpoint, built by php-saml, never user input.
	exit;
}

/**
 * The IdP LogoutRequest URL for a remembered SAML session, or null when
 * single logout does not apply.
 *
 * @param array|null $session Session data from remember_saml_session_for_logout().
 * @return string|null
 */
function idp_logout_url( $session ) {
	if ( empty( $session['vip_saml'] ) ) {
		return null;
	}

	$auth = saml_auth();

	if ( ! $auth || ! $auth->getSLOurl() ) {
		return null;
	}

	try {
		return (string) $auth->logout(
			home_url( '/' ),
			[],
			$session['vip_saml_name_id'] ?: null,
			$session['vip_saml_session_index'] ?: null,
			true,
			$session['vip_saml_name_id_format'] ?: null
		);
	} catch ( \Throwable $e ) {
		log_event( 'slo_request_failed', [ 'error' => $e->getMessage() ] );
		return null;
	}
}

/**
 * Single logout endpoint (/sso/sls). Action callback for
 * `wpsimplesaml_action_sls`, upstream's dynamic endpoint dispatch. Upstream
 * advertises this URL in SP metadata and never handled it, so an IdP-side
 * logout used to leave the WordPress session alive.
 *
 * Handles, over the HTTP-Redirect binding only (php-saml supports no
 * other for SLO):
 * - a LogoutRequest from the IdP: must carry a Signature (fail closed;
 *   php-saml validates one only when present), ends every session of the
 *   user it names, then answers the IdP with a LogoutResponse;
 * - a LogoutResponse from the IdP closing an SP-initiated logout: lands
 *   on the home page.
 *
 * This is an unauthenticated endpoint that terminates sessions, which is
 * why an unsigned request is refused before php-saml sees it.
 */
function action_sls() {
	$auth = saml_auth();

	if ( ! $auth ) {
		wp_die( esc_html__( 'Single sign-on is not configured.', 'vip-simple-saml' ), '', [ 'response' => 503 ] );
	}

	// phpcs:disable WordPress.Security.NonceVerification.Recommended -- SAML messages are authenticated by their XML signature, not a nonce.
	if ( isset( $_GET['SAMLRequest'] ) && empty( $_GET['Signature'] ) ) {
		log_event( 'slo_request_rejected', [ 'reason' => 'unsigned' ] );
		wp_die( esc_html__( 'Logout requests must be signed.', 'vip-simple-saml' ), '', [ 'response' => 400 ] );
	}

	if ( ! isset( $_GET['SAMLRequest'] ) && ! isset( $_GET['SAMLResponse'] ) ) {
		wp_die( esc_html__( 'No logout message received.', 'vip-simple-saml' ), '', [ 'response' => 400 ] );
	}
	// phpcs:enable

	try {
		$response_url = $auth->processSLO( false, null, false, function () use ( $auth ) {
			end_sessions_named_in( $auth );
		}, true );
	} catch ( \Throwable $e ) {
		log_event( 'slo_rejected', [ 'error' => $e->getMessage() ] );
		wp_die( esc_html__( 'Could not process the logout message.', 'vip-simple-saml' ), '', [ 'response' => 400 ] );
	}

	if ( $auth->getErrors() ) {
		log_event( 'slo_rejected', [ 'errors' => implode( ',', $auth->getErrors() ) ] );
		wp_die( esc_html( $auth->getLastErrorReason() ?: __( 'Invalid logout message.', 'vip-simple-saml' ) ), '', [ 'response' => 400 ] );
	}

	if ( $response_url ) {
		// LogoutRequest handled: hand the LogoutResponse back to the IdP.
		wp_redirect( $response_url ); // phpcs:ignore WordPress.Security.SafeRedirect.wp_redirect_wp_redirect -- the configured IdP's own SLO endpoint, built by php-saml.
		exit;
	}

	// LogoutResponse handled: the SP-initiated logout is complete.
	wp_safe_redirect( home_url( '/' ) );
	exit;
}

/**
 * php-saml's "delete the local session" callback: end every WordPress
 * session of the user named in the LogoutRequest (all devices, since the
 * IdP is ending the identity's session, not one browser's), and clear this
 * browser's cookie when it belongs to that user. A NameID that maps to no
 * user by email or login is matched against the current SAML session's
 * stored NameID, which covers non-email NameID formats for the
 * front-channel case. A request naming someone else does not log this
 * browser out.
 *
 * @param \OneLogin\Saml2\Auth $auth Auth instance mid processSLO().
 */
function end_sessions_named_in( $auth ) {
	$xml     = $auth->getLastRequestXML();
	$name_id = '';

	if ( $xml ) {
		try {
			$name_id = (string) \OneLogin\Saml2\LogoutRequest::getNameId( $xml, $auth->getSettings()->getSPkey() );
		} catch ( \Throwable $e ) {
			$name_id = '';
		}
	}

	$user = false;

	if ( '' !== $name_id ) {
		$user = get_user_by( 'email', $name_id ) ?: get_user_by( 'login', $name_id );
	}

	$current = current_saml_session();

	if ( ! $user && $current && '' !== $name_id && ( $current['vip_saml_name_id'] ?? '' ) === $name_id ) {
		$user = wp_get_current_user();
	}

	if ( $user && $user->ID ) {
		\WP_Session_Tokens::get_instance( $user->ID )->destroy_all();
		log_event( 'slo_sessions_ended', [ 'user_id' => (int) $user->ID ] );
	}

	// No request XML means a LogoutResponse (our own logout completing);
	// end whatever is left of this browser's session in that case too.
	$named_is_current = $user && (int) $user->ID === (int) get_current_user_id();

	if ( is_user_logged_in() && ( $named_is_current || ! $xml ) ) {
		wp_destroy_current_session();
		wp_clear_auth_cookie();
		wp_set_current_user( 0 );
	}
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
