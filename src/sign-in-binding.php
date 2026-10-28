<?php
/**
 * Opt-in refusal of unsolicited sign-in responses, bound to the browser that
 * asked for them (VIP_SAML_REJECT_UNSOLICITED, PA-vip-sso-031).
 *
 * THE ATTACK. Login CSRF: anyone with an account at the identity provider
 * gets a valid, IdP-signed Response for their own identity and makes a
 * victim's browser POST it to /sso/verify. The victim is then signed in as
 * the attacker, and whatever they type lands in the attacker's account. The
 * assertion replay store limits each Response to one use; the attacker
 * simply mints one per victim.
 *
 * WHY A SERVER-SIDE RECORD ALONE IS NOT ENOUGH. Remembering which
 * AuthnRequests this site sent refuses IdP-initiated Responses (no
 * InResponseTo), but /sso/login is open to anyone signed out: the attacker
 * starts a sign-in, gets a Response whose InResponseTo names that
 * outstanding request, and delivers it instead. So each request is also
 * bound to the browser that started it:
 *
 *  - Sign-in start (the /sso/login action and forced SSO's wp-login.php
 *    redirect, which never runs the action): VIP builds the AuthnRequest
 *    itself with php-saml's Auth::login( ..., $stay = true ), records
 *    SHA-256 of the request ID under SHA-256 of the browser's random nonce
 *    on the main site (the PA-vip-sso-028 row layout, SIGN_IN_REQUEST_TTL;
 *    one outstanding sign-in per nonce, overwritten by the next start),
 *    sets the nonce in a __Host- cookie (HttpOnly, Secure, SameSite=None,
 *    Path=/, no Domain), and redirects. Upstream's own callbacks would
 *    redirect and exit inside Auth::login() before anything could read the
 *    request ID, so VIP runs first (priority 9) and exits; upstream's never
 *    runs. VIP stands down whenever upstream's callback has been unhooked
 *    (the kill switch and the VIP Support exemption unhook it), so those
 *    controls keep working unchanged.
 *  - Verify, ahead of upstream (priority 2, after the sign-in screen at 1):
 *    the browser must present a well-formed nonce (checked before anything
 *    is read, so an anonymous POST cannot choose a row to look up), the
 *    record for that nonce must be live and name the Response's
 *    InResponseTo, and the request must not have been answered. The answer
 *    is claimed atomically, once. Every refusal is the uniform 400
 *    (refuse_sign_in()).
 *
 * WHY __Host- (PA-vip-sso-033). A cookie without the prefix can be written
 * for this host by any host under the same registrable domain (Domain=), so
 * a sibling subdomain could plant a nonce the site issued to the attacker
 * and bind the victim's browser to the attacker's sign-in. Browsers accept a
 * __Host- cookie only from this exact host, over a secure origin, with
 * Path=/ and no Domain. A MAC over the nonce would not help: the planted
 * nonce is one the site minted itself. Out of scope: a host that can set
 * cookies on this exact host, or an attacker who can read the victim's
 * traffic.
 *
 * WHY A RECORD MISS IS NEVER CACHED. A nonce can be made up, so
 * a lookup can still miss, and core's get_option() caches every miss in the
 * site's single `notoptions` entry; anonymous POSTs would grow it without
 * bound. peek_sign_in_row() asks the persistent object cache first (which
 * add_option() fills, and which a lagging read replica cannot hide) and on
 * a miss reads the row with core's cache bypass instead.
 *
 * Multisite: the network's single ACS is on the main site, and upstream
 * forwards a Response for another site to that site's own /sso/verify. The
 * record lives on the main site so every site sees it. The full check
 * (cookie, record, claim) runs on the site that consumes the Response, the
 * one that started the sign-in and holds the cookie. The main site, while it
 * only forwards, runs a lighter one first (PA-vip-sso-095): RelayState
 * chooses forwarding and the sender controls it, so a Response with no
 * InResponseTo, or one that names no live, unanswered sign-in, is refused
 * there and never forwarded. That check needs no cookie (the forwarding host
 * may not be the one that set it), so it reads the by-request-ID index row
 * written beside the nonce row, and it claims nothing: the consuming site
 * claims. Forwarding itself signs nobody in. Upstream's cross_site_sso()
 * (10, hooked ahead of action_verify() on the same action) prints the
 * forwarding form and exits, or wp_die()s on a host that is not allowed.
 *
 * THE ASSERTION MUST NAME THE REQUEST TOO (PA-vip-sso-095). The root
 * InResponseTo is outside the signature when only the assertion is signed
 * (the default), so alone it binds nothing: anyone holding a signed
 * assertion could wrap it in a Response that names an outstanding request.
 * With the setting on, the bearer SubjectConfirmationData inside the signed
 * assertion must carry an InResponseTo equal to the root one
 * (assertion_is_bound_to_request(), called from require_assertion_binding()
 * after php-saml verified the signature and decrypted the assertion). An
 * identity provider that leaves it out is refused (`unbound_assertion`).
 *
 * WHY php-saml's rejectUnsolicitedResponsesWithInResponseTo STAYS OFF.
 * php-saml applies it only when processResponse() is called without a
 * request ID, and then refuses every Response that HAS an InResponseTo
 * (Response::isValid()). Upstream always calls processResponse() with no
 * ID, and the vendored code is never edited, so turning it on would refuse
 * every SP-initiated sign-in and still accept IdP-initiated ones: the
 * inverse of this feature. `wp vip-sso preflight` warns when a settings
 * filter turns it on.
 *
 * Off by default: turning it on disables IdP-initiated sign-in (identity
 * provider portal tiles), and a browser that refuses the cookie cannot sign
 * in.
 *
 * @package WPVIP\SSO
 */

namespace WPVIP\SSO\Security;

use function WPVIP\SSO\env_bool;

/** Record prefix for an outstanding AuthnRequest (same row layout as REPLAY_PREFIX). */
const SIGN_IN_REQUEST_PREFIX = 'vip_sso_authn_req_';

/** Record prefix for an AuthnRequest that has been answered. */
const SIGN_IN_ANSWERED_PREFIX = 'vip_sso_authn_used_';

/**
 * Record prefix for the by-request-ID index of an outstanding AuthnRequest,
 * read by the multisite forwarding site, which holds no cookie for the
 * browser (PA-vip-sso-095).
 */
const SIGN_IN_INDEX_PREFIX = 'vip_sso_authn_id_';

/**
 * Seconds a sign-in this site started can still be answered, and the
 * binding cookie's Max-Age: ten minutes (written out because Composer loads
 * this file before WordPress defines its time constants). Long enough for a
 * password, a second factor and a slow identity provider; short enough that
 * an abandoned sign-in stops being answerable soon. The assertion's own
 * validity window, checked by php-saml and the replay store, is separate
 * and usually shorter.
 */
const SIGN_IN_REQUEST_TTL = 600;

/**
 * The browser-binding cookie. The __Host- prefix makes browsers refuse it
 * from any other host (PA-vip-sso-033); an unprefixed cookie of any name is
 * never read.
 */
const SIGN_IN_BINDING_COOKIE = '__Host-vip_sso_sign_in';

/**
 * Whether unsolicited sign-in responses are refused.
 *
 * `VIP_SAML_REJECT_UNSOLICITED` (`WPVIP_SSO_REJECT_UNSOLICITED`,
 * `VIP_SSO_CONFIG` key `reject_unsolicited`), env_bool() semantics, default
 * off. It may come from a `vip_simple_saml_config_source` filter: turning it
 * on is a security upgrade, and a source sits below every constant and
 * environment variable, so it can never turn off what an operator turned on
 * (off is already the default). Never while the kill switch is on.
 *
 * @return bool
 */
function rejects_unsolicited() {
	return ! \WPVIP\SSO\kill_switch_on() && env_bool( 'VIP_SAML_REJECT_UNSOLICITED' );
}

/**
 * `wpsimplesaml_action_login` at priority 9, ahead of upstream's
 * action_login() at 10: start a bound sign-in instead of upstream's.
 *
 * Leaves the request to upstream when the setting is off, when upstream's
 * callback is no longer hooked, for a signed-in user (upstream redirects
 * them), and for a POSTed SAMLResponse (upstream's cross_site_sso() handles
 * that on this action too).
 */
function start_bound_sign_in_from_login_action() {
	if ( ! rejects_unsolicited() || false === has_action( 'wpsimplesaml_action_login', 'HumanMade\\SimpleSaml\\action_login' ) ) {
		return;
	}

	if ( isset( $_POST['SAMLResponse'] ) || is_user_logged_in() ) { // phpcs:ignore WordPress.Security.NonceVerification.Missing -- presence check only; upstream handles the value.
		return;
	}

	start_bound_sign_in( \HumanMade\SimpleSaml\get_redirection_url() );
}

/**
 * `wp_authenticate` at priority 9, ahead of upstream's
 * authenticate_with_sso() at 10: forced SSO's redirect from wp-login.php,
 * which never runs the login action. Same test as upstream's
 * (`wpsimplesaml_force`), and nothing at all when upstream's callback has
 * been unhooked: Security\block_sso_login_redirect_when_killed() (1) and
 * Support\allow_vip_support_login() (5) unhook it.
 */
function start_bound_sign_in_from_forced_login() {
	if ( ! rejects_unsolicited() || false === has_action( 'wp_authenticate', 'HumanMade\\SimpleSaml\\authenticate_with_sso' ) ) {
		return;
	}

	if ( ! apply_filters( 'wpsimplesaml_force', false ) ) {
		return;
	}

	start_bound_sign_in( \HumanMade\SimpleSaml\get_redirection_url() );
}

/**
 * Build the AuthnRequest, record it bound to this browser, set the binding
 * cookie, and send the browser to the identity provider. Returns only when
 * SSO is not configured, leaving the request to upstream as before.
 *
 * @param string $redirect Where the user lands after sign-in (RelayState).
 */
function start_bound_sign_in( $redirect ) {
	$auth = saml_auth();

	if ( ! $auth ) {
		return;
	}

	$url   = (string) $auth->login( $redirect, array(), false, false, true );
	$id    = (string) $auth->getLastRequestID();
	$nonce = binding_nonce();

	record_sign_in_request( $id, hash( 'sha256', $nonce ) );
	send_binding_cookie( $nonce, SIGN_IN_REQUEST_TTL );

	if ( function_exists( 'nocache_headers' ) ) {
		nocache_headers();
	}

	wp_redirect( $url ); // phpcs:ignore WordPress.Security.SafeRedirect.wp_redirect_wp_redirect -- the configured IdP's own SSO endpoint, built by php-saml, never user input.
	exit;
}

/**
 * The nonce in the browser's __Host- binding cookie, or '' when there is
 * none or it is not exactly 64 lowercase hexadecimal characters.
 *
 * @return string
 */
function held_binding_nonce() {
	$held = isset( $_COOKIE[ SIGN_IN_BINDING_COOKIE ] ) ? (string) $_COOKIE[ SIGN_IN_BINDING_COOKIE ] : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized, WordPressVIPMinimum.Variables.RestrictedVariables.cache_constraints___COOKIE -- validated by the pattern below; a per-browser binding on the sign-in and ACS requests, which are never served from cache.

	return 1 === preg_match( '/\A[a-f0-9]{64}\z/', $held ) ? $held : '';
}

/**
 * The browser's nonce: the one it already holds when well formed, or a
 * fresh 256-bit one. Reusing it keeps one outstanding sign-in per browser:
 * a start in a second tab replaces the first tab's (the newer one wins).
 *
 * @return string 64 hexadecimal characters.
 */
function binding_nonce() {
	$held = held_binding_nonce();

	return '' !== $held ? $held : bin2hex( random_bytes( 32 ) );
}

/**
 * Remember an AuthnRequest this site sent, bound to a browser: one record
 * per nonce, keyed by its hash and overwritten by the browser's next start
 * (PA-vip-sso-033), so repeated starts from one browser keep two rows, not
 * two per start. The PA-vip-sso-028 layout on the main site (timeout row
 * first, autoload off, purged hourly with the replay rows); the value is
 * "<expiry>:<sha256 of the request ID>". Neither the request ID nor the
 * nonce is stored in the clear.
 *
 * @param string $id         AuthnRequest ID.
 * @param string $nonce_hash SHA-256 (hex) of the browser's nonce.
 * @return bool True when the record was written.
 */
function record_sign_in_request( $id, $nonce_hash ) {
	if ( '' === (string) $id || 1 !== preg_match( '/\A[a-f0-9]{64}\z/', (string) $nonce_hash ) ) {
		return false;
	}

	$key     = SIGN_IN_REQUEST_PREFIX . $nonce_hash;
	$expires = time() + SIGN_IN_REQUEST_TTL;

	// The by-request-ID index, for the forwarding site (no cookie there).
	// Stands on its own: nothing but its existence and expiry is read.
	$index = SIGN_IN_INDEX_PREFIX . hash( 'sha256', (string) $id );

	put_sign_in_row( '_transient_timeout_' . $index, (string) $expires );
	put_sign_in_row( '_transient_' . $index, (string) $expires );

	put_sign_in_row( '_transient_timeout_' . $key, (string) $expires );

	return put_sign_in_row( '_transient_' . $key, $expires . ':' . hash( 'sha256', (string) $id ) );
}

/**
 * The sign-in a browser's nonce is waiting for, or null when it has none
 * that can still be answered.
 *
 * @param string $nonce The browser's nonce (64 hexadecimal characters).
 * @return string|null SHA-256 (hex) of the request ID it is bound to.
 */
function outstanding_sign_in_request( $nonce ) {
	$value = (string) peek_sign_in_row( '_transient_' . SIGN_IN_REQUEST_PREFIX . hash( 'sha256', (string) $nonce ) );

	if ( 1 !== preg_match( '/\A(\d+):([a-f0-9]{64})\z/', $value, $m ) || (int) $m[1] <= time() ) {
		return null;
	}

	return $m[2];
}

/**
 * Whether a sign-in this site started under this request ID can still be
 * answered, and has not been. Read-only, for the multisite forwarding site:
 * no cookie, no claim. The ID is the sender's choice here, so both rows are
 * read through peek_sign_in_row(), which never caches a miss.
 *
 * @param string $in_response_to The Response's InResponseTo.
 * @return string Empty when answerable, else the audit reason (`unknown_request`, `replayed`).
 */
function forwardable_sign_in_problem( $in_response_to ) {
	$index = (string) peek_sign_in_row( '_transient_' . SIGN_IN_INDEX_PREFIX . hash( 'sha256', $in_response_to ) );

	if ( 1 !== preg_match( '/\A\d+\z/', $index ) || (int) $index <= time() ) {
		return 'unknown_request';
	}

	if ( null !== peek_sign_in_row( '_transient_' . SIGN_IN_ANSWERED_PREFIX . md5( $in_response_to ) ) ) {
		return 'replayed';
	}

	return '';
}

/**
 * Insert or overwrite a sign-in record row on the site that holds the
 * replay records (the main site on multisite), autoload off. Not a claim:
 * the row is meant to be overwritten by the browser's next start, so the
 * value carries no claim token, and whenever add_replay_row() does not
 * report a fresh insert the row is updated in place.
 *
 * @param string $name  Option name.
 * @param string $value Option value.
 * @return bool True when the row now holds $value.
 */
function put_sign_in_row( $name, $value ) {
	if ( add_replay_row( $name, $value ) ) {
		return true;
	}

	$switch = is_multisite() && get_current_blog_id() !== get_main_site_id();

	if ( $switch ) {
		switch_to_blog( get_main_site_id() );
	}

	$updated = update_option( $name, $value, false );

	if ( $switch ) {
		restore_current_blog();
	}

	return $updated;
}

/**
 * Read a sign-in record row on the site that holds the replay records,
 * without caching a miss. Core's get_option() records every name it finds
 * no row for in the site's single `notoptions` cache entry; the name here
 * comes from a cookie anyone can make up, so a miss must not be cached
 * (PA-vip-sso-033, red-team V-05).
 *
 * The persistent object cache is asked first. add_option() and
 * update_option() put a non-autoloaded value in the `options` group, so a
 * record written at sign-in start is there on a persistent cache. That
 * matters on a database with read replicas (VIP's read/write split): a
 * direct SELECT in a request that has not written goes to a replica, which
 * can lag the start's write, and the sign-in would be refused. A cache
 * lookup never writes `notoptions`, and only a string is trusted.
 *
 * On a miss, get_option() runs while wp_installing() is true, which reads
 * the row straight from the options table and touches no cache; the flag
 * is restored at once. The plugin issues no queries of its own
 * (StaticGuardsTest R13), so this is core's documented path.
 *
 * @param string $name Option name.
 * @return string|null The stored value, null when there is no such row.
 */
function peek_sign_in_row( $name ) {
	$switch = is_multisite() && get_current_blog_id() !== get_main_site_id();

	if ( $switch ) {
		switch_to_blog( get_main_site_id() );
	}

	$installing = null;

	try {
		$value = wp_cache_get( $name, 'options' );

		if ( ! is_string( $value ) ) {
			$installing = wp_installing( true );
			$value      = get_option( $name, null );
		}
	} finally {
		if ( null !== $installing ) {
			wp_installing( $installing );
		}

		if ( $switch ) {
			restore_current_blog();
		}
	}

	return null === $value ? null : (string) $value;
}

/**
 * Set (or, with a Max-Age of 0, clear) the binding cookie: HttpOnly, Secure,
 * SameSite=None (the identity provider's POST to the ACS is a cross-site
 * navigation, which a Lax cookie would not ride), and Path=/ with no Domain,
 * which the __Host- prefix requires. Path=/ means the whole host sees it
 * while a sign-in is outstanding, sub-sites of a subdirectory network
 * included; a multisite forward is unaffected (the main site's ACS only
 * forwards, and the consuming site reads it).
 *
 * @param string $value   Nonce, or '' to clear.
 * @param int    $max_age Seconds.
 * @return bool
 */
function send_binding_cookie( $value, $max_age ) {
	return setcookie( // phpcs:ignore WordPressVIPMinimum.Functions.RestrictedFunctions.cookies_setcookie -- the per-browser sign-in binding, set on the uncached sign-in request and cleared on the ACS request.
		SIGN_IN_BINDING_COOKIE,
		$value,
		array(
			'expires'  => $max_age > 0 ? time() + $max_age : 1,
			'path'     => '/',
			'secure'   => true,
			'httponly' => true,
			'samesite' => 'None',
		)
	);
}

/**
 * `wpsimplesaml_action_verify` at priority 2: after the sign-in screen (1)
 * has refused anything that is not strict base64, ahead of upstream's
 * cross_site_sso() and action_verify() (10). Refuses, with the uniform
 * 400 and an audit line `sign_in_response_refused`:
 *
 * - `unsolicited`: no InResponseTo on the Response (IdP-initiated), or no
 *   Response that can be read;
 * - `unbound_request`: the browser holds no well-formed binding cookie
 *   (decided before any record is read), or its sign-in is for another
 *   request (a Response minted in another browser, or a tab whose start a
 *   newer one replaced);
 * - `unknown_request`: the browser's nonce has no sign-in this site started
 *   in the last SIGN_IN_REQUEST_TTL seconds;
 * - `replayed`: the request was already answered.
 *
 * On the multisite forwarding site only `unsolicited`, `unknown_request` and
 * `replayed` apply, from the by-request-ID index and the answered row, with
 * no cookie read and nothing claimed (refuse_unanswerable_forward()).
 *
 * The answer is claimed only after every check passes, so a refusal writes
 * nothing. The cookie is cleared on the answer and on every refusal.
 * Nothing here runs while the setting is off.
 */
function refuse_unsolicited_response() {
	if ( ! rejects_unsolicited() ) {
		return;
	}

	// Deliberately not wp_unslash()ed: the bytes php-saml reads (see
	// screen_sign_in_response() and PA-vip-sso-021).
	// phpcs:ignore WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- SAML POST binding; bound by the record and the cookie below.
	$raw = isset( $_POST['SAMLResponse'] ) ? (string) $_POST['SAMLResponse'] : '';

	if ( '' === $raw || ! saml_auth() ) {
		return;
	}

	// The site that is only forwarding (RelayState, the sender's choice, names
	// another site) checks what it can without the browser's cookie, before
	// anything is forwarded; the site that consumes the Response does the rest.
	if ( \WPVIP\SSO\Delegation\is_forwarding() ) {
		refuse_unanswerable_forward( response_in_response_to( $raw ) );
		return;
	}

	// Upstream's action_verify() redirects a signed-in user before reading
	// the Response, so nothing is signed in here.
	if ( is_user_logged_in() ) {
		return;
	}

	$in_response_to = response_in_response_to( $raw );

	if ( null === $in_response_to ) {
		refuse_unsolicited( 'unsolicited' );
	}

	$fields = array( 'request' => substr( md5( $in_response_to ), 0, 12 ) );
	$held   = held_binding_nonce();

	// Before any read: without the cookie there is nothing to look up.
	if ( '' === $held ) {
		refuse_unsolicited( 'unbound_request', $fields );
	}

	$request_hash = outstanding_sign_in_request( $held );

	if ( null === $request_hash ) {
		refuse_unsolicited( 'unknown_request', $fields );
	}

	if ( ! hash_equals( $request_hash, hash( 'sha256', $in_response_to ) ) ) {
		refuse_unsolicited( 'unbound_request', $fields );
	}

	// Reached only for the request this browser's live record names, so the
	// name is not the poster's choice; a miss here is dropped from
	// `notoptions` again by the claim's insert below.
	$answered = '_transient_' . SIGN_IN_ANSWERED_PREFIX . md5( $in_response_to );

	if ( null !== get_replay_row( $answered ) ) {
		refuse_unsolicited( 'replayed', $fields );
	}

	// Atomic: of several copies posted at once, exactly one is answered (the
	// INSERT's own affected-row count decides; see add_replay_row()).
	add_replay_row( '_transient_timeout_' . SIGN_IN_ANSWERED_PREFIX . md5( $in_response_to ), (string) ( time() + SIGN_IN_REQUEST_TTL ) );

	if ( ! add_replay_row( $answered, claim_value( '1' ) ) ) {
		refuse_unsolicited( 'replayed', $fields );
	}

	send_binding_cookie( '', 0 );
}

/**
 * On the forwarding site: refuse a Response that is not an answer to a live,
 * unanswered sign-in, before upstream forwards it. Claims nothing and reads
 * no cookie (the receiving site does both), so it also writes no cookie.
 * Runs for a signed-in user too: upstream forwards for them.
 *
 * @param string|null $in_response_to The Response's InResponseTo, null when none.
 */
function refuse_unanswerable_forward( $in_response_to ) {
	if ( null === $in_response_to ) {
		refuse_sign_in( 'unsolicited' );
	}

	$problem = forwardable_sign_in_problem( $in_response_to );

	if ( '' !== $problem ) {
		refuse_sign_in( $problem, array( 'request' => substr( md5( $in_response_to ), 0, 12 ) ) );
	}
}

/**
 * Whether the signed assertion names the request it answers: every bearer
 * SubjectConfirmationData php-saml could accept (the selection
 * assertion_binding_findings() uses) carries an InResponseTo equal to the
 * Response's, which is not empty, and each assertion has at least one. Pure.
 * Anything unreadable is not bound.
 *
 * @param string $xml Response document as php-saml validated it (decrypted).
 * @return bool
 */
function assertion_is_bound_to_request( $xml ) {
	$dom = new \DOMDocument();

	if ( '' === $xml || ! @$dom->loadXML( $xml, LIBXML_NONET ) ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- unreadable input is not bound.
		return false;
	}

	$xpath = new \DOMXPath( $dom );
	$xpath->registerNamespace( 'samlp', 'urn:oasis:names:tc:SAML:2.0:protocol' );
	$xpath->registerNamespace( 'saml', 'urn:oasis:names:tc:SAML:2.0:assertion' );

	$roots = $xpath->query( '/samlp:Response' );
	$root  = $roots && 1 === $roots->length ? $roots->item( 0 ) : null;
	$want  = $root instanceof \DOMElement ? $root->getAttribute( 'InResponseTo' ) : '';

	if ( '' === $want ) {
		return false;
	}

	$assertions = $xpath->query( '/samlp:Response/saml:Assertion' );

	if ( ! $assertions || 0 === $assertions->length ) {
		return false;
	}

	foreach ( $assertions as $assertion ) {
		$bearer = 0;

		foreach ( xpath_nodes( $xpath, 'saml:Subject/saml:SubjectConfirmation', $assertion ) as $confirmation ) {
			if ( $confirmation->hasAttribute( 'Method' ) && BEARER_METHOD !== $confirmation->getAttribute( 'Method' ) ) {
				continue;
			}

			$data = $confirmation->getElementsByTagName( 'SubjectConfirmationData' )->item( 0 );

			if ( ! $data instanceof \DOMElement ) {
				continue;
			}

			++$bearer;

			if ( $data->getAttribute( 'InResponseTo' ) !== $want ) {
				return false;
			}
		}

		if ( 0 === $bearer ) {
			return false;
		}
	}

	return true;
}

/**
 * Clear the binding cookie and end the sign-in with the uniform refusal.
 *
 * @param string $reason Audit reason.
 * @param array  $fields Extra fixed audit fields (the short `request` hash).
 */
function refuse_unsolicited( $reason, array $fields = array() ) {
	send_binding_cookie( '', 0 );
	refuse_sign_in( $reason, $fields );
}

/**
 * The InResponseTo of a posted Response, read from the same bytes and with
 * the same decoder php-saml's Response constructor uses, from the root
 * element php-saml compares (Response::isValid()). Null when there is none,
 * or when the value is not strict base64 or not a SAML Response.
 *
 * @param string $raw SAMLResponse as posted (slashed, as php-saml reads it).
 * @return string|null
 */
function response_in_response_to( $raw ) {
	if ( false === base64_decode( $raw, true ) ) { // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- SAML POST binding; must match php-saml.
		return null;
	}

	try {
		$dom = \OneLogin\Saml2\Utils::loadXML( new \DOMDocument(), base64_decode( $raw ) ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- SAML POST binding; must match php-saml.
	} catch ( \Throwable $e ) {
		return null;
	}

	if ( ! $dom instanceof \DOMDocument || ! $dom->documentElement ) {
		return null;
	}

	$root = $dom->documentElement;

	if ( \OneLogin\Saml2\Constants::NS_SAMLP !== $root->namespaceURI || 'Response' !== $root->localName ) {
		return null;
	}

	$value = (string) $root->getAttribute( 'InResponseTo' );

	return '' === $value ? null : $value;
}
