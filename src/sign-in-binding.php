<?php
/**
 * Opt-in refusal of unsolicited sign-in responses, bound to the browser that
 * asked for them (VIP_SAML_REJECT_UNSOLICITED).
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
 *    on the main site (the row layout, SIGN_IN_REQUEST_TTL;
 *    one outstanding sign-in per nonce, sent again by the browser's next
 *    start while it has time left and overwritten once it has not),
 *    sets the nonce in a __Host- cookie (HttpOnly, Secure, SameSite=None,
 *    Path=/, no Domain), and redirects. Upstream's own callbacks would
 *    redirect and exit inside Auth::login() before anything could read the
 *    request ID, so VIP runs first (priority 9) and exits; upstream's never
 *    runs. VIP stands down whenever upstream's callback has been unhooked
 *    (the kill switch and the VIP Support exemption unhook it), so those
 *    controls keep working unchanged.
 *  - Verify, ahead of upstream (priority 2, after the sign-in screen at 1):
 *    the browser must present a well-formed nonce (checked before anything
 *    is read, so an anonymous POST cannot choose a row to look up), and the
 *    record for that nonce must be live and name the Response's
 *    InResponseTo. Nothing is written here: the Response is still only
 *    bytes anyone could have posted.
 *  - After php-saml validated the Response (`wpsimplesaml_match_user`
 *    priority 3): the validated document must answer the
 *    request the check above accepted, and the answer is claimed
 *    atomically, once. Every refusal, at either step, is the uniform 400
 *    (refuse_sign_in()).
 *
 * WHAT ANOTHER SITE CANNOT END (red team 0.13.0 PR-01). The
 * cookie is SameSite=None, so a page on any site can make the browser send
 * it. A refusal therefore changes nothing: not the cookie, not the record. A
 * forged Response naming some other request is refused and the browser's own
 * sign-in can still be answered. Only the answer that passed every check and
 * was claimed clears the cookie, and only a sign-in start replaces the
 * record. A start that the browser says another site caused (Sec-Fetch-Site:
 * cross-site or same-site) does not replace a record or token that is still live: it starts
 * nothing and shows a page with a link to start again from this site
 * (keep_outstanding_sign_in()). A browser that sends no Sec-Fetch-Site
 * header is treated as before.
 *
 * WHAT A START MAY WRITE (red team 0.13.0 VAL-06). A start
 * used to write four option rows whoever asked, as often as they asked. Two
 * rules bound that. (1) A browser whose cookie names a request that can
 * still be answered is sent to the identity provider with that same request
 * again: nothing is built, nothing is written, the record and the cookie
 * keep their expiry (reusable_sign_in_url()). The request is kept in the
 * record sealed under a key made from the browser's nonce, which the site
 * never stores, so only the browser that holds the cookie can have it sent
 * again, and no browser can choose it: php-saml made the ID at the first
 * start. Another site's start is still ended first, as above. The request is
 * sent again only by a start for the site and identity provider it was made
 * for (sign_in_reuse_context(), red team 0.13.1 CH-02): on a subdirectory
 * network every site shares the host and so the one __Host- cookie, and site
 * B must never send site A's request, with site A's ACS, to site A's
 * identity provider. And only while it is young (SIGN_IN_REUSE_MAX_AGE): an
 * older one, still live, is replaced by a new request. (2) A start
 * that would write rows is counted in the object cache, per client and per
 * options table, and only when it writes them (sign_in_start_budget(), red
 * team 0.13.1 VAL-02). A client past its budget (SIGN_IN_STARTS_PER_CLIENT) in one minute
 * gets a 429 page and nothing is built or written; nobody else is touched.
 * Past the table's ceiling (SIGN_IN_STARTS_PER_WINDOW) no row is ever
 * written: a new start is bound by a signed cookie instead (below). On a
 * forced site a credential POST to wp-login.php starts nothing and is not
 * counted.
 *
 * PAST THE CEILING. Through 0.13.1 a start past the
 * ceiling got the 429 page, so a flood from many addresses refused every
 * new sign-in on the site or network. Now such a start builds its request
 * and puts a token in the same __Host- cookie instead of writing rows:
 * `v1.<payload>.<mac>`, base64url, the payload holding SHA-256 of the
 * request ID (never the ID itself, red team 0.14.0 VAL-I1), when
 * it was issued and when it expires (SIGN_IN_REQUEST_TTL), and a tag of
 * sign_in_reuse_context(), all under HMAC-SHA-256 with a key derived from
 * wp_salt( 'auth' ) (sign_in_token_key()). Verify checks the MAC, then the
 * expiry, then that the context is this site's now, then that the hash is
 * that of the Response's InResponseTo, with no read keyed by the request
 * before the MAC (configuration reads happen as on every sign-in), and refuses
 * with the reasons and the uniform 400 above. The claim after validation is
 * the same one-time claim. A nonce never parses as a token and a token is
 * never a nonce. Nothing is stored server-side, so a token cannot be sent
 * again (no reuse) and a salt rotation refuses the tokens outstanding. For
 * SIGN_IN_REQUEST_TTL after the last such start, the multisite forwarding
 * site does not refuse a Response only because it has no index row
 * (cookie_bound_window_open()); the consuming site still requires its token.
 *
 * WHY __Host-. A cookie without the prefix can be written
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
 * only forwards, runs a lighter one first: RelayState
 * chooses forwarding and the sender controls it, so a Response with no
 * InResponseTo, or one that names no live, unanswered sign-in, is refused
 * there and never forwarded. That check needs no cookie (the forwarding host
 * may not be the one that set it), so it reads the by-request-ID index row
 * written beside the nonce row, and it claims nothing: the consuming site
 * claims. Forwarding itself signs nobody in. Upstream's cross_site_sso()
 * (10, hooked ahead of action_verify() on the same action) prints the
 * forwarding form and exits, or wp_die()s on a host that is not allowed.
 *
 * THE ASSERTION MUST NAME THE REQUEST TOO. The root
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
use function WPVIP\SSO\Store\is_claimed;

use const WPVIP\SSO\Store\KIND_SIGN_IN_ANSWER;

/** Record prefix for an outstanding AuthnRequest (an option pair, see Security\put_record_row()). */
const SIGN_IN_REQUEST_PREFIX = 'vip_sso_authn_req_';

/**
 * Record prefix for the by-request-ID index of an outstanding AuthnRequest,
 * read by the multisite forwarding site, which holds no cookie for the
 * browser.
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

/** A sealed request as a record holds it: standard base64, nothing else. */
const SIGN_IN_SEALED_PATTERN = '/\\A[A-Za-z0-9+\\/]{40,8192}={0,2}\\z/';

/**
 * Seconds an outstanding request must still have for a new start from the
 * same browser to send it again. With less left, the person
 * could not finish at the identity provider in time, so that start makes a
 * new request with its own SIGN_IN_REQUEST_TTL, as every start did before.
 * Sending a request again never moves its expiry. With SIGN_IN_REUSE_MAX_AGE
 * at 180 and a ten-minute life this rule never decides today (a request young
 * enough has 420 seconds left); it is kept so that a shorter
 * SIGN_IN_REQUEST_TTL can never send a request that is about to expire.
 */
const SIGN_IN_REUSE_MIN_LEFT = 120;

/**
 * Most seconds since an outstanding request was issued for a new start from
 * the same browser to send it again (0.13.1, red team 0.13.1 CH-02). Older,
 * and still live, the start makes a new request, as every start did before
 * 
 *
 * Why 180. Identity providers commonly check an AuthnRequest's IssueInstant
 * against their clock with a few minutes' allowance for skew, and some apply
 * a maximum request age; a request sent again carries its first start's
 * IssueInstant, so an old one can be refused at the identity provider for
 * nothing the person did. Three minutes stays inside the usual allowances
 * (Okta accepted a request sent again in testing), still covers a double
 * click, a second tab and a quick retry, which is what the reuse is for, and
 * keeps the age of a request in flight far below the ten minutes it can be
 * answered for. The age is the record's expiry less SIGN_IN_REQUEST_TTL: the
 * record holds no other time, and every record is written with that life.
 */
const SIGN_IN_REUSE_MAX_AGE = 180;

/** Seconds in one window of the counts of sign-in starts that write rows (per client, and the ceiling). */
const SIGN_IN_STARTS_WINDOW = 60;

/**
 * Most sign-in starts that write rows from one client (REMOTE_ADDR) per
 * window: 120 a minute (red team 0.13.1 VAL-02; Chris, 2026-11-18). A
 * client past it gets the 429 page; every other client is unaffected.
 * `vip_sso_sign_in_start_client_budget` changes it
 * (sign_in_start_client_budget()).
 *
 * Why 120. The budget is set for shared corporate egress, not for one
 * browser: an office NAT, a VPN or a cloud security proxy puts many people
 * behind one address, and they arrive together at the start of a working
 * day. A person writes rows about once per sign-in (a second click, a second
 * tab and a quick retry within SIGN_IN_REUSE_MAX_AGE send the same request
 * again and are not counted), so 120 a minute is two people a second behind
 * one address. A client past it refuses only starts from its own address
 * (IPv4, or IPv6 /56), and a flood from it writes at most 480 rows a minute
 * (four a start). No page, on another site or on this origin (a sibling
 * site of a subdirectory network, an author's post), can spend it from a
 * visitor's browser: a request that is not a top-level navigation is never
 * counted (request_is_subresource(), red team 0.14.0 VAL-02, verify 0.14.0
 * r2 V2-02), and neither is a prefetch or a prerender
 * (request_is_speculative()). What is
 * left is the shared-address trade-off: anyone who really starts sign-ins
 * from an address (a top-level navigation, or a client that sends no fetch
 * metadata, such as curl) spends that address's budget. The budget
 * does not have to guard the options table: the ceiling
 * (SIGN_IN_STARTS_PER_WINDOW) is the row guard, and it never refuses.
 *
 * An operator whose people arrive through fewer, busier addresses can raise
 * it, or key it on something finer with `vip_sso_sign_in_start_client_key`
 * (sign_in_start_client_key()).
 */
const SIGN_IN_STARTS_PER_CLIENT = 120;

/**
 * The ceiling: most sign-in starts that write rows per options table and
 * window, 6,000 a minute (red team 0.13.0 VAL-06 and 0.13.1
 * VAL-02, VAL-I7). The row guard.
 *
 * Past it a new start writes no row: it is bound by a signed cookie
 * (start_cookie_bound_sign_in(); through 0.13.1 it got the
 * 429 page), so no row is ever written past the ceiling. A browser
 * whose request can be sent again writes nothing and passes, and a signed-in
 * user never starts one. The per-client budget comes first, so filling the
 * ceiling takes at least 51 budgets at once: 51 IPv4 addresses or IPv6 /56
 * blocks (red team 0.14.0 VAL-03; one holder of a /50 or larger has that
 * many). Past it nobody is refused, so what that buys is the row bound below
 * and the forwarding window (cookie_bound_window_open()).
 *
 * Per options table, not per site: every site's records land on the main
 * site's table (peek_sign_in_row(), put_record_row()), so on a network the
 * count is the network's and the bound does not grow with the site count.
 * Rows: at most 24,000 a minute per table (four a start), about 1.7 million
 * before the hourly purge has removed the first ones. 6,000 a minute is
 * 100 a second, twice the load harness's standard sign-in storm (50 a
 * second, tests/load, S1), so no rate the plugin is tested to carry
 * reaches it.
 */
const SIGN_IN_STARTS_PER_WINDOW = 6000;

/**
 * Object cache group of the counts of sign-in starts. A global group, so
 * every site of a network counts in one place. Never an option or a
 * transient.
 */
const SIGN_IN_RATE_GROUP = 'vip_sso_sign_in_rate';

/**
 * The browser-binding cookie. The __Host- prefix makes browsers refuse it
 * from any other host; an unprefixed cookie of any name is
 * never read.
 */
const SIGN_IN_BINDING_COOKIE = '__Host-vip_sso_sign_in';

/**
 * A cookie-bound start's token as the cookie holds it:
 * `v1.`, the base64url payload (8 bytes of times, a 32-byte context tag and
 * the 32-byte SHA-256 of the request ID, red team 0.14.0 VAL-I1: 72 bytes,
 * 96 characters), `.`, and the base64url HMAC-SHA-256 (43 characters).
 * Nothing else parses.
 */
const SIGN_IN_TOKEN_PATTERN = '/\\Av1\\.([A-Za-z0-9_-]{96})\\.([A-Za-z0-9_-]{43})\\z/';

/** Longest cookie value read as a token: exactly what the pattern allows, 143 characters. */
const SIGN_IN_TOKEN_MAX_LENGTH = 143;

/** A request ID a token may be issued for: an XML NCName as php-saml makes them, 128 characters at most. */
const SIGN_IN_TOKEN_ID_PATTERN = '/\\A[A-Za-z_][A-Za-z0-9._-]{0,127}\\z/';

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
 * `template_redirect` at priority 8, ahead of upstream's endpoint() (9) and
 * of the unconfigured refusal (8, registered after this one), which build a
 * config: with more than one IdP loaded, end an /sso/ request that selects no
 * IdP, before anything is built, counted or written.
 *
 * - A response (`/sso/verify`, or a response posted to `/sso/login`) whose
 *   one Issuer no loaded IdP has: `sign_in_response_refused` `idp_unknown`.
 * - A start (`/sso/login`) naming a key no loaded IdP has or this site does
 *   not offer: `sign_in_start_refused` `idp_unknown` or `idp_not_offered`.
 * - A start that names none while several are offered and no rule chose:
 *   the chooser's case. `vip_sso_idp_choice_needed` lets the chooser take the
 *   request (it redirects and ends it); one that comes back is refused like
 *   an unknown key, so no start ever falls through to a default IdP. A
 *   signed-in visitor is left to upstream, which sends them on.
 *
 * Everything else (metadata, sls, any other path) selects the primary and
 * never reaches the refusals. With one IdP loaded active() is never null, and
 * a request outside /sso/ reads nothing.
 *
 * @action template_redirect 8
 */
function refuse_unavailable_idp() {
	$action = \WPVIP\SSO\SpKey\request_action();

	if ( '' === $action || null !== \WPVIP\SSO\Idps\active() ) {
		return;
	}

	$reason = \WPVIP\SSO\Idps\refusal();

	// phpcs:ignore WordPress.Security.NonceVerification.Missing -- presence check only; the response is judged by its signature downstream.
	if ( 'verify' === $action || isset( $_POST['SAMLResponse'] ) ) {
		refuse_sign_in( '' === $reason ? 'idp_unknown' : $reason );
	}

	if ( '' === $reason && is_user_logged_in() ) {
		return;
	}

	refuse_idp_start_unselected( true );
}

/**
 * `wp_authenticate` at priority 2, ahead of the bound start (9) and
 * upstream's redirect (10): the same refusal as refuse_unavailable_idp() for
 * forced SSO's start from wp-login.php. It acts only where a start would
 * run: forced, upstream's redirect still hooked, no credential attempt (that
 * is refused at the start of the `authenticate` chain), and no signed-in
 * user unless `reauth`.
 *
 * @action wp_authenticate 2, 2 args
 *
 * @param mixed $username Submitted username (wp_signon() passes it).
 * @param mixed $password Submitted password.
 */
function refuse_unavailable_idp_at_login( $username = '', $password = '' ) {
	if ( false === has_action( 'wp_authenticate', 'HumanMade\\SimpleSaml\\authenticate_with_sso' ) || ! apply_filters( 'wpsimplesaml_force', false ) ) {
		return;
	}

	// phpcs:ignore WordPress.Security.NonceVerification.Missing, WordPress.Security.NonceVerification.Recommended -- presence checks only, as end_forced_credential_start() and start_bound_sign_in_from_forced_login().
	if ( ( is_string( $username ) && '' !== $username ) || ( is_string( $password ) && '' !== $password ) || isset( $_POST['log'] ) || isset( $_POST['pwd'] ) || ( is_user_logged_in() && empty( $_REQUEST['reauth'] ) ) || null !== \WPVIP\SSO\Idps\active() ) {
		return;
	}

	refuse_idp_start_unselected( true );
}

/**
 * End a start that has no IdP: the refusal of active() being null.
 *
 * @param bool $choose True where the chooser may take a start that named no
 *                     IdP (`vip_sso_idp_choice_needed`) before it is refused.
 */
function refuse_idp_start_unselected( $choose = false ) {
	$reason = \WPVIP\SSO\Idps\refusal();

	if ( '' === $reason && $choose ) {
		/**
		 * A sign-in start named no identity provider, several are offered and
		 * no `vip_sso_sign_in_idp` rule chose: the chooser shows itself here
		 * (it redirects and ends the request). A start no callback ended is refused.
		 *
		 * @param string $redirect Where the user lands after sign-in.
		 */
		do_action( 'vip_sso_idp_choice_needed', \HumanMade\SimpleSaml\get_redirection_url() );
	}

	refuse_idp_start( '' === $reason ? 'idp_unknown' : $reason );
}

/**
 * End a sign-in start the IdP selection refused: one uniform 400 whatever the
 * reason, never cached, nothing built, signed, counted or recorded. One
 * `sign_in_start_refused` line with the reason (`idp_unknown` or
 * `idp_not_offered`), never the key the request named, at most once an hour
 * per site and reason (the request is anonymous and repeatable).
 *
 * @param string $reason `idp_unknown` or `idp_not_offered`.
 */
function refuse_idp_start( $reason ) {
	if ( ! audit_line_recently_written( 'sign_in_start_refused|' . get_current_blog_id() . '|' . $reason ) ) {
		log_event( 'sign_in_start_refused', array( 'reason' => $reason ) );
	}

	send_start_response_headers();

	wp_die( esc_html__( 'Single sign-on could not be started. Go back and choose again, or contact your administrator.', 'vip-sso' ), '', array( 'response' => 400 ) );

	// A site wp_die_handler that returns must not fall through to a start.
	exit;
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
 *
 * Two requests start nothing here (red team 0.13.1 VAL-02 and VAL-I8):
 *
 * - A credential attempt (wp_signon() with a username or password, or a
 *   POST carrying `log` or `pwd`). Core fires this action on every
 *   wp-login.php POST, before the `authenticate` filter where
 *   refuse_password_when_forced() (99) refuses the password, so each
 *   password-spray POST used to be a counted start that wrote rows. Now it
 *   writes nothing and is not counted, and upstream's redirect is unhooked
 *   for the request so the attempt gets that refusal, decided at the start
 *   of the `authenticate` chain with no password evaluated
 *   (refuse_forced_credentials_before_password_check()). Where the refusal
 *   does not apply (`vip_sso_allow_alt_auth_when_forced`), the attempt
 *   starts a sign-in as before.
 * - A signed-in user, unless wp-login.php asks for a new sign-in
 *   (`reauth`). Upstream's redirect is unhooked for the request too, so
 *   core sends them on to where they were going.
 *
 * @param string $username Submitted username (wp_signon() passes it).
 * @param string $password Submitted password.
 */
function start_bound_sign_in_from_forced_login( $username = '', $password = '' ) {
	if ( ! rejects_unsolicited() || false === has_action( 'wp_authenticate', 'HumanMade\\SimpleSaml\\authenticate_with_sso' ) ) {
		return;
	}

	if ( ! apply_filters( 'wpsimplesaml_force', false ) ) {
		return;
	}

	if ( end_forced_credential_start( $username, $password ) ) {
		return;
	}

	if ( is_user_logged_in() && empty( $_REQUEST['reauth'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- presence check of core's own wp-login.php flag.
		remove_action( 'wp_authenticate', 'HumanMade\\SimpleSaml\\authenticate_with_sso' );
		return;
	}

	start_bound_sign_in( \HumanMade\SimpleSaml\get_redirection_url() );
}

/**
 * A forced-site credential attempt starts nothing, signs nothing and is
 * counted nowhere, on either path (red team 0.13.1 VAL-02; the default path
 * since verify 0.15.1 r1 F-04): wp_signon() with a username or password, or
 * a POST carrying `log` or `pwd`. Upstream's redirect is unhooked for the
 * request and the attempt is refused at the start of the `authenticate`
 * chain, with no password evaluated
 * (refuse_forced_credentials_before_password_check()). Where the refusal does
 * not apply (`vip_sso_allow_alt_auth_when_forced`, block_alt_auth_when_forced()
 * true), the attempt starts a sign-in as before and this returns false.
 *
 * The caller has checked that SSO is forced and upstream's redirect is hooked.
 *
 * @param mixed $username Submitted username (wp_signon() passes it).
 * @param mixed $password Submitted password.
 * @return bool True when the attempt was ended here: the caller starts nothing.
 */
function end_forced_credential_start( $username, $password ) {
	// phpcs:ignore WordPress.Security.NonceVerification.Missing -- presence check only; core's own login form, refused by refuse_password_when_forced().
	$credentials = ( is_string( $username ) && '' !== $username ) || ( is_string( $password ) && '' !== $password ) || isset( $_POST['log'] ) || isset( $_POST['pwd'] );

	// block_alt_auth_when_forced( true ) is true only where a site lets other
	// sign-ins through under forced SSO; there the password is not refused, so
	// the attempt starts as it did before.
	if ( ! $credentials || block_alt_auth_when_forced( true ) ) {
		return false;
	}

	remove_action( 'wp_authenticate', 'HumanMade\\SimpleSaml\\authenticate_with_sso' );
	refuse_forced_credentials_before_password_check( $password );

	return true;
}

/**
 * The gates of upstream's own starts on the default path
 * (VIP_SAML_REJECT_UNSOLICITED off; SpSigningKey\sign_upstream_login_start()
 * and sign_upstream_forced_start()), the same two the bound start applies
 * first (verify 0.15.1 r1 F-01): a speculative request
 * (request_is_speculative()) and a request that is not a top-level document
 * navigation (request_is_subresource(), whatever Sec-Fetch-Site says) get the
 * HTTP 409 "Sign-in not started" page, never stored, and nothing is built,
 * signed or counted. So no page can make its visitors' browsers start or sign
 * a sign-in here. A request without fetch metadata (an older browser, curl)
 * passes, as before. The default path has no start budget: it writes no row.
 *
 * @param string $redirect Where the user lands after sign-in (RelayState).
 */
function gate_upstream_start( $redirect ) {
	if ( null === \WPVIP\SSO\Idps\active() ) {
		refuse_idp_start_unselected();
	}

	if ( request_is_speculative() ) {
		refuse_speculative_start( $redirect );
	}

	if ( request_is_subresource() ) {
		send_start_response_headers();
		refuse_subresource_start( $redirect );
	}
}

/**
 * Refuse a forced-site credential attempt at the start of the `authenticate`
 * chain, before core evaluates the password (verify 0.13.1 r2 V2-03).
 *
 * Through 0.13.0 upstream's redirect exited before any `authenticate`
 * filter ran, so a password posted to a forced site was never checked:
 * no bcrypt per attempt, and no timing difference between an account that
 * exists and one that does not. Called by
 * start_bound_sign_in_from_forced_login() only after every exemption has
 * passed it by (setting off, upstream's redirect unhooked by the kill switch
 * or VIP Support, not forced, `vip_sso_allow_alt_auth_when_forced`), for
 * this one attempt it:
 *
 * - takes core's username and email password checks (20) off the chain, so
 *   no account's password hash is computed;
 * - refuses at priority 1 (refuse_forced_credentials_early());
 * - keeps refuse_password_when_forced() (99) as the one place that writes
 *   the `password_auth_refused` audit line, as before;
 * - at PHP_INT_MAX (end_forced_credential_attempt()) puts core's checks
 *   back and keeps the refusal, so no filter registered before it can turn
 *   it into a sign-in.
 *
 * A blank password (after core's trim()) is left to core, which answers
 * "the password field is empty" before looking up any account; the refusal
 * at 99 leaves a blank password alone too.
 *
 * @param mixed $password The password wp_signon() passed to `wp_authenticate`.
 */
function refuse_forced_credentials_before_password_check( $password ) {
	if ( ! is_string( $password ) || '' === trim( $password ) ) {
		return;
	}

	$removed = (array) ( $GLOBALS['vip_sso_forced_credential_checks'] ?? array() );

	foreach ( array( 'wp_authenticate_username_password', 'wp_authenticate_email_password' ) as $check ) {
		if ( 20 === has_filter( 'authenticate', $check ) ) {
			remove_filter( 'authenticate', $check, 20 );
			$removed[] = $check;
		}
	}

	$GLOBALS['vip_sso_forced_credential_checks'] = $removed;

	add_filter( 'authenticate', __NAMESPACE__ . '\\refuse_forced_credentials_early', 1, 3 );
	add_filter( 'authenticate', __NAMESPACE__ . '\\end_forced_credential_attempt', PHP_INT_MAX, 1 );
}

/**
 * `authenticate` at priority 1, for a forced-site credential attempt only
 * (refuse_forced_credentials_before_password_check()): the forced-SSO
 * refusal, before any password is evaluated. Writes nothing; the audit line
 * is refuse_password_when_forced()'s.
 *
 * @return \WP_Error
 */
function refuse_forced_credentials_early() {
	return forced_password_refusal();
}

/**
 * `authenticate` at PHP_INT_MAX, the end of a forced-site credential
 * attempt: puts back core's password checks this attempt took off, removes
 * this attempt's callbacks, and returns the forced-SSO refusal whatever a
 * filter after 99 returned.
 *
 * One filter still runs after it: a site callback added to `authenticate`
 * at PHP_INT_MAX after this one was (for example from a `wp_authenticate`
 * callback after priority 9) runs last and can sign in. That takes
 * deliberate site code and is left to it (verify 0.13.1 r3 V3-02).
 *
 * @param mixed $user Result so far.
 * @return \WP_Error
 */
function end_forced_credential_attempt( $user ) {
	remove_filter( 'authenticate', __NAMESPACE__ . '\\refuse_forced_credentials_early', 1 );
	remove_filter( 'authenticate', __NAMESPACE__ . '\\end_forced_credential_attempt', PHP_INT_MAX );

	foreach ( (array) ( $GLOBALS['vip_sso_forced_credential_checks'] ?? array() ) as $check ) {
		add_filter( 'authenticate', $check, 20, 3 );
	}

	unset( $GLOBALS['vip_sso_forced_credential_checks'] );

	return is_wp_error( $user ) && 'vip_sso_forced' === $user->get_error_code() ? $user : forced_password_refusal();
}

/**
 * Build the AuthnRequest, record it bound to this browser, set the binding
 * cookie, and send the browser to the identity provider. Returns only when
 * SSO is not configured, leaving the request to upstream as before.
 *
 * In this order, each step before anything is built or written:
 *
 * 0. A speculative request (a speculation rules prefetch or prerender, a
 *    `<link rel="prefetch">`) never starts anything (request_is_speculative(),
 *    verify 0.14.0 r2): the browser is only guessing the person may click, and
 *    a page on any site can make it guess without the person doing anything.
 *    It is ended before the keep, the reuse and the budget
 *    (refuse_speculative_start()): no row, no cookie, no count, no redirect.
 *    Every other response of a start carries start_response_headers(), so no
 *    cache in front stores one.
 * 1. A request another site caused never replaces a sign-in this browser
 *    still has outstanding (keep_outstanding_sign_in()).
 *    Nor does one that is not a top-level navigation start anything: an
 *    image, a frame, a script's fetch or any other subresource request,
 *    from another site or from this origin (a sibling site of a
 *    subdirectory network, an author's post), is ended before it is
 *    counted, built or written (request_is_subresource(), red team 0.14.0
 *    VAL-02, verify 0.14.0 r2 V2-02).
 * 2. A browser with a request outstanding that this site made for the
 *    identity provider it uses now, issued at most SIGN_IN_REUSE_MAX_AGE
 *    seconds ago, is sent to the identity provider with that request again
 *    (reusable_sign_in_url()): no row, no cookie, no new
 *    expiry, only when `vip_sso_reuse_sign_in_start` is true, which is not
 *    the default since 0.15.0 (reuses_sign_in_start()). Any other
 *    outstanding request is replaced by step 3.
 * 3. Any other start would write rows, so it is counted (sign_in_start_budget(),
 *    red team 0.13.1 VAL-02): past its client's budget it is refused with the
 *    429 page and counted nowhere; past the ceiling of the options table it
 *    writes nothing and is bound by a signed cookie instead
 *    (start_cookie_bound_sign_in()); otherwise it writes its
 *    rows, is counted once for its client and once for the ceiling, and
 *    replaces whatever the browser had outstanding (the 0.13.0 rule).
 *
 * The record is read only for a well-formed nonce cookie and never cached on
 * a miss (peek_sign_in_row()), so a made-up cookie costs one read and writes
 * nothing. A token cookie is never a read.
 *
 * @param string $redirect Where the user lands after sign-in (RelayState).
 */
function start_bound_sign_in( $redirect ) {
	// No IdP selected (the gates ahead of this ended such a start already):
	// never a start at whichever IdP a config happens to build for.
	if ( null === \WPVIP\SSO\Idps\active() ) {
		refuse_idp_start_unselected();
	}

	$auth = saml_auth();

	if ( ! $auth ) {
		return;
	}

	// A prefetch or prerender is never a start (verify 0.14.0 r2): ended here,
	// before the keep, the reuse and the budget, so it spends nobody's.
	if ( request_is_speculative() ) {
		refuse_speculative_start( $redirect );
	}

	send_start_response_headers();

	$held = held_binding_nonce();
	$live = '' !== $held ? outstanding_sign_in( $held ) : null;

	// A live token is kept like a live record. Never a read.
	$token = '' === $held ? held_sign_in_token() : null;

	if ( ( null !== $live || ( null !== $token && $token['expires'] > time() ) ) && request_is_cross_site() ) {
		keep_outstanding_sign_in( $redirect );
	}

	// A subresource request, from any site, is never counted (red team 0.14.0
	// VAL-02, verify 0.14.0 r2 V2-02): ended here, before the reuse and the
	// budget, so it spends nobody's.
	if ( request_is_subresource() ) {
		refuse_subresource_start( $redirect );
	}

	$reuse = reuses_sign_in_start();

	if ( null !== $live && $reuse ) {
		// A request sent again writes nothing, but signing it costs a private
		// key operation, so it is counted in the client's budget like any
		// start that signs (red team 0.15.1 CH-06); taken back below when it
		// is not sent again, so the start is not counted twice.
		$counted = signing_start_counted();

		if ( false === $counted ) {
			refuse_capped_sign_in_start( $redirect, 'client' );
		}

		// The managed signing key signs the request sent again,
		// unless an operator keypair does, or request signing is off.
		\WPVIP\SSO\SpSigningKey\sign_with( $auth );

		$again = reusable_sign_in_url( $auth, $held, $live, $redirect );

		if ( '' !== $again ) {
			if ( function_exists( 'nocache_headers' ) ) {
				nocache_headers();
			}

			wp_redirect( $again ); // phpcs:ignore WordPress.Security.SafeRedirect.wp_redirect_wp_redirect -- the configured IdP's own SSO endpoint, built by php-saml, never user input.
			exit;
		}

		if ( true === $counted ) {
			uncount_signing_start();
		}
	}

	$budget = sign_in_start_budget();

	if ( 'row' !== $budget && 'ceiling' !== $budget ) {
		refuse_capped_sign_in_start( $redirect, 'client' );
	}

	// Signed only once the start is inside its client's budget, which counted
	// it (red team 0.15.1 CH-06): a new request, row-bound or cookie-bound.
	\WPVIP\SSO\SpSigningKey\sign_with( $auth );

	if ( 'ceiling' === $budget ) {
		start_cookie_bound_sign_in( $auth, $redirect );
	}

	$url   = (string) $auth->login( $redirect, array(), false, false, true );
	$id    = (string) $auth->getLastRequestID();
	$nonce = binding_nonce();

	record_sign_in_request( $id, hash( 'sha256', $nonce ), $reuse ? seal_sign_in_request( $nonce, $id, $url, sign_in_reuse_context( $auth ) ) : '' );
	send_binding_cookie( $nonce, SIGN_IN_REQUEST_TTL );

	if ( function_exists( 'nocache_headers' ) ) {
		nocache_headers();
	}

	wp_redirect( $url ); // phpcs:ignore WordPress.Security.SafeRedirect.wp_redirect_wp_redirect -- the configured IdP's own SSO endpoint, built by php-saml, never user input.
	exit;
}

/**
 * Whether a start from a browser with a young outstanding request sends that
 * request again, `vip_sso_reuse_sign_in_start`, default
 * false since 0.15.0 (D-R1).
 *
 * An identity provider with a replay cache (Shibboleth IdP's default) refuses
 * an AuthnRequest ID it has already seen, so with reuse on a second click
 * within SIGN_IN_REUSE_MAX_AGE shows its "message replay" or "stale request"
 * page (verify 0.13.1 r1 V1-05). Off, the default for every identity
 * provider: every start makes a new request, which replaces the browser's
 * record (the 0.13.0 behavior), and no request is sealed. The start cap is
 * unchanged either way. Return true from the filter to send the outstanding
 * request again, for an identity provider known to accept it.
 *
 * @return bool
 */
function reuses_sign_in_start() {
	/**
	 * Filters whether a second sign-in start from the same browser sends the
	 * outstanding AuthnRequest again instead of making a new one.
	 *
	 * @param bool $reuse Default false.
	 */
	return false !== apply_filters( 'vip_sso_reuse_sign_in_start', false );
}

/**
 * Which budget a start that would write rows falls in, counted only when it
 * writes them (red team 0.13.1 VAL-02; before it):
 *
 * - `client`: its client already started SIGN_IN_STARTS_PER_CLIENT in this
 *   window (sign_in_start_client_budget()). Refused (429); counted nowhere.
 * - `ceiling`: the options table already took SIGN_IN_STARTS_PER_WINDOW in
 *   this window. Bound by a signed cookie, no row; counted
 *   for its client, since it still builds and may sign a request, and not for
 *   the ceiling.
 * - `row`: it writes its rows, counted once for its client and once for the
 *   ceiling.
 *
 * Each count is one object cache entry per window, added with a TTL and
 * incremented, the pattern of audit_line_recently_written() with a counter
 * where that has a flag. Incrementing first and taking the increment back
 * when the start will not write keeps the count exact under concurrency (no
 * read then write) and leaves refused starts out of it. Never an option or a
 * transient: a refused start costs three cache operations and no database
 * statement. The group is global and the keys name the options table
 * (sign_in_rate_key()), so a network has one ceiling and one budget per
 * client.
 *
 * Without a persistent object cache the entries last for the request, a
 * count never passes 1, and nothing is capped: such a site keeps the 0.13.0
 * behavior (rows per start, purged hourly) and `wp vip-sso preflight` warns.
 * A count that cannot be made (an increment that fails) lets the start write
 * its rows: refusing sign-ins because a cache node is away would be the worse
 * failure, and these counts protect the options table, not an account.
 *
 * @return string `client`, `ceiling` or `row`.
 */
function sign_in_start_budget() {
	if ( ! function_exists( 'wp_cache_add' ) || ! function_exists( 'wp_cache_incr' ) ) {
		return 'row';
	}

	if ( function_exists( 'wp_cache_add_global_groups' ) ) {
		wp_cache_add_global_groups( array( SIGN_IN_RATE_GROUP ) );
	}

	$client = count_sign_in_start( sign_in_rate_key( 'client|' . sign_in_start_client_key() ) );

	if ( is_int( $client ) && $client > sign_in_start_client_budget() ) {
		uncount_sign_in_start( sign_in_rate_key( 'client|' . sign_in_start_client_key() ) );

		return 'client';
	}

	$ceiling = count_sign_in_start( sign_in_rate_key( 'ceiling' ) );

	if ( is_int( $ceiling ) && $ceiling > SIGN_IN_STARTS_PER_WINDOW ) {
		uncount_sign_in_start( sign_in_rate_key( 'ceiling' ) );

		return 'ceiling';
	}

	return 'row';
}

/**
 * Count a bound start that will sign its AuthnRequest with the managed
 * signing key but writes no row (a request sent again, reusable_sign_in_url())
 * in its client's budget, the one sign_in_start_budget() counts row-writing
 * starts in (red team 0.15.1 CH-06). Each such start costs an RSA-3072
 * private key operation, so one client cannot spend more of them a minute
 * than it may start sign-ins. The ceiling is not counted: it protects the
 * options table, which these starts never write. Only with
 * VIP_SAML_REJECT_UNSOLICITED on: the default path has no start budget, only
 * the gates (gate_upstream_start(), verify 0.15.1 r1 F-01).
 *
 * @return bool|null True when counted and inside the budget, false when past
 *                   it (taken back again: the caller refuses with the 429
 *                   page), null when nothing is counted (the managed key does
 *                   not sign here, SpSigningKey\will_sign(), or the cache
 *                   cannot count).
 */
function signing_start_counted() {
	if ( ! \WPVIP\SSO\SpSigningKey\will_sign() || ! function_exists( 'wp_cache_add' ) || ! function_exists( 'wp_cache_incr' ) ) {
		return null;
	}

	if ( function_exists( 'wp_cache_add_global_groups' ) ) {
		wp_cache_add_global_groups( array( SIGN_IN_RATE_GROUP ) );
	}

	$key    = sign_in_rate_key( 'client|' . sign_in_start_client_key() );
	$client = count_sign_in_start( $key );

	if ( ! is_int( $client ) ) {
		return null;
	}

	if ( $client > sign_in_start_client_budget() ) {
		uncount_sign_in_start( $key );

		return false;
	}

	return true;
}

/**
 * Take back a start signing_start_counted() counted.
 */
function uncount_signing_start() {
	uncount_sign_in_start( sign_in_rate_key( 'client|' . sign_in_start_client_key() ) );
}

/**
 * The object cache key of one count of sign-in starts in this window: the
 * options table the rows land in (the main site's, on a network) and what is
 * counted, hashed, so no client key is ever stored as written.
 *
 * @param string $what `ceiling`, or `client|` and sign_in_start_client_key().
 * @return string
 */
function sign_in_rate_key( $what ) {
	return hash( 'sha256', 'starts|' . sign_in_table_scope() . '|' . $what . '|' . (int) floor( time() / SIGN_IN_STARTS_WINDOW ) );
}

/**
 * The options table every site's sign-in records land in, as text: the
 * network's main site, or this site.
 *
 * @return string
 */
function sign_in_table_scope() {
	return is_multisite() ? 'network ' . get_main_site_id() : 'site';
}

/**
 * Add one start to a count, creating it for its window first.
 *
 * @param string $key sign_in_rate_key().
 * @return int|false The count with this start, false when the cache cannot count.
 */
function count_sign_in_start( $key ) {
	wp_cache_add( $key, 0, SIGN_IN_RATE_GROUP, 2 * SIGN_IN_STARTS_WINDOW ); // phpcs:ignore WordPressVIPMinimum.Performance.LowExpiryCacheTime.CacheTimeUndetermined -- a counter for one minute's window, not cached content: it must end with the window.

	return wp_cache_incr( $key, 1, SIGN_IN_RATE_GROUP );
}

/**
 * Take back a start count_sign_in_start() added, for a start that writes no
 * row.
 *
 * @param string $key sign_in_rate_key().
 */
function uncount_sign_in_start( $key ) {
	if ( function_exists( 'wp_cache_decr' ) ) {
		wp_cache_decr( $key, 1, SIGN_IN_RATE_GROUP );
	}
}

/**
 * The per-client budget: SIGN_IN_STARTS_PER_CLIENT, or what
 * `vip_sso_sign_in_start_client_budget` returns when that is a positive
 * integer (an int, or a string of digits). Anything else (zero, a negative
 * number, a float, text) is ignored and the constant applies, so a broken
 * filter can neither turn the budget off nor refuse everyone.
 *
 * @return int
 */
function sign_in_start_client_budget() {
	/**
	 * Filters how many sign-in starts one client may make per minute before
	 * it gets the 429 page, while VIP_SAML_REJECT_UNSOLICITED is on: starts
	 * that write rows, and a request sent again when the managed signing key
	 * signs it. The default path (the setting off) has no start budget.
	 *
	 * @param int $budget Default SIGN_IN_STARTS_PER_CLIENT (120).
	 */
	$budget = apply_filters( 'vip_sso_sign_in_start_client_budget', SIGN_IN_STARTS_PER_CLIENT );

	if ( is_string( $budget ) && 1 === preg_match( '/\A[1-9]\d{0,8}\z/', $budget ) ) {
		$budget = (int) $budget;
	}

	return is_int( $budget ) && $budget > 0 ? $budget : SIGN_IN_STARTS_PER_CLIENT;
}

/**
 * Who a start is counted for: the connecting address, REMOTE_ADDR, and never a
 * forwarded header (anyone can send one). On the VIP Platform the edge sets
 * REMOTE_ADDR to the client's address. An IPv6 address counts by its /56
 * (red team 0.14.0 VAL-03), the block an ISP commonly delegates to one
 * household or small site, so one such customer cannot pick a fresh budget
 * from each /64 of its own prefix (a /56 holds 256 of them); a holder of a
 * larger block (a /48 is 256 /56s) still has more than one budget, which is
 * what SIGN_IN_STARTS_PER_WINDOW is sized against. An IPv4-mapped IPv6 address
 * (`::ffff:a.b.c.d`) counts as its IPv4 address. Anything that is not an IP
 * address (no REMOTE_ADDR, such as WP-CLI) is one client, `unknown`.
 *
 * `vip_sso_sign_in_start_client_key` lets an operator behind another proxy,
 * one that puts the client's address elsewhere, key on that instead. It must
 * return a value the client cannot choose; anything but a non-empty string
 * keeps the default. The key is hashed before it is used and is never written
 * to an audit line.
 *
 * @return string
 */
function sign_in_start_client_key() {
	$addr = isset( $_SERVER['REMOTE_ADDR'] ) ? trim( (string) $_SERVER['REMOTE_ADDR'] ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized, WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPressVIPMinimum.Variables.ServerVariables.UserControlledHeaders, WordPressVIPMinimum.Variables.RestrictedVariables.cache_constraints___SERVER__REMOTE_ADDR__ -- validated as an IP address below; hashed, never stored or echoed.
	$key  = 'unknown';

	if ( false !== filter_var( $addr, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 ) ) {
		$key = $addr;
	} elseif ( false !== filter_var( $addr, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6 ) ) {
		$packed = (string) inet_pton( $addr );

		// An IPv4-mapped address (::ffff:a.b.c.d, from a dual-stack socket or a
		// proxy) is that IPv4 client, not one /56 shared by every IPv4 client
		// (verify 0.13.1 r2 V2-02).
		$key = 0 === strpos( $packed, str_repeat( "\0", 10 ) . "\xff\xff" )
			? (string) inet_ntop( substr( $packed, 12 ) )
			: bin2hex( substr( $packed, 0, 7 ) ) . '::/56';
	}

	/**
	 * Filters the key a sign-in start is counted under for the per-client
	 * budget (sign_in_start_client_budget() a minute).
	 *
	 * @param string $key  The default: the IPv4 address, or the IPv6 /56, from REMOTE_ADDR; `unknown` without one.
	 * @param string $addr REMOTE_ADDR as received.
	 */
	$filtered = apply_filters( 'vip_sso_sign_in_start_client_key', $key, $addr );

	return is_string( $filtered ) && '' !== $filtered ? $filtered : $key;
}

/**
 * One `sign_in_start_capped` audit line, at most once per site per hour for
 * each limit: `site_id` and `cap`, `client` (a client was refused at its
 * budget) or `ceiling` (a start past the table's ceiling could not be bound
 * by a signed cookie, start_cookie_bound_sign_in(); a start that was is
 * note_cookie_bound_start()'s line instead). Never
 * the client: an
 * address is personal data, and one line an hour could name only one of
 * many anyway. The request is anonymous and repeatable, so a line per start
 * would let a flood write at request rate. The limit is
 * audit_line_recently_written(), one object cache add and never a database
 * write; without a persistent object cache nothing is capped, so the line is
 * never written there either.
 *
 * @param string $cap `client` or `ceiling`.
 */
function note_sign_in_start_capped( $cap ) {
	$site = get_current_blog_id();

	if ( ! audit_line_recently_written( 'sign_in_start_capped|' . $site . '|' . $cap ) ) {
		log_event(
			'sign_in_start_capped',
			array(
				'site_id' => $site,
				'cap'     => (string) $cap,
			)
		);
	}
}

/**
 * End a sign-in start over a limit: HTTP 429 with a Retry-After for the rest
 * of the window, never cached, and a page with a link to start again. The
 * text says which limit: the client's ("from your network") or the site's.
 * Nothing was built, recorded or set, the cookie is left alone, and the
 * start is not counted (sign_in_start_budget()). Writes the hourly
 * `sign_in_start_capped` line naming the limit.
 *
 * @param string $redirect Where the user lands after sign-in (RelayState).
 * @param string $cap      `client` or `ceiling`.
 */
function refuse_capped_sign_in_start( $redirect, $cap = 'client' ) {
	$cap = 'ceiling' === $cap ? 'ceiling' : 'client';

	note_sign_in_start_capped( $cap );

	$text = 'ceiling' === $cap
		? __( 'Too many sign-ins are starting on this site right now. Wait a minute, then try again.', 'vip-sso' )
		: __( 'Too many sign-ins have started from your network in the last minute. Wait a minute, then try again.', 'vip-sso' );

	$again = add_query_arg( 'redirect_to', rawurlencode( (string) $redirect ), home_url( 'sso/login/' ) );

	if ( function_exists( 'nocache_headers' ) ) {
		nocache_headers();
	}

	if ( ! headers_sent() ) {
		header( 'Retry-After: ' . max( 1, SIGN_IN_STARTS_WINDOW - ( time() % SIGN_IN_STARTS_WINDOW ) ) );
	}

	wp_die(
		sprintf(
			'<p>%1$s</p><p><a href="%2$s" target="_top">%3$s</a></p>',
			esc_html( $text ),
			esc_url( $again ),
			esc_html__( 'Try signing in again', 'vip-sso' )
		),
		esc_html__( 'Sign-in is busy', 'vip-sso' ),
		array( 'response' => 429 )
	);

	// A site wp_die_handler that returns must not fall through to a new sign-in start.
	exit;
}

/**
 * A start past the ceiling: build the AuthnRequest, put a
 * signed token for it in the binding cookie (issue_sign_in_token()), and
 * send the browser to the identity provider. No row is written and none is
 * read. Writes the hourly `sign_in_start_cookie_bound` line and opens the
 * forwarding window (note_cookie_bound_start()).
 *
 * Fails closed to the 429 page naming the site, as every start past the
 * ceiling got through 0.13.1, when no token can be made: php-saml has no
 * context for this start (sign_in_reuse_context()), there is no key, or the
 * request ID is not one a token may carry (issue_sign_in_token() is ''). So
 * does a start whose cookie cannot be set (setcookie() fails, as it does once
 * headers were sent): it would send the browser to the identity provider
 * with nothing to bind the answer, which the ACS then refuses. The 429 is
 * written before the window flag and the hourly line, so a start that fails
 * opens no window.
 *
 * @param \OneLogin\Saml2\Auth $auth     php-saml instance of this start.
 * @param string               $redirect Where the user lands after sign-in (RelayState).
 */
function start_cookie_bound_sign_in( $auth, $redirect ) {
	$context = sign_in_reuse_context( $auth );

	if ( '' === $context || '' === sign_in_token_key() ) {
		refuse_capped_sign_in_start( $redirect, 'ceiling' );
	}

	$url   = (string) $auth->login( $redirect, array(), false, false, true );
	$token = issue_sign_in_token( (string) $auth->getLastRequestID(), $context );

	if ( '' === $token ) {
		refuse_capped_sign_in_start( $redirect, 'ceiling' );
	}

	if ( ! send_binding_cookie( $token, SIGN_IN_REQUEST_TTL ) ) {
		refuse_capped_sign_in_start( $redirect, 'ceiling' );
	}

	note_cookie_bound_start();

	if ( function_exists( 'nocache_headers' ) ) {
		nocache_headers();
	}

	wp_redirect( $url ); // phpcs:ignore WordPress.Security.SafeRedirect.wp_redirect_wp_redirect -- the configured IdP's own SSO endpoint, built by php-saml, never user input.
	exit;
}

/**
 * After a cookie-bound start: one `sign_in_start_cookie_bound` audit line
 * per site per hour (`site_id` only; never anything from the token or the
 * client), the audit_line_recently_written() limit, and the forwarding
 * window flag: SIGN_IN_REQUEST_TTL seconds from now, in the global
 * SIGN_IN_RATE_GROUP under the options table's scope
 * (cookie_bound_window_open()). Object cache only, never a database write.
 */
function note_cookie_bound_start() {
	if ( function_exists( 'wp_cache_set' ) ) {
		wp_cache_set( cookie_bound_window_key(), time() + SIGN_IN_REQUEST_TTL, SIGN_IN_RATE_GROUP, SIGN_IN_REQUEST_TTL ); // phpcs:ignore WordPressVIPMinimum.Performance.LowExpiryCacheTime.CacheTimeUndetermined -- a ten-minute window flag, not cached content: it must end with the window.
	}

	$site = get_current_blog_id();

	if ( ! audit_line_recently_written( 'sign_in_start_cookie_bound|' . $site ) ) {
		log_event( 'sign_in_start_cookie_bound', array( 'site_id' => $site ) );
	}
}

/**
 * The object cache key of the forwarding window flag for this options table.
 *
 * @return string
 */
function cookie_bound_window_key() {
	return hash( 'sha256', 'cookie_bound_until|' . sign_in_table_scope() );
}

/**
 * Whether a cookie-bound start happened on this options table (this network)
 * in the last SIGN_IN_REQUEST_TTL seconds, so a Response the forwarding site
 * sees may answer a request that has no index row (decision D3). The flag
 * holds its own end time, so a cache that keeps it too long changes nothing.
 * The end time is an int as written, or a string of digits, as an object
 * cache that hands numbers back as strings returns it (Chris, 0.14.0 review
 * Q5); anything else (a sign, a space, a decimal point, an array) keeps the
 * window shut.
 *
 * @return bool
 */
function cookie_bound_window_open() {
	if ( ! function_exists( 'wp_cache_get' ) ) {
		return false;
	}

	if ( function_exists( 'wp_cache_add_global_groups' ) ) {
		wp_cache_add_global_groups( array( SIGN_IN_RATE_GROUP ) );
	}

	$until = wp_cache_get( cookie_bound_window_key(), SIGN_IN_RATE_GROUP );

	if ( is_string( $until ) && 1 === preg_match( '/\A[0-9]{1,19}\z/', $until ) ) {
		$until = (int) $until;
	}

	return is_int( $until ) && $until > time();
}

/**
 * The key a token is signed with: HMAC-SHA-256 of a fixed label under
 * wp_salt( 'auth' ) (AUTH_KEY and AUTH_SALT), so it is never stored and a
 * salt rotation refuses every token outstanding. Whoever has those values can
 * already forge an auth cookie. '' when WordPress has no salt function or it
 * returns an empty salt (core never does; a key under an empty salt would be
 * one anybody can compute), so no token is issued or opened.
 *
 * @return string 32 bytes, or ''.
 */
function sign_in_token_key() {
	if ( ! function_exists( 'wp_salt' ) ) {
		return '';
	}

	$salt = (string) wp_salt( 'auth' );

	return '' === $salt ? '' : hash_hmac( 'sha256', 'vip-sso sign-in cookie key v1', $salt, true );
}

/**
 * A token's tag of sign_in_reuse_context(): SHA-256 with a label.
 *
 * @param string $context sign_in_reuse_context().
 * @return string 32 bytes.
 */
function sign_in_token_context_tag( $context ) {
	return hash( 'sha256', "vip-sso sign-in token context v1\n" . $context, true );
}

/**
 * Base64url without padding.
 *
 * @param string $bytes Raw bytes.
 * @return string
 */
function sign_in_base64url( $bytes ) {
	return rtrim( strtr( base64_encode( (string) $bytes ), '+/', '-_' ), '=' ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode -- the token's encoding.
}

/**
 * Decode base64url without padding, strictly: null unless the text is the
 * one encoding of its bytes (sign_in_base64url() of the result gives it back).
 *
 * @param string $text Base64url text, already matched by SIGN_IN_TOKEN_PATTERN.
 * @return string|null
 */
function sign_in_base64url_decode( $text ) {
	$bytes = base64_decode( strtr( (string) $text, '-_', '+/' ), true ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- the token's encoding, checked to be canonical below.

	return is_string( $bytes ) && sign_in_base64url( $bytes ) === $text ? $bytes : null;
}

/**
 * A token for a cookie-bound start: `v1.` . payload . `.` . MAC, where the
 * payload is base64url of the issue time and the expiry (two 32-bit unsigned
 * big-endian integers), sign_in_token_context_tag() and SHA-256 of the
 * request ID (raw, 32 bytes), so the cookie never holds the ID in the clear
 * (red team 0.14.0 VAL-I1), and
 * the MAC is base64url of HMAC-SHA-256 over everything before it,
 * `v1.<payload>`, under sign_in_token_key(). '' when the ID is not one a
 * token may carry, the context is empty or there is no key.
 *
 * @param string $id      AuthnRequest ID.
 * @param string $context sign_in_reuse_context() of the start that built it.
 * @return string
 */
function issue_sign_in_token( $id, $context ) {
	$key = sign_in_token_key();

	if ( '' === $key || '' === (string) $context || 1 !== preg_match( SIGN_IN_TOKEN_ID_PATTERN, (string) $id ) ) {
		return '';
	}

	$issued = time();
	$signed = 'v1.' . sign_in_base64url( pack( 'NN', $issued, $issued + SIGN_IN_REQUEST_TTL ) . sign_in_token_context_tag( $context ) . hash( 'sha256', (string) $id, true ) );

	return $signed . '.' . sign_in_base64url( hash_hmac( 'sha256', $signed, $key, true ) );
}

/**
 * Parse and authenticate a token, or null. Strict: anything that is not a
 * string of at most SIGN_IN_TOKEN_MAX_LENGTH characters matching
 * SIGN_IN_TOKEN_PATTERN, with canonical base64url, is null before any key is
 * used; then the MAC must match (hash_equals) before any field is read. A
 * nonce never matches the pattern. Expiry and context are the caller's.
 *
 * @param mixed $value The cookie value.
 * @return array{id_hash: string, issued: int, expires: int, tag: string}|null id_hash: SHA-256 of the request ID, raw.
 */
function open_sign_in_token( $value ) {
	if ( ! is_string( $value ) || strlen( $value ) > SIGN_IN_TOKEN_MAX_LENGTH || 1 !== preg_match( SIGN_IN_TOKEN_PATTERN, $value, $parts ) ) {
		return null;
	}

	$payload = sign_in_base64url_decode( $parts[1] );
	$mac     = sign_in_base64url_decode( $parts[2] );
	$key     = sign_in_token_key();

	if ( null === $payload || 72 !== strlen( $payload ) || null === $mac || '' === $key || ! hash_equals( hash_hmac( 'sha256', 'v1.' . $parts[1], $key, true ), $mac ) ) {
		return null;
	}

	$times = unpack( 'Nissued/Nexpires', substr( $payload, 0, 8 ) );

	if ( ! is_array( $times ) || SIGN_IN_REQUEST_TTL !== $times['expires'] - $times['issued'] ) {
		return null;
	}

	return array(
		'id_hash' => (string) substr( $payload, 40, 32 ),
		'issued'  => (int) $times['issued'],
		'expires' => (int) $times['expires'],
		'tag'     => (string) substr( $payload, 8, 32 ),
	);
}

/**
 * The token in the browser's __Host- binding cookie, authenticated
 * (open_sign_in_token()), or null. Never a read.
 *
 * @return array{id_hash: string, issued: int, expires: int, tag: string}|null
 */
function held_sign_in_token() {
	// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized, WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPressVIPMinimum.Variables.RestrictedVariables.cache_constraints___COOKIE -- parsed by a strict pattern and authenticated before any field is used; on the uncached sign-in and ACS requests only.
	return open_sign_in_token( $_COOKIE[ SIGN_IN_BINDING_COOKIE ] ?? null );
}

/**
 * Why a token does not bind a Response, in the order checked, or '' when it
 * does: no token that parses and whose MAC matches
 * (`unbound_request`, as for no well-formed cookie); expired
 * (`unknown_request`); made for another context, another site of a
 * subdirectory network or the site before its SP or identity provider
 * settings changed (`unknown_request`: no sign-in this site started); made
 * for another request (`unbound_request`: SHA-256 of the InResponseTo is not
 * the token's, compared with hash_equals). No read keyed by the request;
 * the context is built from configuration, as on every sign-in.
 *
 * @param array|null $token          open_sign_in_token().
 * @param string     $in_response_to The Response's InResponseTo.
 * @return string
 */
function sign_in_token_problem( $token, $in_response_to ) {
	if ( ! is_array( $token ) ) {
		return 'unbound_request';
	}

	if ( $token['expires'] <= time() ) {
		return 'unknown_request';
	}

	$auth    = saml_auth();
	$context = $auth ? sign_in_reuse_context( $auth ) : '';

	if ( '' === $context || ! hash_equals( sign_in_token_context_tag( $context ), $token['tag'] ) ) {
		return 'unknown_request';
	}

	return hash_equals( $token['id_hash'], hash( 'sha256', (string) $in_response_to, true ) ) ? '' : 'unbound_request';
}

/**
 * The key that seals a browser's AuthnRequest in its record: HMAC-SHA-256
 * keyed by the browser's nonce. The site stores only SHA-256 of the nonce,
 * so the key exists only while a request that carries the cookie is running.
 *
 * @param string $nonce The browser's nonce (64 hexadecimal characters).
 * @return string 32 bytes.
 */
function sign_in_seal_key( $nonce ) {
	return hash_hmac( 'sha256', 'vip-sso sign-in request v1', (string) hex2bin( (string) $nonce ), true );
}

/**
 * What a sealed request was made for, as text: the site that started it and
 * the identity provider it targets (red team 0.13.1 CH-02). A request is sent
 * again only by a start whose context is the same, byte for byte, so a start
 * on another site, or after the site's SP or identity provider settings
 * changed, makes a request of its own.
 *
 * - The SP entity ID and ACS URL the request carries, and the identity
 *   provider's entity ID and SSO URL it is sent to, all as php-saml holds
 *   them for this start.
 * - Whether the site signs its AuthnRequests and with which algorithm
 *   (red team 0.13.1 VAL-01): a request made before that setting changed is
 *   not sent again under the new one.
 * - The NameID format it asks for and the authentication context it requests,
 *   with the comparison (verify 0.13.1 r2 V2-06): a request made before either
 *   changed is not sent again, and a token made before is refused.
 * - Per-site mode (and a single site): the current blog ID as well. On a
 *   subdirectory network each site has its own SP and identity provider but
 *   shares the host, and with it the browser's one __Host- cookie and its one
 *   record; the blog ID keeps two sites apart even when their settings are
 *   alike.
 * - Network mode: no blog ID. Every site uses the main site's SP and ACS, the
 *   request names no site (RelayState does, and each start sends its own),
 *   and the response comes back to the main site's ACS, is forwarded by that
 *   RelayState to the site that started this time, and is checked there
 *   against the browser's record, which names this request. So a request
 *   whose SP entity ID, ACS URL and identity provider are the current ones
 *   may be sent again from any site of the network; a site whose identity
 *   provider differs gets its own.
 *
 * '' when php-saml has no value for one of them: nothing is sealed and
 * nothing is sent again.
 *
 * @param \OneLogin\Saml2\Auth $auth php-saml instance of this start.
 * @return string
 */
function sign_in_reuse_context( $auth ) {
	try {
		$settings = $auth->getSettings();
		$sp       = (array) $settings->getSPData();
		$idp      = (array) $settings->getIdPData();
	} catch ( \Throwable $e ) {
		return '';
	}

	$values = array(
		(string) ( $sp['entityId'] ?? '' ),
		(string) ( $sp['assertionConsumerService']['url'] ?? '' ),
		(string) ( $idp['entityId'] ?? '' ),
		(string) ( $idp['singleSignOnService']['url'] ?? '' ),
	);

	if ( in_array( '', $values, true ) ) {
		return '';
	}

	try {
		$security = (array) $settings->getSecurityData();
	} catch ( \Throwable $e ) {
		return '';
	}

	// Whether requests are signed, and with what (red team 0.13.1 VAL-01).
	// With the managed signing key the state is read the same way on the
	// start and on /sso/verify, where the settings carry no signing flag;
	//otherwise from php-saml's flags, as before.
	$managed = \WPVIP\SSO\SpSigningKey\label( $settings );
	$signing = '' !== $managed ? $managed : ( empty( $security['authnRequestsSigned'] ) ? 'unsigned' : 'signed ' . (string) ( $security['signatureAlgorithm'] ?? '' ) );

	// The NameIDPolicy format and the requested authentication context the
	// request carries (verify 0.13.1 r2 V2-06).
	$name_id = 'nameid ' . (string) ( $sp['NameIDFormat'] ?? '' );
	$authn   = $security['requestedAuthnContext'] ?? true;
	$authn   = 'authn ' . (string) ( $security['requestedAuthnContextComparison'] ?? 'exact' ) . ' ' . ( is_array( $authn ) ? implode( ' ', array_map( 'strval', $authn ) ) : ( false === $authn ? 'none' : 'default' ) );

	$network = is_multisite() && (bool) apply_filters( 'wpsimplesaml_network_activated', false );
	$scope   = $network ? 'network' : 'site ' . get_current_blog_id();

	return implode( "\n", array_merge( array( 'vip-sso sign-in context v2', $scope ), $values, array( $signing, $name_id, $authn ) ) );
}

/**
 * A browser's tag for a context: HMAC-SHA-256 of sign_in_reuse_context()
 * under a key made from the nonce (not the sealing key, so no key serves two
 * algorithms). Kept in the record beside the sealed request, where a start
 * compares it before opening anything, and part of the seal's associated
 * data, so a record whose tag was rewritten still does not open. Keyed by the
 * nonce so the record says nothing about which site wrote it to anyone
 * without the cookie.
 *
 * @param string $nonce   The browser's nonce (64 hexadecimal characters).
 * @param string $context sign_in_reuse_context().
 * @return string 32 bytes.
 */
function sign_in_context_tag( $nonce, $context ) {
	$key = hash_hmac( 'sha256', 'vip-sso sign-in context v1', (string) hex2bin( (string) $nonce ), true );

	return hash_hmac( 'sha256', (string) $context, $key, true );
}

/**
 * The associated data of a sealed request: SHA-256 of the request ID, which
 * the record holds beside it, and the context tag. A sealed request opens
 * only beside the record that names it and for the context it was made for.
 *
 * @param string $id_hash SHA-256 (hex) of the request ID.
 * @param string $tag     sign_in_context_tag() (32 bytes).
 * @return string
 */
function sign_in_seal_aad( $id_hash, $tag ) {
	return (string) $id_hash . ':' . bin2hex( (string) $tag );
}

/**
 * Seal the AuthnRequest a start sent, for the record:
 * AES-256-GCM under sign_in_seal_key(), with sign_in_seal_aad() as the
 * associated data. The sealed bytes are the context tag (32), the IV (12),
 * the GCM tag (16) and the cipher text. The plain text is the SAMLRequest
 * parameter php-saml built, read from the URL it returned. '' when anything
 * is missing, the context included: the record is then written without it
 * and the browser's next start makes a new request.
 *
 * @param string $nonce   The browser's nonce (64 hexadecimal characters).
 * @param string $id      AuthnRequest ID.
 * @param string $url     The identity provider URL php-saml returned for it.
 * @param string $context sign_in_reuse_context() of the start that built it.
 * @return string Base64 of the sealed bytes, or ''.
 */
function seal_sign_in_request( $nonce, $id, $url, $context ) {
	if ( '' === (string) $id || '' === (string) $context || 1 !== preg_match( '/\A[a-f0-9]{64}\z/', (string) $nonce ) || ! function_exists( 'openssl_encrypt' ) ) {
		return '';
	}

	$query = array();
	parse_str( (string) wp_parse_url( (string) $url, PHP_URL_QUERY ), $query );

	$request = isset( $query['SAMLRequest'] ) && is_string( $query['SAMLRequest'] ) ? base64_decode( $query['SAMLRequest'], true ) : false; // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- the SAMLRequest php-saml built a moment ago (HTTP-Redirect binding).

	if ( ! is_string( $request ) || '' === $request ) {
		return '';
	}

	$context_tag = sign_in_context_tag( $nonce, $context );

	try {
		$iv     = random_bytes( 12 );
		$tag    = '';
		$sealed = openssl_encrypt( $request, 'aes-256-gcm', sign_in_seal_key( $nonce ), OPENSSL_RAW_DATA, $iv, $tag, sign_in_seal_aad( hash( 'sha256', (string) $id ), $context_tag ), 16 );
	} catch ( \Throwable $e ) {
		return '';
	}

	if ( ! is_string( $sealed ) || '' === $sealed || 16 !== strlen( (string) $tag ) ) {
		return '';
	}

	return base64_encode( $context_tag . $iv . $tag . $sealed ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode -- cipher text stored in an option value.
}

/**
 * The AuthnRequest a browser's record holds, opened for this start's
 * context, or '' (red team 0.13.1 CH-02). The context tag in the record is
 * compared first: a record made on another site, or before the site's SP or
 * identity provider settings changed, is not opened. Then the seal must open
 * under this browser's nonce with this context and the record's request hash
 * as associated data. A 0.13.0 record (no context tag) never opens.
 *
 * @param string $nonce   The browser's nonce (64 hexadecimal characters).
 * @param array  $live    outstanding_sign_in() of that nonce.
 * @param string $context sign_in_reuse_context() of this start.
 * @return string The request (raw, as php-saml built it), or ''.
 */
function open_sign_in_request( $nonce, array $live, $context ) {
	$raw = '' !== (string) ( $live['sealed'] ?? '' ) ? base64_decode( (string) $live['sealed'], true ) : false; // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- cipher text from the record, authenticated below.

	if ( '' === (string) $context || ! is_string( $raw ) || strlen( $raw ) < 61 || ! function_exists( 'openssl_decrypt' ) ) {
		return '';
	}

	$context_tag = sign_in_context_tag( $nonce, $context );

	if ( ! hash_equals( $context_tag, substr( $raw, 0, 32 ) ) ) {
		return '';
	}

	try {
		$request = openssl_decrypt( substr( $raw, 60 ), 'aes-256-gcm', sign_in_seal_key( $nonce ), OPENSSL_RAW_DATA, substr( $raw, 32, 12 ), substr( $raw, 44, 16 ), sign_in_seal_aad( (string) $live['hash'], $context_tag ) );
	} catch ( \Throwable $e ) {
		return '';
	}

	return is_string( $request ) ? $request : '';
}

/**
 * The identity provider URL that sends a browser's outstanding AuthnRequest
 * again, or '' when this start must make a new one.
 *
 * Only for a record issued at most SIGN_IN_REUSE_MAX_AGE seconds ago, with at
 * least SIGN_IN_REUSE_MIN_LEFT seconds left, whose sealed request was made
 * for this start's site and identity provider and opens under this
 * browser's nonce beside the request hash the record holds
 * (open_sign_in_request()). Nothing is written and the expiry is not moved:
 * the request can be answered until the time its first start set, no later.
 * The request is the one php-saml built then, byte for byte; the RelayState
 * is this start's, and a site that signs its requests signs this one as
 * Auth::login() does (the signature covers the RelayState). Anything that
 * does not open, or that php-saml cannot sign, is '': a new request.
 *
 * Who can get here: a request that carries the __Host- cookie, so the
 * browser the request was made for. The redirect tells that browser nothing
 * it was not told at the first start, and no other browser has the nonce.
 *
 * @param \OneLogin\Saml2\Auth $auth     php-saml instance.
 * @param string               $nonce    The browser's nonce (64 hexadecimal characters).
 * @param array                $live     outstanding_sign_in() of that nonce.
 * @param string               $redirect Where the user lands after sign-in (RelayState).
 * @return string
 */
function reusable_sign_in_url( $auth, $nonce, array $live, $redirect ) {
	$now = time();

	// Issued when the record was written, SIGN_IN_REQUEST_TTL before its expiry.
	if ( $now - ( $live['expires'] - SIGN_IN_REQUEST_TTL ) > SIGN_IN_REUSE_MAX_AGE || $live['expires'] - $now < SIGN_IN_REUSE_MIN_LEFT ) {
		return '';
	}

	try {
		$request = open_sign_in_request( $nonce, $live, sign_in_reuse_context( $auth ) );

		if ( '' === $request ) {
			return '';
		}

		// As Auth::login() builds it, with the request it built before.
		$saml_request = base64_encode( $request ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode -- SAML HTTP-Redirect binding.
		$parameters   = array(
			'SAMLRequest' => $saml_request,
			'RelayState'  => '' !== (string) $redirect ? (string) $redirect : \OneLogin\Saml2\Utils::getSelfRoutedURLNoQuery(),
		);
		$security     = $auth->getSettings()->getSecurityData();

		if ( ! empty( $security['authnRequestsSigned'] ) ) {
			$parameters['SigAlg']    = $security['signatureAlgorithm'];
			$parameters['Signature'] = $auth->buildRequestSignature( $saml_request, $parameters['RelayState'], $security['signatureAlgorithm'] );
		}

		return (string) $auth->redirectTo( $auth->getSSOurl(), $parameters, true );
	} catch ( \Throwable $e ) {
		return '';
	}
}

/**
 * The request headers that name a speculative request, as `$_SERVER` keys,
 * and the tokens in each that make it one (verify 0.14.0 r2):
 *
 * - `Sec-Purpose` (Fetch, and the Speculation Rules prefetch and prerender
 *   of Chromium): `prefetch`, `prefetch;prerender`,
 *   `prefetch;anonymous-client-ip` and any other list or parameters that
 *   name `prefetch` or `prerender`.
 * - The legacy headers: `Purpose: prefetch` (Chromium before Sec-Purpose,
 *   and `<link rel="prefetch">`), `X-Purpose: preview` (Safari's top hit
 *   preload) and `X-Moz: prefetch` (Firefox's link prefetch).
 *
 * @return array<string, string[]>
 */
function speculative_request_headers() {
	return array(
		'HTTP_SEC_PURPOSE' => array( 'prefetch', 'prerender' ),
		'HTTP_PURPOSE'     => array( 'prefetch', 'prerender', 'preview' ),
		'HTTP_X_PURPOSE'   => array( 'prefetch', 'prerender', 'preview' ),
		'HTTP_X_MOZ'       => array( 'prefetch' ),
	);
}

/**
 * Whether the browser says this request is speculative: it is fetching or
 * rendering the page ahead of a click that may never come
 * (speculative_request_headers(), verify 0.14.0 r2).
 *
 * Chromium sends a cross-site speculation rules prefetch with
 * `Sec-Fetch-Site: none`, `Sec-Fetch-Mode: navigate` and
 * `Sec-Fetch-Dest: document`, the fetch metadata of an address the person
 * typed, and with no action of theirs. So any page could make a visitor's
 * browser start sign-ins here and spend the start budget of their egress
 * address, past the gate for subresources (request_is_subresource()). Only `Sec-Purpose` and the legacy
 * headers tell the two apart, and browsers set them themselves.
 *
 * Each header is split into its tokens (list members, parameter names and
 * values; `,` `;` `=` and white space separate them), compared without
 * regard to case, so `Prefetch`, `prefetch;prerender` and
 * `prefetch;anonymous-client-ip` all count, and `noprefetch` does not.
 *
 * @return bool
 */
function request_is_speculative() {
	foreach ( speculative_request_headers() as $name => $tokens ) {
		if ( ! isset( $_SERVER[ $name ] ) || ! is_string( $_SERVER[ $name ] ) ) {
			continue;
		}

		$sent = preg_split( '/[\s,;="]+/', strtolower( (string) $_SERVER[ $name ] ), -1, PREG_SPLIT_NO_EMPTY ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized, WordPress.Security.ValidatedSanitizedInput.MissingUnslash -- split into tokens compared with fixed values, never stored or echoed.

		if ( array() !== array_intersect( (array) $sent, $tokens ) ) {
			return true;
		}
	}

	return false;
}

/**
 * End a sign-in start that the browser made speculatively
 * (request_is_speculative()): nothing is counted, built, recorded or sent,
 * the cookie is left alone, and the browser is not sent to the identity
 * provider. No audit line: the request is anonymous and repeatable, and it
 * changed nothing.
 *
 * HTTP 409, never stored (start_response_headers()), the page of the other
 * starts that change nothing. Any status outside 2xx fails a prefetch
 * (Chromium's prefetch and the Speculation Rules prefetch both need a 2xx
 * answer to keep it, and HTTP caches do not store a no-store answer) and
 * cancels a prerender, so the browser throws it away and, when the person
 * does click, makes the real navigation, which carries no Sec-Purpose and
 * starts a sign-in as before. 409 and not 503: a 503 tells an edge cache,
 * a load balancer and an uptime check that the origin is failing (VIP's edge
 * may answer a 5xx with a stale copy or retry it), and this is the answer to
 * the one request, not to the site.
 *
 * @param string $redirect Where the user lands after sign-in (RelayState).
 */
function refuse_speculative_start( $redirect ) {
	send_start_response_headers();

	end_sign_in_start_unchanged(
		$redirect,
		__( 'This sign-in was not started, because the browser was only preparing the page. Start it from here instead.', 'vip-sso' ),
		__( 'Sign-in not started', 'vip-sso' ),
		__( 'Start signing in', 'vip-sso' )
	);
}

/**
 * The response headers of every sign-in start (verify 0.14.0 r2): never
 * stored by the browser or any cache in front of the site, and varying on
 * each request header a start reads, so a cache that keeps a copy anyway
 * never hands one person's start, or a speculative request's answer, to
 * another request. nocache_headers() still runs on each redirect.
 *
 * @return string[]
 */
function start_response_headers() {
	return array(
		'Cache-Control: no-store, no-cache, must-revalidate, max-age=0, private',
		'Vary: Cookie, Sec-Purpose, Purpose, X-Purpose, X-Moz, Sec-Fetch-Site, Sec-Fetch-Mode, Sec-Fetch-Dest',
	);
}

/**
 * Send start_response_headers(), once the response has not started.
 */
function send_start_response_headers() {
	if ( headers_sent() ) {
		return;
	}

	foreach ( start_response_headers() as $line ) {
		// Vary is added to, never replaced: core or the site may have sent one.
		$is_vary = 0 === strpos( $line, 'Vary:' );
		header( $line, ! $is_vary );
	}
}

/**
 * Whether the browser says another site caused this request: the
 * Sec-Fetch-Site request header is `cross-site`, or `same-site` (another
 * host under the same registrable domain, such as a sibling subdomain, red
 * team 0.13.1 info). Browsers set the header themselves and
 * a page cannot change it (a forbidden header name), so an image, frame, form
 * or navigation from another host carries it. `same-origin` is the user's own
 * navigation here. `none` is treated the same as a request with no header
 * (a browser that does not send one is treated as before):
 * the browser sends it for an address typed or a bookmark, which is the
 * person's own top-level navigation only when the request carries no
 * Sec-Purpose. A speculative request with `none` (Chromium's cross-site
 * speculation rules prefetch, verify 0.14.0 r2) never gets here:
 * start_bound_sign_in() ends it first (request_is_speculative()).
 *
 * @return bool
 */
function request_is_cross_site() {
	$site = isset( $_SERVER['HTTP_SEC_FETCH_SITE'] ) ? strtolower( trim( (string) $_SERVER['HTTP_SEC_FETCH_SITE'] ) ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized, WordPress.Security.ValidatedSanitizedInput.MissingUnslash -- compared with two fixed values, never stored or echoed.

	return 'cross-site' === $site || 'same-site' === $site;
}

/**
 * Whether the browser says this request is not a top-level document
 * navigation: `Sec-Fetch-Mode` is present and not `navigate`, or
 * `Sec-Fetch-Dest` is present and not `document`, whatever `Sec-Fetch-Site`
 * says (red team 0.14.0 VAL-02, verify 0.14.0 r2 V2-02). An `<img>`, an
 * `<iframe>`, a `fetch()` or a `<script>` on any page sends one, and a page
 * can send as many as it likes without the person doing anything. Counted,
 * each would spend the budget of the visitor's egress address (an office
 * NAT, a VPN or a cloud security proxy), so one open tab could refuse
 * everyone behind that address. That includes a page of this origin: on a
 * subdirectory network every site shares it, and an author's post may hold an
 * `<img>`. A sign-in start has no use as a subresource, so none is one. A
 * top-level navigation, from this site or another (a link on an intranet,
 * the identity provider's portal), still starts a sign-in: a page gets one
 * per action the person takes.
 *
 * Browsers set these headers themselves and a page cannot change them
 * (forbidden header names). A request without them (an older browser, or a
 * client that is not a browser, such as curl) is treated as before: counted
 * like any other start, which is the documented shared-address trade-off and
 * nothing more. Each header is checked only when present.
 *
 * @return bool
 */
function request_is_subresource() {
	$mode = isset( $_SERVER['HTTP_SEC_FETCH_MODE'] ) ? strtolower( trim( (string) $_SERVER['HTTP_SEC_FETCH_MODE'] ) ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized, WordPress.Security.ValidatedSanitizedInput.MissingUnslash -- compared with one fixed value, never stored or echoed.
	$dest = isset( $_SERVER['HTTP_SEC_FETCH_DEST'] ) ? strtolower( trim( (string) $_SERVER['HTTP_SEC_FETCH_DEST'] ) ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized, WordPress.Security.ValidatedSanitizedInput.MissingUnslash -- compared with one fixed value, never stored or echoed.

	return ( '' !== $mode && 'navigate' !== $mode ) || ( '' !== $dest && 'document' !== $dest );
}

/**
 * End a sign-in start that a subresource request caused, from any site
 * (request_is_subresource()): nothing is counted, built, recorded
 * or sent, and the cookie is left alone. HTTP 409 with a link to this site's
 * own sign-in start, never cached, as keep_outstanding_sign_in(). No audit
 * line: the request is anonymous and repeatable, and it changed nothing.
 *
 * A same-origin request (`Sec-Fetch-Site: same-origin`) was started from
 * this site, so the page does not say otherwise: the one a person sees is
 * WordPress's own session-expired modal, which frames `wp-login.php` on this
 * origin (verify 0.14.0 r3 V3-02). The link opens in the top window either
 * way (end_sign_in_start_unchanged()).
 *
 * @param string $redirect Where the user lands after sign-in (RelayState).
 */
function refuse_subresource_start( $redirect ) {
	$site = isset( $_SERVER['HTTP_SEC_FETCH_SITE'] ) ? strtolower( trim( (string) $_SERVER['HTTP_SEC_FETCH_SITE'] ) ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized, WordPress.Security.ValidatedSanitizedInput.MissingUnslash -- compared with one fixed value, never stored or echoed.

	end_sign_in_start_unchanged(
		$redirect,
		'same-origin' === $site
			? __( 'Sign-in has to open in the full browser window. Start it from here instead.', 'vip-sso' )
			: __( 'This sign-in was not started from this site. Start it from here instead.', 'vip-sso' ),
		__( 'Sign-in not started', 'vip-sso' ),
		__( 'Start signing in', 'vip-sso' )
	);
}

/**
 * End a sign-in start that another site caused while this browser has a
 * sign-in outstanding: nothing is built, recorded or sent to the identity
 * provider, and the cookie is left alone, so the response the identity
 * provider is about to send for the outstanding request is still accepted
 * (red team 0.13.0 PR-01 vector B: an image or link on any
 * site that requests /sso/login used to replace the record).
 *
 * The person who really followed a link from another site gets a page with
 * a link to this site's own sign-in start. Following it is a same-origin
 * navigation, which starts a new sign-in as before. HTTP 409, never cached.
 * No audit line: the request is anonymous and repeatable, and it changed
 * nothing.
 *
 * @param string $redirect Where the user lands after sign-in (RelayState).
 */
function keep_outstanding_sign_in( $redirect ) {
	end_sign_in_start_unchanged(
		$redirect,
		__( 'A sign-in is already in progress in this browser. Finish it in the window where you started it, or start again.', 'vip-sso' ),
		__( 'Sign-in already in progress', 'vip-sso' ),
		__( 'Start signing in again', 'vip-sso' )
	);
}

/**
 * The HTTP 409 page of a sign-in start that changed nothing, never cached,
 * with a link to this site's own sign-in start (a same-origin navigation).
 * The link targets `_top`, so inside a frame (WordPress's session-expired
 * modal) it opens the start in the full window instead of the frame, where
 * it would be refused again (verify 0.14.0 r3 V3-02). Ends the request.
 *
 * @param string $redirect Where the user lands after sign-in (RelayState).
 * @param string $text     The page's sentence (translated, not escaped).
 * @param string $title    The page title (translated, not escaped).
 * @param string $link     The link text (translated, not escaped).
 */
function end_sign_in_start_unchanged( $redirect, $text, $title, $link ) {
	$again = add_query_arg( 'redirect_to', rawurlencode( (string) $redirect ), home_url( 'sso/login/' ) );

	if ( function_exists( 'nocache_headers' ) ) {
		nocache_headers();
	}

	wp_die(
		sprintf(
			'<p>%1$s</p><p><a href="%2$s" target="_top">%3$s</a></p>',
			esc_html( $text ),
			esc_url( $again ),
			esc_html( $link )
		),
		esc_html( $title ),
		array( 'response' => 409 )
	);

	// A site wp_die_handler that returns must not fall through to a new sign-in start.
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
 * a start in a second tab sends the first tab's request again while it has
 * time left, and replaces it once it has not.
 *
 * @return string 64 hexadecimal characters.
 */
function binding_nonce() {
	$held = held_binding_nonce();

	return '' !== $held ? $held : bin2hex( random_bytes( 32 ) );
}

/**
 * Remember an AuthnRequest this site sent, bound to a browser: one record
 * per nonce, keyed by its hash and overwritten by the browser's next start,
 *so repeated starts from one browser keep two rows, not
 * two per start. The layout on the main site (timeout row
 * first, autoload off, purged hourly with the replay rows); the value is
 * "<expiry>:<sha256 of the request ID>", followed by ":<sealed request>"
 * when the start sealed one (seal_sign_in_request()).
 * Neither the request ID nor the nonce is stored in the clear: the sealed
 * request opens only with the nonce.
 *
 * @param string $id         AuthnRequest ID.
 * @param string $nonce_hash SHA-256 (hex) of the browser's nonce.
 * @param string $sealed     seal_sign_in_request() of the request, or '' for none.
 * @return bool True when the record was written.
 */
function record_sign_in_request( $id, $nonce_hash, $sealed = '' ) {
	if ( '' === (string) $id || 1 !== preg_match( '/\A[a-f0-9]{64}\z/', (string) $nonce_hash ) ) {
		return false;
	}

	$key     = SIGN_IN_REQUEST_PREFIX . $nonce_hash;
	$expires = time() + SIGN_IN_REQUEST_TTL;

	// The by-request-ID index, for the forwarding site (no cookie there).
	// Stands on its own: nothing but its existence and expiry is read.
	$index = SIGN_IN_INDEX_PREFIX . hash( 'sha256', (string) $id );

	put_record_row( '_transient_timeout_' . $index, (string) $expires );
	put_record_row( '_transient_' . $index, (string) $expires );

	put_record_row( '_transient_timeout_' . $key, (string) $expires );

	$sealed = is_string( $sealed ) && 1 === preg_match( SIGN_IN_SEALED_PATTERN, $sealed ) ? ':' . $sealed : '';

	$tag = sign_in_record_idp_tag();

	return put_record_row( '_transient_' . $key, $expires . ':' . hash( 'sha256', (string) $id ) . ( '' === $tag ? '' : ':' . $tag ) . $sealed );
}

/**
 * The tag a row-bound start's record carries for the IdP it was made for:
 * the first sixteen hexadecimal characters of SHA-256 of the IdP's entity ID
 * for an additional IdP, '' for the primary (a record with no tag is the
 * primary's, so a site with one IdP writes the record it always has). A
 * response is accepted only against a record with the tag of the IdP the
 * response selected (refuse_unsolicited_response()).
 *
 * @return string '' or 16 lowercase hexadecimal characters.
 */
function sign_in_record_idp_tag() {
	$idp = \WPVIP\SSO\Idps\active();

	return null === $idp || \WPVIP\SSO\Idps\PRIMARY === $idp['key'] ? '' : substr( hash( 'sha256', (string) $idp['entity_id'] ), 0, 16 );
}

/**
 * The record of the sign-in a browser's nonce is waiting for, or null when
 * it has none that can still be answered.
 *
 * @param string $nonce The browser's nonce (64 hexadecimal characters).
 * @return array{expires: int, hash: string, sealed: string, idp: string}|null The expiry, SHA-256 (hex) of the
 *         request ID, the sealed request ('' for none) and the IdP tag ('' for the primary's).
 */
function outstanding_sign_in( $nonce ) {
	$value = (string) peek_sign_in_row( '_transient_' . SIGN_IN_REQUEST_PREFIX . hash( 'sha256', (string) $nonce ) );
	$parts = explode( ':', $value, 4 );

	if ( count( $parts ) < 2 || 1 !== preg_match( '/\A\d+\z/', $parts[0] ) || 1 !== preg_match( '/\A[a-f0-9]{64}\z/', $parts[1] ) || (int) $parts[0] <= time() ) {
		return null;
	}

	// An IdP tag (sixteen hexadecimal characters) may sit before the sealed
	// request, which is never that short. Whatever else follows must be one.
	$tag    = isset( $parts[2] ) && 1 === preg_match( '/\A[a-f0-9]{16}\z/', $parts[2] ) ? $parts[2] : '';
	$sealed = implode( ':', array_slice( $parts, '' === $tag ? 2 : 3 ) );

	if ( isset( $parts[ '' === $tag ? 2 : 3 ] ) && 1 !== preg_match( SIGN_IN_SEALED_PATTERN, $sealed ) ) {
		return null;
	}

	return array(
		'expires' => (int) $parts[0],
		'hash'    => $parts[1],
		'sealed'  => $sealed,
		'idp'     => $tag,
	);
}

/**
 * The sign-in a browser's nonce is waiting for, or null when it has none
 * that can still be answered.
 *
 * @param string $nonce The browser's nonce (64 hexadecimal characters).
 * @return string|null SHA-256 (hex) of the request ID it is bound to.
 */
function outstanding_sign_in_request( $nonce ) {
	$live = outstanding_sign_in( $nonce );

	return null === $live ? null : $live['hash'];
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
	$index = peek_sign_in_row( '_transient_' . SIGN_IN_INDEX_PREFIX . hash( 'sha256', $in_response_to ) );

	// No index row: a cookie-bound start writes none, so while one happened in
	// the last SIGN_IN_REQUEST_TTL seconds a missing row is not a refusal
	// (decision D3). The consuming site still requires its
	// token. An index row that is there but expired is always refused.
	if ( null === $index ) {
		if ( ! cookie_bound_window_open() ) {
			return 'unknown_request';
		}
	} elseif ( 1 !== preg_match( '/\A\d+\z/', $index ) || (int) $index <= time() ) {
		return 'unknown_request';
	}

	// Advisory: a read that can hit a lagging replica, and null (the store
	// could not say) does not refuse. The consuming site's claim is the
	// authority, so at worst a replayed forward reaches it and is refused there.
	if ( true === is_claimed( KIND_SIGN_IN_ANSWER, $in_response_to ) ) {
		return 'replayed';
	}

	return '';
}

/**
 * Read a sign-in record row on the site that holds the plugin's records,
 * without caching a miss. Core's get_option() records every name it finds
 * no row for in the site's single `notoptions` cache entry; the name here
 * comes from a cookie anyone can make up, so a miss must not be cached
 * (red-team V-05).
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
 * is restored at once. Outside src/store.php the plugin issues no queries
 * of its own (StaticGuardsTest R13), so this is core's documented path.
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
 *   (decided before any record is read), its token's MAC does not match, or
 *   its sign-in is for another request (a Response minted in another
 *   browser, or a tab whose start a newer one replaced);
 * - `unknown_request`: the browser's nonce has no sign-in this site started
 *   in the last SIGN_IN_REQUEST_TTL seconds, or its token has expired or was
 *   made for another site or other settings (sign_in_token_problem()).
 *
 * On the multisite forwarding site only `unsolicited`, `unknown_request` and
 * `replayed` apply, from the by-request-ID index and the answered claim, with
 * no cookie read and nothing claimed (refuse_unanswerable_forward()).
 *
 * Nothing is claimed here (red team 0.11.0 F-05): php-saml
 * has validated nothing yet, so a claim at this point let anyone who started
 * a sign-in write a replay row with an unsigned Response, and let a forged
 * Response naming a victim's request use up the victim's sign-in. The
 * InResponseTo that passed is remembered for this request only
 * (accepted_sign_in_request()), and claim_sign_in_answer() claims it once
 * php-saml has validated the document. Each refusal returns, so a site
 * `wp_die_handler` that comes back leaves nothing remembered and the claim
 * step refuses. A refusal leaves the cookie and the record as they were:
 *the Response is bytes anyone could have made the browser
 * post, so it must not be able to end the browser's own sign-in. Nothing
 * here runs while the setting is off.
 */
function refuse_unsolicited_response() {
	// Whatever an earlier verify in this process accepted is not this one's.
	accepted_sign_in_request( false );

	if ( ! rejects_unsolicited() ) {
		return;
	}

	// Deliberately not wp_unslash()ed: the bytes php-saml reads (see
	// screen_sign_in_response() and).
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
		return;
	}

	$fields = array( 'request' => substr( md5( $in_response_to ), 0, 12 ) );
	$held   = held_binding_nonce();

	// Not a nonce: a token from a start past the ceiling, or nothing.
	//MAC, expiry, context, request ID, in that order, and
	// no read: a cookie that is neither is `unbound_request`, as before.
	if ( '' === $held ) {
		$problem = sign_in_token_problem( held_sign_in_token(), $in_response_to );

		if ( '' !== $problem ) {
			refuse_unsolicited( $problem, $fields );
			return;
		}

		accepted_sign_in_request( $in_response_to );
		return;
	}

	$live = outstanding_sign_in( $held );

	if ( null === $live ) {
		refuse_unsolicited( 'unknown_request', $fields );
		return;
	}

	// The request must answer this browser's record AND have been made for the
	// IdP this response selected: a Response from one IdP never answers a start made for another.
	if ( ! hash_equals( $live['hash'], hash( 'sha256', $in_response_to ) ) || ! hash_equals( $live['idp'], sign_in_record_idp_tag() ) ) {
		refuse_unsolicited( 'unbound_request', $fields );
		return;
	}

	// Reached only for the request this browser's live record names. Not a
	// claim, and no write: claim_sign_in_answer() claims it after validation.
	accepted_sign_in_request( $in_response_to );
}

/**
 * The InResponseTo refuse_unsolicited_response() accepted for the Response
 * this request posted, kept between that check (verify, priority 2) and the
 * claim (claim_sign_in_answer(), `wpsimplesaml_match_user` priority 3).
 * Static, so one request, and read once: each call hands back what was held
 * and, given a value, replaces it. The verify check forgets it on entry, the
 * claim takes it, and clear_sign_in_flags() forgets it when the verify
 * action ends, so in a process that handles more than one verify (WP-CLI, a
 * test runner) no request sees another's.
 *
 * @param string|false|null $set A request ID to remember, false to forget, null to leave it.
 * @return string|null What was held before this call; null when nothing was.
 */
function accepted_sign_in_request( $set = null ) {
	static $accepted = null;

	$held = $accepted;

	if ( null !== $set ) {
		$accepted = is_string( $set ) && '' !== $set ? $set : null;
	}

	return $held;
}

/**
 * `wpsimplesaml_match_user` at priority 3: claim the answer to the sign-in
 * request, once, now that php-saml has validated the Response.
 *Upstream applies this filter only after
 * processResponse() succeeded (bin/check-upstream-contract.php pins the
 * order), after require_assertion_binding() (2) has required the signed
 * assertion to name the same request, and ahead of the assertion replay
 * claim (5) and every account step. Refuses, with the uniform 400 and an
 * audit line `sign_in_response_refused`:
 *
 * - `unbound_request`: the verify check accepted no request for this
 *   Response (it did not run, or it refused and a site `wp_die_handler`
 *   came back), or the validated document answers another one;
 * - `replayed`: the request was already answered, or the store could not
 *   say (its own `replay_store_unavailable` line explains which).
 *
 * The value claimed is read from the document php-saml validated
 * (getLastResponseXML(), decrypted when the assertion was encrypted), not
 * from the posted bytes. Atomic: of several copies of one valid Response
 * posted at once, all are validated and exactly one is answered (the replay
 * table's primary key decides; see claim_replay()). A Response that fails
 * validation never reaches this, so it writes no row and leaves the request
 * answerable by the genuine one. Each refusal goes through refuse_sign_in(),
 * which marks the sign-in refused (Identity\sign_in_refused()), so a lost
 * claim leaves no account for the role and name writers even when a site
 * `wp_die_handler` returns. The cookie is cleared on the answer, and only
 * then: a refusal leaves it and the record as they were.
 * Nothing here runs while the setting is off.
 *
 * @param \WP_User|null|false $user       User resolved by an earlier callback, passed through.
 * @param string              $email      Unused.
 * @param array               $attributes Unused.
 * @param string              $name_id    Unused.
 * @return \WP_User|null|false Unchanged from $user.
 */
function claim_sign_in_answer( $user, $email = '', $attributes = array(), $name_id = '' ) { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter.FoundAfterLastUsed -- hook callback: WordPress passes the filter's or action's full argument list.
	// Taken before anything else, so it is never left behind for a later call.
	$accepted = accepted_sign_in_request( false );

	if ( ! rejects_unsolicited() ) {
		return $user;
	}

	$auth           = saml_auth();
	$in_response_to = validated_in_response_to( $auth ? (string) $auth->getLastResponseXML() : '' );
	$fields         = null === $in_response_to ? array() : array( 'request' => substr( md5( $in_response_to ), 0, 12 ) );

	// Fails closed: a sign-in that reached this point without passing the
	// verify check, or with a document that answers another request.
	if ( null === $accepted || null === $in_response_to || ! hash_equals( $accepted, $in_response_to ) ) {
		refuse_unsolicited( 'unbound_request', $fields );
		return $user;
	}

	// A store that cannot say refuses like a replay, with its own audit line.
	if ( ! claim_replay( KIND_SIGN_IN_ANSWER, $in_response_to, time() + SIGN_IN_REQUEST_TTL ) ) {
		refuse_unsolicited( 'replayed', $fields );
		return $user;
	}

	send_binding_cookie( '', 0 );

	return $user;
}

/**
 * The InResponseTo on the root of the Response php-saml validated, the
 * element response_in_response_to() reads from the posted bytes. Null when
 * the document is unreadable, is not a SAML Response, or carries none.
 *
 * @param string $xml Response document as php-saml validated it (decrypted).
 * @return string|null
 */
function validated_in_response_to( $xml ) {
	$dom = new \DOMDocument();

	if ( '' === $xml || ! @$dom->loadXML( $xml, LIBXML_NONET ) ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- an unreadable document answers no request.
		return null;
	}

	$root = $dom->documentElement;

	if ( ! $root instanceof \DOMElement || \OneLogin\Saml2\Constants::NS_SAMLP !== $root->namespaceURI || 'Response' !== $root->localName ) {
		return null;
	}

	$value = (string) $root->getAttribute( 'InResponseTo' );

	return '' === $value ? null : $value;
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
 * End the sign-in with the uniform refusal. The binding cookie and the
 * outstanding request are left as they were (red team 0.13.0
 * PR-01 vector A): 0.13.0 before the fix batch cleared the cookie here, so a
 * forged Response that any site made the browser post ended the browser's
 * own sign-in. Only claim_sign_in_answer() clears the cookie, for the answer
 * it claimed.
 *
 * @param string $reason Audit reason.
 * @param array  $fields Extra fixed audit fields (the short `request` hash).
 */
function refuse_unsolicited( $reason, array $fields = array() ) {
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
