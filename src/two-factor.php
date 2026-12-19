<?php
/**
 * Opt-in WordPress two-factor after SAML sign-in (0.17.0).
 *
 * Upstream's sign-on calls wp_set_auth_cookie() directly and never fires
 * `wp_login`, so the Two Factor plugin VIP loads never sees an SSO sign-in.
 * With VIP_SAML_REQUIRE_2FA on, this file holds the sign-in until the user
 * passes one of their Two Factor providers:
 *
 * 1. At the ACS the session upstream just created is marked pending
 *    (hold_session(), on `attach_session_information`), its token is destroyed
 *    and its cookies are never sent (veto_pending_cookies(), on
 *    `send_auth_cookies`), and the redirect upstream was about to make is
 *    replaced by a redirect to this site's wp-login.php?action=vip_sso_2fa
 *    (redirect_to_challenge(), on `wp_redirect`). There is no cookie to replay.
 * 2. The challenge (handle_challenge(), `login_form_vip_sso_2fa`) is our own
 *    page over Two Factor's providers and their checks (process_provider()
 *    keeps the rate limit and failure count). Only a passed code creates the
 *    session, carrying the SAML data the ACS would have attached
 *    (complete()).
 * 3. should_refuse_session() is the second layer: any session that is SAML,
 *    on a site that requires the factor, and neither challenged nor
 *    deliberately exempt is refused wherever the per-site gate runs
 *    (Security\should_refuse_session()).
 *
 * 4. Per-site factor trust (RT-P-02, PA-vip-sso-220). Two Factor's enabled
 *    providers are network-wide user meta, so on a network in per-site mode a
 *    factor enabled on a sibling site is held on every site. There, and only
 *    there, a site in `refuse` mode counts a provider only if this site is in
 *    the provider's trust list, or the provider was enabled before this site
 *    entered `refuse` mode with the requirement on (challenge_providers()). Enabling a provider
 *    resets its list (note_enrollment()); a user confirms an existing one for
 *    this site with one code in a pass setup session (TwoFactorSetup). On a
 *    single site and in network mode nothing is tracked and every accepted
 *    factor counts.
 *
 * Off by default; then no request changes, except that a network in per-site
 * mode still records enabled providers and the time a site turns the
 * requirement on, so the rule above has its facts when a site turns it on.
 * Users without an accepted factor are handled per 3.5 of the plan: `none`,
 * `setup` (built in TwoFactorSetup) or `refuse`.
 *
 * @package WPVIP\SSO
 */

namespace WPVIP\SSO\TwoFactor;

use WPVIP\SSO\Store;

use function WPVIP\SSO\Security\log_event;

/**
 * Methods of Two_Factor_Core this code calls. available() requires every one;
 * a missing one is Two Factor having changed its API under us, and the
 * requirement then fails closed (3.7).
 */
const REQUIRED_API_METHODS = array(
	'get_available_providers_for_user',
	'get_provider_for_user',
	'process_provider',
	'maybe_show_last_login_failure_notice',
);

/** Provider keys that never count as a factor: Email (often the same compromised mailbox) and Dummy. */
const EXCLUDED_PROVIDERS = array( 'Two_Factor_Email', 'Two_Factor_Dummy' );

/** The challenge record (user meta, one per user, latest sign-in wins). */
const CHALLENGE_META = '_vip_sso_2fa_challenge';

/** The `action` on wp-login.php. */
const CHALLENGE_ACTION = 'vip_sso_2fa';

/** Seconds a challenge lives: Two Factor's own login nonce lifetime. */
const CHALLENGE_TTL = 600;

/** Failed or judged code attempts one challenge allows; the fifth ends it (RT-P-04). */
const MAX_ATTEMPTS = 5;

/** Two Factor's enabled-providers user meta (Two_Factor_Core::ENABLED_PROVIDERS_USER_META_KEY). */
const ENABLED_PROVIDERS_META = '_two_factor_enabled_providers';

/**
 * The user meta that holds each provider's secret, mapped to the provider key
 * (Two Factor 0.14.2: providers/class-two-factor-totp.php:18 SECRET_META_KEY,
 * class-two-factor-backup-codes.php:22 BACKUP_CODES_META_KEY,
 * class-two-factor-fido-u2f.php:29 REGISTERED_KEY_USER_META_KEY). A change of
 * one of these is a new enrollment of that provider (note_secret_write()):
 * Two Factor's REST setup routes replace a secret without touching the
 * enabled list (PA-vip-sso-227).
 */
const SECRET_METAS = array(
	'_two_factor_totp_key'                => 'Two_Factor_Totp',
	'_two_factor_backup_codes'            => 'Two_Factor_Backup_Codes',
	'_two_factor_fido_u2f_registered_key' => 'Two_Factor_FIDO_U2F',
	// The VIP Platform's SMS provider: the phone number is the secret, and a profile save replaces it
	// (wpcom-vip-two-factor/sms-provider.php:20 PHONE_META_KEY on class Two_Factor_SMS, :18).
	'_vip_two_factor_phone'               => 'Two_Factor_SMS',
);

/**
 * The secret meta to provider map in force: SECRET_METAS, then the
 * `vip_sso_2fa_secret_metas` filter, so a site that loads another provider
 * names the user meta that holds its secret. Entries that are not a non-empty
 * string pair, and any key that starts `_vip_sso_`, are dropped. Site code is trusted.
 *
 * @return array<string,string> Meta key => provider key.
 */
function secret_metas() {
	/**
	 * Map more providers' secret user meta, so replacing the secret is a new enrollment of that provider (per-site mode).
	 *
	 * @param array<string,string> $metas Meta key => Two Factor provider key.
	 */
	$metas = apply_filters( 'vip_sso_2fa_secret_metas', SECRET_METAS );
	$out   = array();

	foreach ( (array) $metas as $meta => $provider ) {
		// The plugin's own metas (`_vip_sso_`) are never a provider secret: mapping the trust row recurses (PA-vip-sso-231, V2-02).
		if ( is_string( $meta ) && '' !== $meta && 0 !== strpos( $meta, '_vip_sso_' ) && is_string( $provider ) && '' !== $provider ) {
			$out[ $meta ] = $provider;
		}
	}

	return $out;
}

/**
 * The providers that would count as a factor on a per-site network that have no
 * secret meta mapped (secret_metas()): a replaced secret of such a provider keeps
 * the trust the old one had. Empty unless two-factor is required in per-site
 * mode, or when Two Factor cannot list its providers. Reads no database.
 *
 * @return string[]
 */
function unmapped_secret_providers() {
	if ( ! tracks_enrollment() || ! required() || ! available() || ! is_callable( array( 'Two_Factor_Core', 'get_providers' ) ) ) {
		return array();
	}

	try {
		$keys = array_map( 'strval', array_keys( (array) \Two_Factor_Core::get_providers() ) );
	} catch ( \Throwable $e ) {
		return array();
	}

	return array_values( array_diff( $keys, EXCLUDED_PROVIDERS, array_values( secret_metas() ) ) );
}

/**
 * Per-site factor trust (per-site mode only): network-wide user meta, one row
 * per provider: array( provider, sites, since ). `sites` are the site IDs that
 * trust the provider, `since` is when it was last enabled. A provider with no
 * row was enabled before this was tracked.
 */
const TRUST_META = '_vip_sso_2fa_trust';

/** Per-site option: when this site entered `refuse` mode with two-factor required (the roll-out cut-off). */
const REQUIRED_SINCE_OPTION = 'vip_sso_2fa_required_since';

/**
 * Per-site option, autoloaded: the effective requirement state last recorded for this site,
 * `refuse` (required and in `refuse` mode) or `off`. Compared on every load so a change of
 * constant, VIP_SSO_CONFIG or environment variable is stamped on the next request (PA-vip-sso-221).
 */
const REQUIREMENT_FINGERPRINT_OPTION = 'vip_sso_2fa_requirement_fp';

/** Fingerprint prefix: the requirement was read as off from a non-settings source at the time that follows, and the turn-on time is being kept. */
const REQUIREMENT_OFF_PENDING = 'off@';

/** Fingerprint prefix: the mode was read as `enroll` from a non-settings source at the time that follows, and the turn-on time is being kept. */
const REQUIREMENT_ENROLL_PENDING = 'enroll@';

/** Seconds a constant, VIP_SSO_CONFIG key or environment variable must read the requirement as off, without a break, before the turn-on time is cleared. */
const REQUIREMENT_OFF_GRACE = 86400;
// The same window covers `enroll` read from such a source (PA-vip-sso-231, V2-01).

/** Most sites of a user stamped before a new factor is dated (stamp_sibling_requirements()). */
const SIBLING_SYNC_MAX_SITES = 100;

/** Session keys this feature owns. */
const SESSION_COMPLETE  = 'vip_saml_2fa';
const SESSION_SETUP     = 'vip_saml_2fa_setup';
const SESSION_SETUP_VIA = 'vip_saml_2fa_setup_via';
const SESSION_PENDING   = 'vip_saml_2fa_pending';
const SESSION_EXEMPT    = 'vip_saml_2fa_exempt';

/**
 * Session key: the factor a Two Factor-only login passed with, written while it
 * was a factor this site counted and was being removed (a reset), so the
 * re-enable that follows is judged on this record and not on the live list.
 */
const SESSION_COUNTED = 'vip_saml_2fa_counted';

/** How long a SESSION_COUNTED record stands, in seconds. */
const COUNTED_RECORD_TTL = 3600;

/**
 * Register the hooks. Called from WPVIP\SSO\bootstrap() so a test that loads
 * the real bootstrap gets the real order.
 */
function bootstrap() {
	add_filter( 'send_auth_cookies', __NAMESPACE__ . '\\veto_pending_cookies', PHP_INT_MAX, 6 );
	add_filter( 'wp_redirect', __NAMESPACE__ . '\\redirect_to_challenge', PHP_INT_MAX );
	add_action( 'login_form_' . CHALLENGE_ACTION, __NAMESPACE__ . '\\handle_challenge' );
	add_filter( 'update_user_metadata', __NAMESPACE__ . '\\note_enrollment', 10, 4 );
	add_filter( 'add_user_metadata', __NAMESPACE__ . '\\note_enrollment', 10, 4 );
	add_filter( 'update_user_metadata', __NAMESPACE__ . '\\note_secret_write', 10, 5 );
	add_filter( 'add_user_metadata', __NAMESPACE__ . '\\note_secret_write', 10, 5 );
	add_filter( 'delete_user_metadata', __NAMESPACE__ . '\\note_secret_delete', 10, 5 );
	// First thing on every request kind (front end, admin, cron, CLI, REST), before any sign-in can read the time.
	add_action( 'init', __NAMESPACE__ . '\\sync_requirement', 0 );
	add_action( 'add_option_' . \WPVIP\SSO\OPTION_NAME, __NAMESPACE__ . '\\note_settings_added', 10, 2 );
	add_action( 'update_option_' . \WPVIP\SSO\OPTION_NAME, __NAMESPACE__ . '\\note_settings_updated', 10, 2 );
	add_action( 'admin_notices', __NAMESPACE__ . '\\untrusted_enrollment_notice' );
}

// --- Settings ----------------------------------------------------------------

/**
 * Whether the second factor is required after SAML sign-in on this site.
 * A recognized constant, VIP_SSO_CONFIG key or environment variable decides
 * either way; an unset or unrecognized one leaves the settings screen value
 * (`require_2fa`). A config source can only turn it on (ONE_WAY_SOURCE_SETTINGS).
 *
 * @return bool
 */
function required() {
	$flag = \WPVIP\SSO\env_flag( 'VIP_SAML_REQUIRE_2FA' );

	if ( null !== $flag ) {
		return $flag;
	}

	return true === \WPVIP\SSO\parse_flag( \WPVIP\SSO\setting( 'require_2fa', false ) );
}

/**
 * Who must have a second factor: `all` (default) or `admins`.
 *
 * @return string
 */
function scope() {
	return enum_setting( 'VIP_SAML_2FA_SCOPE', 'two_factor_scope', array( 'all', 'admins' ), 'all' );
}

/**
 * What happens to an in-scope user with no accepted factor: `refuse`
 * (default) or `enroll`.
 *
 * @return string
 */
function unenrolled_mode() {
	return enum_setting( 'VIP_SAML_2FA_UNENROLLED', 'two_factor_unenrolled', array( 'refuse', 'enroll' ), 'refuse' );
}

/**
 * One of a fixed list of words from the configuration, else the settings
 * screen, else the default. A configured value outside the list is ignored
 * with one `config_value_ignored` line (name only), as every boolean is.
 *
 * @param string   $name    VIP_SAML_* name.
 * @param string   $key     Key in the settings array.
 * @param string[] $allowed Recognized values, lowercase.
 * @param string   $fallback Default.
 * @return string
 */
function enum_setting( $name, $key, array $allowed, $fallback ) {
	$raw = \WPVIP\SSO\env( $name );

	if ( null !== $raw ) {
		$value = is_scalar( $raw ) ? strtolower( trim( (string) $raw ) ) : '';

		if ( in_array( $value, $allowed, true ) ) {
			return $value;
		}

		\WPVIP\SSO\Config\log_once( 'config_value_ignored', \WPVIP\SSO\Config\setting_audit_name( $name ) );
	}

	$stored = \WPVIP\SSO\setting( $key );
	$stored = is_string( $stored ) ? strtolower( trim( $stored ) ) : '';

	return in_array( $stored, $allowed, true ) ? $stored : $fallback;
}

/**
 * Whether Two Factor is loaded with every method this code calls.
 *
 * @return bool
 */
function available() {
	if ( ! class_exists( 'Two_Factor_Core' ) ) {
		return false;
	}

	foreach ( REQUIRED_API_METHODS as $method ) {
		if ( ! method_exists( 'Two_Factor_Core', $method ) ) {
			return false;
		}
	}

	return true;
}

/**
 * The provider keys that count as a factor for this user (D5): the user's
 * available Two Factor providers less Email and Dummy, then
 * `vip_sso_two_factor_accepted_providers`. A provider that throws counts as
 * none.
 *
 * @param \WP_User $user The user.
 * @return string[]
 */
function accepted_providers( $user ) {
	if ( ! available() || ! is_object( $user ) || empty( $user->ID ) ) {
		return array();
	}

	try {
		$available = (array) \Two_Factor_Core::get_available_providers_for_user( $user );
	} catch ( \Throwable $e ) {
		return array();
	}

	$keys = array_values( array_diff( array_map( 'strval', array_keys( $available ) ), EXCLUDED_PROVIDERS ) );

	/**
	 * The Two Factor providers that count as a second factor for SSO sign-in.
	 * Only keys of providers the user has available are kept.
	 *
	 * @param string[] $keys Provider class keys.
	 * @param \WP_User $user The user.
	 */
	$filtered = apply_filters( 'vip_sso_two_factor_accepted_providers', $keys, $user );

	return array_values( array_intersect( array_map( 'strval', (array) $filtered ), array_map( 'strval', array_keys( $available ) ) ) );
}

/**
 * The provider keys the challenge offers and the outcome counts on this site:
 * accepted_providers(), and where trust is tracked (a site in `refuse` mode on
 * a network in per-site mode) only those this site counts: this site is in the
 * provider's trust list, or the provider was enabled before this site entered
 * `refuse` mode with the requirement on (the roll-out grandfather). Elsewhere every accepted
 * provider counts. A factor an IdP-account holder added from a sibling site
 * is therefore not a factor here (RT-P-02).
 *
 * @param \WP_User $user The user.
 * @return string[]
 */
function challenge_providers( $user ) {
	$accepted = accepted_providers( $user );

	if ( ! $accepted || ! tracking_trust() ) {
		return $accepted;
	}

	$trust = trust_by_provider( (int) $user->ID );
	$since = required_since();

	return array_values(
		array_filter(
			$accepted,
			static function ( $key ) use ( $trust, $since ) {
				return provider_counts_here( $key, $trust, $since );
			}
		)
	);
}

/**
 * The accepted providers of this user that this site does not count: the ones
 * a user can confirm here with one code. Empty wherever trust is not tracked.
 *
 * @param \WP_User $user The user.
 * @return string[]
 */
function untrusted_providers( $user ) {
	return array_values( array_diff( accepted_providers( $user ), challenge_providers( $user ) ) );
}

/**
 * Whether the user must have a factor on this site (scope, 3.5).
 *
 * @param \WP_User $user The user, roles as mapped for this site.
 * @return bool
 */
function user_in_scope( $user ) {
	$in_scope = true;

	if ( 'admins' === scope() ) {
		/** This filter is documented in VIP's two-factor.php (wpcom_vip_two_factor_enforcement_cap). */
		$cap      = apply_filters( 'wpcom_vip_two_factor_enforcement_cap', 'manage_options' ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- VIP's own filter, read so scope matches the platform's.
		$in_scope = user_can( $user, $cap );
	}

	/**
	 * Whether a user must have a two-factor provider to sign in with SSO.
	 * Site code is trusted here; preflight lists callbacks.
	 *
	 * @param bool     $in_scope Scope decision.
	 * @param \WP_User $user     The user.
	 */
	return (bool) apply_filters( 'vip_sso_two_factor_user_in_scope', $in_scope, $user );
}

/**
 * What a SAML sign-in by this user becomes (3.5), decided at the ACS with the
 * roles just mapped.
 *
 * @param \WP_User|false|null $user The user.
 * @return string `challenge`, `setup`, `refuse` or `none`.
 */
function outcome_for( $user ) {
	if ( ! is_object( $user ) || empty( $user->ID ) || ! available() ) {
		return 'refuse';
	}

	if ( challenge_providers( $user ) ) {
		return 'challenge';
	}

	if ( ! user_in_scope( $user ) ) {
		return 'none';
	}

	if ( 'enroll' === unenrolled_mode() ) {
		return 'setup';
	}

	$pass = '\\WPVIP\\SSO\\TwoFactorSetup\\pass_active';

	if ( function_exists( $pass ) && $pass( (int) $user->ID, (int) get_current_blog_id() ) ) {
		return 'setup';
	}

	return 'refuse';
}

// --- The ACS ------------------------------------------------------------------

/**
 * Called from Security\attach_saml_session_flag() for a SAML sign-on session
 * (the `vip_simple_saml_authenticating` request). Decides the outcome for the
 * user, and for a held outcome marks the session pending and remembers what
 * the ACS would have written, for veto_pending_cookies(),
 * redirect_to_challenge() and the completion session.
 *
 * @param array $session Session data with the SAML keys already attached.
 * @param int   $user_id The user the session is for.
 * @return array
 */
function hold_session( $session, $user_id ) {
	if ( ! required() ) {
		return $session;
	}

	$user    = $user_id ? get_userdata( (int) $user_id ) : false;
	$outcome = outcome_for( $user );

	if ( 'none' === $outcome ) {
		// Judged and deliberately out of scope: the gate keeps accepting this
		// session while the user stays out of scope.
		$session[ SESSION_EXEMPT ] = time();

		return $session;
	}

	$GLOBALS['vip_sso_2fa_hold'] = array(
		'user_id' => (int) $user_id,
		'outcome' => $outcome,
		'reason'  => ( 'refuse' === $outcome && ! available() ) ? 'unavailable' : 'unenrolled',
		'saml'    => array(
			'name_id'       => (string) ( $session['vip_saml_name_id'] ?? '' ),
			'format'        => (string) ( $session['vip_saml_name_id_format'] ?? '' ),
			'session_index' => (string) ( $session['vip_saml_session_index'] ?? '' ),
			'idp'           => (string) ( $session['vip_saml_idp'] ?? '' ),
			'idp_id'        => $session['vip_saml_idp_id'] ?? '',
		),
	);

	$session[ SESSION_PENDING ] = true;

	return $session;
}

/**
 * Whether this request is holding a sign-in for the user, so the `login`
 * audit line and telemetry wait for the completed session.
 *
 * @param int $user_id User ID.
 * @return bool
 */
function session_held( $user_id ) {
	return isset( $GLOBALS['vip_sso_2fa_hold']['user_id'] ) && (int) $GLOBALS['vip_sso_2fa_hold']['user_id'] === (int) $user_id;
}

/**
 * Whether the challenge is creating this user's session right now, for the
 * `login` audit line.
 *
 * @param int $user_id User ID.
 * @return bool
 */
function completing( $user_id ) {
	return isset( $GLOBALS['vip_sso_2fa_completing'] ) && (int) $GLOBALS['vip_sso_2fa_completing'] === (int) $user_id;
}

/**
 * Filter callback for `send_auth_cookies` at PHP_INT_MAX: when this request
 * holds the sign-in, destroy the session core just created and send no
 * cookie. The session row existed and the cookie actions had fired before
 * this filter ran, so the token is destroyed here.
 *
 * @param bool   $send       Whether to send the cookies.
 * @param int    $expire     Expiry of the cookie.
 * @param int    $expiration Expiry of the session.
 * @param int    $user_id    User ID.
 * @param string $scheme     Auth scheme.
 * @param string $token      Session token.
 * @return bool
 */
function veto_pending_cookies( $send, $expire = 0, $expiration = 0, $user_id = 0, $scheme = '', $token = '' ) {
	if ( ! session_held( $user_id ) ) {
		return $send;
	}

	if ( '' !== (string) $token && class_exists( 'WP_Session_Tokens' ) ) {
		\WP_Session_Tokens::get_instance( (int) $user_id )->destroy( (string) $token );
	}

	return false;
}

/**
 * Filter callback for `wp_redirect` at PHP_INT_MAX, active only when this
 * request holds a sign-in. Upstream's redirect (already resolved from
 * redirect_to or RelayState and validated by wp_safe_redirect()) is stored in
 * the challenge record and replaced by the challenge URL; a refused outcome
 * renders the refusal and ends the request. If no record can be written, the
 * sign-in fails closed.
 *
 * @param string $location Where upstream was sending the browser.
 * @return string
 */
function redirect_to_challenge( $location ) {
	$hold = $GLOBALS['vip_sso_2fa_hold'] ?? null;

	if ( ! is_array( $hold ) ) {
		return $location;
	}

	unset( $GLOBALS['vip_sso_2fa_hold'] );

	$user_id = (int) $hold['user_id'];

	if ( 'refuse' === $hold['outcome'] ) {
		refuse_sign_in( $hold['reason'], $user_id );
	}

	$secret = random_token();

	$record = array(
		'site'     => (int) get_current_blog_id(),
		'secret'   => hash( 'sha256', $secret ),
		'form'     => '',
		'cancel'   => '',
		'expires'  => time() + CHALLENGE_TTL,
		'redirect' => (string) $location,
		'saml'     => $hold['saml'],
		'outcome'  => (string) $hold['outcome'],
	);

	update_user_meta( $user_id, CHALLENGE_META, $record );

	if ( ! is_array( get_user_meta( $user_id, CHALLENGE_META, true ) ) || ! set_challenge_cookie( $user_id . '.' . $secret ) ) {
		delete_user_meta( $user_id, CHALLENGE_META );
		refuse_sign_in( 'unavailable', $user_id );
	}

	log_event(
		'two_factor_challenge_issued',
		array(
			'user_id' => $user_id,
			'site_id' => (int) get_current_blog_id(),
			'outcome' => (string) $hold['outcome'],
		)
	);

	return site_url( 'wp-login.php?action=' . CHALLENGE_ACTION, 'login' );
}

/**
 * The refusal at the ACS: audit, then a 403 page and the end of the request.
 *
 * @param string $reason  `unenrolled` or `unavailable`.
 * @param int    $user_id The user.
 */
function refuse_sign_in( $reason, $user_id ) {
	audit_refused( $reason, $user_id );

	if ( function_exists( 'nocache_headers' ) ) {
		nocache_headers();
	}

	wp_die(
		esc_html( refusal_message( $reason ) ),
		esc_html__( 'Sign-in refused', 'vip-sso' ),
		array( 'response' => 403 )
	);
}

/**
 * The refusal text: one fixed sentence for every reason, so it does not say
 * whether the account has a factor or whether Two Factor is there (RT-P-06).
 * The audit line keeps the reason.
 *
 * @param string $reason `unenrolled` or `unavailable`; the text is the same.
 * @return string
 */
function refusal_message( $reason ) { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter -- the reason is part of the signature callers use; the text is deliberately the same for all.
	return __( 'Two-factor authentication is required on this site and this sign-in could not be completed. Contact the site administrator.', 'vip-sso' );
}

/**
 * One `two_factor_refused` line and the action. Reasons reachable without a
 * signed assertion (`expired`, `unavailable`, `kill_switch`) are limited to
 * one line per site per reason per hour; `unenrolled` and `too_many_attempts`
 * need a signed assertion (and, for the second, the challenge cookie and its
 * form token) and are written every time.
 *
 * @param string $reason  unenrolled, unavailable, expired, kill_switch or too_many_attempts.
 * @param int    $user_id User, 0 when unknown.
 */
function audit_refused( $reason, $user_id = 0 ) {
	$user = $user_id ? get_userdata( (int) $user_id ) : null;

	/**
	 * A two-factor requirement refused a sign-in.
	 *
	 * @param \WP_User|null $user   The user when known.
	 * @param string        $reason unenrolled, unavailable, expired, kill_switch or too_many_attempts.
	 */
	do_action( 'vip_sso_two_factor_refused', $user ? $user : null, $reason );

	if ( ! in_array( $reason, array( 'unenrolled', 'too_many_attempts' ), true ) && \WPVIP\SSO\Security\audit_line_recently_written( 'two_factor_refused|' . get_current_blog_id() . '|' . $reason ) ) {
		return;
	}

	log_event(
		'two_factor_refused',
		array(
			'reason'  => (string) $reason,
			'user_id' => (int) $user_id,
			'site_id' => (int) get_current_blog_id(),
		)
	);
}

// --- Challenge record and cookie ---------------------------------------------

/**
 * 32 random bytes as 43 base64url characters.
 *
 * @return string
 */
function random_token() {
	return rtrim( strtr( base64_encode( random_bytes( 32 ) ), '+/', '-_' ), '=' ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode -- the token's encoding.
}

/**
 * The challenge cookie's name: per site (a subdirectory network shares one
 * host), `__Host-` on HTTPS so a sibling cannot plant it.
 *
 * @return string
 */
function cookie_name() {
	return ( is_ssl() ? '__Host-' : '' ) . 'vip_sso_2fa_' . (int) get_current_blog_id();
}

/**
 * Set the challenge cookie: HttpOnly, SameSite=Lax (the ACS POST is
 * cross-site; Lax still rides the top-level redirect and the same-site POST),
 * ten minutes, Path=/ and no Domain as the prefix requires.
 *
 * @param string $value `<user_id>.<secret>`.
 * @return bool
 */
function set_challenge_cookie( $value ) {
	return cookie_header( $value, time() + CHALLENGE_TTL );
}

/**
 * Expire the challenge cookie.
 */
function clear_challenge_cookie() {
	cookie_header( '', time() - HOUR_IN_SECONDS );
}

/**
 * Send one Set-Cookie for the challenge cookie.
 *
 * @param string $value   Value.
 * @param int    $expires Expiry timestamp.
 * @return bool
 */
function cookie_header( $value, $expires ) {
	return setcookie( // phpcs:ignore WordPressVIPMinimum.Functions.RestrictedFunctions.cookies_setcookie -- the per-browser challenge binding, set on the uncached ACS request and cleared on the uncached challenge request.
		cookie_name(),
		$value,
		array(
			'expires'  => $expires,
			'path'     => '/',
			'secure'   => is_ssl(),
			'httponly' => true,
			'samesite' => 'Lax',
		)
	);
}

/**
 * The challenge cookie parsed: format-checked (digits, a dot, 43 base64url
 * characters), nothing else trusted.
 *
 * @return array|null array( user_id, secret ), or null.
 */
function read_challenge_cookie() {
	$name = cookie_name();
	$raw  = isset( $_COOKIE[ $name ] ) ? wp_unslash( $_COOKIE[ $name ] ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized, WordPressVIPMinimum.Variables.RestrictedVariables.cache_constraints___COOKIE -- format-checked below; wp-login.php is never cached.

	if ( ! is_string( $raw ) || ! preg_match( '/^([0-9]{1,18})\.([A-Za-z0-9_-]{43})$/', $raw, $m ) ) {
		return null;
	}

	return array( (int) $m[1], $m[2] );
}

/**
 * The user and challenge record this request's cookie names, when every check
 * passes: user exists, record shape, secret (hash_equals), the site that
 * wrote it, expiry. An expired record is deleted (it is dead either way); a
 * wrong secret or site deletes nothing, so an anonymous request cannot void
 * someone else's pending challenge.
 *
 * @return array|null array( \WP_User, record ), or null.
 */
function load_challenge() {
	$cookie = read_challenge_cookie();

	if ( ! $cookie ) {
		return null;
	}

	list( $user_id, $secret ) = $cookie;

	$user   = get_userdata( $user_id );
	$record = $user ? get_user_meta( $user_id, CHALLENGE_META, true ) : null;

	if ( ! $user || ! is_array( $record ) || ! isset( $record['secret'], $record['site'], $record['expires'], $record['redirect'], $record['outcome'] ) ) {
		return null;
	}

	if ( ! hash_equals( (string) $record['secret'], hash( 'sha256', $secret ) ) || (int) get_current_blog_id() !== (int) $record['site'] ) {
		return null;
	}

	if ( (int) $record['expires'] < time() ) {
		delete_user_meta( $user_id, CHALLENGE_META );

		return null;
	}

	return array( $user, $record );
}

/**
 * Delete a user's challenge record: on use, SLO and the like.
 *
 * @param int      $user_id User ID.
 * @param int|null $site_id Only when the record was written by this site; null for any.
 */
function end_challenge( $user_id, $site_id = null ) {
	$record = get_user_meta( (int) $user_id, CHALLENGE_META, true );

	if ( ! is_array( $record ) ) {
		return;
	}

	if ( null !== $site_id && (int) ( $record['site'] ?? 0 ) !== (int) $site_id ) {
		return;
	}

	delete_user_meta( (int) $user_id, CHALLENGE_META );
}

// --- The challenge ------------------------------------------------------------

/**
 * Action callback for `login_form_vip_sso_2fa`: serve the challenge and end
 * the request (wp-login.php would otherwise fall through to its login form).
 */
function handle_challenge() {
	$response = serve_challenge();

	if ( ! empty( $response['redirect'] ) ) {
		wp_safe_redirect( $response['redirect'] );
		exit;
	}

	status_header( (int) $response['status'] );
	echo $response['html']; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- login_header() and login_footer() markup, the provider's own form, and parts escaped in render_challenge().
	exit;
}

/**
 * The challenge as data, so it can be tested without exit: GET shows the form,
 * POST judges a code, `cancel` abandons. Reads the request superglobals.
 *
 * @return array `redirect` (a location), or `status` and `html`.
 */
function serve_challenge() {
	if ( function_exists( 'nocache_headers' ) ) {
		nocache_headers();
	}

	if ( \WPVIP\SSO\kill_switch_on() ) {
		// The cookie's user ID is a claim until its secret checks out (CH-01): a
		// wrong secret deletes nothing and names nobody in the audit line.
		$known = load_challenge();

		if ( $known ) {
			end_challenge( (int) $known[0]->ID, (int) get_current_blog_id() );
		}

		audit_refused( 'kill_switch', $known ? (int) $known[0]->ID : 0 );
		\WPVIP\SSO\Security\refuse_sso_while_killed( 'two_factor' );
	}

	$loaded = load_challenge();

	if ( ! $loaded || ! required() ) {
		if ( $loaded ) {
			end_challenge( $loaded[0]->ID );
			clear_challenge_cookie();
		}

		audit_refused( 'expired', $loaded ? (int) $loaded[0]->ID : 0 );

		return expired_page();
	}

	list( $user, $record ) = $loaded;

	if ( ! available() ) {
		end_challenge( $user->ID );
		clear_challenge_cookie();
		audit_refused( 'unavailable', (int) $user->ID );

		return refusal_page( 'unavailable' );
	}

	$request = 'POST' === strtoupper( (string) ( $_SERVER['REQUEST_METHOD'] ?? 'GET' ) ) ? 'POST' : 'GET'; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- compared to a fixed word.

	// Cancel: its own token, local only (D11).
	if ( isset( $_GET['cancel'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- the cancel token below is the control.
		$token = sanitize_text_field( wp_unslash( $_GET['cancel'] ) ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- as above.

		if ( '' !== $token && ! empty( $record['cancel'] ) && hash_equals( (string) $record['cancel'], hash( 'sha256', $token ) ) ) {
			end_challenge( $user->ID );
			clear_challenge_cookie();

			return array( 'redirect' => home_url( '/' ) );
		}

		return expired_page();
	}

	if ( 'setup' === $record['outcome'] ) {
		$serve = '\\WPVIP\\SSO\\TwoFactorSetup\\serve_setup';

		if ( function_exists( $serve ) ) {
			return $serve( $user, $record, $request );
		}

		// Setup sessions are not available: fail closed.
		end_challenge( $user->ID );
		clear_challenge_cookie();
		audit_refused( 'unavailable', (int) $user->ID );

		return refusal_page( 'unavailable' );
	}

	$accepted = challenge_providers( $user );

	if ( ! $accepted ) {
		// The factor went away since the ACS decided, or this site does not count it (RT-P-02).
		end_challenge( $user->ID );
		clear_challenge_cookie();
		audit_refused( 'unenrolled', (int) $user->ID );

		return refusal_page( 'unenrolled' );
	}

	$requested = isset( $_REQUEST['provider'] ) ? sanitize_text_field( wp_unslash( $_REQUEST['provider'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- only keys of the user's accepted providers are honored.
	$provider  = pick_provider( $user, $accepted, $requested );

	if ( ! $provider ) {
		return expired_page();
	}

	$error = '';

	if ( 'POST' === $request ) {
		$token  = isset( $_POST['vip_sso_2fa_token'] ) ? sanitize_text_field( wp_unslash( $_POST['vip_sso_2fa_token'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- the form token below is the CSRF control (no user, no session, so no nonce).
		$stored = (string) ( $record['form'] ?? '' );

		if ( '' === $token || '' === $stored || ! hash_equals( $stored, hash( 'sha256', $token ) ) ) {
			end_challenge( $user->ID );
			clear_challenge_cookie();
			audit_refused( 'expired', (int) $user->ID );

			return expired_page();
		}

		// One use, atomically (RT-P-03): the claim row is the arbiter, so of any
		// number of requests holding this token exactly one goes on. The others
		// leave the challenge as it is: the winner is judging the code.
		$spent = claim_form_token( $user, $record );

		if ( Store\UNAVAILABLE === $spent ) {
			audit_refused( 'unavailable', (int) $user->ID );

			return refusal_page( 'unavailable' );
		}

		if ( Store\CLAIMED !== $spent ) {
			audit_refused( 'expired', (int) $user->ID );

			return expired_page();
		}

		// And cleared, so a later replay finds none.
		$record['form'] = '';
		update_user_meta( $user->ID, CHALLENGE_META, $record );

		// Two Factor is holding this user back after a wrong code: judge nothing
		// and spend no attempt, so a typo followed by the right code is not
		// charged for the wait. The form token above is spent; the fresh one
		// this render issues keeps the same challenge alive.
		$wait = rate_limit_wait( $user );

		if ( $wait > 0 ) {
			return render_challenge( $user, $record, $provider, $accepted, rate_limit_message(), false );
		}

		// This challenge's own cap on judged codes (RT-P-04), taken before the
		// code is judged so parallel requests cannot judge more than the cap.
		$attempt = take_attempt( $user, $record );

		if ( $attempt < 0 ) {
			audit_refused( 'unavailable', (int) $user->ID );

			return refusal_page( 'unavailable' );
		}

		if ( 0 === $attempt ) {
			return end_for_attempts( $user );
		}

		$result = \Two_Factor_Core::process_provider( $provider, $user, true );

		if ( true === $result ) {
			return complete( $user, $record, $provider );
		}

		if ( is_wp_error( $result ) ) {
			do_action( 'wp_login_failed', $user->user_login, $result ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- core's hook, as Two Factor fires it.
			$error = $result->get_error_message();
		}

		log_event(
			'two_factor_failed',
			array(
				'user_id' => (int) $user->ID,
				'site_id' => (int) get_current_blog_id(),
				'count'   => (int) get_user_meta( $user->ID, defined( 'Two_Factor_Core::USER_FAILED_LOGIN_ATTEMPTS_KEY' ) ? \Two_Factor_Core::USER_FAILED_LOGIN_ATTEMPTS_KEY : '_two_factor_failed_login_attempts', true ),
			)
		);

		// The last attempt failed: the challenge is over, a new one needs a fresh sign-in.
		if ( $attempt >= MAX_ATTEMPTS ) {
			return end_for_attempts( $user );
		}
	} else {
		// A GET lets the provider send a code, as Two Factor's own GET does.
		\Two_Factor_Core::process_provider( $provider, $user, false );
	}

	return render_challenge( $user, $record, $provider, $accepted, $error, 'GET' === $request && '' === $error );
}

/**
 * The provider to show: the requested one if the user accepts it, else Two
 * Factor's choice if accepted, else the first accepted.
 *
 * @param \WP_User $user      The user.
 * @param string[] $accepted  Accepted provider keys (never empty).
 * @param string   $requested Key from the request.
 * @return object|null
 */
function pick_provider( $user, array $accepted, $requested ) {
	$key = in_array( $requested, $accepted, true ) ? $requested : '';

	if ( '' === $key ) {
		$primary = \Two_Factor_Core::get_provider_for_user( $user );
		$key     = ( is_object( $primary ) && method_exists( $primary, 'get_key' ) && in_array( $primary->get_key(), $accepted, true ) ) ? $primary->get_key() : $accepted[0];
	}

	$available = (array) \Two_Factor_Core::get_available_providers_for_user( $user );

	return is_object( $available[ $key ] ?? null ) ? $available[ $key ] : null;
}

/**
 * Spend this challenge form token. One INSERT IGNORE into the replay table:
 * exactly one request holding the token is CLAIMED, any other DUPLICATE (a
 * read of the record, then a write, would let every request that read first
 * through: RT-P-03).
 *
 * @param \WP_User $user   The user.
 * @param array    $record The challenge record as this request read it.
 * @return string Store\CLAIMED, Store\DUPLICATE or Store\UNAVAILABLE.
 */
function claim_form_token( $user, array $record ) {
	return Store\claim(
		Store\KIND_2FA_FORM,
		'form|' . (int) $user->ID . '|' . (string) $record['secret'] . '|' . (string) $record['form'],
		(int) $record['expires'] + 60
	);
}

/**
 * Seconds a user must wait before Two Factor will judge another code: 0 when
 * not limited. Rounded up, from Two Factor's own delay (time since the last
 * failure, else the whole delay when a filter decides the limit); at least 1
 * while limited.
 *
 * @param \WP_User $user The user.
 * @return int
 */
function rate_limit_wait( $user ) {
	if ( ! is_callable( array( 'Two_Factor_Core', 'is_user_rate_limited' ) ) || ! \Two_Factor_Core::is_user_rate_limited( $user ) ) {
		return 0;
	}

	$delay = is_callable( array( 'Two_Factor_Core', 'get_user_time_delay' ) ) ? (float) \Two_Factor_Core::get_user_time_delay( $user ) : 0.0;
	$last  = (int) get_user_meta( $user->ID, defined( 'Two_Factor_Core::USER_RATE_LIMIT_KEY' ) ? \Two_Factor_Core::USER_RATE_LIMIT_KEY : '_two_factor_last_login_failure', true );
	$left  = $last > 0 ? ( $last + $delay ) - time() : $delay;

	return max( 1, (int) ceil( $left ) );
}

/**
 * The wait message shown in the challenge's alert region. One fixed text, with
 * no band and no number: Two Factor's per-user delay grows with the user's
 * recent wrong codes, and whoever holds a challenge, or polls it, should not
 * read that count or the end of the wait off the wording (PA-vip-sso-232,
 * PR-182-07).
 *
 * @return string
 */
function rate_limit_message() {
	return __( 'Too many attempts. Wait a few minutes and try again.', 'vip-sso' );
}

/**
 * Take the next of this challenge's MAX_ATTEMPTS code attempts: claim slot 1,
 * then 2 and so on, each one INSERT IGNORE, so the attempt number is the first
 * slot this request wins and parallel requests cannot share one (RT-P-04). The
 * counter belongs to the challenge (its cookie secret's hash), so only a new
 * sign-in assertion gets a fresh one.
 *
 * @param \WP_User $user   The user.
 * @param array    $record The challenge record.
 * @return int The attempt number 1 to MAX_ATTEMPTS, 0 when none is left, -1 when the store cannot say (fail closed).
 */
function take_attempt( $user, array $record ) {
	for ( $n = 1; $n <= MAX_ATTEMPTS; $n++ ) {
		$state = Store\claim(
			Store\KIND_2FA_ATTEMPT,
			'try|' . (int) $user->ID . '|' . (string) $record['secret'] . '|' . $n,
			(int) $record['expires'] + 60
		);

		if ( Store\CLAIMED === $state ) {
			return $n;
		}

		if ( Store\UNAVAILABLE === $state ) {
			return -1;
		}
	}

	return 0;
}

/**
 * End a challenge whose attempts are spent: record and cookie gone, one
 * `two_factor_refused` line with reason `too_many_attempts`, the uniform 400
 * "sign in again" page.
 *
 * @param \WP_User $user The user.
 * @return array status, html.
 */
function end_for_attempts( $user ) {
	end_challenge( $user->ID );
	clear_challenge_cookie();
	audit_refused( 'too_many_attempts', (int) $user->ID );

	return expired_page();
}

/**
 * A passed code: delete the record and cookie, create the real session
 * carrying the SAML data the ACS would have attached, fire Two Factor's own
 * success action (D16) and ours, and redirect to the stored location.
 *
 * `$extra` and `$lifetime` are for the setup session (TwoFactorSetup): extra
 * session keys, and a session lifetime in seconds.
 *
 * @param \WP_User    $user     The user.
 * @param array       $record   The challenge record.
 * @param object|null $provider The provider that passed, null for setup.
 * @param array       $extra    Extra session keys.
 * @param int|null    $lifetime Session lifetime in seconds, null for upstream's.
 * @return array `redirect`.
 */
function complete( $user, array $record, $provider = null, array $extra = array(), $lifetime = null ) {
	$user_id = (int) $user->ID;
	$key     = is_object( $provider ) && method_exists( $provider, 'get_key' ) ? (string) $provider->get_key() : '';
	$saml    = is_array( $record['saml'] ?? null ) ? $record['saml'] : array();
	$now     = time();

	end_challenge( $user_id );
	clear_challenge_cookie();

	if ( defined( 'Two_Factor_Core::USER_RATE_LIMIT_KEY' ) && defined( 'Two_Factor_Core::USER_FAILED_LOGIN_ATTEMPTS_KEY' ) && '' !== $key ) {
		delete_user_meta( $user_id, \Two_Factor_Core::USER_RATE_LIMIT_KEY );
		delete_user_meta( $user_id, \Two_Factor_Core::USER_FAILED_LOGIN_ATTEMPTS_KEY );
	}

	// A setup session knows how it was allowed: an administrator's pass (refuse
	// mode) or the site's `enroll` mode. A factor enabled in a pass session is
	// trusted on this site: the administrator's decision (note_enrollment()).
	$via = ( '' === $key && isset( $extra[ SESSION_SETUP ] ) ) ? ( 'enroll' === unenrolled_mode() ? 'enroll' : 'pass' ) : '';

	$attach = static function ( $session, $for_user = 0 ) use ( $user_id, $record, $saml, $key, $extra, $now, $via ) {
		if ( (int) $for_user !== $user_id ) {
			return $session;
		}

		$session['vip_saml']                = true;
		$session['vip_saml_site']           = (int) $record['site'];
		$session['vip_saml_name_id']        = (string) ( $saml['name_id'] ?? '' );
		$session['vip_saml_name_id_format'] = (string) ( $saml['format'] ?? '' );
		$session['vip_saml_session_index']  = (string) ( $saml['session_index'] ?? '' );

		// The IdP that signed the user in (more than one loaded), so the completed session is judged and logged out as the held one would have been.
		if ( '' !== (string) ( $saml['idp'] ?? '' ) ) {
			$session['vip_saml_idp'] = (string) $saml['idp'];

			if ( is_array( $saml['idp_id'] ?? null ) ) {
				$session['vip_saml_idp_id'] = $saml['idp_id'];
			}
		}

		// Two Factor's own markers, only for a session that passed a provider: the
		// setup session (TwoFactorSetup) must not read as a two-factor session.
		if ( '' !== $key ) {
			$session[ SESSION_COMPLETE ]    = $now;
			$session['two-factor-login']    = $now;
			$session['two-factor-provider'] = $key;
		}

		if ( '' !== $via ) {
			$session[ SESSION_SETUP_VIA ] = $via;
		}

		return array_merge( $session, $extra );
	};

	$expiration = static function ( $seconds ) use ( $lifetime ) {
		return null === $lifetime ? $seconds : (int) $lifetime;
	};

	add_filter( 'attach_session_information', $attach, 10, 2 );

	if ( null !== $lifetime ) {
		add_filter( 'auth_cookie_expiration', $expiration, PHP_INT_MAX );
	}

	// Only a passed code is a two-factor login for the `login` audit line; a setup session is not.
	if ( '' !== $key ) {
		$GLOBALS['vip_sso_2fa_completing'] = $user_id;
	}

	try {
		wp_set_auth_cookie( $user_id, true, is_ssl() );
	} finally {
		unset( $GLOBALS['vip_sso_2fa_completing'] );
		remove_filter( 'attach_session_information', $attach, 10 );
		remove_filter( 'auth_cookie_expiration', $expiration, PHP_INT_MAX );
	}

	if ( is_object( $provider ) ) {
		/** This action is documented in Two Factor (Two_Factor_Core::_login_form_validate_2fa()). */
		do_action( 'two_factor_user_authenticated', $user, $provider ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- Two Factor's own success action, so logging and security plugins see the same event as a password sign-in (D16).

		/**
		 * A user passed the second factor after SSO sign-in.
		 *
		 * @param \WP_User $user         The user.
		 * @param string   $provider_key Provider key.
		 */
		do_action( 'vip_sso_two_factor_passed', $user, $key );

		log_event(
			'two_factor_passed',
			array(
				'user_id'  => $user_id,
				'site_id'  => (int) get_current_blog_id(),
				'provider' => $key,
			)
		);
	}

	$location = function_exists( 'wp_validate_redirect' ) ? wp_validate_redirect( (string) $record['redirect'], admin_url() ) : (string) $record['redirect'];

	return array( 'redirect' => $location );
}

/**
 * The challenge form for a provider.
 *
 * @param \WP_User $user      The user.
 * @param array    $record    The challenge record.
 * @param object   $provider  The provider to show.
 * @param string[] $accepted  Accepted provider keys.
 * @param string   $error     Message of a failed attempt, or ''.
 * @param bool     $show_last Whether to show Two Factor's last-failure warning.
 * @return array status, html.
 */
function render_challenge( $user, array $record, $provider, array $accepted, $error, $show_last ) {
	// A fresh form token and cancel token for every render; only their hashes are stored.
	$form_token   = random_token();
	$cancel_token = random_token();

	$record['form']   = hash( 'sha256', $form_token );
	$record['cancel'] = hash( 'sha256', $cancel_token );
	update_user_meta( $user->ID, CHALLENGE_META, $record );

	$available = (array) \Two_Factor_Core::get_available_providers_for_user( $user );
	$key       = (string) $provider->get_key();
	$action    = site_url( 'wp-login.php?action=' . CHALLENGE_ACTION, 'login_post' );

	ob_start();

	echo '<h2 class="vip-sso-2fa-heading">' . esc_html__( 'Two-factor authentication', 'vip-sso' ) . '</h2>';

	if ( '' !== $error ) {
		echo '<div id="login_error" role="alert"><strong>' . esc_html( $error ) . '</strong></div>';
	} elseif ( $show_last ) {
		\Two_Factor_Core::maybe_show_last_login_failure_notice( $user );
	}

	echo '<form name="vip_sso_2fa_form" id="loginform" action="' . esc_url( $action ) . '" method="post" autocomplete="off">';
	echo '<input type="hidden" name="provider" id="provider" value="' . esc_attr( $key ) . '" />';
	echo '<input type="hidden" name="vip_sso_2fa_token" value="' . esc_attr( $form_token ) . '" />';

	$provider->authentication_page( $user );

	echo '</form>';

	$others = array_diff( $accepted, array( $key ) );

	if ( $others ) {
		echo '<div class="backup-methods-wrap"><p>' . esc_html__( 'Having problems?', 'vip-sso' ) . '</p><ul>';

		foreach ( $others as $other ) {
			if ( ! is_object( $available[ $other ] ?? null ) || ! method_exists( $available[ $other ], 'get_alternative_provider_label' ) ) {
				continue;
			}

			$url = site_url( 'wp-login.php?action=' . CHALLENGE_ACTION . '&provider=' . rawurlencode( $other ), 'login' );

			echo '<li><a href="' . esc_url( $url ) . '">' . esc_html( $available[ $other ]->get_alternative_provider_label() ) . '</a></li>';
		}

		echo '</ul></div>';
	}

	$cancel = site_url( 'wp-login.php?action=' . CHALLENGE_ACTION . '&cancel=' . rawurlencode( $cancel_token ), 'login' );

	echo '<p id="backtoblog"><a href="' . esc_url( $cancel ) . '">' . esc_html__( 'Cancel sign-in', 'vip-sso' ) . '</a></p>';

	return render_page( __( 'Two-factor authentication', 'vip-sso' ), (string) ob_get_clean(), 200 );
}

/**
 * The "sign in again" page for a missing, wrong or expired challenge: 400
 * with one fixed text for every cause.
 *
 * @return array status, html.
 */
function expired_page() {
	$inner = '<p class="message">' . esc_html__( 'This sign-in has expired. Sign in again.', 'vip-sso' ) . '</p>'
		. '<p id="backtoblog"><a href="' . esc_url( wp_login_url() ) . '">' . esc_html__( 'Sign in', 'vip-sso' ) . '</a></p>';

	return render_page( __( 'Sign-in expired', 'vip-sso' ), $inner, 400 );
}

/**
 * The refusal page at the challenge: 403.
 *
 * @param string $reason `unenrolled` or `unavailable`.
 * @return array status, html.
 */
function refusal_page( $reason ) {
	$inner = '<p id="login_error" role="alert">' . esc_html( refusal_message( $reason ) ) . '</p>';

	return render_page( __( 'Sign-in refused', 'vip-sso' ), $inner, 403 );
}

/**
 * One page through core's login header and footer.
 *
 * @param string $title  Page title.
 * @param string $inner  Escaped markup.
 * @param int    $status HTTP status.
 * @return array status, html.
 */
function render_page( $title, $inner, $status ) {
	ob_start();
	login_header( $title, '' );
	echo $inner; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- escaped by the callers.
	login_footer();

	return array(
		'status' => (int) $status,
		'html'   => (string) ob_get_clean(),
	);
}

// --- Per-site factor trust (RT-P-02) -------------------------------------------

/**
 * The provider keys in a stored list: strings only, no empties.
 *
 * @param mixed $value A meta value or list of values.
 * @return string[]
 */
function providers_in( $value ) {
	$keys = array();

	foreach ( (array) $value as $item ) {
		if ( is_array( $item ) ) {
			$keys = array_merge( $keys, providers_in( $item ) );
		} elseif ( is_string( $item ) && '' !== $item ) {
			$keys[] = $item;
		}
	}

	return array_values( array_unique( $keys ) );
}

/**
 * Whether factor trust is tracked at all: a network where each site is its
 * own service provider (per-site mode). A single site and network mode have
 * one setting for everyone, so nothing is recorded and every accepted factor
 * counts.
 *
 * @return bool
 */
function tracks_enrollment() {
	return \WPVIP\SSO\Security\is_per_site_mode();
}

/**
 * Whether this site holds providers to the trust rule: tracked, requiring the
 * factor, in `refuse` mode. A site in `enroll` mode keeps trust on first use.
 *
 * @return bool
 */
function tracking_trust() {
	return tracks_enrollment() && required() && 'refuse' === unenrolled_mode();
}

/**
 * When this site entered `refuse` mode with two-factor required, as a
 * timestamp: 0 when it is not in that state. This is the roll-out grandfather
 * line: a provider enabled before it counts (provider_counts_here()). Turning
 * the requirement on in `enroll` mode does not start it, and neither does
 * leaving `refuse` and coming back: the time is the moment `required()` and
 * `unenrolled_mode() === 'refuse'` last became true together. It is recorded
 * when the effective requirement turns on, whatever the source: the settings
 * screen on save (note_requirement_change(), which also clears it at once), and
 * a constant, VIP_SSO_CONFIG key or environment variable on the next request of
 * any kind (sync_requirement(), PA-vip-sso-221), or before a factor is dated on
 * a sibling (stamp_sibling_requirements()). A non-settings source that reads the
 * requirement off clears it only after 24 hours of continuous off (PA-vip-sso-228). This is a plain read and never
 * writes: a time first recorded during someone's own sign-in would land after
 * a factor they enrolled on a weaker sibling. A missing time (a failed write)
 * reads as 0, so no row-bearing provider counts here until it is recorded.
 *
 * The option keeps its pre-release name (`vip_sso_2fa_required_since`).
 *
 * @return int
 */
function required_since() {
	return max( 0, (int) get_option( REQUIRED_SINCE_OPTION, 0 ) );
}

/**
 * The effective requirement state for the fingerprint: `refuse` when this
 * site is required and in `refuse` mode, `enroll` when it is required and lets
 * people without a factor set one up, else `off`.
 *
 * @return string
 */
function requirement_state() {
	if ( ! required() ) {
		return 'off';
	}

	return 'refuse' === unenrolled_mode() ? 'refuse' : 'enroll';
}

/**
 * Record or move the turn-on time when the effective requirement differs from
 * the one last recorded (per-site mode only). One autoloaded read on an
 * unchanged request and no write. The time is written first and the
 * fingerprint second, so a failed write is retried on the next request; the
 * time is only ever added when no row exists (stamp_required_since()), so a
 * racing request or a stale cache cannot move it.
 *
 * The `enroll` state is its own: a site that requires two-factor but lets
 * people without a factor enroll clears the time (at once on a settings save;
 * from a constant, VIP_SSO_CONFIG key or environment variable only after
 * REQUIREMENT_OFF_GRACE seconds of continuous `enroll`, recorded as
 * `enroll@<time>`, audit line `two_factor_requirement_enroll_pending`) and records
 * `enroll`, and the move back to `refuse` stamps a new time. A factor set up on
 * this site while it reads `enroll` carries this site's enroll mark
 * (enroll_window_sites()), so it counts after the switch back whether or not
 * the time was cleared (PR-182-04, PR-183-01). Only the
 * settings screen (`$force`, a save by an administrator) clears the time at once. A constant, VIP_SSO_CONFIG key or environment variable that
 * reads the requirement as off keeps the time and records when it was first
 * seen off, in the fingerprint (`off@<time>`, audit line
 * `two_factor_requirement_off_pending`); the time is cleared only after
 * REQUIREMENT_OFF_GRACE seconds of continuous off. Reading it as `refuse`
 * again inside that window keeps the original time, so one request on an old
 * container, a rolling deploy or a request-dependent source cannot move the
 * time past a factor enrolled on a weaker sibling (PA-vip-sso-228, PR-181-03).
 * The pending time rides in the autoloaded fingerprint, so an ordinary request
 * still reads one option.
 *
 * @param bool $force Judge and write whatever the fingerprint says (a settings save).
 */
function sync_requirement( $force = false ) {
	if ( ! tracks_enrollment() ) {
		return;
	}

	$state       = requirement_state();
	$fingerprint = (string) get_option( REQUIREMENT_FINGERPRINT_OPTION, '' );

	if ( true !== $force && $fingerprint === $state ) {
		return;
	}

	$off_since = off_since_in( $fingerprint );

	if ( 'refuse' === $state ) {
		if ( ! stamp_required_since() ) {
			return; // Not recorded: retry on the next request; trust stays closed meanwhile.
		}

		$next = 'refuse';
	} elseif ( 'enroll' === $state ) {
		// A site that lets people enroll keeps trust on first use; the factors set up here in that
		// window carry this site's enroll mark, so they count after the switch back without moving the
		// time (PR-182-04, PR-183-01). A settings save clears it at once. A constant, VIP_SSO_CONFIG key
		// or environment variable gets the grace `off` gets: one request that reads `enroll` (an old
		// container, per-request site code) must not move the time (V2-01).
		$enroll_since = enroll_since_in( $fingerprint );

		if ( true !== $force && $enroll_since > 0 && time() - $enroll_since < REQUIREMENT_OFF_GRACE ) {
			return; // Still inside the window: the time stays, no write.
		}

		if ( true !== $force && 0 === $enroll_since && required_since() > 0 ) {
			$next = REQUIREMENT_ENROLL_PENDING . time();

			log_event( 'two_factor_requirement_enroll_pending', array( 'site_id' => (int) get_current_blog_id() ) );
		} else {
			delete_option( REQUIRED_SINCE_OPTION );
			$next = 'enroll';
		}
	} elseif ( true === $force ) {
		// A save of the settings screen: an administrator's decision, cleared at once.
		delete_option( REQUIRED_SINCE_OPTION );
		$next = 'off';
	} elseif ( $off_since > 0 ) {
		if ( time() - $off_since < REQUIREMENT_OFF_GRACE ) {
			return; // Still inside the window: the time stays, no write.
		}

		delete_option( REQUIRED_SINCE_OPTION );
		$next = 'off';
	} elseif ( required_since() > 0 ) {
		$next = REQUIREMENT_OFF_PENDING . time();

		log_event( 'two_factor_requirement_off_pending', array( 'site_id' => (int) get_current_blog_id() ) );
	} else {
		$next = 'off';
	}

	update_option( REQUIREMENT_FINGERPRINT_OPTION, $next, true );
}

/**
 * The time a fingerprint says the requirement was first seen off, 0 when it
 * does not say so.
 *
 * @param string $fingerprint Stored fingerprint.
 * @return int
 */
function off_since_in( $fingerprint ) {
	if ( 0 !== strpos( $fingerprint, REQUIREMENT_OFF_PENDING ) ) {
		return 0;
	}

	return max( 0, (int) substr( $fingerprint, strlen( REQUIREMENT_OFF_PENDING ) ) );
}

/**
 * The time a fingerprint says the mode was first read as `enroll`, 0 when it
 * does not say so.
 *
 * @param string $fingerprint Stored fingerprint.
 * @return int
 */
function enroll_since_in( $fingerprint ) {
	if ( 0 !== strpos( $fingerprint, REQUIREMENT_ENROLL_PENDING ) ) {
		return 0;
	}

	return max( 0, (int) substr( $fingerprint, strlen( REQUIREMENT_ENROLL_PENDING ) ) );
}

/**
 * Make sure this site has a turn-on time, never moving one that exists. The
 * row is read fresh first: add_option() trusts the `notoptions` cache and, on
 * a stale entry, goes on to INSERT ... ON DUPLICATE KEY UPDATE over the stored
 * value (PA-vip-sso-228, PR-181-04). So the cache entries for the name are
 * dropped, the row is read, and add_option() runs only when the read finds no
 * valid time. Runs on a change only, never on an ordinary request.
 *
 * @return bool True when a valid time is stored.
 */
function stamp_required_since() {
	$notoptions = wp_cache_get( 'notoptions', 'options' );

	if ( is_array( $notoptions ) && isset( $notoptions[ REQUIRED_SINCE_OPTION ] ) ) {
		unset( $notoptions[ REQUIRED_SINCE_OPTION ] );
		wp_cache_set( 'notoptions', $notoptions, 'options' );
	}

	wp_cache_delete( REQUIRED_SINCE_OPTION, 'options' );

	if ( (int) get_option( REQUIRED_SINCE_OPTION, 0 ) < 1 ) {
		add_option( REQUIRED_SINCE_OPTION, time(), '', 'no' );
	}

	return (int) get_option( REQUIRED_SINCE_OPTION, 0 ) > 0;
}

/**
 * Stamp a pending requirement change on the other sites before a new factor is
 * dated, so a change made by a constant or environment variable that no request
 * has reached yet is recorded before the factor's `since`, not after it
 * (PA-vip-sso-228, PR-181-02). Called from note_enrollment() when a provider is
 * added and from note_secret_write() when a secret is replaced.
 *
 * A sibling is only ever stamped: when it reads `refuse` through this request's
 * code and its fingerprint does not say so, its turn-on time is recorded. It is
 * never written `off` or `enroll` and its time is never cleared from here,
 * because a switched blog changes options, not loaded code or constants: a
 * requirement that comes from the site's own code reads as off here, and its own
 * requests judge that (PR-182-03). The sites are the user's memberships first,
 * then the other sites of the network (a site the user has not signed in to yet,
 * or a Super Admin who is not a member, is a site a factor counts on), at most
 * SIBLING_SYNC_MAX_SITES in all (PR-182-02). A site whose fingerprint already
 * matches costs one autoloaded read.
 *
 * @param int $user_id User ID.
 */
function stamp_sibling_requirements( $user_id ) {
	$here  = (int) get_current_blog_id();
	$sites = array_map( 'intval', array_keys( (array) get_blogs_of_user( (int) $user_id ) ) );

	if ( count( $sites ) < SIBLING_SYNC_MAX_SITES && function_exists( 'get_sites' ) ) {
		$others = get_sites(
			array(
				'fields'  => 'ids',
				'number'  => SIBLING_SYNC_MAX_SITES,
				'orderby' => 'id',
				'order'   => 'ASC',
			)
		);
		$sites  = array_merge( $sites, array_map( 'intval', (array) $others ) );
	}

	$sites = array_slice( array_values( array_unique( $sites ) ), 0, SIBLING_SYNC_MAX_SITES );

	foreach ( $sites as $site ) {
		if ( $site === $here || $site < 1 ) {
			continue;
		}

		switch_to_blog( $site );

		try {
			if ( 'refuse' === requirement_state() ) {
				sync_requirement();
			}
		} finally {
			restore_current_blog();
		}
	}
}

/**
 * Action callback for `add_option_{vip_simple_saml_settings}`: a first save of
 * the site's settings. The old value is none.
 *
 * @param string $option Option name.
 * @param mixed  $value  New value.
 */
function note_settings_added( $option = '', $value = null ) { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter.FoundAfterLastUsed -- hook callback: WordPress passes both.
	note_requirement_change();
}

/**
 * Action callback for `update_option_{vip_simple_saml_settings}`.
 *
 * @param mixed $old Stored value before the save.
 * @param mixed $updated Value saved.
 */
function note_settings_updated( $old = null, $updated = null ) { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter.FoundAfterLastUsed -- hook callback: WordPress passes both.
	note_requirement_change();
}

/**
 * Record the time a site enters `refuse` mode with two-factor required, and
 * forget it when either stops being true (per-site mode only). Judged on the
 * settings as they now stand, constants and environment included: a constant
 * that still holds the site in `refuse` keeps its time. Enroll-mode
 * enrollments made before a switch to `refuse` are older than the new time,
 * so they count; enrollments made on a weaker sibling after it do not.
 */
function note_requirement_change() {
	sync_requirement( true );
}

/**
 * The trust rows of one user, valid ones only, as array( provider, sites,
 * since, enrolled, raw ) (`raw` is the stored value, for a value-scoped delete
 * or swap; `enrolled` the sites where it was set up in an `enroll` window,
 * enroll_window_sites()).
 *
 * @param int $user_id User ID.
 * @return array[]
 */
function trust_entries( $user_id ) {
	$entries = array();

	if ( (int) $user_id < 1 ) {
		return $entries;
	}

	foreach ( (array) get_user_meta( (int) $user_id, TRUST_META, false ) as $raw ) {
		if ( ! is_array( $raw ) || ! isset( $raw['provider'], $raw['since'] ) || ! is_string( $raw['provider'] ) || '' === $raw['provider'] ) {
			continue;
		}

		$entries[] = array(
			'provider' => $raw['provider'],
			'sites'    => array_values( array_unique( array_map( 'intval', (array) ( $raw['sites'] ?? array() ) ) ) ),
			'since'    => (int) $raw['since'],
			'enrolled' => array_values( array_unique( array_map( 'intval', (array) ( $raw['enrolled'] ?? array() ) ) ) ),
			'raw'      => $raw,
		);
	}

	return $entries;
}

/**
 * One trust entry per provider. Two rows for one provider can only come from
 * two enables landing together; the later one wins (the later enable time is
 * the stricter).
 *
 * @param int $user_id User ID.
 * @return array[] Provider key => entry.
 */
function trust_by_provider( $user_id ) {
	$by = array();

	foreach ( trust_entries( $user_id ) as $entry ) {
		$key = $entry['provider'];

		if ( ! isset( $by[ $key ] ) || $entry['since'] >= $by[ $key ]['since'] ) {
			$by[ $key ] = $entry;
		}
	}

	return $by;
}

/**
 * Whether this site counts a provider, given the user's trust entries and
 * the time this site entered `refuse` mode: the provider has no entry (it was
 * enabled before trust was tracked), this site is in its list, it was set up
 * on this site while this site read `enroll` (PR-183-01), or it was enabled
 * before that time.
 *
 * @param string  $key   Provider key.
 * @param array[] $trust trust_by_provider().
 * @param int     $since required_since().
 * @return bool
 */
function provider_counts_here( $key, array $trust, $since ) {
	if ( ! isset( $trust[ $key ] ) ) {
		return true;
	}

	$site = (int) get_current_blog_id();

	if ( in_array( $site, $trust[ $key ]['sites'], true ) || in_array( $site, $trust[ $key ]['enrolled'] ?? array(), true ) ) {
		return true;
	}

	return (int) $since > 0 && $trust[ $key ]['since'] < (int) $since;
}

/**
 * Drop a provider's trust row.
 *
 * @param int    $user_id User ID.
 * @param string $key     Provider key.
 */
function trust_forget( $user_id, $key ) {
	foreach ( trust_entries( $user_id ) as $entry ) {
		if ( $key === $entry['provider'] ) {
			delete_user_meta( (int) $user_id, TRUST_META, $entry['raw'] );
		}
	}
}

/**
 * Start a provider's trust row afresh: these sites, enabled now, and the sites
 * where it was set up in an `enroll` window (enroll_window_sites(); the key is
 * written only when there is one).
 *
 * @param int    $user_id  User ID.
 * @param string $key      Provider key.
 * @param int[]  $sites    Sites that trust it.
 * @param int[]  $enrolled Sites it was set up on while they read `enroll`.
 */
function trust_reset( $user_id, $key, array $sites, array $enrolled = array() ) {
	trust_forget( $user_id, $key );

	$row = array(
		'provider' => (string) $key,
		'sites'    => array_values( array_unique( array_map( 'intval', $sites ) ) ),
		'since'    => time(),
	);

	if ( $enrolled ) {
		$row['enrolled'] = array_values( array_unique( array_map( 'intval', $enrolled ) ) );
	}

	add_user_meta( (int) $user_id, TRUST_META, $row );
}

/**
 * Add a site to a provider's trust list. A compare-and-swap on the stored row
 * (a concurrent change makes the swap fail and the read repeat), so a reset
 * landing at the same time is never overwritten by a stale list. Called only
 * by the confirm step (TwoFactorSetup\run_confirm()), which has judged a code.
 *
 * @param int    $user_id User ID.
 * @param string $key     Provider key.
 * @param int    $site    Site ID.
 * @return bool True when the site is in the list afterward.
 */
function trust_add_site( $user_id, $key, $site ) {
	for ( $try = 0; $try < 3; $try++ ) {
		$by = trust_by_provider( $user_id );

		if ( ! isset( $by[ $key ] ) ) {
			return false;
		}

		$entry = $by[ $key ];

		if ( in_array( (int) $site, $entry['sites'], true ) ) {
			return true;
		}

		$new          = $entry['raw'];
		$new['sites'] = array_values( array_unique( array_merge( $entry['sites'], array( (int) $site ) ) ) );

		if ( update_user_meta( (int) $user_id, TRUST_META, $new, $entry['raw'] ) ) {
			return true;
		}
	}

	return false;
}

/**
 * Filter callback for `update_user_metadata` and `add_user_metadata`: when the
 * enabled-providers list changes on a network in per-site mode, reset the
 * trust of each provider that was added (enabled or re-enabled) and forget
 * each that was removed. Always returns `$check` unchanged: this never blocks
 * or alters the write. Nothing is recorded on a single site or in network mode.
 *
 * The sites a new provider is trusted on are judged before this request changes
 * anything (enrollment_trusted_sites()), so removing a provider and adding it
 * back never launders its trust: a re-add is judged on what the session proves,
 * not on what the removal just deleted.
 *
 * @param mixed  $check     Filter value; returned as is.
 * @param int    $object_id User ID.
 * @param string $meta_key  Meta key.
 * @param mixed  $value     The new value.
 * @return mixed
 */
function note_enrollment( $check, $object_id = 0, $meta_key = '', $value = null ) {
	if ( ENABLED_PROVIDERS_META !== $meta_key || (int) $object_id < 1 || ! tracks_enrollment() ) {
		return $check;
	}

	$user_id = (int) $object_id;
	$new     = providers_in( $value );
	$old     = providers_in( get_user_meta( $user_id, ENABLED_PROVIDERS_META, true ) );
	$added   = array_diff( $new, $old );
	$removed = array_diff( $old, $new );
	$sites   = $added ? enrollment_trusted_sites() : array();
	$marked  = $added ? enroll_window_sites() : array();

	if ( $added ) {
		stamp_sibling_requirements( $user_id ); // Stamp a pending change on each sibling before this factor is dated.
	}

	// Before the removal is recorded: the live list still holds what is being removed.
	if ( $removed && ! $added ) {
		record_counted_removal( $user_id, $removed );
	}

	foreach ( $removed as $gone ) {
		trust_forget( $user_id, $gone );
	}

	foreach ( $added as $key ) {
		trust_reset( $user_id, $key, $sites, $marked );
	}

	if ( $added && ! $sites && tracking_trust() ) {
		note_untrusted_enrollment( $user_id, $added );
	}

	return $check;
}

/**
 * Filter callback for `update_user_metadata` and `add_user_metadata`: a
 * provider's secret that is replaced while the provider is enabled is a new
 * enrollment of it. Two Factor's REST setup routes (TOTP key, backup codes) and
 * its key registration write the secret without touching the enabled list, so
 * the trust row would keep vouching for a secret set on a weaker site
 * (PA-vip-sso-227). A change is judged like an add: trust_reset() with the
 * sites this request's session proves (enrollment_trusted_sites()).
 *
 * Not a change, so nothing happens: an identical value; a backup-code list
 * that only lost a code (a code was used); a security key whose handle and
 * public key are already registered (counter and name updates); a provider
 * that is not enabled yet (first enrollment: the enable that follows resets
 * and is audited as an enrollment). Always returns `$check` unchanged. On a
 * single site and in network mode the change is audited and nothing else.
 *
 * @param mixed  $check     Filter value; returned as is.
 * @param int    $object_id User ID.
 * @param string $meta_key  Meta key.
 * @param mixed  $value     The new value.
 * @return mixed
 */
function note_secret_write( $check, $object_id = 0, $meta_key = '', $value = null ) {
	$provider = secret_metas()[ $meta_key ] ?? '';
	$user_id  = (int) $object_id;

	if ( '' === $provider || $user_id < 1 || ! secret_provider_enabled( $user_id, $provider ) || ! secret_write_is_new( $provider, $user_id, $meta_key, $value ) ) {
		return $check;
	}

	log_secret_change( $user_id, $provider, 'replaced' );

	if ( ! tracks_enrollment() ) {
		return $check;
	}

	$sites  = enrollment_trusted_sites();
	$marked = enroll_window_sites();

	stamp_sibling_requirements( $user_id ); // As an add: stamp a pending change on each sibling before this secret is dated.
	trust_reset( $user_id, $provider, $sites, $marked );

	if ( ! $sites && tracking_trust() ) {
		note_untrusted_enrollment( $user_id, array( $provider ) );
	}

	return $check;
}

/**
 * Filter callback for `delete_user_metadata`: deleting a provider's secret
 * while it is enabled removes the provider for trust purposes (its row is
 * reset to trust no site; a secret written afterward is a new enrollment). A
 * delete that removes no row changes nothing. A security key
 * deleted while others stay registered changes nothing. Never blocks the
 * delete. Two Factor's key removal goes through delete_metadata_by_mid(),
 * which fires `delete_user_metadata_by_mid` (not hooked here); removing a
 * factor cannot add trust.
 *
 * @param mixed  $check      Filter value; returned as is.
 * @param int    $object_id  User ID.
 * @param string $meta_key   Meta key.
 * @param mixed  $meta_value Value to delete, or empty for every row.
 * @return mixed
 */
function note_secret_delete( $check, $object_id = 0, $meta_key = '', $meta_value = '' ) {
	$provider = secret_metas()[ $meta_key ] ?? '';
	$user_id  = (int) $object_id;

	if ( '' === $provider || $user_id < 1 || ! secret_provider_enabled( $user_id, $provider ) || ! secret_delete_removes_a_row( $user_id, $meta_key, $meta_value ) ) {
		return $check;
	}

	if ( 'Two_Factor_FIDO_U2F' === $provider && '' !== $meta_value && null !== $meta_value && false !== $meta_value ) {
		$left = array_filter(
			(array) get_user_meta( $user_id, $meta_key, false ),
			static function ( $row ) use ( $meta_value ) {
				return maybe_serialize( $row ) !== maybe_serialize( wp_unslash( $meta_value ) );
			}
		);

		if ( $left ) {
			return $check;
		}
	}

	log_secret_change( $user_id, $provider, 'removed' );

	if ( tracks_enrollment() ) {
		// An empty row, dated now, not no row: "no row" means "enabled before trust was tracked" and
		// counts everywhere, so a delete that then removes nothing must not leave it (PR-182-05).
		trust_reset( $user_id, $provider, array() );
	}

	return $check;
}

/**
 * Whether a delete of this meta would remove at least one row: the user has the
 * meta and, for a value-scoped delete, a row equal to the value.
 *
 * @param int    $user_id    User ID.
 * @param string $meta_key   Meta key.
 * @param mixed  $meta_value Value to delete, or empty for every row.
 * @return bool
 */
function secret_delete_removes_a_row( $user_id, $meta_key, $meta_value ) {
	$rows = (array) get_user_meta( (int) $user_id, $meta_key, false );

	if ( ! $rows ) {
		return false;
	}

	if ( '' === $meta_value || null === $meta_value || false === $meta_value ) {
		return true;
	}

	foreach ( $rows as $row ) {
		if ( maybe_serialize( $row ) === maybe_serialize( wp_unslash( $meta_value ) ) ) {
			return true;
		}
	}

	return false;
}

/**
 * Whether the provider is in the user's enabled list right now.
 *
 * @param int    $user_id  User ID.
 * @param string $provider Provider key.
 * @return bool
 */
function secret_provider_enabled( $user_id, $provider ) {
	return in_array( $provider, providers_in( get_user_meta( (int) $user_id, ENABLED_PROVIDERS_META, true ) ), true );
}

/**
 * Whether a write of a provider's secret meta brings a secret the user did not
 * have: a TOTP key that differs, backup codes holding a hash not stored yet
 * (regeneration; a list that only shrank is a used code), a security key
 * whose handle and public key are not registered yet.
 *
 * @param string $provider Provider key.
 * @param int    $user_id  User ID.
 * @param string $meta_key Meta key.
 * @param mixed  $value    The value being written.
 * @return bool
 */
function secret_write_is_new( $provider, $user_id, $meta_key, $value ) {
	$rows = (array) get_user_meta( (int) $user_id, $meta_key, false );

	if ( 'Two_Factor_Backup_Codes' === $provider ) {
		$old = array_map( 'strval', array_filter( (array) ( $rows[0] ?? array() ), 'is_scalar' ) );
		$new = array_map( 'strval', array_filter( (array) $value, 'is_scalar' ) );

		return (bool) array_diff( $new, $old );
	}

	if ( 'Two_Factor_FIDO_U2F' === $provider ) {
		$value = (array) $value;

		foreach ( $rows as $row ) {
			$row = (array) $row;

			if ( ( $row['keyHandle'] ?? null ) === ( $value['keyHandle'] ?? false ) && ( $row['publicKey'] ?? null ) === ( $value['publicKey'] ?? false ) ) {
				return false;
			}
		}

		return true;
	}

	$old = (string) ( $rows[0] ?? '' );
	$new = (string) $value;

	return '' !== $new && $old !== $new;
}

/**
 * One audit line for a provider's secret that changed. Never the secret.
 *
 * @param int    $user_id  User ID.
 * @param string $provider Provider key.
 * @param string $change   `replaced` or `removed`.
 */
function log_secret_change( $user_id, $provider, $change ) {
	log_event(
		'two_factor_secret_changed',
		array(
			'user_id'  => (int) $user_id,
			'site_id'  => (int) get_current_blog_id(),
			'provider' => (string) $provider,
			'change'   => (string) $change,
		)
	);
}

/**
 * Record, on the session behind this request, the factor it passed with when
 * that factor is being removed and this site counted it. Two Factor's reset
 * removes the provider and enables it again in a second write; by then the
 * live list no longer holds it, so the second write is judged on this record
 * (enrollment_trusted_sites()). Written only for the user's own session, only
 * for a Two Factor-only login (a session of this plugin's challenge carries its
 * own record), only for a provider this site counted at this moment, and for
 * this site: nothing a session could not already do before the removal.
 *
 * @param int      $user_id User ID.
 * @param string[] $removed Provider keys being removed.
 */
function record_counted_removal( $user_id, array $removed ) {
	$tokens = $GLOBALS['vip_sso_cookie_tokens'][ $user_id ] ?? array();
	$own    = (int) get_current_user_id();
	$actor  = $own === (int) $user_id ? get_userdata( $user_id ) : false;

	if ( ! $actor || ! $tokens || ! class_exists( 'WP_Session_Tokens' ) ) {
		return;
	}

	$counted = array_intersect( $removed, challenge_providers( $actor ) );

	if ( ! $counted ) {
		return;
	}

	$site    = (int) get_current_blog_id();
	$manager = \WP_Session_Tokens::get_instance( $user_id );

	foreach ( array_keys( $tokens ) as $token ) {
		$session = '' === (string) $token ? null : $manager->get( (string) $token );

		if ( ! is_array( $session ) || ! empty( $session[ SESSION_COMPLETE ] ) || empty( $session['two-factor-login'] ) || ( isset( $session['vip_saml_site'] ) && (int) $session['vip_saml_site'] !== $site ) ) {
			continue;
		}

		$provider = (string) ( $session['two-factor-provider'] ?? '' );

		if ( '' === $provider || ! in_array( $provider, $counted, true ) ) {
			continue;
		}

		$session[ SESSION_COUNTED ] = array(
			'site'     => $site,
			'provider' => $provider,
			'until'    => time() + COUNTED_RECORD_TTL,
		);

		$manager->update( (string) $token, $session );
	}
}

/**
 * Whether a session's SESSION_COUNTED record covers the factor it passed with,
 * on this site, still within its time.
 *
 * @param array $session The session.
 * @return bool
 */
function counted_record_stands( array $session ) {
	$record = $session[ SESSION_COUNTED ] ?? null;

	return is_array( $record )
		&& (int) ( $record['site'] ?? 0 ) === (int) get_current_blog_id()
		&& (int) ( $record['until'] ?? 0 ) >= time()
		&& '' !== (string) ( $record['provider'] ?? '' )
		&& (string) ( $session['two-factor-provider'] ?? '' ) === (string) $record['provider'];
}

/**
 * A provider was enabled on a site that holds providers to the trust rule and
 * no session record proves this site counts it: say so, once, so the user is
 * not left with a silent untrusted factor. An audit line, and a notice on the
 * user's next admin screen.
 *
 * @param int      $user_id User ID.
 * @param string[] $added   Provider keys enabled.
 */
function note_untrusted_enrollment( $user_id, array $added ) {
	$site = (int) get_current_blog_id();

	log_event(
		'two_factor_enrollment_untrusted',
		array(
			'user_id'   => (int) $user_id,
			'site_id'   => $site,
			'providers' => array_values( $added ),
		)
	);

	set_transient( 'vip_sso_2fa_untrusted_' . (int) $user_id, 1, DAY_IN_SECONDS );
}

/**
 * Action callback for `admin_notices`: the one-time explanation left by
 * note_untrusted_enrollment().
 */
function untrusted_enrollment_notice() {
	$user_id = (int) get_current_user_id();

	if ( ! $user_id || ! get_transient( 'vip_sso_2fa_untrusted_' . $user_id ) ) {
		return;
	}

	delete_transient( 'vip_sso_2fa_untrusted_' . $user_id );

	printf(
		'<div class="notice notice-warning"><p>%s</p></div>',
		esc_html__( 'The authenticator you just set up is not counted by this site yet, because this session cannot show it was set up where this site trusts it. Ask an administrator to allow setup for you, sign in again, and confirm it on your profile.', 'vip-sso' )
	);
}

/**
 * The sites that trust a provider enabled in this request: this site when
 * every session whose cookie authenticated the request either passed a code
 * on this site with a provider this site counts, or is a setup session an
 * administrator's pass allowed on this site (the pass is the administrator's
 * decision); none otherwise (no session at all, WP-CLI, an application
 * password, a session without a code, one that cannot be read, a setup
 * session `enroll` mode allowed).
 *
 * A session passed a code on this site when it carries `vip_saml_2fa` for this
 * site with the provider recorded at completion (judged from the session, never
 * the live enabled list: R4-01). A session that only has Two Factor's own login
 * is judged on the enabled list: the provider it passed with must be one this
 * site counts, so a code from an untrusted provider proves nothing (R3-01).
 *
 * @return int[] Site IDs.
 */
function enrollment_trusted_sites() {
	$site    = (int) get_current_blog_id();
	$user_id = (int) get_current_user_id();
	$tokens  = $user_id ? ( $GLOBALS['vip_sso_cookie_tokens'][ $user_id ] ?? array() ) : array();

	if ( ! $tokens || ! class_exists( 'WP_Session_Tokens' ) ) {
		return array();
	}

	$manager = \WP_Session_Tokens::get_instance( $user_id );
	$counted = null;

	foreach ( array_keys( $tokens ) as $token ) {
		$session = '' === (string) $token ? null : $manager->get( (string) $token );

		if ( ! is_array( $session ) || ( isset( $session['vip_saml_site'] ) && (int) $session['vip_saml_site'] !== $site ) ) {
			return array();
		}

		// A code passed through this plugin's challenge on this site: the session
		// recorded the provider when it completed, and the challenge only takes a
		// provider this site counted. That record stands while the provider's
		// meta is rewritten (a reset turns it off first, then on again), so the
		// live enabled list is not asked (verify 0.17.0 r4, R4-01).
		if ( ! empty( $session[ SESSION_COMPLETE ] ) ) {
			$passed = (string) ( $session['two-factor-provider'] ?? '' );

			if ( isset( $session['vip_saml_site'] ) && '' !== $passed && ! in_array( $passed, EXCLUDED_PROVIDERS, true ) ) {
				continue;
			}

			return array();
		}

		// An administrator's pass for this site grants it: a factor added in that
		// session is trusted here whatever factor the session revalidated with
		// (R4-06). The site must be recorded on the session (fails closed
		// without it); the pass never reaches a sibling.
		if ( ! empty( $session[ SESSION_SETUP ] ) && (int) $session[ SESSION_SETUP ] >= time() && 'pass' === ( $session[ SESSION_SETUP_VIA ] ?? '' ) && isset( $session['vip_saml_site'] ) ) {
			continue;
		}

		// Two Factor's own login (no record of what this site counted): judged on
		// the enabled list, or on the record a reset left on the session
		// (record_counted_removal()), so a code from an untrusted provider
		// proves nothing.
		if ( \WPVIP\SSO\TwoFactorSetup\session_passed_a_counted_factor( $session ) ) {
			if ( null === $counted ) {
				$actor   = get_userdata( $user_id );
				$counted = $actor ? challenge_providers( $actor ) : array();
			}

			if ( in_array( (string) ( $session['two-factor-provider'] ?? '' ), $counted, true ) || counted_record_stands( $session ) ) {
				continue;
			}

			return array();
		}

		return array();
	}

	return array( $site );
}

/**
 * The sites where a provider enabled in this request was set up during an
 * `enroll` window: this site when the running request reads the site as
 * `enroll` (requirement on, `enroll` mode) and every session whose cookie
 * authenticated the request is a live setup session that `enroll` mode
 * granted on this site; none otherwise.
 *
 * The mark is not trust in the `sites` sense (no code was passed): it records
 * that this site let the person enroll on first use, so the factor still
 * counts here after the site goes back to `refuse`, however short the window
 * and whatever source set the mode (PR-182-04, PR-183-01). The turn-on time is
 * kept through the 24-hour grace (V2-01), so a factor a sibling site added has
 * no mark and stays refused here. A factor set up on a sibling, from WP-CLI,
 * in an application password session or after the site reads `refuse` again
 * gets no mark.
 *
 * @return int[] Site IDs.
 */
function enroll_window_sites() {
	$site    = (int) get_current_blog_id();
	$user_id = (int) get_current_user_id();
	$tokens  = $user_id ? ( $GLOBALS['vip_sso_cookie_tokens'][ $user_id ] ?? array() ) : array();

	if ( ! $tokens || ! class_exists( 'WP_Session_Tokens' ) || 'enroll' !== requirement_state() ) {
		return array();
	}

	$manager = \WP_Session_Tokens::get_instance( $user_id );

	foreach ( array_keys( $tokens ) as $token ) {
		$session = '' === (string) $token ? null : $manager->get( (string) $token );

		if ( ! is_array( $session ) || ! isset( $session['vip_saml_site'] ) || (int) $session['vip_saml_site'] !== $site ) {
			return array();
		}

		if ( empty( $session[ SESSION_SETUP ] ) || (int) $session[ SESSION_SETUP ] < time() || 'enroll' !== ( $session[ SESSION_SETUP_VIA ] ?? '' ) ) {
			return array();
		}
	}

	return array( $site );
}

// --- The session gate (second layer) -------------------------------------------

/**
 * Whether the session behind the cookie that authenticated this request must
 * be refused because it never passed the second factor on a site that
 * requires it (3.4). True for a session still pending, and for a SAML session
 * with no `vip_saml_2fa`, no live `vip_saml_2fa_setup` and no standing
 * exemption (D8: sessions from before the option was turned on end here).
 *
 * Reads the tokens Security\record_authenticating_cookie() collected and the
 * session array core's cookie validation already loaded: no new query. An
 * exempt session (the user was out of scope at sign-in) is accepted only
 * while the user still is.
 *
 * @param int $user_id The user the request was authenticated as.
 * @return bool True to refuse.
 */
function should_refuse_session( $user_id ) {
	$user_id = (int) $user_id;

	if ( ! $user_id || ! class_exists( 'WP_Session_Tokens' ) || ! empty( $GLOBALS['vip_simple_saml_authenticating'] ) ) {
		return false;
	}

	$tokens = $GLOBALS['vip_sso_cookie_tokens'][ $user_id ] ?? array();

	if ( ! $tokens || ! required() ) {
		return false;
	}

	$manager = \WP_Session_Tokens::get_instance( $user_id );

	foreach ( array_keys( $tokens ) as $token ) {
		$session = $manager->get( (string) $token );

		if ( ! is_array( $session ) ) {
			continue;
		}

		$reason = session_refusal( $session, $user_id );

		if ( null !== $reason ) {
			note_refused_session( $user_id, (string) $token, $reason );

			return true;
		}
	}

	return false;
}

/**
 * Why one session is refused, or null when it is accepted.
 *
 * @param array $session  The session array.
 * @param int   $user_id  The user.
 * @return string|null `pending`, `unchallenged`, `setup_site`, `setup_expired` or `exempt_in_scope`.
 */
function session_refusal( array $session, $user_id ) {
	if ( ! empty( $session[ SESSION_PENDING ] ) ) {
		return 'pending';
	}

	if ( empty( $session['vip_saml'] ) || ! empty( $session[ SESSION_COMPLETE ] ) ) {
		return null;
	}

	if ( ! empty( $session[ SESSION_SETUP ] ) ) {
		// Valid only on the site that granted it (RT-P-07): the auth cookie is shared by
		// sibling sites on a subdirectory network. A session with no site fails closed.
		if ( (int) ( $session['vip_saml_site'] ?? 0 ) !== (int) get_current_blog_id() ) {
			return 'setup_site';
		}

		return ( (int) $session[ SESSION_SETUP ] >= time() ) ? null : 'setup_expired';
	}

	if ( ! empty( $session[ SESSION_EXEMPT ] ) ) {
		$user = get_userdata( $user_id );

		return ( $user && ! user_in_scope( $user ) ) ? null : 'exempt_in_scope';
	}

	return 'unchallenged';
}

/**
 * One `two_factor_session_refused` line per session per site per hour, as
 * Security\note_refused_session() does for the per-site gate. The token is
 * only hashed into the cache key.
 *
 * @param int    $user_id User ID.
 * @param string $token   Session token.
 * @param string $reason  Why.
 */
function note_refused_session( $user_id, $token, $reason ) {
	$site = (int) get_current_blog_id();
	$key  = hash( 'sha256', '2fa|' . $site . '|' . $token );

	if ( isset( $GLOBALS['vip_sso_refused_sessions'][ $key ] ) ) {
		return;
	}

	$GLOBALS['vip_sso_refused_sessions'][ $key ] = true;

	if ( function_exists( 'wp_cache_add' ) && ! wp_cache_add( $key, 1, 'vip_sso_session_refused', 3600 ) ) {
		return;
	}

	log_event(
		'two_factor_session_refused',
		array(
			'reason'  => (string) $reason,
			'user_id' => (int) $user_id,
			'site_id' => $site,
		)
	);
}

/**
 * Whether the current request runs under a setup session (a session that may
 * only enroll a factor). Built in TwoFactorSetup; the predicate lives here
 * because every capability and profile guard asks it.
 *
 * @return bool
 */
function is_setup_session() {
	return \WPVIP\SSO\Security\request_is_setup_session();
}
