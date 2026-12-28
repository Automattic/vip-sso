<?php
/**
 * Which WordPress account an identity provider assertion may sign in to.
 *
 * Upstream matches an existing account with get_user_by( 'email', $email ).
 * The database compares user_email under a case-, accent-, and trailing-space
 * insensitive collation (utf8mb4_unicode_520_ci or general_ci), so
 * `WHERE user_email = %s` also matches `Admin@Corp.com`, and an address that
 * differs from the account's only by an accent. An identity provider
 * principal who can influence the email they are asserted with could land on
 * another person's row. The assertion is genuinely signed; nothing is forged.
 *
 * Two layers, both `wpsimplesaml_match_user` callbacks that run before role
 * re-application (20), so a refused sign-in changes no roles:
 *
 * 1. Email (priority 7, refuse_email_lookalike()). The sign-in is refused
 *    unless the asserted address equals the matched account's address after
 *    lowercasing and trimming, ASCII only. It stores no state. A case-only
 *    variant of the address still passes, by design. normalize_email() is the
 *    comparison rule, a pure function with no WordPress dependency.
 *
 *    A site callback at priority 10 can return a different account, so
 *    recheck_swapped_account() (18) re-runs the VIP Support guard (not this
 *    email check) for every account except the one the guard at 6 tested and
 *    cleared, whatever priority or order the matcher that returned it used.
 *
 * 2. NameID binding (priorities 8 and 19, enforce_binding()). The email does
 *    not identify the principal; the NameID does. An account is bound to the
 *    SHA-256 of the format and value of the first NameID accepted for it (the
 *    existing `_vip_saml_name_id_hash` meta, so every sign-in recorded by an
 *    earlier version is already a binding). A later sign-in with a different
 *    NameID is refused. In strict mode (the default) an administrator-level
 *    account that no operator has bound is refused too (administrator-level
 *    now, or made so by this sign-in's role mapping: privileged_after_sign_in(),
 *    red team 0.15.0 V-01), because "first
 *    accepted" is the attack when an administrator exists locally and SSO is
 *    switched on: an operator binds it (`wp vip-sso bind`) or approves its
 *    next sign-in. Accounts SSO creates are bound at creation
 *    (bind_created_account(), `wpsimplesaml_user_created` at 11, after role
 *    mapping). VIP_SAML_IDENTITY_BINDING selects strict, first-login or off.
 *
 *    The binding also records the entityId of the IdP configuration that
 *    verified the sign-in (`_vip_saml_name_id_idp`). With per-site SSO configs
 *    on a multisite (VIP_SAML_NETWORK_MODE=false) each site trusts its own
 *    IdP, and with the default email NameID two IdPs assert the same value,
 *    so the NameID alone does not say which IdP's principal it is: a sign-in
 *    verified by another IdP is refused `identity_mismatch` (`mismatch`
 *    `idp`), and a logout message from it ends none of the account's
 *    sessions. With one IdP (network mode, single site) the IdP is recorded
 *    and kept current but never compared.
 *
 *    It also records the SHA-256 fingerprints of the IdP signing certificates
 *    the site configures for that entityId (`_vip_saml_name_id_cert`, one row
 *    each, at most CERT_SET_MAX, oldest dropped), refreshed at every
 *    sign-in, so a site configuration that copies an entityId with a
 *    certificate of its own is not the same IdP. A sign-in verified by a
 *    certificate outside the set is refused `idp_cert_mismatch`, unless it is
 *    a rotation certificate the operator named: VIP_SAML_IDP_CERT_NEW, and on
 *    a single site or in network mode every signing certificate after the
 *    first in operator-supplied metadata; never one in
 *    per-site mode (red team 0.15.0 V-02), see operator_named_certs(). A set that changes is
 *    audited `identity_binding_rotated`; a rollback to a certificate the
 *    site configured at an earlier sign-in stays accepted. A 0.9.0 binding's
 *    single fingerprint is a set of one. A binding with no fingerprint
 *    (0.8.0 and earlier) records the set at its next sign-in. Which configured certificate
 *    verified is found by trying each alone (Security\response_signing_certs()).
 *    An extra signing certificate (filter-supplied metadata, any pasted one in
 *    per-site mode, or one past CERT_SET_MAX) that verified a set's
 *    first write is recorded alone and never widens a set; `cert_source` on
 *    the audit lines says which kind verified.
 *
 * Every identity refusal is refuse(): HTTP 400, one browser message, one
 * `identity_refused` audit line with a fixed reason and the user ID, and
 * never a NameID, hash, or address.
 */

namespace WPVIP\SSO\Identity;

use function WPVIP\SSO\Census\bump_for_account;
use function WPVIP\SSO\Config\log_once;
use function WPVIP\SSO\Config\operator_metadata_signing_certs;
use function WPVIP\SSO\Config\setting_audit_name;
use function WPVIP\SSO\env;
use function WPVIP\SSO\normalize_pem;
use function WPVIP\SSO\Preflight\grants_admin;
use function WPVIP\SSO\Security\configured_signing_certs;
use function WPVIP\SSO\Security\log_event;
use function WPVIP\SSO\Security\name_id_hash;
use function WPVIP\SSO\Security\subject_hash;
use function WPVIP\SSO\Security\posted_response_document;
use function WPVIP\SSO\Security\response_signing_certs;
use function WPVIP\SSO\Security\saml_auth;
use function WPVIP\SSO\Security\signing_cert_fingerprint;
use function WPVIP\SSO\Store\claim_name_id;
use function WPVIP\SSO\Store\lock_account;
use function WPVIP\SSO\Store\lock_registry;
use function WPVIP\SSO\Store\meta_value_held;
use function WPVIP\SSO\Store\name_id_key;
use function WPVIP\SSO\Store\name_id_owner;
use function WPVIP\SSO\Store\release_stale_name_id;
use function WPVIP\SSO\Store\unlock_registry;
use function WPVIP\SSO\Store\release_user;
use function WPVIP\SSO\Store\unlock_account;

use const WPVIP\SSO\Preflight\ADMIN_LEVEL_CAPS;
use const WPVIP\SSO\Security\NAME_ID_CERT_META_KEY;
use const WPVIP\SSO\Security\NAME_ID_IDP_META_KEY;
use const WPVIP\SSO\Security\NAME_ID_KEY_PREFIX;
use const WPVIP\SSO\Security\NAME_ID_META_KEY;
use const WPVIP\SSO\Store\ALREADY_OWNED;
use const WPVIP\SSO\Store\CLAIMED;
use const WPVIP\SSO\Store\DUPLICATE;
use const WPVIP\SSO\Store\UNAVAILABLE;

/** VIP_SAML_IDENTITY_BINDING values (src/identity.php binds an account to its NameID). */
const MODE_STRICT      = 'strict';
const MODE_FIRST_LOGIN = 'first-login';
const MODE_OFF         = 'off';

/** User meta holding an operator's approval of the next sign-in: the Unix time it expires. */
const APPROVAL_META = '_vip_saml_bind_next';

/**
 * User meta holding the entityId of the IdP configured on the site where an
 * operator approved the next sign-in. With per-site SSO configs only a
 * sign-in verified by that IdP may claim the approval.
 */
const APPROVAL_IDP_META = '_vip_saml_bind_next_idp';

/** Characters of a certificate fingerprint `wp vip-sso bindings` shows. */
const CERT_SHORT_LENGTH = 12;

/** Most certificate fingerprints a binding holds; the oldest is dropped past it. */
const CERT_SET_MAX = 4;

/** `wp vip-sso bind --next-sign-in` window, in minutes: the default and the largest allowed. */
const DEFAULT_WINDOW_MINUTES = 15;
const MAX_WINDOW_MINUTES     = 1440;

/** Administrator-level accounts the preflight check examines at most, and the IDs it lists at most. */
const MAX_EXAMINED = 20000;
const LIST_CAP     = 1000;

/** Who or what wrote a binding. Stored with its time as the logout index row's value. */
const SOURCES = array( 'created', 'first_login', 'operator', 'approved' );

/** The `detail` values an `identity_refused` line may carry. A closed list: nothing taken from a sign-in. */
const REFUSAL_DETAILS = array( 'approval_expired', 'binding_conflict', 'binding_duplicate', 'transient', 'no_name_id', 'idp_unrecorded', 'store_unavailable', 'binding_busy', 'name_id_format', 'subject_ambiguous', 'credentials_reset_failed' );

/**
 * User meta that marks an account whose earlier credentials VIP SSO has dealt
 * with: its value is the Unix time. Written at creation of an account SSO
 * made, by an operator's `bind --name-id` and an `--next-sign-in` approval
 * that was consumed (deliberate trust, no reset), and by a completed reset
 * (reset_unmarked_account()), always last. An account without it gets the
 * reset at its next SSO sign-in.
 */
const TAKEOVER_META = '_vip_sso_takeover';

/** The `source` values of an `identity_credentials_reset` line: the path the sign-in took. A closed list. */
const RESET_SOURCES = array( 'first_login', 'deferred', 'settled', 'transient', 'off', 'bound' );

/** Prefix of WooCommerce's per-site saved cart user meta (WC_Cart_Session::persistent_cart_update(): prefix plus the blog ID). */
const WC_PERSISTENT_CART_PREFIX = '_woocommerce_persistent_cart_';

/**
 * Seconds a NameID claim is trusted before it can be repaired. A claim whose
 * owner does not hold the binding (the write that took it died before it
 * wrote the user meta) is released only once it is older than this, so a
 * slow but live write is never cut off. See claim_binding().
 */
const NAME_ID_CLAIM_GRACE = 300;

/**
 * Seconds before its binding lock expires (Store\BINDING_LOCK_TTL) at which a
 * holder stops writing: lock_deadline_passed(). A holder that stalls past its
 * lock therefore lands at most the one statement it stalled in.
 */
const LOCK_DEADLINE_MARGIN = 5;

/** IdP profiles (Preflight\IDP_PROFILES) whose unspecified-format NameID may stand in for the email: unspecified_name_id_is_email(). */
const UNSPECIFIED_NAME_ID_EMAIL_PROFILES = array( 'google', 'okta' );

/** The `mismatch` values an `identity_refused` line may carry: what did not match. A closed list. */
const MISMATCH_CLASSES = array( 'idp' );

/**
 * The `cert_source` values an `identity_bound` or `identity_binding_rotated`
 * line may carry: which kind of configured certificate verified the sign-in
 * (cert_source()). A closed list of labels, never a fingerprint.
 */
const CERT_SOURCES = array( 'primary', 'rotation', 'metadata_extra' );

/**
 * An email address as this plugin compares addresses: surrounding whitespace
 * removed and ASCII letters lowercased. Nothing else is folded, so an accented
 * letter stays different from its plain form (which is exactly what the
 * database collation gets wrong). PHP 8.2's strtolower() is locale-independent
 * and touches ASCII only, and the plugin requires PHP 8.2.
 *
 * @param mixed $email Address as asserted or as stored.
 * @return string
 */
function normalize_email( $email ) {
	return is_scalar( $email ) ? strtolower( trim( (string) $email ) ) : '';
}

/**
 * Whether an already-normalized address has any non-ASCII byte. Byte-wise, so
 * no multibyte extension is needed.
 *
 * @param string $normalized Result of normalize_email().
 * @return bool
 */
function has_non_ascii( $normalized ) {
	return 1 === preg_match( '/[^\x00-\x7F]/', $normalized );
}

/**
 * `wpsimplesaml_match_user` callback at priority 7: after replay protection
 * (5) and the VIP Support guard (6), before role re-application (20).
 *
 * Only guards upstream's own email lookup. When an earlier callback already
 * resolved a user (matching by something other than email), the assertion's
 * email says nothing about that account and this does nothing. When no
 * account holds the email, the new-user flow proceeds as before (a collision
 * the database still sees fails safely in wp_insert_user()). When one does,
 * the sign-in goes on only if the two addresses are the same address.
 *
 * Addresses with a non-ASCII character are refused unless the site opts in
 * with the `vip_sso_allow_non_ascii_email` filter returning true, because
 * lowercasing and trimming are the only equivalences defined here. With the
 * opt-in, an internationalized address still has to equal the account's.
 *
 * A refusal writes `identity_refused` first, with fixed fields only (never
 * the asserted address), then ends the request the way
 * Support\refuse_saml_into_support_account() does.
 *
 * @param \WP_User|null|false $user       User resolved by an earlier callback.
 * @param string              $email      Email from the assertion.
 * @param array               $attributes Unused.
 * @param string              $name_id    Unused.
 * @return \WP_User|null|false Unchanged from $user.
 */
function refuse_email_lookalike( $user, $email = '', $attributes = array(), $name_id = '' ) { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter.FoundAfterLastUsed -- hook callback: WordPress passes the filter's or action's full argument list.
	if ( $user instanceof \WP_User ) {
		// An earlier callback matched this account. This callback approves
		// nothing for it: only the VIP Support guard (6) records an account
		// it tested, so a matcher that runs after 6 and returns another
		// account (priority 6 registered later, priority 7 registered before
		// this callback) is still tested by recheck_swapped_account() (18).
		return $user;
	}

	if ( ! is_string( $email ) || '' === $email ) {
		return $user;
	}

	$matched = get_user_by( 'email', $email );

	if ( ! $matched instanceof \WP_User ) {
		return $user;
	}

	if ( email_differs( $matched, $email ) ) {
		refuse( 'email_mismatch', (int) $matched->ID );
	}

	approved_accounts( (int) $matched->ID );

	return $user;
}

/**
 * The lowercase ASCII host name of an email address's domain, for the authority
 * check (idp_for_domain()): the text after the last `@`, trimmed (the
 * collation ignores trailing spaces) and without trailing dots; a non-ASCII
 * domain as its IDNA 2008/UTS 46 ASCII form, so a look-alike in other
 * characters never equals a listed name unless it maps to it, and then it is
 * that name's. Without the intl extension, or for a name it cannot convert, ''.
 *
 * @param string $email Asserted address.
 * @return string '' when no domain can be read.
 */
function email_domain( $email ) {
	$at     = is_string( $email ) ? strrpos( $email, '@' ) : false;
	$domain = false === $at ? '' : strtolower( rtrim( trim( substr( $email, $at + 1 ) ), '.' ) );

	if ( 1 === preg_match( '/[^\x00-\x7F]/', $domain ) ) {
		$domain = ( function_exists( 'idn_to_ascii' ) && defined( 'INTL_IDNA_VARIANT_UTS46' ) ) ? idn_to_ascii( $domain, IDNA_NONTRANSITIONAL_TO_ASCII | IDNA_CHECK_BIDI | IDNA_CHECK_CONTEXTJ, INTL_IDNA_VARIANT_UTS46 ) : '';
		$domain = is_string( $domain ) ? $domain : '';
	}

	$checked = \WPVIP\SSO\Idps\domain_list( $domain, false );

	return ( is_array( $checked ) && 1 === count( $checked ) ) ? $checked[0] : '';
}

/**
 * The IdP that is authoritative for an email domain: the additional IdP that
 * lists it, else the primary when it lists it or lists `*` (every domain no
 * other IdP lists), else none. The registry refuses overlaps at load, so at
 * most one additional IdP lists a domain.
 *
 * @param string $domain email_domain().
 * @return string IdP key; '' when none is.
 */
function idp_for_domain( $domain ) {
	if ( '' === $domain ) {
		return '';
	}

	$all = \WPVIP\SSO\Idps\all();

	foreach ( $all as $key => $entry ) {
		if ( \WPVIP\SSO\Idps\PRIMARY !== $key && in_array( $domain, $entry['email_domains'], true ) ) {
			return (string) $key;
		}
	}

	$listed = $all[ \WPVIP\SSO\Idps\PRIMARY ]['email_domains'];

	return ( in_array( $domain, $listed, true ) || in_array( '*', $listed, true ) ) ? \WPVIP\SSO\Idps\PRIMARY : '';
}

/**
 * Whether the IdP that verified this request is authoritative for an address.
 * With one IdP always (it is authoritative for every address, as before).
 * With several, only when the address's domain belongs to that IdP; an
 * address with no readable domain belongs to none, so an additional IdP never
 * vouches for it (the primary's `*` still does for an empty one: upstream
 * refuses a sign-in with no address at all).
 *
 * @param string $email Address.
 * @return bool
 */
function email_in_idp_domains( $email ) {
	if ( count( \WPVIP\SSO\Idps\all() ) < 2 ) {
		return true;
	}

	$key = verifying_idp_key();

	if ( '' === $key ) {
		return false;
	}

	if ( '' === $email ) {
		return \WPVIP\SSO\Idps\PRIMARY === $key;
	}

	return idp_for_domain( email_domain( $email ) ) === $key;
}

/**
 * `wpsimplesaml_match_user` callback at priority 7, registered after
 * refuse_email_lookalike(): with several IdPs a sign-in is refused unless the
 * asserted address's domain belongs to the IdP that verified it
 * (email_in_idp_domains()). This is what protects an account no binding
 * covers: one created in wp-admin, or any account while it is unbound, would
 * otherwise be taken by whichever IdP asserts its address first. It runs
 * whatever an earlier callback matched, so the account creation, the email
 * match and the NameID-as-email match (4) all pass through it, and the
 * swapped-account recheck (18) tests the account it returns.
 *
 * The address is the one upstream resolved, else the NameID standing in for
 * it (name_id_email()). Refused `identity_refused` `idp_domain`, never with
 * the address in the line.
 *
 * @param \WP_User|null|false $user       User resolved by an earlier callback.
 * @param string              $email      Email from the assertion.
 * @param array               $attributes Unused.
 * @param string              $name_id    Unused.
 * @return \WP_User|null|false Unchanged from $user.
 */
function refuse_email_outside_idp( $user, $email = '', $attributes = array(), $name_id = '' ) { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter.FoundAfterLastUsed -- hook callback: WordPress passes the filter's or action's full argument list.
	if ( count( \WPVIP\SSO\Idps\all() ) < 2 ) {
		return $user;
	}

	$address = ( is_string( $email ) && '' !== $email ) ? $email : name_id_email();

	if ( ! email_in_idp_domains( $address ) ) {
		refuse( 'idp_domain', $user instanceof \WP_User ? (int) $user->ID : 0 );
	}

	return $user;
}

/**
 * The address a NameID can stand in for when the response carries no email
 * attribute (D-E1: Okta and Google send the address as an
 * unspecified-format NameID).
 *
 * Only when all hold, else '':
 * - the operator named no email attribute (a name they chose that is absent
 *   fails as it always did; there is no second choice behind it);
 * - the NameID Format is `emailAddress`; or it is `unspecified` or absent
 *   (the SAML default, unspecified) and the verifying IdP configuration is
 *   one known to put an email address it manages there
 *   (unspecified_name_id_is_email(): Google Workspace and Okta, by the
 *   Preflight\idp_profile_for() detection of its entity ID or sign-in URL).
 *   Never transient, persistent, or any other. An unspecified NameID from any
 *   other IdP is often a login name the person chose (Keycloak and others let
 *   a user pick one shaped like an address), so it needs an email attribute
 *   (red team 0.15.0 V-04);
 * - the value, trimmed, is at most 254 bytes with no control character and
 *   is_email() accepts it.
 *
 * The address is a claim of the IdP like any email attribute: the same
 * collation check (refuse_email_lookalike() rules), VIP Support guard and
 * identity binding apply to the account it names. Never logged.
 *
 * @return string
 */
function name_id_email() {
	if ( '' !== \WPVIP\SSO\Users\operator_attribute_name( 'user_email' ) ) {
		return '';
	}

	$name_id = asserted_name_id();
	$format  = $name_id['format'];
	// Control bytes are judged before trim(), which would strip a trailing NUL or newline.
	$value = 1 === preg_match( '/[\x00-\x1F\x7F]/', (string) $name_id['value'] ) ? '' : trim( $name_id['value'] );

	$email_format = 1 === preg_match( '/(?:nameid-format:)emailaddress\z/i', $format );

	if ( ! $email_format && ( ( '' !== $format && 1 !== preg_match( '/(?:nameid-format:)unspecified\z/i', $format ) ) || ! unspecified_name_id_is_email() ) ) {
		return '';
	}

	if ( '' === $value || strlen( $value ) > 254 || 1 === preg_match( '/[\x00-\x1F\x7F]/', $value ) ) {
		return '';
	}

	return false !== is_email( $value ) ? $value : '';
}

/**
 * Whether the IdP configuration that verified this response is one whose
 * unspecified-format NameID is an email address the IdP manages, recognized by
 * Preflight\idp_profile_for() from the configured entity ID or sign-in URL,
 * never from the message:
 *
 * - Google Workspace: the verified primary email (plan 0.15.0 section 5,
 *   class B).
 * - Okta (hosts okta.com, oktapreview.com, okta-emea.com, okta.mil): the
 *   default SAML app sends the Okta username, which is email-shaped and set by
 *   an Okta administrator (self-registration verifies the address); SecUnit
 *   decision 2026-12-03, so an Okta app with its defaults needs no change.
 *
 * Any other IdP (Keycloak, the rest of class C) may put a login name the
 * person chose there, which can only look like an address.
 *
 * @return bool
 */
function unspecified_name_id_is_email() {
	$auth     = saml_auth();
	$settings = ( is_object( $auth ) && method_exists( $auth, 'getSettings' ) ) ? $auth->getSettings() : null;
	$idp      = ( is_object( $settings ) && method_exists( $settings, 'getIdPData' ) ) ? $settings->getIdPData() : array();

	if ( ! is_array( $idp ) || array() === $idp ) {
		return false;
	}

	list( $profile ) = \WPVIP\SSO\Preflight\idp_profile_for( $idp['entityId'] ?? '', $idp['singleSignOnService']['url'] ?? '' );

	return in_array( $profile, UNSPECIFIED_NAME_ID_EMAIL_PROFILES, true );
}

/**
 * `wpsimplesaml_match_user` callback at priority 4: when upstream found no
 * email (no attribute under any name) and the NameID can
 * stand in for one (name_id_email()), find the account that address names,
 * exactly as refuse_email_lookalike() would have for an attribute address:
 * the two addresses must be the same address under normalize_email(), or the
 * sign-in is refused `email_mismatch`. Returns the account so the checks at 6
 * to 19 test it as they test any matched account. No account holds the
 * address: null, the new-user flow, whose email Users\complete_new_user_data()
 * fills.
 *
 * Does nothing when an earlier callback matched an account or upstream did
 * find an email.
 *
 * @param \WP_User|null|false $user       User resolved by an earlier callback.
 * @param string|false        $email      Email upstream resolved ('' or false when none).
 * @param array               $attributes Unused.
 * @param string              $name_id    Unused.
 * @return \WP_User|null|false
 */
function match_name_id_email_account( $user, $email = '', $attributes = array(), $name_id = '' ) { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter.FoundAfterLastUsed -- hook callback: WordPress passes the filter's or action's full argument list.
	if ( $user instanceof \WP_User || ! empty( $email ) ) {
		return $user;
	}

	$address = name_id_email();

	if ( '' === $address ) {
		return $user;
	}

	$matched = get_user_by( 'email', $address );

	if ( ! $matched instanceof \WP_User ) {
		return $user;
	}

	if ( email_differs( $matched, $address ) ) {
		refuse( 'email_mismatch', (int) $matched->ID );
	}

	return $matched;
}

/**
 * Whether an asserted address is not the account's address under the
 * normalize_email() rule, with the non-ASCII opt-in applied.
 *
 * @param \WP_User $account Matched account.
 * @param string   $email   Email from the assertion.
 * @return bool True when the sign-in must be refused.
 */
function email_differs( \WP_User $account, $email ) {
	$asserted = normalize_email( $email );

	/**
	 * Whether this site accepts non-ASCII email addresses from the identity
	 * provider (internationalized addresses). Off by default.
	 *
	 * @param bool $allow Whether non-ASCII addresses may match an account.
	 */
	$non_ascii_ok = true === apply_filters( 'vip_sso_allow_non_ascii_email', false );

	return ( has_non_ascii( $asserted ) && ! $non_ascii_ok ) || normalize_email( $account->user_email ) !== $asserted;
}

/**
 * The IDs of accounts already tested for VIP Support this request: the one the guard (6) tested and cleared
 * (Support\refuse_saml_into_support_account() records it), and the one the email lookup (7) matched, which is the
 * same address the guard looked up. Nothing else is recorded, so an account a later callback returns is tested at 18.
 * Static, so one request.
 *
 * @param int  $mark  An account ID to record as cleared.
 * @param bool $reset Forget every account (tests; a long-running WP-CLI command).
 * @return array<int, true> Cleared account IDs as keys.
 */
function approved_accounts( $mark = 0, $reset = false ) {
	static $approved = array();

	if ( $reset ) {
		$approved = array();
	}

	if ( $mark > 0 ) {
		$approved[ (int) $mark ] = true;
	}

	return $approved;
}

/**
 * `wpsimplesaml_match_user` callback at priority 18: after a site callback at
 * the default priority (10), before the second binding pass (19).
 *
 * The VIP Support guard (6) tests the account upstream would find or an
 * earlier callback returned. A callback at 10 can return a different account,
 * so this re-runs that guard for it, with the same refusal and audit line
 * (Support\refuse_saml_into_support_account()). An account the early checks
 * already cleared is passed through at once: no second audit line, no extra
 * queries.
 *
 * The email check (7) is not re-run. It guards the collation of upstream's
 * own email lookup; a site matcher that selects by another key (an employee
 * ID, a NameID) may return an account whose email differs. With several IdPs
 * the account's own address must be in the verifying IdP's domains
 * (email_in_idp_domains()), refused `idp_domain`.
 *
 * @param \WP_User|null|false $user       User resolved by an earlier callback.
 * @param string              $email      Email from the assertion.
 * @param array               $attributes Unused.
 * @param string              $name_id    Unused.
 * @return \WP_User|null|false Unchanged from $user.
 */
function recheck_swapped_account( $user, $email = '', $attributes = array(), $name_id = '' ) {
	if ( ! $user instanceof \WP_User || isset( approved_accounts()[ (int) $user->ID ] ) ) {
		return $user;
	}

	\WPVIP\SSO\Support\refuse_saml_into_support_account( $user, $email, $attributes, $name_id );

	// With several IdPs the account a site matcher chose must itself be in the verifying IdP's domains: the
	// asserted address was checked at 7, but a matcher by employee ID or NameID can name another domain's account.
	if ( ! email_in_idp_domains( (string) $user->user_email ) ) {
		refuse( 'idp_domain', (int) $user->ID );
	}

	approved_accounts( (int) $user->ID );

	return $user;
}

/**
 * The VIP_SAML_IDENTITY_BINDING value as a mode, with no side effect, so
 * wp vip-sso preflight and status read the setting exactly as a sign-in
 * does. Trimmed and case-insensitive. Not set (null, empty, blank) is the
 * default, strict; a value that is not one of the three modes is null, and
 * the caller applies strict.
 *
 * @param mixed $raw Raw value from env().
 * @return string|null MODE_STRICT, MODE_FIRST_LOGIN, MODE_OFF, or null when not understood.
 */
function parse_binding_mode( $raw ) {
	if ( null === $raw || '' === $raw ) {
		return MODE_STRICT;
	}

	if ( ! is_string( $raw ) ) {
		return null;
	}

	$normalized = strtolower( trim( $raw ) );

	if ( '' === $normalized ) {
		return MODE_STRICT;
	}

	return in_array( $normalized, array( MODE_STRICT, MODE_FIRST_LOGIN, MODE_OFF ), true ) ? $normalized : null;
}

/**
 * The account-binding mode in force: VIP_SAML_IDENTITY_BINDING through env()
 * (VIP_SSO_CONFIG key identity_binding, the constant, or the
 * WPVIP_SSO_IDENTITY_BINDING environment variable). Never a
 * `vip_simple_saml_config_source` value: weakening the binding is a security
 * downgrade, so env() does not ask that filter for it.
 *
 * A value that is not understood applies strict and writes
 * `config_value_ignored` once per request (the setting name, never the
 * value). While the mode is first-login or off, `identity_binding_relaxed`
 * is written once per request, so the weaker posture leaves evidence.
 * Read-only callers (preflight, status) pass $audit = false to read the
 * mode without writing either line.
 *
 * @param bool $audit Whether to write the audit lines.
 * @return string MODE_STRICT, MODE_FIRST_LOGIN, or MODE_OFF.
 */
function binding_mode( $audit = true ) {
	$name = 'VIP_SAML_IDENTITY_BINDING';
	$mode = parse_binding_mode( env( $name ) );

	if ( null === $mode ) {
		if ( $audit ) {
			log_once( 'config_value_ignored', setting_audit_name( $name ) );
		}

		return MODE_STRICT;
	}

	if ( $audit && MODE_STRICT !== $mode ) {
		log_once( 'identity_binding_relaxed', $mode );
	}

	return $mode;
}

/**
 * The IDs of accounts enforce_binding() has already evaluated this request,
 * so its second registration (priority 19) does work only for an account a
 * customer matcher swapped in. Static, so one request.
 *
 * @param int  $mark  An account ID to record as evaluated.
 * @param bool $reset Forget every account (tests; a long-running WP-CLI command).
 * @return array<int, true> Evaluated account IDs as keys.
 */
function evaluated_accounts( $mark = 0, $reset = false ) {
	static $evaluated = array();

	if ( $reset ) {
		$evaluated = array();
	}

	if ( $mark > 0 ) {
		$evaluated[ (int) $mark ] = true;
	}

	return $evaluated;
}

/**
 * The first-login binding the early pass (priority 8) judged allowed but did
 * not write, for the second pass (priority 19) to write against the final
 * account. Static, so one request; at most one account per sign-in.
 *
 * @param array|null $set   [ 'id' => int, 'hash' => string, 'idp' => string, 'certs' => array ] to remember.
 * @param bool       $reset Forget it (tests; a long-running WP-CLI command).
 * @return array|null The remembered binding, or null.
 */
function deferred_binding( $set = null, $reset = false ) {
	static $deferred = null;

	if ( $reset ) {
		$deferred = null;
	}

	if ( is_array( $set ) ) {
		$deferred = $set;
	}

	return $deferred;
}

/**
 * The account this sign-in resolved to, for the priority-20 writers (role
 * re-application and name sync), so they never look an account up by email
 * themselves (red-team 0.12.1 PR-04).
 *
 * enforce_binding() records it at priority 19, once every identity check has
 * returned: the WP_User an earlier callback supplied, else, for upstream's
 * own email match ($user null), the account that address finds, which is the
 * one upstream signs in. A matcher that returned false records none.
 * refuse() marks the request refused, and so does every other refusal that
 * runs inside the `wpsimplesaml_match_user` chain (Security\refuse_sign_in(),
 * Security\reject_replayed_assertion(),
 * Support\refuse_saml_into_support_account()), so a refusal whose `wp_die()`
 * came back (a site `wp_die_handler` that returns) leaves no account to
 * write to, whatever runs afterwards. Static, so one request.
 *
 * @param \WP_User|false|null $set   An account to record, or false to mark the request refused.
 * @param bool                $reset Forget everything (tests; a long-running WP-CLI command).
 * @return \WP_User|null The recorded account; null when there is none or the request was refused.
 */
function resolved_account( $set = null, $reset = false ) {
	static $account = null;

	if ( $reset ) {
		$account = null;
		sign_in_refused( false, true );
	}

	if ( false === $set ) {
		sign_in_refused( true );
		$account = null;
	} elseif ( $set instanceof \WP_User && ! sign_in_refused() ) {
		$account = $set;
	}

	return sign_in_refused() ? null : $account;
}

/**
 * Whether this request's sign-in was refused (resolved_account( false )).
 * Users\signing_account() reads it before anything else, so the priority-20
 * writers also stand down for an account an earlier matcher supplied, which
 * never passes through the recorded account. Static, so one request.
 *
 * @param bool $mark  True to mark the request refused.
 * @param bool $reset Forget the mark (tests; a long-running WP-CLI command).
 * @return bool
 */
function sign_in_refused( $mark = false, $reset = false ) {
	static $refused = false;

	if ( $reset ) {
		$refused = false;
	}

	if ( $mark ) {
		$refused = true;
	}

	return $refused;
}

/**
 * Record the account the sign-in will use, after the checks at 19 returned.
 *
 * @param \WP_User|null|false $user  User after the matchers at 9 to 18.
 * @param string              $email Email from the assertion.
 */
function note_resolved_account( $user, $email ) {
	if ( $user instanceof \WP_User ) {
		resolved_account( $user );
		return;
	}

	// Upstream's own lookup, which it runs only for null. Served from the
	// user cache the checks at 7 and 8 filled: no added query.
	$found = ( null === $user && is_string( $email ) && '' !== $email ) ? get_user_by( 'email', $email ) : false;

	if ( $found instanceof \WP_User ) {
		resolved_account( $found );
	}
}

/**
 * Forget which accounts this request has evaluated.
 *
 * Test-only: nothing in the plugin calls it. A request is one process, so
 * the per-request state it clears never needs resetting in production; the
 * unit tests call it between cases.
 */
function reset_request_state() {
	evaluated_accounts( 0, true );
	deferred_binding( null, true );
	approved_accounts( 0, true );
	resolved_account( null, true );
	signin_path( null, true );
	last_write_failure( '' );
	lost_binding_lock( 0, false );
	lock_residue( 0, false );
	unloaded_bound_idps( true );
}

/**
 * Whether a NameID Format is the transient one. A transient value is
 * different on every sign-in, so nothing durable can be bound to it. Matched
 * case-insensitively on the format's name, so a differently cased URI is
 * still treated as unbindable rather than slipping through as stable.
 *
 * @param mixed $format NameID Format URI as asserted.
 * @return bool
 */
function is_transient_format( $format ) {
	return is_string( $format ) && false !== stripos( $format, 'nameid-format:transient' );
}

/**
 * The NameID the IdP just asserted, from the php-saml instance that
 * processed the response (the one index_name_id() reads, so a hash here
 * equals the hash stored there). Never logged, never echoed.
 *
 * @return array{value: string, format: string, hash: string} `hash` is '' when there is no value.
 */
function asserted_name_id() {
	$auth   = saml_auth();
	$value  = ( $auth && method_exists( $auth, 'getNameId' ) ) ? $auth->getNameId() : '';
	$format = ( $auth && method_exists( $auth, 'getNameIdFormat' ) ) ? $auth->getNameIdFormat() : '';
	$value  = is_scalar( $value ) ? (string) $value : '';
	$format = is_scalar( $format ) ? (string) $format : '';

	return array(
		'value'  => $value,
		'format' => $format,
		'hash'   => '' === $value ? '' : name_id_hash( $value, $format ),
	);
}

/**
 * The attributes that stand in for a transient or absent NameID, most
 * authoritative first. Compared by `Name`, exactly.
 *
 * - pairwise-id and subject-id: the SAML subject identifier attributes
 *   (persistent, non-reassignable, `unique@scope`).
 * - eduPersonTargetedID: persistent by definition.
 * - Entra's object ID: immutable per tenant.
 *
 * eduPersonPrincipalName is deliberately absent: the eduPerson specification
 * lets an institution reassign it after a gap. An operator who knows theirs
 * never does can name it in VIP_SAML_SUBJECT_ATTRIBUTE.
 */
const SUBJECT_ATTRIBUTES = array(
	'urn:oasis:names:tc:SAML:attribute:pairwise-id',
	'urn:oasis:names:tc:SAML:attribute:subject-id',
	'urn:oid:1.3.6.1.4.1.5923.1.1.1.10',
	'http://schemas.microsoft.com/identity/claims/objectidentifier',
);

/** The attributes whose value must follow the SAML subject identifier profile's `unique@scope` syntax. */
const SUBJECT_PROFILE_ATTRIBUTES = array(
	'urn:oasis:names:tc:SAML:attribute:pairwise-id',
	'urn:oasis:names:tc:SAML:attribute:subject-id',
);

/** The longest subject attribute value, and the longest attribute name an operator can set, in bytes. */
const SUBJECT_VALUE_MAX = 1024;
const SUBJECT_NAME_MAX  = 512;

/**
 * The attribute names read as a binding subject: the VIP_SAML_SUBJECT_ATTRIBUTE
 * override when set (one name, replacing the default list), else
 * SUBJECT_ATTRIBUTES. The override is read through env(), which never asks a
 * `vip_simple_saml_config_source` filter for it (a source could otherwise
 * name eduPersonPrincipalName). An override that is not a usable name (not a
 * string, too long, a control character) turns the fallback off, with one
 * `config_value_ignored` line: an operator who named an attribute never gets
 * a different one silently.
 *
 * @return string[]
 */
function subject_attribute_names() {
	$name     = 'VIP_SAML_SUBJECT_ATTRIBUTE';
	$override = env( $name );

	if ( null === $override ) {
		return SUBJECT_ATTRIBUTES;
	}

	if ( is_string( $override ) && '' === trim( $override ) ) {
		return SUBJECT_ATTRIBUTES;
	}

	$override = is_string( $override ) ? trim( $override ) : '';

	if ( '' === $override || strlen( $override ) > SUBJECT_NAME_MAX || 1 === preg_match( '/[\x00-\x1F\x7F]/', $override ) ) {
		log_once( 'config_value_ignored', setting_audit_name( $name ) );

		return array();
	}

	return array( $override );
}

/**
 * A subject attribute value as it is bound, or null when it cannot be one.
 *
 * pairwise-id and subject-id values must match the SAML subject identifier
 * profile: a unique ID of 1 to 127 letters, digits, `=` or `-` (starting and
 * ending with a letter or digit), `@`, and a DNS-style scope of at most 253
 * bytes. The scope is case-insensitive by the profile, so it is lowercased
 * here; the unique ID is compared exactly. Any other attribute's value is
 * bound exactly as sent.
 *
 * @param string $attribute The attribute Name.
 * @param string $value     One non-empty value, at most SUBJECT_VALUE_MAX bytes.
 * @return string|null
 */
function canonical_subject_value( $attribute, $value ) {
	if ( ! is_string( $value ) || '' === $value || strlen( $value ) > SUBJECT_VALUE_MAX ) {
		return null;
	}

	if ( ! in_array( $attribute, SUBJECT_PROFILE_ATTRIBUTES, true ) ) {
		return $value;
	}

	$label = '[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?';

	if ( 1 !== preg_match( '/\A([A-Za-z0-9](?:[A-Za-z0-9=-]{0,125}[A-Za-z0-9])?)@((?:' . $label . '\.)*' . $label . ')\z/D', $value, $parts ) || strlen( $parts[2] ) > 253 ) {
		return null;
	}

	return $parts[1] . '@' . strtolower( $parts[2] );
}

/**
 * The attributes of the response php-saml just validated: Name => values, as
 * getAttributes(). The one read of them, shared by the
 * binding subject and the attribute-name aliases. Empty when
 * there is no php-saml instance or no response.
 *
 * @return array<string, mixed>
 */
function asserted_attributes() {
	$auth       = saml_auth();
	$attributes = ( $auth && method_exists( $auth, 'getAttributes' ) ) ? $auth->getAttributes() : array();

	return is_array( $attributes ) ? $attributes : array();
}

/**
 * The non-empty string values one attribute carries, in order. Empty when the
 * attribute is absent, has no values, or only empty or non-string ones.
 *
 * @param array  $attributes Attribute Name => values.
 * @param string $name       The attribute Name, compared exactly.
 * @return string[]
 */
function attribute_values( array $attributes, $name ) {
	if ( ! is_string( $name ) || ! isset( $attributes[ $name ] ) ) {
		return array();
	}

	return array_values(
		array_filter(
			(array) $attributes[ $name ],
			static function ( $value ) {
				return is_string( $value ) && '' !== $value;
			}
		)
	);
}

/**
 * The binding subject an assertion's attributes give, by the precedence in
 * subject_attribute_names().
 *
 * An attribute with no non-empty value, or one whose only value is not a
 * valid subject (canonical_subject_value()), falls through to the next. An
 * attribute with two or more values, or one value over SUBJECT_VALUE_MAX
 * bytes, ends the search: the choice must be deterministic, so there is no
 * fall-through past it.
 *
 * @param array $attributes Attribute Name => values, as php-saml's getAttributes().
 * @return array{attribute: string, value: string}|array{ambiguous: true}|null Null when none applies.
 */
function subject_from_attributes( array $attributes ) {
	foreach ( subject_attribute_names() as $name ) {
		$values = attribute_values( $attributes, $name );

		if ( ! $values ) {
			continue;
		}

		if ( count( $values ) > 1 || strlen( $values[0] ) > SUBJECT_VALUE_MAX ) {
			return array( 'ambiguous' => true );
		}

		$value = canonical_subject_value( $name, $values[0] );

		if ( null !== $value ) {
			return array(
				'attribute' => $name,
				'value'     => $value,
			);
		}
	}

	return null;
}

/**
 * What an account is bound to for this sign-in: the NameID,
 * or, only when the NameID is transient or absent, the first subject
 * attribute the validated assertion carries (subject_from_attributes()).
 * A persistent, email or unspecified NameID always wins, so no existing
 * binding changes.
 *
 * `hash` is name_id_hash() of the NameID and Format, or Security\subject_hash()
 * of the attribute and value; the two can never be equal. Same shape as
 * asserted_name_id() plus:
 * - `attribute`: the Name of the attribute that supplied the subject, '' for the NameID;
 * - `transient`: the NameID is transient and no attribute stood in for it (nothing durable to bind);
 * - `ambiguous`: the NameID is transient or absent and the attribute that would stand in has two or more values, or one over the cap.
 *
 * Never logged, never echoed.
 *
 * @return array{value: string, format: string, hash: string, attribute: string, transient: bool, ambiguous: bool}
 */
function asserted_subject() {
	$subject              = asserted_name_id();
	$subject['attribute'] = '';
	$subject['transient'] = false;
	$subject['ambiguous'] = false;
	$transient            = is_transient_format( $subject['format'] );

	if ( '' !== $subject['value'] && ! $transient ) {
		return $subject;
	}

	$found = subject_from_attributes( asserted_attributes() );

	if ( null === $found ) {
		$subject['transient'] = $transient;

		return $subject;
	}

	if ( isset( $found['ambiguous'] ) ) {
		$subject['transient'] = $transient;
		$subject['ambiguous'] = true;

		return $subject;
	}

	$subject['value']     = $found['value'];
	$subject['format']    = '';
	$subject['hash']      = subject_hash( $found['attribute'], $found['value'] );
	$subject['attribute'] = $found['attribute'];

	return $subject;
}

/**
 * Whether each site of a multisite trusts its own IdP (upstream's
 * `wpsimplesaml_network_activated` false, which VIP_SAML_NETWORK_MODE=false
 * gives). The reason a site administrator controls the IdP configuration, so
 * callers that must not trust what a site administrator can paste (the
 * rotation certificates of operator_named_certs()) ask this, never
 * idp_scoped(): adding a second IdP must not change those rules.
 *
 * @return bool
 */
function per_site_mode() {
	return is_multisite() && ! apply_filters( 'wpsimplesaml_network_activated', false );
}

/**
 * Whether an account's binding is scoped to the IdP it was made under: per-site
 * SSO configs (per_site_mode()), more than one IdP loaded in this scope
 * (Idps\all(): the primary and at least one additional IdP), or an account
 * still bound to an additional IdP that is not loaded now, whether it was
 * removed, turned off or refused by the loader (unloaded_bound_idps(), red team
 * 0.18.0 PR-01). With one IdP and nothing bound elsewhere there is nothing to
 * tell apart. For the binding, claim, approval, logout and
 * lookup callers; a caller whose reason is "a site administrator controls the
 * configuration" uses per_site_mode().
 *
 * @return bool
 */
function idp_scoped() {
	return per_site_mode() || count( \WPVIP\SSO\Idps\all() ) > 1 || array() !== unloaded_bound_idps();
}

/** Seconds a "some account is still bound under this IdP" answer is trusted before one indexed lookup repeats it. */
const BOUND_IDPS_RECHECK = 3600;

/**
 * The entityIds an account was bound under through an additional IdP, each
 * with that IdP's key (for `removed:<key>` in the CLI) and the Unix time the
 * registry last found an account bound under it (0 when an unbind asked for a
 * new look). Recorded before the binding row is written
 * (note_additional_idp()), so the flag is never behind the rows.
 *
 * @param bool $fresh Read past the options cache (a writer, under the registry lock).
 * @return array<string,array{key: string, at: int}>
 */
function bound_idp_registry( $fresh = false ) {
	$installing = null;

	if ( apply_filters( 'wpsimplesaml_network_activated', false ) ) {
		if ( $fresh && function_exists( 'get_current_network_id' ) ) {
			wp_cache_delete( get_current_network_id() . ':' . \WPVIP\SSO\Idps\BOUND_OPTION, 'site-options' );
			wp_cache_delete( get_current_network_id() . ':notoptions', 'site-options' );
		}

		$stored = get_site_option( \WPVIP\SSO\Idps\BOUND_OPTION, array() );
	} else {
		try {
			if ( $fresh ) {
				// While core is "installing", get_option() reads the row straight from the table and caches nothing (as Store\sp_keypair_read()).
				$installing = wp_installing( true );
			}

			$stored = get_option( \WPVIP\SSO\Idps\BOUND_OPTION, array() );
		} finally {
			if ( null !== $installing ) {
				wp_installing( $installing );
			}
		}
	}

	$registry = array();

	foreach ( is_array( $stored ) ? $stored : array() as $entity => $row ) {
		if ( '' !== (string) $entity && is_array( $row ) && is_int( $row['at'] ?? null ) && is_string( $row['key'] ?? null ) ) {
			$registry[ (string) $entity ] = array(
				'key' => $row['key'],
				'at'  => $row['at'],
			);
		}
	}

	return $registry;
}

/**
 * Store the registry (an autoloaded option, so reading it costs no query).
 *
 * @param array<string,array{key: string, at: int}> $registry As bound_idp_registry().
 * @return void
 */
function store_bound_idp_registry( array $registry ) {
	if ( apply_filters( 'wpsimplesaml_network_activated', false ) ) {
		update_site_option( \WPVIP\SSO\Idps\BOUND_OPTION, $registry );
		return;
	}

	update_option( \WPVIP\SSO\Idps\BOUND_OPTION, $registry, true );
}

/** Tries, 20 ms apart, to take the registry lock before a writer gives up. */
const BOUND_LOCK_TRIES = 5;

/**
 * Change the registry as a read-modify-write that cannot lose another
 * request's change (verify 0.18.0 r2 R2-04): take the registry try-lock
 * (Store\lock_registry()), read the option fresh, let $apply change what it
 * read, write it, release. $apply gets the fresh registry and returns the new
 * one, or null for no change.
 *
 * When the lock cannot be had, an add-only caller ($unlocked: the add path
 * and the unbind recheck) still writes from a fresh read right before the
 * write (a missed IdP would reopen PR-01, so remembering wins over waiting);
 * the caller that forgets or refreshes an entry does nothing, which keeps the
 * IdP remembered. With or without the lock, the fresh read goes to the primary
 * on VIP (Store\reads_to_primary()), so it is current.
 *
 * @param callable $apply    function ( array $fresh ): ?array.
 * @param bool     $unlocked Whether to write without the lock when it cannot be had.
 * @return bool Whether $apply ran.
 */
function update_bound_idp_registry( callable $apply, $unlocked ) {
	$token = 0;

	for ( $try = 0; $try < BOUND_LOCK_TRIES; ++$try ) {
		$lock = lock_registry();

		if ( \WPVIP\SSO\Store\CLAIMED === $lock['state'] ) {
			$token = (int) $lock['token'];
			break;
		}

		if ( \WPVIP\SSO\Store\DUPLICATE !== $lock['state'] ) {
			break;
		}

		usleep( 20000 );
	}

	if ( $token < 1 && ! $unlocked ) {
		return false;
	}

	try {
		// Locked or not, a write starts from the primary: a replica read could hand back a stale copy that the write then puts over a lock holder's change.
		\WPVIP\SSO\Store\reads_to_primary();

		$fresh = bound_idp_registry( true );
		$next  = $apply( $fresh );

		if ( is_array( $next ) && $next !== $fresh ) {
			store_bound_idp_registry( $next );
		}
	} finally {
		if ( $token > 0 ) {
			unlock_registry( $token );
		}
	}

	unloaded_bound_idps( true );

	return true;
}

/**
 * Remember that an account is being bound under $idp when it is an additional
 * IdP, so binding scoping stays on after that IdP is removed, disabled or
 * rejected by the loader (red team 0.18.0 PR-01). Called before the IdP row is
 * written. One option write the first time an additional IdP binds an
 * account, none after.
 *
 * @param string $idp entityId the binding is made under.
 * @return void
 */
function note_additional_idp( $idp ) {
	$idp = is_string( $idp ) ? $idp : '';

	if ( '' === $idp || per_site_mode() ) {
		return;
	}

	$key = idp_key_for( $idp );

	if ( '' === $key || \WPVIP\SSO\Idps\PRIMARY === $key ) {
		return;
	}

	$registry = bound_idp_registry();

	if ( ! empty( $registry[ $idp ]['at'] ) && $key === $registry[ $idp ]['key'] ) {
		return;
	}

	update_bound_idp_registry(
		static function ( array $fresh ) use ( $idp, $key ) {
			if ( ! empty( $fresh[ $idp ]['at'] ) && $key === $fresh[ $idp ]['key'] ) {
				return null;
			}

			$fresh[ $idp ] = array(
				'key' => $key,
				'at'  => time(),
			);

			return $fresh;
		},
		true
	);
}

/**
 * Ask for a new look at which remembered IdPs still hold an account: called
 * when a binding is removed. The next request that needs the answer makes one
 * indexed lookup per remembered IdP, then trusts it for an hour.
 *
 * @return void
 */
function recheck_bound_idps() {
	$registry = bound_idp_registry();
	$pending  = array_filter( $registry, static fn( $row ) => 0 !== $row['at'] );

	if ( array() === $pending ) {
		return;
	}

	update_bound_idp_registry(
		static function ( array $fresh ) {
			$changed = false;

			foreach ( $fresh as $entity => $row ) {
				if ( 0 !== $row['at'] ) {
					$fresh[ $entity ]['at'] = 0;
					$changed                = true;
				}
			}

			return $changed ? $fresh : null;
		},
		true
	);
}

/**
 * Every entityId the loaded IdPs answer to: each additional IdP's, the
 * primary's constant and every entity its metadata names.
 *
 * @return string[]
 */
function loaded_entity_ids() {
	$ids = array();

	foreach ( \WPVIP\SSO\Idps\all() as $entry ) {
		$ids[] = (string) $entry['entity_id'];

		foreach ( (array) ( $entry['entity_ids'] ?? array() ) as $entity ) {
			$ids[] = (string) $entity;
		}
	}

	return array_values( array_filter( array_unique( $ids ), 'strlen' ) );
}

/**
 * The entityIds some account is still bound under that no loaded IdP has: an
 * additional IdP that was removed, disabled or rejected by the loader.
 * Binding scoping stays on while there is one (idp_scoped()), so the primary
 * cannot take such an account. Cheap: the remembered list is an autoloaded
 * option, empty on every site that never bound an account through an
 * additional IdP; otherwise a lookup on the `meta_key` index, at most once an
 * hour per remembered IdP and once after an unbind, and an IdP nobody is bound
 * under any more is forgotten. Memoized per request.
 *
 * @param bool $reset Forget the memo (tests, and a registry change).
 * @return array<string,string> entityId => the key it was loaded under.
 */
function unloaded_bound_idps( $reset = false ) {
	static $memo = array();
	static $busy = false;

	if ( $reset ) {
		$memo = array();
		return array();
	}

	$registry = bound_idp_registry();

	if ( array() === $registry ) {
		return array();
	}

	$loaded = loaded_entity_ids();
	$stamp  = md5( implode( "\n", $loaded ) . "\0" . implode( "\n", array_keys( $registry ) ) . "\0" . get_current_blog_id() );

	if ( isset( $memo[ $stamp ] ) ) {
		return $memo[ $stamp ];
	}

	// A re-entrant read (the lookup runs user filters) fails closed: every remembered IdP that is not loaded counts.
	if ( $busy ) {
		$closed = array();

		foreach ( array_diff( array_keys( $registry ), $loaded ) as $entity ) {
			$closed[ (string) $entity ] = $registry[ $entity ]['key'];
		}

		return $closed;
	}

	$busy  = true;
	$out   = array();
	$looks = array();
	$now   = time();

	try {
		foreach ( $registry as $entity => $row ) {
			$entity = (string) $entity;

			if ( in_array( $entity, $loaded, true ) ) {
				continue;
			}

			if ( $row['at'] > $now - BOUND_IDPS_RECHECK ) {
				$out[ $entity ] = $row['key'];
				continue;
			}

			// A direct existence query, so no user-query filter can hide a holder. An error reads as "still held".
			$held           = meta_value_held( NAME_ID_IDP_META_KEY, $entity );
			$out[ $entity ] = $row['key'];

			if ( null !== $held ) {
				$looks[ $entity ] = array(
					'seen' => $row['at'],
					'held' => $held,
				);
			}
		}
	} finally {
		$busy = false;
	}

	if ( array() !== $looks ) {
		// Applied to a fresh read under the lock: only the entries this request looked up, and only while unchanged since (an unbind or a new binding in between wins).
		$written = null;

		update_bound_idp_registry(
			static function ( array $fresh ) use ( $looks, $now, &$written ) {
				$changed = false;

				foreach ( $looks as $entity => $look ) {
					if ( ! isset( $fresh[ $entity ] ) || $fresh[ $entity ]['at'] !== $look['seen'] ) {
						continue;
					}

					if ( $look['held'] ) {
						$fresh[ $entity ]['at'] = $now;
					} else {
						unset( $fresh[ $entity ] );
					}

					$changed = true;
				}

				// The registry as it stands after this write (or unchanged), under the lock.
				$written = $fresh;

				return $changed ? $fresh : null;
			},
			false
		);

		// The answer is built from the registry as written, so an entry another request added meanwhile counts, and a forgotten one does not (verify 0.18.0 r3 R3-01).
		if ( is_array( $written ) ) {
			$out = array();

			foreach ( $written as $entity => $row ) {
				if ( ! in_array( (string) $entity, $loaded, true ) ) {
					$out[ (string) $entity ] = $row['key'];
				}
			}
		}
	}

	$memo[ $stamp ] = $out;

	return $out;
}

/**
 * The key of the loaded IdP an entityId names, '' when no loaded IdP has it:
 * unlike idp_key_for(), a metadata-configured primary does not claim every
 * entityId it cannot name, so a removed IdP's accounts are never shown as the
 * primary's (`wp vip-sso bindings`, red team 0.18.0 V-08). In order: a loaded
 * key; '' for an entityId the bound registry remembers (the caller shows
 * `removed:<key>`); `primary` when the primary's entityId is unknown (no
 * constant, no readable metadata: a filter supplies it), which then owns every
 * entityId nobody else claims (verify 0.18.0 r2 R2-02); otherwise ''. Display
 * and `bindings --idp` only: no sign-in decision reads it.
 *
 * @param string $entity entityId.
 * @return string
 */
function loaded_idp_key( $entity ) {
	$entity = is_string( $entity ) ? $entity : '';

	if ( '' === $entity ) {
		return '';
	}

	foreach ( \WPVIP\SSO\Idps\all() as $key => $entry ) {
		if ( \WPVIP\SSO\Idps\PRIMARY !== $key && hash_equals( (string) $entry['entity_id'], $entity ) ) {
			return (string) $key;
		}
	}

	if ( in_array( $entity, loaded_entity_ids(), true ) ) {
		return \WPVIP\SSO\Idps\PRIMARY;
	}

	// A remembered additional IdP is never the primary's; a primary whose entityId nothing can name (filter-supplied metadata) is the only identity provider that can have recorded one nobody else claims.
	$unknown = array() === (array) \WPVIP\SSO\Idps\primary()['entity_ids'];

	return ( $unknown && '' === removed_idp_key( $entity ) ) ? \WPVIP\SSO\Idps\PRIMARY : '';
}

/**
 * The key an additional IdP had when an account was bound under it, for an
 * entityId no loaded IdP has. '' when none is remembered.
 *
 * @param string $entity entityId.
 * @return string
 */
function removed_idp_key( $entity ) {
	$registry = bound_idp_registry();

	return is_string( $entity ) && isset( $registry[ $entity ] ) ? $registry[ $entity ]['key'] : '';
}

/**
 * The key of the IdP an entityId names, by this scope's registry: an
 * additional IdP's key, `primary` for the primary's entityId, for an
 * unrecorded one ('') and, while the primary is configured by a metadata
 * document (its entityId is not known here), for any entityId no additional
 * IdP has. '' when the primary's entityId is known and this is neither it nor
 * an additional IdP's: an IdP that is no longer loaded.
 *
 * @param string $entity entityId, '' for none recorded.
 * @return string
 */
function idp_key_for( $entity ) {
	$entity = is_string( $entity ) ? $entity : '';

	if ( '' === $entity ) {
		return \WPVIP\SSO\Idps\PRIMARY;
	}

	$all = \WPVIP\SSO\Idps\all();

	foreach ( $all as $key => $entry ) {
		if ( \WPVIP\SSO\Idps\PRIMARY !== $key && hash_equals( (string) $entry['entity_id'], $entity ) ) {
			return (string) $key;
		}
	}

	$known = (string) $all[ \WPVIP\SSO\Idps\PRIMARY ]['entity_id'];

	return ( '' === $known || hash_equals( $known, $entity ) ) ? \WPVIP\SSO\Idps\PRIMARY : '';
}

/**
 * Whether a binding that records no IdP is read as this IdP's: always with
 * per-site SSO configs (as before 0.17.0), and with several IdPs on one scope
 * only for the primary (a binding made before the second IdP existed was made
 * through it, D4), never for an additional IdP.
 *
 * @param string $idp entityId of the verifying IdP configuration.
 * @return bool
 */
function unrecorded_binding_is_for( $idp ) {
	return per_site_mode() || \WPVIP\SSO\Idps\PRIMARY === idp_key_for( $idp );
}

/**
 * Whether a recorded IdP is another IdP than the verifying one, where
 * bindings are per IdP (idp_scoped()). An unrecorded binding is the primary's
 * with several IdPs, and nobody's in per-site mode (unrecorded_binding_is_for()).
 *
 * @param string $recorded The binding's recorded entityId, '' for none.
 * @param string $idp      entityId of the verifying IdP configuration.
 * @return bool
 */
function idp_differs( $recorded, $idp ) {
	if ( ! idp_scoped() ) {
		return false;
	}

	return '' !== $recorded ? ! hash_equals( $recorded, (string) $idp ) : ! unrecorded_binding_is_for( (string) $idp );
}

/**
 * Whether an account's binding was made under $idp, an unrecorded one counting
 * as the primary's where that applies (unrecorded_binding_is_for()).
 *
 * @param int    $user_id Account.
 * @param string $idp     entityId of the IdP configuration that verified the message.
 * @return bool
 */
function bound_under_idp( $user_id, $idp ) {
	$idp   = (string) $idp;
	$bound = bound_idp( $user_id );

	if ( '' !== $bound ) {
		return '' !== $idp && hash_equals( $bound, $idp );
	}

	return '' !== $idp && ! per_site_mode() && unrecorded_binding_is_for( $idp );
}

/**
 * The key of the IdP that verified this request (the entityId php-saml read
 * from its configuration), else the request's locked selection: `primary`
 * when it is neither.
 *
 * @return string '' for an entityId no loaded IdP has.
 */
function verifying_idp_key() {
	$entity = verified_idp();

	if ( '' !== $entity ) {
		return idp_key_for( $entity );
	}

	$active = \WPVIP\SSO\Idps\active();

	return is_array( $active ) ? (string) $active['key'] : \WPVIP\SSO\Idps\PRIMARY;
}

/**
 * The entityId of the IdP configuration that verified this request's message:
 * php-saml's IdP settings, the entityId it validated the Issuer against and
 * whose certificate checked the signature. Never a value read from the
 * message itself.
 *
 * @param object|null $source php-saml Auth or Settings; default this request's Auth (saml_auth()).
 * @return string '' when there is no configuration to read.
 */
function verified_idp( $source = null ) {
	$source = $source ?? saml_auth();

	if ( is_object( $source ) && method_exists( $source, 'getSettings' ) ) {
		$source = $source->getSettings();
	}

	$idp    = ( is_object( $source ) && method_exists( $source, 'getIdPData' ) ) ? $source->getIdPData() : array();
	$entity = is_array( $idp ) ? ( $idp['entityId'] ?? '' ) : '';

	return is_string( $entity ) ? $entity : '';
}

/**
 * The entityId recorded with an account's binding, from its cached user meta.
 *
 * @param int $user_id Account.
 * @return string '' when none is recorded (a binding written before 0.8.0, or none).
 */
function bound_idp( $user_id ) {
	$value = get_user_meta( (int) $user_id, NAME_ID_IDP_META_KEY, true );

	return is_string( $value ) ? $value : '';
}

/**
 * Whether an account's binding was made under an IdP other than $idp, where
 * that matters (idp_scoped()). Per-site: an account with no IdP recorded is
 * not bound elsewhere (the logout lookups still find it, and enforce_binding()
 * decides its sign-in). With several IdPs on one scope an account with none
 * recorded is the primary's, so it is bound elsewhere for every additional
 * IdP (idp_differs()).
 *
 * @param int    $user_id Account.
 * @param string $idp     entityId of the IdP configuration that verified the message.
 * @return bool
 */
function bound_to_other_idp( $user_id, $idp ) {
	return idp_differs( bound_idp( $user_id ), (string) $idp );
}

/**
 * Record the IdP a binding is made under, once: add-unique then read back,
 * like the binding itself, so two requests verified by different IdPs cannot
 * both win.
 *
 * @param int    $user_id Account.
 * @param string $idp     entityId; '' records nothing.
 * @return bool Whether the account's recorded IdP is now exactly $idp.
 */
function record_idp( $user_id, $idp ) {
	if ( '' === $idp ) {
		return false;
	}

	note_additional_idp( $idp );
	add_binding_row( $user_id, NAME_ID_IDP_META_KEY, $idp, true );

	return bound_idp( $user_id ) === $idp;
}

/**
 * The configured IdP certificates that verified this request's response, the
 * rotation ones (VIP_SAML_IDP_CERT_NEW and the signing certificates of
 * operator-supplied metadata, never a filter's metadata extra), as
 * fingerprints, and the primary plus those, primary first (`configured`: what
 * a binding records as its set, operator_named_certs()).
 *
 * @param object|null $auth php-saml Auth; default this request's (saml_auth()).
 * @return array{signers: string[], rotation: string[], configured: string[]} Empty lists when nothing can be determined.
 */
function verified_certs( $auth = null ): array {
	$none = array(
		'signers'    => array(),
		'rotation'   => array(),
		'configured' => array(),
	);
	$auth = $auth ?? saml_auth();

	if ( ! is_object( $auth ) || ! method_exists( $auth, 'getSettings' ) ) {
		return $none;
	}

	$settings = $auth->getSettings();
	$idp_data = ( is_object( $settings ) && method_exists( $settings, 'getIdPData' ) ) ? $settings->getIdPData() : array();

	if ( ! is_array( $idp_data ) || empty( $idp_data ) ) {
		return $none;
	}

	$posted    = posted_response_document();
	$documents = array();

	if ( $posted ) {
		$documents[] = $posted;
	}

	$processed = method_exists( $auth, 'getLastResponseXML' ) ? (string) $auth->getLastResponseXML() : '';

	if ( '' !== $processed ) {
		try {
			$dom = \OneLogin\Saml2\Utils::loadXML( new \DOMDocument(), $processed );
		} catch ( \Throwable $e ) {
			$dom = null;
		}

		if ( $dom instanceof \DOMDocument ) {
			$documents[] = $dom;
		}
	}

	$found = response_signing_certs( $idp_data, $documents );

	// Only the certificates the operator named may join a binding's set
	// (operator_named_certs()). Any other extra signing certificate can
	// verify a response but is never auto-accepted or recorded (verify r2 G-03).
	$named = operator_named_certs( $idp_data );

	$found['rotation']   = $named['rotation'];
	$found['configured'] = $named['configured'];

	return $found;
}

/**
 * The configured IdP signing certificates the operator named: the first
 * (`primary`), VIP_SAML_IDP_CERT_NEW, and every signing certificate in
 * operator-supplied IdP metadata (plan 0.15.0 section 3.6,
 * decision D-M1).
 *
 * Operator-supplied metadata is the settings-screen paste and the file
 * VIP_SAML_IDP_METADATA_XML_PATH names (Config\operator_metadata_xml()); a
 * filter's metadata or file is not, and its certificates after the first stay
 * extras (verify r2 G-03). Only certificates the built
 * configuration holds can join, so a certificate the verifying configuration
 * does not use (complete VIP_SAML_IDP_* settings outrank a document) never
 * does. The set is capped at CERT_SET_MAX, primary first, then
 * VIP_SAML_IDP_CERT_NEW, then metadata certificates in configured order; one
 * past the cap is an extra, recorded alone as before.
 *
 * `rotation` holds every named certificate after the primary, so an account
 * bound under an earlier set accepts a later one (the audit label for those
 * is `rotation`, whether VIP_SAML_IDP_CERT_NEW or a metadata certificate
 * named it).
 *
 * Per-site SSO configs (per_site_mode(), not idp_scoped(): a second IdP changes
 * nothing here): metadata certificates are never named,
 * only VIP_SAML_IDP_CERT_NEW is. Each site's paste is its own, and a binding's
 * set records no site, so a second IdP whose pasted metadata copies the first
 * IdP's entityId and lists the first IdP's public certificate ahead of its own
 * would otherwise sign in as every account bound under the first IdP and add
 * its key to their sets (red team 0.15.0 V-02). There those certificates stay
 * extras (recorded alone, never widening a set), as in 0.14.0.
 *
 * @param array $idp_data php-saml `Settings::getIdPData()`.
 * @return array{primary: string, rotation: string[], configured: string[]} Fingerprints; `configured` is the primary then `rotation`.
 */
function operator_named_certs( array $idp_data ): array {
	$all      = array_keys( configured_signing_certs( $idp_data ) );
	$primary  = $all ? $all[0] : '';
	$operator = signing_cert_fingerprint( normalize_pem( env( 'VIP_SAML_IDP_CERT_NEW' ) ) );
	$named    = ( '' !== $operator && $operator !== $primary && in_array( $operator, $all, true ) ) ? array( $operator ) : array();

	foreach ( per_site_mode() ? array() : array_intersect( $all, operator_metadata_signing_certs() ) as $fingerprint ) {
		if ( $fingerprint !== $primary && ! in_array( $fingerprint, $named, true ) ) {
			$named[] = $fingerprint;
		}
	}

	$configured = array_slice( array_values( array_filter( array_merge( array( $primary ), $named ) ) ), 0, CERT_SET_MAX );

	return array(
		'primary'    => $primary,
		'rotation'   => array_values( array_diff( $configured, array( $primary ) ) ),
		'configured' => $configured,
	);
}

/**
 * The certificate fingerprints recorded with an account's binding: the set of
 * IdP signing certificates the site configured for the binding's entityId at
 * its sign-ins, one user meta row each under `_vip_saml_name_id_cert`, oldest
 * first.
 *
 * A single row, the only shape 0.9.0 wrote, is a set of one: no migration is
 * needed, and 0.8.0 never reads the key. Anything that is not a SHA-256 hex
 * fingerprint is ignored, duplicate rows count once.
 *
 * @param int $user_id Account.
 * @return string[] Fingerprints, oldest first; empty when none is recorded.
 */
function bound_certs( $user_id ) {
	$values = get_user_meta( (int) $user_id, NAME_ID_CERT_META_KEY, false );
	$set    = array();

	foreach ( is_array( $values ) ? $values : array() as $value ) {
		if ( is_string( $value ) && 1 === preg_match( '/^[0-9a-f]{64}$/', $value ) && ! in_array( $value, $set, true ) ) {
			$set[] = $value;
		}
	}

	return $set;
}

/**
 * The newest fingerprint of an account's recorded set.
 *
 * @param int $user_id Account.
 * @return string '' when none is recorded (a binding written before 0.9.1, or none).
 */
function bound_cert( $user_id ) {
	$set = bound_certs( $user_id );

	return $set ? $set[ count( $set ) - 1 ] : '';
}

/**
 * Which kind of configured certificate verified a sign-in: the primary, the
 * certificates the operator named after it (VIP_SAML_IDP_CERT_NEW and the
 * signing certificates of operator-supplied metadata, `rotation`), or an extra
 * signing certificate that only filter-supplied metadata lists, or one past
 * CERT_SET_MAX. Anything the operator did not name is an extra.
 *
 * @param array       $certs  verified_certs().
 * @param string|null $signer The certificate that verified; default the first of $certs['signers'].
 * @return string One of CERT_SOURCES; '' when no certificate verified.
 */
function cert_source( array $certs, $signer = null ) {
	$signer = $signer ?? ( $certs['signers'][0] ?? '' );

	if ( ! is_string( $signer ) || '' === $signer ) {
		return '';
	}

	if ( in_array( $signer, (array) ( $certs['rotation'] ?? array() ), true ) ) {
		return 'rotation';
	}

	return in_array( $signer, (array) ( $certs['configured'] ?? array() ), true ) ? 'primary' : 'metadata_extra';
}

/**
 * The fingerprints a verified sign-in records: every certificate the site
 * configures for the verifying IdP, then the one that signed, last.
 *
 * A metadata extra that signed is recorded alone (decision
 * D8): it never brings the primary or the rotation certificate into a set,
 * and a set never gains one. An account first bound under an extra is
 * therefore refused `idp_cert_mismatch` when the IdP later signs with the
 * primary, and an operator rebinds it.
 *
 * @param array       $certs  verified_certs().
 * @param string|null $signer The certificate that verified; default the first of $certs['signers'].
 * @return string[] Empty when no certificate verified.
 */
function certs_to_record( array $certs, $signer = null ) {
	$signer = $signer ?? ( $certs['signers'][0] ?? '' );

	if ( '' === $signer ) {
		return array();
	}

	if ( 'metadata_extra' === cert_source( $certs, $signer ) ) {
		return array( $signer );
	}

	$others = array_diff( (array) ( $certs['configured'] ?? array() ), array( $signer ) );

	return array_values( array_merge( $others, array( $signer ) ) );
}

/**
 * A certificate set as it is recorded: the SHA-256 hex fingerprints of the
 * list, each once, the last CERT_SET_MAX of them, the certificate that
 * verified last.
 *
 * @param string|array $fingerprints SHA-256 hex, or a list.
 * @return string[]
 */
function cert_list( $fingerprints ) {
	$list = array_values(
		array_unique(
			array_filter(
				(array) $fingerprints,
				static fn( $fp ) => is_string( $fp ) && 1 === preg_match( '/^[0-9a-f]{64}$/', $fp )
			)
		)
	);

	return array_slice( $list, -CERT_SET_MAX );
}

/**
 * Record the certificates a binding is made under, once: the first is added
 * unique then the rest, so two requests verified by different certificates
 * cannot both win. Only under the account lock, and it stops at the lock's
 * deadline (lock_deadline_passed()).
 *
 * @param int          $user_id      Account.
 * @param string|array $fingerprints SHA-256 hex, or a list with the certificate that verified last; empty records nothing.
 * @return bool Whether this call recorded the set, or the set already holds the certificate that verified (the last one).
 */
function record_cert( $user_id, $fingerprints ) {
	$list = cert_list( $fingerprints );

	if ( ! $list || lock_deadline_passed( $user_id ) ) {
		return false;
	}

	if ( add_binding_row( $user_id, NAME_ID_CERT_META_KEY, $list[0], true ) ) {
		foreach ( array_slice( $list, 1 ) as $fingerprint ) {
			if ( lock_deadline_passed( $user_id ) ) {
				return false;
			}

			add_binding_row( $user_id, NAME_ID_CERT_META_KEY, $fingerprint, false );
		}
	}

	return in_array( $list[ count( $list ) - 1 ], bound_certs( $user_id ), true );
}

/**
 * Change an account's recorded set to $kept: delete the rows that left it,
 * add the new ones. Rows that stay are not touched. Only under the account
 * lock, and it stops at the lock's deadline (lock_deadline_passed()).
 *
 * @param int      $user_id Account.
 * @param string[] $held    The set as read.
 * @param string[] $kept    The set to hold.
 * @return bool Whether every statement was issued; false when the deadline stopped it.
 */
function apply_cert_set( $user_id, array $held, array $kept ) {
	foreach ( array_diff( $held, $kept ) as $dropped ) {
		if ( lock_deadline_passed( $user_id ) ) {
			return false;
		}

		delete_user_meta( (int) $user_id, NAME_ID_CERT_META_KEY, $dropped );
	}

	foreach ( array_diff( $kept, $held ) as $added ) {
		if ( lock_deadline_passed( $user_id ) ) {
			return false;
		}

		add_binding_row( $user_id, NAME_ID_CERT_META_KEY, $added, false );
	}

	return true;
}

/**
 * What a sign-in that the NameID check accepted means for the rows recorded
 * with the account's binding: the certificates it was made under, the IdP,
 * the logout index row. Pure: no write and no audit line, so it can be run on
 * the cached user meta first and again on the rows read under the account
 * lock (refresh_bound_account()).
 *
 * The decision, in order (see the file header):
 *
 * - Per-site SSO configs (idp_scoped()): a binding recorded under another IdP
 *   is refused `identity_mismatch` with `mismatch` `idp`. The caller refuses
 *   that on the cached rows before it gets here; this is the same rule for
 *   the rows read again under the lock.
 * - No fingerprint recorded: the configured set is recorded, the verifying
 *   certificate last (nothing when none can be determined). A metadata extra
 *   that verified is recorded alone (certs_to_record()).
 * - The entityId changed (single site or network mode, an IdP migration): the
 *   set is written again by the same rule. With no verifying certificate
 *   determined it is refused `idp_cert_mismatch` and nothing changes
 *   (0.12.1 deleted the set and accepted).
 * - No verifying certificate determined: refused `idp_cert_mismatch`.
 * - A verifying certificate is in the recorded set, or is a rotation
 *   certificate (VIP_SAML_IDP_CERT_NEW; never an extra signing certificate
 *   from pasted metadata): accepted. Otherwise refused `idp_cert_mismatch`.
 *   A set that holds none of the configured primary and rotation certificates
 *   was recorded under a metadata extra: it accepts only the certificates it
 *   holds, so the rotation certificate is refused there too.
 * - A sign-in accepted on the primary or the rotation certificate unions the
 *   primary and rotation certificates the site configures now into the set,
 *   capped at CERT_SET_MAX with the oldest dropped; a change to the set is
 *   audited `identity_binding_rotated`. A rollback to a certificate the site
 *   configured at an earlier sign-in is therefore accepted, and a copied
 *   entityId with a certificate the site never configured for the binding is
 *   not. A sign-in accepted on a metadata extra already in the set adds
 *   nothing to it.
 * - The verifying IdP is recorded when none is, or (one IdP, so never
 *   compared) when it has changed.
 * - The logout index row of the bound hash is added when it is missing.
 *
 * @param array  $stored stored_binding() of the account, state 'bound'.
 * @param string $idp    The verifying IdP's entityId.
 * @param array  $certs  verified_certs().
 * @return array{refuse: string, extra: array, certs: string[], idp: string, index: bool, rotated: bool, write: bool, cert_source: string}
 *         `refuse` is '' or the refuse() reason with `extra` its detail; `certs` the certificate set to hold;
 *         `idp` the entityId to record, '' for no change; `index` whether the logout index row is missing;
 *         `rotated` whether a changed set is audited `identity_binding_rotated`; `write` whether anything differs
 *         from what is stored; `cert_source` the kind of certificate the decision was made on (cert_source()),
 *         '' when none was determined.
 */
function refresh_decision( array $stored, string $idp, array $certs ): array {
	$decision = array(
		'refuse'      => '',
		'extra'       => array(),
		'certs'       => array(),
		'idp'         => '',
		'index'       => false,
		'rotated'     => false,
		'write'       => false,
		'cert_source' => '',
	);
	$signers  = array_values( (array) ( $certs['signers'] ?? array() ) );
	$held     = isset( $stored['certs'] ) ? (array) $stored['certs'] : ( '' !== (string) ( $stored['cert'] ?? '' ) ? array( (string) $stored['cert'] ) : array() );
	$first    = $signers ? $signers[0] : '';
	$was      = (string) ( $stored['idp'] ?? '' );
	$scoped   = idp_scoped();

	if ( idp_differs( $was, $idp ) ) {
		$decision['refuse'] = 'identity_mismatch';
		$decision['extra']  = array( 'mismatch' => 'idp' );

		return $decision;
	}

	$kept   = $held;
	$signer = $first;

	if ( ! $held ) {
		if ( '' !== $first ) {
			$kept = array_slice( certs_to_record( $certs ), -CERT_SET_MAX );
		}
	} elseif ( '' !== $was && '' !== $idp && ! hash_equals( $was, $idp ) && ! $scoped ) {
		// A set is never dropped on an entityId alone: with no certificate determined there is nothing to move it to.
		if ( '' === $first ) {
			$decision['refuse'] = 'idp_cert_mismatch';

			return $decision;
		}

		$kept = array_slice( certs_to_record( $certs ), -CERT_SET_MAX );
	} else {
		$accepted = array_values( array_intersect( $signers, $held ) );

		// A set that holds none of the certificates the operator names (the primary, VIP_SAML_IDP_CERT_NEW) was
		// recorded under a metadata extra, alone. It accepts only what it holds: the rotation certificate does not
		// open it, and the primary is not in it, so both are refused until an operator rebinds the account
		// (review 0.13.0 Q3). Derived from the configuration, never from a stored flag.
		$extra_only = ! array_intersect( $held, (array) ( $certs['configured'] ?? array() ) );

		if ( ! $accepted && ! $extra_only ) {
			$accepted = array_values( array_intersect( $signers, (array) ( $certs['rotation'] ?? array() ) ) );
		}

		if ( ! $accepted ) {
			$decision['refuse'] = 'idp_cert_mismatch';

			return $decision;
		}

		// Held entries the configuration no longer names come first, so the cap drops the oldest of them. A metadata
		// extra is in $held already and brings nothing with it, so the set stays as it is.
		$signer = $accepted[0];
		$wanted = certs_to_record( $certs, $signer );
		$kept   = array_slice( array_values( array_merge( array_diff( $held, $wanted ), $wanted ) ), -CERT_SET_MAX );

		$decision['rotated'] = (bool) ( array_diff( $kept, $held ) || array_diff( $held, $kept ) );
	}

	$decision['certs']       = array_values( $kept );
	$decision['cert_source'] = cert_source( $certs, $signer );
	$decision['idp']         = ( '' !== $idp && $was !== $idp ) ? $idp : '';
	$decision['index']       = ! ( $stored['indexed'] ?? true );
	$decision['write']       = (bool) ( array_diff( $kept, $held ) || array_diff( $held, $kept ) || '' !== $decision['idp'] || $decision['index'] );

	return $decision;
}

/**
 * Write what refresh_decision() decided: the IdP row, the certificate set,
 * the logout index row, then the `identity_binding_rotated` line. Never call
 * it without the account's lock (with_binding_lock()): $stored must be the
 * rows read under that lock and $decision the decision made on them.
 *
 * The add-unique readbacks stay (record_idp(), record_cert()): with the lock
 * held nothing else writes these rows, so a readback that fails means a
 * writer outside the lock, and the caller refuses.
 *
 * The lock's deadline is checked before every write statement
 * (lock_deadline_passed()): past it nothing further is
 * written and the return value is false.
 *
 * @param int    $user_id  Account.
 * @param array  $stored   stored_binding() read under the lock.
 * @param array  $decision refresh_decision() of $stored.
 * @param string $source   One of SOURCES for an index row written with its time; '' writes the plain marker.
 * @return bool Whether the rows are now as decided.
 */
function apply_refresh( $user_id, array $stored, array $decision, $source = '' ) {
	$user_id = (int) $user_id;
	$held    = array_values( (array) ( $stored['certs'] ?? array() ) );
	$kept    = array_values( (array) ( $decision['certs'] ?? array() ) );
	$idp     = (string) ( $decision['idp'] ?? '' );
	$hash    = (string) ( $stored['hash'] ?? '' );

	if ( '' !== $idp ) {
		if ( lock_deadline_passed( $user_id ) ) {
			return false;
		}

		if ( ! idp_scoped() ) {
			// One IdP, never compared: the row follows the sign-in. Replaced by the value read under the lock, so
			// a statement that lands late changes no row another request wrote since.
			if ( ! set_row( $user_id, NAME_ID_IDP_META_KEY, $idp ) ) {
				return false;
			}
		} elseif ( ! record_idp( $user_id, $idp ) ) {
			return false;
		}
	}

	if ( array_diff( $kept, $held ) || array_diff( $held, $kept ) ) {
		if ( ! ( $held ? apply_cert_set( $user_id, $held, $kept ) : record_cert( $user_id, $kept ) ) ) {
			return false;
		}
	}

	if ( ! empty( $decision['index'] ) && '' !== $hash ) {
		if ( lock_deadline_passed( $user_id ) ) {
			return false;
		}

		add_binding_row( $user_id, NAME_ID_KEY_PREFIX . $hash, in_array( $source, SOURCES, true ) ? $source . ':' . time() : '1', true );
	}

	if ( ! empty( $decision['rotated'] ) ) {
		$data = array( 'user_id' => $user_id );

		if ( in_array( $decision['cert_source'] ?? '', CERT_SOURCES, true ) ) {
			$data['cert_source'] = $decision['cert_source'];
		}

		log_event( 'identity_binding_rotated', $data );
	}

	return true;
}

/**
 * Hold a bound account's sign-in to the rows recorded with its binding, and
 * bring them up to date: decide first, lock only when there is something to
 * write (plan 0.13.0 section 3.1).
 *
 * - The decision (refresh_decision()) is made on the cached user meta. A
 *   refusal refuses before any write.
 * - Nothing to write, or $write false (a transient NameID on an account that
 *   has a binding): return. No lock, no statement. That is every ordinary
 *   sign-in of a bound account.
 * - Something to write: under the account lock the binding is read again. An
 *   account no longer bound to the same NameID is `changed`; otherwise the
 *   decision is made again on the fresh rows and applied (apply_refresh()).
 * - The closure only returns a result. A refusal is raised here, after the
 *   lock is released, so wp_die() never runs inside a locked section.
 * - Lock busy, `changed`, or a write that did not hold: refused
 *   `identity_mismatch` with `detail` `binding_busy` (`store_unavailable`
 *   when the lock table could not decide). The person signs in again.
 * - A request that lost its lock while it wrote (lost_binding_lock())
 *   is refused `binding_busy` too, whatever it managed to
 *   write, after reconcile_lost_lock() has taken back the rows it added late
 * and an index row it may have left on an account that is
 *   no longer bound to this NameID.
 * - A binding row with no logout index row has the NameID's claim settled
 *   under the lock before it is made whole (the existing claim statements,
 *   on this path only). A NameID another account claims: the binding row is
 *   removed and the sign-in refused `identity_mismatch`, `binding_duplicate`.
 * - A claim that is nobody's means no binding write stands behind the row
 *   (a write that completes always holds its claim), so the account is
 *   unbound and gets the rules of an unbound account (verify 0.13.0 r2
 *   V2-02). One a first login may not bind, an administrator-level account
 *   in strict mode (unbound_refused()): the row is removed, nothing is
 *   claimed, and the sign-in is refused `unbound_privileged`, so an
 *   operator's unbind is not undone by a row that landed after it. Any other
 *   account: this sign-in binds the NameID as a first login would, under the
 *   same two checks (the held check and the claim, write_binding_locked()),
 *   and the row it finds is the binding row; a NameID another account holds
 *   removes the row and refuses `binding_duplicate`. A row bound this way
 *   gets one `identity_bound` line, `source` `first_login`, `settled` true.
 * - A claim the store could not read decides nothing (verify 0.13.0 r3
 *   V3-01): for an account a first login may not bind, the
 *   row stays and the sign-in is refused `store_unavailable`. A read error
 *   never removes a row and never accepts.
 *
 * @param int    $user_id Account.
 * @param array  $stored  stored_binding() of the account, state 'bound', bound to this sign-in's NameID.
 * @param string $idp     The verifying IdP's entityId.
 * @param array  $certs   verified_certs().
 * @param bool   $write   Whether this sign-in may write; false decides the same and writes nothing.
 */
function refresh_bound_account( $user_id, array $stored, $idp, array $certs, $write = true ) {
	$user_id  = (int) $user_id;
	$idp      = (string) $idp;
	$decision = refresh_decision( $stored, $idp, $certs );

	if ( '' !== $decision['refuse'] ) {
		refuse( $decision['refuse'], $user_id, $decision['extra'] );
	}

	if ( ! $write || ! $decision['write'] ) {
		return;
	}

	$hash = (string) ( $stored['hash'] ?? '' );

	last_write_failure( '' );
	lock_residue( $user_id, false );

	// What reconcile_lost_lock() takes back if this request turns out to be late: the rows it adds from here on.
	lock_residue( $user_id, array( 'hash' => $hash ) );

	$outcome = with_binding_lock(
		$user_id,
		static function () use ( $user_id, $hash, $idp, $certs ) {
			$fresh = stored_binding( $user_id );

			if ( 'bound' !== $fresh['state'] || '' === $hash || ! hash_equals( $fresh['hash'], $hash ) ) {
				return 'changed';
			}

			$again = refresh_decision( $fresh, $idp, $certs );

			if ( '' !== $again['refuse'] ) {
				return $again;
			}

			if ( ! $again['write'] ) {
				return 'done';
			}

			// A binding row with no logout index row was not written whole: a binding older than the index, or the
			// one row a late request landed with no reconcile after it. Such a row may have no claim behind it, so
			// the claim is settled before the row is made whole: this account's already, or free
			// and taken now, goes on. Another account's means the NameID is that account's: this account's binding
			// row is removed with what is recorded with it, by the values read under this lock, and the sign-in is
			// refused. A store that cannot say whether the claim can be taken refuses and changes nothing.
			//
			// A claim that is nobody's: no write that completed stands behind the row, so the account is unbound
			// and the rules of an unbound account apply (verify 0.13.0 r2 V2-02, V2-05).
			if ( $again['index'] ) {
				if ( lock_deadline_passed( $user_id ) ) {
					return 'changed';
				}

				$scope = claim_scope( $idp );
				$kept  = name_id_key( claim_scope( bound_idp( $user_id ) ), $hash );

				// An account a first login may not bind. The claim is read and never taken: a request that
				// dies or runs late in here leaves no claim that would make the row look backed next time.
				// A claim read as this account's makes the row whole. A claim that could not be read decides
				// nothing (verify 0.13.0 r3 V3-01): the row may hold its claim, so it stays,
				// nothing is written, and the sign-in is refused `store_unavailable`. Only a claim the store
				// did read, as nobody's or as another account's, removes the row.
				if ( unbound_refused( $user_id ) ) {
					$readable = false;
					$owner    = name_id_owner( $scope, $hash, $readable );

					if ( null !== $owner && $owner['user_id'] === $user_id ) {
						return apply_refresh( $user_id, $fresh, $again ) ? 'done' : 'changed';
					}

					if ( true !== $readable ) {
						return 'unavailable';
					}

					if ( ! remove_binding_rows( $user_id, array( $hash ), $kept ) ) {
						return 'changed';
					}

					return null === $owner ? 'unbound' : 'unbacked';
				}

				$claim = claim_binding( $user_id, $hash, $scope );

				if ( 'duplicate' === $claim ) {
					// No claim is released: the one behind this NameID is the other account's, and stays.
					return remove_binding_rows( $user_id, array( $hash ), $kept ) ? 'unbacked' : 'changed';
				}

				if ( CLAIMED !== $claim && ALREADY_OWNED !== $claim ) {
					return 'unavailable';
				}

				// The claim was free: this is a first login in all but the binding row, so it gets the held
				// check a first login gets (write_binding_locked()), for a holder no claim row records (off
				// mode's index). Held: the row goes, then the claim taken a moment ago, and only that one.
				if ( CLAIMED === $claim && binding_held_by_other( $user_id, $hash, $idp ) ) {
					if ( ! remove_binding_rows( $user_id, array( $hash ), $kept ) || lock_deadline_passed( $user_id ) ) {
						return 'changed';
					}

					release_exact_claim( $user_id, $hash, $scope );

					return 'unbacked';
				}

				// The claim was nobody's and is this account's now: the row that had no binding behind it is
				// one from here on. Said in the audit log once the lock is released.
				if ( CLAIMED === $claim ) {
					return apply_refresh( $user_id, $fresh, $again ) ? 'settled' : 'changed';
				}
			}

			return apply_refresh( $user_id, $fresh, $again ) ? 'done' : 'changed';
		}
	);

	// Late: another request may have taken the lock over and changed the account under this one's writes.
	if ( lost_binding_lock( $user_id ) ) {
		reconcile_lost_lock( $user_id, $hash );
		refuse( 'identity_mismatch', $user_id, array( 'detail' => 'binding_busy' ) );
	}

	if ( is_array( $outcome ) ) {
		refuse( $outcome['refuse'], $user_id, $outcome['extra'] );
	}

	if ( 'done' === $outcome ) {
		return;
	}

	// The settlement bound the account: its binding row had no claim behind it (the one row a late request landed
	// after an operator's unbind, say) and this sign-in took the claim and made the row whole, as a first login
	// binds an account with no row. One `identity_bound` line, `settled` true, so an operator sees an unbind
	// undone (verify 0.13.0 r3 V3-03). Written here, after the lost-lock check above: a request
	// that ran late is refused and writes no line.
	if ( 'settled' === $outcome ) {
		signin_path( 'settled' );

		log_event(
			'identity_bound',
			array(
				'user_id' => $user_id,
				'source'  => 'first_login',
				'settled' => true,
			)
		);

		return;
	}

	// No claim stood behind the row and a first login may not bind this account: the row is gone, the account is
	// unbound, and it is refused as an unbound administrator-level account is.
	if ( 'unbound' === $outcome ) {
		refuse( 'unbound_privileged', $user_id );
	}

	// The NameID is another account's: the row that named it here is gone, and this sign-in is refused as a duplicate.
	if ( 'unbacked' === $outcome ) {
		refuse( 'identity_mismatch', $user_id, array( 'detail' => 'binding_duplicate' ) );
	}

	refuse( 'identity_mismatch', $user_id, array( 'detail' => ( 'unavailable' === $outcome || 'store_unavailable' === last_write_failure() ) ? 'store_unavailable' : 'binding_busy' ) );
}

/**
 * Whether an account with no binding is refused instead of bound at a
 * sign-in: administrator-level in strict mode (`unbound_privileged`). Every
 * other account is bound to the NameID it signs in with (`first_login`).
 *
 * @param int $user_id Account.
 * @return bool
 */
function unbound_refused( $user_id ) {
	if ( MODE_STRICT !== binding_mode() ) {
		return false;
	}

	$user = get_userdata( (int) $user_id );

	return $user instanceof \WP_User && is_privileged( $user );
}

/**
 * VIP_SAML_IDENTITY_BINDING=off: the stored NameID, its logout index row and
 * the IdP follow the sign-in, as they did in 0.6.0 (Security\index_name_id(),
 * `set_logged_in_cookie`).
 *
 * The rows are compared on the cached user meta first; a sign-in that would
 * change none takes no lock and issues no statement. One that would runs
 * under the account lock and reads them again there. Off mode enforces
 * nothing and the session already exists, so a lock that is not free skips
 * the write and the next sign-in does it. A request that runs into its lock's
 * deadline stops writing; the next sign-in finishes the rows. Each statement
 * replaces the value read under the lock (a compare-and-swap) or adds a row
 * where none was read, so the one statement a stalled request can land late
 * does not change a row the request that took the lock over wrote;
 *a row it added is taken back under a fresh lock, by its
 * meta ID, when the account no longer follows this NameID.
 *
 * @param int    $user_id Account that signed in.
 * @param string $hash    name_id_hash() of the NameID and Format it signed in with.
 * @param string $idp     The verifying IdP's entityId; '' records none.
 * @return bool Whether the rows are now this sign-in's.
 */
function follow_sign_in( $user_id, $hash, $idp = '' ) {
	$user_id = (int) $user_id;
	$idp     = is_string( $idp ) ? $idp : '';

	if ( $user_id < 1 || ! is_string( $hash ) || 1 !== preg_match( '/^[0-9a-f]{64}$/', $hash ) ) {
		return false;
	}

	$current = static function () use ( $user_id, $hash, $idp ) {
		return array( $hash ) === array_values( array_unique( binding_rows( $user_id ) ) )
			&& '1' === (string) get_user_meta( $user_id, NAME_ID_KEY_PREFIX . $hash, true )
			&& ( '' === $idp || bound_idp( $user_id ) === $idp );
	};

	if ( $current() ) {
		return true;
	}

	lock_residue( $user_id, false );

	$followed = with_binding_lock(
		$user_id,
		static function () use ( $user_id, $hash, $idp ) {
			$rows = array_values( array_unique( binding_rows( $user_id ) ) );

			// The index row of a NameID the account no longer signs in with: by the value read under this lock.
			foreach ( $rows as $previous ) {
				if ( $previous !== $hash && ! delete_rows_read( $user_id, NAME_ID_KEY_PREFIX . $previous ) ) {
					return false;
				}
			}

			// Every statement below replaces the value read under this lock, or adds a row where none was read, so
			// one that lands late cannot change a row another request wrote since.
			if ( array( $hash ) !== $rows && ! set_row( $user_id, NAME_ID_META_KEY, $hash ) ) {
				return false;
			}

			if ( '1' !== (string) get_user_meta( $user_id, NAME_ID_KEY_PREFIX . $hash, true ) && ! set_row( $user_id, NAME_ID_KEY_PREFIX . $hash, '1' ) ) {
				return false;
			}

			// The IdP follows the sign-in too, so a per-site logout lookup stays scoped.
			if ( '' !== $idp && bound_idp( $user_id ) !== $idp ) {
				note_additional_idp( $idp );
			}

			if ( '' !== $idp && bound_idp( $user_id ) !== $idp && ! set_row( $user_id, NAME_ID_IDP_META_KEY, $idp ) ) {
				return false;
			}

			return true;
		}
	);

	if ( ! lost_binding_lock( $user_id ) ) {
		lock_residue( $user_id, false );

		return true === $followed;
	}

	// Late: the rows this request added go, by meta ID, unless the account still follows this NameID (then the
	// next sign-in finishes them). One more lock, once; busy means they stay until that sign-in.
	$residue = lock_residue( $user_id );

	lock_residue( $user_id, false );

	if ( is_array( $residue ) && ! empty( $residue['rows'] ) ) {
		with_binding_lock(
			$user_id,
			static function () use ( $user_id, $hash, $residue ) {
				if ( array( $hash ) === array_values( array_unique( binding_rows( $user_id ) ) ) ) {
					return true;
				}

				return take_back_rows( $user_id, $residue, array( NAME_ID_META_KEY, NAME_ID_KEY_PREFIX . $hash, NAME_ID_IDP_META_KEY ) );
			}
		);
	}

	return false;
}

/**
 * Whether an account is administrator-level now, or will be once this
 * sign-in's role mapping is applied (Users\mapping_grants_admin(), which
 * reads the mapping and writes nothing). The strict binding checks run at 8
 * and 19, before reapply_roles_on_login() (20) writes roles, so they ask
 * this rather than is_privileged() alone (red team 0.15.0 V-01). With no
 * attributes passed, the validated assertion's are read.
 *
 * @param \WP_User $user       Account.
 * @param array    $attributes SAML attributes of this sign-in.
 * @return bool
 */
function privileged_after_sign_in( \WP_User $user, array $attributes ) {
	if ( is_privileged( $user ) ) {
		return true;
	}

	if ( array() === $attributes ) {
		$attributes = asserted_attributes();
	}

	return \WPVIP\SSO\Users\mapping_grants_admin( $user, $attributes );
}

/**
 * Whether an account is administrator-level, so SSO may not bind it on
 * first sight in strict mode.
 *
 * True when the account holds any ADMIN_LEVEL_CAPS capability on the current
 * site (a role or a user-level grant), is a Super Admin on multisite, or, on
 * multisite, holds on any other site a role that is `administrator` or that
 * grants an administrator-level capability here, or such a capability
 * directly. Other sites are read from the account's own `*capabilities` user
 * meta (already in the object cache with the rest of its meta): no query, no
 * get_blogs_of_user(), no switch_to_blog(). A role defined only on another
 * site and unknown here is not recognized; the filter below covers that.
 *
 * Not memoized: role mapping can change an account's roles during a sign-in.
 *
 * @param \WP_User $user Account.
 * @return bool
 */
function is_privileged( \WP_User $user ) {
	$privileged = holds_admin_level_cap( $user )
		|| ( is_multisite() && is_super_admin( $user->ID ) )
		|| holds_admin_role_elsewhere( $user );

	/**
	 * Whether an account is administrator-level for account binding. A site
	 * can only add to the built-in test (a role or capability this plugin
	 * does not know about): a callback returning false is ignored, so a
	 * mistake cannot make an administrator bind on first sight.
	 *
	 * @param bool     $privileged The built-in result.
	 * @param \WP_User $user       Account.
	 */
	$filtered = apply_filters( 'vip_sso_identity_is_privileged', $privileged, $user );

	return $privileged || true === $filtered;
}

/**
 * Whether the account holds an administrator-level capability on the current site.
 *
 * @param \WP_User $user Account.
 * @return bool
 */
function holds_admin_level_cap( \WP_User $user ) {
	foreach ( ADMIN_LEVEL_CAPS as $cap ) {
		if ( $user->has_cap( $cap ) ) {
			return true;
		}
	}

	return false;
}

/**
 * Multisite: whether the account is an administrator-level account on any
 * site, read from its `{prefix}capabilities` and `{prefix}{id}_capabilities`
 * user meta by WordPress core's rule, the one the census confirm uses
 * (Census\confirms_admin_level()): a role key holds the role whatever its
 * value (WP_User::get_role_caps()), so `administrator => false` is
 * privileged; a capability key grants when its value is not empty
 * (WP_User::has_cap()). Through verify 0.14.0 r3 a role stored empty was
 * skipped here (V3-01).
 *
 * @param \WP_User $user Account.
 * @return bool
 */
function holds_admin_role_elsewhere( \WP_User $user ) {
	if ( ! is_multisite() ) {
		return false;
	}

	$meta = get_user_meta( $user->ID );

	foreach ( is_array( $meta ) ? array_keys( $meta ) : array() as $key ) {
		if ( 1 !== preg_match( '/^[A-Za-z0-9_]+capabilities$/', (string) $key ) ) {
			continue;
		}

		$caps = get_user_meta( $user->ID, $key, true );

		foreach ( is_array( $caps ) ? $caps : array() as $name => $granted ) {
			if ( 'administrator' === $name || grants_admin( array( (string) $name ) ) || ( ! empty( $granted ) && in_array( $name, ADMIN_LEVEL_CAPS, true ) ) ) {
				return true;
			}
		}
	}

	return false;
}

/**
 * Every binding row an account has. One in the normal case; more than one
 * is a conflict (two requests both inserted).
 *
 * @param int $user_id Account.
 * @return string[]
 */
function binding_rows( $user_id ) {
	$rows   = get_user_meta( (int) $user_id, NAME_ID_META_KEY, false );
	$hashes = array();

	foreach ( is_array( $rows ) ? $rows : array() as $row ) {
		if ( is_scalar( $row ) && '' !== (string) $row ) {
			$hashes[] = (string) $row;
		}
	}

	return $hashes;
}

/**
 * An account's binding, read from its user meta (the cached copy WP_User
 * construction filled; no query of its own).
 *
 * `source` and `at` come from the logout index row's value: `<source>:<unix
 * time>` for a binding 0.6.1 wrote, anything else (the `1` older versions
 * wrote) is `legacy` with `at` 0, so a binding that predates account binding
 * can be listed and reviewed.
 *
 * `idp` is the entityId of the IdP configuration the binding was made under
 * (bound_idp()), '' when none is recorded; `cert` is the SHA-256 fingerprint
 * of the newest IdP signing certificate recorded (bound_cert()), '' when none, and
 * `certs` the whole recorded set, oldest first (bound_certs()). `indexed` is
 * whether the logout index row of the bound hash exists, whatever its value.
 *
 * @param int $user_id Account.
 * @return array{state: string, hash: string, source: string, at: int, idp: string, cert: string, certs: string[], indexed: bool}
 *         `state` is 'none', 'bound', or 'conflict' (more than one row);
 *         `hash`, `source`, `at`, `idp`, `cert` and `indexed` are empty/0/false unless 'bound'.
 */
function stored_binding( $user_id ) {
	$rows = binding_rows( $user_id );

	if ( ! $rows ) {
		return array(
			'state'   => 'none',
			'hash'    => '',
			'source'  => '',
			'at'      => 0,
			'idp'     => '',
			'cert'    => '',
			'certs'   => array(),
			'indexed' => false,
		);
	}

	if ( count( $rows ) > 1 ) {
		return array(
			'state'   => 'conflict',
			'hash'    => '',
			'source'  => '',
			'at'      => 0,
			'idp'     => '',
			'cert'    => '',
			'certs'   => array(),
			'indexed' => false,
		);
	}

	$index  = get_user_meta( (int) $user_id, NAME_ID_KEY_PREFIX . $rows[0], true );
	$source = 'legacy';
	$at     = 0;

	if ( is_scalar( $index ) && 1 === preg_match( '/^(created|first_login|operator|approved):(\d+)$/', (string) $index, $match ) ) {
		$source = $match[1];
		$at     = (int) $match[2];
	}

	$certs = bound_certs( $user_id );

	return array(
		'state'   => 'bound',
		'hash'    => $rows[0],
		'source'  => $source,
		'at'      => $at,
		'idp'     => bound_idp( $user_id ),
		'cert'    => $certs ? $certs[ count( $certs ) - 1 ] : '',
		'certs'   => $certs,
		'indexed' => is_scalar( $index ) && '' !== (string) $index,
	);
}

/**
 * When an operator's approval of the account's next sign-in expires, or 0
 * when there is none, it has expired, or the stored value is not a Unix
 * time. Read only.
 *
 * @param int $user_id Account.
 * @return int
 */
function pending_approval( $user_id ) {
	$value = get_user_meta( (int) $user_id, APPROVAL_META, true );

	if ( ! is_scalar( $value ) || ! ctype_digit( (string) $value ) ) {
		return 0;
	}

	return (int) $value > time() ? (int) $value : 0;
}

/**
 * Another account that already holds a binding to this NameID, so one
 * identity maps to one account and the logout lookup (which returns the first
 * match) is unambiguous.
 *
 * One query, on the indexed `_vip_saml_nid_<hash>` key the logout lookup
 * uses, and only when a binding is about to be written: never on a sign-in of
 * an account that is already bound. With per-site SSO configs (idp_scoped())
 * the same NameID under another IdP is another identity, so a holder counts
 * only when it was bound under this IdP or records none. An account with a
 * binding row but no index row (not yet migrated) is not found.
 *
 * @param int    $user_id The account about to be bound.
 * @param string $hash    name_id_hash() of the NameID and Format.
 * @param string $idp     entityId of the IdP configuration; '' when none.
 * @return int The other account's ID, or 0 when none holds it.
 */
function binding_held_by_other( $user_id, $hash, $idp = '' ) {
	$holders = get_users(
		array(
			'meta_key' => NAME_ID_KEY_PREFIX . $hash, // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_key -- indexed column, as the logout lookup.
		'number'       => 3,
		'fields'       => 'ID',
		'blog_id'      => 0, // user meta is global.
		)
	);

	foreach ( is_array( $holders ) ? $holders : array() as $holder ) {
		$holder = (int) $holder;

		if ( $holder === (int) $user_id ) {
			continue;
		}

		if ( ! idp_scoped() ) {
			return $holder;
		}

		// One identity is one NameID under one IdP: a holder bound under another IdP is another identity. A holder
		// that records none is the primary's with several IdPs on one scope, and everyone's per site.
		if ( ! idp_differs( bound_idp( $holder ), (string) $idp ) ) {
			return $holder;
		}
	}

	return 0;
}

/**
 * Bind an account to a NameID hash.
 *
 * Four guards, in order. The account lock (with_binding_lock()) serializes
 * every binding write and removal of this account: a request that cannot take
 * it refuses with `binding_busy` and writes nothing. The held
 * check (binding_held_by_other()) refuses a NameID another account's user
 * meta already holds. The claim (claim_binding()) is the atomic
 * one across accounts: a unique-key row per NameID in the plugin's own table,
 * so of two accounts racing past the held check exactly one proceeds and the
 * other returns false with last_write_failure() `duplicate`. A claim or lock
 * that cannot be taken or checked refuses with `store_unavailable`. Then the
 * write is add-unique then verify: add_user_meta() with $unique does not hold
 * a database constraint (usermeta has none), so after the insert the rows are
 * read back, and exactly one row equal to $hash means this call won. With the
 * lock held no other request of this account is writing; a second row can
 * only come from a writer outside the lock (an expired lock, data an older
 * plugin wrote), and returns false so the caller refuses (fail closed) and
 * clears the account, see enforce_binding(). A write that fails after it
 * inserted the claim gives that claim back unless the account holds the hash;
 * a request that only found the claim already its account's gives back nothing.
 *
 * A holder that outlives its lock yields (plan 0.13.0 section
 * 3.2): every write statement is preceded by lock_deadline_passed(), and a
 * write that lost its lock is settled by reconcile_lost_lock(), which never
 * runs the conflict cleanup. The return value is then what the rows show
 * under a fresh lock, and a false comes with last_write_failure()
 * `binding_busy`.
 *
 * Also writes the logout index row `_vip_saml_nid_<hash>` with the source and
 * the time, the IdP the binding is made under (record_idp(), when $idp is
 * given), and the `identity_bound` audit line. With per-site SSO configs a
 * lost race for the IdP row fails the write like a lost race for the hash.
 *
 * @param int    $user_id Account.
 * @param string $hash    name_id_hash() of the NameID and Format.
 * @param string $source  One of SOURCES.
 * @param bool   $replace Remove an existing binding (and its index and IdP rows) first.
 * @param string $idp     entityId of the IdP configuration (verified_idp()); '' records none.
 * @param string|string[] $cert SHA-256 fingerprint of the IdP signing certificate that verified the sign-in, or the
 *                        set to record with it last (certs_to_record()); '' or [] records none (an operator's
 *                        `bind --name-id` has no response). A lost race for the cert rows fails the write.
 * @param string          $cert_source One of CERT_SOURCES for the `identity_bound` line (cert_source()); '' or anything else adds none.
 * @return bool Whether the account is now bound to exactly $hash by this call. False, with nothing changed, when
 *         the account lock is not free or another account already holds this NameID (binding_held_by_other()).
 */
function write_binding( $user_id, $hash, $source, $replace = false, $idp = '', $cert = '', $cert_source = '' ) {
	$user_id = (int) $user_id;

	last_write_failure( '' );

	if ( $user_id < 1 || ! is_string( $hash ) || 1 !== preg_match( '/^[0-9a-f]{64}$/', $hash ) || ! in_array( $source, SOURCES, true ) ) {
		return false;
	}

	$written = with_binding_lock(
		$user_id,
		static function () use ( $user_id, $hash, $source, $replace, $idp, $cert, $cert_source ) {
			$written = write_binding_locked( $user_id, $hash, $source, $replace, $idp, $cert, $cert_source );

			// An operator's explicit binding supersedes an approval left over from before it. Under the same lock
			// as the write, so no sign-in can claim the approval in between.
			if ( $written && 'operator' === $source ) {
				// The rows read under this lock, by value: an approval given after a stall is not this one's to remove.
				if ( ! delete_rows_read( $user_id, APPROVAL_META ) || ! delete_rows_read( $user_id, APPROVAL_IDP_META ) ) {
					return false;
				}
			}

			return $written;
		}
	);

	// This request lost the lock while it wrote (it ran into the deadline, or its release deleted nothing): whatever
	// the closure returned, the rows are settled under a fresh lock and that decides.
	$bound = lost_binding_lock( $user_id ) ? reconcile_lost_lock( $user_id, $hash, $source, $idp, $cert, $cert_source ) : true === $written;

	// An operator's bind is deliberate trust: no reset (TAKEOVER_META). An SSO-created account is already
	// marked by bind_created_account() before it binds, so it is not marked again here.
	if ( $bound && 'operator' === $source ) {
		mark_credentials_settled( $user_id );
	}

	return $bound;
}

/**
 * write_binding() from the held check on: the part that runs only while this
 * request holds the account's lock (with_binding_lock()). Never call it
 * without the lock.
 *
 * @param int             $user_id Account.
 * @param string          $hash    name_id_hash() of the NameID and Format.
 * @param string          $source  One of SOURCES.
 * @param bool            $replace Remove an existing binding first.
 * @param string          $idp     entityId of the IdP configuration; '' records none.
 * @param string|string[] $cert    Certificate fingerprint(s) to record; '' or [] records none.
 * @param string          $cert_source One of CERT_SOURCES for the `identity_bound` line (cert_source()); '' or anything else adds none.
 * @return bool Whether the account is now bound to exactly $hash by this call.
 */
function write_binding_locked( $user_id, $hash, $source, $replace, $idp, $cert, $cert_source = '' ) {
	// Before anything is removed, so a refused duplicate leaves the account as it was. The check stays: it also
	// covers a binding no claim row records (off mode's index, a row written outside the plugin).
	if ( binding_held_by_other( $user_id, $hash, (string) $idp ) ) {
		last_write_failure( 'duplicate' );

		return false;
	}

	// The held check is not atomic across accounts. The claim is: one row per NameID, decided by a unique key.
	$scope = claim_scope( $idp );

	lock_residue( $user_id, false );

	// The claim is this section's first write: a holder that is already late takes nothing.
	if ( lock_deadline_passed( $user_id ) ) {
		return false;
	}

	$claim = claim_binding( $user_id, $hash, $scope );

	if ( CLAIMED !== $claim && ALREADY_OWNED !== $claim ) {
		last_write_failure( $claim );

		return false;
	}

	// What reconcile_lost_lock() may have to take back if this request turns out to be late.
	lock_residue(
		$user_id,
		array(
			'hash'     => $hash,
			'scope'    => $scope,
			'claimed'  => CLAIMED === $claim,
			'inserted' => false,
			'logged'   => false,
			'replaced' => false,
		)
	);

	$written = store_binding_rows( $user_id, $hash, $source, $replace, $idp, $cert, name_id_key( $scope, $hash ), $cert_source );

	// A late holder writes nothing further, the release of its claim included: reconcile_lost_lock() decides that.
	if ( ! $written && ! lock_deadline_passed( $user_id ) ) {
		release_lost_claim( $user_id, $hash, $scope, $claim );
	}

	return $written;
}

/**
 * Run $run while this request holds the account's binding lock, and give the
 * lock back afterward.
 *
 * Every code path that writes or removes an account's binding or approval
 * rows runs inside this (write_binding(), clear_binding(), the approved
 * sign-in, and a bound account's refresh
 * (refresh_bound_account()), off mode (follow_sign_in()) and the operator's
 * approval (approve_next_sign_in())), so at most one request changes one
 * account's binding at a time. tests/StaticGuardsTest.php pins the writers. That
 * closes the orders the claim alone could not: a request relying on a claim
 * that another request's `binding_conflict` cleanup then releases (verify
 * 0.11.0 r3 V3-01), and a cleanup landing between a write's readback and its
 * index and certificate rows (V3-02).
 *
 * The lock is a try-lock on one row per account (Store\lock_account()), never
 * a wait, and a request holds at most one at a time (nothing in $run takes
 * another; a nested attempt on the same account finds its own row and refuses
 * as busy), so it cannot deadlock. It is released in `finally`, and by a
 * shutdown function when the request ends inside $run (wp_die() exits without
 * running `finally`). If the request dies without either, the row expires by
 * itself after Store\BINDING_LOCK_TTL seconds and the next request reaps it.
 *
 * Not acquired: $run does not run, the function returns false and
 * last_write_failure() says why: `binding_busy` (another request holds it) or
 * `store_unavailable` (the table could not decide). The account's cached user
 * meta is dropped once the lock is held, so everything $run reads is current.
 *
 * A holder that is alive but slow can outlive its lock: after
 * Store\BINDING_LOCK_TTL seconds another request reaps the row and takes the
 * lock over. Two things tell the late holder. The token is
 * the expiry it wrote, so it knows its own deadline and checks it before
 * every write statement (lock_deadline_passed()). And the release is an
 * exact-token delete: one that deletes nothing means the row was no longer
 * this request's. Either records lost_binding_lock() for the caller, which
 * must then treat the section as late whatever $run returned
 * (reconcile_lost_lock()).
 *
 * @param int      $user_id Account.
 * @param callable $run     The write or removal; its return value is returned.
 * @return mixed What $run returned, or false when the lock was not acquired.
 */
function with_binding_lock( $user_id, callable $run ) {
	$user_id = (int) $user_id;

	lost_binding_lock( $user_id, false );

	$lock = lock_account( $user_id );

	if ( CLAIMED !== $lock['state'] ) {
		last_write_failure( DUPLICATE === $lock['state'] ? 'binding_busy' : 'store_unavailable' );

		return false;
	}

	held_binding_locks( $user_id, (int) $lock['token'] );
	wp_cache_delete( $user_id, 'user_meta' );

	try {
		return $run();
	} finally {
		// A release that deleted nothing: the row was no longer this request's. It ran late.
		if ( true !== release_binding_lock( $user_id ) ) {
			lost_binding_lock( $user_id, true );
		}
	}
}

/**
 * The binding locks this request holds, user ID => token, and the one place
 * that changes the list. Registers the shutdown release on first use.
 *
 * @param int|null $user_id An account to record, or null to read.
 * @param int      $token   The lock's token; 0 forgets the account.
 * @return array<int,int>
 */
function held_binding_locks( $user_id = null, $token = 0 ) {
	static $held = array();
	static $hook = false;

	if ( null !== $user_id ) {
		if ( $token > 0 ) {
			$held[ (int) $user_id ] = (int) $token;

			if ( ! $hook ) {
				$hook = true;
				register_shutdown_function( __NAMESPACE__ . '\\release_held_binding_locks' );
			}
		} else {
			unset( $held[ (int) $user_id ] );
		}
	}

	return $held;
}

/**
 * Give back this request's lock on one account. Forgets it first, so a failed
 * delete is never retried by the shutdown function; the row then expires.
 *
 * @param int $user_id Account.
 * @return bool Whether this request's lock row was deleted (Store\unlock_account()). False when the row was gone, or
 *         was another request's by then, and when this request holds no lock on the account.
 */
function release_binding_lock( $user_id ) {
	$token = held_binding_locks()[ (int) $user_id ] ?? 0;

	if ( $token < 1 ) {
		return false;
	}

	held_binding_locks( (int) $user_id, 0 );

	return true === unlock_account( (int) $user_id, $token );
}

/**
 * Whether this request must stop writing an account's binding rows: it does
 * not hold the account's lock, or the lock is within its last
 * LOCK_DEADLINE_MARGIN seconds. The token is the expiry this
 * request wrote when it took the lock, so the check is a clock read: no
 * statement.
 *
 * Every write statement of a locked section is preceded by this. Past the
 * deadline the section writes nothing further, and the request is recorded
 * as late (lost_binding_lock()). A holder that stalls inside one statement
 * therefore lands at most that one statement after its lock was taken over.
 *
 * @param int $user_id Account.
 * @return bool
 */
function lock_deadline_passed( $user_id ) {
	$user_id = (int) $user_id;
	$token   = held_binding_locks()[ $user_id ] ?? 0;

	if ( $token < 1 || time() >= $token - LOCK_DEADLINE_MARGIN ) {
		lost_binding_lock( $user_id, true );

		return true;
	}

	return false;
}

/**
 * Whether this request lost an account's lock while it held it: it ran into
 * lock_deadline_passed(), or its release deleted nothing.
 * Forgotten when the request takes the account's lock again.
 *
 * @param int       $user_id Account; 0 with $set false forgets every account (tests; a long-running WP-CLI command).
 * @param bool|null $set     True records a lost lock, false forgets it; null reads.
 * @return bool
 */
function lost_binding_lock( $user_id, $set = null ) {
	static $lost = array();

	$user_id = (int) $user_id;

	if ( true === $set ) {
		$lost[ $user_id ] = true;
	} elseif ( false === $set ) {
		if ( $user_id < 1 ) {
			$lost = array();
		} else {
			unset( $lost[ $user_id ] );
		}
	}

	return isset( $lost[ $user_id ] );
}

/**
 * What this request's binding write has put in place for an account so far,
 * for reconcile_lost_lock() to take back if the request turns out to be
 * late: the NameID hash, the claim scope, whether this request inserted the
 * claim (`claimed`) and the binding row (`inserted`), whether it logged
 * `identity_bound` and replaced a binding.
 *
 * Since also `rows`, every user meta row this request added
 * in the section (add_binding_row()): its key, its meta ID, and `late`, true
 * when the request cannot prove the row landed before its lock's deadline.
 * And `unbound`, the binding row values whose delete it cannot prove landed
 * before the deadline (remove_binding_rows()).
 *
 * @param int              $user_id Account; 0 with $set false forgets every account.
 * @param array|false|null $set     Fields to merge in, false to forget; null reads.
 * @return array|null Null when nothing is recorded.
 */
function lock_residue( $user_id, $set = null ) {
	static $residue = array();

	$user_id = (int) $user_id;

	if ( false === $set ) {
		if ( $user_id < 1 ) {
			$residue = array();
		} else {
			unset( $residue[ $user_id ] );
		}
	} elseif ( is_array( $set ) ) {
		$residue[ $user_id ] = array_merge( $residue[ $user_id ] ?? array(), $set );
	}

	return $residue[ $user_id ] ?? null;
}

/**
 * add_user_meta() for a binding or approval row, remembered so a request that
 * turns out to be late can take back exactly the row it added and no other.
 *Only under the account lock.
 *
 * core's add_user_meta() answers with the new row's meta ID. It is kept in
 * lock_residue() with whether the row is `late`: the lock's deadline is read
 * again once the statement has returned, and a row that cannot be shown to
 * have landed before it counts as late. take_back_rows() deletes by that ID,
 * so a row another request wrote with the same value is never touched.
 *
 * @param int    $user_id Account.
 * @param string $key     Meta key.
 * @param mixed  $value   Value, as add_user_meta() takes it.
 * @param bool   $unique  As add_user_meta().
 * @return bool Whether the row was added.
 */
function add_binding_row( $user_id, $key, $value, $unique = false ) {
	$user_id = (int) $user_id;
	$mid     = add_user_meta( $user_id, $key, $value, $unique );

	if ( ! $mid ) {
		return false;
	}

	$residue = lock_residue( $user_id );
	$rows    = is_array( $residue ) ? (array) ( $residue['rows'] ?? array() ) : array();
	$rows[]  = array(
		'key'  => (string) $key,
		'mid'  => ( is_int( $mid ) && $mid > 0 ) ? $mid : 0,
		'late' => lock_deadline_passed( $user_id ),
	);

	lock_residue( $user_id, array( 'rows' => $rows ) );

	return true;
}

/**
 * Delete rows this request added (add_binding_row()), each by its meta ID:
 * the exact row, whatever another request has written under the same key or
 * with the same value since. A row that is gone already, or
 * whose ID no longer names a row of this account and key, is skipped. Only
 * under the account lock; the deadline is checked before every statement.
 *
 * @param int      $user_id   Account.
 * @param array    $residue   lock_residue() of the request.
 * @param string[] $keys      Meta keys to take back.
 * @param bool     $only_late Only the rows the request cannot prove it wrote before its deadline.
 * @return bool Whether every statement was issued; false when the deadline stopped it.
 */
function take_back_rows( $user_id, array $residue, array $keys, $only_late = false ) {
	$user_id = (int) $user_id;

	foreach ( (array) ( $residue['rows'] ?? array() ) as $row ) {
		$key = (string) ( $row['key'] ?? '' );
		$mid = (int) ( $row['mid'] ?? 0 );

		if ( $mid < 1 || ( $only_late && empty( $row['late'] ) ) ) {
			continue;
		}

		if ( ! in_array( $key, $keys, true ) ) {
			continue;
		}

		$found = get_metadata_by_mid( 'user', $mid );

		if ( ! is_object( $found ) || (int) ( $found->user_id ?? 0 ) !== $user_id || (string) ( $found->meta_key ?? '' ) !== $key ) {
			continue;
		}

		if ( lock_deadline_passed( $user_id ) ) {
			return false;
		}

		delete_metadata_by_mid( 'user', $mid );
	}

	return true;
}

/**
 * The distinct values of one user meta key as a value-scoped statement can
 * name them, read under the account lock. Null when a row holds a value WordPress cannot scope
 * a statement to: an empty string (which delete_user_meta() and
 * update_user_meta() read as "any value") or anything that is not a string or
 * a number. The plugin writes no such row.
 *
 * @param int    $user_id Account.
 * @param string $key     Meta key.
 * @return array|null Distinct values, empty when the key has no row; null when a row cannot be scoped.
 */
function row_values( $user_id, $key ) {
	$values = array();

	foreach ( (array) get_user_meta( (int) $user_id, $key, false ) as $value ) {
		if ( ( ! is_string( $value ) && ! is_int( $value ) ) || '' === (string) $value ) {
			return null;
		}

		if ( ! in_array( $value, $values, true ) ) {
			$values[] = $value;
		}
	}

	return $values;
}

/**
 * Delete the rows of one key that this request read under its lock, each by
 * its value: a statement that lands after the lock was taken
 * over removes no row whose value differs from what was read, so not a row
 * another request wrote since unless it wrote the same value. No row, no
 * statement. Only under the account lock.
 *
 * A row whose value cannot be scoped (row_values()) leaves only the delete of
 * the whole key, issued right after the deadline check like every other.
 *
 * @param int    $user_id Account.
 * @param string $key     Meta key.
 * @return bool Whether every statement was issued; false when the deadline stopped it.
 */
function delete_rows_read( $user_id, $key ) {
	$user_id = (int) $user_id;
	$values  = row_values( $user_id, $key );

	foreach ( null === $values ? array( '' ) : $values as $value ) {
		if ( lock_deadline_passed( $user_id ) ) {
			return false;
		}

		delete_user_meta( $user_id, $key, is_string( $value ) ? wp_slash( $value ) : $value );
	}

	return true;
}

/**
 * Make a single-valued row hold $value, scoped to what this request read
 * under its lock: no row adds one (add_binding_row(), so it
 * can be taken back), a row is replaced with a compare-and-swap on the value
 * read. A statement that lands late therefore changes no row another request
 * wrote since, unless it left the value this request read. Only under the
 * account lock.
 *
 * A row whose value cannot be scoped (row_values()) leaves only the plain
 * update, issued right after the deadline check.
 *
 * @param int    $user_id Account.
 * @param string $key     Meta key.
 * @param mixed  $value   The value to hold.
 * @return bool Whether every statement was issued; false when the deadline stopped it.
 */
function set_row( $user_id, $key, $value ) {
	$user_id = (int) $user_id;
	$values  = row_values( $user_id, $key );

	if ( array() === $values ) {
		if ( lock_deadline_passed( $user_id ) ) {
			return false;
		}

		add_binding_row( $user_id, $key, $value, true );

		return ! lock_deadline_passed( $user_id );
	}

	foreach ( null === $values ? array( '' ) : $values as $held ) {
		if ( '' !== $held && (string) $held === (string) $value ) {
			continue;
		}

		if ( lock_deadline_passed( $user_id ) ) {
			return false;
		}

		update_user_meta( $user_id, $key, $value, is_string( $held ) ? wp_slash( $held ) : $held );
	}

	return true;
}

/**
 * Put back a binding row that this request's late delete removed after
 * another request had bound the same NameID again. A delete
 * by value cannot tell that row from the one this request read.
 *
 * Only when the account has no binding row, this request has exactly one such
 * delete on record, and the logout index row of that NameID exists.
 * remove_binding_rows() deletes the index rows it read before any binding
 * row, so an index row there now was written by a request that bound the
 * NameID afterward, and no unbind followed it. Only under the account lock.
 *
 * @param int      $user_id Account.
 * @param string[] $unbound lock_residue() `unbound`.
 * @return bool Whether the row was put back.
 */
function restore_unbound_row( $user_id, array $unbound ) {
	$user_id = (int) $user_id;
	$unbound = array_values( array_unique( $unbound ) );

	if ( 1 !== count( $unbound ) || binding_rows( $user_id ) ) {
		return false;
	}

	$index = get_user_meta( $user_id, NAME_ID_KEY_PREFIX . $unbound[0], true );

	if ( ! is_scalar( $index ) || '' === (string) $index || lock_deadline_passed( $user_id ) ) {
		return false;
	}

	return add_binding_row( $user_id, NAME_ID_META_KEY, $unbound[0], true );
}

/**
 * After a section that lost its lock: take the lock again, once, and under
 * it settle what this request left behind against the rows as they are now
 * (plan 0.13.0 section 3.2).
 *
 * A late writer never runs the conflict cleanup: that is what destroyed the
 * binding of the request that took the lock over (verify 0.11.0 r4 V4-03).
 *
 * First, whatever the rows show: every IdP and certificate row this request
 * added and cannot prove it added before its deadline is deleted, by meta ID
 * (take_back_rows()). So a late row never joins a set or an IdP another
 * request recorded: not a metadata extra on a set made under the primary, not
 * a certificate on a binding an operator made with none.
 *
 * Then, for a request that tried to bind hash X ($source one of SOURCES), by
 * the fresh rows:
 *
 * - Exactly X (after this request's own row is deleted when X is there more
 *   than once): the sign-in gets the checks a bound sign-in gets. With
 *   per-site SSO configs the binding must not record another IdP. A binding
 *   with a certificate set must hold the certificate that verified this
 *   request; no certificate determined is refused there, as
 *   refresh_decision() refuses it (`idp_cert_mismatch` for a sign-in, review
 *   0.13.0 Q1). The NameID's claim must be this account's as it stands: it
 *   is read and never taken again, so a claim an operator's unbind released
 *   meanwhile refuses the late request (verify 0.13.0 r1 V1-07). Then the
 *   index, IdP and certificate rows are made whole (apply_refresh()) and the
 *   answer is true: the account is bound to X.
 * - Any other outcome, and every other state of the rows: the binding row
 *   this request added goes, by meta ID (red team 0.13.0 VAL-03: one NameID
 *   is never left as the binding row of two accounts when its claim is
 *   another account's, and a binding an operator removed meanwhile is not
 *   put back, verify r1 V1-07). The one exception is a row shown to have landed
 *   before the deadline on an account bound to exactly X whose sign-in failed
 *   the IdP or certificate check: it stays, as the binding others may have
 *   built on, and the sign-in is refused. When no X row is left, everything else this
 *   request added for X goes too: its index, IdP and certificate rows by meta
 *   ID, an X index row by the value read, and the X claim if this request
 *   inserted it. The rows of the request that took the lock over stay.
 * - No binding row at all: a binding row that this request's late delete took
 *   from a request that bound the same NameID again is put back
 *   (restore_unbound_row()); otherwise the IdP and certificate rows left on
 *   the unbound account go (by the values read).
 * - The lock cannot be taken again, or this section runs late too: nothing
 *   more is done, and nothing is scheduled. What can stay, and what the next
 *   sign-in does with it: two binding rows are cleared by its conflict
 *   cleanup, which refuses; IdP and certificate rows on an account with no
 *   binding are removed before the next binding is written
 *   (store_binding_rows()); a late binding row alone on an account that was
 *   unbound meanwhile has no index row, so its next sign-in settles the
 *   NameID's claim before the row is made whole, and removes the row when the
 *   claim is another account's, or is nobody's on an account a first login
 *   may not bind (refresh_bound_account(), unbound_refused()).
 *
 * A refresh of a bound account ($source '') is never accepted here: its late
 * rows are taken back, and the index row it may have left on an account that
 * is no longer bound to X is removed.
 *
 * Whenever the answer is false, last_write_failure() says `binding_busy`
 * (`cert_mismatch` for a sign-in with no certificate determined on a binding
 * that has a set), so the sign-in is refused. Accepting is the one place a
 * late request's sign-in stands, and it does so only on rows read under a
 * fresh lock that show exactly its own NameID, with the IdP and certificate
 * checks a bound sign-in gets.
 *
 * @param int             $user_id Account.
 * @param string          $hash    The NameID hash this request tried to bind, or refreshed.
 * @param string          $source  One of SOURCES for a request that tried to bind; '' for a refresh, which is never accepted here.
 * @param string          $idp     entityId of the IdP configuration; '' records none.
 * @param string|string[] $cert    Certificate fingerprint(s) the bind would have recorded, the one that verified last.
 * @param string          $cert_source One of CERT_SOURCES for the `identity_bound` line (cert_source()); '' or anything else adds none.
 * @return bool Whether the account is bound to exactly $hash with its rows whole, so the late request's sign-in stands.
 */
function reconcile_lost_lock( $user_id, $hash, $source = '', $idp = '', $cert = '', $cert_source = '' ) {
	$user_id = (int) $user_id;
	$hash    = (string) $hash;
	$idp     = is_string( $idp ) ? $idp : '';
	$binds   = in_array( $source, SOURCES, true );
	$residue = lock_residue( $user_id );
	$residue = ( is_array( $residue ) && ( $residue['hash'] ?? '' ) === $hash ) ? $residue : array();
	$scope   = (string) ( $residue['scope'] ?? claim_scope( $idp ) );

	$settled = with_binding_lock(
		$user_id,
		static function () use ( $user_id, $hash, $source, $idp, $cert, $cert_source, $binds, $residue, $scope ) {
			$late_keys = array( NAME_ID_IDP_META_KEY, NAME_ID_CERT_META_KEY, NAME_ID_KEY_PREFIX . $hash );
			$verdict   = false;
			$attempted = false;

			// Before anything is decided: the IdP, certificate and index rows this request cannot prove it wrote in time.
			if ( ! take_back_rows( $user_id, $residue, $late_keys, true ) ) {
				return false;
			}

			$rows = binding_rows( $user_id );

			if ( $binds && $rows && array( $hash ) === array_values( array_unique( $rows ) ) ) {
				$attempted = true;
				$verdict   = accept_late_binding( $user_id, $hash, $source, $idp, $cert, $cert_source, $residue, $scope );

				if ( true === $verdict ) {
					return true;
				}
			}

			// Not accepted, and this section is still inside its own deadline. The binding row this request added
			// goes, by meta ID: always when the account is bound to anything but exactly this NameID, and always
			// when this account does not hold the NameID's claim (one NameID is never left as the binding row of
			// two accounts, and an unbind is never undone). When the account is bound to exactly this NameID and the sign-in failed a check, it goes
			// only if it cannot be shown to have landed in time; a row written in time may be one others built on.
			if ( lost_binding_lock( $user_id ) || ! take_back_rows( $user_id, $residue, array( NAME_ID_META_KEY ), $attempted && 'unclaimed' !== $verdict ) ) {
				return false;
			}

			$rows = binding_rows( $user_id );

			// A binding row for this NameID stands (another request's, or this one's written in time and built on
			// since), with its index row, its claim and the rows recorded with it.
			if ( in_array( $hash, $rows, true ) ) {
				// With per-site SSO configs that row can be another IdP's, behind a claim of its own. The claim
				// this request inserted under its IdP then backs nothing, and goes.
				if ( ! empty( $residue['claimed'] ) && claim_scope( bound_idp( $user_id ) ) !== $scope && ! lock_deadline_passed( $user_id ) ) {
					release_exact_claim( $user_id, $hash, $scope );
				}

				return $verdict;
			}

			// The account is not bound to this NameID: nothing this request added for it stays. Its rows by meta
			// ID, then an index row it replaced the value of, by the value read.
			if ( ! take_back_rows( $user_id, $residue, array( NAME_ID_KEY_PREFIX . $hash, NAME_ID_IDP_META_KEY, NAME_ID_CERT_META_KEY ) ) || ! delete_rows_read( $user_id, NAME_ID_KEY_PREFIX . $hash ) ) {
				return false;
			}

			if ( ! empty( $residue['claimed'] ) ) {
				if ( lock_deadline_passed( $user_id ) ) {
					return false;
				}

				release_exact_claim( $user_id, $hash, $scope );
			}

			if ( ! $rows ) {
				// A late delete of this request took the binding row of a request that bound that NameID again: back.
				// Otherwise an IdP or certificate row on an account with no binding is a late write, and goes.
				if ( ! restore_unbound_row( $user_id, (array) ( $residue['unbound'] ?? array() ) ) && ! lost_binding_lock( $user_id ) ) {
					remove_binding_rows( $user_id, array() );
				}
			}

			return $verdict;
		}
	);

	lock_residue( $user_id, false );

	if ( true === $settled && ! lost_binding_lock( $user_id ) ) {
		last_write_failure( '' );

		return true;
	}

	// No certificate determined on a binding that has a set: a sign-in is refused as a bound sign-in is. An
	// operator's command has no certificate by design; it is told the account is busy and runs again.
	last_write_failure( ( 'cert_mismatch' === $settled && 'operator' !== $source && ! lost_binding_lock( $user_id ) ) ? 'cert_mismatch' : 'binding_busy' );

	return false;
}

/**
 * The accept path of reconcile_lost_lock(): a late request that tried to bind
 * $hash finds the account bound to exactly that NameID. Never call it without
 * the account's lock.
 *
 * @param int             $user_id     Account.
 * @param string          $hash        The NameID hash this request tried to bind.
 * @param string          $source      One of SOURCES.
 * @param string          $idp         entityId of the IdP configuration; '' records none.
 * @param string|string[] $cert        Certificate fingerprint(s) the bind would have recorded, the one that verified last.
 * @param string          $cert_source One of CERT_SOURCES; '' or anything else adds none.
 * @param array           $residue     lock_residue() of the request.
 * @param string          $scope       claim_scope() the claim was taken under.
 * @return bool|string True when the account is bound to $hash with its rows whole. When it is not: false,
 *         `cert_mismatch` when the binding has a certificate set and no certificate was determined for this
 *         request, or `unclaimed` when this account does not hold the NameID's claim. The caller then removes what this
 *         request added.
 */
function accept_late_binding( $user_id, $hash, $source, $idp, $cert, $cert_source, array $residue, $scope ) {
	// Both requests bound the same NameID: this request's row goes, by meta ID, and the other one's is the binding.
	if ( count( binding_rows( $user_id ) ) > 1 && ! take_back_rows( $user_id, $residue, array( NAME_ID_META_KEY ) ) ) {
		return false;
	}

	// Still more than one, none of them a row this request can name: one row is enough. By value, and every row
	// holds this value.
	if ( count( binding_rows( $user_id ) ) > 1 ) {
		if ( lock_deadline_passed( $user_id ) ) {
			return false;
		}

		delete_user_meta( $user_id, NAME_ID_META_KEY, $hash );

		if ( lock_deadline_passed( $user_id ) ) {
			return false;
		}

		add_binding_row( $user_id, NAME_ID_META_KEY, $hash, true );
	}

	$fresh = stored_binding( $user_id );

	if ( 'bound' !== $fresh['state'] || ! hash_equals( $fresh['hash'], $hash ) ) {
		return false;
	}

	// The checks a bound sign-in gets: not a binding another IdP's request made, not another certificate's.
	if ( '' !== $fresh['idp'] && idp_differs( $fresh['idp'], $idp ) ) {
		return false;
	}

	$set    = cert_list( $cert );
	$signer = $set ? $set[ count( $set ) - 1 ] : '';

	// A binding with a certificate set is held to it: no certificate determined refuses, as refresh_decision() does
	// (review 0.13.0 Q1), and so does one outside the set. The rotation certificate is not let in here; the person
	// signs in again and the ordinary path decides.
	if ( $fresh['certs'] && ( '' === $signer || ! in_array( $signer, $fresh['certs'], true ) ) ) {
		return '' === $signer ? 'cert_mismatch' : false;
	}

	// The claim behind the binding must be this account's now. It is read, never taken again: a claim that is gone
	// was released by someone else since this request took it (an operator's unbind, which wins over a late
	// request: verify 0.13.0 r1 V1-07), and one that names another account is that account's (V1-04, red team
	// VAL-03). Either way this request's row goes. A store that cannot say refuses too.
	$owner = name_id_owner( $scope, $hash );

	if ( ! is_array( $owner ) || (int) ( $owner['user_id'] ?? 0 ) !== (int) $user_id ) {
		return 'unclaimed';
	}

	$whole = array(
		'refuse'  => '',
		'extra'   => array(),
		'certs'   => $fresh['certs'] ? $fresh['certs'] : $set,
		'idp'     => ( '' !== $idp && $fresh['idp'] !== $idp ) ? $idp : '',
		'index'   => ! $fresh['indexed'],
		'rotated' => false,
		'write'   => true,
	);

	if ( ! apply_refresh( $user_id, $fresh, $whole, $source ) ) {
		return false;
	}

	if ( empty( $residue['logged'] ) ) {
		$data = array(
			'user_id' => $user_id,
			'source'  => $source,
		);

		if ( in_array( $source, array( 'operator', 'approved' ), true ) ) {
			$data['replaced'] = ! empty( $residue['replaced'] );
		}

		if ( $set && in_array( $cert_source, CERT_SOURCES, true ) ) {
			$data['cert_source'] = $cert_source;
		}

		log_event( 'identity_bound', $data );
	}

	return true;
}

/**
 * Shutdown function: release any lock still held when the request ends, which
 * is only a request that exited (wp_die()) inside a locked section.
 */
function release_held_binding_locks() {
	foreach ( array_keys( held_binding_locks() ) as $user_id ) {
		release_binding_lock( $user_id );
	}
}

/**
 * The part of write_binding_locked() that runs once this request holds the
 * NameID's claim: replace the old binding if asked, write the rows, read them
 * back. The account lock (with_binding_lock()) is held throughout, so no
 * cleanup of this account lands between the readback and the rows after it.
 *
 * @param int             $user_id Account.
 * @param string          $hash    name_id_hash() of the NameID and Format.
 * @param string          $source  One of SOURCES.
 * @param bool            $replace Remove an existing binding first.
 * @param string          $idp     entityId of the IdP configuration; '' records none.
 * @param string|string[] $cert    Certificate fingerprint(s) to record; '' or [] records none.
 * @param string          $claim   The claim key this request holds, which a replace must not release.
 * @param string          $cert_source One of CERT_SOURCES for the `identity_bound` line (cert_source()); '' or anything else adds none.
 * @return bool Whether the account is now bound to exactly $hash by this call.
 */
function store_binding_rows( $user_id, $hash, $source, $replace, $idp, $cert, $claim, $cert_source = '' ) {
	$replaced = false;

	if ( $replace ) {
		$old      = binding_rows( $user_id );
		$replaced = (bool) $old;

		if ( ! remove_binding_rows( $user_id, $old, $claim ) ) {
			return false;
		}
	} elseif ( ! binding_rows( $user_id ) && ( array() !== row_values( $user_id, NAME_ID_IDP_META_KEY ) || array() !== row_values( $user_id, NAME_ID_CERT_META_KEY ) ) ) {
		// An IdP or certificate row on an account with no binding belongs to no binding: a row a late request
		// landed and could not take back. It goes before this binding is written, by the value
		// read, so it neither joins this binding's set nor fails its write. No such row, no statement.
		if ( ! remove_binding_rows( $user_id, array() ) ) {
			return false;
		}
	}

	lock_residue( $user_id, array( 'replaced' => $replaced ) );

	// Before every write statement from here on: a holder past its lock's deadline writes nothing further.
	if ( lock_deadline_passed( $user_id ) ) {
		return false;
	}

	if ( ! add_binding_row( $user_id, NAME_ID_META_KEY, $hash, true ) ) {
		return false;
	}

	lock_residue( $user_id, array( 'inserted' => true ) );

	// The account is bound now: the census snapshot is stale (src/census.php).
	bump_for_account( $user_id );

	$rows = binding_rows( $user_id );

	if ( 1 !== count( $rows ) || $hash !== $rows[0] ) {
		return false;
	}

	if ( is_string( $idp ) && '' !== $idp ) {
		if ( lock_deadline_passed( $user_id ) ) {
			return false;
		}

		if ( ! record_idp( $user_id, $idp ) && idp_scoped() ) {
			return false;
		}
	}

	if ( lock_deadline_passed( $user_id ) ) {
		return false;
	}

	// Added where there is none (so a late one can be taken back), else replaced by the value read under the lock.
	if ( ! set_row( $user_id, NAME_ID_KEY_PREFIX . $hash, $source . ':' . time() ) ) {
		return false;
	}

	// After the index row, so a request that wins the hash but loses the cert row still leaves the logout index whole.
	if ( ! empty( $cert ) && ! record_cert( $user_id, $cert ) ) {
		return false;
	}

	$data = array(
		'user_id' => $user_id,
		'source'  => $source,
	);

	if ( in_array( $source, array( 'operator', 'approved' ), true ) ) {
		$data['replaced'] = $replaced;
	}

	if ( ! empty( $cert ) && in_array( $cert_source, CERT_SOURCES, true ) ) {
		$data['cert_source'] = $cert_source;
	}

	log_event( 'identity_bound', $data );
	lock_residue( $user_id, array( 'logged' => true ) );

	return true;
}

/**
 * Why this request's last write_binding() returned false, when the answer is
 * not in the user meta: `duplicate` (another account holds, or is claiming,
 * the NameID), `store_unavailable` (the claim or lock table could not decide),
 * `binding_busy` (another request holds this account's binding lock) or
 * `cert_mismatch` (a late sign-in with no certificate determined found the
 * account bound under a certificate set, reconcile_lost_lock()).
 * settle_failed_write() reads it. Reset at the start of every write_binding()
 * and clear_binding().
 *
 * @param string|null $set A reason to record, '' to clear; null reads.
 * @return string '' when the last write failed for no recorded reason or did not fail.
 */
function last_write_failure( $set = null ) {
	static $reason = '';

	if ( is_string( $set ) ) {
		$reason = in_array( $set, array( 'duplicate', 'store_unavailable', 'binding_busy', 'cert_mismatch' ), true ) ? $set : '';
	}

	return $reason;
}

/**
 * The scope a NameID claim is keyed under: the verifying IdP's entityId when
 * bindings are per IdP (idp_scoped()), '' for the primary when several IdPs
 * share one scope, else none, as binding_held_by_other() tells identities apart.
 *
 * @param string $idp entityId of the IdP configuration; '' for none.
 * @return string
 */
function claim_scope( $idp ) {
	if ( ! is_string( $idp ) || ! idp_scoped() ) {
		return '';
	}

	// Per-site: always the entityId. Several IdPs on one scope: '' for the primary, so every claim made before the
	// second IdP was added is still the primary's, and the entityId for any other.
	return ( per_site_mode() || \WPVIP\SSO\Idps\PRIMARY !== idp_key_for( $idp ) ) ? $idp : '';
}

/**
 * Take the claim on a NameID for an account: the atomic part of binding it.
 *
 * - Claimed (this request inserted the row), or already this account's (it
 *   did not): go on. The caller needs the difference, because only a request
 *   that inserted a claim may give it back (release_lost_claim()).
 * - Held by another account: refuse (`duplicate`), unless the claim is a
 *   leftover (stale_claim()), which is released and taken once more.
 * - The store cannot decide (table missing, query failed, an unexpected
 *   answer) or the owner cannot be read (replica lag): refuse. A claim that
 *   cannot be checked never lets a binding through.
 *
 * @param int    $user_id Account.
 * @param string $hash    name_id_hash() of the NameID and Format.
 * @param string $scope   claim_scope().
 * @return string CLAIMED or ALREADY_OWNED when the claim is held; `duplicate` or `store_unavailable` when not.
 */
function claim_binding( $user_id, $hash, $scope ) {
	$result = claim_name_id( $scope, $hash, $user_id );

	if ( CLAIMED === $result || ALREADY_OWNED === $result ) {
		return $result;
	}

	if ( DUPLICATE !== $result ) {
		return 'store_unavailable';
	}

	$owner = name_id_owner( $scope, $hash );

	if ( ! is_array( $owner ) || ! isset( $owner['user_id'], $owner['created_at'] ) ) {
		return 'duplicate';
	}

	$owner_id = (int) $owner['user_id'];

	if ( $owner_id === (int) $user_id ) {
		return ALREADY_OWNED;
	}

	$before = time() - NAME_ID_CLAIM_GRACE;

	if ( (int) $owner['created_at'] >= $before || ! stale_claim( $owner_id, $hash ) ) {
		return 'duplicate';
	}

	if ( ! release_stale_name_id( $scope, $hash, $owner_id, $before ) ) {
		return 'duplicate';
	}

	$again = claim_name_id( $scope, $hash, $user_id );

	if ( CLAIMED === $again || ALREADY_OWNED === $again ) {
		return $again;
	}

	return UNAVAILABLE === $again ? 'store_unavailable' : 'duplicate';
}

/**
 * Whether the account that owns a claim no longer stands behind it: it was
 * deleted, or its stored binding is not this NameID. The caller has already
 * required the claim to be older than NAME_ID_CLAIM_GRACE (a deleted owner
 * too, so a replica that has not seen a new account yet cannot release its
 * claim). Reads the account's cached user meta, no query of its own.
 *
 * @param int    $owner_id The account the claim names.
 * @param string $hash     name_id_hash() of the NameID and Format.
 * @return bool
 */
function stale_claim( $owner_id, $hash ) {
	if ( ! get_userdata( (int) $owner_id ) ) {
		return true;
	}

	return ! in_array( $hash, binding_rows( (int) $owner_id ), true );
}

/**
 * After a write that did not bind: give back the claim this request inserted,
 * and only that one.
 *
 * Two conditions, both required. The request inserted the row ($claim is
 * CLAIMED): a request that found the row already its account's (ALREADY_OWNED)
 * took nothing, and the row backs another request's binding. And the account
 * does not hold the hash, read fresh: the user meta cache was primed before a
 * concurrent request of the same account may have written, and the unique add
 * that just failed means some binding row exists. Any doubt keeps the claim; a
 * claim kept for a hash the account does not hold is repaired by
 * stale_claim() after NAME_ID_CLAIM_GRACE, while a claim released under a
 * binding lets another account take the NameID (verify V1-03, V2-01).
 *
 * @param int    $user_id Account.
 * @param string $hash    The NameID hash the failed write claimed.
 * @param string $scope   claim_scope() the claim was taken under.
 * @param string $claim   What claim_binding() returned for this request. Anything but CLAIMED releases nothing.
 */
function release_lost_claim( $user_id, $hash, $scope = '', $claim = '' ) {
	if ( CLAIMED !== $claim ) {
		return;
	}

	$user_id = (int) $user_id;

	wp_cache_delete( $user_id, 'user_meta' );

	if ( in_array( (string) $hash, binding_rows( $user_id ), true ) ) {
		return;
	}

	release_exact_claim( $user_id, (string) $hash, (string) $scope );
}

/**
 * Delete one claim row: this account's claim on this hash under this scope,
 * and no other row. The one way this file gives a claim back, apart from the
 * account being deleted (release_user()) and the stale repair
 * (claim_binding()).
 *
 * @param int    $user_id Account that must hold the row.
 * @param string $hash    The NameID hash.
 * @param string $scope   claim_scope() the claim was taken under.
 * @return bool Whether that row was deleted.
 */
function release_exact_claim( $user_id, $hash, $scope ) {
	// A cutoff in the future: the row is "older" than it, and no other row is touched.
	return release_stale_name_id( $scope, $hash, (int) $user_id, time() + 1 );
}

/**
 * `deleted_user` callback: free the NameID claims of an account that is gone.
 * Only when the account no longer exists: on multisite wp_delete_user() fires
 * the action when it removes a user from one site, and that user keeps the
 * binding (user meta is global).
 *
 * @param int $user_id The deleted account.
 */
function release_deleted_user_claims( $user_id ) {
	$user_id = (int) $user_id;

	if ( $user_id < 1 || get_userdata( $user_id ) ) {
		return;
	}

	release_user( $user_id );
}

/**
 * Delete binding rows, the logout index row of each, the recorded IdP and certificate fingerprint.
 *
 * Also releases the claim behind each row it removes, and no other: one exact
 * key per hash, under the scope of the IdP recorded with the binding, except
 * $keep_claim. It never releases account-wide, because a concurrent sign-in
 * of the same account may hold a claim whose row is not written yet or not
 * visible here (verify V2-01). A claim left behind (a row this request could
 * not see, an unrecorded IdP) only refuses until claim_binding() repairs it.
 * Run after the meta rows are gone.
 *
 * Only under the account lock. The lock's deadline is checked before every
 * statement (lock_deadline_passed()): a holder that stalled
 * past its lock stops at the next one, so at most the statement it stalled in
 * lands late. Every delete names a value read under the lock,
 *so that one late statement removes only rows that still
 * hold the value this request read.
 *
 * @param int      $user_id    Account.
 * @param string[] $rows       Hashes read from the binding rows.
 * @param string   $keep_claim Claim key to leave in place; '' keeps none. A replace passes the claim the new binding was written under.
 * @return bool Whether every statement was issued; false when the deadline stopped the removal part-way.
 */
function remove_binding_rows( $user_id, array $rows, $keep_claim = '' ) {
	$user_id = (int) $user_id;
	$scope   = claim_scope( bound_idp( $user_id ) );
	$rows    = array_values( array_unique( array_map( 'strval', $rows ) ) );
	$deletes = array();

	// What goes, in order: the index row of each binding row, the binding rows, the IdP, the certificates. Each is
	// named by a value read here, under the lock, so a statement that lands after the lock was taken over deletes
	// no row whose value differs: not another NameID's binding, not an index row another request wrote (its value
	// carries the time), not another certificate. A row with the same value it cannot tell apart; see
	// restore_unbound_row() for the binding row.
	foreach ( $rows as $row ) {
		$deletes[] = array( NAME_ID_KEY_PREFIX . $row, row_values( $user_id, NAME_ID_KEY_PREFIX . $row ) );
	}

	$deletes[] = array( NAME_ID_META_KEY, $rows );

	foreach ( array( NAME_ID_IDP_META_KEY, NAME_ID_CERT_META_KEY ) as $key ) {
		$deletes[] = array( $key, row_values( $user_id, $key ) );
	}

	foreach ( $deletes as $delete ) {
		// A value that cannot be scoped leaves the delete of the whole key (row_values()).
		foreach ( null === $delete[1] ? array( '' ) : $delete[1] as $value ) {
			if ( lock_deadline_passed( $user_id ) ) {
				return false;
			}

			$gone = delete_user_meta( $user_id, $delete[0], is_string( $value ) ? wp_slash( $value ) : $value );

			// A binding row's delete that cannot be shown to have landed in time may have taken the row of a
			// request that bound the same NameID again: remembered, so the reconcile can put that row back.
			if ( $gone && NAME_ID_META_KEY === $delete[0] && lock_deadline_passed( $user_id ) ) {
				$residue = lock_residue( $user_id );

				lock_residue( $user_id, array( 'unbound' => array_merge( is_array( $residue ) ? (array) ( $residue['unbound'] ?? array() ) : array(), array( (string) $value ) ) ) );

				return false;
			}
		}
	}

	// A binding removed (an unbind, a replace, a duplicate-row cleanup): the
	// census snapshot is stale. clear_binding() ends up here too.
	bump_for_account( $user_id );

	foreach ( $rows as $row ) {
		if ( '' !== (string) $keep_claim && name_id_key( $scope, $row ) === (string) $keep_claim ) {
			continue;
		}

		if ( lock_deadline_passed( $user_id ) ) {
			return false;
		}

		release_exact_claim( $user_id, $row, $scope );
	}

	return true;
}

/**
 * Remove an account's binding, its logout index row, and any pending
 * approval. Writes no audit line: the caller says why (`identity_unbound`
 * for an operator, `binding_conflict` for a duplicate row).
 *
 * Runs under the account lock (with_binding_lock()) and reads the rows only
 * after taking it. When the lock is not free nothing is removed and
 * last_write_failure() says `binding_busy` (or `store_unavailable`); the
 * return value is false then, as for an account with nothing to remove, so a
 * caller that must tell the two apart reads last_write_failure().
 *
 * A holder that outlives its lock stops at the lock's deadline
 * (lock_deadline_passed()) and reports `binding_busy` the same
 * way, so a stalled removal lands at most the one statement it stalled in.
 *
 * $release_claims also frees every NameID claim the account holds
 * (Store\release_user()), not only the ones behind the rows removed: the
 * operator's remedy for a claim left by a request that died between its claim
 * and its binding row, which otherwise refuses that NameID for other accounts
 * until NAME_ID_CLAIM_GRACE has passed. `wp vip-sso unbind` passes it. The
 * sign-in's conflict cleanup does not: it keeps the exact-key release.
 *
 * @param int  $user_id        Account.
 * @param bool $release_claims Also release every NameID claim the account holds.
 * @return bool Whether anything was removed.
 */
function clear_binding( $user_id, $release_claims = false ) {
	$user_id = (int) $user_id;

	last_write_failure( '' );
	lock_residue( $user_id, false );

	$removed = with_binding_lock(
		$user_id,
		static function () use ( $user_id, $release_claims ) {
			$rows     = binding_rows( $user_id );
			$approval = (bool) get_user_meta( $user_id, APPROVAL_META, true );

			// The approval rows by the values read under this lock, like the binding rows.
			if ( ! remove_binding_rows( $user_id, $rows ) || ! delete_rows_read( $user_id, APPROVAL_META ) || ! delete_rows_read( $user_id, APPROVAL_IDP_META ) ) {
				return false;
			}

			// After the approval is gone too (remove_binding_rows() already
			// bumped once; a job that read the census in between is stale again).
			if ( $approval ) {
				bump_for_account( $user_id );
			}

			$released = 0;

			// Every claim the account still holds: one a request took and died before it wrote the binding. With
			// the lock held no live request of this account is between its claim and its rows.
			if ( $release_claims ) {
				if ( lock_deadline_passed( $user_id ) ) {
					return false;
				}

				$released = release_user( $user_id );
			}

			return (bool) ( $rows || $approval || $released );
		}
	);

	if ( $removed ) {
		recheck_bound_idps();
	}

	// A holder that outlived its lock stopped part-way, or cannot know what its last statements met: the caller is
	// told the account is busy and runs the removal again. If its one late delete took the binding row of a request
	// that bound the same NameID again meanwhile, that row is put back under a fresh lock.
	if ( lost_binding_lock( $user_id ) ) {
		$residue = lock_residue( $user_id );
		$unbound = is_array( $residue ) ? (array) ( $residue['unbound'] ?? array() ) : array();

		lock_residue( $user_id, false );

		if ( $unbound ) {
			with_binding_lock(
				$user_id,
				static function () use ( $user_id, $unbound ) {
					return restore_unbound_row( $user_id, $unbound );
				}
			);
		}

		last_write_failure( 'binding_busy' );

		return false;
	}

	lock_residue( $user_id, false );

	return true === $removed;
}

/**
 * The `detail` of the refusal that follows a clear_binding() of two binding
 * rows: `binding_conflict` when the cleanup ran, and the reason it did not
 * (`binding_busy`, `store_unavailable`) when the account lock was not free.
 *
 * @return string
 */
function conflict_refusal_detail() {
	$failure = last_write_failure();

	return in_array( $failure, array( 'binding_busy', 'store_unavailable' ), true ) ? $failure : 'binding_conflict';
}

/**
 * Approve an account's next matching sign-in to bind whatever NameID
 * arrives. Anyone whose assertion matches the account can use it until it is
 * used or expires, which is why the window is short. Replaces an earlier
 * approval.
 *
 * With per-site SSO configs the approval is also limited to the IdP the
 * operator's site trusts ($idp): a sign-in verified by another site's IdP
 * cannot claim it (claimable_approval()).
 *
 * @param int    $user_id Account.
 * @param int    $minutes Window; clamped to 1 .. MAX_WINDOW_MINUTES.
 * The two rows are written under the account lock (with_binding_lock()), like
 * every other write to a binding or approval row. When the lock is not free
 * nothing is written, the return value is 0 and last_write_failure() says
 * `binding_busy` or `store_unavailable`.
 *
 * @param string $idp     entityId of the IdP configured where the approval is given; '' for none.
 * @return int Unix time the approval expires, or 0 when nothing was written.
 */
function approve_next_sign_in( $user_id, $minutes, $idp = '' ) {
	$user_id = (int) $user_id;
	$minutes = max( 1, min( MAX_WINDOW_MINUTES, (int) $minutes ) );
	$expires = time() + $minutes * MINUTE_IN_SECONDS;

	last_write_failure( '' );
	lock_residue( $user_id, false );

	$approved = with_binding_lock(
		$user_id,
		static function () use ( $user_id, $idp, $expires ) {
			// The IdP first, so the approval is never claimable without its scope. Each row is added where there is
			// none, else replaced or deleted by the value read under this lock.
			if ( is_string( $idp ) && '' !== $idp ) {
				if ( ! set_row( $user_id, APPROVAL_IDP_META, $idp ) ) {
					return false;
				}
			} elseif ( ! delete_rows_read( $user_id, APPROVAL_IDP_META ) ) {
				return false;
			}

			return set_row( $user_id, APPROVAL_META, $expires );
		}
	);

	// Late: the operator is told the account is busy and gives the approval again. The approval
	// this request may have landed after its lock was taken over is taken back under a fresh lock, so "busy" never
	// leaves an approval behind that the operator was not told about.
	if ( lost_binding_lock( $user_id ) ) {
		$residue = lock_residue( $user_id );
		$residue = is_array( $residue ) ? $residue : array();

		with_binding_lock(
			$user_id,
			static function () use ( $user_id, $expires, $residue ) {
				if ( ! take_back_rows( $user_id, $residue, array( APPROVAL_META ) ) ) {
					return false;
				}

				// An approval row whose value this request replaced: by that value, which names its own expiry.
				if ( (string) get_user_meta( $user_id, APPROVAL_META, true ) !== (string) $expires || lock_deadline_passed( $user_id ) ) {
					return false;
				}

				return delete_user_meta( $user_id, APPROVAL_META, $expires );
			}
		);

		lock_residue( $user_id, false );
		last_write_failure( 'binding_busy' );

		return 0;
	}

	lock_residue( $user_id, false );

	if ( true !== $approved ) {
		return 0;
	}

	// An approved account can sign in, so it leaves the unbound count.
	bump_for_account( $user_id );

	log_event(
		'identity_bind_approved',
		array(
			'user_id'        => $user_id,
			'expires'        => $expires,
			'window_minutes' => $minutes,
		)
	);

	return $expires;
}

/**
 * Refuse a sign-in: one `identity_refused` audit line with a fixed reason,
 * then HTTP 400 with the one browser message every identity refusal shares,
 * so a principal learns nothing about whether an account exists, is
 * privileged, or is bound. The reason is only in the log.
 *
 * Never put a NameID, hash, email, login or entityId in $extra: only
 * `detail` from REFUSAL_DETAILS and `mismatch` from MISMATCH_CLASSES are kept.
 *
 * @param string $reason  `email_mismatch`, `unbound_privileged`, `identity_mismatch`, `identity_unbindable`, `idp_cert_mismatch`, or `idp_domain`.
 * @param int    $user_id The account the sign-in matched.
 * @param array  $extra   Optional `detail` and `mismatch`.
 */
function refuse( $reason, $user_id, array $extra = array() ) {
	$data = array(
		'reason'  => $reason,
		'user_id' => (int) $user_id,
		'mode'    => binding_mode(),
	);

	// Which IdP, once there is more than one to tell apart; a one-IdP line is unchanged.
	if ( count( \WPVIP\SSO\Idps\all() ) > 1 ) {
		$data['idp'] = verifying_idp_key();
	}

	if ( isset( $extra['detail'] ) && in_array( $extra['detail'], REFUSAL_DETAILS, true ) ) {
		$data['detail'] = $extra['detail'];
	}

	if ( isset( $extra['mismatch'] ) && in_array( $extra['mismatch'], MISMATCH_CLASSES, true ) ) {
		$data['mismatch'] = $extra['mismatch'];
	}

	// Nothing may be written for this sign-in from here on, even if a site
	// wp_die_handler returns instead of ending the request (PR-04).
	resolved_account( false );

	log_event( 'identity_refused', $data );
	wp_die(
		esc_html__( 'This sign-in could not be matched to an account.', 'vip-sso' ),
		'',
		array( 'response' => 400 )
	);
}

/**
 * Refuse after a binding write that did not win, or return when the account
 * is bound to this very NameID (another request for the same principal got
 * there first, which is fine).
 *
 * Two rows (both requests inserted) are cleared so the account falls back to
 * unbound, and the refusal says `binding_conflict`; anything else that is not
 * a binding to this NameID refuses as a mismatch (fail closed). With per-site
 * SSO configs the binding must also record this request's IdP.
 *
 * @param int    $user_id Account.
 * @param string $hash    The NameID hash this request tried to bind.
 * @param string $idp     The verifying IdP's entityId.
 * @param array  $certs   verified_certs(); the certificate the binding records must be one that verified.
 */
function settle_failed_write( $user_id, $hash, $idp = '', array $certs = array() ) {
	// Another request holds this account's binding lock and may be mid-write: whatever the rows show now can still be
	// undone by it, so this sign-in is refused whatever they show. The person signs in again.
	if ( 'binding_busy' === last_write_failure() ) {
		refuse( 'identity_mismatch', $user_id, array( 'detail' => 'binding_busy' ) );
	}

	// A late request with no certificate determined found the account bound under a certificate set
	// (reconcile_lost_lock()): refused as a bound sign-in in that state is.
	if ( 'cert_mismatch' === last_write_failure() ) {
		refuse( 'idp_cert_mismatch', $user_id );
	}

	$now = stored_binding( $user_id );

	if ( 'bound' === $now['state'] && hash_equals( $now['hash'], $hash ) ) {
		if ( idp_scoped() && ( per_site_mode() ? ! hash_equals( $now['idp'], (string) $idp ) : idp_differs( $now['idp'], (string) $idp ) ) ) {
			refuse( 'identity_mismatch', $user_id, array( 'mismatch' => 'idp' ) );
		}

		if ( $certs ) {
			refresh_bound_account( $user_id, $now, (string) $idp, $certs );
		}

		return;
	}

	if ( 'conflict' === $now['state'] ) {
		clear_binding( $user_id );
		refuse( 'identity_mismatch', $user_id, array( 'detail' => conflict_refusal_detail() ) );
	}

	$failure = last_write_failure();

	// The claim table could not decide: nothing was written, and no one is told why.
	if ( 'store_unavailable' === $failure ) {
		refuse( 'identity_mismatch', $user_id, array( 'detail' => 'store_unavailable' ) );
	}

	// Not a lost race: another account already holds, or is claiming, this NameID. A claim can be ahead of the
	// winner's user meta, which the held check alone would not see.
	if ( 'duplicate' === $failure || binding_held_by_other( $user_id, $hash, (string) $idp ) ) {
		refuse( 'identity_mismatch', $user_id, array( 'detail' => 'binding_duplicate' ) );
	}

	refuse( 'identity_mismatch', $user_id );
}

/**
 * Whether this sign-in may claim the account's approval: always with one IdP;
 * with per-site SSO configs or several IdPs only when it was verified by the
 * IdP the approval was given for. An approval that names no IdP (given before
 * 0.8.0) fails closed per site, like a binding that records none: the operator
 * gives it again with --url. With several IdPs on one scope it is the
 * primary's, as an unrecorded binding is. An approval for another IdP stays in place for its own
 * sign-in, and this one is decided as if there were none.
 *
 * @param int    $user_id Account.
 * @param string $idp     The verifying IdP's entityId.
 * @return bool
 */
function claimable_approval( $user_id, $idp ) {
	if ( ! idp_scoped() ) {
		return true;
	}

	$for = get_user_meta( (int) $user_id, APPROVAL_IDP_META, true );

	if ( ! is_string( $for ) ) {
		return false;
	}

	// One that names no IdP was given before the second IdP existed: the primary's, and nobody's per site.
	return '' !== $for ? hash_equals( $for, (string) $idp ) : ( ! per_site_mode() && unrecorded_binding_is_for( (string) $idp ) );
}

/**
 * Claim an operator's approval of the account's next sign-in, once.
 *
 * Claimed with a compare-and-delete on the stored value, which succeeds for
 * exactly one concurrent caller. An expired approval is removed and reported
 * through $expired; a value that is not a Unix time is ignored.
 *
 * @param int  $user_id Account.
 * @param bool $expired Set true when an expired approval was found.
 * @return bool Whether this call claimed a valid approval.
 */
function claim_approval( $user_id, &$expired ) {
	$raw = get_user_meta( (int) $user_id, APPROVAL_META, true );

	if ( ! is_scalar( $raw ) || ! ctype_digit( (string) $raw ) ) {
		return false;
	}

	if ( (int) $raw <= time() ) {
		$expired = true;
		delete_user_meta( (int) $user_id, APPROVAL_META, $raw );

		return false;
	}

	if ( ! delete_user_meta( (int) $user_id, APPROVAL_META, $raw ) ) {
		return false;
	}

	// The approval is used up: until the binding it pays for is written the
	// account is unbound again, so the census snapshot is stale.
	bump_for_account( (int) $user_id );

	return true;
}

/**
 * Whether the account has an approval row claim_approval() would look at: a
 * value that is a Unix time, expired or not. Read only, from the user meta
 * the sign-in already loaded: no query.
 *
 * @param int $user_id Account.
 * @return bool
 */
function approval_row_present( $user_id ) {
	$raw = get_user_meta( (int) $user_id, APPROVAL_META, true );

	return is_scalar( $raw ) && ctype_digit( (string) $raw );
}

/**
 * `wpsimplesaml_match_user` callback at priority 19, and the entry point for
 * any caller that wants the whole decision with its write: the NameID must be
 * the one the matched account is bound to.
 *
 * Priority 8 runs enforce_binding_early(), the same decision without the first-login
 * write. Priority 8 is after replay protection (5), the VIP Support guard (6) and
 * the email check (7), before role re-application (20), so a refused sign-in
 * changes no roles and writes no binding. Priority 19 is the same callback
 * again for a customer matcher at the default priority 10 that swapped in a
 * different account: it does nothing for an account already evaluated, so
 * the usual cost of the second registration is one lookup. A matcher after
 * 20 is outside the guarantee.
 *
 * The account is the one the sign-in will use: an earlier callback's user,
 * else upstream's own lookup by email. No account means the new-user flow;
 * bind_created_account() handles that. The decision, in order:
 *
 * - Mode off: nothing is checked (index_name_id() keeps its 0.6.0 behavior).
 * - No NameID (or no php-saml instance): refused, `identity_unbindable`.
 * - A transient NameID cannot be bound: an administrator-level account is
 *   refused `identity_unbindable`; an account that holds a binding is refused
 *   `identity_mismatch` with `detail` `name_id_format`; any
 *   other account signs in unbound and nothing is written.
 * - An unexpired operator approval (`wp vip-sso bind --next-sign-in`) is
 *   claimed and the account is (re)bound to this NameID.
 * - Bound to this NameID: passes with no write. Bound to another:
 *   `identity_mismatch`. Two binding rows: cleared, `identity_mismatch` with
 *   `binding_conflict`.
 * - Per-site SSO configs (idp_scoped()): a binding made under another IdP
 *   configuration is `identity_mismatch` with `mismatch` `idp`, transient
 *   NameIDs included. A binding with no IdP recorded (written before 0.8.0)
 *   refuses an administrator-level account the same way, with `detail`
 *   `idp_unrecorded` (an operator rebinds it), and records this IdP for any
 *   other account. With one IdP the IdP is recorded or refreshed, never
 *   compared.
 * - Another account already bound to this NameID (under this IdP, with per-site
 *   configs): no binding is written for this one; `identity_mismatch` with
 *   `binding_duplicate` (write_binding()).
 * - Unbound: in strict mode an administrator-level account is refused
 *   `unbound_privileged` (`approval_expired` when an expired approval was
 *   found); every other case binds this NameID (`first_login`), at priority 19.
 *
 * The write is add-unique then read back (write_binding()), and a refusal
 * returns before any write, so a lost race refuses and a refusal never binds.
 *
 * @param \WP_User|null|false $user       User resolved by an earlier callback.
 * @param string              $email      Email from the assertion.
 * @param array               $attributes SAML attributes: what role mapping will grant (privileged_after_sign_in()).
 * @param string              $name_id    Unused: the NameID and its Format are read from php-saml.
 * @return \WP_User|null|false Unchanged from $user.
 */
function enforce_binding( $user, $email = '', $attributes = array(), $name_id = '' ) { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter.FoundAfterLastUsed -- hook callback: WordPress passes the filter's or action's full argument list.
	$attributes = is_array( $attributes ) ? $attributes : array();

	settle_deferred_binding( $user, $email, $attributes );

	$user = evaluate_binding( $user, $email, true, $attributes );

	// Every identity check has returned: this is the account the role and
	// name writers at 20 may change (resolved_account()), in every mode.
	note_resolved_account( $user, $email );

	if ( MODE_OFF === binding_mode() ) {
		signin_path( 'off' );
	}

	// Last: the sign-in is accepted. Ends what the account held before SSO, once (TAKEOVER_META).
	reset_unmarked_account();

	return $user;
}

/**
 * `wpsimplesaml_match_user` callback at priority 8: enforce_binding() without
 * the first-login write. Every refusal is the same; a first-login binding it
 * would have written is remembered (deferred_binding()) and written at 19, so
 * a customer matcher at 9 to 18 that swaps the account never leaves a binding
 * on the account upstream's email lookup found.
 *
 * @param \WP_User|null|false $user       User resolved by an earlier callback.
 * @param string              $email      Email from the assertion.
 * @param array               $attributes SAML attributes: what role mapping will grant (privileged_after_sign_in()).
 * @param string              $name_id    Unused.
 * @return \WP_User|null|false Unchanged from $user.
 */
function enforce_binding_early( $user, $email = '', $attributes = array(), $name_id = '' ) { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter.FoundAfterLastUsed -- hook callback: WordPress passes the filter's or action's full argument list.
	return evaluate_binding( $user, $email, false, is_array( $attributes ) ? $attributes : array() );
}

/**
 * Write the first-login binding the early pass deferred, if the account the
 * sign-in will use is that account. Upstream uses the returned user, else
 * (null) its own lookup by email, else (false) creates an account; so a
 * swapped-in account, or false, drops the deferred binding and nothing is
 * written for the email-matched account.
 *
 * Before the write, an administrator-level account is refused in strict mode
 * again, since roles can change between the passes, and so is one this
 * sign-in's role mapping will make administrator-level
 * (privileged_after_sign_in()).
 *
 * @param \WP_User|null|false $user       User after the matchers at 9 to 18.
 * @param string              $email      Email from the assertion.
 * @param array               $attributes SAML attributes of this sign-in.
 */
function settle_deferred_binding( $user, $email, array $attributes = array() ) {
	$deferred = deferred_binding();

	if ( null === $deferred ) {
		return;
	}

	deferred_binding( null, true );

	if ( $user instanceof \WP_User ) {
		$final = $user;
	} elseif ( null === $user && is_string( $email ) && '' !== $email ) {
		$final = get_user_by( 'email', $email );
	} else {
		$final = false;
	}

	if ( ! $final instanceof \WP_User || (int) $final->ID !== $deferred['id'] ) {
		return;
	}

	$id = $deferred['id'];

	if ( MODE_STRICT === binding_mode() && privileged_after_sign_in( $final, $attributes ) ) {
		refuse( 'unbound_privileged', $id );
	}

	if ( ! write_first_login_binding( $id, $deferred['hash'], $deferred['idp'], $deferred['certs'], 'deferred' ) ) {
		settle_failed_write( $id, $deferred['hash'], $deferred['idp'], $deferred['certs'] );
	}
}

/**
 * Write a first-login binding and remember which path wrote it. The one place
 * a `first_login` source is written for a sign-in, on both paths (the
 * deferred write at 19 and the direct one), so the two cannot differ. The
 * credential reset is not here: it is keyed on the account's mark, not on
 * this write, and runs once the sign-in is otherwise accepted
 * (reset_unmarked_account()).
 *
 * @param int      $id    Account.
 * @param string   $hash  name_id_hash() of the NameID and Format.
 * @param string   $idp   entityId of the IdP configuration; '' records none.
 * @param string[] $certs Certificates that verified the sign-in.
 * @param string   $path  `first_login` (direct write) or `deferred` (the write the early pass put off).
 * @return bool Whether the account is now bound to exactly $hash by this call.
 */
function write_first_login_binding( $id, $hash, $idp, $certs, $path = 'first_login' ) {
	if ( ! write_binding( $id, $hash, 'first_login', false, $idp, certs_to_record( $certs ), cert_source( $certs ) ) ) {
		return false;
	}

	signin_path( $path );

	return true;
}

/**
 * Which path this request's sign-in took through the binding code, for the
 * reset line: `first_login` and `deferred` both log `source` `first_login`
 * (`deferred` adds `path` `deferred`); `settled`, `transient`, `off`; `bound`
 * when none of those was noted (an account that was already bound, and
 * unmarked: bound before 0.18.4, or a bind whose reset never finished).
 *
 * @param string|null $set   A path to note (RESET_SOURCES), or null to read.
 * @param bool        $reset Forget it (tests; a long-running WP-CLI command).
 * @return string
 */
function signin_path( $set = null, $reset = false ) {
	static $path = 'bound';

	if ( $reset ) {
		$path = 'bound';
	}

	if ( is_string( $set ) && in_array( $set, RESET_SOURCES, true ) ) {
		$path = $set;
	}

	return $path;
}

/**
 * Whether an account carries the mark (TAKEOVER_META): read from the database,
 * not the cache, so a request racing another one sees its mark.
 *
 * @param int $user_id Account.
 * @return bool
 */
function credentials_settled( $user_id ) {
	wp_cache_delete( (int) $user_id, 'user_meta' );

	return (int) get_user_meta( (int) $user_id, TAKEOVER_META, true ) > 0;
}

/**
 * Write the mark. True when the account carries it afterward.
 *
 * @param int $user_id Account.
 * @return bool
 */
function mark_credentials_settled( $user_id ) {
	$user_id = (int) $user_id;

	if ( $user_id < 1 ) {
		return false;
	}

	update_user_meta( $user_id, TAKEOVER_META, time() );

	return credentials_settled( $user_id );
}

/**
 * Delete every row of a user meta key and confirm none is left.
 *
 * @param int    $user_id Account.
 * @param string $key     Meta key.
 * @return bool False when a row survived.
 */
function clear_user_meta_checked( $user_id, $key ) {
	if ( array() === (array) get_user_meta( $user_id, $key, false ) ) {
		return true;
	}

	delete_user_meta( $user_id, $key );

	return array() === (array) get_user_meta( $user_id, $key, false );
}

/**
 * The user meta that holds an account's two-factor enrollment: every
 * provider secret VIP SSO knows (TwoFactor\secret_metas(): authenticator key,
 * backup codes, security keys, VIP's SMS phone, and what a site maps on
 * `vip_sso_2fa_secret_metas`), then the enabled-provider list and the primary
 * provider, so the secrets go while the plugin's trust bookkeeping can still
 * see the provider enabled.
 *
 * @return string[]
 */
function two_factor_enrollment_metas() {
	return array_merge(
		array_keys( \WPVIP\SSO\TwoFactor\secret_metas() ),
		array( \WPVIP\SSO\TwoFactor\ENABLED_PROVIDERS_META, '_two_factor_provider' )
	);
}

/**
 * Reset steps, in order: step name => callable( int $user_id ) returning true
 * (done), null (nothing to do: the integration is not present) or false
 * (failed). A thrown error counts as failed.
 *
 * @return array<string, callable>
 */
function reset_steps() {
	return array(
		'sessions'      => static function ( $id ) {
			$tokens = \WP_Session_Tokens::get_instance( $id );
			$tokens->destroy_all();

			return array() === (array) $tokens->get_all();
		},
		'challenge'     => static function ( $id ) {
			\WPVIP\SSO\TwoFactor\end_challenge( $id );

			return array() === (array) get_user_meta( $id, \WPVIP\SSO\TwoFactor\CHALLENGE_META, false );
		},
		'two_factor'    => static function ( $id ) {
			foreach ( two_factor_enrollment_metas() as $key ) {
				if ( ! clear_user_meta_checked( $id, $key ) ) {
					return false;
				}
			}

			return true;
		},
		'password'      => static function ( $id ) {
			// No mail, no cookie, no session change; clears the reset key. Returns nothing: a failure is an error.
			wp_set_password( wp_generate_password( 64, true, true ), $id );

			return true;
		},
		'app_passwords' => static function ( $id ) {
			$deleted = \WP_Application_Passwords::delete_all_application_passwords( $id );

			return ! is_wp_error( $deleted ) && false !== $deleted;
		},
		'pending_email' => static function ( $id ) {
			return clear_user_meta_checked( $id, '_new_email' );
		},
		'jetpack'       => __NAMESPACE__ . '\\reset_jetpack_user_connection',
		'woocommerce'   => __NAMESPACE__ . '\\reset_woocommerce_customer',
	);
}

/**
 * Disconnect the account's own Jetpack user connection (the user token and
 * the linked WordPress.com account), when Jetpack's connection package is
 * loaded. Manager::disconnect_user( $id, false, true ): the third argument
 * removes the token locally even when Jetpack cannot reach WordPress.com to
 * unlink it (Jetpack's own call tries that unlink first). The site's
 * connection owner is never disconnected, and it is not a failure: the
 * caller reports the skip.
 *
 * @param int $user_id Account.
 * @return bool|string|null null: Jetpack absent or the account not connected;
 *         `jetpack_owner`: the account is the connection owner, left alone;
 *         true: disconnected; false: still connected.
 */
function reset_jetpack_user_connection( $user_id ) {
	if ( ! class_exists( '\\Automattic\\Jetpack\\Connection\\Manager' ) ) {
		return null;
	}

	$manager = new \Automattic\Jetpack\Connection\Manager();

	if ( $manager->is_connection_owner( $user_id ) ) {
		return 'jetpack_owner';
	}

	if ( ! $manager->is_user_connected( $user_id ) ) {
		return null;
	}

	$manager->disconnect_user( $user_id, false, true );

	return ! $manager->is_user_connected( $user_id );
}

/**
 * End the account's WooCommerce customer session and saved cart, when
 * WooCommerce is active. Its session handler trusts its own cookie and the
 * row keyed by the customer ID (the user ID of a signed-in customer), without
 * asking WordPress whether the person is logged in, so a session the previous
 * holder made would still load the account's customer data after the bind.
 * WC_Session_Handler::delete_session() removes the row and its cache entry
 * (it reports nothing); the saved cart is user meta, `_woocommerce_persistent_cart_`
 * plus a blog ID, so every site's copy is removed through user meta calls.
 *
 * @param int $user_id Account.
 * @return bool|null null when WooCommerce is absent.
 */
function reset_woocommerce_customer( $user_id ) {
	if ( ! function_exists( 'WC' ) && ! class_exists( '\\WC_Session_Handler' ) ) {
		return null;
	}

	$handler = null;

	if ( function_exists( 'WC' ) ) {
		$woocommerce = WC();
		$handler     = is_object( $woocommerce ) && isset( $woocommerce->session ) ? $woocommerce->session : null;
	}

	if ( ! is_object( $handler ) && class_exists( '\\WC_Session_Handler' ) ) {
		$handler = new \WC_Session_Handler();
	}

	if ( ! is_object( $handler ) || ! method_exists( $handler, 'delete_session' ) ) {
		return false;
	}

	$handler->delete_session( (string) $user_id );

	foreach ( array_keys( (array) get_user_meta( $user_id ) ) as $key ) {
		if ( 0 === strpos( (string) $key, WC_PERSISTENT_CART_PREFIX ) && ! clear_user_meta_checked( $user_id, (string) $key ) ) {
			return false;
		}
	}

	return true;
}

/**
 * End every way into an account that predates its SSO sign-in, once
 * (PA-vip-sso-234). An account VIP SSO did not create (WooCommerce, Newspack, an
 * unconfirmed email change) may be held by whoever made it, and this sign-in
 * is about to give it the employee's role. Keyed on TAKEOVER_META, not on a
 * binding write, so every path that signs such an account in is covered:
 * a direct or deferred first-login bind, the settled repair, the transient
 * NameID that binds nothing, binding mode off, and a bind whose reset never
 * finished.
 *
 * Runs at the end of enforce_binding(), inside `wpsimplesaml_match_user`
 * before upstream issues this sign-in's auth cookie and after every binding
 * check has passed, so the SSO session is created afterward and is the only
 * one left (its `vip_saml` and `vip_saml_site` flags are written when it is
 * created). Steps (reset_steps()), each checked: all sessions, the pending
 * two-factor challenge, two-factor enrollment, the password (random, no mail),
 * application passwords, a pending email change, the Jetpack user connection,
 * the WooCommerce customer session and saved cart. The mark is written only
 * after every step succeeded. A step that fails writes
 * `identity_credentials_reset_failed`, leaves no mark and refuses this
 * sign-in; the next one tries again.
 */
function reset_unmarked_account() {
	$account = resolved_account();

	if ( ! $account instanceof \WP_User || (int) $account->ID < 1 ) {
		return;
	}

	$id = (int) $account->ID;

	if ( credentials_settled( $id ) ) {
		return;
	}

	$source = MODE_OFF === binding_mode() ? 'off' : signin_path();
	$path   = '';

	// Both first-login paths log `first_login`; the deferred one is noted in `path`.
	if ( 'deferred' === $source ) {
		$source = 'first_login';
		$path   = 'deferred';
	}

	$done = array();
	$skip = array();

	foreach ( reset_steps() as $step => $run ) {
		try {
			$result = $run( $id );
		} catch ( \Throwable $e ) {
			$result = false;
		}

		if ( true === $result ) {
			$done[] = $step;
		} elseif ( is_string( $result ) ) {
			$skip[] = $result;
		} elseif ( false === $result ) {
			log_event(
				'identity_credentials_reset_failed',
				array(
					'user_id' => $id,
					'step'    => $step,
				)
			);

			refuse( 'identity_mismatch', $id, array( 'detail' => 'credentials_reset_failed' ) );

			return;
		}
	}

	if ( ! mark_credentials_settled( $id ) ) {
		log_event(
			'identity_credentials_reset_failed',
			array(
				'user_id' => $id,
				'step'    => 'mark',
			)
		);

		refuse( 'identity_mismatch', $id, array( 'detail' => 'credentials_reset_failed' ) );

		return;
	}

	$line = array(
		'user_id' => $id,
		'source'  => $source,
		'steps'   => $done,
	);

	if ( $skip ) {
		$line['skipped'] = $skip;
	}

	if ( '' !== $path ) {
		$line['path'] = $path;
	}

	log_event( 'identity_credentials_reset', $line );
}

/**
 * The decision shared by enforce_binding() and enforce_binding_early().
 *
 * The transient and `unbound_privileged` refusals judge the account as it
 * will leave the sign-in: administrator-level now, or made administrator-level
 * by this sign-in's role mapping (privileged_after_sign_in(), red team 0.15.0
 * V-01). A bound account and an operator approval are unaffected.
 *
 * @param \WP_User|null|false $user       User resolved by an earlier callback.
 * @param string              $email      Email from the assertion.
 * @param bool                $write      Whether to write a first-login binding now; false defers it.
 * @param array               $attributes SAML attributes of this sign-in.
 * @return \WP_User|null|false Unchanged from $user.
 */
function evaluate_binding( $user, $email, $write, array $attributes = array() ) {
	$mode = binding_mode();

	if ( MODE_OFF === $mode ) {
		return $user;
	}

	if ( $user instanceof \WP_User ) {
		$account = $user;
	} else {
		$account = ( is_string( $email ) && '' !== $email ) ? get_user_by( 'email', $email ) : false;
	}

	if ( ! $account instanceof \WP_User ) {
		return $user;
	}

	$id = (int) $account->ID;

	if ( isset( evaluated_accounts()[ $id ] ) ) {
		return $user;
	}

	evaluated_accounts( $id );

	$asserted = asserted_subject();

	if ( $asserted['ambiguous'] ) {
		refuse( 'identity_unbindable', $id, array( 'detail' => 'subject_ambiguous' ) );
	}

	if ( '' === $asserted['hash'] ) {
		refuse( 'identity_unbindable', $id, array( 'detail' => 'no_name_id' ) );
	}

	$privileged = is_privileged( $account );
	$idp        = verified_idp();
	$certs      = verified_certs();

	if ( $asserted['transient'] ) {
		if ( $privileged || privileged_after_sign_in( $account, $attributes ) ) {
			refuse( 'identity_unbindable', $id, array( 'detail' => 'transient' ) );
		}

		// Binds nothing, and does not reach an account bound under another IdP.
		if ( bound_to_other_idp( $id, $idp ) ) {
			refuse( 'identity_mismatch', $id, array( 'mismatch' => 'idp' ) );
		}

		// Nor any account that holds a binding (one row, or two in conflict): a bound account is held to its
		// NameID whatever Format arrives, and a transient value can never be the one it is bound to (red team
		// 0.13.0 VAL-01). Decided on the binding rows alone, whatever certificate or IdP is recorded with them.
		// Read from the cached user meta: no statement, nothing written.
		if ( 'none' !== stored_binding( $id )['state'] ) {
			refuse( 'identity_mismatch', $id, array( 'detail' => 'name_id_format' ) );
		}

		signin_path( 'transient' );

		return $user;
	}

	$expired = false;

	// An approval row is present: take the account lock BEFORE claiming it, so a sign-in that finds the lock busy
	// is refused with the approval still in place and the person signs in again. No approval row, no lock.
	if ( claimable_approval( $id, $idp ) && approval_row_present( $id ) ) {
		last_write_failure( '' );
		lock_residue( $id, false );

		$outcome = with_binding_lock(
			$id,
			static function () use ( $id, $asserted, $idp, $certs, &$expired ) {
				// Before each write statement: a holder past its lock's deadline writes nothing further.
				if ( lock_deadline_passed( $id ) ) {
					return 'failed';
				}

				if ( ! claim_approval( $id, $expired ) ) {
					return 'lost';
				}

				// The approval's IdP row, by the value read under this lock.
				if ( ! delete_rows_read( $id, APPROVAL_IDP_META ) ) {
					return 'failed';
				}

				return write_binding_locked( $id, $asserted['hash'], 'approved', true, $idp, certs_to_record( $certs ), cert_source( $certs ) ) ? 'bound' : 'failed';
			}
		);

		// This request lost the lock while it wrote: the rows are settled under a fresh lock and that decides
		// (reconcile_lost_lock()). Refused `binding_busy` unless they show exactly this NameID.
		if ( lost_binding_lock( $id ) ) {
			$outcome = reconcile_lost_lock( $id, $asserted['hash'], 'approved', $idp, certs_to_record( $certs ), cert_source( $certs ) ) ? 'bound' : 'failed';
		}

		if ( 'bound' === $outcome ) {
			// An operator's approval is deliberate trust: no reset (TAKEOVER_META).
			mark_credentials_settled( $id );

			return $user;
		}

		// The lock was not free, or the write did not win. 'lost' (another request claimed the approval first,
		// or it had expired) goes on to the stored binding below.
		if ( 'lost' !== $outcome ) {
			settle_failed_write( $id, $asserted['hash'], $idp, $certs );

			return $user;
		}
	}

	$stored = stored_binding( $id );

	if ( 'conflict' === $stored['state'] ) {
		clear_binding( $id );
		refuse( 'identity_mismatch', $id, array( 'detail' => conflict_refusal_detail() ) );
	}

	if ( 'bound' === $stored['state'] ) {
		if ( idp_scoped() ) {
			if ( '' === $stored['idp'] && $privileged && per_site_mode() ) {
				refuse(
					'identity_mismatch',
					$id,
					array(
						'mismatch' => 'idp',
						'detail'   => 'idp_unrecorded',
					)
				);
			}

			if ( idp_differs( $stored['idp'], $idp ) ) {
				refuse( 'identity_mismatch', $id, array( 'mismatch' => 'idp' ) );
			}
		}

		if ( ! hash_equals( $stored['hash'], $asserted['hash'] ) ) {
			refuse( 'identity_mismatch', $id );
		}

		// The certificates, the IdP and the index row recorded with the binding: decided here, written under the
		// account lock only when one of them differs.
		refresh_bound_account( $id, $stored, $idp, $certs );

		return $user;
	}

	if ( MODE_STRICT === $mode && ( $privileged || privileged_after_sign_in( $account, $attributes ) ) ) {
		refuse( 'unbound_privileged', $id, $expired ? array( 'detail' => 'approval_expired' ) : array() );
	}

	if ( ! $write ) {
		deferred_binding(
			array(
				'id'    => $id,
				'hash'  => $asserted['hash'],
				'idp'   => $idp,
				'certs' => $certs,
			)
		);

		return $user;
	}

	if ( ! write_first_login_binding( $id, $asserted['hash'], $idp, $certs ) ) {
		settle_failed_write( $id, $asserted['hash'], $idp, $certs );
	}

	return $user;
}

/**
 * `wpsimplesaml_user_created` callback at priority 11: bind an account SSO
 * has just created to the NameID that created it, so its second sign-in
 * passes. Priority 11, after role mapping and the creation audit line (10),
 * because administrator-level is decided by the roles the mapping applied.
 *
 * A NameID that cannot be bound (transient, or none) leaves a new
 * non-administrator account unbound, as at any sign-in. A new account that
 * role mapping made administrator-level is refused `identity_unbindable`: the
 * row exists, no session is issued, and the preflight lists it, which is
 * better than a session now and a lockout on the second sign-in.
 *
 * @param \WP_User $user       Newly created user.
 * @param array    $attributes Unused.
 */
function bind_created_account( $user, $attributes = array() ) { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter.FoundAfterLastUsed -- hook callback: WordPress passes the filter's or action's full argument list.
	// SSO made this account, so nothing predates it: marked at creation in every binding mode, bound or not,
	// so no later sign-in (after an unbind, say) resets it.
	if ( $user instanceof \WP_User ) {
		mark_credentials_settled( (int) $user->ID );
	}

	if ( ! $user instanceof \WP_User || MODE_OFF === binding_mode() ) {
		return;
	}

	$id = (int) $user->ID;

	evaluated_accounts( $id );

	$asserted = asserted_subject();

	if ( $asserted['ambiguous'] ) {
		refuse( 'identity_unbindable', $id, array( 'detail' => 'subject_ambiguous' ) );
	}

	if ( '' === $asserted['hash'] ) {
		refuse( 'identity_unbindable', $id, array( 'detail' => 'no_name_id' ) );
	}

	if ( $asserted['transient'] ) {
		if ( is_privileged( $user ) ) {
			refuse( 'identity_unbindable', $id, array( 'detail' => 'transient' ) );
		}

		return;
	}

	$idp   = verified_idp();
	$certs = verified_certs();

	if ( ! write_binding( $id, $asserted['hash'], 'created', false, $idp, certs_to_record( $certs ), cert_source( $certs ) ) ) {
		settle_failed_write( $id, $asserted['hash'], $idp, $certs );
	}
}

/**
 * The role slugs on the current site whose definition holds an
 * administrator-level capability (Preflight\grants_admin()).
 *
 * @return string[]
 */
function admin_level_roles() {
	$roles = array();

	foreach ( array_keys( wp_roles()->get_names() ) as $slug ) {
		if ( grants_admin( array( (string) $slug ) ) ) {
			$roles[] = (string) $slug;
		}
	}

	return $roles;
}

/**
 * Whether the administrator-level count covers the whole network: a
 * multisite in network mode. Sign-in refuses an unbound account that is
 * administrator-level on ANY site of the network (is_privileged(),
 * holds_admin_role_elsewhere()), and in network mode the settings and their
 * notice live on Network Settings only, so a count of the current site would
 * miss every other site's administrators (red-team 0.12.1 PR-02).
 *
 * @return bool
 */
function counts_network_wide() {
	return is_multisite() && (bool) apply_filters( 'wpsimplesaml_network_activated', false );
}

/**
 * The role names that make an account administrator-level on another site of
 * the network, as holds_admin_role_elsewhere() judges a role name at sign-in:
 * `administrator`, always, and every role this site's definitions give an
 * administrator-level capability (admin_level_roles(), the one role list).
 *
 * @return string[]
 */
function network_admin_role_names() {
	return array_values( array_unique( array_merge( array( 'administrator' ), admin_level_roles() ) ) );
}

/**
 * The account IDs of the Super Admins, on a multisite: one query over their
 * logins (no total: its rows are counted by the caller), at most
 * MAX_EXAMINED. None on a single site. For the census (src/census.php).
 *
 * @return int[]
 */
function super_admin_ids() {
	if ( ! is_multisite() ) {
		return array();
	}

	$logins = array_slice( array_values( array_filter( (array) get_super_admins(), 'is_string' ) ), 0, MAX_EXAMINED );

	if ( ! $logins ) {
		return array();
	}

	$query = new \WP_User_Query(
		array(
			'blog_id'     => 0,
			'login__in'   => $logins,
			'fields'      => 'ID',
			'number'      => MAX_EXAMINED,
			'count_total' => false,
		)
	);

	return array_values( array_filter( array_map( 'intval', (array) $query->get_results() ) ) );
}

/**
 * Where each account stands, for a list of account IDs, loading their meta in
 * chunks of 500 (one query per chunk, not per account) and deciding in PHP.
 *
 * `status` is one of:
 * - `bound`: bound by 0.6.1 (created, first_login, operator, approved);
 * - `legacy`: bound before account binding existed (the `1` index row);
 * - `pending`: no binding, and an unexpired approval for its next sign-in;
 * - `unbound`: no binding and no approval (a duplicate-row conflict counts as
 *   unbound: the next sign-in clears it).
 * An account that is bound and also has an approval pending (an operator
 * replacing the binding) keeps its bound or legacy status, with
 * `pending_until` set. `cert` is the certificate fingerprint recorded with it, '' when none. `idp` is the entityId recorded with the binding, ''
 * when none is.
 *
 * @param int[] $ids Account IDs.
 * @return array<int, array{status: string, source: string, at: int, pending_until: int, idp: string, cert: string, cert_count: int}> Keyed by ID, in the order given.
 */
function binding_overview( array $ids ) {
	$overview = array();

	foreach ( array_chunk( array_map( 'intval', $ids ), 500 ) as $chunk ) {
		update_meta_cache( 'user', $chunk );

		foreach ( $chunk as $id ) {
			$binding = stored_binding( $id );
			$pending = pending_approval( $id );

			if ( 'bound' === $binding['state'] ) {
				$status = 'legacy' === $binding['source'] ? 'legacy' : 'bound';
			} else {
				$status = $pending > 0 ? 'pending' : 'unbound';
			}

			$overview[ $id ] = array(
				'status'        => $status,
				'source'        => 'bound' === $binding['state'] ? $binding['source'] : '',
				'at'            => $binding['at'],
				'pending_until' => $pending,
				'idp'           => $binding['idp'],
				'cert'          => $binding['cert'],
				'cert_count'    => count( $binding['certs'] ),
			);
		}
	}

	return $overview;
}
