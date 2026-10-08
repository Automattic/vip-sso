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
 * This module closes that collation vector and nothing more: the sign-in is
 * refused unless the asserted address equals the matched account's address
 * after lowercasing and trimming, ASCII only. It stores no state. A case-only
 * variant of the address still passes, by design; telling two identities
 * apart is the job of binding the identity provider's NameID to the account,
 * which is a separate layer built on top of this one.
 *
 * Two pieces, kept apart on purpose:
 *
 * - normalize_email() is the comparison rule, a pure function with no
 *   WordPress dependency. Anything that needs "is this the same address"
 *   (the check below, a later NameID binding) calls it, so there is one rule.
 * - refuse_email_lookalike() is the `wpsimplesaml_match_user` callback at
 *   priority 7. It resolves the account, decides, and either refuses or
 *   passes the incoming value through untouched. A later check in the same
 *   hook (a binding at a higher priority) is a separate callback; this one
 *   does not call it and is not changed by it.
 */

namespace WPVIP\SSO\Identity;

use function WPVIP\SSO\Config\log_once;
use function WPVIP\SSO\Config\setting_audit_name;
use function WPVIP\SSO\env;
use function WPVIP\SSO\Preflight\grants_admin;
use function WPVIP\SSO\Security\log_event;
use function WPVIP\SSO\Security\name_id_hash;
use function WPVIP\SSO\Security\saml_auth;

use const WPVIP\SSO\Preflight\ADMIN_LEVEL_CAPS;
use const WPVIP\SSO\Security\NAME_ID_KEY_PREFIX;
use const WPVIP\SSO\Security\NAME_ID_META_KEY;

/** VIP_SAML_IDENTITY_BINDING values (src/identity.php binds an account to its NameID). */
const MODE_STRICT      = 'strict';
const MODE_FIRST_LOGIN = 'first-login';
const MODE_OFF         = 'off';

/** User meta holding an operator's approval of the next sign-in: the Unix time it expires. */
const APPROVAL_META = '_vip_saml_bind_next';

/** `wp vip-sso bind --next-sign-in` window, in minutes: the default and the largest allowed. */
const DEFAULT_WINDOW_MINUTES = 15;
const MAX_WINDOW_MINUTES     = 1440;

/** Administrator-level accounts the preflight check examines at most, and the IDs it lists at most. */
const MAX_EXAMINED = 20000;
const LIST_CAP     = 1000;

/** The SAML 2.0 NameID format whose value changes every session. */
const TRANSIENT_FORMAT = 'urn:oasis:names:tc:SAML:2.0:nameid-format:transient';

/** Who or what wrote a binding. Stored with its time as the logout index row's value. */
const SOURCES = [ 'created', 'first_login', 'operator', 'approved' ];

/** The `detail` values an `identity_refused` line may carry. A closed list: nothing taken from a sign-in. */
const REFUSAL_DETAILS = [ 'approval_expired', 'binding_conflict', 'transient', 'no_name_id' ];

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
function refuse_email_lookalike( $user, $email = '', $attributes = [], $name_id = '' ) {
	if ( $user instanceof \WP_User || ! is_string( $email ) || '' === $email ) {
		return $user;
	}

	$matched = get_user_by( 'email', $email );

	if ( ! $matched instanceof \WP_User ) {
		return $user;
	}

	$asserted = normalize_email( $email );

	/**
	 * Whether this site accepts non-ASCII email addresses from the identity
	 * provider (internationalized addresses). Off by default.
	 *
	 * @param bool $allow Whether non-ASCII addresses may match an account.
	 */
	$non_ascii_ok = true === apply_filters( 'vip_sso_allow_non_ascii_email', false );

	if ( ( has_non_ascii( $asserted ) && ! $non_ascii_ok ) || normalize_email( $matched->user_email ) !== $asserted ) {
		refuse( 'email_mismatch', (int) $matched->ID );
	}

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

	return in_array( $normalized, [ MODE_STRICT, MODE_FIRST_LOGIN, MODE_OFF ], true ) ? $normalized : null;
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
	static $evaluated = [];

	if ( $reset ) {
		$evaluated = [];
	}

	if ( $mark > 0 ) {
		$evaluated[ (int) $mark ] = true;
	}

	return $evaluated;
}

/**
 * Forget which accounts this request has evaluated.
 */
function reset_request_state() {
	evaluated_accounts( 0, true );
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

	return [
		'value'  => $value,
		'format' => $format,
		'hash'   => '' === $value ? '' : name_id_hash( $value, $format ),
	];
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
 * user meta.
 *
 * @param \WP_User $user Account.
 * @return bool
 */
function holds_admin_role_elsewhere( \WP_User $user ) {
	if ( ! is_multisite() ) {
		return false;
	}

	$meta = get_user_meta( $user->ID );

	foreach ( is_array( $meta ) ? array_keys( $meta ) : [] as $key ) {
		if ( 1 !== preg_match( '/^[A-Za-z0-9_]+capabilities$/', (string) $key ) ) {
			continue;
		}

		$caps = get_user_meta( $user->ID, $key, true );

		foreach ( is_array( $caps ) ? $caps : [] as $name => $granted ) {
			if ( ! $granted ) {
				continue;
			}

			if ( 'administrator' === $name || in_array( $name, ADMIN_LEVEL_CAPS, true ) || grants_admin( [ (string) $name ] ) ) {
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
	$hashes = [];

	foreach ( is_array( $rows ) ? $rows : [] as $row ) {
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
 * @param int $user_id Account.
 * @return array{state: string, hash: string, source: string, at: int}
 *         `state` is 'none', 'bound', or 'conflict' (more than one row);
 *         `hash`, `source` and `at` are empty/0 unless 'bound'.
 */
function stored_binding( $user_id ) {
	$rows = binding_rows( $user_id );

	if ( ! $rows ) {
		return [ 'state' => 'none', 'hash' => '', 'source' => '', 'at' => 0 ];
	}

	if ( count( $rows ) > 1 ) {
		return [ 'state' => 'conflict', 'hash' => '', 'source' => '', 'at' => 0 ];
	}

	$index  = get_user_meta( (int) $user_id, NAME_ID_KEY_PREFIX . $rows[0], true );
	$source = 'legacy';
	$at     = 0;

	if ( is_scalar( $index ) && 1 === preg_match( '/^(created|first_login|operator|approved):(\d+)$/', (string) $index, $match ) ) {
		$source = $match[1];
		$at     = (int) $match[2];
	}

	return [ 'state' => 'bound', 'hash' => $rows[0], 'source' => $source, 'at' => $at ];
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
 * Bind an account to a NameID hash.
 *
 * The write is add-unique then verify: add_user_meta() with $unique does
 * not hold a database constraint (usermeta has none), so after the insert the
 * rows are read back, and exactly one row equal to $hash means this call won.
 * A binding another request wrote first, or two rows from a simultaneous
 * insert, returns false and the caller refuses (fail closed); the caller
 * clears the account on two rows, see enforce_binding().
 *
 * Also writes the logout index row `_vip_saml_nid_<hash>` with the source and
 * the time, and the `identity_bound` audit line.
 *
 * @param int    $user_id Account.
 * @param string $hash    name_id_hash() of the NameID and Format.
 * @param string $source  One of SOURCES.
 * @param bool   $replace Remove an existing binding (and its index row) first.
 * @return bool Whether the account is now bound to exactly $hash by this call.
 */
function write_binding( $user_id, $hash, $source, $replace = false ) {
	$user_id = (int) $user_id;

	if ( $user_id < 1 || ! is_string( $hash ) || 1 !== preg_match( '/^[0-9a-f]{64}$/', $hash ) || ! in_array( $source, SOURCES, true ) ) {
		return false;
	}

	$replaced = false;

	if ( $replace ) {
		$old      = binding_rows( $user_id );
		$replaced = (bool) $old;
		remove_binding_rows( $user_id, $old );
	}

	if ( ! add_user_meta( $user_id, NAME_ID_META_KEY, $hash, true ) ) {
		return false;
	}

	$rows = binding_rows( $user_id );

	if ( 1 !== count( $rows ) || $hash !== $rows[0] ) {
		return false;
	}

	update_user_meta( $user_id, NAME_ID_KEY_PREFIX . $hash, $source . ':' . time() );

	$data = [ 'user_id' => $user_id, 'source' => $source ];

	if ( in_array( $source, [ 'operator', 'approved' ], true ) ) {
		$data['replaced'] = $replaced;
	}

	log_event( 'identity_bound', $data );

	return true;
}

/**
 * Delete binding rows and the logout index row of each.
 *
 * @param int      $user_id Account.
 * @param string[] $rows    Hashes read from the binding rows.
 */
function remove_binding_rows( $user_id, array $rows ) {
	foreach ( $rows as $row ) {
		delete_user_meta( (int) $user_id, NAME_ID_KEY_PREFIX . $row );
	}

	delete_user_meta( (int) $user_id, NAME_ID_META_KEY );
}

/**
 * Remove an account's binding, its logout index row, and any pending
 * approval. Writes no audit line: the caller says why (`identity_unbound`
 * for an operator, `binding_conflict` for a duplicate row).
 *
 * @param int $user_id Account.
 * @return bool Whether anything was removed.
 */
function clear_binding( $user_id ) {
	$user_id  = (int) $user_id;
	$rows     = binding_rows( $user_id );
	$approval = (bool) get_user_meta( $user_id, APPROVAL_META, true );

	remove_binding_rows( $user_id, $rows );
	delete_user_meta( $user_id, APPROVAL_META );

	return $rows || $approval;
}

/**
 * Approve an account's next matching sign-in to bind whatever NameID
 * arrives. Anyone whose assertion matches the account can use it until it is
 * used or expires, which is why the window is short. Replaces an earlier
 * approval.
 *
 * @param int $user_id Account.
 * @param int $minutes Window; clamped to 1 .. MAX_WINDOW_MINUTES.
 * @return int Unix time the approval expires.
 */
function approve_next_sign_in( $user_id, $minutes ) {
	$user_id = (int) $user_id;
	$minutes = max( 1, min( MAX_WINDOW_MINUTES, (int) $minutes ) );
	$expires = time() + $minutes * MINUTE_IN_SECONDS;

	update_user_meta( $user_id, APPROVAL_META, $expires );
	log_event( 'identity_bind_approved', [
		'user_id'        => $user_id,
		'expires'        => $expires,
		'window_minutes' => $minutes,
	] );

	return $expires;
}

/**
 * Refuse a sign-in: one `identity_refused` audit line with a fixed reason,
 * then HTTP 400 with the one browser message every identity refusal shares,
 * so a principal learns nothing about whether an account exists, is
 * privileged, or is bound. The reason is only in the log.
 *
 * Never put a NameID, hash, email or login in $extra: only `detail` from
 * REFUSAL_DETAILS is kept.
 *
 * @param string $reason  `email_mismatch`, `unbound_privileged`, `identity_mismatch`, or `identity_unbindable`.
 * @param int    $user_id The account the sign-in matched.
 * @param array  $extra   Optional `detail`.
 */
function refuse( $reason, $user_id, array $extra = [] ) {
	$data = [
		'reason'  => $reason,
		'user_id' => (int) $user_id,
		'mode'    => binding_mode(),
	];

	if ( isset( $extra['detail'] ) && in_array( $extra['detail'], REFUSAL_DETAILS, true ) ) {
		$data['detail'] = $extra['detail'];
	}

	log_event( 'identity_refused', $data );
	wp_die(
		esc_html__( 'This sign-in could not be matched to an account.', 'vip-sso' ),
		'',
		[ 'response' => 400 ]
	);
}
