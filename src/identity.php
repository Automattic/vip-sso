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
use function WPVIP\SSO\Security\log_event;

/** VIP_SAML_IDENTITY_BINDING values (src/identity.php binds an account to its NameID). */
const MODE_STRICT      = 'strict';
const MODE_FIRST_LOGIN = 'first-login';
const MODE_OFF         = 'off';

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
		log_event( 'identity_refused', [
			'reason'  => 'email_mismatch',
			'user_id' => (int) $matched->ID,
		] );
		wp_die(
			esc_html__( 'This sign-in could not be matched to an account.', 'vip-sso' ),
			'',
			[ 'response' => 400 ]
		);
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
