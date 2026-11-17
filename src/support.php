<?php
/**
 * VIP Support access under forced SSO.
 *
 * VIP Support engineers reach customer sites the way the platform has always
 * arranged it: `wp vip support-user add` creates a short-lived account (the
 * vip-support mu-plugin: `_vip_support_user` meta, the `vip_support` role,
 * a verified Automattic address, removed after about one shift), and the
 * engineer signs in with a password through the Automattic proxy, which
 * the edge marks with A8C_PROXIED_REQUEST. The platform already treats that
 * proxy as the engineer's second factor (two-factor.php).
 *
 * Forced SSO sends every wp-login.php request to the customer's IdP, where
 * a VIP Support account does not exist, so support is locked out. With the
 * "VIP Support access" setting on, this module lets exactly that path
 * through and nothing else:
 *
 * - the request must arrive through the Automattic proxy (set by VIP's edge,
 *   not by anything a client sends), or the IdP redirect happens as normal.
 *   Being proxied does not by itself lift forced SSO: with the setting off,
 *   or for any account that is not VIP Support, a proxied request is sent
 *   to the IdP like any other (Security\force_sso() does not trust
 *   upstream's proxied exemption);
 * - the account that then authenticates with a password must be an active,
 *   verified VIP Support user, or the login is refused, with one error for
 *   every refused attempt whatever the password and whether or not the
 *   account exists;
 * - application passwords and XML-RPC stay closed (block_alt_auth_when_forced()
 *   is untouched), and the kill switch and force semantics are unchanged.
 *
 * This is not an in-band break-glass in the sense DESIGN.md rules out: there
 * is no token, query string, or header a customer-side attacker can supply.
 * It is the platform's existing support channel, and the customer can turn
 * it off (settings screen checkbox, or VIP_SAML_ALLOW_VIP_SUPPORT=false).
 *
 * Also closed here: an IdP asserting a VIP Support address could otherwise
 * be matched to that support account by email and inherit its access (super
 * admin on multisite). SAML sign-in to a support account is always refused.
 */

namespace WPVIP\SSO\Support;

use function WPVIP\SSO\env;
use function WPVIP\SSO\env_bool;
use function WPVIP\SSO\setting;
use function WPVIP\SSO\Security\log_event;

/**
 * Whether VIP Support may sign in with a password while SSO is forced.
 * Env/constant wins over the settings checkbox; the checkbox defaults on,
 * matching how support reaches every other VIP site.
 *
 * @return bool
 */
function is_enabled() {
	if ( null !== env( 'VIP_SAML_ALLOW_VIP_SUPPORT' ) ) {
		return env_bool( 'VIP_SAML_ALLOW_VIP_SUPPORT' );
	}

	return (bool) setting( 'allow_vip_support', true );
}

/**
 * Whether the current request came through the Automattic proxy.
 *
 * @return bool
 */
function is_proxied_request() {
	return function_exists( '\\is_proxied_request' ) && \is_proxied_request();
}

/**
 * Whether a user is an active, verified VIP Support user, judged by the
 * platform's own vip-support mu-plugin. Without that plugin nothing counts.
 *
 * @param int $user_id User ID.
 * @return bool
 */
function is_vip_support_user( $user_id ) {
	$class = '\\Automattic\\VIP\\Support_User\\User';

	if ( ! $user_id || ! class_exists( $class ) ) {
		return false;
	}

	return $class::has_vip_support_meta( $user_id )
		&& $class::user_has_vip_support_role( $user_id )
		&& $class::is_verified_automattician( $user_id );
}

/**
 * `wp_authenticate` callback at priority 5, ahead of upstream's
 * authenticate_with_sso() at 10. On a proxied request with the setting on,
 * unhooks the IdP redirect for this request only and restricts the password
 * login that follows to VIP Support accounts.
 */
function allow_vip_support_login() {
	if ( \WPVIP\SSO\kill_switch_on() || ! apply_filters( 'wpsimplesaml_force', false ) ) {
		return;
	}

	if ( ! is_enabled() || ! is_proxied_request() ) {
		return;
	}

	remove_action( 'wp_authenticate', 'HumanMade\\SimpleSaml\\authenticate_with_sso' );
	add_filter( 'authenticate', __NAMESPACE__ . '\\only_vip_support', 100, 3 );
}

/**
 * `authenticate` filter at priority 100, after core's password check (20)
 * and spam check (99). Only added by allow_vip_support_login().
 *
 * A verified VIP Support account passes, and keeps core's own error when
 * its password is wrong. Every other password attempt gets the same error
 * (refuse_password_login()), whatever the password and whether or not the
 * account exists: the check runs after core's, so answering "wrong password"
 * for one and "support only" for another would tell anyone with proxy
 * access which passwords are right. Blank fields keep core's messages,
 * which do not depend on the account.
 *
 * @param \WP_User|\WP_Error|null $user     Result so far.
 * @param string|null             $username Submitted username or email.
 * @param string|null             $password Submitted password.
 * @return \WP_User|\WP_Error|null
 */
function only_vip_support( $user, $username = '', $password = '' ) {
	if ( $user instanceof \WP_User ) {
		if ( is_vip_support_user( $user->ID ) ) {
			log_event(
				'vip_support_login',
				array(
					'user_id'    => (int) $user->ID,
					'user_login' => $user->user_login,
				)
			);

			return $user;
		}

		return refuse_password_login( $user );
	}

	if ( ! is_wp_error( $user ) || ! is_string( $username ) || '' === $username || ! is_string( $password ) || '' === $password ) {
		return $user;
	}

	$account = get_user_by( 'login', $username );

	if ( ! $account && false !== strpos( $username, '@' ) ) {
		$account = get_user_by( 'email', $username );
	}

	if ( $account instanceof \WP_User && is_vip_support_user( $account->ID ) ) {
		return $user;
	}

	return refuse_password_login( $account instanceof \WP_User ? $account : null );
}

/**
 * Log and answer a refused password sign-in. The audit line carries the
 * account ID when one is known (as the database holds it, never what was
 * typed, and never the login) and zero otherwise; the error is the same object shape either way.
 *
 * @param \WP_User|null $account Account the attempt resolved to, if any.
 * @return \WP_Error
 */
function refuse_password_login( $account ) {
	log_event(
		'vip_support_login_refused',
		array(
			'user_id' => $account ? (int) $account->ID : 0,
		)
	);

	return new \WP_Error(
		'vip_sso_support_only',
		__( 'This site requires single sign-on. Password sign-in is only available to VIP Support.', 'vip-sso' )
	);
}

/**
 * `wpsimplesaml_match_user` callback at priority 6 (after replay protection):
 * never let a SAML assertion sign in to a VIP Support account. Resolves the
 * account the same way upstream would (email) when no earlier matcher did,
 * and passes the incoming value through unchanged otherwise.
 *
 * @param \WP_User|null $user       User resolved by an earlier callback.
 * @param string        $email      Email from the assertion.
 * @param array         $attributes Unused.
 * @param string        $name_id    Unused.
 * @return \WP_User|null
 */
function refuse_saml_into_support_account( $user, $email = '', $attributes = array(), $name_id = '' ) { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter.FoundAfterLastUsed -- hook callback: WordPress passes the filter's or action's full argument list.
	$target = $user instanceof \WP_User ? $user : ( $email ? get_user_by( 'email', $email ) : false );

	// Any support account, active or not: an inactive one is still not the
	// IdP's to hand out.
	if ( $target instanceof \WP_User && get_user_meta( $target->ID, '_vip_support_user', true ) ) {
		// As Identity\refuse(): no write for this sign-in, even if a site
		// wp_die_handler returns (PR-04).
		\WPVIP\SSO\Identity\resolved_account( false );

		log_event( 'saml_into_support_refused', array( 'user_id' => (int) $target->ID ) );
		wp_die(
			esc_html__( 'Single sign-on cannot be used to access a VIP Support account.', 'vip-sso' ),
			'',
			array( 'response' => 403 )
		);
	}

	// Record the account this guard actually tested and cleared, so the
	// re-check at priority 18 skips exactly that one. A later callback that
	// swaps in another account is not on the record, whatever its priority
	// or registration order.
	if ( $target instanceof \WP_User ) {
		\WPVIP\SSO\Identity\approved_accounts( (int) $target->ID );
	}

	return $user;
}
