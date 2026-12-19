<?php
/**
 * Users without a second factor, with WordPress two-factor required after SAML
 * sign-in (0.17.0, PA-vip-sso-208; plan 3.5, D2 and D10).
 *
 * TwoFactor\outcome_for() decides `setup` for an in-scope user with no accepted
 * factor when the site lets them enroll (mode `enroll`) or an administrator
 * granted a setup pass. This file serves that outcome on the challenge page
 * and keeps what it creates small:
 *
 * - serve_setup(): the "set up two-factor to continue" page. Only a POST with
 *   the form token creates the session (a GET never does, so a prefetch cannot
 *   mint one), and the pass is consumed at that moment.
 * - The setup session (SESSION_SETUP) lasts an hour and is never upgraded: our
 *   own map_meta_cap at priority 0 leaves `read`, `level_0` and `edit_user` on
 *   oneself, whatever the platform's filters do; profile.php and REST refuse
 *   password and email changes; application passwords are off.
 * - The setup pass: user meta, single use, per site, 72 hours by default,
 *   granted from the user's edit screen (by a 2FA session) or WP-CLI.
 *
 * @package WPVIP\SSO
 */

namespace WPVIP\SSO\TwoFactorSetup;

use WPVIP\SSO\Store;
use WPVIP\SSO\TwoFactor;

use function WPVIP\SSO\Security\log_event;

/** The setup pass (user meta): array( site, until, granted_by ). */
const PASS_META = '_vip_sso_2fa_setup_pass';

/** The one-use pass notice flash (user meta of the administrator): array( user, by, result, site, at ). */
const PASS_FLASH_META = '_vip_sso_2fa_setup_flash';

/** How long that flash can be shown after the grant. */
const PASS_FLASH_SECONDS = 300;

/** The one-use confirm notice flash (user meta of the person who confirmed): array( result, site, at ). Lasts PASS_FLASH_SECONDS. */
const CONFIRM_FLASH_META = '_vip_sso_2fa_confirm_flash';

/** Default pass life in hours; `vip_sso_two_factor_setup_pass_hours` changes it, clamped to the bounds below. */
const DEFAULT_PASS_HOURS = 72;
const MIN_PASS_HOURS     = 1;
const MAX_PASS_HOURS     = 168;

/** A setup session lasts one hour (D10). */
const SESSION_LIFETIME = 3600;

/** The admin-post action of the user-edit row. */
const PASS_ACTION = 'vip_sso_2fa_setup';

/** The admin-post action of the profile's "confirm this authenticator" form. */
const CONFIRM_ACTION = 'vip_sso_2fa_confirm';

/**
 * Capabilities a setup session keeps, by name as the platform does
 * (two-factor.php, wpcom_vip_two_factor_filter_caps()), plus `edit_user` on
 * oneself, which setup needs. Everything else, including create_app_password,
 * edit_users, promote_user and edit_user on another account, is refused.
 */
const SETUP_CAPS = array( 'read', 'level_0' );

/**
 * Register the hooks. Called from WPVIP\SSO\bootstrap() after
 * TwoFactor\bootstrap(), so a test that loads the real bootstrap gets the
 * real order.
 */
function bootstrap() {
	// Mark the time core is still resolving the current user, so nothing below asks who it is then.
	add_filter( 'determine_current_user', '\\WPVIP\\SSO\\Security\\user_resolution_started', -PHP_INT_MAX );
	add_filter( 'determine_current_user', '\\WPVIP\\SSO\\Security\\user_resolution_ended', PHP_INT_MAX );
	add_filter( 'map_meta_cap', __NAMESPACE__ . '\\restrict_setup_caps', 0, 4 );
	add_filter( 'user_has_cap', __NAMESPACE__ . '\\restrict_setup_allcaps', PHP_INT_MAX, 4 );
	add_action( 'auth_cookie_valid', __NAMESPACE__ . '\\note_cookie_setup_verdict', 10, 2 );
	add_action( 'user_profile_update_errors', __NAMESPACE__ . '\\guard_profile', 0, 3 );
	add_filter( 'rest_pre_insert_user', __NAMESPACE__ . '\\guard_rest_user', 10, 2 );
	add_filter( 'rest_request_before_callbacks', __NAMESPACE__ . '\\refuse_rest_user_change', 0, 3 );
	add_action( 'admin_init', __NAMESPACE__ . '\\refuse_pending_email_confirmation', 0 );
	add_action( 'personal_options_update', __NAMESPACE__ . '\\refuse_profile_email_change', 0 );
	add_filter( 'wp_is_application_passwords_available_for_user', __NAMESPACE__ . '\\no_application_passwords', 10, 2 );
	add_action( 'admin_notices', __NAMESPACE__ . '\\setup_session_notice' );
	add_action( 'admin_notices', __NAMESPACE__ . '\\pass_result_notice' );
	add_action( 'edit_user_profile', __NAMESPACE__ . '\\render_pass_row' );
	add_action( 'admin_post_' . PASS_ACTION, __NAMESPACE__ . '\\handle_pass_post' );
	add_action( 'show_user_profile', __NAMESPACE__ . '\\render_confirm_forms', 20 );
	add_action( 'admin_post_' . CONFIRM_ACTION, __NAMESPACE__ . '\\handle_confirm_post' );
	add_action( 'admin_notices', __NAMESPACE__ . '\\confirm_result_notice' );
	add_action( 'admin_footer', __NAMESPACE__ . '\\render_pass_form' );
}

// --- The challenge page for the setup outcome ---------------------------------

/**
 * The `setup` outcome at the challenge endpoint (TwoFactor\serve_challenge()
 * calls this, the record already checked for secret, site and expiry).
 *
 * The outcome is decided again here with today's facts: a pass revoked or
 * consumed since the ACS, a factor enrolled since, or a scope change ends the
 * sign-in instead of creating a session.
 *
 * @param \WP_User $user   The user.
 * @param array    $record The challenge record.
 * @param string   $method `GET` or `POST`.
 * @return array `redirect`, or `status` and `html`.
 */
function serve_setup( $user, array $record, $method ) {
	$outcome = TwoFactor\outcome_for( $user );

	if ( 'setup' !== $outcome ) {
		TwoFactor\end_challenge( $user->ID );
		TwoFactor\clear_challenge_cookie();

		if ( 'refuse' === $outcome ) {
			TwoFactor\audit_refused( 'unenrolled', (int) $user->ID );

			return TwoFactor\refusal_page( 'unenrolled' );
		}

		TwoFactor\audit_refused( 'expired', (int) $user->ID );

		return TwoFactor\expired_page();
	}

	if ( 'POST' !== $method ) {
		return render_setup_page( $user, $record );
	}

	$token  = isset( $_POST['vip_sso_2fa_token'] ) ? sanitize_text_field( wp_unslash( $_POST['vip_sso_2fa_token'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- the form token below is the CSRF control (no user, no session, so no nonce).
	$stored = (string) ( $record['form'] ?? '' );

	if ( '' === $token || '' === $stored || ! hash_equals( $stored, hash( 'sha256', $token ) ) ) {
		TwoFactor\end_challenge( $user->ID );
		TwoFactor\clear_challenge_cookie();
		TwoFactor\audit_refused( 'expired', (int) $user->ID );

		return TwoFactor\expired_page();
	}

	// One use, atomically (the same claim row the challenge form uses): of any
	// number of requests holding this token exactly one goes on. A read of the
	// record and a later write would let every request that read first through.
	// The others leave the challenge as it is: the winner is setting up the session.
	$spent = TwoFactor\claim_form_token( $user, $record );

	if ( Store\UNAVAILABLE === $spent ) {
		TwoFactor\audit_refused( 'unavailable', (int) $user->ID );

		return TwoFactor\refusal_page( 'unavailable' );
	}

	if ( Store\CLAIMED !== $spent ) {
		TwoFactor\audit_refused( 'expired', (int) $user->ID );

		return TwoFactor\expired_page();
	}

	// And cleared, so a later replay finds none.
	$record['form'] = '';
	update_user_meta( $user->ID, TwoFactor\CHALLENGE_META, $record );

	$via = 'enroll' === TwoFactor\unenrolled_mode() ? 'enroll' : 'pass';

	// The pass is spent here, once: a second sign-in holding the same pass loses.
	if ( 'pass' === $via && ! consume_pass( (int) $user->ID, (int) get_current_blog_id() ) ) {
		TwoFactor\end_challenge( $user->ID );
		TwoFactor\clear_challenge_cookie();
		TwoFactor\audit_refused( 'unenrolled', (int) $user->ID );

		return TwoFactor\refusal_page( 'unenrolled' );
	}

	// Land on the profile, where the factors are set up, not on the deep link.
	$record['redirect'] = admin_url( 'profile.php#two-factor-options' );

	$result = TwoFactor\complete( $user, $record, null, array( TwoFactor\SESSION_SETUP => time() + SESSION_LIFETIME ), SESSION_LIFETIME );

	log_event(
		'two_factor_setup_session',
		array(
			'user_id' => (int) $user->ID,
			'site_id' => (int) get_current_blog_id(),
			'via'     => $via,
		)
	);

	return $result;
}

/**
 * The "set up two-factor to continue" page: what happens, one button, Cancel.
 *
 * @param \WP_User $user   The user.
 * @param array    $record The challenge record.
 * @return array status, html.
 */
function render_setup_page( $user, array $record ) {
	$form_token   = TwoFactor\random_token();
	$cancel_token = TwoFactor\random_token();

	$record['form']   = hash( 'sha256', $form_token );
	$record['cancel'] = hash( 'sha256', $cancel_token );
	update_user_meta( $user->ID, TwoFactor\CHALLENGE_META, $record );

	$action = site_url( 'wp-login.php?action=' . TwoFactor\CHALLENGE_ACTION, 'login_post' );
	$cancel = site_url( 'wp-login.php?action=' . TwoFactor\CHALLENGE_ACTION . '&cancel=' . rawurlencode( $cancel_token ), 'login' );

	$inner  = '<h2 class="vip-sso-2fa-heading">' . esc_html__( 'Set up two-factor authentication to continue', 'vip-sso' ) . '</h2>';
	$inner .= '<p class="message">' . esc_html__( 'This site requires two-factor authentication and your account does not have it yet. You will be signed in for one hour, with access to your profile only, so you can set it up. Then sign out and sign in again: you will be asked for a code.', 'vip-sso' ) . '</p>';
	$inner .= '<form name="vip_sso_2fa_setup_form" id="loginform" action="' . esc_url( $action ) . '" method="post">';
	$inner .= '<input type="hidden" name="vip_sso_2fa_token" value="' . esc_attr( $form_token ) . '" />';
	$inner .= '<p class="submit"><button type="submit" name="vip_sso_2fa_setup" value="1" class="button button-primary button-large">' . esc_html__( 'Continue to set up', 'vip-sso' ) . '</button></p>';
	$inner .= '</form>';
	$inner .= '<p id="backtoblog"><a href="' . esc_url( $cancel ) . '">' . esc_html__( 'Cancel sign-in', 'vip-sso' ) . '</a></p>';

	return TwoFactor\render_page( __( 'Set up two-factor authentication', 'vip-sso' ), $inner, 200 );
}

// --- The setup session's limits (D10) -----------------------------------------

/**
 * Filter callback for `map_meta_cap` at priority 0: under a setup session the
 * current user keeps `read`, `level_0` and `edit_user` on oneself, nothing
 * else. By capability name, so it holds whatever the platform's own filter
 * does, and a Super Admin is refused too (core honors do_not_allow).
 *
 * @param string[] $caps    Primitive capabilities required.
 * @param string   $cap     Capability being checked.
 * @param int      $user_id The user.
 * @param array    $args    Context, `edit_user` carries the target's ID.
 * @return string[]
 */
function restrict_setup_caps( $caps, $cap, $user_id, $args = array() ) {
	// Called from the second-factor gate inside determine_current_user: the current user is not known yet.
	if ( \WPVIP\SSO\Security\user_is_resolving() ) {
		return $caps;
	}

	$current = (int) get_current_user_id();

	if ( ! $user_id || (int) $user_id !== $current || ! TwoFactor\is_setup_session() ) {
		return $caps;
	}

	if ( in_array( $cap, SETUP_CAPS, true ) ) {
		return $caps;
	}

	if ( 'edit_user' === $cap && ! empty( $args ) && (int) $user_id === (int) $args[0] ) {
		return $caps;
	}

	return array( 'do_not_allow' );
}

/**
 * Filter callback for `user_has_cap` at the last priority: a backstop for
 * restrict_setup_caps(). A later `map_meta_cap` callback (site or plugin code
 * mapping a custom capability to a primitive) can replace `do_not_allow`; this
 * removes every capability except the setup set from the current user's
 * capabilities for the check, so the primitive it mapped to is not held
 * (verify 0.17.0 r1 V-12).
 *
 * @param bool[]   $allcaps All the user's capabilities.
 * @param string[] $caps    Primitive capabilities being checked.
 * @param array    $args    Arguments of the check.
 * @param \WP_User $user    The user.
 * @return bool[]
 */
function restrict_setup_allcaps( $allcaps, $caps = array(), $args = array(), $user = null ) { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter.Found -- hook callback: WordPress passes all four.
	if ( ! is_object( $user ) || empty( $user->ID ) || setup_ruled_out( (int) $user->ID ) || \WPVIP\SSO\Security\user_is_resolving() ) {
		return $allcaps;
	}

	if ( get_current_user_id() !== (int) $user->ID || ! TwoFactor\is_setup_session() ) {
		return $allcaps;
	}

	$allcaps = (array) $allcaps;

	foreach ( array_keys( $allcaps ) as $name ) {
		if ( ! in_array( (string) $name, SETUP_CAPS, true ) ) {
			$allcaps[ $name ] = false;
		}
	}

	foreach ( (array) $caps as $name ) {
		if ( ! in_array( (string) $name, SETUP_CAPS, true ) ) {
			$allcaps[ $name ] = false;
		}
	}

	return $allcaps;
}

/**
 * Action callback for `auth_cookie_valid`: note, for each cookie core accepts,
 * whether its session is a live setup session. Only a session that was read and
 * is not one is noted (`false`); anything else (unreadable, no token) leaves no
 * verdict, so the checks that follow still run in full (fail closed).
 *
 * @param array    $cookie_elements Parsed cookie: username, expiration, token, hmac, scheme.
 * @param \WP_User $user            The user the cookie validated as.
 */
function note_cookie_setup_verdict( $cookie_elements, $user = null ) {
	$user_id = is_object( $user ) ? (int) ( $user->ID ?? 0 ) : 0;
	$token   = is_array( $cookie_elements ) ? (string) ( $cookie_elements['token'] ?? '' ) : '';

	if ( ! $user_id || '' === $token || ! class_exists( 'WP_Session_Tokens' ) ) {
		return;
	}

	$session = \WP_Session_Tokens::get_instance( $user_id )->get( $token );

	if ( is_array( $session ) && ! \WPVIP\SSO\Security\is_live_setup_session( $session ) ) {
		$GLOBALS['vip_sso_setup_verdicts'][ $user_id ][ $token ] = false;
	}
}

/**
 * Whether every cookie that authenticated this request for the user is a
 * session known not to be a setup session, so a capability check needs no more
 * work: no current-user read, no session read, once per capability check
 * (verify 0.17.0 r2, R2-05). Nothing noted, a token with no verdict, or a
 * request with no cookie (token authentication) is not ruled out.
 *
 * @param int $user_id The user whose capabilities are checked.
 * @return bool
 */
function setup_ruled_out( $user_id ) {
	$tokens = $GLOBALS['vip_sso_cookie_tokens'][ $user_id ] ?? array();

	if ( ! $tokens ) {
		return false;
	}

	foreach ( array_keys( $tokens ) as $token ) {
		if ( '' === (string) $token || false !== ( $GLOBALS['vip_sso_setup_verdicts'][ $user_id ][ (string) $token ] ?? null ) ) {
			return false;
		}
	}

	return true;
}

/**
 * Action callback for `user_profile_update_errors`: a setup session cannot
 * change a password or an email address on the profile screen.
 *
 * @param \WP_Error $errors Errors, by reference in core.
 * @param bool      $update Whether this updates a user.
 * @param object    $user   The user being saved, by reference in core.
 */
function guard_profile( $errors, $update = true, $user = null ) { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter.Found -- hook callback: WordPress passes all three.
	if ( ! TwoFactor\is_setup_session() || ! is_object( $user ) ) {
		return;
	}

	// The posted email was already neutralized and audited before core stored it (refuse_profile_email_change()).
	if ( email_change_attempted() ) {
		$errors->add( 'vip_sso_2fa_setup_restricted', restricted_message( 'email' ) );

		return;
	}

	$change = restricted_change( $user );

	if ( null === $change ) {
		return;
	}

	$errors->add( 'vip_sso_2fa_setup_restricted', restricted_message( $change ) );
	note_restricted( $change );
}

/**
 * Whether this request tried an email change that was refused before core
 * could act on it. Set by refuse_profile_email_change() and
 * refuse_pending_email_confirmation(); read by guard_profile() and the notice.
 *
 * @param bool|null $set True to record an attempt, false to clear, null to read.
 * @return bool
 */
function email_change_attempted( $set = null ) {
	static $attempted = false;

	if ( null !== $set ) {
		$attempted = (bool) $set;
	}

	return $attempted;
}

/**
 * Action callback for `personal_options_update` at priority 0, ahead of core's
 * send_confirmation_on_profile_email() (priority 10): under a setup session a
 * posted email other than the account's own is put back to the account's own
 * before core can park it as `_new_email` and mail a confirmation link to the
 * new address. Whoever holds the identity provider account controls that
 * address, so the pending change would be an email change (D10). The refusal
 * message then shows through user_profile_update_errors (guard_profile()).
 *
 * @param int $user_id The user being saved.
 */
function refuse_profile_email_change( $user_id = 0 ) { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter.Found -- hook callback: WordPress passes the user ID.
	if ( ! TwoFactor\is_setup_session() || ! isset( $_POST['email'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Missing -- core verified the nonce before this action; this only withholds a value.
		return;
	}

	$current = get_userdata( (int) get_current_user_id() );

	if ( ! $current ) {
		return;
	}

	// Core compares the unslashed string as is; so does this, so any difference is caught.
	$posted = (string) wp_unslash( $_POST['email'] ); // phpcs:ignore WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- compared, never stored.

	if ( (string) $current->user_email === $posted ) {
		return;
	}

	$_POST['email'] = wp_slash( (string) $current->user_email ); // phpcs:ignore WordPress.Security.NonceVerification.Missing -- see above.

	email_change_attempted( true );
	note_restricted( 'email' );
}

/**
 * Action callback for `admin_init` at priority 0: core confirms a pending
 * email change from `?newuseremail=<hash>` on the profile screen. A setup
 * session never confirms one, however it got there (a link mailed to the new
 * address before the session, or a stale `_new_email`).
 */
function refuse_pending_email_confirmation() {
	if ( ! isset( $_GET['newuseremail'] ) || ! TwoFactor\is_setup_session() ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- withholding a value, not acting on it.
		return;
	}

	unset( $_GET['newuseremail'], $_REQUEST['newuseremail'] );

	email_change_attempted( true );
	note_restricted( 'email_confirm' );
	add_action( 'admin_notices', __NAMESPACE__ . '\\email_refused_notice' );
}

/**
 * Action callback for `admin_notices`: the refusal message for a refused
 * confirmation link.
 */
function email_refused_notice() {
	printf( '<div class="notice notice-error"><p>%s</p></div>', esc_html( restricted_message( 'email' ) ) );
}

/**
 * Filter callback for `rest_pre_insert_user`: the same refusal on REST.
 *
 * @param object           $prepared The prepared user object.
 * @param \WP_REST_Request $request  The request.
 * @return object|\WP_Error
 */
function guard_rest_user( $prepared, $request = null ) { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter -- hook callback: WordPress passes both.
	if ( ! TwoFactor\is_setup_session() || ! is_object( $prepared ) || is_wp_error( $prepared ) ) {
		return $prepared;
	}

	$change = restricted_change( $prepared );

	if ( null === $change ) {
		return $prepared;
	}

	note_restricted( 'rest_' . $change );

	return new \WP_Error( 'rest_forbidden', restricted_message( $change ), array( 'status' => 403 ) );
}

/**
 * Filter callback for `rest_request_before_callbacks` at priority 0: under a
 * setup session, a write to the user's own record (`/wp/v2/users/me` or
 * `/wp/v2/users/<own id>`) that carries a new password or another email
 * address is answered 403 `rest_forbidden` before core's callback runs. The
 * `rest_pre_insert_user` guard cannot do this alone: core's update_item()
 * never checks the WP_Error that filter returns.
 *
 * @param \WP_REST_Response|\WP_HTTP_Response|\WP_Error|mixed $response Result so far.
 * @param array                                              $handler  Matched handler.
 * @param \WP_REST_Request                                   $request  The request.
 * @return mixed
 */
function refuse_rest_user_change( $response, $handler = array(), $request = null ) { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter -- hook callback: WordPress passes all three.
	if ( ! is_object( $request ) || ! TwoFactor\is_setup_session() ) {
		return $response;
	}

	if ( ! in_array( strtoupper( (string) $request->get_method() ), array( 'POST', 'PUT', 'PATCH' ), true ) ) {
		return $response;
	}

	$own = (int) get_current_user_id();

	if ( ! preg_match( '#^/wp/v2/users/(me|\d+)/?$#i', (string) $request->get_route(), $match ) ) {
		return $response;
	}

	if ( 'me' !== strtolower( $match[1] ) && (int) $match[1] !== $own ) {
		return $response;
	}

	$prepared = new \stdClass();
	$password = $request->get_param( 'password' );
	$email    = $request->get_param( 'email' );

	if ( is_string( $password ) && '' !== $password ) {
		$prepared->user_pass = $password;
	}

	if ( is_string( $email ) ) {
		$prepared->user_email = $email;
	}

	$change = restricted_change( $prepared );

	if ( null === $change ) {
		return $response;
	}

	note_restricted( 'rest_' . $change );

	return new \WP_Error( 'rest_forbidden', restricted_message( $change ), array( 'status' => 403 ) );
}

/**
 * Which refused change a prepared user object carries: a new password, or an
 * email address other than the account's own. A user object without an ID is a
 * new account, which the capabilities already refuse; it counts as a change.
 *
 * @param object $user The prepared or saved user.
 * @return string|null `password`, `email` or null.
 */
function restricted_change( $user ) {
	if ( ! empty( $user->user_pass ) ) {
		return 'password';
	}

	if ( isset( $user->user_email ) && '' !== (string) $user->user_email ) {
		$current = get_userdata( (int) get_current_user_id() );

		if ( ! $current || 0 !== strcmp( (string) $user->user_email, (string) $current->user_email ) ) {
			return 'email';
		}
	}

	return null;
}

/**
 * @param string $change `password` or `email`.
 * @return string
 */
function restricted_message( $change ) {
	if ( 'email' === $change ) {
		return __( 'The email address cannot be changed in a two-factor setup session. Finish setting up, then sign in again.', 'vip-sso' );
	}

	return __( 'The password cannot be changed in a two-factor setup session. Finish setting up, then sign in again.', 'vip-sso' );
}

/**
 * One audit line for a refused change (rare, user-initiated).
 *
 * @param string $action `password`, `email`, `rest_password` or `rest_email`.
 */
function note_restricted( $action ) {
	log_event(
		'two_factor_setup_restricted',
		array(
			'user_id' => (int) get_current_user_id(),
			'site_id' => (int) get_current_blog_id(),
			'action'  => (string) $action,
		)
	);
}

/**
 * Filter callback for `wp_is_application_passwords_available_for_user`: off
 * under a setup session, so the section and the REST routes say so. The
 * capability refusal above is the control; this keeps the screen honest.
 *
 * @param bool     $available Whether available.
 * @param \WP_User $user      The user.
 * @return bool
 */
function no_application_passwords( $available, $user = null ) { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter -- hook callback: WordPress passes both.
	return TwoFactor\is_setup_session() ? false : $available;
}

/**
 * Action callback for `admin_notices`: what a setup session is, and how it ends.
 */
function setup_session_notice() {
	if ( ! TwoFactor\is_setup_session() ) {
		return;
	}

	$session = \WPVIP\SSO\Security\current_saml_session();
	$left    = is_array( $session ) ? (int) ( $session[ TwoFactor\SESSION_SETUP ] ?? 0 ) - time() : 0;

	// No readable session (the fail-closed path) or no time left: no duration is promised.
	if ( $left < 1 ) {
		printf(
			'<div class="notice notice-info"><p>%s</p></div>',
			esc_html__( 'You are signed in to set up two-factor authentication. This session only lets you change your own two-factor settings and ends soon. When you are done, sign out and sign in again: you will be asked for a code.', 'vip-sso' )
		);

		return;
	}

	$minutes = max( 1, (int) ceil( $left / 60 ) );

	printf(
		'<div class="notice notice-info"><p>%s</p></div>',
		esc_html(
			sprintf(
				/* translators: %d: minutes left in the setup session. */
				_n(
					'You are signed in to set up two-factor authentication. This session only lets you change your own two-factor settings and ends in about %d minute. When you are done, sign out and sign in again: you will be asked for a code.',
					'You are signed in to set up two-factor authentication. This session only lets you change your own two-factor settings and ends in about %d minutes. When you are done, sign out and sign in again: you will be asked for a code.',
					$minutes,
					'vip-sso'
				),
				$minutes
			)
		)
	);
}

// --- The setup pass -------------------------------------------------------------

/**
 * Pass life in hours: the filter (default 72), or an explicit request,
 * clamped to 1 through 168.
 *
 * @param int|null $requested Hours asked for (WP-CLI --hours), or null.
 * @return int
 */
function pass_hours( $requested = null ) {
	/**
	 * Hours a setup pass lasts (clamped to 1 through 168).
	 *
	 * @param int $hours Default 72.
	 */
	$hours = (int) apply_filters( 'vip_sso_two_factor_setup_pass_hours', DEFAULT_PASS_HOURS );

	if ( null !== $requested ) {
		$hours = (int) $requested;
	}

	return max( MIN_PASS_HOURS, min( MAX_PASS_HOURS, $hours ) );
}

/**
 * The stored pass when it is well formed.
 *
 * @param int $user_id User ID.
 * @return array|null array( site, until, granted_by ), or null.
 */
function get_pass( $user_id ) {
	$pass = get_user_meta( (int) $user_id, PASS_META, true );

	if ( ! is_array( $pass ) || ! isset( $pass['site'], $pass['until'] ) ) {
		return null;
	}

	return array(
		'site'       => (int) $pass['site'],
		'until'      => (int) $pass['until'],
		'granted_by' => (int) ( $pass['granted_by'] ?? 0 ),
	);
}

/**
 * Whether the user holds an unexpired pass for this site (read only;
 * TwoFactor\outcome_for() asks it at the ACS).
 *
 * @param int $user_id User ID.
 * @param int $site_id Blog ID.
 * @return bool
 */
function pass_active( $user_id, $site_id ) {
	$pass = get_pass( $user_id );

	return null !== $pass && $pass['site'] === (int) $site_id && $pass['until'] >= time();
}

/**
 * Whether the signed-in session is a two-factor session: it passed a code
 * through this plugin's challenge (`vip_saml_2fa`) or through Two Factor's own
 * login (`two-factor-login`) with a provider that counts. The user must be the one the request is
 * signed in as.
 *
 * @param int $user_id The user claiming it.
 * @return bool
 */
function session_is_two_factor( $user_id ) {
	$current = (int) get_current_user_id();

	if ( ! $user_id || (int) $user_id !== $current || ! class_exists( 'WP_Session_Tokens' ) ) {
		return false;
	}

	// The sessions behind the cookies core validated for this request, never
	// the unvalidated LOGGED_IN cookie (RT-P-01). Every one of them must be a
	// two-factor session that counts: a request that also carries a setup session is not.
	$tokens = \WPVIP\SSO\Security\authenticating_tokens( (int) $user_id );

	if ( ! $tokens ) {
		return false;
	}

	$manager = \WP_Session_Tokens::get_instance( (int) $user_id );

	foreach ( $tokens as $token ) {
		$session = $manager->get( $token );

		if ( ! is_array( $session ) || ! session_passed_a_counted_factor( $session ) ) {
			return false;
		}
	}

	return true;
}

/**
 * Whether a session array passed a second factor that counts: this plugin's
 * challenge (`vip_saml_2fa`), or Two Factor's own login with a provider that
 * is not excluded as a factor (the Email provider is, D5, and a session can
 * earn `two-factor-login` with it; verify 0.17.0 r1 V-11).
 *
 * @param array $session The session.
 * @return bool
 */
function session_passed_a_counted_factor( array $session ) {
	if ( ! empty( $session[ TwoFactor\SESSION_COMPLETE ] ) ) {
		return true;
	}

	$provider = (string) ( $session['two-factor-provider'] ?? '' );

	return ! empty( $session['two-factor-login'] ) && '' !== $provider && ! in_array( $provider, TwoFactor\EXCLUDED_PROVIDERS, true );
}

/**
 * Why a grant is refused, or null when allowed. `$by` below 1 is the
 * environment's own authority (WP-CLI, site code): it may grant what a person
 * could not (the CLI warns about enroll mode instead). A user must hold
 * `edit_user` on the target, not be the target, and be signed in with a
 * two-factor session; and, as the user-edit row only offers a pass in these
 * cases, the target must have no accepted factor and the site must not be in
 * `enroll` mode (a pass would sit unused, or never be spent).
 *
 * @param int $user_id The user the pass is for.
 * @param int $by      Granting user ID, 0 for the environment.
 * @return string|null `invalid_user`, `self`, `session`, `capability`, `has_factor`, `enroll_mode` or null.
 */
function grant_refusal( $user_id, $by ) {
	if ( $user_id < 1 || ! get_userdata( $user_id ) ) {
		return 'invalid_user';
	}

	if ( $by < 1 ) {
		return null;
	}

	if ( $by === $user_id ) {
		return 'self';
	}

	if ( ! session_is_two_factor( $by ) ) {
		return 'session';
	}

	if ( ! user_can( get_userdata( $by ), 'edit_user', $user_id ) ) {
		return 'capability';
	}

	if ( TwoFactor\challenge_providers( get_userdata( $user_id ) ) ) {
		return 'has_factor';
	}

	return 'enroll' === TwoFactor\unenrolled_mode() ? 'enroll_mode' : null;
}

/**
 * Grant a setup pass: this site only, one use, `$hours` long.
 *
 * @param int $user_id The user.
 * @param int $site_id Blog ID the pass is honored on.
 * @param int $hours   Life in hours (clamped 1 through 168).
 * @param int $by      Granting user ID, 0 for WP-CLI.
 * @return bool False when refused (self, a session without two-factor, no capability, no such user, a user with a factor, enroll mode for a person granting).
 */
function grant_pass( $user_id, $site_id, $hours, $by ) {
	$user_id = (int) $user_id;
	$site_id = (int) $site_id;
	$by      = (int) $by;
	$reason  = $site_id < 1 ? 'invalid_site' : grant_refusal( $user_id, $by );

	if ( null !== $reason ) {
		log_event(
			'two_factor_setup_pass_refused',
			array(
				'user_id' => $user_id,
				'site_id' => $site_id,
				'by'      => $by,
				'reason'  => $reason,
			)
		);

		return false;
	}

	$hours = pass_hours( $hours );

	update_user_meta(
		$user_id,
		PASS_META,
		array(
			'site'       => $site_id,
			'until'      => time() + $hours * 3600,
			'granted_by' => $by,
		)
	);

	log_event(
		'two_factor_setup_pass_granted',
		array(
			'user_id' => $user_id,
			'site_id' => $site_id,
			'by'      => $by,
			'hours'   => $hours,
		)
	);

	return true;
}

/**
 * Revoke a user's pass.
 *
 * @param int $user_id The user.
 * @return bool False when there was none.
 */
function revoke_pass( $user_id ) {
	$user_id = (int) $user_id;
	$pass    = get_pass( $user_id );

	if ( null === $pass || ! delete_user_meta( $user_id, PASS_META ) ) {
		return false;
	}

	log_event(
		'two_factor_setup_pass_revoked',
		array(
			'user_id' => $user_id,
			'site_id' => $pass['site'],
			'by'      => (int) get_current_user_id(),
		)
	);

	return true;
}

/**
 * Spend the pass: true for exactly one caller. The delete names the stored
 * value, so two concurrent sign-ins cannot both delete it.
 *
 * @param int $user_id The user.
 * @param int $site_id Blog ID the pass must be for.
 * @return bool
 */
function consume_pass( $user_id, $site_id ) {
	if ( ! pass_active( $user_id, $site_id ) ) {
		return false;
	}

	return (bool) delete_user_meta( (int) $user_id, PASS_META, get_user_meta( (int) $user_id, PASS_META, true ) );
}

// --- The user-edit row -----------------------------------------------------------

/**
 * Action callback for `edit_user_profile`: the "SSO two-factor setup" row on
 * another user's edit screen. The button belongs to a separate form
 * (`form` attribute, the form itself printed in the footer), so it neither
 * nests in the profile form nor becomes its Enter-key default button.
 *
 * @param \WP_User $profile_user The user being edited.
 */
function render_pass_row( $profile_user ) {
	if ( ! is_object( $profile_user ) || empty( $profile_user->ID ) || ! TwoFactor\required() ) {
		return;
	}

	$id = (int) $profile_user->ID;

	$viewer = (int) get_current_user_id();

	if ( $id === $viewer || ( function_exists( 'is_network_admin' ) && is_network_admin() ) || ! viewer_can_edit( $id ) ) {
		return;
	}

	$site     = (int) get_current_blog_id();
	$has      = (bool) TwoFactor\challenge_providers( $profile_user );
	$active   = pass_active( $id, $site );
	$pass     = get_pass( $id );
	$may      = session_is_two_factor( (int) get_current_user_id() );
	$enroll   = 'enroll' === TwoFactor\unenrolled_mode();
	$hours    = pass_hours();
	$describe = 'vip-sso-2fa-setup-status';

	if ( $has ) {
		$status = __( 'This user has two-factor authentication set up, so no pass is needed.', 'vip-sso' );
	} elseif ( $enroll ) {
		$status = __( 'This site lets users without two-factor authentication sign in to set it up, so no pass is needed.', 'vip-sso' );
	} elseif ( $active && $pass ) {
		$status = sprintf(
			/* translators: %s: date and time the pass ends. */
			__( 'Setup is allowed until %s. It works once, on this site only.', 'vip-sso' ),
			wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), $pass['until'] )
		);
	} else {
		$status = __( 'No setup pass. This user cannot sign in with SSO until two-factor authentication is set up or a pass allows it.', 'vip-sso' );

		if ( TwoFactor\accepted_providers( $profile_user ) ) {
			$status .= ' ' . __( 'This account has a second factor that this site does not count yet: it was set up on another site of this network after two-factor was required here. After a setup pass, the user can confirm it on their profile with one code.', 'vip-sso' );
		}
	}

	echo '<h2>' . esc_html__( 'SSO two-factor setup', 'vip-sso' ) . '</h2>';
	echo '<table class="form-table" role="presentation"><tr><th scope="row">' . esc_html__( 'Setup pass', 'vip-sso' ) . '</th><td>';
	echo '<p id="' . esc_attr( $describe ) . '">' . esc_html( $status ) . '</p>';

	if ( ! $has && ! $enroll ) {
		if ( ! $may ) {
			echo '<p class="description">' . esc_html__( 'Your session did not use two-factor authentication, so you cannot allow setup. Sign in again with a code to do it.', 'vip-sso' ) . '</p>';
		} else {
			$op    = $active ? 'revoke' : 'grant';
			$label = $active
				? __( 'Revoke', 'vip-sso' )
				/* translators: %d: hours the pass lasts. */
				: sprintf( _n( 'Allow setup for %d hour', 'Allow setup for %d hours', $hours, 'vip-sso' ), $hours );

			echo '<button type="submit" class="button" form="vip-sso-2fa-setup-form" aria-describedby="' . esc_attr( $describe ) . '">' . esc_html( $label ) . '</button>';

			$GLOBALS['vip_sso_2fa_setup_form'] = array(
				'user_id' => $id,
				'op'      => $op,
			);
		}
	}

	echo '</td></tr></table>';
}

/**
 * Whether the signed-in user may edit this account.
 *
 * @param int $user_id Target user.
 * @return bool
 */
function viewer_can_edit( $user_id ) {
	$viewer = get_userdata( (int) get_current_user_id() );

	return $viewer && user_can( $viewer, 'edit_user', (int) $user_id );
}

/**
 * Action callback for `admin_footer`: the form the row's button submits.
 */
function render_pass_form() {
	$form = $GLOBALS['vip_sso_2fa_setup_form'] ?? null;

	if ( ! is_array( $form ) ) {
		return;
	}

	echo '<form id="vip-sso-2fa-setup-form" method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
	echo '<input type="hidden" name="action" value="' . esc_attr( PASS_ACTION ) . '" />';
	echo '<input type="hidden" name="user_id" value="' . esc_attr( (string) $form['user_id'] ) . '" />';
	echo '<input type="hidden" name="op" value="' . esc_attr( (string) $form['op'] ) . '" />';
	wp_nonce_field( 'vip_sso_2fa_setup_' . $form['user_id'], 'vip_sso_2fa_setup_nonce', false );
	echo '</form>';
}

/**
 * Do one pass operation for the signed-in user and say how it went.
 *
 * @param int    $user_id Target user.
 * @param string $op      `grant` or `revoke`.
 * @return string `granted`, `revoked` or `refused`.
 */
function run_pass_operation( $user_id, $op ) {
	$user_id = (int) $user_id;
	$by      = (int) get_current_user_id();
	$result  = do_pass_operation( $user_id, (string) $op, $by );

	// Every result, a refusal included, is a flash: a query argument alone shows nothing.
	if ( $by > 0 ) {
		note_pass_flash( $by, $user_id, $result );
	}

	return $result;
}

/**
 * The pass operation itself, without its notice flash.
 *
 * @param int    $user_id Target user.
 * @param string $op      `grant` or `revoke`.
 * @param int    $by      The signed-in user.
 * @return string `granted`, `revoked` or `refused`.
 */
function do_pass_operation( $user_id, $op, $by ) {
	if ( $by < 1 || ! TwoFactor\required() || ! viewer_can_edit( $user_id ) ) {
		return 'refused';
	}

	if ( 'grant' === $op ) {
		return grant_pass( $user_id, (int) get_current_blog_id(), pass_hours(), $by ) ? 'granted' : 'refused';
	}

	if ( 'revoke' === $op ) {
		return revoke_pass( $user_id ) ? 'revoked' : 'refused';
	}

	return 'refused';
}

/**
 * Keep a one-use flash for the administrator who just changed a pass: the
 * notice below shows only against this, never on a query argument alone. It
 * names the person it was made for, the administrator, the result and the site
 * (user meta is network-wide), so it shows on that user's screen, to that
 * administrator, for that result, on that site.
 *
 * @param int    $by      Administrator who changed the pass.
 * @param int    $user_id User the pass is for.
 * @param string $result  `granted`, `revoked` or `refused`.
 */
function note_pass_flash( $by, $user_id, $result ) {
	update_user_meta(
		(int) $by,
		PASS_FLASH_META,
		array(
			'user'   => (int) $user_id,
			'by'     => (int) $by,
			'result' => (string) $result,
			'site'   => (int) get_current_blog_id(),
			'at'     => time(),
		)
	);
}

/**
 * Action callback for `admin_post_vip_sso_2fa_setup`: nonce, capability, the
 * operation, then back to the user's edit screen with the result.
 */
function handle_pass_post() {
	$user_id = isset( $_POST['user_id'] ) ? absint( wp_unslash( $_POST['user_id'] ) ) : 0;

	check_admin_referer( 'vip_sso_2fa_setup_' . $user_id, 'vip_sso_2fa_setup_nonce' );

	$op     = isset( $_POST['op'] ) ? sanitize_key( wp_unslash( $_POST['op'] ) ) : '';
	$result = run_pass_operation( $user_id, $op );

	wp_safe_redirect( add_query_arg( 'vip_sso_2fa_setup', $result, get_edit_user_link( $user_id ) ) );
	exit;
}

/**
 * Action callback for `admin_notices`: the result of the last pass operation.
 */
function pass_result_notice() {
	$result = isset( $_GET['vip_sso_2fa_setup'] ) ? sanitize_key( wp_unslash( $_GET['vip_sso_2fa_setup'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- display only, from a fixed list.

	$messages = array(
		'granted' => array( 'success', __( 'Setup allowed. The user can now sign in once to set up two-factor authentication.', 'vip-sso' ) ),
		'revoked' => array( 'success', __( 'Setup pass revoked.', 'vip-sso' ) ),
		'refused' => array( 'error', __( 'The setup pass was not changed. You need a session that used two-factor authentication, and permission to edit this user.', 'vip-sso' ) ),
	);

	if ( ! isset( $messages[ $result ] ) ) {
		return;
	}

	// Every notice shows only against a flash made for this screen's user, by
	// this administrator, for this result, on this site.
	if ( ! consume_pass_flash( $result ) ) {
		return;
	}

	printf( '<div class="notice notice-%1$s"><p>%2$s</p></div>', esc_attr( $messages[ $result ][0] ), esc_html( $messages[ $result ][1] ) );
}

/**
 * Take the current user's one-use pass flash: true once after a real grant or
 * revoke or refusal made in the last few minutes by this administrator, on this
 * site, for the user whose screen this is, with the same result. False for any other request, which
 * leaves a flash that was made for another screen or result in place until it
 * lapses.
 *
 * @param string $result `granted`, `revoked` or `refused`, from the query argument.
 * @return bool
 */
function consume_pass_flash( $result ) {
	$user_id = (int) get_current_user_id();
	$flash   = $user_id > 0 ? get_user_meta( $user_id, PASS_FLASH_META, true ) : null;

	if ( ! is_array( $flash ) ) {
		return false;
	}

	if ( (int) ( $flash['at'] ?? 0 ) + PASS_FLASH_SECONDS < time() ) {
		delete_user_meta( $user_id, PASS_FLASH_META );

		return false;
	}

	// The edit screen names its user; the profile screen has none and is the current user's own.
	$screen = isset( $_GET['user_id'] ) ? absint( wp_unslash( $_GET['user_id'] ) ) : $user_id; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- display only; compared with the flash.

	if ( (int) ( $flash['user'] ?? 0 ) !== $screen || (int) ( $flash['by'] ?? 0 ) !== $user_id || (string) ( $flash['result'] ?? '' ) !== (string) $result || (int) ( $flash['site'] ?? 0 ) !== (int) get_current_blog_id() ) {
		return false;
	}

	delete_user_meta( $user_id, PASS_FLASH_META );

	return true;
}


// --- Confirm an existing authenticator for this site ---------------------------

/**
 * The providers a user can confirm on this site, as Two Factor's provider
 * objects by key: only in a live setup session an administrator's pass
 * allowed on this site, on a site that holds providers to the trust rule, and
 * only providers the user has enabled that this site does not count.
 *
 * @param \WP_User $user The signed-in user.
 * @return object[] Provider key => provider.
 */
function confirmable_providers( $user ) {
	if ( ! is_object( $user ) || empty( $user->ID ) || ! TwoFactor\available() || ! TwoFactor\tracking_trust() || ! TwoFactor\is_setup_session() ) {
		return array();
	}

	$session = \WPVIP\SSO\Security\current_saml_session();

	if ( ! is_array( $session ) || 'pass' !== ( $session[ TwoFactor\SESSION_SETUP_VIA ] ?? '' ) || (int) ( $session['vip_saml_site'] ?? 0 ) !== (int) get_current_blog_id() ) {
		return array();
	}

	$available = (array) \Two_Factor_Core::get_available_providers_for_user( $user );
	$out       = array();

	foreach ( TwoFactor\untrusted_providers( $user ) as $key ) {
		if ( is_object( $available[ $key ] ?? null ) ) {
			$out[ $key ] = $available[ $key ];
		}
	}

	return $out;
}

/**
 * A form token for the confirm forms: random, and signed for this user and
 * this session, so only the server can issue one. It is spent once
 * (run_confirm()).
 *
 * @param int    $user_id User ID.
 * @param string $scope   Hash of the session token.
 * @return string `id.signature`.
 */
function confirm_form_token( $user_id, $scope ) {
	$id = TwoFactor\random_token();

	return $id . '.' . hash_hmac( 'sha256', 'confirm|' . (int) $user_id . '|' . $scope . '|' . $id, wp_salt( 'nonce' ) );
}

/**
 * The id of a confirm form token that is signed for this user and session, or ''.
 *
 * @param string $token  Posted token.
 * @param int    $user_id User ID.
 * @param string $scope  Hash of the session token.
 * @return string
 */
function confirm_form_token_id( $token, $user_id, $scope ) {
	$parts = explode( '.', (string) $token, 2 );

	if ( 2 !== count( $parts ) || '' === $parts[0] ) {
		return '';
	}

	$expected = hash_hmac( 'sha256', 'confirm|' . (int) $user_id . '|' . $scope . '|' . $parts[0], wp_salt( 'nonce' ) );

	return hash_equals( $expected, $parts[1] ) ? $parts[0] : '';
}

/**
 * Action callback for `show_user_profile` at priority 20: in a pass setup
 * session, each enabled provider this site does not count, with a form that
 * takes one code from it. The forms are printed in the footer
 * (`form` attribute), as the user-edit row's is, so they never nest in the
 * profile form.
 *
 * @param \WP_User $profile_user The user whose profile is shown.
 */
function render_confirm_forms( $profile_user ) {
	$current = (int) get_current_user_id();

	if ( ! is_object( $profile_user ) || (int) $profile_user->ID !== $current ) {
		return;
	}

	$providers = confirmable_providers( $profile_user );
	$token     = \WPVIP\SSO\Security\authenticating_token( (int) $profile_user->ID );

	if ( ! $providers || '' === $token ) {
		return;
	}

	$form_token = confirm_form_token( (int) $profile_user->ID, hash( 'sha256', $token ) );

	echo '<h2 id="vip-sso-2fa-confirm">' . esc_html__( 'Confirm an authenticator for this site', 'vip-sso' ) . '</h2>';
	echo '<p>' . esc_html__( 'This site does not count the second factors below yet: they were set up on another site of this network. Enter one current code from each one you want this site to accept. You do not need to remove or set it up again.', 'vip-sso' ) . '</p>';
	echo '<table class="form-table" role="presentation">';

	foreach ( $providers as $key => $provider ) {
		$label = method_exists( $provider, 'get_label' ) ? (string) $provider->get_label() : (string) $key;
		$form  = 'vip-sso-2fa-confirm-' . sanitize_key( (string) $key );
		$field = $form . '-code';

		echo '<tr><th scope="row"><label for="' . esc_attr( $field ) . '">' . esc_html( $label ) . '</label></th><td>';
		echo '<input type="text" class="regular-text" id="' . esc_attr( $field ) . '" name="authcode" form="' . esc_attr( $form ) . '" autocomplete="one-time-code" /> ';
		echo '<button type="submit" class="button" form="' . esc_attr( $form ) . '">' . esc_html__( 'Confirm this authenticator for this site', 'vip-sso' ) . '</button>';
		echo '</td></tr>';

		$GLOBALS['vip_sso_2fa_confirm_forms'][ $form ] = array(
			'provider' => (string) $key,
			'token'    => $form_token,
			'user_id'  => (int) $profile_user->ID,
		);
	}

	echo '</table>';

	add_action( 'admin_footer', __NAMESPACE__ . '\\render_confirm_form_shells' );
}

/**
 * Action callback for `admin_footer`: the forms the profile's confirm buttons submit.
 */
function render_confirm_form_shells() {
	foreach ( (array) ( $GLOBALS['vip_sso_2fa_confirm_forms'] ?? array() ) as $id => $form ) {
		echo '<form id="' . esc_attr( $id ) . '" method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
		echo '<input type="hidden" name="action" value="' . esc_attr( CONFIRM_ACTION ) . '" />';
		echo '<input type="hidden" name="provider" value="' . esc_attr( $form['provider'] ) . '" />';
		echo '<input type="hidden" name="vip_sso_2fa_confirm_token" value="' . esc_attr( $form['token'] ) . '" />';
		wp_nonce_field( 'vip_sso_2fa_confirm_' . $form['user_id'], 'vip_sso_2fa_confirm_nonce', false );
		echo '</form>';
	}
}

/**
 * Judge one confirm request. The one path that adds a site to a provider's
 * trust list. In order: the session may confirm this provider; the signed form
 * token is spent once (Store\claim); one of the session's MAX_ATTEMPTS attempts
 * is taken before the code is judged (the cap is per setup session, so parallel
 * requests cannot judge more than it); then Two Factor's own provider
 * validation judges the code. Only a passed code adds this site.
 *
 * @param \WP_User $user       The signed-in user.
 * @param string   $key        Provider key.
 * @param string   $form_token Posted form token.
 * @return string `confirmed`, `failed`, `ended`, `wait`, `unavailable` or `refused`.
 */
function run_confirm( $user, $key, $form_token ) {
	$providers = confirmable_providers( $user );
	$session   = \WPVIP\SSO\Security\current_saml_session();
	$token     = \WPVIP\SSO\Security\authenticating_token( (int) $user->ID );

	if ( ! isset( $providers[ $key ] ) || ! is_array( $session ) || '' === $token ) {
		return 'refused';
	}

	$scope   = hash( 'sha256', $token );
	$id      = confirm_form_token_id( $form_token, (int) $user->ID, $scope );
	$expires = (int) ( $session[ TwoFactor\SESSION_SETUP ] ?? 0 ) + 60;

	if ( '' === $id ) {
		return 'refused';
	}

	$spent = Store\claim( Store\KIND_2FA_FORM, 'confirm-form|' . (int) $user->ID . '|' . $scope . '|' . $id, $expires );

	if ( Store\UNAVAILABLE === $spent ) {
		return 'unavailable';
	}

	if ( Store\CLAIMED !== $spent ) {
		return 'refused';
	}

	// Two Factor is holding this user back after a wrong code: judge nothing
	// and spend no attempt.
	if ( TwoFactor\rate_limit_wait( $user ) > 0 ) {
		return 'wait';
	}

	$attempt = 0;

	for ( $n = 1; $n <= TwoFactor\MAX_ATTEMPTS; $n++ ) {
		$state = Store\claim( Store\KIND_2FA_ATTEMPT, 'confirm-try|' . (int) $user->ID . '|' . $scope . '|' . $n, $expires );

		if ( Store\CLAIMED === $state ) {
			$attempt = $n;
			break;
		}

		if ( Store\UNAVAILABLE === $state ) {
			return 'unavailable';
		}
	}

	if ( 0 === $attempt ) {
		return 'ended';
	}

	$result = \Two_Factor_Core::process_provider( $providers[ $key ], $user, true );

	if ( true === $result && TwoFactor\trust_add_site( (int) $user->ID, $key, (int) get_current_blog_id() ) ) {
		log_event(
			'two_factor_factor_confirmed',
			array(
				'user_id'  => (int) $user->ID,
				'site_id'  => (int) get_current_blog_id(),
				'provider' => $key,
			)
		);

		return 'confirmed';
	}

	if ( true === $result ) {
		return 'unavailable';
	}

	if ( is_wp_error( $result ) ) {
		do_action( 'wp_login_failed', $user->user_login, $result ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- core's hook, as Two Factor fires it.
	}

	log_event(
		'two_factor_failed',
		array(
			'user_id' => (int) $user->ID,
			'site_id' => (int) get_current_blog_id(),
			'count'   => (int) get_user_meta( $user->ID, defined( 'Two_Factor_Core::USER_FAILED_LOGIN_ATTEMPTS_KEY' ) ? \Two_Factor_Core::USER_FAILED_LOGIN_ATTEMPTS_KEY : '_two_factor_failed_login_attempts', true ),
		)
	);

	return TwoFactor\MAX_ATTEMPTS <= $attempt ? 'ended' : 'failed';
}

/**
 * Action callback for `admin_post_vip_sso_2fa_confirm`: nonce, then the
 * confirm, then back to the profile with the result.
 */
function handle_confirm_post() {
	$user_id = (int) get_current_user_id();

	check_admin_referer( 'vip_sso_2fa_confirm_' . $user_id, 'vip_sso_2fa_confirm_nonce' );

	$user   = get_userdata( $user_id );
	$key    = isset( $_POST['provider'] ) ? sanitize_text_field( wp_unslash( $_POST['provider'] ) ) : '';
	$token  = isset( $_POST['vip_sso_2fa_confirm_token'] ) ? sanitize_text_field( wp_unslash( $_POST['vip_sso_2fa_confirm_token'] ) ) : '';
	$result = $user ? run_confirm( $user, $key, $token ) : 'refused';

	update_user_meta(
		$user_id,
		CONFIRM_FLASH_META,
		array(
			'result' => (string) $result,
			'site'   => (int) get_current_blog_id(),
			'at'     => time(),
		)
	);

	wp_safe_redirect( add_query_arg( 'vip_sso_2fa_confirm', $result, admin_url( 'profile.php' ) ) . '#vip-sso-2fa-confirm' );
	exit;
}

/**
 * Take the current user's one-use confirm flash: true once after a real
 * confirm made in the last few minutes by this user, on this site, with the
 * same result as the query argument. False for any other request, which
 * leaves a flash made for another result in place until it lapses.
 *
 * @param string $result The result named by the query argument.
 * @return bool
 */
function consume_confirm_flash( $result ) {
	$user_id = (int) get_current_user_id();
	$flash   = $user_id > 0 ? get_user_meta( $user_id, CONFIRM_FLASH_META, true ) : null;

	if ( ! is_array( $flash ) ) {
		return false;
	}

	if ( (int) ( $flash['at'] ?? 0 ) + PASS_FLASH_SECONDS < time() ) {
		delete_user_meta( $user_id, CONFIRM_FLASH_META );

		return false;
	}

	if ( (string) ( $flash['result'] ?? '' ) !== (string) $result || (int) ( $flash['site'] ?? 0 ) !== (int) get_current_blog_id() ) {
		return false;
	}

	delete_user_meta( $user_id, CONFIRM_FLASH_META );

	return true;
}

/**
 * Action callback for `admin_notices`: the result of the last confirm.
 */
function confirm_result_notice() {
	$result = isset( $_GET['vip_sso_2fa_confirm'] ) ? sanitize_key( wp_unslash( $_GET['vip_sso_2fa_confirm'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- display only, from a fixed list.

	$messages = array(
		'confirmed'   => array( 'success', __( 'Authenticator confirmed for this site. Sign out and sign in again: you will be asked for a code.', 'vip-sso' ) ),
		'failed'      => array( 'error', __( 'That code was not accepted. Try the next code.', 'vip-sso' ) ),
		'ended'       => array( 'error', __( 'Too many attempts. Sign in again, and ask an administrator to allow setup again.', 'vip-sso' ) ),
		'wait'        => array( 'error', '' ),
		'unavailable' => array( 'error', __( 'The code could not be checked right now. Try again in a moment.', 'vip-sso' ) ),
		'refused'     => array( 'error', __( 'The authenticator was not confirmed. Reload your profile and try again.', 'vip-sso' ) ),
	);

	if ( ! isset( $messages[ $result ] ) ) {
		return;
	}

	// Shown only against a flash this user's own confirm made, on this site, for this result.
	if ( ! consume_confirm_flash( $result ) ) {
		return;
	}

	if ( 'wait' === $result ) {
		$messages['wait'][1] = TwoFactor\rate_limit_message();
	}

	printf( '<div class="notice notice-%1$s"><p>%2$s</p></div>', esc_attr( $messages[ $result ][0] ), esc_html( $messages[ $result ][1] ) );
}
