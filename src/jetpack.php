<?php // phpcs:disable WordPress.Files.FileName.InvalidClassFileName, Universal.Files.SeparateFunctionsFromOO.Mixed, Generic.Files.OneObjectStructurePerFile.MultipleFound -- one file per feature (Composer files autoload); the two guard classes are the array callbacks IXR_Server needs and stay beside the functions that build them.
/**
 * Jetpack connection requests under forced SSO (review item I-13, M1).
 *
 * WordPress.com signs requests to a Jetpack site with a token secret the
 * site and WordPress.com share. A request signed with a user's token
 * authenticates as that user: on any REST route (`?_for=jetpack`, through
 * Jetpack's `determine_current_user` callback) and on Jetpack's XML-RPC
 * methods (`xmlrpc.php?for=jetpack`, `?for=jetpack&jetpack=comms`), which
 * strip every `authenticate` filter and never read `xmlrpc_enabled`. None of
 * it reaches the `wp_authenticate` action where forced SSO sends a sign-in
 * to the IdP, so an offboarded user, or one dodging the IdP's MFA, keeps
 * reach through WordPress.com for as long as the link exists.
 *
 * While SSO is forced, or while the opt-in `VIP_SAML_REFUSE_JETPACK_USER_TOKENS`
 * is on (PA-vip-sso-057), this refuses, for every user except the Jetpack
 * connection owner:
 *
 * - a user-token verification, on `jetpack_signature_check_token`, the one
 *   filter every verified signature passes through (Connection Manager
 *   internal_verify_xml_rpc_signature()). It returns false, never a
 *   WP_Error: a WP_Error would fire `jetpack_verify_signature_error` and
 *   Jetpack's Error_Handler, which VIP turns into "broken connection" debug
 *   headers. Jetpack then treats the request as unsigned.
 * - a `jetpack.jsonAPI` call, which a blog-token request may make, that
 *   would act as a refused user (`internal` user ID, or the user an OAuth
 *   client code names; both are the second element of the user arguments).
 *
 * Not refused, as platform trust: requests signed with the blog token
 * (Stats, Activity Log, Akismet, Sync, Connection Pilot) and with the VIP
 * connection owner's own token, and `jetpack.remoteProvision`.
 *
 * Same gate as application passwords and XML-RPC
 * (Security\block_alt_auth_when_forced()): the kill switch lifts it, and
 * `vip_sso_allow_alt_auth_when_forced` reopens it. A site can keep named
 * users with `vip_sso_allow_jetpack_user_token`.
 *
 * Timing: Jetpack memoizes the first verification of a request, made by
 * Connection Manager::configure() on `plugins_loaded` priority 2. bootstrap()
 * runs when vip-sso.php loads, so as a plugin or client-mu-plugin the filter
 * is in place before `plugins_loaded` fires at all. Loading through the
 * Integrations Center is the planned graduation path, not a current load
 * mode (see platform/class-vip-sso-integration.php, "Before graduating"):
 * there vip-sso.php must load before Query Monitor's `plugins_loaded` 1
 * callback, which looks up the current user. The two opt-out filters are read at that point too,
 * so a site that sets them must do so from a plugin or client-mu-plugin, not
 * a theme.
 *
 * Dispatch re-check (PA-vip-sso-049, red-team 0.8.0 V-02): forcing a theme adds
 * on `wpsimplesaml_force` after `plugins_loaded` is not seen by that first,
 * memoized verification, so a user token that passed it is checked again where
 * the request is dispatched, when every plugin and the theme have loaded:
 *
 * - XML-RPC: `jetpack_xmlrpc_unauthenticated_methods` (built when the XML-RPC
 *   server is constructed, with the authenticated user as its third argument).
 *   For a refused user every method is replaced by a refusal.
 * - REST: `rest_pre_dispatch`, for a current user whose user token passed the
 *   first verification.
 *
 * Both write the same `jetpack_token_refused` line as the early refusal, once
 * per user and transport.
 */

namespace WPVIP\SSO\Jetpack;

use WPVIP\SSO\Security;

use function WPVIP\SSO\env_bool;

/**
 * Register the refusals. Called from vip-sso.php as the file loads.
 */
function bootstrap() {
	// Last, so no earlier callback can turn the refusal back into a pass.
	add_filter( 'jetpack_signature_check_token', __NAMESPACE__ . '\\refuse_user_token', PHP_INT_MAX );
	// Last, after Jetpack (10) has added jetpack.jsonAPI.
	add_filter( 'jetpack_xmlrpc_unauthenticated_methods', __NAMESPACE__ . '\\guard_json_api', PHP_INT_MAX );
	// Dispatch re-check (PA-vip-sso-049): after guard_json_api, so the refusal is the last word.
	add_filter( 'jetpack_xmlrpc_unauthenticated_methods', __NAMESPACE__ . '\\refuse_methods_at_dispatch', PHP_INT_MAX, 3 );
	// First, so no earlier short-circuit can serve a refused user.
	add_filter( 'rest_pre_dispatch', __NAMESPACE__ . '\\refuse_rest_at_dispatch', 1, 1 );
}

/**
 * Whether Jetpack user-token requests are refused at all right now: SSO
 * forced, kill switch off, alternative sign-in not reopened; or, on a site
 * that is not forced, the opt-in VIP_SAML_REFUSE_JETPACK_USER_TOKENS is on
 * (PA-vip-sso-057) and the kill switch is off. The per-user
 * `vip_sso_allow_jetpack_user_token` filter applies either way.
 *
 * @return bool
 */
function refusal_active() {
	if ( ! Security\block_alt_auth_when_forced( true ) ) {
		return true;
	}

	return ! \WPVIP\SSO\kill_switch_on() && env_bool( 'VIP_SAML_REFUSE_JETPACK_USER_TOKENS' );
}

/**
 * The local user ID of the Jetpack connection owner, 0 when there is none
 * or Jetpack's connection package is not loaded. Jetpack memoizes it.
 *
 * @return int
 */
function connection_owner_id() {
	if ( ! class_exists( '\\Automattic\\Jetpack\\Connection\\Manager' ) ) {
		return 0;
	}

	$owner = ( new \Automattic\Jetpack\Connection\Manager() )->get_connection_owner_id();

	return is_int( $owner ) && $owner > 0 ? $owner : 0;
}

/**
 * Whether a Jetpack request acting as this user is refused.
 *
 * Never the blog (0) and never the connection owner. Otherwise refused while
 * refusal_active(), unless `vip_sso_allow_jetpack_user_token` keeps the user.
 *
 * @param int $user_id Local user ID the request would act as.
 * @return bool
 */
function refuses_user( $user_id ) {
	$user_id = (int) $user_id;

	if ( $user_id <= 0 || connection_owner_id() === $user_id ) {
		return false;
	}

	if ( ! refusal_active() ) {
		return false;
	}

	/**
	 * Keep a user's Jetpack connection requests while SSO is forced.
	 *
	 * Default false: WordPress.com cannot act as the user on this site
	 * through Jetpack while SSO is forced. Return true for a user with a
	 * reviewed need. Such a user's linked WordPress.com account then reaches
	 * the site without the identity provider and without its MFA, including
	 * after the identity provider has disabled the account.
	 *
	 * @param bool $allow   Whether to keep the user's requests. Default false.
	 * @param int  $user_id The local user ID the request acts as.
	 */
	return ! apply_filters( 'vip_sso_allow_jetpack_user_token', false, $user_id );
}

/**
 * The transport of the request being verified: 'xmlrpc' for xmlrpc.php and
 * Jetpack's alternate endpoint (`?for=jetpack`, which defines XMLRPC_REQUEST
 * only after this first verification), 'rest' otherwise.
 *
 * @return string
 */
function transport() {
	// phpcs:ignore WordPress.Security.NonceVerification.Recommended, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- routing only, mirrors Jetpack's own check; compared, never output.
	$for = isset( $_GET['for'] ) ? $_GET['for'] : null;

	return ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST ) || 'jetpack' === $for ? 'xmlrpc' : 'rest';
}

/**
 * Write one `jetpack_token_refused` line per user, transport and method in a
 * request. Jetpack verifies the same request more than once (each Connection
 * Manager instance memoizes its own result), and each pass reaches the
 * filter. Never the token or signature.
 *
 * @param int    $user_id   Refused user.
 * @param string $transport 'rest' or 'xmlrpc'.
 * @param string $method    XML-RPC method name for a jsonAPI refusal, '' otherwise.
 */
function record_refusal( $user_id, $transport, $method = '' ) {
	$key = $user_id . '|' . $transport . '|' . $method;

	if ( isset( $GLOBALS['vip_sso_jetpack_token_refused'][ $key ] ) ) {
		return;
	}

	$GLOBALS['vip_sso_jetpack_token_refused'][ $key ] = true;

	$data = array(
		'user_id'   => (int) $user_id,
		'transport' => $transport,
	);

	if ( '' !== $method ) {
		$data['method'] = $method;
	}

	Security\log_event( 'jetpack_token_refused', $data );
}

/**
 * Filter callback for `jetpack_signature_check_token`: a verified user-token
 * signature for a refused user becomes false, so Jetpack treats the request
 * as unsigned. Blog-token results and every other value pass unchanged.
 *
 * @filter jetpack_signature_check_token PHP_INT_MAX
 *
 * @param array|mixed $verified `type`, `token_key`, `user_id` from Jetpack.
 * @return array|mixed|false
 */
function refuse_user_token( $verified ) {
	if ( ! is_array( $verified ) || ! isset( $verified['type'] ) || 'user' !== $verified['type'] ) {
		return $verified;
	}

	$user_id = isset( $verified['user_id'] ) ? (int) $verified['user_id'] : 0;

	if ( ! refuses_user( $user_id ) ) {
		// Passed now; forcing added later is checked again at dispatch.
		if ( $user_id > 0 ) {
			$GLOBALS['vip_sso_jetpack_user_tokens'][ $user_id ] = true;
		}

		return $verified;
	}

	record_refusal( $user_id, transport() );

	return false;
}

/**
 * Filter callback for `jetpack_xmlrpc_unauthenticated_methods`: put a guard
 * in front of `jetpack.jsonAPI`, which serves the WordPress.com REST API v1
 * as whichever user its arguments name, under a blog token too.
 *
 * The guard is an array callback, not a closure: IXR_Server::call() passes a
 * non-array callback to function_exists(), which rejects a Closure.
 *
 * @filter jetpack_xmlrpc_unauthenticated_methods PHP_INT_MAX
 *
 * @param array|mixed $methods XML-RPC method name => callback.
 * @return array|mixed
 */
function guard_json_api( $methods ) {
	if ( ! is_array( $methods ) || ! isset( $methods['jetpack.jsonAPI'] ) ) {
		return $methods;
	}

	// Already guarded (the filter ran twice in one request).
	$current = $methods['jetpack.jsonAPI'];
	if ( is_array( $current ) && isset( $current[0] ) && $current[0] instanceof Json_Api_Guard ) {
		return $methods;
	}

	$methods['jetpack.jsonAPI'] = array( new Json_Api_Guard( $current ), 'serve' );

	return $methods;
}

/**
 * The error a refused XML-RPC call answers with.
 *
 * @return \IXR_Error
 */
function xmlrpc_refusal() {
	if ( ! class_exists( 'IXR_Error' ) && defined( 'ABSPATH' ) && defined( 'WPINC' ) ) {
		require_once ABSPATH . WPINC . '/class-IXR.php';
	}

	return new \IXR_Error( 403, 'Jetpack: [vip_sso_forced] This site requires single sign-on through your organization.' );
}

/**
 * Filter callback for `jetpack_xmlrpc_unauthenticated_methods`, the dispatch
 * re-check for XML-RPC. Jetpack builds this list when the XML-RPC server is
 * constructed, after the theme has loaded, with the user the memoized first
 * verification authenticated as its third argument (false for a blog token).
 * If that user is refused now, every method becomes a refusal, so nothing runs
 * as the user. A blog token, the connection owner, and a site that is not
 * forced pass unchanged.
 *
 * @filter jetpack_xmlrpc_unauthenticated_methods PHP_INT_MAX
 *
 * @param array|mixed $methods      XML-RPC method name => callback.
 * @param mixed       $core_methods Core methods (unused).
 * @param mixed       $user         WP_User Jetpack authenticated, false for a blog token.
 * @return array|mixed
 */
function refuse_methods_at_dispatch( $methods, $core_methods = array(), $user = false ) {
	if ( ! is_array( $methods ) || ! is_object( $user ) || ! isset( $user->ID ) ) {
		return $methods;
	}

	$user_id = (int) $user->ID;

	if ( ! refuses_user( $user_id ) ) {
		return $methods;
	}

	record_refusal( $user_id, 'xmlrpc' );

	$refusal = array( new Refused_Call(), 'serve' );

	return array_fill_keys( array_keys( $methods ), $refusal );
}

/**
 * Filter callback for `rest_pre_dispatch`, the dispatch re-check for REST. A
 * current user whose Jetpack user token passed the first verification is
 * refused here if SSO is forced now. Requests that did not authenticate with a
 * Jetpack user token, blog-token requests, and cookie sessions never have an
 * entry, so they pass unchanged.
 *
 * @filter rest_pre_dispatch 1
 *
 * @param mixed $result Response so far, null to dispatch.
 * @return mixed
 */
function refuse_rest_at_dispatch( $result ) {
	$user_id = (int) get_current_user_id();

	if ( $user_id <= 0 || empty( $GLOBALS['vip_sso_jetpack_user_tokens'][ $user_id ] ) || ! refuses_user( $user_id ) ) {
		return $result;
	}

	record_refusal( $user_id, 'rest' );

	return new \WP_Error(
		'vip_sso_forced',
		'This site requires single sign-on through your organization.',
		array( 'status' => 400 )
	);
}

/**
 * The user a `jetpack.jsonAPI` call would act as: the second element of its
 * user arguments for both the `internal` form (`[ 'internal', $user_id ]`)
 * and the OAuth form (`[ $client_id, $user_id, $nonce, $verify ]`, which
 * Jetpack's test_api_user_code() resolves to exactly that ID or refuses).
 * 0 when the call names no user.
 *
 * @param mixed $args XML-RPC arguments: [ $json_api_args, $verify_api_user_args ].
 * @return int
 */
function json_api_user( $args ) {
	if ( ! is_array( $args ) || empty( $args[1] ) || ! is_array( $args[1] ) || ! isset( $args[1][1] ) || ! is_scalar( $args[1][1] ) ) {
		return 0;
	}

	return (int) $args[1][1];
}

/**
 * Stands in front of Jetpack's `jetpack.jsonAPI` callback.
 */
final class Json_Api_Guard {

	/** @var callable Jetpack's callback. */
	private $inner;

	/**
	 * @param callable $inner Jetpack's callback.
	 */
	public function __construct( $inner ) {
		$this->inner = $inner;
	}

	/**
	 * Refuse a call that would act as a refused user before Jetpack's
	 * callback runs; pass every other call through unchanged.
	 *
	 * @param mixed $args XML-RPC arguments.
	 * @return mixed Jetpack's result, or an IXR_Error.
	 */
	public function serve( $args = array() ) {
		$user_id = json_api_user( $args );

		if ( refuses_user( $user_id ) ) {
			record_refusal( $user_id, 'xmlrpc', 'jetpack.jsonAPI' );

			return xmlrpc_refusal();
		}

		return call_user_func( $this->inner, $args );
	}
}

/**
 * Stands in for every Jetpack XML-RPC method of a refused user (an array
 * callback, like Json_Api_Guard, because IXR_Server::call() rejects a
 * Closure).
 */
final class Refused_Call {

	/**
	 * @param mixed $args XML-RPC arguments (unused).
	 * @return \IXR_Error
	 */
	public function serve( $args = array() ) { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter.Found -- XML-RPC passes the call's arguments; this refuses them all.
		return xmlrpc_refusal();
	}
}
