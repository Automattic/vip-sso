<?php
/**
 * VIP Telemetry wiring, per the Integration Authoring Specification contract
 * ("how to implement VIP Telemetry" is a named part of the integration
 * contract). Uses the mu-plugins Telemetry library when present; no-ops
 * everywhere else (unit tests, vanilla dev environments), so the package
 * stays deployable outside the platform.
 *
 * Events are intentionally sparse and content-free: no SAML attributes, no
 * emails, no IdP internals. Telemetry is for "is the integration used and
 * healthy", not user surveillance; PubSec customers read these lists.
 */

namespace WPVIP\SimpleSaml\Telemetry;

use function WPVIP\SimpleSaml\env_bool;

const EVENT_PREFIX = 'vip_simple_saml_';

/**
 * Hook telemetry events. Called from bootstrap; safe when the Telemetry
 * library is absent.
 */
function bootstrap() {
	if ( ! class_exists( '\\Automattic\\VIP\\Telemetry\\Telemetry' ) ) {
		return;
	}

	add_action( 'wpsimplesaml_user_created', __NAMESPACE__ . '\\track_user_provisioned', 20, 2 );
	add_action( 'set_logged_in_cookie', __NAMESPACE__ . '\\track_login', 20, 4 ); // not wp_login: SSO never fires it
}

/**
 * Shared Telemetry instance.
 *
 * @return \Automattic\VIP\Telemetry\Telemetry
 */
function telemetry() {
	static $instance;

	if ( ! $instance ) {
		$instance = new \Automattic\VIP\Telemetry\Telemetry( EVENT_PREFIX, [
			'plugin_version' => \WPVIP\SimpleSaml\VERSION,
		] );
	}

	return $instance;
}

/**
 * Track JIT user provisioning. Counts only; no identity data.
 *
 * @param \WP_User $user       Newly created user (not sent).
 * @param array    $attributes SAML attributes (not sent).
 */
function track_user_provisioned( $user, array $attributes = [] ) {
	telemetry()->record_event( 'user_provisioned', [
		'is_multisite' => is_multisite(),
	] );
}

/**
 * Track logins while SSO is active, flagging forced vs optional mode.
 * On set_logged_in_cookie, not wp_login - see Security\audit_login() for
 * why (upstream's SSO sign-on never fires wp_login).
 *
 * @param string $logged_in_cookie Unused, never sent.
 * @param int    $expire           Unused.
 * @param int    $expiration       Unused.
 * @param int    $user_id          Unused, never sent.
 */
function track_login( $logged_in_cookie, $expire, $expiration, $user_id ) {
	$config = apply_filters( 'wpsimplesaml_config', [] );

	if ( empty( $config ) || is_wp_error( $config ) ) {
		return; // SSO not configured; not our login to count.
	}

	telemetry()->record_event( 'login', [
		'forced_sso'  => (bool) apply_filters( 'wpsimplesaml_force', false ),
		'kill_switch' => env_bool( 'VIP_SAML_KILL_SWITCH' ),
	] );
}
