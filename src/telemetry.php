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

namespace WPVIP\SSO\Telemetry;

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
	add_action( 'set_logged_in_cookie', __NAMESPACE__ . '\\track_login', 20, 4 );
}

/**
 * Shared Telemetry instance.
 *
 * @return \Automattic\VIP\Telemetry\Telemetry
 */
function telemetry() {
	static $instance;

	if ( ! $instance ) {
		$instance = new \Automattic\VIP\Telemetry\Telemetry(
			EVENT_PREFIX,
			array(
				'plugin_version' => \WPVIP\SSO\VERSION,
			)
		);
	}

	return $instance;
}

/**
 * Track JIT user provisioning. Counts only; no identity data.
 *
 * @param \WP_User $user       Newly created user (not sent).
 * @param array    $attributes SAML attributes (not sent).
 */
function track_user_provisioned( $user, array $attributes = array() ) { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter.FoundAfterLastUsed -- hook callback: WordPress passes the filter's or action's full argument list.
	// Not `is_multisite`: the platform's Tracks event DTO declares that as a
	// typed base property it fills itself, and a custom property of the same
	// name fatals inside its encoder.
	record_as_user(
		$user->ID,
		'user_provisioned',
		array(
			'multisite' => is_multisite(),
		)
	);
}

/**
 * Record an event in the context of the user it concerns. The platform's
 * Tracks layer derives its (anonymized) user identity from the current user
 * and rejects events that have none; both of this file's events fire during
 * the SAML sign-on request, before the current user is set, so recorded
 * bare they are silently dropped. The switch is scoped and reverted.
 *
 * @param int    $user_id User the event is about.
 * @param string $event   Event name.
 * @param array  $props   Event properties.
 */
function record_as_user( $user_id, $event, array $props ) {
	$previous = get_current_user_id();
	$switch   = (int) $user_id && (int) $user_id !== (int) $previous && function_exists( 'wp_set_current_user' );

	if ( $switch ) {
		wp_set_current_user( (int) $user_id );
	}

	try {
		telemetry()->record_event( $event, $props );
	} finally {
		if ( $switch ) {
			wp_set_current_user( (int) $previous );
		}
	}
}

/**
 * Track logins while SSO is active, flagging forced vs optional mode. On
 * set_logged_in_cookie, not wp_login (see Security\audit_login()).
 *
 * @param string $logged_in_cookie Unused, never sent.
 * @param int    $expire           Unused.
 * @param int    $expiration       Unused.
 * @param int    $user_id          Unused, never sent.
 */
function track_login( $logged_in_cookie, $expire, $expiration, $user_id ) {
	// A sign-in held for the second factor is counted when the code passes.
	if ( ! \WPVIP\SSO\Security\is_fresh_login( $user_id ) || \WPVIP\SSO\TwoFactor\session_held( $user_id ) ) {
		return;
	}

	$config = apply_filters( 'wpsimplesaml_config', array() );

	if ( empty( $config ) || is_wp_error( $config ) ) {
		return; // SSO not configured; not our login to count.
	}

	record_as_user(
		$user_id,
		'login',
		array(
			'forced_sso'  => (bool) apply_filters( 'wpsimplesaml_force', false ),
			'kill_switch' => \WPVIP\SSO\kill_switch_on(),
		)
	);
}
