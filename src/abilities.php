<?php
/**
 * Abilities API exposure.
 *
 * The IC strategy makes MCP / Abilities API exposure a P0 requirement for
 * first-party integrations; VIP's MCP layer surfaces registered abilities to
 * agents automatically. This registers a single read-only, secret-free
 * status ability, the agent-facing twin of `wp vip-saml status`.
 *
 * Deliberately NOT exposed: any mutation (enable/disable/force SSO) and any
 * secret material. An agent that can flip authentication settings is the
 * security incident this repo exists to prevent, with extra steps.
 */

namespace WPVIP\SimpleSaml\Abilities;

use function WPVIP\SimpleSaml\env;
use function WPVIP\SimpleSaml\env_bool;

/**
 * Hook ability registration. Called from bootstrap; no-ops when the
 * Abilities API (WP 6.9+) is unavailable.
 */
function bootstrap() {
	// Core's hook names (WP 6.9+), not the feature plugin's. The pre-core
	// plugin fired `abilities_api_init`; core fires `wp_abilities_api_init`,
	// refuses wp_register_ability() outside it, and requires a registered
	// category. Hooking the old name meant this ability was never registered
	// on real WordPress at all - found by asking wp_get_ability() in the e2e
	// stack, not by reading.
	add_action( 'wp_abilities_api_categories_init', __NAMESPACE__ . '\\register_category' );
	add_action( 'wp_abilities_api_init', __NAMESPACE__ . '\\register' );
}

/**
 * Register the category the status ability belongs to.
 */
function register_category() {
	if ( ! function_exists( 'wp_register_ability_category' ) ) {
		return;
	}

	wp_register_ability_category( 'vip-simple-saml', [
		'label'       => __( 'VIP Simple SAML', 'vip-simple-saml' ),
		'description' => __( 'SAML single sign-on diagnostics.', 'vip-simple-saml' ),
	] );
}

/**
 * Register the status ability.
 */
function register() {
	if ( ! function_exists( 'wp_register_ability' ) ) {
		return;
	}

	wp_register_ability( 'vip-simple-saml/status', [
		'label'               => __( 'SAML SSO status', 'vip-simple-saml' ),
		'category'            => 'vip-simple-saml',
		'description'         => __( 'Reports the SAML single sign-on configuration state for this site: whether SSO is configured and valid, whether it is forced, which IdP is connected, and the SP endpoints. Contains no secrets.', 'vip-simple-saml' ),
		'input_schema'        => [
			'type'       => 'object',
			'properties' => new \stdClass(),
		],
		'output_schema'       => [
			'type'       => 'object',
			'properties' => [
				'configured'    => [ 'type' => 'boolean' ],
				'valid'         => [ 'type' => 'boolean' ],
				'forced'        => [ 'type' => 'boolean' ],
				'kill_switch'   => [ 'type' => 'boolean' ],
				'idp_entity_id' => [ 'type' => 'string' ],
				'sp_entity_id'  => [ 'type' => 'string' ],
				'acs_url'       => [ 'type' => 'string' ],
				'metadata_url'  => [ 'type' => 'string' ],
				'error'         => [ 'type' => 'string' ],
			],
		],
		'execute_callback'    => __NAMESPACE__ . '\\status',
		'permission_callback' => function () {
			return current_user_can( 'manage_options' );
		},
		'meta'                => [
			'show_in_rest' => true,
		],
	] );
}

/**
 * Ability callback: secret-free status snapshot.
 *
 * @return array
 */
function status() {
	$config = apply_filters( 'wpsimplesaml_config', [] );
	$error  = '';
	$valid  = false;

	if ( is_wp_error( $config ) ) {
		$error  = $config->get_error_message();
		$config = [];
	} elseif ( ! empty( $config ) && class_exists( '\\OneLogin\\Saml2\\Settings' ) ) {
		try {
			new \OneLogin\Saml2\Settings( $config );
			$valid = true;
		} catch ( \Throwable $e ) {
			$error = $e->getMessage();
		}
	}

	return [
		'configured'    => ! empty( $config ),
		'valid'         => $valid,
		'forced'        => (bool) apply_filters( 'wpsimplesaml_force', false ),
		'kill_switch'   => env_bool( 'VIP_SAML_KILL_SWITCH' ),
		'idp_entity_id' => $config['idp']['entityId'] ?? '',
		'sp_entity_id'  => $config['sp']['entityId'] ?? '',
		'acs_url'       => $config['sp']['assertionConsumerService']['url'] ?? '',
		'metadata_url'  => home_url( '/sso/metadata/' ),
		'error'         => $error,
	];
}
