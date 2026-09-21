<?php
/**
 * Abilities API exposure.
 *
 * The IC strategy makes MCP / Abilities API exposure a P0 requirement for
 * first-party integrations; VIP's MCP layer surfaces registered abilities to
 * agents automatically. This registers a single read-only, secret-free
 * status ability, the agent-facing twin of `wp vip-sso status`.
 *
 * Deliberately NOT exposed: any mutation (enable/disable/force SSO) and any
 * secret material. An agent that can flip authentication settings is the
 * security incident this repo exists to prevent, with extra steps.
 */

namespace WPVIP\SSO\Abilities;

use function WPVIP\SSO\env;
use function WPVIP\SSO\env_bool;

/**
 * Hook ability registration. Called from bootstrap; no-ops when the
 * Abilities API (WP 6.9+) is unavailable.
 */
function bootstrap() {
	// Core's hook names (WP 6.9+), not the pre-core feature plugin's
	// `abilities_api_init`: core refuses wp_register_ability() outside
	// `wp_abilities_api_init` and requires a registered category.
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

	wp_register_ability_category( 'vip-sso', [
		'label'       => __( 'VIP SSO', 'vip-sso' ),
		'description' => __( 'SAML single sign-on diagnostics.', 'vip-sso' ),
	] );
}

/**
 * Register the status ability.
 */
function register() {
	if ( ! function_exists( 'wp_register_ability' ) ) {
		return;
	}

	wp_register_ability( 'vip-sso/status', [
		'label'               => __( 'SAML SSO status', 'vip-sso' ),
		'category'            => 'vip-sso',
		'description'         => __( 'Reports the SAML single sign-on configuration state for this site: whether SSO is configured and valid, whether it is forced, which IdP is connected, and the SP endpoints. Contains no secrets.', 'vip-sso' ),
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
				'dashboard'     => [
					'type'        => 'object',
					'description' => 'VIP Dashboard config source state: whether this site follows the organization\'s own identity provider, and how fresh that snapshot is.',
					'properties'  => [
						'enabled'         => [ 'type' => 'boolean' ],
						'organization_id' => [ 'type' => 'integer' ],
						'application_id'  => [ 'type' => 'integer' ],
						'idp_name'        => [ 'type' => 'string' ],
						'idp_entity_id'   => [ 'type' => 'string' ],
						'enforce_sso'     => [ 'type' => 'boolean' ],
						'users_indexed'   => [ 'type' => 'integer' ],
						'roles_truncated' => [ 'type' => 'boolean' ],
						'last_sync'       => [ 'type' => 'string' ],
						'age_seconds'     => [ 'type' => [ 'integer', 'null' ] ],
						'next_sync'       => [ 'type' => 'string' ],
					],
				],
			],
		],
		'execute_callback'    => __NAMESPACE__ . '\\status',
		'permission_callback' => function () {
			// On a network-mode install SSO is configured at the network tier,
			// so its status (IdP identity, org enforcement, the Dashboard
			// snapshot) is network-admin business - a subsite administrator
			// holds manage_options on their own site but must not read it.
			// Single-site and per-site installs keep the site-admin gate.
			$cap = apply_filters( 'wpsimplesaml_network_activated', false )
				? 'manage_network_options'
				: 'manage_options';

			return current_user_can( $cap );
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
		// Snapshot-only, like everything else here: reporting status must not
		// be the thing that calls the Public API.
		'dashboard'     => \WPVIP\SSO\Dashboard\status(),
	];
}
