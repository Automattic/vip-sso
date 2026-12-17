<?php
/**
 * Abilities API exposure.
 *
 * The IC strategy makes MCP / Abilities API exposure a P0 requirement for
 * first-party integrations; VIP's MCP layer surfaces registered abilities to
 * agents automatically. This registers two read-only, secret-free
 * abilities, the agent-facing twins of `wp vip-sso status` and
 * `wp vip-sso preflight --format=json`, behind one shared permission gate.
 *
 * Deliberately NOT exposed: any mutation (enable/disable/force SSO) and any
 * secret material. An agent that can flip authentication settings is the
 * security incident this repo exists to prevent, with extra steps.
 */

namespace WPVIP\SSO\Abilities;

use function WPVIP\SSO\env;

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
 * Register the category the diagnostic abilities belong to.
 */
function register_category() {
	if ( ! function_exists( 'wp_register_ability_category' ) ) {
		return;
	}

	wp_register_ability_category(
		'vip-sso',
		array(
			'label'       => __( 'VIP SSO', 'vip-sso' ),
			'description' => __( 'SAML single sign-on diagnostics.', 'vip-sso' ),
		)
	);
}

/**
 * Register the status and preflight abilities.
 */
function register() {
	if ( ! function_exists( 'wp_register_ability' ) ) {
		return;
	}

	wp_register_ability(
		'vip-sso/status',
		array(
			'label'               => __( 'SAML SSO status', 'vip-sso' ),
			'category'            => 'vip-sso',
			'description'         => __( 'Reports the SAML single sign-on configuration state for this site: whether SSO is configured and valid, whether it is forced, which IdP is connected, and the SP endpoints. Contains no secrets.', 'vip-sso' ),
			'input_schema'        => array(
				'type'                 => 'object',
				// No arguments. No `properties` key: core's validator indexes
				// `properties` as an array, so an object there (the old
				// `new \stdClass()`) was a fatal for any non-empty input, before
				// the permission check, so anonymous callers got a 500
				// (011-R2-1). Any key is now refused with core's 400.
				'additionalProperties' => false,
				// Core passes this when the caller sends no input at all (a REST
				// run with no body), so the call validates instead of failing
				// with "input is not of type object".
				'default'              => array(),
			),
			'output_schema'       => array(
				'type'       => 'object',
				'properties' => array(
					'configured'            => array( 'type' => 'boolean' ),
					'valid'                 => array( 'type' => 'boolean' ),
					'forced'                => array( 'type' => 'boolean' ),
					'kill_switch'           => array( 'type' => 'boolean' ),
					'idp_entity_id'         => array( 'type' => 'string' ),
					'sp_entity_id'          => array( 'type' => 'string' ),
					'acs_url'               => array( 'type' => 'string' ),
					'metadata_url'          => array( 'type' => 'string' ),
					'error'                 => array( 'type' => 'string' ),
					'sp_key_source'         => array(
						'type'        => 'string',
						'description' => 'Where the SP encryption keypair comes from: env (VIP_SAML_SP_CERT or VIP_SAML_SP_KEY), filter (a vip_simple_saml_settings filter), managed (made and kept by VIP SSO) or none. The source only, never key material.',
					),
					'sp_key_expires'        => array(
						'type'        => 'string',
						'description' => 'Expiry date (YYYY-MM-DD) of the managed SP encryption certificate; empty when the keypair is not managed.',
					),
					'identity_binding'      => array(
						'type'        => 'string',
						'description' => 'Account binding mode (strict, first-login or off) and how it was set, as the identity_binding row of wp vip-sso status shows it, such as "strict (default)". A mode name only, never an identity.',
					),
					'require_2fa'           => array(
						'type'        => 'boolean',
						'description' => 'Whether WordPress two-factor is required after SAML sign-in on this site (the opt-in added in 0.17.0). False when it is off.',
					),
					'two_factor_scope'      => array(
						'type'        => 'string',
						'description' => 'Who must have two-factor when it is required: all (everyone who signs in with SSO) or admins (users with administrator capabilities).',
					),
					'two_factor_unenrolled' => array(
						'type'        => 'string',
						'description' => 'What happens to a user in scope with no accepted two-factor method: refuse (sign-in refused until an administrator allows setup) or enroll (the user may sign in to set it up).',
					),
					'two_factor_available'  => array(
						'type'        => 'boolean',
						'description' => 'Whether the Two Factor plugin and the methods VIP SSO calls on it are present. When two-factor is required and this is false, every SSO sign-in is refused.',
					),
					'idps'                  => array(
						'type'        => 'array',
						'description' => 'The identity providers this site trusts: the primary first, then each additional one that loaded. Key, label, entity ID (user:pass@ redacted) and whether it is offered on this site. Never a certificate, URL or mapping.',
						'items'       => array(
							'type'       => 'object',
							'properties' => array(
								'key'       => array( 'type' => 'string' ),
								'label'     => array( 'type' => 'string' ),
								'entity_id' => array( 'type' => 'string' ),
								'offered'   => array( 'type' => 'boolean' ),
							),
						),
					),
					'idps_rejected'         => array(
						'type'        => 'integer',
						'description' => 'How many additional identity provider entries were not loaded (a duplicate, an invalid value, or binding off). A count only; wp vip-sso idp list and the preflight idps check say which and why.',
					),
				),
			),
			'execute_callback'    => __NAMESPACE__ . '\\status',
			'permission_callback' => __NAMESPACE__ . '\\can_read_sso_diagnostics',
			'meta'                => array(
				'show_in_rest' => true,
			),
		)
	);

	wp_register_ability(
		'vip-sso/preflight',
		array(
			'label'               => __( 'SAML SSO preflight', 'vip-sso' ),
			'category'            => 'vip-sso',
			'description'         => __( 'Checks whether this site is ready for SAML single sign-on, one check at a time: certificates, endpoints, role mapping, VIP Support access, two-factor, config sources, and the logout index. Each check is pass, warn, fail, or skip with the reason; ready is false when any check fails. The same report as wp vip-sso preflight --format=json. Read-only: writes nothing and sends no request. Contains no secrets.', 'vip-sso' ),
			// Only the warning window. run()'s `now` argument exists for tests
			// and is never accepted from a caller: additionalProperties refuses it.
			'input_schema'        => array(
				'type'                 => 'object',
				'properties'           => array(
					'expiry_warn_days' => array(
						'type'        => 'integer',
						'description' => 'Warn when a certificate expires within this many days.',
						'minimum'     => 0,
						'maximum'     => 3650,
						'default'     => \WPVIP\SSO\Preflight\DEFAULT_EXPIRY_WARN_DAYS,
					),
				),
				'additionalProperties' => false,
				// Core passes this when the caller sends no input at all, so a
				// no-argument run gets the defaults instead of a type error.
				'default'              => array(),
			),
			'output_schema'       => preflight_output_schema(),
			'execute_callback'    => __NAMESPACE__ . '\\preflight',
			'permission_callback' => __NAMESPACE__ . '\\can_read_sso_diagnostics',
			'meta'                => array(
				// Read-only lives here, not in a top-level arg: core reads it to
				// serve the run endpoint over GET.
				'annotations'  => array(
					'readonly'    => true,
					'destructive' => false,
					'idempotent'  => true,
				),
				'show_in_rest' => true,
			),
		)
	);
}

/**
 * Permission gate shared by every vip-sso ability.
 *
 * On a network-mode install SSO is configured at the network tier, so its
 * status and readiness (IdP identity, enforcement) are network-admin business: a subsite administrator holds
 * manage_options on their own site but must not read them. Single-site and
 * per-site installs keep the site-admin gate.
 *
 * @return bool
 */
function can_read_sso_diagnostics() {
	$cap = apply_filters( 'wpsimplesaml_network_activated', false )
		? 'manage_network_options'
		: 'manage_options';

	return current_user_can( $cap );
}

/**
 * Output schema of the preflight ability: the envelope Preflight\run()
 * returns. Check ids are read from Preflight\CHECK_IDS here, so a new check
 * is accepted without touching this file.
 *
 * @return array
 */
function preflight_output_schema() {
	$statuses = array( 'pass', 'warn', 'fail', 'skip' );
	$counts   = array();

	foreach ( $statuses as $status ) {
		$counts[ $status ] = array( 'type' => 'integer' );
	}

	return array(
		'type'       => 'object',
		'required'   => array( 'plugin_version', 'site', 'network_mode', 'ready', 'summary', 'checks' ),
		'properties' => array(
			'plugin_version' => array( 'type' => 'string' ),
			'site'           => array(
				'type'        => 'string',
				'description' => 'Home URL of the site the checks ran on.',
			),
			'network_mode'   => array(
				'type'        => 'boolean',
				'description' => 'Whether SSO is configured network-wide.',
			),
			'ready'          => array(
				'type'        => 'boolean',
				'description' => 'True when no check failed. Warnings do not block.',
			),
			'summary'        => array(
				'type'        => 'object',
				'description' => 'Number of checks per status.',
				'required'    => $statuses,
				'properties'  => $counts,
			),
			'checks'         => array(
				'type'  => 'array',
				'items' => array(
					'type'       => 'object',
					'required'   => array( 'id', 'status', 'message' ),
					'properties' => array(
						'id'      => array(
							'type' => 'string',
							'enum' => array_values( \WPVIP\SSO\Preflight\CHECK_IDS ),
						),
						'status'  => array(
							'type' => 'string',
							'enum' => $statuses,
						),
						'message' => array( 'type' => 'string' ),
						'detail'  => array(
							'type'        => 'object',
							'description' => 'Check-specific facts, such as certificate dates or the source of a setting. Never a secret value.',
						),
					),
				),
			),
		),
	);
}

/**
 * Ability callback: the preflight report, exactly as `wp vip-sso preflight
 * --format=json` prints it, except that the identity_binding check reads the
 * census snapshot instead of counting. Core has already validated the input against
 * the schema, so only the one documented argument is passed on.
 *
 * @param array $input Ability input.
 * @return array
 */
function preflight( $input = array() ) {
	$input = is_array( $input ) ? $input : array();

	return \WPVIP\SSO\Preflight\run(
		array(
			'expiry_warn_days' => (int) ( $input['expiry_warn_days'] ?? \WPVIP\SSO\Preflight\DEFAULT_EXPIRY_WARN_DAYS ),
			// An HTTP request must not page a network for minutes: the
			// identity_binding check reads the census snapshot, and says so in
			// its detail (`census_source`, `computed_at`).
			'census'           => 'snapshot',
		)
	);
}

/**
 * Ability callback: secret-free status snapshot.
 *
 * @return array
 */
function status() {
	// Built and validated the one way preflight and `wp vip-sso status` do.
	// With no config, `error` says why: upstream's WP_Error message, or a
	// filter that returned something other than an array. Empty means
	// nothing is configured.
	$built  = \WPVIP\SSO\Preflight\build_config();
	$config = $built['config'];

	$kill   = \WPVIP\SSO\kill_switch_on();
	$sp_key = \WPVIP\SSO\SpKey\inspect( $config, time() );
	$two    = \WPVIP\SSO\Preflight\two_factor_state();

	return array(
		'configured'            => ! empty( $config ),
		'valid'                 => null !== $built['settings'],
		'forced'                => (bool) apply_filters( 'wpsimplesaml_force', false ),
		'kill_switch'           => $kill,
		'idp_entity_id'         => config_url( $config, array( 'idp', 'entityId' ), '' ),
		'sp_entity_id'          => config_url( $config, array( 'sp', 'entityId' ), '' ),
		'acs_url'               => config_url( $config, array( 'sp', 'assertionConsumerService', 'url' ), '' ),
		// '' while the kill switch is on: the endpoint answers 503 then.
		'metadata_url'          => $kill ? '' : metadata_url(),
		'error'                 => $built['error'],
		'sp_key_source'         => $sp_key['source'],
		'sp_key_expires'        => $sp_key['not_after'] > 0 ? gmdate( 'Y-m-d', $sp_key['not_after'] ) : '',
		'identity_binding'      => identity_binding_label(),
		// Read only: the opt-in WordPress two-factor step after SAML sign-in.
		'require_2fa'           => $two['required'],
		'two_factor_scope'      => $two['scope'],
		'two_factor_unenrolled' => $two['unenrolled'],
		'two_factor_available'  => $two['available'],
		'idps'                  => idp_summary( config_url( $config, array( 'idp', 'entityId' ), '' ) ),
		'idps_rejected'         => count( \WPVIP\SSO\Idps\rejected() ),
	);
}

/**
 * The `idps` status value: every identity provider this site trusts, from the
 * registry, with the entity ID redacted like every other URL here. The
 * primary's entity ID is what the built config carries (a metadata document
 * has none until it is parsed). `wp vip-sso idp list` prints the full list.
 *
 * @param string $primary_entity_id The primary's entity ID, already redacted.
 * @return array[] key, label, entity_id, offered.
 */
function idp_summary( $primary_entity_id ) {
	$offered = \WPVIP\SSO\Idps\offered();
	$rows    = array();

	foreach ( \WPVIP\SSO\Idps\all() as $key => $entry ) {
		$rows[] = array(
			'key'       => (string) $key,
			'label'     => (string) $entry['label'],
			'entity_id' => \WPVIP\SSO\Idps\PRIMARY === $key ? $primary_entity_id : redacted_url( $entry['entity_id'] ),
			'offered'   => in_array( $key, $offered, true ),
		);
	}

	return $rows;
}

/**
 * The `metadata_url` status value: the SP metadata URL built from the SSO
 * Base URL (Config\sp_endpoint_url()), the way the settings screen prints
 * it, not from this site's home URL. With a custom SSO Base URL, and on a
 * subsite of a network in network mode, the two differ, and the SSO Base URL
 * is the one the identity provider knows. Redacted like every other URL the
 * status surfaces print. Shared by the status ability and
 * `wp vip-sso status`, so the two never differ.
 *
 * @return string
 */
function metadata_url() {
	return redacted_url( \WPVIP\SSO\Config\sp_endpoint_url( 'metadata' ) );
}

/**
 * The `identity_binding` status value: the mode, and how it was set. Shared by
 * the status ability and `wp vip-sso status`, so the two never differ.
 *
 * @return string
 */
function identity_binding_label() {
	$raw  = env( 'VIP_SAML_IDENTITY_BINDING' );
	$mode = \WPVIP\SSO\Identity\binding_mode( false );

	if ( null === $raw || ( is_string( $raw ) && '' === trim( $raw ) ) ) {
		return $mode . ' (default)';
	}

	if ( null === \WPVIP\SSO\Identity\parse_binding_mode( $raw ) ) {
		return $mode . ' (setting not recognized)';
	}

	return $mode;
}

/**
 * A URL from the SSO config as both status surfaces show it: any
 * user:pass@ part redacted by the function preflight uses, so the status
 * and preflight abilities, behind the same gate, never differ in what
 * credential text they return (SEC-2).
 *
 * A filter can put any value here. Strings and numbers are redacted as
 * text; null is ''. Anything else (an array, an object, a bool) is shown as
 * its type only, such as "(array)" or "(ArrayObject)": an object's
 * __toString() is never called, because it can return a credential URL or
 * throw, and an array can hold one (SEC-F1).
 *
 * @param mixed $value Config value.
 * @return string
 */
function redacted_url( $value ) {
	$text = \WPVIP\SSO\Preflight\config_text( $value );

	return null === $text ? '(' . get_debug_type( $value ) . ')' : \WPVIP\SSO\Preflight\redact_userinfo( $text );
}

/**
 * The URL at $path in the built config, through redacted_url(), or $fallback
 * when the path is missing or null. Walks arrays only: a filter that puts an
 * object at `sp` or `idp` gets $fallback, not a "Cannot use object as array"
 * fatal (SEC-F1).
 *
 * @param array  $config  Built config.
 * @param array  $path    Keys, outermost first.
 * @param string $fallback Shown when nothing is set.
 * @return string
 */
function config_url( array $config, array $path, $fallback ) {
	$value = $config;

	foreach ( $path as $key ) {
		if ( ! is_array( $value ) || ! isset( $value[ $key ] ) ) {
			return $fallback;
		}

		$value = $value[ $key ];
	}

	return redacted_url( $value );
}
