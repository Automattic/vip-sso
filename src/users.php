<?php
/**
 * User provisioning: SAML attribute mapping and IdP-group to WP-role mapping.
 *
 * Configuration precedence per value: env var / constant > VIP settings
 * screen > upstream admin UI > upstream defaults. All filters attach at
 * priority 20 (after upstream's UI callbacks).
 *
 * Known upstream limitation, documented not hacked-around: role mapping runs
 * only on user creation (`wpsimplesaml_user_created`), so a user whose IdP
 * groups change keeps their old WP roles until removed and re-provisioned.
 * Re-sync on every login is a planned upstream PR; see docs/DESIGN.md.
 */

namespace WPVIP\SimpleSaml\Users;

use function WPVIP\SimpleSaml\env;
use function WPVIP\SimpleSaml\env_bool;
use function WPVIP\SimpleSaml\env_json;
use function WPVIP\SimpleSaml\setting;

/**
 * Effective role map: env JSON wins, else the settings-screen table.
 *
 * @return array IdP group => WP role(s).
 */
function effective_role_map() {
	$map = env_json( 'VIP_SAML_ROLE_MAP' );

	if ( ! empty( $map ) ) {
		return $map;
	}

	$map = setting( 'role_map', [] );

	return is_array( $map ) ? $map : [];
}

/**
 * Filter callback for `wpsimplesaml_attribute_mapping`.
 *
 * Merge order over upstream defaults: settings-screen fields first, then
 * env JSON (VIP_SAML_ATTRIBUTE_MAP) on top.
 *
 * @param array $map Upstream default map (WP field => SAML attribute).
 * @return array
 */
function attribute_mapping( $map ) {
	$ui = array_filter( [
		'user_email' => setting( 'attr_email' ),
		'first_name' => setting( 'attr_first_name' ),
		'last_name'  => setting( 'attr_last_name' ),
	] );

	return array_merge( (array) $map, $ui, env_json( 'VIP_SAML_ATTRIBUTE_MAP' ) );
}

/**
 * Filter callback for `wpsimplesaml_manage_roles`. Upstream's UI value
 * (Disabled / enabled / forced) arrives as the incoming value; we force it
 * on when the VIP layer has a role map or an explicit env toggle.
 *
 * @param bool|string $manage Value from upstream's UI.
 * @param \WP_User    $user   User being processed.
 * @return bool|string
 */
function manage_roles( $manage, $user = null ) {
	if ( null !== env( 'VIP_SAML_MANAGE_ROLES' ) ) {
		return env_bool( 'VIP_SAML_MANAGE_ROLES' );
	}

	if ( ! empty( effective_role_map() ) ) {
		return true;
	}

	return $manage;
}

/**
 * Filter callback for `wpsimplesaml_map_role`.
 *
 * The role attribute (default "groups") names the SAML attribute carrying
 * IdP group names. The role map pairs IdP groups with WP roles; values may
 * also use upstream's multisite syntax (network/sites arrays), passed
 * through untouched. When no group matches, falls back to the configured
 * default role, then to whatever upstream provided.
 *
 * @param string|array $default    Role(s) from earlier filters / WP default.
 * @param array        $attributes SAML attributes.
 * @param int          $user_id    User ID.
 * @param \WP_User     $user       User object.
 * @return string|array
 */
function map_roles( $default, array $attributes, $user_id = 0, $user = null ) {
	$map = effective_role_map();

	if ( empty( $map ) ) {
		return fallback_role( $default );
	}

	$attribute = env( 'VIP_SAML_ROLE_ATTRIBUTE', setting( 'role_attribute', 'groups' ) );
	$groups    = isset( $attributes[ $attribute ] ) ? (array) $attributes[ $attribute ] : [];

	$roles = [];

	foreach ( $groups as $group ) {
		if ( ! isset( $map[ $group ] ) ) {
			continue;
		}

		$mapped = $map[ $group ];

		// Multisite syntax (associative array) wins outright; do not merge.
		if ( is_array( $mapped ) && ! is_numeric( key( $mapped ) ) ) {
			return $mapped;
		}

		$roles = array_merge( $roles, (array) $mapped );
	}

	$roles = array_values( array_unique( array_filter( $roles ) ) );

	if ( ! empty( $roles ) ) {
		return $roles;
	}

	return fallback_role( $default );
}

/**
 * Role for users whose IdP groups match nothing in the map.
 *
 * @param string|array $default Upstream-provided default.
 * @return string|array
 */
function fallback_role( $default ) {
	return env( 'VIP_SAML_DEFAULT_ROLE', setting( 'default_role' ) ?: $default );
}

/**
 * Filter callback for `wpsimplesaml_add_users_to_site` - whether SSO users
 * are auto-added (with the default role) to network sites they visit but do
 * not belong to. Defaults to upstream behavior (true); large multisite
 * estates like universities usually want this off.
 *
 * @param bool     $add  Value from earlier filters.
 * @param \WP_User $user User being processed.
 * @return bool
 */
function add_users_to_site( $add, $user = null ) {
	if ( null !== env( 'VIP_SAML_ADD_USERS_TO_SITE' ) ) {
		return env_bool( 'VIP_SAML_ADD_USERS_TO_SITE', (bool) $add );
	}

	$ui = setting( 'add_users_to_site' );

	if ( null !== $ui ) {
		return (bool) $ui;
	}

	return $add;
}
