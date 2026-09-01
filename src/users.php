<?php
/**
 * User provisioning: SAML attribute mapping and IdP-group to WP-role mapping.
 *
 * Configuration precedence per value: env var / constant > VIP settings
 * screen > upstream admin UI > upstream defaults. All filters attach at
 * priority 20 (after upstream's UI callbacks).
 *
 * Role re-sync on every login (reapply_roles_on_login() below) is a
 * self-contained VIP-layer shim, not an upstream change: upstream's own
 * role application (map_user_roles() in inc/namespace.php) only runs at
 * user creation. Rather than wait on an upstream PR, we ride
 * `wpsimplesaml_match_user`, an existing public filter that already fires
 * on every authentication with the SAML attributes attached, and port
 * upstream's role-application logic into our own layer. See docs/DESIGN.md's
 * "Escape valve" rule: upstream PR is preferred when clean, but a shim in
 * src/ is explicitly sanctioned when an existing hook makes one possible.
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

/**
 * Filter callback for `wpsimplesaml_match_user` (priority 20). Upstream
 * calls this on every authentication, before deciding whether to match an
 * existing user or create a new one.
 *
 * A pass-through: never resolves or overrides $user, so upstream's own
 * matching (this filter's real job) is untouched. Purely a side-effect hook
 * for role re-sync on existing accounts. If an earlier callback already
 * resolved the user (the filter's documented purpose: matching by NameID or
 * another attribute instead of email), that resolution is honoured; the
 * email lookup is only the fallback for the default upstream behaviour.
 * Applying roles to an account the earlier callback did NOT pick would
 * change privileges on an account that never authenticated.
 *
 * New users never reach apply_mapped_roles() here (no account yet); they
 * get the identical code path via on_user_created() instead, so first login
 * and every later login apply roles through one implementation.
 *
 * @param \WP_User|null|false $user       Upstream's incoming value (untouched).
 * @param string               $email      Email resolved from the SAML response.
 * @param array                $attributes SAML attributes.
 * @param string               $name_id    SAML NameID.
 * @return \WP_User|null|false Unchanged from $user.
 */
function reapply_roles_on_login( $user, $email, array $attributes, $name_id ) {
	$existing = ( $user instanceof \WP_User ) ? $user : get_user_by( 'email', $email );

	if ( ! $existing instanceof \WP_User ) {
		return $user; // New-user flow; on_user_created() handles it.
	}

	if ( ! apply_filters( 'wpsimplesaml_manage_roles', false, $existing ) ) {
		return $user;
	}

	apply_mapped_roles( $existing, $attributes );

	return $user;
}

/**
 * Action callback for `wpsimplesaml_user_created` (priority 10), replacing
 * upstream's own map_user_roles() binding (removed in bootstrap()). Without
 * this, first login ran upstream's role application and every later login
 * ran ours, and the two diverge: upstream flattens a 'network' role list
 * while stripping 'superadmin' and then skips every per-site branch, so
 * [ 'network' => [ 'superadmin', 'editor' ] ] granted the flag but applied
 * editor to zero sites on first login and to every site on the second.
 * One code path, same result on every login.
 *
 * @param \WP_User $user       Newly created user.
 * @param array    $attributes SAML attributes.
 */
function on_user_created( $user, array $attributes = [] ) {
	if ( ! $user instanceof \WP_User ) {
		return;
	}

	if ( ! apply_filters( 'wpsimplesaml_manage_roles', false, $user ) ) {
		return;
	}

	apply_mapped_roles( $user, $attributes );
}

/**
 * Compute and apply roles to an existing user from the current SAML
 * attributes. A port of upstream's get_user_roles_from_sso() +
 * map_user_roles() application logic (inc/namespace.php), not a call into
 * it: those functions are upstream-internal (not hooked publicly), and the
 * whole point of this file is never depending on upstream internals staying
 * stable. Behavior matches upstream's, with one fix - restore_current_blog()
 * after each switch_to_blog() in the multisite loops, which upstream's
 * original omits.
 *
 * @param \WP_User $user       Existing user to update.
 * @param array    $attributes SAML attributes from this login.
 */
function apply_mapped_roles( \WP_User $user, array $attributes ) {
	$roles = (array) apply_filters( 'wpsimplesaml_map_role', get_option( 'default_role' ), $attributes, $user->ID, $user );
	// No array_values(): the multisite branch depends on the 'network'/'sites'
	// string keys surviving. SORT_REGULAR: the default (SORT_STRING) casts
	// nested arrays to the string "Array", so a value with both 'network' and
	// 'sites' keys, or a numeric list of per-site lists, silently collapsed
	// to one entry with an "Array to string conversion" warning per login.
	// Upstream has the same line without SORT_REGULAR; this is a deliberate
	// divergence, not a port.
	$roles = array_unique( array_filter( $roles ), SORT_REGULAR );

	if ( empty( $roles ) ) {
		return;
	}

	if ( ! apply_filters( 'wpsimplesaml_network_activated', false ) ) {
		// Single site. Multisite syntax here (an operator pasting a network
		// map into a single-site install) would reach WP_User::set_role()
		// with an array and fatal every login; take the 'network' list as
		// the closest sensible meaning and ignore 'sites', which has no
		// referent on a single site.
		if ( isset( $roles['network'] ) || isset( $roles['sites'] ) ) {
			$roles = role_list( $roles['network'] ?? [] );
		} else {
			$roles = role_list( $roles );
		}

		if ( empty( $roles ) ) {
			return;
		}

		$user->set_role( reset( $roles ) );

		foreach ( array_slice( $roles, 1 ) as $role ) {
			$user->add_role( $role );
		}

		return;
	}

	apply_mapped_network_roles( $user, $roles );
}

/**
 * Coerce an operator-supplied role value into a flat list of role slugs.
 * The env/JSON map path has no schema (env_json() only checks the top
 * level is an array; the UI path validates slugs but only ever stores
 * strings), so a string where a list was expected, or a nested array where
 * a slug was expected, must not reach in_array()/set_role() and fatal.
 * Anything that is not a non-empty string is dropped and logged once.
 *
 * @param mixed $value String, list of strings, or garbage.
 * @return string[]
 */
function role_list( $value ) {
	if ( is_string( $value ) ) {
		$value = [ $value ];
	}

	if ( ! is_array( $value ) ) {
		error_log( 'vip-simple-saml: role map value is neither a role slug nor a list of them; ignoring.' );
		return [];
	}

	$clean = [];

	foreach ( $value as $role ) {
		if ( is_string( $role ) && '' !== trim( $role ) ) {
			$clean[] = trim( $role );
		} else {
			error_log( 'vip-simple-saml: non-string entry in role map value; ignoring that entry.' );
		}
	}

	return array_values( array_unique( $clean ) );
}

/**
 * Multisite branch of apply_mapped_roles(): normalize $roles into upstream's
 * network/sites contract, handle superadmin, then apply per-site.
 *
 * @param \WP_User     $user  Existing user to update.
 * @param array        $roles Raw filter result: flat array, or
 *                            [ 'network' => [...] ] / [ 'sites' => [ site_id => [...] ] ].
 */
function apply_mapped_network_roles( \WP_User $user, array $roles ) {
	if ( isset( $roles['network'] ) || isset( $roles['sites'] ) ) {
		$network_roles = $roles;
	} elseif ( is_numeric( key( $roles ) ) ) {
		// Flat array (numeric keys): nested = per-site definitions, else
		// network-wide roles. Matches upstream's get_user_roles_from_sso().
		$network_roles = is_array( current( $roles ) ) ? [ 'sites' => $roles ] : [ 'network' => $roles ];
	} else {
		return; // Associative but neither key present: nothing we recognize.
	}

	// Shape-coerce before anything is dereferenced: a string where a list was
	// expected fatals in_array() on PHP 8; see role_list().
	if ( isset( $network_roles['network'] ) ) {
		$network_roles['network'] = role_list( $network_roles['network'] );
	}

	if ( isset( $network_roles['sites'] ) && ! is_array( $network_roles['sites'] ) ) {
		error_log( 'vip-simple-saml: role map "sites" value is not a site_id => roles map; ignoring.' );
		unset( $network_roles['sites'] );
	}

	if ( isset( $network_roles['network'] ) && in_array( 'superadmin', $network_roles['network'], true ) ) {
		$network_roles['network'] = array_values( array_diff( $network_roles['network'], [ 'superadmin' ] ) );

		if ( ! is_super_admin( $user->ID ) ) {
			grant_super_admin( $user->ID );
		}
	} elseif ( isset( $network_roles['network'] ) && is_super_admin( $user->ID ) ) {
		revoke_super_admin( $user->ID );
	}

	if ( isset( $network_roles['sites'] ) ) {
		$new_site_ids = array_unique( array_filter( array_map( 'absint', array_keys( $network_roles['sites'] ) ) ) );
		$old_site_ids = array_map( 'absint', array_keys( get_blogs_of_user( $user->ID ) ) );

		foreach ( array_diff( $old_site_ids, $new_site_ids ) as $site_id ) {
			remove_user_from_blog( $user->ID, $site_id );
		}

		foreach ( $network_roles['sites'] as $site_id => $site_roles ) {
			$site_roles = role_list( $site_roles );

			if ( ! empty( $site_roles ) ) {
				apply_roles_on_site( $user, (int) $site_id, $site_roles );
			}
		}

		return;
	}

	if ( ! empty( $network_roles['network'] ) ) {
		$site_ids = get_sites( [
			'network' => get_current_network_id(),
			'fields'  => 'ids',
			'number'  => 999,
		] );

		foreach ( $site_ids as $site_id ) {
			apply_roles_on_site( $user, (int) $site_id, $network_roles['network'] );
		}
	}
}

/**
 * Set a user's role(s) on one network site, switching context and back.
 *
 * @param \WP_User $user  User to update.
 * @param int      $site_id Site (blog) ID.
 * @param array    $roles Role slugs; the first is set, the rest added.
 */
function apply_roles_on_site( \WP_User $user, $site_id, array $roles ) {
	switch_to_blog( $site_id );
	$user->for_site( $site_id );

	// Skip when already in the target state. WP_User::set_role() short-
	// circuits only for a single unchanged role; a multi-role mapping that
	// already matches would otherwise strip and re-add roles (two meta
	// writes and two set_user_role dispatches) on every site, every login.
	$current = array_values( (array) $user->roles );

	if ( $current !== array_values( $roles ) ) {
		$user->set_role( reset( $roles ) );

		foreach ( array_slice( $roles, 1 ) as $role ) {
			$user->add_role( $role );
		}
	}

	restore_current_blog();
}
