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

namespace WPVIP\SSO\Users;

use function WPVIP\SSO\env;
use function WPVIP\SSO\env_bool;
use function WPVIP\SSO\env_flag;
use function WPVIP\SSO\env_json;
use function WPVIP\SSO\setting;
use function WPVIP\SSO\Security\log_event;

use const WPVIP\SSO\Idps\PRIMARY as PRIMARY_IDP;

/** Longest first or last name, in characters, taken from an assertion. */
const PROFILE_NAME_MAX_LENGTH = 100;

/** User meta: signature of the user's last complete network-role fan-out. */
const FANOUT_DONE_META = '_vip_sso_network_roles_applied';

/** User meta: an unfinished fan-out { signature, roles, offset }. */
const FANOUT_PENDING_META = '_vip_sso_network_roles_pending';

/** Cron hook that finishes a pending fan-out (argument: user ID). */
const FANOUT_HOOK = 'vip_sso_apply_network_roles';

/** Network option bumped when a site is created or deleted. */
const SITES_VERSION_OPTION = 'vip_sso_network_sites_version';

/** Sites per query while fanning out. */
const FANOUT_PAGE = 200;

/** Default seconds a sign-in spends fanning out (filter: vip_sso_network_roles_inline_seconds). */
const FANOUT_INLINE_SECONDS = 3.0;

/** Seconds per cron step. */
const FANOUT_JOB_SECONDS = 20.0;

/**
 * The additional IdP this request is signing in through, or null for the
 * primary (and for a request with no selection, which finishes no sign-in).
 *
 * Every per-IdP value in this file asks here first. An additional IdP answers
 * only from its own entry: an empty role map is "default role only" and an
 * unset attribute name is the built-in default, never the primary's setting
 * (plan 0.17.0 D8). Inside `Idps\with_idp()` it answers for that IdP, which is
 * how preflight reads what a sign-in through it would do.
 *
 * @return array|null The registry entry, or null.
 */
function additional_idp() {
	$entry = \WPVIP\SSO\Idps\active();

	return is_array( $entry ) && PRIMARY_IDP !== ( $entry['key'] ?? PRIMARY_IDP ) ? $entry : null;
}

/**
 * Effective role map: env JSON wins, else the settings-screen table. An
 * additional IdP's is its own entry's map and nothing else.
 *
 * @return array IdP group => WP role(s).
 */
function effective_role_map() {
	$idp = additional_idp();

	if ( null !== $idp ) {
		return is_array( $idp['role_map'] ?? null ) ? $idp['role_map'] : array();
	}

	$map = env_json( 'VIP_SAML_ROLE_MAP' );

	if ( ! empty( $map ) ) {
		return $map;
	}

	$map = setting( 'role_map', array() );

	return is_array( $map ) ? $map : array();
}

/**
 * The operator's attribute-name map (field => SAML attribute name):
 * `VIP_SAML_ATTRIBUTE_MAP`, or the additional IdP's own `attribute_map`
 * (names only; anything else in it is dropped).
 *
 * @return array
 */
function operator_attribute_map() {
	$idp = additional_idp();

	if ( null === $idp ) {
		return env_json( 'VIP_SAML_ATTRIBUTE_MAP' );
	}

	return array_filter( (array) ( $idp['attribute_map'] ?? array() ), 'is_string' );
}

/**
 * Attribute names recognized when the operator has named none,
 * by field, in the order they are tried. A name is taken when this response's
 * validated attributes carry it with a value; the first present wins, so the
 * result never depends on the order the IdP lists attributes. Names are
 * compared exactly. Fixed vendor defaults: eduPerson OIDs (Shibboleth, most
 * campus IdPs), Entra claim URIs, Okta and Keycloak friendly names, Google.
 * `.../claims/name` is often a UPN in Entra, so it maps to the display name only.
 */
const ATTRIBUTE_ALIASES = array(
	'user_email'   => array(
		'email',
		'mail',
		'urn:oid:0.9.2342.19200300.100.1.3',
		'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress',
		'urn:oid:1.2.840.113549.1.9.1',
	),
	'first_name'   => array(
		'firstName',
		'givenName',
		'given_name',
		'urn:oid:2.5.4.42',
		'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/givenname',
	),
	'last_name'    => array(
		'lastName',
		'sn',
		'surname',
		'family_name',
		'urn:oid:2.5.4.4',
		'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/surname',
	),
	'display_name' => array(
		'displayName',
		'urn:oid:2.16.840.1.113730.3.1.241',
		'http://schemas.microsoft.com/identity/claims/displayname',
		'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name',
	),
	'groups'       => array(
		'groups',
		'urn:oid:1.3.6.1.4.1.5923.1.5.1.1',
		'http://schemas.microsoft.com/ws/2008/06/identity/claims/groups',
		'http://schemas.microsoft.com/ws/2008/06/identity/claims/role',
		'urn:oid:1.3.6.1.4.1.5923.1.1.1.7',
		'memberOf',
		'Role',
	),
);

/**
 * Attributes that say the IdP dropped the group list instead of sending it
 * (G2). Entra omits the groups claim for a user in more than
 * 150 groups (SAML) and adds this one, a pointer to the Graph lookup, in its
 * place [Microsoft, "Configure group claims for applications": group overage].
 * Filterable with `vip_sso_group_overage_attributes`.
 */
const GROUP_OVERAGE_ATTRIBUTES = array(
	'http://schemas.microsoft.com/claims/groups.link',
);

/**
 * Group aliases that carry something other than a group list: Entra's app-role
 * claim, the friendly `Role`, and eduPersonEntitlement
 * (urn:oid:1.3.6.1.4.1.5923.1.1.1.7, entitlement values, often URIs, rather
 * than group names). They still map roles when nothing better is present, but
 * when the IdP signals group overage they never stand in for the dropped group
 * list (red team 0.15.0 V-03): refuse_group_overage() ignores them unless the
 * operator named one as the role attribute.
 */
const NON_GROUP_LIST_ALIASES = array(
	'http://schemas.microsoft.com/ws/2008/06/identity/claims/role',
	'Role',
	'urn:oid:1.3.6.1.4.1.5923.1.1.1.7',
);

/** Upstream's own attribute names (`get_attribute_map()`), which count as "not set". */
const UPSTREAM_ATTRIBUTE_DEFAULTS = array(
	'user_login' => 'email',
	'user_email' => 'email',
	'first_name' => 'firstName',
	'last_name'  => 'lastName',
);

/** Settings-screen key of each field the screen can name. */
const ATTRIBUTE_SETTING_KEYS = array(
	'user_email' => 'attr_email',
	'first_name' => 'attr_first_name',
	'last_name'  => 'attr_last_name',
);

/** Option holding the last sign-in's matched names (autoload on, names only, never values). */
const ATTRIBUTES_MATCHED_OPTION = 'vip_sso_attributes_matched';

/** The longest attribute name kept in the matched summary, in bytes. */
const ATTRIBUTE_NAME_RECORD_MAX = 512;

/**
 * The attribute name the operator chose for a field, '' when none: the
 * settings screen, then `VIP_SAML_ATTRIBUTE_MAP` on top (as
 * attribute_mapping() merges them). Upstream's default name is not a choice.
 *
 * @param string     $field user_email, first_name, last_name, user_login or display_name.
 * @param array|null $env   VIP_SAML_ATTRIBUTE_MAP when the caller already read it.
 * @return string
 */
function operator_attribute_name( $field, ?array $env = null ) {
	$env  = $env ?? operator_attribute_map();
	$name = $env[ $field ] ?? '';

	// The settings screen names the primary's attributes; an additional IdP has no screen fields.
	if ( ( ! is_string( $name ) || '' === $name ) && isset( ATTRIBUTE_SETTING_KEYS[ $field ] ) && null === additional_idp() ) {
		$name = setting( ATTRIBUTE_SETTING_KEYS[ $field ] );
	}

	return ( is_string( $name ) && '' !== $name ) ? $name : '';
}

/**
 * The first alias of a field that this response carries with a value, or ''.
 * `groups` counts a key that is present even with no value, so an IdP that
 * sends an explicit empty group list is still the group attribute.
 *
 * @param string $field      A key of ATTRIBUTE_ALIASES.
 * @param array  $attributes Validated attributes, Name => values.
 * @return string
 */
function first_alias_present( $field, array $attributes ) {
	foreach ( ATTRIBUTE_ALIASES[ $field ] ?? array() as $alias ) {
		if ( 'groups' === $field ? array_key_exists( $alias, $attributes ) : (bool) \WPVIP\SSO\Identity\attribute_values( $attributes, $alias ) ) {
			return $alias;
		}
	}

	return '';
}

/**
 * Filter callback for `wpsimplesaml_attribute_mapping`.
 *
 * Merge order over upstream defaults: settings-screen fields first, then
 * env JSON (VIP_SAML_ATTRIBUTE_MAP) on top. Then, for each name nobody set
 * (not the screen, not the env map, not another filter), the first alias in
 * ATTRIBUTE_ALIASES this response carries replaces upstream's default.
 *A name an operator chose is never replaced, absent or not,
 * and with no response (admin screens, preflight) nothing is replaced.
 * `user_login` follows the email attribute actually present (G4) unless the
 * operator named one. A `display_name` key is set only from an alias or the
 * operator's map.
 *
 * @param array $map Upstream default map (WP field => SAML attribute).
 * @return array
 */
function attribute_mapping( $map ) {
	$ui = null !== additional_idp() ? array() : array_filter(
		array(
			'user_email' => setting( 'attr_email' ),
			'first_name' => setting( 'attr_first_name' ),
			'last_name'  => setting( 'attr_last_name' ),
		)
	);

	$env    = operator_attribute_map();
	$merged = array_merge( (array) $map, $ui, $env );

	$attributes = \WPVIP\SSO\Identity\asserted_attributes();

	if ( ! $attributes ) {
		return $merged;
	}

	$chosen = array();

	$incoming = (array) $map;

	foreach ( array( 'user_email', 'first_name', 'last_name', 'display_name' ) as $field ) {
		$set = '' !== operator_attribute_name( $field, $env )
			|| ( isset( $incoming[ $field ], UPSTREAM_ATTRIBUTE_DEFAULTS[ $field ] ) && UPSTREAM_ATTRIBUTE_DEFAULTS[ $field ] !== $incoming[ $field ] )
			|| ( ! isset( UPSTREAM_ATTRIBUTE_DEFAULTS[ $field ] ) && ! empty( $incoming[ $field ] ) );

		if ( $set ) {
			$chosen[ $field ] = $merged[ $field ] ?? '';
			continue;
		}

		$alias = first_alias_present( $field, $attributes );

		if ( '' !== $alias ) {
			$merged[ $field ] = $alias;
			$chosen[ $field ] = $alias;
		}
	}

	// G4: the login follows the email attribute this response carries, unless
	// the operator (or a site filter) named a login attribute.
	$login_set = '' !== operator_attribute_name( 'user_login', $env )
		|| ( isset( $map['user_login'] ) && UPSTREAM_ATTRIBUTE_DEFAULTS['user_login'] !== $map['user_login'] );

	if ( ! $login_set && ! empty( $chosen['user_email'] ) && \WPVIP\SSO\Identity\attribute_values( $attributes, (string) $chosen['user_email'] ) ) {
		$merged['user_login'] = $chosen['user_email'];
	}

	return $merged;
}

/**
 * Whether an operator chose the role attribute: `VIP_SAML_ROLE_ATTRIBUTE` from
 * any source, or a settings-field value other than the screen's default,
 * `groups`.
 *
 * @return bool
 */
function role_attribute_chosen() {
	$idp = additional_idp();

	// An additional IdP names its group attribute or it does not: no screen
	// default to tell apart, and the primary's setting is never read.
	if ( null !== $idp ) {
		return '' !== (string) ( $idp['role_attribute'] ?? '' );
	}

	$name = env( 'VIP_SAML_ROLE_ATTRIBUTE', setting( 'role_attribute', 'groups' ) );

	return null !== \WPVIP\SSO\env_source( 'VIP_SAML_ROLE_ATTRIBUTE' ) || ( is_string( $name ) && '' !== $name && 'groups' !== $name );
}

/**
 * The attribute that carries IdP groups: `VIP_SAML_ROLE_ATTRIBUTE` or the
 * settings field when an operator chose one (anything but the screen's
 * default, `groups`), else the first group alias this response carries,
 *else `groups`.
 *
 * @param array $attributes Validated attributes, Name => values.
 * @return string
 */
function role_attribute_name( array $attributes ) {
	$idp  = additional_idp();
	$name = null !== $idp ? (string) ( $idp['role_attribute'] ?? '' ) : env( 'VIP_SAML_ROLE_ATTRIBUTE', setting( 'role_attribute', 'groups' ) );

	if ( role_attribute_chosen() ) {
		return is_string( $name ) ? $name : 'groups';
	}

	$alias = first_alias_present( 'groups', $attributes );

	return '' !== $alias ? $alias : ( ( is_string( $name ) && '' !== $name ) ? $name : 'groups' );
}

/**
 * Filter callback for `wpsimplesaml_match_user` (priority 9, after replay (5),
 * the VIP Support guard (6), the email check (7) and the early binding check
 * (8), before the deferred binding write (19) and role application (20)):
 * refuse a sign-in whose IdP dropped the group list for overage
 * (G2, decision D3).
 *
 * Roles are managed, the response carries an overage attribute
 * (GROUP_OVERAGE_ATTRIBUTES, filterable) and no group attribute: the user's
 * groups are unknown, and Entra also omits the claim for a user with none, so
 * treating the absence as "no groups" would silently demote them to the
 * default role. Fail closed instead. Uniform 400 through
 * Security\refuse_sign_in(), audit `sign_in_response_refused` with reason
 * `group_overage`, no role write, no account created, no session. A response
 * that carries the group attribute (including an explicit empty list), or any
 * response while role management is off, is untouched.
 *
 * "The group attribute" is the one the operator named, when they named one.
 * Otherwise it is any group alias that is a group list: an app-role claim
 * (NON_GROUP_LIST_ALIASES) does not count, so an Entra overage user who also
 * holds an app role is refused instead of being matched on app-role values,
 * demoted to the default role and, in network mode, stripped of Super Admin
 * (red team 0.15.0 V-03).
 *
 * @param \WP_User|null|false $user       Passed through.
 * @param string|false        $email      Unused.
 * @param array               $attributes SAML attributes.
 * @param string              $name_id    Unused.
 * @return \WP_User|null|false Unchanged from $user, when it returns.
 */
function refuse_group_overage( $user, $email = '', $attributes = array(), $name_id = '' ) { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter.FoundAfterLastUsed -- hook callback: WordPress passes the filter's or action's full argument list.
	if ( ! is_array( $attributes ) || array() === $attributes ) {
		return $user;
	}

	/**
	 * Attribute names that mean the IdP dropped the group list for overage.
	 *
	 * @param string[] $names Default: Entra's `groups.link` claim.
	 */
	$names = apply_filters( 'vip_sso_group_overage_attributes', GROUP_OVERAGE_ATTRIBUTES );
	$names = is_array( $names ) ? array_filter( $names, 'is_string' ) : GROUP_OVERAGE_ATTRIBUTES;
	$found = false;

	foreach ( $names as $name ) {
		if ( array_key_exists( $name, $attributes ) ) {
			$found = true;
			break;
		}
	}

	if ( ! $found ) {
		return $user;
	}

	if ( role_attribute_chosen() ) {
		if ( array_key_exists( role_attribute_name( $attributes ), $attributes ) ) {
			return $user;
		}
	} else {
		foreach ( array_diff( ATTRIBUTE_ALIASES['groups'], NON_GROUP_LIST_ALIASES ) as $alias ) {
			if ( array_key_exists( $alias, $attributes ) ) {
				return $user;
			}
		}
	}

	if ( ! apply_filters( 'wpsimplesaml_manage_roles', false, $user instanceof \WP_User ? $user : null ) ) {
		return $user;
	}

	\WPVIP\SSO\Security\refuse_sign_in( 'group_overage' );

	return $user;
}

/**
 * `wpsimplesaml_user_data` callback (priority 20, ahead of the creation
 * window at PHP_INT_MAX): what an alias or the NameID can add to a new
 * account.
 *
 * - `user_email`, when upstream found no email attribute, is the NameID
 *   address Identity\name_id_email() allows.
 * - `display_name`, only when the attribute map names one that carries a value.
 *
 * Nothing already set is replaced.
 *
 * @param array $user_data  User data for wp_insert_user().
 * @param array $attributes SAML attributes.
 * @return array
 */
function complete_new_user_data( $user_data, $attributes = array() ) {
	if ( ! is_array( $user_data ) ) {
		return $user_data;
	}

	if ( empty( $user_data['user_email'] ) ) {
		$email = \WPVIP\SSO\Identity\name_id_email();

		if ( '' !== $email ) {
			$user_data['user_email'] = $email;
		}
	}

	if ( empty( $user_data['display_name'] ) && is_array( $attributes ) && function_exists( '\\HumanMade\\SimpleSaml\\get_attribute_map' ) ) {
		$map    = \HumanMade\SimpleSaml\get_attribute_map();
		$values = isset( $map['display_name'] ) ? \WPVIP\SSO\Identity\attribute_values( $attributes, (string) $map['display_name'] ) : array();

		if ( $values ) {
			$name = trim( mb_substr( sanitize_text_field( $values[0] ), 0, PROFILE_NAME_MAX_LENGTH ) );

			if ( '' !== $name ) {
				$user_data['display_name'] = $name;
			}
		}
	}

	return $user_data;
}

/**
 * `wpsimplesaml_match_user` callback (priority 21, after every identity check
 * and the writers at 20): remember which attribute names this sign-in matched,
 * for `wp vip-sso preflight` (`attributes_matched`). Names only, never a
 * value, never the response. Written only when the matched names change, so a
 * steady stream of sign-ins costs one option read and no write; a refused
 * sign-in never reaches it.
 *
 * @param \WP_User|null|false $user       Passed through.
 * @param string|false        $upstream_email Unused.
 * @param array               $attributes     SAML attributes.
 * @return \WP_User|null|false Unchanged from $user.
 */
function record_attributes_matched( $user, $upstream_email = '', $attributes = array() ) {
	// One site-wide summary of the primary's attribute names: an additional
	// IdP's sign-in would overwrite it with another IdP's names.
	if ( null !== additional_idp() ) {
		return $user;
	}

	$attributes = is_array( $attributes ) ? $attributes : array();
	$map        = function_exists( '\\HumanMade\\SimpleSaml\\get_attribute_map' ) ? \HumanMade\SimpleSaml\get_attribute_map() : array();
	$present    = static function ( $field ) use ( $map, $attributes ) {
		$name = isset( $map[ $field ] ) && is_string( $map[ $field ] ) ? $map[ $field ] : '';

		if ( '' === $name || strlen( $name ) > ATTRIBUTE_NAME_RECORD_MAX || 1 === preg_match( '/[\x00-\x1F\x7F]/', $name ) ) {
			return '';
		}

		return \WPVIP\SSO\Identity\attribute_values( $attributes, $name ) ? $name : '';
	};

	$groups = role_attribute_name( $attributes );
	$groups = ( strlen( $groups ) <= ATTRIBUTE_NAME_RECORD_MAX && 1 !== preg_match( '/[\x00-\x1F\x7F]/', $groups ) && array_key_exists( $groups, $attributes ) ) ? $groups : '';
	$named  = $present( 'user_email' );

	$summary = array(
		'email'        => $named,
		'email_source' => '' !== $named ? 'attribute' : ( '' !== \WPVIP\SSO\Identity\name_id_email() ? 'name_id' : 'none' ),
		'first_name'   => $present( 'first_name' ),
		'last_name'    => $present( 'last_name' ),
		'display_name' => $present( 'display_name' ),
		'groups'       => $groups,
	);

	$stored = get_option( ATTRIBUTES_MATCHED_OPTION, array() );

	if ( is_array( $stored ) && array_diff_key( $summary, array( 'at' => 1 ) ) === array_diff_key( $stored, array( 'at' => 1 ) ) ) {
		return $user;
	}

	$summary['at'] = time();

	update_option( ATTRIBUTES_MATCHED_OPTION, $summary, true );

	return $user;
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
function manage_roles( $manage, $user = null ) { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter.FoundAfterLastUsed -- hook callback: WordPress passes the filter's or action's full argument list.
	// An empty or unrecognized value decides nothing (env_flag() says so in
	// the audit log): the role map and the settings screen still do.
	$flag = env_flag( 'VIP_SAML_MANAGE_ROLES' );

	if ( null !== $flag ) {
		return $flag;
	}

	if ( ! empty( effective_role_map() ) ) {
		return true;
	}

	// The incoming value is the primary's settings-screen choice. An additional
	// IdP with no role map of its own manages nothing: its users keep the
	// default role they were created with (D8).
	return null !== additional_idp() ? false : $manage;
}

/**
 * Filter callback for `wpsimplesaml_map_role`.
 *
 * The role attribute (default "groups") names the SAML attribute carrying
 * IdP group names. The role map pairs IdP groups with WP roles; values may
 * also use upstream's multisite syntax (network/sites arrays). The roles of
 * every matched group are combined by combine_group_roles(), so the result
 * does not depend on the order the IdP lists the groups, and the combined
 * value is offered to `vip_simple_saml_mapped_roles` like any other group
 * result. When no group matches, falls back to the configured default role,
 * then to whatever upstream provided.
 *
 * @param string|array $fallback    Role(s) from earlier filters / WP default.
 * @param array        $attributes SAML attributes.
 * @param int          $user_id    User ID.
 * @param \WP_User     $user       User object.
 * @return string|array
 */
function map_roles( $fallback, array $attributes, $user_id = 0, $user = null ) {
	$map   = effective_role_map();
	$roles = array();

	if ( ! empty( $map ) ) {
		$attribute = role_attribute_name( $attributes );
		$groups    = isset( $attributes[ $attribute ] ) ? (array) $attributes[ $attribute ] : array();

		$matched = array();

		foreach ( $groups as $group ) {
			if ( isset( $map[ $group ] ) ) {
				$matched[ $group ] = true;
			}
		}

		// When no matched group contributes a recognized value, the map is
		// mistaken, and a mistake must revoke nothing (verify
		// r2 R2-02, R2-03). A non-empty associative value with neither
		// `network` nor `sites` (a typo such as {"foo":["editor"]}) is returned
		// untouched, first in role-map order, so the result does not depend on
		// the IdP's group order; otherwise all-empty groups return [], as 0.9.1
		// did. Neither reaches the filter, the default role or the multisite
		// apply step as a list. Any recognized group wins and the rest are ignored.
		$unknown = null;
		$empty   = false;
		$known   = false;

		foreach ( $map as $key => $mapped ) {
			if ( ! isset( $matched[ $key ] ) ) {
				continue;
			}

			$kind = role_map_value_kind( $mapped );

			if ( ROLE_MAP_FLAT === $kind || ROLE_MAP_MULTISITE === $kind ) {
				$known = true;
			} elseif ( ROLE_MAP_EMPTY === $kind ) {
				$empty = true;
			} elseif ( null === $unknown ) {
				// A numeric-keyed object is wrapped so apply_mapped_network_roles()
				// sees an unrecognized shape instead of reading the bare keys as
				// site IDs.
				$unknown = is_bare_site_map( $mapped ) ? array( 'unrecognized' => $mapped ) : $mapped;
			}
		}

		if ( ! $known ) {
			if ( null !== $unknown ) {
				return $unknown;
			}

			if ( $empty ) {
				return array();
			}
		}

		$roles = combine_group_roles( $map, $matched );
	}

	/**
	 * Additional role sources, consulted after the IdP group map and before
	 * the default role. An empty result here still
	 * falls through to fallback_role(), so a source that knows nothing about
	 * a user changes nothing about them.
	 *
	 * Return a flat list of role slugs. A source that returns upstream's
	 * multisite network/sites shape is passed through untouched rather than
	 * flattened, since stripping those keys would silently turn a per-site
	 * mapping into a network-wide one.
	 *
	 * @param array    $roles      Roles from the IdP group map (may be empty).
	 * @param array    $attributes SAML attributes for this login.
	 * @param int      $user_id    User ID, 0 before the account exists.
	 * @param \WP_User $user       User object when there is one.
	 */
	$roles = (array) apply_filters( 'vip_simple_saml_mapped_roles', $roles, $attributes, $user_id, $user );

	if ( isset( $roles['network'] ) || isset( $roles['sites'] ) ) {
		return $roles;
	}

	$roles = array_values( array_filter( $roles ) );

	if ( ! empty( $roles ) ) {
		return $roles;
	}

	return fallback_role( $fallback );
}

const ROLE_MAP_FLAT         = 'flat';
const ROLE_MAP_MULTISITE    = 'multisite';
const ROLE_MAP_EMPTY        = 'empty';
const ROLE_MAP_UNRECOGNIZED = 'unrecognized';

/**
 * The one recognizer for the shape of a role map value (verify
 * 0.9.6 r1 V1-04). Sign-in (map_roles(), combine_group_roles(),
 * apply_mapped_roles()) and the preflight `role_map` check both ask it, so
 * they cannot disagree about a shape again.
 *
 * - flat: a role slug, or a JSON list (array_is_list()).
 * - multisite: an object with a `network` and/or `sites` key.
 * - empty: an empty array.
 * - unrecognized: any other object, including one keyed by bare site IDs such
 *   as {"2":"administrator"}. It changes no role.
 *
 * Whether the entries are valid role slugs is a separate question, answered
 * by role_list() at sign-in and by the preflight check.
 *
 * @param mixed $mapped One role map value.
 * @return string One of the ROLE_MAP_* constants.
 */
function role_map_value_kind( $mapped ) {
	if ( ! is_array( $mapped ) ) {
		return ROLE_MAP_FLAT;
	}

	if ( empty( $mapped ) ) {
		return ROLE_MAP_EMPTY;
	}

	if ( array_is_list( $mapped ) ) {
		return ROLE_MAP_FLAT;
	}

	if ( array_key_exists( 'network', $mapped ) || array_key_exists( 'sites', $mapped ) ) {
		return ROLE_MAP_MULTISITE;
	}

	return ROLE_MAP_UNRECOGNIZED;
}

/**
 * Whether a role map value is an unrecognized object keyed by bare site IDs,
 * such as {"2":["editor"]} or {"2":"editor"} (verify r3 R3-01).
 * apply_mapped_network_roles() would read its numeric key as
 * a flat list or a `sites` map, so map_roles() wraps it. role-mapping.md
 * documents only the `sites` key: no change, nothing revoked.
 *
 * @param mixed $mapped One role map value.
 * @return bool
 */
function is_bare_site_map( $mapped ) {
	return ROLE_MAP_UNRECOGNIZED === role_map_value_kind( $mapped ) && is_numeric( key( $mapped ) );
}

/**
 * Combine the roles of every matched group, independent of the order the IdP
 * lists them (red-team 0.9.2 PR-01).
 *
 * Groups are read in role-map order (the operator's order), not the IdP's:
 *
 * - Flat roles and every `network` list are network-wide and are merged.
 *   `superadmin` in any of them grants Super Admin.
 * - Every `sites` map is merged per site id: the union of the roles each
 *   matched group gives that site.
 * - With no multisite-shaped group the result is a flat list. Otherwise it is
 *   [ 'network' => [...], 'sites' => [ id => [...] ] ] with a key present when
 *   any group supplied it. When both exist the `sites` map wins in
 *   apply_mapped_network_roles(), as it does for one value.
 *
 * @param array $map     IdP group => role(s) / multisite value.
 * @param array $matched Keys of $map the user belongs to.
 * @return array Flat role list, or the network/sites shape.
 */
function combine_group_roles( array $map, array $matched ) {
	$flat    = array();
	$network = null;
	$sites   = null;

	foreach ( $map as $key => $mapped ) {
		if ( ! isset( $matched[ $key ] ) ) {
			continue;
		}

		$kind = role_map_value_kind( $mapped );

		if ( ROLE_MAP_UNRECOGNIZED === $kind ) {
			// Contributes nothing: array_merge would renumber the site IDs and
			// read the values of a stray object as role slugs.
			continue;
		}

		if ( ROLE_MAP_MULTISITE !== $kind ) {
			$flat = array_merge( $flat, (array) $mapped );
			continue;
		}

		if ( array_key_exists( 'network', $mapped ) ) {
			$network = array_values( array_unique( array_merge( $network ?? array(), role_list( $mapped['network'] ) ) ) );
		}

		if ( array_key_exists( 'sites', $mapped ) ) {
			if ( is_array( $mapped['sites'] ) ) {
				$sites = is_array( $sites ) ? $sites : array();

				foreach ( $mapped['sites'] as $site_id => $site_roles ) {
					$sites[ $site_id ] = array_values( array_unique( array_merge( $sites[ $site_id ] ?? array(), role_list( $site_roles ) ) ) );
				}
			} elseif ( null === $sites ) {
				// Not a site_id => roles map: kept so apply_mapped_network_roles() logs and drops it as before.
				$sites = $mapped['sites'];
			}
		}

		// A shape we do not recognize (neither `network` nor `sites`) adds nothing here.
	}

	$flat = array_filter( $flat );

	if ( null === $network && null === $sites ) {
		return array_values( array_unique( $flat ) );
	}

	$combined = array();

	if ( null !== $network || ! empty( $flat ) ) {
		$combined['network'] = array_values( array_unique( array_merge( $network ?? array(), role_list( array_values( $flat ) ) ) ) );
	}

	if ( null !== $sites ) {
		$combined['sites'] = $sites;
	}

	return $combined;
}

/**
 * Network option that mirrors the main site's New User Default Role, so a
 * sign-in that finishes on another site reads it without a blog switch.
 *Written only from the main site.
 */
const MAIN_DEFAULT_ROLE_OPTION = 'vip_sso_main_default_role';

/**
 * Whether the fallback role must come from the main site: a multisite network
 * in network mode. Per-site mode and a single site keep the current site's
 * own New User Default Role.
 *
 * @return bool
 */
function fallback_is_network_wide() {
	return is_multisite() && (bool) apply_filters( 'wpsimplesaml_network_activated', false );
}

/**
 * The New User Default Role a no-match sign-in starts from (the value
 * `wpsimplesaml_map_role` receives, and so what fallback_role() falls back to).
 *
 * Single site and per-site mode: this site's `default_role`, as before.
 * Network mode: the MAIN site's, never the completing site's. The mapping is
 * applied to every site, so one sub-site's setting must not become a
 * network-wide role (red-team 0.15.3 CH-01).
 *
 * The main site is read without a blog switch: on the main site straight from
 * its option (refreshing the mirror when it differs), anywhere else from the
 * network option that mirrors it. Only a network with no mirror yet pays one
 * switch, once, and the read fills the mirror. A read-only caller (preflight,
 * `$sign_in` false) never switches or writes: with no mirror it gets '' for
 * "not known yet".
 *
 * @param bool $sign_in True on the sign-in path, false for a read-only caller.
 * @return string
 */
function default_role_start( $sign_in = true ) {
	if ( ! fallback_is_network_wide() ) {
		return (string) get_option( 'default_role' );
	}

	$main = (int) get_main_site_id();

	if ( (int) get_current_blog_id() === $main ) {
		$role = (string) get_option( 'default_role' );

		if ( $sign_in && get_site_option( MAIN_DEFAULT_ROLE_OPTION, null ) !== $role ) {
			update_site_option( MAIN_DEFAULT_ROLE_OPTION, $role );
		}

		return $role;
	}

	$mirror = get_site_option( MAIN_DEFAULT_ROLE_OPTION, null );

	if ( is_string( $mirror ) && '' !== $mirror ) {
		return $mirror;
	}

	if ( ! $sign_in ) {
		return '';
	}

	$role = (string) get_blog_option( $main, 'default_role' );

	if ( '' !== $role ) {
		update_site_option( MAIN_DEFAULT_ROLE_OPTION, $role );
	}

	return $role;
}

/**
 * Whether a read-only caller cannot know the main site's default role yet:
 * network mode, on a sub-site, `default_role_start( false )` came back empty
 * (no usable `vip_sso_main_default_role` copy), and nothing else (the network
 * Default role field, `VIP_SAML_DEFAULT_ROLE`) decided the fallback. The first
 * main-site sign-in, or a change to the main site's default role, fills the
 * copy. Preflight reports this as unknown, never as an empty role (verify
 * 0.15.3 r2 V2-02). Takes the two values the caller already read, so it costs
 * no further option read.
 *
 * @param string $start    What default_role_start( false ) returned.
 * @param string $resolved What fallback_role() made of it.
 * @return bool
 */
function default_role_unknown( $start, $resolved ) {
	if ( '' !== $start || '' !== $resolved ) {
		return false;
	}

	if ( ! fallback_is_network_wide() || (int) get_current_blog_id() === (int) get_main_site_id() ) {
		return false;
	}

	return null === env( 'VIP_SAML_DEFAULT_ROLE' );
}

/**
 * Keep the mirror in step when the main site's default role changes
 * (`add_option_default_role`, `update_option_default_role`,
 * `delete_option_default_role`). Other sites' changes are ignored.
 */
function sync_main_default_role() {
	if ( ! is_multisite() || (int) get_current_blog_id() !== (int) get_main_site_id() ) {
		return;
	}

	$role = get_option( 'default_role' );

	if ( is_string( $role ) && '' !== $role ) {
		update_site_option( MAIN_DEFAULT_ROLE_OPTION, $role );
		return;
	}

	delete_site_option( MAIN_DEFAULT_ROLE_OPTION );
}

/**
 * Drop the `superadmin` keyword from a fallback role (red-team 0.15.3 VAL-01).
 * A role that came from a `default_role` option or the network Default role
 * field is a role slug, never the Super Admin keyword.
 *
 * @param mixed $value Role slug, list of slugs, or anything else.
 * @return mixed Same shape, keyword removed.
 */
function without_superadmin_keyword( $value ) {
	if ( is_string( $value ) ) {
		return 'superadmin' === strtolower( trim( $value ) ) ? '' : $value;
	}

	if ( is_array( $value ) ) {
		return array_values(
			array_filter(
				$value,
				static function ( $role ) {
					return ! is_string( $role ) || 'superadmin' !== strtolower( trim( $role ) );
				}
			)
		);
	}

	return $value;
}

/**
 * The same, at any depth: a `network` or `sites` list in a role value is
 * searched too. For an additional IdP, whose fallback may never be Super Admin.
 *
 * @param mixed $value Role slug, list, or a network/sites shape.
 * @return mixed Same shape, keyword removed.
 */
function without_superadmin_deep( $value ) {
	if ( is_string( $value ) ) {
		return without_superadmin_keyword( $value );
	}

	if ( ! is_array( $value ) ) {
		return $value;
	}

	$out = array();

	foreach ( $value as $key => $item ) {
		if ( is_string( $item ) && 'superadmin' === strtolower( trim( $item ) ) ) {
			continue;
		}

		$out[ $key ] = without_superadmin_deep( $item );
	}

	return array_is_list( $value ) ? array_values( $out ) : $out;
}

/**
 * Role for users whose IdP groups match nothing in the map.
 *
 * The role may come from `VIP_SAML_DEFAULT_ROLE` (operator, may name
 * `superadmin`), the network Default role field, or the New User Default Role
 * option. Only the first can grant Super Admin; the other two lose the keyword.
 *
 * An additional IdP never gets the keyword, from any source: the operator's
 * `VIP_SAML_DEFAULT_ROLE` may name `superadmin` for the primary, and it must
 * not make every user of another IdP whose groups match nothing a Super Admin
 * (plan 0.17.0 D8). The role itself is read as it always was, from the main
 * site's default in network mode, never from the completing site (CH-01).
 *
 * @param string|array $fallback Upstream-provided default.
 * @return string|array
 */
function fallback_role( $fallback ) {
	$configured = setting( 'default_role' );
	$operator   = env( 'VIP_SAML_DEFAULT_ROLE' );

	// The operator's own setting wins, as before, and may name the keyword.
	if ( null !== $operator ) {
		return null !== additional_idp() ? without_superadmin_deep( $operator ) : $operator;
	}

	return without_superadmin_keyword( $configured ? $configured : $fallback );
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
function add_users_to_site( $add, $user = null ) { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter.FoundAfterLastUsed -- hook callback: WordPress passes the filter's or action's full argument list.
	// An empty or unrecognized value decides nothing; the settings screen does.
	$flag = env_flag( 'VIP_SAML_ADD_USERS_TO_SITE' );

	if ( null !== $flag ) {
		return $flag;
	}

	$ui = setting( 'add_users_to_site' );

	if ( null !== $ui ) {
		return (bool) $ui;
	}

	return $add;
}

/**
 * The account a priority-20 writer may change: the WP_User an earlier
 * `wpsimplesaml_match_user` callback returned, else (upstream's own email
 * match, $user null) the account Identity\enforce_binding() resolved at
 * priority 19 after every identity check let it through. Anything else is
 * no account: false from a matcher (upstream then creates one), or a call
 * that did not come through the checks. A sign-in that was refused (an
 * identity, audience, replay or VIP Support refusal) has no account either,
 * whoever supplied one, even when a site `wp_die_handler` returned instead
 * of ending the request (Identity\sign_in_refused()).
 *
 * @param mixed $user The filter's incoming value.
 * @return \WP_User|null
 */
function signing_account( $user ) {
	if ( \WPVIP\SSO\Identity\sign_in_refused() ) {
		return null;
	}

	if ( $user instanceof \WP_User ) {
		return $user;
	}

	if ( null !== $user ) {
		return null;
	}

	return \WPVIP\SSO\Identity\resolved_account();
}

/**
 * Filter callback for `wpsimplesaml_match_user` (priority 20), which
 * upstream applies on every authentication before deciding whether to match
 * an existing user or create one. Used purely for its side effect: role
 * re-sync on existing accounts. Never resolves or overrides $user.
 *
 * Acts only on a resolved account (signing_account()): the WP_User an
 * earlier callback returned, or the account the identity checks resolved and
 * let through at priority 19. It never looks an account up by email itself
 * (red-team 0.12.1 PR-04): applying roles to any other account would change
 * privileges on an account that did not authenticate.
 *
 * New users have no account yet at this point; on_user_created() applies
 * roles for them through the same apply_mapped_roles(), so first login and
 * every later login share one implementation.
 *
 * @param \WP_User|null|false $user       Upstream's incoming value (untouched).
 * @param string               $email      Email resolved from the SAML response.
 * @param array                $attributes SAML attributes.
 * @param string               $name_id    SAML NameID.
 * @return \WP_User|null|false Unchanged from $user.
 */
function reapply_roles_on_login( $user, $email, array $attributes, $name_id ) { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter.FoundAfterLastUsed -- hook callback: WordPress passes the filter's or action's full argument list.
	$existing = signing_account( $user );

	if ( ! $existing instanceof \WP_User ) {
		return $user; // New-user flow (on_user_created() handles it), or no account was let through.
	}

	if ( ! apply_filters( 'wpsimplesaml_manage_roles', false, $existing ) ) {
		return $user;
	}

	apply_mapped_roles( $existing, $attributes );

	return $user;
}

/**
 * Filter callback for `wpsimplesaml_match_user` (priority 20, registered
 * after reapply_roles_on_login()): update an existing account's first and
 * last name from the assertion at each sign-in. Upstream
 * sets them only when it creates the account, so an account created before
 * the name attributes were configured kept its email as its display name.
 * Like reapply_roles_on_login(), it runs after the identity checks (5 to 19),
 * acts only on a resolved account (signing_account()) and never resolves or
 * overrides $user.
 *
 * - A name attribute that is missing, not a string, or empty after
 *   sanitizing never blanks a field. A value equal to the stored one, compared
 *   in the form core stores it (see stored_profile_value()), writes
 *   nothing, so a sign-in that changes nothing reads only the user object
 *   and the user meta the VIP Support guard already loaded (priority 6): no
 *   added query.
 * - The display name follows the names only while it is still a default:
 *   equal to user_login, user_email, the NameID, or the "First Last" built
 *   from the previous names. A display name edited by hand is kept.
 * - VIP Support accounts are never touched.
 * - The `vip_sso_sync_profile_names` filter (default true) turns it off.
 *
 * The audit line `profile_updated` names the fields that changed, never
 * their values.
 *
 * @param \WP_User|null|false $user       Upstream's incoming value (untouched).
 * @param string              $email      Email resolved from the SAML response.
 * @param array               $attributes SAML attributes.
 * @param string              $name_id    SAML NameID.
 * @return \WP_User|null|false Unchanged from $user.
 */
function sync_profile_names_on_login( $user, $email, array $attributes, $name_id ) {
	$existing = signing_account( $user );

	if ( ! $existing instanceof \WP_User ) {
		return $user; // New-user flow (upstream sets the names at creation), or no account was let through.
	}

	/**
	 * Whether a sign-in updates the account's first and last name (and a
	 * default display name) from the assertion.
	 *
	 * @param bool     $sync Default true.
	 * @param \WP_User $user The account signing in.
	 */
	if ( ! apply_filters( 'vip_sso_sync_profile_names', true, $existing ) ) {
		return $user;
	}

	$map       = (array) apply_filters(
		'wpsimplesaml_attribute_mapping',
		array(
			'first_name' => 'firstName',
			'last_name'  => 'lastName',
		)
	);
	$old_first = (string) get_user_meta( $existing->ID, 'first_name', true );
	$old_last  = (string) get_user_meta( $existing->ID, 'last_name', true );
	$new_first = incoming_profile_name( $map, $attributes, 'first_name' );
	$new_last  = incoming_profile_name( $map, $attributes, 'last_name' );

	// Compare in the form core stores, or a name core rewrites on the way in
	// ("Tom & Co" is stored as "Tom &amp; Co") would differ at every sign-in.
	$first = ( '' !== $new_first ) ? stored_profile_value( 'first_name', $new_first ) : '';
	$last  = ( '' !== $new_last ) ? stored_profile_value( 'last_name', $new_last ) : '';
	$first = ( '' !== $first ) ? $first : $old_first;
	$last  = ( '' !== $last ) ? $last : $old_last;
	$data  = array();

	if ( $first !== $old_first ) {
		$data['first_name'] = $new_first;
	}

	if ( $last !== $old_last ) {
		$data['last_name'] = $new_last;
	}

	if ( empty( $data ) ) {
		return $user;
	}

	if ( get_user_meta( $existing->ID, '_vip_support_user', true ) || \WPVIP\SSO\Support\is_vip_support_user( $existing->ID ) ) {
		return $user;
	}

	// Everything here is in stored form: the display name as read, the old
	// names as read, and the login, email and NameID as core would have
	// stored them had one of them been used as the display name.
	$display  = (string) $existing->display_name;
	$defaults = array( trim( $old_first . ' ' . $old_last ) );

	foreach ( array( (string) $existing->user_login, (string) $existing->user_email, (string) $name_id ) as $default ) {
		$defaults[] = $default;
		$defaults[] = stored_profile_value( 'display_name', $default );
	}

	$defaults = array_filter( $defaults, 'strlen' );
	$wanted   = trim( $first . ' ' . $last );

	if ( in_array( $display, $defaults, true ) && '' !== $wanted && $wanted !== $display ) {
		// Already in stored form, which core's filters leave as it is.
		$data['display_name'] = $wanted;
	}

	$written = write_profile_names( $existing, $data );

	if ( $written ) {
		log_event(
			'profile_updated',
			array(
				'user_id' => (int) $existing->ID,
				'fields'  => $written,
			)
		);
	}

	return $user;
}

/**
 * Store changed names without rewriting the user row (verify 0.12.1 r2
 * V2-05): wp_update_user() writes every column of the row, the password hash
 * included, and re-saves the whole profile, whatever changed.
 *
 * first_name and last_name are user meta, so they go through
 * update_user_meta(), stored in the form wp_insert_user() would have stored
 * them (stored_profile_value()). display_name is a column of the user row;
 * only when it changes is wp_update_user() called, with that one field. No
 * SQL of this plugin's own.
 *
 * @param \WP_User $account The account signing in.
 * @param array    $data    Changed fields, unslashed: `first_name`, `last_name` (as sanitized from the assertion) and `display_name` (already in stored form).
 * @return string[] The fields that were written, in the order of $data.
 */
function write_profile_names( \WP_User $account, array $data ) {
	$written = array();

	foreach ( array( 'first_name', 'last_name' ) as $field ) {
		if ( ! isset( $data[ $field ] ) ) {
			continue;
		}

		// update_user_meta() expects slashed data, like the rest of the user API.
		if ( false !== update_user_meta( $account->ID, $field, wp_slash( stored_profile_value( $field, $data[ $field ] ) ) ) ) {
			$written[] = $field;
		}
	}

	if ( isset( $data['display_name'] ) ) {
		$result = wp_update_user(
			array(
				'ID'           => $account->ID,
				'display_name' => wp_slash( $data['display_name'] ),
			)
		);

		if ( ! is_wp_error( $result ) ) {
			$written[] = 'display_name';
		}
	}

	return $written;
}

/**
 * A profile value as core stores it: wp_insert_user() runs the slashed value
 * through the `pre_user_{field}` filters (which by default encode &, < and >
 * and leave quotes alone) and unslashes the result on the way to the
 * database. Running the same filters here, rather than copying what they do,
 * keeps the comparison right on a site that changes them.
 *
 * @param string $field `first_name`, `last_name` or `display_name`.
 * @param string $value Unslashed value.
 * @return string
 */
function stored_profile_value( $field, $value ) {
	// phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- core's own filters.
	$stored = apply_filters( "pre_user_{$field}", wp_slash( (string) $value ) );

	return is_string( $stored ) ? wp_unslash( $stored ) : '';
}

/**
 * One name attribute from the assertion, as core sanitizes a profile field
 * and capped at PROFILE_NAME_MAX_LENGTH characters. Empty when the mapping
 * names no attribute, the attribute is absent, or nothing usable is left.
 *
 * @param array  $map        WP field => SAML attribute name.
 * @param array  $attributes SAML attributes.
 * @param string $field      `first_name` or `last_name`.
 * @return string
 */
function incoming_profile_name( array $map, array $attributes, $field ) {
	$key = $map[ $field ] ?? '';

	if ( ! is_string( $key ) || '' === $key || ! isset( $attributes[ $key ] ) ) {
		return '';
	}

	$value = $attributes[ $key ];

	if ( is_array( $value ) ) {
		$value = reset( $value );
	}

	if ( ! is_string( $value ) ) {
		return '';
	}

	return trim( mb_substr( sanitize_text_field( $value ), 0, PROFILE_NAME_MAX_LENGTH ) );
}

/**
 * Action callback for `wpsimplesaml_user_created` (priority 10), replacing
 * upstream's own map_user_roles() binding (removed in bootstrap()) so that
 * account creation and every later login apply roles through one
 * implementation. Upstream's version and this one disagree on the
 * 'network' + 'superadmin' combination; running both would give a user
 * different privileges depending on whether the account already existed.
 *
 * @param \WP_User $user       Newly created user.
 * @param array    $attributes SAML attributes.
 */
function on_user_created( $user, array $attributes = array() ) {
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
	$roles = (array) apply_filters( 'wpsimplesaml_map_role', default_role_start(), $attributes, $user->ID, $user );
	// Read before array_filter() and array_unique() drop entries and leave
	// gaps in the keys of a plain list.
	$is_list = array_is_list( $roles );
	// No array_values(): the multisite branch needs the 'network'/'sites'
	// string keys. SORT_REGULAR: the default comparison string-casts nested
	// arrays to "Array" and dedups them together, losing a 'sites' key or
	// collapsing a list of per-site lists (a deliberate divergence from
	// upstream's otherwise identical line).
	$roles = array_unique( array_filter( $roles ), SORT_REGULAR );

	if ( empty( $roles ) ) {
		revoke_superadmin_on_explicit_empty( $user, $attributes );
		return;
	}

	if ( ! apply_filters( 'wpsimplesaml_network_activated', false ) ) {
		// Single site: multisite syntax has no 'sites' referent here, so take
		// the 'network' list as the closest meaning rather than hand
		// set_role() an array.
		if ( isset( $roles['network'] ) || isset( $roles['sites'] ) ) {
			$roles = role_list( $roles['network'] ?? array() );
		} elseif ( $is_list ) {
			$roles = role_list( $roles );
		} else {
			// An associative value with neither key (a typo such as
			// {"foo":"editor"}, or bare site IDs such as {"2":"administrator"})
			// changes no role, the same as on multisite. Its values are not
			// role slugs.
			return;
		}

		// Super Admin is granted in network mode only. Here `superadmin` is
		// not a role: handing it to set_role() would leave the account with
		// a role slug that does not exist (red-team 0.12.1 PR-05). Preflight's
		// role_map check flags the entry.
		$roles = array_values( array_diff( $roles, array( 'superadmin' ) ) );

		if ( empty( $roles ) ) {
			return;
		}

		$user->set_role( reset( $roles ) );

		foreach ( array_slice( $roles, 1 ) as $role ) {
			$user->add_role( $role );
		}

		return;
	}

	// The IdP released no group attribute at all (not an empty or unmatched
	// list): for Super Admin this means "no groups", and Super Admin is revoked
	// unless the result still grants it (red team 0.15.0 V-07, verify R2-01,
	// decision A). Keycloak, Entra and Okta omit the attribute for a user in no
	// groups, so removing someone from every group is how they are offboarded.
	// Site roles follow the mapped result, which here is WordPress's
	// `default_role` fallback.
	apply_mapped_network_roles( $user, $roles, ! array_key_exists( role_attribute_name( $attributes ), $attributes ) );
}

/**
 * Whether this sign-in's role mapping would leave the account
 * administrator-level: what apply_mapped_roles() would apply, read without
 * writing anything (red team 0.15.0 V-01). The strict binding checks
 * (Identity\evaluate_binding() at 8, Identity\settle_deferred_binding() at 19)
 * run before reapply_roles_on_login() (20), so judging only the roles an
 * account holds now let a mapping promote an unbound account to administrator
 * in the same sign-in that bound it at first login, or left it an unbound
 * administrator after a transient NameID.
 *
 * Mirrors apply_mapped_roles() branch by branch:
 *
 * - Role management off, or an empty or unrecognized result: false (nothing
 *   would be written).
 * - Single site, and per-site mode on a multisite: the flat list (or the
 *   `network` list of a multisite-shaped value) without `superadmin`, which is
 *   not granted there.
 * - Network mode: `superadmin` in the network-wide list; otherwise a `sites`
 *   map when there is one (apply_mapped_network_roles() then applies only it),
 *   else the network-wide list.
 *
 * A role is administrator-level when it is `administrator` or its definition
 * on the current site holds an ADMIN_LEVEL_CAPS capability, the rule
 * Identity\holds_admin_role_elsewhere() applies to roles on other sites.
 *
 * @param \WP_User $user       Existing account.
 * @param array    $attributes SAML attributes from this sign-in.
 * @return bool
 */
function mapping_grants_admin( \WP_User $user, array $attributes ) {
	if ( ! apply_filters( 'wpsimplesaml_manage_roles', false, $user ) ) {
		return false;
	}

	$roles   = (array) apply_filters( 'wpsimplesaml_map_role', default_role_start(), $attributes, $user->ID, $user );
	$is_list = array_is_list( $roles );
	$roles   = array_unique( array_filter( $roles ), SORT_REGULAR );

	if ( empty( $roles ) ) {
		return false;
	}

	$admin_level = static function ( array $slugs ) {
		return in_array( 'administrator', $slugs, true ) || \WPVIP\SSO\Preflight\grants_admin( $slugs );
	};

	if ( ! apply_filters( 'wpsimplesaml_network_activated', false ) ) {
		if ( isset( $roles['network'] ) || isset( $roles['sites'] ) ) {
			$list = role_list( $roles['network'] ?? array() );
		} elseif ( $is_list ) {
			$list = role_list( $roles );
		} else {
			return false;
		}

		return $admin_level( array_values( array_diff( $list, array( 'superadmin' ) ) ) );
	}

	if ( isset( $roles['network'] ) || isset( $roles['sites'] ) ) {
		$network_roles = $roles;
	} elseif ( is_numeric( key( $roles ) ) ) {
		$network_roles = is_array( current( $roles ) ) ? array( 'sites' => $roles ) : array( 'network' => $roles );
	} else {
		return false;
	}

	$network = isset( $network_roles['network'] ) ? role_list( $network_roles['network'] ) : array();

	if ( in_array( 'superadmin', $network, true ) ) {
		return true;
	}

	if ( isset( $network_roles['sites'] ) && is_array( $network_roles['sites'] ) ) {
		foreach ( $network_roles['sites'] as $site_roles ) {
			if ( $admin_level( role_list( $site_roles ) ) ) {
				return true;
			}
		}

		return false;
	}

	return $admin_level( $network );
}

/**
 * An empty role result normally means "leave the account alone" (no
 * default role configured, nothing matched). The case that must not be left
 * alone: the user currently holds superadmin from an earlier login and the
 * IdP says they are in no granting group. Leaving that in place means
 * removing someone from the superadmin-granting group only takes effect if a
 * fallback role exists for them to land on.
 *
 * - The IdP sent a group list and none of it maps: Super Admin is revoked
 *   and a queued network fan-out is cancelled.
 * - The group attribute is absent entirely: for Super Admin this is "no
 *   groups", because Keycloak, Entra and Okta omit the attribute for a user
 *   in no groups (verify 0.15.0 R2-01, decision A). Super Admin is revoked;
 *   nothing else changes, so a queued fan-out is left alone.
 *
 * @param \WP_User $user       User whose mapping resolved to nothing.
 * @param array    $attributes SAML attributes from this login.
 */
function revoke_superadmin_on_explicit_empty( \WP_User $user, array $attributes ) {
	if ( ! apply_filters( 'wpsimplesaml_network_activated', false ) ) {
		return;
	}

	$attribute = role_attribute_name( $attributes );

	if ( ! array_key_exists( $attribute, $attributes ) ) {
		revoke_superadmin_group_absent( $user );
		return;
	}

	// The IdP now maps this user to nothing: a fan-out queued by an earlier
	// sign-in must not keep granting its roles on the sites it hasn't reached.
	cancel_network_roles( $user->ID );

	if ( ! is_super_admin( $user->ID ) ) {
		return;
	}

	revoke_super_admin( $user->ID );
	\WPVIP\SSO\Security\log_event(
		'superadmin_revoked',
		array(
			'user_id' => (int) $user->ID,
			'reason'  => 'group attribute present, nothing mapped',
		) 
	);
}

/**
 * Revoke Super Admin from a network-mode sign-in whose assertion carried no
 * group attribute at all (verify 0.15.0 R2-01, decision A). Keycloak, Entra
 * and Okta omit the attribute for a user in no groups, so the absence is how
 * removing someone from every group reaches VIP SSO. Callers run only with
 * role management on and only when the mapped result does not grant
 * superadmin. One `superadmin_revoked` line; site roles are not touched here.
 * To restore a Super Admin locked out by an IdP that dropped the attribute
 * by mistake: `wp super-admin add <user>`.
 *
 * @param \WP_User $user Account that signed in.
 */
function revoke_superadmin_group_absent( \WP_User $user ) {
	if ( ! is_super_admin( $user->ID ) ) {
		return;
	}

	revoke_super_admin( $user->ID );
	\WPVIP\SSO\Security\log_event(
		'superadmin_revoked',
		array(
			'user_id' => (int) $user->ID,
			'reason'  => 'group attribute absent, treated as no groups',
		)
	);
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
		$value = array( $value );
	}

	if ( ! is_array( $value ) ) {
		error_log( 'vip-sso: role map value is neither a role slug nor a list of them; ignoring.' ); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- operator notice about a malformed setting, not an audit event.
		return array();
	}

	$clean = array();

	foreach ( $value as $role ) {
		if ( is_string( $role ) && '' !== trim( $role ) ) {
			$clean[] = trim( $role );
		} else {
			error_log( 'vip-sso: non-string entry in role map value; ignoring that entry.' ); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- operator notice about a malformed setting, not an audit event.
		}
	}

	return array_values( array_unique( $clean ) );
}

/**
 * Multisite branch of apply_mapped_roles(): normalize $roles into upstream's
 * network/sites contract, handle superadmin, then apply per-site.
 *
 * @param \WP_User     $user             Existing user to update.
 * @param array        $roles            Raw filter result: flat array, or
 *                                       [ 'network' => [...] ] / [ 'sites' => [ site_id => [...] ] ].
 * @param bool         $group_absent     The assertion carried no group attribute at all: "no groups" for
 *                                       Super Admin, revoked unless the result grants it (R2-01, decision A).
 */
function apply_mapped_network_roles( \WP_User $user, array $roles, $group_absent = false ) {
	if ( isset( $roles['network'] ) || isset( $roles['sites'] ) ) {
		$network_roles = $roles;
	} elseif ( is_numeric( key( $roles ) ) ) {
		// Flat array (numeric keys): nested = per-site definitions, else
		// network-wide roles. Matches upstream's get_user_roles_from_sso().
		$network_roles = is_array( current( $roles ) ) ? array( 'sites' => $roles ) : array( 'network' => $roles );
	} else {
		cancel_network_roles( $user->ID );

		if ( $group_absent ) {
			revoke_superadmin_group_absent( $user ); // The IdP said "no groups" (R2-01), whatever the map's shape.
		}

		return; // Associative but neither key present: nothing we recognize.
	}

	// Shape-coerce before dereferencing: the env/JSON map has no schema.
	if ( isset( $network_roles['network'] ) ) {
		$network_roles['network'] = role_list( $network_roles['network'] );
	}

	if ( isset( $network_roles['sites'] ) && ! is_array( $network_roles['sites'] ) ) {
		error_log( 'vip-sso: role map "sites" value is not a site_id => roles map; ignoring.' ); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- operator notice about a malformed setting, not an audit event.
		unset( $network_roles['sites'] );
	}

	// Only a network-wide list can grant superadmin; a sites map never does.
	$grants_superadmin = isset( $network_roles['network'] ) && in_array( 'superadmin', $network_roles['network'], true );

	// A result with neither part left (an unrecognized shape, or a sites value
	// that was not a map and has just been dropped) is a role map mistake. On
	// its own it revokes nothing: stripping every super admin who signs in
	// because of a typo would lock the network's administrators out. An absent
	// group attribute still revokes (R2-01): that is the IdP saying "no groups",
	// not the map.
	$recognized_shape = isset( $network_roles['network'] ) || isset( $network_roles['sites'] );

	if ( $grants_superadmin ) {
		$network_roles['network'] = array_values( array_diff( $network_roles['network'], array( 'superadmin' ) ) );

		if ( ! is_super_admin( $user->ID ) ) {
			grant_super_admin( $user->ID );
			\WPVIP\SSO\Security\log_event(
				'superadmin_granted',
				array(
					'user_id' => (int) $user->ID,
					'reason'  => 'mapped group grants superadmin',
				) 
			);
		}
	} elseif ( $group_absent ) {
		revoke_superadmin_group_absent( $user );
	} elseif ( $recognized_shape && is_super_admin( $user->ID ) ) {
		// The usual way super admin is lost: the user left the granting group
		// and now maps to an ordinary role, network-wide or per site. Audited
		// like the explicit-empty revocation in
		// revoke_superadmin_on_explicit_empty(); before this line only that
		// rarer path left a trail.
		revoke_super_admin( $user->ID );
		\WPVIP\SSO\Security\log_event(
			'superadmin_revoked',
			array(
				'user_id' => (int) $user->ID,
				'reason'  => 'mapped roles no longer grant superadmin',
			) 
		);
	}

	// Anything but a non-empty network-wide list replaces the target an
	// earlier sign-in queued; apply_network_roles() re-targets it otherwise.
	if ( isset( $network_roles['sites'] ) || empty( $network_roles['network'] ) ) {
		cancel_network_roles( $user->ID );
	}

	if ( isset( $network_roles['sites'] ) ) {
		$new_site_ids = array_unique( array_filter( array_map( 'absint', array_keys( $network_roles['sites'] ) ) ) );
		$old_site_ids = array_map( 'absint', array_keys( get_blogs_of_user( $user->ID ) ) );

		foreach ( array_diff( $old_site_ids, $new_site_ids ) as $site_id ) {
			remove_user_from_blog( $user->ID, $site_id );
		}

		foreach ( $network_roles['sites'] as $site_id => $site_roles ) {
			$site_roles = role_list( $site_roles );

			if ( empty( $site_roles ) ) {
				continue;
			}

			// A site deleted since the row was saved, or one of another
			// network, is skipped, never switched to.
			// Preflight's role_map check names such rows.
			if ( ! site_takes_mapped_roles( (int) $site_id ) ) {
				log_event(
					'role_map_site_skipped',
					array(
						'user_id' => (int) $user->ID,
						'site_id' => (int) $site_id,
					)
				);
				continue;
			}

			apply_roles_on_site( $user, (int) $site_id, $site_roles );
		}

		return;
	}

	if ( ! empty( $network_roles['network'] ) ) {
		apply_network_roles( $user, $network_roles['network'] );
	}
}

/**
 * Network-wide roles, applied to every site without making the sign-in pay
 * for the whole network every time.
 *
 * Load test S3: applying a role on every site in the sign-in request cost
 * about 4 ms and 6 queries per site. A first sign-in (or any change to a
 * user's groups) took 4 to 6 s at 1,000 sites, and past 60 s at 5,000,
 * where the request was killed with the roles half-applied. Even with
 * nothing to change, each sign-in switched to every site: 0.7 s at 5,000.
 *
 * - Nothing changed: a user whose last complete fan-out had the same
 *   signature (their network roles, plus the network's site version, which
 *   moves when a site is created or deleted) skips the loop entirely.
 * - Something changed: sites are updated in ID order for up to
 *   network_roles_inline_seconds() in the request; small networks finish
 *   there, as before. The rest is recorded in FANOUT_PENDING_META and
 *   finished by run_network_roles_job() on cron, which resumes from that
 *   cursor. A half-applied state is always recorded, never silent.
 *
 * @param \WP_User $user  User.
 * @param string[] $roles Roles for every site (superadmin already handled).
 */
function apply_network_roles( \WP_User $user, array $roles ) {
	$signature = network_roles_signature( $roles );
	$pending   = get_user_meta( $user->ID, FANOUT_PENDING_META, true );

	if ( ! is_array( $pending ) && get_user_meta( $user->ID, FANOUT_DONE_META, true ) === $signature ) {
		return;
	}

	// A new target (first sign-in, changed groups, sites added or removed)
	// starts over; the same target resumes where it stopped.
	if ( ! is_array( $pending ) || ( $pending['signature'] ?? '' ) !== $signature ) {
		$pending = array(
			'signature' => $signature,
			'roles'     => $roles,
			'offset'    => 0,
		);

		// Claim it before applying anything: a cron job still working on the
		// previous target checks this before every site and stops.
		update_user_meta( $user->ID, FANOUT_PENDING_META, $pending );
		delete_user_meta( $user->ID, FANOUT_DONE_META );
	}

	continue_network_roles( $user, $pending, network_roles_inline_seconds() );
}

/**
 * Apply one pending fan-out for up to $budget seconds.
 *
 * @param \WP_User $user    User.
 * @param array    $pending { signature, roles, offset }.
 * @param float    $budget  Seconds.
 * @return bool True when every site is done.
 */
function continue_network_roles( \WP_User $user, array $pending, $budget ) {
	$user_id = (int) $user->ID;

	$start    = microtime( true );
	$offset   = (int) ( $pending['offset'] ?? 0 );
	$roles    = role_list( $pending['roles'] ?? array() );
	$complete = false;

	// Our own role writes must not invalidate the signature being earned.
	$GLOBALS['vip_sso_applying_network_roles'] = true;

	while ( true ) {
		$page = (array) get_sites(
			array(
				'network_id' => get_current_network_id(),
				'fields'     => 'ids',
				'number'     => FANOUT_PAGE,
				'offset'     => $offset,
				'orderby'    => 'id',
				'order'      => 'ASC',
			)
		);

		foreach ( $page as $site_id ) {
			if ( ! owns_network_roles_target( $user_id, $pending['signature'] ) ) {
				$GLOBALS['vip_sso_applying_network_roles'] = false;
				\WPVIP\SSO\Security\log_event(
					'network_roles_superseded',
					array(
						'user_id'    => (int) $user_id,
						'sites_done' => (int) $offset,
					) 
				);
				return false;
			}

			apply_roles_on_site( $user, (int) $site_id, $roles );
			++$offset;

			if ( ( microtime( true ) - $start ) >= $budget ) {
				break 2;
			}
		}

		if ( count( $page ) < FANOUT_PAGE ) {
			$complete = true;
			break;
		}
	}

	$GLOBALS['vip_sso_applying_network_roles'] = false;

	// Release the target by compare-and-delete: the DELETE matches only the
	// exact row this run was handed, so a newer sign-in's claim (or a
	// cancellation) that landed at any point, even after the last check,
	// makes it a no-op and this run writes nothing. A plain check-then-write
	// here could delete or overwrite that newer target.
	if ( ! delete_user_meta( $user_id, FANOUT_PENDING_META, $pending ) ) {
		\WPVIP\SSO\Security\log_event(
			'network_roles_superseded',
			array(
				'user_id'    => (int) $user_id,
				'sites_done' => (int) $offset,
			) 
		);
		return false;
	}

	if ( $complete ) {
		update_user_meta( $user_id, FANOUT_DONE_META, $pending['signature'] );
		return true;
	}

	// Re-queue the remainder only if nobody claimed a target in between
	// (unique add: a claim that got there first wins).
	$pending['offset'] = $offset;

	if ( ! add_user_meta( $user_id, FANOUT_PENDING_META, $pending, true ) ) {
		return false;
	}

	delete_user_meta( $user_id, FANOUT_DONE_META );

	if ( ! wp_next_scheduled( FANOUT_HOOK, array( (int) $user_id ) ) ) {
		wp_schedule_single_event( time(), FANOUT_HOOK, array( (int) $user_id ) );
	}

	\WPVIP\SSO\Security\log_event(
		'network_roles_deferred',
		array(
			'user_id'    => (int) $user_id,
			'sites_done' => (int) $offset,
		) 
	);

	return false;
}

/**
 * Cron: finish a user's pending fan-out, a step at a time.
 *
 * @param int $user_id User ID.
 */
function run_network_roles_job( $user_id ) {
	$pending = get_user_meta( (int) $user_id, FANOUT_PENDING_META, true );

	if ( ! is_array( $pending ) ) {
		return;
	}

	$user = get_userdata( (int) $user_id );

	if ( ! $user instanceof \WP_User ) {
		delete_user_meta( (int) $user_id, FANOUT_PENDING_META ); // Deleted since.
		return;
	}

	continue_network_roles( $user, $pending, FANOUT_JOB_SECONDS );
}

/**
 * Whether the stored pending fan-out is still the one with this signature.
 * Reads past the object cache's in-process copy: the question is what
 * another request (a newer sign-in) wrote while this one was running.
 *
 * @param int    $user_id   User ID.
 * @param string $signature Signature of the fan-out being applied.
 * @return bool
 */
function owns_network_roles_target( $user_id, $signature ) {
	wp_cache_delete( (int) $user_id, 'user_meta' );
	$pending = get_user_meta( (int) $user_id, FANOUT_PENDING_META, true );

	return is_array( $pending ) && ( $pending['signature'] ?? '' ) === $signature;
}

/**
 * Drop a user's queued network fan-out, because a sign-in has since mapped
 * them to something else. The cron job stops at its next site.
 *
 * Manual role edits deliberately do NOT cancel it (invalidate_network_roles()
 * only clears the done marker): the queued roles are the IdP's latest
 * answer, and cancelling mid-demotion would leave the previous, higher
 * roles on every site not yet reached.
 *
 * @param int $user_id User ID.
 */
function cancel_network_roles( $user_id ) {
	if ( get_user_meta( (int) $user_id, FANOUT_PENDING_META, true ) ) {
		delete_user_meta( (int) $user_id, FANOUT_PENDING_META );
		\WPVIP\SSO\Security\log_event( 'network_roles_cancelled', array( 'user_id' => (int) $user_id ) );
	}
}

/**
 * Clear a user's fan-out signature when their roles or site memberships
 * change by any route other than the fan-out itself (a site admin's edit,
 * another plugin, WP-CLI), so the next sign-in re-applies the mapped roles
 * everywhere and reverts the drift, as the per-sign-in loop always did.
 * Without this, skipping an unchanged fan-out would leave manual changes
 * in place for as long as the user's groups stayed the same.
 *
 * @action set_user_role, add_user_role, remove_user_role, add_user_to_blog, remove_user_from_blog
 * @param int $user_id User whose roles changed.
 */
function invalidate_network_roles( $user_id ) {
	if ( ! empty( $GLOBALS['vip_sso_applying_network_roles'] ) ) {
		return;
	}

	delete_user_meta( (int) $user_id, FANOUT_DONE_META );
}

/**
 * What a complete fan-out applied: the roles, and the network's site
 * version at the time.
 *
 * @param string[] $roles Roles.
 * @return string
 */
function network_roles_signature( array $roles ) {
	$roles = array_values( array_unique( $roles ) );
	sort( $roles );

	return md5( (string) wp_json_encode( $roles ) ) . ':' . (int) get_site_option( SITES_VERSION_OPTION, 0 );
}

/**
 * Bump the network's site version, so the next sign-in of every user
 * applies their roles to the new (or without the removed) site.
 *
 * @action wp_initialize_site, wp_delete_site
 */
function bump_sites_version() {
	update_site_option( SITES_VERSION_OPTION, (int) get_site_option( SITES_VERSION_OPTION, 0 ) + 1 );
}

/**
 * Seconds a sign-in may spend applying network roles before the rest moves
 * to cron.
 *
 * @return float
 */
function network_roles_inline_seconds() {
	/**
	 * Filters how long a sign-in may spend applying network-wide roles to
	 * sites before the remainder is finished in the background.
	 *
	 * @param float $seconds Default 3.
	 */
	return max( 0.0, (float) apply_filters( 'vip_sso_network_roles_inline_seconds', FANOUT_INLINE_SECONDS ) );
}

/**
 * Whether a site of a `sites` mapping exists on this network and is not
 * deleted. One cached site read, no blog switch. The
 * settings screen only saves such IDs; this covers a site deleted later and
 * a row written by the constant or a filter.
 *
 * @param int $site_id Site ID.
 * @return bool
 */
function site_takes_mapped_roles( $site_id ) {
	if ( ! function_exists( 'get_site' ) ) {
		return true;
	}

	$site = get_site( (int) $site_id );

	if ( ! is_object( $site ) || ! empty( $site->deleted ) ) {
		return false;
	}

	return ! function_exists( 'get_current_network_id' ) || (int) get_current_network_id() === (int) $site->network_id;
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

	// Skip when already in the target state: set_role() only short-circuits
	// for a single unchanged role, so a matching multi-role mapping would
	// otherwise be stripped and re-added on every site, every login.
	$current = array_values( (array) $user->roles );

	if ( array_values( $roles ) !== $current ) {
		$user->set_role( reset( $roles ) );

		foreach ( array_slice( $roles, 1 ) as $role ) {
			$user->add_role( $role );
		}
	}

	restore_current_blog();
}
