<?php
/**
 * VIP Dashboard config source.
 *
 * Every field this module queries is verified against Parker's own GraphQL
 * SDL (Automattic/vip-go-api, api-wpvip-com/src/schemas/{Organization,User,
 * UserOrganizationRole,UserApplicationRole,Organization/IdentityProvider}
 * .graphql - Parker and GOOP share that repo, Parker lives under
 * api-wpvip-com/), not just inferred from the DB schema or guessed.
 *
 * An organization that has already configured SAML SSO for the VIP Dashboard
 * (Organization -> identityProviders in the VIP Public API) has, by
 * definition, a working IdP. This module reads that record and the
 * organization's role assignments so a WordPress site becomes a second
 * service provider of the same trust root, rather than a second, separately
 * configured one. The Dashboard is an SP, not an IdP: nothing here federates
 * to it, and no assertion is ever issued or consumed by this file.
 *
 * Three rules this module does not bend:
 *
 * 1. NEVER in the login path. Authentication must not depend on the Public
 *    API being reachable. Every read at login time (config_source(),
 *    mapped_roles()) hits a stored snapshot and nothing else; the only code
 *    that opens a socket is refresh(), which runs on cron or from
 *    `wp vip-sso sync`. A Dashboard outage degrades authorization to
 *    last-known-good and leaves authentication untouched.
 * 2. READ-ONLY. Queries only. The schema exposes setUserOrganizationRole and
 *    setUserApplicationRoles; calling either from a site would make WordPress
 *    a writer to the org's identity records and turn a mapping bug into a
 *    permissions incident. tests/DashboardTest.php asserts no mutation ever
 *    appears in this file.
 * 3. BELOW env, ABOVE the UI. Values arrive through the
 *    `vip_simple_saml_config_source` filter, which src/namespace.php's env()
 *    consults only after constants and environment variables have produced
 *    nothing. Precedence overall stays:
 *
 *      kill switch > env/constants > VIP Dashboard > settings screens > defaults
 *
 * The snapshot lives in an option, not a transient, deliberately: an expiring
 * cache would take SSO config down with it the first time a refresh failed.
 * It goes stale, loudly (see status()), but it never evaporates.
 *
 * It is stored as two options. SNAPSHOT_OPTION holds the IdP half, a few
 * hundred bytes that config_source() reads on every request (it backs env()).
 * ROLES_OPTION holds the per-member role index, about 74 bytes a member (0.37
 * MB at the 5,000-member cap), read only at sign-in. One combined option made
 * every request on a synced site unserialize the whole index (load test S7).
 */

namespace WPVIP\SSO\Dashboard;

use function WPVIP\SSO\env;
use function WPVIP\SSO\env_bool;
use function WPVIP\SSO\env_json;
use function WPVIP\SSO\env_source;
use function WPVIP\SSO\normalize_pem;

const SNAPSHOT_OPTION = 'vip_simple_saml_dashboard_snapshot';
const ROLES_OPTION    = 'vip_simple_saml_dashboard_roles';
const CRON_HOOK       = 'vip_simple_saml_dashboard_sync';
const DEFAULT_API_URL = 'https://api.wpvip.com/graphql';
const USER_PAGE_SIZE  = 100;
const USER_PAGE_LIMIT = 50; // 5,000 users. Refuse to page forever.
const REQUEST_TIMEOUT = 10;

/** What the settings screen and preflight call a value the stored snapshot supplies. */
const SNAPSHOT_SOURCE = 'VIP Dashboard snapshot';

/**
 * Config names this module is allowed to supply. Everything else falls
 * through to the layers below it.
 *
 * Deliberately absent: VIP_SAML_SP_KEY (a secret; env-only by design, and the
 * Dashboard does not hold the site's SP key anyway) and VIP_SAML_KILL_SWITCH
 * (must stay flippable when delivered config is itself the failure - env()
 * refuses to source it, this list is the second lock).
 *
 * @return array Constant name => snapshot key.
 */
function sourced_keys() {
	return array(
		'VIP_SAML_IDP_ENTITY_ID' => 'idp_entity_id',
		'VIP_SAML_IDP_SSO_URL'   => 'idp_sso_url',
		'VIP_SAML_IDP_CERT'      => 'idp_cert',
		'VIP_SAML_IDP_CERT_NEW'  => 'idp_cert_new',
		'VIP_SAML_FORCE'         => 'force',
	);
}

/**
 * This module's own configuration names.
 *
 * Listed rather than prefix-matched so every VIP_SAML_* literal in src/ is a
 * real key in config_key_map(), which IntegrationContractTest asserts. A bare
 * quoted prefix would read to that check as a config key nothing can deliver,
 * and it is a check worth keeping strict.
 *
 * @return string[]
 */
function own_keys() {
	return array(
		'VIP_SAML_DASHBOARD_SYNC',
		'VIP_SAML_DASHBOARD_API_URL',
		'VIP_SAML_DASHBOARD_TOKEN',
		'VIP_SAML_DASHBOARD_ORG_ID',
		'VIP_SAML_DASHBOARD_APP_ID',
		'VIP_SAML_DASHBOARD_IDP_ID',
		'VIP_SAML_DASHBOARD_ROLE_MAP',
		'VIP_SAML_DASHBOARD_ROLE_SOURCE',
	);
}

/**
 * Hook the module. Called from the plugin bootstrap; safe to call always.
 *
 * Both read filters are always registered. The IdP half keeps applying
 * after syncing is switched off: config already in effect must not
 * disappear because someone unset a token (a forced site would lose its
 * certificate). The role half does not: mapped_roles() applies the index
 * only while is_enabled(), because a role index nothing refreshes keeps
 * granting whatever a removed org or app admin held at the last sync.
 */
function bootstrap() {
	add_filter( 'vip_simple_saml_config_source', __NAMESPACE__ . '\\config_source', 10, 2 );
	add_filter( 'vip_simple_saml_mapped_roles', __NAMESPACE__ . '\\mapped_roles', 10, 4 );

	add_action( CRON_HOOK, __NAMESPACE__ . '\\cron_refresh' );
	add_action( 'init', __NAMESPACE__ . '\\schedule' );
}

/**
 * Whether this site is configured to talk to the Dashboard at all. Requires
 * an explicit opt-in plus the two things a request cannot be made without.
 *
 * @return bool
 */
function is_enabled() {
	if ( ! env_bool( 'VIP_SAML_DASHBOARD_SYNC' ) ) {
		return false;
	}

	return (bool) organization_id() && (bool) env( 'VIP_SAML_DASHBOARD_TOKEN' );
}

/**
 * The organization whose IdP and roles this site follows.
 *
 * @return int 0 when unset or malformed.
 */
function organization_id() {
	return absint( env( 'VIP_SAML_DASHBOARD_ORG_ID', 0 ) );
}

/**
 * The application (VIP app) whose per-app roles apply to this site. Optional:
 * without it only organization-level roles are read.
 *
 * @return int 0 when unset.
 */
function application_id() {
	return absint( env( 'VIP_SAML_DASHBOARD_APP_ID', 0 ) );
}

/**
 * Whether upstream/network options are network-wide, mirroring
 * WPVIP\SSO\setting()'s rule so the snapshot lands in the same scope
 * as the settings it feeds.
 *
 * @return bool
 */
function is_network_mode() {
	return (bool) apply_filters( 'wpsimplesaml_network_activated', false );
}

/**
 * Filter callback for `vip_simple_saml_config_source` (see env()).
 *
 * Reads the stored snapshot only. No network I/O on this path, ever - it runs
 * inside every config build, including the one during an SSO login.
 *
 * @param mixed  $value Value from an earlier source (null when none).
 * @param string $name  Config constant name being resolved.
 * @return mixed|null
 */
function config_source( $value, $name ) {
	if ( null !== $value ) {
		return $value;
	}

	// Reentrancy guard: is_enabled() and friends resolve their own settings
	// through env(), which applies this same filter. The module never sources
	// its own configuration.
	if ( in_array( $name, own_keys(), true ) ) {
		return null;
	}

	if ( \WPVIP\SSO\kill_switch_on() ) {
		return null;
	}

	$keys = sourced_keys();

	if ( ! isset( $keys[ $name ] ) ) {
		return null;
	}

	$snapshot = snapshot();
	$key      = $keys[ $name ];

	if ( ! isset( $snapshot['idp'][ $key ] ) ) {
		return null;
	}

	$sourced = $snapshot['idp'][ $key ];

	// An organization that does not enforce SSO for the Dashboard has stated
	// no policy about wp-admin; it has not stated "do not force". Sourcing
	// false here would override an administrator who deliberately switched
	// forced SSO on from the settings screen, since this tier outranks it.
	// Only the affirmative case is a config value.
	if ( 'force' === $key && ! $sourced ) {
		return null;
	}

	return ( '' === $sourced || null === $sourced ) ? null : $sourced;
}

/**
 * Whether the stored snapshot is what supplies a setting's value: nothing in
 * code or the environment does, and the value the site resolves is the
 * snapshot's. Reads the stored snapshot only, like config_source().
 *
 * @param string $name Config constant name, e.g. VIP_SAML_IDP_CERT.
 * @return bool
 */
function supplies( $name ) {
	if ( null !== env_source( $name ) ) {
		return false;
	}

	$sourced = config_source( null, $name );

	return null !== $sourced && env( $name ) === $sourced;
}

/**
 * Whether the stored snapshot supplies the site's identity provider: the
 * entity ID, sign-in URL, and certificate are all set, and the snapshot is
 * what supplies at least one of them. Pasted IdP metadata is then ignored.
 *
 * @return bool
 */
function supplies_idp() {
	$from_snapshot = false;

	foreach ( array( 'VIP_SAML_IDP_ENTITY_ID', 'VIP_SAML_IDP_SSO_URL', 'VIP_SAML_IDP_CERT' ) as $name ) {
		$value = env( $name );

		if ( null === $value || '' === $value ) {
			return false;
		}

		$from_snapshot = $from_snapshot || supplies( $name );
	}

	return $from_snapshot;
}

/**
 * Email address from SAML attributes, which upstream may hand over either as
 * a list (the SAML shape) or as a bare string. Indexing a string with [0]
 * yields its first character, which would silently look up the wrong user.
 *
 * @param array $attributes SAML attributes.
 * @return string
 */
function attribute_email( array $attributes ) {
	$raw = $attributes['email'] ?? '';

	if ( is_array( $raw ) ) {
		$raw = reset( $raw );
	}

	return is_string( $raw ) ? $raw : '';
}

/**
 * Filter callback for `vip_simple_saml_mapped_roles`.
 *
 * Contributes the user's VIP organization and application roles, translated
 * to WP roles. Snapshot-only, like config_source().
 *
 * Two modes, VIP_SAML_DASHBOARD_ROLE_SOURCE:
 *   - "fallback" (default): used only when the IdP group map produced nothing,
 *     so a customer's existing group mapping keeps precedence.
 *   - "authoritative": VIP roles replace the group-mapped result. For orgs
 *     that treat the Dashboard as the single source of who can do what.
 *
 * Applied only while the sync is on (is_enabled()). With it off, the stored
 * index is stale by definition, so it contributes nothing, and a sign-in it
 * would have changed writes one `dashboard_roles_ignored` audit line (user
 * ID only). The IdP half of the snapshot is not gated this way; see
 * bootstrap().
 *
 * A user with no VIP role assignment contributes nothing and falls through to
 * the default role. That is deliberate: absence of a record is not evidence
 * that someone should be demoted, and this filter must never be the thing
 * that strips an account's roles because a sync was stale.
 *
 * @param array    $roles      Roles resolved from the IdP group map: a flat list, or
 *                             the network/sites shape when a matched group uses it.
 * @param array    $attributes SAML attributes for this login.
 * @param int      $user_id    User ID (0 for not-yet-created users).
 * @param \WP_User $user       User object, when there is one.
 * @return array
 */
function mapped_roles( $roles, array $attributes, $user_id = 0, $user = null ) {
	$roles = (array) $roles;

	if ( \WPVIP\SSO\kill_switch_on() ) {
		return $roles;
	}

	$authoritative = 'authoritative' === strtolower( (string) env( 'VIP_SAML_DASHBOARD_ROLE_SOURCE', 'fallback' ) );

	if ( ! empty( $roles ) && ! $authoritative ) {
		return $roles;
	}

	$email = ( $user instanceof \WP_User && $user->user_email )
		? $user->user_email
		: attribute_email( $attributes );

	$vip_roles = wp_roles_for_email( $email );

	if ( empty( $vip_roles ) ) {
		return $roles;
	}

	if ( ! is_enabled() ) {
		\WPVIP\SSO\Security\log_event(
			'dashboard_roles_ignored',
			array(
				'reason'  => 'sync_off',
				'user_id' => (int) ( $user_id ?: ( $user instanceof \WP_User ? $user->ID : 0 ) ),
			) 
		);

		return $roles;
	}

	return $vip_roles;
}

/**
 * WP roles for one email address, from the snapshot's role index.
 *
 * @param string $email Email address as WordPress knows it.
 * @return string[] WP role slugs, most privileged first is not guaranteed;
 *                  apply_mapped_roles() sets the first and adds the rest.
 */
function wp_roles_for_email( $email ) {
	$email = strtolower( trim( (string) $email ) );

	if ( '' === $email ) {
		return array();
	}

	$assigned = roles_index()[ $email ] ?? array();

	if ( empty( $assigned ) || ! is_array( $assigned ) ) {
		return array();
	}

	$map   = role_map();
	$roles = array();

	foreach ( $assigned as $vip_role ) {
		if ( isset( $map[ $vip_role ] ) && is_string( $map[ $vip_role ] ) && '' !== $map[ $vip_role ] ) {
			$roles[] = $map[ $vip_role ];
		}
	}

	return array_values( array_unique( $roles ) );
}

/**
 * VIP role => WP role. Env JSON overrides the defaults wholesale per key.
 *
 * Keys are namespaced because the two enums collide: OrgRoleId is
 * {admin, member, viewer} and ApplicationRoleId is {admin, write, read},
 * and "admin" means different things in each.
 *
 * @return array
 */
function role_map() {
	return array_merge( default_role_map(), env_json( 'VIP_SAML_DASHBOARD_ROLE_MAP' ) );
}

/**
 * Conservative defaults. Organization admin is the only mapping that grants
 * administrator, and it does so on the strength of an explicit org-admin
 * assignment in the Dashboard.
 *
 * @return array
 */
function default_role_map() {
	return array(
		'org:admin'  => 'administrator',
		'org:member' => 'editor',
		'org:viewer' => 'subscriber',
		'app:admin'  => 'administrator',
		'app:write'  => 'editor',
		'app:read'   => 'subscriber',
	);
}

/**
 * The stored snapshot, or an empty array.
 *
 * @return array
 */
function snapshot() {
	$raw = read_option( SNAPSHOT_OPTION );

	return is_array( $raw ) ? $raw : array();
}

/**
 * The per-member role index (lowercased email => VIP role IDs), or an empty
 * array. Read at sign-in only. A snapshot written before the index moved to
 * its own option still carries it under 'roles' until the next sync.
 *
 * @return array
 */
function roles_index() {
	$index = read_option( ROLES_OPTION );

	if ( is_array( $index ) ) {
		return $index;
	}

	$legacy = snapshot()['roles'] ?? array();

	return is_array( $legacy ) ? $legacy : array();
}

/**
 * How many members a role index holds that is stored while the sync is off.
 * mapped_roles() no longer applies it, but it is still personal data no
 * longer refreshed, and preflight asks for it to be deleted.
 *
 * @return int 0 while the sync is on, or when no index is stored.
 */
function stale_roles_count() {
	return is_enabled() ? 0 : count( roles_index() );
}

/**
 * Persist a snapshot. A 'roles' index in the payload is split off into its
 * own option and replaced by 'roles_count' (see the file header).
 *
 * @param array $snapshot Snapshot payload.
 */
function store_snapshot( array $snapshot ) {
	if ( array_key_exists( 'roles', $snapshot ) ) {
		$roles                   = is_array( $snapshot['roles'] ) ? $snapshot['roles'] : array();
		$snapshot['roles_count'] = count( $roles );
		unset( $snapshot['roles'] );
		write_option( ROLES_OPTION, $roles );
	}

	write_option( SNAPSHOT_OPTION, $snapshot );
}

/**
 * get_option(), or get_site_option() in network mode.
 *
 * @param string $name Option name.
 * @return mixed|null Null when absent.
 */
function read_option( $name ) {
	return is_network_mode() ? get_site_option( $name, null ) : get_option( $name, null );
}

/**
 * update_option() with autoload off, or update_site_option() in network mode.
 *
 * @param string $name  Option name.
 * @param mixed  $value Value.
 */
function write_option( $name, $value ) {
	if ( is_network_mode() ) {
		update_site_option( $name, $value );
		return;
	}

	update_option( $name, $value, false );
}

/**
 * Ensure the hourly refresh is scheduled while syncing is on, and cleared
 * when it is off, so switching the feature off stops the traffic.
 */
function schedule() {
	$next = wp_next_scheduled( CRON_HOOK );

	if ( is_enabled() ) {
		if ( ! $next ) {
			wp_schedule_event( time() + HOUR_IN_SECONDS, 'hourly', CRON_HOOK );
		}

		return;
	}

	if ( $next ) {
		wp_unschedule_event( $next, CRON_HOOK );
	}
}

/**
 * Cron callback. Errors are logged, never thrown: a failed sync must leave
 * the previous snapshot in place.
 */
function cron_refresh() {
	$result = refresh();

	if ( is_wp_error( $result ) ) {
		error_log(
			sprintf(
				'vip-sso audit {"event":"dashboard_sync_failed","code":"%s"}',
				$result->get_error_code()
			) 
		);
	}
}

/**
 * Fetch the organization's IdP and role assignments and store them.
 *
 * The only function in this file that performs network I/O. On any failure
 * the existing snapshot is left untouched and a WP_Error is returned.
 *
 * @return array|\WP_Error The stored snapshot on success.
 */
function refresh() {
	if ( \WPVIP\SSO\kill_switch_on() ) {
		return new \WP_Error( 'kill_switch', 'Kill switch is on; refusing to sync.' );
	}

	if ( ! is_enabled() ) {
		return new \WP_Error( 'not_configured', 'VIP Dashboard sync is not configured on this site.' );
	}

	$idp = fetch_identity_provider();

	if ( is_wp_error( $idp ) ) {
		return $idp;
	}

	$roles = fetch_roles();

	if ( is_wp_error( $roles ) ) {
		return $roles;
	}

	$snapshot = array(
		'idp'             => $idp,
		'roles'           => $roles['index'],
		'roles_truncated' => $roles['truncated'],
		'organization_id' => organization_id(),
		'application_id'  => application_id(),
		'fetched_at'      => time(),
	);

	store_snapshot( $snapshot );

	error_log(
		sprintf(
			'vip-sso audit {"event":"dashboard_sync","org_id":%d,"idp":%s,"users":%d,"truncated":%s}',
			organization_id(),
			wp_json_encode( $idp['idp_name'] ?? '' ),
			count( $roles['index'] ),
			$roles['truncated'] ? 'true' : 'false'
		) 
	);

	return $snapshot;
}

/**
 * Read the organization's SAML identity provider and SSO enforcement flag.
 *
 * When an organization has several providers, VIP_SAML_DASHBOARD_IDP_ID picks
 * one; otherwise the single active provider is used. Two active providers and
 * no explicit choice is an error, not a coin toss - guessing which IdP a site
 * trusts is exactly the decision a human has to make.
 *
 * @return array|\WP_Error
 */
function fetch_identity_provider() {
	$query = 'query VipSamlDashboardConfig($orgId: Int!) {
		organization(id: $orgId) {
			id
			name
			enforceSSOAccess
			identityProviders {
				nodes {
					id
					displayName
					slug
					provider
					entryPoint
					issuer
					certificate
					secondaryCertificate
					active
				}
			}
		}
	}';

	$data = graphql( $query, array( 'orgId' => organization_id() ) );

	if ( is_wp_error( $data ) ) {
		return $data;
	}

	$org = $data['organization'] ?? null;

	if ( ! is_array( $org ) ) {
		return new \WP_Error( 'org_not_found', 'Organization not found, or the token cannot read it.' );
	}

	$providers = array_filter(
		(array) ( $org['identityProviders']['nodes'] ?? array() ),
		function ( $node ) {
			return is_array( $node ) && ! empty( $node['active'] );
		}
	);

	$wanted = env( 'VIP_SAML_DASHBOARD_IDP_ID' );

	if ( $wanted ) {
		$providers = array_filter(
			$providers,
			function ( $node ) use ( $wanted ) {
				return (string) ( $node['id'] ?? '' ) === (string) $wanted
				|| ( $node['slug'] ?? null ) === $wanted;
			} 
		);
	}

	$providers = array_values( $providers );

	if ( empty( $providers ) ) {
		return new \WP_Error( 'no_identity_provider', 'The organization has no active identity provider matching this configuration.' );
	}

	if ( count( $providers ) > 1 ) {
		return new \WP_Error(
			'ambiguous_identity_provider',
			'The organization has more than one active identity provider; set VIP_SAML_DASHBOARD_IDP_ID to choose.'
		);
	}

	$idp = $providers[0];

	// The Dashboard stores bare base64 certificate bodies as often as PEM
	// blocks; php-saml accepts either, but normalize_pem() undoes the escaped
	// newlines an env-delivered value would carry, and costs nothing here.
	return array(
		'idp_id'        => $idp['id'] ?? null,
		'idp_name'      => $idp['displayName'] ?? ( $idp['slug'] ?? '' ),
		'provider'      => $idp['provider'] ?? '',
		'idp_entity_id' => (string) ( $idp['issuer'] ?? '' ),
		'idp_sso_url'   => (string) ( $idp['entryPoint'] ?? '' ),
		'idp_cert'      => normalize_pem( $idp['certificate'] ?? '' ),
		'idp_cert_new'  => normalize_pem( $idp['secondaryCertificate'] ?? '' ),
		// Organization-wide SSO enforcement in the Dashboard is a statement
		// about the org's access policy; mirroring it onto wp-admin is the
		// whole point of following the org's config. VIP_SAML_FORCE still
		// overrides, since env sits above this source.
		'force'         => ! empty( $org['enforceSSOAccess'] ),
		'org_name'      => (string) ( $org['name'] ?? '' ),
	);
}

/**
 * Read every organization member's role assignments, indexed by lowercase
 * email.
 *
 * Paged deliberately rather than fetched per-user at login: a per-login
 * lookup would put the Public API in the authentication path, which rule 1
 * forbids. Large orgs are truncated at USER_PAGE_LIMIT pages and the snapshot
 * records that, so a partial index is visible in `wp vip-sso status` instead
 * of silently under-provisioning people.
 *
 * @return array|\WP_Error [ 'index' => [ email => [ 'org:admin', ... ] ], 'truncated' => bool ]
 */
function fetch_roles() {
	$query = 'query VipSamlDashboardRoles($orgId: Int!, $appId: Int, $first: Int!, $after: String) {
		organization(id: $orgId) {
			users(first: $first, after: $after) {
				total
				nextCursor
				nodes {
					emailAddress
					organizationRoles(organizationId: $orgId) {
						nodes { roleId }
					}
					applicationRoles(organizationId: $orgId, appId: $appId) {
						nodes { appId roleId }
					}
				}
			}
		}
	}';

	$app_id    = application_id();
	$index     = array();
	$cursor    = null;
	$pages     = 0;
	$truncated = false;

	do {
		$variables = array(
			'orgId' => organization_id(),
			'first' => USER_PAGE_SIZE,
			'after' => $cursor,
		);

		// Omitted rather than sent as 0: appId: 0 would filter to an app that
		// does not exist and quietly return no application roles at all.
		if ( $app_id ) {
			$variables['appId'] = $app_id;
		}

		$data = graphql( $query, $variables );

		if ( is_wp_error( $data ) ) {
			return $data;
		}

		$users = $data['organization']['users'] ?? null;

		if ( ! is_array( $users ) ) {
			return new \WP_Error( 'users_unreadable', 'Organization membership could not be read with this token.' );
		}

		foreach ( (array) ( $users['nodes'] ?? array() ) as $user ) {
			$email = strtolower( trim( (string) ( $user['emailAddress'] ?? '' ) ) );

			if ( '' === $email ) {
				continue;
			}

			$assigned = array();

			foreach ( (array) ( $user['organizationRoles']['nodes'] ?? array() ) as $role ) {
				if ( ! empty( $role['roleId'] ) ) {
					$assigned[] = 'org:' . $role['roleId'];
				}
			}

			foreach ( (array) ( $user['applicationRoles']['nodes'] ?? array() ) as $role ) {
				// The query only scopes by appId when one is configured; with
				// no VIP_SAML_DASHBOARD_APP_ID set, the API returns every app
				// the user can reach in the org, and those roles say nothing
				// about this site. Excluding them entirely here - not just
				// filtering to a site we don't know - is what makes "without
				// it only organization-level roles are read" (application_id()'s
				// own docblock) actually true instead of aspirational: the
				// short-circuited `$app_id &&` this replaced skipped the check
				// completely in exactly the unscoped case, letting an
				// unrelated app's admin/write role grant WP administrator.
				if ( ! $app_id || (int) ( $role['appId'] ?? 0 ) !== $app_id ) {
					continue;
				}

				if ( ! empty( $role['roleId'] ) ) {
					$assigned[] = 'app:' . $role['roleId'];
				}
			}

			if ( $assigned ) {
				$index[ $email ] = array_values( array_unique( $assigned ) );
			}
		}

		$cursor = $users['nextCursor'] ?? null;
		++$pages;

		if ( $cursor && $pages >= USER_PAGE_LIMIT ) {
			$truncated = true;
			break;
		}
	} while ( $cursor );

	return array(
		'index'     => $index,
		'truncated' => $truncated,
	);
}

/**
 * POST a GraphQL query to the VIP Public API.
 *
 * Queries only. The token is sent as a bearer credential and never logged,
 * stored, or returned - not in the snapshot, not in status(), not in an
 * error message.
 *
 * @param string $query     GraphQL document. Must be a query, never a mutation.
 * @param array  $variables Operation variables.
 * @return array|\WP_Error Decoded `data` on success.
 */
function graphql( $query, array $variables = array() ) {
	// Rule 2, enforced at the only place a request can be made. An allow-list
	// (must begin with `query`), not a search for the word "mutation": a
	// blocklist passes anything it did not think of, and this is the one
	// choke point where being wrong writes to a customer's identity records.
	if ( 0 !== stripos( ltrim( $query ), 'query' ) ) {
		return new \WP_Error( 'read_only', 'This module issues named queries only.' );
	}

	$token = (string) env( 'VIP_SAML_DASHBOARD_TOKEN', '' );

	if ( '' === $token ) {
		return new \WP_Error( 'no_token', 'No VIP Dashboard API token is configured.' );
	}

	$response = wp_safe_remote_post(
		(string) env( 'VIP_SAML_DASHBOARD_API_URL', DEFAULT_API_URL ),
		array(
			'timeout'     => REQUEST_TIMEOUT,
			// Zero, not WordPress's default of five. This request carries the
			// organization's VIP Public API token as a bearer credential, and
			// WordPress re-sends request headers to a redirect target even when it
			// is a different origin. The API URL is one fixed endpoint, so a
			// redirect is a misconfiguration or an interception, never something
			// to follow with a token attached. A leaked token is not bound by the
			// query-only allow-list above; that constrains what this plugin sends,
			// not what the token can do.
			'redirection' => 0,
			'headers'     => array(
				'Authorization' => 'Bearer ' . $token,
				'Content-Type'  => 'application/json',
				'User-Agent'    => 'vip-sso/' . \WPVIP\SSO\VERSION,
			),
			'body'        => wp_json_encode(
				array(
					'query'     => $query,
					'variables' => (object) $variables,
				) 
			),
		) 
	);

	if ( is_wp_error( $response ) ) {
		return new \WP_Error( 'request_failed', 'VIP Public API request failed.' );
	}

	$code = (int) wp_remote_retrieve_response_code( $response );

	if ( $code >= 300 && $code < 400 ) {
		// Named apart from other non-200s, which read like an outage. This is
		// either a wrong VIP_SAML_DASHBOARD_API_URL or something redirecting a
		// credentialed request, and an operator needs to know which.
		return new \WP_Error(
			'api_redirected',
			sprintf( 'VIP Public API answered with a redirect (HTTP %d). It was not followed, because the request carries the Dashboard token. Check VIP_SAML_DASHBOARD_API_URL.', $code )
		);
	}

	if ( 200 !== $code ) {
		return new \WP_Error( 'http_' . $code, sprintf( 'VIP Public API returned HTTP %d.', $code ) );
	}

	$body = json_decode( (string) wp_remote_retrieve_body( $response ), true );

	if ( ! is_array( $body ) ) {
		return new \WP_Error( 'bad_response', 'VIP Public API returned an unreadable response.' );
	}

	if ( ! empty( $body['errors'] ) ) {
		$first = $body['errors'][0]['message'] ?? 'unknown error';

		return new \WP_Error( 'graphql_error', sprintf( 'VIP Public API error: %s', $first ) );
	}

	if ( ! isset( $body['data'] ) || ! is_array( $body['data'] ) ) {
		return new \WP_Error( 'no_data', 'VIP Public API returned no data.' );
	}

	return $body['data'];
}

/**
 * Secret-free summary for `wp vip-sso status` and the status ability.
 *
 * @return array
 */
function status() {
	$snapshot = snapshot();
	$fetched  = (int) ( $snapshot['fetched_at'] ?? 0 );

	return array(
		'enabled'         => is_enabled(),
		'organization_id' => (int) ( $snapshot['organization_id'] ?? organization_id() ),
		'application_id'  => (int) ( $snapshot['application_id'] ?? application_id() ),
		'idp_name'        => (string) ( $snapshot['idp']['idp_name'] ?? '' ),
		'idp_entity_id'   => (string) ( $snapshot['idp']['idp_entity_id'] ?? '' ),
		'enforce_sso'     => ! empty( $snapshot['idp']['force'] ),
		'users_indexed'   => (int) ( $snapshot['roles_count'] ?? count( (array) ( $snapshot['roles'] ?? array() ) ) ),
		'roles_truncated' => ! empty( $snapshot['roles_truncated'] ),
		'last_sync'       => $fetched ? gmdate( 'c', $fetched ) : '',
		'age_seconds'     => $fetched ? time() - $fetched : null,
		'next_sync'       => wp_next_scheduled( CRON_HOOK ) ? gmdate( 'c', wp_next_scheduled( CRON_HOOK ) ) : '',
	);
}
