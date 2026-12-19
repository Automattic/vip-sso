<?php
/**
 * Rollout readiness checks: the logic behind `wp vip-sso preflight`.
 *
 * `wp vip-sso status` reports what is configured. This grades whether it is
 * right, check by check, before a site moves to SSO: certificates that parse
 * and are not about to expire, endpoints the IdP can reach, a role map that
 * names real roles and does not hand out administrator by accident, VIP
 * Support access under forced SSO, the platform 2FA exemption, and the
 * silent failure modes the config pipeline tolerates by design (half an SP
 * keypair, a VIP_SSO_CONFIG that is not an array).
 *
 * Read-only by construction: everything here reads options, constants, the
 * environment, and the built config. No option, transient, user meta, or
 * cron event is written, and no HTTP request is made (no IdP metadata fetch,
 * no VIP API call). Cost does not grow with users or sites: roles are judged
 * by name, the NameID index by its status option, and nothing switches
 * blogs. tests/PreflightTest.php holds all of that to account.
 *
 * WP-CLI free on purpose: run() returns the JSON-shaped array and the CLI
 * only formats it and sets the exit code, so an ability can reuse it later.
 */

namespace WPVIP\SSO\Preflight;

use function WPVIP\SSO\kill_switch_on;
use function WPVIP\SSO\Users\role_attribute_chosen;
use function WPVIP\SSO\Users\role_attribute_name;
use function WPVIP\SSO\Users\role_map_value_kind;
use function WPVIP\SSO\Users\site_takes_mapped_roles;
use function WPVIP\SSO\kill_switch_sources;
use function WPVIP\SSO\Config\ignored_site_settings;
use function WPVIP\SSO\Config\is_local_path;
use function WPVIP\SSO\Config\slo_url_is_own;
use function WPVIP\SSO\Config\idp_slo_url_configured;
use function WPVIP\SSO\Config\metadata_slo_dropped;
use function WPVIP\SSO\Config\parse_force;
use function WPVIP\SSO\Config\parse_requested_authn_context;
use function WPVIP\SSO\Config\parse_want_assertions_signed;
use function WPVIP\SSO\Config\refused_security;
use function WPVIP\SSO\Config\late_config_supplied;
use function WPVIP\SSO\Config\metadata_ambiguous;
use function WPVIP\SSO\Config\metadata_set_aside;
use function WPVIP\SSO\Config\signing_overridden_by;
use function WPVIP\SSO\Config\soap_logout_advertisement;
use function WPVIP\SSO\Config\sp_home_url;
use function WPVIP\SSO\Config\stored_sp_base;
use function WPVIP\SSO\Census\count_live;
use function WPVIP\SSO\Census\is_stale;
use function WPVIP\SSO\Census\needs_recount;
use function WPVIP\SSO\Census\snapshot;
use function WPVIP\SSO\Identity\binding_mode;
use function WPVIP\SSO\Identity\bound_idp_registry;
use function WPVIP\SSO\Identity\is_transient_format;
use function WPVIP\SSO\Identity\operator_named_certs;
use function WPVIP\SSO\Identity\loaded_entity_ids;
use function WPVIP\SSO\Identity\per_site_mode;
use function WPVIP\SSO\Identity\unloaded_bound_idps;
use function WPVIP\SSO\Idps\all as idps_all;
use function WPVIP\SSO\Idps\primary as idps_primary;
use function WPVIP\SSO\Idps\primary_filter_entity_ids as idps_primary_filter_entity_ids;
use function WPVIP\SSO\Idps\rejected as idps_rejected;
use function WPVIP\SSO\Idps\source as idps_source;
use function WPVIP\SSO\Idps\stored as idps_stored;
use function WPVIP\SSO\Idps\with_idp;
use function WPVIP\SSO\Jetpack\refusal_active;
use function WPVIP\SSO\Security\allows_missing_audience;
use function WPVIP\SSO\Security\allows_sha1;
use function WPVIP\SSO\Security\allows_unauthenticated_cbc;
use function WPVIP\SSO\Security\configured_signing_certs;
use function WPVIP\SSO\Security\jetpack_sso_refused;
use function WPVIP\SSO\Security\rejects_unsolicited;
use function WPVIP\SSO\Security\sign_in_start_client_budget;
use function WPVIP\SSO\Security\sso_debug_enabled;
use function WPVIP\SSO\SpKey\inspect as sp_key_inspect;
use function WPVIP\SSO\Store\meta_values_outside;
use function WPVIP\SSO\Store\network_options_to_prime as store_network_options_to_prime;
use function WPVIP\SSO\Store\status as replay_store_status;
use function WPVIP\SSO\Support\is_enabled as vip_support_enabled;
use function WPVIP\SSO\Users\effective_role_map;
use function WPVIP\SSO\Users\default_role_start;
use function WPVIP\SSO\Users\default_role_unknown;
use function WPVIP\SSO\Users\fallback_role;
use function WPVIP\SSO\config_key_map;
use function WPVIP\SSO\config_value;
use function WPVIP\SSO\dashboard_env_var;
use function WPVIP\SSO\env;
use function WPVIP\SSO\env_bool;
use function WPVIP\SSO\env_flag;
use function WPVIP\SSO\parse_flag;
use function WPVIP\SSO\env_source;
use function WPVIP\SSO\ignored_boolean_settings;
use function WPVIP\SSO\env_var_name;
use function WPVIP\SSO\normalize_pem;
use function WPVIP\SSO\setting;
use function WPVIP\SSO\source_refused;

use const WPVIP\SSO\Config\METADATA_XML_FILTER_NAME;
use const WPVIP\SSO\Config\SIGNATURE_MODE_ASSERTION;
use const WPVIP\SSO\Config\SIGNATURE_MODE_COVERING;
use const WPVIP\SSO\Census\CENSUS_CLI_SECONDS;
use const WPVIP\SSO\SpKey\USE_SIGNING as SP_KEY_USE_SIGNING;
use const WPVIP\SSO\Identity\LIST_CAP;
use const WPVIP\SSO\Identity\MAX_EXAMINED;
use const WPVIP\SSO\Identity\MODE_FIRST_LOGIN;
use const WPVIP\SSO\Identity\MODE_OFF;
use const WPVIP\SSO\Idps\OPTION as IDPS_OPTION;
use const WPVIP\SSO\Idps\PRIMARY as PRIMARY_IDP;
use const WPVIP\SSO\Security\NAME_ID_IDP_META_KEY;
use const WPVIP\SSO\NEVER_APPLIED_SOURCE_SETTINGS;
use const WPVIP\SSO\ONE_WAY_SOURCE_SETTINGS;
use const WPVIP\SSO\TwoFactor\REQUIRED_API_METHODS;
use const WPVIP\SSO\VERSION;
use const WPVIP\SSO\OPTION_NAME;
use const WPVIP\SSO\Users\ATTRIBUTES_MATCHED_OPTION;
use const WPVIP\SSO\Users\ROLE_MAP_EMPTY;
use const WPVIP\SSO\Users\ROLE_MAP_FLAT;
use const WPVIP\SSO\Users\ROLE_MAP_MULTISITE;

/** Days before a certificate's expiry at which it starts to warn. */
const DEFAULT_EXPIRY_WARN_DAYS = 30;

/** Check ids, in output order. */
const CHECK_IDS = array(
	'kill_switch',
	'config',
	'config_sources',
	'idp_certificate',
	'idp_endpoints',
	'sp_endpoints',
	'sp_keypair',
	'signature_policy',
	'crypto_posture',
	'role_map',
	'force_sso',
	'jetpack_sso',
	'jetpack_connection',
	'vip_support',
	'two_factor',
	'idps',
	'idp_credentials',
	'idp_roles',
	'dashboard_sync_removed',
	'identity_binding',
	'replay_store',
	'back_channel_logout',
);

/** Checks that need a built config; skipped when there is none. */
const CONFIG_CHECKS = array( 'idp_certificate', 'idp_endpoints', 'sp_endpoints', 'identity_binding', 'back_channel_logout' );

/**
 * Settings of the VIP Dashboard sync removed in 0.12.0: constant name to
 * VIP_SSO_CONFIG key. Only the dashboard_sync_removed check reads them; none
 * has any effect. Listed here, not in config_key_map(), so no delivery path
 * offers them again.
 */
const REMOVED_DASHBOARD_SETTINGS = array(
	'VIP_SAML_DASHBOARD_SYNC'        => 'dashboard_sync',
	'VIP_SAML_DASHBOARD_API_URL'     => 'dashboard_api_url',
	'VIP_SAML_DASHBOARD_TOKEN'       => 'dashboard_token',
	'VIP_SAML_DASHBOARD_ORG_ID'      => 'dashboard_org_id',
	'VIP_SAML_DASHBOARD_APP_ID'      => 'dashboard_app_id',
	'VIP_SAML_DASHBOARD_IDP_ID'      => 'dashboard_idp_id',
	'VIP_SAML_DASHBOARD_ROLE_MAP'    => 'dashboard_role_map',
	'VIP_SAML_DASHBOARD_ROLE_SOURCE' => 'dashboard_role_source',
);

/**
 * The failure message for a check that threw something other than an
 * internal error (see is_internal_error()).
 */
const GUARD_MESSAGE = 'This check could not run: it stopped with an error. The usual cause is a custom vip_simple_saml_settings, wpsimplesaml_config, or other SSO filter that sets a value of an unexpected type or throws; review that code. If there is none, report this to VIP Support.';

/**
 * The failure message for a check that hit a fault in this plugin's own code.
 */
const INTERNAL_ERROR_MESSAGE = 'This check could not run because of an internal error in VIP SSO, not because of the site\'s settings. Report this to VIP Support.';

/**
 * Run every check.
 *
 * @param array $args {
 *     Optional.
 *
 *     @type int $expiry_warn_days Warn when a certificate expires within this
 *                                 many days. Default 30.
 *     @type int $now              Unix time to judge certificate dates
 *                                 against. Default time(). Not a CLI option;
 *                                 lets tests place a real certificate's
 *                                 expiry in the past.
 *     @type string $census        `live` (default: the CLI counts, up to
 *                                 Census\CENSUS_CLI_SECONDS) or `snapshot`
 *                                 (the ability: read the stored census, count
 *                                 nothing, so an HTTP request never pages a
 *                                 network).
 * }
 * @return array {
 *     @type string $plugin_version Plugin version.
 *     @type string $site           Home URL of the site the run covered.
 *     @type bool   $network_mode   Whether SSO is configured network-wide.
 *     @type bool   $ready          True when no check failed.
 *     @type array  $summary        Count per status: pass, warn, fail, skip.
 *     @type array  $checks         One entry per CHECK_IDS id: id, status,
 *                                  message, and optionally detail.
 * }
 */
function run( array $args = array() ) {
	$warn_days = isset( $args['expiry_warn_days'] ) ? max( 0, (int) $args['expiry_warn_days'] ) : DEFAULT_EXPIRY_WARN_DAYS;
	$now       = isset( $args['now'] ) ? (int) $args['now'] : time();
	$checks    = array();

	if ( kill_switch_on() ) {
		// SSO is off whatever else is configured; grading the rest would
		// describe a state the site is not in.
		$checks[] = check(
			'kill_switch',
			'fail',
			'Kill switch is on: SSO is off and the WordPress login form is active.',
			array(
				'source' => implode( ', ', kill_switch_sources() ),
			)
		);

		foreach ( array_slice( CHECK_IDS, 1 ) as $id ) {
			$checks[] = check( $id, 'skip', 'Kill switch is on.' );
		}

		return report( $checks );
	}

	$checks[] = check( 'kill_switch', 'pass', 'Kill switch is off.' );

	prime_network_options();

	$built  = build_config();
	$config = $built['config'];

	// idp_metadata_supplied() applies wpsimplesaml_idp_metadata_xml, and
	// upstream's callback on it reads get_home_url( main ), a switch_to_blog()
	// on multisite. Two checks need the answer: ask once, and only if one does.
	$supplied = static function () {
		static $answer = null;

		if ( null === $answer ) {
			$answer = idp_metadata_supplied();
		}

		return $answer;
	};

	// wpsimplesaml_force is applied by three checks. On a network, upstream's
	// callback on it reads the SSO settings four times, each with a switch to
	// the main site, so resolve it once per run and share the answer. The
	// closure lives and dies with this run: nothing is cached across runs.
	$forced = static function () {
		static $answer = null;

		if ( null === $answer ) {
			$answer = (bool) apply_filters( 'wpsimplesaml_force', false );
		}

		return $answer;
	};

	$checks[] = guarded( 'config', fn() => with_idp_profile( with_attributes_matched( check_config( $built, $supplied ) ), $config ) );
	$checks[] = guarded( 'config_sources', fn() => check_config_sources( $config, $supplied ) );

	$no_config = array();

	if ( empty( $config ) ) {
		foreach ( CONFIG_CHECKS as $id ) {
			$no_config[ $id ] = check( $id, 'skip', 'No SSO configuration to check.' );
		}
	}

	$checks[] = $no_config['idp_certificate'] ?? guarded( 'idp_certificate', fn() => check_idp_certificate( $config, $now, $warn_days ) );
	$checks[] = $no_config['idp_endpoints'] ?? guarded( 'idp_endpoints', fn() => check_idp_endpoints( $config ) );
	$checks[] = $no_config['sp_endpoints'] ?? guarded( 'sp_endpoints', fn() => check_sp_endpoints( $config ) );
	$checks[] = guarded( 'sp_keypair', fn() => check_sp_keypair( $config, $now, $warn_days ) );
	$checks[] = guarded( 'signature_policy', fn() => check_signature_policy( $built['settings'], $config ) );
	$checks[] = guarded( 'crypto_posture', fn() => check_crypto_posture( $built['settings'] ) );
	$checks[] = guarded( 'role_map', fn() => check_role_map() );
	$checks[] = guarded( 'force_sso', fn() => check_force_sso( $forced ) );
	$checks[] = guarded( 'jetpack_sso', fn() => check_jetpack_sso() );
	$checks[] = guarded( 'jetpack_connection', fn() => check_jetpack_connection( $forced ) );
	$checks[] = guarded( 'vip_support', fn() => check_vip_support() );
	$checks[] = guarded( 'two_factor', fn() => check_two_factor() );
	$checks[] = guarded( 'idps', fn() => check_idps() );
	$checks[] = guarded( 'idp_credentials', fn() => check_idp_credentials( $now, $warn_days ) );
	$checks[] = guarded( 'idp_roles', fn() => check_idp_roles() );
	$checks[] = guarded( 'dashboard_sync_removed', fn() => check_dashboard_sync_removed( $forced ) );
	$census   = isset( $args['census'] ) && 'snapshot' === $args['census'] ? 'snapshot' : 'live';
	$checks[] = $no_config['identity_binding'] ?? guarded( 'identity_binding', fn() => check_identity_binding( $config, MAX_EXAMINED, $census ) );
	$checks[] = guarded( 'replay_store', fn() => check_replay_store() );
	$checks[] = $no_config['back_channel_logout'] ?? guarded( 'back_channel_logout', fn() => check_back_channel_logout() );

	return report( $checks );
}

/**
 * IdP classes that `idp_profile` can name (G5; plan 0.15.0
 * section 5), most specific first. Detection reads only the configured IdP
 * entity ID and sign-in URL (from the metadata, constants or screen): the
 * host, compared whole or by dot-boundary suffix, never a substring, so
 * `login.microsoftonline.com.example.net` is not Entra; or, for IdPs that
 * run on the customer's own host, the path (`/adfs/` or `/realms/` anywhere,
 * `/idp/shibboleth` at its start). `urn:<tenant>.auth0.com` (Auth0's entity ID form) is
 * read as a host. An IdP that matches nothing is `generic`.
 *
 * Per entry: `label`; `class`, the behavior class of plan section 5 (A to F,
 * '' for none); `hosts` (exact or `.suffix`); `paths` (path prefixes);
 * `segments` (path segments anywhere in the path); `auto` (what VIP SSO works out on its own); `needs` (what the
 * IdP or the operator must still do). Hints only: no check changes status
 * because of a profile, and no value from the site is echoed.
 */
const IDP_PROFILES = array(
	'entra'      => array(
		'label' => 'Microsoft Entra ID (Azure AD, Office 365)',
		'class' => 'B',
		'hosts' => array( 'sts.windows.net', 'login.microsoftonline.com', 'login.microsoftonline.us', 'login.partner.microsoftonline.cn' ),
		'auto'  => array(
			'A signed assertion is accepted; encryption is not needed.',
			'The request asks for an unspecified NameID format and carries no RequestedAuthnContext, so Entra sends the NameID its app is configured for and applies its own sign-in policy.',
			'Email, first name, last name and display name from Entra claim URIs.',
			'Groups or app roles from the groups or role claim, whichever the response carries.',
			'When the NameID is transient, VIP SSO binds the account on the Entra object ID.',
		),
		'needs' => array(
			'Prefer app roles (role claim) or "Groups assigned to the application". A user in more than 150 groups gets no groups claim, and with role management on that sign-in is refused with the `group_overage` reason: nothing changes for the user and no session starts. The role claim is not a group list: to map app roles for such a user, name it in `VIP_SAML_ROLE_ATTRIBUTE`.',
			'Register the app with the SP entity ID and ACS URL; no claim renaming is needed.',
		),
	),
	'azure_b2c'  => array(
		'label' => 'Azure AD B2C',
		'class' => 'D',
		'hosts' => array( '.b2clogin.com' ),
		'auto'  => array( 'Standard claim and attribute names, as for any IdP.' ),
		'needs' => array( 'B2C needs a custom policy that issues SAML assertions; set it up with the identity provider administrator before testing.' ),
	),
	'okta'       => array(
		'label' => 'Okta',
		'class' => 'C',
		'hosts' => array( '.okta.com', '.oktapreview.com', '.okta-emea.com', '.okta.mil' ),
		'auto'  => array(
			'A signed assertion is accepted.',
			'The NameID (the Okta username, unspecified or email-address format) stands in for a missing email attribute.',
			'Okta friendly names for first name, last name, email and groups.',
		),
		'needs' => array( 'Add a group attribute statement (name `groups`) to send groups; Okta sends none by default.' ),
	),
	'onelogin'   => array(
		'label' => 'OneLogin',
		'class' => 'C',
		'hosts' => array( '.onelogin.com' ),
		'auto'  => array( 'A signed assertion is accepted; an email NameID stands in for a missing email attribute.' ),
		'needs' => array( 'Confirm the connector signs with SHA-256. A SHA-1 default is refused (`weak_algorithm`); change it in OneLogin, or opt in with `VIP_SAML_ALLOW_SHA1` as a bridge.' ),
	),
	'auth0'      => array(
		'label' => 'Auth0',
		'class' => 'E',
		'hosts' => array( '.auth0.com' ),
		'auto'  => array( 'Email, name and group attribute names are recognized.' ),
		'needs' => array( 'Auth0 signs with rsa-sha1 and SHA-1 digests by default, which VIP SSO refuses (`weak_algorithm`). Set the SAML2 add-on to RSA-SHA256 and SHA-256 digests, or opt in with `VIP_SAML_ALLOW_SHA1` (audited on every use) while you change it.' ),
	),
	'google'     => array(
		'label' => 'Google Workspace',
		'class' => 'B',
		'hosts' => array( 'accounts.google.com' ),
		'auto'  => array( 'The primary email NameID (unspecified format) stands in for the email attribute.' ),
		'needs' => array( 'Google sends no group attribute, so role mapping has nothing to read: use a default role.' ),
	),
	'pingone'    => array(
		'label' => 'PingOne',
		'class' => 'C',
		'hosts' => array( '.pingone.com', '.pingone.eu', '.pingone.ca', '.pingone.asia', '.pingone.com.au' ),
		'auto'  => array( 'A signed assertion is accepted; an email NameID stands in for a missing email attribute.' ),
		'needs' => array( 'Map the group attribute in the PingOne application attribute mappings.' ),
	),
	'jumpcloud'  => array(
		'label' => 'JumpCloud',
		'class' => 'C',
		'hosts' => array( 'sso.jumpcloud.com' ),
		'auto'  => array( 'A signed assertion is accepted; an email NameID stands in for a missing email attribute.' ),
		'needs' => array( 'Add a custom attribute for groups if roles are mapped.' ),
	),
	'duo'        => array(
		'label' => 'Duo Single Sign-On',
		'class' => 'C',
		'hosts' => array( '.sso.duosecurity.com' ),
		'auto'  => array( 'A signed assertion is accepted; an email NameID stands in for a missing email attribute.' ),
		'needs' => array( 'Map the email, name and group attributes in the Duo application.' ),
	),
	'salesforce' => array(
		'label' => 'Salesforce',
		'class' => 'C',
		'hosts' => array( '.my.salesforce.com', '.force.com' ),
		'auto'  => array( 'A signed assertion is accepted.' ),
		'needs' => array( 'Release the email and name attributes from the connected app; role mapping needs a custom attribute.' ),
	),
	'cyberark'   => array(
		'label' => 'CyberArk Identity',
		'class' => 'C',
		'hosts' => array( '.id.cyberark.com', '.my.idaptive.app' ),
		'auto'  => array( 'A signed assertion is accepted.' ),
		'needs' => array( 'Add attribute mappings for email, name and groups in the SAML application.' ),
	),
	'delinea'    => array(
		'label' => 'Delinea (Centrify)',
		'class' => 'C',
		'hosts' => array( '.my.centrify.net', '.my.centrify.com' ),
		'auto'  => array( 'A signed assertion is accepted.' ),
		'needs' => array( 'Add attribute mappings for email, name and groups in the SAML application.' ),
	),
	'secureauth' => array(
		'label' => 'SecureAuth',
		'class' => 'C',
		'hosts' => array( '.secureauth.com' ),
		'auto'  => array( 'A signed assertion is accepted.' ),
		'needs' => array( 'Add attribute mappings for email, name and groups in the SAML application.' ),
	),
	'oracle'     => array(
		'label' => 'Oracle Identity Cloud',
		'class' => 'C',
		'hosts' => array( '.identity.oraclecloud.com', '.identity.pgs.oraclecloud.com' ),
		'auto'  => array( 'A signed assertion is accepted.' ),
		'needs' => array( 'Add attribute mappings for email, name and groups in the SAML application.' ),
	),
	'adfs'       => array(
		'label'    => 'Active Directory Federation Services (AD FS)',
		'class'    => 'D',
		'segments' => array( '/adfs/' ),
		'auto'     => array( 'Email, name and group claim URIs and `memberOf` are recognized.' ),
		'needs'    => array(
			'AD FS needs claim rules: send the email, name and group attributes as claims (a Send LDAP Attributes as Claims rule, then a Transform rule if the NameID is not an address).',
			'Sign with SHA-256. The SP metadata publishes an encryption certificate, so a relying party imported from it encrypts with AES-CBC, which VIP SSO accepts only when the Response is signed: set signing to MessageAndAssertion, or turn encryption off on the relying party.',
		),
	),
	'keycloak'   => array(
		'label'    => 'Keycloak',
		'class'    => 'F',
		'segments' => array( '/realms/' ),
		'auto'     => array(
			'Keycloak\'s default "Sign documents" (a signed Response) is accepted in the default `covering` signature mode, with no need to sign assertions; a NameID in the email address format stands in for the email attribute.',
			'Keycloak\'s default "Client signature required" works as is: requests are signed with the SP signing keypair VIP SSO creates and manages when VIP_SAML_SP_CERT and VIP_SAML_SP_KEY are not set, and the SP metadata publishes its certificate. Import the SP metadata into the client (or paste the signing certificate) so Keycloak can check the signatures.',
		),
		'needs'    => array( 'Add attribute mappers for email, name and groups. The default NameID is the username, in the unspecified format, which is never read as an email address even when it looks like one (a user may choose it). Turn on the client\'s "Sign assertions" only if VIP_SAML_WANT_ASSERTIONS_SIGNED selects the strict `assertion` mode (the `signature_policy` check shows the mode).' ),
	),
	'shibboleth' => array(
		'label' => 'Shibboleth IdP / InCommon',
		'class' => 'A',
		'paths' => array( '/idp/shibboleth', '/idp/profile/saml2/' ),
		'auto'  => array(
			'A signed Response or a signed assertion is accepted in the default `covering` signature mode (the `signature_policy` check shows the mode).',
			'Encrypted assertions are decrypted with the SP encryption keypair VIP SSO creates and manages when VIP_SAML_SP_CERT and VIP_SAML_SP_KEY are not set; the SP metadata publishes its certificate. AES-CBC is accepted because Shibboleth signs the Response.',
			'The request asks for an unspecified NameID format, so the IdP sends its default (transient) instead of refusing a format.',
			'eduPerson and LDAP OID attribute names for email, name and groups.',
			'A transient NameID is bound on pairwise-id, subject-id or eduPersonTargetedID when the IdP releases one.',
		),
		'needs' => array(
			'Ask the institution to release pairwise-id or subject-id, or the account cannot be bound to a stable subject.',
			'Register this site\'s SP metadata with the IdP (the institution\'s process); it carries the encryption certificate. Send it again after `wp vip-sso sp-key rotate`.',
		),
	),
);

/**
 * Host and path of an IdP identifier or URL, lowercase, or null when it is
 * neither. `urn:<name>` (Auth0's entity ID form) reads as a host.
 *
 * @param mixed $value Entity ID or URL.
 * @return array{0:string,1:string}|null
 */
function idp_host_and_path( $value ) {
	if ( ! is_string( $value ) || '' === $value || strlen( $value ) > 2048 ) {
		return null;
	}

	if ( 1 === preg_match( '/^urn:([a-z0-9][a-z0-9.-]*)$/i', trim( $value ), $m ) ) {
		return array( strtolower( rtrim( $m[1], '.' ) ), '' );
	}

	$parts = wp_parse_url( trim( $value ) );

	if ( ! is_array( $parts ) || empty( $parts['host'] ) ) {
		return null;
	}

	return array( strtolower( rtrim( $parts['host'], '.' ) ), strtolower( (string) ( $parts['path'] ?? '' ) ) );
}

/**
 * Which IdP profile an entity ID or sign-in URL names (see IDP_PROFILES).
 *
 * @param mixed $entity_id IdP entity ID.
 * @param mixed $sso_url   IdP sign-in URL.
 * @return array{0:string,1:string} Profile id (`generic` when none) and the
 *                                  source that matched (`entity_id`, `sso_url`, or '').
 */
function idp_profile_for( $entity_id, $sso_url ) {
	$sources = array(
		'entity_id' => idp_host_and_path( $entity_id ),
		'sso_url'   => idp_host_and_path( $sso_url ),
	);

	foreach ( IDP_PROFILES as $id => $profile ) {
		foreach ( $sources as $source => $found ) {
			if ( null === $found ) {
				continue;
			}

			list( $host, $path ) = $found;

			foreach ( $profile['hosts'] ?? array() as $name ) {
				if ( $host === $name || ( '.' === $name[0] && substr( $host, -strlen( $name ) ) === $name ) ) {
					return array( $id, $source );
				}
			}

			foreach ( $profile['paths'] ?? array() as $prefix ) {
				if ( 0 === strpos( $path . '/', $prefix ) ) {
					return array( $id, $source );
				}
			}

			foreach ( $profile['segments'] ?? array() as $segment ) {
				if ( false !== strpos( $path . '/', $segment ) ) {
					return array( $id, $source );
				}
			}
		}
	}

	return array( 'generic', '' );
}

/**
 * Add `idp_profile` to the config check's detail (G5): the
 * class of IdP the configured entity ID or sign-in URL names, what VIP SSO
 * works out on its own for that class (`auto_detected`) and what the IdP or
 * the operator still has to do (`needs`). Hints only: the status and message
 * of the check never change, nothing is read from the database, and the
 * entity ID and URL are not repeated (only which one matched). Keys: `idp`
 * (profile id), `label`, `class` (plan section 5, A to F, or ''), `matched_on`
 * (`entity_id`, `sso_url` or ''), `auto_detected`, `needs`, and `notes`,
 * conditions found in this site's own settings (the Entra NameID format, the
 * SHA-1 opt-in).
 *
 * @param array $result A check result.
 * @param array $config Built config.
 * @return array
 */
function with_idp_profile( array $result, array $config ) {
	if ( empty( $config['idp'] ) || ! is_array( $config['idp'] ) ) {
		return $result;
	}

	list( $id, $source ) = idp_profile_for( $config['idp']['entityId'] ?? '', $config['idp']['singleSignOnService']['url'] ?? '' );

	$profile = IDP_PROFILES[ $id ] ?? array(
		'label' => 'Generic SAML 2.0 identity provider',
		'class' => '',
		'auto'  => array( 'A signed Response or a signed assertion is accepted in the default `covering` signature mode; standard attribute names and an email NameID are recognized; the request asks for an unspecified NameID format and no authentication context.' ),
		'needs' => array( 'No known IdP was recognized from the entity ID or sign-in URL. Release email, first name, last name and groups attributes, sign with SHA-256, and check `attributes_matched` after a test sign-in.' ),
	);
	$notes   = array();
	$format  = config_text( $config['sp']['NameIDFormat'] ?? '' );

	if ( 'entra' === $id && is_string( $format ) && 1 === preg_match( '/nameid-format:emailaddress\z/i', $format ) ) {
		$notes[] = 'The requested NameID format is emailAddress. Entra then sends the user principal name, which is not always the mailbox address; leave the format at unspecified.';
	}

	if ( in_array( $id, array( 'auth0', 'onelogin' ), true ) && allows_sha1() ) {
		$notes[] = 'VIP_SAML_ALLOW_SHA1 is on, so SHA-1 signatures from this IdP are accepted and audited on every use.';
	}

	$result['detail']                = isset( $result['detail'] ) && is_array( $result['detail'] ) ? $result['detail'] : array();
	$result['detail']['idp_profile'] = array(
		'idp'           => $id,
		'label'         => $profile['label'],
		'class'         => $profile['class'],
		'matched_on'    => $source,
		'auto_detected' => $profile['auto'],
		'needs'         => $profile['needs'],
		'notes'         => $notes,
	);

	return $result;
}

/**
 * Add `attributes_matched` to a check's detail: which attribute names the last
 * recorded sign-in matched (Users\record_attributes_matched()).
 * Names only, never a value and never the response. Absent until a sign-in has
 * been recorded, so a report without one is unchanged.
 *
 * Keys: `email`, `first_name`, `last_name`, `display_name`, `groups` (the name
 * matched, '' when the response carried none), `email_source` (`attribute`,
 * `name_id`, `none`) and `at` (Unix time the matched names last changed).
 *
 * @param array $result A check result.
 * @return array
 */
function with_attributes_matched( array $result ) {
	$stored = get_option( ATTRIBUTES_MATCHED_OPTION, array() );

	if ( ! is_array( $stored ) || empty( $stored ) ) {
		return $result;
	}

	$matched = array();

	foreach ( array( 'email', 'first_name', 'last_name', 'display_name', 'groups' ) as $key ) {
		$matched[ $key ] = ( isset( $stored[ $key ] ) && is_string( $stored[ $key ] ) ) ? terminal_safe( $stored[ $key ] ) : '';
	}

	$source                  = $stored['email_source'] ?? '';
	$matched['email_source'] = in_array( $source, array( 'attribute', 'name_id', 'none' ), true ) ? $source : 'none';
	$matched['at']           = isset( $stored['at'] ) && is_int( $stored['at'] ) ? $stored['at'] : 0;

	$result['detail']                       = isset( $result['detail'] ) && is_array( $result['detail'] ) ? $result['detail'] : array();
	$result['detail']['attributes_matched'] = $matched;

	return $result;
}

/**
 * Network options a network-mode run reads, in the order they are first
 * needed: upstream's get_sso_settings() (six), this plugin's settings, the
 * installer self-test result that Store\status() reads
 * (verify 0.11.0 r2 V2-02). prime_network_options() adds the store's own
 * (Store\network_options_to_prime()): the managed SP keypair the sp_keypair
 * check reads, which only src/store.php may name.
 *
 * (verify 0.8.0 V-05): on a multisite main site each of these
 * was an uncached sitemeta read, one query apiece (8 queries). Priming them
 * together is one query. Reads still go through get_site_option() and its
 * filters; priming only fills the cache they read from.
 */
const NETWORK_OPTIONS_READ = array(
	'vip_simple_saml_settings',
	'sso_enabled',
	'sso_debug',
	'sso_sp_base',
	'sso_role_management',
	'sso_whitelisted_hosts',
	'sso_idp_metadata',
	// Store\SELF_TEST_OPTION, a literal for the same reason (src/store.php is
	// not in the composer "files" autoload). Store\status() reads it through
	// get_site_option(); unprimed it was a 28th query on a multisite main site
	// without a persistent object cache (verify 0.11.0 r2 V2-02).
	// tests/PreflightPrimesStoreSelfTestTest.php pins it equal to that constant.
	'vip_sso_store_self_test',
);

/**
 * Every network option a network-mode run reads: NETWORK_OPTIONS_READ, then
 * the store's (Store\network_options_to_prime(), when src/store.php is
 * loaded). The managed SP keypair option was a 29th query on a multisite main
 * site, against the 28 ceiling, while it was read outside the prime
 * (verify 0.15.0 r1 F-02).
 *
 * @return string[]
 */
function network_options_to_prime(): array {
	$store = function_exists( '\\WPVIP\\SSO\\Store\\network_options_to_prime' ) ? store_network_options_to_prime() : array();

	// The additional IdP list (the registry names its own option), so the
	// checks that read it add no query to the run's one priming read.
	return array_values( array_unique( array_merge( NETWORK_OPTIONS_READ, $store, array( IDPS_OPTION ) ) ) );
}

/**
 * Load the network options a run reads with one query (WordPress 6.6+, the
 * plugin requires 6.9). Network mode only: per-site mode reads get_option(),
 * which autoloads. A throwing wpsimplesaml_network_activated filter is left
 * to the checks that call it; priming is an optimization and never a reason
 * to stop.
 */
function prime_network_options() {
	try {
		if ( ! is_network_mode() || ! function_exists( 'wp_prime_network_option_caches' ) ) {
			return;
		}

		wp_prime_network_option_caches( null, network_options_to_prime() );
	} catch ( \Throwable $e ) {
		return;
	}
}

/**
 * Run one check so that nothing it throws stops the others (SEC-5). A
 * settings filter can put any value anywhere in the config, and any filter
 * a check applies can throw; a check that meets one fails on its own, and
 * the run still returns every check. Only the throwable's class name is
 * reported: its message may quote the value, and the value may be a secret.
 *
 * A fault in this plugin's own code (a mistyped function or a wrong number
 * of arguments, raised from a file in this plugin) is reported as an
 * internal error, so it does not send the operator to review filter code
 * that is not at fault (REV-009-2).
 *
 * @param string   $id Check id, for the failure result.
 * @param callable $callback The check, as a closure over its arguments.
 * @return array
 */
function guarded( $id, callable $callback ) {
	try {
		return $callback();
	} catch ( \Throwable $e ) {
		return check(
			$id,
			'fail',
			is_internal_error( $e ) ? INTERNAL_ERROR_MESSAGE : GUARD_MESSAGE,
			array( 'error_class' => throwable_class( $e ) )
		);
	}
}

/**
 * Whether a throwable is a fault in this plugin's code rather than a
 * value or a filter supplied by the site: a call to a function or method
 * that does not exist, or a wrong argument count, raised from a file of
 * this plugin. A customer callback with the same fault raises it from the
 * customer's own file. The message is read only to classify, never printed.
 *
 * @param \Throwable $e Throwable.
 * @return bool
 */
function is_internal_error( \Throwable $e ) {
	$fault = $e instanceof \ArgumentCountError
		|| ( \Error::class === get_class( $e ) && 1 === preg_match( '/^Call to undefined (?:function|method) /', $e->getMessage() ) );

	return $fault && 0 === strpos( $e->getFile(), __DIR__ . DIRECTORY_SEPARATOR );
}

/**
 * A throwable's class name, safe to print. An anonymous class's name
 * carries a NUL byte and the defining file's path; keep what is before it.
 *
 * @param \Throwable $e Throwable.
 * @return string
 */
function throwable_class( \Throwable $e ) {
	$class = get_class( $e );
	$nul   = strpos( $class, "\0" );

	return false === $nul ? $class : substr( $class, 0, $nul );
}

/**
 * Wrap the checks in the report envelope.
 *
 * @param array $checks Check results in CHECK_IDS order.
 * @return array
 */
function report( array $checks ) {
	$summary = array(
		'pass' => 0,
		'warn' => 0,
		'fail' => 0,
		'skip' => 0,
	);

	foreach ( $checks as $check ) {
		++$summary[ $check['status'] ];
	}

	// Both run filters (home_url, and wpsimplesaml_network_activated on
	// multisite), so either can throw (SEC-009-1). A throw here must not
	// escape run(), print its message, or leave the site reading as ready.
	$site    = '';
	$network = false;
	$intact  = true;

	try {
		$site = home_url();
		$site = is_string( $site ) ? $site : '';
	} catch ( \Throwable $e ) {
		$intact = false;
	}

	try {
		$network = is_network_mode();
	} catch ( \Throwable $e ) {
		$intact = false;
	}

	return array(
		'plugin_version' => VERSION,
		'site'           => $site,
		'network_mode'   => $network,
		'ready'          => $intact && 0 === $summary['fail'],
		'summary'        => $summary,
		'checks'         => $checks,
	);
}

/**
 * The report's checks as table rows, safe to print to a terminal.
 *
 * Messages carry admin-controlled text (role map group names, the group
 * attribute, URLs, upstream error text). A control character or escape
 * sequence in one would act on the terminal of whoever runs the command,
 * often someone other than the site's administrators. JSON output escapes
 * them already and is left alone.
 *
 * @param array $report run() result.
 * @return array[] Rows of id, status, message.
 */
function table_rows( array $report ) {
	$rows = array();

	foreach ( $report['checks'] as $check ) {
		$rows[] = array(
			'id'      => terminal_safe( $check['id'] ),
			'status'  => terminal_safe( $check['status'] ),
			'message' => terminal_safe( $check['message'] ),
		);
	}

	return $rows;
}

/**
 * Text with C0 and C1 control characters (ESC, the 8-bit CSI, and the rest)
 * removed, so no escape sequence can start. Tabs and line breaks become
 * spaces, keeping each message on one line. Invalid UTF-8, where a lone
 * byte could act as a C1 control, loses its non-ASCII bytes.
 *
 * Invisible characters are shown as a visible escape such as <U+200B>,
 * not removed (SEC-13, REV-009-3): the Unicode format characters (\p{Cf}:
 * bidi embeddings, overrides, and isolates, which can reorder the rest of a
 * line; the zero-width space, joiners, and byte order mark; the soft hyphen;
 * tag characters), the line and paragraph separators U+2028 and U+2029, the
 * Hangul fillers U+115F, U+1160, U+3164, and U+FFA0, and the combining
 * grapheme joiner U+034F. So a group name with a hidden character never
 * prints exactly like one without it, and nothing silently disappears from
 * text in a script that uses joiners. JSON output keeps the exact text.
 *
 * A value that is not a string, number, bool, or null shows as its type
 * only, such as "(array)": no __toString() is called, so an object cannot
 * print a credential or end the command with a fatal (SEC-F1).
 *
 * @param mixed $text Text.
 * @return string
 */
function terminal_safe( $text ) {
	if ( ! is_scalar( $text ) && null !== $text ) {
		return '(' . get_debug_type( $text ) . ')';
	}

	$text = str_replace( array( "\r\n", "\r", "\n", "\t" ), ' ', (string) $text );

	if ( preg_match( '//u', $text ) ) {
		$text = (string) preg_replace( '/[\x{00}-\x{1F}\x{7F}-\x{9F}]/u', '', $text );

		return (string) preg_replace_callback(
			'/[\p{Cf}\x{2028}\x{2029}\x{034F}\x{115F}\x{1160}\x{3164}\x{FFA0}]/u',
			function ( $m ) {
				return sprintf( '<U+%04X>', utf8_code_point( $m[0] ) );
			},
			$text
		);
	}

	return (string) preg_replace( '/[\x00-\x1F\x7F-\xFF]/', '', $text );
}

/**
 * The code point of one valid UTF-8 character (no mbstring dependency).
 *
 * @param string $char One character, valid UTF-8.
 * @return int
 */
function utf8_code_point( $char ) {
	$bytes = array_values( (array) unpack( 'C*', $char ) );
	$count = count( $bytes );

	if ( 1 === $count ) {
		return $bytes[0];
	}

	$code = $bytes[0] & ( 0xFF >> ( $count + 1 ) );

	for ( $i = 1; $i < $count; $i++ ) {
		$code = ( $code << 6 ) | ( $bytes[ $i ] & 0x3F );
	}

	return $code;
}

/**
 * One check result. Detail is omitted when empty so it always encodes as a
 * JSON object, never as [].
 *
 * @param string $id      Check id.
 * @param string $status  pass, warn, fail, or skip.
 * @param string $message One line.
 * @param array  $detail  Optional associative array.
 * @return array
 */
function check( $id, $status, $message, array $detail = array() ) {
	$result = array(
		'id'      => $id,
		'status'  => $status,
		'message' => $message,
	);

	if ( $detail ) {
		$result['detail'] = $detail;
	}

	return $result;
}

/**
 * Resolve a check from its fail and warn findings: any fail fails, else any
 * warn warns, else it passes. Warnings found alongside a fail stay visible in
 * detail.warnings.
 *
 * @param string   $id           Check id.
 * @param string[] $fails        Fail messages.
 * @param string[] $warns        Warn messages.
 * @param string   $pass_message Message when there is neither.
 * @param array    $detail       Detail.
 * @return array
 */
function resolve( $id, array $fails, array $warns, $pass_message, array $detail = array() ) {
	if ( $fails ) {
		if ( $warns ) {
			$detail['warnings'] = $warns;
		}

		return check( $id, 'fail', implode( ' ', $fails ), $detail );
	}

	if ( $warns ) {
		return check( $id, 'warn', implode( ' ', $warns ), $detail );
	}

	return check( $id, 'pass', $pass_message, $detail );
}

/**
 * A config value as text: strings as they are, numbers in their string
 * form, null as ''. Anything else (an array, an object, a bool) is null,
 * because a (string) cast would warn ("Array to string conversion") or
 * throw (an object without __toString) instead of failing one check.
 *
 * @param mixed $value Value from the built config.
 * @return string|null
 */
function config_text( $value ) {
	if ( is_string( $value ) ) {
		return $value;
	}

	if ( is_int( $value ) || is_float( $value ) ) {
		return (string) $value;
	}

	return null === $value ? '' : null;
}

/**
 * The failure for a config field that config_text() could not read.
 *
 * @param string $field Field label, starting with "The".
 * @return string
 */
function not_text( $field ) {
	return sprintf( '%s in the final SAML settings is not a text value, usually set by a vip_simple_saml_settings filter.', $field );
}

/**
 * Build the effective config the way a sign-in does, and validate it with
 * php-saml. Same steps as CLI::status() and Abilities\status().
 *
 * A filter on wpsimplesaml_config (including the vip_simple_saml_settings
 * filters it runs) that throws leaves the config empty, with error_code
 * filter_threw and upstream_error false.
 *
 * error_code is upstream's WP_Error code, 'filter_threw' when a filter
 * threw, 'not_array' when a filter returned a non-empty value that is not
 * an array, or ''. An empty non-array (false, null) is no config, with no
 * error.
 *
 * While the kill switch is on there is no config, without running the
 * filter chain: Config\enforce_kill_switch() cannot overrule a filter at
 * PHP_INT_MAX added after it, and the status surfaces must not report a
 * config that every SSO request refuses (SEC-P1). The kill_switch row or
 * field says why.
 *
 * late_config is true when VIP SSO built no config (nothing configured)
 * and a wpsimplesaml_config filter after it supplied one of its own, as
 * Config\observe_final() recorded it.
 *
 * @return array { config: array, error: string, error_code: string, upstream_error: bool, late_config: bool, settings: \OneLogin\Saml2\Settings|null }
 */
function build_config() {
	$error          = '';
	$error_code     = '';
	$upstream_error = false;
	$late_config    = false;
	$settings       = null;

	if ( kill_switch_on() ) {
		return array(
			'config'         => array(),
			'error'          => $error,
			'error_code'     => $error_code,
			'upstream_error' => $upstream_error,
			'late_config'    => $late_config,
			'settings'       => $settings,
		);
	}

	// What this build sets aside is what check_config() reports.
	metadata_set_aside( true );
	metadata_ambiguous( true );

	try {
		$config      = apply_filters( 'wpsimplesaml_config', array() );
		$late_config = late_config_supplied();
	} catch ( \Throwable $e ) {
		// A throwing filter is customer code, not upstream: name the class
		// only, never the message, which may quote a setting (SEC-5).
		$config     = array();
		$error      = sprintf( 'a settings filter threw %s.', throwable_class( $e ) );
		$error_code = 'filter_threw';
	}

	if ( is_wp_error( $config ) ) {
		$error          = $config->get_error_message();
		$error_code     = $config->get_error_code();
		$upstream_error = true;
		$config         = array();
	} elseif ( ! is_array( $config ) ) {
		// A filter that returns false or null means "nothing configured",
		// as it always has. Anything else that is not an array is a bug in
		// a third-party filter: say so, so the operator is not sent to set
		// up an IdP they already set up. Name the type only: get_debug_type()
		// prints no file path, even for an anonymous class.
		if ( ! empty( $config ) ) {
			$error      = sprintf( 'a wpsimplesaml_config filter returned %s, not an array.', get_debug_type( $config ) );
			$error_code = 'not_array';
		}

		$config = array();
	}

	if ( ! empty( $config ) ) {
		try {
			$settings = new \OneLogin\Saml2\Settings( $config );
		} catch ( \Throwable $e ) {
			// php-saml's own errors carry fixed codes (Invalid array
			// settings: idp_sso_url_invalid). Anything else comes from a
			// value a filter supplied (an object whose __toString() throws)
			// or from PHP itself, and its message may quote a secret: name
			// the class only (SEC-009-2).
			$error = $e instanceof \OneLogin\Saml2\Error
				? $e->getMessage()
				: sprintf( 'a settings value raised %s.', throwable_class( $e ) );
		}
	}

	return array(
		'config'         => $config,
		'error'          => $error,
		'error_code'     => $error_code,
		'upstream_error' => $upstream_error,
		'late_config'    => $late_config,
		'settings'       => $settings,
	);
}

/**
 * config: a config was built and php-saml accepts it.
 *
 * @param array         $built    build_config() result.
 * @param callable|null $supplied Returns idp_metadata_supplied(), computed once
 *                                per run. Default: call it.
 * @return array
 */
function check_config( array $built, ?callable $supplied = null ) {
	$supplied = $supplied ?? static fn() => idp_metadata_supplied();

	if ( 'filter_threw' === $built['error_code'] ) {
		return check( 'config', 'fail', sprintf( 'The SSO configuration could not be built: %s', $built['error'] ) );
	}

	// A metadata file that cannot be read is dropped (or makes upstream's
	// parser throw), and the generic message then sends the operator to set
	// up an IdP they already configured.
	if ( ( $built['upstream_error'] && 'invalid-idp-metadata' === $built['error_code'] ) || ( ! $built['upstream_error'] && empty( $built['config'] ) ) ) {
		$file = unreadable_metadata_file();

		if ( $file ) {
			$shown = terminal_safe( redact_userinfo( $file['path'] ) );

			if ( ! $file['local'] ) {
				return check(
					'config',
					'fail',
					sprintf(
						'The configured IdP metadata file cannot be used: %1$s %2$s %3$s, which is not a local file path, so it is ignored and SSO cannot work.',
						$file['source'],
						metadata_source_verb( $file['source'] ),
						$shown
					),
					array( 'metadata_file' => $shown )
				);
			}

			return check(
				'config',
				'fail',
				sprintf(
					'The configured IdP metadata file cannot be read: %1$s points at %2$s, but %3$s, so it is ignored and SSO cannot work.',
					$file['source'],
					$shown,
					$file['exists'] ? 'the file is not readable' : 'no file exists at that path'
				),
				array( 'metadata_file' => $shown )
			);
		}
	}

	// A document naming several identity providers is refused, not read for
	// its first: say how many and what to do. A count and a
	// source name, never an entity ID.
	$ambiguous = metadata_ambiguous();

	if ( $ambiguous && ( $built['upstream_error'] || empty( $built['config'] ) ) ) {
		return check(
			'config',
			'fail',
			sprintf(
				'The IdP metadata (%1$s) describes %2$d identity providers, and VIP SSO cannot tell which one to use, so SSO cannot work. Supply the metadata of the one you use (a single-entity document), or set VIP_SAML_IDP_ENTITY_ID to its entity ID when the metadata is pasted on the settings screen.',
				$ambiguous['name'],
				$ambiguous['count']
			),
			array(
				'metadata_idp_entities' => $ambiguous['count'],
				'metadata_source'       => $ambiguous['name'],
			)
		);
	}

	if ( $built['upstream_error'] ) {
		// Upstream parses an empty metadata string as invalid XML, so a site
		// with nothing configured yet reports "Invalid IdP XML metadata".
		// Say what is actually wrong, keeping upstream's text.
		if ( 'invalid-idp-metadata' === $built['error_code'] && ! $supplied() ) {
			$missing = missing_idp_settings();

			return check(
				'config',
				'fail',
				$missing
				? sprintf( 'The identity provider settings are incomplete: %s not set, so SSO cannot work (%s).', implode( ', ', $missing ), $built['error'] )
				: sprintf( 'No identity provider is configured yet, so SSO cannot work. Add the IdP metadata or the IdP settings (%s).', $built['error'] )
			);
		}

		return check( 'config', 'fail', sprintf( 'The SSO configuration could not be built: %s', $built['error'] ) );
	}

	if ( 'not_array' === $built['error_code'] ) {
		return check( 'config', 'fail', sprintf( 'The SSO configuration could not be built: %s', $built['error'] ) );
	}

	if ( empty( $built['config'] ) ) {
		return check( 'config', 'fail', 'No SSO configuration: no identity provider is set in code, environment variables, or the settings screen.' );
	}

	$idp_entity = config_text( $built['config']['idp']['entityId'] ?? '' );
	$sp_entity  = config_text( $built['config']['sp']['entityId'] ?? '' );
	$detail     = array(
		'idp_entity_id' => redact_userinfo( (string) $idp_entity ),
		'sp_entity_id'  => redact_userinfo( (string) $sp_entity ),
	);
	$not_text   = array_filter(
		array(
			null === $idp_entity ? not_text( 'The IdP entity ID' ) : '',
			null === $sp_entity ? not_text( 'The SP entity ID' ) : '',
		)
	);

	if ( $not_text ) {
		return check( 'config', 'fail', implode( ' ', $not_text ), $detail );
	}

	if ( null === $built['settings'] ) {
		return check( 'config', 'fail', sprintf( 'php-saml rejected the SSO configuration: %s', $built['error'] ), $detail );
	}

	// VIP SSO had nothing to build, and a filter after it supplied the
	// config: SSO works, but none of VIP SSO's hardening applied (008-R2-3).
	if ( ! empty( $built['late_config'] ) ) {
		$detail['supplied_by'] = 'wpsimplesaml_config_late';

		return check( 'config', 'warn', "The SSO configuration was supplied by a wpsimplesaml_config filter that runs after VIP SSO's own (priority above 20), because VIP SSO found no configuration of its own. It did not pass VIP SSO's hardening: strict mode, required signed assertions, and the other signature settings are as that filter wrote them. Configure the identity provider in VIP SSO instead.", $detail );
	}

	// SSO works, but from the VIP_SAML_IDP_* settings: a metadata document
	// upstream's parser cannot read was set aside for them
	// (Config\metadata_replaced_by_idp_settings(), verify 0.12.1 r2 V2-04).
	// Same trap as the unused file below: the operator believes the document
	// is in use, and removing the settings later breaks sign-in. The option
	// or setting name only, never the document or the path.
	$set_aside = metadata_set_aside();

	if ( $set_aside ) {
		$detail['metadata_set_aside'] = $set_aside;

		return check(
			'config',
			'warn',
			sprintf(
				'%s could not be parsed as IdP metadata, so %s set aside and a config_value_ignored audit line is written. SSO works from the VIP_SAML_IDP_* settings, which are complete. Fix or remove the broken document: without those settings, sign-in would stop.',
				implode(
					' and ',
					array_map(
						static fn( $name ) => match ( $name ) {
							'sso_idp_metadata' => 'The IdP metadata saved on the settings screen (sso_idp_metadata)',
							METADATA_XML_FILTER_NAME => 'The XML a wpsimplesaml_idp_metadata_xml filter callback returned',
							default => 'The file VIP_SAML_IDP_METADATA_XML_PATH points at',
						},
						$set_aside
					)
				),
				1 === count( $set_aside ) ? 'it is' : 'they are'
			),
			$detail
		);
	}

	// SSO works, but a metadata file setting it does not use is a trap: the
	// operator believes the file is in use, and removing the other IdP
	// settings later breaks sign-in (REV-17 follow-up).
	$file = unreadable_metadata_file();

	if ( $file ) {
		$shown                   = terminal_safe( redact_userinfo( $file['path'] ) );
		$detail['metadata_file'] = $shown;

		return check(
			'config',
			'warn',
			$file['local']
			? sprintf(
				'%1$s points at %2$s, but %3$s, so it is ignored. SSO works from the other identity provider settings.',
				$file['source'],
				$shown,
				$file['exists'] ? 'the file is not readable' : 'no file exists at that path'
			)
			: sprintf(
				'%1$s %2$s %3$s, which is not a local file path, so it is ignored. VIP SSO reads IdP metadata only from a file on the server. SSO works from the other identity provider settings.',
				$file['source'],
				metadata_source_verb( $file['source'] ),
				$shown
			),
			$detail
		);
	}

	return check( 'config', 'pass', 'The SSO configuration is structurally valid.', $detail );
}

/**
 * The verb that joins a metadata path's source to the path: a setting "is"
 * a value, a filter "returns" one.
 *
 * @param string $source unreadable_metadata_file() source.
 * @return string
 */
function metadata_source_verb( $source ) {
	return 'VIP_SAML_IDP_METADATA_XML_PATH' === $source ? 'is' : 'returns';
}

/**
 * Whether any IdP metadata reaches upstream's parser: a metadata file path
 * or an XML string, through the same filters upstream's Admin\get_config()
 * reads (pasted metadata, VIP_SAML_IDP_METADATA_XML_PATH, or XML built from
 * a complete set of VIP_SAML_IDP_* settings). Only called after upstream
 * failed, so a healthy run pays nothing for it.
 *
 * @return bool
 */
function idp_metadata_supplied() {
	$path = apply_filters( 'wpsimplesaml_idp_metadata_xml_path', '' );

	if ( is_string( $path ) && '' !== trim( $path ) ) {
		return true;
	}

	$xml = apply_filters( 'wpsimplesaml_idp_metadata_xml', '' );

	return is_string( $xml ) && '' !== trim( $xml );
}

/**
 * The configured IdP metadata file, when it cannot be read: the
 * VIP_SAML_IDP_METADATA_XML_PATH setting (which Config\idp_metadata_xml_path()
 * drops when no file exists there or it is not a local path), or a path
 * from the wpsimplesaml_idp_metadata_xml_path filter (which upstream skips
 * when no file exists there). Only a local path is ever looked at on disk:
 * a URL or stream wrapper value (ftp://, https://, phar://, in any case) is
 * reported as not local without a file_exists() call, which would open a
 * network connection (SEC-15). Writes no audit line itself; the setting's
 * own filter, Config\idp_metadata_xml_path(), reports a non-local value.
 * Callers redact the path before printing it.
 *
 * @return array|null { source: string, path: string, exists: bool, local: bool },
 *                    or null when no file is configured or it is readable.
 */
function unreadable_metadata_file() {
	$candidates = array();
	$env_path   = env( 'VIP_SAML_IDP_METADATA_XML_PATH' );

	if ( is_string( $env_path ) && '' !== trim( $env_path ) ) {
		$candidates[] = array( 'VIP_SAML_IDP_METADATA_XML_PATH', $env_path );
	}

	$filtered = apply_filters( 'wpsimplesaml_idp_metadata_xml_path', '' );

	if ( is_string( $filtered ) && '' !== trim( $filtered ) && $filtered !== $env_path ) {
		$candidates[] = array( 'the wpsimplesaml_idp_metadata_xml_path filter', $filtered );
	}

	foreach ( $candidates as list( $source, $path ) ) {
		if ( ! is_local_path( $path ) ) {
			return array(
				'source' => $source,
				'path'   => $path,
				'exists' => false,
				'local'  => false,
			);
		}

		$exists = file_exists( $path );

		if ( ! $exists || ! is_readable( $path ) || is_dir( $path ) ) {
			return array(
				'source' => $source,
				'path'   => $path,
				'exists' => $exists && ! is_dir( $path ),
				'local'  => true,
			);
		}
	}

	return null;
}

/**
 * The required IdP settings that are not set when at least one of them is
 * (a half-finished setup); [] when all or none are set.
 *
 * @return string[] Setting names.
 */
function missing_idp_settings() {
	$required = array( 'VIP_SAML_IDP_ENTITY_ID', 'VIP_SAML_IDP_SSO_URL', 'VIP_SAML_IDP_CERT' );
	$missing  = array_values(
		array_filter(
			$required,
			function ( $name ) {
				return '' === trim( (string) env( $name ) );
			}
		)
	);

	return count( $missing ) === count( $required ) ? array() : $missing;
}

/**
 * config_sources: where each pinned setting comes from (names only, never
 * values), a VIP_SSO_CONFIG that config_value() silently ignores, legacy
 * VIP_SAML_* server environment variables on a VIP environment, and a `vip_simple_saml_config_source` value that env() refuses because it
 * would turn off one of \WPVIP\SSO\ONE_WAY_SOURCE_SETTINGS: signed
 * assertions, forced SSO, or the unsolicited-response refusal (warn;
 * detail.refused_source), and, on a multisite in network mode with no
 * configuration built, WP Simple SAML settings stored on this site that the
 * empty network settings hide (warn; detail.site_settings).
 *
 * @param array         $config   Built config. The site-settings warning applies
 *                                only when it is empty. Default [].
 * @param callable|null $supplied Returns idp_metadata_supplied(), computed once
 *                                per run. Default: call it.
 * @return array
 */
function check_config_sources( $config = array(), ?callable $supplied = null ) {
	$supplied = $supplied ?? static fn() => idp_metadata_supplied();

	$fails   = array();
	$warns   = array();
	$sources = array();
	$legacy  = array();

	if ( defined( 'VIP_SSO_CONFIG' ) && ! is_array( constant( 'VIP_SSO_CONFIG' ) ) ) {
		$fails[] = 'VIP_SSO_CONFIG is defined but is not an array; every setting in it is ignored.';
	}

	foreach ( array_merge( array( 'VIP_SAML_KILL_SWITCH' ), array_keys( config_key_map() ) ) as $name ) {
		if ( 'VIP_SAML_KILL_SWITCH' === $name ) {
			$kill_switch_sources = implode( ', ', kill_switch_sources() );
			$source              = $kill_switch_sources ? $kill_switch_sources : null;
		} else {
			$source = env_source( $name );
		}

		if ( null === $source ) {
			continue;
		}

		$sources[ $name ] = $source;

		if ( is_legacy_server_env( $name ) ) {
			$legacy[] = $name;
		}
	}

	if ( $legacy && is_vip_environment() ) {
		$warns[] = sprintf(
			'Read from legacy VIP_SAML_ server environment variables: %s. On VIP, set the WPVIP_SSO_ names as VIP Dashboard environment variables instead.',
			implode( ', ', $legacy )
		);
	}

	// A config source can turn the one-way settings on, never off: env()
	// ignores the value, and site code still tried.
	$refused = array_values( array_filter( ONE_WAY_SOURCE_SETTINGS, 'WPVIP\\SSO\\source_refused' ) );

	if ( $refused ) {
		$warns[] = sprintf(
			'A vip_simple_saml_config_source filter tried to lower the protection of %s (turn it off; for VIP_SAML_ALLOW_VIP_SUPPORT, turn it on); the value is ignored, so the setting stays as the settings screen or the default leaves it (forced SSO set on the settings screen stays forced). Only a constant, VIP_SSO_CONFIG, or an environment variable can change it that way. Remove the filter, or set the value there if that is intended.',
			implode( ', ', $refused )
		);
	}

	// VIP_SAML_NETWORK_MODE is never taken from a config source: a sourced
	// false would lift forced SSO. Names only.
	$never_applied = array_values( array_filter( NEVER_APPLIED_SOURCE_SETTINGS, 'WPVIP\\SSO\\source_refused' ) );

	if ( $never_applied ) {
		$warns[] = sprintf(
			'A vip_simple_saml_config_source filter tried to supply %s; the value is ignored and a config_value_refused audit line was written. A config source cannot set it, so forced SSO and the lockdown stay as the constant, VIP_SSO_CONFIG or environment variable leaves them. Remove the filter, or set the value there if that is intended.',
			implode( ', ', $never_applied )
		);
	}

	// A boolean setting with an empty or unrecognized value is ignored and
	// its default applies (red-team 0.12.1 PR-03, V-03, V-08). Names only.
	$ignored_booleans = ignored_boolean_settings();

	if ( $ignored_booleans ) {
		$warns[] = sprintf(
			'%s %s empty or not a recognized value (use true or false) and %s ignored, so the default applies and a config_value_ignored audit line is written.%s%s',
			implode( ', ', $ignored_booleans ),
			1 === count( $ignored_booleans ) ? 'is' : 'are',
			1 === count( $ignored_booleans ) ? 'is' : 'are',
			in_array( 'VIP_SAML_NETWORK_MODE', $ignored_booleans, true ) && is_multisite() ? ' For VIP_SAML_NETWORK_MODE the default is network mode: SSO reads the Network Settings.' : '',
			// The one boolean whose settings field is not consulted for such
			// a value (Support\is_enabled()): the closed side, not the
			// field's default, which is on.
			in_array( 'VIP_SAML_ALLOW_VIP_SUPPORT', $ignored_booleans, true ) ? ' VIP_SAML_ALLOW_VIP_SUPPORT is the exception: VIP Support access stays off, whatever the settings screen says, until it is set to true or false or removed.' : ''
		);
	}

	// The two-factor choice settings (scope, users without a factor) take a
	// word, not a boolean: one that is not recognized is ignored and the
	// settings screen or the default applies. Names only (0.17.0 followup).
	$ignored_choices = ignored_two_factor_choice_settings();

	if ( $ignored_choices ) {
		$warns[] = sprintf(
			'%s %s not a recognized value (use all or admins for VIP_SAML_2FA_SCOPE, refuse or enroll for VIP_SAML_2FA_UNENROLLED) and %s ignored, so the value on the settings screen applies, or the default (all, refuse) if it was never saved, and a config_value_ignored audit line is written.',
			implode( ', ', $ignored_choices ),
			1 === count( $ignored_choices ) ? 'is' : 'are',
			1 === count( $ignored_choices ) ? 'is' : 'are'
		);
	}

	// A network moved from WP Simple SAML activated per site keeps its
	// settings in each site's options, and network mode reads the network's.
	//Nothing built, nothing supplied in code or a path,
	// and the settings sit on this site: say why SSO is empty.
	// Only reads options when no config was built, so a working run pays
	// nothing; only this site, since reading the main site's would switch
	// blogs.
	$site_settings = empty( $config ) ? ignored_site_settings() : array();

	if ( $site_settings && ! $supplied() ) {
		$warns[] = sprintf(
			'Network mode is on, so SSO reads the network settings, which are empty, but this site has its own SSO settings (%s) that are ignored. Every sign-in answers "Invalid SSO settings". Set VIP_SAML_NETWORK_MODE=false (WPVIP_SSO_NETWORK_MODE on VIP) to use the per-site settings, or move the settings to Network Settings. Read more: docs/guides/migrate-from-wp-simple-saml.md#settings-that-carry-over',
			implode( ', ', $site_settings )
		);
	} else {
		$site_settings = array();
	}

	$detail = array( 'sources' => $sources ? $sources : new \stdClass() );

	if ( $site_settings ) {
		$detail['site_settings'] = $site_settings;
	}

	if ( $refused ) {
		$detail['refused_source'] = $refused;
	}

	if ( $ignored_booleans || $ignored_choices ) {
		$detail['ignored_values'] = array_merge( $ignored_booleans, $ignored_choices );
	}

	if ( $legacy ) {
		$detail['legacy_env'] = $legacy;
	}

	$pass = $sources
		? sprintf( '%d setting(s) pinned outside the settings screen.', count( $sources ) )
		: 'No settings are pinned in code or environment variables.';

	return resolve( 'config_sources', $fails, $warns, $pass, $detail );
}

/**
 * Whether a setting's value comes from a server environment variable under
 * its VIP_SAML_* name (the pre-0.4.0 delivery), in env()'s precedence.
 *
 * @param string $name Setting name.
 * @return bool
 */
function is_legacy_server_env( $name ) {
	if ( null !== config_value( $name ) || defined( $name ) || null !== dashboard_env_var( $name ) ) {
		return false;
	}

	return false !== getenv( $name ) || isset( $_ENV[ $name ] );
}

/**
 * A VIP Platform environment other than local development (vip dev-env sets
 * VIP_GO_APP_ENVIRONMENT to local, where server environment variables are a
 * documented way to configure).
 *
 * @return bool
 */
function is_vip_environment() {
	return defined( 'VIP_GO_APP_ENVIRONMENT' ) && 'local' !== constant( 'VIP_GO_APP_ENVIRONMENT' );
}

/**
 * Whether the environment type allows plain http:// endpoints.
 *
 * @return bool
 */
function is_local() {
	return 'local' === wp_get_environment_type();
}

/**
 * Whether SSO runs network-wide (upstream's filter, driven by our network_mode()).
 *
 * @return bool
 */
function is_network_mode() {
	return is_multisite() && (bool) apply_filters( 'wpsimplesaml_network_activated', false );
}

/**
 * @param string $url URL.
 * @return bool
 */
function is_https( $url ) {
	return 0 === stripos( (string) $url, 'https://' );
}

/**
 * idp_certificate: every IdP signing certificate parses and is in date, and
 * none is an extra the operator did not name.
 *
 * An extra is a signing certificate after the first that
 * VIP_SAML_IDP_CERT_NEW does not name: one that only the configured (pasted)
 * IdP metadata lists. It can verify a response, and an account first bound
 * under it records it alone (Identity\certs_to_record()), so
 * that account is refused `idp_cert_mismatch` when the IdP signs with the
 * first certificate again. The warning comes before that:
 * `detail.extra_signing_certs` is their number, never a fingerprint. Read
 * from the configuration the check already has: no query.
 *
 * @param array $config    Built config.
 * @param int   $now       Current Unix time.
 * @param int   $warn_days Expiry warning window.
 * @return array
 */
function check_idp_certificate( array $config, $now, $warn_days ) {
	$idp   = is_array( $config['idp'] ?? null ) ? $config['idp'] : array();
	$certs = array();

	foreach ( array_merge( array( $idp['x509cert'] ?? '' ), (array) ( $idp['x509certMulti']['signing'] ?? array() ) ) as $cert ) {
		if ( ! is_string( $cert ) || '' === trim( $cert ) ) {
			continue;
		}

		// The rotation list usually repeats x509cert; judge each cert once.
		$certs[ cert_body( $cert ) ] = $cert;
	}

	if ( ! $certs ) {
		if ( ! empty( $idp['certFingerprint'] ) ) {
			return check( 'idp_certificate', 'warn', 'The IdP is trusted by certificate fingerprint only (certFingerprint), so its expiry cannot be checked. Configure the signing certificate instead.' );
		}

		return check( 'idp_certificate', 'fail', 'No IdP signing certificate is configured.' );
	}

	$fails  = array();
	$warns  = array();
	$infos  = array();
	$detail = array();

	foreach ( array_values( $certs ) as $n => $cert ) {
		$info = cert_info( $cert, $now );
		// With a rotation list, say which certificate (in configuration
		// order: x509cert first) so the operator knows which one to act on.
		$name = count( $certs ) > 1
			? sprintf( 'IdP signing certificate %d of %d', $n + 1, count( $certs ) )
			: 'IdP signing certificate';

		if ( null === $info ) {
			$fails[] = count( $certs ) > 1
				? sprintf( '%s does not parse.', $name )
				: 'The IdP signing certificate does not parse.';
			continue;
		}

		$infos[] = $info;

		if ( cert_key_is_ec( $cert ) ) {
			$warns[]                = ec_key_warning( $name );
			$detail['ec_key_certs'] = ( $detail['ec_key_certs'] ?? 0 ) + 1;
		}

		if ( $info['expired'] ) {
			$fails[] = sprintf( '%s expired on %s.', $name, $info['expires_on'] );
		} elseif ( $info['days_left'] <= $warn_days ) {
			$warns[] = sprintf( '%s expires on %s (%s).', $name, $info['expires_on'], days( $info['days_left'] ) );
		}
	}

	if ( $infos ) {
		// Lead with the certificate that runs out first.
		usort(
			$infos,
			function ( $a, $b ) {
				return $a['not_after_ts'] <=> $b['not_after_ts'];
			}
		);

		$detail = array_merge( $detail, public_cert_info( $infos[0] ) );

		if ( count( $certs ) > 1 ) {
			$detail['certificates'] = array_map( __NAMESPACE__ . '\\public_cert_info', $infos );
		}
	}

	$extras = extra_signing_certs( $idp );

	if ( $extras > 0 ) {
		$detail['extra_signing_certs'] = $extras;
		$warns[]                       = sprintf(
			'The IdP configuration lists %d signing certificate(s) beyond the first that VIP_SAML_IDP_CERT_NEW does not name. An account first bound under one of them is refused when the IdP signs with another certificate. Remove them from the IdP metadata, or name the one in use in VIP_SAML_IDP_CERT_NEW.',
			$extras
		);
	}

	$pass = $infos
		? sprintf( 'IdP signing certificate valid until %s (%s).', $infos[0]['expires_on'], days( $infos[0]['days_left'] ) )
		: '';

	if ( count( $certs ) > 1 && $infos ) {
		$pass = sprintf( '%d IdP signing certificates; the first to expire is valid until %s (%s).', count( $certs ), $infos[0]['expires_on'], days( $infos[0]['days_left'] ) );
	}

	return resolve( 'idp_certificate', $fails, $warns, $pass, $detail );
}

/**
 * idp_endpoints: the IdP sign-in URL is https:// (outside local), and single
 * logout is configured.
 *
 * @param array $config Built config.
 * @return array
 */
function check_idp_endpoints( array $config ) {
	$sso   = config_text( $config['idp']['singleSignOnService']['url'] ?? '' );
	$slo   = config_text( $config['idp']['singleLogoutService']['url'] ?? '' );
	$fails = array();
	$warns = array();

	if ( null === $sso ) {
		$fails[] = not_text( 'The IdP single sign-on URL' );
	} elseif ( '' === $sso ) {
		$fails[] = 'The IdP single sign-on URL is not configured.';
	} elseif ( ! is_local() && ! is_https( $sso ) ) {
		$fails[] = 'The IdP single sign-on URL does not use https://.';
	}

	if ( null === $slo ) {
		$fails[] = not_text( 'The IdP single logout URL' );
	} elseif ( '' === $slo ) {
		$warns[] = 'The IdP single logout URL is not configured, so signing out of WordPress does not end the IdP session.';
	} elseif ( ! is_local() && ! is_https( $slo ) ) {
		$warns[] = 'The IdP single logout URL does not use https://.';
	}

	// A supplied value that names this site was dropped, so
	// sign-out never sends a LogoutRequest to the site itself.
	if ( slo_url_is_own( idp_slo_url_configured() ) ) {
		$warns[] = 'The configured single logout URL (VIP_SAML_IDP_SLO_URL or the setting) is this site\'s own /sso/sls address, so it is ignored. Unless the identity provider\'s metadata supplies its own logout service, sign-out sends no logout request to the identity provider. Set the identity provider\'s logout URL instead.';
	}

	// The same for a SingleLogoutService in the identity
	// provider metadata (pasted or from the file). Recorded by the config
	// build above, so no extra read.
	if ( metadata_slo_dropped() ) {
		$warns[] = 'The identity provider metadata lists a single logout service at this site\'s own address, so it is ignored. Sign-out sends no logout request to this site. Fix the single logout location in the identity provider metadata, or set VIP_SAML_IDP_SLO_URL to the identity provider\'s logout URL.';
	}

	return resolve(
		'idp_endpoints',
		$fails,
		$warns,
		'The IdP single sign-on and single logout URLs are configured.',
		array(
			// URLs from settings can carry user:pass@ or a query token; never echo them.
			'sso_url' => redact_userinfo( (string) $sso ),
			'slo_url' => redact_userinfo( (string) $slo ),
		)
	);
}

/**
 * sp_endpoints: the ACS URL the IdP is told about is the one this plugin
 * serves, the SP entity ID is set, and the SP base URL is https://.
 *
 * @param array $config Built config.
 * @return array
 */
function check_sp_endpoints( array $config ) {
	// Resolve the SP root once: in network mode each sp_home_url() call is a
	// get_home_url( main site ), which switches to the main site and back.
	$base     = sp_home_url( '/' );
	$acs_text = config_text( $config['sp']['assertionConsumerService']['url'] ?? '' );
	$acs      = (string) $acs_text;
	$expected = $base . 'sso/verify';
	$entity   = config_text( $config['sp']['entityId'] ?? '' );
	$fails    = array();
	$warns    = array();

	// The stored value, read once past the blank-as-default filter (false when none): a stored '' is a warn below.
	$stored_base = stored_sp_base( false );
	$custom_base = custom_sso_base( $base, $stored_base );
	$blank_base  = is_string( $stored_base ) && '' === trim( $stored_base );
	$custom_host = '';

	// URLs from settings can carry user:pass@ or a query token; never echo them.
	$shown_acs  = redact_userinfo( $acs );
	$shown_base = redact_userinfo( $custom_base );

	// Both builders advertise /sso/verify with no trailing slash.
	//A config that still carries the slash (a filter, say)
	// names the same route, so the slash alone is not a mismatch.
	if ( null === $acs_text ) {
		$fails[] = not_text( 'The ACS URL' );
	} elseif ( '' === $acs ) {
		$fails[] = sprintf( 'The ACS URL is empty; this plugin serves %s.', $expected );
	} elseif ( untrailingslashit( $acs ) !== untrailingslashit( $expected ) ) {
		// Upstream's SSO Base URL setting moves the ACS URL to another host
		// on purpose (cross-site SSO); the request still has to reach this
		// site, which preflight cannot see from here. Upstream validates the
		// response Destination against that host, so the base decides which
		// assertions this site accepts: it must be a clean https:// URL.
		if ( '' !== $custom_base && untrailingslashit( $acs ) === untrailingslashit( $custom_base ) . '/sso/verify' ) {
			$parts = wp_parse_url( $custom_base );

			// Before parsing: with a raw / in a password, PHP reads the user
			// name as the host (https://USER:12345/PW@host/), so no host read
			// from a value with an @ is ever printed (009-R2-1).
			if ( has_at_sign( $custom_base ) ) {
				$fails[] = sprintf( 'The custom SSO Base URL (%s) carries a user name or password before the host, or an @ that reads as one. Remove it: it can hide the real host.', $shown_base );
			} elseif ( ! is_array( $parts ) || empty( $parts['scheme'] ) || empty( $parts['host'] ) ) {
				$fails[] = sprintf( 'The custom SSO Base URL (%s) is not an absolute URL with a host, so the ACS URL cannot be trusted.', $shown_base );
			} elseif ( ! is_local() && 'https' !== strtolower( $parts['scheme'] ) ) {
				$fails[] = sprintf( 'The custom SSO Base URL (%s) does not use https://, so the IdP would post sign-in responses to %s over plain http.', $shown_base, $shown_acs );
			} else {
				$custom_host = strtolower( $parts['host'] );
				$home_host   = strtolower( (string) wp_parse_url( $base, PHP_URL_HOST ) );
				$message     = sprintf( 'A custom SSO Base URL is set (%s). Confirm the identity provider is registered with the ACS URL %s and that the URL reaches this site.', $shown_base, $shown_acs );

				if ( $custom_host !== $home_host ) {
					$message .= sprintf( ' It is on another host, %1$s, not %2$s: SAML assertions issued to %1$s will be accepted here. Confirm %1$s is a host you control and that it serves this site.', $custom_host, $home_host );
				}

				$warns[] = $message;
			}
		} else {
			$fails[] = sprintf( 'The ACS URL %s is not the one this plugin serves, %s.', $shown_acs, $expected );
		}
	}

	if ( $blank_base ) {
		$warns[] = 'The SSO Base URL is stored as an empty value. It is read as the default, this site\'s home URL (the main site\'s in network mode), so sign-in works. Saving the field blank, or wp option delete sso_sp_base (wp site option delete sso_sp_base in network mode), clears the stored row.';
	}

	if ( null === $entity ) {
		$fails[] = not_text( 'The SP entity ID' );
	} elseif ( '' === trim( $entity ) ) {
		$fails[] = 'The SP entity ID is empty.';
	}

	if ( ! is_local() && ! is_https( $base ) ) {
		$warns[] = 'The site home URL does not use https://, so the IdP posts sign-in responses over plain http.';
	}

	// What the sign-in request asks the identity provider for.
	$request = sign_in_request_profile( $config );

	if ( $request['authn_context_ignored'] ) {
		$warns[] = 'VIP_SAML_REQUESTED_AUTHN_CONTEXT is not a recognized value (use none, default, or a comma-separated list of authentication context class URIs) and is ignored, so the sign-in request names no authentication context, and a config_value_ignored audit line is written.';
	}

	$pass = 'The ACS URL and SP entity ID match this site.';

	if ( is_network_mode() && ! is_main_site() ) {
		$pass .= sprintf( ' This is a network subsite: the service provider is the main site, %s.', $base );
	}

	return resolve(
		'sp_endpoints',
		$fails,
		$warns,
		$pass,
		array(
			'acs_url'                        => $shown_acs,
			'expected_acs_url'               => $expected,
			'sp_entity_id'                   => redact_userinfo( trim( (string) $entity ) ),
			'metadata_url'                   => $base . 'sso/metadata',
			'sp_site'                        => is_network_mode() ? 'main' : 'this',
			'custom_sso_base'                => $shown_base,
			'custom_sso_base_host'           => $custom_host,
			'nameid_policy_format'           => $request['nameid_policy_format'],
			'nameid_format_source'           => $request['nameid_format_source'],
			'requested_authn_context'        => $request['requested_authn_context'],
			'requested_authn_context_source' => $request['requested_authn_context_source'],
		)
	);
}

/**
 * The NameIDPolicy Format and the authentication context the sign-in request
 * carries, as the built config says. Values are read from
 * the config, so a filter that changed them is shown as it will be sent;
 * sources are setting sources only (a constant, VIP_SSO_CONFIG, an
 * environment variable, a config source) or `default`, never a value.
 *
 * @param array $config Built config.
 * @return array {
 *     @type string          $nameid_policy_format           The Format, `unspecified` for the default.
 *     @type string          $nameid_format_source           `default` or the source name of VIP_SAML_NAMEID_FORMAT.
 *     @type string|string[] $requested_authn_context        `none`, `default`, or the class URIs.
 *     @type string          $requested_authn_context_source `default` or the source name.
 *     @type bool            $authn_context_ignored          Whether the setting holds a value that is not understood.
 * }
 */
function sign_in_request_profile( array $config ) {
	$sp       = is_array( $config['sp'] ?? null ) ? $config['sp'] : array();
	$security = is_array( $config['security'] ?? null ) ? $config['security'] : array();
	$format   = isset( $sp['NameIDFormat'] ) && is_string( $sp['NameIDFormat'] ) && '' !== $sp['NameIDFormat'] ? $sp['NameIDFormat'] : 'urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified';

	// php-saml's own default when no `requestedAuthnContext` key reaches it is on.
	$authn = array_key_exists( 'requestedAuthnContext', $security ) ? $security['requestedAuthnContext'] : true;

	if ( is_array( $authn ) ) {
		$shown = array_map( static fn( $uri ) => terminal_safe( (string) $uri ), array_values( $authn ) );
	} else {
		$shown = false === $authn ? 'none' : 'default';
	}

	$raw = env( 'VIP_SAML_REQUESTED_AUTHN_CONTEXT' );
	$raw = '' === $raw ? null : $raw; // Empty is not set, as in Config\requested_authn_context().

	return array(
		'nameid_policy_format'           => terminal_safe( $format ),
		'nameid_format_source'           => null === env( 'VIP_SAML_NAMEID_FORMAT' ) ? 'default' : ( env_source( 'VIP_SAML_NAMEID_FORMAT' ) ?? 'vip_simple_saml_config_source' ),
		'requested_authn_context'        => $shown,
		'requested_authn_context_source' => null === $raw ? 'default' : ( env_source( 'VIP_SAML_REQUESTED_AUTHN_CONTEXT' ) ?? 'vip_simple_saml_config_source' ),
		'authn_context_ignored'          => null !== $raw && null === parse_requested_authn_context( $raw ),
	);
}

/**
 * A URL or path from a setting, made safe to report. One deliberate rule,
 * with no attempt to guess where a host starts:
 *
 * - Any @ anywhere in the value (before the query, or inside what looks
 *   like a query or fragment), or a lookalike (has_at_sign()): a user name
 *   or password may be there, and a
 *   raw /, ?, #, or \ in a password makes the authority impossible to find
 *   with certainty. Print the scheme, when it is http:// or https://, and
 *   [redacted] for everything else. Never a host read from text that might
 *   be a password.
 * - A %, &, or \ in the authority (authority_has_escape()): an escaped or
 *   encoded @ there (&commat;, %25%34%30, \x40, \u0040, overlong %C1%80)
 *   reads as one to a person, so it is redacted the same way rather than
 *   guessed at (SEC-P3).
 * - Otherwise there is no user name or password. A query string or
 *   fragment, which can hold a token, is replaced with ?[redacted] or
 *   #[redacted]; the rest prints unchanged.
 *
 * This over-redacts URLs with an @ in the path or query (an email address
 * as a login hint), which is the safe direction: the host they really use
 * is never misreported. The value is only displayed; every decision reads
 * the original setting.
 *
 * @param string $url URL or path.
 * @return string
 */
function redact_userinfo( $url ) {
	$url = (string) $url;

	if ( has_at_sign( $url ) || authority_has_escape( $url ) ) {
		return ( 1 === preg_match( '~^https?://~i', $url, $m ) ? $m[0] : '' ) . '[redacted]';
	}

	$hash  = strpos( $url, '#' );
	$shown = false === $hash ? $url : substr( $url, 0, $hash );
	$query = strpos( $shown, '?' );

	if ( false !== $query ) {
		$shown = substr( $shown, 0, $query ) . '?[redacted]';
	}

	return false === $hash ? $shown : $shown . '#[redacted]';
}

/**
 * Whether a setting value holds an @, or text that reads as one: %40 (any
 * case), U+FF20 FULLWIDTH COMMERCIAL AT (typed by CJK input methods in
 * full-width mode), or U+FE6B SMALL COMMERCIAL AT. A lookalike does not
 * make a working credential URL, but the user still typed a password
 * there, so it is redacted the same way (009-R2-2). Byte comparison, so
 * invalid UTF-8 cannot hide one.
 *
 * Also the encoded forms of @ (SEC-F2): percent-encoded any number of
 * times (%2540, %252540), an HTML character reference with or without
 * leading zeros or the closing semicolon (&#64;, &#064, &#x40;, &#X0040;),
 * and the non-standard %u0040.
 *
 * And a backslash escape of @ anywhere in the value:
 * \x40, \x040, \x{40}, \u0040, \u{40}, any case. Most languages read
 * \x40 as two hex digits and \u0040 as four, so a digit after one does
 * not change it. The octal escapes \100 (C, PHP, Python) and \0100 (echo -e,
 * printf %b, Java regex) count too, with any leading zeros and with the
 * same rule for a digit after them: \1000 reads as @0. \101 is an A.
 * authority_has_escape() catches one in the authority, but
 * a raw / in the password ends the authority early: https://u:12345/\x40h/
 * has the authority u:12345, which printed in 0.5.1.
 *
 * Known gap (contrived, info): the escapes \U00000040, \N{COMMERCIAL AT},
 * \N{U+40} and \o{100} are not recognized, so after a raw / in the password
 * they are accepted (followup 39c). Inside the authority, the backslash rule
 * of authority_has_escape() still redacts them.
 *
 * @param string $value Setting value.
 * @return bool
 */
function has_at_sign( $value ) {
	$value = (string) $value;

	return false !== strpos( $value, '@' )
		|| false !== stripos( $value, '%40' )
		|| false !== strpos( $value, "\u{FF20}" )
		|| false !== strpos( $value, "\u{FE6B}" )
		|| 1 === preg_match( '/%(?:25)+40|%u0*40(?![0-9a-f])|&#0*64(?![0-9])|&#x0*40(?![0-9a-f])/i', $value )
		|| 1 === preg_match( '/\\\\(?:x0*40|x\\{0*40\\}|u0040|u\\{0*40\\}|0*100)/i', $value );
}

/**
 * Whether the authority of a URL-shaped value holds a %, &, or \ (SEC-P3).
 * The authority is everything after the scheme's colon and any slashes up
 * to the next /; a ? or # does not end it, because a raw one in a password
 * would. A scheme-relative //authority counts too. No host or port needs
 * one of these characters, but an encoded or escaped @ in a password does,
 * in forms no list can finish: &commat;, %25%34%30, \x40, \u0040, %C1%80.
 *
 * Values with no scheme of two or more characters (a path such as
 * /srv/idp.xml or C:\srv\idp.xml) have no authority. The characters in a
 * path, query, or fragment do not count.
 *
 * @param string $value Setting value.
 * @return bool
 */
function authority_has_escape( $value ) {
	if ( 1 !== preg_match( '~^(?://|[^:/]{2,}:/*)([^/]*)~', (string) $value, $m ) ) {
		return false;
	}

	return false !== strpbrk( $m[1], '%&\\' );
}

/**
 * Upstream's SSO Base URL setting (sso_sp_base) when it is set to something
 * other than the SP's own home URL; '' otherwise. Upstream's UI builder
 * takes the ACS URL and SP entity ID from it.
 *
 * Read from the option upstream stores it in (a network option in network
 * mode, as Admin\get_sso_settings() does), not through that accessor: in
 * network mode get_sso_settings() computes its default with
 * get_home_url( main site ), a switch_to_blog() on every call. An unset
 * option means the default, which is the SP root, so '' is equivalent.
 *
 * The value comes from Config\stored_sp_base(), past the read filter that
 * turns a stored '' into the default, so a stored blank is
 * '' here too.
 *
 * @param string $sp_root The SP's own home URL, Config\sp_home_url( '/' ).
 * @param mixed  $stored  The stored value, already read; false when none.
 * @return string
 */
function custom_sso_base( $sp_root, $stored = false ) {
	$base = is_string( $stored ) ? trim( $stored ) : '';

	if ( '' === $base || untrailingslashit( $base ) === untrailingslashit( $sp_root ) ) {
		return '';
	}

	return $base;
}

/**
 * sp_keypair: Config\harden() applies the SP keypair only when both halves
 * are set and ignores one without the other. Catch that, and check the pair
 * that is in use parses, is in date, and belongs together.
 *
 * @param array $config    Built config (may be empty).
 * @param int   $now       Current Unix time.
 * @param int   $warn_days Expiry warning window.
 * @return array
 */
function check_sp_keypair( array $config, $now, $warn_days ) {
	$env_cert = normalize_pem( env( 'VIP_SAML_SP_CERT' ) );
	$env_key  = normalize_pem( env( 'VIP_SAML_SP_KEY' ) );

	if ( $env_cert && ! $env_key ) {
		return check( 'sp_keypair', 'fail', 'VIP_SAML_SP_CERT is set without VIP_SAML_SP_KEY; the certificate is ignored.' );
	}

	if ( $env_key && ! $env_cert ) {
		return check( 'sp_keypair', 'fail', 'VIP_SAML_SP_KEY is set without VIP_SAML_SP_CERT; the key is ignored.' );
	}

	// A keypair from env, or one a vip_simple_saml_settings filter supplied.
	$cert     = $env_cert ? $env_cert : config_text( $config['sp']['x509cert'] ?? '' );
	$key      = $env_key ? $env_key : config_text( $config['sp']['privateKey'] ?? '' );
	$not_text = array_filter(
		array(
			null === $cert ? not_text( 'The SP certificate' ) : '',
			null === $key ? not_text( 'The SP private key' ) : '',
		)
	);

	if ( $not_text ) {
		return check( 'sp_keypair', 'fail', implode( ' ', $not_text ) );
	}

	if ( '' === $cert && '' === $key ) {
		return check_managed_sp_key( $config, $now, $warn_days );
	}

	if ( '' === $cert || '' === $key ) {
		return check( 'sp_keypair', 'fail', 'The final SAML settings carry only one half of the SP keypair.' );
	}

	$detail = array_filter(
		array(
			'cert_source' => env_source( 'VIP_SAML_SP_CERT' ),
			'key_source'  => env_source( 'VIP_SAML_SP_KEY' ),
		)
	);

	$info = cert_info( $cert, $now );

	if ( null === $info ) {
		return check( 'sp_keypair', 'fail', 'The SP certificate does not parse.', $detail );
	}

	$detail = array_merge( public_cert_info( $info ), $detail );
	$fails  = array();
	$warns  = array();

	if ( $info['expired'] ) {
		$fails[] = sprintf( 'SP certificate expired on %s.', $info['expires_on'] );
	} elseif ( $info['days_left'] <= $warn_days ) {
		$warns[] = sprintf( 'SP certificate expires on %s (%s).', $info['expires_on'], days( $info['days_left'] ) );
	}

	$match = key_matches_cert( $key, $cert );

	if ( null === $match ) {
		$fails[] = 'The SP private key does not parse.';
	} elseif ( false === $match ) {
		$fails[] = 'The SP private key does not match the SP certificate.';
	}

	return resolve(
		'sp_keypair',
		$fails,
		$warns,
		sprintf( 'SP certificate and key match; the certificate is valid until %s (%s).', $info['expires_on'], days( $info['days_left'] ) ),
		$detail
	);
}

/**
 * sp_keypair when no operator keypair is set: the two managed keypairs, the
 * decrypt-only encryption keypair and the sign-only signing
 * keypair, both through SpKey. Read-only: it never makes a
 * keypair (that happens on the first SP metadata request or `wp vip-sso sp-key
 * rotate`) and never prints a key, sealed or not. Fails when either record
 * cannot be used: an identity provider that encrypts would be refused, or
 * requests would go out unsigned to one that requires them signed.
 *
 * `detail.sp_key` describes the encryption keypair as in 0.15.0;
 * `detail.sp_signing_key` the signing one (`source` `disabled` when
 * VIP_SAML_SIGN_REQUESTS is false).
 *
 * @param array $config    Built config (may be empty).
 * @param int   $now       Current Unix time.
 * @param int   $warn_days Expiry warning window.
 * @return array
 */
function check_managed_sp_key( array $config, $now, $warn_days ) {
	$encryption = managed_key_findings( sp_key_inspect( $config, $now ), $now, $warn_days, 'encryption' );
	$signing    = managed_key_findings( sp_key_inspect( $config, $now, SP_KEY_USE_SIGNING ), $now, $warn_days, 'signing' );
	$detail     = array(
		'sp_key'         => $encryption['detail'],
		'sp_signing_key' => $signing['detail'],
	);

	if ( 'none' === $encryption['detail']['source'] && in_array( $signing['detail']['source'], array( 'none', 'disabled' ), true ) ) {
		return check(
			'sp_keypair',
			'skip',
			'No SP certificate and key are set. VIP SSO makes an encryption keypair the first time the SP metadata is requested, and a separate signing keypair with it'
				. ( 'disabled' === $signing['detail']['source'] ? ' unless request signing is off (VIP_SAML_SIGN_REQUESTS is false, as here)' : '' )
				. ', so an identity provider that encrypts assertions or requires signed requests by default can sign people in; until then none is published.',
			$detail
		);
	}

	$summaries = array_filter( array( $encryption['summary'], $signing['summary'] ) );

	return resolve(
		'sp_keypair',
		array_merge( $encryption['fails'], $signing['fails'] ),
		array_merge( $encryption['warns'], $signing['warns'] ),
		implode( ' ', $summaries ),
		$detail
	);
}

/**
 * What sp_keypair says about one managed keypair.
 *
 * @param array  $info      SpKey\inspect() of it.
 * @param int    $now       Current Unix time.
 * @param int    $warn_days Expiry warning window.
 * @param string $purpose   `encryption` or `signing`.
 * @return array{fails: string[], warns: string[], summary: string|null, detail: array} `summary` null when there is no pass message for it: not made yet, or failing.
 */
function managed_key_findings( array $info, $now, $warn_days, string $purpose ): array {
	$signing = 'signing' === $purpose;
	$out     = array(
		'fails'   => array(),
		'warns'   => array(),
		'summary' => null,
		'detail'  => array( 'source' => $info['source'] ),
	);

	if ( 'none' === $info['source'] && 'failed' === ( $info['state'] ?? '' ) ) {
		// Red team 0.15.1 PR-02: the last attempt to make the keypair failed
		// (generate_failed or seal_failed), so there is none to use.
		$out['detail']['reason'] = 'generation_failed';
		$out['fails'][]          = $signing
			? 'The managed SP signing keypair could not be made (OpenSSL or libsodium failed; the audit log has an sp_signing_key_unavailable line). Requests go out unsigned, and an identity provider that requires signed requests refuses them; nothing is ever signed with the encryption key. Fix the cause, then run wp vip-sso sp-key rotate --use=signing and give the identity provider the new SP metadata.'
			: 'The managed SP encryption keypair could not be made (OpenSSL or libsodium failed; the audit log has an sp_key_unavailable line), so no encrypted sign-in can be decrypted. Fix the cause, then run wp vip-sso sp-key rotate and give the identity provider the new SP metadata.';

		return $out;
	}

	if ( 'none' === $info['source'] ) {
		return $out;
	}

	if ( 'disabled' === $info['source'] ) {
		$out['summary'] = 'Request signing is off (VIP_SAML_SIGN_REQUESTS is false): requests are not signed and no signing key is published.';

		return $out;
	}

	$name   = $signing ? 'managed SP signing keypair' : 'managed SP encryption keypair';
	$effect = $signing
		? 'so requests go out unsigned and an identity provider that requires signed requests (Keycloak by default) refuses them; nothing is ever signed with the encryption key'
		: 'so no encrypted sign-in can be decrypted';

	$out['detail'] = array(
		'source'             => 'managed',
		'sealed_with'        => 'wp_salt(auth)',
		'fingerprint_sha256' => $info['fingerprint'],
	);

	if ( 'ok' !== $info['state'] ) {
		$out['detail']['reason'] = 'record_invalid'; // Verify 0.15.0 r1 F-09: the JSON says which failure, as `sp-key status` does.
		$out['fails'][]          = sprintf( 'The %s is stored in a form VIP SSO cannot read, %s. Run wp vip-sso sp-key rotate%s, then give the identity provider the new SP metadata.', $name, $effect, $signing ? ' --use=signing' : '' );

		return $out;
	}

	if ( ! empty( $info['shared'] ) ) {
		$out['detail']['reason'] = 'shared_certificate';
		$out['fails'][]          = 'The managed SP signing certificate is also an encryption certificate (an altered record), so it is never used or published: requests go out unsigned, and an identity provider that requires signed requests refuses them; nothing is ever signed with the encryption key. Run wp vip-sso sp-key rotate --use=signing, then give the identity provider the new SP metadata.';

		return $out;
	}

	if ( ! $info['openable'] ) {
		$out['detail']['reason'] = 'cannot_be_opened';
		$out['fails'][]          = $signing
			? 'The managed SP signing key cannot be opened: the WordPress salts changed since it was made, or libsodium is unavailable. Requests go out unsigned, and an identity provider that requires signed requests refuses them; nothing is ever signed with the encryption key. Run wp vip-sso sp-key rotate --use=signing, then give the identity provider the new SP metadata.'
			: 'The managed SP encryption key cannot be opened: the WordPress salts changed since it was made, or libsodium is unavailable. Encrypted sign-ins are refused (decryption_failed). Run wp vip-sso sp-key rotate, then give the identity provider the new SP metadata.';

		return $out;
	}

	$days_left = days_between( $now, $info['not_after'] );

	$out['detail'] = array_merge(
		$out['detail'],
		array(
			'created'   => gmdate( 'Y-m-d', $info['created'] ),
			'not_after' => gmdate( 'Y-m-d\TH:i:s\Z', $info['not_after'] ),
			'days_left' => $days_left,
			'decrypts'  => ! $signing,
			'signs'     => $signing,
		)
	);

	if ( $info['previous_until'] > 0 ) {
		$out['detail']['previous_until']              = gmdate( 'Y-m-d', $info['previous_until'] );
		$out['detail']['previous_fingerprint_sha256'] = $info['previous_fingerprint'];
	}

	$label  = $signing ? 'signing' : 'encryption';
	$rotate = $signing ? 'wp vip-sso sp-key rotate --use=signing' : 'wp vip-sso sp-key rotate';

	if ( $info['not_after'] <= $now ) {
		$out['fails'][] = sprintf( 'The managed SP %s certificate expired on %s. Run %s and give the identity provider the new SP metadata.', $label, gmdate( 'Y-m-d', $info['not_after'] ), $rotate );
	} elseif ( $days_left <= $warn_days ) {
		$out['warns'][] = sprintf( 'The managed SP %s certificate expires on %s (%s). Run %s and give the identity provider the new SP metadata.', $label, gmdate( 'Y-m-d', $info['not_after'] ), days( $days_left ), $rotate );
	}

	$out['summary'] = $signing
		? sprintf( 'Managed SP signing keypair (signs requests with RSA-SHA256, never decrypts); the certificate is valid until %s.', gmdate( 'Y-m-d', $info['not_after'] ) )
		: sprintf( 'Managed SP encryption keypair (decrypts only, never signs); the certificate is valid until %s.', gmdate( 'Y-m-d', $info['not_after'] ) );

	return $out;
}

/**
 * Whether a private key belongs to a certificate.
 *
 * @param string $key  Key, PEM or bare base64 body.
 * @param string $cert Certificate, PEM or bare base64 body.
 * @return bool|null Null when the key does not parse.
 */
function key_matches_cert( $key, $cert ) {
	$x509 = read_cert( $cert );
	// @ - an unparseable key raises a PHP warning naming nothing secret, but
	// the result is reported as a check, not as a warning on stderr.
	$pkey = @openssl_pkey_get_private( \OneLogin\Saml2\Utils::formatPrivateKey( normalize_pem( $key ) ) ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged

	drain_openssl_errors();

	if ( false === $pkey ) {
		return null;
	}

	return false !== $x509 && openssl_x509_check_private_key( $x509, $pkey );
}

/**
 * signature_policy: the effective wantAssertionsSigned, as php-saml will
 * apply it, read from the validated settings rather than from any default
 * known here, so it follows whatever Config\harden() decides. php-saml
 * enforces it, and the destination, audience, and conditions checks, only
 * in strict mode, so strict mode off fails the check whatever the signing
 * settings say.
 *
 * The signature mode: `assertion` when wantAssertionsSigned
 * is on (the Assertion itself must be signed), `covering` when it is off (a
 * verified signature on the Response or the Assertion that covers the one
 * assertion). `covering` is the default and passes. It is a warning only
 * when VIP_SAML_WANT_ASSERTIONS_SIGNED chose `assertion` and code left
 * wantAssertionsSigned off. The covering floor
 * (Security\require_covering_signature()) runs in both modes, whatever any
 * filter does, and `signature_floor` says so. Config\harden() turns strict on and debug off; only code
 * that runs after it, such as a vip_simple_saml_settings filter, can undo
 * that. Either one fails the check (debug:).
 *
 * @param \OneLogin\Saml2\Settings|null $settings Validated settings.
 * @param array                         $config   Built config.
 * @return array
 */
function check_signature_policy( $settings, array $config = array() ) {
	if ( null === $settings ) {
		return check( 'signature_policy', 'skip', 'No valid SSO configuration to check.' );
	}

	$security = $settings->getSecurityData();
	$decided  = SIGNATURE_MODE_COVERING !== parse_want_assertions_signed( env( 'VIP_SAML_WANT_ASSERTIONS_SIGNED' ) );
	$detail   = array(
		'want_assertions_signed' => ! empty( $security['wantAssertionsSigned'] ),
		'signature_mode'         => ! empty( $security['wantAssertionsSigned'] ) ? SIGNATURE_MODE_ASSERTION : SIGNATURE_MODE_COVERING,
		'signature_floor'        => true,
		'want_messages_signed'   => ! empty( $security['wantMessagesSigned'] ),
		'source'                 => want_assertions_signed_source( $config, ! empty( $security['wantAssertionsSigned'] ) ),
		'strict'                 => (bool) $settings->isStrict(),
		'debug'                  => (bool) $settings->isDebugActive(),
	);
	$fails    = array();
	$warns    = array();

	if ( ! $detail['strict'] ) {
		$fails[] = 'Strict mode is off in the final SAML settings, usually set by a vip_simple_saml_settings filter: php-saml does not enforce signed assertions, destination, audience, or conditions.';
	}

	if ( $decided && ! $detail['want_assertions_signed'] ) {
		$warns[] = 'VIP_SAML_WANT_ASSERTIONS_SIGNED requires the assertion itself to be signed, but the final SAML settings do not (wantAssertionsSigned is false), usually because a filter turned it off: a sign-in response is accepted when only the outer response is signed. VIP SSO still requires that signature to cover the one assertion.';
	}

	// E3: VIP_SAML_WANT_MESSAGES_SIGNED is one-way. A layer that tried to
	// turn it off was refused; name it so the code can be removed.
	$refused = refused_security()['VIP_SAML_WANT_MESSAGES_SIGNED'] ?? null;

	if ( null !== $refused ) {
		$detail['want_messages_signed_refused_by'] = $refused;
		$warns[]                                   = sprintf( 'A %s filter tried to turn off wantMessagesSigned, which VIP_SAML_WANT_MESSAGES_SIGNED requires. VIP SSO kept it on and wrote a config_value_refused audit line. Remove that code.', $refused );
	}

	// A fail, not a warning: with debug on, php-saml
	// prints its validation text itself while it validates a response, before
	// any die handler runs, so the uniform sign-in refusal cannot mask it.
	if ( $detail['debug'] ) {
		$fails[] = 'php-saml debug mode is on in the final SAML settings, usually set by a vip_simple_saml_settings filter: php-saml prints its validation errors (such as the expected issuer and audience) to whoever posts a sign-in response, before VIP SSO can replace them with its uniform refusal. Remove the filter that sets debug.';
	}

	$ok = $detail['want_assertions_signed']
		? 'Signed assertions are required (wantAssertionsSigned is true) and strict mode is on.'
		: 'Signature mode is covering: the identity provider signature on the Response or the Assertion is accepted when it covers the one assertion, and strict mode is on.';

	return resolve( 'signature_policy', $fails, $warns, $ok, $detail );
}

/**
 * Where the effective wantAssertionsSigned comes from. Config\harden() sets
 * it, from VIP_SAML_WANT_ASSERTIONS_SIGNED or its default (the `covering`
 * mode, wantAssertionsSigned false); code can change it afterward. Checked
 * in this order:
 *
 *   1. No value in the built config: php-saml's own default, false,
 *      applies. harden() always sets the key, so when a layer is recorded
 *      for this build it removed the key: "code (<layer> filter, key
 *      removed)". With no layer recorded (finalize() did not run):
 *      "php-saml default".
 *   2. The effective value differs from what the setting (or its default)
 *      decided, and Config\signing_overridden_by() names a layer: "code
 *      (<layer> filter)". The layers are `wpsimplesaml_config` (a `security`
 *      key in the incoming config, from a filter at priority 11 to 19: below
 *      10, upstream's builder replaces it), `vip_simple_saml_settings`, and
 *      `wpsimplesaml_config_late` (a filter after finalize(), recorded by
 *      Config\observe_final()). A layer is credited only when the value
 *      differs, so a record that went stale (a later filter put the value
 *      back, or finalize() was removed) never names the wrong filter.
 *   3. Otherwise the deciding layer: env_source()'s name for the setting, or
 *      "code (vip_simple_saml_config_source filter)" when that filter
 *      supplied the value; "<that name> (ignored value)", or "code
 *      (vip_simple_saml_config_source filter, ignored value)", when harden()
 *      does not understand the value, which keeps the stricter `assertion`
 *      mode; "default" with no value. A value that still disagrees came from
 *      code nothing recorded: "code (filter)".
 *
 * Read only: preflight's build_config() has already run the config chain,
 * so the accessor holds that build's layer, and no audit line is written
 * here.
 *
 * @param array $config    Built config.
 * @param bool  $effective Effective wantAssertionsSigned.
 * @return string
 */
function want_assertions_signed_source( array $config, $effective ) {
	if ( ! isset( $config['security']['wantAssertionsSigned'] ) ) {
		// harden() always sets the key, so a layer recorded for this build
		// removed it; name that layer, not php-saml (SEC-4).
		$removed_by = signing_overridden_by();

		return null === $removed_by ? 'php-saml default' : 'code (' . $removed_by . ' filter, key removed)';
	}

	// Read the setting with harden()'s own parse: `covering` (also the
	// default) leaves wantAssertionsSigned off, and any value it does not
	// understand (a typo such as `disabled`) keeps the strict mode on.
	$value   = env( 'VIP_SAML_WANT_ASSERTIONS_SIGNED' );
	$parsed  = parse_want_assertions_signed( $value );
	$decided = SIGNATURE_MODE_COVERING !== $parsed;
	$differs = $decided !== (bool) $effective;
	$layer   = signing_overridden_by();

	if ( null !== $layer && $differs ) {
		return 'code (' . $layer . ' filter)';
	}

	$env_source = env_source( 'VIP_SAML_WANT_ASSERTIONS_SIGNED' );

	if ( null === $env_source && null !== $value ) {
		// One parenthetical, so an ignored value reads
		// "code (vip_simple_saml_config_source filter, ignored value)".
		return $differs ? 'code (filter)' : 'code (vip_simple_saml_config_source filter' . ( null === $parsed ? ', ignored value)' : ')' );
	}

	if ( null === $env_source ) {
		return $differs ? 'code (filter)' : 'default';
	}

	if ( $differs ) {
		return 'code (filter)';
	}

	return null === $parsed ? $env_source . ' (ignored value)' : $env_source;
}

/** Most sites reject_unsolicited_split() compares with the main site, in site ID order. */
const REJECT_UNSOLICITED_SITES_EXAMINED = 100;

/** Most site IDs the crypto_posture detail lists where the setting differs. */
const REJECT_UNSOLICITED_SITES_LISTED = 20;

/**
 * Whether sites of this network disagree on VIP_SAML_REJECT_UNSOLICITED
 * (red team 0.14.0 VAL-I4): rejects_unsolicited() on the main site and on
 * the first REJECT_UNSOLICITED_SITES_EXAMINED sites by ID, each read after
 * switch_to_blog(). A site where it is off checks nothing at its ACS and
 * accepts a response it did not ask for, whatever the main site does.
 *
 * Only a `vip_simple_saml_config_source` filter can make sites of one
 * request disagree: VIP_SSO_CONFIG, the constant and the environment
 * variables are the same on every site of a process, and the filter is
 * asked only when none of them sets the value. So the walk runs only on a
 * multisite where none of them does (env_source() is null) and a source
 * filter is registered; otherwise this returns null and nothing is switched
 * or read. A constant defined per host in wp-config.php cannot be seen from
 * one request; the guide says the setting must be network-wide.
 *
 * Bounded: one count of the sites, one page of at most
 * REJECT_UNSOLICITED_SITES_EXAMINED IDs and one switch per site examined.
 *
 * @return array{main: bool, examined: int, total: int, differ: int[]}|null
 */
function reject_unsolicited_split() {
	if ( ! is_multisite() || null !== env_source( 'VIP_SAML_REJECT_UNSOLICITED' ) || ! has_filter( 'vip_simple_saml_config_source' ) || ! function_exists( 'get_sites' ) ) {
		return null;
	}

	$main_id = (int) get_main_site_id();
	$on_site = static function ( $site_id ) {
		$switch = (int) get_current_blog_id() !== (int) $site_id;

		if ( $switch ) {
			switch_to_blog( (int) $site_id );
		}

		try {
			return rejects_unsolicited();
		} finally {
			if ( $switch ) {
				restore_current_blog();
			}
		}
	};

	$main  = $on_site( $main_id );
	$total = (int) get_sites( array( 'count' => true ) );
	$ids   = (array) get_sites(
		array(
			'fields'  => 'ids',
			'number'  => REJECT_UNSOLICITED_SITES_EXAMINED,
			'orderby' => 'id',
			'order'   => 'ASC',
		)
	);

	$differ = array();

	foreach ( $ids as $site_id ) {
		if ( (int) $site_id !== $main_id && $on_site( (int) $site_id ) !== $main ) {
			$differ[] = (int) $site_id;
		}
	}

	return array(
		'main'     => $main,
		'examined' => count( $ids ),
		'total'    => max( $total, count( $ids ) ),
		'differ'   => $differ,
	);
}

/**
 * crypto_posture: the signing, digest, encryption, and IdP trust settings
 * php-saml enforces, read from the validated settings. Report-only: it
 * warns on SHA-1 and never fails. SHA-1 can only come from code that runs
 * after Config\harden(), such as a vip_simple_saml_settings filter, or from
 * an IdP trusted by certificate fingerprint, where php-saml hashes the
 * certificate with SHA-1 unless certFingerprintAlgorithm is exactly sha256,
 * sha384, or sha512 (Utils::calculateX509Fingerprint()).
 *
 * The encryption algorithms are reported, not judged.
 *
 * `inbound_algorithm_floor` is the weakest signature and digest algorithm
 * accepted from the identity provider: `sha256`, or `sha1` while the
 * escape hatch VIP_SAML_ALLOW_SHA1 is on, which warns.
 *
 * `reject_unsolicited_sign_in` reports VIP_SAML_REJECT_UNSOLICITED. Whether
 * the identity provider also offers IdP-initiated sign-in (which the
 * setting turns off) is configured at the identity provider and cannot be
 * seen from here, so it is reported, not judged. php-saml's own
 * rejectUnsolicitedResponsesWithInResponseTo warns: with upstream's calls it
 * refuses every SP-initiated sign-in. With VIP_SAML_REJECT_UNSOLICITED on and
 * no persistent object cache (wp_using_ext_object_cache(), a global read and
 * no query) it warns that the sign-in start cap and the hourly audit-line
 * limits need one; the ceiling past which a start is bound
 * by a signed cookie instead of rows is never reached there.
 * With it on and a `True-Client-IP` or
 * `CF-Connecting-IP` header that differs from REMOTE_ADDR it warns that a
 * reverse proxy without request header verification makes every visitor
 * share one sign-in start budget (proxied_without_header_verification(),
 * red team 0.13.1 VAL-02). On a multisite network it warns when sites of the
 * network disagree on VIP_SAML_REJECT_UNSOLICITED
 * (reject_unsolicited_split(), red team 0.14.0 VAL-I4).
 *
 * `allow_unauthenticated_cbc` reports the escape hatch
 * VIP_SAML_ALLOW_UNAUTHENTICATED_CBC (E1) and warns while it
 * is on, with `allow_unauthenticated_cbc_source` naming where it was set
 * (a Dashboard variable lowers this protection without a deploy). See
 * encryption_posture() for it, the settings that are set but not applied
 * (E2), and the E3 refusals.
 *
 * `allow_missing_audience` reports the escape hatch
 * VIP_SAML_ALLOW_MISSING_AUDIENCE and warns while it is on, with the fix:
 * the identity provider should always send an AudienceRestriction and a
 * bearer Recipient (src/audience-binding.php refuses a sign-in without them).
 *
 * @param \OneLogin\Saml2\Settings|null $settings Validated settings, which
 *                                                carry php-saml's defaults.
 * @return array
 */
function check_crypto_posture( $settings ) {
	if ( null === $settings ) {
		return check( 'crypto_posture', 'skip', 'No valid SSO configuration to check.' );
	}

	$security = $settings->getSecurityData();
	$idp      = $settings->getIdPData();
	$signing  = (string) config_text( $security['signatureAlgorithm'] ?? '' );
	$digest   = (string) config_text( $security['digestAlgorithm'] ?? '' );
	$by_cert  = ! empty( $idp['x509cert'] ) || ! empty( $idp['x509certMulti']['signing'] );
	$detail   = array(
		'signature_algorithm'          => $signing,
		'digest_algorithm'             => $digest,
		'want_assertions_encrypted'    => ! empty( $security['wantAssertionsEncrypted'] ),
		'want_name_id_encrypted'       => ! empty( $security['wantNameIdEncrypted'] ),
		'require_aes_gcm'              => env_bool( 'VIP_SAML_REQUIRE_AES_GCM' ),
		'reject_unsolicited_responses' => ! empty( $security['rejectUnsolicitedResponsesWithInResponseTo'] ),
		'reject_unsolicited_sign_in'   => rejects_unsolicited(),
		'allow_missing_audience'       => allows_missing_audience(),
		'allow_unauthenticated_cbc'    => allows_unauthenticated_cbc(),
		'idp_trust'                    => $by_cert ? 'certificate' : 'fingerprint',
		'inbound_algorithm_floor'      => allows_sha1() ? 'sha1' : 'sha256',
	);
	$warns    = array();

	// php-saml applies this only when it is given no request ID, and then
	// refuses every Response that answers one. Upstream never passes the ID,
	// so the flag refuses SP-initiated sign-in and lets IdP-initiated through
	// (src/sign-in-binding.php). VIP_SAML_REJECT_UNSOLICITED is the control.
	if ( $detail['reject_unsolicited_responses'] ) {
		$warns[] = 'rejectUnsolicitedResponsesWithInResponseTo is on in the final SAML settings, usually by a vip_simple_saml_settings filter. Upstream passes no request ID, so it refuses every SP-initiated sign-in. Turn it off and use VIP_SAML_REJECT_UNSOLICITED instead.';
	}

	// The cap on sign-in starts and the hourly audit line limits count in
	// the object cache (Security\sign_in_start_budget(),
	// Security\audit_line_recently_written()). Without a persistent one
	// neither holds across requests. A global read, no query.
	if ( $detail['reject_unsolicited_sign_in'] && ( ! function_exists( 'wp_using_ext_object_cache' ) || ! wp_using_ext_object_cache() ) ) {
		$warns[] = 'VIP_SAML_REJECT_UNSOLICITED is on, but this site has no persistent object cache, so the sign-in start cap and the hourly audit-line limits need one and do not apply: every sign-in start writes its option rows (none is bound by the signed cookie used past the ceiling), and a repeated audit line is written on every request. Every VIP Platform environment has a persistent object cache; add one.';
	}

	// The per-client sign-in start budget keys on REMOTE_ADDR only
	// (Security\sign_in_start_client_key()). A client-address header that
	// differs from it means a reverse proxy in front of the VIP edge without
	// request header verification: every visitor shares the proxy's budget.
	// The headers are read only to compare, never to key.
	$proxy = proxied_without_header_verification();

	if ( $detail['reject_unsolicited_sign_in'] && '' !== $proxy ) {
		$warns[] = 'VIP_SAML_REJECT_UNSOLICITED is on, and this request carries ' . $proxy . ' with an address other than REMOTE_ADDR: a reverse proxy is in front of the site without VIP\'s request header verification, so REMOTE_ADDR is the proxy and every visitor shares one sign-in start budget (' . sign_in_start_client_budget() . ' a minute). Configure request header verification (https://docs.wpvip.com/reverse-proxy/configure/request-header-verification/), or key the budget with the vip_sso_sign_in_start_client_key filter.';
	}

	// Sites of one network must agree on the setting (red team 0.14.0
	// VAL-I4): a site where it is off accepts a response it did not ask for.
	$split = reject_unsolicited_split();

	// The detail says how many sites were compared; past the first
	// REJECT_UNSOLICITED_SITES_EXAMINED none is, and that alone is no warning.
	if ( null !== $split ) {
		$detail['reject_unsolicited_sites_examined'] = $split['examined'];
		$detail['reject_unsolicited_sites_total']    = $split['total'];
		$detail['reject_unsolicited_differs_on']     = array_slice( $split['differ'], 0, REJECT_UNSOLICITED_SITES_LISTED );

		if ( array() !== $split['differ'] ) {
			$warns[] = sprintf(
				'VIP_SAML_REJECT_UNSOLICITED is %1$s on the main site and %2$s on %3$d of the %4$d sites examined (of %5$d), set by a vip_simple_saml_config_source filter that answers per site. It must be the same on every site of a network: a site where it is off accepts a sign-in response it did not ask for. Set it for the whole network with the constant, VIP_SSO_CONFIG or the environment variable. detail.reject_unsolicited_differs_on lists the sites (at most %6$d).',
				$split['main'] ? 'on' : 'off',
				$split['main'] ? 'off' : 'on',
				count( $split['differ'] ),
				$split['examined'],
				$split['total'],
				REJECT_UNSOLICITED_SITES_LISTED
			);
		}
	}

	// The binding of an assertion to this site (src/audience-binding.php).
	if ( $detail['allow_missing_audience'] ) {
		$warns[] = 'VIP_SAML_ALLOW_MISSING_AUDIENCE is on: a sign-in assertion with no Audience naming this site, or no bearer Recipient, is accepted, so an assertion the identity provider issued for another service can sign in here. Configure the identity provider to always send an AudienceRestriction with this SP entity ID and a Recipient with this ACS URL, then remove the setting.';
	}

	$warns = array_merge( $warns, encryption_posture( $settings, $detail ) );

	if ( in_array( $signing, array( \RobRichards\XMLSecLibs\XMLSecurityKey::RSA_SHA1, \RobRichards\XMLSecLibs\XMLSecurityKey::DSA_SHA1 ), true ) ) {
		$warns[] = 'SHA-1 is configured for signing in the final SAML settings, usually by a vip_simple_saml_settings filter. Use SHA-256.';
	}

	if ( \RobRichards\XMLSecLibs\XMLSecurityDSig::SHA1 === $digest ) {
		$warns[] = 'SHA-1 is configured for digests in the final SAML settings, usually by a vip_simple_saml_settings filter. Use SHA-256.';
	}

	// The floor on what the identity provider sends.
	if ( 'sha1' === $detail['inbound_algorithm_floor'] ) {
		$warns[] = 'VIP_SAML_ALLOW_SHA1 is on, so messages from the identity provider signed with RSA-SHA1 or SHA-1 digests are accepted. Switch the identity provider to SHA-256, then remove it.';
	}

	if ( ! $by_cert ) {
		$algorithm = config_text( $idp['certFingerprintAlgorithm'] ?? '' );

		$detail['fingerprint_algorithm'] = null === $algorithm ? '' : $algorithm;

		if ( ! in_array( $algorithm, array( 'sha256', 'sha384', 'sha512' ), true ) ) {
			$warns[] = 'The IdP is trusted by a SHA-1 certificate fingerprint. Configure the IdP signing certificate instead.';
		}
	}

	return resolve( 'crypto_posture', array(), $warns, 'Signature and digest algorithms are SHA-256 or stronger.', $detail );
}

/**
 * The client-address header of this request that names another address than
 * REMOTE_ADDR, `True-Client-IP` or `CF-Connecting-IP`, or '' (red team 0.13.1
 * VAL-02). On the VIP Platform REMOTE_ADDR is the client: the edge sets it,
 * and behind a customer reverse proxy VIP's request header verification
 * rewrites it before WordPress loads. Without that verification REMOTE_ADDR
 * is the proxy's address, and such a header is usually the proxy's claim of
 * the client. Compared only, never trusted. A WP-CLI run has no request
 * headers, so this speaks only when preflight runs in a web request.
 *
 * @return string The header's name, or ''.
 */
function proxied_without_header_verification() {
	$remote = isset( $_SERVER['REMOTE_ADDR'] ) ? trim( (string) $_SERVER['REMOTE_ADDR'] ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized, WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPressVIPMinimum.Variables.ServerVariables.UserControlledHeaders, WordPressVIPMinimum.Variables.RestrictedVariables.cache_constraints___SERVER__REMOTE_ADDR__ -- compared only, never stored or echoed.

	$headers = array(
		'HTTP_TRUE_CLIENT_IP'   => 'True-Client-IP',
		'HTTP_CF_CONNECTING_IP' => 'CF-Connecting-IP',
	);

	foreach ( $headers as $key => $name ) {
		$value = isset( $_SERVER[ $key ] ) ? trim( (string) $_SERVER[ $key ] ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized, WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPressVIPMinimum.Variables.ServerVariables.UserControlledHeaders -- compared with REMOTE_ADDR only; never used as an address, stored or echoed.

		if ( '' !== $value && $value !== $remote ) {
			return $name;
		}
	}

	return '';
}

/**
 * The encryption half of crypto_posture: adds to $detail
 * and returns the warnings.
 *
 * - E1: VIP_SAML_ALLOW_UNAUTHENTICATED_CBC on warns with the fix, and says
 *   so when VIP_SAML_REQUIRE_AES_GCM is also on, because GCM wins and the
 *   hatch then has no effect. `allow_unauthenticated_cbc_source` names the
 *   constant, VIP_SSO_CONFIG key, or environment variable.
 * - E2: VIP_SAML_WANT_ASSERTIONS_ENCRYPTED is on but the final settings do
 *   not require encrypted assertions (Config\harden() applies it only with
 *   the SP keypair from VIP_SAML_SP_CERT and VIP_SAML_SP_KEY): warn. A
 *   REQUIRE_AES_GCM or ALLOW_UNAUTHENTICATED_CBC setting with no SP keypair
 *   at all is inert (nothing is decrypted): an entry in `detail.notes`, not
 *   a warning.
 * - E3: a layer that tried to turn off `wantAssertionsEncrypted` was
 *   refused: `want_assertions_encrypted_refused_by` and a warning.
 *
 * The settings are read from the environment and the final settings; no
 * option is read.
 *
 * @param \OneLogin\Saml2\Settings $settings Validated settings.
 * @param array                     $detail   crypto_posture detail; extended.
 * @return string[] Warnings.
 */
function encryption_posture( $settings, array &$detail ) {
	$warns   = array();
	$notes   = array();
	$sp      = $settings->getSPData();
	$env_set = normalize_pem( env( 'VIP_SAML_SP_CERT' ) ) && normalize_pem( env( 'VIP_SAML_SP_KEY' ) );
	$keypair = $env_set || ( '' !== (string) config_text( $sp['x509cert'] ?? '' ) && '' !== (string) config_text( $sp['privateKey'] ?? '' ) );
	// The managed keypair decrypts but is not an SP keypair for E2: it never turns the encryption requirement on.
	$decrypts = $keypair || 'managed' === sp_key_inspect( array( 'sp' => $sp ), time() )['source'];

	if ( $detail['allow_unauthenticated_cbc'] ) {
		$detail['allow_unauthenticated_cbc_source'] = (string) env_source( 'VIP_SAML_ALLOW_UNAUTHENTICATED_CBC' );
	}

	// With no SP keypair nothing is decrypted, so the hatch lowers nothing:
	// the note below is all it gets (V1-02).
	if ( $detail['allow_unauthenticated_cbc'] && $decrypts ) {
		$warn = 'VIP_SAML_ALLOW_UNAUTHENTICATED_CBC is on: an encrypted sign-in response whose AES-CBC content is not covered by a Response signature is decrypted, which restores the timing risk of altered ciphertext. Have the identity provider sign the whole Response or encrypt with AES-GCM, then remove the setting.';

		if ( $detail['require_aes_gcm'] ) {
			$warn .= ' VIP_SAML_REQUIRE_AES_GCM is also on and wins, so the setting has no effect.';
		}

		$warns[] = $warn;
	}

	if ( env_bool( 'VIP_SAML_WANT_ASSERTIONS_ENCRYPTED' ) && ! $detail['want_assertions_encrypted'] ) {
		// Worded by cause (V1-01): no keypair, a keypair only a filter
		// supplied, or a keypair from the settings and code that turned
		// the requirement off after VIP SSO built it.
		if ( ! $keypair ) {
			$warns[] = 'VIP_SAML_WANT_ASSERTIONS_ENCRYPTED is on but encrypted assertions are not being required: VIP SSO applies it only with the SP certificate and key from VIP_SAML_SP_CERT and VIP_SAML_SP_KEY. Set both.';
		} elseif ( ! $env_set ) {
			$warns[] = 'VIP_SAML_WANT_ASSERTIONS_ENCRYPTED is on but encrypted assertions are not being required: the SP keypair comes from a filter, and VIP SSO applies the setting only with the SP certificate and key from VIP_SAML_SP_CERT and VIP_SAML_SP_KEY. Set both.';
		} else {
			$warns[] = 'VIP_SAML_WANT_ASSERTIONS_ENCRYPTED is on and the SP keypair is set, but the final SAML settings do not require encrypted assertions: code that runs after VIP SSO, such as a wpsimplesaml_config filter at PHP_INT_MAX, turned it off, and VIP SSO cannot put it back. Find and remove that filter.';
		}
	}

	if ( ! $decrypts ) {
		foreach ( array(
			'VIP_SAML_REQUIRE_AES_GCM'           => $detail['require_aes_gcm'],
			'VIP_SAML_ALLOW_UNAUTHENTICATED_CBC' => $detail['allow_unauthenticated_cbc'],
		) as $name => $on ) {
			if ( $on ) {
				$notes[] = sprintf( '%s is set but has no effect: without the SP certificate and key (VIP_SAML_SP_CERT and VIP_SAML_SP_KEY) no assertion is decrypted.', $name );
			}
		}
	}

	$refused = refused_security()['VIP_SAML_WANT_ASSERTIONS_ENCRYPTED'] ?? null;

	if ( null !== $refused ) {
		$detail['want_assertions_encrypted_refused_by'] = $refused;
		$warns[]                                        = sprintf( 'A %s filter tried to turn off wantAssertionsEncrypted, which VIP_SAML_WANT_ASSERTIONS_ENCRYPTED requires. VIP SSO kept it on and wrote a config_value_refused audit line. Remove that code.', $refused );
	}

	if ( $notes ) {
		$detail['notes'] = $notes;
	}

	return $warns;
}

/**
 * role_map: every role the map or the default role names exists here, and
 * none of them quietly grants administration. Judged by role name against
 * the site's role definitions; never by enumerating users. Outside network
 * mode a `superadmin` entry is flagged as ignored, and on a multisite in
 * per-site mode the number of Super Admins is reported (the network's own
 * list, one cached network option), since role mapping never revokes it there.
 *
 * @return array
 */
function check_role_map() {
	$map          = effective_role_map();
	$env_map      = ! empty( json_setting( 'VIP_SAML_ROLE_MAP' ) );
	$missing      = array();
	$privileged   = array();
	$unrecognized = array();
	$superadmin   = array();
	$fails        = array();
	$warns        = array();
	$network_mode = is_network_mode();

	// env_json() logs bad JSON and returns [], so effective_role_map() falls
	// back quietly. At cutover that is every user on the wrong role.
	if ( is_invalid_json_setting( 'VIP_SAML_ROLE_MAP' ) ) {
		$fails[] = sprintf(
			'VIP_SAML_ROLE_MAP is set but is not valid JSON, so it is ignored and %s applies.',
			$map ? 'the settings-screen role map' : 'no role map'
		);
	}

	foreach ( $map as $group => $value ) {
		$parsed = mapped_roles( $value );

		foreach ( $parsed['roles'] as $role ) {
			if ( null === get_role( $role ) ) {
				$missing[ $role ] = true;
			}
		}

		// Super Admin is granted in network mode only; anywhere else the
		// entry is ignored at sign-in (red-team 0.12.1 PR-05).
		if ( $parsed['superadmin'] && ! $network_mode ) {
			$superadmin[] = (string) $group;
		}

		if ( ( $parsed['superadmin'] && $network_mode ) || grants_admin( $parsed['roles'] ) ) {
			$privileged[] = (string) $group;
		}

		if ( ! is_recognized_role_map_value( $value ) ) {
			$unrecognized[] = (string) $group;
		}
	}

	$gone_sites = role_map_unavailable_sites( $map );

	$start              = default_role_start( false );
	$default            = fallback_role( $start );
	$default_roles      = mapped_roles( $default )['roles'];
	$default_privileged = grants_admin( $default_roles );
	$default_unknown    = default_role_unknown( (string) $start, (string) $default );

	foreach ( $default_roles as $role ) {
		if ( null === get_role( $role ) ) {
			$missing[ $role ] = true;
		}
	}

	if ( $missing ) {
		$fails[] = sprintf( 'The role map or default role names roles that do not exist on this site: %s.', implode( ', ', array_keys( $missing ) ) );
	}

	if ( $privileged ) {
		$warns[] = sprintf( 'Groups mapped to an administrator-level role (one with manage_options, or a user, network, plugin, or theme management capability) or to Super Admin: %s.', implode( ', ', $privileged ) );
	}

	if ( $unrecognized ) {
		$warns[] = sprintf( 'Groups mapped to a value VIP SSO does not recognize, so signing in with them changes no role (use a role slug, a list of role slugs, or an object with a network or sites key): %s.', implode( ', ', $unrecognized ) );
	}

	if ( $gone_sites ) {
		$parts = array();

		foreach ( $gone_sites as $group => $ids ) {
			$parts[] = sprintf( '%s (site %s)', $group, implode( ', ', $ids ) );
		}

		$warns[] = sprintf(
			'Groups mapped to sites that do not exist on this network (deleted, or on another network): %s. Signing in skips those sites and writes a role_map_site_skipped audit line; the other sites of the row still apply. Edit the row in Network Settings, or in VIP_SAML_ROLE_MAP.',
			implode( '; ', $parts )
		);
	}

	if ( $superadmin ) {
		$warns[] = sprintf(
			'Groups mapped to superadmin: %s. Super Admin is granted in network mode only (%s), so the entry is ignored and signing in with these groups does not make anyone a Super Admin. Remove it from the role map.',
			implode( ', ', $superadmin ),
			is_multisite() ? 'this network is in per-site mode' : 'this is a single site'
		);
	}

	// Per-site mode: the single-site role branch applies, which neither grants
	// nor revokes Super Admin, so one granted while the network was in network
	// mode (or by hand) stays (red-team 0.12.0 V-01). Whether SAML granted it
	// is not recorded anywhere; a count only, from the network's own list.
	$super_admins = ( is_multisite() && ! $network_mode ) ? count( array_filter( (array) get_super_admins(), 'is_string' ) ) : 0;

	if ( $super_admins ) {
		$warns[] = sprintf(
			'%d Super Admin%s; in per-site mode role mapping never revokes Super Admin. Review the list (wp super-admin list) and remove the accounts that should no longer hold it.',
			$super_admins,
			1 === $super_admins ? ' exists' : 's exist'
		);
	}

	// A sub-site with no copy of the main site's default role yet cannot say
	// what a no-match user gets. Not a pass: the answer is unknown, not safe.
	if ( $default_unknown ) {
		$warns[] = 'The main site\'s default role is not known yet from this site: it is copied on the next main-site sign-in, or when the main site\'s default role changes. Check it on the main site, or run preflight there.';
	}

	if ( $default_privileged ) {
		$warns[] = sprintf( 'The default role, %s, has manage_options: every user whose groups match nothing becomes an administrator.', implode( ', ', $default_roles ) );
	}

	$attribute = env( 'VIP_SAML_ROLE_ATTRIBUTE', setting( 'role_attribute', '' ) );
	$attribute = is_string( $attribute ) ? trim( $attribute ) : '';

	// The settings screen always saves the default attribute, groups, so
	// only one someone chose (in code, env, or a changed field) says a map
	// was meant.
	$chosen = null !== env_source( 'VIP_SAML_ROLE_ATTRIBUTE' ) || ( '' !== $attribute && 'groups' !== $attribute );

	if ( empty( $map ) && '' !== $attribute && $chosen ) {
		$warns[] = sprintf( 'A group attribute (%s) is set but the role map is empty, so every user gets the default role.', $attribute );
	}

	$detail = array(
		'source'             => $env_map ? (string) env_source( 'VIP_SAML_ROLE_MAP' ) : ( $map ? 'settings screen' : 'none' ),
		'groups'             => count( $map ),
		'default_role'       => $default_unknown ? DEFAULT_ROLE_UNKNOWN : implode( ', ', $default_roles ),
		'missing_roles'      => array_keys( $missing ),
		'privileged_groups'  => $privileged,
		'default_privileged' => $default_privileged,
	);

	if ( $default_unknown ) {
		$detail['default_role_known'] = false;
	}

	if ( $superadmin ) {
		$detail['superadmin_ignored_groups'] = $superadmin;
	}

	if ( $gone_sites ) {
		$detail['unavailable_sites'] = $gone_sites;
	}

	if ( is_multisite() && ! $network_mode ) {
		$detail['super_admins'] = $super_admins;
	}

	$pass = $map
		? sprintf( '%d group(s) mapped to roles that exist on this site.', count( $map ) )
		: 'No role map; every user gets the default role.';

	return resolve( 'role_map', $fails, $warns, $pass, $detail );
}

/** What the role map check reports for the main default role while a sub-site has no copy of it. */
const DEFAULT_ROLE_UNKNOWN = 'unknown until the next main-site sign-in';

/** Most distinct site IDs of the role map check_role_map() looks up (one cached read each, no blog switch). */
const ROLE_MAP_SITES_EXAMINED = 200;

/**
 * Site IDs of `sites` mappings that are not live sites of this network:
 * deleted, never existed, or on another network. Reads each
 * with get_site() (cached, no blog switch, so the multisite blog-switch
 * budget is untouched) for at most ROLE_MAP_SITES_EXAMINED distinct IDs.
 *
 * @param array $map Role map, group => value.
 * @return array<string,int[]> Group => unavailable site IDs; empty on a single site.
 */
function role_map_unavailable_sites( array $map ) {
	if ( ! is_multisite() || ! function_exists( 'get_site' ) ) {
		return array();
	}

	$verdict = array();
	$gone    = array();

	foreach ( $map as $group => $value ) {
		if ( ! is_array( $value ) || ! is_array( $value['sites'] ?? null ) ) {
			continue;
		}

		foreach ( array_keys( $value['sites'] ) as $site_id ) {
			$site_id = (int) $site_id;

			if ( ! isset( $verdict[ $site_id ] ) ) {
				if ( count( $verdict ) >= ROLE_MAP_SITES_EXAMINED ) {
					continue;
				}

				$verdict[ $site_id ] = site_takes_mapped_roles( $site_id );
			}

			if ( ! $verdict[ $site_id ] ) {
				$gone[ (string) $group ][] = $site_id;
			}
		}
	}

	return $gone;
}

/**
 * Whether one role map value is a shape the role mapping applies: a role
 * slug, a non-empty list of role slugs, or an object with a `network` list
 * and/or a `sites` map of site ID to such a list. Anything else (an unknown
 * object, an empty list, a bare site-ID object, a non-string entry) changes
 * no role at sign-in.
 *
 * @param mixed $value One role map value.
 * @return bool
 */
function is_recognized_role_map_value( $value ) {
	$slugs = static function ( $items ) {
		$items = is_string( $items ) ? array( $items ) : $items;

		if ( ! is_array( $items ) || ! array_is_list( $items ) || empty( $items ) ) {
			return false;
		}

		foreach ( $items as $role ) {
			if ( ! is_string( $role ) || '' === trim( $role ) ) {
				return false;
			}
		}

		return true;
	};

	// The same recognizer sign-in uses.
	$kind = role_map_value_kind( $value );

	if ( ROLE_MAP_FLAT === $kind || ROLE_MAP_EMPTY === $kind ) {
		return $slugs( $value );
	}

	if ( ROLE_MAP_MULTISITE !== $kind ) {
		return false;
	}

	if ( array_key_exists( 'network', $value ) && ! $slugs( $value['network'] ) ) {
		return false;
	}

	if ( array_key_exists( 'sites', $value ) ) {
		if ( ! is_array( $value['sites'] ) || empty( $value['sites'] ) ) {
			return false;
		}

		foreach ( $value['sites'] as $site_roles ) {
			if ( ! $slugs( $site_roles ) ) {
				return false;
			}
		}
	}

	return true;
}

/**
 * A JSON setting decoded the way env_json() decodes it, without its log
 * line (env_json() has already written one for this request).
 *
 * @param string $name Setting name.
 * @return array|null Null when unset, empty, or not valid JSON.
 */
function json_setting( $name ) {
	$raw = env( $name );

	if ( is_array( $raw ) ) {
		return $raw;
	}

	if ( ! is_string( $raw ) || '' === trim( $raw ) ) {
		return null;
	}

	$decoded = json_decode( $raw, true );

	return is_array( $decoded ) ? $decoded : null;
}

/**
 * Whether a JSON setting is set to a non-empty string that does not decode
 * to an array, the value env_json() logs and ignores.
 *
 * @param string $name Setting name.
 * @return bool
 */
function is_invalid_json_setting( $name ) {
	$raw = env( $name );

	return is_string( $raw ) && '' !== trim( $raw ) && null === json_setting( $name );
}

/**
 * Role slugs a role map value names, in any of its shapes: a slug, a list of
 * slugs, or upstream's multisite { network: [...], sites: { id: [...] } }.
 * Garbage is skipped quietly; Users\role_list() logs it at sign-in.
 *
 * @param mixed $value Role map value.
 * @return array { roles: string[], superadmin: bool }
 */
function mapped_roles( $value ) {
	$roles      = array();
	$superadmin = false;
	$lists      = array();

	if ( is_array( $value ) && ( isset( $value['network'] ) || isset( $value['sites'] ) ) ) {
		$lists[] = $value['network'] ?? array();

		foreach ( is_array( $value['sites'] ?? null ) ? $value['sites'] : array() as $site_roles ) {
			$lists[] = $site_roles;
		}
	} elseif ( ROLE_MAP_FLAT === role_map_value_kind( $value ) ) {
		$lists[] = $value;
	}

	// Any other associative value changes no role at sign-in, so it names none.

	foreach ( $lists as $list ) {
		foreach ( is_array( $list ) ? $list : array( $list ) as $role ) {
			if ( ! is_string( $role ) || '' === trim( $role ) ) {
				continue;
			}

			if ( 'superadmin' === trim( $role ) ) {
				$superadmin = true;
				continue;
			}

			$roles[] = trim( $role );
		}
	}

	return array(
		'roles'      => array_values( array_unique( $roles ) ),
		'superadmin' => $superadmin,
	);
}

/**
 * Capabilities that make a role administrator-level: manage_options, the
 * user-management capabilities a role can use to make itself (or anyone)
 * an administrator (SEC-010-5), the network ones, and the plugin and theme
 * capabilities that run or change code (SEC-F3). Off VIP, or with
 * DISALLOW_FILE_MODS false, installing or editing a plugin or theme is
 * code execution; on VIP, activate_plugins still switches reviewed code on
 * and off. Also core, update, file, theme-switching, user-deletion and
 * network site capabilities: each lets a role take over or
 * reshape the site. A capability list, not a role name check: a custom role
 * with any of these warns.
 *
 * unfiltered_html is deliberately absent: Editors hold it on single sites,
 * so listing it would flag a default role.
 */
const ADMIN_LEVEL_CAPS = array(
	'manage_options',
	'promote_users',
	'edit_users',
	'manage_network',
	'manage_network_users',
	'manage_network_options',
	'activate_plugins',
	'install_plugins',
	'upload_plugins',
	'edit_plugins',
	'install_themes',
	'edit_themes',
	'edit_files',
	'update_core',
	'delete_plugins',
	'switch_themes',
	'edit_theme_options',
	'delete_users',
	'manage_sites',
	'create_sites',
);

/**
 * Whether any of these roles holds an administrator-level capability.
 *
 * @param string[] $roles Role slugs.
 * @return bool
 */
function grants_admin( array $roles ) {
	foreach ( $roles as $role ) {
		$object = get_role( $role );

		if ( ! $object ) {
			continue;
		}

		foreach ( ADMIN_LEVEL_CAPS as $cap ) {
			if ( $object->has_cap( $cap ) ) {
				return true;
			}
		}
	}

	return false;
}

/**
 * force_sso: forced SSO with VIP Support access off locks VIP Support out,
 * and upstream's SSO Debug via Cookies option, which VIP SSO ignores, is
 * flagged while it is on.
 *
 * @param callable|null $resolve_forced Returns the wpsimplesaml_force answer; run() passes one that asks once per run. Null asks the filter itself.
 * @return array
 */
function check_force_sso( ?callable $resolve_forced = null ) {
	$forced  = null !== $resolve_forced ? (bool) $resolve_forced() : (bool) apply_filters( 'wpsimplesaml_force', false );
	$support = vip_support_enabled();
	$debug   = sso_debug_enabled();
	$detail  = array(
		'forced' => $forced,
		'source' => force_source(),
	);

	// An empty or unrecognized VIP_SAML_FORCE is ignored (the settings
	// screen decides), so say so; never the value.
	$raw_force = env( 'VIP_SAML_FORCE' );
	$ignored   = null !== $raw_force && null === parse_force( $raw_force );

	if ( $ignored ) {
		$detail['force_value_ignored'] = true;
	}

	// Upstream's debug-cookie option used to let a cookie lift forced SSO.
	// VIP SSO ignores it now, so the option does nothing but mislead.
	$note = $debug ? ' SSO Debug via Cookies is on in the SSO Configuration settings; VIP SSO ignores it, so turn it off.' : '';

	if ( $debug ) {
		$detail['sso_debug'] = true;
	}

	if ( $ignored ) {
		$note = ' VIP_SAML_FORCE is empty or not a recognized value (use true or false) and is ignored; the SSO Status on the settings screen decides.' . $note;
	}

	$warn = $debug || $ignored;

	if ( ! $forced ) {
		return check( 'force_sso', $warn ? 'warn' : 'pass', 'SSO is not forced; the WordPress login form is still available.' . $note, $detail );
	}

	if ( ! $support ) {
		return check( 'force_sso', 'warn', 'SSO is forced and VIP Support access is off, so VIP Support cannot sign in to this site.' . $note, $detail );
	}

	return check( 'force_sso', $warn ? 'warn' : 'pass', 'SSO is forced; VIP Support access is on.' . $note, $detail );
}

/**
 * Where VIP_SAML_FORCE comes from, in env()'s precedence: VIP_SSO_CONFIG, a
 * constant, an environment variable (named), a config source (the
 * filter), then the settings screen..
 *
 * @return string
 */
function force_source() {
	$source = env_source( 'VIP_SAML_FORCE' );

	if ( null !== $source ) {
		return ( null === config_value( 'VIP_SAML_FORCE' ) && defined( 'VIP_SAML_FORCE' ) ) ? 'constant ' . $source : $source;
	}

	// A refused value (one that would lift forcing) supplies nothing.
	if ( null === apply_filters( 'vip_simple_saml_config_source', null, 'VIP_SAML_FORCE' ) || source_refused( 'VIP_SAML_FORCE' ) ) {
		return 'settings screen';
	}

	return 'vip_simple_saml_config_source filter';
}

/**
 * jetpack_sso: Jetpack's "Log in with WordPress.com" signs a user in without
 * the IdP. VIP SSO refuses it while SSO is forced. Otherwise, when the
 * module is active and Jetpack matches WordPress.com accounts to local users
 * by email address, a WordPress.com account with a local user's email
 * address signs in as that user. Report only: pass or warn.
 *
 * @return array
 */
function check_jetpack_sso() {
	$active = jetpack_sso_module_active();
	$detail = array( 'module_active' => $active );

	if ( ! $active ) {
		return check( 'jetpack_sso', 'pass', 'Jetpack Log in with WordPress.com is not active.', $detail );
	}

	$match   = jetpack_sso_match_by_email();
	$refused = jetpack_sso_refused();

	$detail['match_by_email'] = $match;
	$detail['refused']        = $refused;

	if ( $refused ) {
		return check( 'jetpack_sso', 'pass', 'Jetpack Log in with WordPress.com is active, and VIP SSO refuses it on this site.', $detail );
	}

	if ( ! $match ) {
		return check( 'jetpack_sso', 'pass', 'Jetpack Log in with WordPress.com is active, but does not match WordPress.com accounts to users by email address.', $detail );
	}

	return check(
		'jetpack_sso',
		'warn',
		'Jetpack Log in with WordPress.com is active and matches WordPress.com accounts to users by email address, and SSO is not forced. A WordPress.com account with a user\'s email address can sign in as that user without the identity provider. Turn off email matching (define WPCC_MATCH_BY_EMAIL as false, or return false from the jetpack_sso_match_by_email filter), turn off the module, force SSO, or return true from the vip_sso_refuse_jetpack_sso filter.',
		$detail
	);
}

/**
 * Whether Jetpack is loaded and its Log in with WordPress.com (sso) module
 * is active. False, with no error, when Jetpack is absent.
 *
 * @return bool
 */
function jetpack_sso_module_active() {
	return class_exists( 'Jetpack', false )
		&& is_callable( array( 'Jetpack', 'is_module_active' ) )
		&& (bool) \Jetpack::is_module_active( 'sso' );
}

/**
 * Whether Jetpack links a WordPress.com account to the user with the same
 * email address. Jetpack's own answer when its helper is loaded; otherwise
 * the same rule: the WPCC_MATCH_BY_EMAIL constant, else the
 * jetpack_sso_match_by_email option (on by default), then the
 * jetpack_sso_match_by_email filter.
 *
 * @return bool
 */
function jetpack_sso_match_by_email() {
	$helpers = 'Automattic\\Jetpack\\Connection\\SSO\\Helpers';

	if ( class_exists( $helpers ) && is_callable( array( $helpers, 'match_by_email' ) ) ) {
		return (bool) $helpers::match_by_email();
	}

	$match = defined( 'WPCC_MATCH_BY_EMAIL' ) ? constant( 'WPCC_MATCH_BY_EMAIL' ) : get_option( 'jetpack_sso_match_by_email', true );

	return (bool) apply_filters( 'jetpack_sso_match_by_email', (bool) $match );
}

/** Jetpack's connection manager, from the jetpack-connection package. */
const JETPACK_MANAGER = 'Automattic\\Jetpack\\Connection\\Manager';

/**
 * Logins of the VIP machine accounts that own a Jetpack connection: the
 * current per-organization account, and the legacy one.
 */
const JETPACK_VIP_OWNER_LOGINS = array( 'wpvip-jetpack-connection-owner', 'wpcomvip' );

/** At most this many linked user IDs go into the jetpack_connection detail. */
const JETPACK_LINKED_IDS_CAP = 50;

/**
 * jetpack_connection: WordPress.com signs requests to the site with the
 * Jetpack connection, and a request signed for a user's linked WordPress.com
 * account (a user token) acts as that user over the REST API and Jetpack's
 * XML-RPC methods without the IdP (I-13). Warns when users
 * other than the connection owner hold a user token that VIP SSO does not
 * refuse, and when the connection owner is not a VIP machine account, which
 * no SSO setting covers. Report only: pass or warn.
 *
 * Cost: the user tokens are read from one Jetpack option, and the only user
 * looked up is the owner. No WordPress.com request is made. Non-owner users
 * appear in the detail by ID only, at most JETPACK_LINKED_IDS_CAP of them.
 *
 * @param callable|null $resolve_forced Returns the wpsimplesaml_force answer; run() passes one that asks once per run. Null asks the filter itself.
 * @return array
 */
function check_jetpack_connection( ?callable $resolve_forced = null ) {
	$manager = jetpack_connection_manager();

	if ( null === $manager || ! $manager->is_connected() ) {
		return check( 'jetpack_connection', 'pass', 'Jetpack is not active or not connected to WordPress.com.', array( 'reason' => 'jetpack_inactive' ) );
	}

	$owner_id    = (int) $manager->get_connection_owner_id();
	$owner       = $owner_id > 0 ? get_userdata( $owner_id ) : false;
	$owner_login = $owner instanceof \WP_User ? (string) $owner->user_login : '';
	// Null when the connection has no owner user (blog token only).
	$owner_vip = '' === $owner_login ? null : in_array( $owner_login, JETPACK_VIP_OWNER_LOGINS, true );

	// One definition of the gate, shared with the runtime refusal.
	$refusing = refusal_active();
	$open     = array();
	$refused  = 0;

	foreach ( jetpack_linked_user_ids( $manager ) as $user_id ) {
		if ( $user_id === $owner_id ) {
			continue;
		}

		// The per-user exemption from the refusal.
		if ( $refusing && ! apply_filters( 'vip_sso_allow_jetpack_user_token', false, $user_id ) ) {
			++$refused;
			continue;
		}

		$open[] = $user_id;
	}

	$detail = array(
		'owner_id'      => $owner_id,
		'owner_is_vip'  => $owner_vip,
		'refusing'      => $refusing,
		'linked_users'  => count( $open ),
		'user_ids'      => array_slice( $open, 0, JETPACK_LINKED_IDS_CAP ),
		'refused_users' => $refused,
	);

	// Only when on, so the detail of a site that has not opted in is unchanged.
	if ( jetpack_user_token_refusal_opted_in() ) {
		$detail['opt_in'] = true;
	}

	$warns = array();

	if ( $open ) {
		$warns[] = jetpack_linked_users_message( count( $open ), $refusing, $resolve_forced );
	}

	if ( false === $owner_vip ) {
		$detail['owner_login'] = $owner_login;
		$warns[]               = sprintf( 'The Jetpack connection is owned by %s, not the VIP connection owner account. WordPress.com can act as this administrator on this site without the identity provider, whatever the SSO setting, and removing this administrator from the identity provider does not end that access. Ask VIP Support to move the connection to the VIP connection owner before this administrator is offboarded.', $owner_login );
	}

	if ( $warns ) {
		return check( 'jetpack_connection', 'warn', implode( ' ', $warns ), $detail );
	}

	$message = $refused
		? sprintf( 'Jetpack is connected, and VIP SSO refuses the WordPress.com accounts that %d %s linked through Jetpack.', $refused, 1 === $refused ? 'user has' : 'users have' )
		: 'Jetpack is connected, and no user other than the connection owner has a WordPress.com account linked through Jetpack.';

	return check( 'jetpack_connection', 'pass', $message, $detail );
}

/**
 * The warning for users whose linked WordPress.com account VIP SSO does not
 * refuse, ending with the change that would refuse it here.
 *
 * @param int           $count          Users whose link is open.
 * @param bool          $refusing       Whether the refusal is active (so the open users are
 *                                      let through by vip_sso_allow_jetpack_user_token).
 * @param callable|null $resolve_forced Returns the wpsimplesaml_force answer; run() passes one that asks once per run. Null asks the filter itself.
 * @return string
 */
function jetpack_linked_users_message( $count, $refusing, ?callable $resolve_forced = null ) {
	if ( $refusing ) {
		$fix = 'or stop returning true from the vip_sso_allow_jetpack_user_token filter for them.';
	} elseif ( null !== $resolve_forced ? (bool) $resolve_forced() : (bool) apply_filters( 'wpsimplesaml_force', false ) ) {
		$fix = 'or remove the vip_sso_allow_alt_auth_when_forced filter so that forced SSO refuses it.';
	} else {
		$fix = 'or force SSO, which refuses it.';
	}

	return sprintf(
		'%1$d %2$s a WordPress.com account linked through Jetpack, and VIP SSO does not refuse it. WordPress.com can act as %3$s on this site through the REST API and Jetpack\'s XML-RPC methods, without the identity provider and without its multi-factor authentication, including after the identity provider has disabled the account. Disconnect users who do not need the link with wp jetpack disconnect user <ID>, %4$s',
		$count,
		1 === $count ? 'user has' : 'users have',
		1 === $count ? 'this user' : 'each of these users',
		$fix
	);
}

/**
/**
 * Whether VIP_SAML_REFUSE_JETPACK_USER_TOKENS is on. Reads
 * the setting only; no query.
 *
 * @return bool
 */
function jetpack_user_token_refusal_opted_in() {
	return env_bool( 'VIP_SAML_REFUSE_JETPACK_USER_TOKENS' );
}

/**
 * Jetpack's connection manager, or null when the jetpack-connection package
 * is not loaded.
 *
 * @return object|null
 */
function jetpack_connection_manager() {
	if ( ! class_exists( JETPACK_MANAGER ) ) {
		return null;
	}

	$class = JETPACK_MANAGER;

	return new $class();
}

/**
 * IDs of the users that hold a Jetpack user token. Read from the token store
 * (one option) rather than Manager::get_connected_users(), which loads every
 * linked user's WP_User object; only the IDs are needed here. Falls back to
 * get_connected_users() on a Jetpack without the token store.
 *
 * @param object $manager Jetpack's connection manager.
 * @return int[]
 */
function jetpack_linked_user_ids( $manager ) {
	if ( is_callable( array( $manager, 'get_tokens' ) ) ) {
		$tokens = $manager->get_tokens()->get_user_tokens();
		$ids    = is_array( $tokens ) ? array_keys( $tokens ) : array();
	} else {
		$ids = array_map( fn( $user ) => $user->ID, (array) $manager->get_connected_users() );
	}

	return array_values( array_unique( array_filter( array_map( 'intval', $ids ), fn( $id ) => $id > 0 ) ) );
}

/**
 * vip_support: report only.
 *
 * @return array
 */
function check_vip_support() {
	$enabled = vip_support_enabled();

	$source = env_source( 'VIP_SAML_ALLOW_VIP_SUPPORT' );

	return check(
		'vip_support',
		'pass',
		$enabled ? 'VIP Support access is on.' : 'VIP Support access is off.',
		array(
			'enabled' => $enabled,
			'source'  => $source ? $source : 'settings screen',
		)
	);
}

/**
 * Two Factor's class, and the public methods the opt-in WordPress two-factor
 * step (0.17.0) calls on it, by name: one list, so TwoFactor\available() and
 * the two_factor preflight check cannot disagree about what "available"
 * means. A missing class or method means the step cannot run safely and
 * refuses every SSO sign-in rather than skipping the code.
 */
const TWO_FACTOR_CLASS = 'Two_Factor_Core';


/**
 * Filters that site code can use to change who is challenged or which factors
 * count; the check lists their callbacks. Ours, the platform's enforcement
 * capability (which decides who the `admins` scope covers), and Two Factor's own
 * provider filters (Two Factor 0.14.2: two_factor_providers adds or removes a
 * provider type, two_factor_providers_for_user and
 * two_factor_enabled_providers_for_user change what one user has).
 */
const TWO_FACTOR_SITE_FILTERS = array(
	'vip_sso_two_factor_accepted_providers',
	'vip_sso_two_factor_user_in_scope',
	'vip_sso_2fa_secret_metas',
	'wpcom_vip_two_factor_enforcement_cap',
	'two_factor_providers',
	'two_factor_providers_for_user',
	'two_factor_enabled_providers_for_user',
);

/** Most sibling sites the per-site split check reads, in site ID order; one switch to each, so at most this many switches (twice that in switch_blog events). */
const TWO_FACTOR_SIBLING_SITES_EXAMINED = 10;

/** The two-factor settings that take one of a fixed list of words: name => recognized values. */
const TWO_FACTOR_CHOICE_SETTINGS = array(
	'VIP_SAML_2FA_SCOPE'      => array( 'all', 'admins' ),
	'VIP_SAML_2FA_UNENROLLED' => array( 'refuse', 'enroll' ),
);

/**
 * The two-factor choice settings (scope, users without a factor) set to a
 * value that is not one of their words, which TwoFactor\enum_setting()
 * ignores. Names only; writes no audit line. For preflight.
 *
 * @return string[]
 */
function ignored_two_factor_choice_settings() {
	$ignored = array();

	foreach ( TWO_FACTOR_CHOICE_SETTINGS as $name => $allowed ) {
		$raw = env( $name );

		if ( null === $raw ) {
			continue;
		}

		$value = is_scalar( $raw ) ? strtolower( trim( (string) $raw ) ) : '';

		if ( ! in_array( $value, $allowed, true ) ) {
			$ignored[] = $name;
		}
	}

	return $ignored;
}

/**
 * Sibling sites that do not hold users without a factor to the same rule as
 * this site, on a multisite in per-site mode (red team 0.17.0 RT-P-02).
 *
 * Two Factor keeps a user's factors in network-wide user meta, so a factor
 * enrolled on a site that requires nothing (or lets people enroll at sign-in)
 * is held on every site. Only a site that is in refuse mode needs a look, so
 * nothing is read unless this site requires two-factor in refuse mode and
 * its settings can differ from its siblings': network mode has one setting,
 * and a requirement and a mode both pinned by a constant, VIP_SSO_CONFIG or an
 * environment variable are the same on every site.
 *
 * Bounded: one page of at most TWO_FACTOR_SIBLING_SITES_EXAMINED sibling IDs
 * and one get_blog_option() (one switch, one restore) per sibling. A run that
 * is not this site in refuse mode on a per-site network makes no switch.
 *
 * @param array $state two_factor_state().
 * @return array{examined: int, weak: int[]}|null Null when there is nothing to compare.
 */
function two_factor_sibling_split( array $state ) {
	if ( ! is_multisite() || is_network_mode() || ! $state['required'] || 'refuse' !== $state['unenrolled'] || ! function_exists( 'get_sites' ) ) {
		return null;
	}

	$pinned_required = null !== env_flag( 'VIP_SAML_REQUIRE_2FA', false );
	$pinned_mode     = null !== env( 'VIP_SAML_2FA_UNENROLLED' ) && ! in_array( 'VIP_SAML_2FA_UNENROLLED', ignored_two_factor_choice_settings(), true );

	if ( $pinned_required && $pinned_mode ) {
		return null;
	}

	$current = (int) get_current_blog_id();
	$ids     = (array) get_sites(
		array(
			'fields'  => 'ids',
			'number'  => TWO_FACTOR_SIBLING_SITES_EXAMINED + 1,
			'orderby' => 'id',
			'order'   => 'ASC',
		)
	);
	$weak    = array();
	$looked  = 0;

	foreach ( $ids as $site_id ) {
		$site_id = (int) $site_id;

		if ( $current === $site_id ) {
			continue;
		}

		if ( $looked >= TWO_FACTOR_SIBLING_SITES_EXAMINED ) {
			break;
		}

		++$looked;

		$stored   = get_blog_option( $site_id, OPTION_NAME, array() );
		$stored   = is_array( $stored ) ? $stored : array();
		$required = $pinned_required ? true : ( true === parse_flag( $stored['require_2fa'] ?? false ) );
		$mode     = $pinned_mode ? $state['unenrolled'] : ( 'enroll' === strtolower( trim( (string) ( is_scalar( $stored['two_factor_unenrolled'] ?? null ) ? $stored['two_factor_unenrolled'] : '' ) ) ) ? 'enroll' : 'refuse' );

		if ( ! $required || 'enroll' === $mode ) {
			$weak[] = $site_id;
		}
	}

	return array(
		'examined' => $looked,
		'weak'     => $weak,
	);
}

/**
 * What Two Factor lacks: the class name when it is absent, else each missing
 * method. Empty means the API is all there. Reads nothing from the database.
 *
 * @return string[]
 */
function two_factor_api_missing() {
	if ( ! class_exists( TWO_FACTOR_CLASS ) ) {
		return array( TWO_FACTOR_CLASS );
	}

	$missing = array();

	// One list with TwoFactor\available(); read at call time (autoload order loads this file first).
	foreach ( REQUIRED_API_METHODS as $method ) {
		if ( ! is_callable( array( TWO_FACTOR_CLASS, $method ) ) ) {
			$missing[] = TWO_FACTOR_CLASS . '::' . $method;
		}
	}

	return $missing;
}

/**
 * The opt-in two-factor step as the status surfaces report it: whether it is
 * required on this site, its scope and unenrolled mode, and whether Two
 * Factor is available. Answers come from the TwoFactor namespace (new in
 * 0.17.0) when it is loaded, else from the safe off defaults; availability
 * falls back to the shared API list. One request-cached setting read at
 * most, and no blog switch.
 *
 * @return array{required: bool, scope: string, unenrolled: string, available: bool, missing: string[]}
 */
function two_factor_state() {
	$ns      = 'WPVIP\\SSO\\TwoFactor\\';
	$missing = two_factor_api_missing();

	return array(
		'required'   => function_exists( $ns . 'required' ) ? (bool) call_user_func( $ns . 'required' ) : false,
		'scope'      => function_exists( $ns . 'scope' ) ? (string) call_user_func( $ns . 'scope' ) : 'all',
		'unenrolled' => function_exists( $ns . 'unenrolled_mode' ) ? (string) call_user_func( $ns . 'unenrolled_mode' ) : 'refuse',
		'available'  => function_exists( $ns . 'available' ) ? (bool) call_user_func( $ns . 'available' ) : ! $missing,
		'missing'    => $missing,
	);
}

/**
 * The recovery steps for a site whose two-factor requirement refuses every
 * sign-in. The kill switch always works. The environment variable works only
 * when the requirement does not come from a VIP_SSO_CONFIG key or a
 * VIP_SAML_REQUIRE_2FA constant, because env() reads those first.
 *
 * @return string
 */
function two_factor_recovery_text() {
	$source = env_source( 'VIP_SAML_REQUIRE_2FA' );

	$kill = 'turn on the kill switch (WPVIP_SSO_KILL_SWITCH set to true in the VIP Dashboard), which always works.';

	// An unrecognized value is ignored: the requirement then comes from the
	// saved Settings option, and from the default (off) when none is saved.
	$raw = null === $source ? null : env( 'VIP_SAML_REQUIRE_2FA' );

	if ( null !== $raw && null === parse_flag( $raw ) ) {
		return sprintf(
			'correct or remove the invalid value in %s (it is not a recognized on or off value, so it is ignored and the site falls back to the Settings screen option, whose default is off), or %s',
			$source,
			$kill
		);
	}

	if ( null !== $source && ( 0 === strpos( $source, 'VIP_SSO_CONFIG[' ) || defined( 'VIP_SAML_REQUIRE_2FA' ) ) ) {
		return sprintf(
			'turn it off in %s, which decides the setting (the WPVIP_SSO_REQUIRE_2FA environment variable cannot override it), or %s',
			$source,
			$kill
		);
	}

	return 'set WPVIP_SSO_REQUIRE_2FA to false in the VIP Dashboard, or ' . $kill;
}

/**
 * two_factor: our callback on the platform's wpcom_vip_use_custom_sso narrows
 * its 2FA exemption to SAML sessions, but passes through any decision an
 * earlier callback made. Any other callback there may give the whole site
 * the exemption back (docs/2FA-INTERPLAY.md).
 *
 * @return array
 */
function check_two_factor() {
	$ours   = 'WPVIP\\SSO\\Security\\custom_sso_for_platform_2fa';
	$others = array();
	$found  = false;

	foreach ( hook_callbacks( 'wpcom_vip_use_custom_sso' ) as $priority => $callbacks ) {
		foreach ( (array) $callbacks as $callback ) {
			$function = is_array( $callback ) && array_key_exists( 'function', $callback ) ? $callback['function'] : $callback;

			if ( is_string( $function ) && 0 === strcasecmp( ltrim( $function, '\\' ), $ours ) ) {
				$found = true;
				continue;
			}

			$others[] = sprintf( '%s (priority %d)', describe_callback( $function ), (int) $priority );
		}
	}

	// Site code on the two-factor step's filters is trusted (it can change
	// who is challenged); list it so an operator sees it.
	$site_filters = array();

	foreach ( TWO_FACTOR_SITE_FILTERS as $hook ) {
		foreach ( hook_callbacks( $hook ) as $priority => $callbacks ) {
			foreach ( (array) $callbacks as $callback ) {
				$function       = is_array( $callback ) && array_key_exists( 'function', $callback ) ? $callback['function'] : $callback;
				$site_filters[] = sprintf( '%s: %s (priority %d)', $hook, describe_callback( $function ), (int) $priority );
			}
		}
	}

	$state  = two_factor_state();
	$detail = array(
		'narrowing_callback' => $found,
		'other_callbacks'    => $others,
		'require_2fa'        => $state['required'],
		'scope'              => $state['scope'],
		'unenrolled'         => $state['unenrolled'],
		'two_factor_api'     => $state['available'],
		'missing_api'        => $state['missing'],
		'site_filters'       => $site_filters,
	);

	// With the option on and no Two Factor, every SSO sign-in is refused
	// (fail closed): the one state here that is a fail, not a warning.
	if ( $state['required'] && ! $state['available'] ) {
		return check(
			'two_factor',
			'fail',
			sprintf(
				'WordPress two-factor is required after SSO sign-in, but Two Factor is not available%s, so every SSO sign-in is refused. Restore Two Factor, or %s',
				$state['missing'] ? ' (missing: ' . implode( ', ', $state['missing'] ) . ')' : '',
				two_factor_recovery_text()
			),
			$detail
		);
	}

	$suffix = $state['required']
		? sprintf( ' WordPress two-factor is required after SSO sign-in (scope %s, users without a factor: %s).', $state['scope'], $state['unenrolled'] )
		: '';

	// Per-site mode: factors are network-wide, so a sibling that requires
	// nothing (or lets people enroll at sign-in) can mint a factor that this
	// site in refuse mode would then count.
	$split = two_factor_sibling_split( $state );

	if ( $split && $split['weak'] ) {
		$detail['sibling_sites_examined'] = $split['examined'];
		$detail['sibling_sites_weaker']   = $split['weak'];

		$one = 1 === count( $split['weak'] );

		$suffix .= sprintf(
			' This network is in per-site mode and %s %s (of %d other site(s) examined) %s two-factor off or let users without a factor sign in to set one up. A second factor belongs to the user on every site of the network, so one enrolled there is held here too. Refuse mode stays strict on this site: it counts a factor only if it was set up before this site required two-factor, or this site trusts it (the user passed a code here when adding it, or confirmed it here with one code after an administrator allowed setup). A user whose factor was set up on such a site later is held to that rule here and needs a setup pass. Require two-factor in refuse mode on every site, or use network mode, so the sites agree.',
			$one ? 'site' : 'sites',
			implode( ', ', $split['weak'] ),
			$split['examined'],
			$one ? 'has' : 'have'
		);
	}

	// Per-site mode: a provider with no secret meta mapped cannot have a replaced secret noticed,
	// so the trust its old secret had on a strict site carries over to the new one (PR-182-01).
	$unmapped = function_exists( 'WPVIP\\SSO\\TwoFactor\\unmapped_secret_providers' ) ? (array) call_user_func( 'WPVIP\\SSO\\TwoFactor\\unmapped_secret_providers' ) : array();

	if ( $unmapped ) {
		$detail['unmapped_secret_providers'] = $unmapped;

		$suffix .= sprintf(
			' This network is in per-site mode and %s %s counted as a second factor but no secret user meta is mapped for %s, so a changed secret is not noticed and keeps the trust the old one had on a site in refuse mode. Map it on the vip_sso_2fa_secret_metas filter (user meta key to provider key), or leave it out with vip_sso_two_factor_accepted_providers.',
			implode( ', ', $unmapped ),
			1 === count( $unmapped ) ? 'is' : 'are',
			1 === count( $unmapped ) ? 'it' : 'them'
		);
	}

	if ( $others ) {
		return check( 'two_factor', 'warn', sprintf( 'Other callbacks on wpcom_vip_use_custom_sso can restore the site-wide two-factor exemption: %s.', implode( ', ', $others ) ) . $suffix, $detail );
	}

	if ( ! $found ) {
		return check( 'two_factor', 'warn', 'The callback that limits the platform two-factor exemption to SSO sessions is not attached.' . $suffix, $detail );
	}

	if ( ( $split && $split['weak'] ) || $unmapped ) {
		return check( 'two_factor', 'warn', 'The platform two-factor exemption applies to SSO sessions only.' . $suffix, $detail );
	}

	return check( 'two_factor', 'pass', 'The platform two-factor exemption applies to SSO sessions only.' . $suffix, $detail );
}

/**
 * Why the registry did not load an entry, as one operator sentence each
 * (Idps\rejected() reasons).
 */
const IDP_REJECTION_REASONS = array(
	'key_duplicate'       => 'its key is used by more than one entry',
	'entity_id_duplicate' => 'its entity ID is the primary identity provider\'s or another entry\'s',
	'domain_overlap'      => 'an email domain it lists is also listed by another identity provider',
	'binding_off'         => 'identity binding is off (VIP_SAML_IDENTITY_BINDING), and without binding nothing keeps one identity provider from taking over an account another one made',
	'cap'                 => 'the list is over the limit of nine additional identity providers',
	'shape'               => 'it is not an object',
	'key'                 => 'its key is not 1 to 32 lowercase letters, digits or hyphens, or it is "primary"',
	'label'               => 'its label is empty or longer than 64 characters',
	'entity_id'           => 'its entity ID is missing or not a plain string',
	'sso_url'             => 'its sign-in URL is not https',
	'slo_url'             => 'its logout URL is not https',
	'certs'               => 'its signing certificates are missing, more than two, or do not parse',
	'cert_key'            => 'a signing certificate has a key below the minimum (RSA 2048 bits, elliptic curve 256 bits; DSA is not accepted)',
	'domains'             => 'its email domains are missing or not plain lowercase domain names',
	'sites'               => 'its site list is not a list of site IDs',
	'field'               => 'a text field is too long or has control characters',
	'map'                 => 'its role map or attribute map is not a map of text values or lists',
);

/**
 * The additional IdPs that loaded, by key.
 *
 * @return array<string,array>
 */
function loaded_additional_idps() {
	return array_diff_key( idps_all(), array( PRIMARY_IDP => true ) );
}

/** The most accounts the stale-binding warning counts; a larger answer is shown as "N or more" (PA-vip-sso-225). */
const STALE_BINDING_CAP = 25;

/** The most binding rows the stale-binding read examines, so its cost does not grow with the number of bound accounts. */
const STALE_BINDING_SCAN = 5000;

/**
 * Accounts bound under an entity ID that is neither the primary's now, nor any
 * loaded or stored additional identity provider's, nor one the bound-IdP
 * registry remembers (VAL-I10: a primary whose entity ID changed after accounts
 * were bound to it; with an additional IdP loaded, binding is scoped to the IdP
 * it was made under, so they are locked out). One capped, indexed statement
 * (Store\meta_values_outside()), run only when an additional identity provider
 * is loaded. Null when it cannot be judged: per-site configs (each site has its
 * own primary and the bindings are network-wide), a primary whose entity ID is
 * not known here (a metadata filter supplies it), or a failed read.
 *
 * @return array{found: int, scanned: int, truncated: bool}|null As Store\meta_values_outside().
 */
function stale_primary_bindings() {
	if ( per_site_mode() ) {
		return null;
	}

	$primary = idps_primary();
	$known   = array_merge( array( (string) ( $primary['entity_id'] ?? '' ) ), array_map( 'strval', (array) ( $primary['entity_ids'] ?? array() ) ), loaded_entity_ids(), array_map( 'strval', array_keys( bound_idp_registry() ) ) );

	foreach ( idps_stored() as $entry ) {
		$known[] = (string) ( $entry['entity_id'] ?? '' );
	}

	// No entity ID for the primary means the check cannot tell its bindings from stale ones.
	if ( '' === (string) ( $primary['entity_id'] ?? '' ) && array() === (array) ( $primary['entity_ids'] ?? array() ) ) {
		return null;
	}

	return meta_values_outside( NAME_ID_IDP_META_KEY, array_values( array_filter( $known, 'strlen' ) ), STALE_BINDING_SCAN );
}

/**
 * idps: the additional identity provider list as a whole. An entry the
 * registry refused is a failure with its reason (the entry is not loaded, so
 * nobody can sign in through it); with several identity providers loaded, the
 * security downgrades that are site-wide say so (plan 0.17.0 D9). Skipped when
 * no additional identity provider is configured, so a single-IdP site's
 * report is the 0.16.0 one plus this skipped row. In memory: the registry's
 * list is read once and primed with the other network options.
 *
 * @return array
 */
function check_idps() {
	$stored   = idps_stored();
	$rejected = idps_rejected();

	if ( array() === $stored && array() === $rejected ) {
		return check( 'idps', 'skip', 'No additional identity providers are configured.' );
	}

	$loaded   = loaded_additional_idps();
	$disabled = array_values( array_column( array_filter( $stored, static fn( $entry ) => empty( $entry['enabled'] ) ), 'key' ) );
	$fails    = array();
	$warns    = array();

	foreach ( $rejected as $name => $reason ) {
		$fails[] = sprintf(
			'Identity provider %s was not loaded: %s.',
			$name,
			IDP_REJECTION_REASONS[ $reason ] ?? $reason
		);
	}

	// Q8: an entry that reuses the primary's entity ID (the constant, or the IdP
	// in its metadata) takes the primary's responses by Issuer and fails them on
	// signature. The registry refuses it at load when enabled; a disabled one
	// would collide the moment it is enabled, so it is named here too.
	$primary_ids = array_merge( (array) ( idps_primary()['entity_ids'] ?? array() ), idps_primary_filter_entity_ids() );

	foreach ( $stored as $entry ) {
		if ( in_array( $entry['entity_id'], $primary_ids, true ) ) {
			$warns[] = sprintf(
				'Identity provider %s uses the same entity ID as the primary identity provider%s. Responses from the primary name that entity ID, so this entry would take them and fail them on signature. Give it its own entity ID, or remove it.',
				$entry['key'],
				empty( $entry['enabled'] ) ? ' (it is disabled; enabled, the registry would refuse it)' : ''
			);
		}
	}

	if ( $loaded ) {
		$downgrades = array_keys(
			array_filter(
				array(
					'VIP_SAML_ALLOW_SHA1'                => allows_sha1(),
					'VIP_SAML_ALLOW_UNAUTHENTICATED_CBC' => allows_unauthenticated_cbc(),
					'VIP_SAML_ALLOW_MISSING_AUDIENCE'    => allows_missing_audience(),
				)
			)
		);

		if ( $downgrades ) {
			$warns[] = sprintf( '%s is on, and a security downgrade applies to every identity provider, not only the one that needed it: %d additional identity provider(s) are trusted on these terms too.', implode( ', ', $downgrades ), count( $loaded ) );
		}

		// PA-vip-sso-225: with 2 or more identity providers loaded and no start record kept, any of them can post a response the site did not ask for.
		if ( ! rejects_unsolicited() ) {
			$warns[] = sprintf( 'VIP_SAML_REJECT_UNSOLICITED is off and %d identity providers are loaded (the primary and %d additional), so any of them can post a response to a sign-in this site never started, and the site accepts it. Turn VIP_SAML_REJECT_UNSOLICITED on, unless a site depends on sign-in that starts at an identity provider.', count( $loaded ) + 1, count( $loaded ) );
		}

		$stale = stale_primary_bindings();
		$found = null === $stale ? 0 : min( $stale['found'], STALE_BINDING_CAP );

		if ( $found > 0 ) {
			$warns[] = sprintf(
				'%s account(s) are bound under an entity ID that is not the primary identity provider\'s now and that no loaded identity provider has, so they cannot sign in with SSO while an additional identity provider is loaded (binding is scoped to the identity provider it was made under). Move each one: wp vip-sso bind <user> --replace --next-sign-in.',
				$found >= STALE_BINDING_CAP ? STALE_BINDING_CAP . ' or more' : (string) $found
			);
		}
	}

	$detail  = array(
		'source'   => idps_source(),
		'loaded'   => array_keys( $loaded ),
		'disabled' => $disabled,
		'rejected' => $rejected,
	);
	$summary = sprintf( '%d additional identity provider(s) loaded: %s.', count( $loaded ), implode( ', ', array_keys( $loaded ) ) );

	if ( isset( $stale ) && null !== $stale ) {
		$detail['stale_bindings_scanned'] = $stale['scanned'];

		if ( $stale['truncated'] ) {
			$detail['stale_bindings_truncated'] = true;

			// No all-clear: only the first rows were looked at.
			if ( 0 === $stale['found'] ) {
				$summary .= sprintf( ' The first %d identity bindings were checked for an entity ID that no identity provider has; there are more, so the rest were not checked.', STALE_BINDING_SCAN );
			}
		}
	}

	return resolve( 'idps', $fails, $warns, $summary, $detail );
}

/**
 * idp_credentials: each loaded additional identity provider's signing
 * certificates parse and are in date, and the class of IdP its entity ID and
 * sign-in URL name. Read from the registry's parsed entry: no configuration
 * build, no query, no blog switch. The sign-in and logout URLs were checked
 * (https outside a local environment) when the entry loaded; single logout
 * for an additional identity provider is local only in this release (D11).
 *
 * @param int $now       Current Unix time.
 * @param int $warn_days Expiry warning window.
 * @return array
 */
function check_idp_credentials( $now, $warn_days ) {
	$loaded = loaded_additional_idps();
	$fails  = array();
	$warns  = array();
	$detail = array();

	// An entry the registry refused for its certificate is not loaded: say which and why.
	foreach ( idps_rejected() as $name => $reason ) {
		if ( in_array( $reason, array( 'certs', 'cert_key' ), true ) ) {
			$fails[] = sprintf( 'Identity provider %s was not loaded: %s.', $name, IDP_REJECTION_REASONS[ $reason ] );
		}
	}

	if ( array() === $loaded && array() === $fails ) {
		return check( 'idp_credentials', 'skip', 'No additional identity providers are loaded.' );
	}

	foreach ( $loaded as $key => $entry ) {
		$infos = array();

		foreach ( array_values( $entry['certs'] ) as $n => $cert ) {
			$info = cert_info( $cert, $now );
			$name = sprintf( 'Identity provider %s: signing certificate %d of %d', $key, $n + 1, count( $entry['certs'] ) );

			if ( null === $info ) {
				$fails[] = $name . ' does not parse.';
			} elseif ( $info['expired'] ) {
				$infos[] = $info;
				$fails[] = sprintf( '%s expired on %s.', $name, $info['expires_on'] );
			} else {
				$infos[] = $info;

				if ( cert_key_is_ec( $cert ) ) {
					$warns[] = ec_key_warning( $name );
				}

				if ( $info['days_left'] <= $warn_days ) {
					$warns[] = sprintf( '%s expires on %s (%s).', $name, $info['expires_on'], days( $info['days_left'] ) );
				}
			}
		}

		usort( $infos, static fn( $a, $b ) => $a['not_after_ts'] <=> $b['not_after_ts'] );

		$detail[ $key ] = array(
			'label'        => $entry['label'],
			'entity_id'    => redact_userinfo( $entry['entity_id'] ),
			'sso_url'      => redact_userinfo( $entry['sso_url'] ),
			'profile'      => idp_profile_for( $entry['entity_id'], $entry['sso_url'] )[0],
			'certificates' => count( $entry['certs'] ),
			'expires_on'   => $infos ? $infos[0]['expires_on'] : '',
			'days_left'    => $infos ? $infos[0]['days_left'] : null,
			'logout'       => 'local',
		);
	}

	return resolve( 'idp_credentials', $fails, $warns, sprintf( 'The signing certificates of %d additional identity provider(s) are valid.', count( $loaded ) ), array( 'idps' => $detail ) );
}

/**
 * idp_roles: each loaded additional identity provider's own role map (plan
 * 0.17.0 D8). An empty map is fine and the default: its users get the default
 * role only. A map is judged as the primary's is (roles that exist, shapes
 * that apply), and one that grants an administrator-level role or Super
 * Admin warns by name, because an additional identity provider is usually
 * another brand's directory. Read through the same functions a sign-in
 * uses, under `Idps\with_idp()`, so it reports what a sign-in through that
 * identity provider would do and never the primary's map.
 *
 * @return array
 */
function check_idp_roles() {
	$loaded = loaded_additional_idps();

	if ( array() === $loaded ) {
		return check( 'idp_roles', 'skip', 'No additional identity providers are loaded.' );
	}

	$fails   = array();
	$warns   = array();
	$detail  = array();
	$network = is_network_mode();
	$manage  = env_flag( 'VIP_SAML_MANAGE_ROLES', false );

	foreach ( array_keys( $loaded ) as $key ) {
		$view   = with_idp(
			$key,
			static fn() => array(
				'map'       => effective_role_map(),
				'attribute' => role_attribute_chosen() ? role_attribute_name( array() ) : '',
			)
		);
		$found  = idp_role_map_findings( $view['map'], $network );
		$prefix = sprintf( 'Identity provider %s:', $key );

		if ( $found['missing'] ) {
			$fails[] = sprintf( '%s the role map names roles that do not exist on this site: %s.', $prefix, implode( ', ', $found['missing'] ) );
		}

		if ( $found['privileged'] ) {
			$warns[] = sprintf( '%s groups mapped to an administrator-level role (one with manage_options, or a user, network, plugin, or theme management capability) or to Super Admin: %s. An additional identity provider should map to the least privilege its users need.', $prefix, implode( ', ', $found['privileged'] ) );
		}

		if ( $found['superadmin_ignored'] ) {
			$warns[] = sprintf( '%s groups mapped to superadmin are ignored outside network mode: %s.', $prefix, implode( ', ', $found['superadmin_ignored'] ) );
		}

		if ( $found['unrecognized'] ) {
			$warns[] = sprintf( '%s groups mapped to a value VIP SSO does not recognize, so signing in with them changes no role: %s.', $prefix, implode( ', ', $found['unrecognized'] ) );
		}

		if ( array() !== $view['map'] && false === $manage ) {
			$warns[] = sprintf( '%s VIP_SAML_MANAGE_ROLES is off, so its role map is not applied.', $prefix );
		}

		if ( array() === $view['map'] && '' !== $view['attribute'] ) {
			$warns[] = false === $manage
				? sprintf( '%s a group attribute (%s) is set but the role map is empty, and VIP_SAML_MANAGE_ROLES is off, so roles are not managed and an empty map changes no role of an existing account.', $prefix, $view['attribute'] )
				: sprintf( '%s a group attribute (%s) is set but the role map is empty, so every user gets the default role.', $prefix, $view['attribute'] );
		}

		$detail[ $key ] = array(
			'groups'            => count( $view['map'] ),
			'group_attribute'   => $view['attribute'],
			'missing_roles'     => $found['missing'],
			'privileged_groups' => $found['privileged'],
			'default_role_only' => array() === $view['map'],
			'roles_managed'     => false !== $manage,
		);
	}

	return resolve( 'idp_roles', $fails, $warns, sprintf( 'The role maps of %d additional identity provider(s) name roles that exist and none is administrator-level.', count( $loaded ) ), array( 'idps' => $detail ) );
}

/**
 * What is wrong with one role map, by group, as check_role_map() judges the
 * primary's: roles that do not exist here, groups that reach an
 * administrator-level role (or Super Admin in network mode), `superadmin`
 * entries that do nothing outside network mode, and values that change no role.
 *
 * @param array $map          Role map, group => value.
 * @param bool  $network_mode Whether SSO runs network-wide.
 * @return array { missing: string[], privileged: string[], superadmin_ignored: string[], unrecognized: string[] }
 */
function idp_role_map_findings( array $map, $network_mode ) {
	$found = array(
		'missing'            => array(),
		'privileged'         => array(),
		'superadmin_ignored' => array(),
		'unrecognized'       => array(),
	);

	foreach ( $map as $group => $value ) {
		$parsed = mapped_roles( $value );

		foreach ( $parsed['roles'] as $role ) {
			if ( null === get_role( $role ) ) {
				$found['missing'][ $role ] = $role;
			}
		}

		if ( $parsed['superadmin'] && ! $network_mode ) {
			$found['superadmin_ignored'][] = (string) $group;
		}

		if ( ( $parsed['superadmin'] && $network_mode ) || grants_admin( $parsed['roles'] ) ) {
			$found['privileged'][] = (string) $group;
		}

		if ( ! is_recognized_role_map_value( $value ) ) {
			$found['unrecognized'][] = (string) $group;
		}
	}

	$found['missing'] = array_values( $found['missing'] );

	return $found;
}

/**
 * Callbacks on a hook, by priority, read from core's registry without
 * running them.
 *
 * @param string $hook Hook name.
 * @return array Priority => callbacks.
 */
function hook_callbacks( $hook ) {
	$registered = $GLOBALS['wp_filter'][ $hook ] ?? null;

	if ( is_object( $registered ) && isset( $registered->callbacks ) && is_array( $registered->callbacks ) ) {
		return $registered->callbacks;
	}

	return is_array( $registered ) ? $registered : array();
}

/**
 * A callback as a readable name.
 *
 * @param mixed $callback Callback.
 * @return string
 */
function describe_callback( $callback ) {
	if ( is_string( $callback ) ) {
		return $callback;
	}

	if ( is_array( $callback ) && 2 === count( $callback ) ) {
		$class = is_object( $callback[0] ) ? get_class( $callback[0] ) : (string) $callback[0];

		return $class . '::' . (string) $callback[1];
	}

	if ( $callback instanceof \Closure ) {
		$reflection = new \ReflectionFunction( $callback );

		return sprintf( 'closure in %s:%d', basename( (string) $reflection->getFileName() ), $reflection->getStartLine() );
	}

	return is_object( $callback ) ? get_class( $callback ) : 'unknown callback';
}

/**
 * dashboard_sync_removed: the token-based VIP Dashboard organization sync was
 * removed in 0.12.0. Warns when any of its settings is still set, as a
 * constant, a VIP_SSO_CONFIG key, a WPVIP_SSO_* variable or a legacy
 * VIP_SAML_* server environment variable. Names only: a value is never read
 * into the report, because one of them is an Organization Admin token.
 *
 * @param callable|null $resolve_forced Returns the wpsimplesaml_force answer; run() passes one that asks once per run. Null asks the filter itself.
 * @return array
 */
function check_dashboard_sync_removed( ?callable $resolve_forced = null ) {
	$config = defined( 'VIP_SSO_CONFIG' ) && is_array( constant( 'VIP_SSO_CONFIG' ) ) ? constant( 'VIP_SSO_CONFIG' ) : array();
	$found  = array();

	foreach ( REMOVED_DASHBOARD_SETTINGS as $name => $key ) {
		if (
			defined( $name )
			|| array_key_exists( $key, $config )
			|| null !== dashboard_env_var( $name )
			|| false !== getenv( $name )
			|| isset( $_ENV[ $name ] )
		) {
			$found[] = $name;
		}
	}

	if ( ! $found ) {
		return check( 'dashboard_sync_removed', 'pass', 'No settings from the removed VIP Dashboard sync are set.' );
	}

	$message = sprintf(
		'The VIP Dashboard sync was removed in 0.12.0 and these settings are ignored: %s. Delete them.',
		implode( ', ', $found )
	);

	if ( in_array( 'VIP_SAML_DASHBOARD_TOKEN', $found, true ) ) {
		$message .= ' Revoke the token in the VIP Dashboard.';
	}

	// Only say forcing is gone when nothing forces SSO now: the code, the
	// environment, a config source and the settings screen all answer
	// through the same filter the sign-in path uses.
	$forced = null !== $resolve_forced ? (bool) $resolve_forced() : (bool) apply_filters( 'wpsimplesaml_force', false );

	if ( ! $forced ) {
		$message .= ' SSO is no longer forced by the organization setting, and nothing else forces it on this site. If you relied on that, set VIP_SAML_FORCE (WPVIP_SSO_FORCE on VIP) to true yourself.';
	}

	return check( 'dashboard_sync_removed', 'warn', $message, array( 'removed_settings' => $found ) );
}

/** Seconds an expired replay claim may stay stored before replay_store warns that the purge is not running: one day. */
const REPLAY_PURGE_STALE_AFTER = 86400;

/**
 * replay_store: whether the plugin's two claim tables (replay claims and
 * NameID claims) exist, and whether the hourly purge is keeping up. Runs one
 * query, Store\status() (the oldest expiry in the replay table, and a probe
 * of both tables; it errors when either is missing), and never installs
 * anything or claims a row: the install self-test runs in Store\install(),
 * never here. It reads the self-test result install() recorded, which
 * costs no query.
 *
 * - fail: a table is missing, the query failed, or the installer's self-test
 *   failed. Every sign-in response and logout request is refused until the
 *   tables exist (replay protection fails closed), so a deploy gate must see
 *   it; a failed self-test means the claim table does not arbitrate.
 * - warn: the oldest replay claim expired more than a day ago, so the purge
 *   (purge_expired_replay_records()) is not running. Harmless to security,
 *   but the table grows.
 *
 * @return array
 */
function check_replay_store() {
	$status = replay_store_status();
	$oldest = isset( $status['oldest_expires_at'] ) ? (int) $status['oldest_expires_at'] : null;
	$detail = array(
		'installed'         => ! empty( $status['installed'] ),
		'oldest_expires_at' => $oldest,
		'reason'            => isset( $status['reason'] ) ? (string) $status['reason'] : '',
	);

	if ( ! $detail['installed'] ) {
		if ( 'table_missing' === $detail['reason'] ) {
			return check(
				'replay_store',
				'fail',
				'A replay protection table is missing, so every sign-in response and logout request is refused until it exists. Activate the plugin again, or run wp vip-sso install-tables.',
				$detail
			);
		}

		if ( 'self_test_failed' === $detail['reason'] ) {
			return check(
				'replay_store',
				'fail',
				'The replay protection tables exist, but the installer\'s self-test failed: a test claim did not behave. Check that both tables use InnoDB, then run wp vip-sso install-tables --force. See the audit log for store_install_failed.',
				$detail
			);
		}

		return check(
			'replay_store',
			'fail',
			'The replay protection tables could not be queried, so every sign-in response and logout request is refused. Check the database connection and the audit log for replay_store_unavailable.',
			$detail
		);
	}

	if ( null !== $oldest && $oldest < time() - REPLAY_PURGE_STALE_AFTER ) {
		return check(
			'replay_store',
			'warn',
			'Replay claims that expired more than a day ago are still stored, so the hourly purge is not running. Check that WP-Cron runs and that vip_sso_purge_replay_records is scheduled.',
			$detail
		);
	}

	return check( 'replay_store', 'pass', 'Replay protection is on: the replay and NameID claim tables are installed.', $detail );
}

/**
 * back_channel_logout: whether POST /sso/sls accepts a SOAP (back-channel)
 * logout request, and why. It does only when the IdP
 * metadata the site holds lists a SOAP SingleLogoutService; otherwise the
 * request is refused before its body is parsed. Never a warning or failure:
 * off is the default for a site whose IdP does not use back-channel logout.
 * Reads values already loaded for the config and at most one local file;
 * runs no query of its own beyond the option reads the metadata filters do.
 *
 * @return array
 */
function check_back_channel_logout() {
	$found  = soap_logout_advertisement();
	$source = '' === $found['source'] ? '' : ' (' . $found['source'] . ')';
	$detail = array(
		'enabled' => $found['advertised'],
		'reason'  => $found['reason'],
		'source'  => $found['source'],
	);

	switch ( $found['reason'] ) {
		case 'advertised':
			$message = sprintf( 'Back-channel (SOAP) logout is on: the IdP metadata%s lists a SOAP single logout service, so /sso/sls accepts signed SOAP logout requests.', $source );
			break;
		case 'settings_only':
			$message = 'Back-channel (SOAP) logout is off: the identity provider is set by individual settings, which carry no metadata document, so /sso/sls refuses SOAP logout requests before parsing them. To use it, supply the IdP metadata that lists the SOAP service (VIP_SAML_IDP_METADATA_XML_PATH or pasted metadata). Front-channel logout is unaffected.';
			break;
		case 'no_soap_binding':
			$message = sprintf( 'Back-channel (SOAP) logout is off: the IdP metadata%s lists no SOAP single logout service, so /sso/sls refuses SOAP logout requests before parsing them. Front-channel logout is unaffected.', $source );
			break;
		case 'unreadable_metadata':
			$message = sprintf( 'Back-channel (SOAP) logout is off: the IdP metadata%s could not be read for a SOAP single logout service, so /sso/sls refuses SOAP logout requests before parsing them. Front-channel logout is unaffected.', $source );
			break;
		default:
			$message = 'Back-channel (SOAP) logout is off: there is no IdP metadata document that lists a SOAP single logout service, so /sso/sls refuses SOAP logout requests before parsing them. Front-channel logout is unaffected.';
	}

	return check( 'back_channel_logout', 'pass', $message, $detail );
}

/**
 * identity_binding: which administrator-level accounts an SSO sign-in can reach.
 *
 * In strict mode (the default) an administrator-level account that no operator
 * has bound to its identity provider NameID cannot sign in with SSO, so this
 * lists exactly who would be refused and names the command that fixes it. In
 * first-login mode they would bind to whoever signs in first, which warns.
 * With the setting off no binding is checked, which warns. A requested
 * transient NameID cannot be bound at all. With per-site SSO configs on a
 * multisite, a bound administrator-level account whose binding records no
 * identity provider (written before 0.8.0) cannot sign in until an operator
 * binds it again, which warns; the IdP is read from the same cached meta, so
 * it adds no query.
 *
 * Read only, and only from `wp vip-sso preflight` and the preflight ability,
 * never on a sign-in. `live` (the CLI) counts now through Census\count_live()
 * with a Census\CENSUS_CLI_SECONDS budget and writes no snapshot; past the
 * budget it warns with the sites examined. `snapshot` (the ability) reads the
 * census snapshot the settings notice reads and counts nothing. Both put
 * `census_source` and `computed_at` in the detail. The mode is read without
 * writing its audit lines.
 *
 * @param array  $config Built config.
 * @param int    $cap    Most accounts to examine (Identity\MAX_EXAMINED by
 *                       default); a parameter so a test can use a small cap.
 * @param string $source `live` or `snapshot`.
 * @return array
 */
function check_identity_binding( array $config, $cap = MAX_EXAMINED, $source = 'live' ) {
	$mode   = binding_mode( false );
	$detail = array( 'mode' => $mode );

	if ( MODE_OFF === $mode ) {
		return check( 'identity_binding', 'warn', 'Identity binding is off (VIP_SAML_IDENTITY_BINDING): a sign-in whose email matches an account signs in to it whatever identity provider principal it came from. Remove the setting to restore the default, strict.', $detail );
	}

	$warns     = array();
	$requested = is_array( $config['sp'] ?? null ) ? ( $config['sp']['NameIDFormat'] ?? null ) : null;
	$requested = null === $requested ? env( 'VIP_SAML_NAMEID_FORMAT' ) : $requested;

	$transient                            = is_transient_format( $requested );
	$detail['requested_nameid_transient'] = $transient;

	if ( $transient ) {
		$warns[] = 'The service provider requests a transient NameID, which cannot be bound, so administrator-level accounts cannot sign in with SSO. Use a persistent or emailAddress NameID.';
	}

	if ( 'snapshot' === $source ) {
		return identity_binding_from_snapshot( $mode, $warns, $detail );
	}

	$census   = count_live( CENSUS_CLI_SECONDS, $cap );
	$accounts = $census['accounts'];
	$overview = $census['overview'];
	$unbound  = $census['unbound'];
	$pending  = 0;
	$legacy   = 0;
	$no_idp   = array();
	$scoped   = per_site_mode(); // Per-site configs only: with several IdPs on one config an unrecorded binding is the primary's.

	foreach ( $overview as $id => $row ) {
		if ( 'pending' === $row['status'] ) {
			++$pending;
		} elseif ( 'legacy' === $row['status'] ) {
			++$legacy;
		}

		if ( $scoped && in_array( $row['status'], array( 'bound', 'legacy' ), true ) && '' === $row['idp'] ) {
			$no_idp[] = $id;
		}
	}

	$detail += array(
		'total_admin_level' => $accounts['total'],
		'examined'          => count( $accounts['ids'] ),
		'truncated'         => $accounts['truncated'],
		'unbound_count'     => count( $unbound ),
		'unbound_ids'       => array_slice( $unbound, 0, LIST_CAP ),
		'pending_count'     => $pending,
		'legacy_count'      => $legacy,
		'census_source'     => 'live',
		'computed_at'       => time(),
	);

	if ( ! empty( $accounts['more'] ) ) {
		$detail['more_accounts'] = true;
	}

	if ( isset( $accounts['complete'] ) && ! $accounts['complete'] ) {
		$detail['census_complete'] = false;
		$detail['sites_examined']  = (int) $accounts['sites_examined'];
		$detail['sites_total']     = (int) $accounts['sites_total'];
	}

	// Network mode on a multisite: the accounts of every site were counted
	// (red-team 0.12.1 PR-02). Only then, so every other report is unchanged.
	if ( 'network' === ( $accounts['scope'] ?? 'site' ) ) {
		$detail['scope'] = 'network';
	}

	// Per-site configs only, so a single-site or network-mode report is unchanged.
	if ( $scoped ) {
		$detail['idp_unrecorded_count'] = count( $no_idp );
	}

	// Additional identity providers configured: administrator-level accounts
	// bound to an identity provider nothing serves now (a removed or skipped
	// entry) cannot sign in until an operator rebinds them (plan 0.17.0 6.1,
	// control 8). In memory, from the census rows already read. Nothing is
	// added to a report without one, so a single-IdP report is unchanged.
	if ( array() !== idps_stored() || array() !== idps_rejected() || array() !== unloaded_bound_idps() ) {
		$served   = array_filter( array_merge( array( (string) ( $config['idp']['entityId'] ?? '' ) ), loaded_entity_ids() ), 'strlen' );
		$unserved = array_keys( array_filter( $overview, static fn( $row ) => in_array( $row['status'], array( 'bound', 'legacy' ), true ) && '' !== (string) $row['idp'] && ! in_array( $row['idp'], $served, true ) ) );
		// The keys those accounts were bound under (red team 0.18.0 PR-01), so the warning still names the IdP after its entry is gone.
		$removed = array_values( array_unique( array_filter( array_map( 'strval', array_values( unloaded_bound_idps() ) ), 'strlen' ) ) );

		$detail['idp_unloaded_count'] = count( $unserved );

		if ( $removed ) {
			$detail['idp_unloaded_keys'] = array_slice( $removed, 0, LIST_CAP );
		}

		if ( $unserved ) {
			$warns[] = sprintf(
				'%d administrator-level account(s) are bound to an identity provider this site no longer loads%s, so they cannot sign in with SSO until an operator moves them to one that is loaded: wp vip-sso bind <user> --replace --next-sign-in --idp=<key> (without --idp the bind targets the primary). The primary identity provider cannot sign in to them. Loaded keys: %s. IDs: %s%s.',
				count( $unserved ),
				$removed ? ' (key ' . implode( ', ', array_slice( $removed, 0, 10 ) ) . ')' : '',
				implode( ', ', array_map( 'strval', array_keys( idps_all() ) ) ),
				implode( ', ', array_slice( $unserved, 0, 10 ) ),
				count( $unserved ) > 10 ? sprintf( ' and %d more', count( $unserved ) - 10 ) : ''
			);
		}
	}

	if ( $no_idp ) {
		$shown   = array_slice( $no_idp, 0, 10 );
		$warns[] = sprintf(
			'%d administrator-level account(s) were bound before 0.8.0 and record no identity provider. With per-site SSO configs they cannot sign in with SSO until an operator binds them again on the site whose identity provider they use: wp vip-sso bind <user> --replace --next-sign-in --url=<site>. IDs: %s%s.',
			count( $no_idp ),
			implode( ', ', $shown ),
			count( $no_idp ) > count( $shown ) ? sprintf( ' and %d more', count( $no_idp ) - count( $shown ) ) : ''
		);
	}

	if ( $unbound ) {
		$shown = array_slice( $unbound, 0, 10 );
		$list  = implode( ', ', $shown ) . ( count( $unbound ) > count( $shown ) ? sprintf( ' and %d more (wp vip-sso bindings lists them)', count( $unbound ) - count( $shown ) ) : '' );

		if ( MODE_FIRST_LOGIN === $mode ) {
			$warns[] = sprintf( 'Identity binding is first-login and %d administrator-level account(s) are not bound: whoever signs in to one first becomes bound to it. Bind them first with wp vip-sso bind <user> --next-sign-in. IDs: %s.', count( $unbound ), $list );
		} else {
			$warns[] = sprintf( '%d administrator-level account(s) are not bound to an SSO identity and cannot sign in with SSO until an operator binds them: wp vip-sso bind <user> --next-sign-in or --name-id. IDs: %s.', count( $unbound ), $list );
		}
	}

	$warns = array_merge( $warns, identity_binding_census_warns( $accounts ) );

	if ( 0 === $accounts['total'] ) {
		return resolve( 'identity_binding', array(), $warns, 'There are no administrator-level accounts to bind.', $detail );
	}

	return resolve(
		'identity_binding',
		array(),
		$warns,
		$pending
			? sprintf( 'Every administrator-level account is bound or approved for its next sign-in (%d checked).', count( $accounts['ids'] ) )
			: sprintf( 'Every administrator-level account is bound (%d checked).', count( $accounts['ids'] ) ),
		$detail
	);
}

/**
 * What a live count that did not read everything says: the budget ran out,
 * the count stopped at its row cap, or the read failed. Census\count_live()
 * counts every account it reads, so `total` always equals the IDs read and
 * there is no "only N of M examined" case.
 *
 * A failure that cannot clear on its own (the `meta_key` index of the user
 * meta table is missing, so the FORCE INDEX statement is refused) does not
 * tell the operator to run the check again; a transient one does (verify
 * 0.12.1 r4 V4-04).
 *
 * @param array $accounts The `accounts` of Census\count_live().
 * @return string[]
 */
function identity_binding_census_warns( array $accounts ) {
	$warns = array();
	$error = (string) ( $accounts['read_error'] ?? '' );

	// Census\count_live() reports a failed read as incomplete too: only a
	// count that ran out of time gets the budget sentence.
	if ( '' === $error && isset( $accounts['complete'] ) && ! $accounts['complete'] ) {
		$warns[] = sprintf( 'The count reached its %d-second budget with %d of %d sites examined, so administrator-level accounts of the other sites are not counted.', CENSUS_CLI_SECONDS, (int) $accounts['sites_examined'], (int) $accounts['sites_total'] );
	}

	if ( ! empty( $accounts['more'] ) ) {
		// A count that stopped at its row cap: the total is then the number
		// read, and how many more exist is not counted.
		$warns[] = sprintf( 'More administrator-level accounts may exist on the sites examined than the %d that were read; wp vip-sso bindings lists what it can reach.', count( $accounts['ids'] ) );
	}

	if ( '' !== $error ) {
		// The walk stops at the failed page: what was read before it is
		// counted, nothing after it (no fallback count).
		$failed = 'network' === ( $accounts['scope'] ?? 'site' )
			? sprintf( 'The administrator-level accounts of the network could not be read in full (%d of %d sites examined), so the count is incomplete', (int) ( $accounts['sites_examined'] ?? 0 ), (int) ( $accounts['sites_total'] ?? 0 ) )
			: 'The administrator-level accounts of this site could not be read, so the count is incomplete';

		$warns[] = 'permanent' === $error
			? $failed . '. The failure is not temporary: the user meta table has no index named meta_key, which this count reads through.'
			: $failed . '; run the check again.';
	}

	return $warns;
}

/**
 * The identity_binding result from the census snapshot, for the ability
 * (Census\snapshot(); nothing is counted). Read-only: it books no census job
 * and writes nothing (SecUnit, 0.14.0 fix batch 1). The ability is annotated
 * read-only and any reader with the diagnostics capability may call it over
 * REST, so only the settings screen books (Admin\unbound_admins_notice()),
 * besides the bumps of a change. No snapshot yet is a skip that says no count
 * is stored and how to get one (a warn when something else already warns);
 * a stale or incomplete one warns and says so, and one that counted no
 * unbound account but is incomplete or failed warns that the count could not
 * be finished (never a pass). The snapshot holds numbers
 * only, so there are no account IDs, pending or legacy counts here.
 *
 * @param string   $mode   Binding mode.
 * @param string[] $warns  Warnings so far.
 * @param array    $detail Detail so far.
 * @return array
 */
function identity_binding_from_snapshot( $mode, array $warns, array $detail ) {
	$snapshot                = snapshot();
	$detail['census_source'] = 'snapshot';

	if ( null === $snapshot ) {
		$detail['computed_at'] = null;
		$warns[]               = 'No count of administrator-level accounts that are not bound is stored yet. Opening the SSO settings screen starts one; run `wp vip-sso preflight` for the count now.';

		return check( 'identity_binding', count( $warns ) > 1 ? 'warn' : 'skip', implode( ' ', $warns ), $detail );
	}

	$stale   = is_stale( $snapshot );
	$recount = needs_recount( $snapshot );
	$error   = (string) ( $snapshot['read_error'] ?? '' );
	$unbound = max( 0, (int) $snapshot['unbound'] );
	$total   = max( 0, (int) $snapshot['total'] );
	$partial = ! empty( $snapshot['more'] ) || empty( $snapshot['complete'] );

	$detail += array(
		'total_admin_level' => $total,
		'truncated'         => $partial,
		'unbound_count'     => $unbound,
		'stale'             => $stale,
		'computed_at'       => (int) $snapshot['computed_at'],
	);

	if ( 'network' === ( $snapshot['scope'] ?? 'site' ) ) {
		$detail['scope'] = 'network';
	}

	if ( $recount ) {
		$warns[] = 'The count is out of date; this is the previous one. Opening the SSO settings screen updates it; run `wp vip-sso preflight` for the count now.';
	}

	if ( $unbound && MODE_FIRST_LOGIN === $mode ) {
		$warns[] = sprintf( 'Identity binding is first-login and %d administrator-level account(s) are not bound: whoever signs in to one first becomes bound to it. Bind them first with wp vip-sso bind <user> --next-sign-in. wp vip-sso bindings lists them.', $unbound );
	} elseif ( $unbound ) {
		$warns[] = sprintf( '%d administrator-level account(s) are not bound to an SSO identity and cannot sign in with SSO until an operator binds them: wp vip-sso bind <user> --next-sign-in or --name-id. wp vip-sso bindings lists them.', $unbound );
	}

	if ( ! empty( $snapshot['more'] ) ) {
		$warns[] = 'More administrator-level accounts may exist than were examined.';
	}

	if ( '' !== $error ) {
		$detail['read_error'] = $error;
		$warns[]              = 'The last count could not read every administrator-level account, so these numbers may be low. Run wp vip-sso preflight for the cause.';
	} elseif ( empty( $snapshot['complete'] ) && (int) $snapshot['sites_total'] > 0 ) {
		$warns[] = sprintf( '%d of %d sites examined so far.', (int) $snapshot['sites_examined'], (int) $snapshot['sites_total'] );
	}

	// Fail loud (SecUnit, 0.14.0): a zero from a count that did not finish or
	// whose read failed is a warn that says so, never a pass.
	if ( 0 === $unbound && ( $partial || '' !== $error ) ) {
		$warns[] = 'VIP SSO could not finish counting administrator-level accounts that are not bound. Run `wp vip-sso preflight` for a live count.';
	}

	if ( 0 === $total && ! $partial ) {
		return resolve( 'identity_binding', array(), $warns, 'There are no administrator-level accounts to bind.', $detail );
	}

	return resolve( 'identity_binding', array(), $warns, sprintf( 'Every administrator-level account is bound or approved for its next sign-in (%d counted).', $total ), $detail );
}

/**
 * A certificate body with armour and whitespace removed, for de-duplication.
 *
 * @param string $cert Certificate.
 * @return string
 */
function cert_body( $cert ) {
	return (string) \OneLogin\Saml2\Utils::formatCert( normalize_pem( $cert ), false );
}

/**
 * How many configured IdP signing certificates are extras: not the first
 * (`x509cert`) and not one the operator named (VIP_SAML_IDP_CERT_NEW, the
 * signing certificates of operator-supplied metadata, up to CERT_SET_MAX).
 * The same split Identity\verified_certs() makes at a sign-in, by the same
 * fingerprints (Identity\operator_named_certs()).
 *
 * @param array $idp The built config's `idp`.
 * @return int
 */
function extra_signing_certs( array $idp ) {
	return count( configured_signing_certs( $idp ) ) - count( operator_named_certs( $idp )['configured'] );
}

/**
 * Parse a certificate given as PEM or as a bare base64 body.
 *
 * @param string $cert Certificate.
 * @return \OpenSSLCertificate|false
 */
function read_cert( $cert ) {
	$pem = (string) \OneLogin\Saml2\Utils::formatCert( normalize_pem( $cert ) );

	if ( '' === $pem ) {
		return false;
	}

	// @ - openssl raises a PHP warning on garbage; that is a check result here.
	$x509 = @openssl_x509_read( $pem ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged

	drain_openssl_errors();

	return $x509;
}

/**
 * Whether a certificate's public key is an elliptic curve key. The key floor
 * accepts EC P-256, but the vendored xmlseclibs has no ECDSA support, so an
 * identity provider that signs with one loads and then fails every sign-in:
 * callers warn about it. CPU only.
 *
 * @param string $cert Certificate, PEM or bare base64.
 * @return bool False when it does not parse.
 */
function cert_key_is_ec( $cert ) {
	$x509 = read_cert( (string) $cert );
	$key  = false !== $x509 ? openssl_pkey_get_public( $x509 ) : false;
	$info = false !== $key ? openssl_pkey_get_details( $key ) : false;

	drain_openssl_errors();

	return is_array( $info ) && OPENSSL_KEYTYPE_EC === ( $info['type'] ?? null );
}

/**
 * The sentence for an identity provider certificate with an elliptic curve key.
 *
 * @param string $name What the certificate is, such as "IdP signing certificate".
 * @return string
 */
function ec_key_warning( $name ) {
	return sprintf( '%s has an elliptic curve (EC) key. VIP SSO cannot verify ECDSA signatures, so every sign-in through this identity provider will fail. Ask the identity provider for an RSA signing certificate of 2048 bits or more.', $name );
}

/**
 * Public metadata of a certificate: never its body.
 *
 * @param string $cert Certificate.
 * @param int    $now  Current Unix time.
 * @return array|null Null when it does not parse.
 */
function cert_info( $cert, $now ) {
	$x509 = read_cert( $cert );

	if ( false === $x509 ) {
		return null;
	}

	$parsed = openssl_x509_parse( $x509 );

	if ( ! is_array( $parsed ) || ! isset( $parsed['validTo_time_t'] ) ) {
		return null;
	}

	$not_after = (int) $parsed['validTo_time_t'];

	return array(
		'subject'      => distinguished_name( $parsed['subject'] ?? array() ),
		'issuer'       => distinguished_name( $parsed['issuer'] ?? array() ),
		'serial'       => (string) ( $parsed['serialNumberHex'] ?? $parsed['serialNumber'] ?? '' ),
		'not_before'   => gmdate( 'Y-m-d\TH:i:s\Z', (int) ( $parsed['validFrom_time_t'] ?? 0 ) ),
		'not_after'    => gmdate( 'Y-m-d\TH:i:s\Z', $not_after ),
		'not_after_ts' => $not_after,
		'expires_on'   => gmdate( 'Y-m-d', $not_after ),
		'expired'      => $not_after <= $now,
		'days_left'    => days_between( $now, $not_after ),
	);
}

/**
 * Whole calendar days in UTC from $from's date to $to's date: a date
 * difference, not a rounded duration, so the count always agrees with the
 * YYYY-MM-DD printed beside it. Later today is 0, any time tomorrow is 1.
 * Unix time has no leap seconds, so a UTC day number is floor( t / 86400 ).
 *
 * @param int $from Unix time (now).
 * @param int $to   Unix time (expiry).
 * @return int Negative when $to's date is before $from's.
 */
function days_between( $from, $to ) {
	return (int) ( floor( $to / DAY_IN_SECONDS ) - floor( $from / DAY_IN_SECONDS ) );
}

/**
 * The cert_info() fields that go into output.
 *
 * @param array $info cert_info() result.
 * @return array
 */
function public_cert_info( array $info ) {
	return array(
		'subject'    => $info['subject'],
		'issuer'     => $info['issuer'],
		'serial'     => $info['serial'],
		'not_before' => $info['not_before'],
		'not_after'  => $info['not_after'],
		'days_left'  => $info['days_left'],
	);
}

/**
 * openssl_x509_parse()'s subject/issuer array as "CN=..., O=...".
 *
 * @param array $parts Name parts.
 * @return string
 */
function distinguished_name( $parts ) {
	$out = array();

	foreach ( (array) $parts as $key => $value ) {
		foreach ( (array) $value as $one ) {
			$out[] = $key . '=' . $one;
		}
	}

	return implode( ', ', $out );
}

/**
 * "1 day" / "10 days" / "-3 days".
 *
 * @param int $n Days.
 * @return string
 */
function days( $n ) {
	return sprintf( 1 === abs( (int) $n ) ? '%d day' : '%d days', (int) $n );
}

/**
 * Clear OpenSSL's error queue so a failed parse here does not surface in a
 * later, unrelated openssl_error_string() call.
 */
function drain_openssl_errors() {
	while ( false !== openssl_error_string() ) {
		continue;
	}
}
