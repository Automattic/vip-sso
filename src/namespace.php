<?php
/**
 * VIP layer bootstrap and configuration helpers.
 *
 * Every integration point below is a public upstream hook. Upstream's own
 * admin layer registers callbacks at priority 10 that REPLACE the incoming
 * value (get_config, filter_forced_sso, filter_role_management), so all VIP
 * callbacks that must be able to override the point-and-click UI attach at
 * priority 20. If a behavior cannot be achieved through an upstream hook,
 * the fix is an upstream PR, never a vendor patch.
 * bin/check-upstream-contract.php enforces that the hooks used here still
 * exist after an upstream version bump.
 *
 * Precedence everywhere: kill switch > env vars / constants > admin UI.
 */

namespace WPVIP\SSO;

const OPTION_NAME = 'vip_simple_saml_settings';

/**
 * Map of individual override constants to their key in the single
 * VIP_SSO_CONFIG array (a plain PHP assoc array, present before this
 * plugin loads when set; keys mirror integration.json's config.keys).
 * Deliberately excludes VIP_SAML_KILL_SWITCH: it must stay independently
 * flippable via env var even when delivered config is itself broken.
 *
 * @return array Constant name => config array key.
 */
function config_key_map() {
	return array(
		'VIP_SAML_IDP_METADATA_XML_PATH'      => 'idp_metadata_xml_path',
		'VIP_SAML_IDP_ENTITY_ID'              => 'idp_entity_id',
		'VIP_SAML_IDP_SSO_URL'                => 'idp_sso_url',
		'VIP_SAML_IDP_CERT'                   => 'idp_cert',
		'VIP_SAML_IDP_CERT_NEW'               => 'idp_cert_new',
		'VIP_SAML_SP_ENTITY_ID'               => 'sp_entity_id',
		'VIP_SAML_SP_CERT'                    => 'sp_cert',
		'VIP_SAML_SP_KEY'                     => 'sp_key',
		'VIP_SAML_NAMEID_FORMAT'              => 'nameid_format',
		'VIP_SAML_REQUESTED_AUTHN_CONTEXT'    => 'requested_authn_context',
		'VIP_SAML_FORCE'                      => 'force',
		'VIP_SAML_HIDE_LOGIN_LINK'            => 'hide_login_link',
		'VIP_SAML_ALLOW_VIP_SUPPORT'          => 'allow_vip_support',
		'VIP_SAML_ROLE_ATTRIBUTE'             => 'role_attribute',
		'VIP_SAML_ROLE_MAP'                   => 'role_map',
		'VIP_SAML_DEFAULT_ROLE'               => 'default_role',
		'VIP_SAML_MANAGE_ROLES'               => 'manage_roles',
		'VIP_SAML_ADD_USERS_TO_SITE'          => 'add_users_to_site',
		'VIP_SAML_ALLOWED_HOSTS'              => 'allowed_hosts',
		'VIP_SAML_NETWORK_MODE'               => 'network_mode',
		'VIP_SAML_ATTRIBUTE_MAP'              => 'attribute_map',
		'VIP_SAML_SIGN_REQUESTS'              => 'sign_requests',
		'VIP_SAML_WANT_ASSERTIONS_SIGNED'     => 'want_assertions_signed',
		'VIP_SAML_WANT_MESSAGES_SIGNED'       => 'want_messages_signed',
		'VIP_SAML_IDP_SLO_URL'                => 'idp_slo_url',
		'VIP_SAML_WANT_ASSERTIONS_ENCRYPTED'  => 'want_assertions_encrypted',
		'VIP_SAML_REQUIRE_AES_GCM'            => 'require_aes_gcm',
		'VIP_SAML_ALLOW_UNAUTHENTICATED_CBC'  => 'allow_unauthenticated_cbc',
		'VIP_SAML_ALLOW_MISSING_AUDIENCE'     => 'allow_missing_audience',
		'VIP_SAML_ALLOW_SHA1'                 => 'allow_sha1',
		'VIP_SAML_IDENTITY_BINDING'           => 'identity_binding',
		'VIP_SAML_REJECT_UNSOLICITED'         => 'reject_unsolicited',
		'VIP_SAML_REFUSE_JETPACK_USER_TOKENS' => 'refuse_jetpack_user_tokens',
		'VIP_SAML_SUBJECT_ATTRIBUTE'          => 'subject_attribute',
		'VIP_SAML_REQUIRE_2FA'                => 'require_2fa',
		'VIP_SAML_2FA_SCOPE'                  => 'two_factor_scope',
		'VIP_SAML_2FA_UNENROLLED'             => 'two_factor_unenrolled',
	);
}

/**
 * Look up a value from VIP_SSO_CONFIG for a given override constant name.
 * Missing or malformed config (not defined, not an array, key absent)
 * returns null rather than fataling, so a broken IC config degrades to the
 * next precedence layer instead of breaking the site.
 *
 * @param string $name Override constant name, e.g. VIP_SAML_FORCE.
 * @return mixed|null
 */
function config_value( $name ) {
	if ( ! defined( 'VIP_SSO_CONFIG' ) ) {
		return null;
	}

	$map = config_key_map();

	if ( ! isset( $map[ $name ] ) ) {
		return null;
	}

	$config = constant( 'VIP_SSO_CONFIG' );

	if ( ! is_array( $config ) || ! array_key_exists( $map[ $name ], $config ) ) {
		return null;
	}

	$value = $config[ $map[ $name ] ];

	// An empty value is "not delivered", not "delivered as empty" - the same
	// rule the platform class applies before defining per-key constants, and
	// what every `null !== env()` "is this managed?" check relies on.
	if ( null === $value || '' === $value ) {
		return null;
	}

	return $value;
}

/**
 * Wire the VIP layer into upstream's public filters.
 */
function bootstrap() {
	// Multisite estates default to network mode: one IdP, one settings screen,
	// cross-site delegation. Upstream can't detect this itself for mu-plugins
	// (it checks the active-plugins table), so we drive its filter.
	add_filter( 'wpsimplesaml_network_activated', __NAMESPACE__ . '\\network_mode', 10 );

	// Config pipeline (see src/config.php header for the flow).
	add_filter( 'wpsimplesaml_idp_metadata_xml_path', __NAMESPACE__ . '\\Config\\idp_metadata_xml_path', 10 );
	// One later than upstream's Admin\get_config_from_db(), which upstream adds
	// to this hook at 10 on plugins_loaded, after this line has run: at the
	// same priority upstream's callback would run second and put a stored
	// document back over the carrier (verify 0.12.1 r3 V3-02). The contract
	// check pins upstream's priority.
	add_filter( 'wpsimplesaml_idp_metadata_xml', __NAMESPACE__ . '\\Config\\idp_metadata_xml', Config\IDP_METADATA_XML_PRIORITY );
	// Last: unreadable XML from a site callback after ours is set aside when the IdP settings are complete (D7).
	add_filter( 'wpsimplesaml_idp_metadata_xml', __NAMESPACE__ . '\\Config\\idp_metadata_xml_last', Config\IDP_METADATA_XML_LAST_PRIORITY );
	add_filter( 'wpsimplesaml_idp_metadata', __NAMESPACE__ . '\\Config\\idp_metadata', 10 );
	add_filter( 'wpsimplesaml_config', __NAMESPACE__ . '\\Config\\finalize', 20 );
	// First and last: open a build for finalize() to record into, then audit
	// a later filter that turns signing or strict mode off. Neither changes
	// the config, except that the last puts back encryption and message
	// signing when VIP's settings turned them on and a filter turned them off.
	add_filter( 'wpsimplesaml_config', __NAMESPACE__ . '\\Config\\open_build', PHP_INT_MIN );
	add_filter( 'wpsimplesaml_config', __NAMESPACE__ . '\\Config\\observe_final', PHP_INT_MAX );

	// The kill switch is absolute: every /sso/ action is refused before
	// upstream's endpoint builds a config (template_redirect 9), and again
	// first on each action hook. Forced SSO's IdP redirect is unhooked so a
	// late wpsimplesaml_force filter cannot reach it. Password login stays.
	add_action( 'parse_request', __NAMESPACE__ . '\\Security\\block_sso_request_when_killed', PHP_INT_MIN );
	foreach ( Security\KILL_SWITCH_ACTIONS as $vip_sso_action ) {
		add_action(
			'wpsimplesaml_action_' . $vip_sso_action,
			static function () use ( $vip_sso_action ) {
				Security\block_sso_action_when_killed( $vip_sso_action );
			},
			PHP_INT_MIN
		);
	}
	add_action( 'wp_authenticate', __NAMESPACE__ . '\\Security\\block_sso_login_redirect_when_killed', 1, 2 );
	// More than one IdP: a start that names an unknown or not-offered IdP is
	// refused here, before any start (bound at 9, upstream at 10) builds a
	// config; the same refusal runs at template_redirect 8 for /sso/*.
	add_action( 'wp_authenticate', __NAMESPACE__ . '\\Security\\refuse_unavailable_idp_at_login', 2, 2 );
	// Empty config while the kill switch is on, whatever a filter at a lower
	// priority returned. Best effort: a PHP_INT_MAX filter added later runs
	// after it. The refusals above are the control (SEC-P1).
	add_filter( 'wpsimplesaml_config', __NAMESPACE__ . '\\Config\\enforce_kill_switch', PHP_INT_MAX );

	// Security posture. Priority 20: env wins over UI, UI wins over defaults.
	add_filter( 'wpsimplesaml_force', __NAMESPACE__ . '\\Security\\force_sso', 20 );
	add_filter( 'wpsimplesaml_log_in_link', __NAMESPACE__ . '\\Security\\show_login_link', 20 );
	add_filter( 'wpsimplesaml_allowed_hosts', __NAMESPACE__ . '\\Security\\allowed_hosts', 20, 3 );

	// Forced SSO only covers the interactive login form (upstream hooks the
	// `wp_authenticate` action, which fires in wp_signon()). Application
	// passwords, XML-RPC, and REST Basic auth never fire it, so under forced
	// SSO they remain a way in that never touches the IdP. Close them.
	add_filter( 'wp_is_application_passwords_available', __NAMESPACE__ . '\\Security\\block_alt_auth_when_forced', 20 );
	add_filter( 'xmlrpc_enabled', __NAMESPACE__ . '\\Security\\block_alt_auth_when_forced', 20 );
	add_action( 'login_init', __NAMESPACE__ . '\\Security\\block_jetpack_sso_when_forced', 1 );
	// Code that calls wp_authenticate() directly fires only this filter, never the
	// action above. After core's password check (20), so a right password cannot
	// override the refusal.
	add_filter( 'authenticate', __NAMESPACE__ . '\\Security\\refuse_password_when_forced', 99, 3 );

	// Ahead of upstream's verify handlers (10): screen the SAMLResponse
	// (signature transforms, key transport, decryption) before php-saml
	// touches it unauthenticated, and keep refusals uniform.
	add_action( 'wpsimplesaml_action_verify', __NAMESPACE__ . '\\Security\\screen_sign_in_response', 1 );
	// No documented flow posts a SAMLResponse to /sso/login, but upstream's
	// cross_site_sso() (10) forwards one from there too: refuse it first.
	add_action( 'wpsimplesaml_action_login', __NAMESPACE__ . '\\Security\\refuse_response_at_login', 1 );
	// Opt-in (VIP_SAML_REJECT_UNSOLICITED, src/sign-in-binding.php): refuse
	// a Response that does not answer a sign-in this browser started. Right
	// after the screen, still ahead of upstream's handlers (10). Sign-ins
	// then start through VIP (9, ahead of upstream's 10) so the request ID
	// can be recorded and bound before the redirect.
	add_action( 'wpsimplesaml_action_verify', __NAMESPACE__ . '\\Security\\refuse_unsolicited_response', 2 );
	add_action( 'wpsimplesaml_action_login', __NAMESPACE__ . '\\Security\\start_bound_sign_in_from_login_action', 9 );
	add_action( 'wp_authenticate', __NAMESPACE__ . '\\Security\\start_bound_sign_in_from_forced_login', 9, 2 );
	// The default path (setting off): upstream's own starts, action_login()
	// and authenticate_with_sso() at 10, get the managed signing key first
	// (0.15.1). Registered after the bound start, which exits when it runs.
	add_action( 'wpsimplesaml_action_login', __NAMESPACE__ . '\\SpSigningKey\\sign_upstream_login_start', 9 );
	add_action( 'wp_authenticate', __NAMESPACE__ . '\\SpSigningKey\\sign_upstream_forced_start', 9, 2 );
	// After every verify handler: the flags above scope to this action only.
	add_action( 'wpsimplesaml_action_verify', __NAMESPACE__ . '\\Security\\clear_sign_in_flags', PHP_INT_MAX );
	// Every handler wp_die() can pick: an attacker chooses JSON or XML with
	// an Accept header, and those skip wp_die_handler entirely.
	foreach ( array( 'wp_die_handler', 'wp_die_json_handler', 'wp_die_jsonp_handler', 'wp_die_xml_handler', 'wp_die_ajax_handler', 'wp_die_xmlrpc_handler' ) as $vip_sso_die_filter ) {
		add_filter( $vip_sso_die_filter, __NAMESPACE__ . '\\Security\\sign_in_die_handler', 1000 );
	}

	// VIP Support under forced SSO (src/support.php): proxied password
	// logins by active support accounts only, ahead of upstream's IdP
	// redirect at wp_authenticate/10. And the reverse: no SAML sign-in to a
	// support account, right after replay protection.
	add_action( 'wp_authenticate', __NAMESPACE__ . '\\Support\\allow_vip_support_login', 5 );
	add_filter( 'wpsimplesaml_match_user', __NAMESPACE__ . '\\Support\\refuse_saml_into_support_account', 6, 4 );
	// Then, still ahead of role re-application (20): the asserted email must
	// be the matched account's address, not merely collate equal to it
	// (src/identity.php).
	add_filter( 'wpsimplesaml_match_user', __NAMESPACE__ . '\\Identity\\refuse_email_lookalike', 7, 4 );
	// With several identity providers, the asserted address must be in the
	// domains of the one that verified it. Registered after the lookalike
	// check, same priority (src/identity.php).
	add_filter( 'wpsimplesaml_match_user', __NAMESPACE__ . '\\Identity\\refuse_email_outside_idp', 7, 4 );
	// A customer matcher at the default priority (10) can return another
	// account: re-run the VIP Support guard (not the email check) for it, at 18.
	add_filter( 'wpsimplesaml_match_user', __NAMESPACE__ . '\\Identity\\recheck_swapped_account', 18, 4 );
	// Then the NameID must be the one the account is bound to. Twice: at 8 for
	// the account upstream's own lookup finds (refuses, but defers the
	// first-login write), and at 19, after any customer matcher, where the
	// deferred binding is written to the account the sign-in will use and a
	// swapped-in account is judged. Both are ahead of role re-application (20).
	add_filter( 'wpsimplesaml_match_user', __NAMESPACE__ . '\\Identity\\enforce_binding_early', 8, 4 );
	add_filter( 'wpsimplesaml_match_user', __NAMESPACE__ . '\\Identity\\enforce_binding', 19, 4 );
	// A group list the IdP dropped for overage (Entra, over 150 groups) is not "no groups":
	// refuse before any role is applied or account created (G2, D3).
	add_filter( 'wpsimplesaml_match_user', __NAMESPACE__ . '\\Users\\refuse_group_overage', 9, 4 );

	// User provisioning and role mapping.
	add_filter( 'wpsimplesaml_attribute_mapping', __NAMESPACE__ . '\\Users\\attribute_mapping', 20 );
	add_filter( 'wpsimplesaml_user_data', __NAMESPACE__ . '\\Users\\complete_new_user_data', 20, 2 );
	add_filter( 'wpsimplesaml_manage_roles', __NAMESPACE__ . '\\Users\\manage_roles', 20, 2 );
	add_filter( 'wpsimplesaml_map_role', __NAMESPACE__ . '\\Users\\map_roles', 20, 4 );
	add_filter( 'wpsimplesaml_add_users_to_site', __NAMESPACE__ . '\\Users\\add_users_to_site', 20, 2 );

	// Role application, one implementation for every login. Existing users:
	// wpsimplesaml_match_user fires on every authentication with the SAML
	// attributes attached. New users: wpsimplesaml_user_created, replacing
	// upstream's own map_user_roles() binding (removed at plugins_loaded,
	// after upstream's bootstrap() has registered it).
	// Replay protection first (priority 5): a consumed assertion must be
	// refused before roles are touched or a user is matched/created.
	add_filter( 'wpsimplesaml_match_user', __NAMESPACE__ . '\\Security\\reject_replayed_assertion', 5, 4 );
	// The covering floor (src/covering-signature.php), first at
	// priority 2 and not configurable: exactly one assertion, covered by a
	// verified IdP signature on the Response or the Assertion, whatever mode
	// or filter php-saml's settings went through.
	add_filter( 'wpsimplesaml_match_user', __NAMESPACE__ . '\\Security\\require_covering_signature', 2, 4 );
	// Before replay protection, so a refused assertion is never recorded as
	// consumed: the assertion must name this SP as an Audience and carry a
	// bearer Recipient (src/audience-binding.php). Upstream applies this
	// filter only after processResponse() succeeded, on the decrypted
	// document, and before it matches or creates an account.
	add_filter( 'wpsimplesaml_match_user', __NAMESPACE__ . '\\Security\\require_assertion_binding', 2, 4 );
	// With VIP_SAML_REJECT_UNSOLICITED on: the one-time claim of the sign-in
	// answer, on the validated document. The checks stay on
	// the verify action at 2; nothing is claimed before validation.
	add_filter( 'wpsimplesaml_match_user', __NAMESPACE__ . '\\Security\\claim_sign_in_answer', 3, 4 );
	// No email attribute under any name: an emailAddress or unspecified NameID
	// that is a valid address stands in for it (D-E1). Before
	// replay protection and the support, collation and binding checks, which
	// then judge the account it names like any other.
	add_filter( 'wpsimplesaml_match_user', __NAMESPACE__ . '\\Identity\\match_name_id_email_account', 4, 4 );
	// Keep WordPress's error code for an account-creation refusal (upstream
	// dies with the message text only), for the audit line's upstream_code.
	add_filter( 'wpsimplesaml_user_data', __NAMESPACE__ . '\\Security\\open_account_creation_window', PHP_INT_MAX );
	add_action( 'wp_error_added', __NAMESPACE__ . '\\Security\\note_account_creation_error' );
	add_action( 'wpsimplesaml_user_created', __NAMESPACE__ . '\\Security\\close_account_creation_window', 1 );
	add_action( Security\REPLAY_PURGE_HOOK, __NAMESPACE__ . '\\Security\\purge_expired_replay_records' );
	// Scheduled by the first claim won or record written (Security\claim_replay(), put_record_row()), not at init.
	// Platform 2FA: VIP exempts the whole site from forced two-factor when
	// upstream has a config; narrow that to sessions that came through SAML.
	add_filter( 'wpsimplesaml_match_user', __NAMESPACE__ . '\\Security\\note_saml_authentication', 1 );
	add_filter( 'attach_session_information', __NAMESPACE__ . '\\Security\\attach_saml_session_flag', 10, 2 );
	// Opt-in WordPress two-factor after SAML sign-in (VIP_SAML_REQUIRE_2FA).
	TwoFactor\bootstrap();
	TwoFactorSetup\bootstrap();
	// Per-site mode: a forced site refuses a session SAML did not start on
	// that site. Late, after core's cookie check at 20.
	add_action( 'auth_cookie_valid', __NAMESPACE__ . '\\Security\\record_authenticating_cookie', 10, 2 );
	add_filter( 'determine_current_user', __NAMESPACE__ . '\\Security\\refuse_non_saml_session_on_forced_site', 99 );
	add_action( 'auth_redirect', __NAMESPACE__ . '\\Security\\redirect_refused_session_to_sign_in', 1 );
	// And again whenever the current user is set, and once at init for a user
	// resolved before this plugin hooked determine_current_user.
	add_action( 'set_current_user', __NAMESPACE__ . '\\Security\\refuse_non_saml_session_when_user_set', 99 );
	add_action( 'init', __NAMESPACE__ . '\\Security\\judge_user_resolved_before_hooks', 0 );
	add_filter( 'wpcom_vip_use_custom_sso', __NAMESPACE__ . '\\Security\\custom_sso_for_platform_2fa' );
	// Single logout. Upstream advertises /sso/sls in SP metadata but registers
	// no handler for it; this is that handler (IdP-initiated LogoutRequests,
	// and LogoutResponses closing an SP-initiated logout). login_form_logout
	// runs before wp_logout() destroys the session, so the SAML session data
	// is read there and used at wp_logout (priority 5, ahead of upstream's
	// go_home) to send the IdP a LogoutRequest.
	add_action( 'wpsimplesaml_action_sls', __NAMESPACE__ . '\\Security\\action_sls' );
	add_action( 'login_form_logout', __NAMESPACE__ . '\\Security\\remember_saml_session_for_logout' );
	add_action( 'wp_logout', __NAMESPACE__ . '\\Security\\single_logout_at_idp', 5 );
	// Persistent NameID -> account index, so a back-channel (SOAP) logout -
	// no browser, no session to read a NameID from - can still find the
	// right account. Same hook as audit_login()/track_login(); order among
	// them does not matter, none depend on each other.
	add_action( 'set_logged_in_cookie', __NAMESPACE__ . '\\Security\\index_name_id', 10, 4 );
	// The replay and NameID claim tables (src/store.php) are created out of
	// band: activation, `wp vip-sso install-tables`, and this cron event, which
	// the main site's init and a claim that finds a table missing schedule.
	// No request that handles a sign-in runs DDL.
	add_action( Store\INSTALL_HOOK, __NAMESPACE__ . '\\run_scheduled_store_install' );
	add_action( 'init', __NAMESPACE__ . '\\schedule_store_install_when_missing' );
	// Self-heal the /sso/* rewrite rule. After upstream's own
	// rewrites() (init, 10), so the endpoint is registered and its one-shot
	// flush has had its turn.
	add_action( 'init', __NAMESPACE__ . '\\heal_missing_sso_rewrite', 20 );
	add_filter( 'wpsimplesaml_match_user', __NAMESPACE__ . '\\Users\\reapply_roles_on_login', 20, 4 );
	// Names follow the IdP at each sign-in, after the roles.
	add_filter( 'wpsimplesaml_match_user', __NAMESPACE__ . '\\Users\\sync_profile_names_on_login', 20, 4 );
	// Which attribute names matched, for preflight: after every writer.
	add_filter( 'wpsimplesaml_match_user', __NAMESPACE__ . '\\Users\\record_attributes_matched', 21, 3 );
	add_action( 'wpsimplesaml_user_created', __NAMESPACE__ . '\\Users\\on_user_created', 10, 2 );
	// An account SSO creates is bound to the NameID that created it, once the
	// role mapping above has decided whether it is administrator-level.
	add_action( 'wpsimplesaml_user_created', __NAMESPACE__ . '\\Identity\\bind_created_account', 11, 2 );
	// A deleted account's NameID claims are freed, so the identity can be bound again.
	add_action( 'deleted_user', __NAMESPACE__ . '\\Identity\\release_deleted_user_claims' );
	// Network-wide roles: skip when unchanged, finish big networks on cron.
	add_action( Users\FANOUT_HOOK, __NAMESPACE__ . '\\Users\\run_network_roles_job' );
	foreach ( array( 'add_option_default_role', 'update_option_default_role', 'delete_option_default_role' ) as $default_role_hook ) {
		add_action( $default_role_hook, __NAMESPACE__ . '\\Users\\sync_main_default_role' );
	}
	add_action( 'wp_initialize_site', __NAMESPACE__ . '\\Users\\bump_sites_version' );
	add_action( 'wp_delete_site', __NAMESPACE__ . '\\Users\\bump_sites_version' );
	foreach ( array( 'set_user_role', 'add_user_role', 'remove_user_role', 'add_user_to_blog', 'remove_user_from_blog' ) as $role_change ) {
		add_action( $role_change, __NAMESPACE__ . '\\Users\\invalidate_network_roles' );
	}
	// Administrator census (src/census.php): the job, and the changes that
	// make its snapshot stale. Role and meta hooks bump only when an
	// administrator-level role or capability is involved.
	add_action( Census\JOB_HOOK, __NAMESPACE__ . '\\Census\\run_job', 10, 0 );
	add_action( 'set_user_role', __NAMESPACE__ . '\\Census\\on_set_user_role', 10, 3 );
	add_action( 'add_user_role', __NAMESPACE__ . '\\Census\\on_role_change', 10, 2 );
	add_action( 'remove_user_role', __NAMESPACE__ . '\\Census\\on_role_change', 10, 2 );
	add_action( 'add_user_to_blog', __NAMESPACE__ . '\\Census\\on_add_user_to_blog', 10, 2 );
	add_action( 'added_user_meta', __NAMESPACE__ . '\\Census\\on_capabilities_meta', 10, 4 );
	add_action( 'updated_user_meta', __NAMESPACE__ . '\\Census\\on_capabilities_meta', 10, 4 );
	foreach ( array( 'remove_user_from_blog', 'granted_super_admin', 'revoked_super_admin', 'deleted_user', 'wp_initialize_site', 'wp_delete_site' ) as $census_change ) {
		add_action( $census_change, __NAMESPACE__ . '\\Census\\bump', 10, 0 );
	}
	add_action(
		'plugins_loaded',
		function () {
			remove_action( 'wpsimplesaml_user_created', 'HumanMade\\SimpleSaml\\map_user_roles', 10 );
		},
		20
	);

	// The wp-login.php SSO link. Upstream hardcodes an inline white
	// background and emits a bare <a> with no button classes, which ignores
	// whatever the site has done to its login screen and renders as a white
	// slab on a dark one. Its markup is not filterable, so the callback is
	// replaced rather than filtered. Same plugins_loaded/20 timing and same
	// reason as the removal above: upstream's bootstrap() must have run first.
	add_action( 'plugins_loaded', __NAMESPACE__ . '\\Login\\replace_upstream_link', 20 );

	// VIP platform behavior: the /sso/* endpoints must never be page-cached.
	add_action( 'template_redirect', __NAMESPACE__ . '\\no_cache_sso_endpoint', 8 );
	// SP metadata for a site with no identity provider yet, so the IdP can
	// import it first (src/sp-metadata.php). After the no-cache headers
	// above and one ahead of upstream's endpoint() (9), which refuses every
	// /sso/ request without a config.
	add_action( 'template_redirect', __NAMESPACE__ . '\\Config\\serve_sp_metadata_without_idp', 8 );
	// More than one IdP: a start naming an unknown or not-offered IdP, and a
	// response from an Issuer no IdP has, end here with a 400, before any
	// config is built. Registered ahead of the unconfigured refusal below, which builds one.
	add_action( 'template_redirect', __NAMESPACE__ . '\\Security\\refuse_unavailable_idp', 8 );
	// A request to any other /sso/ action with no configuration at all: 400,
	// not upstream's status-less die.
	add_action( 'template_redirect', __NAMESPACE__ . '\\Security\\refuse_sso_endpoint_when_unconfigured', 8 );


	add_action( 'admin_init', __NAMESPACE__ . '\\SettingsFields\\replace_upstream_renders', 90 ); // escaped SSO Base URL and config validation renders.

	// Audit trail (PubSec accountability requirement).
	add_action( 'wpsimplesaml_user_created', __NAMESPACE__ . '\\Security\\audit_user_created', 10, 2 );
	add_action( 'set_logged_in_cookie', __NAMESPACE__ . '\\Security\\audit_login', 10, 6 );
}

/**
 * Per-site option holding the plugin version that last healed this site's
 * rewrite rules. The marker exists only once a site has
 * healed, so a healthy site never has it: without a persistent object cache
 * the guard costs one option read per request (a cached miss on VIP). It
 * never writes on a healthy site.
 */
const REWRITE_HEALED_OPTION = 'vip_sso_rewrite_healed';

/**
 * Whether the stored rewrite rules contain the `sso` endpoint rule.
 *
 * add_rewrite_endpoint( 'sso', EP_ROOT, true ) stores a rule whose pattern
 * starts `sso(`. Rules that are not a non-empty array (plain permalinks, or
 * rules WordPress will build on demand) are not "missing": there is nothing
 * stored to be stale.
 *
 * @return bool|null True when present, false when stored rules lack it, null when there is nothing to judge.
 */
function sso_rewrite_rule_present() {
	$rules = get_option( 'rewrite_rules' );

	if ( ! is_array( $rules ) || array() === $rules ) {
		return null;
	}

	foreach ( array_keys( $rules ) as $pattern ) {
		if ( 0 === strpos( (string) $pattern, 'sso(' ) ) {
			return true;
		}
	}

	return false;
}

/**
 * Schedule one rewrite flush when this site's stored rules lack /sso/*.
 *
 * Upstream flushes once per site behind `wpsimplesaml_rr_flushed` and never
 * looks at whether the rule exists, so a site where that option is already set
 * or where the flush did not persist (network activation, VIP's asynchronous
 * flush) answers 404 on /sso/metadata until Permalinks is saved. This keys on
 * the rule being missing. It runs lazily on each site's own request, so
 * activating on a large network iterates nothing, and it flushes at most once
 * per site per plugin version: the marker is written before the flush, so a
 * flush that does not stick cannot loop.
 *
 * @action init, 20
 */
function heal_missing_sso_rewrite() {
	if ( wp_installing() || VERSION === get_option( REWRITE_HEALED_OPTION ) ) {
		return;
	}

	if ( false !== sso_rewrite_rule_present() ) {
		return;
	}

	update_option( REWRITE_HEALED_OPTION, VERSION, true );

	flush_rewrite_rules( false ); // phpcs:ignore WordPressVIPMinimum.Functions.RestrictedFunctions.flush_rewrite_rules_flush_rewrite_rules -- the one guarded self-heal flush, once per site per plugin version.
	do_action( 'rri_flush_rules' ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- VIP platform hook, fired as upstream fires it.

	Security\log_event( 'sso_rewrite_healed', array( 'version' => VERSION ) );
}

/**
 * Seconds before a failed table install is tried again by cron. Without it a
 * database user that may not CREATE would be retried on every request.
 */
const STORE_INSTALL_RETRY = 300;

/**
 * Whether the claim tables are recorded as installed at the current schema.
 * The marker lives on the main site and is autoloaded, so on the main site
 * this costs no query. It does not prove the tables exist: only a claim or
 * preflight finds that out.
 *
 * @return bool
 */
function store_install_is_current() {
	$switch = is_multisite() && ! is_main_site();

	if ( $switch ) {
		switch_to_blog( get_main_site_id() );
	}

	$version = get_option( Store\VERSION_OPTION );

	if ( $switch ) {
		restore_current_blog();
	}

	return Store\SCHEMA_VERSION === (int) $version;
}

/**
 * Ask cron to install the claim tables now. One due-now event at a time; the
 * claim path calls this when a table is missing. Nothing here touches the
 * database beyond the cron option.
 */
function schedule_store_install() {
	if ( wp_next_scheduled( Store\INSTALL_HOOK ) ) {
		return;
	}

	wp_schedule_single_event( time(), Store\INSTALL_HOOK );
}

/**
 * The main site's `init` scheduler. Main site only (the tables, the marker
 * and the cron events are network-wide state kept there) and never while
 * WordPress itself is installing.
 *
 * - Marker not current: start the install, as a client-mu-plugins deploy
 *   never fires the activation hook.
 * - Marker current: the tables exist, so keep the hourly replay purge
 *   booked, whichever site wins the claims (verify 0.11.0
 *   V1-04). A sub-site claim books nothing, and a per-site network whose
 *   main site never wins one would otherwise never purge. The cost is the
 *   marker read and one cron-option read, both autoloaded: no query, and a
 *   sub-site request returns at the first check without reading either.
 *
 * @action init
 */
function schedule_store_install_when_missing() {
	if ( ! is_main_site() || wp_installing() ) {
		return;
	}

	if ( store_install_is_current() ) {
		Security\schedule_replay_purge();
		return;
	}

	schedule_store_install();
}

/**
 * Create the claim tables and write the audit line. The one place the plugin
 * calls the store's installer; activation, cron and WP-CLI all come here.
 *
 * @param string        $trigger   `activation`, `cron` or `cli`.
 * @param bool          $force     Run the table definitions again even when the marker is current.
 * @param callable|null $installer Test seam. Production leaves it null: Store\install().
 * @return array{ok:bool, reason:string, ran:bool} `ran` is false when the marker was current and nothing was asked of the database.
 */
function install_store( $trigger, $force = false, $installer = null ) {
	$ran       = $force || ! store_install_is_current();
	$installer = $installer ?? __NAMESPACE__ . '\\Store\\install';
	$result    = $installer( (bool) $force );
	$ok        = is_array( $result ) && ! empty( $result['ok'] );
	$reason    = is_array( $result ) && isset( $result['reason'] ) ? (string) $result['reason'] : 'create_failed';

	if ( ! $ok ) {
		Security\log_event(
			'store_install_failed',
			array(
				'reason'  => $reason,
				'trigger' => (string) $trigger,
			)
		);
	} else {
		if ( $ran ) {
			Security\log_event(
				'store_installed',
				array(
					'schema_version' => Store\SCHEMA_VERSION,
					'trigger'        => (string) $trigger,
				)
			);
		}

		// The tables exist, so book the purge on the main site, where the
		// cron event lives, even when this runs on a sub-site (activation
		// there) or no claim has been won yet.
		Store\on_main_site( __NAMESPACE__ . '\\Security\\schedule_replay_purge' );
	}

	return array(
		'ok'     => $ok,
		'reason' => $reason,
		'ran'    => $ran,
	);
}

/**
 * Plugin activation (`register_activation_hook()` in vip-sso.php). Network
 * activation runs it once, which is enough: the tables are network-wide.
 * Forced, so activating again repairs a table dropped by hand. A failure does
 * not block activation; the main site's init retries through cron.
 */
function activate() {
	// The removed VIP Dashboard sync's stored data and cron event.
	LegacyCleanup\remove_dashboard_sync_data();

	install_store( 'activation', true );
}

/**
 * The cron event `vip_sso_install_tables`: the self-heal. Forced, because it
 * also runs when the marker is current but a claim found a table gone. A
 * failed attempt schedules the next one STORE_INSTALL_RETRY seconds out.
 *
 * @action vip_sso_install_tables
 *
 * @param \Closure|null $installer Test seam; cron passes nothing.
 */
function run_scheduled_store_install( $installer = null ) {
	// Only a closure counts as the seam: a hook argument never names a function to call.
	$result = install_store( 'cron', true, $installer instanceof \Closure ? $installer : null );

	if ( ! $result['ok'] && ! wp_next_scheduled( Store\INSTALL_HOOK ) ) {
		wp_schedule_single_event( time() + STORE_INSTALL_RETRY, Store\INSTALL_HOOK );
	}
}

/**
 * Filter callback for `wpsimplesaml_network_activated`.
 *
 * Defaults to network mode on any multisite so upstream reads network-level
 * options and renders its settings on the Network Settings screen. Override
 * with VIP_SAML_NETWORK_MODE=false for per-site SSO configs.
 *
 * Only a recognized boolean (true/1/yes/on or false/0/no/off) decides. An
 * empty or unrecognized value is ignored and network mode stays on, with one
 * `config_value_ignored` line naming the setting (red-team 0.12.1 PR-03): a
 * typo must not move a network to the per-site options, which lifts forced
 * SSO and the lockdown saved on Network Settings. See env_flag().
 *
 * @param bool $network Upstream's own detection result.
 * @return bool
 */
function network_mode( $network ) {
	if ( ! is_multisite() ) {
		return $network;
	}

	return env_bool( 'VIP_SAML_NETWORK_MODE', true );
}

/**
 * Send no-cache headers on /sso/* requests before upstream handles them at
 * template_redirect priority 9. GET sso/login must not be served from the
 * VIP edge cache or a stale AuthnRequest redirect could be replayed to users.
 */
function no_cache_sso_endpoint() {
	global $wp_query;

	if ( isset( $wp_query->query_vars['sso'] ) ) {
		nocache_headers();
	}
}

/**
 * Read a config value. Precedence: VIP_SSO_CONFIG (delivered) > the
 * individual override constant (vip-config.php) > environment variable
 * (VIP dashboard managed) > default. Matches integration.json's documented
 * precedence, now actually implemented rather than aspirational.
 *
 * Below those, a `vip_simple_saml_config_source` filter may supply the value
 * (config_source_value()), except for the security downgrades it is never
 * asked for. For the settings in ONE_WAY_SOURCE_SETTINGS
 * (VIP_SAML_WANT_ASSERTIONS_SIGNED, VIP_SAML_FORCE,
 * VIP_SAML_REJECT_UNSOLICITED, VIP_SAML_REFUSE_JETPACK_USER_TOKENS,
 * VIP_SAML_SIGN_REQUESTS, VIP_SAML_WANT_MESSAGES_SIGNED,
 * VIP_SAML_WANT_ASSERTIONS_ENCRYPTED, VIP_SAML_REQUIRE_AES_GCM and
 * VIP_SAML_REQUIRE_2FA) a source can turn the setting on or keep it on, but
 * never turn it off (VIP_SAML_ALLOW_VIP_SUPPORT: off only, never on). A source
 * can supply VIP_SAML_2FA_SCOPE only as `all` and VIP_SAML_2FA_UNENROLLED only
 * as `refuse`, the strict values, never `admins` or `enroll`. A sourced value
 * that would turn a setting off or loosen it is
 * ignored, the caller's default applies (refuses_source_value()), and one
 * `config_value_refused` line is written per request
 * (note_refused_source_value()).
 *
 * @param string $name    Constant / env var name, e.g. VIP_SAML_FORCE.
 * @param mixed  $fallback Fallback value.
 * @return mixed
 */
function env( $name, $fallback = null ) {
	// An additional IdP answers the IdP-scoped names from its own entry and
	// never from the primary's settings, constants or sources: a name its
	// entry leaves unset gets the caller's default (src/idps.php, SCOPED).
	if ( Idps\scopes( $name ) ) {
		$scoped = Idps\scoped_value( $name );

		return null === $scoped ? $fallback : $scoped;
	}

	$from_config = config_value( $name );

	if ( null !== $from_config ) {
		return $from_config;
	}

	if ( defined( $name ) ) {
		return constant( $name );
	}

	$from_env_var = dashboard_env_var( $name );

	if ( null !== $from_env_var ) {
		return $from_env_var;
	}

	$value = getenv( $name );

	if ( false === $value && isset( $_ENV[ $name ] ) ) {
		$value = $_ENV[ $name ]; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- the server environment, not request input; callers validate the value.
	}

	if ( false !== $value && null !== $value ) {
		return $value;
	}

	// Last chance before the caller's default (which is usually the
	// settings screen value): a registered config source may supply it.
	// config_source_value() documents the filter and the names it is never
	// asked for; refuses_source_value() the values it may not supply.
	$sourced = config_source_value( $name );

	if ( null !== $sourced ) {
		if ( ! refuses_source_value( $name, $sourced ) ) {
			return $sourced;
		}

		note_refused_source_value( $name );
	}

	return $fallback;
}

/**
 * Security downgrades added after the list in config_source_value(), kept
 * apart so each has its own reason. The `vip_simple_saml_config_source`
 * filter is never asked for these: only a constant, VIP_SSO_CONFIG, or an
 * environment variable (including a VIP Dashboard one) may turn one on.
 *
 * - VIP_SAML_ALLOW_SHA1: lets RSA-SHA1 signatures and
 *   SHA-1 digests through to signature verification.
 *
 * @param string $name Setting name.
 * @return bool
 */
function is_never_sourced_downgrade( $name ) {
	return 'VIP_SAML_ALLOW_SHA1' === $name;
}

/**
 * A setting's value from a registered config source, or null when no source
 * supplies one (an empty string counts as none). env() asks this only after
 * VIP_SSO_CONFIG, the constant and the environment variables, and then
 * applies refuses_source_value().
 *
 * @param string $name Setting name, e.g. VIP_SAML_IDP_CERT.
 * @return mixed|null
 */
function config_source_value( $name ) {
	if ( is_never_sourced_downgrade( $name ) ) {
		return null;
	}

	// VIP_SAML_KILL_SWITCH is never sourced: it has to stay flippable from
	// the environment even when delivered config is itself the failure, and
	// a remote system that could assert it could also fail to.
	//
	// VIP_SAML_ALLOW_UNAUTHENTICATED_CBC is never sourced either: it is a
	// security downgrade, so only a constant, VIP_SSO_CONFIG, or an
	// environment variable (including a VIP Dashboard one) may turn it on,
	// never code a plugin can add at run time. VIP_SAML_IDENTITY_BINDING is
	// never sourced for the same reason: first-login and off weaken the
	// account binding (src/identity.php). Nor is
	// VIP_SAML_ALLOW_MISSING_AUDIENCE: it accepts assertions not bound to
	// this SP or ACS (src/audience-binding.php). Nor is
	// VIP_SAML_SUBJECT_ATTRIBUTE: it names the attribute an
	// account is bound to when the NameID is transient, and a source could
	// name one an institution reassigns. Nor is VIP_SAML_IDPS: the list of
	// additional identity providers is a trust expansion (src/idps.php).
	if ( in_array( $name, array( 'VIP_SAML_KILL_SWITCH', 'VIP_SAML_ALLOW_UNAUTHENTICATED_CBC', 'VIP_SAML_IDENTITY_BINDING', 'VIP_SAML_ALLOW_MISSING_AUDIENCE', 'VIP_SAML_SUBJECT_ATTRIBUTE', 'VIP_SAML_IDPS' ), true ) || ! function_exists( 'apply_filters' ) ) {
		return null;
	}

	/**
	 * Last chance before env()'s caller default (which is usually the
	 * settings screen value): a registered config source may supply this
	 * value.
	 *
	 * The documented precedence reads kill switch > env/constants > config
	 * source > settings screens > defaults - a source sits below everything
	 * env() resolves before it and above everything resolved after it.
	 *
	 * Never asked for VIP_SAML_KILL_SWITCH, VIP_SAML_ALLOW_UNAUTHENTICATED_CBC,
	 * VIP_SAML_IDENTITY_BINDING, VIP_SAML_ALLOW_MISSING_AUDIENCE, VIP_SAML_SUBJECT_ATTRIBUTE or VIP_SAML_IDPS. One way only for the names in
	 * ONE_WAY_SOURCE_SETTINGS: VIP_SAML_WANT_ASSERTIONS_SIGNED,
	 * VIP_SAML_FORCE, VIP_SAML_REJECT_UNSOLICITED and
	 * VIP_SAML_REFUSE_JETPACK_USER_TOKENS, VIP_SAML_SIGN_REQUESTS,
	 * VIP_SAML_WANT_MESSAGES_SIGNED, VIP_SAML_WANT_ASSERTIONS_ENCRYPTED,
	 * VIP_SAML_REQUIRE_AES_GCM and VIP_SAML_REQUIRE_2FA.
	 * A source can turn them on or keep them on, but never turn them off
	 * (VIP_SAML_ALLOW_VIP_SUPPORT is the reverse: off only, never on).
	 * VIP_SAML_2FA_SCOPE and VIP_SAML_2FA_UNENROLLED take only the strict
	 * values from a source (`all`, `refuse`), never `admins` or `enroll`.
	 * env() ignores a value that would leave a setting off or loosened
	 * (refuses_source_value()) and writes
	 * `config_value_refused`. Only a constant, VIP_SSO_CONFIG, or an
	 * environment variable can turn them off.
	 *
	 * Never applied, whatever the value: VIP_SAML_NETWORK_MODE. The filter is
	 * still called for it so an attempt is audited, but env() ignores the
	 * answer (NEVER_APPLIED_SOURCE_SETTINGS).
	 *
	 * @param mixed  $sourced Value from a config source, or null for none.
	 * @param string $name    Config constant name being resolved.
	 */
	$sourced = apply_filters( 'vip_simple_saml_config_source', null, $name );

	return ( null === $sourced || '' === $sourced ) ? null : $sourced;
}

/**
 * Settings a `vip_simple_saml_config_source` value may turn on or keep on,
 * never off. Each is a security control whose off state weakens the site, and
 * a config source is code a plugin can add at run time, below every constant
 * and environment variable: it may add protection, not remove it. Only a
 * constant, VIP_SSO_CONFIG, or an environment variable (including a VIP
 * Dashboard one) can turn these off.
 *
 * Kept explicit on purpose: adding a name changes what a config source may
 * do, so each one needs its own ticket.
 *
 * - VIP_SAML_WANT_ASSERTIONS_SIGNED (a signature mode).
 *   Stays on the list because a source can still only
 *   tighten it (`assertion`); refuses_source_value() has nothing to refuse,
 *   because the lowest mode, `covering`, is the default.
 * - VIP_SAML_FORCE: a false value from a source would lift
 *   forcing chosen on the settings screen, and Security\force_sso() promises
 *   that a site can only add forcing, never remove it.
 * - VIP_SAML_REJECT_UNSOLICITED: off is the default, so a
 *   sourced off changes nothing today; refusing it keeps the rule uniform
 *   and visible (audit line, preflight).
 * - VIP_SAML_REFUSE_JETPACK_USER_TOKENS: opt-in refusal of
 *   Jetpack user-token requests on a site that is not forced; a sourced off
 *   would lift a protection the site chose.
 * - VIP_SAML_SIGN_REQUESTS, VIP_SAML_WANT_MESSAGES_SIGNED and
 *   VIP_SAML_WANT_ASSERTIONS_ENCRYPTED: on only, like the
 *   others; a sourced off would drop request signing or a message or
 *   encryption requirement.
 * - VIP_SAML_ALLOW_VIP_SUPPORT: the other direction. Its
 *   safe state is off (the VIP Support password path closed), so a source
 *   may turn it off but never on; a sourced on is refused.
 * - VIP_SAML_REQUIRE_AES_GCM: on only. A sourced off would
 *   re-admit AES-CBC content encryption once the site required AES-GCM.
 * - VIP_SAML_REQUIRE_2FA: on only. A sourced off would lift the second
 *   factor the site chose.
 * - VIP_SAML_2FA_SCOPE and VIP_SAML_2FA_UNENROLLED: the strictest value
 *   only (`all`, `refuse`). A sourced `admins` or `enroll` would narrow or
 *   soften the requirement.
 */
const ONE_WAY_SOURCE_SETTINGS = array(
	'VIP_SAML_WANT_ASSERTIONS_SIGNED',
	'VIP_SAML_FORCE',
	'VIP_SAML_REJECT_UNSOLICITED',
	'VIP_SAML_REFUSE_JETPACK_USER_TOKENS',
	'VIP_SAML_SIGN_REQUESTS',
	'VIP_SAML_WANT_MESSAGES_SIGNED',
	'VIP_SAML_WANT_ASSERTIONS_ENCRYPTED',
	'VIP_SAML_ALLOW_VIP_SUPPORT',
	'VIP_SAML_REQUIRE_AES_GCM',
	'VIP_SAML_REQUIRE_2FA',
	'VIP_SAML_2FA_SCOPE',
	'VIP_SAML_2FA_UNENROLLED',
);

/**
 * Settings a `vip_simple_saml_config_source` value is never applied for, in
 * either direction. Like the kill switch and the API
 * credentials, only a constant, VIP_SSO_CONFIG, or an environment variable
 * (including a VIP Dashboard one) may set them.
 *
 * - VIP_SAML_NETWORK_MODE: a sourced false on a network-mode multisite
 *   moves every read to the per-site options, which lifts forced SSO, the
 *   application-password and XML-RPC lockdown, the password gate and Super
 *   Admin revocation. A config source can force SSO but never turn forcing
 *   off, so it may not change the mode at all. Unlike the names that are
 *   never asked, the source is still asked so an attempt leaves a
 *   `config_value_refused` line (the name only) and a preflight warning.
 */
const NEVER_APPLIED_SOURCE_SETTINGS = array(
	'VIP_SAML_NETWORK_MODE',
);

/**
 * Whether env() ignores a config-source value for a setting because it would
 * downgrade security. Names in NEVER_APPLIED_SOURCE_SETTINGS are always
 * refused; otherwise only names in ONE_WAY_SOURCE_SETTINGS are.
 *
 * VIP_SAML_WANT_ASSERTIONS_SIGNED (a signature mode):
 * never refused. `covering`, the lowest mode, is the default, so a sourced
 * `false` or `covering` equals it, and a source can only move the setting to
 * `assertion`. A value Config\parse_want_assertions_signed() does not
 * understand keeps the stricter mode and is reported as
 * `config_value_ignored`, as from any other layer.
 *
 * VIP_SAML_ALLOW_VIP_SUPPORT is the reverse: only a value that reads as off
 * applies, and a value that reads as true is refused.
 *
 * The other settings are read with env_bool(),
 * where every value other than `true`, `1`, `yes`, `on` (any case) or
 * boolean true means off. So only such a value applies; anything else,
 * a typo or a non-scalar included, is ignored and the caller's default
 * applies (for VIP_SAML_FORCE, the settings screen).
 *
 * env() writes `config_value_refused` once per request for a refused value
 * (note_refused_source_value()). A value that keeps the setting on applies
 * as before: a config source may legitimately supply it.
 *
 * @param string $name  Setting name.
 * @param mixed  $value Non-null value from config_source_value().
 * @return bool
 */
function refuses_source_value( $name, $value ) {
	// Never applied, in either direction.
	if ( in_array( $name, NEVER_APPLIED_SOURCE_SETTINGS, true ) ) {
		return true;
	}

	if ( ! in_array( $name, ONE_WAY_SOURCE_SETTINGS, true ) ) {
		return false;
	}

	// The setting is a mode, and the lowest mode (`covering`)
	// is the default, so no sourced value can lower it: `false`, `covering`
	// and an empty value equal the default, `true` and `assertion` tighten,
	// and a value the parse does not understand keeps the stricter mode. A
	// source is asked only when no constant, VIP_SSO_CONFIG key or
	// environment variable pinned the setting, so it can never lower a mode
	// one of those chose either. Nothing to refuse, no audit line.
	if ( 'VIP_SAML_WANT_ASSERTIONS_SIGNED' === $name ) {
		return false;
	}

	// Two modes whose strict value is the default: a source may supply that
	// one (it changes nothing) and no other.
	if ( 'VIP_SAML_2FA_SCOPE' === $name || 'VIP_SAML_2FA_UNENROLLED' === $name ) {
		$strict = 'VIP_SAML_2FA_SCOPE' === $name ? 'all' : 'refuse';

		return ! is_scalar( $value ) || strtolower( trim( (string) $value ) ) !== $strict;
	}

	// Off only: on is the refused direction. Anything env_bool() would read as
	// true is refused; every other value reads as off and applies.
	if ( 'VIP_SAML_ALLOW_VIP_SUPPORT' === $name ) {
		if ( is_bool( $value ) ) {
			return $value;
		}

		return is_scalar( $value ) && in_array( strtolower( trim( (string) $value ) ), array( '1', 'true', 'yes', 'on' ), true );
	}

	if ( is_bool( $value ) ) {
		return ! $value;
	}

	return ! is_scalar( $value ) || ! in_array( strtolower( trim( (string) $value ) ), array( '1', 'true', 'yes', 'on' ), true );
}

/**
 * Leave a trace when env() ignores a config-source value: one
 * `config_value_refused` line per request, site and setting, with the
 * setting name and the source label, never the value.
 *
 * @param string $name Setting name.
 */
function note_refused_source_value( $name ) {
	// config.php and security.php load right after this file; before they
	// do there is nothing to write with, and the refusal itself still holds.
	if ( ! function_exists( __NAMESPACE__ . '\\Config\\log_once' ) || ! function_exists( __NAMESPACE__ . '\\Security\\log_event' ) ) {
		return;
	}

	Config\log_once( 'config_value_refused', $name, array( 'source' => 'vip_simple_saml_config_source' ) );
}

/**
 * Whether env() is refusing a config-source value for this setting right
 * now: nothing pins the setting (no VIP_SSO_CONFIG key, constant or
 * environment variable, so the source is asked) and the source's value is
 * one refuses_source_value() ignores. Read only; writes no audit line.
 *
 * @param string $name Setting name, e.g. VIP_SAML_WANT_ASSERTIONS_SIGNED.
 * @return bool
 */
function source_refused( $name ) {
	if ( null !== env_source( $name ) ) {
		return false;
	}

	$sourced = config_source_value( $name );

	return null !== $sourced && refuses_source_value( $name, $sourced );
}

/**
 * The environment variable name for a VIP_SAML_* setting: WPVIP_SSO_<rest>.
 *
 * VIP reserves the WPCOM_, VIP_ and IS_VIP_ prefixes, so no VIP_SAML_* name
 * can be created as a VIP Dashboard environment variable. Every setting
 * therefore also answers to a WPVIP_SSO_* name (VIP_SAML_KILL_SWITCH ->
 * WPVIP_SSO_KILL_SWITCH). The VIP_SAML_* constants are unchanged.
 *
 * @param string $name Setting name, e.g. VIP_SAML_FORCE.
 * @return string|null Null for names outside the VIP_SAML_* family.
 */
function env_var_name( $name ) {
	return 0 === strpos( (string) $name, 'VIP_SAML_' ) ? 'WPVIP_SSO_' . substr( $name, 9 ) : null;
}

/**
 * A setting's value from an environment variable under its WPVIP_SSO_* name.
 *
 * On VIP, Dashboard environment variables are not process environment: the
 * platform defines them as constants read through vip_get_env_var(), which
 * is available from vip-config.php on. Elsewhere (local development, other
 * hosts) the same name is read with getenv(). An empty value counts as not
 * set, the same rule VIP_SSO_CONFIG follows.
 *
 * @param string $name Setting name, e.g. VIP_SAML_KILL_SWITCH.
 * @return string|null
 */
function dashboard_env_var( $name ) {
	$env_name = env_var_name( $name );

	if ( null === $env_name ) {
		return null;
	}

	if ( function_exists( 'vip_get_env_var' ) ) {
		$value = vip_get_env_var( $env_name, null );

		if ( null !== $value && '' !== $value ) {
			return (string) $value;
		}
	}

	$value = getenv( $env_name );

	return ( false !== $value && '' !== $value ) ? (string) $value : null;
}

/**
 * Whether a raw kill switch value reads as on: env_bool()'s rule.
 *
 * @param mixed $value Constant, Dashboard variable or environment value.
 * @return bool
 */
function kill_switch_value_is_on( $value ) {
	if ( is_bool( $value ) ) {
		return $value;
	}

	return null !== $value && in_array( strtolower( trim( (string) $value ) ), array( '1', 'true', 'yes', 'on' ), true );
}

/**
 * Every source that turns the kill switch on, in reading order: the
 * VIP_SAML_KILL_SWITCH constant, the WPVIP_SSO_KILL_SWITCH Dashboard
 * variable, then a bare VIP_SAML_KILL_SWITCH environment variable.
 *
 * The switch is one-way on across sources, like VIP_SAML_FORCE:
 * a constant defined false or '' (a legacy vip-config.php bridge writes one
 * whatever the variable holds) must not shadow the Dashboard variable an
 * operator flips during an incident. VIP_SSO_CONFIG and the settings screen
 * are never read.
 *
 * @return string[] Names of the sources that read true; empty when off.
 */
function kill_switch_sources() {
	$name    = 'VIP_SAML_KILL_SWITCH';
	$sources = array();

	if ( defined( $name ) && kill_switch_value_is_on( constant( $name ) ) ) {
		$sources[] = $name;
	}

	if ( kill_switch_value_is_on( dashboard_env_var( $name ) ) ) {
		$sources[] = (string) env_var_name( $name );
	}

	$value = getenv( $name );

	if ( false === $value && isset( $_ENV[ $name ] ) ) {
		$value = $_ENV[ $name ]; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- the server environment, not request input; callers validate the value.
	}

	if ( false !== $value && kill_switch_value_is_on( $value ) && ! in_array( $name, $sources, true ) ) {
		$sources[] = $name;
	}

	return $sources;
}

/**
 * The one answer every kill switch consumer reads: true when any source
 * turns it on. See kill_switch_sources().
 *
 * @return bool
 */
function kill_switch_on() {
	return array() !== kill_switch_sources();
}

/**
 * Where a setting's value comes from, for the settings screen: the
 * VIP_SSO_CONFIG key, the constant, or the environment variable name that
 * supplied it, in env()'s order. Null when none of them does.
 *
 * @param string $name Setting name.
 * @return string|null
 */
function env_source( $name ) {
	if ( Idps\scopes( $name ) ) {
		return null === Idps\scoped_value( $name ) ? null : 'idp:' . Idps\active()['key'];
	}

	if ( null !== config_value( $name ) ) {
		return 'VIP_SSO_CONFIG[' . ( config_key_map()[ $name ] ?? $name ) . ']';
	}

	if ( defined( $name ) ) {
		return $name;
	}

	if ( null !== dashboard_env_var( $name ) ) {
		return (string) env_var_name( $name );
	}

	$value = getenv( $name );

	return ( false !== $value || isset( $_ENV[ $name ] ) ) ? $name : null;
}

/**
 * Settings read as a boolean through env_flag() and env_bool(). Preflight
 * warns for each one that is set to an empty or unrecognized value
 * (ignored_boolean_settings()); tests/BooleanSettingParseTest.php pins the
 * list against every env_flag() and env_bool() call in src/.
 *
 * VIP_SAML_FORCE, VIP_SAML_WANT_ASSERTIONS_SIGNED and the kill switch are not
 * here: each has its own strict parse, audit line and preflight wording.
 */
const BOOLEAN_SETTINGS = array(
	'VIP_SAML_NETWORK_MODE',
	'VIP_SAML_SIGN_REQUESTS',
	'VIP_SAML_WANT_MESSAGES_SIGNED',
	'VIP_SAML_WANT_ASSERTIONS_ENCRYPTED',
	'VIP_SAML_REQUIRE_AES_GCM',
	'VIP_SAML_REJECT_UNSOLICITED',
	'VIP_SAML_REFUSE_JETPACK_USER_TOKENS',
	'VIP_SAML_MANAGE_ROLES',
	'VIP_SAML_ADD_USERS_TO_SITE',
	'VIP_SAML_HIDE_LOGIN_LINK',
	'VIP_SAML_ALLOW_VIP_SUPPORT',
	'VIP_SAML_REQUIRE_2FA',
);

/**
 * A raw setting value as a boolean, with no side effect: true for boolean
 * true and `true`, `1`, `yes`, `on`; false for boolean false and `false`,
 * `0`, `no`, `off` (trimmed, any case); null for anything else, an empty
 * string, a blank one and a non-scalar included. The same eight spellings
 * VIP_SAML_FORCE accepts (Config\parse_force()).
 *
 * @param mixed $value Raw value from env().
 * @return bool|null Null when the value is not a recognized boolean.
 */
function parse_flag( $value ) {
	if ( is_bool( $value ) ) {
		return $value;
	}

	$normalized = is_scalar( $value ) ? strtolower( trim( (string) $value ) ) : null;

	if ( in_array( $normalized, array( '1', 'true', 'yes', 'on' ), true ) ) {
		return true;
	}

	if ( in_array( $normalized, array( '0', 'false', 'no', 'off' ), true ) ) {
		return false;
	}

	return null;
}

/**
 * A boolean setting as the configuration decides it: true or false for a
 * recognized value, null when the setting is not set or its value is empty
 * or unrecognized (red-team 0.12.1 PR-03, V-03, V-08).
 *
 * An empty or unrecognized value decides nothing, as if the setting were not
 * set, so the caller's default applies (for VIP_SAML_NETWORK_MODE and
 * VIP_SAML_SIGN_REQUESTS that default is on, and before this a typo turned
 * them off). It writes `config_value_ignored` once per request, naming the
 * setting and never the value.
 *
 * @param string $name  Constant / env var name.
 * @param bool   $audit Whether to write the audit line. Read-only callers
 *                      that only describe the setting pass false.
 * @return bool|null
 */
function env_flag( $name, $audit = true ) {
	$value = env( $name );

	if ( null === $value ) {
		return null;
	}

	$parsed = parse_flag( $value );

	// config.php and security.php load right after this file; before they
	// do there is nothing to write with, and the value is ignored all the same.
	if ( null === $parsed && $audit && function_exists( __NAMESPACE__ . '\\Config\\log_once' ) && function_exists( __NAMESPACE__ . '\\Security\\log_event' ) ) {
		Config\log_once( 'config_value_ignored', Config\setting_audit_name( $name ) );
	}

	return $parsed;
}

/**
 * The boolean settings that are set to an empty or unrecognized value, which
 * env_flag() ignores. Names only; writes no audit line. For preflight.
 *
 * @return string[]
 */
function ignored_boolean_settings() {
	$ignored = array();

	foreach ( BOOLEAN_SETTINGS as $name ) {
		$value = env( $name );

		if ( null !== $value && null === parse_flag( $value ) ) {
			$ignored[] = $name;
		}
	}

	return $ignored;
}

/**
 * Boolean config value. Accepts true/1/yes/on and false/0/no/off
 * (case-insensitive); see env_flag(). Not set, empty or unrecognized is the
 * fallback.
 *
 * @param string $name    Constant / env var name.
 * @param bool   $fallback Fallback value.
 * @return bool
 */
function env_bool( $name, $fallback = false ) {
	$flag = env_flag( $name );

	return null === $flag ? (bool) $fallback : $flag;
}

/**
 * JSON config value, decoded to an associative array.
 *
 * @param string $name Constant / env var name.
 * @return array Empty array on missing or invalid JSON (logged).
 */
function env_json( $name ) {
	$raw = env( $name );

	if ( empty( $raw ) ) {
		return array();
	}

	if ( is_array( $raw ) ) {
		return $raw;
	}

	$decoded = json_decode( (string) $raw, true );

	if ( ! is_array( $decoded ) ) {
		error_log( sprintf( 'vip-sso: %s is not valid JSON, ignoring.', $name ) ); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- operator notice about a malformed setting, not an audit event.
		return array();
	}

	return $decoded;
}

/**
 * Read a VIP-layer setting saved by the point-and-click screen, respecting
 * network mode. Env vars/constants override these; call sites should check
 * env first via the dedicated helpers.
 *
 * @param string $key     Key inside the settings array.
 * @param mixed  $fallback Fallback value.
 * @return mixed
 */
function setting( $key, $fallback = null ) {
	// Same rule as env(): the IdP-scoped keys never read the primary's saved settings.
	if ( Idps\scopes( $key ) ) {
		$scoped = Idps\scoped_value( $key );

		return null === $scoped ? $fallback : $scoped;
	}

	$options = apply_filters( 'wpsimplesaml_network_activated', false )
		? get_site_option( OPTION_NAME, array() )
		: get_option( OPTION_NAME, array() );

	if ( ! is_array( $options ) || ! array_key_exists( $key, $options ) ) {
		return $fallback;
	}

	return $options[ $key ];
}

/**
 * PEM values arrive from env vars with literal "\n" sequences. Normalize.
 *
 * @param string|null $pem Raw PEM string.
 * @return string
 */
function normalize_pem( $pem ) {
	return is_string( $pem ) ? str_replace( '\\n', "\n", $pem ) : '';
}
