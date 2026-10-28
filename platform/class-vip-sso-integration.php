<?php // phpcs:disable WordPress.Files.FileName.InvalidClassFileName, WordPress.NamingConventions.PrefixAllGlobals -- not loaded by this plugin: a copy for the vip-go-mu-plugins PR, where it takes that repository's namespace, file name and constant handling.
/**
 * Platform-side integration class: the handoff artifact for the
 * vip-go-mu-plugins PR when this integration graduates into the
 * Integrations Center.
 *
 * THIS FILE IS NOT LOADED BY THE PLUGIN. It lives in this repo so the
 * go-live handoff (Integration Authoring Specification, Feature 2/3) is a
 * copy, not a design exercise. It follows the SafePublishIntegration
 * pattern: configure() translates GOOP-delivered config
 * (vip_integration_vip-sso_config_* metas -> ConfigMap ->
 * get_env_config()/get_network_site_config()) into the plugin's declared
 * configuration surface, the VIP_SAML_* constants. The plugin's own config
 * resolution checks constants first, so IC-delivered config is
 * authoritative over env vars and the settings UI with no plugin changes.
 *
 * Deliberately NOT mapped: VIP_SAML_KILL_SWITCH. The kill switch must stay
 * an environment variable so operators can flip it even when GOOP-delivered
 * config is itself the problem. Constants cannot be unset at runtime; a
 * kill switch you cannot flip during an incident is furniture.
 *
 * Before graduating: under the Integrations Center, vip-sso.php must be
 * required before Query Monitor's `wpcom_vip_qm_require` runs (`plugins_loaded`
 * priority 1, query-monitor.php:115 at vip-go-mu-plugins b40595c), for example
 * on `muplugins_loaded`. That callback looks up the current user, so a load at
 * `plugins_loaded` 1 or later lets Jetpack accept a user token before the
 * Jetpack user-token refusal is registered, and that request is missed.
 *
 * @package Automattic\VIP\Integrations
 */

namespace Automattic\VIP\Integrations;

/**
 * Loads the VIP SSO integration.
 *
 * @private
 */
class VipSsoIntegration extends Integration {
	/**
	 * The version to load, defaults to the latest available.
	 *
	 * @var string
	 */
	public string $version = 'latest';

	/**
	 * Enable Pendo tracking for this integration.
	 *
	 * @var bool
	 */
	protected bool $enable_pendo_tracking = true;

	/**
	 * GOOP config key => plugin configuration constant.
	 *
	 * Keys marked secret in integration.json (sp_key) arrive via the
	 * /configure credentials endpoint like any other config value; they are
	 * defined as constants and never persisted by the plugin.
	 */
	private const CONFIG_CONSTANTS = array(
		'idp_metadata_xml_path'      => 'VIP_SAML_IDP_METADATA_XML_PATH',
		'idp_entity_id'              => 'VIP_SAML_IDP_ENTITY_ID',
		'idp_sso_url'                => 'VIP_SAML_IDP_SSO_URL',
		'idp_cert'                   => 'VIP_SAML_IDP_CERT',
		'idp_cert_new'               => 'VIP_SAML_IDP_CERT_NEW',
		'sp_entity_id'               => 'VIP_SAML_SP_ENTITY_ID',
		'sp_cert'                    => 'VIP_SAML_SP_CERT',
		'sp_key'                     => 'VIP_SAML_SP_KEY',
		'nameid_format'              => 'VIP_SAML_NAMEID_FORMAT',
		'force'                      => 'VIP_SAML_FORCE',
		'hide_login_link'            => 'VIP_SAML_HIDE_LOGIN_LINK',
		'allow_vip_support'          => 'VIP_SAML_ALLOW_VIP_SUPPORT',
		'role_attribute'             => 'VIP_SAML_ROLE_ATTRIBUTE',
		'role_map'                   => 'VIP_SAML_ROLE_MAP',
		'default_role'               => 'VIP_SAML_DEFAULT_ROLE',
		'manage_roles'               => 'VIP_SAML_MANAGE_ROLES',
		'add_users_to_site'          => 'VIP_SAML_ADD_USERS_TO_SITE',
		'allowed_hosts'              => 'VIP_SAML_ALLOWED_HOSTS',
		'network_mode'               => 'VIP_SAML_NETWORK_MODE',
		'attribute_map'              => 'VIP_SAML_ATTRIBUTE_MAP',
		'sign_requests'              => 'VIP_SAML_SIGN_REQUESTS',
		'want_assertions_signed'     => 'VIP_SAML_WANT_ASSERTIONS_SIGNED',
		'want_messages_signed'       => 'VIP_SAML_WANT_MESSAGES_SIGNED',
		'idp_slo_url'                => 'VIP_SAML_IDP_SLO_URL',
		'want_assertions_encrypted'  => 'VIP_SAML_WANT_ASSERTIONS_ENCRYPTED',
		'require_aes_gcm'            => 'VIP_SAML_REQUIRE_AES_GCM',
		'allow_unauthenticated_cbc'  => 'VIP_SAML_ALLOW_UNAUTHENTICATED_CBC',
		'allow_missing_audience'     => 'VIP_SAML_ALLOW_MISSING_AUDIENCE',
		'allow_sha1'                 => 'VIP_SAML_ALLOW_SHA1',
		'identity_binding'           => 'VIP_SAML_IDENTITY_BINDING',
		'reject_unsolicited'         => 'VIP_SAML_REJECT_UNSOLICITED',
		'refuse_jetpack_user_tokens' => 'VIP_SAML_REFUSE_JETPACK_USER_TOKENS',
		'dashboard_sync'             => 'VIP_SAML_DASHBOARD_SYNC',
		'dashboard_api_url'          => 'VIP_SAML_DASHBOARD_API_URL',
		'dashboard_token'            => 'VIP_SAML_DASHBOARD_TOKEN',
		'dashboard_org_id'           => 'VIP_SAML_DASHBOARD_ORG_ID',
		'dashboard_app_id'           => 'VIP_SAML_DASHBOARD_APP_ID',
		'dashboard_idp_id'           => 'VIP_SAML_DASHBOARD_IDP_ID',
		'dashboard_role_map'         => 'VIP_SAML_DASHBOARD_ROLE_MAP',
		'dashboard_role_source'      => 'VIP_SAML_DASHBOARD_ROLE_SOURCE',
	);

	public function is_loaded(): bool {
		return defined( 'VIP_SSO_LOADED' );
	}

	public function configure(): void {
		$configs = $this->get_merged_config();

		foreach ( self::CONFIG_CONSTANTS as $key => $constant ) {
			$this->define_config_constant( $constant, $configs[ $key ] ?? null );
		}

		if ( isset( $configs['version'] ) && is_string( $configs['version'] ) && '' !== $configs['version'] ) {
			$this->version = $configs['version'];
		}
	}

	public function load(): void {
		add_action(
			'plugins_loaded',
			function () {
				if ( $this->is_loaded() ) {
					return;
				}

				$versions = $this->get_versions();

				if ( empty( $versions ) ) {
					$this->is_active = false;
					return;
				}

				$selected_version_folder = $this->get_selected_version_folder( $versions );
				$load_path               = WPVIP_MU_PLUGIN_DIR . '/vip-integrations/' . $selected_version_folder . '/vip-sso.php';

				if ( file_exists( $load_path ) ) {
					require_once $load_path;
				} else {
					$this->is_active = false;
				}
			},
			1
		);
	}

	/**
	 * Get the available versions in descending order.
	 *
	 * @return array<string,string>
	 */
	public function get_versions(): array {
		return get_available_versions( WPVIP_MU_PLUGIN_DIR . '/vip-integrations/', 'vip-sso', 'vip-sso.php' );
	}

	/**
	 * Get the folder name for the selected version of the integration.
	 *
	 * @param array<string,string> $versions Available versions.
	 * @return string The selected folder name.
	 */
	public function get_selected_version_folder( array $versions ): string {
		if ( 'latest' === $this->version ) {
			return array_key_first( $versions );
		}

		$desired_version = array_search( $this->version, $versions, true );

		if ( false !== $desired_version ) {
			return $desired_version;
		}

		return array_key_first( $versions );
	}

	/**
	 * Merge env-level and network-site-level config. SSO on a multisite is
	 * usually one IdP for the network (env level) with occasional
	 * per-network-site overrides (e.g. role map), mirroring Safe Publish.
	 *
	 * @return array<string,mixed>
	 */
	private function get_merged_config(): array {
		if ( ! is_multisite() ) {
			return $this->get_env_config();
		}

		return array_merge( $this->get_env_config(), $this->get_network_site_config() );
	}

	/**
	 * Define a configuration constant from GOOP config.
	 *
	 * @param string $constant_name Constant name.
	 * @param mixed  $value         Constant value.
	 */
	private function define_config_constant( string $constant_name, mixed $value ): void {
		if ( defined( $constant_name ) || null === $value || '' === $value ) {
			return;
		}

		if ( ! is_string( $value ) && ! is_bool( $value ) ) {
			return;
		}

		define( $constant_name, $value );
	}
}
