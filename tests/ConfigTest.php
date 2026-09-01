<?php

use PHPUnit\Framework\TestCase;

use function WPVIP\SimpleSaml\Config\finalize;
use function WPVIP\SimpleSaml\Config\idp_metadata;
use function WPVIP\SimpleSaml\Config\idp_metadata_xml;
use function WPVIP\SimpleSaml\Users\map_roles;
use function WPVIP\SimpleSaml\Users\manage_roles;
use function WPVIP\SimpleSaml\Security\force_sso;

/**
 * Unit tests drive configuration through real environment variables and the
 * shimmed option store, matching the two production config surfaces.
 */
class ConfigTest extends TestCase {

	private array $env_keys = [
		'VIP_SAML_KILL_SWITCH',
		'VIP_SAML_FORCE',
		'VIP_SAML_IDP_ENTITY_ID',
		'VIP_SAML_IDP_SSO_URL',
		'VIP_SAML_IDP_CERT',
		'VIP_SAML_SP_ENTITY_ID',
		'VIP_SAML_ROLE_MAP',
		'VIP_SAML_ROLE_ATTRIBUTE',
		'VIP_SAML_DEFAULT_ROLE',
		'VIP_SAML_MANAGE_ROLES',
		'VIP_SAML_IDP_METADATA_XML_PATH',
	];

	protected function tearDown(): void {
		foreach ( $this->env_keys as $key ) {
			putenv( $key );
			unset( $_ENV[ $key ] );
		}

		$GLOBALS['__wp_options']      = [];
		$GLOBALS['__wp_site_options'] = [];
		$GLOBALS['__wp_is_multisite'] = false;
		$GLOBALS['__wp_filters']      = [];
	}

	private function configure_idp_env(): void {
		putenv( 'VIP_SAML_IDP_ENTITY_ID=https://idp.example.gov/metadata' );
		putenv( 'VIP_SAML_IDP_SSO_URL=https://idp.example.gov/sso' );
		putenv( 'VIP_SAML_IDP_CERT=MIICtestcert' );
	}

	// A UI-built config, as upstream's admin get_config() would produce it.
	private function ui_config(): array {
		return [
			'sp'  => [
				'entityId'                 => 'https://example.com/',
				'assertionConsumerService' => [ 'url' => 'https://example.com/sso/verify' ],
			],
			'idp' => [
				'entityId'            => 'https://ui-idp.example.org/metadata',
				'singleSignOnService' => [ 'url' => 'https://ui-idp.example.org/sso' ],
				'x509cert'            => 'MIICuicert',
			],
		];
	}

	public function test_nothing_configured_stays_inert(): void {
		$this->assertSame( [], finalize( [] ) );
	}

	public function test_ui_config_passes_through_and_is_hardened(): void {
		$config = finalize( $this->ui_config() );

		$this->assertSame( 'https://ui-idp.example.org/metadata', $config['idp']['entityId'] );
		$this->assertTrue( $config['strict'], 'strict mode must always be forced on' );
		$this->assertFalse( $config['debug'] );
	}

	public function test_env_builds_config_when_ui_is_unconfigured(): void {
		$this->configure_idp_env();

		$config = finalize( [] );

		$this->assertSame( 'https://idp.example.gov/metadata', $config['idp']['entityId'] );
		$this->assertSame( 'https://example.com/sso/verify/', $config['sp']['assertionConsumerService']['url'] );
		$this->assertTrue( $config['strict'] );
	}

	public function test_env_rescues_wp_error_from_broken_ui_metadata(): void {
		$this->configure_idp_env();

		$config = finalize( new WP_Error( 'invalid-idp-metadata' ) );

		$this->assertIsArray( $config );
		$this->assertSame( 'https://idp.example.gov/metadata', $config['idp']['entityId'] );
	}

	public function test_env_idp_overrides_parsed_metadata_section(): void {
		$this->configure_idp_env();

		$settings = idp_metadata( [ 'idp' => [ 'entityId' => 'https://ui-idp.example.org/metadata' ] ] );

		$this->assertSame( 'https://idp.example.gov/metadata', $settings['idp']['entityId'] );
	}

	public function test_kill_switch_beats_everything(): void {
		$this->configure_idp_env();

		$this->assertNotEmpty( finalize( $this->ui_config() ), 'sanity: configured before kill switch' );
		putenv( 'VIP_SAML_KILL_SWITCH=true' );
		$this->assertSame( [], finalize( $this->ui_config() ) );
	}

	public function test_kill_switch_disables_forced_sso(): void {
		putenv( 'VIP_SAML_FORCE=true' );
		putenv( 'VIP_SAML_KILL_SWITCH=1' );

		$this->assertFalse( force_sso( true ) );
	}

	public function test_force_env_overrides_ui_in_both_directions(): void {
		putenv( 'VIP_SAML_FORCE=true' );
		$this->assertTrue( force_sso( false ), 'env true beats UI false' );

		putenv( 'VIP_SAML_FORCE=false' );
		$this->assertFalse( force_sso( true ), 'env false beats UI force' );
	}

	public function test_force_defers_to_ui_when_env_unset(): void {
		$this->assertTrue( force_sso( true ) );
		$this->assertFalse( force_sso( false ) );
	}

	/**
	 * Regression: upstream admin's get_config() at priority 10 REPLACES the
	 * incoming filter value. The VIP finalize() must therefore run after it,
	 * or env config would be silently clobbered on any site with the admin
	 * layer active (the v0.1 bug).
	 */
	public function test_finalize_survives_upstream_admin_clobber(): void {
		$this->configure_idp_env();

		// Simulate upstream admin behavior: ignores incoming value entirely,
		// returns WP_Error because the UI metadata box is empty.
		add_filter( 'wpsimplesaml_config', function ( $ignored ) {
			return new WP_Error( 'invalid-idp-metadata' );
		}, 10 );
		add_filter( 'wpsimplesaml_config', 'WPVIP\\SimpleSaml\\Config\\finalize', 20 );

		$config = apply_filters( 'wpsimplesaml_config', [] );

		$this->assertIsArray( $config );
		$this->assertSame( 'https://idp.example.gov/metadata', $config['idp']['entityId'] );
	}

	public function test_role_map_from_env_maps_groups(): void {
		putenv( 'VIP_SAML_ROLE_MAP=' . json_encode( [ 'CMS-Editors' => 'editor', 'CMS-Admins' => 'administrator' ] ) );

		$roles = map_roles( 'subscriber', [ 'groups' => [ 'CMS-Editors', 'Unrelated-Group' ] ] );

		$this->assertSame( [ 'editor' ], $roles );
	}

	public function test_role_map_from_settings_screen_when_env_unset(): void {
		$GLOBALS['__wp_options']['vip_simple_saml_settings'] = [
			'role_map'       => [ 'staff' => 'editor' ],
			'role_attribute' => 'memberOf',
		];

		$roles = map_roles( 'subscriber', [ 'memberOf' => [ 'staff' ] ] );

		$this->assertSame( [ 'editor' ], $roles );
	}

	public function test_env_role_map_wins_over_settings_screen(): void {
		$GLOBALS['__wp_options']['vip_simple_saml_settings'] = [
			'role_map' => [ 'staff' => 'administrator' ],
		];
		putenv( 'VIP_SAML_ROLE_MAP=' . json_encode( [ 'staff' => 'editor' ] ) );

		$roles = map_roles( 'subscriber', [ 'groups' => [ 'staff' ] ] );

		$this->assertSame( [ 'editor' ], $roles );
	}

	public function test_unmatched_groups_fall_back_to_default_role(): void {
		putenv( 'VIP_SAML_ROLE_MAP=' . json_encode( [ 'CMS-Editors' => 'editor' ] ) );
		putenv( 'VIP_SAML_DEFAULT_ROLE=subscriber' );

		$roles = map_roles( 'author', [ 'groups' => [ 'Nobody-Knows-This-Group' ] ] );

		$this->assertSame( 'subscriber', $roles );
	}

	public function test_multisite_role_syntax_passes_through_untouched(): void {
		putenv( 'VIP_SAML_ROLE_MAP=' . json_encode( [ 'CMS-Admins' => [ 'network' => [ 'administrator' ] ] ] ) );

		$roles = map_roles( 'subscriber', [ 'groups' => [ 'CMS-Admins' ] ] );

		$this->assertSame( [ 'network' => [ 'administrator' ] ], $roles );
	}

	public function test_role_map_presence_enables_role_management(): void {
		$this->assertFalse( manage_roles( false ), 'no map, defer to UI value' );
		$this->assertSame( 'enabled', manage_roles( 'enabled' ), 'UI string value passes through' );

		putenv( 'VIP_SAML_ROLE_MAP=' . json_encode( [ 'staff' => 'editor' ] ) );
		$this->assertTrue( manage_roles( false ) );

		putenv( 'VIP_SAML_MANAGE_ROLES=false' );
		$this->assertFalse( manage_roles( true ), 'explicit env off beats everything' );
	}
	public function test_metadata_xml_is_synthesized_from_env_when_ui_has_none(): void {
		$this->configure_idp_env();

		$xml = idp_metadata_xml( '' );

		$this->assertStringContainsString( 'EntityDescriptor', $xml );
		$this->assertStringContainsString( 'https://idp.example.gov/metadata', $xml );
		$this->assertStringContainsString( 'MIICtestcert', $xml );
	}

	public function test_metadata_xml_still_synthesized_when_path_is_set_but_file_missing(): void {
		// Regression: a set-but-absent VIP_SAML_IDP_METADATA_XML_PATH used to
		// make this bail as "handled by the path filter" - which only forwards
		// paths that exist - so upstream parsed '' and every verify failed.
		$this->configure_idp_env();
		putenv( 'VIP_SAML_IDP_METADATA_XML_PATH=/definitely/not/here/idp.xml' );

		$this->assertStringContainsString( 'EntityDescriptor', idp_metadata_xml( '' ) );
	}

	public function test_metadata_xml_defers_to_an_existing_path(): void {
		$this->configure_idp_env();
		$file = tempnam( sys_get_temp_dir(), 'idp' );
		putenv( 'VIP_SAML_IDP_METADATA_XML_PATH=' . $file );

		$this->assertSame( '', idp_metadata_xml( '' ), 'existing file: the path filter owns it' );

		unlink( $file );
	}

	public function test_metadata_xml_never_overrides_ui_supplied_xml(): void {
		$this->configure_idp_env();

		$this->assertSame( '<x/>', idp_metadata_xml( '<x/>' ) );
	}
	public function test_network_mode_advertises_the_main_site_as_sp(): void {
		$this->configure_idp_env();
		$GLOBALS['__wp_is_multisite'] = true;
		add_filter( 'wpsimplesaml_network_activated', function () {
			return true;
		} );

		$config = finalize( [] );

		$this->assertSame( 'https://main.example.com/', $config['sp']['entityId'] );
		$this->assertSame( 'https://main.example.com/sso/verify/', $config['sp']['assertionConsumerService']['url'] );
	}
}
