<?php

use PHPUnit\Framework\TestCase;

use function WPVIP\SSO\Config\finalize;
use function WPVIP\SSO\Config\refused_security;
use function WPVIP\SSO\Config\set_signing_override;
use function WPVIP\SSO\Config\signing_overridden_by;
use function WPVIP\SSO\Config\idp_metadata;
use function WPVIP\SSO\Config\idp_metadata_xml;
use function WPVIP\SSO\Config\idp_from_env;
use function WPVIP\SSO\Config\build_idp_metadata_xml;
use function WPVIP\SSO\Users\map_roles;
use function WPVIP\SSO\Users\manage_roles;
use function WPVIP\SSO\Security\force_sso;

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

	private string $log_file = '';
	private $previous_log    = false;

	protected function setUp(): void {
		// Keep audit lines from in-process tests (an ignored typo, say) out
		// of PHPUnit's output; tests that assert on them capture their own.
		$this->log_file     = (string) tempnam( sys_get_temp_dir(), 'vip-sso-log' );
		$this->previous_log = ini_set( 'error_log', $this->log_file );

		// PA-vip-sso-177: the default signature mode is `covering`, where
		// php-saml's wantAssertionsSigned is off and nothing is a downgrade.
		// This class's layer-audit tests are about the strict `assertion`
		// mode and the code that downgrades it, so they start there; the
		// mode table, the default and the covering behavior are in
		// SignatureModeTest. A test that needs another start (the default,
		// a config source) unsets or sets the variable itself.
		putenv( 'VIP_SAML_WANT_ASSERTIONS_SIGNED=assertion' );
	}

	protected function tearDown(): void {
		ini_set( 'error_log', (string) $this->previous_log );
		if ( $this->log_file && file_exists( $this->log_file ) ) {
			unlink( $this->log_file );
		}

		$extra = [
			'VIP_SAML_IDP_SLO_URL',
			'VIP_SAML_WANT_ASSERTIONS_ENCRYPTED',
			'VIP_SAML_REQUIRE_AES_GCM',
			'VIP_SAML_SP_CERT',
			'VIP_SAML_SP_KEY',
			'VIP_SAML_SIGN_REQUESTS',
			'VIP_SAML_WANT_ASSERTIONS_SIGNED',
			'VIP_SAML_WANT_MESSAGES_SIGNED',
			'WPVIP_SSO_WANT_ASSERTIONS_SIGNED',
		];

		foreach ( array_merge( $this->env_keys, $extra ) as $key ) {
			putenv( $key );
			unset( $_ENV[ $key ] );
		}

		$GLOBALS['__wp_options']      = [];
		$GLOBALS['__wp_site_options'] = [];
		$GLOBALS['__wp_is_multisite'] = false;
		$GLOBALS['__wp_filters']      = [];
		$GLOBALS['__vip_env']         = [];
	}

	/** A throwaway self-signed SP keypair, PEM bodies without armour. */
	private static function keypair(): array {
		$pkey = openssl_pkey_new( [ 'private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA ] );
		$csr  = openssl_csr_new( [ 'CN' => 'unit-test-sp' ], $pkey );
		$x509 = openssl_csr_sign( $csr, null, $pkey, 1 );
		openssl_x509_export( $x509, $cert );
		openssl_pkey_export( $pkey, $key );
		$strip = fn( $pem ) => implode( '', array_filter( explode( "\n", $pem ), fn( $l ) => false === strpos( $l, '-----' ) ) );
		return [ $strip( $cert ), $strip( $key ) ];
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
		$this->assertSame( 'https://example.com/sso/verify', $config['sp']['assertionConsumerService']['url'], 'no trailing slash (PA-vip-sso-152)' );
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

	public function test_force_follows_the_saved_sso_status_when_env_unset(): void {
		$this->assertFalse( force_sso( false ), 'not forced: nothing saved, nothing incoming' );
		$this->assertTrue( force_sso( true ), 'an incoming true is kept' );

		$GLOBALS['__wp_options']['sso_enabled'] = 'force';

		try {
			$this->assertTrue( force_sso( false ), 'the saved Force Redirect decides, whatever came in' );
		} finally {
			unset( $GLOBALS['__wp_options']['sso_enabled'] );
		}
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
		add_filter( 'wpsimplesaml_config', 'WPVIP\\SSO\\Config\\finalize', 20 );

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
		// A document upstream's parser reads; one it cannot read is set aside (V2-04, below).
		file_put_contents( $file, build_idp_metadata_xml( idp_from_env() ) );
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
		$this->assertSame( 'https://main.example.com/sso/verify', $config['sp']['assertionConsumerService']['url'], 'no trailing slash (PA-vip-sso-152)' );
	}
	public function test_idp_slo_url_from_env_enables_single_logout_and_is_advertised_in_metadata(): void {
		$this->configure_idp_env();
		putenv( 'VIP_SAML_IDP_SLO_URL=https://idp.example.com/slo' );

		$config = finalize( [] );

		$this->assertSame( 'https://idp.example.com/slo', $config['idp']['singleLogoutService']['url'] );
		$this->assertSame( 'https://example.com/sso/sls', $config['sp']['singleLogoutService']['url'] );
		$this->assertStringContainsString( 'md:SingleLogoutService', build_idp_metadata_xml( idp_from_env() ) );
		$this->assertStringContainsString( 'Location="https://idp.example.com/slo"', build_idp_metadata_xml( idp_from_env() ) );
		putenv( 'VIP_SAML_IDP_SLO_URL' );
	}

	public function test_without_an_idp_slo_url_nothing_is_advertised(): void {
		$this->configure_idp_env();
		$config = finalize( [] );

		$this->assertArrayNotHasKey( 'singleLogoutService', $config['idp'] );
		$this->assertStringNotContainsString( 'SingleLogoutService', build_idp_metadata_xml( idp_from_env() ) );
	}

	public function test_idp_slo_url_from_settings_screen_when_env_unset(): void {
		$this->configure_idp_env();
		$GLOBALS['__wp_options']['vip_simple_saml_settings'] = [
			'idp_slo_url' => 'https://idp.example.com/slo-from-ui',
		];

		$config = finalize( [] );

		$this->assertSame( 'https://idp.example.com/slo-from-ui', $config['idp']['singleLogoutService']['url'] );
	}

	public function test_env_idp_slo_url_wins_over_settings_screen(): void {
		$this->configure_idp_env();
		$GLOBALS['__wp_options']['vip_simple_saml_settings'] = [
			'idp_slo_url' => 'https://idp.example.com/slo-from-ui',
		];
		putenv( 'VIP_SAML_IDP_SLO_URL=https://idp.example.com/slo-from-env' );

		$config = finalize( [] );

		$this->assertSame( 'https://idp.example.com/slo-from-env', $config['idp']['singleLogoutService']['url'] );
		putenv( 'VIP_SAML_IDP_SLO_URL' );
	}

	public function test_settings_screen_slo_url_fills_in_pasted_metadata_with_no_slo(): void {
		$GLOBALS['__wp_options']['vip_simple_saml_settings'] = [
			'idp_slo_url' => 'https://idp.example.com/slo-from-ui',
		];

		$settings = idp_metadata( [
			'idp' => [
				'entityId'            => 'https://ui-idp.example.org/metadata',
				'singleSignOnService' => [ 'url' => 'https://ui-idp.example.org/sso' ],
			],
		] );

		$this->assertSame( 'https://idp.example.com/slo-from-ui', $settings['idp']['singleLogoutService']['url'] );
	}

	public function test_settings_screen_slo_url_never_overrides_pasted_metadata_slo(): void {
		$GLOBALS['__wp_options']['vip_simple_saml_settings'] = [
			'idp_slo_url' => 'https://idp.example.com/slo-from-ui',
		];

		$settings = idp_metadata( [
			'idp' => [
				'entityId'            => 'https://ui-idp.example.org/metadata',
				'singleSignOnService' => [ 'url' => 'https://ui-idp.example.org/sso' ],
				'singleLogoutService' => [ 'url' => 'https://ui-idp.example.org/slo-from-metadata' ],
			],
		] );

		$this->assertSame( 'https://ui-idp.example.org/slo-from-metadata', $settings['idp']['singleLogoutService']['url'] );
	}

	public function test_encryption_and_logout_signing_follow_the_sp_key(): void {
		$this->configure_idp_env();
		[ $cert, $key ] = self::keypair();
		putenv( 'VIP_SAML_SP_CERT=' . $cert );
		putenv( 'VIP_SAML_SP_KEY=' . $key );
		putenv( 'VIP_SAML_WANT_ASSERTIONS_ENCRYPTED=true' );

		$security = finalize( [] )['security'];

		$this->assertTrue( $security['wantAssertionsEncrypted'] );
		$this->assertTrue( $security['logoutRequestSigned'] );
		$this->assertTrue( $security['logoutResponseSigned'] );
		$this->assertTrue( $security['authnRequestsSigned'] );
		$this->assertTrue( $security['wantAssertionsSigned'] );
		$this->assertFalse( $security['wantMessagesSigned'] );

		// Every keypair-site override still applies.
		putenv( 'VIP_SAML_WANT_ASSERTIONS_ENCRYPTED' );
		putenv( 'VIP_SAML_SIGN_REQUESTS=false' );
		putenv( 'VIP_SAML_WANT_ASSERTIONS_SIGNED=false' );
		putenv( 'VIP_SAML_WANT_MESSAGES_SIGNED=true' );

		$this->assertSame(
			[
				'authnRequestsSigned'     => false,
				'logoutRequestSigned'     => false,
				'logoutResponseSigned'    => false,
				'wantAssertionsSigned'    => false,
				'wantMessagesSigned'      => true,
				// PA-vip-sso-181: the request names no authentication context by default.
				'requestedAuthnContext'   => false,
				'wantAssertionsEncrypted' => false,
			],
			finalize( [] )['security']
		);
	}

	/**
	 * The signature policy every install gets without an SP keypair: only
	 * the two IdP-signature requirements and the requested authentication
	 * context (none, PA-vip-sso-181), never a key that needs our own private
	 * key.
	 */
	private function assert_keypairless_default( array $config ): void {
		$this->assertSame(
			[ 'wantAssertionsSigned' => true, 'wantMessagesSigned' => false, 'requestedAuthnContext' => false ],
			$config['security']
		);
	}

	public function test_assertions_must_be_signed_without_an_sp_keypair_env_idp(): void {
		$this->configure_idp_env();

		$this->assert_keypairless_default( finalize( [] ) );
	}

	public function test_assertions_must_be_signed_without_an_sp_keypair_settings_screen_idp(): void {
		$this->assert_keypairless_default( finalize( $this->ui_config() ) );
	}

	public function test_assertions_must_be_signed_without_an_sp_keypair_config_source_idp(): void {
		// The VIP Dashboard module contributes its IdP through this filter.
		$idp = [
			'VIP_SAML_IDP_ENTITY_ID' => 'https://dash-idp.example.org/metadata',
			'VIP_SAML_IDP_SSO_URL'   => 'https://dash-idp.example.org/sso',
			'VIP_SAML_IDP_CERT'      => 'MIICdashcert',
		];
		add_filter( 'vip_simple_saml_config_source', function ( $value, $name ) use ( $idp ) {
			return $idp[ $name ] ?? $value;
		}, 10, 2 );

		$config = finalize( [] );

		$this->assertSame( 'https://dash-idp.example.org/metadata', $config['idp']['entityId'] );
		$this->assert_keypairless_default( $config );
	}

	public function test_the_settings_filter_runs_after_harden_and_has_the_last_word(): void {
		add_filter( 'vip_simple_saml_settings', function ( $config ) {
			$config['security']['wantAssertionsSigned'] = false;
			return $config;
		} );

		$this->assertFalse( finalize( $this->ui_config() )['security']['wantAssertionsSigned'] );
	}

	public function test_an_incoming_security_key_wins_over_the_defaults(): void {
		$ui                                         = $this->ui_config();
		$ui['security']['wantAssertionsSigned']     = false;
		$ui['security']['requestedAuthnContext']    = false;

		$security = finalize( $ui )['security'];

		$this->assertFalse( $security['wantAssertionsSigned'] );
		$this->assertFalse( $security['requestedAuthnContext'] );
		$this->assertFalse( $security['wantMessagesSigned'], 'defaults fill the keys the incoming array leaves out' );
	}

	/**
	 * @dataProvider explicit_false_values
	 */
	public function test_only_an_explicit_false_turns_assertion_signing_off( string $value ): void {
		$this->configure_idp_env();
		putenv( 'VIP_SAML_WANT_ASSERTIONS_SIGNED=' . $value );

		$this->assertFalse( finalize( [] )['security']['wantAssertionsSigned'] );
	}

	public static function explicit_false_values(): array {
		return [
			'0'           => [ '0' ],
			'false'       => [ 'false' ],
			'no'          => [ 'no' ],
			'off'         => [ 'off' ],
			'upper FALSE' => [ 'FALSE' ],
			'mixed Off'   => [ ' Off ' ],
		];
	}

	/**
	 * @dataProvider values_that_keep_signing_on
	 */
	public function test_any_other_value_keeps_assertion_signing_on( string $value ): void {
		$this->configure_idp_env();
		putenv( 'VIP_SAML_WANT_ASSERTIONS_SIGNED=' . $value );

		$this->assertTrue( finalize( [] )['security']['wantAssertionsSigned'] );
	}

	public static function values_that_keep_signing_on(): array {
		return [
			'typo flase' => [ 'flase' ],
			'nope'       => [ 'nope' ],
			'disabled'   => [ 'disabled' ],
			'true'       => [ 'true' ],
			'1'          => [ '1' ],
			'assertion'  => [ 'assertion' ],
		];
	}

	public function test_assertion_signing_turns_off_from_the_wpvip_sso_dashboard_variable(): void {
		$this->configure_idp_env();
		$GLOBALS['__vip_env']['WPVIP_SSO_WANT_ASSERTIONS_SIGNED'] = 'false';

		$this->assertFalse( finalize( [] )['security']['wantAssertionsSigned'] );
	}

	public function test_assertion_signing_turns_off_from_the_wpvip_sso_process_variable(): void {
		$this->configure_idp_env();
		putenv( 'WPVIP_SSO_WANT_ASSERTIONS_SIGNED=off' );

		$this->assertFalse( finalize( [] )['security']['wantAssertionsSigned'] );
	}

	public function test_a_typo_in_the_dashboard_variable_does_not_turn_signing_off(): void {
		$this->configure_idp_env();
		$GLOBALS['__vip_env']['WPVIP_SSO_WANT_ASSERTIONS_SIGNED'] = 'flase';

		$this->assertTrue( finalize( [] )['security']['wantAssertionsSigned'] );
	}

	public function test_want_messages_signed_is_honored_without_an_sp_keypair(): void {
		$this->configure_idp_env();
		putenv( 'VIP_SAML_WANT_MESSAGES_SIGNED=true' );

		$security = finalize( [] )['security'];

		$this->assertTrue( $security['wantMessagesSigned'] );
		$this->assertTrue( $security['wantAssertionsSigned'] );
		$this->assertArrayNotHasKey( 'authnRequestsSigned', $security );
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_assertion_signing_turns_off_from_the_constant(): void {
		$this->configure_idp_env();
		define( 'VIP_SAML_WANT_ASSERTIONS_SIGNED', false );
		putenv( 'VIP_SAML_WANT_ASSERTIONS_SIGNED=true' );

		$this->assertFalse( finalize( [] )['security']['wantAssertionsSigned'], 'the constant outranks server env' );
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_assertion_signing_turns_off_from_vip_sso_config(): void {
		$this->configure_idp_env();
		define( 'VIP_SSO_CONFIG', [ 'want_assertions_signed' => false ] );
		define( 'VIP_SAML_WANT_ASSERTIONS_SIGNED', true );

		$this->assertFalse( finalize( [] )['security']['wantAssertionsSigned'], 'VIP_SSO_CONFIG outranks the constant' );
	}

	/**
	 * Separate process: the once-per-request guard is a static.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_an_unrecognized_value_is_logged_once_per_request_by_name_only(): void {
		$this->configure_idp_env();
		putenv( 'VIP_SAML_WANT_ASSERTIONS_SIGNED=nope-secretish' );

		$log      = tempnam( sys_get_temp_dir(), 'vip-sso-log' );
		$previous = ini_set( 'error_log', $log );
		try {
			$first  = finalize( [] );
			$second = finalize( $this->ui_config() );
		} finally {
			ini_set( 'error_log', (string) $previous );
		}
		$lines = file( $log, FILE_IGNORE_NEW_LINES ) ?: [];
		unlink( $log );

		$this->assertTrue( $first['security']['wantAssertionsSigned'] );
		$this->assertTrue( $second['security']['wantAssertionsSigned'] );

		$ignored = array_values( array_filter( $lines, fn( $l ) => false !== strpos( $l, '"config_value_ignored"' ) ) );
		$this->assertCount( 1, $ignored, 'one line per request, however many times the config is built' );
		$this->assertStringContainsString( 'vip-sso audit {"event":"config_value_ignored","name":"VIP_SAML_WANT_ASSERTIONS_SIGNED"}', $ignored[0] );
		$this->assertStringNotContainsString( 'secretish', implode( "\n", $lines ), 'the value itself is never logged' );
	}

	/**
	 * Audit lines finalize() writes while $build runs, one string per line.
	 */
	private static function audit_lines( callable $build ): array {
		$log      = tempnam( sys_get_temp_dir(), 'vip-sso-log' );
		$previous = ini_set( 'error_log', $log );
		try {
			$build();
		} finally {
			ini_set( 'error_log', (string) $previous );
		}
		$lines = file( $log, FILE_IGNORE_NEW_LINES ) ?: [];
		unlink( $log );

		return $lines;
	}

	private static function lines_for( array $lines, string $event ): array {
		return array_values( array_filter( $lines, fn( $l ) => false !== strpos( $l, '"' . $event . '"' ) ) );
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_the_default_and_an_explicit_true_log_nothing(): void {
		$this->configure_idp_env();

		$lines = self::audit_lines( function () {
			finalize( [] );
			putenv( 'VIP_SAML_WANT_ASSERTIONS_SIGNED=TRUE' );
			finalize( [] );
		} );

		$this->assertSame( [], $lines );
	}

	/**
	 * PA-vip-sso-177: `false`, `off` and the other explicit false values pick
	 * the `covering` mode. That is the default, not a downgrade: signing off
	 * in php-saml's terms, and no line at all.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_covering_mode_is_not_a_downgrade_and_logs_nothing(): void {
		$this->configure_idp_env();
		putenv( 'VIP_SAML_WANT_ASSERTIONS_SIGNED=off' );

		$configs = [];
		$lines   = self::audit_lines( function () use ( &$configs ) {
			$configs[] = finalize( [] );
			$configs[] = finalize( $this->ui_config() );
		} );

		$this->assertFalse( $configs[0]['security']['wantAssertionsSigned'] );
		$this->assertFalse( $configs[1]['security']['wantAssertionsSigned'] );
		$this->assertSame( [], $lines, 'no assertion_signing_disabled, no config_value_ignored' );
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_no_disabled_line_when_an_incoming_security_key_keeps_signing_on(): void {
		$this->configure_idp_env();
		putenv( 'VIP_SAML_WANT_ASSERTIONS_SIGNED=false' );
		$ui                                     = $this->ui_config();
		$ui['security']['wantAssertionsSigned'] = true;

		$config = null;
		$lines  = self::audit_lines( function () use ( $ui, &$config ) {
			$config = finalize( $ui );
		} );

		$this->assertTrue( $config['security']['wantAssertionsSigned'] );
		$this->assertSame( [], self::lines_for( $lines, 'assertion_signing_disabled' ), 'nothing was turned off' );
	}

	/**
	 * Non-string values, as PHP config (a constant, VIP_SSO_CONFIG, or a
	 * registered config source) can deliver them. Integer and float zero are
	 * explicit falses; everything else unexpected keeps signing on.
	 *
	 * @dataProvider non_string_values
	 */
	public function test_non_string_override_values( $value, bool $expected ): void {
		$mode = \WPVIP\SSO\Config\parse_want_assertions_signed( $value );

		// A value the parse does not understand (null) keeps the strict mode.
		$this->assertSame( $expected, \WPVIP\SSO\Config\SIGNATURE_MODE_COVERING !== $mode );
	}

	/**
	 * The same values from a registered config source are read as the same
	 * modes (PA-vip-sso-177): a source can pick `assertion`, and a false value
	 * is the default mode, so nothing a source returns lowers a mode a
	 * constant, VIP_SSO_CONFIG or an environment variable chose (those are
	 * read first; the source is not asked).
	 *
	 * @dataProvider non_string_values
	 */
	public function test_non_string_config_source_values_are_read_as_modes( $value, bool $expected ): void {
		$this->configure_idp_env();
		putenv( 'VIP_SAML_WANT_ASSERTIONS_SIGNED' );
		add_filter( 'vip_simple_saml_config_source', function ( $sourced, $name ) use ( $value ) {
			return 'VIP_SAML_WANT_ASSERTIONS_SIGNED' === $name ? $value : $sourced;
		}, 10, 2 );

		// A null or empty source value is no value, so the default applies.
		$strict = $expected && null !== $value;

		$this->assertSame( $strict, finalize( [] )['security']['wantAssertionsSigned'] );
	}

	public static function non_string_values(): array {
		return [
			'int 0'          => [ 0, false ],
			'float 0.0'      => [ 0.0, false ],
			'bool false'     => [ false, false ],
			'int 1'          => [ 1, true ],
			'int 2'          => [ 2, true ],
			'float 1.5'      => [ 1.5, true ],
			'bool true'      => [ true, true ],
			'null (not set)' => [ null, false ],
			'empty array'    => [ [], true ],
			'array [false]'  => [ [ false ], true ],
			'array [x]'      => [ [ 'x' ], true ],
			'object'         => [ (object) [ 'want' => false ], true ],
		];
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_an_array_in_vip_sso_config_keeps_signing_on_and_is_logged(): void {
		$this->configure_idp_env();
		define( 'VIP_SSO_CONFIG', [ 'want_assertions_signed' => [ 'x' ] ] );

		$config = null;
		$lines  = self::audit_lines( function () use ( &$config ) {
			$config = finalize( [] );
		} );

		$this->assertTrue( $config['security']['wantAssertionsSigned'] );
		$this->assertCount( 1, self::lines_for( $lines, 'config_value_ignored' ) );
		$this->assertSame( [], self::lines_for( $lines, 'assertion_signing_disabled' ) );
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_int_zero_in_vip_sso_config_picks_the_covering_mode_silently(): void {
		$this->configure_idp_env();
		define( 'VIP_SSO_CONFIG', [ 'want_assertions_signed' => 0 ] );

		$config = null;
		$lines  = self::audit_lines( function () use ( &$config ) {
			$config = finalize( [] );
		} );

		$this->assertFalse( $config['security']['wantAssertionsSigned'] );
		$this->assertSame( [], self::lines_for( $lines, 'assertion_signing_disabled' ), 'covering is the default, not a downgrade' );
		$this->assertSame( [], self::lines_for( $lines, 'config_value_ignored' ) );
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_boolean_true_in_vip_sso_config_keeps_signing_on_silently(): void {
		$this->configure_idp_env();
		define( 'VIP_SSO_CONFIG', [ 'want_assertions_signed' => true ] );

		$config = null;
		$lines  = self::audit_lines( function () use ( &$config ) {
			$config = finalize( [] );
		} );

		$this->assertTrue( $config['security']['wantAssertionsSigned'] );
		$this->assertSame( [], $lines );
	}

	// --- SEC-I2: code layers that turn signing off -----------------------

	/**
	 * The chain a sign-in builds: a settings-screen config from upstream's
	 * builder at 10, optionally carrying a `security.wantAssertionsSigned`
	 * (as a filter below priority 20 would leave it), then finalize() at 20.
	 * The key goes on a full config: a filter that returned only `security`
	 * would make the config non-empty, skip the env build, and leave php-saml
	 * an unusable config.
	 *
	 * @param bool|null $incoming Incoming value, or null for no key.
	 */
	private function chain( ?bool $incoming ): void {
		$ui = $this->ui_config();

		if ( null !== $incoming ) {
			$ui['security']['wantAssertionsSigned'] = $incoming;
		}

		add_filter( 'wpsimplesaml_config', fn() => $ui, 10 );
		add_filter( 'wpsimplesaml_config', 'WPVIP\\SSO\\Config\\finalize', 20 );
	}

	private function settings_filter( bool $value ): void {
		add_filter( 'vip_simple_saml_settings', function ( $config ) use ( $value ) {
			$config['security']['wantAssertionsSigned'] = $value;
			return $config;
		} );
	}

	/**
	 * Expected Output 1: a wpsimplesaml_config filter before finalize() turns
	 * signing off. Behavior is unchanged; one line per request names it.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_an_incoming_security_key_that_turns_signing_off_is_logged_once_by_filter_name(): void {
		$this->chain( false );

		$configs = [];
		$lines   = self::audit_lines( function () use ( &$configs ) {
			$configs[] = apply_filters( 'wpsimplesaml_config', [] );
			$configs[] = apply_filters( 'wpsimplesaml_config', [] );
		} );

		$this->assertFalse( $configs[0]['security']['wantAssertionsSigned'], 'the incoming key still wins' );
		$this->assertFalse( $configs[1]['security']['wantAssertionsSigned'] );
		$this->assertSame( [ 'vip-sso audit {"event":"assertion_signing_disabled","name":"wpsimplesaml_config"}' ], array_map( [ self::class, 'payload' ], $lines ), 'one line per request, layer name only' );
		$this->assertSame( 'wpsimplesaml_config', signing_overridden_by() );
	}

	/**
	 * Expected Output 2: vip_simple_saml_settings turns signing off.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_a_settings_filter_that_turns_signing_off_is_logged_by_filter_name(): void {
		$this->chain( null );
		$this->settings_filter( false );

		$config = null;
		$lines  = self::audit_lines( function () use ( &$config ) {
			$config = apply_filters( 'wpsimplesaml_config', [] );
			apply_filters( 'wpsimplesaml_config', [] );
		} );

		$this->assertFalse( $config['security']['wantAssertionsSigned'] );
		$this->assertSame( [ 'vip-sso audit {"event":"assertion_signing_disabled","name":"vip_simple_saml_settings"}' ], array_map( [ self::class, 'payload' ], $lines ) );
		$this->assertSame( 'vip_simple_saml_settings', signing_overridden_by() );
	}

	/**
	 * Expected Output 3: the environment setting alone, as today. No filter
	 * is named.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_the_environment_setting_alone_is_the_covering_mode_with_no_line(): void {
		putenv( 'VIP_SAML_WANT_ASSERTIONS_SIGNED=false' );
		$this->chain( null );

		$config = null;
		$lines  = self::audit_lines( function () use ( &$config ) {
			$config = apply_filters( 'wpsimplesaml_config', [] );
		} );

		$this->assertFalse( $config['security']['wantAssertionsSigned'] );
		$this->assertSame( [], $lines, 'PA-vip-sso-177: false is the covering mode, not a downgrade' );
		$this->assertNull( signing_overridden_by() );
	}

	/**
	 * Expected Output 3 again, with the setting off and an incoming key that
	 * also says false: the setting turned it off, not the filter.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_an_incoming_false_that_agrees_with_the_covering_mode_logs_nothing(): void {
		putenv( 'VIP_SAML_WANT_ASSERTIONS_SIGNED=false' );
		$this->chain( false );

		$lines = self::audit_lines( fn() => apply_filters( 'wpsimplesaml_config', [] ) );

		$this->assertSame( [], $lines );
		$this->assertNull( signing_overridden_by() );
	}

	/**
	 * Expected Output 4: the setting is off but an incoming key turns it back
	 * on. Nothing was downgraded, so no line; the layer is still named.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_an_incoming_true_over_an_off_setting_logs_nothing(): void {
		putenv( 'VIP_SAML_WANT_ASSERTIONS_SIGNED=false' );
		$this->chain( true );

		$config = null;
		$lines  = self::audit_lines( function () use ( &$config ) {
			$config = apply_filters( 'wpsimplesaml_config', [] );
		} );

		$this->assertTrue( $config['security']['wantAssertionsSigned'] );
		$this->assertSame( [], self::lines_for( $lines, 'assertion_signing_disabled' ) );
		$this->assertSame( 'wpsimplesaml_config', signing_overridden_by() );
	}

	/**
	 * Expected Output 8 (accessor half): the setting is off and
	 * vip_simple_saml_settings turns it back on. The filter writes no line.
	 * harden()'s own line for the setting is unchanged from today: harden()
	 * runs before the filter, and the setting did turn signing off.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_a_settings_filter_that_turns_signing_on_over_the_covering_mode_logs_nothing(): void {
		putenv( 'VIP_SAML_WANT_ASSERTIONS_SIGNED=false' );
		$this->chain( null );
		$this->settings_filter( true );

		$config = null;
		$lines  = self::audit_lines( function () use ( &$config ) {
			$config = apply_filters( 'wpsimplesaml_config', [] );
		} );

		$this->assertTrue( $config['security']['wantAssertionsSigned'] );
		$this->assertSame( [], self::lines_for( $lines, 'assertion_signing_disabled' ), 'stricter than the setting: silent' );
		$this->assertSame( 'vip_simple_saml_settings', signing_overridden_by() );
	}

	/**
	 * Expected Output 5: the incoming config turns it off and the settings
	 * filter turns it back on. The downgrade happened and is recorded; the
	 * re-enable writes nothing, and with the final value back at the
	 * default no layer is named.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_a_downgrade_undone_later_is_still_logged_but_names_no_layer(): void {
		$this->chain( false );
		$this->settings_filter( true );

		$config = null;
		$lines  = self::audit_lines( function () use ( &$config ) {
			$config = apply_filters( 'wpsimplesaml_config', [] );
		} );

		$this->assertTrue( $config['security']['wantAssertionsSigned'] );
		$this->assertSame( [ 'vip-sso audit {"event":"assertion_signing_disabled","name":"wpsimplesaml_config"}' ], array_map( [ self::class, 'payload' ], $lines ) );
		$this->assertNull( signing_overridden_by() );
	}

	/**
	 * No code touching the key: no line, no layer.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_no_code_override_names_no_layer_and_logs_nothing(): void {
		$this->chain( true );

		$lines = self::audit_lines( fn() => apply_filters( 'wpsimplesaml_config', [] ) );

		$this->assertSame( [], $lines, 'an incoming true that agrees with the default is no override' );
		$this->assertNull( signing_overridden_by() );
	}

	/**
	 * A settings filter that returns something other than an array is left
	 * to today's behavior: no comparison, no line, no new error.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_a_non_array_from_the_settings_filter_is_not_compared(): void {
		$this->chain( null );
		add_filter( 'vip_simple_saml_settings', fn() => 'not an array' );

		$config = null;
		$lines  = self::audit_lines( function () use ( &$config ) {
			$config = apply_filters( 'wpsimplesaml_config', [] );
		} );

		$this->assertSame( 'not an array', $config );
		$this->assertSame( [], $lines );
		$this->assertNull( signing_overridden_by() );
	}

	/**
	 * finalize() resets the accessor before any early return, so a stale
	 * value from an earlier build never survives a kill-switched or empty
	 * build.
	 *
	 * @dataProvider provide_early_returns
	 */
	public function test_finalize_resets_the_accessor_before_its_early_returns( string $case ): void {
		if ( 'kill switch' === $case ) {
			putenv( 'VIP_SAML_KILL_SWITCH=1' );
		}

		set_signing_override( 'wpsimplesaml_config' );
		finalize( 'kill switch' === $case ? $this->ui_config() : [] );

		$this->assertNull( signing_overridden_by() );
	}

	public static function provide_early_returns(): array {
		return [
			'kill switch'        => [ 'kill switch' ],
			'nothing configured' => [ 'nothing configured' ],
		];
	}

	public function test_the_accessor_round_trips(): void {
		set_signing_override( 'vip_simple_saml_settings' );
		$this->assertSame( 'vip_simple_saml_settings', signing_overridden_by() );

		set_signing_override( null );
		$this->assertNull( signing_overridden_by() );
	}

	// --- PHP_INT_MAX observer: filters after finalize() -------------------

	/** The production wiring around finalize(): open_build() first, observe_final() last. */
	private function observe(): void {
		add_filter( 'wpsimplesaml_config', 'WPVIP\\SSO\\Config\\open_build', PHP_INT_MIN );
		add_filter( 'wpsimplesaml_config', 'WPVIP\\SSO\\Config\\observe_final', PHP_INT_MAX );
	}

	private function late_filter( bool $value, int $priority = 30 ): void {
		add_filter( 'wpsimplesaml_config', function ( $config ) use ( $value ) {
			$config['security']['wantAssertionsSigned'] = $value;
			return $config;
		}, $priority );
	}

	/**
	 * SEC-2 (PoC B): a filter after finalize() turns signing off. The
	 * observer names it under its own name, once per request, and changes
	 * nothing.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_a_late_filter_that_turns_signing_off_is_logged_once_under_its_own_name(): void {
		$this->chain( null );
		$this->observe();
		$this->late_filter( false );

		$configs = [];
		$lines   = self::audit_lines( function () use ( &$configs ) {
			$configs[] = apply_filters( 'wpsimplesaml_config', [] );
			$configs[] = apply_filters( 'wpsimplesaml_config', [] );
		} );

		$this->assertFalse( $configs[0]['security']['wantAssertionsSigned'], 'the late filter still wins' );
		$this->assertTrue( $configs[0]['strict'] );
		$this->assertSame( [ 'vip-sso audit {"event":"assertion_signing_disabled","name":"wpsimplesaml_config_late"}' ], array_map( [ self::class, 'payload' ], $lines ), 'one line per request, layer name only' );
		$this->assertSame( 'wpsimplesaml_config_late', signing_overridden_by() );
	}

	/**
	 * The observer returns exactly what it is given.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_the_observer_never_changes_the_config(): void {
		$this->chain( false );
		$this->late_filter( true );
		$without = apply_filters( 'wpsimplesaml_config', [] );

		$this->observe();
		$with = apply_filters( 'wpsimplesaml_config', [] );

		$this->assertSame( $without, $with );
	}

	/**
	 * SEC-1 shape C, in the covering mode (PA-vip-sso-177): the setting is
	 * covering, an incoming key turns signing on, and a late filter turns it
	 * off again. The final value is what the setting decided, so nothing was
	 * downgraded: no line, and no layer is named.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_a_late_return_to_the_covering_mode_logs_nothing_and_names_no_layer(): void {
		putenv( 'VIP_SAML_WANT_ASSERTIONS_SIGNED=false' );
		$this->chain( true );
		$this->observe();
		$this->late_filter( false );

		$config = null;
		$lines  = self::audit_lines( function () use ( &$config ) {
			$config = apply_filters( 'wpsimplesaml_config', [] );
		} );

		$this->assertFalse( $config['security']['wantAssertionsSigned'] );
		$this->assertSame( [], self::lines_for( $lines, 'assertion_signing_disabled' ) );
		$this->assertNull( signing_overridden_by() );
	}

	/**
	 * SEC-1 shape C in the strict mode: the setting chose `assertion`, an
	 * incoming key keeps it, and a late filter turns it off. The downgrade is
	 * logged under the late name, and that layer is named.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_a_late_downgrade_of_the_assertion_mode_is_logged_under_the_late_name(): void {
		putenv( 'VIP_SAML_WANT_ASSERTIONS_SIGNED=true' );
		$this->chain( true );
		$this->observe();
		$this->late_filter( false );

		$config = null;
		$lines  = self::audit_lines( function () use ( &$config ) {
			$config = apply_filters( 'wpsimplesaml_config', [] );
		} );

		$this->assertFalse( $config['security']['wantAssertionsSigned'] );
		$this->assertSame( [ 'vip-sso audit {"event":"assertion_signing_disabled","name":"wpsimplesaml_config_late"}' ], array_map( [ self::class, 'payload' ], self::lines_for( $lines, 'assertion_signing_disabled' ) ) );
		$this->assertSame( 'wpsimplesaml_config_late', signing_overridden_by() );
	}

	/**
	 * SEC-1 shape D: an incoming false is turned back on late. The incoming
	 * downgrade stays logged, the re-enable writes nothing, and with the
	 * final value back at the default no layer is named.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_a_late_re_enable_writes_nothing_and_clears_the_layer(): void {
		$this->chain( false );
		$this->observe();
		$this->late_filter( true );

		$config = null;
		$lines  = self::audit_lines( function () use ( &$config ) {
			$config = apply_filters( 'wpsimplesaml_config', [] );
		} );

		$this->assertTrue( $config['security']['wantAssertionsSigned'] );
		$this->assertSame( [ 'vip-sso audit {"event":"assertion_signing_disabled","name":"wpsimplesaml_config"}' ], array_map( [ self::class, 'payload' ], $lines ) );
		$this->assertNull( signing_overridden_by() );
	}

	/**
	 * A late false over a value finalize() already returned false changes
	 * nothing, so it writes no line and leaves finalize()'s layer.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_a_late_false_over_an_existing_false_writes_no_new_line(): void {
		$this->chain( false );
		$this->observe();
		$this->late_filter( false );

		$lines = self::audit_lines( fn() => apply_filters( 'wpsimplesaml_config', [] ) );

		$this->assertSame( [ 'vip-sso audit {"event":"assertion_signing_disabled","name":"wpsimplesaml_config"}' ], array_map( [ self::class, 'payload' ], $lines ) );
		$this->assertSame( 'wpsimplesaml_config', signing_overridden_by() );
	}

	/**
	 * Strict mode turned off late (upstream's `wp saml` response command
	 * does this at priority 100) is logged under the late name, once.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_strict_mode_turned_off_late_is_logged_by_name_only(): void {
		$this->chain( null );
		$this->observe();
		add_filter( 'wpsimplesaml_config', fn( array $config ) => array_merge( $config, [ 'strict' => false ] ), 100 );

		$lines = self::audit_lines( function () {
			apply_filters( 'wpsimplesaml_config', [] );
			apply_filters( 'wpsimplesaml_config', [] );
		} );

		$this->assertSame( [ 'vip-sso audit {"event":"strict_mode_disabled","name":"wpsimplesaml_config_late"}' ], array_map( [ self::class, 'payload' ], $lines ) );
		$this->assertNull( signing_overridden_by(), 'signing was not touched' );
	}

	/**
	 * Strict mode already off when finalize() returned came from
	 * vip_simple_saml_settings, the only layer after harden().
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_strict_mode_turned_off_by_the_settings_filter_names_that_filter(): void {
		$this->chain( null );
		$this->observe();
		add_filter( 'vip_simple_saml_settings', function ( $config ) {
			$config['strict'] = false;
			return $config;
		} );

		$lines = self::audit_lines( fn() => apply_filters( 'wpsimplesaml_config', [] ) );

		$this->assertSame( [ 'vip-sso audit {"event":"strict_mode_disabled","name":"vip_simple_saml_settings"}' ], array_map( [ self::class, 'payload' ], $lines ) );
	}

	/**
	 * The kill switch returns early: the observer writes no signing or
	 * strict mode line, even when a late filter puts a config with signing
	 * and strict mode off back. It writes the one line that says a config
	 * arrived after finalize() declined (PA-vip-sso-018, 008-R2-3).
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_the_observer_writes_only_the_late_config_line_after_an_early_return(): void {
		putenv( 'VIP_SAML_KILL_SWITCH=1' );
		$this->chain( null );
		$this->observe();
		$ui = $this->ui_config();
		add_filter( 'wpsimplesaml_config', function () use ( $ui ) {
			$ui['strict']                           = false;
			$ui['security']['wantAssertionsSigned'] = false;
			return $ui;
		}, 30 );

		$lines = self::audit_lines( fn() => apply_filters( 'wpsimplesaml_config', [] ) );

		$this->assertSame( [ self::LATE_CONFIG_LINE ], array_map( [ self::class, 'payload' ], $lines ) );
		$this->assertNull( signing_overridden_by() );
	}

	// --- PA-vip-sso-018: a config supplied after finalize() declined ------

	private const LATE_CONFIG_LINE = 'vip-sso audit {"event":"config_supplied_after_finalize","name":"wpsimplesaml_config_late"}';

	/** A filter at PHP_INT_MAX - 1 that supplies a full config of its own. */
	private function late_config_filter(): array {
		$ui = $this->ui_config();
		add_filter( 'wpsimplesaml_config', fn() => $ui, PHP_INT_MAX - 1 );

		return $ui;
	}

	/**
	 * Expected Output 1: nothing configured, a late filter supplies a full
	 * config. One line per request, the hook name only, never a value; the
	 * config is used as the filter wrote it, and the accessor says so.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_a_config_supplied_after_finalize_declined_is_logged_once_by_hook_name(): void {
		add_filter( 'wpsimplesaml_config', 'WPVIP\\SSO\\Config\\finalize', 20 );
		$this->observe();
		$late = $this->late_config_filter();

		$configs = [];
		$lines   = self::audit_lines( function () use ( &$configs ) {
			$configs[] = apply_filters( 'wpsimplesaml_config', [] );
			$configs[] = apply_filters( 'wpsimplesaml_config', [] );
		} );

		$this->assertSame( $late, $configs[0], 'the observer changes nothing' );
		$this->assertSame( $late, $configs[1] );
		$this->assertSame( [ self::LATE_CONFIG_LINE ], array_map( [ self::class, 'payload' ], $lines ), 'one line per request' );
		$this->assertStringNotContainsString( 'ui-idp.example.org', implode( "\n", $lines ), 'no config value in the line' );
		$this->assertTrue( \WPVIP\SSO\Config\late_config_supplied() );
		$this->assertNull( signing_overridden_by() );
	}

	/**
	 * Expected Output 3: a normal config writes no such line, even with the
	 * same late filter returning the config it was given.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_a_normal_config_writes_no_late_config_line(): void {
		$this->chain( null );
		$this->observe();
		add_filter( 'wpsimplesaml_config', fn( $config ) => $config, PHP_INT_MAX - 1 );

		$lines = self::audit_lines( fn() => apply_filters( 'wpsimplesaml_config', [] ) );

		$this->assertSame( [], self::lines_for( $lines, 'config_supplied_after_finalize' ) );
		$this->assertFalse( \WPVIP\SSO\Config\late_config_supplied() );
	}

	/**
	 * Nothing configured and nothing supplied late: no line, and the
	 * accessor is false. A late filter that returns an empty array or a
	 * WP_Error supplies no working config either.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_nothing_supplied_late_writes_no_line(): void {
		add_filter( 'wpsimplesaml_config', 'WPVIP\\SSO\\Config\\finalize', 20 );
		$this->observe();

		$lines = self::audit_lines( function () {
			apply_filters( 'wpsimplesaml_config', [] );
			add_filter( 'wpsimplesaml_config', fn() => new \WP_Error( 'x', 'y' ), 30 );
			apply_filters( 'wpsimplesaml_config', [] );
		} );

		$this->assertSame( [], $lines );
		$this->assertFalse( \WPVIP\SSO\Config\late_config_supplied() );
	}

	/**
	 * The accessor describes the latest build only: a normal build after a
	 * late-supplied one reads false again.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_the_late_config_accessor_follows_the_latest_build(): void {
		add_filter( 'wpsimplesaml_config', 'WPVIP\\SSO\\Config\\finalize', 20 );
		$this->observe();
		$this->late_config_filter();

		self::audit_lines( fn() => apply_filters( 'wpsimplesaml_config', [] ) );
		$this->assertTrue( \WPVIP\SSO\Config\late_config_supplied() );

		$GLOBALS['__wp_filters'] = [];
		$this->chain( null );
		$this->observe();
		self::audit_lines( fn() => apply_filters( 'wpsimplesaml_config', [] ) );
		$this->assertFalse( \WPVIP\SSO\Config\late_config_supplied() );
	}

	/**
	 * Re-entrancy: a late filter that builds the config again runs a nested
	 * finalize(), which resets the accessor mid-build. The outer observer
	 * still reads the outer build.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_a_nested_build_inside_a_late_filter_does_not_reset_the_outer_record(): void {
		$outer = $this->ui_config();
		$outer['security']['wantAssertionsSigned'] = false;
		$inner = $this->ui_config();
		$depth = 0;

		add_filter( 'wpsimplesaml_config', function () use ( &$depth, $outer, $inner ) {
			return 1 === $depth ? $outer : $inner;
		}, 10 );
		add_filter( 'wpsimplesaml_config', 'WPVIP\\SSO\\Config\\finalize', 20 );
		$this->observe();
		add_filter( 'wpsimplesaml_config', function ( $config ) use ( &$depth ) {
			if ( 1 === $depth ) {
				++$depth;
				apply_filters( 'wpsimplesaml_config', [] );
				--$depth;
				$this->assertNull( signing_overridden_by(), 'the nested build named no layer and reset the accessor' );
			}
			return $config;
		}, 30 );

		$depth = 1;
		$lines = self::audit_lines( fn() => apply_filters( 'wpsimplesaml_config', [] ) );
		$depth = 0;

		$this->assertSame( 'wpsimplesaml_config', signing_overridden_by(), 'the outer observer restored the outer build\'s layer' );
		$this->assertSame( [ 'vip-sso audit {"event":"assertion_signing_disabled","name":"wpsimplesaml_config"}' ], array_map( [ self::class, 'payload' ], $lines ) );
	}

	/**
	 * REV-008-6: a wpsimplesaml_config filter that throws, before finalize()
	 * (15) or after it (25). On the sign-in path the throw leaves
	 * apply_filters() (upstream's instance() does not catch it), so no
	 * config is returned and no SAML instance is built: fail closed. The
	 * frame open_build() pushed is never closed; the next, clean build in
	 * the same request still reads its own frame, so the accessor and the
	 * audit are correct, and the exception's message reaches neither.
	 *
	 * @dataProvider provide_throwing_filter_priorities
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_a_throwing_filter_fails_closed_and_the_next_build_reads_its_own_frame( int $priority ): void {
		$this->chain( false );
		$this->observe();

		$throw = true;
		add_filter( 'wpsimplesaml_config', function ( $config ) use ( &$throw ) {
			if ( $throw ) {
				throw new \LogicException( 's3cret-sentinel' );
			}
			return $config;
		}, $priority );

		$thrown = null;
		$config = null;
		$lines  = self::audit_lines( function () use ( &$thrown, &$config, &$throw ) {
			try {
				apply_filters( 'wpsimplesaml_config', [] );
			} catch ( \LogicException $e ) {
				$thrown = $e;
			}

			$throw  = false;
			$config = apply_filters( 'wpsimplesaml_config', [] );
		} );

		$this->assertInstanceOf( \LogicException::class, $thrown, 'the throw is not swallowed into a config' );
		$this->assertSame( 'https://ui-idp.example.org/metadata', $config['idp']['entityId'], 'the clean build returns the full config' );
		$this->assertFalse( $config['security']['wantAssertionsSigned'] );
		$this->assertTrue( $config['strict'] );
		$this->assertSame( 'wpsimplesaml_config', signing_overridden_by(), 'the clean build named its own layer, not a stale frame' );
		$this->assertSame( [ 'vip-sso audit {"event":"assertion_signing_disabled","name":"wpsimplesaml_config"}' ], array_map( [ self::class, 'payload' ], $lines ), 'one line per request, layer name only' );
		$this->assertStringNotContainsString( 's3cret-sentinel', implode( "\n", $lines ) );
	}

	public static function provide_throwing_filter_priorities(): array {
		return [
			'before finalize()' => [ 15 ],
			'after finalize()'  => [ 25 ],
		];
	}

	/**
	 * A throwing build followed by a clean one with signing left on: the
	 * stale frame from the throw (which recorded signing off) is never read.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_a_stale_frame_from_a_throwing_build_never_names_a_layer_later(): void {
		$incoming = false;
		add_filter( 'wpsimplesaml_config', function () use ( &$incoming ) {
			$ui = $this->ui_config();
			if ( null !== $incoming ) {
				$ui['security']['wantAssertionsSigned'] = $incoming;
			}
			return $ui;
		}, 10 );
		add_filter( 'wpsimplesaml_config', 'WPVIP\\SSO\\Config\\finalize', 20 );
		$this->observe();

		$throw = true;
		add_filter( 'wpsimplesaml_config', function ( $config ) use ( &$throw ) {
			if ( $throw ) {
				throw new \LogicException( 's3cret-sentinel' );
			}
			return $config;
		}, 25 );

		$config = null;
		$lines  = self::audit_lines( function () use ( &$config, &$throw, &$incoming ) {
			try {
				apply_filters( 'wpsimplesaml_config', [] );
			} catch ( \LogicException $e ) {
				unset( $e );
			}

			$throw    = false;
			$incoming = null;
			$config   = apply_filters( 'wpsimplesaml_config', [] );
		} );

		$this->assertTrue( $config['security']['wantAssertionsSigned'] );
		$this->assertNull( signing_overridden_by(), 'the frame the throw left behind is not read' );
		$this->assertStringNotContainsString( 's3cret-sentinel', implode( "\n", $lines ) );
	}

	/**
	 * PoC J: finalize() removed after an earlier build. The observer finds
	 * nothing recorded for this build and clears the stale layer.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_a_removed_finalize_leaves_no_stale_layer(): void {
		$this->chain( false );
		$this->observe();
		self::audit_lines( fn() => apply_filters( 'wpsimplesaml_config', [] ) );
		$this->assertSame( 'wpsimplesaml_config', signing_overridden_by() );

		unset( $GLOBALS['__wp_filters']['wpsimplesaml_config'][20] );
		self::audit_lines( fn() => apply_filters( 'wpsimplesaml_config', [] ) );

		$this->assertNull( signing_overridden_by() );
	}

	/**
	 * A direct finalize() call outside a filter run opens no build, so it
	 * cannot leave a frame an unrelated later build would read.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_a_direct_finalize_call_leaves_nothing_for_the_observer(): void {
		$ui = $this->ui_config();
		$ui['security']['wantAssertionsSigned'] = false;

		self::audit_lines( fn() => finalize( $ui ) );
		$this->assertSame( 'wpsimplesaml_config', signing_overridden_by() );

		$this->assertSame( [ 'a' => 1 ], \WPVIP\SSO\Config\observe_final( [ 'a' => 1 ] ) );
		$this->assertNull( signing_overridden_by(), 'no open build: nothing recorded, the layer is cleared' );
	}

	// --- SEC-5: a value from vip_simple_saml_config_source ------------------

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_a_false_from_the_config_source_filter_is_the_default_mode_and_logs_nothing(): void {
		putenv( 'VIP_SAML_WANT_ASSERTIONS_SIGNED' );
		$this->chain( null );
		add_filter( 'vip_simple_saml_config_source', fn( $value, $name ) => 'VIP_SAML_WANT_ASSERTIONS_SIGNED' === $name ? 'false' : $value, 10 );

		$config = null;
		$lines  = self::audit_lines( function () use ( &$config ) {
			$config = apply_filters( 'wpsimplesaml_config', [] );
		} );

		// PA-vip-sso-177 (changes PA-vip-sso-030 for this one case): the
		// covering mode is the default, so a sourced false equals it.
		$this->assertFalse( $config['security']['wantAssertionsSigned'] );
		$this->assertSame( [], $lines, 'accepted, no config_value_refused, no assertion_signing_disabled' );
	}

	/**
	 * A source can move the setting to the strict mode, and cannot move a
	 * mode a constant or environment variable chose: env() never asks it.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_a_source_can_tighten_but_never_lowers_a_pinned_mode(): void {
		add_filter( 'vip_simple_saml_config_source', fn( $value, $name ) => 'VIP_SAML_WANT_ASSERTIONS_SIGNED' === $name ? 'false' : $value, 10 );

		$this->configure_idp_env();
		$lines = self::audit_lines( fn() => finalize( [] ) );
		$this->assertTrue( finalize( [] )['security']['wantAssertionsSigned'], 'the environment chose assertion in setUp; the source is not asked' );
		$this->assertSame( [], $lines );

		putenv( 'VIP_SAML_WANT_ASSERTIONS_SIGNED' );
		unset( $GLOBALS['__wp_filters']['vip_simple_saml_config_source'] );
		add_filter( 'vip_simple_saml_config_source', fn( $value, $name ) => 'VIP_SAML_WANT_ASSERTIONS_SIGNED' === $name ? 'assertion' : $value, 10 );
		$this->assertTrue( finalize( [] )['security']['wantAssertionsSigned'], 'a source can choose the strict mode' );
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_an_ignored_value_from_the_config_source_filter_is_logged_as_that_filter(): void {
		// A source is asked only when no environment variable pinned the mode (setUp sets one).
		putenv( 'VIP_SAML_WANT_ASSERTIONS_SIGNED' );
		$this->chain( null );
		add_filter( 'vip_simple_saml_config_source', fn( $value, $name ) => 'VIP_SAML_WANT_ASSERTIONS_SIGNED' === $name ? 'flase' : $value, 10 );

		$lines = self::audit_lines( fn() => apply_filters( 'wpsimplesaml_config', [] ) );

		$this->assertSame( [ 'vip-sso audit {"event":"config_value_ignored","name":"vip_simple_saml_config_source"}' ], array_map( [ self::class, 'payload' ], $lines ) );
		$this->assertStringNotContainsString( 'flase', implode( "\n", $lines ) );
	}

	/**
	 * The environment variable still wins over a source and is named as the
	 * setting.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_a_setting_that_wins_over_the_config_source_is_the_mode_used(): void {
		putenv( 'VIP_SAML_WANT_ASSERTIONS_SIGNED=false' );
		$this->chain( null );
		add_filter( 'vip_simple_saml_config_source', fn( $value, $name ) => 'VIP_SAML_WANT_ASSERTIONS_SIGNED' === $name ? 'true' : $value, 10 );

		$config = null;
		$lines  = self::audit_lines( function () use ( &$config ) {
			$config = apply_filters( 'wpsimplesaml_config', [] );
		} );

		$this->assertFalse( $config['security']['wantAssertionsSigned'], 'the environment says covering; the source is not asked' );
		$this->assertSame( [], $lines );
	}

	// --- SEC-6: per-site dedupe ------------------------------------------

	/**
	 * One process building for several sites writes one line per site, and
	 * each multisite line names its site.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_multisite_lines_are_deduped_per_site_and_carry_the_site_id(): void {
		$GLOBALS['__wp_is_multisite'] = true;
		$this->chain( null );
		$this->settings_filter( false );

		$lines = self::audit_lines( function () {
			foreach ( [ 1, 2, 2, 1, 3 ] as $site ) {
				$GLOBALS['__wp_current_blog'] = $site;
				apply_filters( 'wpsimplesaml_config', [] );
			}
		} );
		$GLOBALS['__wp_current_blog'] = 1;

		$this->assertSame(
			[
				'vip-sso audit {"event":"assertion_signing_disabled","name":"vip_simple_saml_settings","site_id":1}',
				'vip-sso audit {"event":"assertion_signing_disabled","name":"vip_simple_saml_settings","site_id":2}',
				'vip-sso audit {"event":"assertion_signing_disabled","name":"vip_simple_saml_settings","site_id":3}',
			],
			array_map( [ self::class, 'payload' ], $lines )
		);
	}

	/**
	 * Single site keeps the existing line shape.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_single_site_lines_carry_no_site_id(): void {
		$this->chain( null );
		$this->settings_filter( false );

		$lines = self::audit_lines( fn() => apply_filters( 'wpsimplesaml_config', [] ) );

		$this->assertSame( [ 'vip-sso audit {"event":"assertion_signing_disabled","name":"vip_simple_saml_settings"}' ], array_map( [ self::class, 'payload' ], $lines ) );
	}

	/** An audit line from the error log, with the log's timestamp prefix removed. */
	private static function payload( string $line ): string {
		$at = strpos( $line, 'vip-sso audit ' );

		return false === $at ? $line : substr( $line, $at );
	}

	// --- VIP_SAML_IDP_METADATA_XML_PATH is a local file path (PA-vip-sso-010, SEC-15)

	/**
	 * Expected Output 16: every URL scheme or stream wrapper, in any case,
	 * is not a local path; plain absolute and relative paths are.
	 */
	public static function metadata_path_forms(): array {
		return [
			'ftp'                 => [ 'ftp://h/x', false ],
			'FTP upper case'      => [ 'FTP://h/x', false ],
			'Ftp mixed case'      => [ 'Ftp://h/x', false ],
			'https'               => [ 'https://h/x', false ],
			'http'                => [ 'http://h/x', false ],
			'phar'                => [ 'phar:///srv/x.phar/idp.xml', false ],
			'file'                => [ 'file:///srv/idp.xml', false ],
			'compress.zlib'       => [ 'compress.zlib:///srv/idp.xml', false ],
			'data, no slashes'    => [ 'data:,x', false ],
			'DATA upper case'     => [ 'DATA://text/plain,x', false ],
			'leading space ftp'   => [ ' ftp://h/x', false ],
			'absolute path'       => [ '/srv/idp.xml', true ],
			'relative path'       => [ 'relative/idp.xml', true ],
			'colon inside a path' => [ '/srv/a:b/idp.xml', true ],
			'empty'               => [ '', false ],
			// SEC-010-2: PHP's wrapper locator takes any run of [A-Za-z0-9+.-].
			'digit-led scheme'    => [ '9ftp://h/x', false ],
			'dot-led scheme'      => [ '.ftp://h/x', false ],
			'plus-led scheme'     => [ '+ftp://h/x', false ],
			'dash-led scheme'     => [ '-ftp://h/x', false ],
			// SEC-010-3: refused, not looked up as a missing file.
			'leading NUL'         => [ "\0ftp://h/x", false ],
			'NUL inside a path'   => [ "/srv/idp.xml\0.png", false ],
			'leading NBSP'        => [ "\u{00A0}ftp://h/x", false ],
			'leading BOM'         => [ "\u{FEFF}ftp://h/x", false ],
			'leading zero-width'  => [ "\u{200B}/srv/idp.xml", false ],
			'leading bidi'        => [ "\u{202E}/srv/idp.xml", false ],
			'leading ideographic space' => [ "\u{3000}/srv/idp.xml", false ],
			'leading tab'         => [ "\t/srv/idp.xml", false ],
			'leading space path'  => [ ' /srv/idp.xml', false ],
			'newline in a path'   => [ "/srv/idp.xml\nftp://h/x", false ],
			'invalid UTF-8'       => [ "\xC3(/srv/idp.xml", false ],
			// Still local.
			'dot relative path'   => [ './idp.xml', true ],
			'parent relative path' => [ '../config/idp.xml', true ],
			'dotfile'             => [ '.idp.xml', true ],
			// F-2: double quotes, so \u{} is real UTF-8 (2 bytes per é).
			'UTF-8 in a path'     => [ "/srv/m\u{00E9}tadonn\u{00E9}es/idp.xml", true ],
			'CJK and emoji in a path' => [ "/srv/\u{30E1}\u{30BF}\u{30C7}\u{30FC}\u{30BF}/\u{1F511}idp.xml", true ],
			'space inside a path' => [ '/srv/idp metadata.xml', true ],
		];
	}

	/**
	 * @dataProvider metadata_path_forms
	 */
	public function test_is_local_path_refuses_every_scheme_in_any_case( string $path, bool $local ): void {
		$this->assertSame( $local, \WPVIP\SSO\Config\is_local_path( $path ) );
	}

	/** F-2: the multibyte cases above really are multibyte. */
	public function test_the_utf8_path_cases_carry_real_multibyte_text(): void {
		$forms = $this->metadata_path_forms();

		$this->assertSame( "/srv/m\xC3\xA9tadonn\xC3\xA9es/idp.xml", $forms['UTF-8 in a path'][0] );
		$this->assertStringNotContainsString( '\\u{', $forms['UTF-8 in a path'][0] );
		$this->assertSame( 1, preg_match( '/[\x{30E1}].*[\x{1F511}]/u', $forms['CJK and emoji in a path'][0] ) );
	}

	public function test_is_local_path_refuses_a_value_that_is_not_a_string(): void {
		$this->assertFalse( \WPVIP\SSO\Config\is_local_path( null ) );
		$this->assertFalse( \WPVIP\SSO\Config\is_local_path( [ '/srv/idp.xml' ] ) );
	}

	/**
	 * A TCP listener on a free local port. The kernel completes a client's
	 * handshake into the listen backlog, so a later non-blocking accept
	 * shows whether anything connected, in this one process.
	 *
	 * @return array{0: resource, 1: int}
	 */
	private static function listener(): array {
		ini_set( 'default_socket_timeout', '2' );
		$srv = stream_socket_server( 'tcp://127.0.0.1:0' );
		$port = (int) substr( (string) strrchr( (string) stream_socket_get_name( $srv, false ), ':' ), 1 );

		return [ $srv, $port ];
	}

	private static function connected( $srv ): bool {
		return false !== @stream_socket_accept( $srv, 0 ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
	}

	/**
	 * Expected Output 14: a non-local value is treated exactly like a
	 * missing file, opens no connection, and is audited once per request by
	 * name only, however many times either filter runs.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_a_url_metadata_path_opens_no_connection_and_is_logged_once_by_name(): void {
		[ $srv, $port ] = self::listener();
		$this->configure_idp_env();

		$forms  = [ "ftp://u:secret@127.0.0.1:$port/idp.xml", "FTP://127.0.0.1:$port/idp.xml", "Ftp://127.0.0.1:$port/idp.xml", " ftp://127.0.0.1:$port/idp.xml" ];
		$path   = [];
		$xml    = [];
		$lines  = self::audit_lines( function () use ( $forms, &$path, &$xml ) {
			foreach ( $forms as $form ) {
				putenv( 'VIP_SAML_IDP_METADATA_XML_PATH=' . $form );
				$path[] = \WPVIP\SSO\Config\idp_metadata_xml_path( 'from-earlier-filter' );
				$xml[]  = idp_metadata_xml( '' );
				\WPVIP\SSO\Config\idp_metadata_xml_path( '' );
			}
		} );

		$this->assertFalse( self::connected( $srv ), 'no connection reached the listener' );
		$this->assertSame( array_fill( 0, 4, 'from-earlier-filter' ), $path, 'the $path argument comes back unchanged' );
		foreach ( $xml as $one ) {
			$this->assertStringContainsString( 'EntityDescriptor', $one, 'XML is built from the VIP_SAML_IDP_* settings' );
		}

		$ignored = self::lines_for( $lines, 'config_value_ignored' );
		$this->assertCount( 1, $ignored, 'one line per request' );
		$this->assertStringContainsString( 'vip-sso audit {"event":"config_value_ignored","name":"VIP_SAML_IDP_METADATA_XML_PATH"}', $ignored[0] );
		$this->assertStringNotContainsString( '127.0.0.1', implode( "\n", $lines ), 'the path is never logged' );
		$this->assertStringNotContainsString( 'secret', implode( "\n", $lines ) );
	}

	/**
	 * Expected Output 14, every other non-local form: no file function is
	 * reached (a phar:// or compress.zlib:// stat would open the file).
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_every_non_local_form_is_ignored_like_a_missing_file(): void {
		$this->configure_idp_env();

		$lines = self::audit_lines( function () {
			foreach ( self::metadata_path_forms() as list( $form, $local ) ) {
				if ( $local || '' === $form ) {
					continue;
				}

				putenv( 'VIP_SAML_IDP_METADATA_XML_PATH=' . $form );
				$this->assertSame( '', \WPVIP\SSO\Config\idp_metadata_xml_path( '' ), $form );
				$this->assertStringContainsString( 'EntityDescriptor', idp_metadata_xml( '' ), $form );
			}
		} );

		$this->assertCount( 1, self::lines_for( $lines, 'config_value_ignored' ) );
	}

	/**
	 * Expected Output 15: a readable local file behaves as before, with no
	 * audit line.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_a_local_metadata_file_is_used_as_before_and_logs_nothing(): void {
		// php-saml parses the file in this child process (V2-04); its PHP 8.4
		// nullable-parameter deprecations are vendor noise, as in PreflightTest.
		error_reporting( error_reporting() & ~E_DEPRECATED );
		$this->configure_idp_env();
		$file = (string) tempnam( sys_get_temp_dir(), 'idp' );
		file_put_contents( $file, build_idp_metadata_xml( idp_from_env() ) );
		putenv( 'VIP_SAML_IDP_METADATA_XML_PATH=' . $file );

		$path  = null;
		$xml   = null;
		$lines = self::audit_lines( function () use ( &$path, &$xml ) {
			$path = \WPVIP\SSO\Config\idp_metadata_xml_path( '' );
			$xml  = idp_metadata_xml( '' );
		} );
		unlink( $file );

		$this->assertSame( $file, $path );
		$this->assertSame( '', $xml, 'the path filter owns it' );
		$this->assertSame( [], $lines );
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_an_unset_or_missing_local_metadata_path_logs_nothing(): void {
		$this->configure_idp_env();

		$lines = self::audit_lines( function () {
			\WPVIP\SSO\Config\idp_metadata_xml_path( '' );
			idp_metadata_xml( '' );
			putenv( 'VIP_SAML_IDP_METADATA_XML_PATH=/definitely/not/here/idp.xml' );
			\WPVIP\SSO\Config\idp_metadata_xml_path( '' );
			idp_metadata_xml( '' );
		} );

		$this->assertSame( [], $lines, 'a missing local file is not an ignored value' );
	}

	// --- E3: encryption and message signing are one-way (PA-vip-sso-099) -----

	/** VIP's settings turn both requirements on: the SP keypair, and both flags. */
	private function require_encryption_and_message_signing(): void {
		$this->configure_idp_env();
		[ $cert, $key ] = self::keypair();
		putenv( 'VIP_SAML_SP_CERT=' . $cert );
		putenv( 'VIP_SAML_SP_KEY=' . $key );
		putenv( 'VIP_SAML_WANT_ASSERTIONS_ENCRYPTED=true' );
		putenv( 'VIP_SAML_WANT_MESSAGES_SIGNED=true' );
	}

	/** Filter at `$priority` that sets, or with null removes, one php-saml security key. */
	private function late_security( string $key, ?bool $value, int $priority = 30 ): void {
		add_filter( 'wpsimplesaml_config', function ( $config ) use ( $key, $value ) {
			if ( null === $value ) {
				unset( $config['security'][ $key ] );
			} else {
				$config['security'][ $key ] = $value;
			}

			return $config;
		}, $priority );
	}

	/** The `config_value_refused` payloads of a run, in order. */
	private static function refused_lines( array $lines ): array {
		return array_map( [ self::class, 'payload' ], self::lines_for( $lines, 'config_value_refused' ) );
	}

	/**
	 * E3, layer 1: a `security` key in the incoming config cannot turn off
	 * what the settings turned on. The audit line names the setting and the
	 * layer, never a value.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_an_incoming_security_key_cannot_turn_off_encryption_or_message_signing(): void {
		$this->require_encryption_and_message_signing();
		$ui                                         = $this->ui_config();
		$ui['security']['wantAssertionsEncrypted']  = false;
		$ui['security']['wantMessagesSigned']       = false;

		$config = null;
		$lines  = self::audit_lines( function () use ( $ui, &$config ) {
			$config = finalize( $ui );
		} );

		$this->assertTrue( $config['security']['wantAssertionsEncrypted'] );
		$this->assertTrue( $config['security']['wantMessagesSigned'] );
		$this->assertSame(
			[
				'vip-sso audit {"event":"config_value_refused","name":"VIP_SAML_WANT_ASSERTIONS_ENCRYPTED","layer":"wpsimplesaml_config"}',
				'vip-sso audit {"event":"config_value_refused","name":"VIP_SAML_WANT_MESSAGES_SIGNED","layer":"wpsimplesaml_config"}',
			],
			self::refused_lines( $lines )
		);
		$this->assertSame(
			[
				'VIP_SAML_WANT_ASSERTIONS_ENCRYPTED' => 'wpsimplesaml_config',
				'VIP_SAML_WANT_MESSAGES_SIGNED'      => 'wpsimplesaml_config',
			],
			refused_security()
		);
	}

	/**
	 * E3, layer 2: vip_simple_saml_settings, which runs last in finalize(),
	 * sets either key false or removes it.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_vip_simple_saml_settings_cannot_turn_off_or_remove_either_requirement(): void {
		$this->require_encryption_and_message_signing();
		add_filter( 'vip_simple_saml_settings', function ( $config ) {
			$config['security']['wantAssertionsEncrypted'] = false;
			unset( $config['security']['wantMessagesSigned'] );
			return $config;
		} );

		$config = null;
		$lines  = self::audit_lines( function () use ( &$config ) {
			$config = finalize( $this->ui_config() );
		} );

		$this->assertTrue( $config['security']['wantAssertionsEncrypted'] );
		$this->assertTrue( $config['security']['wantMessagesSigned'] );
		$this->assertSame(
			[
				'vip-sso audit {"event":"config_value_refused","name":"VIP_SAML_WANT_ASSERTIONS_ENCRYPTED","layer":"vip_simple_saml_settings"}',
				'vip-sso audit {"event":"config_value_refused","name":"VIP_SAML_WANT_MESSAGES_SIGNED","layer":"vip_simple_saml_settings"}',
			],
			self::refused_lines( $lines )
		);
	}

	/**
	 * E3, layer 3: any filter after finalize() (here priority 30), seen by
	 * the closing observer. The key is put back in the config php-saml gets.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_a_late_wpsimplesaml_config_filter_cannot_turn_off_either_requirement(): void {
		$this->require_encryption_and_message_signing();
		$this->chain( null );
		$this->observe();
		$this->late_security( 'wantAssertionsEncrypted', false );
		$this->late_security( 'wantMessagesSigned', null, 31 );

		$config = null;
		$lines  = self::audit_lines( function () use ( &$config ) {
			$config = apply_filters( 'wpsimplesaml_config', [] );
		} );

		$this->assertTrue( $config['security']['wantAssertionsEncrypted'] );
		$this->assertTrue( $config['security']['wantMessagesSigned'] );
		$this->assertSame(
			[
				'vip-sso audit {"event":"config_value_refused","name":"VIP_SAML_WANT_ASSERTIONS_ENCRYPTED","layer":"wpsimplesaml_config_late"}',
				'vip-sso audit {"event":"config_value_refused","name":"VIP_SAML_WANT_MESSAGES_SIGNED","layer":"wpsimplesaml_config_late"}',
			],
			self::refused_lines( $lines )
		);
	}

	/**
	 * One line per setting per request, however many layers try and however
	 * many times the config is built; the first layer is the one named.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_the_refusal_is_audited_once_per_request(): void {
		$this->require_encryption_and_message_signing();
		$this->chain( null );
		$this->observe();
		add_filter( 'vip_simple_saml_settings', function ( $config ) {
			$config['security']['wantMessagesSigned'] = false;
			return $config;
		} );
		$this->late_security( 'wantMessagesSigned', false );

		$lines = self::audit_lines( function () {
			apply_filters( 'wpsimplesaml_config', [] );
			apply_filters( 'wpsimplesaml_config', [] );
		} );

		$this->assertSame(
			[ 'vip-sso audit {"event":"config_value_refused","name":"VIP_SAML_WANT_MESSAGES_SIGNED","layer":"vip_simple_saml_settings"}' ],
			self::refused_lines( $lines )
		);
		$this->assertSame( [ 'VIP_SAML_WANT_MESSAGES_SIGNED' => 'vip_simple_saml_settings' ], refused_security() );
	}

	/**
	 * A layer may still turn either requirement ON, and when no setting
	 * turned it on, a layer may leave it off: nothing is refused.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_a_layer_may_turn_either_requirement_on_and_nothing_is_refused(): void {
		$this->configure_idp_env();
		[ $cert, $key ] = self::keypair();
		putenv( 'VIP_SAML_SP_CERT=' . $cert );
		putenv( 'VIP_SAML_SP_KEY=' . $key );
		$ui                                        = $this->ui_config();
		$ui['security']['wantMessagesSigned']      = true;
		add_filter( 'vip_simple_saml_settings', function ( $config ) {
			$config['security']['wantAssertionsEncrypted'] = true;
			return $config;
		} );

		$config = null;
		$lines  = self::audit_lines( function () use ( $ui, &$config ) {
			$config = finalize( $ui );
		} );

		$this->assertTrue( $config['security']['wantMessagesSigned'] );
		$this->assertTrue( $config['security']['wantAssertionsEncrypted'] );
		$this->assertSame( [], self::refused_lines( $lines ) );
		$this->assertSame( [], refused_security() );
	}

	/**
	 * Only what VIP's settings turned on is held. A turned-on layer is that
	 * layer's own choice, and encryption needs the SP keypair, so without it
	 * the setting is not applied and a layer sets what it likes.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_only_what_the_settings_turned_on_is_held(): void {
		$this->configure_idp_env();
		putenv( 'VIP_SAML_WANT_ASSERTIONS_ENCRYPTED=true' );
		$ui                                        = $this->ui_config();
		$ui['security']['wantMessagesSigned']      = true;
		add_filter( 'vip_simple_saml_settings', function ( $config ) {
			$config['security']['wantMessagesSigned'] = false;
			return $config;
		} );

		$config = null;
		$lines  = self::audit_lines( function () use ( $ui, &$config ) {
			$config = finalize( $ui );
		} );

		$this->assertFalse( $config['security']['wantMessagesSigned'], 'a layer turned it on, so a later layer may turn it off' );
		$this->assertArrayNotHasKey( 'wantAssertionsEncrypted', $config['security'], 'no keypair: the setting is not applied' );
		$this->assertSame( [], self::refused_lines( $lines ) );
	}

	/**
	 * wantAssertionsSigned is not part of this: a layer can still turn it
	 * off, audited as assertion_signing_disabled, with both requirements held.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_want_assertions_signed_stays_audit_only(): void {
		$this->require_encryption_and_message_signing();
		add_filter( 'vip_simple_saml_settings', function ( $config ) {
			$config['security']['wantAssertionsSigned']    = false;
			$config['security']['wantAssertionsEncrypted'] = false;
			return $config;
		} );

		$config = null;
		$lines  = self::audit_lines( function () use ( &$config ) {
			$config = finalize( $this->ui_config() );
		} );

		$this->assertFalse( $config['security']['wantAssertionsSigned'], 'still the filter\'s call' );
		$this->assertTrue( $config['security']['wantAssertionsEncrypted'] );
		$this->assertSame( [ 'vip-sso audit {"event":"assertion_signing_disabled","name":"vip_simple_saml_settings"}' ], array_map( [ self::class, 'payload' ], self::lines_for( $lines, 'assertion_signing_disabled' ) ) );
		$this->assertCount( 1, self::refused_lines( $lines ) );
	}

	/**
	 * Every build starts clean: refused_security() reads the latest build.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_the_refused_layer_is_request_scoped_to_the_latest_build(): void {
		$this->require_encryption_and_message_signing();
		$ui                                   = $this->ui_config();
		$ui['security']['wantMessagesSigned'] = false;

		self::audit_lines( function () use ( $ui ) {
			finalize( $ui );
		} );
		$this->assertSame( [ 'VIP_SAML_WANT_MESSAGES_SIGNED' => 'wpsimplesaml_config' ], refused_security() );

		self::audit_lines( function () {
			finalize( $this->ui_config() );
		} );
		$this->assertSame( [], refused_security() );
	}
}
