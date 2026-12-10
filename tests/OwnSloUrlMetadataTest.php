<?php
/**
 * PA-vip-sso-199: a SingleLogoutService Location in IdP metadata (pasted or
 * from VIP_SAML_IDP_METADATA_XML_PATH) that names this site is dropped from
 * the config, warned about in the settings status block and preflight, and
 * costs no extra main-site read.
 */

use OneLogin\Saml2\IdPMetadataParser;
use PHPUnit\Framework\TestCase;

use function WPVIP\SSO\Config\idp_metadata;
use function WPVIP\SSO\Config\metadata_slo_dropped;
use function WPVIP\SSO\Config\slo_own_keys;
use function WPVIP\SSO\Config\slo_url_is_own;
use function WPVIP\SSO\Preflight\check_idp_endpoints;
use function WPVIP\SSO\SettingsFields\config_validate_block;

require_once __DIR__ . '/AdminSanitizeTest.php';

class OwnSloUrlMetadataTest extends TestCase {

	private const GENUINE = 'https://idp.example.org/slo';

	/** @var string[] */
	private array $files = [];

	protected function setUp(): void {
		putenv( 'VIP_SAML_IDP_SLO_URL' );
		putenv( 'VIP_SAML_IDP_ENTITY_ID' );
		putenv( 'VIP_SAML_IDP_SSO_URL' );
		putenv( 'VIP_SAML_IDP_CERT' );
		$GLOBALS['__wp_options']      = [];
		$GLOBALS['__wp_site_options'] = [];
		$GLOBALS['__wp_filters']      = [];
		$GLOBALS['__wp_is_multisite'] = false;
		$GLOBALS['__vip_env']         = [];
		unset( $GLOBALS['wp_filter'], $GLOBALS['__wp_home_url'] );
		$GLOBALS['__wp_get_home_url_calls'] = [];
		slo_own_keys( true );
		metadata_slo_dropped( false );
	}

	protected function tearDown(): void {
		putenv( 'VIP_SAML_IDP_SLO_URL' );
		$GLOBALS['__wp_filters'] = [];
		$GLOBALS['__wp_is_multisite'] = false;
		unset( $GLOBALS['__wp_home_url'] );
		metadata_slo_dropped( false );

		foreach ( $this->files as $file ) {
			@unlink( $file ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.unlink_unlink -- test cleanup.
		}
	}

	private static function metadata( string $slo_location ): string {
		return '<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://idp.example.org/metadata">'
			. '<md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">'
			. '<md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.org/sso"/>'
			. '<md:SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="' . $slo_location . '"/>'
			. '</md:IDPSSODescriptor></md:EntityDescriptor>';
	}

	/** What upstream's Admin\get_config() hands the `wpsimplesaml_idp_metadata` filter for a paste. */
	private static function parsed_paste( string $xml ): array {
		return IdPMetadataParser::parseXML( $xml );
	}

	/** The same, for VIP_SAML_IDP_METADATA_XML_PATH (parseFileXML). */
	private function parsed_file( string $xml ): array {
		$path = (string) tempnam( sys_get_temp_dir(), 'vip-sso-199' );
		file_put_contents( $path, $xml ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- test fixture.
		$this->files[] = $path;

		return IdPMetadataParser::parseFileXML( $path );
	}

	public function source_provider(): array {
		return [
			'pasted metadata'   => [ 'parsed_paste' ],
			'metadata file path' => [ 'parsed_file' ],
		];
	}

	private function parse( string $how, string $xml ): array {
		return 'parsed_file' === $how ? $this->parsed_file( $xml ) : self::parsed_paste( $xml );
	}

	public function own_location_provider(): array {
		return [
			'plain'            => [ 'https://example.com/sso/sls' ],
			'extra path'       => [ 'https://example.com/sso/sls/extra' ],
			'index.php'        => [ 'https://example.com/index.php/sso/sls' ],
			'doubled slash'    => [ 'https://example.com//sso/sls' ],
			'encoded slash'    => [ 'https://example.com/sso%2Fsls' ],
			'query route'      => [ 'https://example.com/?a=1&amp;sso=sls' ],
		];
	}

	/**
	 * @dataProvider own_location_provider
	 */
	public function test_an_own_slo_location_is_dropped_from_single_site_config( string $location ): void {
		foreach ( [ 'parsed_paste', 'parsed_file' ] as $how ) {
			metadata_slo_dropped( false );
			$parsed = $this->parse( $how, self::metadata( $location ) );
			$this->assertArrayHasKey( 'singleLogoutService', $parsed['idp'], 'the fixture really carries the SLO' );

			$settings = idp_metadata( $parsed );

			$this->assertArrayNotHasKey( 'singleLogoutService', $settings['idp'], $how );
			$this->assertSame( 'https://idp.example.org/metadata', $settings['idp']['entityId'], 'the rest of the IdP is untouched' );
			$this->assertTrue( metadata_slo_dropped(), $how );
		}
	}

	/**
	 * @dataProvider source_provider
	 */
	public function test_a_genuine_slo_location_is_untouched( string $how ): void {
		$parsed   = $this->parse( $how, self::metadata( self::GENUINE ) );
		$settings = idp_metadata( $parsed );

		$this->assertSame( self::GENUINE, $settings['idp']['singleLogoutService']['url'] );
		$this->assertSame( $parsed, $settings );
		$this->assertFalse( metadata_slo_dropped() );
	}

	public function test_a_genuine_slo_from_the_settings_fills_the_gap_the_dropped_one_leaves(): void {
		putenv( 'VIP_SAML_IDP_SLO_URL=' . self::GENUINE );

		$settings = idp_metadata( self::parsed_paste( self::metadata( 'https://example.com/sso/sls/extra' ) ) );

		$this->assertSame( self::GENUINE, $settings['idp']['singleLogoutService']['url'] );
		$this->assertTrue( metadata_slo_dropped() );
	}

	public function test_a_later_clean_build_clears_the_dropped_flag(): void {
		idp_metadata( self::parsed_paste( self::metadata( 'https://example.com/sso/sls' ) ) );
		$this->assertTrue( metadata_slo_dropped() );

		idp_metadata( self::parsed_paste( self::metadata( self::GENUINE ) ) );
		$this->assertFalse( metadata_slo_dropped() );
	}

	public function test_network_mode_drops_the_main_sites_address_and_keeps_the_subsites(): void {
		$GLOBALS['__wp_is_multisite'] = true;
		$GLOBALS['__wp_home_url']     = 'https://sub.example.com';
		add_filter( 'wpsimplesaml_network_activated', '__return_true' );

		// The bootstrap stub puts the main site at https://main.example.com.
		$own = idp_metadata( self::parsed_paste( self::metadata( 'https://main.example.com/index.php/sso/sls/x' ) ) );
		$this->assertArrayNotHasKey( 'singleLogoutService', $own['idp'] );
		$this->assertTrue( metadata_slo_dropped() );

		// The subsite is not the SP in network mode: unchanged.
		$other = idp_metadata( self::parsed_paste( self::metadata( 'https://sub.example.com/sso/sls' ) ) );
		$this->assertSame( 'https://sub.example.com/sso/sls', $other['idp']['singleLogoutService']['url'] );
		$this->assertFalse( metadata_slo_dropped() );
	}

	public function test_per_site_mode_drops_the_subsites_own_address(): void {
		$GLOBALS['__wp_is_multisite'] = true;
		$GLOBALS['__wp_home_url']     = 'https://sub.example.com';

		$own = idp_metadata( self::parsed_paste( self::metadata( 'https://sub.example.com//sso/sls' ) ) );
		$this->assertArrayNotHasKey( 'singleLogoutService', $own['idp'] );

		$other = idp_metadata( self::parsed_paste( self::metadata( 'https://main.example.com/sso/sls' ) ) );
		$this->assertSame( 'https://main.example.com/sso/sls', $other['idp']['singleLogoutService']['url'] );
	}

	public function test_an_env_configured_idp_does_not_take_an_own_slo_from_metadata(): void {
		putenv( 'VIP_SAML_IDP_ENTITY_ID=https://env-idp.example.org/m' );
		putenv( 'VIP_SAML_IDP_SSO_URL=https://env-idp.example.org/sso' );
		putenv( 'VIP_SAML_IDP_CERT=MIIBenvcertbody0123456789' );

		$settings = idp_metadata( self::parsed_paste( self::metadata( 'https://example.com/sso/sls/extra' ) ) );

		$this->assertArrayNotHasKey( 'singleLogoutService', $settings['idp'] );
		$this->assertTrue( metadata_slo_dropped() );
	}

	public function test_dropping_adds_no_main_site_read_once_the_keys_are_known(): void {
		$GLOBALS['__wp_is_multisite'] = true;
		$GLOBALS['__wp_home_url']     = 'https://sub.example.com';
		add_filter( 'wpsimplesaml_network_activated', '__return_true' );

		slo_url_is_own( self::GENUINE ); // the first check computes the keys: the one main-site read.
		$GLOBALS['__wp_get_home_url_calls'] = [];
		$GLOBALS['__wp_switch_count']       = 0;

		for ( $i = 0; $i < 10; $i++ ) {
			idp_metadata( self::parsed_paste( self::metadata( 'https://main.example.com/sso/sls/extra' ) ) );
			idp_metadata( self::parsed_paste( self::metadata( self::GENUINE ) ) );
			slo_url_is_own( 'https://main.example.com/?sso=sls&x=1' );
		}

		$this->assertSame( [], $GLOBALS['__wp_get_home_url_calls'], 'no get_home_url() read' );
		$this->assertSame( 0, $GLOBALS['__wp_switch_count'], 'no switch_to_blog()' );
	}

	// --- status surfaces ---------------------------------------------------

	private static function config_with_slo( string $slo ): array {
		$idp = [
			'entityId'            => 'https://idp.example.org/metadata',
			'singleSignOnService' => [ 'url' => 'https://idp.example.org/sso' ],
		];

		if ( '' !== $slo ) {
			$idp['singleLogoutService'] = [ 'url' => $slo ];
		}

		return [ 'idp' => $idp ];
	}

	public function test_preflight_warns_when_the_metadata_slo_was_dropped(): void {
		idp_metadata( self::parsed_paste( self::metadata( 'https://example.com/index.php/sso/sls' ) ) );

		$check = check_idp_endpoints( self::config_with_slo( '' ) );

		$this->assertSame( 'warn', $check['status'] );
		$this->assertStringContainsString( 'metadata lists a single logout service at this site\'s own address', $check['message'] );
		$this->assertStringNotContainsString( 'idp.example.org', $check['message'] );
	}

	public function test_preflight_is_quiet_about_a_genuine_metadata_slo(): void {
		idp_metadata( self::parsed_paste( self::metadata( self::GENUINE ) ) );

		$check = check_idp_endpoints( self::config_with_slo( self::GENUINE ) );

		$this->assertSame( 'pass', $check['status'] );
		$this->assertStringNotContainsString( 'own address', $check['message'] );
	}

	public function test_the_settings_status_block_warns_only_when_one_was_dropped(): void {
		idp_metadata( self::parsed_paste( self::metadata( 'https://example.com/sso/sls/extra' ) ) );

		ob_start();
		config_validate_block( '', true, self::config_with_slo( '' ), true, null );
		$warned = (string) ob_get_clean();

		$this->assertStringContainsString( 'vip-sso-metadata-slo-own-warning', $warned );
		$this->assertStringContainsString( 'own address, so it is ignored', $warned );

		metadata_slo_dropped( false );

		ob_start();
		config_validate_block( '', true, self::config_with_slo( self::GENUINE ), true, null );
		$quiet = (string) ob_get_clean();

		$this->assertStringNotContainsString( 'vip-sso-metadata-slo-own-warning', $quiet );
	}
}
