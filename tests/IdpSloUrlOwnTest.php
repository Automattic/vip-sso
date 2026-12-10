<?php
/**
 * PA-vip-sso-195: the IdP single logout URL field refuses, and sign-out
 * ignores, this site's own /sso/sls.
 */

use PHPUnit\Framework\TestCase;

use function WPVIP\SSO\Admin\sanitize_settings;
use function WPVIP\SSO\Config\idp_metadata;
use function WPVIP\SSO\Config\idp_slo_url_setting;
use function WPVIP\SSO\Config\slo_own_keys;
use function WPVIP\SSO\Config\slo_url_is_own;

// Shares the function stubs AdminSanitizeTest declares; load order is free.
require_once __DIR__ . '/AdminSanitizeTest.php';

class IdpSloUrlOwnTest extends TestCase {

	protected function setUp(): void {
		putenv( 'VIP_SAML_IDP_SLO_URL' );
		$GLOBALS['__wp_options']         = [];
		$GLOBALS['__wp_site_options']    = [];
		$GLOBALS['__wp_filters']         = [];
		$GLOBALS['__wp_is_multisite']    = false;
		$GLOBALS['__settings_errors']    = [];
		$GLOBALS['__vip_env']            = [];
		unset( $GLOBALS['wp_filter'], $GLOBALS['__wp_home_url'] );
		$GLOBALS['__wp_get_home_url_calls'] = [];
		slo_own_keys( true );
	}

	protected function tearDown(): void {
		putenv( 'VIP_SAML_IDP_SLO_URL' );
		$GLOBALS['__wp_options']         = [];
		$GLOBALS['__wp_filters']         = [];
		$GLOBALS['__wp_is_multisite']    = false;
		$GLOBALS['__settings_errors']    = [];
		$GLOBALS['__wp_is_network_admin'] = false;
		unset( $GLOBALS['__wp_home_url'] );
	}

	public function own_provider(): array {
		return [
			'plain'               => [ 'https://example.com/sso/sls' ],
			'trailing slash'      => [ 'https://example.com/sso/sls/' ],
			'http scheme'         => [ 'http://example.com/sso/sls' ],
			'upper case'          => [ 'HTTPS://EXAMPLE.COM/SSO/SLS' ],
			'mixed case and slash' => [ 'https://Example.Com/Sso/Sls/' ],
			'query string'        => [ 'https://example.com/sso/sls?x=1' ],
			'fragment'            => [ 'https://example.com/sso/sls#frag' ],
			'surrounding space'   => [ '  https://example.com/sso/sls  ' ],
			'query route form'    => [ 'https://example.com/?sso=sls' ],
			// PA-vip-sso-199: every form WordPress routes to the sls action.
			'extra path after the action' => [ 'https://example.com/sso/sls/extra' ],
			'extra deep path'     => [ 'https://example.com/sso/sls/a/b.php' ],
			'index.php prefix'    => [ 'https://example.com/index.php/sso/sls' ],
			'index.php, any case' => [ 'https://example.com/INDEX.PHP/sso/sls/' ],
			'doubled leading slash' => [ 'https://example.com//sso/sls' ],
			'doubled inner slash' => [ 'https://example.com/sso//sls' ],
			'encoded slash'       => [ 'https://example.com/sso%2Fsls' ],
			'encoded everything'  => [ 'https://example.com/%2F%2Fsso%2fsls' ],
			'encoded letters'     => [ 'https://example.com/sso/%73ls' ],
			'query route with extra params' => [ 'https://example.com/?a=1&sso=sls&b=2' ],
			'query route with an action tail' => [ 'https://example.com/?sso=sls/extra' ],
			'query route on index.php' => [ 'https://example.com/index.php?sso=sls' ],
			'query route on another path' => [ 'https://example.com/anything/?sso=sls' ],
			'encoded query value' => [ 'https://example.com/?sso=%73ls' ],
		];
	}

	/** @dataProvider own_provider */
	public function test_the_sites_own_sls_is_recognized( string $url ): void {
		$this->assertTrue( slo_url_is_own( $url ) );
	}

	public function other_provider(): array {
		return [
			'idp'                 => [ 'https://idp.example.org/slo' ],
			'same path other host' => [ 'https://idp.example.org/sso/sls' ],
			'same host other path' => [ 'https://example.com/sso/verify' ],
			'sls is not the action' => [ 'https://example.com/sso/verify/sls' ],
			'sso is not the first segment' => [ 'https://example.com/foo/sso/sls' ],
			'sls without sso'     => [ 'https://example.com/sls' ],
			'similar segment'     => [ 'https://example.com/sso/slsx' ],
			'double-encoded slash' => [ 'https://example.com/sso%252Fsls' ],
			'query route, other action' => [ 'https://example.com/?sso=verify' ],
			'query route, other host' => [ 'https://idp.example.org/?sso=sls' ],
			'query route, array value' => [ 'https://example.com/?sso[]=sls' ],
			'idp path that ends in sls' => [ 'https://idp.example.org/saml/sso/sls' ],
			'subdomain'           => [ 'https://sub.example.com/sso/sls' ],
			'empty'               => [ '' ],
			'not a url'           => [ 'not a url' ],
			'no host'             => [ '/sso/sls' ],
		];
	}

	/** @dataProvider other_provider */
	public function test_any_other_url_is_unchanged( string $url ): void {
		$this->assertFalse( slo_url_is_own( $url ) );
	}

	public function test_non_strings_are_never_own(): void {
		$this->assertFalse( slo_url_is_own( null ) );
		$this->assertFalse( slo_url_is_own( [ 'https://example.com/sso/sls' ] ) );
	}

	public function test_in_network_mode_the_main_sites_sls_is_the_own_one(): void {
		$GLOBALS['__wp_is_multisite'] = true;
		$GLOBALS['__wp_home_url']     = 'https://sub.example.com'; // the subsite being administered
		add_filter( 'wpsimplesaml_network_activated', '__return_true' );

		// The bootstrap stub puts the main site at https://main.example.com.
		$this->assertTrue( slo_url_is_own( 'https://main.example.com/sso/sls' ) );
		$this->assertTrue( slo_url_is_own( 'https://MAIN.example.com/sso/sls/' ) );
		// The subsite is not the SP in network mode, so its address is not the own one.
		$this->assertFalse( slo_url_is_own( 'https://sub.example.com/sso/sls' ) );
	}

	public function test_on_a_subsite_outside_network_mode_the_subsites_own_sls_is_refused(): void {
		$GLOBALS['__wp_is_multisite'] = true;
		$GLOBALS['__wp_home_url']     = 'https://sub.example.com';

		$this->assertTrue( slo_url_is_own( 'https://sub.example.com/sso/sls' ) );
		$this->assertFalse( slo_url_is_own( 'https://main.example.com/sso/sls' ) );
	}

	public function test_repeated_checks_switch_to_the_main_site_once_not_per_call(): void {
		$GLOBALS['__wp_is_multisite'] = true;
		$GLOBALS['__wp_home_url']     = 'https://sub.example.com';
		add_filter( 'wpsimplesaml_network_activated', '__return_true' );

		$GLOBALS['__wp_get_home_url_calls'] = [];
		slo_url_is_own( 'https://idp.example.org/slo' );
		$first = count( $GLOBALS['__wp_get_home_url_calls'] );

		for ( $i = 0; $i < 25; $i++ ) {
			$this->assertFalse( slo_url_is_own( 'https://idp.example.org/slo' ) );
			$this->assertTrue( slo_url_is_own( 'https://main.example.com/sso/sls' ) );
		}

		$this->assertGreaterThan( 0, $first, 'the first check reads the main site' );
		$this->assertSame( $first, count( $GLOBALS['__wp_get_home_url_calls'] ), 'later checks add no switch_to_blog()' );
	}

	public function test_own_url_checks_add_no_blog_switch_to_a_full_config_build_in_network_mode(): void {
		$GLOBALS['__wp_is_multisite'] = true;
		$GLOBALS['__wp_home_url']     = 'https://sub.example.com';
		add_filter( 'wpsimplesaml_network_activated', '__return_true' );

		// A full config build: the env-built SP block reads the SP root several times.
		$GLOBALS['__wp_get_home_url_calls'] = [];
		\WPVIP\SSO\Config\sp_home_url( '/sso/sls' );
		\WPVIP\SSO\Config\sp_home_url( '/sso/verify' );
		\WPVIP\SSO\Config\sp_home_url( '/' );
		$build = count( $GLOBALS['__wp_get_home_url_calls'] );
		$this->assertSame( 1, $build, 'the config build reads the main site once per request' );

		// N own-URL checks on the subsite, memo cold: the first one computes the keys.
		$GLOBALS['__wp_switch_count'] = 0;
		for ( $i = 0; $i < 10; $i++ ) {
			slo_url_is_own( 'https://idp.example.org/slo' );
			slo_url_is_own( 'https://main.example.com/sso/sls' );
		}

		$this->assertSame( $build, count( $GLOBALS['__wp_get_home_url_calls'] ), 'own-URL checks add 0 main-site switches (delta 0)' );
		$this->assertSame( 0, $GLOBALS['__wp_switch_count'], 'no switch_to_blog() from the checks' );
		$this->assertTrue( slo_url_is_own( 'https://main.example.com/sso/sls' ) );
		$this->assertFalse( slo_url_is_own( 'https://sub.example.com/sso/sls' ) );
	}

	public function test_a_stored_sso_base_url_is_an_own_url_without_a_main_site_read(): void {
		$GLOBALS['__wp_is_multisite'] = true;
		add_filter( 'wpsimplesaml_network_activated', '__return_true' );
		$GLOBALS['__wp_site_options']['sso_sp_base'] = 'https://sso.customer.example/';

		$this->assertTrue( slo_url_is_own( 'https://sso.customer.example/sso/sls' ) );
	}

	public function test_the_memo_follows_the_current_site(): void {
		$GLOBALS['__wp_is_multisite'] = true;
		$GLOBALS['__wp_home_url']     = 'https://one.example.com';
		$this->assertTrue( slo_url_is_own( 'https://one.example.com/sso/sls' ) );

		$GLOBALS['__wp_home_url'] = 'https://two.example.com';
		$this->assertFalse( slo_url_is_own( 'https://one.example.com/sso/sls' ) );
		$this->assertTrue( slo_url_is_own( 'https://two.example.com/sso/sls' ) );
	}

	// --- save path ---------------------------------------------------------

	public function test_saving_the_own_sls_is_refused_and_the_previous_value_kept(): void {
		$GLOBALS['__wp_options'][ \WPVIP\SSO\OPTION_NAME ] = [ 'idp_slo_url' => 'https://idp.example.org/slo' ];

		$clean = sanitize_settings( [ 'idp_slo_url' => 'https://example.com/sso/sls/' ] );

		$this->assertSame( 'https://idp.example.org/slo', $clean['idp_slo_url'] );
		$this->assertCount( 1, $GLOBALS['__settings_errors'] );
		$this->assertSame( 'error', $GLOBALS['__settings_errors'][0]['type'] );
		$this->assertStringContainsString( 'own /sso/sls', $GLOBALS['__settings_errors'][0]['message'] );
		$this->assertStringContainsString( 'not saved', $GLOBALS['__settings_errors'][0]['message'] );
	}

	public function test_refusing_with_nothing_stored_stores_nothing(): void {
		$clean = sanitize_settings( [ 'idp_slo_url' => 'HTTP://EXAMPLE.COM/SSO/SLS' ] );

		$this->assertArrayNotHasKey( 'idp_slo_url', $clean );
		$this->assertCount( 1, $GLOBALS['__settings_errors'] );
	}

	public function test_saving_another_https_url_is_unchanged(): void {
		$clean = sanitize_settings( [ 'idp_slo_url' => 'https://idp.example.org/slo' ] );

		$this->assertSame( 'https://idp.example.org/slo', $clean['idp_slo_url'] );
		$this->assertSame( [], $GLOBALS['__settings_errors'] );
	}

	public function test_saving_an_empty_value_is_not_an_error(): void {
		$clean = sanitize_settings( [ 'idp_slo_url' => '' ] );

		$this->assertSame( '', $clean['idp_slo_url'] );
		$this->assertSame( [], $GLOBALS['__settings_errors'] );
	}

	public function test_a_value_the_environment_locks_is_not_refused_on_save(): void {
		putenv( 'VIP_SAML_IDP_SLO_URL=https://example.com/sso/sls' );

		$clean = sanitize_settings( [] );

		$this->assertArrayNotHasKey( 'idp_slo_url', $clean, 'a locked field stores nothing' );
		$this->assertSame( [], $GLOBALS['__settings_errors'] );
	}

	// --- sign-out path -----------------------------------------------------

	public function test_an_own_sls_from_the_environment_is_not_used_for_sign_out(): void {
		putenv( 'VIP_SAML_IDP_SLO_URL=https://example.com/sso/sls' );

		$this->assertSame( '', idp_slo_url_setting() );

		$settings = idp_metadata( [ 'idp' => [ 'entityId' => 'https://idp.example.org/m' ] ] );
		$this->assertArrayNotHasKey( 'singleLogoutService', $settings['idp'] );
	}

	public function test_an_own_sls_stored_before_the_fix_is_not_used_for_sign_out(): void {
		$GLOBALS['__wp_options'][ \WPVIP\SSO\OPTION_NAME ] = [ 'idp_slo_url' => 'http://example.com/sso/sls/' ];

		$this->assertSame( '', idp_slo_url_setting() );
	}

	public function test_another_https_url_is_still_used_for_sign_out(): void {
		putenv( 'VIP_SAML_IDP_SLO_URL=https://idp.example.org/slo' );

		$this->assertSame( 'https://idp.example.org/slo', idp_slo_url_setting() );

		$settings = idp_metadata( [ 'idp' => [ 'entityId' => 'https://idp.example.org/m' ] ] );
		$this->assertSame( 'https://idp.example.org/slo', $settings['idp']['singleLogoutService']['url'] );
	}
}
