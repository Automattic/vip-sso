<?php
/**
 * The `wpsimplesaml_idp_metadata_xml` slot leftovers (PA-vip-sso-168, plan
 * 0.13.0 section 3.7, decision D7).
 *
 *   1. The settings screen's "SSO Config validation" field no longer moves
 *      upstream's paste-box callback to the end of priority 10.
 *   2. Unreadable XML a filter callback supplied is named as the filter's,
 *      not as the stored `sso_idp_metadata` option (verify 0.12.1 r4 V4-03).
 *   3. Unreadable XML from a callback after the plugin's own (12 or higher)
 *      is set aside at PHP_INT_MAX when the VIP_SAML_IDP_* settings are
 *      complete, so both ends of a sign-in build from the same IdP.
 *
 * HOOK ORDER IS PRODUCTION'S. A unit test that registered two callbacks by
 * hand in the reverse of the real order once hid a bug (verify 0.12.1 r3
 * V3-02). Every test here registers the chain by calling the two real
 * bootstrap functions in the order WordPress runs them (hook_the_chain()),
 * on a registry that models core's WP_Hook (tests/shims/wp-hook-model.php),
 * and site callbacks are added afterwards, as a theme or an `init` callback
 * would add them.
 *
 * Each test runs in its own process: upstream's real admin file cannot
 * share one with tests/shims/upstream-paste-box.php.
 */

use PHPUnit\Framework\TestCase;

use function WPVIP\SSO\Config\apply_filters_with_paste_box_as;
use function WPVIP\SSO\Config\build_idp_metadata_xml;
use function WPVIP\SSO\Config\idp_from_env;
use function WPVIP\SSO\Config\idp_metadata_xml_last;
use function WPVIP\SSO\Config\soap_logout_advertisement;

class MetadataSlotTest extends TestCase {

	private const HOOK     = 'wpsimplesaml_idp_metadata_xml';
	private const UPSTREAM = 'HumanMade\\SimpleSaml\\Admin\\get_config_from_db';
	private const PLUGIN   = 'WPVIP\\SSO\\Config\\idp_metadata_xml';
	private const LAST     = 'WPVIP\\SSO\\Config\\idp_metadata_xml_last';
	private const FILTER   = 'wpsimplesaml_idp_metadata_xml';
	private const BROKEN   = 'this is not <metadata';

	private const ENV_KEYS = [
		'VIP_SAML_IDP_ENTITY_ID',
		'VIP_SAML_IDP_SSO_URL',
		'VIP_SAML_IDP_CERT',
		'VIP_SAML_IDP_METADATA_XML_PATH',
		'VIP_SAML_KILL_SWITCH',
	];

	private string $log   = '';
	private $previous_log = false;

	protected function setUp(): void {
		// php-saml loads inside the test in a child process; its PHP 8.4
		// nullable-parameter deprecations are vendor noise (see PreflightTest).
		error_reporting( error_reporting() & ~E_DEPRECATED );

		$this->log          = (string) tempnam( sys_get_temp_dir(), 'vip-sso-log' );
		$this->previous_log = ini_set( 'error_log', $this->log );

		$GLOBALS['__wp_options']                = [];
		$GLOBALS['__wp_site_options']           = [];
		$GLOBALS['__wp_is_multisite']           = false;
		$GLOBALS['__wp_filters']                = [];
		$GLOBALS['__vip_env']                   = [];
		$GLOBALS['__wp_object_cache']           = [];
		$GLOBALS['__saml_instance']             = false;
		$GLOBALS['vip_sso_config_audit_logged'] = [];
		$GLOBALS['wp_filter']                   = [ self::HOOK => new VipSsoTestWpHook() ];
	}

	protected function tearDown(): void {
		ini_set( 'error_log', (string) $this->previous_log );

		if ( $this->log && file_exists( $this->log ) ) {
			unlink( $this->log );
		}

		foreach ( self::ENV_KEYS as $key ) {
			putenv( $key );
		}
	}

	/**
	 * The chain in the order production registers it: vip-sso.php calls the
	 * plugin's bootstrap() while it loads, and upstream adds its builder and
	 * its paste-box callback later, on `plugins_loaded`
	 * (Admin\admin_bootstrap()). Both are the real functions, so the
	 * priorities and the order are production's, not this test's.
	 */
	private function hook_the_chain(): void {
		require_once __DIR__ . '/shims/upstream-admin-real.php';
		require_once dirname( __DIR__ ) . '/src/settings-fields.php';

		\WPVIP\SSO\bootstrap();
		\HumanMade\SimpleSaml\Admin\admin_bootstrap();
	}

	private function configure_idp_settings(): void {
		putenv( 'VIP_SAML_IDP_ENTITY_ID=https://idp.example.gov/metadata' );
		putenv( 'VIP_SAML_IDP_SSO_URL=https://idp.example.gov/sso' );
		putenv( 'VIP_SAML_IDP_CERT=MIICtestcert' );
	}

	/** A document that parses and names another IdP than the settings do. */
	private static function document( string $host = 'other-idp.example.org', string $slo = '' ): string {
		return '<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="https://' . $host . '/metadata">'
			. '<md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">'
			. '<md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>MIIB</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>'
			. $slo
			. '<md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://' . $host . '/sso"/>'
			. '</md:IDPSSODescriptor></md:EntityDescriptor>';
	}

	/** The registry's callbacks on the XML hook: priorities, keys, order and functions. */
	private function callbacks(): array {
		return $GLOBALS['wp_filter'][ self::HOOK ]->callbacks;
	}

	/** The order callbacks run in, as "priority:key". */
	private function order(): array {
		$order = [];

		foreach ( $this->callbacks() as $priority => $group ) {
			foreach ( array_keys( $group ) as $key ) {
				$order[] = $priority . ':' . $key;
			}
		}

		return $order;
	}

	/** Run with libxml's warnings about a broken document kept out of PHPUnit's way. */
	private static function quietly( callable $run ) {
		$previous = libxml_use_internal_errors( true );

		try {
			return $run();
		} finally {
			libxml_clear_errors();
			libxml_use_internal_errors( $previous );
		}
	}

	/** What upstream's instance() builds its Auth from: the /sso/login end. */
	private function login_end() {
		return self::quietly( static fn() => apply_filters( 'wpsimplesaml_config', [] ) );
	}

	/** What upstream's process_response() checks before it reads the response: the /sso/verify end. */
	private function verify_end() {
		return self::quietly( static fn() => \HumanMade\SimpleSaml\Admin\get_config() );
	}

	private function audit_lines( string $event ): array {
		$lines = file( $this->log, FILE_IGNORE_NEW_LINES ) ?: [];

		return array_values( array_filter( $lines, static fn( $l ) => false !== strpos( $l, '"' . $event . '"' ) ) );
	}

	/** The `config` check of a preflight run over the real chain. */
	private function config_check(): array {
		// php-saml refuses the placeholder certificate for other reasons; the
		// warning under test is about the document, so the config is given a
		// certificate php-saml can read.
		$pkey = openssl_pkey_new( [ 'private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA ] );
		openssl_x509_export( openssl_csr_sign( openssl_csr_new( [ 'CN' => 'metadata-slot' ], $pkey ), null, $pkey, 365 ), $pem );
		putenv( 'VIP_SAML_IDP_CERT=' . implode( '', array_filter( explode( "\n", $pem ), static fn( $l ) => false === strpos( $l, '-----' ) ) ) );

		return self::quietly( static fn() => \WPVIP\SSO\Preflight\check_config( \WPVIP\SSO\Preflight\build_config() ) );
	}

	private function render(): string {
		ob_start();

		try {
			self::quietly( static fn() => \WPVIP\SSO\SettingsFields\render_config_validate_field() );
		} finally {
			$html = (string) ob_get_clean();
		}

		return $html;
	}

	// --- the real bootstrap's order ------------------------------------------

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_the_real_bootstrap_hooks_upstream_at_10_the_plugin_at_11_and_the_last_look_at_php_int_max(): void {
		$this->hook_the_chain();

		$this->assertSame(
			[
				'10:' . self::UPSTREAM,
				'11:' . self::PLUGIN,
				PHP_INT_MAX . ':' . self::LAST,
			],
			$this->order()
		);
		$this->assertSame( PHP_INT_MAX, \WPVIP\SSO\Config\IDP_METADATA_XML_LAST_PRIORITY );
	}

	// --- 1. the settings screen renders in place -----------------------------

	/**
	 * A site callback at 10 registered after upstream's (a theme, an `init`
	 * callback) runs after upstream's paste box. Upstream's own render
	 * removed its callback and added it back, which put it after the site's
	 * for the rest of the request: the "Valid config" line then described
	 * another chain than a sign-in uses.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_the_callback_order_is_identical_before_and_after_the_config_validation_field_renders(): void {
		$GLOBALS['__wp_options']['sso_idp_metadata'] = self::document( 'pasted-idp.example.org' );
		$this->hook_the_chain();

		$site = self::document( 'site-callback-idp.example.org' );
		add_filter( self::HOOK, static fn() => $site, 10 ); // late, at upstream's priority.

		$before       = $this->callbacks();
		$order_before = $this->order();
		$xml_before   = apply_filters( self::HOOK, '' );

		$this->assertSame( '10:' . self::UPSTREAM, $order_before[0], 'control: upstream stands first at 10' );
		$this->assertSame( 10, (int) $order_before[1], 'control: the site callback stands second at 10, after upstream' );
		$this->assertSame( $site, $xml_before, 'control: the late site callback decides for a sign-in' );

		$html = $this->render();

		$this->assertStringContainsString( '<strong>XML</strong>: Yes', $html );
		$this->assertSame( $order_before, $this->order(), 'same callbacks in the same order' );
		$this->assertSame( $before, $this->callbacks(), 'byte-identical registry: keys, order and functions' );
		$this->assertSame( $xml_before, apply_filters( self::HOOK, '' ), 'a sign-in later in the request builds from the same document' );
	}

	/**
	 * The config the field describes is built from the chain a sign-in uses:
	 * the late site callback's IdP, not the pasted one upstream's moved
	 * callback used to put back over it.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_the_config_the_field_describes_comes_from_the_chain_a_sign_in_uses(): void {
		$GLOBALS['__wp_options']['sso_idp_metadata'] = self::document( 'pasted-idp.example.org' );
		$this->hook_the_chain();

		$site = self::document( 'site-callback-idp.example.org' );
		add_filter( self::HOOK, static fn() => $site, 10 );

		$described = null;
		add_filter(
			'wpsimplesaml_config',
			static function ( $config ) use ( &$described ) {
				$described = $config;

				return $config;
			},
			15
		);

		$sign_in = $this->login_end();
		$this->render();

		$this->assertSame( 'https://site-callback-idp.example.org/metadata', $sign_in['idp']['entityId'], 'control' );
		$this->assertSame( $sign_in['idp']['entityId'], $described['idp']['entityId'], 'the field built its config from the same IdP' );
		$this->assertSame( $sign_in['idp']['entityId'], $this->verify_end()['idp']['entityId'], 'and so does /sso/verify afterwards' );
	}

	/**
	 * Upstream's fact is kept: the XML line says whether there is XML
	 * without the paste box. The paste box is passed through, not run.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_the_xml_line_still_leaves_the_paste_box_out(): void {
		$GLOBALS['__wp_options']['sso_idp_metadata'] = self::document();
		$this->hook_the_chain();
		$before = $this->callbacks();

		$html = $this->render();

		$this->assertStringContainsString( '<strong>XML</strong>: No', $html, 'only the paste box has a document' );
		$this->assertStringContainsString( '<strong>Passed config</strong>: Yes', $html, 'the config itself is built with the paste box' );
		$this->assertSame( $before, $this->callbacks() );

		add_filter( self::HOOK, static fn( $xml ) => $xml ? $xml : self::document( 'site-callback-idp.example.org' ), 10 );

		$this->assertStringContainsString( '<strong>XML</strong>: Yes', $this->render(), 'a site callback supplies XML of its own' );
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_the_swap_puts_upstream_back_in_place_after_a_throw_and_runs_the_replacement_at_its_position(): void {
		$this->hook_the_chain();

		$trace = [];
		add_filter(
			self::HOOK,
			static function ( $xml ) use ( &$trace ) {
				$trace[] = 'site:' . $xml;

				return $xml . '+site';
			},
			10
		);
		$before = $this->callbacks();

		$result = apply_filters_with_paste_box_as(
			self::HOOK,
			'start',
			static function ( $xml ) use ( &$trace ) {
				$trace[] = 'replacement:' . $xml;

				return $xml . '+replacement';
			}
		);

		$this->assertSame( [ 'replacement:start', 'site:start+replacement' ], $trace, 'the replacement runs where upstream stood, before the late site callback' );
		$this->assertSame( 'start+replacement+site', $result );
		$this->assertSame( $before, $this->callbacks() );

		try {
			apply_filters_with_paste_box_as(
				self::HOOK,
				'',
				static function () {
					throw new \RuntimeException( 'replacement failed' );
				}
			);
			$this->fail( 'the exception propagates' );
		} catch ( \RuntimeException $e ) {
			$this->assertSame( 'replacement failed', $e->getMessage() );
		}

		$this->assertSame( $before, $this->callbacks(), 'restored in place after a throw' );
		$this->assertSame( 10, has_filter( self::HOOK, self::UPSTREAM ) );
	}

	// --- 2. the name of what was set aside (V4-03) ---------------------------

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_unreadable_xml_from_a_priority_10_callback_is_named_as_the_filters_not_as_the_stored_option(): void {
		$this->configure_idp_settings();
		$this->hook_the_chain();
		add_filter( self::HOOK, static fn() => self::BROKEN, 10 );

		$login  = $this->login_end();
		$verify = $this->verify_end();

		$this->assertIsArray( $verify, 'sign-in works at both ends, as on 0.12.1' );
		$this->assertSame( idp_from_env(), $login['idp'] );
		$this->assertSame( $login['idp'], $verify['idp'] );

		$lines = $this->audit_lines( 'config_value_ignored' );

		$this->assertCount( 1, $lines );
		$this->assertStringContainsString( 'vip-sso audit {"event":"config_value_ignored","name":"' . self::FILTER . '"}', $lines[0] );
		$this->assertStringNotContainsString( 'sso_idp_metadata', $lines[0], 'the settings screen field is empty: it is not the place to look' );
		$this->assertStringNotContainsString( 'not <metadata', implode( "\n", file( $this->log ) ?: [] ), 'never the document' );
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_preflight_names_the_filter_for_unreadable_xml_a_callback_supplied(): void {
		$this->configure_idp_settings();
		$this->hook_the_chain();
		add_filter( self::HOOK, static fn() => self::BROKEN, 10 );

		$check = $this->config_check();

		$this->assertSame( 'warn', $check['status'], $check['message'] );
		$this->assertSame(
			'The XML a wpsimplesaml_idp_metadata_xml filter callback returned could not be parsed as IdP metadata, so it is set aside and a config_value_ignored audit line is written. SSO works from the VIP_SAML_IDP_* settings, which are complete. Fix or remove the broken document: without those settings, sign-in would stop.',
			$check['message']
		);
		$this->assertSame( [ self::FILTER ], $check['detail']['metadata_set_aside'] );
		$this->assertStringNotContainsString( 'not <metadata', (string) json_encode( $check ), 'never the document' );
	}

	/**
	 * The stored option keeps its name, also when a callback passed it on
	 * or returned the same text with other whitespace around it.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_the_stored_option_is_still_named_when_the_unreadable_text_is_the_stored_text(): void {
		$this->configure_idp_settings();
		$GLOBALS['__wp_options']['sso_idp_metadata'] = "\n " . self::BROKEN . "\n";
		$this->hook_the_chain();
		add_filter( self::HOOK, static fn( $xml ) => trim( $xml ), 10 );

		$this->assertIsArray( $this->verify_end() );

		$lines = $this->audit_lines( 'config_value_ignored' );

		$this->assertCount( 1, $lines );
		$this->assertStringContainsString( '"name":"sso_idp_metadata"', $lines[0] );
		$this->assertSame( [ 'sso_idp_metadata' ], \WPVIP\SSO\Config\metadata_set_aside() );
	}

	/**
	 * Network mode compares with the network option, as the trust root
	 * reads it: a site's own leftover option is not the stored document.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_network_mode_compares_with_the_network_option(): void {
		$this->configure_idp_settings();
		$GLOBALS['__wp_is_multisite']                     = true;
		$GLOBALS['__wp_site_options']['sso_idp_metadata'] = self::BROKEN;
		$GLOBALS['__wp_options']['sso_idp_metadata']      = 'a leftover <site value';
		$this->hook_the_chain();

		$this->assertTrue( (bool) apply_filters( 'wpsimplesaml_network_activated', false ), 'control: network mode' );

		self::quietly( static fn() => apply_filters( self::HOOK, '' ) );
		$this->assertSame( [ 'sso_idp_metadata' ], \WPVIP\SSO\Config\metadata_set_aside() );

		\WPVIP\SSO\Config\metadata_set_aside( true );
		add_filter( self::HOOK, static fn() => 'a leftover <site value', 10 );

		self::quietly( static fn() => apply_filters( self::HOOK, '' ) );
		$this->assertSame( [ self::FILTER ], \WPVIP\SSO\Config\metadata_set_aside() );
	}

	// --- 3. D7: a callback after the plugin's own ----------------------------

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_unreadable_xml_from_a_priority_12_callback_is_set_aside_and_both_ends_build_from_the_settings(): void {
		$this->configure_idp_settings();
		$GLOBALS['__wp_options']['sso_idp_metadata'] = self::document( 'pasted-idp.example.org' );
		$this->hook_the_chain();
		add_filter( self::HOOK, static fn() => self::BROKEN, 12 );

		$login  = $this->login_end();
		$verify = $this->verify_end();

		$this->assertIsArray( $login, '/sso/login has a config and redirects to the IdP' );
		$this->assertFalse( is_wp_error( $verify ), '/sso/verify must not refuse every response as invalid_config' );
		$this->assertIsArray( $verify );
		$this->assertSame( idp_from_env(), $login['idp'], 'the IdP the settings name, as before' );
		$this->assertSame( $login['idp'], $verify['idp'] );
		$this->assertSame( $login['sp']['assertionConsumerService']['url'], $verify['sp']['assertionConsumerService']['url'] );
		$this->assertTrue( $login['strict'], 'hardened like any other config' );

		$this->assertSame( build_idp_metadata_xml( idp_from_env() ), self::quietly( static fn() => apply_filters( self::HOOK, '' ) ), 'the carrier is what upstream parses' );

		$lines = $this->audit_lines( 'config_value_ignored' );

		$this->assertCount( 1, $lines, 'one line for the request' );
		$this->assertStringContainsString( '"name":"' . self::FILTER . '"', $lines[0] );
		$this->assertStringNotContainsString( 'not <metadata', implode( "\n", file( $this->log ) ?: [] ), 'never the document' );
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_preflight_warns_about_unreadable_xml_from_a_late_callback(): void {
		$this->configure_idp_settings();
		$this->hook_the_chain();
		add_filter( self::HOOK, static fn() => self::BROKEN, 50 );

		$check = $this->config_check();

		$this->assertSame( 'warn', $check['status'], $check['message'] );
		$this->assertStringStartsWith( 'The XML a wpsimplesaml_idp_metadata_xml filter callback returned could not be parsed as IdP metadata, so it is set aside', $check['message'] );
		$this->assertSame( [ self::FILTER ], $check['detail']['metadata_set_aside'] );
	}

	/**
	 * A callback at 12 or higher still decides the final value for every
	 * real document: one that parses is never touched, whatever IdP it
	 * names and whatever the settings say.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_a_document_that_parses_from_a_late_callback_is_never_touched(): void {
		$this->configure_idp_settings();
		$GLOBALS['__wp_options']['sso_idp_metadata'] = self::document( 'pasted-idp.example.org' );
		$this->hook_the_chain();

		$late = self::document( 'late-idp.example.org' );
		add_filter( self::HOOK, static fn() => $late, 12 );

		$this->assertSame( $late, apply_filters( self::HOOK, '' ) );
		$this->assertSame( $late, idp_metadata_xml_last( $late ) );
		$this->assertSame( '<x/>', idp_metadata_xml_last( '<x/>' ), 'parses, even with no IdP in it' );
		$this->assertSame( [], $this->audit_lines( 'config_value_ignored' ) );
		$this->assertSame( [], \WPVIP\SSO\Config\metadata_set_aside() );
	}

	/**
	 * An empty final value from a late callback is the same disagreement as
	 * unreadable XML: the carrier takes its place, with one line naming the
	 * filter, and both ends build from the settings.
	 *
	 * @dataProvider provide_empty_values
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_an_empty_value_from_a_late_callback_gets_the_carrier_with_complete_idp_settings( $empty ): void {
		$this->configure_idp_settings();
		$GLOBALS['__wp_options']['sso_idp_metadata'] = self::document( 'pasted-idp.example.org' );
		$this->hook_the_chain();
		add_filter( self::HOOK, static fn() => $empty, 12 );

		$this->assertSame( build_idp_metadata_xml( idp_from_env() ), apply_filters( self::HOOK, '' ), 'the carrier is what upstream parses' );

		$login  = $this->login_end();
		$verify = $this->verify_end();

		$this->assertIsArray( $login );
		$this->assertFalse( is_wp_error( $verify ), '/sso/verify must not refuse every response as invalid_config' );
		$this->assertSame( idp_from_env(), $login['idp'] );
		$this->assertSame( $login['idp'], $verify['idp'] );

		$lines = $this->audit_lines( 'config_value_ignored' );

		$this->assertCount( 1, $lines, 'one line for the request' );
		$this->assertStringContainsString( 'vip-sso audit {"event":"config_value_ignored","name":"wpsimplesaml_idp_metadata_xml"}', $lines[0] );
		$this->assertSame( [ self::FILTER ], \WPVIP\SSO\Config\metadata_set_aside() );

		$check = $this->config_check();
		$this->assertSame( 'warn', $check['status'], $check['message'] );
		$this->assertSame( [ self::FILTER ], $check['detail']['metadata_set_aside'] );
	}

	public static function provide_empty_values(): array {
		return [
			'empty string' => [ '' ],
			'whitespace'   => [ " \n" ],
			'null'         => [ null ],
			'false'        => [ false ],
		];
	}

	/**
	 * Without complete IdP settings an empty value is left alone: both ends
	 * refuse, as before.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_an_empty_value_from_a_late_callback_without_complete_idp_settings_refuses_at_both_ends(): void {
		putenv( 'VIP_SAML_IDP_ENTITY_ID=https://idp.example.gov/metadata' );
		putenv( 'VIP_SAML_IDP_SSO_URL=https://idp.example.gov/sso' );
		$GLOBALS['__wp_options']['sso_idp_metadata'] = self::document( 'pasted-idp.example.org' );
		$this->hook_the_chain();
		add_filter( self::HOOK, static fn() => '', 12 );

		$this->assertSame( '', apply_filters( self::HOOK, '' ) );

		$login = $this->login_end();

		$this->assertTrue( empty( $login ) || is_wp_error( $login ), '/sso/login has no config' );
		$this->assertTrue( is_wp_error( $this->verify_end() ), '/sso/verify refuses' );
		$this->assertSame( [], $this->audit_lines( 'config_value_ignored' ) );
	}

	/**
	 * When upstream reads a metadata file it never parses this XML, so an
	 * empty value is expected and is neither replaced nor reported.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_an_empty_value_is_left_alone_when_a_metadata_file_is_in_use(): void {
		$this->configure_idp_settings();
		$file = (string) tempnam( sys_get_temp_dir(), 'idp' );
		file_put_contents( $file, self::document( 'file-idp.example.org' ) );
		putenv( 'VIP_SAML_IDP_METADATA_XML_PATH=' . $file );

		try {
			$this->hook_the_chain();

			$this->assertSame( $file, apply_filters( 'wpsimplesaml_idp_metadata_xml_path', '' ), 'control: the file is offered' );
			$this->assertSame( '', apply_filters( self::HOOK, '' ) );
			$this->assertIsArray( $this->verify_end() );
			$this->assertSame( [], $this->audit_lines( 'config_value_ignored' ) );
			$this->assertSame( [], \WPVIP\SSO\Config\metadata_set_aside() );
		} finally {
			unlink( $file );
		}
	}

	/**
	 * Without complete IdP settings nothing takes the broken text's place:
	 * both ends refuse.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_unreadable_xml_from_a_late_callback_without_idp_settings_refuses_at_both_ends(): void {
		$GLOBALS['__wp_options']['sso_idp_metadata'] = self::document( 'pasted-idp.example.org' );
		$this->hook_the_chain();
		add_filter( self::HOOK, static fn() => self::BROKEN, 12 );

		$login = $this->login_end();

		$this->assertTrue( empty( $login ) || is_wp_error( $login ), '/sso/login has no config' );
		$this->assertTrue( is_wp_error( $this->verify_end() ), '/sso/verify refuses' );
		$this->assertSame( self::BROKEN, self::quietly( static fn() => apply_filters( self::HOOK, '' ) ), 'the text is passed on untouched' );
		$this->assertSame( [], $this->audit_lines( 'config_value_ignored' ) );
	}

	/**
	 * A partly configured IdP (no certificate) is not a complete set.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_incomplete_idp_settings_do_not_set_a_late_callbacks_text_aside(): void {
		putenv( 'VIP_SAML_IDP_ENTITY_ID=https://idp.example.gov/metadata' );
		putenv( 'VIP_SAML_IDP_SSO_URL=https://idp.example.gov/sso' );
		$this->hook_the_chain();
		add_filter( self::HOOK, static fn() => self::BROKEN, 12 );

		$login = $this->login_end();

		$this->assertTrue( empty( $login ) || is_wp_error( $login ) );
		$this->assertTrue( is_wp_error( $this->verify_end() ) );
		$this->assertSame( self::BROKEN, idp_metadata_xml_last( self::BROKEN ) );
	}

	/**
	 * The SOAP logout gate judges the document the trust root uses: with a
	 * late callback's text set aside both read the carrier, which lists no
	 * SOAP service; with a late document that parses both read that
	 * document. The registry is as it was after the gate's own swap.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_the_soap_logout_gate_judges_the_document_the_trust_root_uses(): void {
		$soap = '<md:SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:SOAP" Location="https://idp.example.gov/soap-slo"/>';

		$this->configure_idp_settings();
		$GLOBALS['__wp_options']['sso_idp_metadata'] = self::document( 'pasted-idp.example.org', $soap );
		$this->hook_the_chain();

		$late = self::BROKEN;
		add_filter(
			self::HOOK,
			static function () use ( &$late ) {
				return $late;
			},
			12
		);
		$before = $this->callbacks();

		$trust_root = (string) self::quietly( static fn() => apply_filters( self::HOOK, '' ) );
		$gate       = self::quietly( static fn() => soap_logout_advertisement() );

		$this->assertSame( build_idp_metadata_xml( idp_from_env() ), $trust_root );
		$this->assertFalse( $gate['advertised'], 'the pasted SOAP listing is not what sign-in parses' );
		$this->assertSame( 'settings_only', $gate['reason'] );
		$this->assertSame( $before, $this->callbacks() );

		$late       = self::document( 'late-idp.example.org', $soap );
		$trust_root = \WPVIP\SSO\Config\soap_advertisement_from_xml( trim( (string) apply_filters( self::HOOK, '' ) ), 'metadata XML' );
		$gate       = soap_logout_advertisement();

		$this->assertTrue( $trust_root['advertised'], 'control: the late document is the final one' );
		$this->assertTrue( $gate['advertised'] );
		$this->assertSame( 'advertised', $gate['reason'] );

		$late       = self::document( 'late-idp.example.org' );
		$trust_root = \WPVIP\SSO\Config\soap_advertisement_from_xml( trim( (string) apply_filters( self::HOOK, '' ) ), 'metadata XML' );
		$gate       = soap_logout_advertisement();

		$this->assertFalse( $trust_root['advertised'] );
		$this->assertFalse( $gate['advertised'] );
		$this->assertSame( 'no_soap_binding', $gate['reason'] );
		$this->assertSame( $before, $this->callbacks() );
	}

	/**
	 * The kill switch still wins: setting a document aside builds nothing
	 * while it is on.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_the_kill_switch_still_wins_over_a_set_aside_late_callback(): void {
		$this->configure_idp_settings();
		putenv( 'VIP_SAML_KILL_SWITCH=1' );
		$this->hook_the_chain();
		add_filter( self::HOOK, static fn() => self::BROKEN, 12 );

		$this->assertSame( [], $this->login_end() );
	}

	// --- REV-008-6 through the real bootstrap --------------------------------

	/**
	 * A `wpsimplesaml_config` filter that throws, with the chain as the real
	 * bootstrap hooks it (ConfigTest covers the frame stack with the
	 * observers registered by hand): the throw leaves apply_filters(), so
	 * no config is returned (fail closed), and the next, clean build in the
	 * same request returns the full hardened config and reads its own frame.
	 *
	 * @dataProvider provide_throwing_filter_priorities
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_a_throwing_config_filter_fails_closed_and_the_next_build_is_clean( int $priority ): void {
		$this->configure_idp_settings();
		$this->hook_the_chain();

		$throw = true;
		add_filter(
			'wpsimplesaml_config',
			static function ( $config ) use ( &$throw ) {
				if ( $throw ) {
					throw new \LogicException( 's3cret-sentinel' );
				}

				return $config;
			},
			$priority
		);

		$config = null;

		try {
			$config = apply_filters( 'wpsimplesaml_config', [] );
			$this->fail( 'the throw is not swallowed into a config' );
		} catch ( \LogicException $e ) {
			$this->assertNull( $config, 'no config reaches the caller' );
		}

		$throw  = false;
		$config = $this->login_end();

		$this->assertSame( idp_from_env(), $config['idp'], 'the clean build returns the full config' );
		$this->assertTrue( $config['strict'] );
		$this->assertFalse( $config['security']['wantAssertionsSigned'], 'the covering default (PA-vip-sso-177)' );
		$this->assertNull( \WPVIP\SSO\Config\signing_overridden_by(), 'the frame the throw left behind is not read' );
		$this->assertFalse( \WPVIP\SSO\Config\late_config_supplied() );
		$this->assertSame( $config['idp'], $this->verify_end()['idp'], 'and both ends still agree' );
		$this->assertStringNotContainsString( 's3cret-sentinel', (string) file_get_contents( $this->log ), 'the message reaches no audit line' );
	}

	public static function provide_throwing_filter_priorities(): array {
		return [
			'before upstream builds (5)' => [ 5 ],
			'before finalize() (15)'     => [ 15 ],
			'after finalize() (25)'      => [ 25 ],
		];
	}

	/**
	 * Render order (red team 0.13.1 VAL-I3, review PR-03). Upstream's own IdP
	 * Metadata field is registered before the validation field, so the
	 * settings screen renders it first, and its render removes and adds the
	 * paste-box callback. The whole section, rendered in the order the
	 * Settings API renders it, with upstream's real fields: the "Valid config"
	 * line is built from the chain a sign-in uses, and the order afterwards is
	 * the order before. Red on a55c3a9: the field built its config from the
	 * pasted IdP, and the paste box stood after the site callback.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_the_whole_settings_section_in_render_order_describes_the_sign_in_chain(): void {
		require __DIR__ . '/shims/settings-api.php';

		$GLOBALS['__wp_options']['sso_idp_metadata'] = self::document( 'pasted-idp.example.org' );
		$this->hook_the_chain();

		$site = self::document( 'site-callback-idp.example.org' );
		add_filter( self::HOOK, static fn() => $site, 10 );

		$described = [];
		add_filter(
			'wpsimplesaml_config',
			static function ( $config ) use ( &$described ) {
				$described[] = $config;

				return $config;
			},
			15
		);

		$sign_in      = $this->login_end();
		$described    = [];
		$order_before = $this->order();

		\HumanMade\SimpleSaml\Admin\settings_fields();
		\WPVIP\SSO\SettingsFields\replace_upstream_renders();

		$fields = $GLOBALS['wp_settings_fields']['general']['sso_settings'];
		$ids    = array_keys( $fields );
		$this->assertLessThan( array_search( 'sso_config_validate', $ids, true ), array_search( 'sso_idp_metadata', $ids, true ), 'control: the metadata field renders first' );

		ob_start();
		try {
			self::quietly(
				static function () use ( $fields ) {
					foreach ( $fields as $field ) {
						call_user_func( $field['callback'], $field['args'] );
					}
				}
			);
		} finally {
			$html = (string) ob_get_clean();
		}

		$this->assertStringContainsString( '<textarea name="sso_idp_metadata" id="sso_idp_metadata"', $html, 'upstream\'s own metadata markup' );
		$this->assertStringContainsString( '<strong>Valid config</strong>', $html );
		$this->assertNotEmpty( $described, 'the validation field built a config' );
		$this->assertSame( $sign_in['idp']['entityId'], end( $described )['idp']['entityId'], 'from the sign-in chain' );
		$this->assertSame( $order_before, $this->order(), 'and the order is as it was' );
		$this->assertSame( $sign_in['idp']['entityId'], $this->login_end()['idp']['entityId'], 'a sign-in later in the request too' );
	}
}
