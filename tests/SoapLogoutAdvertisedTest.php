<?php
/**
 * PA-vip-sso-097 (ASR-02): the unauthenticated SOAP logout parser is reachable
 * only on a site whose identity provider advertises a SOAP SingleLogoutService.
 *
 * Config\soap_logout_advertisement() reads the IdP metadata document the
 * plugin already holds (a metadata file, or the XML filter: pasted metadata or
 * the minimal document built from individual VIP_SAML_IDP_* settings). The
 * gate, Security\dispatch_soap_logout(), runs before the envelope is parsed.
 * Front-channel logout and sign-in never call it.
 */

use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/shims/upstream-paste-box.php';

use function WPVIP\SSO\Config\soap_logout_advertisement;
use function WPVIP\SSO\Security\dispatch_soap_logout;
use function WPVIP\SSO\Security\process_soap_logout;

use const WPVIP\SSO\Security\SOAP_LOGOUT_REFUSED;

class SoapLogoutAdvertisedTest extends TestCase {

	private const SOAP = 'urn:oasis:names:tc:SAML:2.0:bindings:SOAP';

	/** @var string */
	private $log_file;

	/** @var string|false */
	private $previous_log;

	/** @var string[] */
	private $tmp = [];

	protected function setUp(): void {
		$this->log_file     = (string) tempnam( sys_get_temp_dir(), 'vip-sso-097-log' );
		$this->previous_log = ini_set( 'error_log', $this->log_file );
		$this->reset_filters();
		$GLOBALS['__wp_options']      = [];
		$GLOBALS['__wp_site_options'] = [];
		$GLOBALS['__wp_option_rows']  = [];
		$GLOBALS['wpdb']->reset();
		$this->clear_env();
	}

	protected function tearDown(): void {
		ini_set( 'error_log', (string) $this->previous_log );
		@unlink( $this->log_file ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged

		foreach ( $this->tmp as $path ) {
			@unlink( $path ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		}

		$this->tmp                   = [];
		$GLOBALS['__wp_filters']     = [];
		$GLOBALS['__wp_option_rows'] = [];
		unset( $GLOBALS['wp_filter'] );
		$this->clear_env();
	}

	/** No filters but upstream's own paste-box callback, hooked as Admin\admin_bootstrap() does. */
	private function reset_filters(): void {
		$GLOBALS['__wp_filters'] = [];
		add_filter( 'wpsimplesaml_idp_metadata_xml', 'HumanMade\\SimpleSaml\\Admin\\get_config_from_db', 10 );
	}

	private const HOOK     = 'wpsimplesaml_idp_metadata_xml';
	private const UPSTREAM = 'HumanMade\\SimpleSaml\\Admin\\get_config_from_db';

	/**
	 * Model core's registry for the XML filter (tests/shims/wp-hook-model.php):
	 * $wp_filter[ hook ] is a WP_Hook, callbacks keyed by id, new ones appended
	 * to the end of their priority. Hooked in WordPress order: another plugin's
	 * priority 10 callback on plugins_loaded, upstream's own on plugins_loaded
	 * (Admin\admin_bootstrap), and whatever a test adds afterwards, as a theme
	 * or `init` callback would.
	 */
	private function use_wp_hook_model(): void {
		$GLOBALS['__wp_filters'] = [];
		$GLOBALS['wp_filter']    = [ self::HOOK => new VipSsoTestWpHook() ];

		add_filter( self::HOOK, static fn( $xml ) => $xml, 10 ); // another plugin's, ahead of upstream's.
		add_filter( self::HOOK, self::UPSTREAM, 10 );
	}

	/**
	 * The same registry with the plugin's own callback as bootstrap() hooks it
	 * since verify 0.12.1 r3 V3-02: added first (the plugin file loads before
	 * `plugins_loaded`), at the priority after upstream's, so it runs after
	 * upstream's paste box and after a site callback at 10.
	 */
	private function use_wp_hook_model_with_the_plugins_callback(): void {
		$GLOBALS['__wp_filters'] = [];
		$GLOBALS['wp_filter']    = [ self::HOOK => new VipSsoTestWpHook() ];

		add_filter( self::HOOK, 'WPVIP\\SSO\\Config\\idp_metadata_xml', \WPVIP\SSO\Config\IDP_METADATA_XML_PRIORITY );
		add_filter( self::HOOK, self::UPSTREAM, 10 );
	}

	private function complete_idp_settings(): void {
		putenv( 'VIP_SAML_IDP_ENTITY_ID=https://idp.example.gov/metadata' );
		putenv( 'VIP_SAML_IDP_SSO_URL=https://idp.example.gov/sso' );
		putenv( 'VIP_SAML_IDP_CERT=MIIB' );
	}

	/** The registry's callbacks, keys and order included, for a byte-identical comparison. */
	private function callbacks(): array {
		return $GLOBALS['wp_filter'][ self::HOOK ]->callbacks;
	}

	private function clear_env(): void {
		foreach ( [ 'VIP_SAML_IDP_ENTITY_ID', 'VIP_SAML_IDP_SSO_URL', 'VIP_SAML_IDP_CERT', 'VIP_SAML_IDP_SLO_URL', 'VIP_SAML_IDP_METADATA_XML_PATH' ] as $name ) {
			foreach ( [ $name, \WPVIP\SSO\env_var_name( $name ) ] as $var ) {
				putenv( $var );
				unset( $_ENV[ $var ] );
			}
		}
	}

	/** Metadata with the given SingleLogoutService elements inside the IDPSSODescriptor. */
	private static function metadata( string $slo_services ): string {
		return '<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="https://idp.example.gov/metadata">'
			. '<md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">'
			. '<md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>MIIB</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>'
			. $slo_services
			. '<md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.gov/sso"/>'
			. '</md:IDPSSODescriptor></md:EntityDescriptor>';
	}

	private static function redirect_slo(): string {
		return '<md:SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.gov/slo"/>';
	}

	private static function soap_slo( string $location = 'https://idp.example.gov/soap-slo' ): string {
		return '<md:SingleLogoutService Binding="' . self::SOAP . '" Location="' . $location . '"/>';
	}

	/** Pasted metadata: the sso_idp_metadata option, which is where the paste box stores it. */
	private function paste( string $xml ): void {
		$GLOBALS['__wp_options']['sso_idp_metadata'] = $xml;
	}

	private function file( string $contents ): string {
		$path        = (string) tempnam( sys_get_temp_dir(), 'vip-sso-097-md' );
		$this->tmp[] = $path;
		file_put_contents( $path, $contents );

		return $path;
	}

	private function audit(): array {
		$lines = [];

		foreach ( (array) file( $this->log_file, FILE_IGNORE_NEW_LINES ) as $line ) {
			if ( preg_match( '/vip-sso audit (\{.*\})\s*$/', $line, $m ) ) {
				$lines[] = json_decode( $m[1], true );
			}
		}

		return $lines;
	}

	private function audit_events( string $event ): array {
		return array_values( array_filter( $this->audit(), static fn( $l ) => ( $l['event'] ?? '' ) === $event ) );
	}

	// --- where the flag comes from, per config source --------------------

	public function test_pasted_metadata_with_a_soap_logout_service_is_advertised(): void {
		$this->paste( self::metadata( self::redirect_slo() . self::soap_slo() ) );

		$found = soap_logout_advertisement();

		$this->assertTrue( $found['advertised'] );
		$this->assertSame( 'advertised', $found['reason'] );
	}

	public function test_the_keycloak_descriptor_the_e2e_stack_serves_is_advertised(): void {
		// Fetched from the pinned Keycloak 26.0.8 image's realm descriptor
		// (tests/e2e/docker-compose.yml): it lists HTTP-POST, HTTP-Redirect,
		// HTTP-Artifact and SOAP SingleLogoutService entries.
		$xml = (string) file_get_contents( __DIR__ . '/fixtures/idp-metadata/keycloak-26.0.8-vip-e2e-descriptor.xml' );
		$this->paste( $xml );

		$this->assertTrue( soap_logout_advertisement()['advertised'], 'slo-backchannel and cross-idp-refusal stay enabled' );

		// And the same descriptor with its SOAP entry removed is not.
		$this->reset_filters();
		$this->paste( (string) preg_replace( '#<md:SingleLogoutService Binding="' . preg_quote( self::SOAP, '#' ) . '"[^>]*/?>(</md:SingleLogoutService>)?#', '', $xml, -1, $removed ) );

		$this->assertSame( 1, $removed );
		$this->assertSame( 'no_soap_binding', soap_logout_advertisement()['reason'] );
	}

	public function test_metadata_without_a_soap_logout_service_is_not_advertised(): void {
		$this->paste( self::metadata( self::redirect_slo() ) );

		$found = soap_logout_advertisement();

		$this->assertFalse( $found['advertised'] );
		$this->assertSame( 'no_soap_binding', $found['reason'] );
	}

	public function test_a_soap_service_with_no_location_does_not_count(): void {
		$this->paste( self::metadata( '<md:SingleLogoutService Binding="' . self::SOAP . '"/>' ) );

		$this->assertFalse( soap_logout_advertisement()['advertised'] );
	}

	public function test_a_soap_service_outside_the_idp_descriptor_does_not_count(): void {
		$xml = '<md:EntitiesDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata"><md:EntityDescriptor entityID="https://sp.example.gov">'
			. '<md:SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">' . self::soap_slo() . '</md:SPSSODescriptor></md:EntityDescriptor>'
			. self::metadata( self::redirect_slo() ) . '</md:EntitiesDescriptor>';
		$this->paste( $xml );

		$this->assertFalse( soap_logout_advertisement()['advertised'], 'an SP descriptor\'s SOAP service is not the IdP\'s' );
	}

	public function test_a_metadata_file_is_read_and_names_its_source(): void {
		$path = $this->file( self::metadata( self::soap_slo() ) );
		putenv( 'VIP_SAML_IDP_METADATA_XML_PATH=' . $path );
		add_filter( 'wpsimplesaml_idp_metadata_xml_path', 'WPVIP\\SSO\\Config\\idp_metadata_xml_path', 10 );

		$found = soap_logout_advertisement();

		$this->assertTrue( $found['advertised'] );
		$this->assertSame( 'VIP_SAML_IDP_METADATA_XML_PATH', $found['source'] );
		$this->assertStringNotContainsString( $path, json_encode( $found ), 'the path is never reported' );
	}

	public function test_a_metadata_file_without_a_soap_service_is_not_advertised(): void {
		$path = $this->file( self::metadata( self::redirect_slo() ) );
		add_filter( 'wpsimplesaml_idp_metadata_xml_path', fn() => $path, 10 );

		$found = soap_logout_advertisement();

		$this->assertFalse( $found['advertised'] );
		$this->assertSame( 'no_soap_binding', $found['reason'] );
		$this->assertSame( 'the wpsimplesaml_idp_metadata_xml_path filter', $found['source'] );
	}

	public function test_a_path_wins_over_pasted_xml_as_it_does_for_upstream(): void {
		$path = $this->file( self::metadata( self::redirect_slo() ) );
		add_filter( 'wpsimplesaml_idp_metadata_xml_path', fn() => $path, 10 );
		$this->paste( self::metadata( self::soap_slo() ) );

		$this->assertFalse( soap_logout_advertisement()['advertised'], 'upstream parses the file and never the XML once a path is set' );
	}

	/**
	 * @dataProvider unusable_paths
	 */
	public function test_an_unreadable_or_non_local_metadata_path_is_not_advertised_and_never_opened( string $path ): void {
		add_filter( 'wpsimplesaml_idp_metadata_xml_path', fn() => $path, 10 );
		$this->paste( self::metadata( self::soap_slo() ) );

		$found = soap_logout_advertisement();

		$this->assertFalse( $found['advertised'] );
		$this->assertSame( 'unreadable_metadata', $found['reason'] );
		$this->assertSame( [], $GLOBALS['__wp_http_requests'] ?? [], 'no outbound request' );
	}

	public static function unusable_paths(): array {
		return [
			'missing file'       => [ '/nonexistent/vip-sso-097/metadata.xml' ],
			'a directory'        => [ sys_get_temp_dir() ],
			'https URL'          => [ 'https://idp.example.gov/metadata.xml' ],
			'stream wrapper'     => [ 'data:text/xml,<x/>' ],
			'upper-case wrapper' => [ 'FTP://idp.example.gov/metadata.xml' ],
		];
	}

	public function test_malformed_metadata_and_a_doctype_are_not_advertised_and_expand_nothing(): void {
		$this->paste( '<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata"><md:IDPSSODescriptor>' );
		$this->assertSame( 'unreadable_metadata', soap_logout_advertisement()['reason'] );

		$canary = 'XXE_CANARY_' . uniqid();
		$this->reset_filters();
		$this->paste( '<?xml version="1.0"?><!DOCTYPE md:EntityDescriptor [ <!ENTITY x "' . $canary . '"> ]>' . self::metadata( self::soap_slo( 'https://idp.example.gov/&x;' ) ) );

		$found = soap_logout_advertisement();

		$this->assertFalse( $found['advertised'], 'a DOCTYPE is refused outright, as php-saml refuses it' );
		$this->assertStringNotContainsString( $canary, json_encode( $found ) );
	}

	public function test_settings_only_config_has_no_metadata_to_read(): void {
		putenv( 'VIP_SAML_IDP_ENTITY_ID=https://idp.example.gov/metadata' );
		putenv( 'VIP_SAML_IDP_SSO_URL=https://idp.example.gov/sso' );
		putenv( 'VIP_SAML_IDP_CERT=MIIB' );
		putenv( 'VIP_SAML_IDP_SLO_URL=https://idp.example.gov/slo' );

		// With the plugin's own carrier document (production registers it).
		add_filter( 'wpsimplesaml_idp_metadata_xml', 'WPVIP\\SSO\\Config\\idp_metadata_xml', \WPVIP\SSO\Config\IDP_METADATA_XML_PRIORITY );

		$found = soap_logout_advertisement();

		$this->assertFalse( $found['advertised'] );
		$this->assertSame( 'settings_only', $found['reason'], 'the built document lists an HTTP-Redirect service only' );

		// And without it.
		$this->reset_filters();

		$this->assertSame( 'settings_only', soap_logout_advertisement()['reason'] );
	}

	public function test_no_metadata_at_all_is_not_advertised(): void {
		$found = soap_logout_advertisement();

		$this->assertSame( [ 'advertised' => false, 'source' => '', 'reason' => 'no_metadata' ], $found );
	}

	// --- per-site vs network resolution ------------------------------------

	public function test_per_site_mode_each_site_follows_its_own_metadata_with_no_blog_switch(): void {
		$GLOBALS['__wp_is_multisite'] = true;
		$GLOBALS['__wp_option_rows']  = [
			1 => [ 'sso_idp_metadata' => [ 'value' => self::metadata( self::soap_slo() ) ] ],
			2 => [ 'sso_idp_metadata' => [ 'value' => self::metadata( self::redirect_slo() ) ] ],
		];
		$before = $GLOBALS['__wp_switch_count'] ?? 0;

		try {
			$this->assertTrue( soap_logout_advertisement()['advertised'], 'site 1 lists SOAP' );

			$GLOBALS['__wp_current_blog'] = 2;
			$this->assertSame( 'no_soap_binding', soap_logout_advertisement()['reason'], 'site 2 does not, though site 1 does' );

			$GLOBALS['__wp_current_blog'] = 3;
			$this->assertSame( 'no_metadata', soap_logout_advertisement()['reason'], 'site 3 has none' );

			$this->assertSame( $before, $GLOBALS['__wp_switch_count'] ?? 0, 'zero switch_to_blog calls (R6-01)' );
		} finally {
			$GLOBALS['__wp_current_blog'] = 1;
			$GLOBALS['__wp_blog_stack']   = [];
			$GLOBALS['__wp_is_multisite'] = false;
		}
	}

	public function test_network_mode_every_site_follows_the_network_metadata_with_no_blog_switch(): void {
		$GLOBALS['__wp_is_multisite']                      = true;
		$GLOBALS['__wp_site_options']['sso_idp_metadata'] = self::metadata( self::soap_slo() );
		// A site-level value is ignored in network mode.
		$GLOBALS['__wp_option_rows'] = [ 2 => [ 'sso_idp_metadata' => [ 'value' => self::metadata( self::redirect_slo() ) ] ] ];
		add_filter( 'wpsimplesaml_network_activated', '__return_true', 10 );
		$before = $GLOBALS['__wp_switch_count'] ?? 0;

		try {
			$this->assertTrue( soap_logout_advertisement()['advertised'] );

			$GLOBALS['__wp_current_blog'] = 2;
			$this->assertTrue( soap_logout_advertisement()['advertised'], 'a sub-site follows the network, not its own option' );

			$GLOBALS['__wp_site_options']['sso_idp_metadata'] = self::metadata( self::redirect_slo() );
			$this->assertSame( 'no_soap_binding', soap_logout_advertisement()['reason'], 'and flips with it' );

			$this->assertSame( $before, $GLOBALS['__wp_switch_count'] ?? 0, 'zero switch_to_blog calls (R6-01)' );
		} finally {
			$GLOBALS['__wp_current_blog'] = 1;
			$GLOBALS['__wp_blog_stack']   = [];
			$GLOBALS['__wp_is_multisite'] = false;
		}
	}

	public function test_pasted_metadata_without_soap_is_labeled_from_the_document_even_with_settings_set(): void {
		putenv( 'VIP_SAML_IDP_ENTITY_ID=https://idp.example.gov/metadata' );
		putenv( 'VIP_SAML_IDP_SSO_URL=https://idp.example.gov/sso' );
		putenv( 'VIP_SAML_IDP_CERT=MIIB' );
		$this->paste( self::metadata( self::redirect_slo() ) );

		$found = soap_logout_advertisement();

		$this->assertFalse( $found['advertised'] );
		$this->assertSame( 'no_soap_binding', $found['reason'], 'R6-02: a document exists and lacks SOAP; not settings_only' );
		$this->assertSame( 'metadata XML', $found['source'] );
	}

	// --- the whole filter chain (R7-01, R7-02) -----------------------------

	public function test_a_customer_callback_supplying_soap_metadata_is_advertised(): void {
		add_filter( 'wpsimplesaml_idp_metadata_xml', fn() => self::metadata( self::soap_slo() ), 20 );

		$this->assertTrue( soap_logout_advertisement()['advertised'] );
	}

	public function test_a_later_callback_replacing_pasted_soap_metadata_with_a_non_soap_document_is_not_advertised(): void {
		$this->paste( self::metadata( self::soap_slo() ) );
		add_filter( 'wpsimplesaml_idp_metadata_xml', fn() => self::metadata( self::redirect_slo() ), 20 );

		$found = soap_logout_advertisement();

		$this->assertFalse( $found['advertised'], 'the gate judges the document upstream will parse' );
		$this->assertSame( 'no_soap_binding', $found['reason'] );
	}

	public function test_a_later_callback_sees_the_pasted_document_as_it_would_from_upstream(): void {
		$this->paste( self::metadata( self::soap_slo() ) );
		$seen = null;
		add_filter( 'wpsimplesaml_idp_metadata_xml', function ( $xml ) use ( &$seen ) {
			$seen = $xml;
			return $xml;
		}, 20 );

		soap_logout_advertisement();

		$this->assertSame( self::metadata( self::soap_slo() ), $seen );
	}

	public function test_leading_whitespace_before_the_xml_declaration_is_trimmed_as_upstream_does(): void {
		$this->paste( "\n \t" . '<?xml version="1.0"?>' . self::metadata( self::soap_slo() ) . "\n" );

		$this->assertTrue( soap_logout_advertisement()['advertised'] );
	}

	public function test_the_upstream_paste_box_is_not_run_and_no_blog_is_switched_on_a_multisite(): void {
		$GLOBALS['__wp_is_multisite'] = true;
		$this->paste( self::metadata( self::soap_slo() ) );
		$before = $GLOBALS['__wp_switch_count'] ?? 0;

		try {
			$this->assertTrue( soap_logout_advertisement()['advertised'] );
			$this->assertSame( $before, $GLOBALS['__wp_switch_count'] ?? 0, 'upstream\'s switching callback never ran (R6-01)' );

			// Control: the stub does switch when it does run.
			apply_filters( 'wpsimplesaml_idp_metadata_xml', '' );
			$this->assertSame( $before + 1, $GLOBALS['__wp_switch_count'] ?? 0, 'the stub switches like upstream' );
		} finally {
			$GLOBALS['__wp_is_multisite'] = false;
			$GLOBALS['__wp_blog_stack']   = [];
		}
	}

	public function test_upstreams_callback_is_back_where_it_was_after_the_call_and_after_a_throw(): void {
		add_filter( 'wpsimplesaml_idp_metadata_xml', fn() => self::metadata( self::redirect_slo() ), 5 );
		$upstream = 'HumanMade\\SimpleSaml\\Admin\\get_config_from_db';

		soap_logout_advertisement();

		$this->assertSame( 10, has_filter( 'wpsimplesaml_idp_metadata_xml', $upstream ) );
		$this->assertSame( 1, count( array_filter( $GLOBALS['__wp_filters']['wpsimplesaml_idp_metadata_xml'][10], fn( $c ) => $c === $upstream ) ), 'once, not duplicated' );
		$this->assertCount( 1, $GLOBALS['__wp_filters']['wpsimplesaml_idp_metadata_xml'][10], 'the direct reader is gone' );

		add_filter( 'wpsimplesaml_idp_metadata_xml', function () {
			throw new \RuntimeException( 'customer callback failed' );
		}, 20 );

		try {
			soap_logout_advertisement();
			$this->fail( 'the exception propagates (fails closed)' );
		} catch ( \RuntimeException $e ) {
			$this->assertSame( 'customer callback failed', $e->getMessage() );
		}

		$this->assertSame( 10, has_filter( 'wpsimplesaml_idp_metadata_xml', $upstream ), 'restored after a throw' );
		$this->assertCount( 1, $GLOBALS['__wp_filters']['wpsimplesaml_idp_metadata_xml'][10] );
	}

	public function test_upstreams_callback_is_not_added_when_it_was_never_hooked(): void {
		$GLOBALS['__wp_filters'] = [];
		$this->paste( self::metadata( self::soap_slo() ) );

		soap_logout_advertisement();

		$this->assertFalse( has_filter( 'wpsimplesaml_idp_metadata_xml', 'HumanMade\\SimpleSaml\\Admin\\get_config_from_db' ) );
		$this->assertSame( [], $GLOBALS['__wp_filters']['wpsimplesaml_idp_metadata_xml'] ?? [] );
	}

	// --- verify 0.12.1 r3 V3-02: the plugin's callback at 11, after upstream's ---

	/**
	 * The direct-reader swap (R6-01, R7-01, R8-01) with the plugin's callback
	 * one priority later: the gate still reads the document the trust root
	 * reads. A pasted document the parser cannot read, with complete IdP
	 * settings, is the carrier at both, so the gate says settings_only and
	 * does not try to read the broken text.
	 */
	public function test_broken_pasted_metadata_with_complete_idp_settings_is_settings_only_for_the_gate_as_for_the_trust_root(): void {
		$this->use_wp_hook_model_with_the_plugins_callback();
		$this->complete_idp_settings();
		$this->paste( 'this is not <metadata' );
		$before = $this->callbacks();

		$trust_root = (string) self::audit_free( static fn() => apply_filters( self::HOOK, '' ) );
		$gate       = self::audit_free( static fn() => soap_logout_advertisement() );

		$this->assertSame( \WPVIP\SSO\Config\build_idp_metadata_xml( \WPVIP\SSO\Config\idp_from_env() ), $trust_root, 'control: sign-in parses the carrier, not the stored text' );
		$this->assertFalse( $gate['advertised'] );
		$this->assertSame( 'settings_only', $gate['reason'], 'the gate judges the same document' );
		$this->assertSame( $before, $this->callbacks(), 'and the registry is as it was' );
	}

	public function test_a_late_priority_10_callback_still_decides_for_both_with_the_plugins_callback_after_it(): void {
		$this->use_wp_hook_model_with_the_plugins_callback();
		$this->complete_idp_settings();
		$this->paste( self::metadata( self::redirect_slo() ) );
		$customer = self::metadata( self::soap_slo() );
		add_filter( self::HOOK, static fn() => $customer, 10 ); // after upstream, as a theme or init callback (R8-01).

		$trust_root = \WPVIP\SSO\Config\soap_advertisement_from_xml( trim( (string) apply_filters( self::HOOK, '' ) ), 'metadata XML' );
		$gate       = soap_logout_advertisement();

		$this->assertTrue( $trust_root['advertised'], 'control: a document that parses passes the plugin\'s callback unchanged' );
		$this->assertSame( $trust_root['advertised'], $gate['advertised'] );
		$this->assertSame( 'advertised', $gate['reason'] );
	}

	public function test_pasted_metadata_that_parses_is_still_the_document_with_complete_idp_settings(): void {
		$this->use_wp_hook_model_with_the_plugins_callback();
		$this->complete_idp_settings();
		$this->paste( self::metadata( self::soap_slo() ) );

		$gate = soap_logout_advertisement();

		$this->assertTrue( $gate['advertised'], 'the paste keeps supplying the SOAP listing; the settings only name the IdP' );
		$this->assertSame( self::metadata( self::soap_slo() ), apply_filters( self::HOOK, '' ) );
	}

	/** Run with the audit line the set-aside writes kept out of the test output. */
	private static function audit_free( callable $run ) {
		$log      = (string) tempnam( sys_get_temp_dir(), 'vip-sso-log' );
		$previous = ini_set( 'error_log', $log );

		try {
			return $run();
		} finally {
			ini_set( 'error_log', (string) $previous );
			unlink( $log );
		}
	}

	// --- R8-01: the swap keeps upstream's place in the chain ------------------

	public function test_a_late_priority_10_callback_that_ignores_its_input_wins_over_the_paste_as_it_does_for_upstream_soap_pasted_none_in_filter(): void {
		$this->use_wp_hook_model();
		$this->paste( self::metadata( self::soap_slo() ) );
		$customer = self::metadata( self::redirect_slo() );
		add_filter( self::HOOK, static fn() => $customer, 10 ); // after upstream, as a theme or init callback.

		$trust_root = \WPVIP\SSO\Config\soap_advertisement_from_xml( trim( (string) apply_filters( self::HOOK, '' ) ), 'metadata XML' );
		$gate       = soap_logout_advertisement();

		$this->assertFalse( $trust_root['advertised'], 'control: upstream\'s own chain yields the customer\'s document' );
		$this->assertSame( $trust_root['advertised'], $gate['advertised'] );
		$this->assertSame( 'no_soap_binding', $gate['reason'] );
	}

	public function test_a_late_priority_10_callback_that_ignores_its_input_wins_over_the_paste_as_it_does_for_upstream_non_soap_pasted_soap_in_filter(): void {
		$this->use_wp_hook_model();
		$this->paste( self::metadata( self::redirect_slo() ) );
		$customer = self::metadata( self::soap_slo() );
		add_filter( self::HOOK, static fn() => $customer, 10 );

		$trust_root = \WPVIP\SSO\Config\soap_advertisement_from_xml( trim( (string) apply_filters( self::HOOK, '' ) ), 'metadata XML' );
		$gate       = soap_logout_advertisement();

		$this->assertTrue( $trust_root['advertised'], 'control: upstream\'s own chain yields the customer\'s document' );
		$this->assertTrue( $gate['advertised'], 'back-channel logout is not lost' );
		$this->assertSame( 'advertised', $gate['reason'] );
	}

	public function test_upstreams_chain_after_the_gate_yields_the_document_it_did_before_the_gate(): void {
		$this->use_wp_hook_model();
		$this->paste( self::metadata( self::soap_slo() ) );
		$customer = self::metadata( self::redirect_slo() );
		add_filter( self::HOOK, static fn() => $customer, 10 );

		$before = apply_filters( self::HOOK, '' );
		soap_logout_advertisement();
		$after = apply_filters( self::HOOK, '' );

		$this->assertSame( $customer, $before );
		$this->assertSame( $before, $after, 'the trust root built later in the request is unchanged' );
	}

	public function test_the_callbacks_at_the_priority_are_byte_identical_before_and_after_the_call_and_after_a_throw(): void {
		$this->use_wp_hook_model();
		$this->paste( self::metadata( self::soap_slo() ) );
		add_filter( self::HOOK, static fn( $xml ) => $xml, 10 );
		add_filter( self::HOOK, static fn( $xml ) => $xml, 5 );
		$before = $this->callbacks();

		soap_logout_advertisement();

		$this->assertSame( $before, $this->callbacks(), 'same keys, same order, same functions' );
		$this->assertSame( array_keys( $before[10] ), array_keys( $this->callbacks()[10] ) );
		$this->assertSame( self::UPSTREAM, array_values( $this->callbacks()[10] )[1]['function'], 'upstream keeps its place, second at priority 10' );

		add_filter( self::HOOK, static function () {
			throw new \RuntimeException( 'customer callback failed' );
		}, 10 );
		$before = $this->callbacks();

		try {
			soap_logout_advertisement();
			$this->fail( 'the exception propagates (fails closed)' );
		} catch ( \RuntimeException $e ) {
			$this->assertSame( 'customer callback failed', $e->getMessage() );
		}

		$this->assertSame( $before, $this->callbacks(), 'restored in place after a throw' );
		$this->assertSame( 10, has_filter( self::HOOK, self::UPSTREAM ) );
	}

	public function test_the_direct_reader_stands_at_upstreams_position_while_the_chain_runs(): void {
		$this->use_wp_hook_model();
		$this->paste( self::metadata( self::soap_slo() ) );

		// V1-01: telling "a closure" from "not a closure" cannot separate the
		// direct reader from a customer's closure, and on the old remove-and-add
		// order the customer's closure was the second entry too. Identify each
		// entry by its registry key and compare the function by identity.
		$customer = null;
		$seen     = null;
		$customer = function () use ( &$seen, &$customer ) {
			$seen = [
				'keys'      => array_keys( $this->callbacks()[10] ),
				'functions' => array_map( static fn( $entry ) => $entry['function'], $this->callbacks()[10] ),
				'customer'  => $customer,
			];

			return '';
		};
		add_filter( self::HOOK, $customer, 10 );

		$before       = $this->callbacks();
		$keys         = array_keys( $before[10] );
		$upstream_key = $keys[1];

		$this->assertSame( self::UPSTREAM, $before[10][ $upstream_key ]['function'], 'before the gate, upstream stands second' );
		$this->assertCount( 3, $keys, 'carrier, upstream, customer' );

		soap_logout_advertisement();

		$this->assertIsArray( $seen, 'the customer callback ran inside the chain' );
		$this->assertSame( $keys, $seen['keys'], 'same keys in the same order while the chain runs: nothing added, nothing moved' );

		$reader = $seen['functions'][ $upstream_key ];

		$this->assertInstanceOf( \Closure::class, $reader, 'upstream\'s key now holds the direct reader' );
		$this->assertNotSame( self::UPSTREAM, $reader, 'upstream\'s own callback is not what ran' );
		$this->assertNotSame( $seen['customer'], $reader, 'and it is not the customer\'s closure' );
		$this->assertSame( $seen['customer'], $seen['functions'][ $keys[2] ], 'the customer\'s closure keeps its own key, after the reader' );
		$this->assertSame( self::UPSTREAM, $this->callbacks()[10][ $upstream_key ]['function'], 'restored afterwards' );
	}

	public function test_a_re_entrant_application_of_the_filter_from_a_customer_callback_still_works(): void {
		$this->use_wp_hook_model();
		$this->paste( self::metadata( self::soap_slo() ) );
		$inner  = null;
		$nested = false;
		add_filter( self::HOOK, function ( $xml ) use ( &$inner, &$nested ) {
			if ( ! $nested ) {
				$nested = true;
				$inner  = apply_filters( self::HOOK, '' ); // a nested gate-style application.
				$this->assertTrue( soap_logout_advertisement()['advertised'], 'a nested gate call' );
			}
			return $xml;
		}, 20 );
		$before = $this->callbacks();

		$found = soap_logout_advertisement();

		$this->assertTrue( $found['advertised'] );
		$this->assertSame( self::metadata( self::soap_slo() ), $inner, 'the nested call sees the same document' );
		$this->assertSame( $before, $this->callbacks(), 'one restore, no duplicate and no loss' );
	}

	public function test_no_blog_is_switched_and_upstreams_callback_never_runs_with_the_registry_model(): void {
		$this->use_wp_hook_model();
		$GLOBALS['__wp_is_multisite'] = true;
		$this->paste( self::metadata( self::soap_slo() ) );
		$before = $GLOBALS['__wp_switch_count'] ?? 0;

		try {
			$this->assertTrue( soap_logout_advertisement()['advertised'] );
			$this->assertSame( $before, $GLOBALS['__wp_switch_count'] ?? 0 );
		} finally {
			$GLOBALS['__wp_is_multisite'] = false;
			$GLOBALS['__wp_blog_stack']   = [];
		}
	}

	public function test_nothing_changes_with_the_registry_model_when_upstreams_callback_was_never_hooked(): void {
		$this->use_wp_hook_model();
		$GLOBALS['wp_filter'][ self::HOOK ] = new VipSsoTestWpHook();
		$this->paste( self::metadata( self::soap_slo() ) );

		soap_logout_advertisement();

		$this->assertSame( [], $this->callbacks() );
		$this->assertFalse( has_filter( self::HOOK, self::UPSTREAM ) );
	}

	// --- the gate ----------------------------------------------------------

	public function test_a_soap_post_to_a_site_that_does_not_advertise_it_gets_the_uniform_refusal_before_any_parse(): void {
		$this->paste( self::metadata( self::redirect_slo() ) );

		// An entity bomb and no real message: if anything parsed it, the
		// parse would log slo_request_rejected (malformed_xml/no_message).
		$envelope = '<?xml version="1.0"?><!DOCTYPE soap:Envelope [ <!ENTITY a "aaaa"> ]><soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body>&a;&a;&a;</soap:Body></soap:Envelope>';

		[ $status, $body ] = dispatch_soap_logout( null, $envelope );

		$this->assertSame( 400, $status );
		$this->assertStringContainsString( '<faultcode>soap:Client</faultcode>', $body );
		$this->assertStringContainsString( SOAP_LOGOUT_REFUSED, $body );

		$this->assertSame( [ [ 'event' => 'slo_rejected', 'reason' => 'soap_not_advertised', 'metadata' => 'no_soap_binding' ] ], $this->audit(), 'exactly one audit line, and no parse-stage line' );
	}

	public function test_the_refusal_is_byte_identical_to_a_parse_stage_refusal(): void {
		$this->paste( self::metadata( self::soap_slo() ) );
		$parsed = dispatch_soap_logout( null, '' ); // advertised: reaches the parse, refuses no_message.

		$this->reset_filters();
		$this->paste( self::metadata( self::redirect_slo() ) );
		$gated = dispatch_soap_logout( null, '' );

		$this->assertSame( $parsed, $gated, 'a caller cannot tell the gate from any other refusal' );
	}

	public function test_an_advertising_site_handles_the_post_exactly_as_before(): void {
		$this->paste( self::metadata( self::soap_slo() ) );

		$result = dispatch_soap_logout( null, '' );

		$this->assertSame( process_soap_logout( null, '' ), $result );
		$this->assertSame( [], $this->audit_events( 'slo_rejected' ), 'the gate logged nothing' );
		$this->assertNotEmpty( $this->audit_events( 'slo_request_rejected' ), 'the request reached the parse stage' );
	}

	public function test_the_flag_is_read_only_by_the_soap_branch_and_preflight(): void {
		$callers = [];

		foreach ( glob( __DIR__ . '/../src/*.php' ) as $file ) {
			$source = (string) file_get_contents( $file );

			if ( false !== strpos( $source, 'soap_logout_advertisement(' ) ) {
				$callers[] = basename( $file );
			}
		}

		sort( $callers );

		$this->assertSame( [ 'config.php', 'preflight.php', 'security.php' ], $callers, 'sign-in, front-channel logout and the config filters never read it' );

		$security = (string) file_get_contents( __DIR__ . '/../src/security.php' );

		$this->assertSame( 1, substr_count( $security, 'soap_logout_advertisement()' ), 'one call in security.php (dispatch_soap_logout)' );
		$this->assertLessThan(
			strpos( $security, 'return process_soap_logout( $auth, $envelope );' ),
			strpos( $security, '$advertised = soap_logout_advertisement();' ),
			'policy before parsing'
		);
	}

	public function test_action_sls_still_dispatches_on_the_cheap_envelope_marker_and_the_redirect_path_is_untouched(): void {
		$security = (string) file_get_contents( __DIR__ . '/../src/security.php' );

		$this->assertMatchesRegularExpression( '/function action_sls\(\) \{.*?stripos\( \(string\) \$raw_body, \':Envelope\' \).*?action_sls_soap\( \$auth, \(string\) \$raw_body \);.*?action_sls_redirect\( \$auth \);/s', $security );
		preg_match( '/function action_sls_redirect\(.*?\n}\n/s', $security, $redirect );

		$this->assertNotEmpty( $redirect, 'the front-channel function was found' );
		$this->assertStringNotContainsString( 'soap', strtolower( $redirect[0] ), 'front-channel logout never touches the SOAP gate' );
	}
}
