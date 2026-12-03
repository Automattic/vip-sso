<?php
/**
 * The two ends of a sign-in build from the same configuration when a
 * metadata document cannot be parsed and a complete set of VIP_SAML_IDP_*
 * settings names the identity provider (PA-vip-sso-158, verify 0.12.1 r2
 * V2-04).
 *
 * THE TRACE. /sso/login builds its php-saml instance through the
 * `wpsimplesaml_config` chain: upstream's Admin\get_config() at 10, then
 * Config\finalize() at 20. /sso/verify uses that same instance, but
 * upstream's process_response() first calls Admin\get_config() directly and
 * refuses the response (`invalid-config`) when that returns a WP_Error. On
 * 0.12.0 and on 382f3a3, broken pasted metadata made upstream's builder
 * return a WP_Error, finalize() fell back to the settings, the login end got
 * a config and redirected to the IdP, and the verify end refused every
 * response. Both ends are driven here with upstream's real builder (not a
 * value stub), and the chain is registered by the two real bootstrap
 * functions in production's order (hook_the_chain()).
 *
 * Each test runs in its own process: upstream's admin file cannot share one
 * with tests/shims/upstream-paste-box.php.
 */

use PHPUnit\Framework\TestCase;

use function WPVIP\SSO\Config\build_idp_metadata_xml;
use function WPVIP\SSO\Config\idp_from_env;
use function WPVIP\SSO\Config\idp_metadata_xml;
use function WPVIP\SSO\Config\idp_metadata_xml_path;

class EnvFallbackAgreementTest extends TestCase {

	private const ENV_KEYS = [
		'VIP_SAML_IDP_ENTITY_ID',
		'VIP_SAML_IDP_SSO_URL',
		'VIP_SAML_IDP_CERT',
		'VIP_SAML_IDP_METADATA_XML_PATH',
		'VIP_SAML_KILL_SWITCH',
	];

	private const BROKEN = 'this is not <metadata';

	private string $log       = '';
	private $previous_log     = false;
	private array $temp_files = [];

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
		$GLOBALS['vip_sso_config_audit_logged'] = [];
	}

	protected function tearDown(): void {
		ini_set( 'error_log', (string) $this->previous_log );

		foreach ( array_merge( [ $this->log ], $this->temp_files ) as $file ) {
			if ( $file && file_exists( $file ) ) {
				unlink( $file );
			}
		}

		foreach ( self::ENV_KEYS as $key ) {
			putenv( $key );
		}
	}

	private function configure_idp_settings(): void {
		putenv( 'VIP_SAML_IDP_ENTITY_ID=https://idp.example.gov/metadata' );
		putenv( 'VIP_SAML_IDP_SSO_URL=https://idp.example.gov/sso' );
		putenv( 'VIP_SAML_IDP_CERT=MIICtestcert' );
	}

	/**
	 * The chain in the order production registers it (verify 0.12.1 r3
	 * V3-02): vip-sso.php calls the plugin's bootstrap() while it loads, and
	 * upstream adds its builder and its paste-box callback later, on
	 * `plugins_loaded` (Admin\admin_bootstrap()). Both are the real
	 * functions, so the priorities and the order are production's, not this
	 * test's: upstream's paste-box callback is registered after the plugin's
	 * and, at an equal priority, would run after it.
	 */
	private function hook_the_chain(): void {
		require_once __DIR__ . '/shims/upstream-admin-real.php';

		\WPVIP\SSO\bootstrap();
		\HumanMade\SimpleSaml\Admin\admin_bootstrap();
	}

	/** What upstream's instance() builds its Auth from: the /sso/login end. */
	private function login_end() {
		return apply_filters( 'wpsimplesaml_config', [] );
	}

	/** What upstream's process_response() checks before it reads the response: the /sso/verify end. */
	private function verify_end() {
		// A document the parser cannot read is the case under test; keep
		// libxml's warning about it out of PHPUnit's way.
		$previous = libxml_use_internal_errors( true );

		try {
			return \HumanMade\SimpleSaml\Admin\get_config();
		} finally {
			libxml_clear_errors();
			libxml_use_internal_errors( $previous );
		}
	}

	private function audit_lines( string $event ): array {
		$lines = file( $this->log, FILE_IGNORE_NEW_LINES ) ?: [];

		return array_values( array_filter( $lines, fn( $l ) => false !== strpos( $l, '"' . $event . '"' ) ) );
	}

	private function broken_file(): string {
		$file = (string) tempnam( sys_get_temp_dir(), 'idp' );
		file_put_contents( $file, self::BROKEN );
		$this->temp_files[] = $file;

		return $file;
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_broken_pasted_metadata_with_complete_idp_settings_gives_both_ends_the_same_config(): void {
		$this->configure_idp_settings();
		$GLOBALS['__wp_options']['sso_idp_metadata'] = self::BROKEN;
		$this->hook_the_chain();

		$login  = $this->login_end();
		$verify = $this->verify_end();

		$this->assertIsArray( $login, '/sso/login has a config and redirects to the IdP' );
		$this->assertFalse( is_wp_error( $verify ), '/sso/verify must not refuse every response as invalid_config' );
		$this->assertIsArray( $verify );

		// One IdP at both ends, and it is the one the settings name.
		$this->assertSame( idp_from_env(), $login['idp'] );
		$this->assertSame( $login['idp'], $verify['idp'] );

		// One ACS URL at both ends: upstream takes the Destination host from the verify end's.
		$this->assertSame( 'https://example.com/sso/verify', $login['sp']['assertionConsumerService']['url'] );
		$this->assertSame( $login['sp']['assertionConsumerService']['url'], $verify['sp']['assertionConsumerService']['url'] );
		$this->assertSame( $login['sp']['entityId'], $verify['sp']['entityId'] );
	}

	/**
	 * The order itself: the plugin's callback is registered first and still
	 * decides after upstream's paste box, so a stored document reaches it.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_the_plugins_metadata_callback_runs_after_upstreams_paste_box(): void {
		$this->configure_idp_settings();
		$GLOBALS['__wp_options']['sso_idp_metadata'] = self::BROKEN;
		$this->hook_the_chain();

		$upstream = has_filter( 'wpsimplesaml_idp_metadata_xml', 'HumanMade\\SimpleSaml\\Admin\\get_config_from_db' );
		$plugin   = has_filter( 'wpsimplesaml_idp_metadata_xml', 'WPVIP\\SSO\\Config\\idp_metadata_xml' );

		$this->assertSame( 10, $upstream, 'upstream adds its paste box at the default priority' );
		$this->assertSame( \WPVIP\SSO\Config\IDP_METADATA_XML_PRIORITY, $plugin );
		$this->assertGreaterThan( $upstream, $plugin, 'the plugin decides after upstream' );

		$previous = libxml_use_internal_errors( true );
		$xml      = apply_filters( 'wpsimplesaml_idp_metadata_xml', '' );
		libxml_clear_errors();
		libxml_use_internal_errors( $previous );

		$this->assertSame( build_idp_metadata_xml( idp_from_env() ), $xml, 'the carrier, not the stored document, is what upstream parses' );
	}

	/**
	 * The fallback is not a softer path: the config the login end gets went
	 * through harden() like any other.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_the_config_built_past_a_broken_document_is_hardened(): void {
		$this->configure_idp_settings();
		$GLOBALS['__wp_options']['sso_idp_metadata'] = self::BROKEN;
		$this->hook_the_chain();

		$login = $this->login_end();

		$this->assertTrue( $login['strict'] );
		$this->assertFalse( $login['debug'] );
		$this->assertFalse( $login['security']['wantAssertionsSigned'], 'the covering default (PA-vip-sso-177)' );
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_the_document_set_aside_is_audited_once_by_option_name_only(): void {
		$this->configure_idp_settings();
		$GLOBALS['__wp_options']['sso_idp_metadata'] = self::BROKEN;
		$this->hook_the_chain();

		$this->login_end();
		$this->verify_end();
		$this->login_end();

		$lines = $this->audit_lines( 'config_value_ignored' );

		$this->assertCount( 1, $lines );
		$this->assertStringContainsString( 'vip-sso audit {"event":"config_value_ignored","name":"sso_idp_metadata"}', $lines[0] );
		$this->assertStringNotContainsString( 'not <metadata', implode( "\n", file( $this->log ) ?: [] ), 'never the document' );
	}

	/**
	 * Without complete IdP settings nothing takes the broken document's
	 * place: both ends refuse, as before.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_broken_pasted_metadata_without_idp_settings_refuses_at_both_ends(): void {
		$GLOBALS['__wp_options']['sso_idp_metadata'] = self::BROKEN;
		$this->hook_the_chain();

		$previous = libxml_use_internal_errors( true );
		$login    = $this->login_end();
		libxml_clear_errors();
		libxml_use_internal_errors( $previous );

		$this->assertTrue( empty( $login ) || is_wp_error( $login ), '/sso/login has no config: upstream answers "Invalid SSO settings"' );
		$this->assertTrue( is_wp_error( $this->verify_end() ) );
		$this->assertSame( self::BROKEN, idp_metadata_xml( self::BROKEN ), 'the document is passed on untouched' );
		$this->assertSame( [], $this->audit_lines( 'config_value_ignored' ) );
	}

	/**
	 * A partly configured IdP (no certificate) is not a complete set.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_incomplete_idp_settings_do_not_replace_a_broken_document(): void {
		putenv( 'VIP_SAML_IDP_ENTITY_ID=https://idp.example.gov/metadata' );
		putenv( 'VIP_SAML_IDP_SSO_URL=https://idp.example.gov/sso' );

		$this->assertSame( self::BROKEN, idp_metadata_xml( self::BROKEN ) );
	}

	/**
	 * A document that parses is never replaced: pasted metadata keeps
	 * supplying what the settings do not (a single logout service, the SOAP
	 * advertisement), with or without an IDPSSODescriptor in it.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_a_document_that_parses_is_passed_on_untouched(): void {
		$this->configure_idp_settings();

		$other = str_replace( 'idp.example.gov', 'other-idp.example.org', build_idp_metadata_xml( idp_from_env() ) );

		$this->assertSame( $other, idp_metadata_xml( $other ) );
		$this->assertSame( '<x/>', idp_metadata_xml( '<x/>' ) );
		$this->assertSame( [], $this->audit_lines( 'config_value_ignored' ) );
	}

	/**
	 * The same state from a metadata file: VIP_SAML_IDP_METADATA_XML_PATH
	 * points at a file the parser cannot read.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_a_broken_metadata_file_with_complete_idp_settings_gives_both_ends_the_same_config(): void {
		$this->configure_idp_settings();
		$file = $this->broken_file();
		putenv( 'VIP_SAML_IDP_METADATA_XML_PATH=' . $file );
		$this->hook_the_chain();

		$this->assertSame( '', idp_metadata_xml_path( '' ), 'the file is not offered to upstream' );
		$this->assertSame( build_idp_metadata_xml( idp_from_env() ), idp_metadata_xml( '' ), 'the carrier takes its place' );

		$login  = $this->login_end();
		$verify = $this->verify_end();

		$this->assertIsArray( $login );
		$this->assertIsArray( $verify, '/sso/verify must not refuse every response as invalid_config' );
		$this->assertSame( idp_from_env(), $login['idp'] );
		$this->assertSame( $login['idp'], $verify['idp'] );
		$this->assertSame( $login['sp']['assertionConsumerService']['url'], $verify['sp']['assertionConsumerService']['url'] );

		$lines = $this->audit_lines( 'config_value_ignored' );
		$this->assertCount( 1, $lines );
		$this->assertStringContainsString( '"name":"VIP_SAML_IDP_METADATA_XML_PATH"', $lines[0] );
		$this->assertStringNotContainsString( $file, $lines[0], 'never the path' );
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_a_broken_metadata_file_without_idp_settings_is_still_offered_to_upstream(): void {
		$file = $this->broken_file();
		putenv( 'VIP_SAML_IDP_METADATA_XML_PATH=' . $file );

		$this->assertSame( $file, idp_metadata_xml_path( '' ) );
		$this->assertSame( '', idp_metadata_xml( '' ) );
	}

	// --- preflight says so (0.12.1 fix batch 2 reconcile) ----------------------

	/** The `config` check of a preflight run over the real chain. */
	private function config_check(): array {
		// php-saml refuses the placeholder certificate for other reasons; the
		// warning under test is about the document, so the config is given a
		// certificate php-saml can read.
		$pkey = openssl_pkey_new( [ 'private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA ] );
		openssl_x509_export( openssl_csr_sign( openssl_csr_new( [ 'CN' => 'env-fallback' ], $pkey ), null, $pkey, 365 ), $pem );
		putenv( 'VIP_SAML_IDP_CERT=' . implode( '', array_filter( explode( "\n", $pem ), fn( $l ) => false === strpos( $l, '-----' ) ) ) );

		return \WPVIP\SSO\Preflight\check_config( \WPVIP\SSO\Preflight\build_config() );
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_preflight_warns_that_broken_pasted_metadata_was_set_aside(): void {
		$this->configure_idp_settings();
		$GLOBALS['__wp_options']['sso_idp_metadata'] = self::BROKEN;
		$this->hook_the_chain();

		$check = $this->config_check();

		$this->assertSame( 'warn', $check['status'], $check['message'] );
		$this->assertSame(
			'The IdP metadata saved on the settings screen (sso_idp_metadata) could not be parsed as IdP metadata, so it is set aside and a config_value_ignored audit line is written. SSO works from the VIP_SAML_IDP_* settings, which are complete. Fix or remove the broken document: without those settings, sign-in would stop.',
			$check['message']
		);
		$this->assertSame( [ 'sso_idp_metadata' ], $check['detail']['metadata_set_aside'] );
		$this->assertStringNotContainsString( 'not <metadata', (string) json_encode( $check ), 'never the document' );
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_preflight_warns_that_a_broken_metadata_file_was_set_aside_by_setting_name_only(): void {
		$this->configure_idp_settings();
		$file = $this->broken_file();
		putenv( 'VIP_SAML_IDP_METADATA_XML_PATH=' . $file );
		$this->hook_the_chain();

		$check = $this->config_check();

		$this->assertSame( 'warn', $check['status'], $check['message'] );
		$this->assertStringStartsWith( 'The file VIP_SAML_IDP_METADATA_XML_PATH points at could not be parsed as IdP metadata, so it is set aside', $check['message'] );
		$this->assertSame( [ 'VIP_SAML_IDP_METADATA_XML_PATH' ], $check['detail']['metadata_set_aside'] );
		$this->assertStringNotContainsString( $file, (string) json_encode( $check, JSON_UNESCAPED_SLASHES ), 'never the path' );
		$this->assertStringNotContainsString( 'not <metadata', (string) json_encode( $check ), 'never the content' );
	}

	/**
	 * Controls: a document that parses, and no document at all, pass; and a
	 * second run in the same process after the document was fixed no longer
	 * warns (a long-running WP-CLI command).
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_preflight_does_not_warn_when_nothing_was_set_aside(): void {
		$this->configure_idp_settings();
		$this->hook_the_chain();

		$check = $this->config_check();
		$this->assertSame( 'pass', $check['status'], $check['message'] );
		$this->assertArrayNotHasKey( 'metadata_set_aside', $check['detail'] );

		$GLOBALS['__wp_options']['sso_idp_metadata'] = self::BROKEN;
		$this->assertSame( 'warn', $this->config_check()['status'] );

		$GLOBALS['__wp_options']['sso_idp_metadata'] = build_idp_metadata_xml( idp_from_env() );
		$check                                       = $this->config_check();
		$this->assertSame( 'pass', $check['status'], 'the fixed document is in use again: ' . $check['message'] );
		$this->assertSame( [], \WPVIP\SSO\Config\metadata_set_aside() );
	}

	/**
	 * Without complete IdP settings nothing is set aside: the check fails as
	 * before, with no set-aside wording.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_preflight_still_fails_when_no_idp_settings_take_the_broken_documents_place(): void {
		$GLOBALS['__wp_options']['sso_idp_metadata'] = self::BROKEN;
		$this->hook_the_chain();

		$previous = libxml_use_internal_errors( true );
		$check    = \WPVIP\SSO\Preflight\check_config( \WPVIP\SSO\Preflight\build_config() );
		libxml_clear_errors();
		libxml_use_internal_errors( $previous );

		$this->assertSame( 'fail', $check['status'] );
		$this->assertStringNotContainsString( 'set aside', $check['message'] );
	}

	/**
	 * The kill switch still wins over all of it.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_the_kill_switch_still_leaves_the_login_end_with_no_config(): void {
		$this->configure_idp_settings();
		putenv( 'VIP_SAML_KILL_SWITCH=1' );
		$GLOBALS['__wp_options']['sso_idp_metadata'] = self::BROKEN;
		$this->hook_the_chain();

		$this->assertSame( [], $this->login_end() );
	}
}
