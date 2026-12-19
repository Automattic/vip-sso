<?php
/**
 * Where an operator or an agent sees the identity providers (plan 0.17.0
 * section 5; PA-vip-sso-218): the `idps` and `idps_rejected` values of the
 * vip-sso/status ability, and `wp vip-sso idp list`.
 *
 * Neither prints a certificate, a mapping, or a credential in a URL.
 */

use PHPUnit\Framework\TestCase;

use WPVIP\SSO\Idps;

require_once __DIR__ . '/shims/abilities-recorder.php';
require_once __DIR__ . '/shims/wp-cli-recorder.php';
require_once dirname( __DIR__ ) . '/src/abilities.php';
require_once dirname( __DIR__ ) . '/src/class-cli.php';
require_once dirname( __DIR__ ) . '/src/class-cli-idp.php';

class IdpsStatusAndCliTest extends TestCase {

	private const PRIMARY_ENTITY = 'https://primary.example.test/entity';

	protected function setUp(): void {
		foreach ( array( 'VIP_SAML_ROLE_MAP', 'VIP_SAML_IDENTITY_BINDING' ) as $name ) {
			putenv( $name );
		}

		\WPVIP\SSO\Config\set_signing_override( null );

		$GLOBALS['__wp_options']      = array();
		$GLOBALS['__wp_site_options'] = array();
		$GLOBALS['__wp_is_multisite'] = false;
		$GLOBALS['__wp_filters']      = array();
		$GLOBALS['__wp_current_blog'] = 1;
		$GLOBALS['__upstream_config'] = array();
		unset( $GLOBALS['wp_filter'] );

		add_filter( 'wpsimplesaml_config', static fn() => $GLOBALS['__upstream_config'], 10 );
		add_filter( 'wpsimplesaml_config', 'WPVIP\\SSO\\Config\\finalize', 20 );
		add_filter( 'wpsimplesaml_config', 'WPVIP\\SSO\\Config\\open_build', PHP_INT_MIN );
		add_filter( 'wpsimplesaml_config', 'WPVIP\\SSO\\Config\\observe_final', PHP_INT_MAX );

		$bare = implode( '', array_filter( explode( "\n", VIP_SSO_Test_Idps::cert( 0 ) ), static fn( $l ) => '' !== $l && false === strpos( $l, '-----' ) ) );

		putenv( 'VIP_SAML_IDP_ENTITY_ID=' . self::PRIMARY_ENTITY );
		putenv( 'VIP_SAML_IDP_SSO_URL=https://primary.example.test/sso' );
		putenv( 'VIP_SAML_IDP_CERT=' . $bare );

		Idps\reset_request_state();
	}

	protected function tearDown(): void {
		foreach ( array( 'VIP_SAML_IDP_ENTITY_ID', 'VIP_SAML_IDP_SSO_URL', 'VIP_SAML_IDP_CERT', 'VIP_SAML_IDENTITY_BINDING' ) as $name ) {
			putenv( $name );
		}

		$GLOBALS['__wp_options']      = array();
		$GLOBALS['__wp_site_options'] = array();
		$GLOBALS['__wp_filters']      = array();
		unset( $GLOBALS['wp_filter'] );
	}

	private function store( array $entries ): void {
		VIP_SSO_Test_Idps::store( $entries );
		Idps\reset_request_state();
	}

	private function listed( array $assoc = array() ): array {
		$GLOBALS['__wp_cli_output'] = array();

		try {
			( new \WPVIP\SSO\CLI_Idp() )->list_( array(), $assoc );
		} catch ( WP_CLI_Recorder_Exit $e ) {
			unset( $e );
		}

		return $GLOBALS['__wp_cli_output'];
	}

	// --- the status ability ---------------------------------------------------------

	public function test_the_status_lists_only_the_primary_on_a_single_idp_site(): void {
		$status = \WPVIP\SSO\Abilities\status();

		$this->assertSame(
			array( array( 'key' => 'primary', 'label' => 'SSO Login', 'entity_id' => self::PRIMARY_ENTITY, 'offered' => true ) ),
			$status['idps']
		);
		$this->assertSame( 0, $status['idps_rejected'] );
	}

	public function test_the_status_lists_each_loaded_idp_with_a_redacted_entity_id_and_counts_the_rejected(): void {
		$this->store(
			array(
				VIP_SSO_Test_Idps::entry( 'brand-b', array( 'entity_id' => 'https://user:SENTPW@idp-b.example.test/entity' ) ),
				VIP_SSO_Test_Idps::entry( 'brand-c' ),
				array( 'key' => 'NOPE' ),
			)
		);

		$status = \WPVIP\SSO\Abilities\status();
		$json   = (string) json_encode( $status );

		$this->assertSame( array( 'primary', 'brand-b', 'brand-c' ), array_column( $status['idps'], 'key' ) );
		$this->assertSame( 'Brand BRAND-B', $status['idps'][1]['label'] );
		$this->assertStringNotContainsString( 'SENTPW', $json, 'user:pass@ is redacted like every other URL in the status' );
		$this->assertSame( 1, $status['idps_rejected'], 'the invalid entry' );
		$this->assertStringNotContainsString( 'BEGIN CERTIFICATE', $json );
	}

	public function test_the_status_says_which_idps_are_offered_on_this_site(): void {
		VIP_SSO_Test_Idps::store( array( VIP_SSO_Test_Idps::entry( 'brand-b', array( 'sites' => array( 5 ) ) ), VIP_SSO_Test_Idps::entry( 'brand-c' ) ), true );
		Idps\reset_request_state();

		$offered = array_column( \WPVIP\SSO\Abilities\status()['idps'], 'offered', 'key' );

		$this->assertSame( array( 'primary' => true, 'brand-b' => false, 'brand-c' => true ), $offered, 'site 1: brand-b is offered on site 5 only' );
	}

	public function test_the_output_schema_documents_both_values(): void {
		$GLOBALS['__wp_abilities'] = array();
		\WPVIP\SSO\Abilities\register();

		$properties = $GLOBALS['__wp_abilities']['vip-sso/status']['output_schema']['properties'];

		$this->assertSame( 'array', $properties['idps']['type'] );
		$this->assertSame( 'integer', $properties['idps_rejected']['type'] );
	}

	// --- wp vip-sso status ----------------------------------------------------------

	private function status_rows(): array {
		$GLOBALS['__wp_cli_output'] = array();

		try {
			( new \WPVIP\SSO\CLI() )->status();
		} catch ( WP_CLI_Recorder_Exit $e ) {
			unset( $e );
		}

		foreach ( $GLOBALS['__wp_cli_output'] as $call ) {
			if ( isset( $call[2] ) && is_array( $call[2] ) ) {
				return array_column( $call[2], 'value', 'key' );
			}
		}

		$this->fail( 'the status printed no table' );
	}

	public function test_the_cli_status_adds_no_idp_row_on_a_single_idp_site(): void {
		$rows = $this->status_rows();

		$this->assertArrayNotHasKey( 'idps_loaded', $rows );
		$this->assertArrayNotHasKey( 'idps_rejected', $rows );
	}

	public function test_the_cli_status_reports_the_loaded_count_and_each_rejected_entry_with_its_reason(): void {
		$this->store(
			array(
				VIP_SSO_Test_Idps::entry( 'brand-b' ),
				VIP_SSO_Test_Idps::entry( 'brand-b' ),
				array( 'key' => 'NOPE' ),
			)
		);

		$rows = $this->status_rows();

		$this->assertSame( '1', $rows['idps_loaded'], 'the primary alone: both brand-b entries share a key and neither loads' );
		$this->assertStringStartsWith( '2 (', $rows['idps_rejected'] );
		$this->assertStringContainsString( 'brand-b: key_duplicate', $rows['idps_rejected'] );
		$this->assertStringNotContainsString( 'BEGIN CERTIFICATE', implode( ' ', $rows ) );
	}

	// --- wp vip-sso idp list --------------------------------------------------------

	public function test_the_list_prints_the_primary_first_then_each_additional_idp_and_why_the_rest_did_not_load(): void {
		$this->store(
			array(
				VIP_SSO_Test_Idps::entry( 'brand-b', array( 'role_map' => array( 'Newsroom' => 'author' ), 'sites' => array( 3 ) ) ),
				VIP_SSO_Test_Idps::entry( 'brand-c', array( 'enabled' => false ) ),
				array( 'key' => 'NOPE' ),
			)
		);

		$out = $this->listed();

		$this->assertSame( 'items', $out[0][0] );
		$this->assertSame( 'table', $out[0][1] );
		$this->assertSame( array( 'key', 'label', 'entity_id', 'status', 'offered', 'email_domains', 'sites', 'role_map', 'certificates' ), $out[0][3] );

		$rows = array_column( $out[0][2], null, 'key' );

		$this->assertSame( array( 'primary', 'brand-b', 'brand-c', '#2' ), array_keys( $rows ) );
		$this->assertSame( 'loaded', $rows['primary']['status'] );
		$this->assertSame( self::PRIMARY_ENTITY, $rows['primary']['entity_id'] );
		$this->assertSame( '*', $rows['primary']['email_domains'] );
		$this->assertSame( 'default role only', $rows['primary']['role_map'], 'the primary has no map here' );
		$this->assertSame( '1 group(s)', $rows['brand-b']['role_map'] );
		$this->assertSame( '3', $rows['brand-b']['sites'] );
		$this->assertSame( 'brand-b.example.test', $rows['brand-b']['email_domains'] );
		$this->assertSame( 'not loaded: disabled', $rows['brand-c']['status'] );
		$this->assertSame( 'not loaded: key', $rows['#2']['status'] );
	}

	public function test_the_list_never_prints_a_certificate_or_a_credential_in_a_url(): void {
		$this->store( array( VIP_SSO_Test_Idps::entry( 'brand-b', array( 'entity_id' => 'https://user:SENTPW@idp-b.example.test/entity' ) ) ) );

		$json = (string) json_encode( $this->listed( array( 'format' => 'json' ) ) );

		$this->assertStringNotContainsString( 'SENTPW', $json );
		$this->assertStringNotContainsString( 'CERTIFICATE', $json );
		$this->assertStringContainsString( '"json"', $json, 'the format is passed through' );
	}

	public function test_an_unknown_format_is_refused(): void {
		$out = $this->listed( array( 'format' => 'xml' ) );

		$this->assertSame( 'error', $out[0][0] );
		$this->assertStringContainsString( 'Use table, json, csv or yaml', $out[0][1] );
	}

	public function test_the_command_is_registered_as_its_own_class_and_leaves_the_binding_commands_alone(): void {
		$loader = (string) file_get_contents( dirname( __DIR__ ) . '/vip-sso.php' );

		$this->assertStringContainsString( "add_command( 'vip-sso idp', __NAMESPACE__ . '\\\\CLI_Idp' )", $loader );
		$this->assertFalse( method_exists( \WPVIP\SSO\CLI::class, 'list_' ), 'no idp list method in the binding commands\' class' );
	}

	// --- certificates in the list (PA-vip-sso-224) ----------------------------------

	public function test_the_json_list_gives_each_certificate_a_fingerprint_and_an_expiry(): void {
		$this->store( array( VIP_SSO_Test_Idps::entry( 'brand-b', array( 'certs' => array( VIP_SSO_Test_Idps::cert( 1 ), VIP_SSO_Test_Idps::cert( 2 ) ) ) ) ) );

		$rows  = array_column( $this->listed( array( 'format' => 'json' ) )[0][2], null, 'key' );
		$certs = $rows['brand-b']['certificates'];

		$this->assertCount( 2, $certs );

		foreach ( $certs as $cert ) {
			$this->assertMatchesRegularExpression( '/\A([0-9A-F]{2}:){31}[0-9A-F]{2}\z/', $cert['fingerprint_sha256'] );
			$this->assertMatchesRegularExpression( '/\A\d{4}-\d{2}-\d{2}\z/', $cert['expires_on'] );
		}

		$this->assertNotSame( $certs[0]['fingerprint_sha256'], $certs[1]['fingerprint_sha256'] );
		$this->assertSame( array(), $rows['primary']['certificates'] );
	}

	public function test_the_table_list_flattens_the_certificates_to_one_cell(): void {
		$this->store( array( VIP_SSO_Test_Idps::entry( 'brand-b' ) ) );

		$rows = array_column( $this->listed()[0][2], null, 'key' );

		$this->assertMatchesRegularExpression( '/\A([0-9A-F]{2}:){31}[0-9A-F]{2} \(expires \d{4}-\d{2}-\d{2}\)\z/', $rows['brand-b']['certificates'] );
		$this->assertStringNotContainsString( 'CERTIFICATE', $rows['brand-b']['certificates'] );
	}

	public function test_an_entry_refused_for_a_weak_key_or_an_unreadable_certificate_is_listed_as_not_loaded(): void {
		$this->store(
			array(
				VIP_SSO_Test_Idps::entry( 'brand-b', array( 'certs' => array( VIP_SSO_Test_Idps::cert_with_key( 'rsa1024' ) ) ) ),
				VIP_SSO_Test_Idps::entry( 'brand-c', array( 'certs' => array( 'not a certificate' ) ) ),
			)
		);

		$rows = array_column( $this->listed()[0][2], null, 'key' );

		$this->assertSame( 'not loaded: cert_key', $rows['brand-b']['status'] );
		$this->assertSame( 'not loaded: certs', $rows['brand-c']['status'] );
		$this->assertSame( 'unreadable', $rows['brand-c']['certificates'] );
	}
}
