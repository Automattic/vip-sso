<?php
/**
 * The identity provider registry (src/idps.php): the data model, its sources
 * and every validation and conflict rule (plan 0.17.0 sections 4.1, 4.2 and
 * 6.1; PA-vip-sso-213).
 *
 * Constants cannot be undefined, so each code-source case runs in its own
 * process. The registry reads the primary's entity ID from the environment
 * (`VIP_SAML_IDP_ENTITY_ID`) and the binding mode from
 * `VIP_SAML_IDENTITY_BINDING`; the reset hook clears both after every test.
 */

use PHPUnit\Framework\TestCase;

use WPVIP\SSO\Idps;

class IdpsRegistryTest extends TestCase {

	private const PRIMARY_ID = 'https://primary.example.test/entity';

	private string $log   = '';
	private $previous_log = false;

	protected function setUp(): void {
		// php-saml 3.x declares implicitly nullable parameters; PHP 8.4+ reports
		// E_DEPRECATED when the class first loads inside the child process, and
		// PHPUnit turns it into an exception. Vendor code is never edited.
		error_reporting( error_reporting() & ~E_DEPRECATED );

		$this->log          = (string) tempnam( sys_get_temp_dir(), 'vip-sso-idps-log' );
		$this->previous_log = ini_set( 'error_log', $this->log );

		Idps\reset_request_state();
		VIP_SSO_Test_Idps::reset_request();
	}

	protected function tearDown(): void {
		ini_set( 'error_log', (string) $this->previous_log );

		if ( $this->log && file_exists( $this->log ) ) {
			unlink( $this->log );
		}

		unset( $GLOBALS['__wp_environment_type'] );
	}

	/** @return array[] Audit lines written so far. */
	private function audit_lines(): array {
		$lines = array();

		foreach ( (array) file( $this->log, FILE_IGNORE_NEW_LINES ) as $line ) {
			if ( false !== ( $at = strpos( $line, 'vip-sso audit ' ) ) ) {
				$lines[] = json_decode( substr( $line, $at + 14 ), true );
			}
		}

		return $lines;
	}

	/** Distinct entries: own key, entity ID, host and domain. */
	private function entries( int $count ): array {
		$out = array();

		for ( $i = 1; $i <= $count; $i++ ) {
			$out[] = VIP_SSO_Test_Idps::entry( sprintf( 'idp-%02d', $i ) );
		}

		return $out;
	}

	private function reload(): void {
		Idps\reset_request_state();
	}

	// ---- validation ----

	public function test_a_valid_entry_is_normalized(): void {
		$entry = Idps\normalize( VIP_SSO_Test_Idps::entry( 'brand-b', array( 'email_domains' => array( 'Brand-B.Example.TEST', 'brand-b.example.test' ), 'sites' => array( 2, 2, 3 ) ) ) );

		$this->assertIsArray( $entry );
		$this->assertSame( 'brand-b', $entry['key'] );
		$this->assertSame( array( 'brand-b.example.test' ), $entry['email_domains'], 'Lowercased and de-duplicated.' );
		$this->assertSame( array( 2, 3 ), $entry['sites'] );
		$this->assertStringContainsString( '-----BEGIN CERTIFICATE-----', $entry['certs'][0] );
		$this->assertTrue( $entry['enabled'] );
		$this->assertSame( array(), $entry['role_map'] );
		$this->assertSame( '', $entry['nameid_format'] );
	}

	public function test_two_certificates_are_kept_and_the_same_one_twice_is_one(): void {
		$two = Idps\normalize( VIP_SSO_Test_Idps::entry( 'brand-b', array( 'certs' => array( VIP_SSO_Test_Idps::cert( 1 ), VIP_SSO_Test_Idps::cert( 2 ) ) ) ) );
		$one = Idps\normalize( VIP_SSO_Test_Idps::entry( 'brand-b', array( 'certs' => array( VIP_SSO_Test_Idps::cert( 1 ), VIP_SSO_Test_Idps::cert( 1 ) ) ) ) );

		$this->assertCount( 2, $two['certs'] );
		$this->assertCount( 1, $one['certs'] );
	}

	public function test_a_bare_base64_certificate_body_is_accepted(): void {
		$body  = preg_replace( '/-----(BEGIN|END) CERTIFICATE-----|\s+/', '', VIP_SSO_Test_Idps::cert( 1 ) );
		$entry = Idps\normalize( VIP_SSO_Test_Idps::entry( 'brand-b', array( 'certs' => array( $body ) ) ) );

		$this->assertIsArray( $entry );
		$this->assertStringStartsWith( '-----BEGIN CERTIFICATE-----', $entry['certs'][0] );
	}

	/** @dataProvider refused_entries */
	public function test_an_invalid_entry_is_refused_with_its_reason( array $override, string $reason ): void {
		$this->assertSame( $reason, Idps\normalize( VIP_SSO_Test_Idps::entry( 'brand-b', $override ) ) );
	}

	public static function refused_entries(): array {
		$long = str_repeat( 'a', 65 );

		return array(
			'key with capital'          => array( array( 'key' => 'Brand-B' ), 'key' ),
			'key with underscore'       => array( array( 'key' => 'brand_b' ), 'key' ),
			'key starts with a dash'    => array( array( 'key' => '-brand' ), 'key' ),
			'empty key'                 => array( array( 'key' => '' ), 'key' ),
			'key too long'              => array( array( 'key' => str_repeat( 'a', 33 ) ), 'key' ),
			'key is primary'            => array( array( 'key' => 'primary' ), 'key' ),
			'key not a string'          => array( array( 'key' => 7 ), 'key' ),
			'empty label'               => array( array( 'label' => '' ), 'label' ),
			'markup-only label'         => array( array( 'label' => '<b></b>' ), 'label' ),
			'label too long'            => array( array( 'label' => $long ), 'label' ),
			'entity ID with a space'    => array( array( 'entity_id' => 'https://idp.example.test/a b' ), 'entity_id' ),
			'empty entity ID'           => array( array( 'entity_id' => '' ), 'entity_id' ),
			'entity ID with a newline'  => array( array( 'entity_id' => "https://idp.example.test/a\n" ), 'entity_id' ),
			'http SSO URL'              => array( array( 'sso_url' => 'http://idp.example.test/sso' ), 'sso_url' ),
			'ftp SSO URL'               => array( array( 'sso_url' => 'ftp://idp.example.test/sso' ), 'sso_url' ),
			'SSO URL with credentials'  => array( array( 'sso_url' => 'https://u:p@idp.example.test/sso' ), 'sso_url' ),
			'SSO URL without a host'    => array( array( 'sso_url' => 'https:///sso' ), 'sso_url' ),
			'missing SSO URL'           => array( array( 'sso_url' => null ), 'sso_url' ),
			'http SLO URL'              => array( array( 'slo_url' => 'http://idp.example.test/slo' ), 'slo_url' ),
			'no certificates'           => array( array( 'certs' => array() ), 'certs' ),
			'garbage certificate'       => array( array( 'certs' => array( 'not a certificate' ) ), 'certs' ),
			'a good and a bad one'      => array( array( 'certs' => array( VIP_SSO_Test_Idps::cert( 1 ), 'nope' ) ), 'certs' ),
			'three certificates'        => array( array( 'certs' => array( VIP_SSO_Test_Idps::cert( 1 ), VIP_SSO_Test_Idps::cert( 2 ), VIP_SSO_Test_Idps::cert( 3 ) ) ), 'certs' ),
			'certificates not a list'   => array( array( 'certs' => 'x' ), 'certs' ),
			'no domains'                => array( array( 'email_domains' => array() ), 'domains' ),
			'wildcard domain'           => array( array( 'email_domains' => array( '*' ) ), 'domains' ),
			'domain with an at sign'    => array( array( 'email_domains' => array( 'a@b.example.test' ) ), 'domains' ),
			'empty domain label'        => array( array( 'email_domains' => array( 'a..example.test' ) ), 'domains' ),
			'leading dot domain'        => array( array( 'email_domains' => array( '.example.test' ) ), 'domains' ),
			'non-ASCII domain'          => array( array( 'email_domains' => array( 'b' . "\xc3\xbc" . 'cher.example.test' ) ), 'domains' ),
			'domain with a space'       => array( array( 'email_domains' => array( 'a b.example.test' ) ), 'domains' ),
			'one bad among good'        => array( array( 'email_domains' => array( 'ok.example.test', 'bad_domain.example.test' ) ), 'domains' ),
			'site ID a string'          => array( array( 'sites' => array( '2' ) ), 'sites' ),
			'site ID zero'              => array( array( 'sites' => array( 0 ) ), 'sites' ),
			'sites not a list'          => array( array( 'sites' => 'all' ), 'sites' ),
			'control char in format'    => array( array( 'nameid_format' => "urn:x\0" ), 'field' ),
			'role attribute an array'   => array( array( 'role_attribute' => array( 'groups' ) ), 'field' ),
			'text field too long'       => array( array( 'subject_attribute' => str_repeat( 'a', 256 ) ), 'field' ),
			'role map a string'         => array( array( 'role_map' => 'editor' ), 'map' ),
			'role map integer value'    => array( array( 'role_map' => array( 'staff' => 7 ) ), 'map' ),
			'attribute map a string'    => array( array( 'attribute_map' => 'mail' ), 'map' ),
		);
	}

	public function test_a_non_array_entry_is_refused_as_shape(): void {
		$this->assertSame( 'shape', Idps\normalize( 'brand-b' ) );
		$this->assertSame( 'shape', Idps\normalize( null ) );
	}

	public function test_http_urls_are_accepted_only_on_a_local_environment(): void {
		$GLOBALS['__wp_environment_type'] = 'local';

		$entry = Idps\normalize( VIP_SSO_Test_Idps::entry( 'brand-b', array( 'sso_url' => 'http://idp.example.test/sso', 'slo_url' => 'http://idp.example.test/slo' ) ) );

		$this->assertIsArray( $entry );
	}

	// ---- loading and sources ----

	public function test_with_nothing_stored_only_the_primary_exists(): void {
		$this->assertSame( array( 'primary' ), array_keys( Idps\all() ) );
		$this->assertSame( 'none', Idps\source() );
		$this->assertSame( array(), Idps\rejected() );
		$this->assertSame( array(), Idps\stored() );
	}

	public function test_the_option_list_loads_in_order_after_the_primary(): void {
		VIP_SSO_Test_Idps::store( array( VIP_SSO_Test_Idps::entry( 'brand-b' ), VIP_SSO_Test_Idps::entry( 'brand-a' ) ) );

		$this->assertSame( array( 'primary', 'brand-b', 'brand-a' ), array_keys( Idps\all() ) );
		$this->assertSame( 'option', Idps\source() );
		$this->assertSame( 'brand-b', Idps\all()['brand-b']['key'] );
	}

	public function test_network_mode_reads_the_network_option_and_ignores_the_site_option(): void {
		$GLOBALS['__wp_options']['vip_sso_idps'] = array( 'version' => 1, 'idps' => array( VIP_SSO_Test_Idps::entry( 'site-only' ) ) );
		VIP_SSO_Test_Idps::store( array( VIP_SSO_Test_Idps::entry( 'network' ) ), true );

		$this->assertSame( array( 'primary', 'network' ), array_keys( Idps\all() ) );
	}

	public function test_the_network_option_is_not_read_outside_network_mode(): void {
		$GLOBALS['__wp_site_options']['vip_sso_idps'] = array( 'version' => 1, 'idps' => array( VIP_SSO_Test_Idps::entry( 'network' ) ) );

		$this->assertSame( array( 'primary' ), array_keys( Idps\all() ), 'Network option, site mode: not read.' );
	}

	public function test_per_site_lists_are_memoized_per_blog(): void {
		$GLOBALS['__wp_option_rows'][1]['vip_sso_idps']['value'] = array( 'version' => 1, 'idps' => array( VIP_SSO_Test_Idps::entry( 'one' ) ) );
		$GLOBALS['__wp_option_rows'][2]['vip_sso_idps']['value'] = array( 'version' => 1, 'idps' => array( VIP_SSO_Test_Idps::entry( 'two' ) ) );

		$GLOBALS['__wp_current_blog'] = 1;
		$first                        = array_keys( Idps\all() );
		$GLOBALS['__wp_current_blog'] = 2;
		$second                       = array_keys( Idps\all() );

		$this->assertSame( array( 'primary', 'one' ), $first );
		$this->assertSame( array( 'primary', 'two' ), $second, 'One site\'s IdPs never answer for another.' );
	}

	public function test_a_malformed_option_is_an_empty_list(): void {
		$GLOBALS['__wp_options']['vip_sso_idps'] = 'garbage';
		$this->assertSame( array( 'primary' ), array_keys( Idps\all() ) );

		$this->reload();
		$GLOBALS['__wp_options']['vip_sso_idps'] = array( 'version' => 1, 'idps' => 'garbage' );
		$this->assertSame( array( 'primary' ), array_keys( Idps\all() ) );
	}

	public function test_an_invalid_entry_is_skipped_and_the_others_keep_working(): void {
		VIP_SSO_Test_Idps::store( array( VIP_SSO_Test_Idps::entry( 'broken', array( 'certs' => array( 'nope' ) ) ), VIP_SSO_Test_Idps::entry( 'brand-b' ), 'not an entry' ) );

		$this->assertSame( array( 'primary', 'brand-b' ), array_keys( Idps\all() ) );
		$this->assertSame( array( 'broken' => 'certs', '#2' => 'shape' ), Idps\rejected() );
	}

	public function test_a_rejection_writes_one_audit_line_with_the_reason_and_no_values(): void {
		VIP_SSO_Test_Idps::store( array( VIP_SSO_Test_Idps::entry( 'broken', array( 'sso_url' => 'http://secret-host.example.test/sso' ) ) ) );

		Idps\all();
		Idps\all();
		$this->reload();
		Idps\all();

		$lines = array_values( array_filter( $this->audit_lines(), static fn( $l ) => 'config_value_ignored' === ( $l['event'] ?? '' ) ) );

		$this->assertCount( 1, $lines, 'Once per request and entry, not once per read.' );
		$this->assertSame( 'VIP_SAML_IDPS:broken', $lines[0]['name'] );
		$this->assertSame( 'sso_url', $lines[0]['reason'] );
		$this->assertStringNotContainsString( 'secret-host', (string) file_get_contents( $this->log ) );
	}

	public function test_a_disabled_entry_is_stored_but_not_loaded_and_blocks_nobody(): void {
		VIP_SSO_Test_Idps::store(
			array(
				VIP_SSO_Test_Idps::entry( 'off', array( 'enabled' => false, 'email_domains' => array( 'shared.example.test' ) ) ),
				VIP_SSO_Test_Idps::entry( 'brand-b', array( 'email_domains' => array( 'shared.example.test' ) ) ),
			)
		);

		$this->assertSame( array( 'primary', 'brand-b' ), array_keys( Idps\all() ) );
		$this->assertSame( array( 'off', 'brand-b' ), array_column( Idps\stored(), 'key' ) );
		$this->assertSame( array(), Idps\rejected(), 'A disabled entry is not a rejection.' );
	}

	// ---- conflicts ----

	public function test_a_duplicate_key_loads_neither_entry(): void {
		VIP_SSO_Test_Idps::store( array( VIP_SSO_Test_Idps::entry( 'brand-b' ), VIP_SSO_Test_Idps::entry( 'brand-b', array( 'entity_id' => 'https://other.example.test/entity', 'email_domains' => array( 'other.example.test' ) ) ), VIP_SSO_Test_Idps::entry( 'brand-c' ) ) );

		$this->assertSame( array( 'primary', 'brand-c' ), array_keys( Idps\all() ) );
		$this->assertSame( 'key_duplicate', Idps\rejected()['brand-b'] );
	}

	public function test_a_shared_entity_id_loads_neither_entry(): void {
		VIP_SSO_Test_Idps::store( array( VIP_SSO_Test_Idps::entry( 'brand-b' ), VIP_SSO_Test_Idps::entry( 'brand-c', array( 'entity_id' => VIP_SSO_Test_Idps::entity_id( 'brand-b' ) ) ), VIP_SSO_Test_Idps::entry( 'brand-d' ) ) );

		$this->assertSame( array( 'primary', 'brand-d' ), array_keys( Idps\all() ) );
		$this->assertSame( 'entity_id_duplicate', Idps\rejected()['brand-b'] );
		$this->assertSame( 'entity_id_duplicate', Idps\rejected()['brand-c'] );
	}

	public function test_the_primarys_entity_id_is_never_loaded_again(): void {
		putenv( 'VIP_SAML_IDP_ENTITY_ID=' . self::PRIMARY_ID );
		VIP_SSO_Test_Idps::store( array( VIP_SSO_Test_Idps::entry( 'brand-b', array( 'entity_id' => self::PRIMARY_ID ) ), VIP_SSO_Test_Idps::entry( 'brand-c' ) ) );

		$this->assertSame( array( 'primary', 'brand-c' ), array_keys( Idps\all() ) );
		$this->assertSame( 'entity_id_duplicate', Idps\rejected()['brand-b'] );
		$this->assertSame( self::PRIMARY_ID, Idps\primary()['entity_id'] );
	}


	private const META_ENTITY = 'https://meta-primary.example.test/entity';

	/** A metadata document for an IdP with this entity ID, as the primary's pasted metadata. */
	private function primary_metadata( string $entity ): string {
		return '<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="' . $entity . '"><md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://meta-primary.example.test/sso"/></md:IDPSSODescriptor></md:EntityDescriptor>';
	}

	/** Review Q8: a metadata-only primary still owns its entity ID. */
	public function test_an_additional_idp_cannot_reuse_the_entity_id_in_a_metadata_only_primarys_document(): void {
		putenv( 'VIP_SAML_IDP_ENTITY_ID' );
		$GLOBALS['__wp_options']['sso_idp_metadata'] = $this->primary_metadata( self::META_ENTITY );
		Idps\reset_request_state();

		try {
			VIP_SSO_Test_Idps::store( array( VIP_SSO_Test_Idps::entry( 'brand-b', array( 'entity_id' => self::META_ENTITY ) ), VIP_SSO_Test_Idps::entry( 'brand-c' ) ) );
			Idps\reset_request_state();

			$this->assertSame( array( 'primary', 'brand-c' ), array_keys( Idps\all() ) );
			$this->assertSame( 'entity_id_duplicate', Idps\rejected()['brand-b'] );
			$this->assertSame( array( self::META_ENTITY ), Idps\primary()['entity_ids'] );
			$this->assertSame( '', Idps\primary()['entity_id'], 'Selection still treats the primary as unknown.' );
		} finally {
			unset( $GLOBALS['__wp_options']['sso_idp_metadata'] );
			Idps\reset_request_state();
		}
	}

	public function test_a_primary_with_an_entity_id_constant_answers_to_that_id_alone(): void {
		putenv( 'VIP_SAML_IDP_ENTITY_ID=' . self::PRIMARY_ID );
		$GLOBALS['__wp_options']['sso_idp_metadata'] = $this->primary_metadata( self::META_ENTITY );
		Idps\reset_request_state();

		try {
			$this->assertSame( array( self::PRIMARY_ID ), Idps\primary()['entity_ids'] );
		} finally {
			unset( $GLOBALS['__wp_options']['sso_idp_metadata'] );
			Idps\reset_request_state();
		}
	}

	public function test_an_email_domain_two_entries_share_loads_neither(): void {
		VIP_SSO_Test_Idps::store( array( VIP_SSO_Test_Idps::entry( 'brand-b', array( 'email_domains' => array( 'one.example.test', 'both.example.test' ) ) ), VIP_SSO_Test_Idps::entry( 'brand-c', array( 'email_domains' => array( 'both.example.test' ) ) ), VIP_SSO_Test_Idps::entry( 'brand-d' ) ) );

		$this->assertSame( array( 'primary', 'brand-d' ), array_keys( Idps\all() ) );
		$this->assertSame( 'domain_overlap', Idps\rejected()['brand-b'] );
		$this->assertSame( 'domain_overlap', Idps\rejected()['brand-c'] );
	}

	public function test_a_domain_the_primary_lists_is_not_loaded_for_an_additional_idp(): void {
		putenv( 'VIP_SAML_IDP_EMAIL_DOMAINS=brand-b.example.test, staff.example.test' );
		VIP_SSO_Test_Idps::store( array( VIP_SSO_Test_Idps::entry( 'brand-b' ), VIP_SSO_Test_Idps::entry( 'brand-c' ) ) );

		$this->assertSame( array( 'primary', 'brand-c' ), array_keys( Idps\all() ) );
		$this->assertSame( 'domain_overlap', Idps\rejected()['brand-b'] );
	}

	public function test_at_most_nine_additional_idps_load(): void {
		VIP_SSO_Test_Idps::store( $this->entries( 11 ) );

		$this->assertCount( 10, Idps\all(), 'The primary and nine.' );
		$this->assertSame( array( 'idp-10' => 'cap', 'idp-11' => 'cap' ), Idps\rejected() );
	}

	public function test_nothing_loads_while_binding_is_off_and_the_primary_is_untouched(): void {
		putenv( 'VIP_SAML_IDENTITY_BINDING=off' );
		VIP_SSO_Test_Idps::store( array( VIP_SSO_Test_Idps::entry( 'brand-b' ), VIP_SSO_Test_Idps::entry( 'brand-c' ) ) );

		$this->assertSame( array( 'primary' ), array_keys( Idps\all() ) );
		$this->assertSame( array( 'brand-b' => 'binding_off', 'brand-c' => 'binding_off' ), Idps\rejected() );
		$this->assertCount( 2, Idps\stored() );
	}

	// ---- code sources ----

	public function test_the_config_source_filter_is_never_asked_for_the_list(): void {
		$asked = array();

		add_filter(
			'vip_simple_saml_config_source',
			static function ( $value, $name ) use ( &$asked ) {
				$asked[] = $name;

				return 'VIP_SAML_IDPS' === $name ? wp_json_encode( array( VIP_SSO_Test_Idps::entry( 'planted' ) ) ) : $value;
			},
			10,
			2
		);

		$this->assertSame( array( 'primary' ), array_keys( Idps\all() ) );
		$this->assertNotContains( 'VIP_SAML_IDPS', $asked );
	}

	public function test_an_environment_variable_with_json_is_a_code_source(): void {
		putenv( 'WPVIP_SSO_IDPS=' . wp_json_encode( array( VIP_SSO_Test_Idps::entry( 'from-env' ) ) ) );
		VIP_SSO_Test_Idps::store( array( VIP_SSO_Test_Idps::entry( 'from-screen' ) ) );

		$this->assertSame( array( 'primary', 'from-env' ), array_keys( Idps\all() ) );
		$this->assertSame( 'code', Idps\source() );
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_a_code_list_is_the_whole_list_and_the_option_is_ignored(): void {
		define( 'VIP_SAML_IDPS', wp_json_encode( array( VIP_SSO_Test_Idps::entry( 'from-code' ) ) ) );
		VIP_SSO_Test_Idps::store( array( VIP_SSO_Test_Idps::entry( 'from-screen' ) ) );

		$this->assertSame( array( 'primary', 'from-code' ), array_keys( Idps\all() ) );
		$this->assertSame( 'code', Idps\source() );
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_a_php_array_constant_and_the_wrapped_shape_both_work(): void {
		define( 'VIP_SAML_IDPS', array( 'version' => 1, 'idps' => array( VIP_SSO_Test_Idps::entry( 'from-code' ) ) ) );

		$this->assertSame( array( 'primary', 'from-code' ), array_keys( Idps\all() ) );
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_vip_sso_config_wins_over_the_constant(): void {
		define( 'VIP_SSO_CONFIG', array( 'idps' => array( VIP_SSO_Test_Idps::entry( 'from-config' ) ) ) );
		define( 'VIP_SAML_IDPS', wp_json_encode( array( VIP_SSO_Test_Idps::entry( 'from-constant' ) ) ) );

		$this->assertSame( array( 'primary', 'from-config' ), array_keys( Idps\all() ) );
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_an_unreadable_code_list_is_empty_and_the_screen_cannot_fill_it(): void {
		define( 'VIP_SAML_IDPS', '{not json' );
		VIP_SSO_Test_Idps::store( array( VIP_SSO_Test_Idps::entry( 'from-screen' ) ) );

		$this->assertSame( array( 'primary' ), array_keys( Idps\all() ) );
		$this->assertSame( 'code', Idps\source() );
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_an_empty_code_value_is_not_a_code_source(): void {
		define( 'VIP_SAML_IDPS', '' );
		VIP_SSO_Test_Idps::store( array( VIP_SSO_Test_Idps::entry( 'from-screen' ) ) );

		$this->assertSame( array( 'primary', 'from-screen' ), array_keys( Idps\all() ) );
		$this->assertSame( 'option', Idps\source() );
	}

	public function test_only_the_registry_reads_the_option(): void {
		$offenders = array();

		foreach ( (array) glob( dirname( __DIR__ ) . '/src/*.php' ) as $file ) {
			if ( 'idps.php' !== basename( $file ) && false !== strpos( (string) file_get_contents( $file ), 'vip_sso_idps' ) ) {
				$offenders[] = basename( $file );
			}
		}

		$this->assertSame( array(), $offenders );
	}

	// ---- the primary ----

	public function test_the_primary_defaults(): void {
		$primary = Idps\primary();

		$this->assertSame( 'primary', $primary['key'] );
		$this->assertSame( array( '*' ), $primary['email_domains'] );
		$this->assertSame( array(), $primary['sites'] );
		$this->assertSame( '', $primary['entity_id'] );
		$this->assertSame( 'SSO Login', $primary['label'] );
	}

	public function test_the_primary_label_follows_the_login_text_filter_and_can_be_set(): void {
		add_filter( 'wpsimplesaml_log_in_text', static fn() => 'Staff sign-in' );
		$this->assertSame( 'Staff sign-in', Idps\primary()['label'] );

		$this->reload();
		putenv( 'VIP_SAML_IDP_LABEL=Main brand' );
		$this->assertSame( 'Main brand', Idps\primary()['label'] );
	}

	public function test_the_primarys_domains_are_parsed_and_an_invalid_list_falls_back_to_star(): void {
		putenv( 'VIP_SAML_IDP_EMAIL_DOMAINS=A.example.test, b.example.test *' );
		$this->assertSame( array( 'a.example.test', 'b.example.test', '*' ), Idps\primary()['email_domains'] );

		$this->reload();
		putenv( 'VIP_SAML_IDP_EMAIL_DOMAINS=not a domain!' );
		$this->assertSame( array( '*' ), Idps\primary()['email_domains'] );
	}

	// ---- certificate key floor and fingerprints (PA-vip-sso-224) ----

	/** @dataProvider key_floor_cases */
	public function test_the_key_floor_accepts_rsa_2048_and_p256_and_refuses_the_rest( string $kind, bool $accepted ): void {
		$result = Idps\normalize( VIP_SSO_Test_Idps::entry( 'brand-b', array( 'certs' => array( VIP_SSO_Test_Idps::cert_with_key( $kind ) ) ) ) );

		if ( $accepted ) {
			$this->assertIsArray( $result );
		} else {
			$this->assertSame( 'cert_key', $result );
		}
	}

	public static function key_floor_cases(): array {
		return array(
			'RSA 1024'  => array( 'rsa1024', false ),
			'RSA 2048'  => array( 'rsa2048', true ),
			'EC P-256'  => array( 'ec256', true ),
			'EC P-224'  => array( 'ec224', false ),
			'DSA'       => array( 'dsa', false ),
		);
	}

	public function test_one_weak_certificate_among_two_refuses_the_entry(): void {
		$result = Idps\normalize( VIP_SSO_Test_Idps::entry( 'brand-b', array( 'certs' => array( VIP_SSO_Test_Idps::cert( 1 ), VIP_SSO_Test_Idps::cert_with_key( 'rsa1024' ) ) ) ) );

		$this->assertSame( 'cert_key', $result );
	}

	public function test_a_stored_entry_with_a_now_refused_key_is_not_loaded_and_the_others_still_are(): void {
		VIP_SSO_Test_Idps::store(
			array(
				VIP_SSO_Test_Idps::entry( 'brand-b', array( 'certs' => array( VIP_SSO_Test_Idps::cert_with_key( 'rsa1024' ) ) ) ),
				VIP_SSO_Test_Idps::entry( 'brand-c' ),
			)
		);
		$this->reload();

		$this->assertSame( array( 'primary', 'brand-c' ), array_keys( Idps\all() ) );
		$this->assertSame( 'cert_key', Idps\rejected()['brand-b'] );
		$this->assertSame( array( 'brand-c' ), array_column( Idps\stored(), 'key' ) );
	}

	public function test_a_code_supplied_list_refuses_a_weak_key_with_its_key_and_reason(): void {
		$build = Idps\build(
			array(
				VIP_SSO_Test_Idps::entry( 'brand-b', array( 'certs' => array( VIP_SSO_Test_Idps::cert_with_key( 'dsa' ) ) ) ),
				VIP_SSO_Test_Idps::entry( 'brand-c' ),
			),
			'code'
		);

		$this->assertSame( array( 'brand-b' => 'cert_key' ), $build['rejected'] );
		$this->assertSame( array( 'brand-c' ), array_keys( $build['loaded'] ) );
	}

	public function test_a_certificate_shows_a_colon_separated_uppercase_sha256_fingerprint_and_its_expiry(): void {
		$entry   = Idps\normalize( VIP_SSO_Test_Idps::entry( 'brand-b' ) );
		$details = Idps\cert_details( $entry['certs'][0] );
		$der     = base64_decode( preg_replace( '/-----(BEGIN|END) CERTIFICATE-----|\s+/', '', $entry['certs'][0] ), true );

		$this->assertMatchesRegularExpression( '/\A([0-9A-F]{2}:){31}[0-9A-F]{2}\z/', $details['fingerprint'] );
		$this->assertSame( strtoupper( implode( ':', str_split( hash( 'sha256', $der ), 2 ) ) ), $details['fingerprint'] );
		$this->assertSame( gmdate( 'Y-m-d', (int) openssl_x509_parse( $entry['certs'][0] )['validTo_time_t'] ), $details['expires_on'] );
		$this->assertNull( Idps\cert_details( 'not a certificate' ) );
	}

	/** 0.18.0 Q8: primary metadata supplied by a `wpsimplesaml_idp_metadata_xml` callback still owns its entity ID. */
	public function test_an_additional_idp_cannot_reuse_an_entity_id_from_filter_supplied_primary_metadata(): void {
		putenv( 'VIP_SAML_IDP_ENTITY_ID' );
		add_filter( 'wpsimplesaml_idp_metadata_xml', fn() => $this->primary_metadata( self::META_ENTITY ), 10 );
		Idps\reset_request_state();

		try {
			VIP_SSO_Test_Idps::store( array( VIP_SSO_Test_Idps::entry( 'brand-b', array( 'entity_id' => self::META_ENTITY ) ), VIP_SSO_Test_Idps::entry( 'brand-c' ) ) );
			Idps\reset_request_state();

			$this->assertSame( array( 'primary', 'brand-c' ), array_keys( Idps\all() ) );
			$this->assertSame( 'entity_id_duplicate', Idps\rejected()['brand-b'] );
			$this->assertSame( array(), Idps\primary()['entity_ids'], 'the primary record never runs the filter (V1-01)' );
			$this->assertSame( array( self::META_ENTITY ), Idps\primary_filter_entity_ids() );
		} finally {
			unset( $GLOBALS['__wp_filters']['wpsimplesaml_idp_metadata_xml'] );
			Idps\reset_request_state();
		}
	}

	/** V1-01: a callback on the metadata filter that reaches the registry does not recurse, and primary() never runs the filter. */
	public function test_a_metadata_callback_that_reads_the_primary_does_not_recurse(): void {
		putenv( 'VIP_SAML_IDP_ENTITY_ID' );

		$calls = 0;

		add_filter(
			'wpsimplesaml_idp_metadata_xml',
			function ( $xml ) use ( &$calls ) {
				++$calls;
				Idps\primary();

				return $xml;
			},
			10
		);
		Idps\reset_request_state();

		try {
			Idps\primary();
			$this->assertSame( 0, $calls, 'building the primary record never runs the filter' );

			Idps\primary_filter_entity_ids();
			$this->assertSame( 1, $calls, 'the collision check runs it once, and a callback that reads the primary does not run it again' );

			VIP_SSO_Test_Idps::store( array( VIP_SSO_Test_Idps::entry( 'brand-b' ) ) );
			Idps\reset_request_state();
			$calls = 0;

			Idps\all();
			$this->assertLessThanOrEqual( 1, $calls, 'the load-time check runs it at most once' );
		} finally {
			unset( $GLOBALS['__wp_filters']['wpsimplesaml_idp_metadata_xml'] );
			Idps\reset_request_state();
		}
	}

	/** PA-vip-sso-229 R2-01: nine enabled entries and a metadata-only primary run the filter once per load. */
	public function test_the_metadata_filter_runs_once_for_nine_additional_idps(): void {
		putenv( 'VIP_SAML_IDP_ENTITY_ID' );

		$calls = 0;

		add_filter(
			'wpsimplesaml_idp_metadata_xml',
			function () use ( &$calls ) {
				++$calls;

				return $this->primary_metadata( self::META_ENTITY );
			},
			10
		);

		try {
			$entries = array();

			for ( $n = 1; $n <= 9; $n++ ) {
				$entries[] = VIP_SSO_Test_Idps::entry( 'brand-' . $n );
			}

			VIP_SSO_Test_Idps::store( $entries );
			Idps\reset_request_state();
			$calls = 0;

			$this->assertCount( 10, Idps\all() );
			$this->assertSame( 1, $calls, 'one filter run for the whole load' );

			Idps\all();
			Idps\stored();
			$this->assertSame( 1, $calls, 'the memoized registry runs it no more' );

			$calls  = 0;
			$build = Idps\build( $entries, 'option' );
			$this->assertCount( 9, $build['loaded'] );
			$this->assertSame( 1, $calls, 'build() read without IDs still reads them once' );
		} finally {
			unset( $GLOBALS['__wp_filters']['wpsimplesaml_idp_metadata_xml'] );
			Idps\reset_request_state();
		}
	}

	/** PA-vip-sso-229 R2-02: a callback that reads the registry during load is not handed a cached, half-checked registry. */
	public function test_a_callback_reading_the_registry_during_load_does_not_poison_the_cache(): void {
		putenv( 'VIP_SAML_IDP_ENTITY_ID' );

		$seen = array();

		add_filter(
			'wpsimplesaml_idp_metadata_xml',
			function () use ( &$seen ) {
				$seen[] = array_keys( Idps\all() );

				return $this->primary_metadata( self::META_ENTITY );
			},
			10
		);

		try {
			VIP_SSO_Test_Idps::store( array( VIP_SSO_Test_Idps::entry( 'brand-b', array( 'entity_id' => self::META_ENTITY ) ), VIP_SSO_Test_Idps::entry( 'brand-c' ) ) );
			Idps\reset_request_state();

			$this->assertSame( array( 'primary', 'brand-c' ), array_keys( Idps\all() ) );
			$this->assertSame( 'entity_id_duplicate', Idps\rejected()['brand-b'] );
			$this->assertSame( array( array( 'primary' ) ), $seen, 'the callback ran once and got a clean answer without the colliding IdP' );
		} finally {
			unset( $GLOBALS['__wp_filters']['wpsimplesaml_idp_metadata_xml'] );
			Idps\reset_request_state();
		}
	}

	/** PA-vip-sso-229 R2-03: a cold filter read whose callback loads the registry caches nothing that skipped the check. */
	public function test_a_cold_filter_read_whose_callback_reads_the_registry_caches_no_colliding_idp(): void {
		putenv( 'VIP_SAML_IDP_ENTITY_ID' );

		$during = null;

		add_filter(
			'wpsimplesaml_idp_metadata_xml',
			function () use ( &$during ) {
				$during = array_keys( Idps\all() );

				return $this->primary_metadata( self::META_ENTITY );
			},
			10
		);

		try {
			VIP_SSO_Test_Idps::store( array( VIP_SSO_Test_Idps::entry( 'brand-b', array( 'entity_id' => self::META_ENTITY ) ) ) );
			Idps\reset_request_state();

			$this->assertSame( array( self::META_ENTITY ), Idps\primary_filter_entity_ids(), 'cold read, registry not yet cached' );
			$this->assertSame( array( 'primary' ), $during );

			Idps\reset_request_state();
			Idps\primary_filter_entity_ids();
			$this->assertSame( array( 'primary' ), array_keys( Idps\all() ), 'the registry loaded afterward rejects the collision' );
			$this->assertSame( 'entity_id_duplicate', Idps\rejected()['brand-b'] );
		} finally {
			unset( $GLOBALS['__wp_filters']['wpsimplesaml_idp_metadata_xml'] );
			Idps\reset_request_state();
		}
	}

	/**
	 * A SAML request's metadata chain as production wires it: a probe that
	 * counts its runs and supplies the primary's document at priority 10, then
	 * the plugin's own callback at 11, which loads the registry on a cold request.
	 *
	 * @param array $calls Set to the probe's run counter, by reference.
	 */
	private function wire_metadata_chain( array &$calls ): void {
		$calls = array( 'runs' => 0 );

		add_filter(
			'wpsimplesaml_idp_metadata_xml',
			function () use ( &$calls ) {
				++$calls['runs'];

				return $this->primary_metadata( self::META_ENTITY );
			},
			10
		);
		add_filter( 'wpsimplesaml_idp_metadata_xml', 'WPVIP\\SSO\\Config\\idp_metadata_xml', 11 );
	}

	/** PA-vip-sso-233 (V1-01 rest): no additional IdP, metadata-only primary: one filter run per request. */
	public function test_the_metadata_filter_runs_once_with_no_additional_idp(): void {
		putenv( 'VIP_SAML_IDP_ENTITY_ID' );
		$calls = array();
		$this->wire_metadata_chain( $calls );

		try {
			Idps\reset_request_state();
			apply_filters( 'wpsimplesaml_idp_metadata_xml', '' );
			$this->assertSame( 1, $calls['runs'] );
		} finally {
			unset( $GLOBALS['__wp_filters']['wpsimplesaml_idp_metadata_xml'] );
			Idps\reset_request_state();
		}
	}

	/** PA-vip-sso-233 (V2-03): a list holding only disabled entries reads no filter IDs at load. */
	public function test_the_metadata_filter_runs_once_with_only_disabled_entries(): void {
		putenv( 'VIP_SAML_IDP_ENTITY_ID' );
		$calls = array();
		$this->wire_metadata_chain( $calls );

		try {
			VIP_SSO_Test_Idps::store( array( VIP_SSO_Test_Idps::entry( 'brand-b', array( 'enabled' => false ) ), VIP_SSO_Test_Idps::entry( 'brand-c', array( 'enabled' => false ) ) ) );
			Idps\reset_request_state();
			$calls['runs'] = 0;

			apply_filters( 'wpsimplesaml_idp_metadata_xml', '' );
			$this->assertSame( 1, $calls['runs'] );
			$this->assertSame( array( 'primary' ), array_keys( Idps\all() ) );
			$this->assertSame( array( 'brand-b', 'brand-c' ), array_column( Idps\stored(), 'key' ) );

			Idps\reset_request_state();
			$calls['runs'] = 0;
			Idps\all();
			$this->assertSame( 0, $calls['runs'], 'no enabled entry: the load never reads the filter' );
		} finally {
			unset( $GLOBALS['__wp_filters']['wpsimplesaml_idp_metadata_xml'] );
			Idps\reset_request_state();
		}
	}

	/** PA-vip-sso-233 (V1-01 rest): enabled entries and a metadata-only primary: the nested read reuses the outer run, and the collision check still rejects. */
	public function test_the_metadata_filter_runs_once_with_enabled_entries_and_the_collision_check_still_rejects(): void {
		putenv( 'VIP_SAML_IDP_ENTITY_ID' );
		$calls = array();
		$this->wire_metadata_chain( $calls );

		try {
			VIP_SSO_Test_Idps::store( array( VIP_SSO_Test_Idps::entry( 'brand-b', array( 'entity_id' => self::META_ENTITY ) ), VIP_SSO_Test_Idps::entry( 'brand-c' ) ) );
			Idps\reset_request_state();
			$calls['runs'] = 0;

			apply_filters( 'wpsimplesaml_idp_metadata_xml', '' );
			$this->assertSame( 1, $calls['runs'], 'the registry loaded inside the filter and did not apply it again' );
			$this->assertSame( array( 'primary', 'brand-c' ), array_keys( Idps\all() ) );
			$this->assertSame( 'entity_id_duplicate', Idps\rejected()['brand-b'] );
			$this->assertSame( 1, $calls['runs'], 'the memoized registry runs it no more' );

			// Outside a filter run the read is the full one, as the save path and preflight use it.
			$this->assertSame( array( self::META_ENTITY ), Idps\primary_filter_entity_ids() );
			$this->assertSame( 2, $calls['runs'] );
		} finally {
			unset( $GLOBALS['__wp_filters']['wpsimplesaml_idp_metadata_xml'] );
			Idps\reset_request_state();
		}
	}
}
