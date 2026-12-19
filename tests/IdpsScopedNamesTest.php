<?php
/**
 * The IdP-scoped name list and what an additional IdP answers for them (plan
 * 0.17.0 section 3.3; PA-vip-sso-213). The env() and setting() seams that use
 * these answers are PA-vip-sso-214; this pins the list they read and the
 * answers, so that ticket cannot drift from the plan.
 */

use PHPUnit\Framework\TestCase;

use WPVIP\SSO\Idps;

class IdpsScopedNamesTest extends TestCase {

	protected function setUp(): void {
		Idps\reset_request_state();
		VIP_SSO_Test_Idps::reset_request();
		VIP_SSO_Test_Idps::store(
			array(
				VIP_SSO_Test_Idps::entry(
					'brand-b',
					array(
						'certs'          => array( VIP_SSO_Test_Idps::cert( 1 ), VIP_SSO_Test_Idps::cert( 2 ) ),
						'slo_url'        => 'https://idp-brand-b.example.test/slo',
						'role_attribute' => 'brand_groups',
						'role_map'       => array( 'staff' => 'editor' ),
						'attribute_map'  => array(),
					)
				),
			)
		);
	}

	private function in_b( string $name ) {
		return Idps\with_idp( 'brand-b', static fn() => Idps\scoped_value( $name ) );
	}

	public function test_the_list_is_the_plans_list_exactly(): void {
		$this->assertSame(
			array(
				'VIP_SAML_IDP_ENTITY_ID',
				'VIP_SAML_IDP_SSO_URL',
				'VIP_SAML_IDP_CERT',
				'VIP_SAML_IDP_CERT_NEW',
				'VIP_SAML_IDP_SLO_URL',
				'VIP_SAML_NAMEID_FORMAT',
				'VIP_SAML_REQUESTED_AUTHN_CONTEXT',
				'VIP_SAML_ATTRIBUTE_MAP',
				'VIP_SAML_SUBJECT_ATTRIBUTE',
				'VIP_SAML_ROLE_ATTRIBUTE',
				'VIP_SAML_ROLE_MAP',
				'role_map',
				'role_attribute',
				'attribute_map',
				'idp_slo_url',
			),
			array_keys( Idps\SCOPED )
		);
	}

	public function test_every_scoped_name_maps_to_a_field_an_entry_has(): void {
		$entry = Idps\normalize( VIP_SSO_Test_Idps::entry( 'brand-b' ) );

		foreach ( Idps\SCOPED as $name => $field ) {
			$this->assertTrue( in_array( $field, array( 'cert', 'cert_new' ), true ) || array_key_exists( $field, $entry ), $name . ' maps to ' . $field );
		}
	}

	public function test_every_scoped_environment_name_is_a_name_the_plugin_reads(): void {
		$sources = '';

		foreach ( (array) glob( dirname( __DIR__ ) . '/src/*.php' ) as $file ) {
			if ( 'idps.php' !== basename( $file ) ) {
				$sources .= (string) file_get_contents( $file );
			}
		}

		foreach ( array_keys( Idps\SCOPED ) as $name ) {
			if ( 0 === strpos( $name, 'VIP_SAML_' ) ) {
				$this->assertStringContainsString( "'" . $name . "'", $sources, $name . ' is read nowhere: a rename left the list behind.' );
			}
		}
	}

	public function test_the_primary_answers_for_none_of_them_and_other_names_select_nothing(): void {
		VIP_SSO_Test_Idps::request( 'metadata' );

		$this->assertFalse( Idps\scopes( 'VIP_SAML_IDP_ENTITY_ID' ), 'The primary is active.' );
		$this->assertNull( Idps\scoped_value( 'VIP_SAML_ROLE_MAP' ) );

		Idps\reset_request_state();

		$this->assertFalse( Idps\scopes( 'VIP_SAML_FORCE' ) );
		$this->assertFalse( Idps\scopes( 'VIP_SAML_IDENTITY_BINDING' ) );
		$this->assertArrayNotHasKey( 'selection', Idps\memo(), 'A name outside the list never reads the request.' );
	}

	public function test_an_additional_idp_answers_its_own_values(): void {
		$this->assertSame( VIP_SSO_Test_Idps::entity_id( 'brand-b' ), $this->in_b( 'VIP_SAML_IDP_ENTITY_ID' ) );
		$this->assertSame( 'https://idp-brand-b.example.test/sso', $this->in_b( 'VIP_SAML_IDP_SSO_URL' ) );
		$this->assertSame( Idps\all()['brand-b']['certs'][0], $this->in_b( 'VIP_SAML_IDP_CERT' ) );
		$this->assertSame( Idps\all()['brand-b']['certs'][1], $this->in_b( 'VIP_SAML_IDP_CERT_NEW' ) );
		$this->assertSame( 'https://idp-brand-b.example.test/slo', $this->in_b( 'VIP_SAML_IDP_SLO_URL' ) );
		$this->assertSame( 'https://idp-brand-b.example.test/slo', $this->in_b( 'idp_slo_url' ) );
		$this->assertSame( 'brand_groups', $this->in_b( 'VIP_SAML_ROLE_ATTRIBUTE' ) );
		$this->assertSame( 'brand_groups', $this->in_b( 'role_attribute' ) );
		$this->assertSame( array( 'staff' => 'editor' ), $this->in_b( 'VIP_SAML_ROLE_MAP' ) );
		$this->assertSame( array( 'staff' => 'editor' ), $this->in_b( 'role_map' ) );
	}

	public function test_what_the_entry_leaves_unset_is_null_never_the_primarys_value(): void {
		putenv( 'VIP_SAML_NAMEID_FORMAT=urn:primary' );
		putenv( 'VIP_SAML_SUBJECT_ATTRIBUTE=primary-subject' );
		putenv( 'VIP_SAML_REQUESTED_AUTHN_CONTEXT=primary-context' );
		putenv( 'VIP_SAML_ROLE_MAP={"primary":"administrator"}' );
		$GLOBALS['__wp_options']['vip_simple_saml_settings'] = array( 'role_map' => array( 'primary' => 'administrator' ), 'attribute_map' => array( 'x' => 'y' ) );

		foreach ( array( 'VIP_SAML_NAMEID_FORMAT', 'VIP_SAML_SUBJECT_ATTRIBUTE', 'VIP_SAML_REQUESTED_AUTHN_CONTEXT', 'VIP_SAML_ATTRIBUTE_MAP', 'attribute_map' ) as $name ) {
			$this->assertNull( $this->in_b( $name ), $name );
		}

		Idps\reset_request_state();
		VIP_SSO_Test_Idps::store( array( VIP_SSO_Test_Idps::entry( 'brand-b' ) ) );
		$this->assertNull( $this->in_b( 'VIP_SAML_ROLE_MAP' ), 'An empty map is unset.' );
	}

	public function test_scopes_follows_the_active_idp_and_the_registrys_own_primary_read(): void {
		$this->assertTrue( Idps\with_idp( 'brand-b', static fn() => Idps\scopes( 'VIP_SAML_IDP_ENTITY_ID' ) ) );

		$memo                    = &Idps\memo();
		$memo['reading_primary'] = true;

		$this->assertFalse( Idps\with_idp( 'brand-b', static fn() => Idps\scopes( 'VIP_SAML_IDP_ENTITY_ID' ) ), 'primary() must read the primary\'s own value.' );
	}

	public function test_the_primarys_entity_id_is_the_primarys_while_an_additional_idp_is_active(): void {
		putenv( 'VIP_SAML_IDP_ENTITY_ID=https://primary.example.test/entity' );

		$entity = Idps\with_idp( 'brand-b', static fn() => Idps\primary()['entity_id'] );

		$this->assertSame( 'https://primary.example.test/entity', $entity );
	}
}
