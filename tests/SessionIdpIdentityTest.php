<?php
/**
 * Red team 0.18.0 CH-02: on a site that forces SSO, a session is refused once
 * the IdP that started it is gone, and now also once it is another IdP behind
 * the same key: its entity ID changed, none of the certificates it saw is left,
 * or the key was removed and used again. Ported from the red team's chain PoC 02.
 */

use PHPUnit\Framework\TestCase;
use WPVIP\SSO\Idps;

use function WPVIP\SSO\Security\attach_saml_session_flag;
use function WPVIP\SSO\Security\idp_session_identity;
use function WPVIP\SSO\Security\should_refuse_session_of_unloaded_idp;

class SessionIdpIdentityTest extends TestCase {

	protected function setUp(): void {
		Idps\reset_request_state();
		VIP_SSO_Test_Idps::reset_request();
		putenv( 'VIP_SAML_IDP_ENTITY_ID=https://primary.example.test/entity' );
		add_filter( 'wpsimplesaml_force', '__return_true' );

		$GLOBALS['vip_sso_cookie_tokens'][7] = array( 'tok-old' => true );
	}

	protected function tearDown(): void {
		putenv( 'VIP_SAML_IDP_ENTITY_ID' );
		unset( $GLOBALS['__wp_sessions'], $GLOBALS['vip_sso_cookie_tokens'], $GLOBALS['__wp_filters']['wpsimplesaml_force'], $GLOBALS['vip_simple_saml_authenticating'] );
	}

	/** A session brand-b minted while its entry was the given one. */
	private function session_minted_by( array $entry, bool $records_identity = true ): void {
		$session = array(
			'vip_saml'     => true,
			'vip_saml_idp' => 'brand-b',
		);

		if ( $records_identity ) {
			$session['vip_saml_idp_id'] = idp_session_identity( $entry );
		}

		$GLOBALS['__wp_sessions'][7]['tok-old'] = $session;
	}

	private function load( array $entries ): void {
		VIP_SSO_Test_Idps::store( $entries );
		Idps\reset_request_state();
	}

	private function original(): array {
		return VIP_SSO_Test_Idps::entry( 'brand-b' );
	}

	public function test_the_session_of_a_loaded_unchanged_idp_is_kept(): void {
		$this->load( array( $this->original() ) );
		$this->session_minted_by( Idps\all()['brand-b'] );

		$this->assertFalse( should_refuse_session_of_unloaded_idp( 7 ) );
	}

	public function test_a_removed_idps_session_is_refused(): void {
		$this->load( array( $this->original() ) );
		$this->session_minted_by( Idps\all()['brand-b'] );
		$this->load( array() );

		$this->assertTrue( should_refuse_session_of_unloaded_idp( 7 ) );
	}

	public function test_editing_the_entity_id_in_place_ends_the_old_idps_sessions(): void {
		$this->load( array( $this->original() ) );
		$this->session_minted_by( Idps\all()['brand-b'] );

		$this->load(
			array(
				VIP_SSO_Test_Idps::entry(
					'brand-b',
					array(
						'entity_id' => 'https://new-idp.example.test/entity',
						'sso_url'   => 'https://new-idp.example.test/sso',
					)
				),
			)
		);

		$this->assertSame( 'https://new-idp.example.test/entity', Idps\all()['brand-b']['entity_id'] );
		$this->assertTrue( should_refuse_session_of_unloaded_idp( 7 ), 'Same key, another IdP: the old session is refused.' );
	}

	public function test_replacing_the_certificate_in_place_ends_the_old_idps_sessions(): void {
		$this->load( array( $this->original() ) );
		$this->session_minted_by( Idps\all()['brand-b'] );

		$this->load( array( VIP_SSO_Test_Idps::entry( 'brand-b', array( 'certs' => array( VIP_SSO_Test_Idps::cert( 5 ) ) ) ) ) );

		$this->assertTrue( should_refuse_session_of_unloaded_idp( 7 ), 'The compromised certificate was replaced.' );
	}

	public function test_a_certificate_rotation_that_keeps_the_old_one_keeps_the_session(): void {
		$this->load( array( $this->original() ) );
		$this->session_minted_by( Idps\all()['brand-b'] );

		$this->load( array( VIP_SSO_Test_Idps::entry( 'brand-b', array( 'certs' => array( VIP_SSO_Test_Idps::cert( 1 ), VIP_SSO_Test_Idps::cert( 5 ) ) ) ) ) );

		$this->assertFalse( should_refuse_session_of_unloaded_idp( 7 ) );
	}

	public function test_a_removed_key_used_again_for_another_idp_does_not_keep_the_old_sessions(): void {
		$this->load( array( $this->original() ) );
		$this->session_minted_by( Idps\all()['brand-b'] );
		$this->load( array() );
		$this->load( array( VIP_SSO_Test_Idps::entry( 'brand-b', array( 'entity_id' => 'https://other-org.example.test/entity', 'certs' => array( VIP_SSO_Test_Idps::cert( 6 ) ) ) ) ) );

		$this->assertTrue( should_refuse_session_of_unloaded_idp( 7 ) );
	}

	public function test_a_session_that_records_no_identity_is_judged_by_its_key_alone(): void {
		$this->load( array( $this->original() ) );
		$this->session_minted_by( Idps\all()['brand-b'], false );

		$this->assertFalse( should_refuse_session_of_unloaded_idp( 7 ), 'Loaded under the key: kept.' );

		$this->load( array() );

		$this->assertTrue( should_refuse_session_of_unloaded_idp( 7 ), 'Gone: refused, as before.' );
	}

	public function test_a_site_that_does_not_force_sso_keeps_the_sessions(): void {
		$this->load( array( $this->original() ) );
		$this->session_minted_by( Idps\all()['brand-b'] );
		$this->load( array( VIP_SSO_Test_Idps::entry( 'brand-b', array( 'entity_id' => 'https://new-idp.example.test/entity' ) ) ) );
		unset( $GLOBALS['__wp_filters']['wpsimplesaml_force'] );

		$this->assertFalse( should_refuse_session_of_unloaded_idp( 7 ) );
	}

	public function test_a_new_session_records_the_identity_of_the_additional_idp(): void {
		$this->load( array( $this->original() ) );
		$GLOBALS['vip_simple_saml_authenticating'] = true;

		$session = Idps\with_idp(
			'brand-b',
			static fn() => attach_saml_session_flag( array(), 7 )
		);

		$this->assertSame( 'brand-b', $session['vip_saml_idp'] );
		$this->assertSame( VIP_SSO_Test_Idps::entity_id( 'brand-b' ), $session['vip_saml_idp_id']['entity'] );
		$this->assertCount( 1, $session['vip_saml_idp_id']['certs'] );
	}

	public function test_the_primarys_session_records_no_identity(): void {
		$this->load( array( $this->original() ) );
		$GLOBALS['vip_simple_saml_authenticating'] = true;

		$session = attach_saml_session_flag( array(), 7 );

		$this->assertArrayNotHasKey( 'vip_saml_idp_id', $session );
	}
}
