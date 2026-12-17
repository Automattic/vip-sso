<?php
/**
 * Which IdP a request is for (plan 0.17.0 sections 3.2 and 10.1;
 * PA-vip-sso-213): the offering rule, the selection matrix by route and by
 * where a response states its Issuer, the lock, and with_idp().
 *
 * Two IdPs are loaded unless a test says otherwise: the primary (entity ID
 * from the environment) and `brand-b`.
 */

use PHPUnit\Framework\TestCase;

use WPVIP\SSO\Idps;

class IdpsSelectionTest extends TestCase {

	private const PRIMARY_ID = 'https://primary.example.test/entity';

	protected function setUp(): void {
		Idps\reset_request_state();
		VIP_SSO_Test_Idps::reset_request();
		putenv( 'VIP_SAML_IDP_ENTITY_ID=' . self::PRIMARY_ID );
		VIP_SSO_Test_Idps::store( array( VIP_SSO_Test_Idps::entry( 'brand-b' ) ) );
	}

	private function b(): string {
		return VIP_SSO_Test_Idps::entity_id( 'brand-b' );
	}

	private function key(): ?string {
		return Idps\active()['key'] ?? null;
	}

	// ---- offering ----

	public function test_outside_network_mode_every_loaded_idp_is_offered_and_sites_are_ignored(): void {
		VIP_SSO_Test_Idps::store( array( VIP_SSO_Test_Idps::entry( 'brand-b', array( 'sites' => array( 5 ) ) ) ) );

		$this->assertSame( array( 'primary', 'brand-b' ), Idps\offered() );
	}

	public function test_in_network_mode_an_idp_is_offered_on_its_sites_and_the_primary_everywhere(): void {
		VIP_SSO_Test_Idps::store(
			array(
				VIP_SSO_Test_Idps::entry( 'brand-b', array( 'sites' => array( 5 ) ) ),
				VIP_SSO_Test_Idps::entry( 'brand-c' ),
			),
			true
		);

		$this->assertSame( array( 'primary', 'brand-c' ), Idps\offered( 1 ), 'Not on site 1: only brand-c, which lists none (all).' );
		$this->assertSame( array( 'primary', 'brand-b', 'brand-c' ), Idps\offered( 5 ) );

		$GLOBALS['__wp_current_blog'] = 5;
		$this->assertSame( array( 'primary', 'brand-b', 'brand-c' ), Idps\offered(), 'Default: the current site.' );
	}

	public function test_the_offered_filter_can_remove_and_never_add(): void {
		add_filter( 'vip_sso_offered_idps', static fn( $keys ) => array( 'brand-b', 'brand-z', 'primary' ) );

		$this->assertSame( array( 'primary', 'brand-b' ), Idps\offered(), 'Order stays the registry\'s; brand-z is dropped.' );
	}

	public function test_the_offered_filter_may_empty_the_list_and_a_non_array_is_ignored(): void {
		add_filter( 'vip_sso_offered_idps', static fn() => array() );
		$this->assertSame( array(), Idps\offered() );

		$GLOBALS['__wp_filters'] = array();
		add_filter( 'vip_sso_offered_idps', static fn() => 'brand-b' );
		$this->assertSame( array( 'primary', 'brand-b' ), Idps\offered() );
	}

	// ---- where a response states its Issuer ----

	/** @dataProvider issuer_placements */
	public function test_issuer_of( array $response, array $assertion, string $expected ): void {
		$this->assertSame( $expected, Idps\issuer_of( $response, $assertion ) );
	}

	public static function issuer_placements(): array {
		return array(
			'Response only'                     => array( array( 'A' ), array(), 'A' ),
			'Assertion only'                    => array( array(), array( 'A' ), 'A' ),
			'both, equal'                       => array( array( 'A' ), array( 'A' ), 'A' ),
			'both, different'                   => array( array( 'A' ), array( 'B' ), '' ),
			'neither'                           => array( array(), array(), '' ),
			'two Response Issuers, equal'       => array( array( 'A', 'A' ), array(), '' ),
			'two Response Issuers, different'   => array( array( 'A', 'B' ), array(), '' ),
			'two Assertions, equal'             => array( array(), array( 'A', 'A' ), 'A' ),
			'two Assertions, different'         => array( array(), array( 'A', 'B' ), '' ),
			'Response agrees with an Assertion' => array( array( 'A' ), array( 'A', 'A' ), 'A' ),
		);
	}

	public function test_response_issuer_reads_the_posted_document(): void {
		$this->assertSame( 'A', Idps\response_issuer( VIP_SSO_Test_Idps::saml_response( array( 'A' ) ) ) );
		$this->assertSame( 'A', Idps\response_issuer( VIP_SSO_Test_Idps::saml_response( array(), array( 'A' ) ) ) );
		$this->assertSame( 'A', Idps\response_issuer( VIP_SSO_Test_Idps::saml_response( array( "  A\n" ), array( 'A' ) ) ), 'Trimmed as php-saml trims.' );
		$this->assertSame( '', Idps\response_issuer( VIP_SSO_Test_Idps::saml_response( array( 'A' ), array( 'B' ) ) ) );
		$this->assertSame( '', Idps\response_issuer( VIP_SSO_Test_Idps::saml_response( array( 'A', 'A' ) ) ) );
	}

	public function test_an_encrypted_assertion_has_no_visible_issuer(): void {
		$this->assertSame( 'A', Idps\response_issuer( VIP_SSO_Test_Idps::saml_response( array( 'A' ), array(), true ) ), 'With a Response Issuer.' );
		$this->assertSame( '', Idps\response_issuer( VIP_SSO_Test_Idps::saml_response( array(), array(), true ) ), 'Without one.' );
	}

	/** @dataProvider unreadable_responses */
	public function test_an_unreadable_response_states_no_issuer( string $encoded ): void {
		$this->assertSame( '', Idps\response_issuer( $encoded ) );
	}

	public static function unreadable_responses(): array {
		$wrap = static fn( $xml ) => base64_encode( $xml );
		$ns   = 'xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"';

		return array(
			'empty'                       => array( '' ),
			'not base64'                  => array( '%%%not base64%%%' ),
			'a NUL byte inside'           => array( "PHNhbWw6\0SXNzdWVyLz4=" ),
			'not XML'                     => array( $wrap( 'hello' ) ),
			'a DOCTYPE'                   => array( $wrap( '<!DOCTYPE r [<!ENTITY x "y">]><samlp:Response ' . $ns . '><saml:Issuer>&x;</saml:Issuer></samlp:Response>' ) ),
			'the wrong root'              => array( $wrap( '<samlp:LogoutResponse ' . $ns . '><saml:Issuer>A</saml:Issuer></samlp:LogoutResponse>' ) ),
			'the wrong namespace'         => array( $wrap( '<Response xmlns="urn:example:other"><Issuer>A</Issuer></Response>' ) ),
			'an Issuer one level too deep' => array( $wrap( '<samlp:Response ' . $ns . '><samlp:Extensions><saml:Issuer>A</saml:Issuer></samlp:Extensions></samlp:Response>' ) ),
		);
	}

	// ---- the rule, from request facts ----

	public function test_a_response_goes_to_the_idp_whose_entity_id_is_its_issuer(): void {
		$this->assertSame( array( 'brand-b', '' ), Idps\select( 'response', '', $this->b() ) );
		$this->assertSame( array( 'primary', '' ), Idps\select( 'response', '', self::PRIMARY_ID ) );
	}

	public function test_a_response_naming_nobody_we_trust_is_refused_when_several_are_loaded(): void {
		$this->assertSame( array( null, 'idp_unknown' ), Idps\select( 'response', '', 'https://stranger.example.test/entity' ) );
		$this->assertSame( array( null, 'idp_unknown' ), Idps\select( 'response', '', '' ) );
		$this->assertSame( array( null, 'idp_unknown' ), Idps\select( 'response', '', $this->b() . ' ' ), 'Byte-exact, never trimmed or case-folded again.' );
		$this->assertSame( array( null, 'idp_unknown' ), Idps\select( 'response', '', strtoupper( $this->b() ) ) );
	}

	public function test_a_response_selects_by_the_issuer_and_never_by_the_query_argument(): void {
		$this->assertSame( array( 'brand-b', '' ), Idps\select( 'response', 'primary', $this->b() ) );
	}

	public function test_a_primary_known_only_from_a_metadata_document_takes_what_no_additional_idp_claims(): void {
		putenv( 'VIP_SAML_IDP_ENTITY_ID' );
		Idps\reset_request_state();

		$this->assertSame( '', Idps\primary()['entity_id'] );
		$this->assertSame( array( 'primary', '' ), Idps\select( 'response', '', 'https://doc.example.test/entity' ), 'php-saml\'s issuer check refuses a mismatch.' );
		$this->assertSame( array( 'brand-b', '' ), Idps\select( 'response', '', $this->b() ) );
		$this->assertSame( array( null, 'idp_unknown' ), Idps\select( 'response', '', '' ) );
	}

	public function test_a_start_names_its_idp_with_the_query_argument(): void {
		$this->assertSame( array( 'brand-b', '' ), Idps\select( 'start', 'brand-b', '' ) );
		$this->assertSame( array( 'primary', '' ), Idps\select( 'start', 'primary', '' ) );
	}

	/** @dataProvider unknown_keys */
	public function test_a_start_naming_an_unknown_idp_is_refused( string $key ): void {
		$this->assertSame( array( null, 'idp_unknown' ), Idps\select( 'start', $key, '' ) );
	}

	public static function unknown_keys(): array {
		return array(
			'not loaded'       => array( 'brand-z' ),
			'bad characters'   => array( 'Brand B!' ),
			'path traversal'   => array( '../brand-b' ),
			'too long'         => array( str_repeat( 'a', 40 ) ),
			'trailing newline' => array( "brand-b\n" ),
		);
	}

	public function test_a_start_naming_an_idp_not_offered_on_this_site_is_refused(): void {
		VIP_SSO_Test_Idps::store( array( VIP_SSO_Test_Idps::entry( 'brand-b', array( 'sites' => array( 5 ) ) ) ), true );
		Idps\reset_request_state();

		$this->assertSame( array( null, 'idp_not_offered' ), Idps\select( 'start', 'brand-b', '' ) );

		add_filter( 'vip_sso_offered_idps', static fn() => array( 'primary' ) );
		$GLOBALS['__wp_current_blog'] = 5;
		Idps\reset_request_state();

		$this->assertSame( array( null, 'idp_not_offered' ), Idps\select( 'start', 'brand-b', '' ), 'The filter removed it.' );
	}

	public function test_a_start_naming_nobody_is_a_choice_when_several_are_offered(): void {
		$this->assertSame( array( null, '' ), Idps\select( 'start', '', '' ) );
	}

	public function test_a_start_naming_nobody_goes_to_the_only_offered_idp(): void {
		VIP_SSO_Test_Idps::store( array( VIP_SSO_Test_Idps::entry( 'brand-b', array( 'sites' => array( 5 ) ) ) ), true );
		Idps\reset_request_state();

		$this->assertSame( array( 'primary', '' ), Idps\select( 'start', '', '' ) );
	}

	public function test_a_start_with_nothing_offered_is_refused(): void {
		add_filter( 'vip_sso_offered_idps', static fn() => array() );

		$this->assertSame( array( null, 'idp_not_offered' ), Idps\select( 'start', '', '' ) );
	}

	public function test_the_sign_in_filter_chooses_among_the_offered_and_only_them(): void {
		$seen = array();
		add_filter(
			'vip_sso_sign_in_idp',
			static function ( $key, $offered, $redirect ) use ( &$seen ) {
				$seen = array( $key, $offered, $redirect );

				return 'brand-b';
			},
			10,
			3
		);

		$this->assertSame( array( 'brand-b', '' ), Idps\select( 'start', '', '', '/wp-admin/' ) );
		$this->assertSame( array( '', array( 'primary', 'brand-b' ), '/wp-admin/' ), $seen );

		$GLOBALS['__wp_filters'] = array();
		add_filter( 'vip_sso_sign_in_idp', static fn() => 'brand-z' );
		$this->assertSame( array( null, '' ), Idps\select( 'start', '', '' ), 'Not an offered key: the chooser.' );

		$GLOBALS['__wp_filters'] = array();
		add_filter( 'vip_sso_sign_in_idp', static fn() => array( 'brand-b' ) );
		$this->assertSame( array( null, '' ), Idps\select( 'start', '', '' ) );
	}

	public function test_everything_else_is_the_primary_whatever_the_query_says(): void {
		$this->assertSame( array( 'primary', '' ), Idps\select( 'other', 'brand-b', $this->b() ) );
	}

	// ---- the request, and the lock ----

	public function test_a_response_request_selects_by_the_posted_issuer(): void {
		VIP_SSO_Test_Idps::request( 'verify', array(), VIP_SSO_Test_Idps::saml_response( array( $this->b() ) ) );

		$this->assertSame( 'brand-b', $this->key() );
		$this->assertSame( '', Idps\refusal() );
		$this->assertFalse( Idps\needs_choice() );
	}

	public function test_a_response_posted_to_the_login_endpoint_is_a_response_too(): void {
		VIP_SSO_Test_Idps::request( 'login', array( 'vip_sso_idp' => 'primary' ), VIP_SSO_Test_Idps::saml_response( array( $this->b() ) ) );

		$this->assertSame( 'brand-b', $this->key() );
	}

	public function test_a_response_with_no_usable_issuer_is_refused(): void {
		VIP_SSO_Test_Idps::request( 'verify', array(), VIP_SSO_Test_Idps::saml_response( array(), array(), true ) );

		$this->assertNull( Idps\active() );
		$this->assertSame( 'idp_unknown', Idps\refusal() );
		$this->assertFalse( Idps\needs_choice() );
	}

	public function test_a_logout_response_posted_to_the_logout_endpoint_is_the_primarys(): void {
		VIP_SSO_Test_Idps::request( 'sls', array( 'vip_sso_idp' => 'brand-b' ), VIP_SSO_Test_Idps::saml_response( array( $this->b() ) ) );

		$this->assertSame( 'primary', $this->key(), 'Phase 1: logout is always the primary\'s.' );
	}

	public function test_metadata_and_every_other_request_is_the_primarys(): void {
		VIP_SSO_Test_Idps::request( 'metadata', array( 'vip_sso_idp' => 'brand-b' ) );
		$this->assertSame( 'primary', $this->key() );

		Idps\reset_request_state();
		VIP_SSO_Test_Idps::request();
		$this->assertSame( 'primary', $this->key() );
	}

	public function test_a_start_request_reads_the_key_from_the_query_string_only(): void {
		VIP_SSO_Test_Idps::request( 'login', array( 'vip_sso_idp' => 'brand-b' ) );
		$this->assertSame( 'brand-b', $this->key() );

		Idps\reset_request_state();
		VIP_SSO_Test_Idps::request( 'login' );
		$_POST['vip_sso_idp'] = 'brand-b';
		$this->assertNull( Idps\active(), 'A posted key is not read.' );
		$this->assertTrue( Idps\needs_choice() );
		unset( $_POST['vip_sso_idp'] );

		Idps\reset_request_state();
		VIP_SSO_Test_Idps::request( 'login', array( 'vip_sso_idp' => array( 'brand-b' ) ) );
		$this->assertTrue( Idps\needs_choice(), 'An array is no key.' );
	}

	public function test_the_login_form_page_is_a_start_too(): void {
		VIP_SSO_Test_Idps::request( '', array( 'vip_sso_idp' => 'brand-b' ), null, 'wp-login.php' );

		$this->assertSame( 'brand-b', $this->key() );
	}

	public function test_a_refused_start_is_null_with_its_reason(): void {
		VIP_SSO_Test_Idps::request( 'login', array( 'vip_sso_idp' => 'brand-z' ) );

		$this->assertNull( Idps\active() );
		$this->assertSame( 'idp_unknown', Idps\refusal() );
		$this->assertFalse( Idps\needs_choice() );
	}

	public function test_the_chooser_case_is_null_without_a_refusal(): void {
		VIP_SSO_Test_Idps::request( 'login' );

		$this->assertNull( Idps\active() );
		$this->assertSame( '', Idps\refusal() );
		$this->assertTrue( Idps\needs_choice() );
	}

	public function test_the_selection_is_locked_after_the_first_read(): void {
		VIP_SSO_Test_Idps::request( 'verify', array(), VIP_SSO_Test_Idps::saml_response( array( $this->b() ) ) );
		$this->assertSame( 'brand-b', $this->key() );

		// A build at template_redirect 8, then another at 9, after something moved the request.
		VIP_SSO_Test_Idps::request( 'verify', array(), VIP_SSO_Test_Idps::saml_response( array( self::PRIMARY_ID ) ) );
		$this->assertSame( 'brand-b', $this->key() );

		add_filter( 'vip_sso_offered_idps', static fn() => array( 'primary' ) );
		VIP_SSO_Test_Idps::store( array() );
		$this->assertSame( 'brand-b', $this->key(), 'Neither the list nor the offering moves it.' );
	}

	public function test_a_refusal_is_locked_too(): void {
		VIP_SSO_Test_Idps::request( 'login', array( 'vip_sso_idp' => 'brand-z' ) );
		$this->assertNull( Idps\active() );

		VIP_SSO_Test_Idps::request( 'login', array( 'vip_sso_idp' => 'brand-b' ) );
		$this->assertNull( Idps\active() );
		$this->assertSame( 'idp_unknown', Idps\refusal() );
	}

	public function test_one_idp_ignores_the_request_entirely(): void {
		VIP_SSO_Test_Idps::store( array() );
		Idps\reset_request_state();
		$asked = false;
		add_filter(
			'vip_sso_sign_in_idp',
			static function () use ( &$asked ) {
				$asked = true;

				return '';
			}
		);
		VIP_SSO_Test_Idps::request( 'login', array( 'vip_sso_idp' => 'anything' ) );

		$this->assertSame( 'primary', $this->key(), 'Today\'s behavior: a site with no additional IdP.' );
		$this->assertSame( '', Idps\refusal() );
		$this->assertFalse( $asked );
	}

	// ---- with_idp() ----

	public function test_with_idp_answers_for_that_idp_and_returns_the_result(): void {
		VIP_SSO_Test_Idps::request( 'metadata' );

		$result = Idps\with_idp( 'brand-b', fn() => array( $this->key(), Idps\active()['entity_id'] ) );

		$this->assertSame( array( 'brand-b', $this->b() ), $result );
		$this->assertSame( 'primary', $this->key(), 'Back to the request\'s own.' );
	}

	public function test_with_idp_neither_locks_nor_changes_the_selection(): void {
		VIP_SSO_Test_Idps::request( 'verify', array(), VIP_SSO_Test_Idps::saml_response( array( self::PRIMARY_ID ) ) );

		// First read of the request happens inside the callback: the override answers, nothing is locked.
		Idps\with_idp( 'brand-b', fn() => $this->key() );

		$this->assertSame( 'primary', $this->key(), 'Decided from the request after it returned.' );
	}

	public function test_with_idp_nests_and_restores_after_an_exception(): void {
		VIP_SSO_Test_Idps::request( 'metadata' );
		VIP_SSO_Test_Idps::store( array( VIP_SSO_Test_Idps::entry( 'brand-b' ), VIP_SSO_Test_Idps::entry( 'brand-c' ) ) );
		Idps\reset_request_state();

		$seen = Idps\with_idp(
			'brand-b',
			function () {
				$inner = Idps\with_idp( 'brand-c', fn() => $this->key() );

				return array( $this->key(), $inner, $this->key() );
			}
		);
		$this->assertSame( array( 'brand-b', 'brand-c', 'brand-b' ), $seen );

		try {
			Idps\with_idp( 'brand-b', static fn() => throw new RuntimeException( 'stop' ) );
			$this->fail( 'The exception should propagate.' );
		} catch ( RuntimeException $e ) {
			$this->assertSame( 'primary', $this->key() );
		}
	}

	public function test_with_idp_runs_for_the_primary_and_refuses_a_key_that_is_not_loaded(): void {
		$this->assertSame( 'primary', Idps\with_idp( 'primary', fn() => $this->key() ) );

		$ran = false;

		foreach ( array( 'brand-z', '', 7 ) as $key ) {
			try {
				Idps\with_idp( $key, static function () use ( &$ran ) {
					$ran = true;
				} );
				$this->fail( 'A key that is not loaded must throw.' );
			} catch ( InvalidArgumentException $e ) {
				$this->assertFalse( $ran );
			}
		}
	}
}
