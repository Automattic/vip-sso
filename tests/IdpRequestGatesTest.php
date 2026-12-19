<?php
/**
 * The request gates per IdP (plan 0.17.0 sections 3.2, 3.4 and 10.1;
 * PA-vip-sso-214): the unknown-key and not-offered refusals at
 * `template_redirect` 8 and `wp_authenticate` 2, the response refusal, the
 * chooser action, the hooks bootstrap registers and the record tag binding
 * a response to the IdP that started it.
 */

use PHPUnit\Framework\TestCase;

use WPVIP\SSO\Idps;

class IdpRequestGatesTest extends TestCase {

	protected function setUp(): void {
		Idps\reset_request_state();
		VIP_SSO_Test_Idps::reset_request();
		putenv( 'VIP_SAML_IDP_ENTITY_ID=https://primary.example.test/entity' );
		VIP_SSO_Test_Idps::store( array( VIP_SSO_Test_Idps::entry( 'brand-b' ) ) );
		$GLOBALS['__wp_current_user_id'] = 0;
		$GLOBALS['__wp_cache_added']     = array();
	}

	protected function tearDown(): void {
		putenv( 'VIP_SAML_IDP_ENTITY_ID' );
		unset( $GLOBALS['__wp_filters']['vip_sso_idp_choice_needed'], $GLOBALS['__wp_filters']['wpsimplesaml_force'] );
		$GLOBALS['__wp_removed_actions'] = array();
		$GLOBALS['__wp_current_user_id'] = 0;
		$_POST                           = array();
		$_REQUEST                        = array();
	}

	/**
	 * Run $fn, catching the 400 and the audit lines.
	 *
	 * @return array{status: ?int, message: string, events: array}
	 */
	private function capture( callable $fn ): array {
		$out      = array( 'status' => null, 'message' => '' );
		$log      = (string) tempnam( sys_get_temp_dir(), 'vipsso' );
		$previous = ini_set( 'error_log', $log );

		try {
			$fn();
		} catch ( RuntimeException $e ) {
			$out['status']  = $e->getCode();
			$out['message'] = $e->getMessage();
		} finally {
			ini_set( 'error_log', (string) $previous );
		}

		$text = (string) file_get_contents( $log );
		unlink( $log );
		preg_match_all( '/vip-sso audit (\{.*\})/', $text, $m );
		$out['events'] = array_map( static fn( $line ) => json_decode( $line, true ), $m[1] );

		return $out;
	}

	private function assert_start_refused( array $result, string $reason ): void {
		$this->assertSame( 400, $result['status'] );
		$this->assertStringContainsString( 'Single sign-on could not be started', $result['message'] );
		$this->assertCount( 1, $result['events'] );
		$this->assertSame( 'sign_in_start_refused', $result['events'][0]['event'] );
		$this->assertSame( $reason, $result['events'][0]['reason'] );
		$this->assertStringNotContainsString( 'brand-z', json_encode( $result['events'] ), 'The key the request named is never logged.' );
	}

	// ---- template_redirect 8 ----

	public function test_a_start_naming_an_unknown_idp_is_refused_with_a_uniform_400(): void {
		VIP_SSO_Test_Idps::request( 'login', array( Idps\QUERY_ARG => 'brand-z' ) );

		$this->assert_start_refused( $this->capture( '\\WPVIP\\SSO\\Security\\refuse_unavailable_idp' ), 'idp_unknown' );
	}

	public function test_a_start_naming_an_idp_not_offered_here_is_refused(): void {
		VIP_SSO_Test_Idps::store( array( VIP_SSO_Test_Idps::entry( 'brand-b', array( 'sites' => array( 5 ) ) ) ), true );
		Idps\reset_request_state();
		VIP_SSO_Test_Idps::request( 'login', array( Idps\QUERY_ARG => 'brand-b' ) );

		$this->assert_start_refused( $this->capture( '\\WPVIP\\SSO\\Security\\refuse_unavailable_idp' ), 'idp_not_offered' );
	}

	public function test_a_selected_idp_passes_the_gate_untouched(): void {
		VIP_SSO_Test_Idps::request( 'login', array( Idps\QUERY_ARG => 'brand-b' ) );

		$result = $this->capture( '\\WPVIP\\SSO\\Security\\refuse_unavailable_idp' );

		$this->assertNull( $result['status'] );
		$this->assertSame( array(), $result['events'] );
	}

	public function test_a_request_outside_sso_is_never_gated(): void {
		VIP_SSO_Test_Idps::request( '', array( Idps\QUERY_ARG => 'brand-z' ) );

		$this->assertNull( $this->capture( '\\WPVIP\\SSO\\Security\\refuse_unavailable_idp' )['status'] );
	}

	public function test_a_response_naming_an_idp_we_do_not_trust_is_refused_as_a_sign_in_response(): void {
		$raw = VIP_SSO_Test_Idps::saml_response( array( 'https://stranger.example.test/entity' ) );
		VIP_SSO_Test_Idps::request( 'verify', array(), $raw );

		$result = $this->capture( '\\WPVIP\\SSO\\Security\\refuse_unavailable_idp' );

		$this->assertSame( 400, $result['status'] );
		$this->assertSame( 'sign_in_response_refused', $result['events'][0]['event'] );
		$this->assertSame( 'idp_unknown', $result['events'][0]['reason'] );
	}

	public function test_a_start_naming_nobody_asks_the_chooser_and_is_refused_when_nothing_takes_it(): void {
		$asked = array();
		add_filter(
			'vip_sso_idp_choice_needed',
			static function ( $redirect ) use ( &$asked ) {
				$asked[] = $redirect;
			}
		);
		VIP_SSO_Test_Idps::request( 'login' );

		$result = $this->capture( '\\WPVIP\\SSO\\Security\\refuse_unavailable_idp' );

		$this->assertCount( 1, $asked, 'The chooser action fired once.' );
		$this->assert_start_refused( $result, 'idp_unknown' );
	}

	public function test_a_signed_in_visitor_at_the_chooser_case_is_left_to_upstream(): void {
		$GLOBALS['__wp_current_user_id'] = 4;
		VIP_SSO_Test_Idps::request( 'login' );

		$this->assertNull( $this->capture( '\\WPVIP\\SSO\\Security\\refuse_unavailable_idp' )['status'] );
	}

	// ---- wp_authenticate 2 ----

	private function force(): void {
		add_filter( 'wpsimplesaml_force', '__return_true' );
	}

	public function test_the_forced_login_start_naming_an_unknown_idp_is_refused_before_the_bound_start(): void {
		$this->force();
		VIP_SSO_Test_Idps::request( '', array( Idps\QUERY_ARG => 'brand-z' ), null, 'wp-login.php' );

		$result = $this->capture( static fn() => \WPVIP\SSO\Security\refuse_unavailable_idp_at_login( '', '' ) );

		$this->assert_start_refused( $result, 'idp_unknown' );
	}

	public function test_a_credential_attempt_is_left_to_its_own_refusal(): void {
		$this->force();
		VIP_SSO_Test_Idps::request( '', array( Idps\QUERY_ARG => 'brand-z' ), null, 'wp-login.php' );

		$this->assertNull( $this->capture( static fn() => \WPVIP\SSO\Security\refuse_unavailable_idp_at_login( 'admin', 'secret' ) )['status'] );
	}

	public function test_an_unforced_site_is_not_refused_at_login(): void {
		VIP_SSO_Test_Idps::request( '', array( Idps\QUERY_ARG => 'brand-z' ), null, 'wp-login.php' );

		$this->assertNull( $this->capture( static fn() => \WPVIP\SSO\Security\refuse_unavailable_idp_at_login( '', '' ) )['status'] );
	}

	public function test_the_forced_start_naming_a_loaded_idp_is_not_refused(): void {
		$this->force();
		VIP_SSO_Test_Idps::request( '', array( Idps\QUERY_ARG => 'brand-b' ), null, 'wp-login.php' );

		$this->assertNull( $this->capture( static fn() => \WPVIP\SSO\Security\refuse_unavailable_idp_at_login( '', '' ) )['status'] );
	}

	// ---- bootstrap ----

	public function test_bootstrap_registers_the_gates_ahead_of_upstream(): void {
		$filters                 = $GLOBALS['__wp_filters'] ?? array();
		$GLOBALS['__wp_filters'] = array();

		try {
			\WPVIP\SSO\bootstrap();
			$redirect = $GLOBALS['__wp_filters']['template_redirect'] ?? array();
			$auth     = $GLOBALS['__wp_filters']['wp_authenticate'] ?? array();
			$args     = $GLOBALS['__wp_action_args']['wp_authenticate']['WPVIP\\SSO\\Security\\refuse_unavailable_idp_at_login'] ?? null;
		} finally {
			$GLOBALS['__wp_filters'] = $filters;
		}

		$this->assertContains( 'WPVIP\\SSO\\Security\\refuse_unavailable_idp', $redirect[8] ?? array() );
		$this->assertContains( 'WPVIP\\SSO\\Security\\refuse_unavailable_idp_at_login', $auth[2] ?? array() );
		$this->assertSame( 2, $args );
	}

	// ---- the record tag binds a response to its IdP ----

	/**
	 * Post the primary's response against a record carrying $tag.
	 *
	 * @param string $tag The IdP tag the record was written with ('' for the primary's).
	 * @return array{status: ?int, message: string, events: array}
	 */
	private function answer_with_record_tag( string $tag ): array {
		// A php-saml instance exists on a real /sso/verify (upstream builds it
		// before its handlers run); without one the gate returns at
		// `! saml_auth()` before it reaches the record tag. The gate also asks
		// Delegation\is_forwarding(), so load that module.
		require_once dirname( __DIR__ ) . '/src/delegation.php';
		$GLOBALS['__saml_instance'] = new class() {
			public function getLastResponseXML() {
				return '';
			}
		};

		putenv( 'VIP_SAML_REJECT_UNSOLICITED=true' );
		$nonce = str_repeat( 'c', 64 );
		$id    = '_req-b';

		$GLOBALS['__wp_option_rows'][1][ '_transient_' . \WPVIP\SSO\Security\SIGN_IN_REQUEST_PREFIX . hash( 'sha256', $nonce ) ] = array(
			'value'    => ( time() + 300 ) . ':' . hash( 'sha256', $id ) . ( '' === $tag ? '' : ':' . $tag ),
			'autoload' => 'no',
		);
		$_COOKIE = array( \WPVIP\SSO\Security\SIGN_IN_BINDING_COOKIE => $nonce );
		$raw     = base64_encode( '<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_r" Version="2.0" InResponseTo="' . $id . '"><saml:Issuer>https://primary.example.test/entity</saml:Issuer></samlp:Response>' );
		VIP_SSO_Test_Idps::request( 'verify', array(), $raw );
		$_POST = array( 'SAMLResponse' => $raw );

		try {
			return $this->capture( '\\WPVIP\\SSO\\Security\\refuse_unsolicited_response' );
		} finally {
			$GLOBALS['__saml_instance'] = false;
			putenv( 'VIP_SAML_REJECT_UNSOLICITED' );
			$_COOKIE = array();
		}
	}

	public function test_a_response_for_another_idp_than_the_record_names_is_an_unbound_request(): void {
		// The record was written by brand-b's start; the response is the primary's.
		$tag_b  = substr( hash( 'sha256', VIP_SSO_Test_Idps::entity_id( 'brand-b' ) ), 0, 16 );
		$result = $this->answer_with_record_tag( $tag_b );

		$this->assertSame( 400, $result['status'] );
		$this->assertSame( 'unbound_request', $result['events'][0]['reason'] );
	}

	public function test_a_response_from_the_idp_the_record_names_is_accepted(): void {
		// The control: a primary record (no tag) answered by the primary.
		$result = $this->answer_with_record_tag( '' );

		$this->assertNull( $result['status'] );
		$this->assertSame( array(), $result['events'] );
	}
}
