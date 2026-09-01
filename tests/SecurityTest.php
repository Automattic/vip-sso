<?php

use PHPUnit\Framework\TestCase;

use function WPVIP\SimpleSaml\Security\allowed_hosts;
use function WPVIP\SimpleSaml\Security\force_sso;
use function WPVIP\SimpleSaml\Security\is_fresh_login;
use function WPVIP\SimpleSaml\Security\is_replayed_assertion;
use function WPVIP\SimpleSaml\Security\reject_replayed_assertion;
use function WPVIP\SimpleSaml\Security\note_saml_authentication;
use function WPVIP\SimpleSaml\Security\attach_saml_session_flag;
use function WPVIP\SimpleSaml\Security\is_saml_session;
use function WPVIP\SimpleSaml\Security\custom_sso_for_platform_2fa;
use function WPVIP\SimpleSaml\Security\idp_logout_url;
use function WPVIP\SimpleSaml\Security\remember_saml_session_for_logout;
use function WPVIP\SimpleSaml\Security\end_sessions_named_in;

class SecurityTest extends TestCase {

	protected function tearDown(): void {
		putenv( 'VIP_SAML_ALLOWED_HOSTS' );
		unset( $_ENV['VIP_SAML_ALLOWED_HOSTS'] );
		putenv( 'VIP_SAML_KILL_SWITCH' );
		unset( $_ENV['VIP_SAML_KILL_SWITCH'] );
		$GLOBALS['__wp_current_user_id'] = 0;
		$GLOBALS['__wp_site_transients'] = [];
		$GLOBALS['__saml_instance']      = false;
		$GLOBALS['__wp_session_token']   = '';
		$GLOBALS['__wp_sessions']        = [];
		unset( $GLOBALS['vip_simple_saml_authenticating'], $GLOBALS['vip_simple_saml_logout_session'], $GLOBALS['__wp_cookie_cleared'] );
		$GLOBALS['__wp_users'] = [];
	}

	public function test_platform_2fa_is_enforced_for_a_password_session(): void {
		$GLOBALS['__wp_current_user_id'] = 5;
		$GLOBALS['__wp_session_token']   = 'tok';
		$GLOBALS['__wp_sessions'][5]['tok'] = [ 'login' => time() ];

		$this->assertFalse( is_saml_session() );
		$this->assertFalse( custom_sso_for_platform_2fa( null ), 'platform keeps enforcing 2FA for non-SAML sessions' );
	}

	public function test_platform_2fa_is_exempt_for_a_saml_session(): void {
		$GLOBALS['__wp_current_user_id'] = 5;
		$GLOBALS['__wp_session_token']   = 'tok';
		$GLOBALS['__wp_sessions'][5]['tok'] = [ 'login' => time(), 'vip_saml' => true ];

		$this->assertTrue( is_saml_session() );
		$this->assertTrue( custom_sso_for_platform_2fa( null ) );
	}

	public function test_the_saml_sign_on_request_itself_is_exempt_and_flags_its_session(): void {
		$this->assertSame( [ 'login' => 1 ], attach_saml_session_flag( [ 'login' => 1 ] ), 'no flag before SAML authentication' );

		$this->assertNull( note_saml_authentication( null ), 'pass-through' );

		$this->assertSame( [ 'login' => 1, 'vip_saml' => true ], attach_saml_session_flag( [ 'login' => 1 ] ) );
		$this->assertTrue( custom_sso_for_platform_2fa( null ), 'the sign-on request is treated as SAML before the cookie exists' );
	}

	public function test_sign_on_stores_what_a_logout_request_must_name(): void {
		$this->saml_instance( '_fresh', time() + 300, 'https://idp.example.com/slo' );
		note_saml_authentication( null );

		$session = attach_saml_session_flag( [ 'login' => 1 ] );

		$this->assertSame( 'jane@example.com', $session['vip_saml_name_id'] );
		$this->assertSame( 'idx-1', $session['vip_saml_session_index'] );
		$this->assertStringContainsString( 'emailAddress', $session['vip_saml_name_id_format'] );
	}

	public function test_sp_initiated_logout_sends_the_idp_a_logout_request_for_a_saml_session(): void {
		$auth = $this->saml_instance( '_x', time() + 300, 'https://idp.example.com/slo' );
		$GLOBALS['__wp_current_user_id'] = 5;
		$GLOBALS['__wp_session_token']   = 'tok';
		$GLOBALS['__wp_sessions'][5]['tok'] = [ 'vip_saml' => true, 'vip_saml_name_id' => 'jane@example.com', 'vip_saml_name_id_format' => 'fmt', 'vip_saml_session_index' => 'idx-1' ];

		remember_saml_session_for_logout();
		$url = idp_logout_url( $GLOBALS['vip_simple_saml_logout_session'] );

		$this->assertSame( 'https://idp.example.com/slo?SAMLRequest=abc', $url );
		$this->assertSame( 'jane@example.com', $auth->logout_args[2], 'names the IdP session' );
		$this->assertSame( 'idx-1', $auth->logout_args[3] );
		$this->assertTrue( $auth->logout_args[4], 'stay: the URL comes back for WordPress to redirect to' );
	}

	public function test_logout_stays_local_without_a_saml_session_or_an_idp_slo_url(): void {
		$this->saml_instance( '_x', time() + 300, 'https://idp.example.com/slo' );
		$this->assertNull( idp_logout_url( null ), 'password session' );
		$this->assertNull( idp_logout_url( [ 'login' => 1 ] ), 'session without the SAML flag' );

		$this->saml_instance( '_x', time() + 300, '' );
		$this->assertNull( idp_logout_url( [ 'vip_saml' => true, 'vip_saml_name_id' => 'j', 'vip_saml_name_id_format' => '', 'vip_saml_session_index' => '' ] ), 'IdP without single logout' );
	}

	public function test_an_idp_logout_request_ends_every_session_of_the_named_user_only(): void {
		$xml = '<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_r1" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><saml:Issuer>idp</saml:Issuer><saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">jane@example.com</saml:NameID></samlp:LogoutRequest>';
		$auth = $this->saml_instance( '_x', time() + 300, 'https://idp.example.com/slo', $xml );
		$jane = new WP_User( 5, 'jane@example.com' );
		$GLOBALS['__wp_users']['jane@example.com'] = $jane;
		$GLOBALS['__wp_sessions'][5] = [ 'tok-a' => [ 'vip_saml' => true ], 'tok-b' => [ 'login' => 1 ] ];
		// This browser belongs to someone else.
		$GLOBALS['__wp_current_user_id'] = 9;
		$GLOBALS['__wp_session_token']   = 'other';
		$GLOBALS['__wp_sessions'][9]['other'] = [ 'login' => 1 ];
		unset( $GLOBALS['__wp_cookie_cleared'] );

		end_sessions_named_in( $auth );

		$this->assertSame( [], $GLOBALS['__wp_sessions'][5], 'all of Jane\'s sessions, every device' );
		$this->assertArrayNotHasKey( '__wp_cookie_cleared', $GLOBALS, 'someone else\'s browser is left alone' );
		$this->assertSame( [ 'login' => 1 ], $GLOBALS['__wp_sessions'][9]['other'] );
	}

	public function test_a_customer_decision_at_an_earlier_priority_wins(): void {
		$this->assertFalse( custom_sso_for_platform_2fa( false ) );
		$this->assertTrue( custom_sso_for_platform_2fa( true ) );
	}

	public function test_no_session_means_enforced(): void {
		$this->assertFalse( is_saml_session(), 'anonymous / application-password requests are not SAML sessions' );
	}

	private function saml_instance( $id, $expires, $slo_url = '', $request_xml = '' ) {
		$GLOBALS['__saml_instance'] = new class( $id, $expires, $slo_url, $request_xml ) {
			public $logout_args = null;
			public function __construct( private $id, private $expires, private $slo_url, private $request_xml ) {}
			public function getLastAssertionId() { return $this->id; }
			public function getLastAssertionNotOnOrAfter() { return $this->expires; }
			public function getNameId() { return 'jane@example.com'; }
			public function getNameIdFormat() { return 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress'; }
			public function getSessionIndex() { return 'idx-1'; }
			public function getSLOurl() { return $this->slo_url; }
			public function logout( ...$args ) { $this->logout_args = $args; return $this->slo_url . '?SAMLRequest=abc'; }
			public function getLastRequestXML() { return $this->request_xml; }
			public function getSettings() { return new class { public function getSPkey() { return null; } }; }
		};
		return $GLOBALS['__saml_instance'];
	}

	public function test_an_assertion_is_accepted_once_and_refused_after(): void {
		$this->assertFalse( is_replayed_assertion( '_abc123', time() + 300 ), 'first sight' );
		$this->assertTrue( is_replayed_assertion( '_abc123', time() + 300 ), 'replay' );
		$this->assertFalse( is_replayed_assertion( '_other', time() + 300 ), 'a different assertion is unaffected' );
	}

	public function test_the_record_lives_as_long_as_the_assertion_is_valid(): void {
		is_replayed_assertion( '_abc123', time() + 900 );
		$row = $GLOBALS['__wp_site_transients'][ 'vip_saml_seen_' . md5( '_abc123' ) ];
		$this->assertEqualsWithDelta( 900, $row['ttl'], 2 );

		is_replayed_assertion( '_past', time() - 10 );
		$this->assertSame( 300, $GLOBALS['__wp_site_transients'][ 'vip_saml_seen_' . md5( '_past' ) ]['ttl'], 'unknown/past window falls back to 5 minutes' );

		is_replayed_assertion( '_short', time() + 5 );
		$this->assertSame( 60, $GLOBALS['__wp_site_transients'][ 'vip_saml_seen_' . md5( '_short' ) ]['ttl'], 'never shorter than a minute' );

		is_replayed_assertion( '_long', time() + 10 * DAY_IN_SECONDS );
		$this->assertSame( DAY_IN_SECONDS, $GLOBALS['__wp_site_transients'][ 'vip_saml_seen_' . md5( '_long' ) ]['ttl'], 'capped at a day' );
	}

	public function test_an_empty_assertion_id_fails_closed(): void {
		$this->assertTrue( is_replayed_assertion( '', time() + 300 ) );
	}

	public function test_the_filter_passes_a_fresh_assertion_through_untouched(): void {
		$this->saml_instance( '_fresh', time() + 300 );
		$user = new WP_User( 7, 'x@example.com' );

		$this->assertSame( $user, reject_replayed_assertion( $user, 'x@example.com', [], 'nid' ), 'a resolved user is passed through' );

		$this->saml_instance( '_another', time() + 300 );
		$this->assertNull( reject_replayed_assertion( null, 'x@example.com', [], 'nid' ), 'null stays null for upstream to match' );
	}

	public function test_the_filter_dies_with_403_on_a_replayed_assertion(): void {
		$this->saml_instance( '_used', time() + 300 );
		reject_replayed_assertion( null, 'x@example.com', [], 'nid' );

		try {
			reject_replayed_assertion( null, 'x@example.com', [], 'nid' );
			$this->fail( 'replay must die' );
		} catch ( RuntimeException $e ) {
			$this->assertSame( 403, $e->getCode() );
			$this->assertStringContainsString( 'already been used', $e->getMessage() );
		}
	}

	public function test_the_filter_dies_when_no_saml_instance_exists(): void {
		$GLOBALS['__saml_instance'] = false; // cannot verify: fail closed
		$this->expectException( RuntimeException::class );
		reject_replayed_assertion( null, 'x@example.com', [], 'nid' );
	}

	public function test_a_sign_in_with_no_current_user_is_a_fresh_login(): void {
		$this->assertTrue( is_fresh_login( 5 ) );
	}

	public function test_a_cookie_refresh_for_the_signed_in_user_is_not_a_login(): void {
		$GLOBALS['__wp_current_user_id'] = 5;
		$this->assertFalse( is_fresh_login( 5 ), 'password change / session extension' );
		$this->assertTrue( is_fresh_login( 9 ), 'a different user signing in still counts' );
	}

	public function test_no_extra_hosts_configured_passes_through(): void {
		$this->assertSame( [ 'existing.example.com' ], allowed_hosts( [ 'existing.example.com' ] ) );
	}

	public function test_bare_hostnames_are_merged_in(): void {
		putenv( 'VIP_SAML_ALLOWED_HOSTS=site-a.example.com, site-b.example.com' );

		$result = allowed_hosts( [ 'existing.example.com' ] );

		$this->assertSame( [ 'existing.example.com', 'site-a.example.com', 'site-b.example.com' ], array_values( $result ) );
	}

	public function test_full_urls_are_normalized_to_bare_hosts(): void {
		putenv( 'VIP_SAML_ALLOWED_HOSTS=https://site-a.example.com/some/path' );

		$result = allowed_hosts( [] );

		$this->assertSame( [ 'site-a.example.com' ], array_values( $result ) );
	}

	public function test_kill_switch_does_not_affect_allowed_hosts(): void {
		// allowed_hosts() has no kill-switch check of its own - it's a pure
		// allowlist filter, not a force/enable decision. Documenting that
		// explicitly here so a future change doesn't assume otherwise.
		putenv( 'VIP_SAML_KILL_SWITCH=true' );
		putenv( 'VIP_SAML_ALLOWED_HOSTS=site-a.example.com' );

		$this->assertSame( [ 'site-a.example.com' ], array_values( allowed_hosts( [] ) ) );
	}
}
