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
		unset( $GLOBALS['vip_simple_saml_authenticating'] );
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

	public function test_a_customer_decision_at_an_earlier_priority_wins(): void {
		$this->assertFalse( custom_sso_for_platform_2fa( false ) );
		$this->assertTrue( custom_sso_for_platform_2fa( true ) );
	}

	public function test_no_session_means_enforced(): void {
		$this->assertFalse( is_saml_session(), 'anonymous / application-password requests are not SAML sessions' );
	}

	private function saml_instance( $id, $expires ) {
		$GLOBALS['__saml_instance'] = new class( $id, $expires ) {
			public function __construct( private $id, private $expires ) {}
			public function getLastAssertionId() { return $this->id; }
			public function getLastAssertionNotOnOrAfter() { return $this->expires; }
		};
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
