<?php
/**
 * Red team 0.18.0 PR-02: on a site that forces SSO, with the login link hidden
 * and two or more IdPs offered, wp-login.php sent every start to the chooser
 * and the chooser sent it back, for ever. The chooser now renders there.
 * Ported from the red team's promises PoC 02.
 *
 * render_chooser() ends in exit, so the decision it makes is read through
 * chooser_bounces().
 */

use PHPUnit\Framework\TestCase;
use WPVIP\SSO\Idps;

use function WPVIP\SSO\Login\chooser_bounces;
use function WPVIP\SSO\Login\offered_idps;

require_once __DIR__ . '/shims/two-factor-core.php';

class ForcedHiddenLinkChooserTest extends TestCase {

	protected function setUp(): void {
		$GLOBALS['__wp_filters']         = array();
		$GLOBALS['__wp_removed_actions'] = array();
		$GLOBALS['__wp_redirects']       = array();
		Idps\reset_request_state();
		VIP_SSO_Test_Idps::reset_request();
		putenv( 'VIP_SAML_IDP_ENTITY_ID=https://primary.example.test/entity' );
		VIP_SSO_Test_Idps::store( array( VIP_SSO_Test_Idps::entry( 'brand-b' ) ) );
		add_filter( 'wpsimplesaml_log_in_link', '__return_false' );
	}

	protected function tearDown(): void {
		putenv( 'VIP_SAML_IDP_ENTITY_ID' );
		$GLOBALS['__wp_filters'] = array();
		unset( $GLOBALS['__wp_redirects'] );
	}

	private function redirect_of( callable $call ): ?string {
		try {
			$call();
		} catch ( RuntimeException $e ) {
			return 0 === strpos( $e->getMessage(), 'redirect:' ) ? substr( $e->getMessage(), 9 ) : null;
		}

		return null;
	}

	public function test_a_forced_site_with_a_hidden_link_renders_the_chooser_instead_of_bouncing(): void {
		add_filter( 'wpsimplesaml_force', '__return_true' );
		add_action( 'wp_authenticate', 'HumanMade\\SimpleSaml\\authenticate_with_sso' );
		add_action( 'vip_sso_idp_choice_needed', 'WPVIP\\SSO\\Login\\redirect_to_chooser' );

		// Hop 1: wp-login.php, forced, no IdP named, goes to the chooser.
		VIP_SSO_Test_Idps::request( '', array(), null, 'wp-login.php' );
		$hop1 = $this->redirect_of( static fn() => \WPVIP\SSO\Security\refuse_unavailable_idp_at_login( '', '' ) );

		$this->assertNotNull( $hop1 );
		$this->assertStringContainsString( 'action=vip-sso-choose', $hop1 );

		// Hop 2: the chooser must not send it back.
		Idps\reset_request_state();
		VIP_SSO_Test_Idps::request( '', array( 'action' => 'vip-sso-choose' ), null, 'wp-login.php' );

		$this->assertCount( 2, offered_idps() );
		$this->assertFalse( chooser_bounces( offered_idps() ), 'The chooser renders its list of IdPs.' );
	}

	public function test_a_site_that_does_not_force_sso_still_honors_the_hidden_link(): void {
		VIP_SSO_Test_Idps::request( '', array( 'action' => 'vip-sso-choose' ), null, 'wp-login.php' );

		$this->assertTrue( chooser_bounces( offered_idps() ) );
	}

	public function test_a_forced_site_with_fewer_than_two_offered_idps_still_goes_back_to_the_login_url(): void {
		add_filter( 'wpsimplesaml_force', '__return_true' );
		VIP_SSO_Test_Idps::store( array() );
		Idps\reset_request_state();
		VIP_SSO_Test_Idps::request( '', array( 'action' => 'vip-sso-choose' ), null, 'wp-login.php' );

		$this->assertCount( 1, offered_idps() );
		$this->assertTrue( chooser_bounces( offered_idps() ) );
	}
}
