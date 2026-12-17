<?php
/**
 * The IdP chooser and per-IdP buttons on wp-login.php (plan 0.17.0 sections
 * 3.4 and 10.1; PA-vip-sso-216): what renders with one and with several IdPs
 * offered, where a start with no named IdP is sent, and that a single-IdP
 * site sees no change at all.
 */

use PHPUnit\Framework\TestCase;

use WPVIP\SSO\Idps;

use function WPVIP\SSO\Login\chooser_markup;
use function WPVIP\SSO\Login\chooser_url;
use function WPVIP\SSO\Login\link_url;
use function WPVIP\SSO\Login\redirect_forced_login_to_chooser;
use function WPVIP\SSO\Login\redirect_login_endpoint_to_chooser;
use function WPVIP\SSO\Login\render_link;
use function WPVIP\SSO\Login\replace_upstream_link;

require_once __DIR__ . '/shims/two-factor-core.php';

class LoginChooserTest extends TestCase {

	private const SINGLE_FORM = '<p class="vip-sso-login"><a href="https://example.com/sso/login/?redirect_to=https%3A%2F%2Fexample.com%2Fwp-admin%2F" id="login-via-sso" class="button button-large vip-sso-login-button">SSO Login</a></p>';

	protected function setUp(): void {
		$GLOBALS['__wp_filters']         = array();
		$GLOBALS['__wp_removed_actions'] = array();
		$GLOBALS['__wp_redirects']       = array();
		Idps\reset_request_state();
		VIP_SSO_Test_Idps::reset_request();
		putenv( 'VIP_SAML_IDP_ENTITY_ID=https://primary.example.test/entity' );
		putenv( 'VIP_SAML_IDP_LABEL=Brand A' );
	}

	protected function tearDown(): void {
		putenv( 'VIP_SAML_IDP_ENTITY_ID' );
		putenv( 'VIP_SAML_IDP_LABEL' );
		$GLOBALS['__wp_filters']         = array();
		$GLOBALS['__wp_removed_actions'] = array();
		unset( $GLOBALS['__wp_redirects'] );
	}

	private function two_idps( array $over = array() ): void {
		VIP_SSO_Test_Idps::store( array( VIP_SSO_Test_Idps::entry( 'brand-b', $over ) ) );
	}

	private function forced(): void {
		add_filter( 'wpsimplesaml_force', '__return_true' );
	}

	private function redirect_of( callable $call ): ?string {
		$GLOBALS['__wp_redirects'] = array();

		try {
			$call();
		} catch ( RuntimeException $e ) {
			return 0 === strpos( $e->getMessage(), 'redirect:' ) ? substr( $e->getMessage(), 9 ) : null;
		}

		return null;
	}

	// ---- single-IdP sites see no change ----

	public function test_one_idp_login_form_markup_is_byte_identical_to_the_single_button(): void {
		putenv( 'VIP_SAML_IDP_LABEL' );

		$this->assertSame( self::SINGLE_FORM, render_link( '' ) );
	}

	public function test_a_primary_label_does_not_change_the_single_button_text(): void {
		$this->assertSame( self::SINGLE_FORM, render_link( '' ), 'The label is for the chooser only; the single button keeps the log-in text.' );
	}

	public function test_two_loaded_but_one_offered_renders_the_single_button(): void {
		VIP_SSO_Test_Idps::store( array( VIP_SSO_Test_Idps::entry( 'brand-b', array( 'sites' => array( 5 ) ) ) ), true );

		$this->assertSame( array( 'primary' ), Idps\offered() );
		$this->assertSame( self::SINGLE_FORM, render_link( '' ) );
	}

	public function test_one_idp_redirects_nothing_even_when_forced(): void {
		$this->forced();
		VIP_SSO_Test_Idps::request( '', array(), null, 'wp-login.php' );

		$this->assertNull( $this->redirect_of( 'WPVIP\\SSO\\Login\\redirect_forced_login_to_chooser' ) );
	}

	// ---- several offered: one button per IdP ----

	public function test_several_offered_render_one_named_link_per_idp_in_place_of_the_single_button(): void {
		$this->two_idps();

		$html = render_link( '' );

		$this->assertStringNotContainsString( 'id="login-via-sso"', $html );
		$this->assertSame( 2, substr_count( $html, '<a ' ) );
		$this->assertStringContainsString( 'id="login-via-sso-primary"', $html );
		$this->assertStringContainsString( 'id="login-via-sso-brand-b"', $html );
		$this->assertStringContainsString( '>Sign in with Brand A</a>', $html );
		$this->assertStringContainsString( '>Sign in with Brand BRAND-B</a>', $html );
		$this->assertStringContainsString( 'https://example.com/sso/login/?vip_sso_idp=brand-b&redirect_to=', $html );
		$this->assertStringNotContainsString( 'style=', $html );
	}

	public function test_a_not_offered_idp_gets_no_link_and_the_message_survives(): void {
		VIP_SSO_Test_Idps::store(
			array(
				VIP_SSO_Test_Idps::entry( 'brand-b', array( 'sites' => array( 5 ) ) ),
				VIP_SSO_Test_Idps::entry( 'brand-c' ),
			),
			true
		);

		$html = render_link( '<p class="message">Hi</p>' );

		$this->assertStringStartsWith( '<p class="message">Hi</p>', $html );
		$this->assertStringContainsString( 'brand-c', $html );
		$this->assertStringNotContainsString( 'brand-b', $html );
	}

	public function test_a_label_is_escaped_in_the_form_and_the_chooser(): void {
		$this->two_idps( array( 'label' => 'B <img src=x onerror=alert(1)> "q"' ) );

		foreach ( array( render_link( '' ), chooser_markup( array( 'brand-b' => 'B <img src=x onerror=alert(1)> "q"' ) ) ) as $html ) {
			$this->assertStringNotContainsString( '<img', $html );
			$this->assertStringContainsString( '&lt;img', $html );
		}
	}

	public function test_the_hide_switch_still_hides_the_buttons(): void {
		$this->two_idps();
		add_filter( 'wpsimplesaml_log_in_link', '__return_false' );

		$this->assertSame( 'm', render_link( 'm' ) );
	}

	public function test_link_url_names_the_idp_only_when_given_one(): void {
		$this->assertSame( 'https://example.com/sso/login/?vip_sso_idp=brand-b&redirect_to=https%3A%2F%2Fexample.com%2Fwp-admin%2F', link_url( 'brand-b' ) );
		$this->assertStringNotContainsString( Idps\QUERY_ARG, link_url() );
	}

	// ---- the chooser page ----

	public function test_chooser_markup_has_a_heading_a_list_and_accessible_names(): void {
		$html = chooser_markup(
			array(
				'primary' => 'Brand A',
				'brand-b' => 'Brand B',
			) 
		);

		$this->assertSame( 1, substr_count( $html, '<h2>' ) );
		$this->assertSame( 0, substr_count( $html, '<h1' ), 'core\'s login_header owns the page h1' );
		$this->assertSame( 1, substr_count( $html, '<ul>' ) );
		$this->assertSame( 2, substr_count( $html, '<li>' ) );
		$this->assertStringContainsString( 'class="button button-large vip-sso-login-button"', $html );
		$this->assertStringContainsString( '>Sign in with Brand A</a>', $html );
		$this->assertStringContainsString( 'vip_sso_idp=primary&redirect_to=', $html );
		$this->assertStringNotContainsString( 'style=', $html );
	}

	public function test_chooser_url_carries_the_action_and_the_redirect(): void {
		$this->assertSame( 'https://example.com/wp-login.php?action=vip-sso-choose&redirect_to=https%3A%2F%2Fexample.com%2Fwp-admin%2F', chooser_url() );
	}

	// ---- where a start with no named IdP goes ----

	public function test_forced_wp_login_with_several_offered_redirects_to_the_chooser(): void {
		$this->two_idps();
		$this->forced();
		VIP_SSO_Test_Idps::request( '', array(), null, 'wp-login.php' );

		$this->assertSame( chooser_url(), $this->redirect_of( 'WPVIP\\SSO\\Login\\redirect_forced_login_to_chooser' ) );
	}

	/** @dataProvider forced_cases_that_do_not_redirect */
	public function test_forced_cases_that_never_reach_the_chooser( string $case ): void {
		$this->two_idps();
		$this->forced();
		VIP_SSO_Test_Idps::request( '', 'named' === $case ? array( Idps\QUERY_ARG => 'brand-b' ) : array(), null, 'wp-login.php' );
		$args = array();

		if ( 'credentials' === $case ) {
			$args = array( 'alice', 'secret' );
		} elseif ( 'post_log' === $case ) {
			$_POST['log'] = 'alice';
		} elseif ( 'killed' === $case ) {
			remove_action( 'wp_authenticate', 'HumanMade\\SimpleSaml\\authenticate_with_sso' );
		} elseif ( 'filter_chose' === $case ) {
			add_filter( 'vip_sso_sign_in_idp', static fn() => 'brand-b', 10, 3 );
		} elseif ( 'not_forced' === $case ) {
			$GLOBALS['__wp_filters'] = array();
		}

		try {
			$this->assertNull( $this->redirect_of( static fn() => redirect_forced_login_to_chooser( ...$args ) ), $case );
		} finally {
			unset( $_POST['log'] );
		}
	}

	public static function forced_cases_that_do_not_redirect(): array {
		return array(
			'a named IdP'                                  => array( 'named' ),
			'a credential attempt'                         => array( 'credentials' ),
			'a posted log field'                           => array( 'post_log' ),
			'upstream unhooked (kill switch, VIP Support)' => array( 'killed' ),
			'the sign-in rule chose'                       => array( 'filter_chose' ),
			'not forced'                                   => array( 'not_forced' ),
		);
	}

	public function test_a_named_unknown_key_is_left_for_the_refusal_not_the_chooser(): void {
		$this->two_idps();
		$this->forced();
		VIP_SSO_Test_Idps::request( '', array( Idps\QUERY_ARG => 'nope' ), null, 'wp-login.php' );

		$this->assertNull( $this->redirect_of( 'WPVIP\\SSO\\Login\\redirect_forced_login_to_chooser' ) );
		$this->assertSame( 'idp_unknown', Idps\refusal() );
	}

	public function test_the_login_endpoint_with_no_key_redirects_to_the_chooser_forced_or_not(): void {
		$this->two_idps();
		VIP_SSO_Test_Idps::request( 'login' );

		$this->assertSame( chooser_url(), $this->redirect_of( 'WPVIP\\SSO\\Login\\redirect_login_endpoint_to_chooser' ) );
	}

	public function test_the_login_endpoint_with_a_key_or_a_posted_response_does_not_redirect(): void {
		$this->two_idps();
		VIP_SSO_Test_Idps::request( 'login', array( Idps\QUERY_ARG => 'brand-b' ) );
		$this->assertNull( $this->redirect_of( 'WPVIP\\SSO\\Login\\redirect_login_endpoint_to_chooser' ) );

		Idps\reset_request_state();
		VIP_SSO_Test_Idps::request( 'login', array(), VIP_SSO_Test_Idps::saml_response( array( 'x' ) ) );
		$this->assertNull( $this->redirect_of( 'WPVIP\\SSO\\Login\\redirect_login_endpoint_to_chooser' ) );
	}

	public function test_a_signed_in_user_is_not_redirected(): void {
		$this->two_idps();
		$this->forced();
		VIP_SSO_Test_Idps::request( '', array(), null, 'wp-login.php' );
		$GLOBALS['__wp_current_user_id'] = 1;

		try {
			$this->assertNull( $this->redirect_of( 'WPVIP\\SSO\\Login\\redirect_forced_login_to_chooser' ) );
		} finally {
			$GLOBALS['__wp_current_user_id'] = 0;
		}
	}

	// ---- hook order ----

	public function test_the_redirects_run_at_8_ahead_of_the_starts_at_9(): void {
		replace_upstream_link();

		$this->assertContains( 'WPVIP\\SSO\\Login\\redirect_forced_login_to_chooser', $GLOBALS['__wp_filters']['wp_authenticate'][8] ?? array() );
		$this->assertContains( 'WPVIP\\SSO\\Login\\redirect_login_endpoint_to_chooser', $GLOBALS['__wp_filters']['wpsimplesaml_action_login'][8] ?? array() );
		$this->assertContains( 'WPVIP\\SSO\\Login\\render_chooser', $GLOBALS['__wp_filters']['login_form_vip-sso-choose'][10] ?? array() );
		$this->assertSame( 2, $GLOBALS['__wp_action_args']['wp_authenticate']['WPVIP\\SSO\\Login\\redirect_forced_login_to_chooser'] );
	}
}
