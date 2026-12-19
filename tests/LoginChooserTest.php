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
use function WPVIP\SSO\Login\redirect_to_chooser;
use function WPVIP\SSO\Login\render_chooser;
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

		$this->assertNull( $this->redirect_of( static fn() => redirect_to_chooser( 'https://example.com/wp-admin/' ) ) );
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

		// Two layers: Idps\normalize() strips tags with sanitize_text_field() when the
		// entry loads, so the form's link never holds the tag at all (stricter than
		// escaping); the chooser renderer escapes whatever label it is handed.
		$form = render_link( '' );
		$this->assertStringNotContainsString( '<img', $form );
		$this->assertStringNotContainsString( 'onerror', $form, 'normalize() already removed the tag' );
		$this->assertStringContainsString( '&quot;q&quot;', $form, 'what is left is escaped' );

		$chooser = chooser_markup( array( 'brand-b' => 'B <img src=x onerror=alert(1)> "q"' ) );
		$this->assertStringNotContainsString( '<img', $chooser );
		$this->assertStringContainsString( '&lt;img', $chooser );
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
	// 214's gates refuse such a start at template_redirect 8 and wp_authenticate 2
	// and fire vip_sso_idp_choice_needed first; the chooser takes it there.

	public function test_the_login_endpoint_with_no_key_reaches_the_chooser_through_the_real_gate(): void {
		$this->two_idps();
		replace_upstream_link();
		VIP_SSO_Test_Idps::request( 'login' );

		$this->assertSame( chooser_url(), $this->redirect_of( 'WPVIP\\SSO\\Security\\refuse_unavailable_idp' ) );
	}

	public function test_forced_wp_login_with_no_key_reaches_the_chooser_through_the_real_gate(): void {
		$this->two_idps();
		$this->forced();
		replace_upstream_link();
		VIP_SSO_Test_Idps::request( '', array(), null, 'wp-login.php' );

		$this->assertSame( chooser_url(), $this->redirect_of( 'WPVIP\\SSO\\Security\\refuse_unavailable_idp_at_login' ) );
	}

	public function test_the_redirect_carries_the_redirect_the_gate_passes(): void {
		$this->two_idps();
		VIP_SSO_Test_Idps::request( 'login' );

		$this->assertSame( chooser_url( 'https://example.com/after/' ), $this->redirect_of( static fn() => redirect_to_chooser( 'https://example.com/after/' ) ) );
	}

	/** @dataProvider cases_that_do_not_redirect */
	public function test_cases_that_are_left_to_the_gate_to_refuse( string $case ): void {
		$this->two_idps();
		VIP_SSO_Test_Idps::request( 'login', 'named' === $case ? array( Idps\QUERY_ARG => 'brand-b' ) : array() );

		if ( 'credentials' === $case ) {
			$_POST['log'] = 'alice';
		} elseif ( 'password' === $case ) {
			$_POST['pwd'] = 'secret';
		} elseif ( 'response' === $case ) {
			$_POST['SAMLResponse'] = 'x';
		} elseif ( 'signed_in' === $case ) {
			$GLOBALS['__wp_current_user_id'] = 1;
		} elseif ( 'filter_chose' === $case ) {
			add_filter( 'vip_sso_sign_in_idp', static fn() => 'brand-b', 10, 3 );
		} elseif ( 'killed' === $case ) {
			putenv( 'VIP_SAML_KILL_SWITCH=1' );
		} elseif ( 'unknown' === $case ) {
			VIP_SSO_Test_Idps::request( 'login', array( Idps\QUERY_ARG => 'nope' ) );
		}

		try {
			$this->assertNull( $this->redirect_of( static fn() => redirect_to_chooser( 'https://example.com/wp-admin/' ) ), $case );
		} finally {
			unset( $_POST['log'], $_POST['pwd'], $_POST['SAMLResponse'] );
			$GLOBALS['__wp_current_user_id'] = 0;
			putenv( 'VIP_SAML_KILL_SWITCH' );
		}
	}

	public static function cases_that_do_not_redirect(): array {
		return array(
			'a named IdP'              => array( 'named' ),
			'an unknown key (refused)' => array( 'unknown' ),
			'a posted log field'       => array( 'credentials' ),
			'a posted pwd field'       => array( 'password' ),
			'a posted SAMLResponse'    => array( 'response' ),
			'a signed-in user'         => array( 'signed_in' ),
			'the sign-in rule chose'   => array( 'filter_chose' ),
			'the kill switch'          => array( 'killed' ),
		);
	}

	public function test_a_signed_in_user_asking_for_reauth_gets_the_chooser(): void {
		$this->two_idps();
		VIP_SSO_Test_Idps::request( '', array(), null, 'wp-login.php' );
		$GLOBALS['__wp_current_user_id'] = 1;
		$_REQUEST['reauth']              = '1';

		try {
			$this->assertSame( chooser_url( 'https://example.com/wp-admin/' ), $this->redirect_of( static fn() => redirect_to_chooser( 'https://example.com/wp-admin/' ) ) );
		} finally {
			$GLOBALS['__wp_current_user_id'] = 0;
			unset( $_REQUEST['reauth'] );
		}
	}

	// ---- hostile redirect_to (review Q5) ----
	// Upstream's get_redirection_url() accepts any value FILTER_VALIDATE_URL
	// passes; the shim returns whatever the test sets, the worst case. Our own
	// redirects go to wp_login_url() only, and the final landing is core's
	// wp_safe_redirect() / wp_validate_redirect() host check.

	/** @dataProvider hostile_redirects */
	public function test_a_hostile_redirect_to_never_becomes_our_redirect_target_or_a_landing_off_site( string $hostile ): void {
		$this->two_idps();
		VIP_SSO_Test_Idps::request( 'login' );
		$GLOBALS['__saml_redirect_url'] = $hostile;
		$_REQUEST['redirect_to']        = $hostile;

		try {
			$from_gate = $this->redirect_of( static fn() => redirect_to_chooser( $hostile ) );
			$from_req  = $this->redirect_of( static fn() => redirect_to_chooser() );
			$back      = $this->redirect_of(
				static function () {
					VIP_SSO_Test_Idps::store( array() );
					Idps\reset_request_state();
					render_chooser();
				}
			);
		} finally {
			unset( $GLOBALS['__saml_redirect_url'], $_REQUEST['redirect_to'] );
		}

		$landing_fallback = 'https://example.com/wp-admin/';

		foreach ( array( 'the gate\'s value' => $from_gate, 'the request\'s value' => $from_req ) as $which => $location ) {
			$this->assertNotNull( $location, $which );
			$this->assertSame( 0, strpos( $location, wp_login_url() . '?action=vip-sso-choose&redirect_to=' ), $which . ': our redirect is the login URL and nothing else.' );
			$this->assertSame( 'example.com', wp_parse_url( $location, PHP_URL_HOST ), $which );
			$this->assertSame( 1, substr_count( $location, '?' ), $which . ': the hostile text stays encoded inside one value.' );

			parse_str( (string) wp_parse_url( $location, PHP_URL_QUERY ), $query );
			$this->assertSame( $landing_fallback, wp_validate_redirect( rawurldecode( (string) $query['redirect_to'] ), $landing_fallback ), $which . ': core would not land there.' );
		}

		$this->assertSame( 0, strpos( (string) $back, wp_login_url() ), 'The one-IdP fallback also goes to the login URL.' );
		$this->assertSame( 'example.com', wp_parse_url( (string) $back, PHP_URL_HOST ) );
	}

	public function test_a_hostile_redirect_to_is_encoded_in_every_chooser_link(): void {
		$GLOBALS['__saml_redirect_url'] = 'https://evil.example.net/phish?a="><script>alert(1)</script>';

		try {
			$html = chooser_markup( array( 'primary' => 'Brand A', 'brand-b' => 'Brand B' ) );
		} finally {
			unset( $GLOBALS['__saml_redirect_url'] );
		}

		$this->assertStringNotContainsString( '<script>', $html );
		$this->assertStringNotContainsString( 'https://evil.example.net', $html, 'Only the encoded form is in a link.' );
		preg_match_all( '/href="([^"]+)"/', $html, $links );
		$this->assertCount( 2, $links[1] );

		foreach ( $links[1] as $href ) {
			$this->assertSame( 0, strpos( $href, 'https://example.com/sso/login/?' ) );
		}
	}

	public static function hostile_redirects(): array {
		return array(
			'off-site absolute URL' => array( 'https://evil.example.net/steal' ),
			'protocol-relative URL' => array( '//evil.example.net/steal' ),
			'javascript: URL'       => array( 'javascript:alert(document.cookie)' ),
		);
	}

	// ---- the chooser page honors the switches (review Q6) ----

	public function test_the_chooser_page_goes_back_to_the_login_url_when_the_link_is_hidden(): void {
		$this->two_idps();
		VIP_SSO_Test_Idps::request( '', array(), null, 'wp-login.php' );
		add_filter( 'wpsimplesaml_log_in_link', '__return_false' );
		unset( $GLOBALS['__wp_nocache_headers'] );

		$this->assertSame( wp_login_url( 'https://example.com/wp-admin/' ), $this->redirect_of( static fn() => render_chooser() ) );
		$this->assertArrayNotHasKey( '__wp_nocache_headers', $GLOBALS, 'No chooser page was started.' );
	}

	public function test_the_chooser_page_answers_the_kill_switch_with_the_usual_503(): void {
		$this->two_idps();
		VIP_SSO_Test_Idps::request( '', array(), null, 'wp-login.php' );
		putenv( 'VIP_SAML_KILL_SWITCH=1' );

		try {
			render_chooser();
			$this->fail( 'The kill switch must end the request.' );
		} catch ( RuntimeException $e ) {
			$this->assertSame( 503, $e->getCode() );
			$this->assertSame( 'Single sign-on is turned off on this site.', $e->getMessage() );
		} finally {
			putenv( 'VIP_SAML_KILL_SWITCH' );
		}
	}

	public function test_the_chooser_page_renders_when_the_link_shows_and_the_switch_is_off(): void {
		$this->two_idps();
		VIP_SSO_Test_Idps::request( '', array(), null, 'wp-login.php' );

		$this->assertTrue( \WPVIP\SSO\Login\should_render() );
		$this->assertSame( 2, count( \WPVIP\SSO\Login\offered_idps() ) );
	}

	// ---- hook registration ----

	public function test_the_chooser_hooks_in_on_the_gates_action_and_no_start_hook_is_added(): void {
		replace_upstream_link();

		$this->assertContains( 'WPVIP\\SSO\\Login\\redirect_to_chooser', $GLOBALS['__wp_filters']['vip_sso_idp_choice_needed'][10] ?? array() );
		$this->assertContains( 'WPVIP\\SSO\\Login\\render_chooser', $GLOBALS['__wp_filters']['login_form_vip-sso-choose'][10] ?? array() );
		$this->assertArrayNotHasKey( 'wp_authenticate', $GLOBALS['__wp_filters'], 'Nothing of ours rides the start hooks: the gates run first.' );
		$this->assertArrayNotHasKey( 'wpsimplesaml_action_login', $GLOBALS['__wp_filters'] );
	}
}
