<?php
/**
 * PA-vip-sso-151: a sign-out on the site that sends the IdP a LogoutRequest
 * (single_logout_at_idp()) ends the same sessions a LogoutRequest from the IdP
 * would (end_logout_sessions()), before the browser leaves for the IdP. Before
 * this, only this browser's session ended here and the LogoutResponse ended
 * only the session on the host it landed on, so a network subsite on another
 * host stayed signed in.
 *
 * The IdP configuration is a real php-saml Settings (its own throwaway
 * certificate), so the scope comes from Identity\verified_idp() exactly as on
 * the IdP-initiated paths. wp_redirect() throws in the harness, so whatever
 * state is seen after the throw is the state at the redirect.
 */

use PHPUnit\Framework\TestCase;

use function WPVIP\SSO\Identity\reset_request_state;
use function WPVIP\SSO\Identity\write_binding;
use function WPVIP\SSO\Security\name_id_hash;
use function WPVIP\SSO\Security\single_logout_at_idp;

class SpLogoutSessionScopeTest extends TestCase {

	private const EMAIL_FORMAT = 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress';
	private const IDP_A        = 'https://idp-a.corp.example/realm';
	private const IDP_B        = 'https://idp-b.other.example';
	private const SLO          = 'https://idp-a.corp.example/slo';
	private const JANE         = 5;
	private const BOB          = 6;

	/** @var array<string, string> Certificate per IdP entityId. */
	private static array $certs = [];

	public static function setUpBeforeClass(): void {
		foreach ( [ self::IDP_A, self::IDP_B ] as $idp ) {
			$pkey = openssl_pkey_new( [ 'private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA ] );
			$x509 = openssl_csr_sign( openssl_csr_new( [ 'CN' => 'unit-test-idp' ], $pkey ), null, $pkey, 1 );
			openssl_x509_export( $x509, $cert );
			self::$certs[ $idp ] = $cert;
		}
	}

	protected function setUp(): void {
		$this->reset_state();
	}

	protected function tearDown(): void {
		$this->reset_state();
	}

	private function reset_state(): void {
		$GLOBALS['wpdb']->reset();
		putenv( 'VIP_SAML_KILL_SWITCH' );
		putenv( 'VIP_SAML_IDENTITY_BINDING' );
		unset( $_ENV['VIP_SAML_KILL_SWITCH'], $_ENV['VIP_SAML_IDENTITY_BINDING'], $GLOBALS['vip_simple_saml_logout_session'], $GLOBALS['__wp_cookie_cleared'] );
		$GLOBALS['__vip_env']            = [];
		$GLOBALS['__wp_filters']         = [];
		$GLOBALS['__wp_current_blog']    = 1;
		$GLOBALS['__wp_current_user_id'] = 0;
		$GLOBALS['__wp_session_token']   = '';
		$GLOBALS['__wp_sessions']        = [];
		$GLOBALS['__wp_users']           = [];
		$GLOBALS['__wp_user_meta']       = [];
		$GLOBALS['__wp_is_multisite']    = false;
		$GLOBALS['__wp_option_rows']     = [];
		$GLOBALS['__wp_site_transients'] = [];
		$GLOBALS['__wp_redirects']       = [];
		$GLOBALS['__saml_instance']      = false;
		reset_request_state();
	}

	// --- harness ------------------------------------------------------------------

	private function network_mode(): void {
		$GLOBALS['__wp_is_multisite'] = true;
		add_filter( 'wpsimplesaml_network_activated', '\\WPVIP\\SSO\\network_mode', 10 );
	}

	/** A multisite whose sites each have their own SSO config (VIP_SAML_NETWORK_MODE=false). */
	private function per_site_network(): void {
		$GLOBALS['__wp_is_multisite'] = true;
		$GLOBALS['__vip_env']         = [ 'WPVIP_SSO_NETWORK_MODE' => 'false' ];
		add_filter( 'wpsimplesaml_network_activated', '\\WPVIP\\SSO\\network_mode', 10 );
	}

	/** This site's php-saml Auth, configured for $idp, with or without an SLO URL. */
	private function site_configured_for( string $idp, string $slo_url = self::SLO, ?\Throwable $fails = null ) {
		$settings = new \OneLogin\Saml2\Settings( [
			'strict' => false,
			'sp'     => [
				'entityId'                 => 'https://sp.corp.example/',
				'assertionConsumerService' => [ 'url' => 'https://sp.corp.example/sso/verify/' ],
				'singleLogoutService'      => [ 'url' => 'https://sp.corp.example/sso/sls' ],
			],
			'idp'    => [
				'entityId'            => $idp,
				'singleSignOnService' => [ 'url' => $idp . '/sso' ],
				'x509cert'            => self::$certs[ $idp ],
			],
		], false );

		$GLOBALS['__saml_instance'] = new class( $settings, $slo_url, $fails ) {
			public function __construct( private $settings, private $slo_url, private $fails ) {}
			public function getSettings() { return $this->settings; }
			public function getSLOurl() { return $this->slo_url; }
			public function getLastRequestID() { return '_out-151'; }
			public function logout( ...$args ) {
				if ( $this->fails ) {
					throw $this->fails;
				}
				return $this->slo_url . '?SAMLRequest=abc';
			}
		};
	}

	private function user( int $id, string $email ): WP_User {
		$user                            = new WP_User( $id, $email );
		$GLOBALS['__wp_users'][ $email ] = $user;

		return $user;
	}

	/** What login_form_logout remembered from the SAML session that signed out. */
	private function remembered_saml_session(): void {
		$GLOBALS['vip_simple_saml_logout_session'] = [
			'vip_saml'                => true,
			'vip_saml_name_id'        => 'jane@corp.example',
			'vip_saml_name_id_format' => self::EMAIL_FORMAT,
			'vip_saml_session_index'  => 'idx-1',
		];
	}

	/**
	 * Jane's sessions after wp_logout() destroyed this browser's: a SAML
	 * session on site 1, one on site 2, a password session, and an old SAML
	 * session with no site. Bob, another account, has one session.
	 */
	private function sessions(): void {
		$this->user( self::JANE, 'jane@corp.example' );
		$this->user( self::BOB, 'bob@corp.example' );
		$GLOBALS['__wp_sessions'][ self::JANE ] = [
			'saml-1'   => [ 'vip_saml' => true, 'vip_saml_site' => 1 ],
			'saml-2'   => [ 'vip_saml' => true, 'vip_saml_site' => 2 ],
			'password' => [ 'login' => 1 ],
			'legacy'   => [ 'vip_saml' => true ],
		];
		$GLOBALS['__wp_sessions'][ self::BOB ]  = [ 'bob' => [ 'vip_saml' => true, 'vip_saml_site' => 1 ] ];
	}

	/** Run the wp_logout callback; return [ redirect URL or null, audit log ]. */
	private function sign_out( int $user_id = self::JANE ): array {
		$redirect = null;
		$log      = (string) tempnam( sys_get_temp_dir(), 'vipsso' );
		$previous = ini_set( 'error_log', $log );

		try {
			single_logout_at_idp( $user_id );
		} catch ( RuntimeException $e ) {
			$this->assertStringStartsWith( 'redirect:', $e->getMessage() );
			$redirect = substr( $e->getMessage(), strlen( 'redirect:' ) );
		} finally {
			ini_set( 'error_log', (string) $previous );
		}

		$text = (string) file_get_contents( $log );
		unlink( $log );

		return [ $redirect, $text ];
	}

	private function assert_bob_untouched(): void {
		$this->assertSame( [ 'bob' => [ 'vip_saml' => true, 'vip_saml_site' => 1 ] ], $GLOBALS['__wp_sessions'][ self::BOB ], 'another account is untouched' );
	}

	// --- every session: single site and network mode -------------------------------

	public function test_a_single_site_sign_out_ends_every_session_of_the_user_before_the_redirect(): void {
		$this->site_configured_for( self::IDP_A );
		$this->remembered_saml_session();
		$this->sessions();

		[ $redirect, $log ] = $this->sign_out();

		$this->assertSame( self::SLO . '?SAMLRequest=abc', $redirect );
		$this->assertSame( [], $GLOBALS['__wp_sessions'][ self::JANE ], 'every session, every device, as an IdP logout would' );
		$this->assert_bob_untouched();
		$this->assertStringContainsString( 'vip-sso audit {"event":"slo_sessions_ended","user_id":5}', $log );
		$this->assertLessThan( strpos( $log, '"event":"slo_request_sent"' ), strpos( $log, '"event":"slo_sessions_ended"' ), 'ended before the request is sent' );
	}

	public function test_a_main_site_sign_out_in_network_mode_ends_the_subsite_session(): void {
		$this->network_mode();
		$this->site_configured_for( self::IDP_A );
		$this->remembered_saml_session();
		$this->sessions();

		[ $redirect ] = $this->sign_out();

		$this->assertNotNull( $redirect );
		$this->assertSame( [], $GLOBALS['__wp_sessions'][ self::JANE ], 'the subsite session (saml-2) ends with the rest' );
		$this->assert_bob_untouched();
	}

	public function test_a_subsite_sign_out_in_network_mode_ends_the_main_site_session(): void {
		$this->network_mode();
		$GLOBALS['__wp_current_blog'] = 2;
		$this->site_configured_for( self::IDP_A );
		$this->remembered_saml_session();
		$this->sessions();

		[ $redirect ] = $this->sign_out();

		$this->assertNotNull( $redirect );
		$this->assertSame( [], $GLOBALS['__wp_sessions'][ self::JANE ], 'the main site session (saml-1) ends with the rest' );
		$this->assert_bob_untouched();
	}

	// --- per-site SSO configs ----------------------------------------------------------

	public function test_per_site_mode_an_unbound_account_loses_only_this_sites_saml_sessions(): void {
		$this->per_site_network();
		$GLOBALS['__wp_current_blog'] = 2;
		$this->site_configured_for( self::IDP_A );
		$this->remembered_saml_session();
		$this->sessions();

		[ $redirect, $log ] = $this->sign_out();

		$this->assertNotNull( $redirect );
		$this->assertSame(
			[
				'saml-1'   => [ 'vip_saml' => true, 'vip_saml_site' => 1 ],
				'password' => [ 'login' => 1 ],
				'legacy'   => [ 'vip_saml' => true ],
			],
			$GLOBALS['__wp_sessions'][ self::JANE ],
			'only site 2\'s SAML session ends; another site\'s, the password session and the siteless one survive'
		);
		$this->assert_bob_untouched();
		$this->assertStringContainsString( 'vip-sso audit {"event":"slo_sessions_ended","user_id":5,"scope":"site","count":1}', $log );
	}

	public function test_per_site_mode_an_account_bound_under_this_sites_idp_loses_every_session(): void {
		$this->per_site_network();
		$GLOBALS['__wp_current_blog'] = 2;
		$this->sessions();
		$this->assertTrue( write_binding( self::JANE, name_id_hash( 'jane@corp.example', self::EMAIL_FORMAT ), 'operator', false, self::IDP_A ) );
		$this->site_configured_for( self::IDP_A );
		$this->remembered_saml_session();

		[ $redirect, $log ] = $this->sign_out();

		$this->assertNotNull( $redirect );
		$this->assertSame( [], $GLOBALS['__wp_sessions'][ self::JANE ], 'bound under the IdP this site logs out at: every session, as an IdP logout would' );
		$this->assert_bob_untouched();
		$this->assertStringContainsString( 'vip-sso audit {"event":"slo_sessions_ended","user_id":5}', $log );
	}

	public function test_per_site_mode_an_account_bound_under_another_idp_loses_only_this_sites_saml_sessions(): void {
		$this->per_site_network();
		$GLOBALS['__wp_current_blog'] = 2;
		$this->sessions();
		$this->assertTrue( write_binding( self::JANE, name_id_hash( 'jane@corp.example', self::EMAIL_FORMAT ), 'operator', false, self::IDP_B ) );
		$this->site_configured_for( self::IDP_A );
		$this->remembered_saml_session();

		$this->sign_out();

		$this->assertSame( [ 'saml-1', 'password', 'legacy' ], array_keys( $GLOBALS['__wp_sessions'][ self::JANE ] ), 'the IdP-B binding is not this site\'s: narrowed' );
	}

	// --- no SP-initiated logout sent: today's WordPress logout -------------------------

	public function test_without_a_saml_session_no_other_session_ends(): void {
		$this->network_mode();
		$this->site_configured_for( self::IDP_A );
		$this->sessions();
		$before = $GLOBALS['__wp_sessions'];

		foreach ( [ 'password session' => null, 'session without the SAML flag' => [ 'login' => 1 ] ] as $label => $remembered ) {
			$GLOBALS['vip_simple_saml_logout_session'] = $remembered;

			[ $redirect, $log ] = $this->sign_out();

			$this->assertNull( $redirect, $label );
			$this->assertSame( $before, $GLOBALS['__wp_sessions'], $label );
			$this->assertStringNotContainsString( 'slo_sessions_ended', $log, $label );
		}
	}

	public function test_without_an_idp_slo_url_no_other_session_ends(): void {
		$this->network_mode();
		$this->site_configured_for( self::IDP_A, '' );
		$this->remembered_saml_session();
		$this->sessions();
		$before = $GLOBALS['__wp_sessions'];

		[ $redirect, $log ] = $this->sign_out();

		$this->assertNull( $redirect );
		$this->assertSame( $before, $GLOBALS['__wp_sessions'] );
		$this->assertStringNotContainsString( 'slo_sessions_ended', $log );
	}

	public function test_a_logout_request_that_could_not_be_built_ends_no_other_session(): void {
		$this->network_mode();
		$this->site_configured_for( self::IDP_A, self::SLO, new \RuntimeException( 'builder' ) );
		$this->remembered_saml_session();
		$this->sessions();
		$before = $GLOBALS['__wp_sessions'];

		[ $redirect, $log ] = $this->sign_out();

		$this->assertNull( $redirect );
		$this->assertSame( $before, $GLOBALS['__wp_sessions'] );
		$this->assertStringContainsString( '"event":"slo_request_failed"', $log );
		$this->assertStringNotContainsString( 'slo_sessions_ended', $log );
	}

	public function test_with_the_kill_switch_on_no_other_session_ends(): void {
		putenv( 'VIP_SAML_KILL_SWITCH=1' );
		$this->network_mode();
		$this->site_configured_for( self::IDP_A );
		$this->remembered_saml_session();
		$this->sessions();
		$before = $GLOBALS['__wp_sessions'];

		[ $redirect, $log ] = $this->sign_out();

		$this->assertNull( $redirect );
		$this->assertSame( $before, $GLOBALS['__wp_sessions'] );
		$this->assertStringNotContainsString( 'slo_sessions_ended', $log );
	}
}
