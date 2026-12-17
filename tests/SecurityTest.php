<?php

use PHPUnit\Framework\TestCase;

// refuse_implicit_local_forward() calls Delegation\is_forwarding(); without
// this, the forward tests passed only when DelegationTest ran first.
require_once dirname( __DIR__ ) . '/src/delegation.php';
require_once __DIR__ . '/shims/upstream-force-filter.php';

use function WPVIP\SSO\Security\allowed_hosts;
use function WPVIP\SSO\Security\block_alt_auth_when_forced;
use function WPVIP\SSO\Security\force_sso;
use function WPVIP\SSO\Security\is_fresh_login;
use function WPVIP\SSO\Security\action_sls_redirect;
use function WPVIP\SSO\Security\assertion_valid_until;
use function WPVIP\SSO\Security\has_unsafe_signature_transform;
use function WPVIP\SSO\Security\screen_sign_in_response;
use function WPVIP\SSO\Security\refuse_response_at_login;
use function WPVIP\SSO\Security\sign_in_die_handler;
use function WPVIP\SSO\Security\clear_sign_in_flags;
use function WPVIP\SSO\Security\sign_in_refusal_code;
use function WPVIP\SSO\Security\refused_sign_in_message;
use function WPVIP\SSO\Security\is_replayed_assertion;
use function WPVIP\SSO\Security\reject_replayed_assertion;
use function WPVIP\SSO\Security\note_saml_authentication;
use function WPVIP\SSO\Security\attach_saml_session_flag;
use function WPVIP\SSO\Security\is_saml_session;
use function WPVIP\SSO\Security\custom_sso_for_platform_2fa;
use function WPVIP\SSO\Security\idp_logout_url;
use function WPVIP\SSO\Security\remember_saml_session_for_logout;
use function WPVIP\SSO\Security\end_sessions_named_in;
use function WPVIP\SSO\Security\index_name_id;
use function WPVIP\SSO\Security\find_user_by_name_id;
use function WPVIP\SSO\Security\name_id_hash;
use function WPVIP\SSO\Security\process_soap_logout;
use function WPVIP\SSO\Security\extract_soap_body_xml;
use function WPVIP\SSO\Security\soap_envelope;
use function WPVIP\SSO\Security\is_outgoing_logout_request;
use function WPVIP\SSO\Security\record_outgoing_logout_request;
use function WPVIP\SSO\Security\outgoing_logout_request_user;
use function WPVIP\SSO\Security\single_logout_at_idp;

use const WPVIP\SSO\Security\REPLAY_MARGIN;
use const WPVIP\SSO\Security\SOAP_LOGOUT_REPLAY_TTL;
use const WPVIP\SSO\Store\KIND_ASSERTION;
use const WPVIP\SSO\Store\KIND_LOGOUT_REQUEST;
use const WPVIP\SSO\Store\KIND_LOGOUT_RESPONSE;

class SecurityTest extends TestCase {

	protected function tearDown(): void {
		$GLOBALS['wpdb']->reset(); // NameID claims start empty.
		unset( $GLOBALS['vip_sso_encrypted_sign_in'], $GLOBALS['vip_sso_sign_in_verify'], $GLOBALS['__saml_target_blog'], $GLOBALS['__saml_redirect_url'], $GLOBALS['__wp_environment_type'] );
		putenv( 'VIP_SAML_ALLOWED_HOSTS' );
		putenv( 'VIP_SAML_REQUIRE_AES_GCM' );
		putenv( 'VIP_SAML_ALLOW_UNAUTHENTICATED_CBC' );
		putenv( 'VIP_SAML_IDENTITY_BINDING' );
		putenv( 'VIP_SAML_FORCE' );
		unset( $_ENV['VIP_SAML_ALLOWED_HOSTS'] );
		putenv( 'VIP_SAML_KILL_SWITCH' );
		unset( $_ENV['VIP_SAML_KILL_SWITCH'] );
		$GLOBALS['__wp_is_multisite'] = false;
		unset( $GLOBALS['__wp_filters']['wpsimplesaml_network_activated'] );
		$GLOBALS['__wp_current_user_id'] = 0;
		$GLOBALS['__wp_site_transients'] = [];
		$GLOBALS['__wp_option_rows']     = [];
		$GLOBALS['wpdb']->reset();
		$GLOBALS['__saml_instance']      = false;
		$GLOBALS['__wp_session_token']   = '';
		$GLOBALS['__wp_sessions']        = [];
		unset( $GLOBALS['vip_simple_saml_authenticating'], $GLOBALS['vip_simple_saml_logout_session'], $GLOBALS['__wp_cookie_cleared'], $GLOBALS['__wp_current_session_destroyed'] );
		$GLOBALS['__wp_users']         = [];
		$GLOBALS['__wp_user_meta']     = [];
		$GLOBALS['__wp_status_header'] = null;
		$this->reset_forced_sso_state();
	}

	/** State the forced-SSO tests set: options, env, filters, the proxy flag, the cookie. */
	private function reset_forced_sso_state(): void {
		foreach ( [ 'sso_enabled', 'sso_debug' ] as $name ) {
			unset( $GLOBALS['__wp_options'][ $name ], $GLOBALS['__wp_site_options'][ $name ] );
		}
		foreach ( [ 'VIP_SAML_FORCE' ] as $name ) {
			putenv( $name );
			unset( $_ENV[ $name ] );
		}
		unset( $GLOBALS['__vip_env']['WPVIP_SSO_FORCE'], $GLOBALS['__wp_filters']['wpsimplesaml_force'], $GLOBALS['__wp_filters']['wpsimplesaml_network_activated'], $GLOBALS['__wp_filters']['vip_sso_allow_alt_auth_when_forced'], $_COOKIE['sso_debug'] );
		$GLOBALS['__a8c_proxied'] = false;
	}

	public function test_platform_2fa_is_enforced_for_a_password_session(): void {
		$GLOBALS['__wp_current_user_id'] = 5;
		$GLOBALS['__wp_session_token']   = 'tok';
		$GLOBALS['vip_sso_cookie_tokens'][ $GLOBALS['__wp_current_user_id'] ]['tok'] = true; // The cookie core validated for this request (RT-P-01).
		$GLOBALS['__wp_sessions'][5]['tok'] = [ 'login' => time() ];

		$this->assertFalse( is_saml_session() );
		$this->assertFalse( custom_sso_for_platform_2fa( null ), 'platform keeps enforcing 2FA for non-SAML sessions' );
	}

	public function test_platform_2fa_is_exempt_for_a_saml_session(): void {
		$GLOBALS['__wp_current_user_id'] = 5;
		$GLOBALS['__wp_session_token']   = 'tok';
		$GLOBALS['vip_sso_cookie_tokens'][ $GLOBALS['__wp_current_user_id'] ]['tok'] = true; // The cookie core validated for this request (RT-P-01).
		$GLOBALS['__wp_sessions'][5]['tok'] = [ 'login' => time(), 'vip_saml' => true ];

		$this->assertTrue( is_saml_session() );
		$this->assertTrue( custom_sso_for_platform_2fa( null ) );
	}

	public function test_the_saml_sign_on_request_itself_is_exempt_and_flags_its_session(): void {
		$this->assertSame( [ 'login' => 1 ], attach_saml_session_flag( [ 'login' => 1 ] ), 'no flag before SAML authentication' );

		$this->assertNull( note_saml_authentication( null ), 'pass-through' );

		$this->assertSame( [ 'login' => 1, 'vip_saml' => true, 'vip_saml_site' => get_current_blog_id() ], attach_saml_session_flag( [ 'login' => 1 ] ) );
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
		$GLOBALS['vip_sso_cookie_tokens'][ $GLOBALS['__wp_current_user_id'] ]['tok'] = true; // The cookie core validated for this request (RT-P-01).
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

	/**
	 * SEC-F4: when php-saml cannot build the SP-initiated LogoutRequest, the
	 * slo_request_failed line carries a fixed code (logout_refusal_code()),
	 * never the exception text, and the local sign-out still completes.
	 */
	public function test_a_failed_logout_request_is_logged_as_a_code_never_message_text(): void {
		$session = [ 'vip_saml' => true, 'vip_saml_name_id' => 'jane@example.com', 'vip_saml_name_id_format' => '', 'vip_saml_session_index' => '' ];
		$cases   = [
			'php-saml error'      => [ new \OneLogin\Saml2\Error( 'MARKER-1 jane@example.com', \OneLogin\Saml2\Error::SAML_SINGLE_LOGOUT_NOT_SUPPORTED ), 'saml_single_logout_not_supported' ],
			'php-saml validation' => [ new \OneLogin\Saml2\ValidationError( 'MARKER-2', \OneLogin\Saml2\ValidationError::WRONG_DESTINATION ), 'wrong_destination' ],
			'anything else'       => [ new \RuntimeException( 'MARKER-3 /var/secret' ), 'other' ],
		];

		foreach ( $cases as $label => [ $exception, $code ] ) {
			$GLOBALS['__saml_instance'] = new class( $exception ) {
				public function __construct( private $e ) {}
				public function getSLOurl() { return 'https://idp.example.com/slo'; }
				public function logout( ...$args ) { throw $this->e; }
			};

			$url = 'unset';
			$log = self::audit_log_of( function () use ( $session, &$url ) {
				$url = idp_logout_url( $session );
			} );

			$this->assertNull( $url, "$label: the sign-out stays local" );
			$this->assertSame( 1, substr_count( $log, 'vip-sso audit ' ), "$label: one line" );
			$this->assertStringContainsString( 'vip-sso audit {"event":"slo_request_failed","error":"' . $code . '"}', $log, $label );
			$this->assertStringNotContainsString( 'MARKER', $log, "$label: no message text" );
		}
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
		$GLOBALS['vip_sso_cookie_tokens'][ $GLOBALS['__wp_current_user_id'] ]['other'] = true; // The cookie core validated for this request (RT-P-01).
		$GLOBALS['__wp_sessions'][9]['other'] = [ 'login' => 1 ];
		unset( $GLOBALS['__wp_cookie_cleared'] );

		end_sessions_named_in( $auth );

		$this->assertSame( [], $GLOBALS['__wp_sessions'][5], 'all of Jane\'s sessions, every device' );
		$this->assertArrayNotHasKey( '__wp_cookie_cleared', $GLOBALS, 'someone else\'s browser is left alone' );
		$this->assertSame( [ 'login' => 1 ], $GLOBALS['__wp_sessions'][9]['other'] );
	}

	private static function logout_request_xml( string $name_id, ?string $format ): string {
		$attr = null === $format ? '' : ' Format="' . $format . '"';
		return '<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_r1" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><saml:Issuer>idp</saml:Issuer><saml:NameID' . $attr . '>' . $name_id . '</saml:NameID></samlp:LogoutRequest>';
	}

	public function test_a_redirect_logout_for_a_persistent_name_id_ends_every_session_of_that_account_only(): void {
		$this->bound_account_with_sessions( 5, 'jane@example.com', 'opaque-p5', self::PERSISTENT_FORMAT );
		$this->bound_account_with_sessions( 6, 'bob@example.com', 'opaque-p6', self::PERSISTENT_FORMAT );
		// This browser belongs to someone else.
		$GLOBALS['__wp_current_user_id'] = 9;
		$GLOBALS['__wp_session_token']   = 'other';
		$GLOBALS['vip_sso_cookie_tokens'][ $GLOBALS['__wp_current_user_id'] ]['other'] = true; // The cookie core validated for this request (RT-P-01).
		$GLOBALS['__wp_sessions'][9]['other'] = [ 'login' => 1 ];
		$auth = $this->saml_instance( '_x', time() + 300, 'https://idp.example.com/slo', self::logout_request_xml( 'opaque-p5', self::PERSISTENT_FORMAT ) );

		$log = self::audit_log_of( function () use ( $auth ) {
			end_sessions_named_in( $auth );
		} );

		$this->assertSame( [], $GLOBALS['__wp_sessions'][5], 'all of the named account\'s sessions' );
		$this->assertCount( 2, $GLOBALS['__wp_sessions'][6] );
		$this->assertSame( [ 'login' => 1 ], $GLOBALS['__wp_sessions'][9]['other'] );
		$this->assertStringContainsString( 'vip-sso audit {"event":"slo_sessions_ended","user_id":5}', $log );
	}

	public function test_a_redirect_logout_under_another_format_ends_nothing(): void {
		$this->bound_account_with_sessions( 5, 'jane@example.com', 'opaque-p5', self::PERSISTENT_FORMAT );

		foreach ( [ 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress', 'urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified', null ] as $format ) {
			$auth = $this->saml_instance( '_x', time() + 300, 'https://idp.example.com/slo', self::logout_request_xml( 'opaque-p5', $format ) );
			$log  = self::audit_log_of( function () use ( $auth ) {
				end_sessions_named_in( $auth );
			} );

			$this->assertCount( 2, $GLOBALS['__wp_sessions'][5], 'no session ended: ' . var_export( $format, true ) );
			$this->assertStringNotContainsString( 'slo_sessions_ended', $log );
		}
	}

	public function test_a_redirect_logout_does_not_end_the_current_browser_on_a_value_in_another_format(): void {
		$GLOBALS['__wp_users']['jane@example.com'] = new WP_User( 5, 'jane@example.com' );
		$GLOBALS['__wp_current_user_id']           = 5;
		$GLOBALS['__wp_session_token']             = 'tok';
		$GLOBALS['vip_sso_cookie_tokens'][ $GLOBALS['__wp_current_user_id'] ]['tok'] = true; // The cookie core validated for this request (RT-P-01).
		$GLOBALS['__wp_sessions'][5]['tok']        = [ 'vip_saml' => true, 'vip_saml_name_id' => 'opaque-p5', 'vip_saml_name_id_format' => self::PERSISTENT_FORMAT ];

		$auth = $this->saml_instance( '_x', time() + 300, 'https://idp.example.com/slo', self::logout_request_xml( 'opaque-p5', 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress' ) );
		end_sessions_named_in( $auth );
		$this->assertArrayHasKey( 'tok', $GLOBALS['__wp_sessions'][5], 'the session recorded a persistent NameID; an email-format request is another identity' );

		$auth = $this->saml_instance( '_x', time() + 300, 'https://idp.example.com/slo', self::logout_request_xml( 'opaque-p5', self::PERSISTENT_FORMAT ) );
		end_sessions_named_in( $auth );
		$this->assertSame( [], $GLOBALS['__wp_sessions'][5], 'the same Format matches the session\'s own record' );
	}

	/**
	 * SEC-P2: an SSO session that existed before the kill switch was flipped
	 * keeps its session flag, but not the platform 2FA exemption. The answer
	 * is false, not null: on null the platform falls back to upstream's
	 * instance(), which a late config filter can still build.
	 */
	public function test_the_kill_switch_revokes_the_2fa_exemption_of_an_existing_saml_session(): void {
		$GLOBALS['__wp_current_user_id'] = 5;
		$GLOBALS['__wp_session_token']   = 'tok';
		$GLOBALS['vip_sso_cookie_tokens'][ $GLOBALS['__wp_current_user_id'] ]['tok'] = true; // The cookie core validated for this request (RT-P-01).
		$GLOBALS['__wp_sessions'][5]['tok'] = [ 'login' => time(), 'vip_saml' => true ];

		$this->assertTrue( custom_sso_for_platform_2fa( null ), 'kill switch off: the SSO session is exempt' );

		putenv( 'VIP_SAML_KILL_SWITCH=1' );

		$this->assertTrue( is_saml_session(), 'the session still carries its SSO flag' );
		$this->assertFalse( custom_sso_for_platform_2fa( null ), 'kill switch on: 2FA applies to the existing SSO session' );

		putenv( 'VIP_SAML_KILL_SWITCH' );

		$this->assertTrue( custom_sso_for_platform_2fa( null ), 'kill switch off again: unchanged behavior' );
	}

	public function test_the_kill_switch_revokes_the_2fa_exemption_for_every_session_and_earlier_decision(): void {
		putenv( 'VIP_SAML_KILL_SWITCH=1' );

		$this->assertFalse( custom_sso_for_platform_2fa( null ), 'no session' );
		$this->assertFalse( custom_sso_for_platform_2fa( true ), 'a site-wide exemption from an earlier callback' );
		$this->assertFalse( custom_sso_for_platform_2fa( false ) );

		$GLOBALS['vip_simple_saml_authenticating'] = true;
		$this->assertFalse( custom_sso_for_platform_2fa( null ), 'the SAML sign-on request itself' );

		$GLOBALS['__wp_current_user_id'] = 5;
		$GLOBALS['__wp_session_token']   = 'tok';
		$GLOBALS['vip_sso_cookie_tokens'][ $GLOBALS['__wp_current_user_id'] ]['tok'] = true; // The cookie core validated for this request (RT-P-01).
		$GLOBALS['__wp_sessions'][5]['tok'] = [ 'login' => time() ];
		unset( $GLOBALS['vip_simple_saml_authenticating'] );
		$this->assertFalse( custom_sso_for_platform_2fa( null ), 'a password session' );
	}

	public function test_a_customer_decision_at_an_earlier_priority_wins(): void {
		$this->assertFalse( custom_sso_for_platform_2fa( false ) );
		$this->assertTrue( custom_sso_for_platform_2fa( true ) );
	}

	public function test_no_session_means_enforced(): void {
		$this->assertFalse( is_saml_session(), 'anonymous / application-password requests are not SAML sessions' );
	}

	private function saml_instance( $id, $expires, $slo_url = '', $request_xml = '', $name_id = 'jane@example.com', $response_xml = '' ) {
		$GLOBALS['__saml_instance'] = new class( $id, $expires, $slo_url, $request_xml, $name_id, $response_xml ) {
			public $logout_args = null;
			public function __construct( private $id, private $expires, private $slo_url, private $request_xml, private $name_id, private $response_xml ) {}
			public function getLastAssertionId() { return $this->id; }
			public function getLastAssertionNotOnOrAfter() { return $this->expires; }
			public function getLastResponseXML() { return $this->response_xml; }
			public function getNameId() { return $this->name_id; }
			public function getNameIdFormat() { return 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress'; }
			public function getSessionIndex() { return 'idx-1'; }
			public function getSLOurl() { return $this->slo_url; }
			public function logout( ...$args ) { $this->logout_args = $args; return $this->slo_url . '?SAMLRequest=abc'; }
			public function getLastRequestID() { return '_out-sent'; }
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

	public function test_the_record_outlives_the_acceptance_window(): void {
		$ttl = static function ( $id ) {
			$row = $GLOBALS['wpdb']->replay_row( KIND_ASSERTION, $id );
			return (int) $row[1] - time();
		};

		is_replayed_assertion( '_abc123', time() + 900 );
		$this->assertEqualsWithDelta( 960, $ttl( '_abc123' ), 2, 'acceptance end plus the margin' );

		is_replayed_assertion( '_past', time() - 10 );
		$this->assertEqualsWithDelta( 60, $ttl( '_past' ), 1, 'never shorter than a minute' );

		is_replayed_assertion( '_long', time() + 10 * DAY_IN_SECONDS );
		$this->assertEqualsWithDelta( 10 * DAY_IN_SECONDS + 60, $ttl( '_long' ), 2, 'no cap: a record that expires first is a replay window' );
	}

	public function test_an_unbounded_assertion_fails_closed(): void {
		$this->assertTrue( is_replayed_assertion( '_forever', 0 ), 'php-saml accepts it forever; no finite record protects it' );
		$this->assertNull( $GLOBALS['wpdb']->replay_row( KIND_ASSERTION, '_forever' ), 'and no row is written' );
	}

	private static function response_with_conditions( $not_on_or_after ) {
		return '<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"><saml:Assertion ID="_a"><saml:Conditions NotOnOrAfter="' . gmdate( 'Y-m-d\\TH:i:s\\Z', $not_on_or_after ) . '"/></saml:Assertion></samlp:Response>';
	}

	/**
	 * php-saml accepts until the earlier NotOnOrAfter plus 180 s of clock
	 * drift; the record must cover that, not just the SCD time.
	 */
	public function test_the_acceptance_window_includes_clock_drift_and_conditions(): void {
		$drift = \OneLogin\Saml2\Constants::ALLOWED_CLOCK_DRIFT;
		$now   = time();

		$this->assertSame( $now + 300 + $drift, assertion_valid_until( $this->saml_instance( '_a', $now + 300 ) ), 'SCD only' );
		$this->assertSame( $now + 120 + $drift, assertion_valid_until( $this->saml_instance( '_a', $now + 300, '', '', 'j', self::response_with_conditions( $now + 120 ) ) ), 'the earlier Conditions bound wins' );
		$this->assertSame( $now + 600 + $drift, assertion_valid_until( $this->saml_instance( '_a', 0, '', '', 'j', self::response_with_conditions( $now + 600 ) ) ), 'Conditions only' );
		$this->assertSame( 0, assertion_valid_until( $this->saml_instance( '_a', 0 ) ), 'nothing bounds it' );
	}

	private static function response_with_confirmations( array $scd_bounds, $conditions = null ) {
		$t   = static fn( $u ) => gmdate( 'Y-m-d\\TH:i:s\\Z', $u );
		$scs = '';
		foreach ( $scd_bounds as $noa ) {
			$scs .= '<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData' . ( null === $noa ? '' : ' NotOnOrAfter="' . $t( $noa ) . '"' ) . '/></saml:SubjectConfirmation>';
		}
		$cond = null === $conditions ? '' : '<saml:Conditions NotOnOrAfter="' . $t( $conditions ) . '"/>';
		return '<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"><saml:Assertion ID="_a"><saml:Subject>' . $scs . '</saml:Subject>' . $cond . '</saml:Assertion></samlp:Response>';
	}

	/**
	 * Adversarial verify 2026-09-28: php-saml accepts the FIRST bearer
	 * confirmation still valid, so after an early one expires a replay can
	 * ride a later one. The record must cover the latest.
	 */
	public function test_the_window_covers_the_latest_bearer_confirmation(): void {
		$drift = \OneLogin\Saml2\Constants::ALLOWED_CLOCK_DRIFT;
		$now   = time();

		$this->assertSame( $now + 3600 + $drift, assertion_valid_until( $this->saml_instance( '_a', $now + 300, '', '', 'j', self::response_with_confirmations( [ $now + 300, $now + 3600 ] ) ) ), 'latest SCD, not the one php-saml reported' );
		$this->assertSame( $now + 600 + $drift, assertion_valid_until( $this->saml_instance( '_a', $now + 300, '', '', 'j', self::response_with_confirmations( [ $now + 300, null ], $now + 600 ) ) ), 'an unbounded SCD is bounded only by Conditions' );
		$this->assertSame( 0, assertion_valid_until( $this->saml_instance( '_a', $now + 300, '', '', 'j', self::response_with_confirmations( [ $now + 300, null ] ) ) ), 'an unbounded SCD with no Conditions fails closed' );
	}

	public function test_the_record_outlives_clock_drift_acceptance(): void {
		$now = time();
		// php-saml accepts this until $now + 300 + drift; the record must not be purgeable before then.
		$this->saml_instance( '_late', $now + 300 );
		$this->assertFalse( is_replayed_assertion( '_late', assertion_valid_until( $GLOBALS['__saml_instance'] ) ) );
		$row = $GLOBALS['wpdb']->replay_row( KIND_ASSERTION, '_late' );
		$this->assertGreaterThan( $now + 300 + \OneLogin\Saml2\Constants::ALLOWED_CLOCK_DRIFT, (int) $row[1], 'record outlives php-saml acceptance' );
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

	/** replay protection that cannot decide refuses, with the replay's status and text. */
	public function test_the_filter_dies_with_the_same_403_when_the_replay_store_is_unavailable(): void {
		$this->saml_instance( '_never_claimed', time() + 300 );
		$GLOBALS['wpdb']->set_mode( 'query_failed' );
		$previous              = ini_set( 'error_log', '/dev/null' );

		try {
			reject_replayed_assertion( null, 'x@example.com', [], 'nid' );
			$this->fail( 'an assertion the store cannot vouch for must die' );
		} catch ( RuntimeException $e ) {
			$this->assertSame( 403, $e->getCode() );
			$this->assertStringContainsString( 'already been used', $e->getMessage(), 'uniform text: nothing tells a caller the store is down' );
		} finally {
			ini_set( 'error_log', (string) $previous );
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
	// --- NameID persistent index ---

	public function test_a_saml_sign_in_indexes_its_nameid(): void {
		// The 0.6.0 behavior; strict has its own test below.
		putenv( 'VIP_SAML_IDENTITY_BINDING=off' );
		$this->saml_instance( '_x', time() + 300 );
		$GLOBALS['vip_simple_saml_authenticating'] = true;

		index_name_id( 'cookie', 0, 0, 42 );

		$this->assertSame(
			name_id_hash( 'jane@example.com', 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress' ),
			get_user_meta( 42, '_vip_saml_name_id_hash', true )
		);
	}

	public function test_strict_a_saml_sign_in_keeps_the_binding_the_check_wrote(): void {
		$this->saml_instance( '_x', time() + 300 );
		$GLOBALS['vip_simple_saml_authenticating'] = true;
		$hash                                      = name_id_hash( 'jane@example.com', 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress' );
		\WPVIP\SSO\Identity\write_binding( 42, $hash, 'first_login' );
		$GLOBALS['__wp_write_calls'] = [];

		index_name_id( 'cookie', 0, 0, 42 );

		$this->assertSame( $hash, get_user_meta( 42, '_vip_saml_name_id_hash', true ) );
		$this->assertSame( [], $GLOBALS['__wp_write_calls'], 'nothing more to write' );
	}

	public function test_strict_a_saml_sign_in_does_not_index_an_account_the_check_did_not_bind(): void {
		$this->saml_instance( '_x', time() + 300 );
		$GLOBALS['vip_simple_saml_authenticating'] = true;

		index_name_id( 'cookie', 0, 0, 42 );

		$this->assertSame( '', get_user_meta( 42, '_vip_saml_name_id_hash', true ) );
	}

	public function test_a_password_sign_in_indexes_nothing(): void {
		unset( $GLOBALS['vip_simple_saml_authenticating'] );
		index_name_id( 'cookie', 0, 0, 42 );

		$this->assertSame( '', get_user_meta( 42, '_vip_saml_name_id_hash', true ) );
	}

	public function test_a_cookie_refresh_reindexes_nothing(): void {
		$this->saml_instance( '_x', time() + 300 );
		$GLOBALS['vip_simple_saml_authenticating'] = true;
		$GLOBALS['__wp_current_user_id']           = 42;

		index_name_id( 'cookie', 0, 0, 42 );

		$this->assertSame( '', get_user_meta( 42, '_vip_saml_name_id_hash', true ) );
	}

	public function test_find_user_by_name_id_uses_the_index_first(): void {
		$jane = new WP_User( 5, 'jane@example.com' );
		$GLOBALS['__wp_users']['jane@example.com'] = $jane;
		$hash = name_id_hash( 'opaque-id-1', 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress' );
		update_user_meta( 5, '_vip_saml_name_id_hash', $hash );
		update_user_meta( 5, '_vip_saml_nid_' . $hash, '1' );

		$found = find_user_by_name_id( 'opaque-id-1' );

		$this->assertSame( 5, $found->ID, 'matched by index even though the NameID is not an email' );
	}

	public function test_find_user_by_name_id_falls_back_to_email_for_unindexed_accounts(): void {
		$jane = new WP_User( 5, 'jane@example.com' );
		$GLOBALS['__wp_users']['jane@example.com'] = $jane;

		$found = find_user_by_name_id( 'jane@example.com' );

		$this->assertSame( 5, $found->ID );
	}

	public function test_find_user_by_name_id_returns_false_for_an_unknown_identity(): void {
		$this->assertFalse( find_user_by_name_id( 'nobody@example.com' ) );
	}

	// --- SOAP back-channel logout ---

	private const SOAP_SP_CERT = '-----BEGIN CERTIFICATE-----ignored-----END CERTIFICATE-----';
	private const SOAP_SP_KEY  = '-----BEGIN PRIVATE KEY-----ignored-----END PRIVATE KEY-----';

	/** A SOAP-wrapped, embedded-signed LogoutRequest, signed by the given keypair. */
	private static function signed_soap_logout_request( string $key, string $cert, string $name_id = 'jane@example.com', ?string $format = 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress' ): string {
		$id     = '_req-' . bin2hex( random_bytes( 8 ) );
		$attr   = null === $format ? '' : ' Format="' . $format . '"';
		$xml    = '<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="' . $id . '" Version="2.0" IssueInstant="' . gmdate( 'Y-m-d\TH:i:s\Z' ) . '"><saml:Issuer>https://idp.example.com</saml:Issuer><saml:NameID' . $attr . '>' . $name_id . '</saml:NameID></samlp:LogoutRequest>';
		$signed = \OneLogin\Saml2\Utils::addSign( $xml, $key, $cert );
		// Via soap_envelope() itself, not string concatenation: addSign()
		// returns a full document (its own XML declaration prolog), and a
		// real client's envelope is one coherent document too, not two
		// pasted together - this is what a spec-compliant IdP actually sends.
		return soap_envelope( $signed );
	}

	/** A throwaway self-signed keypair for signing test SOAP messages. */
	private static function test_keypair(): array {
		$pkey = openssl_pkey_new( [ 'private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA ] );
		$csr  = openssl_csr_new( [ 'CN' => 'unit-test-idp' ], $pkey );
		$x509 = openssl_csr_sign( $csr, null, $pkey, 1 );
		openssl_x509_export( $x509, $cert );
		openssl_pkey_export( $pkey, $key );
		return [ $key, $cert ];
	}

	private function soap_auth( string $idp_cert, ?string $sp_key = null, ?string $sp_cert = null ) {
		return new class( $idp_cert, $sp_key, $sp_cert ) {
			public function __construct( private $idp_cert, private $sp_key, private $sp_cert ) {}
			public function getSettings() {
				return new \OneLogin\Saml2\Settings( [
					'strict' => false,
					'sp'     => [
						'entityId'                 => 'https://sp.example.com/',
						'assertionConsumerService' => [ 'url' => 'https://sp.example.com/sso/verify/' ],
						'singleLogoutService'      => [ 'url' => 'https://sp.example.com/sso/sls' ],
						'x509cert'                 => $this->sp_cert ?: '',
						'privateKey'               => $this->sp_key ?: '',
					],
					'idp'    => [
						'entityId'            => 'https://idp.example.com',
						'singleSignOnService' => [ 'url' => 'https://idp.example.com/sso' ],
						'x509cert'            => $this->idp_cert,
					],
				], false );
			}
		};
	}

	public function test_extract_soap_body_xml_finds_the_message_regardless_of_prefix(): void {
		$this->assertStringContainsString( '<Foo/>', extract_soap_body_xml( '<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body><Foo/></soap:Body></soap:Envelope>' ) );
		$this->assertSame( '', extract_soap_body_xml( 'not xml at all' ) );
		$this->assertSame( '', extract_soap_body_xml( '<Envelope><Body></Body></Envelope>' ), 'a Body with no child message' );
	}

	public function test_a_validly_signed_soap_logout_request_ends_the_named_users_sessions_and_replies_signed(): void {
		[ $idp_key, $idp_cert ] = self::test_keypair();
		$jane = new WP_User( 5, 'jane@example.com' );
		$GLOBALS['__wp_users']['jane@example.com'] = $jane;
		$GLOBALS['__wp_sessions'][5] = [ 'tok-a' => [ 'vip_saml' => true ], 'tok-b' => [ 'login' => 1 ] ];
		$envelope = self::signed_soap_logout_request( $idp_key, $idp_cert );
		$auth     = $this->soap_auth( $idp_cert );

		[ $status, $body ] = process_soap_logout( $auth, $envelope );

		$this->assertSame( 200, $status );
		$this->assertSame( [], $GLOBALS['__wp_sessions'][5], 'every session token ended' );
		$this->assertStringContainsString( 'LogoutResponse', $body );
		$this->assertStringContainsString( 'Success', $body );
	}

	private const PERSISTENT_FORMAT = 'urn:oasis:names:tc:SAML:2.0:nameid-format:persistent';

	/** An account the sign-in check bound to a NameID, with two live sessions. */
	private function bound_account_with_sessions( int $id, string $email, string $name_id, string $format ): void {
		$GLOBALS['__wp_users'][ $email ] = new WP_User( $id, $email );
		\WPVIP\SSO\Identity\write_binding( $id, name_id_hash( $name_id, $format ), 'first_login' );
		$GLOBALS['__wp_sessions'][ $id ] = [ 'tok-a' => [ 'vip_saml' => true ], 'tok-b' => [ 'vip_saml' => true ] ];
	}

	public function test_a_soap_logout_for_a_persistent_name_id_ends_every_session_and_logs_it(): void {
		[ $idp_key, $idp_cert ] = self::test_keypair();
		$this->bound_account_with_sessions( 5, 'jane@example.com', 'opaque-p5', self::PERSISTENT_FORMAT );
		$this->bound_account_with_sessions( 6, 'bob@example.com', 'opaque-p6', self::PERSISTENT_FORMAT );
		$envelope = self::signed_soap_logout_request( $idp_key, $idp_cert, 'opaque-p5', self::PERSISTENT_FORMAT );

		$log = self::audit_log_of( function () use ( $envelope, $idp_cert, &$status ) {
			[ $status ] = process_soap_logout( $this->soap_auth( $idp_cert ), $envelope );
		} );

		$this->assertSame( 200, $status );
		$this->assertSame( [], $GLOBALS['__wp_sessions'][5], 'every session of the named account' );
		$this->assertCount( 2, $GLOBALS['__wp_sessions'][6], 'the other persistent account is untouched' );
		$this->assertStringContainsString( 'vip-sso audit {"event":"slo_sessions_ended","user_id":5}', $log );
		$this->assertSame( 1, substr_count( $log, '"event":"slo_sessions_ended"' ) );
	}

	public function test_a_soap_logout_naming_the_value_under_another_format_ends_nothing(): void {
		[ $idp_key, $idp_cert ] = self::test_keypair();
		$this->bound_account_with_sessions( 5, 'jane@example.com', 'opaque-p5', self::PERSISTENT_FORMAT );

		foreach ( [ 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress', 'urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified', 'urn:oasis:names:tc:SAML:2.0:nameid-format:transient', null ] as $format ) {
			$envelope = self::signed_soap_logout_request( $idp_key, $idp_cert, 'opaque-p5', $format );

			$log = self::audit_log_of( function () use ( $envelope, $idp_cert, &$status ) {
				[ $status ] = process_soap_logout( $this->soap_auth( $idp_cert ), $envelope );
			} );

			$this->assertSame( 200, $status, 'answered as for any unknown identity: ' . var_export( $format, true ) );
			$this->assertCount( 2, $GLOBALS['__wp_sessions'][5], 'no session ended: ' . var_export( $format, true ) );
			$this->assertStringNotContainsString( 'slo_sessions_ended"', $log );
		}
	}

	public function test_a_soap_logout_for_an_unknown_persistent_name_id_is_answered_and_ends_nothing(): void {
		[ $idp_key, $idp_cert ] = self::test_keypair();
		$this->bound_account_with_sessions( 5, 'jane@example.com', 'opaque-p5', self::PERSISTENT_FORMAT );
		$envelope = self::signed_soap_logout_request( $idp_key, $idp_cert, 'nobody-knows-me', self::PERSISTENT_FORMAT );

		[ $status, $body ] = process_soap_logout( $this->soap_auth( $idp_cert ), $envelope );

		$this->assertSame( 200, $status );
		$this->assertStringContainsString( 'Success', $body );
		$this->assertCount( 2, $GLOBALS['__wp_sessions'][5] );
	}

	public function test_a_soap_logout_without_a_format_ends_the_account_bound_without_one_and_the_email_account(): void {
		[ $idp_key, $idp_cert ] = self::test_keypair();
		$this->bound_account_with_sessions( 5, 'jane@example.com', 'opaque-none', '' );
		$this->bound_account_with_sessions( 6, 'bob@example.com', 'bob@example.com', 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress' );

		process_soap_logout( $this->soap_auth( $idp_cert ), self::signed_soap_logout_request( $idp_key, $idp_cert, 'opaque-none', null ) );
		process_soap_logout( $this->soap_auth( $idp_cert ), self::signed_soap_logout_request( $idp_key, $idp_cert, 'bob@example.com', null ) );

		$this->assertSame( [], $GLOBALS['__wp_sessions'][5] );
		$this->assertSame( [], $GLOBALS['__wp_sessions'][6] );
	}

	public function test_a_soap_logout_for_an_email_format_account_behaves_as_before(): void {
		[ $idp_key, $idp_cert ] = self::test_keypair();
		$this->bound_account_with_sessions( 5, 'jane@example.com', 'jane@example.com', 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress' );
		// An account that never signed in under the index: found by its address.
		$GLOBALS['__wp_users']['old@example.com'] = new WP_User( 6, 'old@example.com' );
		$GLOBALS['__wp_sessions'][6]              = [ 'tok-a' => [ 'vip_saml' => true ] ];

		process_soap_logout( $this->soap_auth( $idp_cert ), self::signed_soap_logout_request( $idp_key, $idp_cert, 'jane@example.com' ) );
		process_soap_logout( $this->soap_auth( $idp_cert ), self::signed_soap_logout_request( $idp_key, $idp_cert, 'old@example.com' ) );

		$this->assertSame( [], $GLOBALS['__wp_sessions'][5] );
		$this->assertSame( [], $GLOBALS['__wp_sessions'][6] );
	}

	public function test_a_soap_logout_response_is_signed_when_an_sp_keypair_is_configured(): void {
		[ $idp_key, $idp_cert ] = self::test_keypair();
		[ $sp_key, $sp_cert ]   = self::test_keypair();
		$envelope = self::signed_soap_logout_request( $idp_key, $idp_cert );
		$auth     = $this->soap_auth( $idp_cert, $sp_key, $sp_cert );

		[ $status, $body ] = process_soap_logout( $auth, $envelope );

		$this->assertSame( 200, $status );
		$this->assertStringContainsString( 'ds:Signature', $body );
	}

	public function test_an_unsigned_soap_logout_request_is_refused_with_a_soap_fault_and_ends_nothing(): void {
		[ $idp_key, $idp_cert ] = self::test_keypair();
		$jane = new WP_User( 5, 'jane@example.com' );
		$GLOBALS['__wp_users']['jane@example.com'] = $jane;
		$GLOBALS['__wp_sessions'][5] = [ 'tok-a' => [ 'vip_saml' => true ] ];
		$unsigned = '<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body><samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_x" Version="2.0" IssueInstant="' . gmdate( 'Y-m-d\TH:i:s\Z' ) . '"><saml:Issuer>https://idp.example.com</saml:Issuer><saml:NameID>jane@example.com</saml:NameID></samlp:LogoutRequest></soap:Body></soap:Envelope>';
		$auth = $this->soap_auth( $idp_cert );

		[ $status, $body ] = process_soap_logout( $auth, $unsigned );

		$this->assertSame( 400, $status );
		$this->assertStringContainsString( 'soap:Fault', $body );
		$this->assertSame( [ 'tok-a' => [ 'vip_saml' => true ] ], $GLOBALS['__wp_sessions'][5], 'nothing ended' );
	}

	// --- Unsafe signature transforms (pre-auth DoS, xmlseclibs 3.1) ---

	/** A ds:Signature whose Reference asks for the given transform, plus $nodes filler elements. */
	private static function signature_with_transform( string $ref, string $algorithm, string $body = '' ): string {
		return '<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#' . $ref . '"><ds:Transforms><ds:Transform Algorithm="' . $algorithm . '">' . $body . '</ds:Transform></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>AAAA</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>AAAA</ds:SignatureValue></ds:Signature>';
	}

	private const XPATH = 'http://www.w3.org/TR/1999/REC-xpath-19991116';

	private static function xpath_soap_logout( int $nodes ): string {
		$xml = '<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_x" Version="2.0" IssueInstant="' . gmdate( 'Y-m-d\TH:i:s\Z' ) . '"><saml:Issuer>https://idp.example.com</saml:Issuer>'
			. self::signature_with_transform( '_x', self::XPATH, '<ds:XPath xmlns:ds="http://www.w3.org/2000/09/xmldsig#">count(//node()) &gt; 0</ds:XPath>' )
			. '<saml:NameID>jane@example.com</saml:NameID><samlp:Extensions>' . str_repeat( '<a/>', $nodes ) . '</samlp:Extensions></samlp:LogoutRequest>';
		return '<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body>' . $xml . '</soap:Body></soap:Envelope>';
	}

	public function test_only_standard_transforms_are_safe(): void {
		[ $idp_key, $idp_cert ] = self::test_keypair();
		$signed = new DOMDocument();
		$signed->loadXML( \OneLogin\Saml2\Utils::addSign( '<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_x" Version="2.0" IssueInstant="2026-09-28T00:00:00Z"/>', $idp_key, $idp_cert ) );
		$this->assertFalse( has_unsafe_signature_transform( $signed ), 'what a real IdP (and php-saml) signs with' );

		foreach ( [ self::XPATH, 'http://www.w3.org/TR/1999/REC-xslt-19991116', 'http://www.w3.org/2002/06/xmldsig-filter2', 'urn:made-up', '' ] as $algorithm ) {
			$dom = new DOMDocument();
			$dom->loadXML( '<r ID="_r">' . self::signature_with_transform( '_r', $algorithm ) . '</r>' );
			$this->assertTrue( has_unsafe_signature_transform( $dom ), "refused: '$algorithm'" );
		}
	}

	/**
	 * 2026-09-28: an 81 KB XPath-transform SOAP logout cost 20 s of CPU
	 * inside validateSign(), before any signature check. It must be refused
	 * before php-saml sees it.
	 */
	public function test_a_soap_logout_with_an_xpath_transform_is_refused_before_php_saml_runs_it(): void {
		[ , $idp_cert ] = self::test_keypair();
		$start          = microtime( true );

		[ $status, $body ] = process_soap_logout( $this->soap_auth( $idp_cert ), self::xpath_soap_logout( 20000 ) );

		$this->assertSame( 400, $status );
		$this->assertStringContainsString( 'The logout request was refused. It must be a SAML LogoutRequest carrying a valid identity provider signature.', $body );
		$this->assertLessThan( 1.0, microtime( true ) - $start, 'refused before the quadratic transform ran' );
	}

	private static function saml_response_with( string $assertion ): string {
		return base64_encode( '<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_resp" Version="2.0" IssueInstant="' . gmdate( 'Y-m-d\TH:i:s\Z' ) . '" Destination="https://sp.example.com/sso/verify/"><saml:Issuer>https://idp.example.com</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>' . $assertion . '</samlp:Response>' );
	}

	/**
	 * saml_response_with(), with the IdP signature on the Response root
	 * covering the EncryptedAssertion, as an IdP's "sign documents" makes it.
	 * Since an encrypted CBC response reaches decryption only
	 * this way (or under the escape hatch), so tests of checks that run after
	 * decryption sign the outer Response.
	 */
	private static function signed_saml_response_with( string $assertion, string $idp_key, string $idp_cert ): string {
		return base64_encode( \OneLogin\Saml2\Utils::addSign( base64_decode( self::saml_response_with( $assertion ) ), $idp_key, $idp_cert ) );
	}

	private static function xpath_assertion(): string {
		return '<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_a" Version="2.0" IssueInstant="2026-09-28T00:00:00Z"><saml:Issuer>https://idp.example.com</saml:Issuer>'
			. self::signature_with_transform( '_a', self::XPATH, '<ds:XPath xmlns:ds="http://www.w3.org/2000/09/xmldsig#">1</ds:XPath>' )
			. '<saml:Subject><saml:NameID>jane@example.com</saml:NameID></saml:Subject></saml:Assertion>';
	}

	public function test_a_sign_in_response_with_an_xpath_transform_is_refused(): void {
		[ , $idp_cert ]             = self::test_keypair();
		$GLOBALS['__saml_instance'] = $this->soap_auth( $idp_cert );
		$_POST['SAMLResponse']      = self::saml_response_with( self::xpath_assertion() );

		try {
			$this->expectException( RuntimeException::class );
			$this->expectExceptionCode( 400 );
			screen_sign_in_response();
		} finally {
			unset( $_POST['SAMLResponse'] );
		}
	}

	/**
	 * Anyone can encrypt to the SP's public certificate, so the transform
	 * can hide inside an EncryptedAssertion that php-saml decrypts before
	 * validateSign(). The guard must look at the decrypted document.
	 */
	public function test_an_xpath_transform_inside_an_encrypted_assertion_is_refused(): void {
		[ $idp_key, $idp_cert ] = self::test_keypair();
		[ $sp_key, $sp_cert ]   = self::test_keypair();

		$encrypted = self::encrypt( self::xpath_assertion(), $sp_cert );

		$this->assertStringNotContainsString( self::XPATH, $encrypted, 'the transform is not visible in the outer XML' );

		// The outer Response is signed so the ciphertext is
		// authenticated and decrypted, and the inner check is what refuses.
		[ $refused, , $reasons ] = $this->screen( self::signed_saml_response_with( '<saml:EncryptedAssertion>' . $encrypted . '</saml:EncryptedAssertion>', $idp_key, $idp_cert ), $idp_cert, $sp_key, $sp_cert );

		$this->assertTrue( $refused );
		$this->assertSame( [ 'unsafe_signature_transform' ], $reasons );
	}

	// --- Encrypted assertions: key transport and uniform refusals ---

	private const OAEP  = \RobRichards\XMLSecLibs\XMLSecurityKey::RSA_OAEP_MGF1P;
	private const RSA15 = \RobRichards\XMLSecLibs\XMLSecurityKey::RSA_1_5;

	/** Encrypt an element to the SP certificate with the given key transport; returns the xenc:EncryptedData XML. */
	private static function encrypt( string $element_xml, string $sp_cert, string $transport_alg = self::OAEP, string $data_alg = \RobRichards\XMLSecLibs\XMLSecurityKey::AES128_CBC ): string {
		$doc = new DOMDocument();
		$doc->loadXML( $element_xml );
		$session = new \RobRichards\XMLSecLibs\XMLSecurityKey( $data_alg );
		$session->generateSessionKey();
		$transport = new \RobRichards\XMLSecLibs\XMLSecurityKey( $transport_alg, [ 'type' => 'public' ] );
		$transport->loadKey( $sp_cert, false, true );
		$enc = new \RobRichards\XMLSecLibs\XMLSecEnc();
		$enc->setNode( $doc->documentElement );
		$enc->type = \RobRichards\XMLSecLibs\XMLSecEnc::Element;
		$enc->encryptKey( $transport, $session );
		$node = $enc->encryptNode( $session, false );
		return $node->ownerDocument->saveXML( $node );
	}

	private static function plain_assertion( string $subject = '<saml:NameID>jane@example.com</saml:NameID>' ): string {
		return '<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_a" Version="2.0" IssueInstant="2026-09-28T00:00:00Z"><saml:Issuer>https://idp.example.com</saml:Issuer><saml:Subject>' . $subject . '</saml:Subject></saml:Assertion>';
	}

	/** Run the sign-in screen; return [ refused?, message, audit reasons ]. */
	private function screen( string $saml_response, string $idp_cert, ?string $sp_key, ?string $sp_cert ): array {
		$GLOBALS['__saml_instance'] = $this->soap_auth( $idp_cert, $sp_key, $sp_cert );
		$_POST['SAMLResponse']      = $saml_response;
		$log                        = tempnam( sys_get_temp_dir(), 'vipsso' );
		$previous                   = ini_set( 'error_log', $log );
		$refused                    = false;
		$message                    = '';

		try {
			screen_sign_in_response();
		} catch ( RuntimeException $e ) {
			$refused = 400 === $e->getCode();
			$message = $e->getMessage();
		} finally {
			ini_set( 'error_log', $previous );
			unset( $_POST['SAMLResponse'] );
		}

		preg_match_all( '/"reason":"([a-z0-9_]+)"/', (string) file_get_contents( $log ), $m );
		unlink( $log );

		return [ $refused, $message, $m[1] ];
	}

	/**
	 * RSA-1.5 key transport makes every decryption attempt a padding oracle
	 * (Bleichenbacher). It must be refused before any private-key operation:
	 * the SP key here is garbage, so an attempted decrypt would log
	 * decryption_failed instead.
	 */
	public function test_rsa_1_5_key_transport_is_refused_before_decrypting(): void {
		[ , $idp_cert ] = self::test_keypair();
		[ , $sp_cert ]  = self::test_keypair();
		$response       = self::saml_response_with( '<saml:EncryptedAssertion>' . self::encrypt( self::plain_assertion(), $sp_cert, self::RSA15 ) . '</saml:EncryptedAssertion>' );

		[ $refused, , $reasons ] = $this->screen( $response, $idp_cert, 'not-a-key', $sp_cert );

		$this->assertTrue( $refused );
		$this->assertSame( [ 'unsafe_key_transport' ], $reasons );
	}

	// --- Sign-in response base64: the screen reads php-saml's bytes ---

	/**
	 * A response the screen must refuse once it parses it (an XPath
	 * signature transform), as XML, so a test can shape its base64. The
	 * optional comment varies the bytes, and $trailing adds whitespace
	 * after the root element so the base64 ends in the padding a case wants.
	 */
	private static function refusable_response_xml( string $comment = '', int $trailing = 0 ): string {
		$assertion = ( '' === $comment ? '' : '<!--' . $comment . '-->' ) . self::xpath_assertion();
		return base64_decode( self::saml_response_with( $assertion ) ) . str_repeat( ' ', $trailing );
	}

	/** The response, as WordPress presents it: magic quotes (addslashes) over the posted value. */
	private static function as_wordpress_presents( string $posted ): string {
		return addslashes( $posted );
	}

	/** The form a NUL byte takes after wp_magic_quotes(): one base64 digit `0` replaced with a real NUL, then slashed. */
	private static function with_slashed_nul( string $base64 ): string {
		$at = strpos( $base64, '0' );
		self::assertNotFalse( $at, 'the fixture has a 0 to replace' );
		return self::as_wordpress_presents( substr_replace( $base64, "\0", $at, 1 ) );
	}

	/**
	 * Finding H-1: wp_unslash() turned backslash-0 back into a NUL that
	 * the screen's decoder dropped, shifting every sextet after it, while
	 * php-saml (given the slashed value) kept the 0. The screen then parsed
	 * nothing and checked nothing. It must now refuse before parsing.
	 */
	public function test_a_slashed_nul_in_the_sign_in_response_is_refused_as_invalid_base64(): void {
		[ , $idp_cert ] = self::test_keypair();
		$value          = self::with_slashed_nul( base64_encode( self::refusable_response_xml() ) );

		// The differential: php-saml reads the intended document from this value.
		$settings = $this->soap_auth( $idp_cert )->getSettings();
		$this->assertTrue( \WPVIP\SSO\Security\has_unsafe_signature_transform( ( new \OneLogin\Saml2\Response( $settings, $value ) )->document ), 'php-saml sees the document with the transform' );

		$GLOBALS['__saml_instance'] = $this->soap_auth( $idp_cert );
		$_POST['SAMLResponse']      = $value;
		$status                     = null;
		$message                    = '';

		try {
			$log = self::audit_log_of( function () use ( &$status, &$message ) {
				try {
					screen_sign_in_response();
				} catch ( RuntimeException $e ) {
					$status  = $e->getCode();
					$message = $e->getMessage();
				}
			} );
		} finally {
			unset( $_POST['SAMLResponse'] );
		}

		$this->assertSame( 400, $status );
		$this->assertSame( esc_html( refused_sign_in_message() ), $message, 'the uniform message' );
		$this->assertSame( 1, preg_match_all( '/vip-sso audit \{"event":"sign_in_response_refused","reason":"invalid_base64"\}$/m', $log ), 'one audit line, only the fixed reason' );
		$this->assertSame( 1, substr_count( $log, 'vip-sso audit' ), 'no other audit line' );
		$this->assertArrayNotHasKey( 'vip_sso_encrypted_sign_in', $GLOBALS, 'refused before the response was parsed' );
	}

	/**
	 * Strict base64_decode() skips whitespace, so an IdP that wraps its
	 * base64 at 76 columns with CRLF is accepted exactly as before.
	 */
	public function test_base64_wrapped_at_76_columns_with_crlf_is_accepted(): void {
		[ , $idp_cert ] = self::test_keypair();
		$wrapped        = chunk_split( base64_encode( base64_decode( self::saml_response_with( self::plain_assertion() ) ) ), 76, "\r\n" );

		$this->assertStringContainsString( "\r\n", $wrapped );

		[ $refused, , $reasons ] = $this->screen( self::as_wordpress_presents( $wrapped ), $idp_cert, null, null );

		$this->assertFalse( $refused, 'a wrapped, valid response passes the screen' );
		$this->assertSame( [], $reasons );
	}

	public function test_a_wrapped_response_is_still_parsed_and_screened(): void {
		[ , $idp_cert ] = self::test_keypair();
		$wrapped        = chunk_split( base64_encode( self::refusable_response_xml() ), 76, "\r\n" );

		[ $refused, , $reasons ] = $this->screen( self::as_wordpress_presents( $wrapped ), $idp_cert, null, null );

		$this->assertTrue( $refused );
		$this->assertSame( [ 'unsafe_signature_transform' ], $reasons, 'parsed (not skipped, not invalid_base64)' );
	}

	/** RSA-1.5 key transport is still refused when the base64 is wrapped, with no NUL anywhere. */
	public function test_rsa_1_5_in_a_wrapped_response_is_still_refused_as_unsafe_key_transport(): void {
		[ , $idp_cert ] = self::test_keypair();
		[ , $sp_cert ]  = self::test_keypair();
		$xml            = base64_decode( self::saml_response_with( '<saml:EncryptedAssertion>' . self::encrypt( self::plain_assertion(), $sp_cert, self::RSA15 ) . '</saml:EncryptedAssertion>' ) );
		$wrapped        = chunk_split( base64_encode( $xml ), 76, "\r\n" );

		[ $refused, , $reasons ] = $this->screen( self::as_wordpress_presents( $wrapped ), $idp_cert, 'not-a-key', $sp_cert );

		$this->assertTrue( $refused );
		$this->assertSame( [ 'unsafe_key_transport' ], $reasons );
	}

	/**
	 * The parity table: every value is a response whose document php-saml
	 * reads with the XPath transform in it. The screen must see that same
	 * document (and refuse it for the transform) or refuse the value as
	 * invalid_base64 before it parses anything.
	 *
	 * @return array<string, array{0: string, 1: string}> value, expected audit reason.
	 */
	public static function parity_values(): array {
		$transform = 'unsafe_signature_transform';
		$plain     = base64_encode( self::refusable_response_xml() );
		// '>?' repeated puts both `+` and `/` in the base64, whatever the alignment.
		$symbols   = base64_encode( self::refusable_response_xml( str_repeat( '>?', 12 ) ) );
		$one_pad   = base64_encode( self::refusable_response_xml( '', 1 ) );
		$two_pad   = base64_encode( self::refusable_response_xml( '', 2 ) );

		return [
			'plain'                        => [ self::as_wordpress_presents( $plain ), $transform ],
			'wrapped at 76 with CRLF'      => [ self::as_wordpress_presents( chunk_split( $plain, 76, "\r\n" ) ), $transform ],
			'wrapped at 64 with LF'        => [ self::as_wordpress_presents( chunk_split( $plain, 64, "\n" ) ), $transform ],
			'plus and slash'               => [ self::as_wordpress_presents( $symbols ), $transform ],
			'one = of padding'             => [ self::as_wordpress_presents( $one_pad ), $transform ],
			'two = of padding'             => [ self::as_wordpress_presents( $two_pad ), $transform ],
			'slashed backslash-0'          => [ self::with_slashed_nul( $plain ), 'invalid_base64' ],
			'slashed NUL in wrapped input' => [ self::with_slashed_nul( chunk_split( $plain, 76, "\r\n" ) ), 'invalid_base64' ],
			'a byte outside the alphabet'  => [ substr_replace( $plain, '*', 40, 0 ), 'invalid_base64' ],
		];
	}

	/** @dataProvider parity_values */
	public function test_the_screen_sees_the_document_php_saml_sees_or_has_refused( string $value, string $reason ): void {
		[ , $idp_cert ] = self::test_keypair();

		$this->assertSame( 1, preg_match( '/^[A-Za-z0-9+\/=\r\n\\\\*]+$/', $value ), 'the fixture is a base64 look-alike' );

		// What php-saml reads from the very same value (non-strict decode).
		$settings = $this->soap_auth( $idp_cert )->getSettings();
		$seen_by_php_saml = ( new \OneLogin\Saml2\Response( $settings, $value ) )->document;

		$this->assertTrue( \WPVIP\SSO\Security\has_unsafe_signature_transform( $seen_by_php_saml ), 'php-saml reads the document with the transform for every value' );

		[ $refused, , $reasons ] = $this->screen( $value, $idp_cert, null, null );

		$this->assertTrue( $refused );
		$this->assertSame( [ $reason ], $reasons, 'the screen saw the same document, or refused the bytes first' );
	}

	/**
	 * The attacker encrypts their own assertion with OAEP (anyone can, to
	 * the SP certificate) and plants a victim's RSA-1.5 EncryptedKey in an
	 * EncryptedID inside it. php-saml's Response constructor would decrypt
	 * that too, so the screen must refuse it after its own OAEP-only
	 * decryption of the outer layer.
	 */
	public function test_rsa_1_5_inside_an_oaep_assertion_is_refused(): void {
		[ $idp_key, $idp_cert ] = self::test_keypair();
		[ $sp_key, $sp_cert ]   = self::test_keypair();
		$encrypted_id           = '<saml:EncryptedID>' . self::encrypt( '<saml:NameID xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">victim@example.com</saml:NameID>', $sp_cert, self::RSA15 ) . '</saml:EncryptedID>';
		// Outer Response signed so the inner check is reached.
		$response               = self::signed_saml_response_with( '<saml:EncryptedAssertion>' . self::encrypt( self::plain_assertion( $encrypted_id ), $sp_cert ) . '</saml:EncryptedAssertion>', $idp_key, $idp_cert );

		[ $refused, , $reasons ] = $this->screen( $response, $idp_cert, $sp_key, $sp_cert );

		$this->assertTrue( $refused );
		$this->assertSame( [ 'unsafe_key_transport' ], $reasons );
	}

	public function test_a_clean_oaep_assertion_passes_the_screen(): void {
		[ $idp_key, $idp_cert ] = self::test_keypair();
		[ $sp_key, $sp_cert ]   = self::test_keypair();
		// Response-signed: unsigned CBC is now refused before decrypting.
		$response               = self::signed_saml_response_with( '<saml:EncryptedAssertion>' . self::encrypt( self::plain_assertion(), $sp_cert ) . '</saml:EncryptedAssertion>', $idp_key, $idp_cert );

		[ $refused, , $reasons ] = $this->screen( $response, $idp_cert, $sp_key, $sp_cert );

		$this->assertFalse( $refused, 'the IdP default (RSA-OAEP) still works' );
		$this->assertSame( [], $reasons );
		$this->assertTrue( $GLOBALS['vip_sso_encrypted_sign_in'] ?? false, 'later failures will be masked' );
		unset( $GLOBALS['vip_sso_encrypted_sign_in'] );
	}

	/**
	 * Every refusal reads the same, whatever the cause, so the response
	 * never says how far decryption got.
	 */
	public function test_refusals_are_uniform_whatever_the_cause(): void {
		[ , $idp_cert ]       = self::test_keypair();
		[ $sp_key, $sp_cert ] = self::test_keypair();
		$good                 = self::encrypt( self::plain_assertion(), $sp_cert );
		$doc                  = new DOMDocument();
		$doc->loadXML( $good );
		$value                = ( new DOMXPath( $doc ) )->query( '/*[local-name()="EncryptedData"]/*[local-name()="CipherData"]/*[local-name()="CipherValue"]' )->item( 0 );
		$bytes                = base64_decode( $value->nodeValue );
		$value->nodeValue     = base64_encode( substr_replace( $bytes, str_repeat( "\x42", 16 ), -32, 16 ) ); // corrupts the last blocks: CBC padding
		$tampered             = $doc->saveXML( $doc->documentElement );
		$this->assertNotSame( $good, $tampered, 'ciphertext was altered' );

		[ $r1, $m1, $why1 ] = $this->screen( self::saml_response_with( '<saml:EncryptedAssertion>' . $tampered . '</saml:EncryptedAssertion>' ), $idp_cert, $sp_key, $sp_cert );
		[ $r2, $m2, $why2 ] = $this->screen( self::saml_response_with( '<saml:EncryptedAssertion>' . self::encrypt( self::plain_assertion(), $sp_cert, self::RSA15 ) . '</saml:EncryptedAssertion>' ), $idp_cert, $sp_key, $sp_cert );
		[ $r3, $m3, $why3 ] = $this->screen( self::saml_response_with( self::xpath_assertion() ), $idp_cert, $sp_key, $sp_cert );
		unset( $GLOBALS['vip_sso_encrypted_sign_in'] );

		$this->assertTrue( $r1 && $r2 && $r3 );
		// Unsigned CBC is refused before decrypting, so the
		// altered ciphertext is never decrypted (was decryption_failed).
		$this->assertSame( [ 'unauthenticated_ciphertext' ], $why1 );
		$this->assertSame( [ 'unsafe_key_transport' ], $why2 );
		$this->assertSame( [ 'unsafe_signature_transform' ], $why3 );
		$this->assertSame( $m1, $m2 );
		$this->assertSame( $m2, $m3 );
		$this->assertSame( esc_html( refused_sign_in_message() ), $m1 );
	}

	/**
	 * xmlseclibs 3.1 doesn't validate CBC padding, so tampered ciphertext
	 * can decrypt to ''. That used to throw a ValueError out of the screen
	 * (a fatal 500, told apart from the uniform 400). Every tampering of
	 * the final block must be a plain refusal.
	 */
	public function test_ciphertext_that_decrypts_to_nothing_is_a_plain_refusal(): void {
		[ , $idp_cert ]       = self::test_keypair();
		[ $sp_key, $sp_cert ] = self::test_keypair();
		$good                 = self::encrypt( self::plain_assertion(), $sp_cert );

		// Unsigned CBC is refused before decrypting by
		// default. The escape hatch restores the legacy decrypt path, which
		// still needs this ValueError guard.
		putenv( 'VIP_SAML_ALLOW_UNAUTHENTICATED_CBC=true' );

		foreach ( range( 0, 255 ) as $last_byte ) {
			$doc   = new DOMDocument();
			$doc->loadXML( $good );
			$value = ( new DOMXPath( $doc ) )->query( '/*[local-name()="EncryptedData"]/*[local-name()="CipherData"]/*[local-name()="CipherValue"]' )->item( 0 );
			$bytes = base64_decode( $value->nodeValue );
			$bytes[ strlen( $bytes ) - 17 ] = chr( ord( $bytes[ strlen( $bytes ) - 17 ] ) ^ $last_byte ); // flips the final plaintext byte (the padding length) via CBC
			$value->nodeValue = base64_encode( $bytes );

			[ $refused, $message ] = $this->screen( self::saml_response_with( '<saml:EncryptedAssertion>' . $doc->saveXML( $doc->documentElement ) . '</saml:EncryptedAssertion>' ), $idp_cert, $sp_key, $sp_cert );

			if ( 0 === $last_byte ) {
				$this->assertFalse( $refused, 'untouched ciphertext still passes' );
				continue;
			}
			$this->assertTrue( $refused, "padding byte xor $last_byte" );
			$this->assertSame( esc_html( refused_sign_in_message() ), $message );
		}
	}

	// --- Adversarial verification 2026-09-28: parse and key-resolution parity ---

	/** An RSA-1.5 EncryptedAssertion's XML, for rewriting into the bypass shapes below. */
	private static function rsa15_encrypted( string $sp_cert ): string {
		return self::encrypt( self::plain_assertion(), $sp_cert, self::RSA15 );
	}

	/**
	 * The screen used to parse differently from php-saml, and step aside
	 * while php-saml went on to decrypt RSA-1.5. Each shape must now be
	 * refused before decrypting (the SP key is garbage, so an attempted
	 * decrypt would log decryption_failed instead).
	 *
	 * @dataProvider parse_differentials
	 */
	public function test_parse_differentials_do_not_skip_the_screen( string $shape ): void {
		[ , $idp_cert ] = self::test_keypair();
		[ , $sp_cert ]  = self::test_keypair();
		$data           = self::rsa15_encrypted( $sp_cert );
		$xml            = base64_decode( self::saml_response_with( '<saml:EncryptedAssertion>' . $data . '</saml:EncryptedAssertion>' ) );

		switch ( $shape ) {
			case 'foreign namespace':
				$xml = str_replace( [ '<saml:EncryptedAssertion>', '</saml:EncryptedAssertion>' ], [ '<x:EncryptedAssertion xmlns:x="urn:evil">', '</x:EncryptedAssertion>' ], $xml );
				break;
			case 'no namespace':
				$xml = str_replace( [ '<saml:EncryptedAssertion>', '</saml:EncryptedAssertion>' ], [ '<EncryptedAssertion xmlns="">', '</EncryptedAssertion>' ], $xml );
				break;
			case 'DOCTYPE in a comment':
				$xml = str_replace( '<saml:Issuer>', '<!-- <!DOCTYPE --><saml:Issuer>', $xml );
				break;
		}

		$raw = base64_encode( $xml );
		if ( 'non-strict base64' === $shape ) {
			$raw = '*' . $raw;
		}

		[ $refused, , $reasons ] = $this->screen( $raw, $idp_cert, 'not-a-key', $sp_cert );

		$this->assertTrue( $refused, $shape );
		// Since a stray non-alphabet byte is refused before
		// any parse; the other shapes still reach the key transport check.
		$this->assertSame( [ 'non-strict base64' === $shape ? 'invalid_base64' : 'unsafe_key_transport' ], $reasons, $shape );
	}

	public function parse_differentials(): array {
		return [
			'foreign namespace'    => [ 'foreign namespace' ],
			'no namespace'         => [ 'no namespace' ],
			'non-strict base64'    => [ 'non-strict base64' ],
			'DOCTYPE in a comment' => [ 'DOCTYPE in a comment' ],
		];
	}

	/**
	 * xmlseclibs takes an EncryptedKey by local name in any namespace and
	 * uses the first descendant EncryptionMethod. Both disguises around an
	 * RSA-1.5 EncryptedID, inside an assertion encrypted with OAEP, must be
	 * refused.
	 *
	 * @dataProvider inner_key_disguises
	 */
	public function test_disguised_inner_rsa_1_5_keys_are_refused( string $shape ): void {
		[ $idp_key, $idp_cert ] = self::test_keypair();
		[ $sp_key, $sp_cert ]   = self::test_keypair();
		$inner                = self::encrypt( '<saml:NameID xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">victim@example.com</saml:NameID>', $sp_cert, self::RSA15 );

		if ( 'nested EncryptionMethod' === $shape ) {
			// An rsa-1_5 method wrapped ahead of an OAEP direct child: xmlseclibs uses the first descendant.
			$inner = preg_replace( '#(<xenc:EncryptedKey[^>]*>)<xenc:EncryptionMethod Algorithm="[^"]+"/>#', '$1<w><xenc:EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#rsa-1_5"/></w><xenc:EncryptionMethod Algorithm="' . self::OAEP . '"/>', $inner, 1, $n );
			$this->assertSame( 1, $n );
		} else {
			$inner = preg_replace( '#<xenc:EncryptedKey([^>]*)>(.*?)</xenc:EncryptedKey>#s', '<k:EncryptedKey xmlns:k="urn:evil"$1>$2</k:EncryptedKey>', $inner, 1, $n );
			$this->assertSame( 1, $n );
		}

		// Outer Response signed so the inner check is reached.
		$response = self::signed_saml_response_with( '<saml:EncryptedAssertion>' . self::encrypt( self::plain_assertion( '<saml:EncryptedID>' . $inner . '</saml:EncryptedID>' ), $sp_cert ) . '</saml:EncryptedAssertion>', $idp_key, $idp_cert );

		[ $refused, , $reasons ] = $this->screen( $response, $idp_cert, $sp_key, $sp_cert );

		$this->assertTrue( $refused, $shape );
		$this->assertSame( [ 'unsafe_key_transport' ], $reasons, $shape );
	}

	public function inner_key_disguises(): array {
		return [
			'nested EncryptionMethod'        => [ 'nested EncryptionMethod' ],
			'EncryptedKey in a foreign namespace' => [ 'foreign EncryptedKey' ],
		];
	}

	/**
	 * A response being forwarded to another site isn't decrypted here:
	 * "forwarded" vs "refused" would be an oracle on the ciphertext. The
	 * target site screens it. Since the ciphertext gate runs
	 * before forwarding (it decrypts nothing), so an unsigned CBC response
	 * is refused here, still with zero decryptions.
	 */
	public function test_a_forwarded_response_is_not_decrypted_here(): void {
		[ , $idp_cert ]       = self::test_keypair();
		[ $sp_key, $sp_cert ] = self::test_keypair();
		$GLOBALS['__saml_target_blog'] = 2;
		$GLOBALS['__saml_redirect_url'] = 'https://sub.example.com/wp-admin/';
		$tampered = str_replace( '<xenc:CipherValue>', '<xenc:CipherValue>AAAA', self::encrypt( self::plain_assertion(), $sp_cert ) );

		vip_sso_reset_crypto_calls();
		[ $refused, , $reasons ] = $this->screen( self::saml_response_with( '<saml:EncryptedAssertion>' . $tampered . '</saml:EncryptedAssertion>' ), $idp_cert, $sp_key, $sp_cert );

		$this->assertTrue( $refused, 'unauthenticated ciphertext is refused before forwarding' );
		$this->assertSame( [ 'unauthenticated_ciphertext' ], $reasons );
		$this->assertSame( [ 'openssl_private_decrypt' => 0, 'openssl_decrypt' => 0 ], vip_sso_crypto_calls(), 'nothing decrypted here' );
	}

	/**
	 * Upstream forwards an unconsumed SAMLResponse to any *.local host. A
	 * login link sets that target via redirect_to/RelayState, and mDNS
	 * answers .local on a shared network: a way to receive someone else's
	 * sign-in. Only an explicitly allowed .local host may be forwarded to,
	 * outside local development.
	 */
	public function test_forwarding_to_an_implicit_local_host_is_refused(): void {
		[ , $idp_cert ]                 = self::test_keypair();
		$GLOBALS['__saml_target_blog']  = 0;
		$GLOBALS['__saml_redirect_url'] = 'http://evil.local/wp-admin/';

		[ $refused, , ] = $this->screen( self::saml_response_with( self::plain_assertion() ), $idp_cert, null, null );
		$this->assertTrue( $refused, 'implicit .local refused in production' );

		$GLOBALS['__wp_environment_type'] = 'local';
		[ $refused, , ] = $this->screen( self::saml_response_with( self::plain_assertion() ), $idp_cert, null, null );
		$this->assertFalse( $refused, 'still allowed for local development' );
		unset( $GLOBALS['__wp_environment_type'] );

		putenv( 'VIP_SAML_ALLOWED_HOSTS=evil.local' );
		add_filter( 'wpsimplesaml_allowed_hosts', 'WPVIP\\SSO\\Security\\allowed_hosts', 20, 3 );
		[ $refused, , ] = $this->screen( self::saml_response_with( self::plain_assertion() ), $idp_cert, null, null );
		$this->assertFalse( $refused, 'an explicitly allowed .local host is fine' );
	}

	/**
	 * Adversarial verification 2026-09-28: in strict mode php-saml's
	 * LogoutRequest::isValid() decrypts an EncryptedID (RSA-1.5 included)
	 * before it checks the redirect binding's signature, and the error came
	 * back verbatim. The signature is now checked first, and nothing of
	 * php-saml's error text is shown.
	 */
	/**
	 * Second adversarial pass: upstream forwards for signed-in users too,
	 * so the .local refusal can't sit behind the signed-in early exit.
	 */
	public function test_a_signed_in_user_is_not_forwarded_to_an_implicit_local_host(): void {
		[ , $idp_cert ]                 = self::test_keypair();
		$GLOBALS['__saml_target_blog']  = 0;
		$GLOBALS['__saml_redirect_url'] = 'http://evil.local/wp-admin/';
		$GLOBALS['__wp_current_user_id'] = 42;

		try {
			[ $refused, , $reasons ] = $this->screen( self::saml_response_with( self::plain_assertion() ), $idp_cert, null, null );
		} finally {
			unset( $GLOBALS['__wp_current_user_id'] );
		}

		$this->assertTrue( $refused );
	}

	/**
	 * sign_in_response_refused.host (reason implicit_local_forward) comes from the request (RelayState), so it
	 * is capped at DNS length, 253 characters ( dev follow-up).
	 */
	public function test_the_refused_forward_host_is_capped_at_253_characters(): void {
		[ , $idp_cert ] = self::test_keypair();
		$label          = str_repeat( 'a', 60 );
		$host           = implode( '.', array_fill( 0, 6, $label ) ) . '.local';
		$GLOBALS['__saml_target_blog']  = 0;
		$GLOBALS['__saml_redirect_url'] = 'http://' . $host . '/wp-admin/';

		$this->assertGreaterThan( 253, strlen( $host ), 'the probe host is over the cap' );

		$GLOBALS['__saml_instance'] = $this->soap_auth( $idp_cert );
		$_POST['SAMLResponse']      = self::saml_response_with( self::plain_assertion() );
		$status                     = null;

		try {
			$log = self::audit_log_of( function () use ( &$status ) {
				try {
					screen_sign_in_response();
				} catch ( RuntimeException $e ) {
					$status = $e->getCode();
				}
			} );
		} finally {
			unset( $_POST['SAMLResponse'] );
		}

		$this->assertSame( 400, $status );
		$this->assertSame( 1, preg_match( '/vip-sso audit (\{"event":"sign_in_response_refused".*\})/', $log, $m ), 'one forward refusal line' );
		$this->assertStringNotContainsString( 'sign_in_forward_refused', $log, 'the retired event name is gone' );
		$line = json_decode( $m[1], true );
		$this->assertSame( 'implicit_local_forward', $line['reason'], 'the verify path uses the same event and reason as the login path' );
		$this->assertSame( 253, strlen( $line['host'] ) );
		$this->assertSame( substr( $host, 0, 253 ), $line['host'] );
	}

	// --- a SAMLResponse on /sso/login (review I-2) ---------

	/**
	 * Run refuse_response_at_login() with a POST body, capturing the wp_die
	 * status (null when it returned) and the audit lines it wrote.
	 *
	 * @return array{0: ?int, 1: array<int, array>}
	 */
	private static function at_login( array $post ): array {
		$_POST  = $post;
		$status = null;

		try {
			$log = self::audit_log_of( function () use ( &$status ) {
				try {
					refuse_response_at_login();
				} catch ( RuntimeException $e ) {
					$status = $e->getCode();
				}
			} );
		} finally {
			$_POST = [];
		}

		preg_match_all( '/vip-sso audit (\{.*\})/', $log, $m );

		return [ $status, array_map( static fn( $line ) => json_decode( $line, true ), $m[1] ) ];
	}

	/**
	 * Expected Output 1: upstream's cross_site_sso() also runs on the login
	 * action, so a response POSTed to /sso/login with a .local redirect_to
	 * took the implicit .local forward the verify screen refuses. Refused,
	 * in every environment (local development included: nothing documented
	 * posts a response to /sso/login), and for a signed-in user too.
	 */
	public function test_a_response_on_the_login_endpoint_for_an_implicit_local_host_is_refused(): void {
		$GLOBALS['__saml_target_blog']  = 0;
		$GLOBALS['__saml_redirect_url'] = 'https://anything.local/';

		foreach ( [ 'production' => 0, 'local' => 0, 'production, signed in' => 42 ] as $case => $user ) {
			$GLOBALS['__wp_environment_type'] = 0 === strpos( $case, 'local' ) ? 'local' : 'production';
			$GLOBALS['__wp_current_user_id']  = $user;

			[ $status, $lines ] = self::at_login( [ 'SAMLResponse' => 'ZHVtbXk=', 'RelayState' => 'https://anything.local/' ] );

			$this->assertSame( 400, $status, $case );
			$this->assertSame( [ [ 'event' => 'sign_in_response_refused', 'reason' => 'implicit_local_forward', 'host' => 'anything.local' ] ], $lines, $case );
		}
	}

	public function test_the_implicit_local_host_on_the_login_endpoint_is_capped_at_253_characters(): void {
		$host                           = implode( '.', array_fill( 0, 6, str_repeat( 'a', 60 ) ) ) . '.local';
		$GLOBALS['__saml_target_blog']  = 0;
		$GLOBALS['__saml_redirect_url'] = 'https://' . $host . '/';

		[ $status, $lines ] = self::at_login( [ 'SAMLResponse' => 'ZHVtbXk=' ] );

		$this->assertSame( 400, $status );
		$this->assertSame( substr( $host, 0, 253 ), $lines[0]['host'] );
	}

	/**
	 * Expected Output 2: every other response on /sso/login matches no
	 * documented delegation case (the ACS is /sso/verify, and upstream
	 * forwards to the other site's /sso/verify), so it is refused too:
	 * a forward to an allowed host, an explicitly allowed .local host, a
	 * response for this same site (upstream ignored it), and an empty one
	 * (upstream tests isset(), not empty()).
	 */
	public function test_any_other_response_on_the_login_endpoint_is_refused(): void {
		putenv( 'VIP_SAML_ALLOWED_HOSTS=sub.example.com,lab.local' );
		add_filter( 'wpsimplesaml_allowed_hosts', 'WPVIP\\SSO\\Security\\allowed_hosts', 20, 3 );

		$cases = [
			'forward to an allowed host'       => [ 2, 'https://sub.example.com/wp-admin/', 'ZHVtbXk=' ],
			'forward to an allowed .local'     => [ 2, 'https://lab.local/wp-admin/', 'ZHVtbXk=' ],
			'this site, no forward'            => [ null, 'https://example.com/wp-admin/', 'ZHVtbXk=' ],
			'empty response'                   => [ null, 'https://example.com/wp-admin/', '' ],
		];

		foreach ( $cases as $case => [ $blog, $redirect, $response ] ) {
			$GLOBALS['__saml_target_blog']  = $blog;
			$GLOBALS['__saml_redirect_url'] = $redirect;
			if ( null === $blog ) {
				unset( $GLOBALS['__saml_target_blog'] );
			}

			[ $status, $lines ] = self::at_login( [ 'SAMLResponse' => $response ] );

			$this->assertSame( 400, $status, $case );
			$this->assertSame( [ [ 'event' => 'sign_in_response_refused', 'reason' => 'response_at_login' ] ], $lines, $case );
		}
	}

	/**
	 * Expected Output 4: SP-initiated sign-in (a GET, or any request with no
	 * SAMLResponse) is left to upstream, untouched and unaudited.
	 */
	public function test_the_login_endpoint_without_a_response_is_left_to_upstream(): void {
		$GLOBALS['__saml_target_blog']  = 0;
		$GLOBALS['__saml_redirect_url'] = 'https://anything.local/';

		foreach ( [ [], [ 'RelayState' => 'https://anything.local/' ], [ 'SAMLRequest' => 'ZHVtbXk=' ] ] as $post ) {
			[ $status, $lines ] = self::at_login( $post );

			$this->assertNull( $status );
			$this->assertSame( [], $lines );
		}
	}

	// --- forwarding in per-site mode (review A1-7) ----------

	/**
	 * Put the request in one of the three modes. Per-site is a multisite with
	 * VIP_SAML_NETWORK_MODE=false, which the plugin's filter turns into
	 * `wpsimplesaml_network_activated` false.
	 */
	private static function in_mode( string $mode ): void {
		$GLOBALS['__wp_is_multisite'] = 'single' !== $mode;
		unset( $GLOBALS['__wp_filters']['wpsimplesaml_network_activated'] );

		if ( 'per-site' === $mode || 'single' === $mode ) {
			// A single site gets the same "false" from upstream's own detection.
			add_filter( 'wpsimplesaml_network_activated', '__return_false' );
		}
	}

	/** @return array<string, array{0: string, 1: int}> */
	public static function forward_requests(): array {
		return [
			'forward to another host, signed out'  => [ 'https://sub.example.com/wp-admin/', 0 ],
			'forward to another host, signed in'   => [ 'https://sub.example.com/wp-admin/', 42 ],
			'forward to a .local host'             => [ 'https://lab.local/wp-admin/', 0 ],
		];
	}

	/**
	 * Expected Output 1, /sso/verify: refused before upstream's forward,
	 * whatever the environment, with its own reason and no host field.
	 *
	 * @dataProvider forward_requests
	 */
	public function test_a_forward_on_the_verify_endpoint_is_refused_in_per_site_mode( string $redirect, int $user ): void {
		[ , $idp_cert ] = self::test_keypair();
		self::in_mode( 'per-site' );
		$GLOBALS['__saml_target_blog']  = 2;
		$GLOBALS['__saml_redirect_url'] = $redirect;
		$GLOBALS['__wp_current_user_id'] = $user;

		foreach ( [ 'production', 'local' ] as $environment ) {
			$GLOBALS['__wp_environment_type'] = $environment;
			[ $refused, , $reasons ] = $this->screen( self::saml_response_with( self::plain_assertion() ), $idp_cert, null, null );

			$this->assertTrue( $refused, $environment );
			$this->assertSame( [ 'forward_in_per_site_mode' ], $reasons, $environment );
		}
	}

	/** The refusal does not wait for a configured SP or a non-empty body: upstream forwards without either. */
	public function test_a_forward_on_the_verify_endpoint_is_refused_without_a_usable_sp(): void {
		self::in_mode( 'per-site' );
		$GLOBALS['__saml_target_blog']  = 2;
		$GLOBALS['__saml_redirect_url'] = 'https://sub.example.com/wp-admin/';
		$GLOBALS['__saml_instance']     = false;
		$_POST['SAMLResponse']          = '';
		$refused                        = false;

		try {
			$log = self::audit_log_of( static function () use ( &$refused ) {
				try {
					screen_sign_in_response();
				} catch ( RuntimeException $e ) {
					$refused = 400 === $e->getCode();
				}
			} );
		} finally {
			unset( $_POST['SAMLResponse'] );
		}

		$this->assertTrue( $refused );
		$this->assertStringContainsString( '"reason":"forward_in_per_site_mode"', $log );
	}

	/**
	 * Expected Output 1, /sso/login: the same refusal, named first, for a
	 * forward to a host in the allowlist, to another blog, or to .local.
	 *
	 * @dataProvider forward_requests
	 */
	public function test_a_forward_on_the_login_endpoint_is_refused_in_per_site_mode( string $redirect, int $user ): void {
		self::in_mode( 'per-site' );
		$GLOBALS['__saml_target_blog']   = 2;
		$GLOBALS['__saml_redirect_url']  = $redirect;
		$GLOBALS['__wp_current_user_id'] = $user;

		[ $status, $lines ] = self::at_login( [ 'SAMLResponse' => 'ZHVtbXk=' ] );

		$this->assertSame( 400, $status );
		$this->assertSame( [ [ 'event' => 'sign_in_response_refused', 'reason' => 'forward_in_per_site_mode' ] ], $lines );
	}

	/** Nothing is forwarded: the uniform message, and no host or secret in the audit line. */
	public function test_the_per_site_forward_refusal_is_uniform(): void {
		[ , $idp_cert ] = self::test_keypair();
		self::in_mode( 'per-site' );
		$GLOBALS['__saml_target_blog']  = 2;
		$GLOBALS['__saml_redirect_url'] = 'https://sub.example.com/wp-admin/';

		[ , $message ] = $this->screen( self::saml_response_with( self::plain_assertion() ), $idp_cert, null, null );

		$this->assertSame( refused_sign_in_message(), $message );
	}

	/**
	 * Expected Output 2: network mode and a single site are unchanged. On
	 * verify the forward goes on to the existing checks (here an allowed
	 * host passes the screen); on login the old blanket refusal still names
	 * response_at_login.
	 */
	public function test_a_forward_is_unchanged_in_network_mode_and_on_a_single_site(): void {
		[ , $idp_cert ] = self::test_keypair();

		foreach ( [ 'network', 'single' ] as $mode ) {
			self::in_mode( $mode );
			$GLOBALS['__saml_target_blog']  = 2;
			$GLOBALS['__saml_redirect_url'] = 'https://sub.example.com/wp-admin/';

			[ $refused, , $reasons ] = $this->screen( self::saml_response_with( self::plain_assertion() ), $idp_cert, null, null );
			$this->assertFalse( $refused, $mode );
			$this->assertNotContains( 'forward_in_per_site_mode', $reasons, $mode );

			[ , $lines ] = self::at_login( [ 'SAMLResponse' => 'ZHVtbXk=' ] );
			$this->assertSame( [ [ 'event' => 'sign_in_response_refused', 'reason' => 'response_at_login' ] ], $lines, $mode );
		}
	}

	/**
	 * Expected Output 3: per-site mode with a redirect_to on this same site
	 * is not a forward, so verify goes on as before.
	 */
	public function test_a_same_site_response_is_unchanged_in_per_site_mode(): void {
		[ , $idp_cert ] = self::test_keypair();
		self::in_mode( 'per-site' );
		unset( $GLOBALS['__saml_target_blog'] );
		$GLOBALS['__saml_redirect_url'] = 'https://example.com/wp-admin/';

		[ $refused, , $reasons ] = $this->screen( self::saml_response_with( self::plain_assertion() ), $idp_cert, null, null );

		$this->assertFalse( $refused );
		$this->assertNotContains( 'forward_in_per_site_mode', $reasons );
	}

	/**
	 * Wiring: the verify refusal runs inside screen_sign_in_response(),
	 * which is registered at 1, ahead of upstream's cross_site_sso() at 10.
	 */
	public function test_bootstrap_screens_verify_ahead_of_upstream_forward(): void {
		$filters                 = $GLOBALS['__wp_filters'] ?? [];
		$GLOBALS['__wp_filters'] = [];

		try {
			\WPVIP\SSO\bootstrap();
			$verify = $GLOBALS['__wp_filters']['wpsimplesaml_action_verify'] ?? [];
		} finally {
			$GLOBALS['__wp_filters'] = $filters;
		}

		$this->assertContains( 'WPVIP\\SSO\\Security\\screen_sign_in_response', $verify[1] ?? [], 'at 1' );
	}

	/**
	 * Wiring: bootstrap registers the refusal on the login action at 1,
	 * after only the kill switch (PHP_INT_MIN) and ahead of everything at 9
	 * and upstream's cross_site_sso() at 10. Run in priority order with
	 * upstream's forward standing at 10 as a canary: it is never reached.
	 */
	public function test_bootstrap_refuses_a_login_endpoint_response_before_upstream_forwards(): void {
		$filters                 = $GLOBALS['__wp_filters'] ?? [];
		$GLOBALS['__wp_filters'] = [];

		try {
			\WPVIP\SSO\bootstrap();
			$login = $GLOBALS['__wp_filters']['wpsimplesaml_action_login'] ?? [];
		} finally {
			$GLOBALS['__wp_filters'] = $filters;
		}

		$this->assertSame( [ 'WPVIP\\SSO\\Security\\refuse_response_at_login' ], $login[1] ?? null, 'at 1' );
		ksort( $login );
		$this->assertSame( [ PHP_INT_MIN, 1 ], array_slice( array_keys( $login ), 0, 2 ), 'only the kill switch runs before it' );

		$forwarded             = false;
		$login[10][]           = static function () use ( &$forwarded ) {
			$forwarded = true;
		};
		$GLOBALS['__saml_target_blog']  = 0;
		$GLOBALS['__saml_redirect_url'] = 'https://anything.local/';
		$_POST                 = [ 'SAMLResponse' => 'ZHVtbXk=' ];
		$status                = null;

		try {
			self::audit_log_of( static function () use ( $login, &$status ) {
				try {
					foreach ( $login as $callbacks ) {
						foreach ( $callbacks as $callback ) {
							$callback();
						}
					}
				} catch ( RuntimeException $e ) {
					$status = $e->getCode();
				}
			} );
		} finally {
			$_POST = [];
		}

		$this->assertSame( 400, $status );
		$this->assertFalse( $forwarded, 'upstream\'s forward is never reached' );
	}

	public function test_a_forged_redirect_logout_signature_is_refused_before_php_saml_decrypts(): void {
		[ , $idp_cert ] = self::test_keypair();
		$settings       = $this->soap_auth( $idp_cert );
		$auth           = new class( $settings ) {
			public $processed = false;
			public function __construct( private $settings ) {}
			public function getSettings() { return $this->settings->getSettings(); }
			public function processSLO( ...$args ) { $this->processed = true; return null; }
			public function getErrors() { return []; }
		};
		$request = base64_encode( gzdeflate( '<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_x" Version="2.0" IssueInstant="2026-09-28T00:00:00Z"/>' ) );
		$_GET    = [ 'SAMLRequest' => $request, 'SigAlg' => 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256', 'Signature' => base64_encode( 'forged' ) ];
		$_SERVER['QUERY_STRING'] = http_build_query( $_GET );

		try {
			action_sls_redirect( $auth );
			$this->fail( 'a forged signature must be refused' );
		} catch ( RuntimeException $e ) {
			$this->assertSame( 400, $e->getCode() );
			$this->assertSame( 'Could not process the logout message.', $e->getMessage() );
		} finally {
			$_GET = [];
			unset( $_SERVER['QUERY_STRING'] );
		}

		$this->assertFalse( $auth->processed, 'php-saml never saw it' );
	}

	/**
	 * A redirect-binding logout message with a valid IdP signature that
	 * php-saml then refuses: slo_rejected carries php-saml's constant name,
	 * never its text, which can quote the issuer or destination the sender
	 * chose (the sign-in rule, applied to logout).
	 */
	public function test_redirect_logout_refusals_log_a_code_never_php_saml_text(): void {
		[ $idp_key, $idp_cert ] = self::test_keypair();
		$settings               = $this->soap_auth( $idp_cert );
		$sender                 = 'https://sender-chosen.example/issuer';
		$wrong_issuer           = new \OneLogin\Saml2\ValidationError( "Invalid issuer in the Logout Request (expected https://idp.example.com, received $sender)", \OneLogin\Saml2\ValidationError::WRONG_ISSUER );
		$wrong_destination      = new \OneLogin\Saml2\ValidationError( "The LogoutRequest was received at $sender instead of https://sp.example.com/sso/sls", \OneLogin\Saml2\ValidationError::WRONG_DESTINATION );

		$cases = [
			'error list and a recorded exception' => [ null, [ 'invalid_logout_request' ], $wrong_issuer, '{"event":"slo_rejected","errors":"invalid_logout_request","reason":"wrong_issuer"}' ],
			'error list, nothing recorded'        => [ null, [ 'logout_not_success' ], null, '{"event":"slo_rejected","errors":"logout_not_success","reason":"saml_other"}' ],
			'php-saml throws'                     => [ $wrong_destination, [], null, '{"event":"slo_rejected","error":"wrong_destination"}' ],
			'something else throws'               => [ new \RuntimeException( "parse failure near $sender" ), [], null, '{"event":"slo_rejected","error":"other"}' ],
		];

		$sig_alg = 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256';

		foreach ( $cases as $label => [ $throw, $errors, $last, $expected ] ) {
			// A fresh, uniquely identified request per case: a stale one is
			// refused before php-saml, and an ID is accepted once.
			$request = base64_encode( gzdeflate( '<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_x-' . md5( $label ) . '" Version="2.0" IssueInstant="' . gmdate( 'Y-m-d\TH:i:s\Z' ) . '"/>' ) );
			$signed  = 'SAMLRequest=' . rawurlencode( $request ) . '&SigAlg=' . rawurlencode( $sig_alg );
			openssl_sign( $signed, $signature, $idp_key, OPENSSL_ALGO_SHA256 );

			$auth = new class( $settings, $throw, $errors, $last ) {
				public function __construct( private $settings, private $throw, private $errors, private $last ) {}
				public function getSettings() { return $this->settings->getSettings(); }
				public function processSLO( ...$args ) {
					if ( $this->throw ) {
						throw $this->throw;
					}
					return null;
				}
				public function getErrors() { return $this->errors; }
				public function getLastErrorException() { return $this->last; }
				public function getLastErrorReason() { return $this->last ? $this->last->getMessage() : null; }
			};

			$_GET                    = [ 'SAMLRequest' => $request, 'SigAlg' => $sig_alg, 'Signature' => base64_encode( $signature ) ];
			$_SERVER['QUERY_STRING'] = $signed . '&Signature=' . rawurlencode( base64_encode( $signature ) );
			$status                  = null;

			try {
				$log = self::audit_log_of( function () use ( $auth, &$status ) {
					try {
						action_sls_redirect( $auth );
					} catch ( RuntimeException $e ) {
						$status = $e->getCode();
					}
				} );
			} finally {
				$_GET = [];
				unset( $_SERVER['QUERY_STRING'] );
			}

			$this->assertSame( 400, $status, $label );
			$this->assertStringContainsString( 'vip-sso audit ' . $expected, $log, $label );
			$this->assertStringNotContainsString( 'sender-chosen', $log, "$label: no php-saml text" );
			$this->assertStringNotContainsString( 'invalid_signature', $log, "$label: the signature was valid" );
		}
	}

	/**
	 * The signature pre-check reads the raw query string, so
	 * processSLO() must too (retrieveParametersFromServer = true), or an IdP
	 * that percent-encodes in lowercase passes one check and fails the other.
	 */
	public function test_process_slo_is_told_to_read_the_raw_query_string(): void {
		[ $idp_key, $idp_cert ] = self::test_keypair();
		$settings               = $this->soap_auth( $idp_cert );
		$sig_alg                = 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256';
		$request                = base64_encode( gzdeflate( '<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_x-072" Version="2.0" IssueInstant="' . gmdate( 'Y-m-d\TH:i:s\Z' ) . '"/>' ) );
		$signed                 = 'SAMLRequest=' . rawurlencode( $request ) . '&SigAlg=' . rawurlencode( $sig_alg );
		openssl_sign( $signed, $signature, $idp_key, OPENSSL_ALGO_SHA256 );

		$auth = new class( $settings ) {
			public $args = null;
			public function __construct( private $settings ) {}
			public function getSettings() { return $this->settings->getSettings(); }
			public function processSLO( ...$args ) { $this->args = $args; return null; }
			public function getErrors() { return []; }
		};

		$_GET                    = [ 'SAMLRequest' => $request, 'SigAlg' => $sig_alg, 'Signature' => base64_encode( $signature ) ];
		$_SERVER['QUERY_STRING'] = $signed . '&Signature=' . rawurlencode( base64_encode( $signature ) );

		try {
			try {
				action_sls_redirect( $auth );
			} catch ( RuntimeException $e ) {
				// Whatever follows processSLO() is not under test.
				unset( $e );
			}
		} finally {
			$_GET = [];
			unset( $_SERVER['QUERY_STRING'] );
		}

		$this->assertIsArray( $auth->args, 'a validly signed message reaches processSLO()' );
		$this->assertTrue( $auth->args[2], 'retrieveParametersFromServer is true' );
	}

	// --- Front-channel (HTTP-Redirect) logout: single use, responses bound ---

	private const SLO_SIG_ALG = 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256';

	/** A real Auth, strict like production, trusting $idp_cert as the IdP. */
	private function front_channel_auth( string $idp_cert, bool $idp_slo = true ): \OneLogin\Saml2\Auth {
		$idp = [
			'entityId'            => 'https://idp.example.com',
			'singleSignOnService' => [ 'url' => 'https://idp.example.com/sso' ],
			'x509cert'            => $idp_cert,
		];

		if ( $idp_slo ) {
			$idp['singleLogoutService'] = [ 'url' => 'https://idp.example.com/slo' ];
		}

		return new \OneLogin\Saml2\Auth( [
			'strict' => true,
			'sp'     => [
				'entityId'                 => 'https://sp.example.com/',
				'assertionConsumerService' => [ 'url' => 'https://sp.example.com/sso/verify/' ],
				'singleLogoutService'      => [ 'url' => 'https://sp.example.com/sso/sls' ],
			],
			'idp'    => $idp,
		] );
	}

	/** An IdP LogoutRequest naming Jane. $issued and $not_on_or_after are offsets from now; null leaves NotOnOrAfter out. */
	private static function front_channel_request( string $id, int $issued = 0, ?int $not_on_or_after = null, string $name_id = 'jane@example.com' ): string {
		$after = null === $not_on_or_after ? '' : ' NotOnOrAfter="' . gmdate( 'Y-m-d\TH:i:s\Z', time() + $not_on_or_after ) . '"';

		return '<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="' . $id . '" Version="2.0" IssueInstant="' . gmdate( 'Y-m-d\TH:i:s\Z', time() + $issued ) . '"' . $after . ' Destination="https://sp.example.com/sso/sls"><saml:Issuer>https://idp.example.com</saml:Issuer><saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">' . $name_id . '</saml:NameID></samlp:LogoutRequest>';
	}

	/** A success LogoutResponse from the IdP; a null $in_response_to leaves the attribute out. */
	private static function front_channel_response( string $id, ?string $in_response_to ): string {
		$answers = null === $in_response_to ? '' : ' InResponseTo="' . $in_response_to . '"';

		return '<samlp:LogoutResponse xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="' . $id . '" Version="2.0" IssueInstant="' . gmdate( 'Y-m-d\TH:i:s\Z' ) . '"' . $answers . ' Destination="https://sp.example.com/sso/sls"><saml:Issuer>https://idp.example.com</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status></samlp:LogoutResponse>';
	}

	/**
	 * Deliver a redirect-binding logout message to action_sls_redirect() with a
	 * real Auth, signed by $key unless it is null.
	 *
	 * @return array{status: ?int, redirect: ?string, log: string, query: string, message?: string}
	 */
	private function deliver_front_channel( string $idp_cert, string $type, string $xml, ?string $key, bool $lowercase_encoding = false, bool $idp_slo = true, ?string $post_relay_state = null ): array {
		$encode = static fn( string $raw ): string => $lowercase_encoding
			? preg_replace_callback( '/%[0-9A-F]{2}/', static fn( $m ) => strtolower( $m[0] ), rawurlencode( $raw ) )
			: rawurlencode( $raw );
		$value  = base64_encode( gzdeflate( $xml ) );
		$query  = $type . '=' . $encode( $value ) . '&SigAlg=' . $encode( self::SLO_SIG_ALG );
		$_GET  = [ $type => $value ];

		if ( null !== $key ) {
			openssl_sign( $query, $signature, $key, OPENSSL_ALGO_SHA256 );
			$_GET  += [ 'SigAlg' => self::SLO_SIG_ALG, 'Signature' => base64_encode( $signature ) ];
			$query .= '&Signature=' . $encode( base64_encode( $signature ) );
		}

		$outcome_query = $query;
		$server  = $_SERVER;
		$_SERVER = array_merge( $_SERVER, [ 'HTTP_HOST' => 'sp.example.com', 'HTTPS' => 'on', 'SERVER_PORT' => 443, 'REQUEST_URI' => '/sso/sls?' . $query, 'QUERY_STRING' => $query ] );
		$outcome = [ 'status' => null, 'redirect' => null, 'query' => $outcome_query ];
		$auth    = $this->front_channel_auth( $idp_cert, $idp_slo );
		$request = $_REQUEST;

		// PHP's request_order "GP": a POST RelayState overrides the GET one.
		$_REQUEST = null === $post_relay_state ? $_GET : array_merge( $_GET, [ 'RelayState' => $post_relay_state ] );

		try {
			$outcome['log'] = self::audit_log_of( function () use ( $auth, &$outcome ) {
				try {
					action_sls_redirect( $auth );
				} catch ( RuntimeException $e ) {
					if ( 0 === strpos( $e->getMessage(), 'redirect:' ) ) {
						$outcome['redirect'] = substr( $e->getMessage(), 9 );
					} else {
						$outcome['status']  = $e->getCode();
						$outcome['message'] = $e->getMessage();
					}
				}
			} );
		} finally {
			$_GET     = [];
			$_REQUEST = $request;
			$_SERVER  = $server;
		}

		return $outcome;
	}

	/** The audit lines in $log, decoded. */
	private static function front_channel_events( string $log ): array {
		preg_match_all( '/vip-sso audit (\{.*\})/', $log, $m );

		return array_map( static fn( $line ) => json_decode( $line, true ), $m[1] );
	}

	/** Jane with two sessions, on a browser that belongs to nobody. */
	private function seed_jane(): void {
		$GLOBALS['__wp_users']['jane@example.com'] = new WP_User( 5, 'jane@example.com' );
		$GLOBALS['__wp_sessions'][5]               = [ 'tok-a' => [ 'vip_saml' => true ], 'tok-b' => [ 'login' => 1 ] ];
	}

	private static function option_rows( int $blog = 1 ): array {
		return $GLOBALS['__wp_option_rows'][ $blog ] ?? [];
	}

	/** Expected Output 1: a genuine redirect LogoutRequest ends the sessions once; the same URL again is refused. */
	public function test_a_signed_redirect_logout_request_is_accepted_once(): void {
		[ $idp_key, $idp_cert ] = self::test_keypair();
		$xml                    = self::front_channel_request( '_front-once', 0, 300 );
		$this->seed_jane();

		$first = $this->deliver_front_channel( $idp_cert, 'SAMLRequest', $xml, $idp_key );
		$this->assertNull( $first['status'], $first['log'] );
		$this->assertStringStartsWith( 'https://idp.example.com/slo?SAMLResponse=', (string) $first['redirect'], 'answered as today' );
		$this->assertSame( [], $GLOBALS['__wp_sessions'][5], 'the first delivery ended every session' );

		$this->seed_jane();
		$second = $this->deliver_front_channel( $idp_cert, 'SAMLRequest', $xml, $idp_key );

		$this->assertSame( 400, $second['status'] );
		$this->assertNull( $second['redirect'] );
		$this->assertCount( 2, $GLOBALS['__wp_sessions'][5], 'the replay ended nothing' );
		$this->assertSame(
			[ [ 'event' => 'slo_request_rejected', 'reason' => 'replayed', 'request' => substr( md5( '_front-once' ), 0, 12 ) ] ],
			self::front_channel_events( $second['log'] )
		);
	}

	/**
	 * (ASR-03): with no IdP single logout URL, a verified
	 * LogoutRequest ends the named sessions but is never answered by a
	 * redirect to RelayState, signed or POSTed. It lands on home and writes
	 * slo_response_not_sent. With a URL configured, unchanged.
	 */
	public function test_a_logout_request_with_no_idp_slo_url_never_redirects_to_relay_state(): void {
		[ $idp_key, $idp_cert ] = self::test_keypair();

		$cases = [
			'no POST RelayState'  => null,
			'attacker POST value' => 'https://attacker.example.net/landing',
			'same-site POST value' => 'https://sp.example.com/wp-admin/',
		];

		foreach ( $cases as $label => $post_relay ) {
			$this->seed_jane();
			$result = $this->deliver_front_channel( $idp_cert, 'SAMLRequest', self::front_channel_request( '_noslo-' . md5( $label ), 0, 300 ), $idp_key, false, false, $post_relay );

			$this->assertNull( $result['status'], "$label: " . $result['log'] );
			$this->assertSame( home_url( '/' ), $result['redirect'], "$label: lands on home, never RelayState" );
			$this->assertSame( [], $GLOBALS['__wp_sessions'][5], "$label: the named sessions still ended" );
			$this->assertContains(
				[ 'event' => 'slo_response_not_sent', 'reason' => 'no_idp_slo_url' ],
				self::front_channel_events( $result['log'] ),
				$label
			);
		}
	}

	public function test_the_no_idp_slo_url_guard_hides_relay_state_only_around_process_slo(): void {
		[ $idp_key, $idp_cert ] = self::test_keypair();
		$this->seed_jane();

		// The guard unsets RelayState before processSLO() and puts it back.
		$code  = (string) file_get_contents( dirname( __DIR__ ) . '/src/security.php' );
		$start = strpos( $code, 'function action_sls_redirect(' );
		$body  = substr( $code, $start, strpos( $code, "\n}\n", $start ) - $start );

		$this->assertStringContainsString( "\$_REQUEST['RelayState'] = \$saved_relay;", $body );
		$this->assertLessThan( strpos( $body, '->processSLO(' ), strpos( $body, "unset( \$_REQUEST['RelayState'] )" ) );

		$result = $this->deliver_front_channel( $idp_cert, 'SAMLRequest', self::front_channel_request( '_noslo-restore', 0, 300 ), $idp_key, false, false, 'https://attacker.example.net/x' );
		$this->assertSame( home_url( '/' ), $result['redirect'] );
	}

	public function test_a_logout_request_with_an_idp_slo_url_is_answered_there_whatever_relay_state_is_posted(): void {
		[ $idp_key, $idp_cert ] = self::test_keypair();
		$this->seed_jane();

		$result = $this->deliver_front_channel( $idp_cert, 'SAMLRequest', self::front_channel_request( '_withslo-1', 0, 300 ), $idp_key, false, true, 'https://attacker.example.net/landing' );

		$this->assertNull( $result['status'], $result['log'] );
		$this->assertStringStartsWith( 'https://idp.example.com/slo?SAMLResponse=', (string) $result['redirect'] );
		$this->assertStringNotContainsString( 'attacker', (string) $result['redirect'] );
		$this->assertNotContains( 'slo_response_not_sent', array_column( self::front_channel_events( $result['log'] ), 'event' ) );
	}

	/**
	 * AD FS percent-encodes in lowercase (%2b, %2f, %3d). The
	 * IdP signs the query string it sends, so the signed bytes are lowercase
	 * too; the plugin must verify the string as received, not a rebuilt one.
	 * A message signed with the repo's own test IdP key, encoded both ways,
	 * is accepted by the handler; the uppercase form is unchanged.
	 */
	public function test_a_redirect_logout_request_signed_over_lowercase_percent_encoding_is_accepted(): void {
		[ $idp_key, $idp_cert ] = self::test_keypair();

		foreach ( [ 'uppercase' => false, 'lowercase' => true ] as $label => $lowercase ) {
			$id = '_front-case-' . $label;
			$this->seed_jane();

			$result = $this->deliver_front_channel( $idp_cert, 'SAMLRequest', self::front_channel_request( $id, 0, 300 ), $idp_key, $lowercase );

			if ( $lowercase ) {
				$this->assertSame( 1, preg_match( '/%[0-9a-f]{2}/', $result['query'] ), 'the fixture carries percent escapes' );
				$this->assertSame( 0, preg_match( '/%[0-9A-F]*[A-F][0-9A-F]?/', $result['query'] ) , 'and none of them is uppercase' );
				$this->assertSame( 1, preg_match( '/%[23][bdf]/', $result['query'] ), 'including the base64 characters + / =' );
			}

			$this->assertNull( $result['status'], "$label: " . $result['log'] );
			$this->assertStringStartsWith( 'https://idp.example.com/slo?SAMLResponse=', (string) $result['redirect'], $label );
			$this->assertSame( [], $GLOBALS['__wp_sessions'][5], "$label: every session ended" );
		}
	}

	/** the same for the LogoutResponse that closes a logout this site started. */
	public function test_a_redirect_logout_response_signed_over_lowercase_percent_encoding_is_accepted(): void {
		[ $idp_key, $idp_cert ] = self::test_keypair();
		$session                = [ 'vip_saml' => true, 'vip_saml_name_id' => 'jane@example.com', 'vip_saml_name_id_format' => 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress', 'vip_saml_session_index' => 'idx-1' ];

		foreach ( [ 'uppercase' => false, 'lowercase' => true ] as $label => $lowercase ) {
			$sender                     = $this->front_channel_auth( $idp_cert );
			$GLOBALS['__saml_instance'] = $sender;
			$this->assertNotNull( idp_logout_url( $session ), $label );
			$sent = (string) $sender->getLastRequestID();
			$this->signed_in_browser();

			$result = $this->deliver_front_channel( $idp_cert, 'SAMLResponse', self::front_channel_response( '_resp-case-' . $label, $sent ), $idp_key, $lowercase );

			$this->assertNull( $result['status'], "$label: " . $result['log'] );
			$this->assertSame( home_url( '/' ), $result['redirect'], $label );
		}

		unset( $GLOBALS['__wp_current_session_destroyed'], $GLOBALS['__wp_cookie_cleared'] );
	}

	/** Expected Output 2: no NotOnOrAfter is remembered for a day, and bounded by IssueInstant like SOAP. */
	public function test_a_redirect_request_without_not_on_or_after_is_remembered_for_a_day_and_bounded_by_issue_instant(): void {
		[ $idp_key, $idp_cert ] = self::test_keypair();
		$this->seed_jane();

		$xml = self::front_channel_request( '_front-unbounded' );
		$this->assertNull( $this->deliver_front_channel( $idp_cert, 'SAMLRequest', $xml, $idp_key )['status'] );
		$this->assertEqualsWithDelta( time() + SOAP_LOGOUT_REPLAY_TTL, (int) $GLOBALS['wpdb']->replay_row( KIND_LOGOUT_REQUEST, '_front-unbounded' )[1], 2 );

		$this->seed_jane();
		$again = $this->deliver_front_channel( $idp_cert, 'SAMLRequest', $xml, $idp_key );
		$this->assertSame( 400, $again['status'] );
		$this->assertSame( 'replayed', self::front_channel_events( $again['log'] )[0]['reason'] );
		$this->assertCount( 2, $GLOBALS['__wp_sessions'][5] );

		// The bound is the SOAP one, and a refusal writes no row.
		$max_age = SOAP_LOGOUT_REPLAY_TTL - \OneLogin\Saml2\Constants::ALLOWED_CLOCK_DRIFT - REPLAY_MARGIN;
		$cases   = [
			'stale'             => [ self::front_channel_request( '_front-old', -( $max_age + 5 ) ), 'stale' ],
			'issued_in_future'  => [ self::front_channel_request( '_front-ahead', 600 ), 'issued_in_future' ],
			'bad_issue_instant' => [ preg_replace( '/ IssueInstant="[^"]*"/', ' IssueInstant="yesterday"', self::front_channel_request( '_front-garbled' ) ), 'bad_issue_instant' ],
		];

		foreach ( $cases as $label => [ $refused_xml, $reason ] ) {
			$rows_before = $GLOBALS['wpdb']->replay_rows();
			$refused     = $this->deliver_front_channel( $idp_cert, 'SAMLRequest', $refused_xml, $idp_key );

			$this->assertSame( 400, $refused['status'], $label );
			$this->assertSame( [ [ 'event' => 'slo_request_rejected', 'reason' => $reason ] ], self::front_channel_events( $refused['log'] ), $label );
			$this->assertSame( $rows_before, $GLOBALS['wpdb']->replay_rows(), "$label: no replay record written" );
			$this->assertCount( 2, $GLOBALS['__wp_sessions'][5], "$label: nothing ended" );
		}

		// A message dated just inside the bound is still accepted.
		$inside = $this->deliver_front_channel( $idp_cert, 'SAMLRequest', self::front_channel_request( '_front-inside', -( $max_age - 30 ) ), $idp_key );
		$this->assertNull( $inside['status'], $inside['log'] );
	}

	/** Expected Output 3. */
	public function test_two_different_redirect_requests_for_the_same_user_are_both_accepted(): void {
		[ $idp_key, $idp_cert ] = self::test_keypair();

		foreach ( [ '_front-a', '_front-b' ] as $id ) {
			$this->seed_jane();
			$result = $this->deliver_front_channel( $idp_cert, 'SAMLRequest', self::front_channel_request( $id, 0, 300 ), $idp_key );

			$this->assertNull( $result['status'], $id . ': ' . $result['log'] );
			$this->assertSame( [], $GLOBALS['__wp_sessions'][5], $id );
		}
	}

	/** Expected Output 4: a refusal writes no replay record, so the genuine message with that ID still works. */
	public function test_a_refused_redirect_request_writes_no_replay_record(): void {
		[ $idp_key, $idp_cert ] = self::test_keypair();
		[ $other_key ]          = self::test_keypair();
		$xml                    = self::front_channel_request( '_front-refused', 0, 300 );
		$this->seed_jane();

		$unsigned = $this->deliver_front_channel( $idp_cert, 'SAMLRequest', $xml, null );
		$wrong    = $this->deliver_front_channel( $idp_cert, 'SAMLRequest', $xml, $other_key );

		$this->assertSame( 400, $unsigned['status'] );
		$this->assertSame( [ [ 'event' => 'slo_request_rejected', 'reason' => 'unsigned' ] ], self::front_channel_events( $unsigned['log'] ) );
		$this->assertSame( 400, $wrong['status'] );
		$this->assertSame( [ [ 'event' => 'slo_rejected', 'reason' => 'invalid_signature' ] ], self::front_channel_events( $wrong['log'] ) );
		$this->assertSame( [], $GLOBALS['wpdb']->replay_rows(), 'no replay record' );
		$this->assertCount( 2, $GLOBALS['__wp_sessions'][5] );

		$genuine = $this->deliver_front_channel( $idp_cert, 'SAMLRequest', $xml, $idp_key );
		$this->assertNull( $genuine['status'], $genuine['log'] );
		$this->assertSame( [], $GLOBALS['__wp_sessions'][5] );
	}

	/**
	 * Deliver a redirect-binding query with exactly $get to action_sls_redirect().
	 * Nothing here is signed; the both-keys refusal runs before any signature work.
	 *
	 * @return array{status: ?int, redirect: ?string, log: string}
	 */
	private function deliver_raw_query( string $idp_cert, array $get ): array {
		$_GET    = $get;
		$server  = $_SERVER;
		$_SERVER = array_merge( $_SERVER, [ 'HTTP_HOST' => 'sp.example.com', 'HTTPS' => 'on', 'SERVER_PORT' => 443, 'REQUEST_URI' => '/sso/sls?' . http_build_query( $get ), 'QUERY_STRING' => http_build_query( $get ) ] );
		$outcome = [ 'status' => null, 'redirect' => null ];
		$auth    = $this->front_channel_auth( $idp_cert );

		try {
			$outcome['log'] = self::audit_log_of( function () use ( $auth, &$outcome ) {
				try {
					action_sls_redirect( $auth );
				} catch ( RuntimeException $e ) {
					if ( 0 === strpos( $e->getMessage(), 'redirect:' ) ) {
						$outcome['redirect'] = substr( $e->getMessage(), 9 );
					} else {
						$outcome['status'] = $e->getCode();
					}
				}
			} );
		} finally {
			$_GET    = [];
			$_SERVER = $server;
		}

		return $outcome;
	}

	/** both keys are refused first, with or without a Signature, and nothing is ended or recorded. */
	public function test_a_redirect_request_carrying_both_messages_is_refused_before_anything_else(): void {
		[ , $idp_cert ] = self::test_keypair();
		$message        = base64_encode( gzdeflate( '<unsigned/>' ) );

		foreach ( [
			'without a Signature' => [ 'SAMLRequest' => $message, 'SAMLResponse' => $message ],
			'with a Signature'    => [ 'SAMLRequest' => $message, 'SAMLResponse' => $message, 'SigAlg' => self::SLO_SIG_ALG, 'Signature' => base64_encode( 'not-a-signature' ) ],
			'with empty values'   => [ 'SAMLRequest' => '', 'SAMLResponse' => '' ],
		] as $label => $get ) {
			$this->seed_jane();
			$result = $this->deliver_raw_query( $idp_cert, $get );

			$this->assertSame( 400, $result['status'], $label );
			$this->assertNull( $result['redirect'], $label );
			$this->assertSame( [ [ 'event' => 'slo_rejected', 'reason' => 'ambiguous_message' ] ], self::front_channel_events( $result['log'] ), $label );
			$this->assertCount( 2, $GLOBALS['__wp_sessions'][5], "$label: no session ended" );
			$this->assertSame( [], self::option_rows(), "$label: no record claimed" );
		}
	}

	/**
	 * Deliver a raw redirect query string the way PHP receives it: $_GET is
	 * parse_str() of the string (key names decoded, last occurrence wins) and
	 * QUERY_STRING is the string as sent.
	 *
	 * @return array{status: ?int, redirect: ?string, log: string}
	 */
	private function deliver_query_string( string $idp_cert, string $query ): array {
		parse_str( $query, $_GET );
		$server  = $_SERVER;
		$_SERVER = array_merge( $_SERVER, [ 'HTTP_HOST' => 'sp.example.com', 'HTTPS' => 'on', 'SERVER_PORT' => 443, 'REQUEST_URI' => '/sso/sls?' . $query, 'QUERY_STRING' => $query ] );
		$outcome = [ 'status' => null, 'redirect' => null ];
		$auth    = $this->front_channel_auth( $idp_cert );

		try {
			$outcome['log'] = self::audit_log_of( function () use ( $auth, &$outcome ) {
				try {
					action_sls_redirect( $auth );
				} catch ( RuntimeException $e ) {
					if ( 0 === strpos( $e->getMessage(), 'redirect:' ) ) {
						$outcome['redirect'] = substr( $e->getMessage(), 9 );
					} else {
						$outcome['status'] = $e->getCode();
					}
				}
			} );
		} finally {
			$_GET    = [];
			$_SERVER = $server;
		}

		return $outcome;
	}

	/** A signed redirect query for $xml as the IdP would send it: `<type>=...&SigAlg=...&Signature=...`. */
	private static function signed_redirect_query( string $type, string $xml, string $key ): string {
		$query = $type . '=' . rawurlencode( base64_encode( gzdeflate( $xml ) ) ) . '&SigAlg=' . rawurlencode( self::SLO_SIG_ALG );
		openssl_sign( $query, $signature, $key, OPENSSL_ALGO_SHA256 );

		return $query . '&Signature=' . rawurlencode( base64_encode( $signature ) );
	}

	/** Two bound accounts: the attacker (Jane, whose own signed message the IdP issued) and the victim, two sessions each. */
	private function seed_jane_and_victim(): void {
		$email_format = 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress';

		$this->bound_account_with_sessions( 5, 'jane@example.com', 'jane@example.com', $email_format );
		$this->bound_account_with_sessions( 8, 'victim@example.com', 'victim@example.com', $email_format );
	}

	/**
	 * (human review 0.9.2 B-02): the signature is checked over the
	 * raw first `SAMLRequest=` while PHP parses the LAST occurrence of any name
	 * that decodes to `SAMLRequest`. One IdP-signed message (the attacker's own)
	 * must not carry a different, unsigned one. Before the guard this ended the
	 * victim's sessions; now it is refused 400 with nothing ended or claimed.
	 */
	public function test_a_second_spelling_of_the_signed_parameter_cannot_swap_the_message(): void {
		[ $idp_key, $idp_cert ] = self::test_keypair();
		$signed_a               = self::signed_redirect_query( 'SAMLRequest', self::front_channel_request( '_swap-a', 0, 300 ), $idp_key );
		$message_b              = rawurlencode( base64_encode( gzdeflate( self::front_channel_request( '_swap-b', 0, 300, 'victim@example.com' ) ) ) );
		$this->seed_jane_and_victim();

		$result = $this->deliver_query_string( $idp_cert, $signed_a . '&SAML%52equest=' . $message_b );

		$this->assertSame( 400, $result['status'], 'the swapped message is refused: ' . $result['log'] );
		$this->assertNull( $result['redirect'] );
		$this->assertSame( [ [ 'event' => 'slo_rejected', 'reason' => 'ambiguous_message' ] ], self::front_channel_events( $result['log'] ) );
		$this->assertCount( 2, $GLOBALS['__wp_sessions'][8], 'the victim keeps every session' );
		$this->assertCount( 2, $GLOBALS['__wp_sessions'][5], 'so does the signer' );
		$this->assertSame( [], self::option_rows(), 'nothing claimed' );
	}

	/** Control for the test above: the signed message A alone is accepted and ends Jane's sessions only. */
	public function test_the_signed_message_alone_is_accepted_and_names_only_its_own_user(): void {
		[ $idp_key, $idp_cert ] = self::test_keypair();
		$this->seed_jane_and_victim();

		$result = $this->deliver_query_string( $idp_cert, self::signed_redirect_query( 'SAMLRequest', self::front_channel_request( '_swap-control', 0, 300 ), $idp_key ) );

		$this->assertNull( $result['status'], $result['log'] );
		$this->assertSame( [], $GLOBALS['__wp_sessions'][5] );
		$this->assertCount( 2, $GLOBALS['__wp_sessions'][8] );
	}

	/** The same split for each of the five names the signature and the parser both read. */
	public function test_a_second_spelling_of_any_signed_redirect_parameter_is_refused(): void {
		[ $idp_key, $idp_cert ] = self::test_keypair();
		$junk                   = rawurlencode( base64_encode( gzdeflate( '<other/>' ) ) );
		$request                = self::signed_redirect_query( 'SAMLRequest', self::front_channel_request( '_spell-req', 0, 300 ), $idp_key );
		$response               = self::signed_redirect_query( 'SAMLResponse', self::front_channel_response( '_spell-resp', null ), $idp_key );

		foreach ( [
			'SAMLRequest'  => [ $request, '&SAML%52equest=' . $junk ],
			'SAMLResponse' => [ $response, '&SAML%52esponse=' . $junk ],
			'RelayState'   => [ $request, '&Rela%79State=x' ],
			'SigAlg'       => [ $request, '&SigAl%67=' . rawurlencode( self::SLO_SIG_ALG ) ],
			'Signature'    => [ $request, '&Signatur%65=' . rawurlencode( base64_encode( 'not-the-signature' ) ) ],
		] as $name => [ $signed, $extra ] ) {
			$this->seed_jane_and_victim();
			$result = $this->deliver_query_string( $idp_cert, $signed . $extra );

			$this->assertSame( 400, $result['status'], "$name: " . $result['log'] );
			$this->assertNull( $result['redirect'], $name );
			$this->assertSame( [ [ 'event' => 'slo_rejected', 'reason' => 'ambiguous_message' ] ], self::front_channel_events( $result['log'] ), $name );
			$this->assertCount( 2, $GLOBALS['__wp_sessions'][5], "$name: nothing ended" );
			$this->assertCount( 2, $GLOBALS['__wp_sessions'][8], "$name: nothing ended" );
			$this->assertSame( [], self::option_rows(), "$name: nothing claimed" );
		}
	}

	/** A repeated literal name whose first value is not the one PHP keeps, and a key written as an array, are refused the same way. */
	public function test_a_repeated_or_array_redirect_parameter_is_refused(): void {
		[ $idp_key, $idp_cert ] = self::test_keypair();
		$signed_a               = self::signed_redirect_query( 'SAMLRequest', self::front_channel_request( '_rep-a', 0, 300 ), $idp_key );
		$message_b              = rawurlencode( base64_encode( gzdeflate( self::front_channel_request( '_rep-b', 0, 300, 'victim@example.com' ) ) ) );

		foreach ( [
			'repeated literal name'  => $signed_a . '&SAMLRequest=' . $message_b,
			'array key'              => $signed_a . '&SAMLRequest[]=' . $message_b,
			'array key, keyed'       => $signed_a . '&SAMLRequest[x]=' . $message_b,
			'encoded bracket'        => $signed_a . '&SAMLRequest%5B%5D=' . $message_b,
			'leading space in name'  => $signed_a . '&%20SAMLRequest=' . $message_b,
			'plus-spelled name'      => $signed_a . '&+SAMLRequest=' . $message_b,
		] as $label => $query ) {
			$this->seed_jane_and_victim();
			$result = $this->deliver_query_string( $idp_cert, $query );

			$this->assertSame( 400, $result['status'], "$label: " . $result['log'] );
			$this->assertSame( [ [ 'event' => 'slo_rejected', 'reason' => 'ambiguous_message' ] ], self::front_channel_events( $result['log'] ), $label );
			$this->assertCount( 2, $GLOBALS['__wp_sessions'][8], "$label: the victim keeps every session" );
		}
	}

	/** The guard runs before the algorithm floor and the signature check. */
	public function test_the_parameter_parity_guard_runs_before_the_algorithm_floor_and_the_signature(): void {
		$code  = (string) file_get_contents( dirname( __DIR__ ) . '/src/security.php' );
		$start = strpos( $code, 'function action_sls_redirect(' );
		$body  = substr( $code, $start, strpos( $code, "\n}\n", $start ) - $start );

		$this->assertNotFalse( strpos( $body, 'refuse_ambiguous_redirect_parameters(' ) );
		$this->assertLessThan( strpos( $body, 'refuse_weak_redirect_signature_algorithm(' ), strpos( $body, 'refuse_ambiguous_redirect_parameters(' ) );
		$this->assertLessThan( strpos( $body, 'validateBinarySign(' ), strpos( $body, 'refuse_ambiguous_redirect_parameters(' ) );
	}

	/** each key alone keeps today's refusal for an unsigned message, never the new one. */
	public function test_each_redirect_message_alone_is_unchanged(): void {
		[ , $idp_cert ] = self::test_keypair();
		$message        = base64_encode( gzdeflate( '<unsigned/>' ) );

		$request  = $this->deliver_raw_query( $idp_cert, [ 'SAMLRequest' => $message ] );
		$response = $this->deliver_raw_query( $idp_cert, [ 'SAMLResponse' => $message ] );

		$this->assertSame( 400, $request['status'] );
		$this->assertSame( [ [ 'event' => 'slo_request_rejected', 'reason' => 'unsigned' ] ], self::front_channel_events( $request['log'] ) );
		$this->assertSame( 400, $response['status'] );
		$this->assertSame( [ [ 'event' => 'slo_response_rejected', 'reason' => 'unsigned' ] ], self::front_channel_events( $response['log'] ) );
	}

	/** This browser is signed in, so a response accepted by mistake is visible. */
	private function signed_in_browser(): void {
		$GLOBALS['__wp_current_user_id'] = 5;
		$GLOBALS['__wp_session_token']   = 'tok';
		$GLOBALS['vip_sso_cookie_tokens'][ $GLOBALS['__wp_current_user_id'] ]['tok'] = true; // The cookie core validated for this request (RT-P-01).
		$GLOBALS['__wp_sessions'][5]     = [ 'tok' => [ 'login' => 1 ] ];
		unset( $GLOBALS['__wp_cookie_cleared'], $GLOBALS['__wp_current_session_destroyed'] );
	}

	/** A response refused with $reason, and nothing of the signed-in browser destroyed. */
	private function assert_response_refused( array $result, string $reason, string $label ): void {
		$events = self::front_channel_events( $result['log'] );

		$this->assertSame( 400, $result['status'], $label );
		$this->assertNull( $result['redirect'], $label );
		$this->assertSame( [ 'slo_response_rejected', $reason ], [ $events[0]['event'], $events[0]['reason'] ], $label );
		$this->assertSame( [ 'tok' => [ 'login' => 1 ] ], $GLOBALS['__wp_sessions'][5], "$label: no session destroyed" );
		$this->assertArrayNotHasKey( '__wp_cookie_cleared', $GLOBALS, "$label: cookie kept" );
		$this->assertArrayNotHasKey( '__wp_current_session_destroyed', $GLOBALS, "$label: session kept" );
	}

	/** Expected Output 6: a validly signed response that answers nothing this site sent destroys no session. */
	public function test_a_signed_logout_response_that_answers_nothing_this_site_sent_destroys_no_session(): void {
		[ $idp_key, $idp_cert ] = self::test_keypair();
		$this->signed_in_browser();

		$this->assert_response_refused( $this->deliver_front_channel( $idp_cert, 'SAMLResponse', self::front_channel_response( '_resp-none', null ), $idp_key ), 'no_in_response_to', 'no InResponseTo' );
		$this->assert_response_refused( $this->deliver_front_channel( $idp_cert, 'SAMLResponse', self::front_channel_response( '_resp-foreign', '_never-sent' ), $idp_key ), 'unknown_request', 'unknown request' );
		$this->assertSame( [], self::option_rows(), 'refused responses write no record' );
	}

	/** Expected Output 5: the response to a logout this site sent works once. */
	public function test_a_logout_response_to_a_request_this_site_sent_works_once(): void {
		[ $idp_key, $idp_cert ]     = self::test_keypair();
		$sender                     = $this->front_channel_auth( $idp_cert );
		$GLOBALS['__saml_instance'] = $sender;
		$session                    = [ 'vip_saml' => true, 'vip_saml_name_id' => 'jane@example.com', 'vip_saml_name_id_format' => 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress', 'vip_saml_session_index' => 'idx-1' ];

		$url = idp_logout_url( $session );
		$this->assertStringStartsWith( 'https://idp.example.com/slo?SAMLRequest=', (string) $url );

		$sent = (string) $sender->getLastRequestID();
		$this->assertNotSame( '', $sent );
		$this->assertArrayHasKey( '_transient_vip_sso_slo_out_' . md5( $sent ), self::option_rows(), 'the request is remembered' );
		$this->assertEqualsWithDelta( time() + 3600, (int) self::option_rows()[ '_transient_timeout_vip_sso_slo_out_' . md5( $sent ) ]['value'], 2, 'for an hour' );

		$this->signed_in_browser();
		$rows = self::option_rows();

		// Unsigned, and answering nothing: refused first, and no row is written.
		$this->assertSame( 400, $this->deliver_front_channel( $idp_cert, 'SAMLResponse', self::front_channel_response( '_resp-unsigned', $sent ), null )['status'] );
		$this->assert_response_refused( $this->deliver_front_channel( $idp_cert, 'SAMLResponse', self::front_channel_response( '_resp-foreign', '_never-sent' ), $idp_key ), 'unknown_request', 'unknown request' );
		$this->assertSame( $rows, self::option_rows() );

		// The genuine response lands on the home page. It ends no session:
		//the browser that logged out has none left.
		$genuine = $this->deliver_front_channel( $idp_cert, 'SAMLResponse', self::front_channel_response( '_resp-1', $sent ), $idp_key );
		$this->assertNull( $genuine['status'], $genuine['log'] );
		$this->assertSame( home_url( '/' ), $genuine['redirect'] );
		$this->assertArrayNotHasKey( '__wp_current_session_destroyed', $GLOBALS, 'a LogoutResponse ends no session' );
		$this->assertArrayNotHasKey( '__wp_cookie_cleared', $GLOBALS );

		// The same URL again, and a different response to the same request: refused.
		$this->signed_in_browser();
		$this->assert_response_refused( $this->deliver_front_channel( $idp_cert, 'SAMLResponse', self::front_channel_response( '_resp-1', $sent ), $idp_key ), 'replayed', 'same response again' );
		$this->assert_response_refused( $this->deliver_front_channel( $idp_cert, 'SAMLResponse', self::front_channel_response( '_resp-2', $sent ), $idp_key ), 'replayed', 'another response to the same request' );
		unset( $GLOBALS['__wp_current_session_destroyed'] );
	}

	/**
	 * A LogoutResponse answering $in_response_to with the given Issuer and
	 * Destination; null leaves either out. $status is the StatusCode value.
	 */
	private static function front_channel_response_from( string $id, string $in_response_to, ?string $issuer, ?string $destination, string $status = 'urn:oasis:names:tc:SAML:2.0:status:Success' ): string {
		return '<samlp:LogoutResponse xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="' . $id . '" Version="2.0" IssueInstant="' . gmdate( 'Y-m-d\TH:i:s\Z' ) . '" InResponseTo="' . $in_response_to . '"'
			. ( null === $destination ? '' : ' Destination="' . $destination . '"' ) . '>'
			. ( null === $issuer ? '' : '<saml:Issuer>' . $issuer . '</saml:Issuer>' )
			. '<samlp:Status><samlp:StatusCode Value="' . $status . '"/></samlp:Status></samlp:LogoutResponse>';
	}

	/** Issuer, Destination, expected reason. */
	public static function redirect_logout_response_mismatches(): array {
		$sls = 'https://sp.example.com/sso/sls';

		return [
			'no Issuer'                 => [ null, $sls, 'wrong_issuer' ],
			'empty Issuer'              => [ '', $sls, 'wrong_issuer' ],
			'another Issuer'            => [ 'https://idp.attacker.example', $sls, 'wrong_issuer' ],
			'Issuer extended'           => [ 'https://idp.example.com/x', $sls, 'wrong_issuer' ],
			'Destination path appended' => [ 'https://idp.example.com', $sls . '/x', 'wrong_destination' ],
			'Destination trailing /'    => [ 'https://idp.example.com', $sls . '/', 'wrong_destination' ],
			'Destination query'         => [ 'https://idp.example.com', $sls . '?x=1', 'wrong_destination' ],
			'Destination host case'     => [ 'https://idp.example.com', 'https://SP.example.com/sso/sls', 'wrong_destination' ],
			'Destination elsewhere'     => [ 'https://idp.example.com', 'https://other.example/sso/sls', 'wrong_destination' ],
			'Destination empty'         => [ 'https://idp.example.com', '', 'wrong_destination' ],
		];
	}

	/**
	 * (red team 0.12.0 F-01): a signed HTTP-Redirect
	 * LogoutResponse that answers a request this site sent is held to the
	 * HTTP-POST rule. No Issuer or another Issuer, and a Destination that is
	 * not byte-equal to the SLS URL, are refused with the Redirect path's
	 * text, end no session, and leave the request unanswered, so the
	 * well-formed response to it still lands on home afterwards, once.
	 *
	 * @dataProvider redirect_logout_response_mismatches
	 */
	public function test_a_redirect_logout_response_must_carry_the_idp_issuer_and_this_sls_destination( ?string $issuer, ?string $destination, string $reason ): void {
		[ $idp_key, $idp_cert ] = self::test_keypair();
		$sls                    = 'https://sp.example.com/sso/sls';
		$sent                   = '_sent-146';
		$this->assertTrue( record_outgoing_logout_request( $sent, 5 ) );
		$this->signed_in_browser();
		$rows = self::option_rows();

		$result = $this->deliver_front_channel( $idp_cert, 'SAMLResponse', self::front_channel_response_from( '_resp-146-bad', $sent, $issuer, $destination ), $idp_key );

		$this->assert_response_refused( $result, $reason, $reason );
		$this->assertSame( 'Could not process the logout message.', $result['message'] ?? null, "the Redirect path's refusal text" );
		$this->assertCount( 1, self::front_channel_events( $result['log'] ), 'one audit line' );
		$this->assertSame( $rows, self::option_rows(), 'the outgoing request is not claimed' );

		// Control: the well-formed response to the same request still lands on home, once.
		$genuine = $this->deliver_front_channel( $idp_cert, 'SAMLResponse', self::front_channel_response_from( '_resp-146-ok', $sent, 'https://idp.example.com', $sls ), $idp_key );
		$this->assertNull( $genuine['status'], $genuine['log'] );
		$this->assertSame( home_url( '/' ), $genuine['redirect'] );

		$this->signed_in_browser();
		$this->assert_response_refused( $this->deliver_front_channel( $idp_cert, 'SAMLResponse', self::front_channel_response_from( '_resp-146-again', $sent, 'https://idp.example.com', $sls ), $idp_key ), 'replayed', 'answered once' );
	}

	/**
	 * (review Q7, SAML bindings 3.4.5.2): a signed Redirect
	 * LogoutResponse must carry a Destination. Without one it is refused as
	 * `wrong_destination` before the claim, so the request stays answerable.
	 * On f1c629c it was accepted and landed on home.
	 */
	public function test_a_redirect_logout_response_without_destination_is_refused_before_the_claim(): void {
		[ $idp_key, $idp_cert ] = self::test_keypair();
		$this->assertTrue( record_outgoing_logout_request( '_sent-146-nodest', 5 ) );
		$this->signed_in_browser();

		$result = $this->deliver_front_channel( $idp_cert, 'SAMLResponse', self::front_channel_response_from( '_resp-146-nodest', '_sent-146-nodest', 'https://idp.example.com', null ), $idp_key );

		$this->assert_response_refused( $result, 'wrong_destination', 'no Destination' );
		$this->assertCount( 1, self::front_channel_events( $result['log'] ), 'one audit line' );
		$this->assertNull( $GLOBALS['wpdb']->replay_row( KIND_LOGOUT_RESPONSE, '_sent-146-nodest' ), 'not claimed' );

		$ok = $this->deliver_front_channel( $idp_cert, 'SAMLResponse', self::front_channel_response_from( '_resp-146-dest', '_sent-146-nodest', 'https://idp.example.com', 'https://sp.example.com/sso/sls' ), $idp_key );
		$this->assertSame( home_url( '/' ), $ok['redirect'], $ok['log'] );
	}

	/**
	 * $xml with its Status replaced by a top-level $status, an optional
	 * second-level $sub_status and a StatusMessage holding $message.
	 */
	private static function with_logout_status( string $xml, string $status, ?string $sub_status, string $message ): string {
		$inner = null === $sub_status ? '<samlp:StatusCode Value="' . $status . '"/>' : '<samlp:StatusCode Value="' . $status . '"><samlp:StatusCode Value="' . $sub_status . '"/></samlp:StatusCode>';

		return str_replace(
			'<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>',
			'<samlp:Status>' . $inner . '<samlp:StatusMessage>' . $message . '</samlp:StatusMessage></samlp:Status>',
			$xml
		);
	}

	/**
	 * (Okta run 7): a signed HTTP-Redirect LogoutResponse that
	 * passes every check but whose status is not Success is claimed once,
	 * writes one `slo_response_warning` with the status codes (never the
	 * StatusMessage), ends the signed-out user's session as a Success one
	 * would, and lands on home. A replay is refused. On f1c629c it was refused
	 * (400, `slo_response_rejected` `logout_not_success`).
	 */
	public function test_a_redirect_logout_response_that_is_not_success_lands_on_home_with_a_warning(): void {
		[ $idp_key, $idp_cert ] = self::test_keypair();
		$sent                   = '_sent-150-redirect';
		$this->assertTrue( record_outgoing_logout_request( $sent, 5 ) );
		$this->signed_in_browser();
		$xml = self::with_logout_status(
			self::front_channel_response_from( '_resp-150-redirect', $sent, 'https://idp.example.com', 'https://sp.example.com/sso/sls' ),
			'urn:oasis:names:tc:SAML:2.0:status:Responder',
			'urn:oasis:names:tc:SAML:2.0:status:PartialLogout',
			'marker-150-idp-text'
		);

		$result = $this->deliver_front_channel( $idp_cert, 'SAMLResponse', $xml, $idp_key );

		$this->assertNull( $result['status'], $result['log'] );
		$this->assertSame( home_url( '/' ), $result['redirect'], 'the Success landing' );
		$this->assertSame(
			[ [ 'event' => 'slo_response_warning', 'reason' => 'logout_not_success', 'status' => 'urn:oasis:names:tc:SAML:2.0:status:Responder', 'sub_status' => 'urn:oasis:names:tc:SAML:2.0:status:PartialLogout' ] ],
			self::front_channel_events( $result['log'] ),
			'one warning line'
		);
		$this->assertStringNotContainsString( 'marker-150', $result['log'], 'StatusMessage is never logged' );
		$this->assertNotNull( $GLOBALS['wpdb']->replay_row( KIND_LOGOUT_RESPONSE, $sent ), 'claimed' );
		$this->assertTrue( $GLOBALS['__wp_current_session_destroyed'] ?? false, 'the user who signed out is signed out here, as for Success' );
		$this->assertSame( 0, get_current_user_id() );

		// The same response again: refused as a replay.
		$this->signed_in_browser();
		$this->assert_response_refused( $this->deliver_front_channel( $idp_cert, 'SAMLResponse', $xml, $idp_key ), 'replayed', 'replay of the non-Success response' );
	}

	/**, V-04: another signed-in user who opens a non-Success response stays signed in. */
	public function test_a_redirect_non_success_response_opened_by_another_user_does_not_sign_them_out(): void {
		[ $idp_key, $idp_cert ] = self::test_keypair();
		$this->assertTrue( record_outgoing_logout_request( '_sent-150-v04', 5 ) );
		$GLOBALS['__wp_current_user_id'] = 9;
		$GLOBALS['__wp_session_token']   = 'b-tok';
		$GLOBALS['vip_sso_cookie_tokens'][ $GLOBALS['__wp_current_user_id'] ]['b-tok'] = true; // The cookie core validated for this request (RT-P-01).
		$GLOBALS['__wp_sessions'][9]     = [ 'b-tok' => [ 'login' => 1 ] ];
		unset( $GLOBALS['__wp_cookie_cleared'], $GLOBALS['__wp_current_session_destroyed'] );
		$xml = self::front_channel_response_from( '_resp-150-v04', '_sent-150-v04', 'https://idp.example.com', 'https://sp.example.com/sso/sls', 'urn:oasis:names:tc:SAML:2.0:status:Requester' );

		$result = $this->deliver_front_channel( $idp_cert, 'SAMLResponse', $xml, $idp_key );

		$this->assertSame( home_url( '/' ), $result['redirect'], $result['log'] );
		$this->assertSame( [ [ 'event' => 'slo_response_warning', 'reason' => 'logout_not_success', 'status' => 'urn:oasis:names:tc:SAML:2.0:status:Requester' ] ], self::front_channel_events( $result['log'] ) );
		$this->assertSame( 9, get_current_user_id() );
		$this->assertSame( [ 'b-tok' => [ 'login' => 1 ] ], $GLOBALS['__wp_sessions'][9] );
		$this->assertArrayNotHasKey( '__wp_current_session_destroyed', $GLOBALS );
	}

	/**
	 * A response with no StatusCode is malformed and still
	 * refused before the claim (`missing_status`).
	 */
	public function test_a_redirect_logout_response_without_a_status_code_is_refused_before_the_claim(): void {
		[ $idp_key, $idp_cert ] = self::test_keypair();
		$this->assertTrue( record_outgoing_logout_request( '_sent-150-nostatus', 5 ) );
		$this->signed_in_browser();
		$rows = self::option_rows();
		$xml  = str_replace( '<samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/>', '', self::front_channel_response_from( '_resp-150-nostatus', '_sent-150-nostatus', 'https://idp.example.com', 'https://sp.example.com/sso/sls' ) );

		$this->assert_response_refused( $this->deliver_front_channel( $idp_cert, 'SAMLResponse', $xml, $idp_key ), 'missing_status', 'no StatusCode' );
		$this->assertSame( $rows, self::option_rows(), 'not claimed' );
	}

	/**
	 * Scope: a Redirect LogoutRequest may still omit Issuer
	 * (php-saml allows it on both bindings); only the response rule changed.
	 */
	public function test_a_redirect_logout_request_without_issuer_is_still_accepted(): void {
		[ $idp_key, $idp_cert ] = self::test_keypair();
		$request                = str_replace( '<saml:Issuer>https://idp.example.com</saml:Issuer>', '', self::front_channel_request( '_req-146-noissuer', 0, 300 ) );
		$this->assertStringNotContainsString( 'Issuer', $request );

		$result = $this->deliver_front_channel( $idp_cert, 'SAMLRequest', $request, $idp_key );

		$this->assertNull( $result['status'], $result['log'] );
		$this->assertStringStartsWith( 'https://idp.example.com/slo?SAMLResponse=', (string) $result['redirect'] );
	}

	/**
	 * (V-04): user A signs out, keeps the IdP's signed
	 * response instead of following it, and sends it to user B. The response
	 * is genuine, answers a request this site sent, and is used for the first
	 * time, so it is accepted; B's session must survive it.
	 */
	public function test_a_logout_response_kept_by_another_user_does_not_end_the_openers_session(): void {
		[ $idp_key, $idp_cert ]     = self::test_keypair();
		$GLOBALS['__saml_instance'] = $this->front_channel_auth( $idp_cert );
		idp_logout_url( [ 'vip_saml' => true, 'vip_saml_name_id' => 'jane@example.com', 'vip_saml_name_id_format' => 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress', 'vip_saml_session_index' => 'idx-1' ], 5 );
		$sent = (string) $GLOBALS['__saml_instance']->getLastRequestID();
		$this->assertNotSame( '', $sent );
		$this->assertSame( 5, outgoing_logout_request_user( $sent ), 'A signed out' );

		// The opener is B (user 9), signed in; A (Jane, user 5) has another session elsewhere.
		$this->seed_jane();
		$GLOBALS['__wp_current_user_id']      = 9;
		$GLOBALS['__wp_session_token']        = 'b-tok';
		$GLOBALS['vip_sso_cookie_tokens'][ $GLOBALS['__wp_current_user_id'] ]['b-tok'] = true; // The cookie core validated for this request (RT-P-01).
		$GLOBALS['__wp_sessions'][9]          = [ 'b-tok' => [ 'vip_saml' => true, 'vip_saml_name_id' => 'bob@example.com' ] ];
		unset( $GLOBALS['__wp_cookie_cleared'], $GLOBALS['__wp_current_session_destroyed'] );

		$result = $this->deliver_front_channel( $idp_cert, 'SAMLResponse', self::front_channel_response( '_resp-kept', $sent ), $idp_key );

		$this->assertNull( $result['status'], $result['log'] );
		$this->assertSame( home_url( '/' ), $result['redirect'], 'handled as today: lands on home' );
		$this->assertSame( 9, get_current_user_id(), 'B is still the current user' );
		$this->assertSame( [ 'b-tok' => [ 'vip_saml' => true, 'vip_saml_name_id' => 'bob@example.com' ] ], $GLOBALS['__wp_sessions'][9], 'no session of B destroyed' );
		$this->assertArrayNotHasKey( '__wp_current_session_destroyed', $GLOBALS, 'this browser\'s session kept' );
		$this->assertArrayNotHasKey( '__wp_cookie_cleared', $GLOBALS, 'this browser\'s cookie kept' );
		$this->assertCount( 2, $GLOBALS['__wp_sessions'][5], 'a response names nobody, so nobody else is signed out either' );
		$this->assertSame( [], self::front_channel_events( $result['log'] ), 'no audit line: nothing was refused or ended' );

		// Still claimed once.
		$again = $this->deliver_front_channel( $idp_cert, 'SAMLResponse', self::front_channel_response( '_resp-kept', $sent ), $idp_key );
		$this->assertSame( 400, $again['status'] );
		$this->assertSame( 'replayed', self::front_channel_events( $again['log'] )[0]['reason'] );
		$this->assertSame( 9, get_current_user_id() );
	}

	/** The delete-session callback for a LogoutResponse with nothing to read ends nothing, whoever is signed in. */
	public function test_the_delete_session_callback_ends_nothing_for_a_logout_response(): void {
		$auth = $this->saml_instance( '_x', time() + 300, 'https://idp.example.com/slo', '' );
		$this->seed_jane();

		foreach ( [
			'password session' => [ 'login' => 1 ],
			'SAML session'     => [ 'vip_saml' => true, 'vip_saml_name_id' => 'jane@example.com', 'vip_saml_name_id_format' => 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress' ],
		] as $label => $session ) {
			$GLOBALS['__wp_current_user_id'] = 5;
			$GLOBALS['__wp_session_token']   = 'tok-c';
			$GLOBALS['vip_sso_cookie_tokens'][ $GLOBALS['__wp_current_user_id'] ]['tok-c'] = true; // The cookie core validated for this request (RT-P-01).
			$GLOBALS['__wp_sessions'][5]     = [ 'tok-a' => [ 'vip_saml' => true ], 'tok-c' => $session ];
			unset( $GLOBALS['__wp_cookie_cleared'], $GLOBALS['__wp_current_session_destroyed'] );

			$log = self::audit_log_of( function () use ( $auth ) {
				end_sessions_named_in( $auth );
			} );

			$this->assertSame( 5, get_current_user_id(), "$label: still signed in" );
			$this->assertCount( 2, $GLOBALS['__wp_sessions'][5], "$label: no session destroyed" );
			$this->assertArrayNotHasKey( '__wp_current_session_destroyed', $GLOBALS, "$label: session kept" );
			$this->assertArrayNotHasKey( '__wp_cookie_cleared', $GLOBALS, "$label: cookie kept" );
			$this->assertStringNotContainsString( 'slo_sessions_ended', $log, $label );
		}
	}

	/**
	 * SecUnit ruling: on a network the response lands on the
	 * main site, where the same browser can hold a separate session of the
	 * user who signed out on a site on another host. That session still ends.
	 */
	public function test_a_logout_response_ends_this_browsers_session_when_it_belongs_to_the_user_who_signed_out(): void {
		[ $idp_key, $idp_cert ]     = self::test_keypair();
		$GLOBALS['__saml_instance'] = $this->front_channel_auth( $idp_cert );
		idp_logout_url( [ 'vip_saml' => true, 'vip_saml_name_id' => 'jane@example.com', 'vip_saml_name_id_format' => '', 'vip_saml_session_index' => '' ], 5 );
		$sent = (string) $GLOBALS['__saml_instance']->getLastRequestID();

		// This browser's main-site session of Jane (user 5), and one on another device.
		$GLOBALS['__wp_current_user_id'] = 5;
		$GLOBALS['__wp_session_token']   = 'main';
		$GLOBALS['vip_sso_cookie_tokens'][ $GLOBALS['__wp_current_user_id'] ]['main'] = true; // The cookie core validated for this request (RT-P-01).
		$GLOBALS['__wp_sessions'][5]     = [ 'main' => [ 'vip_saml' => true ], 'phone' => [ 'login' => 1 ] ];
		unset( $GLOBALS['__wp_cookie_cleared'], $GLOBALS['__wp_current_session_destroyed'] );

		$result = $this->deliver_front_channel( $idp_cert, 'SAMLResponse', self::front_channel_response( '_resp-own', $sent ), $idp_key );

		$this->assertNull( $result['status'], $result['log'] );
		$this->assertSame( home_url( '/' ), $result['redirect'] );
		$this->assertTrue( $GLOBALS['__wp_current_session_destroyed'] ?? false, 'this browser\'s session of the user who signed out ends' );
		$this->assertTrue( $GLOBALS['__wp_cookie_cleared'] ?? false );
		$this->assertSame( 0, get_current_user_id() );
		$this->assertArrayHasKey( 'phone', $GLOBALS['__wp_sessions'][5], 'only this browser: not every device' );
		$this->assertSame( [], self::front_channel_events( $result['log'] ), 'no audit line, as before' );
	}

	/** A record written by 0.7.0 holds the expiry alone: its response ends no session, even the matching user's. */
	public function test_a_logout_response_to_a_record_without_a_user_ends_no_session(): void {
		[ $idp_key, $idp_cert ] = self::test_keypair();

		$this->assertTrue( record_outgoing_logout_request( '_out-legacy' ) );
		$row = '_transient_vip_sso_slo_out_' . md5( '_out-legacy' );
		$GLOBALS['__wp_option_rows'][1][ $row ]['value'] = (string) ( time() + 3600 ); // The 0.7.0 shape.
		$this->assertSame( 0, outgoing_logout_request_user( '_out-legacy' ) );

		$this->signed_in_browser(); // User 5.
		$result = $this->deliver_front_channel( $idp_cert, 'SAMLResponse', self::front_channel_response( '_resp-legacy', '_out-legacy' ), $idp_key );

		$this->assertNull( $result['status'], $result['log'] );
		$this->assertSame( home_url( '/' ), $result['redirect'] );
		$this->assertSame( 5, get_current_user_id() );
		$this->assertSame( [ 'tok' => [ 'login' => 1 ] ], $GLOBALS['__wp_sessions'][5] );
		$this->assertArrayNotHasKey( '__wp_current_session_destroyed', $GLOBALS );
		$this->assertArrayNotHasKey( '__wp_cookie_cleared', $GLOBALS );
	}

	/** wp_logout hands single_logout_at_idp() the user who signed out; the record keeps that ID, with the expiry first. */
	public function test_sp_initiated_logout_records_the_user_who_signed_out(): void {
		$auth = $this->saml_instance( '_x', time() + 300, 'https://idp.example.com/slo' );
		$GLOBALS['vip_simple_saml_logout_session'] = [ 'vip_saml' => true, 'vip_saml_name_id' => 'jane@example.com', 'vip_saml_name_id_format' => '', 'vip_saml_session_index' => '' ];

		try {
			single_logout_at_idp( 5 );
			$this->fail( 'redirects to the IdP' );
		} catch ( RuntimeException $e ) {
			$this->assertSame( 'redirect:https://idp.example.com/slo?SAMLRequest=abc', $e->getMessage() );
		}

		$value = (string) self::option_rows()[ '_transient_vip_sso_slo_out_' . md5( '_out-sent' ) ]['value'];
		$this->assertMatchesRegularExpression( '/^\d+:5$/', $value, 'expiry, then the user (no claim token: a record is not a claim)' );
		$this->assertTrue( is_outgoing_logout_request( '_out-sent' ), 'the expiry still reads first' );
		$this->assertSame( 5, outgoing_logout_request_user( '_out-sent' ) );
		$this->assertSame( 0, outgoing_logout_request_user( '_never-sent' ) );

		$GLOBALS['__wp_option_rows'][1][ '_transient_vip_sso_slo_out_' . md5( '_out-sent' ) ]['value'] = ( time() - 1 ) . ':5';
		$this->assertSame( 0, outgoing_logout_request_user( '_out-sent' ), 'expired' );
	}

	public function test_a_logout_response_after_the_request_expired_is_refused(): void {
		[ $idp_key, $idp_cert ] = self::test_keypair();

		$this->assertTrue( record_outgoing_logout_request( '_out-old' ) );
		$this->assertTrue( is_outgoing_logout_request( '_out-old' ) );
		$GLOBALS['__wp_option_rows'][1][ '_transient_vip_sso_slo_out_' . md5( '_out-old' ) ]['value'] = (string) ( time() - 1 );

		$this->signed_in_browser();
		$result = $this->deliver_front_channel( $idp_cert, 'SAMLResponse', self::front_channel_response( '_resp-late', '_out-old' ), $idp_key );

		$this->assertFalse( is_outgoing_logout_request( '_out-old' ) );
		$this->assert_response_refused( $result, 'unknown_request', 'expired' );
		$this->assertFalse( record_outgoing_logout_request( '' ), 'nothing to remember without an ID' );
		$this->assertFalse( is_outgoing_logout_request( '' ) );
	}

	/** Expected Output 7: every record is on the main site, wherever the message lands. */
	public function test_redirect_logout_records_live_on_the_main_site(): void {
		[ $idp_key, $idp_cert ]       = self::test_keypair();
		$GLOBALS['__wp_is_multisite'] = true;

		try {
			$GLOBALS['__wp_current_blog'] = 2;
			$this->seed_jane();
			$this->assertNull( $this->deliver_front_channel( $idp_cert, 'SAMLRequest', self::front_channel_request( '_front-net', 0, 300 ), $idp_key )['status'] );
			$this->assertSame( 2, get_current_blog_id(), 'switched back' );
			$this->assertSame( [], self::option_rows( 1 ), 'the claim is a table row, not an option' );
			$this->assertNotNull( $GLOBALS['wpdb']->replay_row( KIND_LOGOUT_REQUEST, '_front-net' ), 'network-wide: one claim, wherever the message lands' );
			$this->assertSame( [], self::option_rows( 2 ) );

			// A different site of the network sees the same claim.
			$GLOBALS['__wp_current_blog'] = 3;
			$this->seed_jane();
			$replay = $this->deliver_front_channel( $idp_cert, 'SAMLRequest', self::front_channel_request( '_front-net', 0, 300 ), $idp_key );
			$this->assertSame( 400, $replay['status'] );
			$this->assertSame( 'replayed', self::front_channel_events( $replay['log'] )[0]['reason'] );

			// A logout sent from one site is answered on another.
			$GLOBALS['__wp_current_blog'] = 2;
			$GLOBALS['__saml_instance']   = $this->front_channel_auth( $idp_cert );
			idp_logout_url( [ 'vip_saml' => true, 'vip_saml_name_id' => 'jane@example.com', 'vip_saml_name_id_format' => '', 'vip_saml_session_index' => '' ] );
			$sent = $GLOBALS['__saml_instance']->getLastRequestID();
			$this->assertSame( [], self::option_rows( 2 ) );
			$this->assertArrayHasKey( '_transient_vip_sso_slo_out_' . md5( $sent ), self::option_rows( 1 ) );

			$GLOBALS['__wp_current_blog'] = 3;
			$answer                       = $this->deliver_front_channel( $idp_cert, 'SAMLResponse', self::front_channel_response( '_resp-net', $sent ), $idp_key );
			$this->assertNull( $answer['status'], $answer['log'] );
			$this->assertSame( [], self::option_rows( 3 ) );
		} finally {
			$GLOBALS['__wp_is_multisite'] = false;
			$GLOBALS['__wp_current_blog'] = 1;
			$GLOBALS['__wp_blog_stack']   = [];
		}
	}

	/**
	 * php-saml sets getLastMessageId() only after the delete-session callback
	 * has run, and reads the message as WordPress left it. The claim therefore
	 * runs on the verified message before processSLO(), and unslashes nothing.
	 */
	public function test_the_redirect_claim_runs_after_the_signature_and_before_processslo_and_does_not_unslash(): void {
		$code   = (string) file_get_contents( dirname( __DIR__ ) . '/src/security.php' );
		$start  = strpos( $code, 'function action_sls_redirect(' );
		$body   = substr( $code, $start, strpos( $code, "\n}\n", $start ) - $start );
		$claim  = strpos( $code, 'function claim_redirect_logout_message(' );
		$helper = substr( $code, $claim, strpos( $code, "\n}\n", $claim ) - $claim );

		$this->assertLessThan( strpos( $body, 'claim_redirect_logout_message(' ), strpos( $body, 'validateBinarySign(' ) );
		$this->assertLessThan( strpos( $body, '->processSLO(' ), strpos( $body, 'claim_redirect_logout_message(' ) );
		$this->assertStringNotContainsString( '->getLastMessageId(', $code );
		$this->assertStringNotContainsString( 'wp_unslash', $body . $helper );
		$this->assertStringContainsString( '$_GET[ $type ]', $helper );
	}

	/**
	 * VIP_SAML_REQUIRE_AES_GCM: with it on, AES-CBC content encryption is
	 * refused before decrypting (the CBC timing residual); AES-GCM passes.
	 * Off (the default), Response-signed CBC still works (:
	 * unsigned CBC no longer does, so the CBC leg is signed).
	 */
	public function test_require_aes_gcm_refuses_cbc_and_accepts_gcm(): void {
		[ $idp_key, $idp_cert ] = self::test_keypair();
		[ $sp_key, $sp_cert ]   = self::test_keypair();
		$cbc = self::signed_saml_response_with( '<saml:EncryptedAssertion>' . self::encrypt( self::plain_assertion(), $sp_cert ) . '</saml:EncryptedAssertion>', $idp_key, $idp_cert );
		$gcm = self::saml_response_with( '<saml:EncryptedAssertion>' . self::encrypt( self::plain_assertion(), $sp_cert, self::OAEP, \RobRichards\XMLSecLibs\XMLSecurityKey::AES256_GCM ) . '</saml:EncryptedAssertion>' );

		[ $refused ] = $this->screen( $cbc, $idp_cert, $sp_key, $sp_cert );
		$this->assertFalse( $refused, 'off by default: Response-signed CBC still accepted' );

		putenv( 'VIP_SAML_REQUIRE_AES_GCM=true' );

		[ $refused, , $reasons ] = $this->screen( $cbc, $idp_cert, 'not-a-key', $sp_cert );
		$this->assertTrue( $refused );
		$this->assertSame( [ 'non_aead_content_encryption' ], $reasons, 'refused before any decryption' );

		[ $refused, , $reasons ] = $this->screen( $gcm, $idp_cert, $sp_key, $sp_cert );
		$this->assertFalse( $refused, 'AES-GCM decrypts and passes' );
		$this->assertSame( [], $reasons );
	}

	public function test_require_aes_gcm_also_covers_an_encrypted_id_inside(): void {
		[ , $idp_cert ]       = self::test_keypair();
		[ $sp_key, $sp_cert ] = self::test_keypair();
		putenv( 'VIP_SAML_REQUIRE_AES_GCM=true' );
		$inner    = '<saml:EncryptedID>' . self::encrypt( '<saml:NameID xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">jane@example.com</saml:NameID>', $sp_cert ) . '</saml:EncryptedID>';
		$response = self::saml_response_with( '<saml:EncryptedAssertion>' . self::encrypt( self::plain_assertion( $inner ), $sp_cert, self::OAEP, \RobRichards\XMLSecLibs\XMLSecurityKey::AES256_GCM ) . '</saml:EncryptedAssertion>' );

		[ $refused, , $reasons ] = $this->screen( $response, $idp_cert, $sp_key, $sp_cert );

		$this->assertTrue( $refused );
		$this->assertSame( [ 'non_aead_content_encryption' ], $reasons );
	}

	public function test_upstream_errors_on_an_encrypted_sign_in_are_masked(): void {
		$seen    = [];
		$handler = function ( $message, $title = '', $args = [] ) use ( &$seen ) {
			$seen = [ $message, $args['response'] ?? null ];
		};

		$this->assertSame( $handler, sign_in_die_handler( $handler ), 'untouched unless the sign-in was encrypted' );

		$GLOBALS['vip_sso_encrypted_sign_in'] = true;
		call_user_func( sign_in_die_handler( $handler ), 'Error: Could not parse the authentication response: "Signature validation failed"' );
		unset( $GLOBALS['vip_sso_encrypted_sign_in'] );

		$this->assertSame( [ esc_html( refused_sign_in_message() ), 400 ], $seen, 'php-saml detail replaced by the uniform refusal' );
	}

	/**
	 * A die handler that records what it was called with.
	 *
	 * @param array $seen Receives [ message, title, args ].
	 * @return callable
	 */
	private static function recording_die_handler( &$seen ) {
		return function ( $message, $title = '', $args = [] ) use ( &$seen ) {
			$seen = [ $message, $title, $args ];
		};
	}

	/**
	 * Run $fn with error_log() pointed at a temp file; return what was logged.
	 *
	 * @param callable $fn Code under test.
	 * @return string
	 */
	private static function audit_log_of( callable $fn ): string {
		$log      = (string) tempnam( sys_get_temp_dir(), 'vipsso' );
		$previous = ini_set( 'error_log', $log );

		try {
			$fn();
		} finally {
			ini_set( 'error_log', (string) $previous );
		}

		$text = (string) file_get_contents( $log );
		unlink( $log );

		return $text;
	}

	public function test_every_verify_request_is_flagged_even_without_a_saml_response(): void {
		unset( $_POST['SAMLResponse'] );

		screen_sign_in_response();

		$this->assertTrue( $GLOBALS['vip_sso_sign_in_verify'] ?? false, 'set before the empty-response early return' );
		$this->assertArrayNotHasKey( 'vip_sso_encrypted_sign_in', $GLOBALS );
	}

	public function test_a_refused_verify_without_a_status_answers_400_with_the_uniform_message(): void {
		$seen    = [];
		$handler = self::recording_die_handler( $seen );
		$message = 'The Assertion of the Response is not signed and the SP requires it';

		$GLOBALS['vip_sso_sign_in_verify'] = true;
		$log = self::audit_log_of( static fn() => call_user_func( sign_in_die_handler( $handler ), $message ) );

		$this->assertSame( esc_html( refused_sign_in_message() ), $seen[0], 'upstream text masked on an unencrypted response too' );
		$this->assertSame( '', $seen[1] );
		$this->assertSame( 400, $seen[2]['response'] );
		$this->assertStringContainsString( '"event":"sign_in_response_refused","reason":"upstream_refusal"', $log, 'the refusal is audited' );
		$this->assertStringNotContainsString( 'Assertion', $log, 'the message text is not logged' );
	}

	public function test_a_status_chosen_by_the_caller_is_kept_on_a_verify(): void {
		$seen    = [];
		$handler = self::recording_die_handler( $seen );

		$GLOBALS['vip_sso_sign_in_verify'] = true;
		call_user_func( sign_in_die_handler( $handler ), 'This sign-in response has already been used. Start the login again.', '', [ 'response' => 403 ] );
		$this->assertSame( 403, $seen[2]['response'], 'replay keeps 403' );

		$this->assertSame( 'This sign-in response has already been used. Start the login again.', $seen[0], 'a fixed refusal keeps its text' );

		call_user_func( sign_in_die_handler( $handler ), 'Busy', 'Title', [ 'response' => 503, 'back_link' => true ] );
		$this->assertSame( [ esc_html( refused_sign_in_message() ), '', [ 'response' => 503, 'back_link' => true ] ], $seen, 'other args untouched; free text and its title masked' );

		call_user_func( sign_in_die_handler( $handler ), 'Fatal', '', [ 'response' => 500 ] );
		$this->assertSame( 500, $seen[2]['response'], 'an explicit 500 (core fatal handler) is kept' );

		call_user_func( sign_in_die_handler( $handler ), 'Query string', '', 'response=403&back_link=1' );
		$this->assertSame( [ 'response' => '403', 'back_link' => '1' ], $seen[2], 'string args read like wp_parse_args()' );
	}

	public function test_a_verify_die_with_args_but_no_status_gets_400_and_keeps_the_rest(): void {
		$seen    = [];
		$handler = self::recording_die_handler( $seen );

		$GLOBALS['vip_sso_sign_in_verify'] = true;
		$log = self::audit_log_of(
			function () use ( $handler, &$seen ) {
				call_user_func( sign_in_die_handler( $handler ), 'No status', 'T', [ 'back_link' => true ] );
				$this->assertSame( [ esc_html( refused_sign_in_message() ), '', [ 'back_link' => true, 'response' => 400 ] ], $seen );

				call_user_func( sign_in_die_handler( $handler ), 'Empty string args', '', '' );
				$this->assertSame( [ 'response' => 400 ], $seen[2], 'args that are not an array still get 400' );

				call_user_func( sign_in_die_handler( $handler ), 'Null status', '', [ 'response' => null ] );
				$this->assertSame( [ 'response' => 400 ], $seen[2], 'an explicit null response is unset, so 400' );
			}
		);

		$this->assertSame( 3, substr_count( $log, '"reason":"upstream_refusal"' ), 'one audit line per defaulted refusal' );
		$this->assertStringNotContainsString( 'status', $log, 'no message text in the audit line' );
	}

	public function test_int_shorthand_statuses_are_kept_on_a_verify(): void {
		$seen    = [];
		$handler = self::recording_die_handler( $seen );

		$GLOBALS['vip_sso_sign_in_verify'] = true;
		$log = self::audit_log_of(
			function () use ( $handler, &$seen ) {
				call_user_func( sign_in_die_handler( $handler ), 'Refused', '', 403 );
				$this->assertSame( [ esc_html( refused_sign_in_message() ), '', [ 'response' => 403 ] ], $seen, 'wp_die( $msg, \'\', 403 ) keeps 403' );

				call_user_func( sign_in_die_handler( $handler ), 'Refused', 403 );
				$this->assertSame( [ esc_html( refused_sign_in_message() ), '', [ 'response' => 403 ] ], $seen, 'wp_die( $msg, 403 ) keeps 403, title emptied as core does' );
			}
		);

		$this->assertSame( '', $log, 'an explicit status is not audited as an upstream refusal' );
	}

	public function test_a_wp_error_status_is_kept_on_a_verify(): void {
		$seen    = [];
		$handler = self::recording_die_handler( $seen );

		$GLOBALS['vip_sso_sign_in_verify'] = true;
		$log = self::audit_log_of(
			function () use ( $handler, &$seen ) {
				$forbidden = new \WP_Error( 'x', 'm', [ 'status' => 403 ] );
				call_user_func( sign_in_die_handler( $handler ), $forbidden );
				$this->assertSame( esc_html( refused_sign_in_message() ), $seen[0], 'free-text WP_Error masked' );
				$this->assertSame( 403, $seen[2]['response'], 'data[status] 403 kept, as core would' );

				call_user_func( sign_in_die_handler( $handler ), new \WP_Error( 'x', 'm', [ 'status' => 503 ] ), '', [ 'response' => null ] );
				$this->assertSame( 503, $seen[2]['response'], 'an explicit null response does not hide data[status]' );

				call_user_func( sign_in_die_handler( $handler ), new \WP_Error( 'x', 'm', [ 'status' => 503 ] ), '', [ 'response' => 401 ] );
				$this->assertSame( 401, $seen[2]['response'], 'args[response] wins over data[status], as in core' );

				call_user_func( sign_in_die_handler( $handler ), new \WP_Error( 'x', 'm', [ 'status' => 0 ] ) );
				$this->assertSame( 400, $seen[2]['response'], 'an empty data[status] is no status' );

				call_user_func( sign_in_die_handler( $handler ), new \WP_Error( 'x', 'm', 'not an array' ) );
				$this->assertSame( 400, $seen[2]['response'], 'non-array data is no status' );
			}
		);

		$this->assertSame( 2, substr_count( $log, '"reason":"upstream_refusal"' ), 'only the two defaulted dies are audited' );
	}

	/**
	 * Upstream process_response()'s message for a single php-saml error,
	 * built the same way (wp-simple-saml/inc/namespace.php).
	 */
	private static function upstream_parse_error( $auth ): string {
		return sprintf(
			'Error: Could not parse the authentication response, please forward this error to your administrator: "%1$s" ("%2$s")',
			$auth->getErrors()[0],
			$auth->getLastErrorReason()
		);
	}

	/**
	 * A real php-saml Auth in strict mode that has just processed an
	 * encrypted, unsigned response whose Status and Audience were chosen by
	 * the sender.
	 *
	 * @return array{0: \OneLogin\Saml2\Auth, 1: \OneLogin\Saml2\Auth} [ non-success status with StatusMessage, wrong Audience ]
	 */
	private static function crafted_refusals( string $marker_sm, string $marker_aud ): array {
		[ , $idp_cert ]       = self::test_keypair();
		[ $sp_key, $sp_cert ] = self::test_keypair();
		$now                  = gmdate( 'Y-m-d\TH:i:s\Z' );
		$later                = gmdate( 'Y-m-d\TH:i:s\Z', time() + 300 );
		$assertion            = '<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_a" Version="2.0" IssueInstant="' . $now . '"><saml:Issuer>https://idp.example.com</saml:Issuer>'
			. '<saml:Subject><saml:NameID>jane@example.com</saml:NameID><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData NotOnOrAfter="' . $later . '" Recipient="https://sp.example.com/sso/verify/"/></saml:SubjectConfirmation></saml:Subject>'
			. '<saml:Conditions NotBefore="' . $now . '" NotOnOrAfter="' . $later . '"><saml:AudienceRestriction><saml:Audience>' . $marker_aud . '</saml:Audience></saml:AudienceRestriction></saml:Conditions>'
			. '<saml:AuthnStatement AuthnInstant="' . $now . '" SessionIndex="_s"><saml:AuthnContext><saml:AuthnContextClassRef>x</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement></saml:Assertion>';
		$encrypted            = '<saml:EncryptedAssertion>' . self::encrypt( $assertion, $sp_cert ) . '</saml:EncryptedAssertion>';
		$response             = static function ( string $status ) use ( $encrypted ) {
			return base64_encode( '<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_resp" Version="2.0" IssueInstant="' . gmdate( 'Y-m-d\TH:i:s\Z' ) . '" Destination="https://sp.example.com/sso/verify/"><saml:Issuer>https://idp.example.com</saml:Issuer><samlp:Status>' . $status . '</samlp:Status>' . $encrypted . '</samlp:Response>' );
		};
		$settings             = [
			'strict'   => true,
			'sp'       => [
				'entityId'                 => 'https://sp.example.com/',
				'assertionConsumerService' => [ 'url' => 'https://sp.example.com/sso/verify/' ],
				'x509cert'                 => $sp_cert,
				'privateKey'               => $sp_key,
			],
			'idp'      => [
				'entityId'            => 'https://idp.example.com',
				'singleSignOnService' => [ 'url' => 'https://idp.example.com/sso' ],
				'x509cert'            => $idp_cert,
			],
			'security' => [ 'wantAssertionsSigned' => true ],
		];
		$server               = $_SERVER;
		$_SERVER              = array_merge( $_SERVER, [ 'HTTP_HOST' => 'sp.example.com', 'HTTPS' => 'on', 'REQUEST_URI' => '/sso/verify/', 'SERVER_PORT' => 443 ] );
		$done                 = [];

		try {
			foreach ( [
				'<samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Responder"/><samlp:StatusMessage>' . $marker_sm . '</samlp:StatusMessage>',
				'<samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/>',
			] as $status ) {
				$auth                  = new \OneLogin\Saml2\Auth( $settings );
				$_POST['SAMLResponse'] = $response( $status );
				$auth->processResponse();
				$done[] = $auth;
			}
		} finally {
			$_SERVER = $server;
			unset( $_POST['SAMLResponse'] );
		}

		return $done;
	}

	public function test_a_crafted_status_message_or_audience_never_reaches_the_audit_log(): void {
		$marker_sm  = 'marker-SM-jane.doe@example.com-' . str_repeat( 'x', 5000 );
		$marker_aud = 'marker-AUD';
		[ $status_auth, $audience_auth ] = self::crafted_refusals( $marker_sm, $marker_aud );
		$seen       = [];
		$handler    = self::recording_die_handler( $seen );

		$cases = [
			[ $status_auth, 'status_code_is_not_success', 'marker-SM' ],
			[ $audience_auth, 'wrong_audience', $marker_aud ],
		];

		foreach ( $cases as [ $auth, $code, $marker ] ) {
			$message = esc_html( self::upstream_parse_error( $auth ) );
			$this->assertStringContainsString( $marker, html_entity_decode( $message, ENT_QUOTES ), 'precondition: php-saml quotes the sender\'s value' );
			$GLOBALS['__saml_instance'] = $auth;

			foreach ( [ 'encrypted' => true, 'unencrypted' => false ] as $path => $encrypted ) {
				$GLOBALS['vip_sso_sign_in_verify'] = true;
				if ( $encrypted ) {
					$GLOBALS['vip_sso_encrypted_sign_in'] = true;
				}

				$log = self::audit_log_of( static fn() => call_user_func( sign_in_die_handler( $handler ), $message ) );
				unset( $GLOBALS['vip_sso_encrypted_sign_in'] );

				$reason = $encrypted ? 'validation_failed' : 'upstream_refusal';
				$this->assertStringContainsString( '"event":"sign_in_response_refused","reason":"' . $reason . '","error":"' . $code . '"', $log, "{$path}: php-saml's code, by name" );
				$this->assertStringNotContainsString( $marker, $log, "{$path}: the sender's value is not logged" );
				$this->assertStringNotContainsString( 'example.com', $log, "{$path}: nor anything else from the message" );
				$this->assertLessThan( 200, strlen( $log ), "{$path}: the line length does not grow with the message" );
			}
		}
	}

	// --- (I-11): unencrypted sign-in failures are masked too ---

	/**
	 * A real php-saml Auth in strict mode that has just processed an
	 * unencrypted response whose assertion is signed by the trusted IdP key,
	 * with exactly one check made to fail ($fault, php-saml's constant name
	 * in lower case), or none.
	 */
	private static function unencrypted_sign_in( ?string $fault ): \OneLogin\Saml2\Auth {
		[ $idp_key, $idp_cert ] = self::test_keypair();
		$now                    = time();
		$iso                    = static fn( int $t ) => gmdate( 'Y-m-d\TH:i:s\Z', $t );
		$issuer                 = 'wrong_issuer' === $fault ? 'https://other-idp.example.net' : 'https://idp.example.com';
		$destination            = 'wrong_destination' === $fault ? 'https://other-sp.example.net/acs' : 'https://sp.example.com/sso/verify/';
		$audience               = 'wrong_audience' === $fault ? 'https://other-sp.example.net/' : 'https://sp.example.com/';
		$not_before             = 'assertion_too_early' === $fault ? $now + 3600 : $now - 60;
		$not_after              = 'assertion_expired' === $fault ? $now - 3600 : $now + 300;
		$assertion              = '<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_a036" Version="2.0" IssueInstant="' . $iso( $now ) . '"><saml:Issuer>' . $issuer . '</saml:Issuer>'
			. '<saml:Subject><saml:NameID>jane@example.com</saml:NameID><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData NotOnOrAfter="' . $iso( $now + 300 ) . '" Recipient="https://sp.example.com/sso/verify/"/></saml:SubjectConfirmation></saml:Subject>'
			. '<saml:Conditions NotBefore="' . $iso( $not_before ) . '" NotOnOrAfter="' . $iso( $not_after ) . '"><saml:AudienceRestriction><saml:Audience>' . $audience . '</saml:Audience></saml:AudienceRestriction></saml:Conditions>'
			. '<saml:AuthnStatement AuthnInstant="' . $iso( $now ) . '" SessionIndex="_s"><saml:AuthnContext><saml:AuthnContextClassRef>x</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement></saml:Assertion>';
		$signed                 = self::idp_signed( $assertion, $idp_key, $idp_cert );
		$response               = '<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_r036" Version="2.0" IssueInstant="' . $iso( $now ) . '" Destination="' . $destination . '"><saml:Issuer>' . $issuer . '</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>' . $signed . '</samlp:Response>';
		$auth                   = new \OneLogin\Saml2\Auth( [
			'strict'   => true,
			'sp'       => [
				'entityId'                 => 'https://sp.example.com/',
				'assertionConsumerService' => [ 'url' => 'https://sp.example.com/sso/verify/' ],
			],
			'idp'      => [
				'entityId'            => 'https://idp.example.com',
				'singleSignOnService' => [ 'url' => 'https://idp.example.com/sso' ],
				'x509cert'            => $idp_cert,
			],
			'security' => [ 'wantAssertionsSigned' => true ],
		] );
		$server                 = $_SERVER;
		$_SERVER                = array_merge( $_SERVER, [ 'HTTP_HOST' => 'sp.example.com', 'HTTPS' => 'on', 'REQUEST_URI' => '/sso/verify/', 'SERVER_PORT' => 443 ] );

		try {
			$_POST['SAMLResponse'] = base64_encode( $response );
			$auth->processResponse();
		} finally {
			$_SERVER = $server;
			unset( $_POST['SAMLResponse'] );
		}

		return $auth;
	}

	/** Sign an element as an IdP does: its own ID kept, ds:Signature right after saml:Issuer. */
	private static function idp_signed( string $xml, string $key_pem, string $cert ): string {
		$doc = new DOMDocument();
		$doc->loadXML( $xml );
		$root = $doc->documentElement;
		$dsig = new \RobRichards\XMLSecLibs\XMLSecurityDSig();
		$dsig->setCanonicalMethod( \RobRichards\XMLSecLibs\XMLSecurityDSig::EXC_C14N );
		$dsig->addReference(
			$root,
			\RobRichards\XMLSecLibs\XMLSecurityDSig::SHA256,
			[ 'http://www.w3.org/2000/09/xmldsig#enveloped-signature', \RobRichards\XMLSecLibs\XMLSecurityDSig::EXC_C14N ],
			[ 'id_name' => 'ID', 'overwrite' => false ]
		);
		$key = new \RobRichards\XMLSecLibs\XMLSecurityKey( \RobRichards\XMLSecLibs\XMLSecurityKey::RSA_SHA256, [ 'type' => 'private' ] );
		$key->loadKey( $key_pem );
		$dsig->sign( $key );
		$dsig->add509Cert( $cert, true );
		$dsig->insertSignature( $root, $root->firstChild->nextSibling );

		return $doc->saveXML( $root );
	}

	public function test_the_unencrypted_fixture_signs_in_when_nothing_is_wrong(): void {
		$auth = self::unencrypted_sign_in( null );

		$this->assertSame( [], $auth->getErrors(), 'control: the fixture fails only for the fault it is given' );
		$this->assertTrue( $auth->isAuthenticated(), 'a valid response is accepted, so no refusal die runs' );
	}

	/**
	 * What each failure would show without masking: the site's own
	 * configuration, as php-saml quotes it.
	 */
	public static function provide_unencrypted_validation_failures(): array {
		return [
			'wrong issuer'         => [ 'wrong_issuer', [ 'expected', 'https://idp.example.com', 'other-idp.example.net' ] ],
			'wrong destination'    => [ 'wrong_destination', [ 'instead of', 'https://sp.example.com/sso/verify/', 'other-sp.example.net' ] ],
			'wrong audience'       => [ 'wrong_audience', [ 'expected', 'https://sp.example.com/', 'other-sp.example.net' ] ],
			'conditions expired'   => [ 'assertion_expired', [ 'Check system clock' ] ],
			'conditions not yet'   => [ 'assertion_too_early', [ 'Check system clock' ] ],
		];
	}

	/** @dataProvider provide_unencrypted_validation_failures */
	public function test_an_unencrypted_validation_failure_shows_only_the_uniform_refusal( string $fault, array $leaks ): void {
		$auth    = self::unencrypted_sign_in( $fault );
		$message = esc_html( self::upstream_parse_error( $auth ) );
		$seen    = [];
		$handler = self::recording_die_handler( $seen );

		$this->assertFalse( $auth->isAuthenticated() );
		foreach ( $leaks as $leak ) {
			$this->assertStringContainsString( $leak, html_entity_decode( $message, ENT_QUOTES ), "precondition: upstream's text carries {$leak}" );
		}

		$GLOBALS['__saml_instance']        = $auth;
		$GLOBALS['vip_sso_sign_in_verify'] = true;
		$log = self::audit_log_of( static fn() => call_user_func( sign_in_die_handler( $handler ), $message ) );

		$this->assertSame( [ esc_html( refused_sign_in_message() ), '', [ 'response' => 400 ] ], $seen, 'uniform message, HTTP 400' );
		foreach ( array_merge( $leaks, [ 'expected', 'example.com', 'example.net', 'php-saml', 'invalid_response' ] ) as $leak ) {
			$this->assertStringNotContainsString( $leak, html_entity_decode( (string) $seen[0], ENT_QUOTES ), "the body does not carry {$leak}" );
		}
		$this->assertSame( 1, substr_count( $log, '"event":"sign_in_response_refused"' ), 'one audit line' );
		$this->assertStringContainsString( '"reason":"upstream_refusal","error":"' . $fault . '"', $log, 'the audit line names the specific reason' );
		$this->assertStringNotContainsString( 'example.', $log, 'and not the text' );
	}

	public function test_every_die_handler_filter_masks_an_unencrypted_failure(): void {
		$filters = $GLOBALS['__wp_filters'] ?? [];
		$removed = $GLOBALS['__wp_removed_actions'] ?? [];
		$GLOBALS['__wp_filters'] = [];

		try {
			\WPVIP\SSO\bootstrap();
			$registered = $GLOBALS['__wp_filters'];
		} finally {
			$GLOBALS['__wp_filters']         = $filters;
			$GLOBALS['__wp_removed_actions'] = $removed;
		}

		$auth                              = self::unencrypted_sign_in( 'wrong_issuer' );
		$GLOBALS['__saml_instance']        = $auth;
		$GLOBALS['vip_sso_sign_in_verify'] = true;
		$messages                          = [
			'string'   => esc_html( self::upstream_parse_error( $auth ) ),
			'WP_Error' => new \WP_Error( 'invalid-saml', esc_html( self::upstream_parse_error( $auth ) ) ),
		];

		// Accept: application/json, text/xml and the rest pick another
		// filter in wp_die(); each must give the same answer.
		foreach ( [ 'wp_die_handler', 'wp_die_json_handler', 'wp_die_jsonp_handler', 'wp_die_xml_handler', 'wp_die_ajax_handler', 'wp_die_xmlrpc_handler' ] as $hook ) {
			$this->assertNotEmpty( $registered[ $hook ][1000] ?? [], "{$hook}: wrapped" );

			foreach ( $registered[ $hook ][1000] as $callback ) {
				foreach ( $messages as $kind => $message ) {
					$seen    = [];
					$handler = self::recording_die_handler( $seen );
					$log     = self::audit_log_of( static fn() => call_user_func( call_user_func( $callback, $handler ), $message ) );

					$this->assertSame( [ esc_html( refused_sign_in_message() ), '', [ 'response' => 400 ] ], $seen, "{$hook}, {$kind}: uniform 400" );
					$this->assertStringContainsString( '"error":"wrong_issuer"', $log, "{$hook}, {$kind}: reason audited" );
				}
			}
		}
	}

	public function test_on_an_unencrypted_verify_only_the_fixed_refusals_keep_their_text(): void {
		$seen    = [];
		$handler = self::recording_die_handler( $seen );

		$GLOBALS['__saml_instance']        = false;
		$GLOBALS['vip_sso_sign_in_verify'] = true;

		$kept = [
			[ 'This sign-in response has already been used. Start the login again.', 403 ],
			[ 'Single sign-on cannot be used to access a VIP Support account.', 403 ],
			[ 'This sign-in could not be matched to an account.', 400 ],
			[ esc_html( 'Invalid request, did not receive a SAMLResponse to parse.' ), null ],
			[ esc_html( "Error: Authentication wasn't completed successfully." ), null ],
			[ esc_html( refused_sign_in_message() ), 400 ],
		];

		self::audit_log_of(
			function () use ( $handler, &$seen, $kept ) {
				foreach ( $kept as [ $message, $status ] ) {
					call_user_func( sign_in_die_handler( $handler ), $message, '', null === $status ? [] : [ 'response' => $status ] );
					$this->assertSame( [ $message, '', [ 'response' => $status ?? 400 ] ], $seen, "kept: {$message}" );
				}
			}
		);

		$masked = [
			'a fixed refusal with more after it' => [ 'This sign-in response has already been used. Start the login again. https://idp.example.com', 'assertion_replayed' ],
			'cross-site host (a URL)'            => [ esc_html( 'evil.example.com is not a whitelisted cross-network SSO site.' ), 'cross_site_host_refused' ],
			'WordPress user error'               => [ new \WP_Error( 'existing_user_login', 'Sorry, that username already exists!' ), 'other' ],
			'upstream text in another locale'    => [ 'Requête invalide', 'other' ],
		];

		foreach ( $masked as $label => [ $message, $code ] ) {
			$log = self::audit_log_of( static fn() => call_user_func( sign_in_die_handler( $handler ), $message ) );

			$this->assertSame( [ esc_html( refused_sign_in_message() ), '', [ 'response' => 400 ] ], $seen, "masked: {$label}" );
			$this->assertStringContainsString( '"reason":"upstream_refusal","error":"' . $code . '"', $log, "{$label}: audited by code" );
		}
	}

	public function test_no_setting_or_cookie_unmasks_an_unencrypted_failure(): void {
		$auth    = self::unencrypted_sign_in( 'wrong_audience' );
		$message = esc_html( self::upstream_parse_error( $auth ) );
		$seen    = [];
		$handler = self::recording_die_handler( $seen );

		$GLOBALS['__saml_instance']             = $auth;
		$GLOBALS['vip_sso_sign_in_verify']      = true;
		$GLOBALS['__wp_options']['sso_debug']   = '1';
		$_COOKIE['sso_debug']                   = '1';
		putenv( 'VIP_SAML_DEBUG=1' );

		try {
			self::audit_log_of( static fn() => call_user_func( sign_in_die_handler( $handler ), $message ) );
		} finally {
			putenv( 'VIP_SAML_DEBUG' );
		}

		$this->assertSame( esc_html( refused_sign_in_message() ), $seen[0], 'still the uniform message' );
		$this->assertDoesNotMatchRegularExpression( '/WP_DEBUG|sso_debug|_COOKIE|getenv|env\(|env_bool\(/', self::function_source( 'sign_in_die_handler' ) . self::function_source( 'sign_in_refusal_is_disclosable' ), 'the masking reads no setting at all' );
	}

	/** The source of a WPVIP\SSO\Security function, for structural checks. */
	private static function function_source( string $name ): string {
		$fn    = new \ReflectionFunction( 'WPVIP\\SSO\\Security\\' . $name );
		$lines = file( (string) $fn->getFileName() );

		return implode( '', array_slice( $lines, $fn->getStartLine() - 1, $fn->getEndLine() - $fn->getStartLine() + 1 ) );
	}

	/** @dataProvider provide_refusal_messages */
	public function test_refusal_codes_come_from_an_allowlist( $message, array $expected ): void {
		$GLOBALS['__saml_instance'] = false;

		$this->assertSame( $expected, sign_in_refusal_code( $message ) );
	}

	public static function provide_refusal_messages(): array {
		return [
			'no SAMLResponse'        => [ esc_html( 'Invalid request, did not receive a SAMLResponse to parse.' ), [ 'error' => 'no_saml_response' ] ],
			'not authenticated'      => [ esc_html( "Error: Authentication wasn't completed successfully." ), [ 'error' => 'not_authenticated' ] ],
			'replay'                 => [ 'This sign-in response has already been used. Start the login again.', [ 'error' => 'assertion_replayed' ] ],
			'support account'        => [ 'Single sign-on cannot be used to access a VIP Support account.', [ 'error' => 'saml_into_support_refused' ] ],
			'cross-site host'        => [ esc_html( 'evil.example.com is not a whitelisted cross-network SSO site.' ), [ 'error' => 'cross_site_host_refused' ] ],
			'fixed text not leading' => [ 'evil did not receive a SAMLResponse to parse.', [ 'error' => 'other' ] ],
			'parse error, no auth'   => [ 'Error: Could not parse the authentication response, please forward this error to your administrator: "SAML Response could not be processed"', [ 'error' => 'saml_other' ] ],
			'free text'              => [ 'Database error: user jane@example.com exists', [ 'error' => 'other' ] ],
			'translated'             => [ 'Requête invalide', [ 'error' => 'other' ] ],
			'not a string'           => [ [ 'x' ], [ 'error' => 'other' ] ],
			'WP_Error'               => [ new \WP_Error( 'existing_user_login', 'Sorry, that username already exists!' ), [ 'error' => 'other', 'upstream_code' => 'existing_user_login' ] ],
			'WP_Error long code'     => [ new \WP_Error( str_repeat( 'a', 500 ) . ' <b>', 'x' ), [ 'error' => 'other', 'upstream_code' => str_repeat( 'a', 40 ) ] ],
		];
	}

	/**
	 * Run $test with the hooks bootstrap() registers, then put the filter table back.
	 */
	private function with_bootstrap_hooks( callable $test ): void {
		$filters = $GLOBALS['__wp_filters'] ?? [];
		$removed = $GLOBALS['__wp_removed_actions'] ?? [];
		$GLOBALS['__wp_filters'] = [];

		try {
			\WPVIP\SSO\bootstrap();
			$test();
		} finally {
			$GLOBALS['__wp_filters']         = $filters;
			$GLOBALS['__wp_removed_actions'] = $removed;
			unset( $GLOBALS['vip_sso_account_creation'] );
		}
	}

	public function test_an_account_creation_refusal_records_the_wordpress_error_code(): void {
		$this->with_bootstrap_hooks( function (): void {
			$this->account_creation_refusal_records_the_code();
		} );
	}

	private function account_creation_refusal_records_the_code(): void {
		$GLOBALS['__saml_instance'] = false;
		$upstream_message           = 'Sorry, that username already exists!';

		// Before the window opens, a stray WordPress error is not attributed.
		do_action( 'wp_error_added', 'stray_code', 'x', '', null );
		$this->assertSame( [ 'error' => 'other' ], sign_in_refusal_code( $upstream_message ) );

		$data = apply_filters( 'wpsimplesaml_user_data', [ 'user_login' => 'jane' ], [] );
		$this->assertSame( [ 'user_login' => 'jane' ], $data, 'the user data passes through untouched' );

		do_action( 'wp_error_added', 'existing_user_login', $upstream_message, '', null );
		do_action( 'wp_error_added', 'a_second_error', 'later', '', null );

		$this->assertSame(
			[ 'error' => 'other', 'upstream_code' => 'existing_user_login' ],
			sign_in_refusal_code( $upstream_message ),
			'the first code raised during account creation, from the plain message upstream dies with'
		);
		$this->assertSame( [ 'error' => 'saml_other' ], sign_in_refusal_code( 'Error: Could not parse the authentication response, please forward this error to your administrator: "x"' ), 'a refusal with its own code is not relabeled' );
		$this->assertSame( [ 'error' => 'identity_refused' ], sign_in_refusal_code( 'This sign-in could not be matched to an account.' ) );

		clear_sign_in_flags();
		$this->assertSame( [ 'error' => 'other' ], sign_in_refusal_code( $upstream_message ), 'cleared with the other verify flags' );
	}

	public function test_the_account_creation_window_closes_when_the_account_exists_and_caps_the_code(): void {
		$this->with_bootstrap_hooks( function (): void {
			$this->account_creation_window_closes_and_caps();
		} );
	}

	private function account_creation_window_closes_and_caps(): void {
		$GLOBALS['__saml_instance'] = false;

		apply_filters( 'wpsimplesaml_user_data', [], [] );
		do_action( 'wp_error_added', str_repeat( 'a', 100 ) . ' <b>', 'x', '', null );
		$this->assertSame( [ 'error' => 'other', 'upstream_code' => str_repeat( 'a', 40 ) ], sign_in_refusal_code( 'x' ) );

		apply_filters( 'wpsimplesaml_user_data', [], [] );
		\WPVIP\SSO\Security\close_account_creation_window();
		do_action( 'wp_error_added', 'unrelated_after_creation', 'x', '', null );
		$this->assertSame( [ 'error' => 'other' ], sign_in_refusal_code( 'x' ), 'an error after the account exists is not attributed to creating it' );
	}

	public function test_bootstrap_registers_the_account_creation_hooks(): void {
		$this->with_bootstrap_hooks( function (): void {
			$this->assertSame( [ 'WPVIP\\SSO\\Security\\open_account_creation_window' ], $GLOBALS['__wp_filters']['wpsimplesaml_user_data'][ PHP_INT_MAX ] ?? null, 'window opener at the last priority' );
			$this->assertNotEmpty( $GLOBALS['__wp_filters']['wp_error_added'] ?? [] );
			$this->assertNotEmpty( $GLOBALS['__wp_filters']['wpsimplesaml_user_created'] ?? [] );
		} );
	}

	public function test_the_verify_flags_are_cleared_after_the_verify_action(): void {
		$seen    = [];
		$handler = self::recording_die_handler( $seen );

		unset( $_POST['SAMLResponse'] );
		screen_sign_in_response();
		$GLOBALS['vip_sso_encrypted_sign_in'] = true;
		$this->assertNotSame( $handler, sign_in_die_handler( $handler ), 'wrapped during the action' );

		clear_sign_in_flags();

		$this->assertArrayNotHasKey( 'vip_sso_sign_in_verify', $GLOBALS );
		$this->assertArrayNotHasKey( 'vip_sso_encrypted_sign_in', $GLOBALS );
		$this->assertSame( $handler, sign_in_die_handler( $handler ), 'a later die in the same process keeps core behavior' );
		call_user_func( sign_in_die_handler( $handler ), 'Unrelated later die' );
		$this->assertSame( [], $seen[2], 'no status added, so core defaults to 500' );
	}

	public function test_bootstrap_wires_the_wrapper_on_all_six_die_filters_and_scopes_the_flags(): void {
		$filters = $GLOBALS['__wp_filters'] ?? [];
		$removed = $GLOBALS['__wp_removed_actions'] ?? [];
		$GLOBALS['__wp_filters'] = [];

		try {
			\WPVIP\SSO\bootstrap();
			$registered = $GLOBALS['__wp_filters'];
		} finally {
			$GLOBALS['__wp_filters']         = $filters;
			$GLOBALS['__wp_removed_actions'] = $removed;
		}

		foreach ( [ 'wp_die_handler', 'wp_die_json_handler', 'wp_die_jsonp_handler', 'wp_die_xml_handler', 'wp_die_ajax_handler', 'wp_die_xmlrpc_handler' ] as $hook ) {
			$this->assertSame( [ 1000 => [ 'WPVIP\\SSO\\Security\\sign_in_die_handler' ] ], $registered[ $hook ] ?? null, "{$hook}: the wrapper once, at 1000" );
		}

		$verify = $registered['wpsimplesaml_action_verify'] ?? [];
		$this->assertSame( [ 'WPVIP\\SSO\\Security\\screen_sign_in_response' ], $verify[1] ?? null, 'flag set first' );
		$this->assertSame( [ 'WPVIP\\SSO\\Security\\clear_sign_in_flags' ], $verify[ PHP_INT_MAX ] ?? null, 'flags cleared last' );
		$this->assertSame( PHP_INT_MAX, max( array_keys( $verify ) ), 'nothing runs after the clear' );
	}

	public function test_a_wp_error_on_a_verify_keeps_its_text_and_answers_400(): void {
		$seen    = [];
		$handler = self::recording_die_handler( $seen );
		$error   = new \WP_Error( 'invalid', 'Invalid request, did not receive a SAMLResponse to parse.' );

		$GLOBALS['vip_sso_sign_in_verify'] = true;
		self::audit_log_of( static fn() => call_user_func( sign_in_die_handler( $handler ), $error ) );

		$this->assertSame( $error, $seen[0], 'message passed through unchanged' );
		$this->assertSame( 'Invalid request, did not receive a SAMLResponse to parse.', $seen[0]->get_error_message() );
		$this->assertSame( 400, $seen[2]['response'] );
	}

	public function test_outside_the_verify_action_the_core_handler_is_returned_untouched(): void {
		$seen    = [];
		$handler = self::recording_die_handler( $seen );

		$this->assertSame( $handler, sign_in_die_handler( $handler ), 'Invalid SSO settings and every other die keep core behavior' );

		call_user_func( sign_in_die_handler( $handler ), 'Invalid SSO settings. Contact your administrator.' );
		$this->assertSame( [], $seen[2], 'no status added, so core defaults to 500' );
	}

	public function test_an_encrypted_verify_is_masked_exactly_as_before(): void {
		$seen    = [];
		$handler = self::recording_die_handler( $seen );

		$GLOBALS['vip_sso_sign_in_verify']    = true;
		$GLOBALS['vip_sso_encrypted_sign_in'] = true;

		call_user_func( sign_in_die_handler( $handler ), 'The Assertion of the Response is not signed and the SP requires it' );
		$this->assertSame( [ esc_html( refused_sign_in_message() ), '', [ 'response' => 400 ] ], $seen, 'uniform message on the encrypted path' );

		call_user_func( sign_in_die_handler( $handler ), 'This sign-in response has already been used. Start the login again.', '', [ 'response' => 403 ] );
		$this->assertSame( [ esc_html( refused_sign_in_message() ), '', [ 'response' => 400 ] ], $seen, 'encrypted path still masks every other die, as before' );

		call_user_func( sign_in_die_handler( $handler ), esc_html( refused_sign_in_message() ), '', [ 'response' => 400 ] );
		$this->assertSame( [ esc_html( refused_sign_in_message() ), '', [ 'response' => 400 ] ], $seen, 'the plugin\'s own refusal passes through' );
	}

	public function test_a_normal_sign_in_response_passes_the_transform_guard(): void {
		[ $idp_key, $idp_cert ]     = self::test_keypair();
		$GLOBALS['__saml_instance'] = $this->soap_auth( $idp_cert );
		$assertion                  = '<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_a" Version="2.0" IssueInstant="2026-09-28T00:00:00Z"><saml:Issuer>https://idp.example.com</saml:Issuer><saml:Subject><saml:NameID>jane@example.com</saml:NameID></saml:Subject></saml:Assertion>';
		$signed                     = \OneLogin\Saml2\Utils::addSign( $assertion, $idp_key, $idp_cert );
		$_POST['SAMLResponse']      = self::saml_response_with( preg_replace( '/^<\?xml[^>]*>\s*/', '', $signed ) );

		screen_sign_in_response();
		unset( $_POST['SAMLResponse'] );
		$this->addToAssertionCount( 1 );
	}

	public function test_a_soap_logout_request_signed_by_the_wrong_key_is_refused(): void {
		[ , $idp_cert ] = self::test_keypair();
		[ $wrong_key, $wrong_cert ] = self::test_keypair();
		$envelope = self::signed_soap_logout_request( $wrong_key, $wrong_cert );
		$auth = $this->soap_auth( $idp_cert ); // trusts the OTHER cert

		[ $status, $body ] = process_soap_logout( $auth, $envelope );

		$this->assertSame( 400, $status );
		$this->assertStringContainsString( 'soap:Fault', $body );
	}

	public function test_a_soap_logout_request_naming_an_unindexed_email_still_ends_that_account(): void {
		[ $idp_key, $idp_cert ] = self::test_keypair();
		$jane = new WP_User( 9, 'jane@example.com' );
		$GLOBALS['__wp_users']['jane@example.com'] = $jane;
		$GLOBALS['__wp_sessions'][9] = [ 'tok' => [ 'login' => 1 ] ];
		$envelope = self::signed_soap_logout_request( $idp_key, $idp_cert, 'jane@example.com' );
		$auth = $this->soap_auth( $idp_cert );

		[ $status ] = process_soap_logout( $auth, $envelope );

		$this->assertSame( 200, $status );
		$this->assertSame( [], $GLOBALS['__wp_sessions'][9] );
	}

	// --- forced SSO from the settings screen ------------

	/** What the chain answers: upstream at 10, VIP SSO at 20. */
	private function forced(): bool {
		vip_sso_test_force_chain();

		return (bool) apply_filters( 'wpsimplesaml_force', false );
	}

	public function test_a_site_forced_from_the_settings_screen_is_forced(): void {
		$GLOBALS['__wp_options']['sso_enabled'] = 'force';

		$this->assertTrue( $this->forced() );
	}

	public function test_a_proxied_request_does_not_lift_forced_sso(): void {
		$GLOBALS['__wp_options']['sso_enabled'] = 'force';
		$GLOBALS['__a8c_proxied']               = true;

		$this->assertFalse( vip_sso_test_upstream_force_filter(), 'sanity: upstream turns forced SSO off for a proxied request' );
		$this->assertTrue( $this->forced() );
	}

	public function test_the_debug_cookie_does_not_lift_forced_sso(): void {
		$GLOBALS['__wp_options']['sso_enabled'] = 'force';
		$GLOBALS['__wp_options']['sso_debug']   = 1;
		$_COOKIE['sso_debug']                   = 'force';

		$this->assertFalse( vip_sso_test_upstream_force_filter(), 'sanity: upstream turns forced SSO off for the debug cookie' );
		$this->assertTrue( $this->forced() );
	}

	public function test_a_site_that_is_not_forced_is_not_forced_for_any_request(): void {
		foreach ( [ '', 'link' ] as $status ) {
			$GLOBALS['__wp_options']['sso_enabled'] = $status;

			$this->assertFalse( $this->forced(), "status '{$status}'" );

			$GLOBALS['__a8c_proxied'] = true;
			$this->assertFalse( $this->forced(), "status '{$status}', proxied" );
			$GLOBALS['__a8c_proxied'] = false;
		}
	}

	public function test_an_incoming_true_forces_a_site_whose_saved_status_is_not_force(): void {
		$GLOBALS['__wp_options']['sso_enabled'] = 'link';
		$GLOBALS['__wp_options']['sso_debug']   = 1;
		$_COOKIE['sso_debug']                   = 'anything-but-force';

		$this->assertTrue( vip_sso_test_upstream_force_filter(), 'sanity: upstream forces SSO for this cookie' );
		$this->assertTrue( $this->forced(), 'a request can only add forcing, never remove it' );
	}

	public function test_a_site_filter_returning_true_at_priority_10_stays_forced(): void {
		$GLOBALS['__wp_options']['sso_enabled'] = '';
		vip_sso_test_force_chain( [ 10 => [ '__return_true' ] ] );

		$this->assertFalse( vip_sso_test_upstream_force_filter(), 'sanity: the saved status alone does not force' );
		$this->assertTrue( (bool) apply_filters( 'wpsimplesaml_force', false ) );

		$GLOBALS['__a8c_proxied'] = true;
		$this->assertTrue( (bool) apply_filters( 'wpsimplesaml_force', false ), 'and proxied' );
	}

	public function test_a_site_filter_returning_true_between_10_and_20_stays_forced(): void {
		$GLOBALS['__wp_options']['sso_enabled'] = 'link';
		vip_sso_test_force_chain( [ 15 => [ '__return_true' ] ] );

		$this->assertTrue( (bool) apply_filters( 'wpsimplesaml_force', false ) );
	}

	public function test_a_site_filter_returning_false_cannot_turn_off_a_site_forced_from_the_settings_screen(): void {
		$GLOBALS['__wp_options']['sso_enabled'] = 'force';
		vip_sso_test_force_chain( [ 15 => [ '__return_false' ] ] );

		$this->assertTrue( (bool) apply_filters( 'wpsimplesaml_force', false ) );
	}

	public function test_force_sso_returns_the_saved_status_when_the_incoming_value_is_false(): void {
		$GLOBALS['__wp_options']['sso_enabled'] = 'force';
		$this->assertTrue( force_sso( false ), 'saved force' );

		$GLOBALS['__wp_options']['sso_enabled'] = 'link';
		$this->assertFalse( force_sso( false ), 'saved not force' );
		$this->assertTrue( force_sso( true ), 'incoming true' );
	}

	public function test_env_and_the_kill_switch_still_beat_an_incoming_true(): void {
		putenv( 'VIP_SAML_FORCE=false' );
		$this->assertFalse( force_sso( true ), 'env false beats an incoming true' );

		putenv( 'VIP_SAML_FORCE=true' );
		$this->assertTrue( force_sso( false ), 'env true beats an incoming false' );

		putenv( 'VIP_SAML_KILL_SWITCH=true' );
		$this->assertFalse( force_sso( true ), 'the kill switch beats an incoming true' );
	}

	// --- VIP_SAML_FORCE parsing (red-team 0.8.0 V-05) ------

	/** @return array<string, array{0: string}> */
	public static function unreadable_force_values(): array {
		return [
			'empty'      => [ '' ],
			'spaces'     => [ '   ' ],
			'enabled'    => [ 'enabled' ],
			'typo'       => [ 'ture' ],
			'disabled'   => [ 'disabled' ],
			'two'        => [ '2' ],
			'null word'  => [ 'null' ],
		];
	}

	/**
	 * @dataProvider unreadable_force_values
	 */
	public function test_an_empty_or_unrecognized_force_value_keeps_a_site_forced_from_the_settings_screen( string $raw ): void {
		$GLOBALS['__wp_options']['sso_enabled'] = 'force';
		putenv( 'VIP_SAML_FORCE=' . $raw );

		$this->assertTrue( force_sso( false ), 'unreadable value, settings screen forces' );
		$this->assertTrue( $this->forced(), 'and through the filter chain, proxied or not' );

		$GLOBALS['__a8c_proxied'] = true;
		$this->assertTrue( $this->forced() );
	}

	/**
	 * @dataProvider unreadable_force_values
	 */
	public function test_an_empty_or_unrecognized_force_value_does_not_force_a_site_that_is_not_forced( string $raw ): void {
		$GLOBALS['__wp_options']['sso_enabled'] = 'link';
		putenv( 'VIP_SAML_FORCE=' . $raw );

		$this->assertFalse( force_sso( false ), 'ignored means as if unset, never forced by the typo' );
		$this->assertTrue( force_sso( true ), 'an incoming true is still kept' );
	}

	public function test_force_values_that_read_as_false_turn_forcing_off(): void {
		$GLOBALS['__wp_options']['sso_enabled'] = 'force';

		foreach ( [ 'false', '0', 'no', 'off', 'FALSE', ' Off ' ] as $raw ) {
			putenv( 'VIP_SAML_FORCE=' . $raw );
			$this->assertFalse( force_sso( true ), "'{$raw}' turns forcing off, as documented" );
		}
	}

	public function test_force_values_that_read_as_true_force_sso(): void {
		$GLOBALS['__wp_options']['sso_enabled'] = 'link';

		foreach ( [ 'true', '1', 'yes', 'on', 'TRUE', ' On ' ] as $raw ) {
			putenv( 'VIP_SAML_FORCE=' . $raw );
			$this->assertTrue( force_sso( false ), "'{$raw}' forces SSO" );
		}
	}

	/**
	 * One process per value: log_once() keeps its once-per-request state in
	 * a static.
	 *
	 * @dataProvider unreadable_force_values
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_an_ignored_force_value_writes_one_config_value_ignored_line_without_the_value( string $raw ): void {
		$GLOBALS['__wp_options']['sso_enabled'] = 'force';
		putenv( 'VIP_SAML_FORCE=' . $raw );

		$log      = tempnam( sys_get_temp_dir(), 'vip-sso-log' );
		$previous = ini_set( 'error_log', $log );
		try {
			force_sso( false );
			force_sso( false );
		} finally {
			ini_set( 'error_log', (string) $previous );
		}
		$lines = file( $log, FILE_IGNORE_NEW_LINES ) ?: [];
		unlink( $log );

		$ignored = array_values( array_filter( $lines, fn( $l ) => false !== strpos( $l, '"config_value_ignored"' ) ) );
		$this->assertCount( 1, $ignored, 'one line per request' );
		$this->assertStringContainsString( 'vip-sso audit {"event":"config_value_ignored","name":"VIP_SAML_FORCE"}', $ignored[0] );

		if ( '' !== trim( $raw ) ) {
			// Assert on the audit JSON only: error_log() prefixes a timestamp (2026 contains "2").
			$audit = array_map( fn( $l ) => (string) substr( $l, (int) strpos( $l, 'vip-sso audit ' ) ), $lines );
			$this->assertStringNotContainsString( $raw, implode( "\n", $audit ), 'the value itself is never logged' );
		}
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_a_recognized_force_value_writes_no_config_value_ignored_line(): void {
		$GLOBALS['__wp_options']['sso_enabled'] = 'force';

		$log      = tempnam( sys_get_temp_dir(), 'vip-sso-log' );
		$previous = ini_set( 'error_log', $log );
		try {
			foreach ( [ 'true', 'false', '0', 'on' ] as $raw ) {
				putenv( 'VIP_SAML_FORCE=' . $raw );
				force_sso( false );
			}
			putenv( 'VIP_SAML_FORCE' );
			force_sso( false );
		} finally {
			ini_set( 'error_log', (string) $previous );
		}
		$lines = file( $log, FILE_IGNORE_NEW_LINES ) ?: [];
		unlink( $log );

		$this->assertSame( [], array_values( array_filter( $lines, fn( $l ) => false !== strpos( $l, '"config_value_ignored"' ) ) ) );
	}

	public function test_network_mode_reads_the_network_option_and_a_single_site_the_site_option(): void {
		$GLOBALS['__wp_options']['sso_enabled']      = 'force';
		$GLOBALS['__wp_site_options']['sso_enabled'] = '';
		$this->assertTrue( force_sso( false ), 'single site: the site option' );

		$GLOBALS['__wp_filters']['wpsimplesaml_network_activated'][10][] = '__return_true';
		$this->assertFalse( force_sso( false ), 'network mode: the network option' );

		$GLOBALS['__wp_site_options']['sso_enabled'] = 'force';
		$GLOBALS['__wp_options']['sso_enabled']      = '';
		$this->assertTrue( force_sso( false ), 'network mode: forced from the network settings' );
	}

	public function test_forced_sso_costs_one_option_read(): void {
		$GLOBALS['__wp_options']['sso_enabled'] = 'force';
		$GLOBALS['__wp_option_reads']           = 0;

		force_sso( false );

		$this->assertSame( 1, $GLOBALS['__wp_option_reads'] );
	}

	public function test_an_incoming_true_needs_no_option_read(): void {
		$GLOBALS['__wp_option_reads'] = 0;

		$this->assertTrue( force_sso( true ) );
		$this->assertSame( 0, $GLOBALS['__wp_option_reads'] );
	}

	public function test_force_false_pinned_in_env_wins_for_a_proxied_request(): void {
		$GLOBALS['__wp_options']['sso_enabled'] = 'force';
		$GLOBALS['__a8c_proxied']               = true;
		putenv( 'VIP_SAML_FORCE=false' );

		$this->assertFalse( $this->forced() );
	}

	public function test_force_true_pinned_in_env_forces_whatever_the_request_looks_like(): void {
		putenv( 'VIP_SAML_FORCE=true' );

		$GLOBALS['__a8c_proxied'] = true;
		$this->assertTrue( $this->forced(), 'proxied' );

		$GLOBALS['__a8c_proxied']             = false;
		$GLOBALS['__wp_options']['sso_debug'] = 1;
		$_COOKIE['sso_debug']                 = 'force';
		$this->assertTrue( $this->forced(), 'debug cookie' );
	}

	public function test_force_from_the_vip_dashboard_decides_either_way(): void {
		$GLOBALS['__vip_env']['WPVIP_SSO_FORCE'] = 'false';
		$GLOBALS['__wp_options']['sso_enabled']  = 'force';
		$this->assertFalse( $this->forced(), 'Dashboard off beats the settings screen' );

		$GLOBALS['__vip_env']['WPVIP_SSO_FORCE'] = 'true';
		$GLOBALS['__wp_options']['sso_enabled']  = '';
		$GLOBALS['__a8c_proxied']                = true;
		$this->assertTrue( $this->forced(), 'Dashboard on, proxied' );
	}

	public function test_the_kill_switch_beats_a_site_forced_from_the_settings_screen(): void {
		$GLOBALS['__wp_options']['sso_enabled'] = 'force';
		putenv( 'VIP_SAML_KILL_SWITCH=true' );

		$this->assertFalse( $this->forced() );
	}

	public function test_application_passwords_and_xml_rpc_stay_closed_on_a_proxied_request(): void {
		$GLOBALS['__wp_options']['sso_enabled'] = 'force';
		$GLOBALS['__a8c_proxied']               = true;
		vip_sso_test_force_chain();

		$this->assertFalse( block_alt_auth_when_forced( true ) );
	}

	public function test_application_passwords_and_xml_rpc_stay_closed_with_the_debug_cookie(): void {
		$GLOBALS['__wp_options']['sso_enabled'] = 'force';
		$GLOBALS['__wp_options']['sso_debug']   = 1;
		$_COOKIE['sso_debug']                   = 'force';
		vip_sso_test_force_chain();

		$this->assertFalse( block_alt_auth_when_forced( true ) );
	}

	public function test_application_passwords_stay_open_when_a_proxied_site_is_not_forced(): void {
		$GLOBALS['__a8c_proxied'] = true;
		vip_sso_test_force_chain();

		$this->assertTrue( block_alt_auth_when_forced( true ) );
	}

	/**
	 * The two-factor refusal texts (TwoFactor\refusal_message()) are fixed text
	 * that names nothing, so the ACS shows them as written, never the generic
	 * masked message. Compared whole: a message that only starts with one is masked.
	 */
	public function test_the_two_factor_refusal_texts_are_disclosable(): void {
		foreach ( [ 'unenrolled', 'unavailable' ] as $reason ) {
			$text = \WPVIP\SSO\TwoFactor\refusal_message( $reason );

			$this->assertContains( $text, \WPVIP\SSO\Security\disclosable_sign_in_refusals(), $reason );
			$this->assertTrue( \WPVIP\SSO\Security\sign_in_refusal_is_disclosable( $text, false ), $reason );
			$this->assertTrue( \WPVIP\SSO\Security\sign_in_refusal_is_disclosable( '<p>' . esc_html( $text ) . '</p>', false ), $reason . ' as rendered' );
			$this->assertFalse( \WPVIP\SSO\Security\sign_in_refusal_is_disclosable( $text, true ), $reason . ': an encrypted response shows only the uniform refusal' );
			$this->assertFalse( \WPVIP\SSO\Security\sign_in_refusal_is_disclosable( $text . ' Extra detail.', false ), $reason . ': a message that only starts with it is masked' );
		}
	}
}
