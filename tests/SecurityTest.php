<?php

use PHPUnit\Framework\TestCase;

use function WPVIP\SSO\Security\allowed_hosts;
use function WPVIP\SSO\Security\force_sso;
use function WPVIP\SSO\Security\is_fresh_login;
use function WPVIP\SSO\Security\assertion_valid_until;
use function WPVIP\SSO\Security\has_unsafe_signature_transform;
use function WPVIP\SSO\Security\refuse_unsafe_response_transforms;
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

class SecurityTest extends TestCase {

	protected function tearDown(): void {
		putenv( 'VIP_SAML_ALLOWED_HOSTS' );
		unset( $_ENV['VIP_SAML_ALLOWED_HOSTS'] );
		putenv( 'VIP_SAML_KILL_SWITCH' );
		unset( $_ENV['VIP_SAML_KILL_SWITCH'] );
		$GLOBALS['__wp_current_user_id'] = 0;
		$GLOBALS['__wp_site_transients'] = [];
		$GLOBALS['__wp_option_rows']     = [];
		$GLOBALS['__saml_instance']      = false;
		$GLOBALS['__wp_session_token']   = '';
		$GLOBALS['__wp_sessions']        = [];
		unset( $GLOBALS['vip_simple_saml_authenticating'], $GLOBALS['vip_simple_saml_logout_session'], $GLOBALS['__wp_cookie_cleared'] );
		$GLOBALS['__wp_users']         = [];
		$GLOBALS['__wp_user_meta']     = [];
		$GLOBALS['__wp_status_header'] = null;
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
			$row = $GLOBALS['__wp_option_rows'][1][ '_transient_timeout_vip_sso_seen_' . md5( $id ) ];
			return (int) $row['value'] - time();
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
		$this->assertArrayNotHasKey( '_transient_timeout_vip_sso_seen_' . md5( '_forever' ), $GLOBALS['__wp_option_rows'][1] ?? [] );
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
		$row = $GLOBALS['__wp_option_rows'][1][ '_transient_timeout_vip_sso_seen_' . md5( '_late' ) ];
		$this->assertGreaterThan( $now + 300 + \OneLogin\Saml2\Constants::ALLOWED_CLOCK_DRIFT, (int) $row['value'], 'record outlives php-saml acceptance' );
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
	// --- NameID persistent index ---

	public function test_a_saml_sign_in_indexes_its_nameid(): void {
		$this->saml_instance( '_x', time() + 300 );
		$GLOBALS['vip_simple_saml_authenticating'] = true;

		index_name_id( 'cookie', 0, 0, 42 );

		$this->assertSame(
			name_id_hash( 'jane@example.com', 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress' ),
			get_user_meta( 42, '_vip_saml_name_id_hash', true )
		);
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
		update_user_meta( 5, '_vip_saml_name_id_hash', name_id_hash( 'opaque-id-1', 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress' ) );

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
	private static function signed_soap_logout_request( string $key, string $cert, string $name_id = 'jane@example.com' ): string {
		$id     = '_req-' . bin2hex( random_bytes( 8 ) );
		$xml    = '<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="' . $id . '" Version="2.0" IssueInstant="' . gmdate( 'Y-m-d\TH:i:s\Z' ) . '"><saml:Issuer>https://idp.example.com</saml:Issuer><saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">' . $name_id . '</saml:NameID></samlp:LogoutRequest>';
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
		$this->assertStringContainsString( 'signature transform', $body );
		$this->assertLessThan( 1.0, microtime( true ) - $start, 'refused before the quadratic transform ran' );
	}

	private static function saml_response_with( string $assertion ): string {
		return base64_encode( '<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_resp" Version="2.0" IssueInstant="' . gmdate( 'Y-m-d\TH:i:s\Z' ) . '" Destination="https://sp.example.com/sso/verify/"><saml:Issuer>https://idp.example.com</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>' . $assertion . '</samlp:Response>' );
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
			refuse_unsafe_response_transforms();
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
		[ , $idp_cert ]       = self::test_keypair();
		[ $sp_key, $sp_cert ] = self::test_keypair();

		$assertion = new DOMDocument();
		$assertion->loadXML( self::xpath_assertion() );
		$session = new \RobRichards\XMLSecLibs\XMLSecurityKey( \RobRichards\XMLSecLibs\XMLSecurityKey::AES128_CBC );
		$session->generateSessionKey();
		$transport = new \RobRichards\XMLSecLibs\XMLSecurityKey( \RobRichards\XMLSecLibs\XMLSecurityKey::RSA_OAEP_MGF1P, [ 'type' => 'public' ] );
		$transport->loadKey( $sp_cert, false, true );
		$enc = new \RobRichards\XMLSecLibs\XMLSecEnc();
		$enc->setNode( $assertion->documentElement );
		$enc->type = \RobRichards\XMLSecLibs\XMLSecEnc::Element;
		$enc->encryptKey( $transport, $session );
		$enc_node  = $enc->encryptNode( $session, false );
		$encrypted = $enc_node->ownerDocument->saveXML( $enc_node );

		$this->assertStringNotContainsString( self::XPATH, $encrypted, 'the transform is not visible in the outer XML' );

		$GLOBALS['__saml_instance'] = $this->soap_auth( $idp_cert, $sp_key, $sp_cert );
		$_POST['SAMLResponse']      = self::saml_response_with( '<saml:EncryptedAssertion>' . $encrypted . '</saml:EncryptedAssertion>' );

		try {
			$this->expectException( RuntimeException::class );
			$this->expectExceptionCode( 400 );
			refuse_unsafe_response_transforms();
		} finally {
			unset( $_POST['SAMLResponse'] );
		}
	}

	public function test_a_normal_sign_in_response_passes_the_transform_guard(): void {
		[ $idp_key, $idp_cert ]     = self::test_keypair();
		$GLOBALS['__saml_instance'] = $this->soap_auth( $idp_cert );
		$assertion                  = '<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_a" Version="2.0" IssueInstant="2026-09-28T00:00:00Z"><saml:Issuer>https://idp.example.com</saml:Issuer><saml:Subject><saml:NameID>jane@example.com</saml:NameID></saml:Subject></saml:Assertion>';
		$signed                     = \OneLogin\Saml2\Utils::addSign( $assertion, $idp_key, $idp_cert );
		$_POST['SAMLResponse']      = self::saml_response_with( preg_replace( '/^<\?xml[^>]*>\s*/', '', $signed ) );

		refuse_unsafe_response_transforms();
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
}
