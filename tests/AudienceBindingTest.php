<?php
/**
 * Every accepted sign-in assertion is bound to this SP and this ACS
 * (PA-vip-sso-038, review item I-8; src/audience-binding.php).
 *
 * The fixtures are genuine assertions, signed (and for the encrypted cases
 * encrypted) with throwaway keys this test generates, that simply leave out
 * an AudienceRestriction or a Recipient. Nothing is tampered with: each one
 * first passes real php-saml Auth::processResponse() under the settings
 * Config\harden() builds, which is the precondition the gap needs, and then
 * meets require_assertion_binding() on the same php-saml instance, as
 * upstream's get_or_create_wp_user() would hand it over.
 *
 * "No user is signed in or created" is proved structurally: the refusal
 * ends the `wpsimplesaml_match_user` chain at priority 2, so a canary at
 * replay protection's priority (5) never runs, and upstream's own lookup and
 * creation (after the filter returns) are never reached.
 */

use OneLogin\Saml2\Auth;
use OneLogin\Saml2\Utils;
use PHPUnit\Framework\TestCase;
use RobRichards\XMLSecLibs\XMLSecEnc;
use RobRichards\XMLSecLibs\XMLSecurityDSig;
use RobRichards\XMLSecLibs\XMLSecurityKey;

use function WPVIP\SSO\Config\harden;
use function WPVIP\SSO\Preflight\check_crypto_posture;
use function WPVIP\SSO\Security\allows_missing_audience;
use function WPVIP\SSO\Security\assertion_binding_findings;
use function WPVIP\SSO\Security\refused_sign_in_message;
use function WPVIP\SSO\Security\require_assertion_binding;
use function WPVIP\SSO\Security\sign_in_refusal_code;

class AudienceBindingTest extends TestCase {

	private const SP  = 'https://sp.test/';
	private const ACS = 'https://sp.test/sso/verify/';
	private const IDP = 'https://idp.test/realm';
	private const NS  = 'xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"';

	/** @var array<string, array{0: string, 1: string}> Throwaway keypairs, generated once per run. */
	private static array $keys = [];

	private array $server_backup = [];

	protected function setUp(): void {
		$this->server_backup    = $_SERVER;
		$_SERVER['HTTP_HOST']   = 'sp.test';
		$_SERVER['HTTPS']       = 'on';
		$_SERVER['SERVER_PORT'] = '443';
		$_SERVER['REQUEST_URI'] = '/sso/verify/';
		Utils::setBaseURL( null );
		$GLOBALS['__saml_instance'] = false;
	}

	protected function tearDown(): void {
		$_SERVER = $this->server_backup;
		Utils::setBaseURL( null );
		unset( $_POST['SAMLResponse'], $GLOBALS['__wp_filters']['wpsimplesaml_match_user'], $GLOBALS['__wp_filters']['vip_simple_saml_config_source'] );
		$GLOBALS['__saml_instance'] = false;
		$GLOBALS['__vip_env']       = [];
		putenv( 'VIP_SAML_ALLOW_MISSING_AUDIENCE' );
		putenv( 'WPVIP_SSO_ALLOW_MISSING_AUDIENCE' );
	}

	// --- Fixtures ---

	private static function keypair( string $name ): array {
		if ( ! isset( self::$keys[ $name ] ) ) {
			$pkey = openssl_pkey_new( [ 'private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA ] );
			$x509 = openssl_csr_sign( openssl_csr_new( [ 'CN' => 'unit-test-' . $name ], $pkey ), null, $pkey, 2 );
			openssl_x509_export( $x509, $cert );
			openssl_pkey_export( $pkey, $key );
			self::$keys[ $name ] = [ $key, $cert ];
		}

		return self::$keys[ $name ];
	}

	/** php-saml settings as the pipeline builds them; with the SP keypair when $encrypted. */
	private static function settings( bool $encrypted = false ): array {
		$sp = [
			'entityId'                 => self::SP,
			'assertionConsumerService' => [ 'url' => self::ACS ],
			'singleLogoutService'      => [ 'url' => 'https://sp.test/sso/sls' ],
		];

		if ( $encrypted ) {
			[ $sp['privateKey'], $sp['x509cert'] ] = self::keypair( 'sp' );
		}

		return harden( [
			'sp'  => $sp,
			'idp' => [
				'entityId'            => self::IDP,
				'singleSignOnService' => [ 'url' => 'https://idp.test/sso' ],
				'x509cert'            => self::keypair( 'idp' )[1],
			],
		] );
	}

	/**
	 * A Keycloak-shaped assertion. $audience and $recipient choose what it
	 * carries: null leaves the element (or attribute) out entirely.
	 *
	 * @param string|null $audience   AudienceRestriction XML, or null for none.
	 * @param string|null $recipient  Recipient attribute value, or null for none.
	 * @param string      $extra_scd  More SubjectConfirmation XML after the first.
	 */
	private static function assertion( ?string $audience, ?string $recipient, string $extra_scd = '' ): string {
		$now   = gmdate( 'Y-m-d\TH:i:s\Z' );
		$later = gmdate( 'Y-m-d\TH:i:s\Z', time() + 300 );
		$rcpt  = null === $recipient ? '' : ' Recipient="' . $recipient . '"';

		return '<saml:Assertion ' . self::NS . ' ID="_a' . bin2hex( random_bytes( 6 ) ) . '" Version="2.0" IssueInstant="' . $now . '">'
			. '<saml:Issuer>' . self::IDP . '</saml:Issuer>'
			. '<saml:Subject><saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">jane@corp.test</saml:NameID>'
			. '<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData NotOnOrAfter="' . $later . '"' . $rcpt . '/></saml:SubjectConfirmation>'
			. $extra_scd
			. '</saml:Subject>'
			. '<saml:Conditions NotBefore="' . $now . '" NotOnOrAfter="' . $later . '">' . ( $audience ?? '' ) . '</saml:Conditions>'
			. '<saml:AuthnStatement AuthnInstant="' . $now . '" SessionIndex="s1"><saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:Password</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement>'
			. '</saml:Assertion>';
	}

	private static function restriction( string ...$audiences ): string {
		$xml = '';
		foreach ( $audiences as $audience ) {
			$xml .= '<saml:Audience>' . $audience . '</saml:Audience>';
		}
		return '<saml:AudienceRestriction>' . $xml . '</saml:AudienceRestriction>';
	}

	/** Sign an assertion the way an IdP does: enveloped, ds:Signature after saml:Issuer. */
	private static function sign_assertion( string $xml ): string {
		$doc = new DOMDocument();
		$doc->loadXML( $xml );
		$root = $doc->documentElement;

		$dsig = new XMLSecurityDSig();
		$dsig->setCanonicalMethod( XMLSecurityDSig::EXC_C14N );
		$dsig->addReference( $root, XMLSecurityDSig::SHA256, [ 'http://www.w3.org/2000/09/xmldsig#enveloped-signature', XMLSecurityDSig::EXC_C14N ], [ 'id_name' => 'ID', 'overwrite' => false ] );

		[ $key, $cert ] = self::keypair( 'idp' );
		$private        = new XMLSecurityKey( XMLSecurityKey::RSA_SHA256, [ 'type' => 'private' ] );
		$private->loadKey( $key );
		$dsig->sign( $private );
		$dsig->add509Cert( $cert, true );
		$dsig->insertSignature( $root, $root->firstChild->nextSibling );

		return $doc->saveXML( $root );
	}

	/** Genuinely encrypt a signed assertion to the SP certificate: AES-256-GCM, RSA-OAEP. */
	private static function encrypt_assertion( string $xml ): string {
		$doc = new DOMDocument();
		$doc->loadXML( $xml );
		$session = new XMLSecurityKey( XMLSecurityKey::AES256_GCM );
		$session->generateSessionKey();
		$transport = new XMLSecurityKey( XMLSecurityKey::RSA_OAEP_MGF1P, [ 'type' => 'public' ] );
		$transport->loadKey( self::keypair( 'sp' )[1], false, true );
		$enc = new XMLSecEnc();
		$enc->setNode( $doc->documentElement );
		$enc->type = XMLSecEnc::Element;
		$enc->encryptKey( $transport, $session );
		$node = $enc->encryptNode( $session, false );

		return '<saml:EncryptedAssertion>' . $node->ownerDocument->saveXML( $node ) . '</saml:EncryptedAssertion>';
	}

	private static function response( string $inner ): string {
		return '<samlp:Response ' . self::NS . ' ID="_r' . bin2hex( random_bytes( 6 ) ) . '" Version="2.0" IssueInstant="' . gmdate( 'Y-m-d\TH:i:s\Z' ) . '" Destination="' . self::ACS . '">'
			. '<saml:Issuer>' . self::IDP . '</saml:Issuer>'
			. '<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>'
			. $inner
			. '</samlp:Response>';
	}

	/** Run real php-saml over the response, as upstream's process_response() does; return the Auth. */
	private static function processed( string $assertion_xml, bool $encrypted = false ): Auth {
		$signed = self::sign_assertion( $assertion_xml );
		$auth   = new Auth( self::settings( $encrypted ) );

		$_POST['SAMLResponse'] = base64_encode( self::response( $encrypted ? self::encrypt_assertion( $signed ) : $signed ) );
		$auth->processResponse();
		unset( $_POST['SAMLResponse'] );

		return $auth;
	}

	/** Precondition: php-saml accepted it, so whatever refuses next is this ticket's check. */
	private function accepted_by_php_saml( Auth $auth ): Auth {
		$this->assertSame( [], $auth->getErrors(), 'php-saml accepts it: ' . $auth->getLastErrorReason() );
		$this->assertTrue( $auth->isAuthenticated() );

		return $auth;
	}

	/**
	 * Apply the `wpsimplesaml_match_user` chain as upstream does, with the
	 * check at its registered priority and a canary standing in for replay
	 * protection (5) and everything after it.
	 *
	 * @return array{0: int|null, 1: string, 2: string, 3: int} status (null: no refusal), message, audit log, canary runs.
	 */
	private function sign_in( Auth $auth ): array {
		$GLOBALS['__saml_instance'] = $auth;
		$canary                     = 0;
		$GLOBALS['__wp_filters']['wpsimplesaml_match_user'] = [
			2 => [ 'WPVIP\\SSO\\Security\\require_assertion_binding' ],
			5 => [ static function ( $user ) use ( &$canary ) {
				$canary++;
				return $user;
			} ],
		];

		$status  = null;
		$message = '';
		$log     = self::audit_log_of( static function () use ( &$status, &$message ) {
			try {
				apply_filters( 'wpsimplesaml_match_user', null, 'jane@corp.test', [], 'jane@corp.test' );
			} catch ( RuntimeException $e ) {
				$status  = $e->getCode();
				$message = $e->getMessage();
			}
		} );

		return [ $status, $message, $log, $canary ];
	}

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

	private function assert_refused( Auth $auth, string $reason ): void {
		[ $status, $message, $log, $canary ] = $this->sign_in( $auth );

		$this->assertSame( 400, $status, 'HTTP 400' );
		$this->assertSame( esc_html( refused_sign_in_message() ), $message, 'the uniform sign-in message' );
		$this->assertStringContainsString( '"event":"sign_in_response_refused","reason":"' . $reason . '"', $log );
		$this->assertSame( 1, substr_count( $log, 'vip-sso audit' ), 'one audit line' );
		$this->assertSame( 0, $canary, 'nothing after the check runs: no replay record, no account matched or created' );
	}

	// --- Expected Output ---

	/** Given a normal (Keycloak-shaped) sign-in: unchanged success. */
	public function test_an_assertion_with_audience_and_recipient_signs_in_unchanged(): void {
		$auth = $this->accepted_by_php_saml( self::processed( self::assertion( self::restriction( self::SP ), self::ACS ) ) );

		[ $status, , $log, $canary ] = $this->sign_in( $auth );

		$this->assertNull( $status, 'not refused' );
		$this->assertSame( '', $log, 'no audit line' );
		$this->assertSame( 1, $canary, 'the chain continues' );

		$user = new WP_User( 7, 'jane@corp.test' );
		$GLOBALS['__saml_instance'] = $auth;
		$this->assertSame( $user, require_assertion_binding( $user, 'jane@corp.test', [], 'jane@corp.test' ), 'a resolved user passes through' );
		$this->assertNull( require_assertion_binding( null ), 'null stays null for upstream to match' );
	}

	/** Given a validly signed assertion with no saml:AudienceRestriction: 400, missing_audience. */
	public function test_an_assertion_with_no_audience_restriction_is_refused(): void {
		$auth = $this->accepted_by_php_saml( self::processed( self::assertion( null, self::ACS ) ) );

		$this->assert_refused( $auth, 'missing_audience' );
	}

	/** An AudienceRestriction with only empty Audience values is no audience, as php-saml reads it. */
	public function test_an_audience_restriction_with_only_empty_audiences_is_missing_audience(): void {
		$auth = $this->accepted_by_php_saml( self::processed( self::assertion( self::restriction( '  ' ), self::ACS ) ) );

		$this->assert_refused( $auth, 'missing_audience' );
	}

	/** Given Audience values that do not include this SP's entityId: php-saml still refuses, reason recorded. */
	public function test_an_audience_naming_another_sp_is_still_refused_by_php_saml(): void {
		$auth = self::processed( self::assertion( self::restriction( 'https://other-sp.test/' ), self::ACS ) );

		$this->assertFalse( $auth->isAuthenticated(), 'php-saml refuses it before any account step' );
		$this->assertSame( [ 'invalid_response' ], $auth->getErrors() );

		$GLOBALS['__saml_instance'] = $auth;
		$upstream_message           = 'Error: Could not parse the authentication response, please forward this error to your administrator: "invalid_response" ("' . $auth->getLastErrorReason() . '")';
		$this->assertSame( 'wrong_audience', sign_in_refusal_code( $upstream_message )['error'], 'the audit line records it by name' );
	}

	/**
	 * php-saml reads every AudienceRestriction as one list; SAML requires
	 * each to hold. A second restriction that leaves this SP out is refused
	 * here, even though php-saml accepted the union.
	 */
	public function test_every_audience_restriction_must_name_this_sp(): void {
		$auth = $this->accepted_by_php_saml( self::processed( self::assertion( self::restriction( self::SP ) . self::restriction( 'https://other-sp.test/' ), self::ACS ) ) );

		$this->assert_refused( $auth, 'wrong_audience' );
	}

	/** Given a validly signed assertion whose bearer SubjectConfirmationData has no Recipient: 400, missing_recipient. */
	public function test_an_assertion_with_no_bearer_recipient_is_refused(): void {
		$auth = $this->accepted_by_php_saml( self::processed( self::assertion( self::restriction( self::SP ), null ) ) );

		$this->assert_refused( $auth, 'missing_recipient' );
	}

	/** An empty Recipient is skipped by php-saml's comparison, so it counts as missing. */
	public function test_an_empty_recipient_is_missing_recipient(): void {
		$auth = $this->accepted_by_php_saml( self::processed( self::assertion( self::restriction( self::SP ), '' ) ) );

		$this->assert_refused( $auth, 'missing_recipient' );
	}

	/** php-saml takes the first still-valid bearer confirmation; any one without a Recipient could be it. */
	public function test_a_second_bearer_confirmation_without_recipient_is_refused(): void {
		$later  = gmdate( 'Y-m-d\TH:i:s\Z', time() + 300 );
		$second = '<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData NotOnOrAfter="' . $later . '"/></saml:SubjectConfirmation>';
		$auth   = $this->accepted_by_php_saml( self::processed( self::assertion( self::restriction( self::SP ), self::ACS, $second ) ) );

		$this->assert_refused( $auth, 'missing_recipient' );
	}

	/** A non-bearer confirmation is not one php-saml accepts for sign-in, so it needs no Recipient. */
	public function test_a_non_bearer_confirmation_needs_no_recipient(): void {
		$hok  = '<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:holder-of-key"><saml:SubjectConfirmationData/></saml:SubjectConfirmation>';
		$auth = $this->accepted_by_php_saml( self::processed( self::assertion( self::restriction( self::SP ), self::ACS, $hok ) ) );

		[ $status, , $log ] = $this->sign_in( $auth );

		$this->assertNull( $status );
		$this->assertSame( '', $log );
	}

	/** PA-vip-sso-051: php-saml accepts a Recipient that merely contains the ACS URL; the exact check refuses it. */
	public function test_a_recipient_that_only_contains_the_acs_url_is_refused(): void {
		foreach ( [
			'suffix added' => self::ACS . '?next=elsewhere',
			'prefix added' => 'https://other.test/?r=' . self::ACS,
			'slash plus text' => self::ACS . '/extra',
			'two slashes' => self::ACS . '//',
			'slash then query' => self::ACS . '/?next=elsewhere',
			'query string' => self::ACS . '?',
		] as $label => $recipient ) {
			$auth = $this->accepted_by_php_saml( self::processed( self::assertion( self::restriction( self::SP ), $recipient ) ) );

			$this->assert_refused( $auth, 'recipient_mismatch' );
			$this->assertNotSame( '', $label );
		}
	}

	/** Given a Recipient equal to the ACS URL: accepted as before, no audit line. */
	public function test_a_recipient_equal_to_the_acs_url_is_accepted(): void {
		$auth = $this->accepted_by_php_saml( self::processed( self::assertion( self::restriction( self::SP ), self::ACS ) ) );

		[ $status, , $log ] = $this->sign_in( $auth );

		$this->assertNull( $status );
		$this->assertSame( '', $log );
	}

	/**
	 * G-02: the real ACS URL has no trailing slash; an IdP that stores it with
	 * one is pointing at the same endpoint, so the exact URL and the URL plus
	 * one slash are accepted.
	 */
	public function test_a_recipient_with_one_trailing_slash_is_accepted(): void {
		$acs = 'https://sp.test/sso/verify';

		foreach ( [ $acs, $acs . '/' ] as $recipient ) {
			$xml = self::response( self::assertion( self::restriction( self::SP ), $recipient ) );

			$this->assertSame( [], assertion_binding_findings( $xml, self::SP, $acs ), $recipient );
		}
	}

	/** G-02: anything past the one slash, or any other change, is still refused. */
	public function test_a_recipient_with_more_than_one_trailing_slash_is_refused(): void {
		$acs = 'https://sp.test/sso/verify';

		foreach ( [
			'two slashes'      => $acs . '//',
			'slash then text'  => $acs . '/extra',
			'slash then query' => $acs . '/?next=elsewhere',
			'query string'     => $acs . '?next=elsewhere',
			'bare query mark'  => $acs . '?',
			'text'             => $acs . 'x',
			'prefix'           => 'https://other.test/?r=' . $acs . '/',
			'shorter'          => 'https://sp.test/sso',
		] as $label => $recipient ) {
			$xml = self::response( self::assertion( self::restriction( self::SP ), $recipient ) );

			$this->assertSame( [ 'recipient_mismatch' ], assertion_binding_findings( $xml, self::SP, $acs ), $label );
		}
	}

	/** Every bearer confirmation php-saml could pick must carry the exact ACS URL, not just the first. */
	public function test_a_second_bearer_confirmation_with_a_longer_recipient_is_refused(): void {
		$later  = gmdate( 'Y-m-d\TH:i:s\Z', time() + 300 );
		$second = '<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData NotOnOrAfter="' . $later . '" Recipient="' . self::ACS . 'x"/></saml:SubjectConfirmation>';
		$auth   = $this->accepted_by_php_saml( self::processed( self::assertion( self::restriction( self::SP ), self::ACS, $second ) ) );

		$this->assert_refused( $auth, 'recipient_mismatch' );
	}

	/**
	 * Cross-site delegation: the response is verified for the site that
	 * consumes it, so the Recipient is compared with that site's ACS URL (the
	 * ACS of the php-saml instance that processed it), not with another site's.
	 */
	public function test_delegation_compares_the_recipient_with_the_consuming_sites_acs_url(): void {
		$consuming = 'https://sub.sp.test/sso/verify/';
		$xml       = self::response( self::assertion( self::restriction( self::SP ), $consuming ) );

		$this->assertSame( [], assertion_binding_findings( $xml, self::SP, $consuming ), 'delegated sign-in still succeeds' );
		$this->assertSame( [ 'recipient_mismatch' ], assertion_binding_findings( $xml, self::SP, self::ACS ), "another site's ACS URL does not match" );
		$this->assertSame( [], assertion_binding_findings( $xml, self::SP ), 'no ACS URL given: no comparison (pure helper only)' );
	}

	/** Escape hatch: a missing Recipient behaves as 0.8.0; a present but unequal one is still refused. */
	public function test_the_escape_hatch_does_not_tolerate_an_unequal_recipient(): void {
		putenv( 'VIP_SAML_ALLOW_MISSING_AUDIENCE=true' );

		$auth = $this->accepted_by_php_saml( self::processed( self::assertion( self::restriction( self::SP ), null ) ) );
		[ $status, , $log ] = $this->sign_in( $auth );
		$this->assertNull( $status, 'missing Recipient still tolerated' );
		$this->assertStringContainsString( '"reason":"missing_recipient_allowed"', $log );

		$auth = $this->accepted_by_php_saml( self::processed( self::assertion( self::restriction( self::SP ), self::ACS . '?x=1' ) ) );
		$this->assert_refused( $auth, 'recipient_mismatch' );
	}

	/** Both missing: the audience is reported first. */
	public function test_an_assertion_missing_both_is_refused_as_missing_audience(): void {
		$auth = $this->accepted_by_php_saml( self::processed( self::assertion( null, null ) ) );

		$this->assert_refused( $auth, 'missing_audience' );
	}

	/**
	 * The AC's hook question: in php-saml 3.8.2 getLastResponseXML() returns
	 * the decrypted document after processResponse(), so the check reads the
	 * assertion php-saml validated, not the ciphertext.
	 */
	public function test_php_saml_hands_over_the_decrypted_document(): void {
		$auth = $this->accepted_by_php_saml( self::processed( self::assertion( self::restriction( self::SP ), self::ACS ), true ) );
		$xml  = (string) $auth->getLastResponseXML();

		$this->assertStringNotContainsString( 'EncryptedAssertion', $xml );
		$this->assertStringContainsString( '<saml:Audience>' . self::SP . '</saml:Audience>', $xml );
		$this->assertSame( [], assertion_binding_findings( $xml, self::SP ) );

		[ $status, , $log, $canary ] = $this->sign_in( $auth );
		$this->assertNull( $status, 'an encrypted Keycloak-shaped sign-in is unchanged' );
		$this->assertSame( '', $log );
		$this->assertSame( 1, $canary );
	}

	/** Given an encrypted assertion missing either element: the same refusal. */
	public function test_an_encrypted_assertion_missing_either_element_is_refused(): void {
		foreach ( [
			'missing_audience'  => self::assertion( null, self::ACS ),
			'missing_recipient' => self::assertion( self::restriction( self::SP ), null ),
		] as $reason => $assertion ) {
			$auth = $this->accepted_by_php_saml( self::processed( $assertion, true ) );
			$this->assert_refused( $auth, $reason );
		}
	}

	/** Given the escape hatch: the missing element is tolerated, with a warning line every time. */
	public function test_the_escape_hatch_tolerates_a_missing_element_and_warns_each_time(): void {
		foreach ( [ 'VIP_SAML_ALLOW_MISSING_AUDIENCE=true', 'WPVIP_SSO_ALLOW_MISSING_AUDIENCE=1' ] as $setting ) {
			putenv( $setting );
			$this->assertTrue( allows_missing_audience(), $setting );

			foreach ( [
				'missing_audience'  => self::assertion( null, self::ACS ),
				'missing_recipient' => self::assertion( self::restriction( self::SP ), null ),
			] as $reason => $assertion ) {
				foreach ( [ 1, 2 ] as $attempt ) {
					$auth = $this->accepted_by_php_saml( self::processed( $assertion ) );

					[ $status, , $log, $canary ] = $this->sign_in( $auth );

					$this->assertNull( $status, "{$setting} {$reason} #{$attempt}: tolerated" );
					$this->assertSame( 1, $canary, 'the chain continues' );
					$this->assertStringContainsString( '"event":"sign_in_response_warning","reason":"' . $reason . '_allowed"', $log, "{$setting} {$reason} #{$attempt}: warned" );
					$this->assertSame( 1, substr_count( $log, 'vip-sso audit' ) );
				}
			}

			putenv( explode( '=', $setting )[0] );
		}

		putenv( 'VIP_SAML_ALLOW_MISSING_AUDIENCE=true' );
		$auth = $this->accepted_by_php_saml( self::processed( self::assertion( null, null ) ) );
		[ $status, , $log ] = $this->sign_in( $auth );
		$this->assertNull( $status );
		$this->assertSame( 2, substr_count( $log, 'sign_in_response_warning' ), 'one warning per missing element' );
	}

	/** The escape hatch never tolerates an audience that names another SP. */
	public function test_the_escape_hatch_does_not_tolerate_a_wrong_audience(): void {
		putenv( 'VIP_SAML_ALLOW_MISSING_AUDIENCE=true' );
		$auth = $this->accepted_by_php_saml( self::processed( self::assertion( self::restriction( self::SP ) . self::restriction( 'https://other-sp.test/' ), self::ACS ) ) );

		$this->assert_refused( $auth, 'wrong_audience' );
	}

	/** On only for exactly true or 1. */
	public function test_the_escape_hatch_is_off_unless_exactly_true(): void {
		$this->assertFalse( allows_missing_audience(), 'off by default' );

		foreach ( [ 'yes', 'on', 'enabled', 'false', '0', '' ] as $value ) {
			putenv( 'VIP_SAML_ALLOW_MISSING_AUDIENCE=' . $value );
			$this->assertFalse( allows_missing_audience(), var_export( $value, true ) );
		}

		foreach ( [ 'true', 'TRUE', ' True ', '1' ] as $value ) {
			putenv( 'VIP_SAML_ALLOW_MISSING_AUDIENCE=' . $value );
			$this->assertTrue( allows_missing_audience(), var_export( $value, true ) );
		}
	}

	/** A config source cannot supply the escape hatch. */
	public function test_a_config_source_cannot_turn_the_escape_hatch_on(): void {
		$asked = [];
		add_filter( 'vip_simple_saml_config_source', static function ( $value, $name ) use ( &$asked ) {
			$asked[] = $name;
			return 'VIP_SAML_ALLOW_MISSING_AUDIENCE' === $name ? true : $value;
		}, 10 );

		$this->assertFalse( allows_missing_audience() );
		$this->assertNotContains( 'VIP_SAML_ALLOW_MISSING_AUDIENCE', $asked, 'env() never asks the filter' );

		$auth = $this->accepted_by_php_saml( self::processed( self::assertion( null, self::ACS ) ) );
		$this->assert_refused( $auth, 'missing_audience' );
	}

	/** Cannot read the assertion: refused, and the escape hatch does not change that. */
	public function test_no_readable_assertion_fails_closed(): void {
		putenv( 'VIP_SAML_ALLOW_MISSING_AUDIENCE=true' );

		$GLOBALS['__saml_instance'] = false;
		$status                     = null;
		$log                        = self::audit_log_of( static function () use ( &$status ) {
			try {
				require_assertion_binding( null );
			} catch ( RuntimeException $e ) {
				$status = $e->getCode();
			}
		} );
		$this->assertSame( 400, $status, 'refused with no php-saml instance' );
		$this->assertStringContainsString( '"reason":"assertion_unreadable"', $log );

		$this->assertSame( [ 'assertion_unreadable' ], assertion_binding_findings( '', self::SP ) );
		$this->assertSame( [ 'assertion_unreadable' ], assertion_binding_findings( '<not-xml', self::SP ) );
		$this->assertSame( [ 'assertion_unreadable' ], assertion_binding_findings( self::response( '' ), self::SP ), 'no assertion' );
	}

	// --- Wiring ---

	/** Registered on wpsimplesaml_match_user ahead of replay protection, with four arguments. */
	public function test_registered_ahead_of_replay_protection(): void {
		$src = (string) file_get_contents( dirname( __DIR__ ) . '/src/namespace.php' );

		$this->assertStringContainsString( "add_filter( 'wpsimplesaml_match_user', __NAMESPACE__ . '\\\\Security\\\\require_assertion_binding', 2, 4 );", $src );
		$this->assertStringContainsString( "add_filter( 'wpsimplesaml_match_user', __NAMESPACE__ . '\\\\Security\\\\reject_replayed_assertion', 5, 4 );", $src );
		$this->assertStringContainsString( "require_once __DIR__ . '/src/audience-binding.php';", (string) file_get_contents( dirname( __DIR__ ) . '/vip-sso.php' ) );
	}

	/** Deliverable through VIP_SSO_CONFIG and the platform integration, like the CBC escape hatch. */
	public function test_the_escape_hatch_is_deliverable_but_never_sourced(): void {
		$this->assertSame( 'allow_missing_audience', \WPVIP\SSO\config_key_map()['VIP_SAML_ALLOW_MISSING_AUDIENCE'] ?? null );
		$this->assertNull( \WPVIP\SSO\config_source_value( 'VIP_SAML_ALLOW_MISSING_AUDIENCE' ) );
	}

	/** Preflight reports the escape hatch and warns while it is on, with the fix. */
	public function test_preflight_flags_the_escape_hatch(): void {
		$settings = new \OneLogin\Saml2\Settings( self::settings(), false );

		$check = check_crypto_posture( $settings );
		$this->assertFalse( $check['detail']['allow_missing_audience'] );
		$this->assertSame( 'pass', $check['status'] );

		putenv( 'WPVIP_SSO_ALLOW_MISSING_AUDIENCE=true' );
		$check = check_crypto_posture( $settings );
		$this->assertTrue( $check['detail']['allow_missing_audience'] );
		$this->assertSame( 'warn', $check['status'] );
		$this->assertStringContainsString( 'VIP_SAML_ALLOW_MISSING_AUDIENCE is on', $check['message'] );
		$this->assertStringContainsString( 'always send an AudienceRestriction with this SP entity ID and a Recipient with this ACS URL', $check['message'] );
	}
}
