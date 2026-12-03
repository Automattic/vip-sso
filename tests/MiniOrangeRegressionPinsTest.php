<?php
/**
 * MiniOrange regression pins (PA-vip-sso-179, 0.15.0 plan section 6).
 *
 * The MiniOrange SAML SSO incident (2026-08-26) chained flaws that VIP SSO
 * closes by construction. This file pins, on every path where this plugin
 * trusts a signature, that each of them stays closed:
 *
 * - CVE-2026-61979 / CVE-2026-15013 class, algorithm taken from the message:
 *   an HMAC signature keyed with the IdP's PUBLIC certificate (or public
 *   key) is refused.
 * - CVE-2026-15981 class, OpenSSL error treated as success: openssl_verify()
 *   returns -1 on an internal error, and -1 is truthy in PHP. A -1 is a
 *   refusal, never a pass.
 * - CVE-2026-75807 class, certificate taken from the message: a certificate
 *   in the message's KeyInfo is ignored; only operator-trusted certificates
 *   verify.
 * - Every refusal writes nothing: no replay row, no NameID claim, no binding
 *   (user meta), no option, no session, no cookie, no redirect.
 *
 * The paths: sign-in Response signature, sign-in Assertion signature,
 * HTTP-Redirect logout (request and response), HTTP-POST logout (request and
 * response) and SOAP back-channel logout.
 *
 * tests/SignatureConfusionTest.php pins the same techniques against php-saml
 * and xmlseclibs directly. This file reuses its techniques and key shapes
 * (RSA IdP key, EC certificate with a non-DER SignatureValue for the -1) and
 * drives them through the plugin's own entry points, with the harnesses of
 * SignInAnswerClaimTest (real bootstrap hooks, real php-saml under
 * Config\harden()), PostLogoutBindingTest and SecurityTest. Each path also
 * has a positive control: the same harness accepts a genuine message and
 * does write, so "writes nothing" is not vacuous.
 *
 * Every keypair is generated at runtime and thrown away. No network.
 */

require_once dirname( __DIR__ ) . '/src/delegation.php';

use OneLogin\Saml2\Auth;
use OneLogin\Saml2\Utils;
use PHPUnit\Framework\TestCase;
use RobRichards\XMLSecLibs\XMLSecurityDSig;
use RobRichards\XMLSecLibs\XMLSecurityKey;

use function WPVIP\SSO\Config\harden;
use function WPVIP\SSO\Security\action_sls_redirect;
use function WPVIP\SSO\Security\assertion_signature_verifies;
use function WPVIP\SSO\Security\process_post_logout;
use function WPVIP\SSO\Security\process_soap_logout;
use function WPVIP\SSO\Security\record_outgoing_logout_request;
use function WPVIP\SSO\Security\screen_signature_algorithms;
use function WPVIP\SSO\Security\soap_envelope;
use function WPVIP\SSO\Security\verified_root_signature;

class MiniOrangeRegressionPinsTest extends TestCase {

	private const SP           = 'https://sp.example.com/';
	private const ACS          = 'https://sp.example.com/sso/verify/';
	private const SLS          = 'https://sp.example.com/sso/sls';
	private const IDP          = 'https://idp.example.com';
	private const NS           = 'xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"';
	private const EMAIL_FORMAT = 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress';
	private const JANE         = 'jane@example.com';
	private const JANE_ID      = 5;
	private const JANE_TOKENS  = [ 'tok-a' => [ 'vip_saml' => true ], 'tok-b' => [ 'login' => 1 ] ];
	private const GARBAGE      = 'not-a-der-signature';

	private const PATHS = [
		'sign_in_response',
		'sign_in_assertion',
		'redirect_request',
		'redirect_response',
		'post_request',
		'post_response',
		'soap_request',
	];

	private const FORGERIES = [
		'hmac_cert',
		'hmac_public_key',
		'openssl_error',
		'attacker_key',
		'attacker_key_idp_cert_in_keyinfo',
	];

	/** @var array{0: string, 1: string} The IdP keypair (private key, certificate). */
	private static array $idp = [];

	/** @var array{0: string, 1: string} The attacker's own keypair. */
	private static array $attacker = [];

	/** @var string An EC certificate: verifying anything with it as an RSA signature errors (-1). */
	private static string $ec_cert = '';

	/** @var array<string, array<int, callable[]>> The hooks as the real bootstrap registers them. */
	private array $hooks = [];

	private array $server_backup = [];

	public static function setUpBeforeClass(): void {
		self::$idp      = self::rsa_keypair();
		self::$attacker = self::rsa_keypair();

		$pkey = openssl_pkey_new( [ 'private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1' ] );
		$csr  = openssl_csr_new( [ 'commonName' => 'idp.example' ], $pkey, [ 'digest_alg' => 'sha256' ] );
		$x509 = openssl_csr_sign( $csr, null, $pkey, 1, [ 'digest_alg' => 'sha256' ] );
		openssl_x509_export( $x509, $cert );

		self::$ec_cert = $cert;
	}

	protected function setUp(): void {
		$this->server_backup    = $_SERVER;
		$_SERVER['HTTP_HOST']   = 'sp.example.com';
		$_SERVER['HTTPS']       = 'on';
		$_SERVER['SERVER_PORT'] = '443';
		$_SERVER['REQUEST_URI'] = '/sso/verify/';
		Utils::setBaseURL( null );

		putenv( 'VIP_SAML_REJECT_UNSOLICITED' );
		putenv( 'VIP_SAML_WANT_ASSERTIONS_SIGNED' );
		putenv( 'VIP_SAML_ALLOW_SHA1' );
		$this->reset_state();

		// The real registrations, captured and put back so no other test
		// sees them (lesson 0.12.1, V3-02: hook order comes from bootstrap).
		$filters                 = $GLOBALS['__wp_filters'] ?? [];
		$GLOBALS['__wp_filters'] = [];

		try {
			\WPVIP\SSO\bootstrap();
			\WPVIP\SSO\Delegation\bootstrap();
			$this->hooks = $GLOBALS['__wp_filters'];
		} finally {
			$GLOBALS['__wp_filters'] = $filters;
		}

		foreach ( $this->hooks as &$by_priority ) {
			ksort( $by_priority );
		}
	}

	protected function tearDown(): void {
		$_SERVER  = $this->server_backup;
		$_GET     = [];
		$_POST    = [];
		$_REQUEST = [];
		Utils::setBaseURL( null );

		putenv( 'VIP_SAML_WANT_ASSERTIONS_SIGNED' );
		putenv( 'VIP_SAML_ALLOW_SHA1' );
		unset( $GLOBALS['vip_sso_sign_in_verify'], $GLOBALS['vip_sso_encrypted_sign_in'], $GLOBALS['vip_simple_saml_authenticating'], $GLOBALS['__saml_target_blog'], $GLOBALS['__wp_home_url'] );
		$this->reset_state();

		while ( openssl_error_string() ) {} // phpcs:ignore Generic.CodeAnalysis.EmptyStatement.DetectedWhile -- drain the OpenSSL error queue.
	}

	private function reset_state(): void {
		$GLOBALS['wpdb']->reset();
		$GLOBALS['__wp_option_rows']      = [];
		$GLOBALS['__wp_site_transients']  = [];
		$GLOBALS['__wp_cron']             = [];
		$GLOBALS['__wp_cookies_set']      = [];
		$GLOBALS['__wp_redirects']        = [];
		$GLOBALS['__wp_removed_actions']  = [];
		$GLOBALS['__wp_current_user_id']  = 0;
		$GLOBALS['__wp_session_token']    = '';
		$GLOBALS['__wp_sessions']         = [];
		$GLOBALS['__wp_users']            = [];
		$GLOBALS['__wp_user_meta']        = [];
		$GLOBALS['__wp_write_calls']      = [];
		$GLOBALS['__wp_is_multisite']     = false;
		$GLOBALS['__wp_current_blog']     = 1;
		$GLOBALS['__wp_blog_stack']       = [];
		$GLOBALS['__wp_notoptions']       = [];
		$GLOBALS['__wp_object_cache']     = [];
		$GLOBALS['__saml_instance']       = false;
		$GLOBALS['__vip_env']             = [];
		unset( $GLOBALS['__wp_current_session_destroyed'], $GLOBALS['__wp_filters']['wpsimplesaml_network_activated'] );
		$_COOKIE = [];
		\WPVIP\SSO\Identity\reset_request_state();
	}

	// ------------------------------------------------------------------
	// Fixtures
	// ------------------------------------------------------------------

	private static function rsa_keypair(): array {
		$pkey = openssl_pkey_new( [ 'private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA ] );
		$x509 = openssl_csr_sign( openssl_csr_new( [ 'CN' => 'unit-test-key' ], $pkey ), null, $pkey, 1 );
		openssl_x509_export( $x509, $cert );
		openssl_pkey_export( $pkey, $key );

		return [ $key, $cert ];
	}

	private static function public_key_pem( string $cert ): string {
		return openssl_pkey_get_details( openssl_pkey_get_public( $cert ) )['key'];
	}

	private static function now( int $offset = 0 ): string {
		return gmdate( 'Y-m-d\TH:i:s\Z', time() + $offset );
	}

	/**
	 * The forgery (or the genuine message) as [ algorithm, key material,
	 * certificate placed in KeyInfo or null, replace SignatureValue with
	 * bytes that are not a DER signature ].
	 */
	private static function technique( string $name ): array {
		switch ( $name ) {
			case 'hmac_cert':
				return [ XMLSecurityKey::HMAC_SHA1, self::$idp[1], null, false ];
			case 'hmac_public_key':
				return [ XMLSecurityKey::HMAC_SHA1, self::public_key_pem( self::$idp[1] ), null, false ];
			case 'openssl_error':
				// A structurally sound signature (the digest matches) whose value is garbage; the
				// operator's certificate for this case is EC (trusted_cert()), so openssl_verify() errors.
				return [ XMLSecurityKey::RSA_SHA256, self::$idp[0], null, true ];
			case 'attacker_key':
				return [ XMLSecurityKey::RSA_SHA256, self::$attacker[0], self::$attacker[1], false ];
			case 'attacker_key_idp_cert_in_keyinfo':
				return [ XMLSecurityKey::RSA_SHA256, self::$attacker[0], self::$idp[1], false ];
			case 'genuine':
				return [ XMLSecurityKey::RSA_SHA256, self::$idp[0], self::$idp[1], false ];
		}

		throw new LogicException( 'unknown technique ' . $name );
	}

	/** The certificate the operator trusts in a case. EC for the -1 case, the IdP's otherwise. */
	private static function trusted_cert( string $technique ): string {
		return 'openssl_error' === $technique ? self::$ec_cert : self::$idp[1];
	}

	/** Sign the root of $xml (enveloped, exc-c14n, SHA-256 digest, Signature after Issuer) the way $technique says. */
	private static function sign( string $xml, string $technique ): string {
		[ $algorithm, $material, $key_info, $garble ] = self::technique( $technique );

		$dom = new DOMDocument();
		$dom->loadXML( $xml );
		$root = $dom->documentElement;

		$dsig = new XMLSecurityDSig();
		$dsig->setCanonicalMethod( XMLSecurityDSig::EXC_C14N );
		$dsig->addReference(
			$root,
			XMLSecurityDSig::SHA256,
			[ 'http://www.w3.org/2000/09/xmldsig#enveloped-signature', XMLSecurityDSig::EXC_C14N ],
			[ 'id_name' => 'ID', 'overwrite' => false ]
		);

		$key = new XMLSecurityKey( $algorithm, [ 'type' => 'private' ] );
		$key->loadKey( $material, false, false );
		$dsig->sign( $key );

		if ( null !== $key_info ) {
			$dsig->add509Cert( $key_info, true );
		}

		$issuer = null;
		foreach ( $root->childNodes as $child ) {
			if ( $child instanceof DOMElement && 'Issuer' === $child->localName ) {
				$issuer = $child;
				break;
			}
		}
		$dsig->insertSignature( $root, $issuer ? $issuer->nextSibling : $root->firstChild );

		if ( $garble ) {
			$dom->getElementsByTagNameNS( XMLSecurityDSig::XMLDSIGNS, 'SignatureValue' )->item( 0 )->nodeValue = base64_encode( self::GARBAGE );
		}

		return $dom->saveXML( $root );
	}

	private static function uid( string $prefix ): string {
		return $prefix . bin2hex( random_bytes( 6 ) );
	}

	/** A Keycloak-shaped, unsigned assertion for the sign-in path. */
	private static function assertion(): string {
		$now   = self::now();
		$later = self::now( 300 );

		return '<saml:Assertion ' . self::NS . ' ID="' . self::uid( '_a' ) . '" Version="2.0" IssueInstant="' . $now . '">'
			. '<saml:Issuer>' . self::IDP . '</saml:Issuer>'
			. '<saml:Subject><saml:NameID Format="' . self::EMAIL_FORMAT . '">jane@corp.test</saml:NameID>'
			. '<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData NotOnOrAfter="' . $later . '" Recipient="' . self::ACS . '"/></saml:SubjectConfirmation>'
			. '</saml:Subject>'
			. '<saml:Conditions NotBefore="' . $now . '" NotOnOrAfter="' . $later . '"><saml:AudienceRestriction><saml:Audience>' . self::SP . '</saml:Audience></saml:AudienceRestriction></saml:Conditions>'
			. '<saml:AuthnStatement AuthnInstant="' . $now . '" SessionIndex="s1"><saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:Password</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement>'
			. '</saml:Assertion>';
	}

	/** A sign-in Response carrying $inner. */
	private static function sign_in_response( string $inner ): string {
		return '<samlp:Response ' . self::NS . ' ID="' . self::uid( '_r' ) . '" Version="2.0" IssueInstant="' . self::now() . '" Destination="' . self::ACS . '">'
			. '<saml:Issuer>' . self::IDP . '</saml:Issuer>'
			. '<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>'
			. $inner
			. '</samlp:Response>';
	}

	/** An unsigned IdP LogoutRequest naming Jane. */
	private static function logout_request( string $id ): string {
		return '<samlp:LogoutRequest ' . self::NS . ' ID="' . $id . '" Version="2.0" IssueInstant="' . self::now() . '" Destination="' . self::SLS . '">'
			. '<saml:Issuer>' . self::IDP . '</saml:Issuer>'
			. '<saml:NameID Format="' . self::EMAIL_FORMAT . '">' . self::JANE . '</saml:NameID>'
			. '</samlp:LogoutRequest>';
	}

	/** An unsigned IdP LogoutResponse answering $in_response_to. */
	private static function logout_response( string $id, string $in_response_to ): string {
		return '<samlp:LogoutResponse ' . self::NS . ' ID="' . $id . '" Version="2.0" IssueInstant="' . self::now() . '" InResponseTo="' . $in_response_to . '" Destination="' . self::SLS . '">'
			. '<saml:Issuer>' . self::IDP . '</saml:Issuer>'
			. '<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>'
			. '</samlp:LogoutResponse>';
	}

	private function seed_jane(): void {
		$GLOBALS['__wp_users'][ self::JANE ]       = new WP_User( self::JANE_ID, self::JANE );
		$GLOBALS['__wp_sessions'][ self::JANE_ID ] = self::JANE_TOKENS;
	}

	/**
	 * Everything a sign-in or logout could write or change, as one value:
	 * replay and NameID claims (the table stand-in), option rows and options,
	 * user meta (the identity binding), sessions, users, cookies, redirects,
	 * the current user, every recorded state-changing WordPress call, and
	 * every statement that is not a read.
	 */
	private static function state(): array {
		return [
			'replay'       => $GLOBALS['wpdb']->replay,
			'name_id'      => $GLOBALS['wpdb']->name_id,
			'write_sql'    => array_values( array_filter( $GLOBALS['wpdb']->queries, static fn( $sql ) => ! preg_match( '/^\s*(SELECT|SHOW)\b/i', (string) $sql ) ) ),
			'option_rows'  => $GLOBALS['__wp_option_rows'],
			'options'      => $GLOBALS['__wp_options'],
			'transients'   => $GLOBALS['__wp_site_transients'],
			'user_meta'    => $GLOBALS['__wp_user_meta'],
			'sessions'     => $GLOBALS['__wp_sessions'],
			'users'        => $GLOBALS['__wp_users'],
			'cookies'      => $GLOBALS['__wp_cookies_set'] ?? [],
			'redirects'    => $GLOBALS['__wp_redirects'] ?? [],
			'current_user' => $GLOBALS['__wp_current_user_id'] ?? 0,
			'write_calls'  => $GLOBALS['__wp_write_calls'] ?? [],
		];
	}

	private static function audit_log_of( callable $fn ): string {
		$log      = (string) tempnam( sys_get_temp_dir(), 'vipsso-pins' );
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

	private static function events( string $log ): array {
		preg_match_all( '/vip-sso audit (\{.*\})/', $log, $m );

		return array_map( static fn( $line ) => json_decode( $line, true ), $m[1] );
	}

	/** The first audit line's reason (or error) and detail, as one string. */
	private static function why_of( array $events ): string {
		$first = $events[0] ?? [];

		return (string) ( $first['reason'] ?? $first['error'] ?? '' ) . ':' . (string) ( $first['detail'] ?? '' );
	}

	// ------------------------------------------------------------------
	// Settings and auth objects
	// ------------------------------------------------------------------

	/** Production-faithful settings for the logout paths: strict, schema validation on. */
	private static function logout_config( string $idp_cert ): array {
		return [
			'strict'   => true,
			'debug'    => false,
			'sp'       => [
				'entityId'                 => self::SP,
				'assertionConsumerService' => [ 'url' => self::ACS ],
				'singleLogoutService'      => [ 'url' => self::SLS ],
			],
			'idp'      => [
				'entityId'            => self::IDP,
				'singleSignOnService' => [ 'url' => self::IDP . '/sso' ],
				'singleLogoutService' => [ 'url' => self::IDP . '/slo' ],
				'x509cert'            => $idp_cert,
			],
			'security' => [
				'wantMessagesSigned' => true,
				'wantXMLValidation'  => true,
			],
		];
	}

	private static function logout_auth( string $idp_cert ): Auth {
		return new Auth( self::logout_config( $idp_cert ) );
	}

	/** An Auth stand-in over real Settings whose processSLO() only records that it was reached. */
	private static function redirect_auth( string $idp_cert ) {
		return new class( new \OneLogin\Saml2\Settings( self::logout_config( $idp_cert ), false ) ) {
			public $processed = false;
			public function __construct( private $settings ) {}
			public function getSettings() { return $this->settings; }
			public function processSLO( ...$args ) { $this->processed = true; return null; }
			public function getErrors() { return []; }
			public function getLastErrorException() { return null; }
			public function getLastResponseXML() { return ''; }
		};
	}

	// ------------------------------------------------------------------
	// Delivery: one adapter per path. Each returns
	// [ accepted, why, events, before, after ], where before and after are
	// state() immediately around the request.
	// ------------------------------------------------------------------

	/**
	 * POST a Response to /sso/verify and run the request the way production
	 * does: the verify callbacks ahead of upstream's, php-saml under
	 * Config\harden()'s settings, then, when php-saml accepted it, the
	 * match_user callbacks up to the assertion replay claim.
	 *
	 * @param bool $bypass_screen Leave the plugin's algorithm screen out, so php-saml alone judges it.
	 */
	private function sign_in( string $xml, string $idp_cert, bool $bypass_screen = false ): array {
		$auth = new Auth( harden( [
			'sp'  => [
				'entityId'                 => self::SP,
				'assertionConsumerService' => [ 'url' => self::ACS ],
				'singleLogoutService'      => [ 'url' => self::SLS ],
			],
			'idp' => [
				'entityId'            => self::IDP,
				'singleSignOnService' => [ 'url' => self::IDP . '/sso' ],
				'x509cert'            => $idp_cert,
			],
		] ) );

		$GLOBALS['__saml_instance'] = $auth;
		$_POST                      = [ 'SAMLResponse' => base64_encode( $xml ) ];
		$out                        = [ 'outcome' => 'signed_in', 'why' => '' ];
		$before                     = self::state();

		$log = self::audit_log_of( function () use ( &$out, $auth, $bypass_screen ) {
			try {
				foreach ( $this->hooks['wpsimplesaml_action_verify'] as $priority => $callbacks ) {
					if ( $priority >= 10 ) {
						break;
					}

					foreach ( $callbacks as $callback ) {
						if ( $bypass_screen && 'WPVIP\\SSO\\Security\\screen_sign_in_response' === $callback ) {
							continue;
						}

						$callback();
					}
				}

				// Upstream's process_response(): php-saml validates, and only a
				// Response with no error and an authenticated subject goes on.
				$auth->processResponse();

				if ( [] !== $auth->getErrors() || ! $auth->isAuthenticated() ) {
					$out['outcome'] = 'invalid';
					$out['why']     = (string) $auth->getLastErrorReason();
					return;
				}

				// Upstream's get_or_create_wp_user(): the filter, up to the assertion replay claim.
				$user = null;

				foreach ( $this->hooks['wpsimplesaml_match_user'] as $priority => $callbacks ) {
					if ( $priority > 5 ) {
						break;
					}

					foreach ( $callbacks as $callback ) {
						$user = $callback( $user, 'jane@corp.test', [], 'jane@corp.test' );
					}
				}
			} catch ( RuntimeException $e ) {
				$out['outcome'] = 'refused';
				$this->assertSame( 400, $e->getCode(), 'a sign-in refusal answers 400' );
			} finally {
				foreach ( $this->hooks['wpsimplesaml_action_verify'][ PHP_INT_MAX ] as $callback ) {
					$callback();
				}
			}
		} );

		$after  = self::state();
		$events = self::events( $log );

		if ( 'refused' === $out['outcome'] ) {
			$out['why'] = (string) ( $events[0]['reason'] ?? '' );
		}

		return [
			'accepted' => 'signed_in' === $out['outcome'],
			'why'      => $out['why'],
			'events'   => $events,
			'before'   => $before,
			'after'    => $after,
		];
	}

	/** Deliver a logout message over HTTP-POST to the plugin's decision function. */
	private function post_logout( string $type, string $xml, string $idp_cert ): array {
		$auth = self::logout_auth( $idp_cert );
		$body = $type . '=' . rawurlencode( base64_encode( $xml ) );

		parse_str( $body, $post );
		$_POST    = $post;
		$_GET     = [];
		$_REQUEST = $post;
		$_SERVER  = array_merge(
			$this->server_backup,
			[
				'REQUEST_METHOD' => 'POST',
				'HTTP_HOST'      => 'sp.example.com',
				'HTTPS'          => 'on',
				'SERVER_PORT'    => 443,
				'REQUEST_URI'    => '/sso/sls',
				'QUERY_STRING'   => '',
			]
		);

		$before  = self::state();
		$outcome = null;
		$log     = self::audit_log_of( function () use ( $auth, $body, &$outcome ) {
			$outcome = process_post_logout( $auth, $body );
		} );
		$events  = self::events( $log );

		return [
			'accepted' => 'refuse' !== ( $outcome['action'] ?? 'refuse' ),
			'why'      => self::why_of( $events ),
			'events'   => $events,
			'before'   => $before,
			'after'    => self::state(),
		];
	}

	/** Deliver a LogoutRequest over SOAP to the plugin's decision function. */
	private function soap_logout( string $xml, string $idp_cert ): array {
		$auth = self::logout_auth( $idp_cert );
		// The SOAP binding posts to the SLS URL, which the LogoutRequest names as its Destination.
		$_SERVER = array_merge(
			$this->server_backup,
			[
				'REQUEST_METHOD' => 'POST',
				'HTTP_HOST'      => 'sp.example.com',
				'HTTPS'          => 'on',
				'SERVER_PORT'    => 443,
				'REQUEST_URI'    => '/sso/sls',
				'QUERY_STRING'   => '',
			]
		);
		$before  = self::state();
		$outcome = [ 0 => 0, 1 => '' ];
		$log     = self::audit_log_of( function () use ( $auth, $xml, &$outcome ) {
			$outcome = process_soap_logout( $auth, soap_envelope( $xml ) );
		} );
		$events  = self::events( $log );

		return [
			'accepted' => 200 === $outcome[0],
			'why'      => self::why_of( $events ),
			'events'   => $events,
			'before'   => $before,
			'after'    => self::state(),
		];
	}

	/**
	 * Deliver a logout message over HTTP-Redirect to action_sls_redirect(),
	 * signed the way $technique says. A detached signature over the raw
	 * query string: there is no KeyInfo in this binding to supply a
	 * certificate through.
	 */
	private function redirect_logout( string $type, string $xml, string $technique, string $idp_cert ): array {
		[ $algorithm, $material, , $garble ] = self::technique( $technique );

		$sig_alg = $algorithm;
		$value   = base64_encode( gzdeflate( $xml ) );
		$signed  = $type . '=' . rawurlencode( $value ) . '&SigAlg=' . rawurlencode( $sig_alg );

		if ( XMLSecurityKey::HMAC_SHA1 === $algorithm ) {
			$signature = hash_hmac( 'sha1', $signed, $material, true );
		} elseif ( $garble ) {
			$signature = self::GARBAGE;
		} else {
			openssl_sign( $signed, $signature, $material, OPENSSL_ALGO_SHA256 );
		}

		$query = $signed . '&Signature=' . rawurlencode( base64_encode( $signature ) );

		parse_str( $query, $get );
		$_GET     = $get;
		$_POST    = [];
		$_REQUEST = $get;
		$_SERVER  = array_merge(
			$this->server_backup,
			[
				'HTTP_HOST'    => 'sp.example.com',
				'HTTPS'        => 'on',
				'SERVER_PORT'  => 443,
				'REQUEST_URI'  => '/sso/sls?' . $query,
				'QUERY_STRING' => $query,
			]
		);

		$auth   = self::redirect_auth( $idp_cert );
		$before = self::state();
		$log    = self::audit_log_of( function () use ( $auth ) {
			try {
				action_sls_redirect( $auth );
			} catch ( RuntimeException $e ) {
				// wp_die() (400, refused) or the landing redirect (accepted); told apart by $auth->processed.
				unset( $e );
			}
		} );
		$events = self::events( $log );

		return [
			'accepted' => $auth->processed,
			'why'      => self::why_of( $events ),
			'events'   => $events,
			'before'   => $before,
			'after'    => self::state(),
		];
	}

	/**
	 * One message, one path, one technique. Logout paths see Jane's two
	 * sessions and a LogoutResponse path an outgoing request it answers, so
	 * a message that was accepted would visibly change something.
	 */
	private function deliver( string $path, string $technique ): array {
		$cert = self::trusted_cert( $technique );

		switch ( $path ) {
			case 'sign_in_response':
				// The unsigned assertion must not be what refuses it.
				putenv( 'VIP_SAML_WANT_ASSERTIONS_SIGNED=false' );
				return $this->sign_in( self::sign( self::sign_in_response( self::assertion() ), $technique ), $cert );

			case 'sign_in_assertion':
				return $this->sign_in( self::sign_in_response( self::sign( self::assertion(), $technique ) ), $cert );

			case 'redirect_request':
				$this->seed_jane();
				return $this->redirect_logout( 'SAMLRequest', self::logout_request( self::uid( '_rq' ) ), $technique, $cert );

			case 'redirect_response':
				$this->seed_jane();
				record_outgoing_logout_request( '_sent-redirect', self::JANE_ID );
				return $this->redirect_logout( 'SAMLResponse', self::logout_response( self::uid( '_rs' ), '_sent-redirect' ), $technique, $cert );

			case 'post_request':
				$this->seed_jane();
				return $this->post_logout( 'SAMLRequest', self::sign( self::logout_request( self::uid( '_rq' ) ), $technique ), $cert );

			case 'post_response':
				$this->seed_jane();
				record_outgoing_logout_request( '_sent-post', self::JANE_ID );
				return $this->post_logout( 'SAMLResponse', self::sign( self::logout_response( self::uid( '_rs' ), '_sent-post' ), $technique ), $cert );

			case 'soap_request':
				$this->seed_jane();
				return $this->soap_logout( self::sign( self::logout_request( self::uid( '_rq' ) ), $technique ), $cert );
		}

		throw new LogicException( 'unknown path ' . $path );
	}

	/** What the first audit line (or php-saml's error) says for a forgery on a path. */
	private static function expected_why( string $path, string $technique ): string {
		if ( in_array( $technique, [ 'hmac_cert', 'hmac_public_key' ], true ) ) {
			return 'weak_algorithm';
		}

		if ( 0 === strpos( $path, 'sign_in' ) ) {
			return 'Signature validation failed';
		}

		if ( 0 === strpos( $path, 'redirect' ) ) {
			return 'invalid_signature';
		}

		if ( 0 === strpos( $path, 'post' ) ) {
			return 'invalid_signature:signature_invalid';
		}

		return 'unsigned_or_invalid_soap_signature:signature_invalid';
	}

	// ------------------------------------------------------------------
	// Controls: the harnesses accept a genuine message and do write
	// ------------------------------------------------------------------

	public static function paths(): array {
		$cases = [];

		foreach ( self::PATHS as $path ) {
			$cases[ $path ] = [ $path ];
		}

		return $cases;
	}

	/**
	 * @dataProvider paths
	 */
	public function test_control_a_genuine_message_is_accepted_and_does_write( string $path ): void {
		$result = $this->deliver( $path, 'genuine' );

		// A LogoutResponse over Redirect is only delivered, not completed, by the stand-in
		// auth; what matters for the control is that the signature passed (processSLO() reached).
		$this->assertTrue( $result['accepted'], $path . ': ' . wp_json_encode( $result['events'] ) );
		$this->assertNotSame( $result['before'], $result['after'], $path . ': an accepted message changes state, so the refusals below mean something' );
	}

	// ------------------------------------------------------------------
	// The pins: every forgery on every path is refused and writes nothing
	// ------------------------------------------------------------------

	public static function forgeries(): array {
		$cases = [];

		foreach ( self::PATHS as $path ) {
			foreach ( self::FORGERIES as $technique ) {
				// The Redirect binding has no KeyInfo to put a certificate in.
				if ( 0 === strpos( $path, 'redirect' ) && 'attacker_key_idp_cert_in_keyinfo' === $technique ) {
					continue;
				}

				$cases[ $path . ' / ' . $technique ] = [ $path, $technique ];
			}
		}

		return $cases;
	}

	/**
	 * @dataProvider forgeries
	 */
	public function test_a_forgery_is_refused_and_writes_nothing( string $path, string $technique ): void {
		$result = $this->deliver( $path, $technique );

		$this->assertFalse( $result['accepted'], $path . ' accepted ' . $technique );
		$this->assertStringContainsString( self::expected_why( $path, $technique ), $result['why'], $path . ' / ' . $technique . ' was refused for the wrong reason' );
		$this->assertSame( $result['before'], $result['after'], $path . ' / ' . $technique . ': a refusal writes nothing (no replay row, binding, session, option, cookie or redirect)' );
	}

	/**
	 * The escape hatch for SHA-1 lets only SHA-1 identifiers through
	 * (SHA1_ALGORITHMS); an HMAC identifier stays refused with it on, on every path.
	 *
	 * @dataProvider paths
	 */
	public function test_the_sha1_escape_hatch_never_admits_hmac( string $path ): void {
		putenv( 'VIP_SAML_ALLOW_SHA1=true' );

		foreach ( [ 'hmac_cert', 'hmac_public_key' ] as $technique ) {
			$this->reset_state();
			$result = $this->deliver( $path, $technique );

			$this->assertFalse( $result['accepted'], $path . ' accepted ' . $technique . ' with the hatch on' );
			$this->assertStringContainsString( 'weak_algorithm', $result['why'], $path . ' / ' . $technique );
			$this->assertSame( $result['before'], $result['after'], $path . ' / ' . $technique );
		}
	}

	// ------------------------------------------------------------------
	// CVE-2026-61979 / CVE-2026-15013: HMAC keyed with the public certificate
	// ------------------------------------------------------------------

	/** Precondition: the forgery is a real one, accepted by a verifier that honors the message's own algorithm. */
	public function test_the_hmac_forgery_is_valid_to_a_verifier_that_takes_the_algorithm_from_the_message(): void {
		foreach ( [ 'hmac_cert' => self::$idp[1], 'hmac_public_key' => self::public_key_pem( self::$idp[1] ) ] as $technique => $secret ) {
			$dom = new DOMDocument();
			$dom->loadXML( self::sign( self::logout_request( '_forged' ), $technique ) );

			$dsig         = new XMLSecurityDSig();
			$dsig->idKeys = [ 'ID' ];
			$this->assertNotNull( $dsig->locateSignature( $dom ), $technique );
			$dsig->canonicalizeSignedInfo();
			$this->assertTrue( (bool) $dsig->validateReference(), $technique . ': the digest is right' );

			$naive = new XMLSecurityKey( XMLSecurityKey::HMAC_SHA1, [ 'type' => 'private' ] );
			$naive->loadKey( $secret, false, false );

			$this->assertTrue( $dsig->verify( $naive ), $technique . ': this is the MiniOrange forgery, so refusing it is the control that matters' );
		}
	}

	public static function hmac_secrets(): array {
		return [
			'certificate PEM' => [ 'hmac_cert' ],
			'public key PEM'  => [ 'hmac_public_key' ],
		];
	}

	/**
	 * With the plugin's algorithm screen out of the way, the verifiers themselves
	 * (php-saml on sign-in; verified_root_signature() on logout) refuse HMAC.
	 *
	 * @dataProvider hmac_secrets
	 */
	public function test_php_saml_alone_refuses_hmac_on_sign_in_with_the_screen_bypassed( string $technique ): void {
		putenv( 'VIP_SAML_WANT_ASSERTIONS_SIGNED=false' );
		$on_response = $this->sign_in( self::sign( self::sign_in_response( self::assertion() ), $technique ), self::$idp[1], true );

		$this->reset_state();
		putenv( 'VIP_SAML_WANT_ASSERTIONS_SIGNED' );
		$on_assertion = $this->sign_in( self::sign_in_response( self::sign( self::assertion(), $technique ) ), self::$idp[1], true );

		foreach ( [ 'Response' => $on_response, 'Assertion' => $on_assertion ] as $where => $result ) {
			$this->assertFalse( $result['accepted'], $where . ' signature' );
			$this->assertStringContainsString( 'Unsupported signing algorithm', $result['why'], $where . ' signature: refused because HMAC is not a signing algorithm' );
			$this->assertSame( $result['before'], $result['after'], $where . ' signature: nothing written' );
		}
	}

	/**
	 * @dataProvider hmac_secrets
	 */
	public function test_the_root_bound_verifier_refuses_hmac_for_every_logout_message( string $technique ): void {
		$idp_data = [ 'x509cert' => self::$idp[1] ];
		$messages = [
			'/samlp:LogoutRequest/ds:Signature'  => self::logout_request( '_hmac-req' ),
			'/samlp:LogoutResponse/ds:Signature' => self::logout_response( '_hmac-resp', '_sent' ),
		];

		foreach ( $messages as $xpath => $xml ) {
			$dom = new DOMDocument();
			$dom->loadXML( self::sign( $xml, $technique ) );

			$this->assertNull( verified_root_signature( $dom, $xpath, $idp_data, $failure ), $xpath );
			$this->assertSame( 'signature_invalid', $failure, $xpath );
		}

		$response = new DOMDocument();
		$response->loadXML( self::sign( self::sign_in_response( self::assertion() ), $technique ) );
		$this->assertNull( verified_root_signature( $response, \WPVIP\SSO\Security\RESPONSE_SIGNATURE_XPATH, $idp_data, $failure ), 'sign-in Response root' );

		$assertion_signed = new DOMDocument();
		$assertion_signed->loadXML( self::sign_in_response( self::sign( self::assertion(), $technique ) ) );
		$this->assertFalse( assertion_signature_verifies( $assertion_signed, $idp_data ), 'sign-in Assertion' );
	}

	/**
	 * A decrypted assertion is screened for algorithms before php-saml verifies it
	 * (screen_sign_in_response() ends with screen_signature_algorithms( $assertion )).
	 *
	 * @dataProvider hmac_secrets
	 */
	public function test_an_hmac_signed_assertion_inside_an_encrypted_assertion_is_refused_by_the_post_decryption_screen( string $technique ): void {
		$dom = new DOMDocument();
		$dom->loadXML( self::sign( self::assertion(), $technique ) );

		$refused = false;
		$status  = null;
		$log     = self::audit_log_of( function () use ( $dom, &$refused, &$status ) {
			try {
				screen_signature_algorithms( $dom );
			} catch ( RuntimeException $e ) {
				$refused = true;
				$status  = $e->getCode();
			}
		} );

		$this->assertTrue( $refused );
		$this->assertSame( 400, $status );
		$this->assertSame( 'weak_algorithm', self::events( $log )[0]['reason'] ?? null );
	}

	// ------------------------------------------------------------------
	// CVE-2026-15981: an OpenSSL error is not a pass
	// ------------------------------------------------------------------

	public function test_the_error_precondition_holds_openssl_verify_returns_minus_one(): void {
		$this->assertSame( -1, openssl_verify( 'x', self::GARBAGE, openssl_pkey_get_public( self::$ec_cert ), OPENSSL_ALGO_SHA256 ), 'an EC key and a non-DER signature make openssl_verify() error, and -1 is truthy' );
		$this->assertTrue( (bool) -1, 'the trap: a loose check reads -1 as success' );
	}

	public function test_an_openssl_error_is_a_refusal_in_every_root_bound_check(): void {
		$idp_data = [ 'x509cert' => self::$ec_cert ];
		$messages = [
			'/samlp:LogoutRequest/ds:Signature'  => self::logout_request( '_err-req' ),
			'/samlp:LogoutResponse/ds:Signature' => self::logout_response( '_err-resp', '_sent' ),
		];

		foreach ( $messages as $xpath => $xml ) {
			$dom = new DOMDocument();
			$dom->loadXML( self::sign( $xml, 'openssl_error' ) );

			$this->assertNull( verified_root_signature( $dom, $xpath, $idp_data, $failure ), $xpath );
			$this->assertSame( 'signature_invalid', $failure, $xpath );
		}

		$response = new DOMDocument();
		$response->loadXML( self::sign( self::sign_in_response( self::assertion() ), 'openssl_error' ) );
		$this->assertNull( verified_root_signature( $response, \WPVIP\SSO\Security\RESPONSE_SIGNATURE_XPATH, $idp_data, $failure ), 'sign-in Response root' );
		$this->assertSame( 'signature_invalid', $failure );

		$assertion_signed = new DOMDocument();
		$assertion_signed->loadXML( self::sign_in_response( self::sign( self::assertion(), 'openssl_error' ) ) );
		$this->assertFalse( assertion_signature_verifies( $assertion_signed, $idp_data ), 'sign-in Assertion' );

		while ( openssl_error_string() ) {} // phpcs:ignore Generic.CodeAnalysis.EmptyStatement.DetectedWhile -- drain the OpenSSL error queue.
	}

	/**
	 * Tripwire on the plugin's own comparisons, next to the vendored one in
	 * SignatureConfusionTest: each verdict is read strictly. A refactor that
	 * lets a truthy non-true value through fails here by name.
	 */
	public function test_the_plugin_reads_every_signature_verdict_strictly(): void {
		$code = (string) file_get_contents( dirname( __DIR__ ) . '/src/security.php' );

		$this->assertMatchesRegularExpression( '/if \( true !== \$valid \) \{\s*\$failure = \'signature_invalid\';\s*return null;/', $code, 'verified_root_signature() accepts only a strict true' );
		$this->assertMatchesRegularExpression( '/return true === \\\\OneLogin\\\\Saml2\\\\Utils::validateSign\(\s*\$dom,\s*\$idp_data\[\'x509cert\'\] \?\? null,/', $code, 'assertion_signature_verifies() accepts only a strict true' );
		$this->assertMatchesRegularExpression( '/\$signed_by_idp = \\\\OneLogin\\\\Saml2\\\\Utils::validateBinarySign\([^;]*;[^\n]*\s*\} catch \( \\\\Throwable \$e \) \{\s*\$signed_by_idp = false;\s*\}\s*if \( ! \$signed_by_idp \) \{/', $code, 'the Redirect check refuses on any non-true and on a throw' );
		$this->assertMatchesRegularExpression( '/function ciphertext_authentication\([^)]*\)[^{]*\{\s*\$detail\s*=\s*null;\s*\$signature = verified_root_signature\(/', $code, 'the ciphertext gate trusts only verified_root_signature()' );
	}

	// ------------------------------------------------------------------
	// CVE-2026-75807: a certificate in the message is never trusted
	// ------------------------------------------------------------------

	public function test_a_certificate_in_keyinfo_never_verifies_anything(): void {
		$configured_sets = [
			'one configured certificate'       => [ 'x509cert' => self::$idp[1] ],
			'rotation set'                     => [ 'x509cert' => self::$idp[1], 'x509certMulti' => [ 'signing' => [ self::$idp[1], self::rsa_keypair()[1] ] ] ],
		];

		foreach ( $configured_sets as $label => $idp_data ) {
			foreach ( [ 'attacker_key', 'attacker_key_idp_cert_in_keyinfo' ] as $technique ) {
				$dom = new DOMDocument();
				$dom->loadXML( self::sign( self::logout_request( '_keyinfo' ), $technique ) );

				$this->assertNull( verified_root_signature( $dom, '/samlp:LogoutRequest/ds:Signature', $idp_data, $failure ), $label . ' / ' . $technique . ': the KeyInfo certificate is not a trust anchor' );
				$this->assertSame( 'signature_invalid', $failure, $label . ' / ' . $technique );
			}
		}
	}

	/** The other direction: what verifies is decided by configuration alone, whatever KeyInfo carries. */
	public function test_the_configured_certificate_decides_whatever_keyinfo_carries(): void {
		$idp_data = [ 'x509cert' => self::$idp[1] ];

		// Genuine IdP signature, but KeyInfo names the attacker's certificate.
		$swapped = new DOMDocument();
		$swapped->loadXML( self::sign_with_key_info( self::logout_request( '_swapped' ), self::$idp[0], self::$attacker[1] ) );

		$this->assertInstanceOf( DOMElement::class, verified_root_signature( $swapped, '/samlp:LogoutRequest/ds:Signature', $idp_data, $failure ), (string) $failure );

		// Genuine IdP signature, KeyInfo absent: still verifies, from configuration.
		$bare = new DOMDocument();
		$bare->loadXML( self::sign_with_key_info( self::logout_request( '_bare' ), self::$idp[0], null ) );

		$this->assertInstanceOf( DOMElement::class, verified_root_signature( $bare, '/samlp:LogoutRequest/ds:Signature', $idp_data, $failure ), (string) $failure );
	}

	/** An operator who pins only a fingerprint trusts exactly that certificate: an attacker certificate in KeyInfo has a different one. */
	public function test_with_only_a_fingerprint_configured_a_keyinfo_certificate_must_match_it_and_still_verify(): void {
		$idp_data = [
			'certFingerprint'          => Utils::calculateX509Fingerprint( self::$idp[1] ),
			'certFingerprintAlgorithm' => 'sha1',
		];

		foreach ( [ 'attacker_key', 'attacker_key_idp_cert_in_keyinfo' ] as $technique ) {
			$dom = new DOMDocument();
			$dom->loadXML( self::sign( self::logout_request( '_fp-' . $technique ), $technique ) );

			$this->assertNull( verified_root_signature( $dom, '/samlp:LogoutRequest/ds:Signature', $idp_data, $failure ), $technique . ': a different certificate, or the right one with the wrong key' );
		}

		$genuine = new DOMDocument();
		$genuine->loadXML( self::sign( self::logout_request( '_fp-genuine' ), 'genuine' ) );

		$this->assertInstanceOf( DOMElement::class, verified_root_signature( $genuine, '/samlp:LogoutRequest/ds:Signature', $idp_data, $failure ), 'control: the pinned certificate, genuinely signed' );
	}

	/** A genuine IdP signature over the root, with whatever certificate (or none) in KeyInfo. */
	private static function sign_with_key_info( string $xml, string $private_key, ?string $key_info ): string {
		$dom = new DOMDocument();
		$dom->loadXML( $xml );
		$root = $dom->documentElement;

		$dsig = new XMLSecurityDSig();
		$dsig->setCanonicalMethod( XMLSecurityDSig::EXC_C14N );
		$dsig->addReference( $root, XMLSecurityDSig::SHA256, [ 'http://www.w3.org/2000/09/xmldsig#enveloped-signature', XMLSecurityDSig::EXC_C14N ], [ 'id_name' => 'ID', 'overwrite' => false ] );

		$key = new XMLSecurityKey( XMLSecurityKey::RSA_SHA256, [ 'type' => 'private' ] );
		$key->loadKey( $private_key, false, false );
		$dsig->sign( $key );

		if ( null !== $key_info ) {
			$dsig->add509Cert( $key_info, true );
		}

		$issuer = null;
		foreach ( $root->childNodes as $child ) {
			if ( $child instanceof DOMElement && 'Issuer' === $child->localName ) {
				$issuer = $child;
				break;
			}
		}
		$dsig->insertSignature( $root, $issuer ? $issuer->nextSibling : $root->firstChild );

		return $dom->saveXML( $root );
	}
}
