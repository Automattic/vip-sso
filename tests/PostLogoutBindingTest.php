<?php
/**
 * Single logout over the HTTP-POST binding (PA-vip-sso-143, 0.12.0).
 *
 * Okta posts the LogoutResponse closing an SP-initiated logout to /sso/sls,
 * and php-saml's processSLO() reads only $_GET, so on ee49fa5 the request
 * fell through to action_sls_redirect() and died "No logout message
 * received." (400). These tests drive the new path, process_post_logout(),
 * with real signatures made here with throwaway keys, under strict settings,
 * and prove every refusal rule, including the signature-wrapping (XSW)
 * shapes the SOAP path already refuses (SoapLogoutWrappingTest), ends no
 * session and writes no record. On ee49fa5 every test here fails: the
 * functions do not exist, and action_sls() routes a POST to the Redirect
 * path.
 *
 * Every keypair is generated at runtime and thrown away. No test makes a
 * network request.
 */

use PHPUnit\Framework\TestCase;
use RobRichards\XMLSecLibs\XMLSecurityDSig;
use RobRichards\XMLSecLibs\XMLSecurityKey;

use function WPVIP\SSO\Security\action_sls;
use function WPVIP\SSO\Security\post_logout_response_form;
use function WPVIP\SSO\Security\process_post_logout;
use function WPVIP\SSO\Security\record_outgoing_logout_request;

use const WPVIP\SSO\Security\POST_LOGOUT_MAX_BYTES;

class PostLogoutBindingTest extends TestCase {

	private const NS           = 'xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"';
	private const EMAIL_FORMAT = 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress';
	private const IDP          = 'https://idp.example.com';
	private const SLS          = 'https://sp.example.com/sso/sls';
	private const JANE         = 'jane@example.com';
	private const JANE_ID      = 5;
	private const JANE_TOKENS  = [ 'tok-a' => [ 'vip_saml' => true ], 'tok-b' => [ 'login' => 1 ] ];

	/** @var array{0: string, 1: string} The IdP keypair every test signs with. */
	private static array $idp = [];

	/** @var array{0: string, 1: string} A second keypair: the SP's, the rotation cert, or the wrong key. */
	private static array $other = [];

	/** @var array */
	private $server_backup;

	public static function setUpBeforeClass(): void {
		self::$idp   = self::keypair();
		self::$other = self::keypair();
	}

	protected function setUp(): void {
		$this->server_backup = $_SERVER;
		$this->reset_state();
	}

	protected function tearDown(): void {
		$_SERVER = $this->server_backup;
		$_GET    = [];
		$_POST   = [];
		$this->reset_state();
	}

	private function reset_state(): void {
		$GLOBALS['wpdb']->reset();
		$GLOBALS['__wp_option_rows']     = [];
		$GLOBALS['__wp_site_transients'] = [];
		$GLOBALS['__wp_current_user_id'] = 0;
		$GLOBALS['__wp_session_token']   = '';
		$GLOBALS['__wp_sessions']        = [];
		$GLOBALS['__wp_users']           = [];
		$GLOBALS['__wp_user_meta']       = [];
		$GLOBALS['__wp_is_multisite']    = false;
		$GLOBALS['__wp_current_blog']    = 1;
		$GLOBALS['__wp_blog_stack']      = [];
		$GLOBALS['__saml_instance']      = false;
		$GLOBALS['__vip_env']            = [];
		$GLOBALS['__wp_meta_value_scans'] = 0;
		$GLOBALS['__wp_user_queries']     = [];
		$GLOBALS['__wp_meta_cache_calls'] = [];
		unset( $GLOBALS['__wp_filters']['wpsimplesaml_network_activated'], $GLOBALS['__wp_cookie_cleared'], $GLOBALS['__wp_current_session_destroyed'] );
		putenv( 'VIP_SAML_ALLOW_SHA1' );
		putenv( 'VIP_SAML_KILL_SWITCH' );
		unset( $_ENV['VIP_SAML_ALLOW_SHA1'], $_ENV['VIP_SAML_KILL_SWITCH'] );
	}

	// ------------------------------------------------------------------
	// Fixtures
	// ------------------------------------------------------------------

	private static function keypair(): array {
		$pkey = openssl_pkey_new( [ 'private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA ] );
		$x509 = openssl_csr_sign( openssl_csr_new( [ 'CN' => 'unit-test-key' ], $pkey ), null, $pkey, 1 );
		openssl_x509_export( $x509, $cert );
		openssl_pkey_export( $pkey, $key );

		return [ $key, $cert ];
	}

	/**
	 * Production-faithful settings: strict, schema validation on, and
	 * wantMessagesSigned on (the root-bound signature must satisfy it).
	 *
	 * @param array $opts binding (IdP SLO binding, null for none listed), slo (false: no IdP SLO URL),
	 *                    sp_keypair (sign answers), rotation (a second trusted IdP cert).
	 */
	private static function config( array $opts = [] ): array {
		$idp = [
			'entityId'            => self::IDP,
			'singleSignOnService' => [ 'url' => self::IDP . '/sso' ],
			'x509cert'            => self::$idp[1],
		];

		if ( false !== ( $opts['slo'] ?? true ) ) {
			$idp['singleLogoutService'] = [ 'url' => self::IDP . '/slo' ];

			if ( isset( $opts['binding'] ) ) {
				$idp['singleLogoutService']['binding'] = $opts['binding'];
			}
		}

		if ( ! empty( $opts['rotation'] ) ) {
			$idp['x509certMulti'] = [ 'signing' => [ self::$idp[1], self::$other[1] ] ];
		}

		$sp       = [
			'entityId'                 => 'https://sp.example.com/',
			'assertionConsumerService' => [ 'url' => 'https://sp.example.com/sso/verify/' ],
			'singleLogoutService'      => [ 'url' => self::SLS ],
		];
		$security = [
			'wantMessagesSigned' => true,
			'wantXMLValidation'  => true,
		];

		if ( ! empty( $opts['sp_keypair'] ) ) {
			$sp['x509cert']                   = self::$other[1];
			$sp['privateKey']                 = self::$other[0];
			$security['logoutResponseSigned'] = true;
		}

		return [
			'strict'   => true,
			'debug'    => false,
			'sp'       => $sp,
			'idp'      => $idp,
			'security' => $security,
		];
	}

	private static function auth( array $opts = [] ): \OneLogin\Saml2\Auth {
		return new \OneLogin\Saml2\Auth( self::config( $opts ) );
	}

	/** An Auth stand-in whose Settings count every read of the SP private key. */
	private static function counting_auth( array $opts ) {
		$settings = new class( self::config( $opts ), false ) extends \OneLogin\Saml2\Settings {
			public static $sp_key_reads = 0;
			public function getSPkey() {
				++self::$sp_key_reads;
				return parent::getSPkey();
			}
		};
		$settings::$sp_key_reads = 0;

		return new class( $settings ) {
			public function __construct( public $settings ) {}
			public function getSettings() {
				return $this->settings;
			}
		};
	}

	private static function now( int $offset = 0 ): string {
		return gmdate( 'Y-m-d\TH:i:s\Z', time() + $offset );
	}

	/** An unsigned IdP LogoutRequest. */
	private static function request( string $id, string $name_id = self::JANE, string $attributes = '', string $inner = '' ): string {
		return '<samlp:LogoutRequest ' . self::NS . ' ID="' . $id . '" Version="2.0" IssueInstant="' . self::now() . '" Destination="' . self::SLS . '"' . $attributes . '>'
			. '<saml:Issuer>' . self::IDP . '</saml:Issuer>'
			. $inner
			. '<saml:NameID Format="' . self::EMAIL_FORMAT . '">' . $name_id . '</saml:NameID>'
			. '</samlp:LogoutRequest>';
	}

	/** An unsigned IdP LogoutResponse; null leaves the attribute or element out. */
	private static function response( string $id, ?string $in_response_to, ?string $issuer = self::IDP, ?string $destination = self::SLS, string $status = 'urn:oasis:names:tc:SAML:2.0:status:Success' ): string {
		return '<samlp:LogoutResponse ' . self::NS . ' ID="' . $id . '" Version="2.0" IssueInstant="' . self::now() . '"'
			. ( null === $in_response_to ? '' : ' InResponseTo="' . $in_response_to . '"' )
			. ( null === $destination ? '' : ' Destination="' . $destination . '"' ) . '>'
			. ( null === $issuer ? '' : '<saml:Issuer>' . $issuer . '</saml:Issuer>' )
			. '<samlp:Status><samlp:StatusCode Value="' . $status . '"/></samlp:Status>'
			. '</samlp:LogoutResponse>';
	}

	/**
	 * Sign an element like an IdP does (enveloped, exc-c14n, Signature right
	 * after Issuer), keeping its ID. $target picks what the Reference covers:
	 * the root (default) or the first element carrying that ID; the
	 * Signature always goes on the root. 'empty' as $target signs the whole
	 * document with `URI=""`.
	 */
	private static function sign( string $xml, ?string $key = null, ?string $cert = null, ?string $target = null, string $algorithm = 'sha256' ): string {
		$dom = new \DOMDocument();
		$dom->loadXML( $xml );
		$root = $dom->documentElement;

		if ( 'empty' === $target ) {
			$node = $dom;
		} elseif ( null === $target ) {
			$node = $root;
		} else {
			$node = ( new \DOMXPath( $dom ) )->query( '//*[@ID="' . $target . '"]' )->item( 0 );
		}

		$sha1 = 'sha1' === $algorithm;
		$dsig = new XMLSecurityDSig();
		$dsig->setCanonicalMethod( XMLSecurityDSig::EXC_C14N );
		$dsig->addReferenceList(
			[ $node ],
			$sha1 ? XMLSecurityDSig::SHA1 : XMLSecurityDSig::SHA256,
			[ 'http://www.w3.org/2000/09/xmldsig#enveloped-signature', XMLSecurityDSig::EXC_C14N ],
			[ 'id_name' => 'ID', 'overwrite' => false, 'force_uri' => 'empty' === $target ]
		);
		$private = new XMLSecurityKey( $sha1 ? XMLSecurityKey::RSA_SHA1 : XMLSecurityKey::RSA_SHA256, [ 'type' => 'private' ] );
		$private->loadKey( $key ?? self::$idp[0], false );
		$dsig->sign( $private );
		$dsig->add509Cert( $cert ?? self::$idp[1], true );

		$issuer = null;
		foreach ( $root->childNodes as $child ) {
			if ( $child instanceof \DOMElement && 'Issuer' === $child->localName ) {
				$issuer = $child;
				break;
			}
		}
		$dsig->insertSignature( $root, $issuer ? $issuer->nextSibling : $root->firstChild );

		return $dom->saveXML( $root );
	}

	/** A form body carrying $xml under $type, plus raw extra pairs. */
	private static function body( string $type, string $xml, string $extra = '' ): string {
		return $type . '=' . rawurlencode( base64_encode( $xml ) ) . $extra;
	}

	/**
	 * POST $body (and $query) to the HTTP-POST SLS path. `$_POST` and `$_GET`
	 * are parsed from the raw strings by PHP's own parser, as a real request
	 * would be.
	 *
	 * @return array{outcome: array, events: array, log: string}
	 */
	private function deliver( $auth, string $body, string $query = '' ): array {
		parse_str( $body, $post );
		parse_str( $query, $get );
		$_POST    = $post;
		$_GET     = $get;
		$_REQUEST = array_merge( $get, $post );
		$_SERVER  = array_merge(
			$this->server_backup,
			[
				'REQUEST_METHOD' => 'POST',
				'HTTP_HOST'      => 'sp.example.com',
				'HTTPS'          => 'on',
				'SERVER_PORT'    => 443,
				'REQUEST_URI'    => '/sso/sls' . ( '' === $query ? '' : '?' . $query ),
				'QUERY_STRING'   => $query,
			]
		);

		$outcome = null;
		$log     = self::audit_log_of( function () use ( $auth, $body, &$outcome ) {
			$outcome = process_post_logout( $auth, $body );
		} );

		return [
			'outcome' => $outcome,
			'events'  => self::events( $log ),
			'log'     => $log,
		];
	}

	private static function audit_log_of( callable $fn ): string {
		$log      = (string) tempnam( sys_get_temp_dir(), 'vipsso-post' );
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

	private function seed_jane(): void {
		$GLOBALS['__wp_users'][ self::JANE ]          = new WP_User( self::JANE_ID, self::JANE );
		$GLOBALS['__wp_sessions'][ self::JANE_ID ] = self::JANE_TOKENS;
	}

	/** Any record written: replay claims (table stand-in) or option rows. */
	private static function records(): array {
		return [ $GLOBALS['__wp_option_rows'], $GLOBALS['wpdb']->replay, $GLOBALS['wpdb']->name_id ];
	}

	/**
	 * The refusal contract: a 400 outcome, exactly $expected as the audit
	 * lines, Jane's sessions untouched, and nothing recorded as used.
	 */
	private function assertRefused( array $result, array $expected, array $records_before, string $label = '' ): void {
		$this->assertSame( [ 'action' => 'refuse' ], $result['outcome'], $label . ' ' . $result['log'] );
		$this->assertSame( $expected, $result['events'], $label );
		$this->assertSame( self::JANE_TOKENS, $GLOBALS['__wp_sessions'][ self::JANE_ID ] ?? null, $label . ': no session ended' );
		$this->assertSame( $records_before, self::records(), $label . ': nothing marked used' );
	}

	// ------------------------------------------------------------------
	// LogoutResponse: the Okta SP-initiated logout
	// ------------------------------------------------------------------

	/** Expected Output: a signed POST LogoutResponse answering our request lands on home and ends that user's session. */
	public function test_a_signed_post_logout_response_to_a_request_this_site_sent_lands_on_home(): void {
		record_outgoing_logout_request( '_sent-1', self::JANE_ID );
		$GLOBALS['__wp_current_user_id'] = self::JANE_ID;

		$result = $this->deliver( self::auth(), self::body( 'SAMLResponse', self::sign( self::response( '_resp-1', '_sent-1' ) ) ) );

		$this->assertSame( [ 'action' => 'home' ], $result['outcome'], $result['log'] );
		$this->assertSame( [], $result['events'] );
		$this->assertTrue( $GLOBALS['__wp_current_session_destroyed'] ?? false, 'the user who signed out loses this browser session' );
		$this->assertSame( 0, get_current_user_id() );
	}

	/** V-04: a response opened by another signed-in user lands them on home, signed in; a second use is refused. */
	public function test_a_post_logout_response_opened_by_another_user_does_not_sign_them_out_and_works_once(): void {
		record_outgoing_logout_request( '_sent-2', self::JANE_ID );
		$GLOBALS['__wp_current_user_id'] = 9;
		$body                            = self::body( 'SAMLResponse', self::sign( self::response( '_resp-2', '_sent-2' ) ) );

		$first = $this->deliver( self::auth(), $body );

		$this->assertSame( [ 'action' => 'home' ], $first['outcome'], $first['log'] );
		$this->assertArrayNotHasKey( '__wp_current_session_destroyed', $GLOBALS );
		$this->assertSame( 9, get_current_user_id() );

		$second = $this->deliver( self::auth(), $body );

		$this->assertSame( [ 'action' => 'refuse' ], $second['outcome'] );
		$this->assertSame( [ [ 'event' => 'slo_response_rejected', 'reason' => 'replayed', 'request' => substr( md5( '_sent-2' ), 0, 12 ) ] ], $second['events'] );
	}

	/** The Redirect path and the POST path share one claim: a response used over one binding is refused on the other. */
	public function test_the_post_claim_is_the_redirect_claim(): void {
		record_outgoing_logout_request( '_sent-3', self::JANE_ID );

		$this->assertSame( [ 'action' => 'home' ], $this->deliver( self::auth(), self::body( 'SAMLResponse', self::sign( self::response( '_resp-3a', '_sent-3' ) ) ) )['outcome'] );

		$again = $this->deliver( self::auth(), self::body( 'SAMLResponse', self::sign( self::response( '_resp-3b', '_sent-3' ) ) ) );
		$this->assertSame( 'replayed', $again['events'][0]['reason'], 'a second, differently identified response to the same request' );
		$this->assertTrue( \WPVIP\SSO\Security\is_replayed_logout_response( '_sent-3' ), 'the Redirect path sees the same claim' );
	}

	/** Each LogoutResponse rule refuses with its own reason and ends nothing. */
	public function test_post_logout_response_refusals(): void {
		$this->seed_jane();
		record_outgoing_logout_request( '_sent-4', self::JANE_ID );
		$GLOBALS['__wp_current_user_id'] = self::JANE_ID;

		$cases = [
			'unknown request'         => [ self::response( '_r-a', '_never-sent' ), [ 'event' => 'slo_response_rejected', 'reason' => 'unknown_request', 'request' => substr( md5( '_never-sent' ), 0, 12 ) ] ],
			'no InResponseTo'         => [ self::response( '_r-b', null ), [ 'event' => 'slo_response_rejected', 'reason' => 'no_in_response_to' ] ],
			'no Issuer'               => [ self::response( '_r-c', '_sent-4', null ), [ 'event' => 'slo_response_rejected', 'reason' => 'wrong_issuer' ] ],
			'another Issuer'          => [ self::response( '_r-d', '_sent-4', 'https://idp.attacker.example' ), [ 'event' => 'slo_response_rejected', 'reason' => 'wrong_issuer' ] ],
			'Destination extended'    => [ self::response( '_r-e', '_sent-4', self::IDP, self::SLS . '/x' ), [ 'event' => 'slo_response_rejected', 'reason' => 'wrong_destination' ] ],
			'Destination elsewhere'   => [ self::response( '_r-f', '_sent-4', self::IDP, 'https://other.example/sso/sls' ), [ 'event' => 'slo_response_rejected', 'reason' => 'wrong_destination' ] ],
			'no Destination'          => [ self::response( '_r-h', '_sent-4', self::IDP, null ), [ 'event' => 'slo_response_rejected', 'reason' => 'wrong_destination' ] ],
			'no status code'          => [ str_replace( '<samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/>', '', self::response( '_r-g', '_sent-4' ) ), [ 'event' => 'slo_response_rejected', 'reason' => 'missing_status' ] ],
		];

		foreach ( $cases as $label => [ $xml, $event ] ) {
			$before = self::records();
			$result = $this->deliver( self::auth(), self::body( 'SAMLResponse', self::sign( $xml ) ) );

			$this->assertRefused( $result, [ $event ], $before, $label );
			$this->assertArrayNotHasKey( '__wp_current_session_destroyed', $GLOBALS, $label );
		}

	}

	/**
	 * PA-vip-sso-150 (review Q7, SAML bindings 3.5.5.2): a signed POST
	 * LogoutResponse must carry a Destination. Without one it is refused as
	 * `wrong_destination` before the claim, so the request stays answerable.
	 * On f1c629c it was accepted.
	 */
	public function test_a_post_logout_response_without_destination_is_refused_before_the_claim(): void {
		$this->seed_jane();
		record_outgoing_logout_request( '_sent-nodest', self::JANE_ID );
		$before = self::records();

		$result = $this->deliver( self::auth(), self::body( 'SAMLResponse', self::sign( self::response( '_r-nodest', '_sent-nodest', self::IDP, null ) ) ) );

		$this->assertRefused( $result, [ [ 'event' => 'slo_response_rejected', 'reason' => 'wrong_destination' ] ], $before, 'no Destination' );
		$this->assertSame( [ 'action' => 'home' ], $this->deliver( self::auth(), self::body( 'SAMLResponse', self::sign( self::response( '_r-dest', '_sent-nodest' ) ) ) )['outcome'], 'the request is still answerable' );
	}

	/**
	 * PA-vip-sso-150 (Okta run 7): a signed POST LogoutResponse that passes
	 * every check but whose status is not Success is claimed once, writes one
	 * `slo_response_warning` with the top and second-level status codes
	 * (never the StatusMessage, and `other` for a value that is not a SAML
	 * status URN), ends the signed-out user's session as a Success one would,
	 * and lands on home. A replay is refused. On f1c629c it was refused
	 * (`slo_response_rejected` `logout_not_success`).
	 */
	public function test_a_post_logout_response_that_is_not_success_lands_on_home_with_a_warning(): void {
		record_outgoing_logout_request( '_sent-150', self::JANE_ID );
		$GLOBALS['__wp_current_user_id'] = self::JANE_ID;
		$xml                             = str_replace(
			'<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Responder"/></samlp:Status>',
			'<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Responder"><samlp:StatusCode Value="okta says marker-150"/></samlp:StatusCode><samlp:StatusMessage>marker-150-idp-text</samlp:StatusMessage></samlp:Status>',
			self::response( '_resp-150', '_sent-150', self::IDP, self::SLS, 'urn:oasis:names:tc:SAML:2.0:status:Responder' )
		);
		$body                            = self::body( 'SAMLResponse', self::sign( $xml ) );
		$before                          = self::records();

		$first = $this->deliver( self::auth(), $body );

		$this->assertSame( [ 'action' => 'home' ], $first['outcome'], $first['log'] );
		$this->assertSame(
			[ [ 'event' => 'slo_response_warning', 'reason' => 'logout_not_success', 'status' => 'urn:oasis:names:tc:SAML:2.0:status:Responder', 'sub_status' => 'other' ] ],
			$first['events'],
			'one warning line'
		);
		$this->assertStringNotContainsString( 'marker-150', $first['log'], 'neither StatusMessage nor a free-text code is logged' );
		$this->assertNotSame( $before, self::records(), 'claimed' );
		$this->assertTrue( $GLOBALS['__wp_current_session_destroyed'] ?? false, 'the user who signed out loses this browser session, as for Success' );
		$this->assertSame( 0, get_current_user_id() );

		$second = $this->deliver( self::auth(), $body );

		$this->assertSame( [ 'action' => 'refuse' ], $second['outcome'] );
		$this->assertSame( [ [ 'event' => 'slo_response_rejected', 'reason' => 'replayed', 'request' => substr( md5( '_sent-150' ), 0, 12 ) ] ], $second['events'] );
	}

	/** PA-vip-sso-150, V-04: another signed-in user who opens a non-Success POST response stays signed in. */
	public function test_a_post_non_success_response_opened_by_another_user_does_not_sign_them_out(): void {
		record_outgoing_logout_request( '_sent-150-v04', self::JANE_ID );
		$GLOBALS['__wp_current_user_id'] = 9;

		$result = $this->deliver( self::auth(), self::body( 'SAMLResponse', self::sign( self::response( '_resp-150-v04', '_sent-150-v04', self::IDP, self::SLS, 'urn:oasis:names:tc:SAML:2.0:status:Requester' ) ) ) );

		$this->assertSame( [ 'action' => 'home' ], $result['outcome'], $result['log'] );
		$this->assertSame( [ [ 'event' => 'slo_response_warning', 'reason' => 'logout_not_success', 'status' => 'urn:oasis:names:tc:SAML:2.0:status:Requester' ] ], $result['events'] );
		$this->assertArrayNotHasKey( '__wp_current_session_destroyed', $GLOBALS );
		$this->assertSame( 9, get_current_user_id() );
	}

	/**
	 * PA-vip-sso-148 (human review 0.12.0): the response rule runs before
	 * php-saml's checks, as on the Redirect path (PA-vip-sso-146), so a
	 * present but wrong Issuer or Destination is one audit shape on both
	 * bindings: `slo_response_rejected` with a `reason`, never `slo_rejected`
	 * with php-saml's `error`. On b0ea2f7 php-saml ran first and logged
	 * `slo_rejected` `error` `wrong_issuer` / `wrong_destination`.
	 */
	public function test_a_wrong_issuer_or_destination_post_response_is_audited_as_on_redirect(): void {
		$this->seed_jane();
		record_outgoing_logout_request( '_sent-shape', self::JANE_ID );

		$cases = [
			'wrong Issuer'      => [ self::response( '_r-shape-a', '_sent-shape', 'https://idp.attacker.example' ), 'wrong_issuer' ],
			'wrong Destination' => [ self::response( '_r-shape-b', '_sent-shape', self::IDP, 'https://other.example/sso/sls' ), 'wrong_destination' ],
		];

		foreach ( $cases as $label => [ $xml, $reason ] ) {
			$before = self::records();
			$result = $this->deliver( self::auth(), self::body( 'SAMLResponse', self::sign( $xml ) ) );

			$this->assertRefused( $result, [ [ 'event' => 'slo_response_rejected', 'reason' => $reason ] ], $before, $label );
			$this->assertNotContains( 'slo_rejected', array_column( $result['events'], 'event' ), $label . ': not php-saml\'s event' );
		}

		// The request the refusals answered is still outstanding: the genuine response lands once.
		$this->assertSame( [ 'action' => 'home' ], $this->deliver( self::auth(), self::body( 'SAMLResponse', self::sign( self::response( '_r-shape-c', '_sent-shape' ) ) ) )['outcome'] );
	}

	// ------------------------------------------------------------------
	// LogoutRequest: IdP-initiated logout
	// ------------------------------------------------------------------

	/** A signed POST LogoutRequest ends every session of the named user and is answered by redirect (Redirect listed or no binding named). */
	public function test_a_signed_post_logout_request_ends_the_named_users_sessions_and_is_answered_by_redirect(): void {
		foreach ( [ 'no binding named' => null, 'redirect listed' => \OneLogin\Saml2\Constants::BINDING_HTTP_REDIRECT ] as $label => $binding ) {
			$this->seed_jane();
			$id     = '_req-redirect-' . md5( $label );
			$result = $this->deliver( self::auth( [ 'binding' => $binding ] ), self::body( 'SAMLRequest', self::sign( self::request( $id ) ) ) );

			$this->assertSame( 'redirect', $result['outcome']['action'] ?? null, $label . ' ' . $result['log'] );
			$this->assertStringStartsWith( self::IDP . '/slo?SAMLResponse=', $result['outcome']['url'], $label );
			$this->assertSame( [], $GLOBALS['__wp_sessions'][ self::JANE_ID ], $label . ': every session ended' );
			$this->assertSame( [ [ 'event' => 'slo_sessions_ended', 'user_id' => self::JANE_ID ] ], $result['events'], $label );

			parse_str( (string) parse_url( $result['outcome']['url'], PHP_URL_QUERY ), $answer );
			$response = gzinflate( base64_decode( $answer['SAMLResponse'] ) );
			$this->assertStringContainsString( 'InResponseTo="' . $id . '"', $response, $label );
			$this->assertArrayNotHasKey( 'Signature', $answer, $label . ': no SP keypair, unsigned as today' );
		}
	}

	/** With an SP keypair the redirect answer carries the detached signature, as the Redirect path's does. */
	public function test_the_redirect_answer_is_signed_with_the_sp_key_and_echoes_relay_state(): void {
		$this->seed_jane();
		$result = $this->deliver( self::auth( [ 'sp_keypair' => true ] ), self::body( 'SAMLRequest', self::sign( self::request( '_req-signed' ) ), '&RelayState=' . rawurlencode( 'state-1' ) ) );

		$this->assertSame( 'redirect', $result['outcome']['action'], $result['log'] );
		$query = (string) parse_url( $result['outcome']['url'], PHP_URL_QUERY );
		parse_str( $query, $answer );
		$this->assertSame( 'state-1', $answer['RelayState'] );
		$this->assertSame( 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256', $answer['SigAlg'] );

		$signed = substr( $query, 0, strpos( $query, '&Signature=' ) );
		$this->assertSame( 1, openssl_verify( $signed, base64_decode( $answer['Signature'] ), self::$other[1], OPENSSL_ALGO_SHA256 ), 'signed by the SP key over the parameters sent' );
	}

	/** An IdP that lists only HTTP-POST is answered with an auto-submitting form, signed with the SP key. */
	public function test_an_idp_that_lists_only_post_is_answered_by_a_signed_form(): void {
		$this->seed_jane();
		$result = $this->deliver( self::auth( [ 'binding' => \OneLogin\Saml2\Constants::BINDING_HTTP_POST, 'sp_keypair' => true ] ), self::body( 'SAMLRequest', self::sign( self::request( '_req-form' ) ), '&RelayState=abc' ) );

		$this->assertSame( 'post', $result['outcome']['action'], $result['log'] );
		$this->assertSame( self::IDP . '/slo', $result['outcome']['url'] );
		$this->assertSame( [ 'SAMLResponse', 'RelayState' ], array_keys( $result['outcome']['fields'] ) );
		$this->assertSame( 'abc', $result['outcome']['fields']['RelayState'] );

		$dom = new \DOMDocument();
		$dom->loadXML( base64_decode( $result['outcome']['fields']['SAMLResponse'] ) );
		$this->assertSame( 'LogoutResponse', $dom->documentElement->localName );
		$this->assertSame( '_req-form', $dom->documentElement->getAttribute( 'InResponseTo' ) );
		$this->assertTrue( \OneLogin\Saml2\Utils::validateSign( $dom, self::$other[1], null, 'sha1', '/samlp:LogoutResponse/ds:Signature' ), 'enveloped signature by the SP key' );

		// Without a keypair the form carries the unsigned response, as the Redirect path sends one unsigned.
		$this->seed_jane();
		$plain = $this->deliver( self::auth( [ 'binding' => \OneLogin\Saml2\Constants::BINDING_HTTP_POST ] ), self::body( 'SAMLRequest', self::sign( self::request( '_req-form-2' ) ) ) );
		$this->assertSame( [ 'SAMLResponse' ], array_keys( $plain['outcome']['fields'] ) );
		$this->assertStringNotContainsString( 'Signature', base64_decode( $plain['outcome']['fields']['SAMLResponse'] ) );
	}

	/** The form escapes every value and posts only to the IdP URL. */
	public function test_the_response_form_escapes_what_it_echoes(): void {
		$html = post_logout_response_form( self::IDP . '/slo', [ 'SAMLResponse' => 'PHg+', 'RelayState' => '"><script>alert(1)</script>' ] );

		$this->assertStringContainsString( 'action="' . self::IDP . '/slo"', $html );
		$this->assertStringNotContainsString( '<script>alert(1)', $html );
		$this->assertSame( 1, substr_count( $html, '<script>' ), 'only the auto-submit script' );
		$this->assertStringContainsString( '<button type="submit">', $html, 'works without script' );
	}

	/**
	 * PA-vip-sso-148: the answer page is a titled document with a language, a
	 * line saying what is happening, and a visible, named submit button inside
	 * the form for a browser that runs no script; the only script submits it.
	 * The e2e spec runs axe and the keyboard on the real page.
	 */
	public function test_the_response_form_is_an_accessible_document(): void {
		$html = post_logout_response_form( self::IDP . '/slo', [ 'SAMLResponse' => 'PHg+' ] );

		$this->assertMatchesRegularExpression( '#^<!DOCTYPE html><html lang="[a-zA-Z]{2,3}(-[a-zA-Z0-9]+)*">#', $html, 'doctype and a language' );
		$this->assertStringContainsString( '<meta charset="utf-8">', $html );
		$this->assertStringContainsString( '<title>Signing out</title>', $html );
		$this->assertStringContainsString( '<p>Finishing sign-out at your identity provider.</p>', $html );
		$this->assertMatchesRegularExpression( '#<form id="vip-sso-slo-response"[^>]*>.*<button type="submit">Continue</button></form>#s', $html, 'a named button inside the form, not hidden' );
		$this->assertStringNotContainsString( '<noscript>', $html, 'the button is shown with or without script' );
		$this->assertSame( '<script>document.getElementById("vip-sso-slo-response").submit();</script>', substr( $html, strpos( $html, '<script>' ), strlen( '<script>document.getElementById("vip-sso-slo-response").submit();</script>' ) ) );
	}

	/** RelayState is never a redirect target; with no IdP SLO URL the request is handled and lands on home. */
	public function test_relay_state_is_never_a_target_and_no_slo_url_lands_on_home(): void {
		$this->seed_jane();
		$result = $this->deliver( self::auth( [ 'slo' => false ] ), self::body( 'SAMLRequest', self::sign( self::request( '_req-noslo' ) ), '&RelayState=' . rawurlencode( 'https://attacker.example.net/x' ) ) );

		$this->assertSame( [ 'action' => 'home' ], $result['outcome'], $result['log'] );
		$this->assertSame( [], $GLOBALS['__wp_sessions'][ self::JANE_ID ] );
		$this->assertContains( [ 'event' => 'slo_response_not_sent', 'reason' => 'no_idp_slo_url' ], $result['events'] );
		$this->assertStringNotContainsString( 'attacker', $result['log'] );

		// An over-long RelayState is not echoed.
		$this->seed_jane();
		$long = $this->deliver( self::auth(), self::body( 'SAMLRequest', self::sign( self::request( '_req-long-relay' ) ), '&RelayState=' . str_repeat( 'a', 81 ) ) );
		$this->assertStringNotContainsString( 'RelayState', $long['outcome']['url'] );
	}

	/** An IdP whose listed SLO binding is neither Redirect nor POST is not answered; the sessions still end. */
	public function test_an_unanswerable_idp_binding_lands_on_home(): void {
		$this->seed_jane();
		$result = $this->deliver( self::auth( [ 'binding' => 'urn:oasis:names:tc:SAML:2.0:bindings:SOAP' ] ), self::body( 'SAMLRequest', self::sign( self::request( '_req-soap-only' ) ) ) );

		$this->assertSame( [ 'action' => 'home' ], $result['outcome'], $result['log'] );
		$this->assertSame( [], $GLOBALS['__wp_sessions'][ self::JANE_ID ] );
		$this->assertContains( [ 'event' => 'slo_response_not_sent', 'reason' => 'unsupported_binding' ], $result['events'] );
	}

	/** The rotation certificate (VIP_SAML_IDP_CERT_NEW) is trusted, as on the sign-in path. */
	public function test_a_request_signed_by_the_rotation_certificate_is_accepted(): void {
		$this->seed_jane();
		$xml = self::sign( self::request( '_req-rotated' ), self::$other[0], self::$other[1] );

		$this->assertSame( 'refuse', $this->deliver( self::auth(), self::body( 'SAMLRequest', $xml ) )['outcome']['action'], 'untrusted without the rotation cert' );
		$this->assertSame( 'redirect', $this->deliver( self::auth( [ 'rotation' => true ] ), self::body( 'SAMLRequest', $xml ) )['outcome']['action'] );
	}

	/** Replay: a POSTed request ID is claimed in the replay store and a second delivery is refused. */
	public function test_a_post_logout_request_is_accepted_once(): void {
		$this->seed_jane();
		$body = self::body( 'SAMLRequest', self::sign( self::request( '_req-once', self::JANE, ' NotOnOrAfter="' . self::now( 300 ) . '"' ) ) );

		$this->assertSame( 'redirect', $this->deliver( self::auth(), $body )['outcome']['action'] );
		$this->assertTrue( \WPVIP\SSO\Security\is_replayed_logout_request( '_req-once', time() + 300 ), 'claimed under the logout-request kind' );

		$this->seed_jane();
		$before = self::records();
		$this->assertRefused( $this->deliver( self::auth(), $body ), [ [ 'event' => 'slo_request_rejected', 'reason' => 'replayed', 'request' => substr( md5( '_req-once' ), 0, 12 ) ] ], $before );
	}

	/** php-saml's request checks (NotOnOrAfter, Destination, Issuer) and the IssueInstant bound apply, as on Redirect. */
	public function test_post_logout_request_refusals(): void {
		$this->seed_jane();

		$expired     = self::request( '_q-a', self::JANE, ' NotOnOrAfter="' . self::now( -600 ) . '"' );
		$destination = str_replace( 'Destination="' . self::SLS . '"', 'Destination="https://other.example/sso/sls"', self::request( '_q-b' ) );
		$issuer      = str_replace( '<saml:Issuer>' . self::IDP, '<saml:Issuer>https://idp.attacker.example', self::request( '_q-c' ) );
		$stale       = str_replace( 'IssueInstant="' . self::now() . '"', 'IssueInstant="' . self::now( -2 * 86400 ) . '"', self::request( '_q-d' ) );

		$cases = [
			'expired'       => [ $expired, [ 'event' => 'slo_rejected', 'error' => 'response_expired' ] ],
			'destination'   => [ $destination, [ 'event' => 'slo_rejected', 'error' => 'wrong_destination' ] ],
			'issuer'        => [ $issuer, [ 'event' => 'slo_rejected', 'error' => 'wrong_issuer' ] ],
			'stale request' => [ $stale, [ 'event' => 'slo_request_rejected', 'reason' => 'stale' ] ],
		];

		foreach ( $cases as $label => [ $xml, $event ] ) {
			$before = self::records();
			$this->assertRefused( $this->deliver( self::auth(), self::body( 'SAMLRequest', self::sign( $xml ) ) ), [ $event ], $before, $label );
		}
	}

	/**
	 * PA-vip-sso-148 (human review 0.12.0, Q on V4-06): a signed POST
	 * LogoutRequest with no Destination attribute is accepted. php-saml checks
	 * Destination only when it is present, as on the Redirect binding; this
	 * pins that behavior so a change to it is a visible decision.
	 */
	public function test_a_signed_post_logout_request_without_destination_is_accepted(): void {
		$this->seed_jane();
		$xml = str_replace( ' Destination="' . self::SLS . '"', '', self::request( '_req-no-dest' ) );
		$this->assertStringNotContainsString( 'Destination=', $xml, 'the fixture has no Destination' );

		$result = $this->deliver( self::auth(), self::body( 'SAMLRequest', self::sign( $xml ) ) );

		$this->assertSame( 'redirect', $result['outcome']['action'] ?? null, $result['log'] );
		$this->assertSame( [], $GLOBALS['__wp_sessions'][ self::JANE_ID ], 'the named user\'s sessions ended' );
		$this->assertSame( [ [ 'event' => 'slo_sessions_ended', 'user_id' => self::JANE_ID ] ], $result['events'] );
	}

	/** Per-site SSO configs: the Redirect path's IdP scope applies unchanged (only this site's SAML sessions of an unbound account end). */
	public function test_per_site_mode_scopes_the_sessions_a_post_logout_ends(): void {
		$GLOBALS['__wp_is_multisite'] = true;
		$GLOBALS['__vip_env']         = [ 'WPVIP_SSO_NETWORK_MODE' => 'false' ];
		add_filter( 'wpsimplesaml_network_activated', '\\WPVIP\\SSO\\network_mode', 10 );
		$GLOBALS['__wp_current_blog'] = 2;
		$GLOBALS['__wp_users'][ self::JANE ]       = new WP_User( self::JANE_ID, self::JANE );
		$GLOBALS['__wp_sessions'][ self::JANE_ID ] = [
			'pw'     => [ 'login' => 1 ],
			'saml-2' => [ 'vip_saml' => true, 'vip_saml_site' => 2 ],
			'saml-3' => [ 'vip_saml' => true, 'vip_saml_site' => 3 ],
		];

		$result = $this->deliver( self::auth(), self::body( 'SAMLRequest', self::sign( self::request( '_req-site' ) ) ) );

		$this->assertSame( 'redirect', $result['outcome']['action'], $result['log'] );
		$this->assertSame( [ 'pw', 'saml-3' ], array_keys( $GLOBALS['__wp_sessions'][ self::JANE_ID ] ) );
		$this->assertSame( [ [ 'event' => 'slo_sessions_ended', 'user_id' => self::JANE_ID, 'scope' => 'site', 'count' => 1 ] ], $result['events'] );
	}

	/** Both bindings end sessions through the same function, so the lookup and scope rules cannot drift apart. */
	public function test_the_post_and_redirect_paths_share_the_session_ending_code(): void {
		$code = (string) file_get_contents( dirname( __DIR__ ) . '/src/security.php' );

		foreach ( [ 'function end_sessions_named_in(', 'function decide_post_logout(' ] as $signature ) {
			$start = strpos( $code, $signature );
			$body  = substr( $code, $start, strpos( $code, "\n}\n", $start ) - $start );
			$this->assertStringContainsString( 'end_sessions_named_in_front_channel_request(', $body, $signature );
		}

		$start = strpos( $code, 'function decide_post_logout(' );
		$body  = substr( $code, $start, strpos( $code, "\n}\n", $start ) - $start );
		$this->assertStringContainsString( 'end_session_answered_by_response(', $body );
		$this->assertStringContainsString( 'claim_logout_message(', $body );
		$this->assertStringNotContainsString( 'destroy_all(', $body );
	}

	// ------------------------------------------------------------------
	// Ambiguity
	// ------------------------------------------------------------------

	/** Every parameter shape the binding and PHP could read differently is refused as ambiguous_message. */
	public function test_ambiguous_parameters_are_refused_before_anything_else(): void {
		$this->seed_jane();
		$signed  = base64_encode( self::sign( self::request( '_amb' ) ) );
		$encoded = rawurlencode( $signed );
		$valid   = 'SAMLRequest=' . $encoded;

		$cases = [
			'both messages'             => [ $valid . '&SAMLResponse=' . $encoded, '' ],
			'message also in the query' => [ $valid, 'SAMLRequest=' . $encoded ],
			'other message in query'    => [ $valid, 'SAMLResponse=' . $encoded ],
			'Signature in the query'    => [ $valid, 'Signature=abc' ],
			'SigAlg in the query'       => [ $valid, 'SigAlg=x' ],
			'encoded name in the query' => [ $valid, 'Rel%61yState=x' ],
			'encoded message in query'  => [ $valid, 'SAML%52esponse=' . $encoded ],
			'encoded name in the body'  => [ 'SAML%52equest=' . $encoded, '' ],
			'plus in the name'          => [ 'SAMLRequest+=' . $encoded, '' ],
			'leading space in the name' => [ '%20SAMLRequest=' . $encoded, '' ],
			'array name'                => [ 'SAMLRequest[]=' . $encoded, '' ],
			'duplicate, same value'     => [ $valid . '&' . $valid, '' ],
			'duplicate RelayState'      => [ $valid . '&RelayState=a&RelayState=a', '' ],
			'encoded duplicate'         => [ $valid . '&SAMLReques%74=' . $encoded, '' ],
		];

		foreach ( $cases as $label => [ $body, $query ] ) {
			$before = self::records();
			$this->assertRefused( $this->deliver( self::auth(), $body, $query ), [ [ 'event' => 'slo_rejected', 'reason' => 'ambiguous_message' ] ], $before, $label );
		}

		// The same message, unambiguous, is accepted (the cases above fail on the rule, not the message).
		$this->assertSame( 'redirect', $this->deliver( self::auth(), $valid )['outcome']['action'] );
	}

	/** A body PHP parsed that the raw body does not hold (multipart, or a mismatch) is refused. */
	public function test_post_fields_the_raw_body_does_not_spell_are_refused(): void {
		$this->seed_jane();
		$_POST    = [ 'SAMLRequest' => base64_encode( self::sign( self::request( '_mp' ) ) ) ];
		$_GET     = [];
		$_SERVER  = array_merge( $this->server_backup, [ 'REQUEST_METHOD' => 'POST', 'QUERY_STRING' => '' ] );
		$outcome  = null;
		$log      = self::audit_log_of( function () use ( &$outcome ) {
			$outcome = process_post_logout( self::auth(), '' );
		} );

		$this->assertSame( [ 'action' => 'refuse' ], $outcome );
		$this->assertSame( [ [ 'event' => 'slo_rejected', 'reason' => 'ambiguous_message' ] ], self::events( $log ) );
		$this->assertSame( self::JANE_TOKENS, $GLOBALS['__wp_sessions'][ self::JANE_ID ] );
	}

	// ------------------------------------------------------------------
	// Signature
	// ------------------------------------------------------------------

	/** No signature at all: unsigned, for either message. */
	public function test_an_unsigned_message_is_refused(): void {
		$this->seed_jane();
		record_outgoing_logout_request( '_sent-u', self::JANE_ID );

		$before = self::records();
		$this->assertRefused( $this->deliver( self::auth(), self::body( 'SAMLRequest', self::request( '_u-1' ) ) ), [ [ 'event' => 'slo_request_rejected', 'reason' => 'unsigned' ] ], $before, 'request' );
		$this->assertRefused( $this->deliver( self::auth(), self::body( 'SAMLResponse', self::response( '_u-2', '_sent-u' ) ) ), [ [ 'event' => 'slo_response_rejected', 'reason' => 'unsigned' ] ], $before, 'response' );
	}

	/** A signature by an untrusted key, or over content changed after signing, is invalid_signature. */
	public function test_a_wrong_key_or_altered_content_is_an_invalid_signature(): void {
		$this->seed_jane();
		$wrong_key = self::sign( self::request( '_w-1' ), self::$other[0], self::$other[1] );
		$altered   = str_replace( self::JANE . '</saml:NameID>', 'someone@example.com</saml:NameID>', self::sign( self::request( '_w-2' ) ) );
		$appended  = str_replace( '</samlp:LogoutRequest>', '<samlp:SessionIndex>x</samlp:SessionIndex></samlp:LogoutRequest>', self::sign( self::request( '_w-3' ) ) );

		foreach ( [ 'wrong key' => $wrong_key, 'altered NameID' => $altered, 'element appended' => $appended ] as $label => $xml ) {
			$before = self::records();
			$this->assertRefused( $this->deliver( self::auth(), self::body( 'SAMLRequest', $xml ) ), [ [ 'event' => 'slo_rejected', 'reason' => 'invalid_signature', 'detail' => 'signature_invalid' ] ], $before, $label );
		}
	}

	/**
	 * XSW: every way of reusing a genuine IdP signature on a message the
	 * sender wrote is refused before php-saml or the session code sees it.
	 */
	public function test_signature_wrapping_variants_are_refused(): void {
		$this->seed_jane();

		// A genuine IdP-signed request naming someone else, captured by the sender.
		$genuine = preg_replace( '/^<\?xml[^?]*\?>\s*/', '', self::sign( self::request( '_genuine', 'mallory@example.com' ) ) );

		// (1) The signature sits on a child element; the root is unsigned.
		$child_signed = self::request( '_xsw-1', self::JANE, '', '<samlp:Extensions>' . $genuine . '</samlp:Extensions>' );

		// (2) A second, unsigned root wraps the signed one.
		$wrapped_root = '<samlp:LogoutRequest ' . self::NS . ' ID="_xsw-2" Version="2.0" IssueInstant="' . self::now() . '" Destination="' . self::SLS . '"><saml:Issuer>' . self::IDP . '</saml:Issuer><saml:NameID Format="' . self::EMAIL_FORMAT . '">' . self::JANE . '</saml:NameID>' . $genuine . '</samlp:LogoutRequest>';

		// (3) The signature moved onto the sender's root, still referencing the wrapped original.
		$dom = new \DOMDocument();
		$dom->loadXML( $child_signed );
		$sig    = $dom->getElementsByTagNameNS( 'http://www.w3.org/2000/09/xmldsig#', 'Signature' )->item( 0 );
		$issuer = $dom->documentElement->getElementsByTagNameNS( 'urn:oasis:names:tc:SAML:2.0:assertion', 'Issuer' )->item( 0 );
		$dom->documentElement->insertBefore( $sig, $issuer->nextSibling );
		$moved = $dom->saveXML( $dom->documentElement );

		// (4) A root signature, by the IdP key, whose Reference names another element's ID.
		$other_id = self::sign( self::request( '_xsw-4', self::JANE, '', '<samlp:Extensions><x:Blob xmlns:x="urn:example:x" ID="_blob">b</x:Blob></samlp:Extensions>' ), null, null, '_blob' );

		// (5) The root ID is also carried by the wrapped element.
		$duplicate = str_replace( 'ID="_genuine"', 'ID="_xsw-5"', self::sign( self::request( '_xsw-5', self::JANE, '', '<samlp:Extensions>' . str_replace( 'ID="_genuine"', 'ID="_xsw-5"', $genuine ) . '</samlp:Extensions>' ) ) );

		// (6) A whole-document Reference (URI=""): accepted on SOAP, not on this binding.
		$whole = self::sign( self::request( '_xsw-6' ), null, null, 'empty' );

		// (7) A signed LogoutResponse posted as a LogoutRequest (wrong root).
		$wrong_root = self::sign( self::response( '_xsw-7', '_none' ) );

		$cases = [
			'signature on a child element'  => [ $child_signed, 'no_root_signature' ],
			'second unsigned root wrapped'  => [ $wrapped_root, 'no_root_signature' ],
			'signature moved to the root'   => [ $moved, 'reference_not_root' ],
			'reference to another ID'       => [ $other_id, 'reference_not_root' ],
			'root ID duplicated inside'     => [ $duplicate, 'duplicate_id' ],
			'whole-document reference'      => [ $whole, 'reference_not_root' ],
			'response posted as a request'  => [ $wrong_root, 'wrong_root' ],
		];

		// The strong forms: the moved and other-ID signatures verify cryptographically.
		foreach ( [ $moved, $other_id ] as $xml ) {
			$check = new \DOMDocument();
			$check->loadXML( $xml );
			$this->assertTrue( \OneLogin\Saml2\Utils::validateSign( $check, self::$idp[1], null, 'sha1', '/samlp:LogoutRequest/ds:Signature' ), 'fixture: the root signature itself verifies' );
		}

		foreach ( $cases as $label => [ $xml, $detail ] ) {
			$before = self::records();
			$this->assertRefused( $this->deliver( self::auth(), self::body( 'SAMLRequest', $xml ) ), [ [ 'event' => 'slo_rejected', 'reason' => 'invalid_signature', 'detail' => $detail ] ], $before, $label );
		}
	}

	/** Two signatures on the root are refused. */
	public function test_two_root_signatures_are_refused(): void {
		$this->seed_jane();
		$twice  = self::sign( self::sign( self::request( '_two' ) ) );
		$before = self::records();

		$this->assertRefused( $this->deliver( self::auth(), self::body( 'SAMLRequest', $twice ) ), [ [ 'event' => 'slo_rejected', 'reason' => 'invalid_signature', 'detail' => 'multiple_root_signatures' ] ], $before );
	}

	/** RSA-SHA1 is refused by its identifier; VIP_SAML_ALLOW_SHA1 lets it through, audited. */
	public function test_sha1_is_refused_unless_the_escape_hatch_is_on(): void {
		$this->seed_jane();
		$xml    = self::sign( self::request( '_sha1' ), null, null, null, 'sha1' );
		$before = self::records();

		$this->assertRefused(
			$this->deliver( self::auth(), self::body( 'SAMLRequest', $xml ) ),
			[ [ 'event' => 'slo_request_rejected', 'reason' => 'weak_algorithm', 'detail' => 'signature_method', 'algorithm' => 'rsa_sha1', 'binding' => 'post' ] ],
			$before
		);

		putenv( 'VIP_SAML_ALLOW_SHA1=true' );
		$allowed = $this->deliver( self::auth(), self::body( 'SAMLRequest', $xml ) );

		$this->assertSame( 'redirect', $allowed['outcome']['action'], $allowed['log'] );
		$this->assertSame( [ 'event' => 'slo_request_warning', 'reason' => 'weak_algorithm_allowed', 'detail' => 'signature_method', 'algorithm' => 'rsa_sha1', 'binding' => 'post' ], $allowed['events'][0] );
	}

	/** An unknown signature algorithm stays refused with the hatch on. */
	public function test_an_unknown_algorithm_is_refused(): void {
		$this->seed_jane();
		putenv( 'VIP_SAML_ALLOW_SHA1=true' );
		$xml    = str_replace( 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256', 'urn:example:made-up', self::sign( self::request( '_alg' ) ) );
		$before = self::records();

		$this->assertRefused( $this->deliver( self::auth(), self::body( 'SAMLRequest', $xml ) ), [ [ 'event' => 'slo_request_rejected', 'reason' => 'weak_algorithm', 'detail' => 'signature_method', 'algorithm' => 'unlisted', 'binding' => 'post' ] ], $before );
	}

	/** An EncryptedID is never decrypted on this path, even under a genuine root signature (the SOAP rule). */
	public function test_an_encrypted_name_id_is_refused_without_touching_the_sp_key(): void {
		$this->seed_jane();
		$encrypted = \OneLogin\Saml2\Utils::generateNameId( self::JANE, 'https://sp.example.com/', self::EMAIL_FORMAT, self::$other[1] );
		$xml       = self::sign( '<samlp:LogoutRequest ' . self::NS . ' ID="_enc" Version="2.0" IssueInstant="' . self::now() . '" Destination="' . self::SLS . '"><saml:Issuer>' . self::IDP . '</saml:Issuer>' . $encrypted . '</samlp:LogoutRequest>' );
		$auth      = self::counting_auth( [ 'sp_keypair' => true ] );
		$before    = self::records();

		$this->assertRefused( $this->deliver( $auth, self::body( 'SAMLRequest', $xml ) ), [ [ 'event' => 'slo_request_rejected', 'reason' => 'encrypted_name_id' ] ], $before );
		$this->assertSame( 0, $auth->settings::$sp_key_reads, 'the SP private key is never read' );
	}

	// ------------------------------------------------------------------
	// Message decoding
	// ------------------------------------------------------------------

	/** Not strict base64, a deflated message, a DOCTYPE, or an oversized body: malformed_message. */
	public function test_malformed_messages_are_refused(): void {
		$this->seed_jane();
		$signed = self::sign( self::request( '_mal' ) );

		$cases = [
			'not base64'     => [ 'SAMLRequest=' . rawurlencode( '***' ), 'base64' ],
			'empty'          => [ 'SAMLRequest=', 'base64' ],
			'deflated'       => [ 'SAMLRequest=' . rawurlencode( base64_encode( gzdeflate( $signed ) ) ), 'xml' ],
			'doctype'        => [ self::body( 'SAMLRequest', '<!DOCTYPE x [<!ENTITY e "jane@example.com">]>' . $signed ), 'xml' ],
			'not xml'        => [ self::body( 'SAMLRequest', 'plain text' ), 'xml' ],
			'too large'      => [ 'SAMLRequest=' . str_repeat( 'A', POST_LOGOUT_MAX_BYTES + 4 ), 'too_large' ],
		];

		foreach ( $cases as $label => [ $body, $detail ] ) {
			$before = self::records();
			$this->assertRefused( $this->deliver( self::auth(), $body ), [ [ 'event' => 'slo_rejected', 'reason' => 'malformed_message', 'detail' => $detail ] ], $before, $label );
		}
	}

	/** php-saml is only ever given the exact verified bytes: its constructor would inflate first. */
	public function test_php_saml_processes_exactly_the_verified_bytes(): void {
		$code  = (string) file_get_contents( dirname( __DIR__ ) . '/src/security.php' );
		$start = strpos( $code, 'function decide_post_logout(' );
		$body  = substr( $code, $start, strpos( $code, "\n}\n", $start ) - $start );

		$this->assertLessThan( strpos( $body, '->isValid(' ), strpos( $body, "'processed_bytes_mismatch'" ) );
		$this->assertLessThan( strpos( $body, 'new \\OneLogin\\Saml2\\LogoutRequest(' ), strpos( $body, 'verified_root_signature(' ) );
		$this->assertLessThan( strpos( $body, 'claim_logout_message(' ), strpos( $body, '->isValid(' ), 'nothing is claimed before php-saml accepts it' );
		$this->assertStringNotContainsString( 'gzinflate', $body );
	}

	/** Warnings on the way are swallowed and counted, never printed. */
	public function test_nothing_is_printed_for_a_hostile_body(): void {
		$previous = ini_set( 'display_errors', '1' );
		ob_start();

		try {
			$result = $this->deliver( self::auth(), self::body( 'SAMLRequest', '<samlp:LogoutRequest ' . self::NS . '><unclosed>' ) );
		} finally {
			$printed = ob_get_clean();
			ini_set( 'display_errors', (string) $previous );
		}

		$this->assertSame( '', $printed );
		$this->assertSame( [ 'action' => 'refuse' ], $result['outcome'] );
		$this->assertSame( 'malformed_message', $result['events'][0]['reason'] );
	}

	// ------------------------------------------------------------------
	// Routing
	// ------------------------------------------------------------------

	/**
	 * action_sls(): a POST with a message in its form body takes the POST
	 * path (on ee49fa5 it reached the Redirect path and died "No logout
	 * message received."); a GET is unchanged. Under PHPUnit php://input is
	 * empty, so the POST path refuses on parameter parity, which proves the
	 * route.
	 */
	public function test_action_sls_routes_a_form_post_to_the_post_path(): void {
		$GLOBALS['__saml_instance'] = self::auth();
		$_SERVER                    = array_merge( $this->server_backup, [ 'REQUEST_METHOD' => 'POST', 'QUERY_STRING' => '' ] );
		$_GET                       = [];
		$_POST                      = [ 'SAMLResponse' => base64_encode( self::sign( self::response( '_route', '_x' ) ) ) ];

		[ $status, $message, $log ] = self::run_sls();

		$this->assertSame( 400, $status );
		$this->assertSame( 'Could not process the logout message.', $message );
		$this->assertSame( [ [ 'event' => 'slo_rejected', 'reason' => 'ambiguous_message' ] ], self::events( $log ) );

		// A POST without a message in its body, and a GET, stay on the Redirect path.
		foreach ( [ 'POST', 'GET' ] as $method ) {
			$_SERVER['REQUEST_METHOD'] = $method;
			$_POST                     = [ 'RelayState' => 'x' ];

			[ $status, $message ] = self::run_sls();
			$this->assertSame( 400, $status, $method );
			$this->assertSame( 'No logout message received.', $message, $method );
		}
	}

	/** Kill switch: 503 before anything is parsed, like every SLO path. */
	public function test_the_kill_switch_answers_503(): void {
		$GLOBALS['__saml_instance'] = self::auth();
		putenv( 'VIP_SAML_KILL_SWITCH=1' );
		$_SERVER = array_merge( $this->server_backup, [ 'REQUEST_METHOD' => 'POST', 'QUERY_STRING' => '' ] );
		$_POST   = [ 'SAMLRequest' => base64_encode( self::sign( self::request( '_killed' ) ) ) ];
		$this->seed_jane();

		[ $status ] = self::run_sls();

		$this->assertSame( 503, $status );
		$this->assertSame( self::JANE_TOKENS, $GLOBALS['__wp_sessions'][ self::JANE_ID ] );
	}

	/** @return array{0: ?int, 1: string, 2: string} Status, message, audit log. */
	private static function run_sls(): array {
		$status  = null;
		$message = '';
		$log     = self::audit_log_of( function () use ( &$status, &$message ) {
			try {
				action_sls();
			} catch ( RuntimeException $e ) {
				$status  = $e->getCode();
				$message = $e->getMessage();
			}
		} );

		return [ $status, $message, $log ];
	}
}
