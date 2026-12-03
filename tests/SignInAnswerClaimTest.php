<?php
/**
 * PA-vip-sso-163 (red team 0.11.0 F-05): with VIP_SAML_REJECT_UNSOLICITED
 * on, the sign-in answer is claimed after php-saml validated the Response
 * (`wpsimplesaml_match_user` priority 3), not before (the verify action,
 * priority 2).
 *
 * Every request here goes through the hooks the real bootstrap registers,
 * in their registered order, with real php-saml in the middle where
 * upstream's action_verify() runs it: the verify callbacks ahead of upstream
 * (priority below 10), then Auth::processResponse() under the settings
 * Config\harden() builds, then, only when php-saml accepted the Response
 * (upstream's own test), the `wpsimplesaml_match_user` callbacks up to the
 * assertion replay claim (5). No callback is registered by hand.
 *
 * The valid fixtures are genuine assertions signed with a throwaway key
 * this test generates. The refused ones are simply not signed, or answer
 * another audience; nothing is tampered with.
 */

use OneLogin\Saml2\Auth;
use OneLogin\Saml2\Utils;
use PHPUnit\Framework\TestCase;
use RobRichards\XMLSecLibs\XMLSecurityDSig;
use RobRichards\XMLSecLibs\XMLSecurityKey;

use function WPVIP\SSO\Config\harden;
use function WPVIP\SSO\Identity\resolved_account;
use function WPVIP\SSO\Identity\sign_in_refused;
use function WPVIP\SSO\Security\accepted_sign_in_request;
use function WPVIP\SSO\Security\claim_sign_in_answer;
use function WPVIP\SSO\Security\validated_in_response_to;

use const WPVIP\SSO\Security\SIGN_IN_BINDING_COOKIE;
use const WPVIP\SSO\Security\SIGN_IN_REQUEST_TTL;
use const WPVIP\SSO\Store\KIND_ASSERTION;
use const WPVIP\SSO\Store\KIND_SIGN_IN_ANSWER;

require_once dirname( __DIR__ ) . '/src/delegation.php';

class SignInAnswerClaimTest extends TestCase {

	private const SP  = 'https://sp.test/';
	private const ACS = 'https://sp.test/sso/verify/';
	private const IDP = 'https://idp.test/realm';
	private const NS  = 'xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"';

	private const REFUSED = 'The sign-in response could not be accepted. Start the login again, and contact your administrator if this keeps happening.';

	/** @var array{0: string, 1: string}|null Throwaway IdP keypair, generated once per run. */
	private static ?array $idp_key = null;

	/** @var array<string, array<int, callable[]>> The hooks as the real bootstrap registers them. */
	private array $hooks = [];

	private array $server_backup = [];

	protected function setUp(): void {
		$this->server_backup    = $_SERVER;
		$_SERVER['HTTP_HOST']   = 'sp.test';
		$_SERVER['HTTPS']       = 'on';
		$_SERVER['SERVER_PORT'] = '443';
		$_SERVER['REQUEST_URI'] = '/sso/verify/';
		Utils::setBaseURL( null );

		$GLOBALS['wpdb']->reset();
		$GLOBALS['__wp_cron']            = [];
		$GLOBALS['__wp_option_rows']     = [];
		$GLOBALS['__wp_cookies_set']     = [];
		$GLOBALS['__wp_redirects']       = [];
		$GLOBALS['__wp_removed_actions'] = [];
		$GLOBALS['__wp_current_user_id'] = 0;
		$GLOBALS['__wp_current_blog']    = 1;
		$GLOBALS['__wp_is_multisite']    = false;
		$GLOBALS['__wp_notoptions']      = [];
		$GLOBALS['__wp_object_cache']    = [];
		$GLOBALS['__saml_instance']      = false;
		$_COOKIE                         = [];
		$_POST                           = [];
		putenv( 'VIP_SAML_REJECT_UNSOLICITED=true' );
		self::forget_accepted_request();
		resolved_account( null, true );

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
		$_SERVER = $this->server_backup;
		Utils::setBaseURL( null );

		foreach ( [ 'VIP_SAML_REJECT_UNSOLICITED', 'VIP_SAML_KILL_SWITCH' ] as $name ) {
			putenv( $name );
		}

		unset( $GLOBALS['vip_sso_sign_in_verify'], $GLOBALS['vip_sso_encrypted_sign_in'], $GLOBALS['vip_simple_saml_authenticating'], $GLOBALS['__saml_target_blog'], $GLOBALS['__wp_home_url'] );
		$GLOBALS['wpdb']->reset();
		$GLOBALS['__wp_cron']            = [];
		$GLOBALS['__wp_option_rows']     = [];
		$GLOBALS['__wp_cookies_set']     = [];
		$GLOBALS['__wp_redirects']       = [];
		$GLOBALS['__wp_removed_actions'] = [];
		$GLOBALS['__wp_current_blog']    = 1;
		$GLOBALS['__wp_is_multisite']    = false;
		$GLOBALS['__wp_notoptions']      = [];
		$GLOBALS['__wp_object_cache']    = [];
		$GLOBALS['__saml_instance']      = false;
		$_COOKIE                         = [];
		$_POST                           = [];
		self::forget_accepted_request();
		resolved_account( null, true );
	}

	/**
	 * Start and end with nothing remembered. Guarded so that on a base
	 * without the function (ca6abb3) the tests fail on what they assert, not
	 * in setUp().
	 */
	private static function forget_accepted_request(): void {
		if ( function_exists( 'WPVIP\\SSO\\Security\\accepted_sign_in_request' ) ) {
			accepted_sign_in_request( false );
		}
	}

	// --- fixtures -----------------------------------------------------------

	private static function idp_key(): array {
		if ( null === self::$idp_key ) {
			$pkey = openssl_pkey_new( [ 'private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA ] );
			$x509 = openssl_csr_sign( openssl_csr_new( [ 'CN' => 'unit-test-idp' ], $pkey ), null, $pkey, 2 );
			openssl_x509_export( $x509, $cert );
			openssl_pkey_export( $pkey, $key );
			self::$idp_key = [ $key, $cert ];
		}

		return self::$idp_key;
	}

	/** A real Auth under the settings the pipeline builds; one per request, as in production. */
	private static function auth(): Auth {
		return new Auth( harden( [
			'sp'  => [
				'entityId'                 => self::SP,
				'assertionConsumerService' => [ 'url' => self::ACS ],
				'singleLogoutService'      => [ 'url' => 'https://sp.test/sso/sls' ],
			],
			'idp' => [
				'entityId'            => self::IDP,
				'singleSignOnService' => [ 'url' => 'https://idp.test/sso' ],
				'x509cert'            => self::idp_key()[1],
			],
		] ) );
	}

	/** A Keycloak-shaped assertion that answers $request, for $audience. */
	private static function assertion( string $request, string $audience = self::SP ): string {
		$now   = gmdate( 'Y-m-d\TH:i:s\Z' );
		$later = gmdate( 'Y-m-d\TH:i:s\Z', time() + 300 );

		return '<saml:Assertion ' . self::NS . ' ID="_a' . bin2hex( random_bytes( 6 ) ) . '" Version="2.0" IssueInstant="' . $now . '">'
			. '<saml:Issuer>' . self::IDP . '</saml:Issuer>'
			. '<saml:Subject><saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">jane@corp.test</saml:NameID>'
			. '<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData NotOnOrAfter="' . $later . '" Recipient="' . self::ACS . '" InResponseTo="' . $request . '"/></saml:SubjectConfirmation>'
			. '</saml:Subject>'
			. '<saml:Conditions NotBefore="' . $now . '" NotOnOrAfter="' . $later . '"><saml:AudienceRestriction><saml:Audience>' . $audience . '</saml:Audience></saml:AudienceRestriction></saml:Conditions>'
			. '<saml:AuthnStatement AuthnInstant="' . $now . '" SessionIndex="s1"><saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:Password</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement>'
			. '</saml:Assertion>';
	}

	/** Sign an assertion the way an IdP does: enveloped, ds:Signature after saml:Issuer. */
	private static function sign( string $xml ): string {
		$doc = new DOMDocument();
		$doc->loadXML( $xml );
		$root = $doc->documentElement;

		$dsig = new XMLSecurityDSig();
		$dsig->setCanonicalMethod( XMLSecurityDSig::EXC_C14N );
		$dsig->addReference( $root, XMLSecurityDSig::SHA256, [ 'http://www.w3.org/2000/09/xmldsig#enveloped-signature', XMLSecurityDSig::EXC_C14N ], [ 'id_name' => 'ID', 'overwrite' => false ] );

		[ $key, $cert ] = self::idp_key();
		$private        = new XMLSecurityKey( XMLSecurityKey::RSA_SHA256, [ 'type' => 'private' ] );
		$private->loadKey( $key );
		$dsig->sign( $private );
		$dsig->add509Cert( $cert, true );
		$dsig->insertSignature( $root, $root->firstChild->nextSibling );

		return $doc->saveXML( $root );
	}

	/** The POSTed value: a Response that answers $request and carries $inner. */
	private static function response( string $request, string $inner ): string {
		return base64_encode(
			'<samlp:Response ' . self::NS . ' ID="_r' . bin2hex( random_bytes( 6 ) ) . '" Version="2.0" IssueInstant="' . gmdate( 'Y-m-d\TH:i:s\Z' ) . '" Destination="' . self::ACS . '" InResponseTo="' . $request . '">'
			. '<saml:Issuer>' . self::IDP . '</saml:Issuer>'
			. '<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>'
			. $inner
			. '</samlp:Response>'
		);
	}

	/** The identity provider's genuine answer to $request. */
	private static function genuine( string $request ): string {
		return self::response( $request, self::sign( self::assertion( $request ) ) );
	}

	// --- the request pipeline -----------------------------------------------

	/**
	 * A browser starts a sign-in through the login action, as bootstrap
	 * hooks it (priority 9, ahead of upstream's).
	 *
	 * @return array{id: string, nonce: string}
	 */
	private function start(): array {
		$GLOBALS['__saml_instance'] = self::auth();
		$_COOKIE                    = [];
		$_POST                      = [];

		try {
			foreach ( $this->hooks['wpsimplesaml_action_login'][9] as $callback ) {
				$callback();
			}
			$this->fail( 'the sign-in start did not redirect' );
		} catch ( RuntimeException $e ) {
			$this->assertStringStartsWith( 'redirect:', $e->getMessage() );
		}

		$cookie = end( $GLOBALS['__wp_cookies_set'] );
		$this->assertSame( SIGN_IN_BINDING_COOKIE, $cookie['name'] );

		return [
			'id'    => (string) $GLOBALS['__saml_instance']->getLastRequestID(),
			'nonce' => (string) $cookie['value'],
		];
	}

	/**
	 * POST a Response to /sso/verify from a browser holding $cookie, and
	 * run the request the way production does.
	 *
	 * $options: `skip_verify_check` leaves out the priority 2 callback (a
	 * site that unhooked it); `after_verify` runs between the last VIP verify
	 * callback and upstream's handler.
	 *
	 * @return array{outcome: string, stage: string, status: ?int, message: string, events: array, statements: string[]}
	 *         outcome: `signed_in` (the chain reached the account steps),
	 *         `invalid` (php-saml refused; upstream dies there), `refused`.
	 *         stage: where the request ended (`verify`, `validation`, `match_user`).
	 */
	private function post( string $saml_response, ?string $cookie, array $options = [] ): array {
		$instance = $GLOBALS['__saml_instance'];
		$post     = $_POST;
		$cookies  = $_COOKIE;
		$before   = count( $GLOBALS['wpdb']->queries );
		$sent     = count( $GLOBALS['__wp_cookies_set'] ?? [] );
		$auth     = self::auth();
		$out      = [ 'outcome' => 'signed_in', 'stage' => 'verify', 'status' => null, 'message' => '' ];

		$GLOBALS['__saml_instance'] = $auth;
		$_POST                      = [ 'SAMLResponse' => $saml_response ];
		$_COOKIE                    = null === $cookie ? [] : [ SIGN_IN_BINDING_COOKIE => $cookie ];

		$log = self::audit_log_of( function () use ( &$out, $auth, $options ) {
			try {
				foreach ( $this->hooks['wpsimplesaml_action_verify'] as $priority => $callbacks ) {
					if ( $priority >= 10 ) {
						break;
					}

					foreach ( $callbacks as $callback ) {
						if ( ! empty( $options['skip_verify_check'] ) && 'WPVIP\\SSO\\Security\\refuse_unsolicited_response' === $callback ) {
							continue;
						}

						$callback();
					}
				}

				if ( isset( $options['after_verify'] ) ) {
					$options['after_verify']();
				}

				// Upstream's process_response(): php-saml validates, and only
				// a Response with no error and an authenticated subject goes on.
				$out['stage'] = 'validation';
				$auth->processResponse();

				if ( [] !== $auth->getErrors() || ! $auth->isAuthenticated() ) {
					$out['outcome'] = 'invalid';
					return;
				}

				// Upstream's get_or_create_wp_user(): the filter, before any account step.
				$out['stage'] = 'match_user';
				$user         = null;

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
				$out['status']  = $e->getCode();
				$out['message'] = $e->getMessage();
			} finally {
				foreach ( $this->hooks['wpsimplesaml_action_verify'][ PHP_INT_MAX ] as $callback ) {
					$callback();
				}
			}
		} );

		preg_match_all( '/vip-sso audit (\{.*\})/', $log, $m );
		$out['events']     = array_map( static fn( $line ) => json_decode( $line, true ), $m[1] );
		$out['statements'] = array_slice( $GLOBALS['wpdb']->queries, $before );
		$out['cookies']    = array_slice( $GLOBALS['__wp_cookies_set'] ?? [], $sent ); // every Set-Cookie this request sent (PA-vip-sso-167)

		$GLOBALS['__saml_instance'] = $instance;
		$_POST                      = $post;
		$_COOKIE                    = $cookies;

		return $out;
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

	/** Rows of the sign-in answer kind, by hex key. */
	private static function answer_rows(): array {
		return $GLOBALS['wpdb']->replay_rows( KIND_SIGN_IN_ANSWER );
	}

	private function assert_refused( array $result, string $stage, string $reason, string $request, string $why ): void {
		$this->assertSame( 'refused', $result['outcome'], $why );
		$this->assertSame( $stage, $result['stage'], $why . ': where it was refused' );
		$this->assertSame( 400, $result['status'], $why . ': HTTP 400' );
		$this->assertSame( self::REFUSED, $result['message'], $why . ': the uniform message' );
		$refusals = array_values( array_filter( $result['events'], static fn( $event ) => 'sign_in_response_refused' === ( $event['event'] ?? '' ) ) );
		$this->assertSame( [ [ 'event' => 'sign_in_response_refused', 'reason' => $reason, 'request' => substr( md5( $request ), 0, 12 ) ] ], $refusals, $why . ': one audit line, a short hash at most' );
		// PA-vip-sso-167 (red team 0.13.0 PR-01, vector A): this helper used to require the binding cookie cleared on
		// every refusal, which is what let a forged Response end the browser's own sign-in. A refusal sends no cookie.
		$this->assertSame( [], $result['cookies'], $why . ': a refusal leaves the binding cookie as it was' );
	}

	// --- the hook layout ------------------------------------------------------

	/**
	 * The layout this ticket leaves, read from the real bootstrap, and every
	 * callback that runs between the verify check and the claim. A callback
	 * added in that window later fails here, so it gets looked at: nothing in
	 * it may act on a Response that has not been claimed.
	 */
	public function test_the_check_stays_on_verify_at_2_and_the_claim_is_on_match_user_at_3(): void {
		$verify = $this->hooks['wpsimplesaml_action_verify'];
		$match  = $this->hooks['wpsimplesaml_match_user'];
		$named  = static fn( array $callbacks ) => array_map( static fn( $callback ) => is_string( $callback ) ? $callback : 'closure', array_values( $callbacks ) );

		$this->assertSame( [ 'WPVIP\\SSO\\Security\\refuse_unsolicited_response' ], $named( $verify[2] ), 'the checks: verify, priority 2' );
		$this->assertSame( [ 'WPVIP\\SSO\\Security\\claim_sign_in_answer' ], $named( $match[3] ), 'the claim: match_user, priority 3, alone' );

		// On the verify action after the check: the forwarding page's output
		// buffer (9), then upstream's own handlers (10, not hooked in the unit
		// suite), then the flag reset.
		$after_check = array_filter( $verify, static fn( $priority ) => $priority > 2, ARRAY_FILTER_USE_KEY );
		$this->assertSame(
			[
				9           => [ 'WPVIP\\SSO\\Delegation\\start_document' ],
				PHP_INT_MAX => [ 'WPVIP\\SSO\\Security\\clear_sign_in_flags' ],
			],
			array_map( $named, $after_check )
		);

		// On match_user up to the claim: the session flag, the audience,
		// recipient and request binding of the signed assertion, the claim.
		$up_to_claim = array_filter( $match, static fn( $priority ) => $priority <= 3, ARRAY_FILTER_USE_KEY );
		$this->assertSame(
			[
				1 => [ 'WPVIP\\SSO\\Security\\note_saml_authentication' ],
				2 => [ 'WPVIP\\SSO\\Security\\require_covering_signature', 'WPVIP\\SSO\\Security\\require_assertion_binding' ],
				3 => [ 'WPVIP\\SSO\\Security\\claim_sign_in_answer' ],
			],
			array_map( $named, $up_to_claim )
		);

		// And the assertion replay claim is the next thing after it, with only
		// the NameID email lookup (PA-vip-sso-182, read-only) at 4 between.
		$after_claim = array_keys( array_filter( $match, static fn( $priority ) => $priority > 3, ARRAY_FILTER_USE_KEY ) );
		$this->assertSame( [ 4, 5 ], array_slice( $after_claim, 0, 2 ) );
		$this->assertSame( [ 'WPVIP\\SSO\\Identity\\match_name_id_email_account' ], $named( $match[4] ) );
		$this->assertSame( [ 'WPVIP\\SSO\\Security\\reject_replayed_assertion' ], $named( $match[5] ) );
	}

	// --- red team 0.11.0 F-05: no row before validation ------------------------

	public static function responses_php_saml_refuses(): array {
		return [
			'unsigned, no assertion (the red-team PoC)' => [ static fn( string $request ) => self::response( $request, '' ) ],
			'an assertion nobody signed'                => [ static fn( string $request ) => self::response( $request, self::assertion( $request ) ) ],
			'signed, for another audience'              => [ static fn( string $request ) => self::response( $request, self::sign( self::assertion( $request, 'https://other-sp.test/' ) ) ) ],
		];
	}

	/**
	 * An anonymous client starts a sign-in (anyone can) and posts a Response
	 * php-saml will refuse, naming that request, from the browser that holds
	 * the cookie. Red on ca6abb3: the claim ran at verify priority 2, so one
	 * kind 4 row was written and the request was used up.
	 *
	 * @dataProvider responses_php_saml_refuses
	 */
	public function test_a_response_php_saml_refuses_writes_no_replay_row( callable $build ): void {
		$started = $this->start();

		$result = $this->post( $build( $started['id'] ), $started['nonce'] );

		$this->assertSame( 'invalid', $result['outcome'], 'the verify check lets it through to php-saml, which refuses it' );
		$this->assertSame( 'validation', $result['stage'] );
		$this->assertSame( [], $GLOBALS['wpdb']->replay_rows(), 'no replay row of any kind' );
		$this->assertSame( [], $result['statements'], 'and no statement at all' );
		$this->assertSame( [], $result['events'], 'nothing VIP SSO refused: upstream reports php-saml\'s error' );

		// The same browser's genuine Response still signs in.
		$genuine = $this->post( self::genuine( $started['id'] ), $started['nonce'] );

		$this->assertSame( 'signed_in', $genuine['outcome'], 'the request was not used up' );
		$this->assertCount( 1, self::answer_rows() );
	}

	// --- a valid response is claimed once, after validation --------------------

	public function test_a_valid_response_is_claimed_once_after_validation(): void {
		$started  = $this->start();
		$at_check = null;

		$result = $this->post(
			self::genuine( $started['id'] ),
			$started['nonce'],
			[
				'after_verify' => static function () use ( &$at_check ) {
					$at_check = [ self::answer_rows(), $GLOBALS['wpdb']->queries, end( $GLOBALS['__wp_cookies_set'] )['value'] ];
				},
			]
		);

		$this->assertSame( [], $at_check[0], 'nothing claimed when the verify check has run' );
		$this->assertSame( [], $at_check[1], 'and no statement issued' );
		$this->assertSame( $started['nonce'], $at_check[2], 'the cookie is still the browser\'s' );

		$this->assertSame( 'signed_in', $result['outcome'] );
		$this->assertSame( [], $result['events'] );
		$row = $GLOBALS['wpdb']->replay_row( KIND_SIGN_IN_ANSWER, $started['id'] );
		$this->assertNotNull( $row, 'claimed under the request ID, read from the validated document' );
		$this->assertEqualsWithDelta( time() + SIGN_IN_REQUEST_TTL, $row[1], 2 );
		$this->assertCount( 1, self::answer_rows() );
		$this->assertCount( 1, $GLOBALS['wpdb']->replay_rows( KIND_ASSERTION ), 'then the assertion ID, at 5' );
		$this->assertSame( '', end( $GLOBALS['__wp_cookies_set'] )['value'], 'the cookie is cleared on the answer' );
		$this->assertNull( accepted_sign_in_request(), 'nothing is left remembered' );
	}

	/**
	 * Statements per sign-in do not grow: the one INSERT for the answer moved,
	 * it was not doubled, and no read was added beside it.
	 */
	public function test_a_valid_sign_in_still_costs_one_insert_for_the_answer(): void {
		$started = $this->start();

		$result = $this->post( self::genuine( $started['id'] ), $started['nonce'] );

		$this->assertSame( 'signed_in', $result['outcome'] );
		$this->assertCount( 2, $result['statements'], 'the answer claim and the assertion claim, as on 0.12.1' );
		foreach ( $result['statements'] as $statement ) {
			$this->assertStringStartsWith( 'INSERT IGNORE', $statement );
		}
	}

	public function test_with_the_setting_off_the_claim_step_does_nothing(): void {
		putenv( 'VIP_SAML_REJECT_UNSOLICITED' );

		// IdP-initiated shape is not the point here: any valid Response.
		$result = $this->post( self::genuine( '_idp-chosen' ), null );

		$this->assertSame( 'signed_in', $result['outcome'] );
		$this->assertSame( [], self::answer_rows(), 'no sign-in answer row' );
		$this->assertCount( 1, $result['statements'], 'the assertion claim only' );
		$this->assertSame( [], $GLOBALS['__wp_cookies_set'], 'no cookie touched' );
	}

	// --- a replay is refused ---------------------------------------------------

	public function test_a_replay_of_a_valid_response_is_refused_at_the_claim(): void {
		$started  = $this->start();
		$response = self::genuine( $started['id'] );

		$this->assertSame( 'signed_in', $this->post( $response, $started['nonce'] )['outcome'] );

		// The same bytes again, from a browser that kept the cookie.
		$replay = $this->post( $response, $started['nonce'] );

		$this->assert_refused( $replay, 'match_user', 'replayed', $started['id'], 'a replay' );
		$this->assertCount( 1, self::answer_rows() );
		$this->assertCount( 1, $GLOBALS['wpdb']->replay_rows( KIND_ASSERTION ), 'refused before the assertion replay check at 5' );
		$this->assertTrue( sign_in_refused(), 'marked refused: no account for the role and name writers (PR-04)' );
		$this->assertNull( resolved_account() );

		// Without the cookie it never reaches php-saml (PA-vip-sso-033).
		$this->assert_refused( $this->post( $response, null ), 'verify', 'unbound_request', $started['id'], 'cookie gone' );
	}

	/**
	 * Two copies of one valid Response posted at once. Both pass the verify
	 * check and php-saml; copy A's whole request is run at the moment copy
	 * B's INSERT is about to be decided (the store shim's interleave hook),
	 * so A's claim lands first and B's INSERT is a duplicate. Exactly one
	 * signs in. Red on ca6abb3 in where it is decided: there the INSERT was
	 * issued at verify priority 2, before php-saml had seen either copy.
	 */
	public function test_of_two_copies_posted_at_once_exactly_one_wins(): void {
		$started  = $this->start();
		$response = self::genuine( $started['id'] );
		$wpdb     = $GLOBALS['wpdb'];
		$a        = null;

		$wpdb->before_insert = function () use ( $wpdb, &$a, $response, $started ) {
			$wpdb->before_insert = null;
			$a                   = $this->post( $response, $started['nonce'] );
		};

		$b = $this->post( $response, $started['nonce'] );

		$this->assertNotNull( $a, 'copy A ran inside copy B\'s claim' );
		$this->assertSame( 'signed_in', $a['outcome'], 'copy A wins' );
		// Copy A ran inside copy B's request here, so the cookies recorded for B include A's: the one clearing cookie
		// is the winner's (PA-vip-sso-167: the refused copy sends none of its own).
		$this->assertSame( $a['cookies'], $b['cookies'], 'every cookie sent while copy B ran was copy A\'s' );
		$this->assertCount( 1, $a['cookies'], 'the answer clears the cookie, once' );
		$b['cookies'] = [];
		$this->assert_refused( $b, 'match_user', 'replayed', $started['id'], 'copy B, after php-saml validated it' );
		$this->assertSame( [ 'signed_in', 'refused' ], [ $a['outcome'], $b['outcome'] ], 'exactly one' );
		$this->assertCount( 1, self::answer_rows(), 'one claim row for the answer' );
		$this->assertCount( 1, $wpdb->replay_rows( KIND_ASSERTION ), 'and one for the assertion: B never reached 5' );
	}

	public function test_of_three_copies_in_a_row_one_is_answered(): void {
		$started  = $this->start();
		$response = self::genuine( $started['id'] );
		$outcomes = [];

		foreach ( [ 1, 2, 3 ] as $copy ) {
			$outcomes[] = $this->post( $response, $started['nonce'] )['outcome'];
		}

		$this->assertSame( [ 'signed_in', 'refused', 'refused' ], $outcomes );
		$this->assertCount( 1, self::answer_rows() );
	}

	// --- only the browser that started it ---------------------------------------

	/**
	 * The login CSRF itself, end to end with a Response php-saml accepts: the
	 * attacker's valid answer, delivered by any browser but the one that
	 * started that sign-in, is refused at the verify check, before php-saml
	 * and with nothing claimed, and the attacker's own browser can still use it.
	 */
	public function test_only_the_browser_that_started_the_sign_in_can_use_a_valid_response(): void {
		$attacker = $this->start();
		$response = self::genuine( $attacker['id'] );
		$victim   = $this->start();

		foreach ( [ 'no cookie' => null, 'a made-up nonce' => str_repeat( 'c', 64 ), 'mid sign-in of their own' => $victim['nonce'] ] as $why => $cookie ) {
			$result = $this->post( $response, $cookie );

			$this->assertSame( 'refused', $result['outcome'], $why );
			$this->assertSame( 'verify', $result['stage'], $why . ': before php-saml' );
			$this->assertSame( 400, $result['status'], $why );
			$this->assertSame( [], $GLOBALS['wpdb']->replay_rows(), $why . ': nothing claimed' );
			$this->assertSame( [], $result['statements'], $why . ': no statement' );
		}

		$this->assertSame( 'signed_in', $this->post( $response, $attacker['nonce'] )['outcome'], 'the browser that started it' );
		$this->assertSame( 'signed_in', $this->post( self::genuine( $victim['id'] ), $victim['nonce'] )['outcome'], 'and the other browser\'s own sign-in is untouched' );
	}

	// --- fail closed -----------------------------------------------------------

	/**
	 * The validated document must answer the request the verify check
	 * accepted. They are the same bytes in one request, so the only way to
	 * part them is code between the two; that fails closed, and claims
	 * neither request.
	 */
	public function test_a_validated_document_that_answers_another_request_is_refused(): void {
		$browser = $this->start();
		$other   = $this->start();
		$swapped = self::genuine( $other['id'] );

		$result = $this->post(
			self::genuine( $browser['id'] ),
			$browser['nonce'],
			[
				'after_verify' => static function () use ( $swapped ) {
					$_POST['SAMLResponse'] = $swapped;
				},
			]
		);

		$this->assert_refused( $result, 'match_user', 'unbound_request', $other['id'], 'not the request the check accepted' );
		$this->assertSame( [], $GLOBALS['wpdb']->replay_rows(), 'nothing claimed, for either request' );
		$this->assertTrue( sign_in_refused() );
	}

	/** A sign-in that reaches the claim without the verify check having accepted a request. */
	public function test_without_the_verify_check_the_claim_refuses(): void {
		$started = $this->start();

		$result = $this->post( self::genuine( $started['id'] ), $started['nonce'], [ 'skip_verify_check' => true ] );

		$this->assert_refused( $result, 'match_user', 'unbound_request', $started['id'], 'the priority 2 action was unhooked' );
		$this->assertSame( [], $GLOBALS['wpdb']->replay_rows() );
		$this->assertSame( [], $result['statements'] );
	}

	/** What one request's check accepted is never the next request's. */
	public function test_an_accepted_request_does_not_outlive_its_request(): void {
		$started = $this->start();

		// Accepted by the check, then refused by php-saml: the request ends.
		$this->assertSame( 'invalid', $this->post( self::response( $started['id'], '' ), $started['nonce'] )['outcome'] );

		// A later request in the same process, the check unhooked: nothing
		// carried over (clear_sign_in_flags() at the end of the verify action).
		$result = $this->post( self::genuine( $started['id'] ), $started['nonce'], [ 'skip_verify_check' => true ] );
		$this->assert_refused( $result, 'match_user', 'unbound_request', $started['id'], 'no carry-over' );

		// And it is handed out once.
		accepted_sign_in_request( '_req' );
		$this->assertSame( '_req', accepted_sign_in_request( false ) );
		$this->assertNull( accepted_sign_in_request( false ) );
		accepted_sign_in_request( '' );
		$this->assertNull( accepted_sign_in_request(), 'an empty value is nothing' );
	}

	public static function unavailable_modes(): array {
		return [ 'table missing' => [ 'table_missing' ], 'query failed' => [ 'query_failed' ], 'a result that is not 1 or 0' => [ 'non_int' ] ];
	}

	/**
	 * PA-vip-sso-126 at the new step: a store that cannot say refuses like a
	 * replay, with the same status, text and reason.
	 *
	 * @dataProvider unavailable_modes
	 */
	public function test_an_unavailable_store_refuses_a_valid_response_like_a_replay( string $mode ): void {
		$started = $this->start();
		$GLOBALS['wpdb']->set_mode( $mode );

		$result = $this->post( self::genuine( $started['id'] ), $started['nonce'] );

		// `replay_store_unavailable` is written once per process (a static), so
		// only the refusal is asserted here; ReplayClaimTest covers that line.
		$this->assert_refused( $result, 'match_user', 'replayed', $started['id'], $mode );
		$this->assertSame( [], self::answer_rows() );
		$this->assertTrue( sign_in_refused() );
	}

	/** The kill switch turns the setting off: the claim step stands down with it. */
	public function test_the_claim_step_stands_down_with_the_kill_switch(): void {
		putenv( 'VIP_SAML_KILL_SWITCH=true' );
		accepted_sign_in_request( '_left-over' );

		$this->assertNull( claim_sign_in_answer( null ) );
		$this->assertSame( [], $GLOBALS['wpdb']->queries );
		$this->assertNull( accepted_sign_in_request(), 'and still takes what was remembered' );
	}

	// --- the validated document's request ---------------------------------------

	public function test_the_request_is_read_from_the_root_of_the_validated_document(): void {
		$root = static fn( string $attributes, string $inner = '' ) => '<samlp:Response ' . self::NS . ' ID="_r" Version="2.0"' . $attributes . '>' . $inner . '</samlp:Response>';

		$this->assertSame( '_req1', validated_in_response_to( $root( ' InResponseTo="_req1"' ) ) );
		$this->assertSame( '_req1', validated_in_response_to( $root( ' InResponseTo="_req1"', self::assertion( '_other' ) ) ), 'the root, not the assertion' );
		$this->assertNull( validated_in_response_to( $root( '', self::assertion( '_req1' ) ) ), 'none on the root' );
		$this->assertNull( validated_in_response_to( $root( ' InResponseTo=""' ) ), 'empty' );
		$this->assertNull( validated_in_response_to( '<samlp:LogoutResponse xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" InResponseTo="_req1"/>' ), 'not a Response' );
		$this->assertNull( validated_in_response_to( '<Response InResponseTo="_req1"/>' ), 'not in the protocol namespace' );
		$this->assertNull( validated_in_response_to( '' ), 'nothing validated' );
		$this->assertNull( validated_in_response_to( '<not-xml' ), 'unreadable' );
	}
}
