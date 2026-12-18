<?php
/**
 * Opt-in refusal of unsolicited sign-in responses, bound to
 * the browser that started the sign-in (src/sign-in-binding.php).
 *
 * Real php-saml Auth objects build the AuthnRequests, so the request IDs
 * and the IdP URL are the library's own. Responses are minimal SAML
 * Response documents: the check under test reads only the root
 * InResponseTo, and runs before php-saml validates anything (priority 2,
 * upstream at 10).
 *
 * Since the answer is claimed after validation, at
 * `wpsimplesaml_match_user` priority 3. deliver() runs that step too, for a
 * Response the check accepted, with a stand-in for the php-saml instance
 * that validated the same document; a Response the check did not accept
 * never gets there, as in production. tests/SignInAnswerClaimTest.php runs
 * the same flows through the real bootstrap with real php-saml in between.
 */

use PHPUnit\Framework\TestCase;

use function WPVIP\SSO\Security\accepted_sign_in_request;
use function WPVIP\SSO\Security\assertion_is_bound_to_request;
use function WPVIP\SSO\Security\claim_sign_in_answer;
use function WPVIP\SSO\Security\open_sign_in_request;
use function WPVIP\SSO\Security\outstanding_sign_in;
use function WPVIP\SSO\Security\outstanding_sign_in_request;
use function WPVIP\SSO\Security\record_sign_in_request;
use function WPVIP\SSO\Security\refuse_unsolicited_response;
use function WPVIP\SSO\Security\rejects_unsolicited;
use function WPVIP\SSO\Security\response_in_response_to;
use function WPVIP\SSO\Security\seal_sign_in_request;
use function WPVIP\SSO\Security\sign_in_reuse_context;
use function WPVIP\SSO\Security\start_bound_sign_in_from_forced_login;
use function WPVIP\SSO\Security\start_bound_sign_in_from_login_action;

use const WPVIP\SSO\Security\SIGN_IN_BINDING_COOKIE;
use const WPVIP\SSO\Security\SIGN_IN_RATE_GROUP;
use const WPVIP\SSO\Security\SIGN_IN_REUSE_MAX_AGE;
use const WPVIP\SSO\Security\SIGN_IN_REUSE_MIN_LEFT;
use const WPVIP\SSO\Security\SIGN_IN_STARTS_PER_CLIENT;
use const WPVIP\SSO\Security\SIGN_IN_STARTS_PER_WINDOW;
use const WPVIP\SSO\Security\SIGN_IN_STARTS_WINDOW;
use const WPVIP\SSO\Security\SIGN_IN_REQUEST_TTL;
use const WPVIP\SSO\Store\KIND_SIGN_IN_ANSWER;

require_once dirname( __DIR__ ) . '/src/delegation.php';

class SignInBindingTest extends TestCase {

	private const IDP_SSO = 'https://idp.example.com/sso';

	/** Two clients, by REMOTE_ADDR (documentation ranges, RFC 5737). */
	private const CLIENT_A = '192.0.2.10';
	private const CLIENT_B = '198.51.100.20';

	private const REFUSED = 'The sign-in response could not be accepted. Start the login again, and contact your administrator if this keeps happening.';

	protected function setUp(): void {
		$GLOBALS['wpdb']->reset();
		$GLOBALS['__wp_cron']            = [];
		$GLOBALS['__wp_option_rows']     = [];
		$GLOBALS['__wp_cookies_set']     = [];
		$GLOBALS['__wp_redirects']       = [];
		$GLOBALS['__wp_removed_actions'] = [];
		$GLOBALS['__wp_write_calls']     = [];
		$GLOBALS['__wp_current_user_id'] = 0;
		$GLOBALS['__wp_current_blog']    = 1;
		$GLOBALS['__wp_is_multisite']    = false;
		$GLOBALS['__wp_notoptions']      = [];
		$GLOBALS['__wp_option_names_read'] = [];
		$GLOBALS['__wp_object_cache']    = [];
		$GLOBALS['__wp_cache_gets']      = [];
		$GLOBALS['__wp_cache_incrs']     = [];
		$GLOBALS['__saml_instance']      = self::auth();
		$GLOBALS['__wp_cache_decrs']     = [];
		$_COOKIE                         = [];
		$_POST                           = [];
		$_REQUEST                        = [];
		$_SERVER['REMOTE_ADDR']          = self::CLIENT_A;
		putenv( 'VIP_SAML_REJECT_UNSOLICITED=true' );

		// The reuse of an outstanding request is off by default since 0.15.0 (D-R1). The tests in
		// this class that exercise the reuse (and the cap and context rules around it) opt in, as an operator
		// would. The default is pinned in test_the_reuse_filter_defaults_to_off_true_reuses_and_false_restores_0_13_0
		// and in RequestsEveryIdpAcceptTest.
		add_filter( 'vip_sso_reuse_sign_in_start', '__return_true' );
	}

	protected function tearDown(): void {
		foreach ( [ 'VIP_SAML_REJECT_UNSOLICITED', 'WPVIP_SSO_REJECT_UNSOLICITED', 'VIP_SAML_KILL_SWITCH' ] as $name ) {
			putenv( $name );
			unset( $_ENV[ $name ] );
		}
		unset( $GLOBALS['__wp_filters']['wpsimplesaml_force'], $GLOBALS['__wp_filters']['vip_simple_saml_config_source'], $GLOBALS['__saml_target_blog'], $GLOBALS['__wp_home_url'], $GLOBALS['__saml_redirect_url'], $GLOBALS['vip_sso_sign_in_verify'], $GLOBALS['__wp_filters']['wpsimplesaml_network_activated'] );
		$GLOBALS['wpdb']->reset();
		$GLOBALS['__wp_option_rows']     = [];
		$GLOBALS['__wp_cookies_set']     = [];
		$GLOBALS['__wp_redirects']       = [];
		$GLOBALS['__wp_removed_actions'] = [];
		$GLOBALS['__wp_current_user_id'] = 0;
		$GLOBALS['__wp_current_blog']    = 1;
		$GLOBALS['__wp_is_multisite']    = false;
		$GLOBALS['__wp_notoptions']      = [];
		$GLOBALS['__wp_option_names_read'] = [];
		$GLOBALS['__wp_object_cache']    = [];
		$GLOBALS['__wp_cache_gets']      = [];
		$GLOBALS['__wp_cache_incrs']     = [];
		$GLOBALS['__saml_instance']      = false;
		unset( $GLOBALS['__wp_cache_incr_fails'], $GLOBALS['__wp_cache_persistent'], $GLOBALS['__wp_filters']['vip_sso_sign_in_start_client_key'], $GLOBALS['__wp_filters']['vip_sso_allow_alt_auth_when_forced'], $GLOBALS['__wp_filters']['vip_sso_reuse_sign_in_start'], $GLOBALS['__wp_filters']['vip_sso_sign_in_start_client_budget'] );
		$_COOKIE                         = [];
		$_POST                           = [];
		$_REQUEST                        = [];
		unset( $_SERVER['REMOTE_ADDR'], $_SERVER['HTTP_SEC_FETCH_SITE'], $_SERVER['HTTP_SEC_FETCH_MODE'], $_SERVER['HTTP_SEC_FETCH_DEST'], $_SERVER['HTTP_SEC_PURPOSE'], $_SERVER['HTTP_PURPOSE'], $_SERVER['HTTP_X_PURPOSE'], $_SERVER['HTTP_X_MOZ'] );
	}

	// --- helpers ------------------------------------------------------------

	/** A real Auth, strict like production. */
	private static function auth(): \OneLogin\Saml2\Auth {
		[ , $cert ] = self::keypair();

		return new \OneLogin\Saml2\Auth( [
			'strict' => true,
			'sp'     => [
				'entityId'                 => 'https://example.com/',
				'assertionConsumerService' => [ 'url' => 'https://example.com/sso/verify/' ],
			],
			'idp'    => [
				'entityId'            => 'https://idp.example.com',
				'singleSignOnService' => [ 'url' => self::IDP_SSO ],
				'x509cert'            => $cert,
			],
		] );
	}

	private static function keypair(): array {
		static $pair = null;

		if ( null === $pair ) {
			$pkey = openssl_pkey_new( [ 'private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA ] );
			$x509 = openssl_csr_sign( openssl_csr_new( [ 'CN' => 'unit-test-idp' ], $pkey ), null, $pkey, 1 );
			openssl_x509_export( $x509, $cert );
			openssl_pkey_export( $pkey, $key );
			$pair = [ $key, $cert ];
		}

		return $pair;
	}

	/** A base64 SAML Response; a null $in_response_to leaves the attribute out (IdP-initiated). */
	private static function response( ?string $in_response_to, string $id = '_resp' ): string {
		$answers = null === $in_response_to ? '' : ' InResponseTo="' . $in_response_to . '"';

		return base64_encode( '<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="' . $id . '" Version="2.0" IssueInstant="' . gmdate( 'Y-m-d\TH:i:s\Z' ) . '"' . $answers . ' Destination="https://example.com/sso/verify/"><saml:Issuer>https://idp.example.com</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status></samlp:Response>' );
	}

	/**
	 * Start a sign-in through $start; returns the IdP URL, the request ID
	 * and the nonce the browser was given.
	 *
	 * @return array{url: string, id: string, nonce: string, cookie: array}
	 */
	private function start( callable $start ): array {
		try {
			$start();
			$this->fail( 'the sign-in start did not redirect' );
		} catch ( RuntimeException $e ) {
			$this->assertStringStartsWith( 'redirect:', $e->getMessage() );
			$url = substr( $e->getMessage(), 9 );
		}

		$cookie = end( $GLOBALS['__wp_cookies_set'] );

		return [
			'url'    => $url,
			'id'     => (string) $GLOBALS['__saml_instance']->getLastRequestID(),
			'nonce'  => $cookie['value'],
			'cookie' => $cookie,
		];
	}

	/**
	 * A start by a browser that may already have a request outstanding:
	 *where it was sent, the ID of the AuthnRequest in
	 * that URL (read from the URL, not from php-saml, which builds nothing
	 * when a request is sent again), and what the start itself did.
	 *
	 * @return array{url: string, id: string, status: ?int, message: string, cookies: array, built: bool}
	 */
	private function restart( callable $start ): array {
		$sent   = count( $GLOBALS['__wp_cookies_set'] ?? [] );
		$before = (string) $GLOBALS['__saml_instance']->getLastRequestID();
		$out    = [ 'url' => '', 'id' => '', 'status' => null, 'message' => '' ];

		try {
			$start();
			$this->fail( 'the sign-in start neither redirected nor refused' );
		} catch ( RuntimeException $e ) {
			if ( 0 === strpos( $e->getMessage(), 'redirect:' ) ) {
				$out['url'] = substr( $e->getMessage(), 9 );
				$out['id']  = self::request_id_in( $out['url'] );
			} else {
				$out['status']  = $e->getCode();
				$out['message'] = $e->getMessage();
			}
		}

		$out['cookies'] = array_slice( $GLOBALS['__wp_cookies_set'] ?? [], $sent );
		$out['built']   = (string) $GLOBALS['__saml_instance']->getLastRequestID() !== $before;

		return $out;
	}

	/** The ID of the AuthnRequest an identity provider URL carries (HTTP-Redirect binding, deflated). */
	private static function request_id_in( string $url ): string {
		parse_str( (string) parse_url( $url, PHP_URL_QUERY ), $query );

		$xml = (string) gzinflate( (string) base64_decode( (string) ( $query['SAMLRequest'] ?? '' ) ) );
		$dom = new DOMDocument();
		$dom->loadXML( $xml );

		return (string) $dom->documentElement->getAttribute( 'ID' );
	}

	/** One query parameter of a URL, decoded. */
	private static function param( string $url, string $name ): string {
		parse_str( (string) parse_url( $url, PHP_URL_QUERY ), $query );

		return (string) ( $query[ $name ] ?? '' );
	}

	/** Leave a browser's record $left seconds to live, as if the rest of its ten minutes had passed. */
	private function age_record( string $nonce, int $left ): void {
		$key   = 'vip_sso_authn_req_' . hash( 'sha256', $nonce );
		$value = explode( ':', (string) $GLOBALS['__wp_option_rows'][1][ '_transient_' . $key ]['value'], 2 );

		$GLOBALS['__wp_option_rows'][1][ '_transient_' . $key ]['value']         = ( time() + $left ) . ':' . $value[1];
		$GLOBALS['__wp_option_rows'][1][ '_transient_timeout_' . $key ]['value'] = (string) ( time() + $left );

		// The record as a persistent cache holds it is dropped; the site's count of starts stays.
		unset( $GLOBALS['__wp_object_cache'][1]['options'] );
	}

	/**
	 * The object cache key of one count of sign-in starts (red team 0.13.1 VAL-02): `ceiling`, or `client|<key>`,
	 * in the window $offset windows from now, on the options table of this test's shape (a network's main site).
	 */
	private static function rate_key( string $what, int $offset = 0 ): string {
		$table = $GLOBALS['__wp_is_multisite'] ? 'network 1' : 'site';

		return hash( 'sha256', 'starts|' . $table . '|' . $what . '|' . ( (int) floor( time() / SIGN_IN_STARTS_WINDOW ) + $offset ) );
	}

	/** Put a count at $count, in this window and the next (a test that crosses the minute). The group is global: blog 0. */
	private static function seed_count( string $what, int $count ): void {
		$GLOBALS['__wp_cache_global_groups'][ SIGN_IN_RATE_GROUP ] = true;

		foreach ( [ 0, 1 ] as $offset ) {
			$GLOBALS['__wp_object_cache'][0][ SIGN_IN_RATE_GROUP ][ self::rate_key( $what, $offset ) ] = $count;
		}
	}

	/** A count: this window's and, across a minute boundary, the next one's (each seeded to the same value at most). */
	private static function counted( string $what ): int {
		$group = $GLOBALS['__wp_object_cache'][0][ SIGN_IN_RATE_GROUP ] ?? [];
		$now   = (int) ( $group[ self::rate_key( $what ) ] ?? 0 );
		$prev  = (int) ( $group[ self::rate_key( $what, -1 ) ] ?? 0 );

		return max( $now, $prev );
	}

	private static function seed_ceiling( int $count ): void {
		self::seed_count( 'ceiling', $count );
	}

	private static function seed_client( string $addr, int $count ): void {
		self::seed_count( 'client|' . $addr, $count );
	}

	private static function ceiling_counted(): int {
		return self::counted( 'ceiling' );
	}

	private static function client_counted( string $addr = self::CLIENT_A ): int {
		return self::counted( 'client|' . $addr );
	}

	/**
	 * POST a Response to the verify check from a browser holding $cookie
	 * and, when the check accepted it, on to the claim as if php-saml had
	 * validated that same document.
	 *
	 * @return array{status: ?int, message: string, events: array}
	 */
	private function deliver( string $saml_response, ?string $cookie ): array {
		$_POST   = [ 'SAMLResponse' => $saml_response ];
		$_COOKIE = null === $cookie ? [] : [ SIGN_IN_BINDING_COOKIE => $cookie ];
		$out     = [ 'status' => null, 'message' => '' ];
		$sent    = count( $GLOBALS['__wp_cookies_set'] ?? [] );

		$log = self::audit_log_of( function () use ( &$out, $saml_response ) {
			$instance = $GLOBALS['__saml_instance'];

			try {
				refuse_unsolicited_response();

				if ( null !== accepted_sign_in_request() ) {
					$GLOBALS['__saml_instance'] = self::validated( (string) base64_decode( $saml_response ) );
					claim_sign_in_answer( null );
				}
			} catch ( RuntimeException $e ) {
				$out['status']  = $e->getCode();
				$out['message'] = $e->getMessage();
			} finally {
				$GLOBALS['__saml_instance'] = $instance;
				\WPVIP\SSO\Security\clear_sign_in_flags();
			}
		} );

		$_POST   = [];
		$_COOKIE = [];

		preg_match_all( '/vip-sso audit (\{.*\})/', $log, $m );
		$out['events'] = array_map( static fn( $line ) => json_decode( $line, true ), $m[1] );

		// Every Set-Cookie this delivery sent.
		$out['cookies'] = array_slice( $GLOBALS['__wp_cookies_set'] ?? [], $sent );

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

	private function assert_refused( array $result, string $reason, string $why, ?string $request = null ): void {
		$this->assertSame( 400, $result['status'], $why . ': HTTP 400' );
		$this->assertSame( self::REFUSED, $result['message'], $why . ': the uniform message' );
		$expected = [ 'event' => 'sign_in_response_refused', 'reason' => $reason ];
		if ( null !== $request ) {
			$expected['request'] = substr( md5( $request ), 0, 12 );
		}
		$this->assertSame( [ $expected ], $result['events'], $why . ': one audit line, a short hash at most' );
		// (red team 0.13.0 PR-01, vector A). This helper used to require that every refusal cleared
		// the binding cookie. That clearing is the finding: a forged Response any site made the browser post ended
		// the browser's own sign-in. A refusal now sends no cookie at all.
		$this->assertSame( [], $result['cookies'], $why . ': a refusal leaves the binding cookie as it was' );
	}

	private static function rows( int $blog = 1 ): array {
		return $GLOBALS['__wp_option_rows'][ $blog ] ?? [];
	}

	/** Rows whose name contains $part, in insertion order. */
	private static function rows_named( string $part, int $blog = 1 ): array {
		return array_filter( self::rows( $blog ), static fn( $name ) => false !== strpos( $name, $part ), ARRAY_FILTER_USE_KEY );
	}

	/** The answer's claim in the replay table: [ kind, expires_at ], or null while the request is unanswered. */
	private static function answered( string $id ): ?array {
		return $GLOBALS['wpdb']->replay_row( KIND_SIGN_IN_ANSWER, $id );
	}

	// --- wiring (red on 6951da4) -------------------------------------------

	/**
	 * The hooks as bootstrap registers them, run in priority order ahead of
	 * upstream's handlers, refuse an IdP-initiated Response while the
	 * setting is on. On 6951da4 nothing before upstream refuses it.
	 */
	public function test_bootstrap_refuses_an_unsolicited_response_ahead_of_upstream(): void {
		$filters                 = $GLOBALS['__wp_filters'] ?? [];
		$GLOBALS['__wp_filters'] = [];

		try {
			\WPVIP\SSO\bootstrap();
			$verify = $GLOBALS['__wp_filters']['wpsimplesaml_action_verify'] ?? [];
			$login  = $GLOBALS['__wp_filters']['wpsimplesaml_action_login'] ?? [];
			$auth   = $GLOBALS['__wp_filters']['wp_authenticate'] ?? [];
			$match  = $GLOBALS['__wp_filters']['wpsimplesaml_match_user'] ?? [];
		} finally {
			$GLOBALS['__wp_filters'] = $filters;
		}

		$this->assertContains( 'WPVIP\\SSO\\Security\\refuse_unsolicited_response', $verify[2] ?? [], 'verify check at 2, after the screen at 1' );
		$this->assertContains( 'WPVIP\\SSO\\Security\\claim_sign_in_answer', $match[3] ?? [], 'the claim at match_user 3, after validation' );
		$this->assertContains( 'WPVIP\\SSO\\Security\\start_bound_sign_in_from_login_action', $login[9] ?? [], 'login start at 9, ahead of upstream at 10' );
		$this->assertContains( 'WPVIP\\SSO\\Security\\start_bound_sign_in_from_forced_login', $auth[9] ?? [], 'forced start at 9, ahead of upstream at 10' );

		ksort( $verify );
		$_POST  = [ 'SAMLResponse' => self::response( null ) ];
		$status = null;

		try {
			foreach ( $verify as $priority => $callbacks ) {
				if ( $priority >= 10 ) {
					break;
				}
				foreach ( $callbacks as $callback ) {
					self::audit_log_of( $callback );
				}
			}
		} catch ( RuntimeException $e ) {
			$status = $e->getCode();
		}

		$this->assertSame( 400, $status, 'refused before upstream resolves a user or applies roles' );
	}

	// --- Expected Output 1: SP-initiated sign-in succeeds, the ID is consumed --

	public function test_a_sign_in_started_from_the_login_link_is_answered_once(): void {
		$GLOBALS['__saml_redirect_url'] = 'https://example.com/wp-admin/';
		$started                        = $this->start( 'WPVIP\\SSO\\Security\\start_bound_sign_in_from_login_action' );

		$this->assertStringStartsWith( self::IDP_SSO . '?SAMLRequest=', $started['url'], 'the browser goes to the IdP' );
		$this->assertStringContainsString( 'RelayState=' . rawurlencode( 'https://example.com/wp-admin/' ), $started['url'] );
		$this->assertNotSame( '', $started['id'] );
		$this->assertMatchesRegularExpression( '/\A[a-f0-9]{64}\z/', $started['nonce'] );

		// The cookie: __Host- prefixed, HttpOnly, Secure, SameSite=None, Path=/, no Domain, ten minutes.
		$options = $started['cookie']['options'];
		$this->assertSame( SIGN_IN_BINDING_COOKIE, $started['cookie']['name'] );
		$this->assertSame( '__Host-vip_sso_sign_in', SIGN_IN_BINDING_COOKIE );
		$this->assertTrue( $options['httponly'] );
		$this->assertTrue( $options['secure'] );
		$this->assertSame( 'None', $options['samesite'] );
		$this->assertSame( '/', $options['path'] );
		$this->assertArrayNotHasKey( 'domain', $options );
		$this->assertEqualsWithDelta( time() + 600, $options['expires'], 2 );
		$this->assertSame( 600, SIGN_IN_REQUEST_TTL );

		// The record: on the main site, keyed by a hash of the nonce, holding a hash of the ID.
		$key  = 'vip_sso_authn_req_' . hash( 'sha256', $started['nonce'] );
		$rows = self::rows();
		$this->assertMatchesRegularExpression( '/\A\d+:' . hash( 'sha256', $started['id'] ) . ':[A-Za-z0-9+\/]+={0,2}\z/', $rows[ '_transient_' . $key ]['value'], 'expiry, the hash of the ID, and the request sealed under the nonce' );
		$this->assertEqualsWithDelta( time() + 600, (int) $rows[ '_transient_' . $key ]['value'], 2 );
		$this->assertEqualsWithDelta( time() + 600, (int) $rows[ '_transient_timeout_' . $key ]['value'], 2 );
		$this->assertFalse( $rows[ '_transient_' . $key ]['autoload'], 'not autoloaded' );
		$this->assertStringNotContainsString( $started['id'], (string) json_encode( $rows ), 'the ID is not stored in the clear' );
		$this->assertStringNotContainsString( $started['nonce'], (string) json_encode( $rows ), 'nor the nonce' );

		$answer = $this->deliver( self::response( $started['id'] ), $started['nonce'] );

		$this->assertNull( $answer['status'], 'accepted: upstream processes it next' );
		$this->assertSame( [], $answer['events'] );
		$this->assertNotNull( self::answered( $started['id'] ), 'consumed: a row in the replay table' );
		$this->assertEqualsWithDelta( time() + SIGN_IN_REQUEST_TTL, self::answered( $started['id'] )[1], 2 );
		$this->assertSame( [], self::rows_named( 'authn_used_' ), 'and no option claim rows' );
		$this->assertSame( '', end( $GLOBALS['__wp_cookies_set'] )['value'], 'the cookie is cleared on the answer' );
	}

	public function test_a_forced_sign_in_from_wp_login_is_bound_and_answered(): void {
		add_filter( 'wpsimplesaml_force', '__return_true', 20 );

		$started = $this->start( 'WPVIP\\SSO\\Security\\start_bound_sign_in_from_forced_login' );

		$this->assertStringStartsWith( self::IDP_SSO . '?SAMLRequest=', $started['url'] );
		$this->assertSame( hash( 'sha256', $started['id'] ), outstanding_sign_in_request( $started['nonce'] ) );
		$this->assertNull( $this->deliver( self::response( $started['id'] ), $started['nonce'] )['status'] );
	}

	public function test_without_forcing_wp_login_is_left_alone(): void {
		start_bound_sign_in_from_forced_login();

		$this->assertSame( [], $GLOBALS['__wp_redirects'] );
		$this->assertSame( [], $GLOBALS['__wp_cookies_set'] );
		$this->assertSame( [], self::rows() );
	}

	// --- Expected Output 2: IdP-initiated (no InResponseTo) ------------------

	public function test_an_idp_initiated_response_is_refused_and_writes_nothing(): void {
		$result = $this->deliver( self::response( null ), null );

		$this->assert_refused( $result, 'unsolicited', 'no InResponseTo' );
		$this->assertSame( [], self::rows(), 'no record written' );
	}

	public function test_anything_that_is_not_a_readable_response_counts_as_unsolicited(): void {
		$this->assert_refused( $this->deliver( base64_encode( '<samlp:LogoutResponse xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_x" InResponseTo="_y"/>' ), null ), 'unsolicited', 'not a Response' );
		$this->assert_refused( $this->deliver( 'not base64 at all!', null ), 'unsolicited', 'not strict base64' );
		$this->assert_refused( $this->deliver( base64_encode( '<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_x" InResponseTo=""/>' ), null ), 'unsolicited', 'empty InResponseTo' );
		$this->assertSame( [], self::rows() );
	}

	/** the raw (slashed) bytes, decoded as php-saml decodes them. */
	public function test_the_in_response_to_is_read_from_the_bytes_php_saml_reads(): void {
		$this->assertSame( '_abc', response_in_response_to( self::response( '_abc' ) ) );
		$this->assertSame( '_abc', response_in_response_to( chunk_split( self::response( '_abc' ), 76, "\r\n" ) ), 'line-wrapped base64, as IdPs send it' );
		// A NUL byte posted in the base64 reaches PHP slashed, as backslash and 0.
		$raw = self::response( '_abc' );
		$this->assertNull( response_in_response_to( substr( $raw, 0, 12 ) . '\\0' . substr( $raw, 12 ) ), 'a slashed NUL is not strict base64' );
		$this->assertNull( response_in_response_to( self::response( null ) ) );
	}

	// --- Expected Output 3: unknown, expired, already consumed ---------------

	public function test_a_response_to_a_request_this_site_never_sent_is_refused(): void {
		$result = $this->deliver( self::response( '_never-sent' ), str_repeat( 'a', 64 ) );

		$this->assert_refused( $result, 'unknown_request', 'unknown', '_never-sent' );
		$this->assertSame( [], self::rows() );
	}

	public function test_a_response_after_the_request_expired_is_refused(): void {
		$nonce = str_repeat( 'b', 64 );
		$this->assertTrue( record_sign_in_request( '_old', hash( 'sha256', $nonce ) ) );
		$GLOBALS['__wp_option_rows'][1][ '_transient_vip_sso_authn_req_' . hash( 'sha256', $nonce ) ]['value'] = ( time() - 1 ) . ':' . hash( 'sha256', '_old' );
		$rows = self::rows();

		$this->assert_refused( $this->deliver( self::response( '_old' ), $nonce ), 'unknown_request', 'expired', '_old' );
		$this->assertSame( $rows, self::rows(), 'nothing claimed' );
		$this->assertFalse( record_sign_in_request( '', 'x' ), 'nothing to record without an ID' );
	}

	public function test_a_second_response_to_an_answered_request_is_refused_as_replayed(): void {
		$started = $this->start( 'WPVIP\\SSO\\Security\\start_bound_sign_in_from_login_action' );
		$this->assertNull( $this->deliver( self::response( $started['id'], '_resp-1' ), $started['nonce'] )['status'] );

		$this->assert_refused( $this->deliver( self::response( $started['id'], '_resp-1' ), $started['nonce'] ), 'replayed', 'the same response, cookie kept', $started['id'] );
		// Without the cookie it is refused before any lookup, so as unbound, not replayed.
		$this->assert_refused( $this->deliver( self::response( $started['id'], '_resp-2' ), null ), 'unbound_request', 'another response to it, cookie gone', $started['id'] );
	}

	/**
	 * Of several copies, one is answered. The claim is one INSERT IGNORE on
	 * the replay table (Security\claim_replay()), so concurrent copies race
	 * on the database's primary key, not on a read.
	 */
	public function test_only_one_copy_is_answered(): void {
		$started = $this->start( 'WPVIP\\SSO\\Security\\start_bound_sign_in_from_login_action' );

		$copies = [];
		foreach ( [ 1, 2, 3 ] as $copy ) {
			$copies[] = $this->deliver( self::response( $started['id'] ), $started['nonce'] )['status'];
		}

		$this->assertSame( [ null, 400, 400 ], $copies );
		$this->assertCount( 1, $GLOBALS['wpdb']->replay_rows( KIND_SIGN_IN_ANSWER ), 'one claim row for the answer' );
		$this->assertSame( [], self::rows_named( 'authn_used_' ), 'and no option rows: no pre-check read, no timeout row' );
	}

	/**
	 * Two copies posted at once. Copy B passes every check, then copy A's
	 * claim lands (simulated right before B's INSERT is applied): B's INSERT
	 * is a duplicate and must be refused, on any connection flag (the old
	 * CLIENT_FOUND_ROWS hole cannot exist: INSERT IGNORE
	 * reports 0).
	 */
	public function test_a_copy_racing_the_answer_is_refused(): void {
		$started = $this->start( 'WPVIP\\SSO\\Security\\start_bound_sign_in_from_login_action' );
		$wpdb    = $GLOBALS['wpdb'];

		$wpdb->before_insert = function () use ( $wpdb, $started ) {
			$wpdb->before_insert = null;
			$wpdb->seed_replay( KIND_SIGN_IN_ANSWER, $started['id'], time() + SIGN_IN_REQUEST_TTL );
		};

		$b = $this->deliver( self::response( $started['id'] ), $started['nonce'] );

		$this->assert_refused( $b, 'replayed', 'the duplicate INSERT reported 0 rows, not a win', $started['id'] );
		$this->assertCount( 1, $wpdb->replay_rows( KIND_SIGN_IN_ANSWER ) );
	}

	public static function unavailable_modes(): array {
		return [ 'table missing' => [ 'table_missing' ], 'query failed' => [ 'query_failed' ], 'a result that is not 1 or 0' => [ 'non_int' ] ];
	}

	/**
	 * When the store cannot say, the answer is refused with
	 * the replay's own uniform 400 and nothing distinguishes it from a replay
	 * on the wire. Since no refusal clears the cookie (the
	 * assertion below used to require that it was cleared).
	 *
	 * @dataProvider unavailable_modes
	 */
	public function test_an_unavailable_store_refuses_the_answer_like_a_replay( string $mode ): void {
		$started               = $this->start( 'WPVIP\\SSO\\Security\\start_bound_sign_in_from_login_action' );
		$GLOBALS['wpdb']->set_mode( $mode );

		$result = $this->deliver( self::response( $started['id'] ), $started['nonce'] );

		$this->assertSame( 400, $result['status'] );
		$this->assertSame( self::REFUSED, $result['message'] );
		$refusals = array_values( array_filter( $result['events'], static fn( $event ) => 'sign_in_response_refused' === ( $event['event'] ?? '' ) ) );
		$this->assertSame( [ [ 'event' => 'sign_in_response_refused', 'reason' => 'replayed', 'request' => substr( md5( $started['id'] ), 0, 12 ) ] ], $refusals, 'the same refusal code as a replay; replay_store_unavailable (once per request) says why' );
		$this->assertSame( [], $result['cookies'], 'a refusal leaves the binding cookie as it was' );
	}

	// --- Cross-browser binding (the login CSRF itself) -----------------------

	/**
	 * The attack the server-side record alone does not stop: the attacker
	 * starts a sign-in in their own browser and has the victim's browser
	 * POST the Response to it.
	 */
	public function test_a_response_minted_in_another_browser_is_refused(): void {
		$attacker = $this->start( 'WPVIP\\SSO\\Security\\start_bound_sign_in_from_login_action' );
		$rows     = self::rows();

		$this->assert_refused( $this->deliver( self::response( $attacker['id'] ), null ), 'unbound_request', 'victim holds no cookie', $attacker['id'] );
		// Records are keyed by the browser's nonce: a nonce
		// this site holds no sign-in for is an unknown request.
		$this->assert_refused( $this->deliver( self::response( $attacker['id'] ), str_repeat( 'c', 64 ) ), 'unknown_request', 'victim holds a nonce with no sign-in', $attacker['id'] );
		$this->assert_refused( $this->deliver( self::response( $attacker['id'] ), hash( 'sha256', $attacker['nonce'] ) ), 'unknown_request', 'the stored hash is not the nonce', $attacker['id'] );
		$this->assertSame( $rows, self::rows(), 'a refusal claims nothing' );

		// The victim is mid sign-in of their own: their nonce names another request.
		$_COOKIE = [];
		$victim  = $this->start( 'WPVIP\\SSO\\Security\\start_bound_sign_in_from_login_action' );
		$rows    = self::rows();
		$this->assert_refused( $this->deliver( self::response( $attacker['id'] ), $victim['nonce'] ), 'unbound_request', 'victim holds another nonce', $attacker['id'] );
		$this->assertSame( $rows, self::rows(), 'a refusal claims nothing' );

		// The browser that started it still can.
		$this->assertNull( $this->deliver( self::response( $attacker['id'] ), $attacker['nonce'] )['status'] );
	}

	/**
	 * One outstanding sign-in per browser nonce. Since
	 * A second tab is sent to the identity provider with the
	 * first tab's request while it has time left, so both tabs wait for one
	 * answer and the first one delivered is accepted. (Before, the second
	 * start replaced the record and wrote two more rows.) A cookie that is
	 * not a nonce is replaced, as before.
	 */
	public function test_a_second_tab_reuses_the_nonce_and_the_outstanding_request(): void {
		$first           = $this->start( 'WPVIP\\SSO\\Security\\start_bound_sign_in_from_login_action' );
		$_COOKIE         = [ SIGN_IN_BINDING_COOKIE => $first['nonce'] ];
		$second          = $this->restart( 'WPVIP\\SSO\\Security\\start_bound_sign_in_from_login_action' );
		$_COOKIE         = [ SIGN_IN_BINDING_COOKIE => 'not-a-nonce' ];
		$third           = $this->start( 'WPVIP\\SSO\\Security\\start_bound_sign_in_from_login_action' );
		$_COOKIE         = [];

		$this->assertSame( $first['id'], $second['id'], 'the second tab carries the first tab\'s request' );
		$this->assertSame( [], $second['cookies'], 'and keeps the cookie it has' );
		$this->assertNotSame( 'not-a-nonce', $third['nonce'], 'a malformed one is replaced' );
		$this->assertMatchesRegularExpression( '/\A[a-f0-9]{64}\z/', $third['nonce'] );
		$this->assertNotSame( $first['id'], $third['id'] );
		$this->assertNull( $this->deliver( self::response( $first['id'] ), $first['nonce'] )['status'], 'the answer, from whichever tab' );
		$this->assert_refused( $this->deliver( self::response( $first['id'], '_second' ), $first['nonce'] ), 'replayed', 'the other tab\'s copy', $first['id'] );
	}

	// --- Expected Output 4: multisite ----------------------------------------

	/**
	 * A sub-site starts the sign-in; the main site's ACS only forwards; the
	 * sub-site consumes it. Records live on the main site.
	 */
	public function test_a_sub_site_sign_in_is_consumed_where_upstream_forwards_it(): void {
		$GLOBALS['__wp_is_multisite'] = true;
		$GLOBALS['__wp_current_blog'] = 2;
		$GLOBALS['__wp_home_url']     = 'https://example.com/sub';

		$started = $this->start( 'WPVIP\\SSO\\Security\\start_bound_sign_in_from_login_action' );

		$this->assertSame( 2, get_current_blog_id(), 'switched back' );
		$this->assertCount( 2, self::rows_named( 'authn_req_', 1 ), 'the record is on the main site' );
		$this->assertCount( 2, self::rows_named( 'authn_id_', 1 ), 'and so is its by-request-ID index' );
		$this->assertSame( [], self::rows( 2 ) );
		$this->assertSame( '/', $started['cookie']['options']['path'], 'the __Host- cookie covers the whole host, sub-site included' );

		// The main site's ACS receives it and forwards it: no check, no claim there.
		// On a subdirectory network the Path=/ cookie now reaches it too; it is left alone.
		$GLOBALS['__wp_current_blog'] = 1;
		$GLOBALS['__wp_home_url']     = 'https://example.com';
		$GLOBALS['__saml_target_blog'] = 2;
		$GLOBALS['__wp_cookies_set']  = [];
		$this->assertNull( $this->deliver( self::response( $started['id'] ), $started['nonce'] )['status'], 'forwarding is not refused' );
		$this->assertSame( [], $GLOBALS['__wp_cookies_set'], 'and touches no cookie' );
		$this->assertNull( self::answered( $started['id'] ) );

		// The sub-site consumes it.
		$GLOBALS['__wp_current_blog'] = 2;
		$GLOBALS['__wp_home_url']     = 'https://example.com/sub';
		unset( $GLOBALS['__saml_target_blog'] );
		$this->assertNull( $this->deliver( self::response( $started['id'] ), $started['nonce'] )['status'] );
		$this->assertNotNull( self::answered( $started['id'] ), 'consumed: one network-wide claim' );
		$this->assertSame( [], self::rows( 2 ) );
		$this->assertSame( [], self::rows_named( 'authn_used_', 1 ) );

		// Another site of the network sees it answered.
		$GLOBALS['__wp_current_blog'] = 3;
		$this->assert_refused( $this->deliver( self::response( $started['id'] ), $started['nonce'] ), 'replayed', 'network-wide', $started['id'] );
	}

	/**
	 * Replaces the per-site /sso/ path: a __Host- cookie must
	 * be Path=/ with no Domain on every site shape, set and cleared alike.
	 */
	public function test_the_cookie_is_host_wide_on_every_site_shape(): void {
		foreach ( [ 'https://example.com', 'https://example.com/en', 'https://sub.example.com' ] as $home ) {
			$GLOBALS['__wp_home_url']    = $home;
			$GLOBALS['__wp_cookies_set'] = [];
			$_COOKIE                     = [];
			$started                     = $this->start( 'WPVIP\\SSO\\Security\\start_bound_sign_in_from_login_action' );
			$cleared                     = $this->deliver( self::response( '_other' ), $started['nonce'] );

			foreach ( [ $started['cookie'], end( $GLOBALS['__wp_cookies_set'] ) ] as $cookie ) {
				$this->assertSame( '__Host-vip_sso_sign_in', $cookie['name'], $home );
				$this->assertSame( '/', $cookie['options']['path'], $home );
				$this->assertTrue( $cookie['options']['secure'], $home );
				$this->assertArrayNotHasKey( 'domain', $cookie['options'], $home );
			}
			$this->assertSame( 400, $cleared['status'] );
		}
	}

	// --- Expected Output 5: off by default, nothing changes -------------------

	public function test_with_the_setting_off_nothing_is_built_written_set_or_refused(): void {
		putenv( 'VIP_SAML_REJECT_UNSOLICITED' );
		add_filter( 'wpsimplesaml_force', '__return_true', 20 );
		$this->assertFalse( rejects_unsolicited(), 'off unless set' );

		start_bound_sign_in_from_login_action();
		start_bound_sign_in_from_forced_login();
		$idp_initiated = $this->deliver( self::response( null ), null );
		$foreign       = $this->deliver( self::response( '_never-sent' ), null );

		$this->assertNull( $idp_initiated['status'], 'IdP-initiated sign-in still reaches upstream' );
		$this->assertNull( $foreign['status'] );
		$this->assertSame( [], $idp_initiated['events'] );
		$this->assertSame( [], $GLOBALS['__wp_redirects'], 'upstream starts the sign-in, as today' );
		$this->assertSame( [], $GLOBALS['__wp_cookies_set'] );
		$this->assertSame( [], $GLOBALS['__wp_write_calls'] );
		$this->assertNull( $GLOBALS['__saml_instance']->getLastRequestID(), 'no AuthnRequest built by VIP' );
	}

	public function test_explicit_false_values_keep_it_off(): void {
		foreach ( [ 'false', '0', 'no', 'off', '' ] as $value ) {
			putenv( 'VIP_SAML_REJECT_UNSOLICITED=' . $value );
			$this->assertFalse( rejects_unsolicited(), var_export( $value, true ) );
		}
	}

	// --- Expected Output 6: the kill switch wins -----------------------------

	public function test_the_kill_switch_wins(): void {
		putenv( 'VIP_SAML_KILL_SWITCH=true' );

		$this->assertFalse( rejects_unsolicited() );
		start_bound_sign_in_from_login_action();
		$result = $this->deliver( self::response( null ), null );

		$this->assertNull( $result['status'], 'the kill switch refuses every SSO action before this (503)' );
		$this->assertSame( [], $GLOBALS['__wp_redirects'] );
		$this->assertSame( [], $GLOBALS['__wp_cookies_set'] );
		$this->assertSame( [], self::rows() );
	}

	// --- standing down -------------------------------------------------------

	public function test_vip_stands_down_when_upstreams_entry_point_is_unhooked(): void {
		add_filter( 'wpsimplesaml_force', '__return_true', 20 );
		// What the kill switch (1) and VIP Support (5) do on wp_authenticate.
		remove_action( 'wp_authenticate', 'HumanMade\\SimpleSaml\\authenticate_with_sso' );
		remove_action( 'wpsimplesaml_action_login', 'HumanMade\\SimpleSaml\\action_login' );

		start_bound_sign_in_from_forced_login();
		start_bound_sign_in_from_login_action();

		$this->assertSame( [], $GLOBALS['__wp_redirects'] );
		$this->assertSame( [], self::rows() );
	}

	public function test_signed_in_users_and_forwarded_posts_are_left_to_upstream(): void {
		$_POST = [ 'SAMLResponse' => self::response( null ) ];
		start_bound_sign_in_from_login_action();
		$_POST = [];

		$GLOBALS['__wp_current_user_id'] = 5;
		start_bound_sign_in_from_login_action();
		$verify = $this->deliver( self::response( null ), null );

		$this->assertNull( $verify['status'], 'upstream redirects a signed-in user without reading the Response' );
		$this->assertSame( [], $GLOBALS['__wp_redirects'] );
		$this->assertSame( [], self::rows() );
	}

	public function test_without_sso_configured_upstream_keeps_the_request(): void {
		$GLOBALS['__saml_instance'] = false;

		start_bound_sign_in_from_login_action();

		$this->assertSame( [], $GLOBALS['__wp_redirects'] );
		$this->assertNull( $this->deliver( self::response( null ), null )['status'] );
	}

	// --- configuration conventions -------------------------------------------

	public function test_it_follows_the_config_conventions(): void {
		putenv( 'VIP_SAML_REJECT_UNSOLICITED' );

		$this->assertSame( 'reject_unsolicited', \WPVIP\SSO\config_key_map()['VIP_SAML_REJECT_UNSOLICITED'] );

		putenv( 'WPVIP_SSO_REJECT_UNSOLICITED=true' );
		$this->assertTrue( rejects_unsolicited(), 'the WPVIP_SSO_* environment name' );
		putenv( 'WPVIP_SSO_REJECT_UNSOLICITED' );

		// A config source may turn it on: it is an upgrade.
		add_filter( 'vip_simple_saml_config_source', static fn( $value, $name ) => 'VIP_SAML_REJECT_UNSOLICITED' === $name ? 'true' : $value, 10 );
		$this->assertTrue( rejects_unsolicited(), 'sourced' );

		// A constant or environment value wins over a source.
		putenv( 'VIP_SAML_REJECT_UNSOLICITED=false' );
		$this->assertFalse( rejects_unsolicited(), 'the environment beats the source' );
	}

	public function test_php_saml_reject_unsolicited_flag_stays_off(): void {
		$config = \WPVIP\SSO\Config\harden( [] );

		$this->assertArrayNotHasKey( 'rejectUnsolicitedResponsesWithInResponseTo', $config['security'], 'it would refuse every SP-initiated sign-in, since upstream passes no request ID' );
	}

	// --- hardening (red-team V-02, V-05) ----------------------

	/** Option names under the sign-in record prefixes that a callable read. */
	/**
	 * Core's notoptions less the multi-IdP registry's three fixed-name options
	 * (0.18.0): a refusal or claim names the IdP, so the registry reads them and
	 * a site that stores none has them recorded as absent. No name is keyed by
	 * the request, so no sign-in record miss is among them.
	 *
	 * @return array Blog => name => true, empty blogs dropped.
	 */
	private static function notoptions_without_registry(): array {
		$registry = [ 'vip_simple_saml_settings' => true, 'sso_idp_metadata' => true, 'vip_sso_idps' => true ];
		$out      = [];

		foreach ( $GLOBALS['__wp_notoptions'] as $blog => $names ) {
			$left = array_diff_key( array_filter( (array) $names ), $registry );

			if ( $left ) {
				$out[ $blog ] = $left;
			}
		}

		return $out;
	}

	private static function record_reads( callable $fn ): array {
		$GLOBALS['__wp_option_names_read'] = [];
		$fn();

		return array_values( array_filter( $GLOBALS['__wp_option_names_read'], static fn( $name ) => false !== strpos( $name, 'vip_sso_authn_' ) ) );
	}

	/**
	 * V-02: only the __Host- cookie binds. A sibling host can set a cookie
	 * named vip_sso_sign_in (or any unprefixed name) for this host, but a
	 * browser refuses a __Host- cookie that carries a Domain or comes from
	 * another host, so the old name is never read, at sign-in start or at
	 * verify.
	 */
	public function test_a_cookie_without_the_prefix_is_ignored(): void {
		$started = $this->start( 'WPVIP\\SSO\\Security\\start_bound_sign_in_from_login_action' );
		$rows    = self::rows();

		$_POST   = [ 'SAMLResponse' => self::response( $started['id'] ) ];
		foreach ( [ 'vip_sso_sign_in', 'Host-vip_sso_sign_in', '__Secure-vip_sso_sign_in' ] as $planted ) {
			$_COOKIE = [ $planted => $started['nonce'] ];
			$status  = null;
			try {
				self::audit_log_of( 'WPVIP\\SSO\\Security\\refuse_unsolicited_response' );
			} catch ( RuntimeException $e ) {
				$status = $e->getCode();
			}
			$this->assertSame( 400, $status, $planted . ' does not bind' );
		}
		$this->assertSame( $rows, self::rows(), 'nothing claimed' );

		// Nor is it adopted as the nonce of a new sign-in.
		$_POST   = [];
		$_COOKIE = [ 'vip_sso_sign_in' => $started['nonce'] ];
		$next    = $this->start( 'WPVIP\\SSO\\Security\\start_bound_sign_in_from_login_action' );
		$this->assertNotSame( $started['nonce'], $next['nonce'] );
		$this->assertSame( '__Host-vip_sso_sign_in', $next['cookie']['name'] );
	}

	/**
	 * V-05, verify side: a Response posted without a well-formed binding
	 * cookie is refused as unbound before any record is read, so an
	 * anonymous POST cannot pick an option name to look up.
	 */
	public function test_without_a_well_formed_cookie_nothing_is_looked_up(): void {
		foreach ( [ null, '', 'not-a-nonce', str_repeat( 'a', 63 ), str_repeat( 'A', 64 ), str_repeat( 'a', 64 ) . "\n" ] as $cookie ) {
			$label  = var_export( $cookie, true );
			$result = null;
			$GLOBALS['__wp_cache_gets'] = [];
			$reads  = self::record_reads( function () use ( &$result, $cookie ) {
				$result = $this->deliver( self::response( '_attacker-chosen-' . bin2hex( random_bytes( 4 ) ) ), $cookie );
			} );

			$this->assertSame( [], $reads, $label . ': no record lookup' );
			$this->assertSame( [], self::record_cache_gets(), $label . ': no object cache lookup either' );
			$this->assertSame( 400, $result['status'], $label );
			$this->assertSame( 'unbound_request', $result['events'][0]['reason'] ?? null, $label );
		}

		$this->assertSame( [], self::rows(), 'and nothing written' );
		$this->assertSame( [], self::notoptions_without_registry(), 'and nothing cached' );
	}

	/**
	 * V-05, the lookup itself: a well-formed cookie can still be made up, so
	 * a record miss must not land in core's single `notoptions` cache entry
	 * (get_option() records every miss there). The record is read straight
	 * from the row, on the main site, and wp_installing() is restored.
	 */
	public function test_a_record_miss_is_not_cached_in_notoptions(): void {
		foreach ( [ false, true ] as $multisite ) {
			$GLOBALS['__wp_is_multisite'] = $multisite;
			$GLOBALS['__wp_current_blog'] = $multisite ? 2 : 1;
			$GLOBALS['__wp_notoptions']   = [];
			$cookie                       = bin2hex( random_bytes( 32 ) );
			$result                       = null;

			$reads = self::record_reads( function () use ( &$result, $cookie ) {
				$result = $this->deliver( self::response( '_made-up' ), $cookie );
			} );

			$this->assertSame( [], self::notoptions_without_registry(), 'the miss is not cached on any site' );
			$this->assertSame( 'unknown_request', $result['events'][0]['reason'] ?? null );
			$this->assertSame( [ '_transient_vip_sso_authn_req_' . hash( 'sha256', $cookie ) ], $reads, 'one lookup, keyed by the nonce' );
			$this->assertFalse( wp_installing(), 'restored' );
			$this->assertSame( $multisite ? 2 : 1, get_current_blog_id(), 'switched back' );
		}

		// A sign-in that is answered leaves nothing in notoptions either: the
		// claim's own miss is dropped again by the insert.
		$GLOBALS['__wp_is_multisite'] = false;
		$GLOBALS['__wp_current_blog'] = 1;
		$_COOKIE                      = [];
		$started                      = $this->start( 'WPVIP\\SSO\\Security\\start_bound_sign_in_from_login_action' );
		$GLOBALS['__wp_notoptions']   = [];
		$this->assertNull( $this->deliver( self::response( $started['id'] ), $started['nonce'] )['status'] );
		$this->assertSame( [], array_filter( $GLOBALS['__wp_notoptions'] ), 'nothing left cached' );
	}

	/**
	 * V-05, sign-in side: repeated starts from one browser keep one
	 * outstanding record. Since they keep one request too:
	 * four rows for five starts (the record pair and one index pair), where
	 * 0.13.0 kept twelve (a new index pair per start). Red on fa22985.
	 */
	public function test_repeated_starts_from_one_browser_keep_one_record(): void {
		$first = $this->start( 'WPVIP\\SSO\\Security\\start_bound_sign_in_from_login_action' );
		$rows  = self::rows();

		for ( $i = 0; $i < 4; $i++ ) {
			$_COOKIE = [ SIGN_IN_BINDING_COOKIE => $first['nonce'] ];
			$again   = $this->restart( 'WPVIP\\SSO\\Security\\start_bound_sign_in_from_login_action' );
			$this->assertSame( $first['id'], $again['id'] );
		}
		$_COOKIE = [];

		$key = 'vip_sso_authn_req_' . hash( 'sha256', $first['nonce'] );
		$this->assertSame( [ '_transient_timeout_' . $key, '_transient_' . $key ], array_keys( self::rows_named( 'authn_req_' ) ), 'two rows for five starts' );
		$this->assertCount( 2, self::rows_named( 'authn_id_' ), 'and one index pair: the request is the same one' );
		$this->assertSame( $rows, self::rows(), 'nothing was written after the first start' );
		$this->assertFalse( self::rows()[ '_transient_' . $key ]['autoload'], 'still not autoloaded' );
		$this->assertSame( hash( 'sha256', $first['id'] ), outstanding_sign_in_request( $first['nonce'] ) );
		$this->assertNull( $this->deliver( self::response( $first['id'] ), $first['nonce'] )['status'] );
	}

	// --- verify 0.6.2 r1 F-2: object cache first (red on b698578) -----------

	/** The sign-in request record reads among $reads (not the answered-row check). */
	private static function request_record_reads( array $reads ): array {
		return array_values( array_filter( $reads, static fn( $name ) => false !== strpos( $name, 'vip_sso_authn_req_' ) ) );
	}

	/** Object cache lookups of sign-in record names, as [ blog, group, key ]. */
	private static function record_cache_gets(): array {
		return array_values( array_filter( $GLOBALS['__wp_cache_gets'], static fn( $get ) => false !== strpos( (string) $get[2], 'vip_sso_authn_' ) ) );
	}

	/**
	 * On VIP's read/write split a direct SELECT in a request that has not
	 * written goes to a replica, which can lag the sign-in start's write.
	 * add_option() and update_option() put the record in the persistent
	 * object cache (`options` group, the main site), so a cache hit answers
	 * without a database read: here the row is not visible at all (a lagging
	 * replica) and the sign-in still completes. A hit adds nothing to
	 * `notoptions`, wp_installing() is untouched, and the site is restored.
	 */
	public function test_a_record_in_the_object_cache_is_read_without_a_database_read(): void {
		foreach ( [ false, true ] as $multisite ) {
			$GLOBALS['__wp_is_multisite'] = $multisite;
			$GLOBALS['__wp_current_blog'] = $multisite ? 2 : 1;
			$GLOBALS['__wp_option_rows']  = [];
			$GLOBALS['__wp_object_cache'] = [];
			$_COOKIE                      = [];
			$started                      = $this->start( 'WPVIP\\SSO\\Security\\start_bound_sign_in_from_login_action' );
			$name                         = '_transient_vip_sso_authn_req_' . hash( 'sha256', $started['nonce'] );

			$this->assertArrayHasKey( $name, self::rows( 1 ), 'the record is on the main site' );
			$GLOBALS['__wp_object_cache'][1]['options'][ $name ] = self::rows( 1 )[ $name ]['value'];
			unset( $GLOBALS['__wp_option_rows'][1][ $name ] );

			$GLOBALS['__wp_notoptions']  = [];
			$GLOBALS['__wp_cache_gets']  = [];
			$result                      = null;
			$reads                       = self::record_reads( function () use ( &$result, $started ) {
				$result = $this->deliver( self::response( $started['id'] ), $started['nonce'] );
			} );

			$this->assertNull( $result['status'], 'accepted from the cache' );
			$this->assertSame( [], $result['events'] );
			$this->assertSame( [], self::request_record_reads( $reads ), 'no database read of the record' );
			$this->assertSame( [ [ 1, 'options', $name ] ], self::record_cache_gets(), 'one cache lookup, on the main site' );
			$this->assertSame( [], array_filter( $GLOBALS['__wp_notoptions'] ), 'nothing in notoptions' );
			$this->assertFalse( wp_installing(), 'never set' );
			$this->assertSame( $multisite ? 2 : 1, get_current_blog_id(), 'switched back' );
		}
	}

	/**
	 * A cache miss (no persistent cache, an evicted entry, or a made-up
	 * nonce) falls back to the direct row read under wp_installing(), after
	 * the cache was asked on the main site. Neither path adds anything to
	 * `notoptions`. A cached value that is not a string is not trusted and
	 * the row decides.
	 */
	public function test_a_record_cache_miss_falls_back_to_the_row(): void {
		foreach ( [ false, true ] as $multisite ) {
			$GLOBALS['__wp_is_multisite'] = $multisite;
			$GLOBALS['__wp_current_blog'] = $multisite ? 2 : 1;

			foreach ( [ 'empty cache' => null, 'non-string entry' => [ 'x' ] ] as $label => $entry ) {
				$GLOBALS['__wp_option_rows']  = [];
				$GLOBALS['__wp_object_cache'] = [];
				$_COOKIE                      = [];
				$started                      = $this->start( 'WPVIP\\SSO\\Security\\start_bound_sign_in_from_login_action' );
				$name                         = '_transient_vip_sso_authn_req_' . hash( 'sha256', $started['nonce'] );

				if ( null !== $entry ) {
					$GLOBALS['__wp_object_cache'][1]['options'][ $name ] = $entry;
				}

				$GLOBALS['__wp_notoptions'] = [];
				$GLOBALS['__wp_cache_gets'] = [];
				$result                     = null;
				$reads                      = self::record_reads( function () use ( &$result, $started ) {
					$result = $this->deliver( self::response( $started['id'] ), $started['nonce'] );
				} );

				$this->assertNull( $result['status'], $label . ': accepted from the row' );
				$this->assertSame( [ $name ], self::request_record_reads( $reads ), $label . ': one direct read' );
				$this->assertSame( [ [ 1, 'options', $name ] ], self::record_cache_gets(), $label . ': the cache was asked first, on the main site' );
				$this->assertSame( [], array_filter( $GLOBALS['__wp_notoptions'] ), $label . ': nothing in notoptions' );
				$this->assertFalse( wp_installing(), $label . ': restored' );
				$this->assertSame( $multisite ? 2 : 1, get_current_blog_id(), $label . ': switched back' );
			}

			// A made-up nonce: a miss in the cache and in the table.
			$GLOBALS['__wp_notoptions'] = [];
			$GLOBALS['__wp_cache_gets'] = [];
			$cookie                     = bin2hex( random_bytes( 32 ) );
			$name                       = '_transient_vip_sso_authn_req_' . hash( 'sha256', $cookie );
			$result                     = null;
			$reads                      = self::record_reads( function () use ( &$result, $cookie ) {
				$result = $this->deliver( self::response( '_made-up' ), $cookie );
			} );

			$this->assertSame( 'unknown_request', $result['events'][0]['reason'] ?? null );
			$this->assertSame( [ $name ], self::request_record_reads( $reads ), 'made up: one direct read' );
			$this->assertSame( [ [ 1, 'options', $name ] ], self::record_cache_gets(), 'made up: one cache lookup' );
			$this->assertSame( [], self::notoptions_without_registry(), 'made up: the miss is not cached on any site' );
			$this->assertFalse( wp_installing(), 'made up: restored' );
		}
	}

	// --- Q2: the forwarding site checks too ---------------------

	/** Make the next deliver() run on the main site, forwarding to blog 2. */
	private function as_forwarding_main_site(): void {
		$GLOBALS['__wp_is_multisite']  = true;
		$GLOBALS['__wp_current_blog']  = 1;
		$GLOBALS['__wp_home_url']      = 'https://example.com';
		$GLOBALS['__saml_target_blog'] = 2;
	}

	/** Start a sign-in on sub-site 2 and return to the main site as the forwarder. */
	private function started_on_sub_site(): array {
		$GLOBALS['__wp_is_multisite'] = true;
		$GLOBALS['__wp_current_blog'] = 2;
		$GLOBALS['__wp_home_url']     = 'https://example.com/sub';
		$started                      = $this->start( 'WPVIP\\SSO\\Security\\start_bound_sign_in_from_login_action' );
		$GLOBALS['__wp_cookies_set']  = [];
		$this->as_forwarding_main_site();

		return $started;
	}

	/** Q2: red on 57d9c96, where a forwarded Response with no InResponseTo went through. */
	public function test_the_forwarding_site_refuses_a_response_with_no_in_response_to(): void {
		$this->as_forwarding_main_site();

		$result = $this->deliver( self::response( null ), null );

		$this->assertSame( 400, $result['status'] );
		$this->assertSame( self::REFUSED, $result['message'] );
		$this->assertSame( [ [ 'event' => 'sign_in_response_refused', 'reason' => 'unsolicited' ] ], $result['events'] );
		$this->assertSame( [], $GLOBALS['__wp_cookies_set'], 'no cookie read or written on the forwarder' );
		$this->assertSame( [], self::rows( 1 ) );
	}

	/** Q2: red on 57d9c96. A made-up or expired InResponseTo names no live sign-in. */
	public function test_the_forwarding_site_refuses_a_response_that_names_no_live_sign_in(): void {
		$started = $this->started_on_sub_site();

		$unknown = $this->deliver( self::response( '_never-sent' ), null );
		$this->assertSame( 400, $unknown['status'] );
		$this->assertSame( [ [ 'event' => 'sign_in_response_refused', 'reason' => 'unknown_request', 'request' => substr( md5( '_never-sent' ), 0, 12 ) ] ], $unknown['events'] );

		// Expired: the index row is past its expiry.
		$index = '_transient_vip_sso_authn_id_' . hash( 'sha256', $started['id'] );
		$GLOBALS['__wp_option_rows'][1][ $index ]['value'] = (string) ( time() - 1 );
		$expired = $this->deliver( self::response( $started['id'] ), null );
		$this->assertSame( 'unknown_request', $expired['events'][0]['reason'] ?? null );
		$this->assertSame( [], $GLOBALS['__wp_cookies_set'], 'no cookie touched' );
	}

	/** Q2: red on 57d9c96. An answered sign-in is not forwarded again. */
	public function test_the_forwarding_site_refuses_an_answered_sign_in(): void {
		$started = $this->started_on_sub_site();

		// The sub-site consumes it once.
		$GLOBALS['__wp_current_blog'] = 2;
		unset( $GLOBALS['__saml_target_blog'] );
		$GLOBALS['__wp_home_url'] = 'https://example.com/sub';
		$this->assertNull( $this->deliver( self::response( $started['id'] ), $started['nonce'] )['status'] );

		$this->as_forwarding_main_site();
		$result = $this->deliver( self::response( $started['id'] ), null );

		$this->assertSame( 400, $result['status'] );
		$this->assertSame( 'replayed', $result['events'][0]['reason'] ?? null );
	}

	/** Q2: a live sign-in is forwarded without a cookie, and the forwarder claims and writes nothing. */
	public function test_the_forwarding_site_passes_a_live_sign_in_without_a_cookie_and_claims_nothing(): void {
		$started = $this->started_on_sub_site();
		$before  = self::rows( 1 );

		foreach ( [ 0, 5 ] as $user ) {
			$GLOBALS['__wp_current_user_id'] = $user;
			$result                          = $this->deliver( self::response( $started['id'] ), null );
			$this->assertNull( $result['status'], 'forwarded (user ' . $user . ')' );
			$this->assertSame( [], $result['events'] );
		}

		$this->assertSame( $before, self::rows( 1 ), 'no row written: the receiving site claims' );
		$this->assertSame( [], $GLOBALS['wpdb']->replay_rows(), 'nor a claim in the replay table' );
		$this->assertSame( [], $GLOBALS['__wp_cookies_set'] );

		// The receiving site still does the full cookie-bound check and claim.
		$GLOBALS['__wp_current_user_id'] = 0;
		$GLOBALS['__wp_current_blog']    = 2;
		unset( $GLOBALS['__saml_target_blog'] );
		$GLOBALS['__wp_home_url'] = 'https://example.com/sub';
		$this->assert_refused( $this->deliver( self::response( $started['id'] ), null ), 'unbound_request', 'no cookie at the receiving site', $started['id'] );
		$this->assertNull( $this->deliver( self::response( $started['id'] ), $started['nonce'] )['status'] );
		$this->assertNotNull( self::answered( $started['id'] ) );
	}

	/**
	 * The forwarder's "already answered" read is advisory.
	 * A store that cannot answer it (null) does not refuse a live sign-in:
	 * the consuming site's INSERT is the authority and refuses a replay.
	 */
	public function test_the_forwarding_site_does_not_refuse_when_the_answered_read_fails(): void {
		$started = $this->started_on_sub_site();
		$GLOBALS['wpdb']->set_mode( 'query_failed' );

		$result = $this->deliver( self::response( $started['id'] ), null );

		$this->assertNull( $result['status'], 'forwarded: a lagging or failing read never refuses' );
		$this->assertSame( [], $result['events'] );
	}

	/** The forwarder's lookups name an id the sender chose: no miss may reach notoptions. */
	public function test_the_forwarding_site_caches_no_miss(): void {
		$this->as_forwarding_main_site();
		$GLOBALS['__wp_notoptions'] = [];

		$this->deliver( self::response( '_made-up-' . bin2hex( random_bytes( 4 ) ) ), null );

		$this->assertSame( [], self::notoptions_without_registry() );
		$this->assertFalse( wp_installing() );
		$this->assertSame( 1, get_current_blog_id() );
	}

	public function test_the_forwarding_site_does_nothing_with_the_setting_off(): void {
		putenv( 'VIP_SAML_REJECT_UNSOLICITED=false' );
		$this->as_forwarding_main_site();

		$result = $this->deliver( self::response( null ), null );

		$this->assertNull( $result['status'] );
		$this->assertSame( [], $result['events'] );
		$this->assertSame( [], self::rows( 1 ) );
	}

	/**
	 * Q2, "does anything sign in on the forwarding site": read from the
	 * vendored upstream as it is today. cross_site_sso() is hooked ahead of
	 * action_verify() on the same action and priority, ends in
	 * cross_site_sso_redirect() (form, then exit; wp_die on a host that is
	 * not allowed), and signon() is called from action_verify() only.
	 */
	public function test_upstream_forwarding_never_signs_anyone_in(): void {
		$src = (string) file_get_contents( dirname( __DIR__ ) . '/vendor/humanmade/wp-simple-saml/inc/namespace.php' );

		$forward = strpos( $src, "add_action( 'wpsimplesaml_action_verify', __NAMESPACE__ . '\\\\cross_site_sso' );" );
		$verify  = strpos( $src, "add_action( 'wpsimplesaml_action_verify', __NAMESPACE__ . '\\\\action_verify' );" );
		$this->assertNotFalse( $forward );
		$this->assertLessThan( $verify, $forward, 'the forward is hooked first, at the same priority' );

		preg_match( '/function cross_site_sso\(\) \{.*?\n\}/s', $src, $a );
		preg_match( '/function cross_site_sso_redirect\( \$url \) \{.*?\n\}/s', $src, $b );
		$this->assertNotEmpty( $a );
		$this->assertNotEmpty( $b );
		$this->assertStringNotContainsString( 'signon(', $a[0] . $b[0] );
		$this->assertStringNotContainsString( 'wp_set_auth_cookie', $a[0] . $b[0] );
		$this->assertStringContainsString( "exit;\n}", $b[0], 'the forward ends the request' );
		$this->assertSame( 1, substr_count( $src, 'signon( $user );' ), 'one call site' );

		preg_match( '/function action_verify\(\) \{.*?\n\}/s', $src, $c );
		$this->assertStringContainsString( 'signon( $user );', $c[0], 'and it is action_verify()' );
	}

	// --- Q1: the signed assertion names the request --------------

	/** A Response whose assertion's bearer SubjectConfirmationData carries $scd_attrs. */
	private static function assertion_xml( ?string $root_irt, string $scd_attrs, string $extra_confirmation = '' ): string {
		$irt = null === $root_irt ? '' : ' InResponseTo="' . $root_irt . '"';

		return '<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_r" Version="2.0" IssueInstant="2026-10-22T00:00:00Z"' . $irt . '>'
			. '<saml:Assertion ID="_a" Version="2.0" IssueInstant="2026-10-22T00:00:00Z"><saml:Issuer>https://idp.example.com</saml:Issuer>'
			. '<saml:Subject><saml:NameID>jane@corp.test</saml:NameID>'
			. '<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData ' . $scd_attrs . '/></saml:SubjectConfirmation>'
			. $extra_confirmation
			. '</saml:Subject></saml:Assertion></samlp:Response>';
	}

	public function test_an_assertion_is_bound_only_when_it_names_the_responses_request(): void {
		$scd = 'Recipient="https://example.com/sso/verify/"';

		$this->assertTrue( assertion_is_bound_to_request( self::assertion_xml( '_req1', $scd . ' InResponseTo="_req1"' ) ), 'SP-initiated, Keycloak-shaped' );
		$this->assertFalse( assertion_is_bound_to_request( self::assertion_xml( '_req1', $scd ) ), 'no InResponseTo in the signed part' );
		$this->assertFalse( assertion_is_bound_to_request( self::assertion_xml( '_req1', $scd . ' InResponseTo=""' ) ), 'empty' );
		$this->assertFalse( assertion_is_bound_to_request( self::assertion_xml( '_req1', $scd . ' InResponseTo="_other"' ) ), 'a different request than the root names' );
		$this->assertFalse( assertion_is_bound_to_request( self::assertion_xml( null, $scd . ' InResponseTo="_req1"' ) ), 'no root InResponseTo' );
		$this->assertFalse( assertion_is_bound_to_request( self::assertion_xml( '_req1', $scd . ' InResponseTo="_REQ1"' ) ), 'byte for byte' );
		$this->assertFalse( assertion_is_bound_to_request( '' ), 'unreadable' );
		$this->assertFalse( assertion_is_bound_to_request( '<not-xml' ), 'unreadable' );
		$this->assertFalse( assertion_is_bound_to_request( '<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" InResponseTo="_r"/>' ), 'no assertion' );
	}

	public function test_every_bearer_confirmation_must_be_bound_and_other_methods_are_ignored(): void {
		$bound  = 'Recipient="https://example.com/sso/verify/" InResponseTo="_req1"';
		$second = '<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData Recipient="https://example.com/sso/verify/"/></saml:SubjectConfirmation>';
		$holder = '<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:holder-of-key"><saml:SubjectConfirmationData/></saml:SubjectConfirmation>';
		$none   = '<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"/>';

		$this->assertFalse( assertion_is_bound_to_request( self::assertion_xml( '_req1', $bound, $second ) ), 'a second bearer confirmation that is unbound' );
		$this->assertTrue( assertion_is_bound_to_request( self::assertion_xml( '_req1', $bound, $holder ) ), 'holder-of-key is not a bearer confirmation' );
		$this->assertTrue( assertion_is_bound_to_request( self::assertion_xml( '_req1', $bound, $none ) ), 'no data element, nothing php-saml reads' );
	}

	/** A stand-in for the php-saml instance after processResponse(): the filter reads only these two. */
	private static function validated( string $xml ): object {
		return new class( $xml ) {
			public function __construct( private string $xml ) {}

			public function getLastResponseXML(): string {
				return $this->xml;
			}

			public function getSettings(): object {
				return new class() {
					public function getSPData(): array {
						return [ 'entityId' => 'https://example.com/', 'assertionConsumerService' => [ 'url' => 'https://example.com/sso/verify/' ] ];
					}
				};
			}
		};
	}

	private function match_user_with( string $xml ): array {
		$GLOBALS['__saml_instance'] = self::validated( $xml );
		$status                     = null;
		$log                        = self::audit_log_of( static function () use ( &$status ) {
			try {
				\WPVIP\SSO\Security\require_assertion_binding( null );
			} catch ( RuntimeException $e ) {
				$status = $e->getCode();
			}
		} );
		preg_match_all( '/vip-sso audit (\{.*\})/', $log, $m );

		return [ $status, array_map( static fn( $line ) => json_decode( $line, true ), $m[1] ) ];
	}

	/** Q1: red on 57d9c96 (an assertion with no InResponseTo was accepted). */
	public function test_with_the_setting_on_an_unbound_assertion_is_refused_after_the_audience_checks(): void {
		$audience = '<saml:Conditions><saml:AudienceRestriction><saml:Audience>https://example.com/</saml:Audience></saml:AudienceRestriction></saml:Conditions>';
		$xml      = static fn( string $scd ) => str_replace( '</saml:Subject>', '</saml:Subject>' . $audience, self::assertion_xml( '_req1', $scd ) );
		$recipient = 'Recipient="https://example.com/sso/verify/"';

		[ $status, $events ] = $this->match_user_with( $xml( $recipient ) );
		$this->assertSame( 400, $status );
		$this->assertSame( [ [ 'event' => 'sign_in_response_refused', 'reason' => 'unbound_assertion' ] ], $events );

		[ $status, $events ] = $this->match_user_with( $xml( $recipient . ' InResponseTo="_other"' ) );
		$this->assertSame( 400, $status, 'must equal the root InResponseTo' );
		$this->assertSame( 'unbound_assertion', $events[0]['reason'] ?? null );

		[ $status, $events ] = $this->match_user_with( $xml( $recipient . ' InResponseTo="_req1"' ) );
		$this->assertNull( $status, 'a bound assertion passes' );
		$this->assertSame( [], $events );

		// An audience or recipient failure keeps its own reason.
		[ , $events ] = $this->match_user_with( $xml( 'InResponseTo="_req1"' ) );
		$this->assertSame( 'missing_recipient', $events[0]['reason'] ?? null );
	}

	public function test_with_the_setting_off_an_unbound_assertion_is_unchanged(): void {
		putenv( 'VIP_SAML_REJECT_UNSOLICITED=false' );
		$xml = str_replace( '</saml:Subject>', '</saml:Subject><saml:Conditions><saml:AudienceRestriction><saml:Audience>https://example.com/</saml:Audience></saml:AudienceRestriction></saml:Conditions>', self::assertion_xml( null, 'Recipient="https://example.com/sso/verify/"' ) );

		[ $status, $events ] = $this->match_user_with( $xml );

		$this->assertNull( $status );
		$this->assertSame( [], $events );
	}

	public function test_the_assertion_check_runs_inside_the_registered_audience_callback(): void {
		$src = (string) file_get_contents( dirname( __DIR__ ) . '/src/audience-binding.php' );

		$this->assertStringContainsString( 'rejects_unsolicited() && ! assertion_is_bound_to_request( $xml )', $src );
		$this->assertStringContainsString( "add_filter( 'wpsimplesaml_match_user', __NAMESPACE__ . '\\\\Security\\\\require_assertion_binding', 2, 4 );", (string) file_get_contents( dirname( __DIR__ ) . '/src/namespace.php' ), 'priority 2, ahead of replay protection (5): nothing is recorded as consumed' );
	}

	public function test_the_docs_and_changelog_describe_the_new_checks(): void {
		$root = dirname( __DIR__ );
		$log  = (string) file_get_contents( $root . '/docs/guides/audit-log.md' );
		$idp  = (string) file_get_contents( $root . '/docs/guides/configure-identity-provider.md' );
		$roll = (string) file_get_contents( $root . '/docs/guides/roll-out.md' );
		$chg  = (string) file_get_contents( $root . '/CHANGELOG.md' );

		$this->assertStringContainsString( '| `unbound_assertion` |', $log );
		$this->assertStringContainsString( 'SubjectConfirmationData', $idp );
		$this->assertStringContainsString( 'InResponseTo', $roll );
		$this->assertStringContainsString( 'the signed assertion must name the request', $chg );
	}

	/** Docs: the residual is stated, the two-tab trade-off recorded, the unqualified claim gone. */
	public function test_the_docs_state_the_residual_and_the_two_tab_trade_off(): void {
		$root      = dirname( __DIR__ );
		$reference = (string) file_get_contents( $root . '/docs/guides/configuration-reference.md' );
		$idp       = (string) file_get_contents( $root . '/docs/guides/configure-identity-provider.md' );

		preg_match( '/^\| `VIP_SAML_REJECT_UNSOLICITED` .*$/m', $reference, $row );
		$this->assertNotEmpty( $row );
		$this->assertStringNotContainsStringIgnoringCase( 'stops login cross-site request forgery.', $row[0], 'no unqualified claim' );
		$this->assertStringContainsString( 'can set cookies on this exact host', $row[0] );
		$this->assertStringContainsString( 'read the victim', $row[0] );
		$this->assertStringContainsString( '__Host-vip_sso_sign_in', $idp );
		$this->assertStringContainsString( 'the newer one wins', $idp );
	}

	// ---, item 8 (red team 0.13.0 PR-01 / VAL-07): another site cannot end a sign-in in progress ---

	/** Vector A. Red on 1688a29: the refusal cleared the cookie and the genuine Response was then refused. */
	public function test_a_forged_response_naming_another_request_leaves_the_browsers_sign_in_answerable(): void {
		$started = $this->start( 'WPVIP\\SSO\\Security\\start_bound_sign_in_from_login_action' );
		$rows    = self::rows();

		// Any page can make the browser post this, cookie attached (SameSite=None): unsigned, naming a made-up request.
		$forged = $this->deliver( self::response( '_attacker_made_up' ), $started['nonce'] );

		$this->assert_refused( $forged, 'unbound_request', 'the forged Response', '_attacker_made_up' );
		$this->assertSame( [], $forged['cookies'], 'no Set-Cookie at all: the browser keeps its nonce' );
		$this->assertSame( $rows, self::rows(), 'the outstanding request is as it was' );
		$this->assertSame( hash( 'sha256', $started['id'] ), outstanding_sign_in_request( $started['nonce'] ) );

		// So are an IdP-initiated one and one that is not a Response.
		$this->assert_refused( $this->deliver( self::response( null ), $started['nonce'] ), 'unsolicited', 'no InResponseTo' );
		$this->assert_refused( $this->deliver( base64_encode( '<not-saml/>' ), $started['nonce'] ), 'unsolicited', 'not a Response' );
		$this->assertSame( $rows, self::rows() );

		// The identity provider's answer to the browser's own request is still accepted, and that clears the cookie.
		$genuine = $this->deliver( self::response( $started['id'] ), $started['nonce'] );

		$this->assertNull( $genuine['status'], 'the genuine Response goes on' );
		$this->assertNotNull( self::answered( $started['id'] ), 'and is claimed' );
		$this->assertCount( 1, $genuine['cookies'] );
		$this->assertSame( '', $genuine['cookies'][0]['value'], 'only the answer that was claimed clears the cookie' );
	}

	/** Start a sign-in that the browser says another site caused; returns what ended it. */
	private function cross_site_start( callable $start, string $site = 'cross-site' ): array {
		$_SERVER['HTTP_SEC_FETCH_SITE'] = $site;
		$sent                           = count( $GLOBALS['__wp_cookies_set'] );
		$redirects                      = count( $GLOBALS['__wp_redirects'] ?? [] );
		$out                            = [ 'status' => null, 'message' => '' ];

		try {
			$start();
		} catch ( RuntimeException $e ) {
			$out['status']  = $e->getCode();
			$out['message'] = $e->getMessage();
		} finally {
			unset( $_SERVER['HTTP_SEC_FETCH_SITE'] );
		}

		$out['cookies']   = array_slice( $GLOBALS['__wp_cookies_set'], $sent );
		$out['redirects'] = array_slice( $GLOBALS['__wp_redirects'] ?? [], $redirects );

		return $out;
	}

	public static function sign_in_starts(): array {
		return [
			'the /sso/login action' => [ 'WPVIP\\SSO\\Security\\start_bound_sign_in_from_login_action', false ],
			'forced SSO at wp-login' => [ 'WPVIP\\SSO\\Security\\start_bound_sign_in_from_forced_login', true ],
		];
	}

	/**
	 * Vector B. Red on 1688a29: one cross-site GET of /sso/login replaced the record and the genuine Response was refused.
	 *
	 * @dataProvider sign_in_starts
	 */
	public function test_a_cross_site_start_does_not_replace_a_sign_in_that_is_still_outstanding( string $start, bool $forced ): void {
		if ( $forced ) {
			add_filter( 'wpsimplesaml_force', '__return_true' );
			add_action( 'wp_authenticate', 'HumanMade\\SimpleSaml\\authenticate_with_sso' );
		}

		$started = $this->start( $start );
		$rows    = self::rows();
		$_COOKIE = [ SIGN_IN_BINDING_COOKIE => $started['nonce'] ];

		// An image or a link on another site: the browser attaches the cookie and says where the request came from.
		$kept = $this->cross_site_start( $start );

		$this->assertSame( 409, $kept['status'], 'nothing is started' );
		$this->assertStringContainsString( 'already in progress', $kept['message'] );
		$this->assertStringContainsString( 'href="https://example.com/sso/login/?redirect_to=', $kept['message'], 'a link to start again from this site' );
		$this->assertSame( [], $kept['redirects'], 'the browser is not sent to the identity provider' );
		$this->assertSame( [], $kept['cookies'], 'the cookie is not touched' );
		$this->assertSame( $rows, self::rows(), 'no row written, none replaced' );
		$this->assertSame( hash( 'sha256', $started['id'] ), outstanding_sign_in_request( $started['nonce'] ), 'the outstanding request is the browser\'s own' );

		$_COOKIE = [];

		// The identity provider's answer to it is accepted.
		$this->assertNull( $this->deliver( self::response( $started['id'] ), $started['nonce'] )['status'] );
	}

	/**
	 * The user's own navigation is never ended with the 409 page. With a request outstanding it is sent on with
	 * that request; before, it replaced the record. With little time left it starts a new one.
	 *
	 * @dataProvider own_navigations
	 */
	public function test_the_users_own_navigation_is_sent_to_the_identity_provider( ?string $site ): void {
		$first   = $this->start( 'WPVIP\\SSO\\Security\\start_bound_sign_in_from_login_action' );
		$_COOKIE = [ SIGN_IN_BINDING_COOKIE => $first['nonce'] ];

		if ( null !== $site ) {
			$_SERVER['HTTP_SEC_FETCH_SITE'] = $site;
		}

		try {
			$second = $this->restart( 'WPVIP\\SSO\\Security\\start_bound_sign_in_from_login_action' );

			// The same navigation when the outstanding request is about to end: a new request, as before.
			$this->age_record( $first['nonce'], SIGN_IN_REUSE_MIN_LEFT - 1 );
			$third = $this->start( 'WPVIP\\SSO\\Security\\start_bound_sign_in_from_login_action' );
		} finally {
			unset( $_SERVER['HTTP_SEC_FETCH_SITE'] );
			$_COOKIE = [];
		}

		$this->assertStringStartsWith( self::IDP_SSO . '?SAMLRequest=', $second['url'] );
		$this->assertSame( $first['id'], $second['id'] );
		$this->assertSame( $first['nonce'], $third['nonce'] );
		$this->assertNotSame( $first['id'], $third['id'] );
		$this->assertSame( hash( 'sha256', $third['id'] ), outstanding_sign_in_request( $first['nonce'] ), 'the newer start wins, as before' );
	}

	public static function own_navigations(): array {
		return [
			'no Sec-Fetch-Site header (behaves as before)' => [ null ],
			'same-origin (the link on the page above)'      => [ 'same-origin' ],
			'none (an address typed, a bookmark)'           => [ 'none' ],
			'an unknown value'                              => [ 'elsewhere' ],
		];
	}

	public function test_a_cross_site_start_with_nothing_outstanding_starts_a_sign_in(): void {
		// No cookie: a first visit from a link on another site.
		$none = $this->cross_site_start( 'WPVIP\\SSO\\Security\\start_bound_sign_in_from_login_action' );
		$this->assertStringStartsWith( 'redirect:', $none['message'] );
		$this->assertCount( 1, $none['cookies'] );

		// A cookie whose sign-in was answered or has expired: nothing to keep.
		$nonce   = $none['cookies'][0]['value'];
		$key     = '_transient_vip_sso_authn_req_' . hash( 'sha256', $nonce );
		$_COOKIE = [ SIGN_IN_BINDING_COOKIE => $nonce ];

		$GLOBALS['__wp_option_rows'][1][ $key ]['value'] = ( time() - 1 ) . ':' . str_repeat( 'a', 64 );
		$GLOBALS['__wp_object_cache']                    = [];

		$expired = $this->cross_site_start( 'WPVIP\\SSO\\Security\\start_bound_sign_in_from_login_action' );
		$this->assertStringStartsWith( 'redirect:', $expired['message'], 'an expired record is replaced' );

		// A cookie that is not a nonce is never looked up.
		$_COOKIE = [ SIGN_IN_BINDING_COOKIE => 'not-a-nonce' ];
		$reads   = count( $GLOBALS['__wp_option_names_read'] );
		$made_up = $this->cross_site_start( 'WPVIP\\SSO\\Security\\start_bound_sign_in_from_login_action' );
		$_COOKIE = [];

		$this->assertStringStartsWith( 'redirect:', $made_up['message'] );
		// A start reads the managed signing keypair's option to
		// sign its request. Its miss is cached like any option's, on purpose: a
		// site whose metadata was never requested has none, so a cached miss
		// keeps every later start free of a query, and add_option() clears it
		// when the first metadata request makes the keypair. No sign-in record
		// miss is ever cached.
		$notoptions = $GLOBALS['__wp_notoptions'];
		unset( $notoptions[1]['vip_sso_sp_signing_keypair'] );
		$GLOBALS['__wp_notoptions'] = $notoptions;
		$this->assertSame( [], self::notoptions_without_registry(), 'and no miss is ever cached' );
		$this->assertGreaterThanOrEqual( $reads, count( $GLOBALS['__wp_option_names_read'] ) );
	}

	public function test_with_the_setting_off_a_cross_site_start_is_left_to_upstream(): void {
		putenv( 'VIP_SAML_REJECT_UNSOLICITED' );

		$out = $this->cross_site_start( 'WPVIP\\SSO\\Security\\start_bound_sign_in_from_login_action' );

		$this->assertNull( $out['status'] );
		$this->assertSame( [], $out['cookies'] );
		$this->assertSame( [], self::rows() );
	}

	// ---, red team 0.13.0 VAL-06: what a start may write (red on fa22985) ----------------------

	private const LOGIN  = 'WPVIP\\SSO\\Security\\start_bound_sign_in_from_login_action';
	private const FORCED = 'WPVIP\\SSO\\Security\\start_bound_sign_in_from_forced_login';

	/** An Auth that signs its AuthnRequests, with the test key as the SP key. */
	private static function signing_auth(): \OneLogin\Saml2\Auth {
		[ $key, $cert ] = self::keypair();

		return new \OneLogin\Saml2\Auth( [
			'strict'   => true,
			'sp'       => [
				'entityId'                 => 'https://example.com/',
				'assertionConsumerService' => [ 'url' => 'https://example.com/sso/verify/' ],
				'x509cert'                 => $cert,
				'privateKey'               => $key,
			],
			'idp'      => [
				'entityId'            => 'https://idp.example.com',
				'singleSignOnService' => [ 'url' => self::IDP_SSO ],
				'x509cert'            => $cert,
			],
			'security' => [ 'authnRequestsSigned' => true ],
		] );
	}

	/**
	 * The reuse rule. A browser whose cookie names a request that can still be answered is sent to the identity
	 * provider with that request: nothing is built, no row is written or changed, no cookie is set, and the
	 * expiry stays where the first start put it. Red on fa22985: a new request, two more rows, a new expiry.
	 *
	 * @dataProvider sign_in_starts
	 */
	public function test_a_browser_with_a_request_outstanding_is_sent_on_with_it_and_nothing_is_written( string $start, bool $forced ): void {
		if ( $forced ) {
			add_filter( 'wpsimplesaml_force', '__return_true' );
			add_action( 'wp_authenticate', 'HumanMade\\SimpleSaml\\authenticate_with_sso' );
		}

		$GLOBALS['__saml_redirect_url'] = 'https://example.com/wp-admin/';
		$first                          = $this->start( $start );
		$rows                           = self::rows();
		$counted                        = [ self::client_counted(), self::ceiling_counted() ];
		$_COOKIE                        = [ SIGN_IN_BINDING_COOKIE => $first['nonce'] ];
		$GLOBALS['__wp_write_calls']    = [];

		// Later, with a little of the ten minutes gone (150 s, inside SIGN_IN_REUSE_MAX_AGE), and bound for another page.
		$this->age_record( $first['nonce'], SIGN_IN_REQUEST_TTL - 150 );
		$aged                           = self::rows();
		$GLOBALS['__saml_redirect_url'] = 'https://example.com/wp-admin/edit.php';
		$again                          = $this->restart( $start );
		$_COOKIE                        = [];

		$this->assertNull( $again['status'] );
		$this->assertSame( self::param( $first['url'], 'SAMLRequest' ), self::param( $again['url'], 'SAMLRequest' ), 'the request php-saml built at the first start, byte for byte' );
		$this->assertSame( $first['id'], $again['id'] );
		$this->assertSame( 'https://example.com/wp-admin/edit.php', self::param( $again['url'], 'RelayState' ), 'bound for where this start was going' );
		$this->assertFalse( $again['built'], 'php-saml built no request' );
		$this->assertSame( [], $again['cookies'], 'no cookie is set: its Max-Age is not renewed' );
		$this->assertSame( $aged, self::rows(), 'no row written and none changed: the expiry is the first start\'s' );
		$this->assertCount( count( $rows ), self::rows() );
		$this->assertSame( [], $GLOBALS['__wp_write_calls'], 'no write of any kind' );
		$this->assertSame( [ 1, 1 ], $counted, 'control: the first start was counted for its client and the ceiling' );
		$this->assertSame( $counted, [ self::client_counted(), self::ceiling_counted() ], 'and it is not counted, for the client or the ceiling' );
		$this->assertNull( $this->deliver( self::response( $first['id'] ), $first['nonce'] )['status'], 'its answer is accepted' );
	}

	/**
	 * The URL of a request sent again is the one Auth::login() would return for it: the same parameters in the
	 * same order, and on a site that signs its requests the same signature (RSA PKCS#1 v1.5 is deterministic, so
	 * with the same RelayState the two are equal byte for byte). A new RelayState is signed again.
	 */
	public function test_a_request_sent_again_is_built_and_signed_as_php_saml_builds_it(): void {
		foreach ( [ 'unsigned' => self::auth(), 'signed' => self::signing_auth() ] as $label => $auth ) {
			$GLOBALS['__saml_instance']     = $auth;
			$GLOBALS['__saml_redirect_url'] = 'https://example.com/wp-admin/';
			$_COOKIE                        = [];
			$first                          = $this->start( self::LOGIN );
			$_COOKIE                        = [ SIGN_IN_BINDING_COOKIE => $first['nonce'] ];
			$again                          = $this->restart( self::LOGIN );

			$this->assertSame( $first['url'], $again['url'], "$label: the same URL for the same destination" );
			$this->assertSame( 'signed' === $label, '' !== self::param( $first['url'], 'Signature' ), "$label: the fixture is what it says" );

			$GLOBALS['__saml_redirect_url'] = 'https://example.com/wp-admin/edit.php';
			$other                          = $this->restart( self::LOGIN );

			$this->assertSame( self::param( $first['url'], 'SAMLRequest' ), self::param( $other['url'], 'SAMLRequest' ), $label );

			if ( 'signed' === $label ) {
				$signed = 'SAMLRequest=' . urlencode( self::param( $other['url'], 'SAMLRequest' ) ) . '&RelayState=' . urlencode( 'https://example.com/wp-admin/edit.php' ) . '&SigAlg=' . urlencode( self::param( $other['url'], 'SigAlg' ) );

				$this->assertNotSame( self::param( $first['url'], 'Signature' ), self::param( $other['url'], 'Signature' ) );
				$this->assertSame( 1, openssl_verify( $signed, (string) base64_decode( self::param( $other['url'], 'Signature' ) ), self::keypair()[1], OPENSSL_ALGO_SHA256 ), 'the signature covers this start\'s RelayState' );
			}
		}

		unset( $GLOBALS['__saml_redirect_url'] );
		$_COOKIE = [];
	}

	/**
	 * Another browser cannot learn the request ID or have it sent: the request is sealed under a key made from the
	 * nonce, which the site does not store. A browser with no cookie, with another nonce, or with another nonce and
	 * the victim's sealed bytes planted in its own record gets a request of its own.
	 */
	public function test_another_browser_never_gets_a_browsers_outstanding_request(): void {
		$victim = $this->start( self::LOGIN );
		$key    = static fn( string $nonce ) => '_transient_vip_sso_authn_req_' . hash( 'sha256', $nonce );
		$sealed = explode( ':', (string) self::rows()[ $key( $victim['nonce'] ) ]['value'] )[2];

		$this->assertStringNotContainsString( $victim['id'], (string) json_encode( self::rows() ), 'the ID is in no row in the clear' );
		$this->assertStringNotContainsString( $victim['id'], (string) base64_decode( $sealed ), 'nor in the sealed bytes' );
		$this->assertStringNotContainsString( self::param( $victim['url'], 'SAMLRequest' ), (string) json_encode( self::rows() ) );

		// No cookie.
		$_COOKIE  = [];
		$stranger = $this->start( self::LOGIN );
		$this->assertNotSame( $victim['id'], $stranger['id'] );

		// Its own nonce, and a database writer's best effort: the victim's whole record value under its own name.
		$GLOBALS['__wp_option_rows'][1][ $key( $stranger['nonce'] ) ]['value'] = self::rows()[ $key( $victim['nonce'] ) ]['value'];
		$GLOBALS['__wp_object_cache']                                          = [];
		$_COOKIE                                                               = [ SIGN_IN_BINDING_COOKIE => $stranger['nonce'] ];
		$planted                                                               = $this->restart( self::LOGIN );

		$this->assertNotSame( $victim['id'], $planted['id'], 'the sealed request does not open under another nonce' );
		$this->assertTrue( $planted['built'], 'a new request was built instead' );

		// The victim's sealed request beside another request's hash (its own record, its own nonce) does not open either.
		$mine    = explode( ':', (string) self::rows()[ $key( $stranger['nonce'] ) ]['value'] );
		$theirs  = explode( ':', (string) self::rows()[ $key( $victim['nonce'] ) ]['value'] );
		$GLOBALS['__wp_option_rows'][1][ $key( $victim['nonce'] ) ]['value'] = $theirs[0] . ':' . $mine[1] . ':' . $theirs[2];
		$GLOBALS['__wp_object_cache']                                        = [];
		$_COOKIE                                                             = [ SIGN_IN_BINDING_COOKIE => $victim['nonce'] ];
		$moved                                                               = $this->restart( self::LOGIN );
		$_COOKIE                                                             = [];

		$this->assertTrue( $moved['built'], 'a sealed request opens only beside the hash of its own ID' );
		$this->assertNotSame( $victim['id'], $moved['id'] );
	}

	/** A browser cannot choose the ID either: whatever its cookie and record say, the ID sent is one php-saml made. */
	public function test_no_browser_can_fix_the_request_id(): void {
		$nonce   = str_repeat( 'ab', 32 );
		$key     = '_transient_vip_sso_authn_req_' . hash( 'sha256', $nonce );
		$_COOKIE = [ SIGN_IN_BINDING_COOKIE => $nonce ];

		// A made-up nonce with no record, then with records a client could describe but never write.
		$first = $this->start( self::LOGIN );
		$this->assertMatchesRegularExpression( '/\AONELOGIN_[a-f0-9]{40}\z/', $first['id'] );

		foreach ( [ '', ':', ':' . base64_encode( str_repeat( 'x', 64 ) ), ':not base64!', ':' . str_repeat( 'A', 9000 ) ] as $tail ) {
			$GLOBALS['__wp_option_rows'][1][ $key ]['value'] = ( time() + 600 ) . ':' . hash( 'sha256', 'chosen-id' ) . $tail;
			$GLOBALS['__wp_object_cache']                    = [];

			$next = $this->restart( self::LOGIN );

			$this->assertTrue( $next['built'], "a record ending '" . substr( $tail, 0, 12 ) . "' sends nothing again" );
			$this->assertMatchesRegularExpression( '/\AONELOGIN_[a-f0-9]{40}\z/', $next['id'] );
			$this->assertNotSame( 'chosen-id', $next['id'] );
		}

		$_COOKIE = [];
	}

	/**
	 * A request is never answerable past the ten minutes its first start gave it. Sent again at any point, its
	 * record and index rows keep their expiry; older than SIGN_IN_REUSE_MAX_AGE, with less than SIGN_IN_REUSE_MIN_LEFT left, or expired, the start
	 * makes a new request with its own ten minutes, and the old ID is no longer the browser's.
	 */
	public function test_sending_a_request_again_never_extends_its_life(): void {
		$first   = $this->start( self::LOGIN );
		$key     = 'vip_sso_authn_req_' . hash( 'sha256', $first['nonce'] );
		$index   = 'vip_sso_authn_id_' . hash( 'sha256', $first['id'] );
		$_COOKIE = [ SIGN_IN_BINDING_COOKIE => $first['nonce'] ];

		$this->assertSame( 120, SIGN_IN_REUSE_MIN_LEFT );

		// Since 0.13.1 a request is sent again only while it is at most SIGN_IN_REUSE_MAX_AGE old (420 s left or more).
		foreach ( [ 599, 450, SIGN_IN_REQUEST_TTL - SIGN_IN_REUSE_MAX_AGE ] as $left ) {
			$this->age_record( $first['nonce'], $left );
			$before = self::rows();
			$again  = $this->restart( self::LOGIN );

			$this->assertSame( $first['id'], $again['id'], "$left s left: sent again" );
			$this->assertSame( $before, self::rows(), "$left s left: every expiry as it was" );
			$this->assertSame( [], $again['cookies'] );
		}

		$index_expiry = (int) self::rows()[ '_transient_' . $index ]['value'];

		foreach ( [ SIGN_IN_REQUEST_TTL - SIGN_IN_REUSE_MAX_AGE - 1, 300, SIGN_IN_REUSE_MIN_LEFT + 1, SIGN_IN_REUSE_MIN_LEFT - 1, 1, 0, -5 ] as $left ) {
			$_COOKIE = [ SIGN_IN_BINDING_COOKIE => $first['nonce'] ]; // deliver() below empties it.
			$this->age_record( $first['nonce'], $left );
			$next = $this->restart( self::LOGIN );

			$this->assertTrue( $next['built'], "$left s left: a new request" );
			$this->assertNotSame( $first['id'], $next['id'] );
			$this->assertEqualsWithDelta( time() + SIGN_IN_REQUEST_TTL, (int) self::rows()[ '_transient_' . $key ]['value'], 2, "$left s left: with its own ten minutes" );
			$this->assertSame( $index_expiry, (int) self::rows()[ '_transient_' . $index ]['value'], 'the old request\'s index row is not renewed' );
			$this->assertSame( hash( 'sha256', $next['id'] ), outstanding_sign_in_request( $first['nonce'] ) );
			$this->assert_refused( $this->deliver( self::response( $first['id'] ), $first['nonce'] ), 'unbound_request', 'the old request', $first['id'] );

			$first = [ 'id' => $next['id'], 'nonce' => $first['nonce'] ];
			$index = 'vip_sso_authn_id_' . hash( 'sha256', $first['id'] );

			$index_expiry = (int) self::rows()[ '_transient_' . $index ]['value'];
		}

		$_COOKIE = [];
	}

	/** The 0.13.0 rule is checked first: another site's start is ended with the 409 page, never sent on with the request. */
	public function test_a_cross_site_start_is_ended_before_any_request_is_sent_again(): void {
		$first   = $this->start( self::LOGIN );
		$rows    = self::rows();
		$_COOKIE = [ SIGN_IN_BINDING_COOKIE => $first['nonce'] ];

		// With time to spare and with almost none: while the record is live, another site's start changes nothing.
		foreach ( [ 500, SIGN_IN_REUSE_MIN_LEFT - 1, 1 ] as $left ) {
			$this->age_record( $first['nonce'], $left );
			$aged = self::rows();
			$kept = $this->cross_site_start( self::LOGIN );

			$this->assertSame( 409, $kept['status'], "$left s left" );
			$this->assertSame( [], $kept['redirects'], 'the browser is not sent to the identity provider, so the request is shown to nobody' );
			$this->assertSame( [], $kept['cookies'] );
			$this->assertSame( $aged, self::rows() );
		}

		$this->assertCount( count( $rows ), self::rows() );
		$_COOKIE = [];
	}

	// --- red team 0.13.1 VAL-02: a per-client budget, a ceiling that degrades, only row-writing starts counted ---

	/** The audit lines a log holds. */
	private static function events_in( string $log ): array {
		preg_match_all( '/vip-sso audit (\{.*\})/', $log, $m );

		return array_map( static fn( $line ) => json_decode( $line, true ), $m[1] );
	}

	/** A start from the client at $addr (no cookie); returns restart()'s result. */
	private function start_from( string $addr, string $start = self::LOGIN ): array {
		$_SERVER['REMOTE_ADDR'] = $addr;
		$_COOKIE                = [];

		return $this->restart( $start );
	}

	/**
	 * One client's flood never refuses another client. 6,001 cookie-less starts from client A in one window: the
	 * first 120 write their rows, the rest get the 429 page and are not counted. Client B's start then goes to the
	 * identity provider and writes its record. Red on a55c3a9: one per-site counter, so client B got 429 once A had
	 * filled it.
	 */
	public function test_one_clients_6001_starts_do_not_refuse_another_client(): void {
		$this->assertSame( 120, SIGN_IN_STARTS_PER_CLIENT );

		$statuses = [];
		$log      = self::audit_log_of( function () use ( &$statuses ) {
			for ( $i = 0; $i < 6001; $i++ ) {
				$status              = $this->start_from( self::CLIENT_A )['status'];
				$statuses[ $status ?? 302 ] = ( $statuses[ $status ?? 302 ] ?? 0 ) + 1;
			}
		} );

		$this->assertSame( [ 302 => 120, 429 => 5881 ], $statuses );
		$this->assertCount( 480, self::rows(), 'four rows for each of the 120 starts the budget let through' );
		$this->assertSame( 120, self::client_counted( self::CLIENT_A ), 'refused starts are not counted' );
		$this->assertSame( 120, self::ceiling_counted() );
		$this->assertSame( [ [ 'event' => 'sign_in_start_capped', 'site_id' => 1, 'cap' => 'client' ] ], self::events_in( $log ), 'one line, no client address' );
		$this->assertStringNotContainsString( self::CLIENT_A, $log );

		$b = $this->start_from( self::CLIENT_B );

		$this->assertNull( $b['status'], 'client B is sent to the identity provider' );
		$this->assertTrue( $b['built'] );
		$this->assertSame( hash( 'sha256', $b['id'] ), outstanding_sign_in_request( end( $GLOBALS['__wp_cookies_set'] )['value'] ), 'and its record is written' );
		$this->assertCount( 484, self::rows() );
		$this->assertSame( 1, self::client_counted( self::CLIENT_B ) );
	}

	/** Set the three fetch metadata headers a browser sends, or remove them (null). */
	private static function fetch_metadata( ?string $site, ?string $mode = null, ?string $dest = null ): void {
		foreach ( [ 'HTTP_SEC_FETCH_SITE' => $site, 'HTTP_SEC_FETCH_MODE' => $mode, 'HTTP_SEC_FETCH_DEST' => $dest ] as $name => $value ) {
			if ( null === $value ) {
				unset( $_SERVER[ $name ] );
			} else {
				$_SERVER[ $name ] = $value;
			}
		}
	}

	/**
	 * Red team 0.14.0 VAL-02. A page on another site that one person behind a shared address (an office NAT, a VPN, a
	 * cloud security proxy) has open makes their browser request /sso/login with no cookie: a no-cors fetch, an image,
	 * a frame. 121 such starts from one address change nothing: nothing built, no row, no cookie, nothing counted for
	 * the client or the ceiling, no audit line, and each ends with the 409 page linking to this site's own start.
	 * A colleague's own start from the same address then goes to the identity provider. Red on e16c346: each start
	 * set a cookie and wrote its rows, counted for the address, so the 121st and the colleague's got the 429 page.
	 *
	 * @dataProvider cross_site_subresources
	 */
	public function test_cross_site_subresource_starts_are_never_counted( string $start, bool $forced, string $site, string $mode, string $dest ): void {
		if ( $forced ) {
			add_filter( 'wpsimplesaml_force', '__return_true' );
			add_action( 'wp_authenticate', 'HumanMade\\SimpleSaml\\authenticate_with_sso' );
		}

		$statuses                    = [];
		$built                       = 0;
		$GLOBALS['__wp_write_calls'] = [];
		$log                         = self::audit_log_of( function () use ( &$statuses, &$built, $start, $site, $mode, $dest ) {
			self::fetch_metadata( $site, $mode, $dest );

			for ( $i = 0; $i < SIGN_IN_STARTS_PER_CLIENT + 1; $i++ ) {
				$out                          = $this->start_from( self::CLIENT_A, $start );
				$statuses[ $out['status'] ?? 302 ] = ( $statuses[ $out['status'] ?? 302 ] ?? 0 ) + 1;
				$built                       += $out['built'] ? 1 : 0;
				$this->assertSame( [], $out['cookies'], 'no cookie' );
			}

			$this->assertStringContainsString( 'href="https://example.com/sso/login/?redirect_to=', $out['message'], 'a link to start from this site' );
			$this->assertStringContainsString( 'same-origin' === $site ? 'has to open in the full browser window' : 'not started from this site', $out['message'], 'verify 0.14.0 r3 V3-02' );
		} );

		$this->assertSame( [ 409 => SIGN_IN_STARTS_PER_CLIENT + 1 ], $statuses, 'every one ends with the 409 page' );
		$this->assertSame( 0, $built, 'nothing built' );
		$this->assertSame( [], self::rows(), 'no vip_sso_authn_* row' );
		$this->assertSame( [], $GLOBALS['__wp_write_calls'], 'no write of any kind' );
		$this->assertSame( [ 0, 0 ], [ self::client_counted(), self::ceiling_counted() ], 'nothing counted' );
		$this->assertSame( [], self::events_in( $log ), 'no audit line' );

		// The colleague's own start from the same address: same-origin, a top-level navigation.
		self::fetch_metadata( 'same-origin', 'navigate', 'document' );
		$own = $this->start_from( self::CLIENT_A, $start );

		$this->assertNull( $own['status'], 'sent to the identity provider' );
		$this->assertStringStartsWith( self::IDP_SSO . '?SAMLRequest=', $own['url'] );
		$this->assertTrue( $own['built'] );
		$this->assertCount( 4, self::rows() );
		$this->assertSame( [ 1, 1 ], [ self::client_counted(), self::ceiling_counted() ] );
	}

	/**
	 * Verify 0.14.0 r3 V3-02. WordPress's session-expired modal frames wp-login.php on this origin; under forced SSO
	 * that frame gets the 409 page. Its link opens in the top window (inside the frame it would be refused again), and
	 * a same-origin request is not told it was "not started from this site". Another site's request keeps that text.
	 * Text and link are escaped as before. Red on bc49a42: no target, and one text for every origin.
	 *
	 * @dataProvider refused_subresource_texts
	 */
	public function test_the_refused_subresource_page_opens_the_start_in_the_top_window( string $site, string $expected, string $not ): void {
		self::fetch_metadata( $site, 'navigate', 'iframe' );

		try {
			\WPVIP\SSO\Security\refuse_subresource_start( 'https://example.com/wp-admin/?a="><script>x</script>' );
			$this->fail( 'the refusal did not end the request' );
		} catch ( RuntimeException $e ) {
			$this->assertSame( 409, $e->getCode() );
			$html = $e->getMessage();
		}

		$this->assertStringContainsString( $expected, $html );
		$this->assertStringNotContainsString( $not, $html );
		$this->assertMatchesRegularExpression( '#^<p>[^<]+</p><p><a href="https://example\.com/sso/login/\?redirect_to=[^"<>]+" target="_top">Start signing in</a></p>#', $html, 'one paragraph, one named link to the top window' );
		$this->assertStringNotContainsString( '<script>', $html, 'the redirect is escaped' );
	}

	public static function refused_subresource_texts(): array {
		return [
			'same-origin frame (the interim-login modal)' => [ 'same-origin', 'Sign-in has to open in the full browser window. Start it from here instead.', 'not started from this site' ],
			'cross-site frame'                            => [ 'cross-site', 'This sign-in was not started from this site. Start it from here instead.', 'full browser window' ],
			'sibling subdomain frame'                     => [ 'same-site', 'This sign-in was not started from this site.', 'full browser window' ],
		];
	}

	public static function cross_site_subresources(): array {
		$cases = [];

		foreach ( self::sign_in_starts() as $label => [ $start, $forced ] ) {
			$cases[ "$label, no-cors fetch" ]          = [ $start, $forced, 'cross-site', 'no-cors', 'empty' ];
			$cases[ "$label, image" ]                  = [ $start, $forced, 'cross-site', 'no-cors', 'image' ];
			$cases[ "$label, iframe" ]                 = [ $start, $forced, 'cross-site', 'navigate', 'iframe' ];
			$cases[ "$label, sibling subdomain image" ] = [ $start, $forced, 'same-site', 'no-cors', 'image' ];
			// Verify 0.14.0 r2 V2-02: this origin's own pages too. A sibling site of a subdirectory network shares
			// the origin, and so does an author's post with an <img>. Red on 50b3319: each was counted.
			$cases[ "$label, same-origin image" ]               = [ $start, $forced, 'same-origin', 'no-cors', 'image' ];
			$cases[ "$label, same-origin fetch" ]               = [ $start, $forced, 'same-origin', 'cors', 'empty' ];
			$cases[ "$label, sibling subdirectory site image" ] = [ $start, $forced, 'same-origin', 'no-cors', 'image' ];
			$cases[ "$label, same-origin iframe" ]              = [ $start, $forced, 'same-origin', 'navigate', 'iframe' ];
			$cases[ "$label, typed address, odd mode" ]         = [ $start, $forced, 'none', 'no-cors', 'empty' ];
		}

		return $cases;
	}

	/**
	 * What still starts a sign-in from another site, and is counted as before: a top-level navigation (a link on an
	 * intranet, the identity provider's portal), and a request without fetch metadata (an older browser, curl). Only
	 * a header that is present is judged.
	 *
	 * @dataProvider cross_site_starts_that_still_count
	 */
	public function test_a_cross_site_navigation_or_a_request_without_fetch_metadata_still_starts( ?string $site, ?string $mode, ?string $dest ): void {
		self::fetch_metadata( $site, $mode, $dest );
		$out = $this->start_from( self::CLIENT_A );

		$this->assertNull( $out['status'] );
		$this->assertTrue( $out['built'] );
		$this->assertCount( 4, self::rows() );
		$this->assertSame( [ 1, 1 ], [ self::client_counted(), self::ceiling_counted() ], 'counted as before' );
	}

	public static function cross_site_starts_that_still_count(): array {
		return [
			'cross-site top-level navigation'    => [ 'cross-site', 'navigate', 'document' ],
			'same-site top-level navigation'     => [ 'same-site', 'navigate', 'document' ],
			'no fetch metadata'                  => [ null, null, null ],
			'Sec-Fetch-Site only'                => [ 'cross-site', null, null ],
			'same-origin top-level navigation'   => [ 'same-origin', 'navigate', 'document' ],
			'typed address'                      => [ 'none', 'navigate', 'document' ],
			'navigate with no Sec-Fetch-Dest'    => [ 'cross-site', 'navigate', null ],
		];
	}

	// --- verify 0.14.0 r2: a speculative request (prefetch, prerender) is never a start ---

	/** Set one speculative request header ($_SERVER key => value), or remove all four (null). */
	private static function purpose( ?string $name = null, ?string $value = null ): void {
		unset( $_SERVER['HTTP_SEC_PURPOSE'], $_SERVER['HTTP_PURPOSE'], $_SERVER['HTTP_X_PURPOSE'], $_SERVER['HTTP_X_MOZ'] );

		if ( null !== $name ) {
			$_SERVER[ $name ] = $value;
		}
	}

	/**
	 * Verify 0.14.0 r2, live in Chromium: a cross-site page with speculation rules made the browser prefetch
	 * /sso/login with `Sec-Fetch-Site: none`, `Sec-Fetch-Mode: navigate`, `Sec-Fetch-Dest: document` and
	 * `Sec-Purpose: prefetch`, with no action of the person's, and 120 of 130 counted as real starts: the address's
	 * budget was spent. 130 speculative starts from one address now change nothing: nothing built, no row, no
	 * cookie, no write of any kind, nothing counted for the client or the ceiling, no audit line, no redirect, and
	 * each ends with the 409 page. When the person then clicks (the same request with no purpose header), the real
	 * navigation starts and is counted once. Red on 2a5ab5c: each speculative start set a cookie, wrote its rows
	 * and was counted, so the budget ran out before the click (verify saw 120 of 130 sent to the identity provider).
	 *
	 * @dataProvider speculative_starts
	 */
	public function test_a_speculative_start_counts_nothing_and_writes_nothing( string $start, bool $forced, string $name, string $value ): void {
		if ( $forced ) {
			add_filter( 'wpsimplesaml_force', '__return_true' );
			add_action( 'wp_authenticate', 'HumanMade\\SimpleSaml\\authenticate_with_sso' );
		}

		$statuses                    = [];
		$built                       = 0;
		$GLOBALS['__wp_write_calls'] = [];
		$GLOBALS['__wp_redirects']   = [];
		$log                         = self::audit_log_of( function () use ( &$statuses, &$built, $start, $name, $value ) {
			self::fetch_metadata( 'none', 'navigate', 'document' );
			self::purpose( $name, $value );

			for ( $i = 0; $i < 130; $i++ ) {
				$out                          = $this->start_from( self::CLIENT_A, $start );
				$statuses[ $out['status'] ?? 302 ] = ( $statuses[ $out['status'] ?? 302 ] ?? 0 ) + 1;
				$built                       += $out['built'] ? 1 : 0;
				$this->assertSame( [], $out['cookies'], 'no cookie' );
			}

			$this->assertStringContainsString( 'href="https://example.com/sso/login/?redirect_to=', $out['message'], 'a link to start from this site' );
			$this->assertStringContainsString( 'only preparing the page', $out['message'] );
		} );

		$this->assertSame( [ 409 => 130 ], $statuses, 'every one ends with the 409 page' );
		$this->assertSame( [], $GLOBALS['__wp_redirects'], 'never sent to the identity provider' );
		$this->assertSame( 0, $built, 'nothing built' );
		$this->assertSame( [], self::rows(), 'no vip_sso_authn_* row' );
		$this->assertSame( [], $GLOBALS['__wp_write_calls'], 'no write of any kind' );
		$this->assertSame( [ 0, 0 ], [ self::client_counted(), self::ceiling_counted() ], 'nothing counted' );
		$this->assertSame( [], self::events_in( $log ), 'no audit line' );

		// The person clicks: the same navigation, now with no purpose header.
		self::purpose();
		$own = $this->start_from( self::CLIENT_A, $start );

		$this->assertNull( $own['status'], 'sent to the identity provider' );
		$this->assertStringStartsWith( self::IDP_SSO . '?SAMLRequest=', $own['url'] );
		$this->assertTrue( $own['built'] );
		$this->assertCount( 1, $own['cookies'] );
		$this->assertCount( 4, self::rows() );
		$this->assertSame( [ 1, 1 ], [ self::client_counted(), self::ceiling_counted() ], 'counted once' );
	}

	public static function speculative_starts(): array {
		$headers = [
			'Sec-Purpose prefetch'                     => [ 'HTTP_SEC_PURPOSE', 'prefetch' ],
			'Sec-Purpose prerender'                    => [ 'HTTP_SEC_PURPOSE', 'prerender' ],
			'Sec-Purpose prefetch;prerender'           => [ 'HTTP_SEC_PURPOSE', 'prefetch;prerender' ],
			'Sec-Purpose prefetch;anonymous-client-ip' => [ 'HTTP_SEC_PURPOSE', 'prefetch;anonymous-client-ip' ],
			'Sec-Purpose upper case, spaced'           => [ 'HTTP_SEC_PURPOSE', ' Prefetch ; Prerender ' ],
			'legacy Purpose: prefetch'                 => [ 'HTTP_PURPOSE', 'prefetch' ],
			'legacy X-Purpose: preview'                => [ 'HTTP_X_PURPOSE', 'preview' ],
			'legacy X-Moz: prefetch'                   => [ 'HTTP_X_MOZ', 'prefetch' ],
		];
		$cases   = [];

		foreach ( self::sign_in_starts() as $label => [ $start, $forced ] ) {
			foreach ( $headers as $what => [ $name, $value ] ) {
				$cases[ "$label, $what" ] = [ $start, $forced, $name, $value ];
			}
		}

		return $cases;
	}

	/**
	 * A speculative request from a browser with a young sign-in outstanding is not sent to the identity provider
	 * with that request again either (the reuse redirects without counting): it gets the 409 page,
	 * and the outstanding record and cookie stay as they were. Red on 2a5ab5c: redirected to the identity provider.
	 *
	 * @dataProvider sign_in_starts
	 */
	public function test_a_speculative_start_is_not_sent_to_the_identity_provider_with_an_outstanding_request( string $start, bool $forced ): void {
		if ( $forced ) {
			add_filter( 'wpsimplesaml_force', '__return_true' );
			add_action( 'wp_authenticate', 'HumanMade\\SimpleSaml\\authenticate_with_sso' );
		}

		$first                     = $this->start( $start );
		$_COOKIE                   = [ SIGN_IN_BINDING_COOKIE => $first['nonce'] ];
		$GLOBALS['__wp_redirects'] = [];
		$rows                      = self::rows();

		self::fetch_metadata( 'none', 'navigate', 'document' );
		self::purpose( 'HTTP_SEC_PURPOSE', 'prefetch' );
		$again = $this->restart( $start );

		$this->assertSame( 409, $again['status'] );
		$this->assertSame( [], $GLOBALS['__wp_redirects'] );
		$this->assertSame( [], $again['cookies'] );
		$this->assertFalse( $again['built'] );
		$this->assertSame( $rows, self::rows(), 'the outstanding record is as it was' );
		$this->assertSame( hash( 'sha256', $first['id'] ), outstanding_sign_in_request( $first['nonce'] ) );
	}

	/**
	 * What is not speculative starts and is counted as before: no purpose header at all (with Chromium's metadata for
	 * a typed address, `none`, the same as no metadata), an empty one, and values that only contain the words.
	 *
	 * @dataProvider not_speculative
	 */
	public function test_a_request_that_is_not_speculative_still_starts( ?string $name, ?string $value, ?string $site ): void {
		self::fetch_metadata( $site, null === $site ? null : 'navigate', null === $site ? null : 'document' );
		self::purpose( $name, $value );
		$out = $this->start_from( self::CLIENT_A );

		$this->assertNull( $out['status'] );
		$this->assertTrue( $out['built'] );
		$this->assertCount( 4, self::rows() );
		$this->assertSame( [ 1, 1 ], [ self::client_counted(), self::ceiling_counted() ], 'counted as before' );
	}

	public static function not_speculative(): array {
		return [
			'no headers at all'                      => [ null, null, null ],
			'typed address (none), no Sec-Purpose'   => [ null, null, 'none' ],
			'cross-site link, no Sec-Purpose'        => [ null, null, 'cross-site' ],
			'empty Sec-Purpose'                      => [ 'HTTP_SEC_PURPOSE', '', 'none' ],
			'a word that only contains prefetch'     => [ 'HTTP_SEC_PURPOSE', 'noprefetch', 'none' ],
			'X-Moz with a value other than prefetch' => [ 'HTTP_X_MOZ', 'preview', 'none' ],
		];
	}

	/** Every start response is never stored and varies on what a start reads, so no cache in front keeps one. */
	public function test_start_responses_are_never_stored_and_vary_on_what_a_start_reads(): void {
		$headers = \WPVIP\SSO\Security\start_response_headers();

		$this->assertContains( 'Cache-Control: no-store, no-cache, must-revalidate, max-age=0, private', $headers );

		$vary = (string) current( array_filter( $headers, static fn( $line ) => 0 === strpos( $line, 'Vary: ' ) ) );

		foreach ( [ 'Cookie', 'Sec-Purpose', 'Purpose', 'X-Purpose', 'X-Moz', 'Sec-Fetch-Site', 'Sec-Fetch-Mode', 'Sec-Fetch-Dest' ] as $name ) {
			$this->assertMatchesRegularExpression( '/[ ,]' . preg_quote( $name, '/' ) . '(,|$)/', $vary, $name );
		}
	}

	/**
	 * The 429 page for a client over its budget: nothing built, no row, no cookie, no redirect, no write of any kind,
	 * and the start is not counted.
	 *
	 * @dataProvider sign_in_starts
	 */
	public function test_a_client_over_its_budget_is_refused_writes_nothing_and_is_not_counted( string $start, bool $forced ): void {
		if ( $forced ) {
			add_filter( 'wpsimplesaml_force', '__return_true' );
			add_action( 'wp_authenticate', 'HumanMade\\SimpleSaml\\authenticate_with_sso' );
		}

		self::seed_client( self::CLIENT_A, SIGN_IN_STARTS_PER_CLIENT - 1 );
		$last = $this->start_from( self::CLIENT_A, $start );
		$this->assertNull( $last['status'], 'the last start inside the budget goes through' );
		$this->assertCount( 4, self::rows() );
		$this->assertSame( SIGN_IN_STARTS_PER_CLIENT, self::client_counted() );

		$rows                           = self::rows();
		$cron                           = $GLOBALS['__wp_cron'];
		$GLOBALS['__wp_write_calls']    = [];
		$redirects                      = count( $GLOBALS['__wp_redirects'] );
		$ceiling                        = self::ceiling_counted();
		$GLOBALS['__saml_redirect_url'] = 'https://example.com/wp-admin/';

		$capped = $this->start_from( self::CLIENT_A, $start );

		$this->assertSame( 429, $capped['status'] );
		$this->assertStringContainsString( 'Too many sign-ins have started from your network in the last minute. Wait a minute, then try again.', $capped['message'] );
		$this->assertStringContainsString( '<a href="https://example.com/sso/login/?redirect_to=' . rawurlencode( 'https://example.com/wp-admin/' ) . '" target="_top">Try signing in again</a>', $capped['message'] );
		$this->assertFalse( $capped['built'], 'php-saml built no request' );
		$this->assertSame( $rows, self::rows(), 'no row' );
		$this->assertSame( [], $capped['cookies'], 'no cookie' );
		$this->assertCount( $redirects, $GLOBALS['__wp_redirects'], 'no redirect' );
		$this->assertSame( [], $GLOBALS['__wp_write_calls'], 'no option, transient, meta or cron write' );
		$this->assertSame( $cron, $GLOBALS['__wp_cron'] );
		$this->assertSame( [], $GLOBALS['wpdb']->queries, 'no statement of the plugin\'s own' );
		$this->assertSame( SIGN_IN_STARTS_PER_CLIENT, self::client_counted(), 'the refusal is not counted for the client' );
		$this->assertSame( $ceiling, self::ceiling_counted(), 'or for the ceiling' );
	}

	/**
	 * The ceiling: past 6,000 row-writing starts a minute on the options table, a new start from any client is bound
	 * by a signed cookie (through 0.13.1 it got the 429 page naming the site): sent to the identity
	 * provider with a `v1.` token, nothing written, counted for its client and not past the ceiling, one
	 * `sign_in_start_cookie_bound` line an hour. A browser with a request to send again, and a signed-in user, still
	 * pass. Red on faa6940: the three new clients got 429.
	 */
	public function test_past_the_ceiling_new_clients_are_cookie_bound_existing_browsers_pass_and_nothing_is_written(): void {
		$this->assertSame( 6000, SIGN_IN_STARTS_PER_WINDOW );

		// A browser that started before the ceiling filled.
		$held = $this->start_from( self::CLIENT_B );
		$this->assertNull( $held['status'] );

		// The last start under the ceiling writes its rows.
		self::seed_ceiling( SIGN_IN_STARTS_PER_WINDOW - 1 );
		$this->assertNull( $this->start_from( self::CLIENT_A )['status'] );
		$this->assertCount( 8, self::rows() );
		$this->assertSame( SIGN_IN_STARTS_PER_WINDOW, self::ceiling_counted() );

		$rows                           = self::rows();
		$GLOBALS['__wp_write_calls']    = [];
		$GLOBALS['__saml_redirect_url'] = 'https://example.com/wp-admin/';
		$refused                        = [];

		$log = self::audit_log_of( function () use ( &$refused ) {
			foreach ( [ '203.0.113.7', '203.0.113.8', '203.0.113.9' ] as $addr ) {
				$refused[ $addr ] = $this->start_from( $addr );
			}
		} );

		foreach ( $refused as $addr => $result ) {
			$this->assertNull( $result['status'], "$addr, a new client, is not refused" );
			$this->assertStringStartsWith( self::IDP_SSO . '?SAMLRequest=', $result['url'], 'sent to the identity provider' );
			$this->assertTrue( $result['built'], 'php-saml built its request' );
			$this->assertCount( 1, $result['cookies'] );
			$this->assertStringStartsWith( 'v1.', $result['cookies'][0]['value'], 'bound by a signed token' );
			$this->assertSame( 1, self::client_counted( $addr ), 'counted for its client' );
		}

		$this->assertSame( $rows, self::rows(), 'no row written past the ceiling' );
		$this->assertSame( [], $GLOBALS['__wp_write_calls'] );
		$this->assertSame( [], $GLOBALS['wpdb']->queries );
		$this->assertSame( SIGN_IN_STARTS_PER_WINDOW, self::ceiling_counted(), 'nor counted past it' );
		$this->assertSame( [ [ 'event' => 'sign_in_start_cookie_bound', 'site_id' => 1 ] ], self::events_in( $log ), 'one line an hour, no client and nothing from the token' );
		$this->assertStringNotContainsString( 'sign_in_start_capped', $log );

		// The browser with a live, reusable request is sent on with it: no row, not counted.
		$_SERVER['REMOTE_ADDR'] = self::CLIENT_B;
		$_COOKIE                = [ SIGN_IN_BINDING_COOKIE => $held['cookies'][0]['value'] ];
		$again                  = $this->restart( self::LOGIN );
		$_COOKIE                = [];

		$this->assertNull( $again['status'], 'an existing browser passes' );
		$this->assertSame( $held['id'], $again['id'] );
		$this->assertSame( $rows, self::rows() );
		$this->assertNull( $this->deliver( self::response( $held['id'] ), $held['cookies'][0]['value'] )['status'], 'and signs in' );

		// A signed-in user starts nothing, so is never refused.
		$GLOBALS['__wp_current_user_id'] = 5;
		$GLOBALS['__wp_redirects']       = [];
		start_bound_sign_in_from_login_action();
		$this->assertSame( [], $GLOBALS['__wp_redirects'] );
	}

	/**
	 * Network mode: every site's rows land in the main site's table, so the ceiling is that table's, not one per
	 * site, and the counts live in a global group. Red on a55c3a9: a per-blog key, so N sites allowed N x 6,000.
	 */
	public function test_on_a_network_the_ceiling_is_the_main_tables_not_one_per_site(): void {
		$GLOBALS['__wp_is_multisite'] = true;
		unset( $GLOBALS['__wp_cache_global_groups'][ SIGN_IN_RATE_GROUP ] );

		foreach ( [ 2, 3, 1 ] as $blog ) {
			$GLOBALS['__wp_current_blog'] = $blog;
			$this->assertNull( $this->start_from( '203.0.113.' . $blog )['status'] );
		}

		$this->assertTrue( $GLOBALS['__wp_cache_global_groups'][ SIGN_IN_RATE_GROUP ] ?? false, 'the counts are a global group' );
		$this->assertSame( 3, self::ceiling_counted(), 'one count for the network' );
		$this->assertCount( 12, self::rows( 1 ), 'all on the main site' );

		self::seed_ceiling( SIGN_IN_STARTS_PER_WINDOW );
		$rows = self::rows( 1 );

		foreach ( [ 2, 3 ] as $blog ) {
			$GLOBALS['__wp_current_blog'] = $blog;
			$past                         = $this->start_from( '203.0.113.9' . $blog );
			$this->assertNull( $past['status'], "site $blog is at the network's ceiling: not refused" );
			$this->assertStringStartsWith( 'v1.', $past['cookies'][0]['value'] ?? '', "site $blog: cookie-bound" );
		}

		$this->assertSame( $rows, self::rows( 1 ), 'the network\'s ceiling holds for every site: no row past it' );
		$this->assertSame( [], self::rows( 2 ) );
		$this->assertSame( [], self::rows( 3 ) );

		// The per-client budget is the network's too.
		self::seed_ceiling( 0 );
		self::seed_client( self::CLIENT_A, SIGN_IN_STARTS_PER_CLIENT );
		$GLOBALS['__wp_current_blog'] = 3;
		$this->assertSame( 429, $this->start_from( self::CLIENT_A )['status'] );
	}

	/** Refused and reused starts are never counted, for the client or the ceiling. */
	public function test_refused_and_reused_starts_are_not_counted(): void {
		$first = $this->start_from( self::CLIENT_A );
		$nonce = $first['cookies'][0]['value'];
		$this->assertSame( [ 1, 1 ], [ self::client_counted(), self::ceiling_counted() ] );

		for ( $i = 0; $i < 5; $i++ ) {
			$_COOKIE = [ SIGN_IN_BINDING_COOKIE => $nonce ];
			$this->assertSame( $first['id'], $this->restart( self::LOGIN )['id'] );
		}
		$this->assertSame( [ 1, 1 ], [ self::client_counted(), self::ceiling_counted() ], 'five reuses, nothing counted' );

		$_SERVER['HTTP_SEC_FETCH_SITE'] = 'cross-site';
		$_COOKIE                        = [ SIGN_IN_BINDING_COOKIE => $nonce ];
		$this->assertSame( 409, $this->restart( self::LOGIN )['status'] );
		unset( $_SERVER['HTTP_SEC_FETCH_SITE'] );
		$this->assertSame( [ 1, 1 ], [ self::client_counted(), self::ceiling_counted() ], 'the 409 page, nothing counted' );

		self::seed_client( self::CLIENT_A, SIGN_IN_STARTS_PER_CLIENT );
		for ( $i = 0; $i < 5; $i++ ) {
			$this->assertSame( 429, $this->start_from( self::CLIENT_A )['status'] );
		}
		$this->assertSame( SIGN_IN_STARTS_PER_CLIENT, self::client_counted(), 'five refusals, nothing counted' );
		$this->assertSame( 1, self::ceiling_counted() );

		// Past the ceiling: cookie-bound, so counted for its client (it builds a request), not for
		// the ceiling (it writes no row).
		self::seed_ceiling( SIGN_IN_STARTS_PER_WINDOW );
		$this->assertNull( $this->start_from( self::CLIENT_B )['status'] );
		$this->assertSame( 1, self::client_counted( self::CLIENT_B ) );
		$this->assertSame( SIGN_IN_STARTS_PER_WINDOW, self::ceiling_counted() );

		// A count is taken back with wp_cache_decr(), never read and then written.
		$this->assertNotEmpty( $GLOBALS['__wp_cache_decrs'] );
	}

	/**
	 * On a forced site a credential POST to wp-login.php starts nothing, writes nothing and is not counted:
	 * upstream's redirect is unhooked for the request, so it gets refuse_password_when_forced()'s refusal. Red on
	 * a55c3a9: each POST was a counted start that wrote four rows.
	 */
	public function test_a_credential_post_on_a_forced_site_writes_nothing_and_is_not_counted(): void {
		add_filter( 'wpsimplesaml_force', '__return_true' );

		$attempts = [
			'wp-login.php POST'   => [ [ 'log' => 'admin', 'pwd' => 'hunter2' ], [ 'admin', 'hunter2' ] ],
			'only the username'   => [ [ 'log' => 'admin' ], [ 'admin', '' ] ],
			'wp_signon() with credentials, no POST' => [ [], [ 'admin', 'hunter2' ] ],
		];

		foreach ( $attempts as $label => [ $post, $args ] ) {
			$GLOBALS['__wp_removed_actions'] = [];
			$GLOBALS['__wp_cache_incrs']     = [];
			$_POST                           = $post;
			$_COOKIE                         = [];

			start_bound_sign_in_from_forced_login( ...$args );

			$this->assertSame( [], $GLOBALS['__wp_redirects'], "$label: no redirect" );
			$this->assertSame( [], $GLOBALS['__wp_cookies_set'], "$label: no cookie" );
			$this->assertSame( [], self::rows(), "$label: no row" );
			$this->assertSame( [], $GLOBALS['__wp_cache_incrs'], "$label: not counted" );
			$this->assertContains( [ 'wp_authenticate', 'HumanMade\\SimpleSaml\\authenticate_with_sso', 10 ], $GLOBALS['__wp_removed_actions'], "$label: upstream's redirect unhooked" );
		}

		$_POST = [];

		// The existing refusal answers it.
		$refused = \WPVIP\SSO\Security\refuse_password_when_forced( null, 'admin', 'hunter2' );
		$this->assertInstanceOf( WP_Error::class, $refused );
		$this->assertSame( 'vip_sso_forced', $refused->get_error_code() );

		// A view of wp-login.php with no credentials still starts.
		$GLOBALS['__wp_removed_actions'] = [];
		$this->assertNull( $this->start_from( self::CLIENT_A, self::FORCED )['status'] );

		// Where a site lets other sign-ins through under forced SSO, a credential attempt starts as before.
		$GLOBALS['__wp_removed_actions'] = [];
		add_filter( 'vip_sso_allow_alt_auth_when_forced', '__return_true' );
		$_POST = [ 'log' => 'admin', 'pwd' => 'hunter2' ];
		$this->assertNull( $this->start_from( self::CLIENT_B, self::FORCED )['status'] );
		$_POST = [];
	}

	/**
	 * A signed-in user loading wp-login.php on a forced site starts nothing (red team 0.13.1 VAL-I8): no row, no
	 * count, upstream's redirect unhooked so core sends them on. With `reauth` they are asked to sign in again.
	 */
	public function test_a_signed_in_user_on_forced_wp_login_does_not_start(): void {
		add_filter( 'wpsimplesaml_force', '__return_true' );
		$GLOBALS['__wp_current_user_id'] = 5;

		start_bound_sign_in_from_forced_login();

		$this->assertSame( [], $GLOBALS['__wp_redirects'] );
		$this->assertSame( [], $GLOBALS['__wp_cookies_set'] );
		$this->assertSame( [], self::rows() );
		$this->assertSame( [], $GLOBALS['__wp_cache_incrs'] );
		$this->assertContains( [ 'wp_authenticate', 'HumanMade\\SimpleSaml\\authenticate_with_sso', 10 ], $GLOBALS['__wp_removed_actions'] );

		$GLOBALS['__wp_removed_actions'] = [];
		$_REQUEST                        = [ 'reauth' => '1' ];
		$this->assertNull( $this->start_from( self::CLIENT_A, self::FORCED )['status'], 'reauth: a new sign-in' );
	}

	/**
	 * `vip_sso_sign_in_start_client_budget` (Chris, 2026-11-18): a positive integer (or a string of digits) replaces
	 * the 120; anything else is ignored and 120 applies. A lower budget refuses sooner, a higher one later.
	 */
	public function test_the_client_budget_filter_takes_a_positive_integer_and_ignores_anything_else(): void {
		$this->assertSame( 120, \WPVIP\SSO\Security\sign_in_start_client_budget() );

		foreach ( [ 'int' => [ 5, 5 ], 'digits' => [ '500', 500 ], 'zero' => [ 0, 120 ], 'negative' => [ -3, 120 ], 'float' => [ 2.5, 120 ], 'text' => [ 'lots', 120 ], 'leading zero' => [ '010', 120 ], 'null' => [ null, 120 ], 'array' => [ [ 9 ], 120 ], 'true' => [ true, 120 ] ] as $label => [ $value, $want ] ) {
			unset( $GLOBALS['__wp_filters']['vip_sso_sign_in_start_client_budget'] );
			add_filter( 'vip_sso_sign_in_start_client_budget', static fn() => $value );
			$this->assertSame( $want, \WPVIP\SSO\Security\sign_in_start_client_budget(), $label );
		}

		// In effect: a budget of 5.
		unset( $GLOBALS['__wp_filters']['vip_sso_sign_in_start_client_budget'] );
		add_filter( 'vip_sso_sign_in_start_client_budget', static fn() => 5 );
		$statuses = [];
		for ( $i = 0; $i < 7; $i++ ) {
			$statuses[] = $this->start_from( self::CLIENT_A )['status'] ?? 302;
		}
		$this->assertSame( [ 302, 302, 302, 302, 302, 429, 429 ], $statuses );

		// An invalid value cannot turn the budget off or refuse everyone: 120 applies.
		unset( $GLOBALS['__wp_filters']['vip_sso_sign_in_start_client_budget'] );
		add_filter( 'vip_sso_sign_in_start_client_budget', static fn() => 0 );
		$this->assertNull( $this->start_from( self::CLIENT_B )['status'], 'zero is ignored: not everyone refused' );
		self::seed_client( self::CLIENT_B, SIGN_IN_STARTS_PER_CLIENT );
		$this->assertSame( 429, $this->start_from( self::CLIENT_B )['status'], 'and the budget is still 120' );
		unset( $GLOBALS['__wp_filters']['vip_sso_sign_in_start_client_budget'] );
	}

	/**
	 * The client is REMOTE_ADDR: an IPv6 /56 is one client (red team 0.14.0 VAL-03; red on e16c346, which keyed by
	 * /64, so one /56 was 256 clients), a forwarded header is ignored, the filter can re-key.
	 */
	public function test_the_client_key_is_remote_addr_and_an_ipv6_56(): void {
		$this->assertSame( self::CLIENT_A, \WPVIP\SSO\Security\sign_in_start_client_key() );

		$_SERVER['HTTP_X_FORWARDED_FOR'] = '203.0.113.99';
		$this->assertSame( self::CLIENT_A, \WPVIP\SSO\Security\sign_in_start_client_key(), 'a forwarded header is never read' );
		unset( $_SERVER['HTTP_X_FORWARDED_FOR'] );

		$_SERVER['REMOTE_ADDR'] = '2001:db8:1:2:aaaa::1';
		$one                    = \WPVIP\SSO\Security\sign_in_start_client_key();
		$_SERVER['REMOTE_ADDR'] = '2001:db8:1:2:bbbb::9';
		$this->assertSame( $one, \WPVIP\SSO\Security\sign_in_start_client_key(), 'one /64' );
		$_SERVER['REMOTE_ADDR'] = '2001:db8:1:3::1';
		$this->assertSame( $one, \WPVIP\SSO\Security\sign_in_start_client_key(), 'another /64 of the same /56' );
		$_SERVER['REMOTE_ADDR'] = '2001:db8:1:ff::1';
		$this->assertSame( $one, \WPVIP\SSO\Security\sign_in_start_client_key(), 'the last /64 of the same /56' );
		$this->assertSame( '20010db8000100::/56', $one );
		$_SERVER['REMOTE_ADDR'] = '2001:db8:1:100::1';
		$this->assertNotSame( $one, \WPVIP\SSO\Security\sign_in_start_client_key(), 'another /56' );

		$_SERVER['REMOTE_ADDR'] = 'not an address';
		$this->assertSame( 'unknown', \WPVIP\SSO\Security\sign_in_start_client_key() );

		$_SERVER['REMOTE_ADDR'] = self::CLIENT_A;
		add_filter( 'vip_sso_sign_in_start_client_key', static fn( $key, $addr ) => 'proxy:' . $addr, 10, 2 );
		$this->assertSame( 'proxy:' . self::CLIENT_A, \WPVIP\SSO\Security\sign_in_start_client_key() );
		unset( $GLOBALS['__wp_filters']['vip_sso_sign_in_start_client_key'] );
		add_filter( 'vip_sso_sign_in_start_client_key', static fn() => '' );
		$this->assertSame( self::CLIENT_A, \WPVIP\SSO\Security\sign_in_start_client_key(), 'an empty key keeps the default' );
	}

	/**
	 * An IPv4-mapped IPv6 REMOTE_ADDR (`::ffff:a.b.c.d`, a dual-stack socket or a proxy) is its IPv4 client, not one
	 * prefix every IPv4 client shares (verify 0.13.1 r2 V2-02). Red on c4f6c22: both mapped addresses keyed to
	 * `0000000000000000::/64` (by /56 since red team 0.14.0 VAL-03).
	 */
	public function test_an_ipv4_mapped_address_is_its_ipv4_client(): void {
		$_SERVER['REMOTE_ADDR'] = '::ffff:192.0.2.1';
		$one                    = \WPVIP\SSO\Security\sign_in_start_client_key();
		$_SERVER['REMOTE_ADDR'] = '::ffff:198.51.100.7';
		$two                    = \WPVIP\SSO\Security\sign_in_start_client_key();

		$this->assertNotSame( $one, $two, 'two mapped addresses are two clients' );
		$this->assertSame( '192.0.2.1', $one );
		$this->assertSame( '198.51.100.7', $two );

		$_SERVER['REMOTE_ADDR'] = '198.51.100.7';
		$this->assertSame( $two, \WPVIP\SSO\Security\sign_in_start_client_key(), 'a mapped address and its plain IPv4 are one client' );

		$_SERVER['REMOTE_ADDR'] = '::FFFF:c633:6407';
		$this->assertSame( $two, \WPVIP\SSO\Security\sign_in_start_client_key(), 'in hex form too' );

		// In effect: one mapped client spending its budget refuses neither another mapped client nor plain IPv4.
		self::seed_client( '192.0.2.1', SIGN_IN_STARTS_PER_CLIENT );
		$this->assertSame( 429, $this->start_from( '::ffff:192.0.2.1' )['status'] );
		$this->assertSame( 429, $this->start_from( '192.0.2.1' )['status'], 'the same client either way' );
		$this->assertNull( $this->start_from( '::ffff:198.51.100.7' )['status'] );

		// Not mapped: still by /56 (an IPv4-compatible or zero-prefixed address is not rewritten).
		$_SERVER['REMOTE_ADDR'] = '::1';
		$this->assertSame( '00000000000000::/56', \WPVIP\SSO\Security\sign_in_start_client_key() );
		$_SERVER['REMOTE_ADDR'] = '64:ff9b::c000:201';
		$this->assertSame( '0064ff9b000000::/56', \WPVIP\SSO\Security\sign_in_start_client_key() );
		// `ffff` in bytes 10 and 11 without the 10 zero bytes before it is not mapped: its /56 (verify 0.13.1 r3 V3-01).
		$_SERVER['REMOTE_ADDR'] = '2001:db8:1:2:0:ffff:c000:201';
		$this->assertSame( '20010db8000100::/56', \WPVIP\SSO\Security\sign_in_start_client_key() );
	}

	/**
	 * No persistent object cache: nothing outlives the request, no count passes 1 and nothing is capped. Such a site
	 * keeps the 0.13.0 rows and still gets the reuse. A cache that cannot count lets the start write its rows.
	 */
	public function test_without_a_persistent_object_cache_no_cap_applies_and_the_reuse_still_does(): void {
		$GLOBALS['__wp_cache_persistent'] = false;

		for ( $i = 0; $i < SIGN_IN_STARTS_PER_CLIENT + 5; $i++ ) {
			$started = $this->start_from( self::CLIENT_A );
			$this->assertNull( $started['status'] );
		}

		$this->assertCount( 4 * ( SIGN_IN_STARTS_PER_CLIENT + 5 ), self::rows(), 'four rows a start, as in 0.13.0' );
		$this->assertSame( 0, self::client_counted() );

		$nonce   = end( $GLOBALS['__wp_cookies_set'] )['value'];
		$rows    = self::rows();
		$_COOKIE = [ SIGN_IN_BINDING_COOKIE => $nonce ];
		$again   = $this->restart( self::LOGIN );
		$this->assertSame( $started['id'], $again['id'] );
		$this->assertSame( $rows, self::rows() );

		unset( $GLOBALS['__wp_cache_persistent'] );
		self::seed_client( self::CLIENT_A, SIGN_IN_STARTS_PER_CLIENT + 1 );
		self::seed_ceiling( SIGN_IN_STARTS_PER_WINDOW + 1 );
		$GLOBALS['__wp_cache_incr_fails'] = true;
		$result                           = $this->start_from( self::CLIENT_A );
		$this->assertNull( $result['status'] );
		$this->assertMatchesRegularExpression( '/\A[a-f0-9]{64}\z/', $result['cookies'][0]['value'], 'a recorded start' );
	}

	/**
	 * The hourly audit lines: `sign_in_start_capped` once per site for the client limit (`site_id` and `cap`), and
	 * past the ceiling `sign_in_start_cookie_bound` once per site (`site_id`), which replaces the ceiling's capped
	 * line.
	 */
	public function test_the_capped_line_is_hourly_per_site_and_limit(): void {
		$GLOBALS['__wp_is_multisite'] = true;
		self::seed_client( self::CLIENT_A, SIGN_IN_STARTS_PER_CLIENT );

		$log = self::audit_log_of( function () {
			for ( $i = 0; $i < 5; $i++ ) {
				$this->start_from( self::CLIENT_A );
			}
			$GLOBALS['__wp_current_blog'] = 2;
			$this->start_from( self::CLIENT_A );
			$GLOBALS['__wp_current_blog'] = 1;
			self::seed_ceiling( SIGN_IN_STARTS_PER_WINDOW );
			for ( $i = 0; $i < 3; $i++ ) {
				$this->start_from( '203.0.113.' . $i );
			}
		} );

		$this->assertSame(
			[
				[ 'event' => 'sign_in_start_capped', 'site_id' => 1, 'cap' => 'client' ],
				[ 'event' => 'sign_in_start_capped', 'site_id' => 2, 'cap' => 'client' ],
				[ 'event' => 'sign_in_start_cookie_bound', 'site_id' => 1 ],
			],
			self::events_in( $log )
		);
		$this->assertSame( [], $GLOBALS['wpdb']->queries, 'the limit is no statement' );
	}

	public function test_with_the_setting_off_nothing_is_counted(): void {
		putenv( 'VIP_SAML_REJECT_UNSOLICITED' );
		self::seed_ceiling( SIGN_IN_STARTS_PER_WINDOW + 1 );

		start_bound_sign_in_from_login_action();

		$this->assertSame( [], $GLOBALS['__wp_cache_incrs'] );
		$this->assertSame( [], self::rows() );
	}

	/** A browser already on its way is not stopped by a full budget: its start writes nothing and is sent again. */
	public function test_a_browser_with_a_request_outstanding_is_not_refused_at_its_budget(): void {
		$first = $this->start_from( self::CLIENT_A );
		self::seed_client( self::CLIENT_A, SIGN_IN_STARTS_PER_CLIENT + 50 );

		$_COOKIE = [ SIGN_IN_BINDING_COOKIE => $first['cookies'][0]['value'] ];
		$again   = $this->restart( self::LOGIN );
		$_COOKIE = [];

		$this->assertNull( $again['status'] );
		$this->assertSame( $first['id'], $again['id'] );
	}

	// --- 0.13.1: the reuse is scoped to the site and identity provider, and to young requests (red team 0.13.1 CH-02) ---

	/** A real Auth for one site of a subdirectory network: its own SP and ACS under $path, and the identity provider $idp. */
	private static function site_auth( string $path, string $idp ): \OneLogin\Saml2\Auth {
		[ , $cert ] = self::keypair();

		return new \OneLogin\Saml2\Auth( [
			'strict' => true,
			'sp'     => [
				'entityId'                 => "https://example.com/$path/",
				'assertionConsumerService' => [ 'url' => "https://example.com/$path/sso/verify/" ],
			],
			'idp'    => [
				'entityId'            => "https://$idp.example.com",
				'singleSignOnService' => [ 'url' => "https://$idp.example.com/sso" ],
				'x509cert'            => $cert,
			],
		] );
	}

	/** An attribute of the AuthnRequest an identity provider URL carries. */
	private static function request_attribute( string $url, string $name ): string {
		parse_str( (string) parse_url( $url, PHP_URL_QUERY ), $query );

		$dom = new DOMDocument();
		$dom->loadXML( (string) gzinflate( (string) base64_decode( (string) ( $query['SAMLRequest'] ?? '' ) ) ) );

		return (string) $dom->documentElement->getAttribute( $name );
	}

	/**
	 * Per-site mode on a subdirectory network: every site shares the host, so the browser's one __Host- cookie and its
	 * one record. A start on site B never sends site A's request (site A's ACS, to site A's identity provider): it
	 * makes its own, for its own identity provider, writing its own rows and counted against site B's cap, as every
	 * start did in 0.13.0. That holds even when the two sites' settings are alike (the blog ID is in the context).
	 * Red on f8743dd: site B redirects to site A's identity provider with site A's request.
	 */
	public function test_site_b_on_a_subdirectory_network_never_gets_site_as_request(): void {
		$GLOBALS['__wp_is_multisite'] = true;

		// Site A (blog 2), identity provider X.
		$GLOBALS['__wp_current_blog'] = 2;
		$GLOBALS['__saml_instance']   = self::site_auth( 'a', 'idp-x' );
		$a                            = $this->start( self::LOGIN );

		$this->assertStringStartsWith( 'https://idp-x.example.com/sso?', $a['url'] );

		// Site B (blog 3), identity provider Y, same browser: the cookie is the same.
		$GLOBALS['__wp_current_blog'] = 3;
		$GLOBALS['__saml_instance']   = self::site_auth( 'b', 'idp-y' );
		$_COOKIE                      = [ SIGN_IN_BINDING_COOKIE => $a['nonce'] ];
		$b                            = $this->restart( self::LOGIN );

		$this->assertNull( $b['status'] );
		$this->assertTrue( $b['built'], 'site B built a request of its own' );
		$this->assertNotSame( $a['id'], $b['id'] );
		$this->assertStringStartsWith( 'https://idp-y.example.com/sso?', $b['url'], 'sent to site B\'s identity provider' );
		$this->assertSame( 'https://example.com/b/sso/verify/', self::request_attribute( $b['url'], 'AssertionConsumerServiceURL' ), 'with site B\'s ACS' );
		$this->assertSame( 2, self::ceiling_counted(), 'a start that writes rows, counted: site A\'s and site B\'s, one network table' );
		$this->assertSame( hash( 'sha256', $b['id'] ), outstanding_sign_in_request( $a['nonce'] ), 'the record now names site B\'s request (0.13.0 rule)' );

		// The response side is 0.13.0's: the browser's record decides. Site A's old request is no longer the browser's.
		$this->assert_refused( $this->deliver( self::response( $a['id'] ), $a['nonce'] ), 'unbound_request', 'site A\'s replaced request', $a['id'] );
		$this->assertNull( $this->deliver( self::response( $b['id'] ), $a['nonce'] )['status'], 'site B\'s answer is accepted' );

		// Two sites whose settings are byte for byte alike still do not share a request: the blog ID is bound too.
		$GLOBALS['__saml_instance']   = self::auth();
		$GLOBALS['__wp_current_blog'] = 2;
		$_COOKIE                      = [];
		$first                        = $this->start( self::LOGIN );
		$GLOBALS['__wp_current_blog'] = 3;
		$_COOKIE                      = [ SIGN_IN_BINDING_COOKIE => $first['nonce'] ];
		$alike                        = $this->restart( self::LOGIN );
		$_COOKIE                      = [];

		$this->assertTrue( $alike['built'], 'identical SP and identity provider, another site: a new request' );
		$this->assertNotSame( $first['id'], $alike['id'] );
	}

	/**
	 * After the site's identity provider settings change (its SSO URL, its entity ID) or its SP's (entity ID, ACS),
	 * a start never sends the request made for the old ones. Red on f8743dd: the old request goes to the new SSO URL.
	 */
	public function test_a_changed_idp_or_sp_setting_is_never_sent_the_old_request(): void {
		$changes = [
			'IdP SSO URL'   => [ 'idp', 'singleSignOnService', 'https://idp.example.com/sso/new' ],
			'IdP entity ID' => [ 'idp', 'entityId', 'https://idp-new.example.com' ],
			'SP entity ID'  => [ 'sp', 'entityId', 'https://example.com/new/' ],
			'ACS URL'       => [ 'sp', 'assertionConsumerService', 'https://example.com/new/sso/verify/' ],
		];

		foreach ( $changes as $label => [ $side, $field, $value ] ) {
			[ , $cert ] = self::keypair();
			$settings   = [
				'strict' => true,
				'sp'     => [ 'entityId' => 'https://example.com/', 'assertionConsumerService' => [ 'url' => 'https://example.com/sso/verify/' ] ],
				'idp'    => [ 'entityId' => 'https://idp.example.com', 'singleSignOnService' => [ 'url' => self::IDP_SSO ], 'x509cert' => $cert ],
			];

			$GLOBALS['__saml_instance'] = new \OneLogin\Saml2\Auth( $settings );
			$_COOKIE                    = [];
			$first                      = $this->start( self::LOGIN );

			$settings[ $side ][ $field ] = in_array( $field, [ 'singleSignOnService', 'assertionConsumerService' ], true ) ? [ 'url' => $value ] : $value;
			$GLOBALS['__saml_instance']  = new \OneLogin\Saml2\Auth( $settings );
			$_COOKIE                     = [ SIGN_IN_BINDING_COOKIE => $first['nonce'] ];
			$next                        = $this->restart( self::LOGIN );

			$this->assertTrue( $next['built'], "$label changed: a new request" );
			$this->assertNotSame( $first['id'], $next['id'], $label );

			if ( 'IdP SSO URL' === $label ) {
				$this->assertStringStartsWith( 'https://idp.example.com/sso/new?', $next['url'] );
			}
		}

		$_COOKIE = [];
	}

	/**
	 * Network mode: every site uses the main site's SP and ACS, so a request whose SP entity ID, ACS and identity
	 * provider SSO URL are the current ones may be sent again from another site of the network, with that site's
	 * RelayState; its answer is accepted where it is forwarded. A network site whose identity provider differs makes
	 * its own request.
	 */
	public function test_network_mode_with_the_same_sp_acs_and_idp_may_reuse_across_sites(): void {
		$GLOBALS['__wp_is_multisite'] = true;
		add_filter( 'wpsimplesaml_network_activated', '__return_true' );

		$GLOBALS['__wp_current_blog']   = 2;
		$GLOBALS['__saml_redirect_url'] = 'https://example.com/a/wp-admin/';
		$first                          = $this->start( self::LOGIN );
		$rows                           = self::rows();

		$GLOBALS['__wp_current_blog']   = 3;
		$GLOBALS['__saml_redirect_url'] = 'https://example.com/b/wp-admin/';
		$_COOKIE                        = [ SIGN_IN_BINDING_COOKIE => $first['nonce'] ];
		$again                          = $this->restart( self::LOGIN );

		$this->assertNull( $again['status'] );
		$this->assertFalse( $again['built'], 'nothing built' );
		$this->assertSame( $first['id'], $again['id'], 'the network\'s one SP and IdP: the same request' );
		$this->assertSame( 'https://example.com/b/wp-admin/', self::param( $again['url'], 'RelayState' ), 'bound for the site that started this time' );
		$this->assertSame( $rows, self::rows(), 'nothing written' );
		$this->assertNull( $this->deliver( self::response( $first['id'] ), $first['nonce'] )['status'], 'its answer is accepted' );

		// Another identity provider on a network site: its own request.
		$GLOBALS['__wp_current_blog'] = 2;
		$_COOKIE                      = [];
		$second                       = $this->start( self::LOGIN );
		$GLOBALS['__wp_current_blog'] = 3;
		$GLOBALS['__saml_instance']   = self::site_auth( 'network', 'idp-y' );
		$_COOKIE                      = [ SIGN_IN_BINDING_COOKIE => $second['nonce'] ];
		$other                        = $this->restart( self::LOGIN );
		$_COOKIE                      = [];

		$this->assertTrue( $other['built'] );
		$this->assertStringStartsWith( 'https://idp-y.example.com/sso?', $other['url'] );
	}

	/**
	 * Request age. A request is sent again only while it was issued at most SIGN_IN_REUSE_MAX_AGE (180) seconds ago;
	 * at 181 seconds, still live with seven minutes left, the start makes a new request with its own ten minutes.
	 * Red on f8743dd: reused up to about 8 minutes old.
	 */
	public function test_a_181_second_old_live_request_is_not_sent_again(): void {
		$this->assertSame( 180, SIGN_IN_REUSE_MAX_AGE );

		$first   = $this->start( self::LOGIN );
		$_COOKIE = [ SIGN_IN_BINDING_COOKIE => $first['nonce'] ];

		$this->age_record( $first['nonce'], SIGN_IN_REQUEST_TTL - 180 );
		$this->assertSame( $first['id'], $this->restart( self::LOGIN )['id'], '180 s old: sent again' );

		$this->age_record( $first['nonce'], SIGN_IN_REQUEST_TTL - 181 );
		$this->assertNotNull( outstanding_sign_in( $first['nonce'] ), 'still live' );
		$next = $this->restart( self::LOGIN );
		$_COOKIE = [];

		$this->assertTrue( $next['built'], '181 s old: a new request' );
		$this->assertNotSame( $first['id'], $next['id'] );
		$this->assertEqualsWithDelta( time() + SIGN_IN_REQUEST_TTL, outstanding_sign_in( $first['nonce'] )['expires'], 2, 'with its own ten minutes' );
	}

	/**
	 * The seal binds the context: a request sealed for one site does not open with another site's associated data,
	 * not by the tag check and not by GCM when the stored tag is rewritten to the other site's.
	 */
	public function test_the_seal_cannot_be_opened_with_another_sites_associated_data(): void {
		$GLOBALS['__wp_is_multisite'] = true;
		$nonce                        = str_repeat( 'cd', 32 );
		$id                           = 'ONELOGIN_' . str_repeat( 'e', 40 );
		$url                          = self::IDP_SSO . '?SAMLRequest=' . rawurlencode( base64_encode( 'the request bytes' ) );

		$GLOBALS['__wp_current_blog'] = 2;
		$context_a                    = sign_in_reuse_context( self::auth() );
		$GLOBALS['__wp_current_blog'] = 3;
		$context_b                    = sign_in_reuse_context( self::auth() );

		$this->assertNotSame( '', $context_a );
		$this->assertNotSame( $context_a, $context_b, 'the blog ID is part of the context in per-site mode' );

		$sealed = seal_sign_in_request( $nonce, $id, $url, $context_a );
		$live   = [ 'expires' => time() + SIGN_IN_REQUEST_TTL, 'hash' => hash( 'sha256', $id ), 'sealed' => $sealed ];

		$this->assertSame( 'the request bytes', open_sign_in_request( $nonce, $live, $context_a ), 'opens for its own site' );
		$this->assertSame( '', open_sign_in_request( $nonce, $live, $context_b ), 'not for another site' );
		$this->assertSame( '', open_sign_in_request( $nonce, $live, '' ), 'not without a context' );

		// The stored tag rewritten to site B's (the nonce holder could compute it): GCM still refuses.
		$key      = hash_hmac( 'sha256', 'vip-sso sign-in context v1', (string) hex2bin( $nonce ), true );
		$raw      = (string) base64_decode( $sealed );
		$forged   = $live;
		$forged['sealed'] = base64_encode( hash_hmac( 'sha256', $context_b, $key, true ) . substr( $raw, 32 ) );

		$this->assertSame( '', open_sign_in_request( $nonce, $forged, $context_b ), 'the associated data binds the context' );

		// Nothing is sealed without a context.
		$this->assertSame( '', seal_sign_in_request( $nonce, $id, $url, '' ) );
	}

	/**
	 * The AuthnRequest signing setting is part of the context (red team 0.13.1 VAL-01 delta): after it is turned on,
	 * turned off, or its algorithm changes, a start makes a new request, which replaces the browser's record. Red on
	 * a55c3a9: the request made under the old setting was sent again.
	 */
	public function test_a_changed_signing_setting_is_never_sent_the_old_request(): void {
		$signed = static function ( ?string $algorithm ): \OneLogin\Saml2\Auth {
			[ $key, $cert ] = self::keypair();
			$security       = null === $algorithm ? [ 'authnRequestsSigned' => false ] : [ 'authnRequestsSigned' => true, 'signatureAlgorithm' => $algorithm ];

			return new \OneLogin\Saml2\Auth( [
				'strict'   => true,
				'sp'       => [ 'entityId' => 'https://example.com/', 'assertionConsumerService' => [ 'url' => 'https://example.com/sso/verify/' ], 'x509cert' => $cert, 'privateKey' => $key ],
				'idp'      => [ 'entityId' => 'https://idp.example.com', 'singleSignOnService' => [ 'url' => self::IDP_SSO ], 'x509cert' => $cert ],
				'security' => $security,
			] );
		};

		$sha256 = 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256';
		$sha512 = 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha512';

		foreach ( [ 'turned on' => [ null, $sha256 ], 'turned off' => [ $sha256, null ], 'algorithm changed' => [ $sha256, $sha512 ] ] as $label => [ $from, $to ] ) {
			$GLOBALS['__saml_instance'] = $signed( $from );
			$_COOKIE                    = [];
			$first                      = $this->start( self::LOGIN );

			// Control: the same setting sends it again.
			$_COOKIE = [ SIGN_IN_BINDING_COOKIE => $first['nonce'] ];
			$this->assertSame( $first['id'], $this->restart( self::LOGIN )['id'], "$label: control" );

			$GLOBALS['__saml_instance'] = $signed( $to );
			$_COOKIE                    = [ SIGN_IN_BINDING_COOKIE => $first['nonce'] ];
			$next                       = $this->restart( self::LOGIN );

			$this->assertTrue( $next['built'], "$label: a new request" );
			$this->assertNotSame( $first['id'], $next['id'], $label );
			$this->assertSame( hash( 'sha256', $next['id'] ), outstanding_sign_in_request( $first['nonce'] ), "$label: the new request replaces the record" );
			$this->assert_refused( $this->deliver( self::response( $first['id'] ), $first['nonce'] ), 'unbound_request', "$label: the old request", $first['id'] );
		}

		$_COOKIE = [];
	}

	/**
	 * `vip_sso_reuse_sign_in_start` (verify 0.13.1 r1 V1-05). Since 0.15.0 the default is false: every
	 * start makes a new request that replaces the record, nothing is sealed, and the first tab's answer is refused
	 * (0.13.0). True (an operator's opt-in, which setUp() gives this class) sends a young outstanding request again.
	 */
	public function test_the_reuse_filter_defaults_to_off_true_reuses_and_false_restores_0_13_0(): void {
		// The default: no filter at all.
		unset( $GLOBALS['__wp_filters']['vip_sso_reuse_sign_in_start'] );
		$this->assertFalse( \WPVIP\SSO\Security\reuses_sign_in_start(), 'the default is off' );

		$first   = $this->start( self::LOGIN );
		$_COOKIE = [ SIGN_IN_BINDING_COOKIE => $first['nonce'] ];
		$again   = $this->restart( self::LOGIN );
		$this->assertTrue( $again['built'], 'default: a new request' );
		$this->assertNotSame( $first['id'], $again['id'], 'default: not reused' );

		// A request made with the reuse on is sealed, so only then can a second click send it again.
		$_COOKIE = [];
		add_filter( 'vip_sso_reuse_sign_in_start', '__return_true' );
		$first   = $this->start( self::LOGIN );
		$_COOKIE = [ SIGN_IN_BINDING_COOKIE => $first['nonce'] ];
		$this->assertSame( $first['id'], $this->restart( self::LOGIN )['id'], 'true: reused' );
		unset( $GLOBALS['__wp_filters']['vip_sso_reuse_sign_in_start'] );

		add_filter( 'vip_sso_reuse_sign_in_start', '__return_false' );
		$_COOKIE = [ SIGN_IN_BINDING_COOKIE => $first['nonce'] ];
		$next    = $this->restart( self::LOGIN );
		$_COOKIE = [];

		$this->assertTrue( $next['built'], 'false: a new request' );
		$this->assertNotSame( $first['id'], $next['id'] );
		$this->assertSame( $first['nonce'], $next['cookies'][0]['value'] ?? null, 'the same nonce is set again' );
		$live = outstanding_sign_in( $first['nonce'] );
		$this->assertSame( hash( 'sha256', $next['id'] ), $live['hash'], 'the new request replaces the record' );
		$this->assertSame( '', $live['sealed'], 'nothing sealed' );
		$this->assert_refused( $this->deliver( self::response( $first['id'] ), $first['nonce'] ), 'unbound_request', 'the first tab', $first['id'] );
		$this->assertNull( $this->deliver( self::response( $next['id'] ), $first['nonce'] )['status'], 'the newer one wins' );
		unset( $GLOBALS['__wp_filters']['vip_sso_reuse_sign_in_start'] );
	}

	// --- same-site keeps, and the NameID format and authn context are part of the reuse context ---

	/**
	 * A start the browser says a sibling host caused (Sec-Fetch-Site: same-site, red team 0.13.1 info) is ended like
	 * a cross-site one while a record is live: the 409 page, nothing built, written or set, and the outstanding
	 * request is still answered. Red on faa6940: same-site counted as the user's own navigation.
	 *
	 * @dataProvider sign_in_starts
	 */
	public function test_a_same_site_start_does_not_replace_a_sign_in_that_is_still_outstanding( string $start, bool $forced ): void {
		if ( $forced ) {
			add_filter( 'wpsimplesaml_force', '__return_true' );
			add_action( 'wp_authenticate', 'HumanMade\\SimpleSaml\\authenticate_with_sso' );
		}

		$started = $this->start( $start );
		$rows    = self::rows();
		$_COOKIE = [ SIGN_IN_BINDING_COOKIE => $started['nonce'] ];

		$kept = $this->cross_site_start( $start, 'same-site' );

		$this->assertSame( 409, $kept['status'], 'nothing is started' );
		$this->assertStringContainsString( 'already in progress', $kept['message'] );
		$this->assertSame( [], $kept['redirects'] );
		$this->assertSame( [], $kept['cookies'] );
		$this->assertSame( $rows, self::rows() );

		$_COOKIE = [];
		$this->assertNull( $this->deliver( self::response( $started['id'] ), $started['nonce'] )['status'] );
	}

	/**
	 * After the NameID format the site asks for changes, or the authentication context it requests (or its
	 * comparison), a start never sends the request made for the old ones (verify 0.13.1 r2 V2-06). Red on faa6940:
	 * the old request, with the old NameIDPolicy and RequestedAuthnContext, was sent again.
	 */
	public function test_a_changed_name_id_format_or_authn_context_is_never_sent_the_old_request(): void {
		[ , $cert ] = self::keypair();
		$base       = [
			'strict'   => true,
			'sp'       => [ 'entityId' => 'https://example.com/', 'assertionConsumerService' => [ 'url' => 'https://example.com/sso/verify/' ], 'NameIDFormat' => 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress' ],
			'idp'      => [ 'entityId' => 'https://idp.example.com', 'singleSignOnService' => [ 'url' => self::IDP_SSO ], 'x509cert' => $cert ],
			'security' => [ 'requestedAuthnContext' => true ],
		];
		$changes    = [
			'NameID format'            => static function ( array $s ): array {
				$s['sp']['NameIDFormat'] = 'urn:oasis:names:tc:SAML:2.0:nameid-format:persistent';
				return $s;
			},
			'authn context turned off' => static function ( array $s ): array {
				$s['security']['requestedAuthnContext'] = false;
				return $s;
			},
			'authn context classes'    => static function ( array $s ): array {
				$s['security']['requestedAuthnContext'] = [ 'urn:oasis:names:tc:SAML:2.0:ac:classes:X509' ];
				return $s;
			},
			'authn comparison'         => static function ( array $s ): array {
				$s['security']['requestedAuthnContextComparison'] = 'minimum';
				return $s;
			},
		];

		foreach ( $changes as $label => $change ) {
			$GLOBALS['__saml_instance'] = new \OneLogin\Saml2\Auth( $base );
			$_COOKIE                    = [];
			$first                      = $this->start( self::LOGIN );

			// Control: the same settings send it again.
			$_COOKIE = [ SIGN_IN_BINDING_COOKIE => $first['nonce'] ];
			$this->assertSame( $first['id'], $this->restart( self::LOGIN )['id'], "$label: control" );

			$GLOBALS['__saml_instance'] = new \OneLogin\Saml2\Auth( $change( $base ) );
			$_COOKIE                    = [ SIGN_IN_BINDING_COOKIE => $first['nonce'] ];
			$next                       = $this->restart( self::LOGIN );

			$this->assertTrue( $next['built'], "$label: a new request" );
			$this->assertNotSame( $first['id'], $next['id'], $label );
		}

		$_COOKIE = [];
	}
}
