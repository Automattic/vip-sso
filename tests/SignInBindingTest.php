<?php
/**
 * PA-vip-sso-031: opt-in refusal of unsolicited sign-in responses, bound to
 * the browser that started the sign-in (src/sign-in-binding.php).
 *
 * Real php-saml Auth objects build the AuthnRequests, so the request IDs
 * and the IdP URL are the library's own. Responses are minimal SAML
 * Response documents: the check under test reads only the root
 * InResponseTo, and runs before php-saml validates anything (priority 2,
 * upstream at 10).
 *
 * Since PA-vip-sso-163 the answer is claimed after validation, at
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
use function WPVIP\SSO\Security\outstanding_sign_in_request;
use function WPVIP\SSO\Security\record_sign_in_request;
use function WPVIP\SSO\Security\refuse_unsolicited_response;
use function WPVIP\SSO\Security\rejects_unsolicited;
use function WPVIP\SSO\Security\response_in_response_to;
use function WPVIP\SSO\Security\start_bound_sign_in_from_forced_login;
use function WPVIP\SSO\Security\start_bound_sign_in_from_login_action;

use const WPVIP\SSO\Security\SIGN_IN_BINDING_COOKIE;
use const WPVIP\SSO\Security\SIGN_IN_REQUEST_TTL;
use const WPVIP\SSO\Store\KIND_SIGN_IN_ANSWER;

require_once dirname( __DIR__ ) . '/src/delegation.php';

class SignInBindingTest extends TestCase {

	private const IDP_SSO = 'https://idp.example.com/sso';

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
		$GLOBALS['__saml_instance']      = self::auth();
		$_COOKIE                         = [];
		$_POST                           = [];
		putenv( 'VIP_SAML_REJECT_UNSOLICITED=true' );
	}

	protected function tearDown(): void {
		foreach ( [ 'VIP_SAML_REJECT_UNSOLICITED', 'WPVIP_SSO_REJECT_UNSOLICITED', 'VIP_SAML_KILL_SWITCH' ] as $name ) {
			putenv( $name );
			unset( $_ENV[ $name ] );
		}
		unset( $GLOBALS['__wp_filters']['wpsimplesaml_force'], $GLOBALS['__wp_filters']['vip_simple_saml_config_source'], $GLOBALS['__saml_target_blog'], $GLOBALS['__wp_home_url'], $GLOBALS['__saml_redirect_url'], $GLOBALS['vip_sso_sign_in_verify'] );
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
		$GLOBALS['__saml_instance']      = false;
		$_COOKIE                         = [];
		$_POST                           = [];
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
	 * POST a Response to the verify check from a browser holding $cookie
	 * and, when the check accepted it, on to the claim as if php-saml had
	 * validated that same document (PA-vip-sso-163).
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

		// Every Set-Cookie this delivery sent (PA-vip-sso-167).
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
		// PA-vip-sso-167 (red team 0.13.0 PR-01, vector A). This helper used to require that every refusal cleared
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
		$this->assertContains( 'WPVIP\\SSO\\Security\\claim_sign_in_answer', $match[3] ?? [], 'the claim at match_user 3, after validation (PA-vip-sso-163)' );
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

		// The cookie: __Host- prefixed, HttpOnly, Secure, SameSite=None, Path=/, no Domain, ten minutes (PA-vip-sso-033).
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

		// The record: on the main site, keyed by a hash of the nonce, holding a hash of the ID (PA-vip-sso-033).
		$key  = 'vip_sso_authn_req_' . hash( 'sha256', $started['nonce'] );
		$rows = self::rows();
		$this->assertSame( time() + 600 . ':' . hash( 'sha256', $started['id'] ), $rows[ '_transient_' . $key ]['value'] );
		$this->assertEqualsWithDelta( time() + 600, (int) $rows[ '_transient_timeout_' . $key ]['value'], 2 );
		$this->assertFalse( $rows[ '_transient_' . $key ]['autoload'], 'not autoloaded' );
		$this->assertStringNotContainsString( $started['id'], (string) json_encode( $rows ), 'the ID is not stored in the clear' );
		$this->assertStringNotContainsString( $started['nonce'], (string) json_encode( $rows ), 'nor the nonce' );

		$answer = $this->deliver( self::response( $started['id'] ), $started['nonce'] );

		$this->assertNull( $answer['status'], 'accepted: upstream processes it next' );
		$this->assertSame( [], $answer['events'] );
		$this->assertNotNull( self::answered( $started['id'] ), 'consumed: a row in the replay table (PA-vip-sso-126)' );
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

	/** PA-vip-sso-021: the raw (slashed) bytes, decoded as php-saml decodes them. */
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
		// Without the cookie it is refused before any lookup (PA-vip-sso-033), so as unbound, not replayed.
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
	 * CLIENT_FOUND_ROWS hole of PA-vip-sso-040 cannot exist: INSERT IGNORE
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
	 * PA-vip-sso-126: when the store cannot say, the answer is refused with
	 * the replay's own uniform 400 and nothing distinguishes it from a replay
	 * on the wire. Since PA-vip-sso-167 no refusal clears the cookie (the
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
		// Records are keyed by the browser's nonce (PA-vip-sso-033): a nonce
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
	 * PA-vip-sso-033: one outstanding sign-in per browser nonce. A second
	 * tab reuses the nonce and its start replaces the first tab's, so the
	 * newer start wins and the older tab's Response is refused (the user
	 * starts again there). Documented in configure-identity-provider.md.
	 */
	public function test_a_second_tab_reuses_the_nonce_and_the_newer_start_wins(): void {
		$first           = $this->start( 'WPVIP\\SSO\\Security\\start_bound_sign_in_from_login_action' );
		$_COOKIE         = [ SIGN_IN_BINDING_COOKIE => $first['nonce'] ];
		$second          = $this->start( 'WPVIP\\SSO\\Security\\start_bound_sign_in_from_login_action' );
		$_COOKIE         = [ SIGN_IN_BINDING_COOKIE => 'not-a-nonce' ];
		$third           = $this->start( 'WPVIP\\SSO\\Security\\start_bound_sign_in_from_login_action' );
		$_COOKIE         = [];

		$this->assertSame( $first['nonce'], $second['nonce'], 'a well-formed nonce is reused' );
		$this->assertNotSame( $first['id'], $second['id'] );
		$this->assertNotSame( 'not-a-nonce', $third['nonce'], 'a malformed one is replaced' );
		$this->assertMatchesRegularExpression( '/\A[a-f0-9]{64}\z/', $third['nonce'] );
		$this->assert_refused( $this->deliver( self::response( $first['id'] ), $first['nonce'] ), 'unbound_request', 'the older tab', $first['id'] );
		$this->assertNull( $this->deliver( self::response( $second['id'] ), $second['nonce'] )['status'], 'the newer tab' );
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
		$this->assertSame( '/', $started['cookie']['options']['path'], 'the __Host- cookie covers the whole host, sub-site included (PA-vip-sso-033)' );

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
	 * PA-vip-sso-033 replaces the per-site /sso/ path: a __Host- cookie must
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

	// --- PA-vip-sso-033: hardening (red-team V-02, V-05) ----------------------

	/** Option names under the sign-in record prefixes that a callable read. */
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
		$this->assertSame( [], $GLOBALS['__wp_notoptions'], 'and nothing cached' );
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

			$this->assertSame( [], $GLOBALS['__wp_notoptions'], 'the miss is not cached on any site' );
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
	 * outstanding record (one value row and its timeout row), overwritten
	 * in place, instead of two rows per start.
	 */
	public function test_repeated_starts_from_one_browser_keep_one_record(): void {
		$first = $this->start( 'WPVIP\\SSO\\Security\\start_bound_sign_in_from_login_action' );
		$ids   = [ $first['id'] ];

		for ( $i = 0; $i < 4; $i++ ) {
			$_COOKIE = [ SIGN_IN_BINDING_COOKIE => $first['nonce'] ];
			$again   = $this->start( 'WPVIP\\SSO\\Security\\start_bound_sign_in_from_login_action' );
			$ids[]   = $again['id'];
			$this->assertSame( $first['nonce'], $again['nonce'] );
		}
		$_COOKIE = [];

		$key = 'vip_sso_authn_req_' . hash( 'sha256', $first['nonce'] );
		$this->assertSame( [ '_transient_timeout_' . $key, '_transient_' . $key ], array_keys( self::rows_named( 'authn_req_' ) ), 'two rows for five starts' );
		$this->assertCount( 10, self::rows_named( 'authn_id_' ), 'the index keeps one row pair per request ID, purged hourly with the rest' );
		$this->assertFalse( self::rows()[ '_transient_' . $key ]['autoload'], 'still not autoloaded' );
		$this->assertSame( hash( 'sha256', end( $ids ) ), outstanding_sign_in_request( $first['nonce'] ), 'the newest start' );

		foreach ( array_slice( $ids, 0, -1 ) as $old ) {
			$this->assert_refused( $this->deliver( self::response( $old ), $first['nonce'] ), 'unbound_request', 'superseded', $old );
		}
		$this->assertNull( $this->deliver( self::response( end( $ids ) ), $first['nonce'] )['status'] );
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
			$this->assertSame( [], $GLOBALS['__wp_notoptions'], 'made up: the miss is not cached on any site' );
			$this->assertFalse( wp_installing(), 'made up: restored' );
		}
	}

	// --- PA-vip-sso-095 Q2: the forwarding site checks too ---------------------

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
	 * PA-vip-sso-126: the forwarder's "already answered" read is advisory.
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

		$this->assertSame( [], array_filter( $GLOBALS['__wp_notoptions'] ) );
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

	// --- PA-vip-sso-095 Q1: the signed assertion names the request --------------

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
		$this->assertStringContainsString( 'PA-vip-sso-095', $chg );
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

	// --- PA-vip-sso-167, item 8 (red team 0.13.0 PR-01 / VAL-07): another site cannot end a sign-in in progress ---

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

	/** @dataProvider own_navigations */
	public function test_the_users_own_navigation_starts_a_new_sign_in_as_before( ?string $site ): void {
		$first   = $this->start( 'WPVIP\\SSO\\Security\\start_bound_sign_in_from_login_action' );
		$_COOKIE = [ SIGN_IN_BINDING_COOKIE => $first['nonce'] ];

		if ( null !== $site ) {
			$_SERVER['HTTP_SEC_FETCH_SITE'] = $site;
		}

		try {
			$second = $this->start( 'WPVIP\\SSO\\Security\\start_bound_sign_in_from_login_action' );
		} finally {
			unset( $_SERVER['HTTP_SEC_FETCH_SITE'] );
			$_COOKIE = [];
		}

		$this->assertSame( $first['nonce'], $second['nonce'] );
		$this->assertNotSame( $first['id'], $second['id'] );
		$this->assertSame( hash( 'sha256', $second['id'] ), outstanding_sign_in_request( $first['nonce'] ), 'the newer start wins, as before' );
	}

	public static function own_navigations(): array {
		return [
			'no Sec-Fetch-Site header (behaves as before)' => [ null ],
			'same-origin (the link on the page above)'      => [ 'same-origin' ],
			'none (an address typed, a bookmark)'           => [ 'none' ],
			'same-site'                                     => [ 'same-site' ],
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
		$this->assertSame( [], $GLOBALS['__wp_notoptions'], 'and no miss is ever cached' );
		$this->assertGreaterThanOrEqual( $reads, count( $GLOBALS['__wp_option_names_read'] ) );
	}

	public function test_with_the_setting_off_a_cross_site_start_is_left_to_upstream(): void {
		putenv( 'VIP_SAML_REJECT_UNSOLICITED' );

		$out = $this->cross_site_start( 'WPVIP\\SSO\\Security\\start_bound_sign_in_from_login_action' );

		$this->assertNull( $out['status'] );
		$this->assertSame( [], $out['cookies'] );
		$this->assertSame( [], self::rows() );
	}
}
