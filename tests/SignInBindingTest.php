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
 */

use PHPUnit\Framework\TestCase;

use function WPVIP\SSO\Security\binding_cookie_path;
use function WPVIP\SSO\Security\outstanding_sign_in_request;
use function WPVIP\SSO\Security\record_sign_in_request;
use function WPVIP\SSO\Security\refuse_unsolicited_response;
use function WPVIP\SSO\Security\rejects_unsolicited;
use function WPVIP\SSO\Security\response_in_response_to;
use function WPVIP\SSO\Security\start_bound_sign_in_from_forced_login;
use function WPVIP\SSO\Security\start_bound_sign_in_from_login_action;

use const WPVIP\SSO\Security\SIGN_IN_BINDING_COOKIE;
use const WPVIP\SSO\Security\SIGN_IN_REQUEST_TTL;

require_once dirname( __DIR__ ) . '/src/delegation.php';

class SignInBindingTest extends TestCase {

	private const IDP_SSO = 'https://idp.example.com/sso';

	private const REFUSED = 'The sign-in response could not be accepted. Start the login again, and contact your administrator if this keeps happening.';

	protected function setUp(): void {
		$GLOBALS['__wp_option_rows']     = [];
		$GLOBALS['__wp_cookies_set']     = [];
		$GLOBALS['__wp_redirects']       = [];
		$GLOBALS['__wp_removed_actions'] = [];
		$GLOBALS['__wp_write_calls']     = [];
		$GLOBALS['__wp_current_user_id'] = 0;
		$GLOBALS['__wp_current_blog']    = 1;
		$GLOBALS['__wp_is_multisite']    = false;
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
		$GLOBALS['__wp_option_rows']     = [];
		$GLOBALS['__wp_cookies_set']     = [];
		$GLOBALS['__wp_redirects']       = [];
		$GLOBALS['__wp_removed_actions'] = [];
		$GLOBALS['__wp_current_user_id'] = 0;
		$GLOBALS['__wp_current_blog']    = 1;
		$GLOBALS['__wp_is_multisite']    = false;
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
	 * POST a Response to the verify check from a browser holding $cookie.
	 *
	 * @return array{status: ?int, message: string, events: array}
	 */
	private function deliver( string $saml_response, ?string $cookie ): array {
		$_POST   = [ 'SAMLResponse' => $saml_response ];
		$_COOKIE = null === $cookie ? [] : [ SIGN_IN_BINDING_COOKIE => $cookie ];
		$out     = [ 'status' => null, 'message' => '' ];

		$log = self::audit_log_of( function () use ( &$out ) {
			try {
				refuse_unsolicited_response();
			} catch ( RuntimeException $e ) {
				$out['status']  = $e->getCode();
				$out['message'] = $e->getMessage();
			}
		} );

		$_POST   = [];
		$_COOKIE = [];

		preg_match_all( '/vip-sso audit (\{.*\})/', $log, $m );
		$out['events'] = array_map( static fn( $line ) => json_decode( $line, true ), $m[1] );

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
		$last = end( $GLOBALS['__wp_cookies_set'] );
		$this->assertSame( SIGN_IN_BINDING_COOKIE, $last['name'] ?? null, $why . ': the binding cookie is cleared' );
		$this->assertSame( '', $last['value'] );
	}

	private static function rows( int $blog = 1 ): array {
		return $GLOBALS['__wp_option_rows'][ $blog ] ?? [];
	}

	private static function answered_row( string $id ): string {
		return '_transient_vip_sso_authn_used_' . md5( $id );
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
		} finally {
			$GLOBALS['__wp_filters'] = $filters;
		}

		$this->assertContains( 'WPVIP\\SSO\\Security\\refuse_unsolicited_response', $verify[2] ?? [], 'verify check at 2, after the screen at 1' );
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

		// The cookie: HttpOnly, Secure, SameSite=None, this site's /sso/ path, ten minutes.
		$options = $started['cookie']['options'];
		$this->assertSame( SIGN_IN_BINDING_COOKIE, $started['cookie']['name'] );
		$this->assertTrue( $options['httponly'] );
		$this->assertTrue( $options['secure'] );
		$this->assertSame( 'None', $options['samesite'] );
		$this->assertSame( '/sso/', $options['path'] );
		$this->assertEqualsWithDelta( time() + 600, $options['expires'], 2 );
		$this->assertSame( 600, SIGN_IN_REQUEST_TTL );

		// The record: on the main site, keyed by a hash of the ID, holding a hash of the nonce.
		$key  = 'vip_sso_authn_req_' . md5( $started['id'] );
		$rows = self::rows();
		$this->assertSame( time() + 600 . ':' . hash( 'sha256', $started['nonce'] ), $rows[ '_transient_' . $key ]['value'] );
		$this->assertEqualsWithDelta( time() + 600, (int) $rows[ '_transient_timeout_' . $key ]['value'], 2 );
		$this->assertFalse( $rows[ '_transient_' . $key ]['autoload'], 'not autoloaded' );
		$this->assertStringNotContainsString( $started['id'], (string) json_encode( $rows ), 'the ID is not stored in the clear' );
		$this->assertStringNotContainsString( $started['nonce'], (string) json_encode( $rows ), 'nor the nonce' );

		$answer = $this->deliver( self::response( $started['id'] ), $started['nonce'] );

		$this->assertNull( $answer['status'], 'accepted: upstream processes it next' );
		$this->assertSame( [], $answer['events'] );
		$this->assertSame( '1', self::rows()[ self::answered_row( $started['id'] ) ]['value'], 'consumed' );
		$this->assertSame( '', end( $GLOBALS['__wp_cookies_set'] )['value'], 'the cookie is cleared on the answer' );
	}

	public function test_a_forced_sign_in_from_wp_login_is_bound_and_answered(): void {
		add_filter( 'wpsimplesaml_force', '__return_true', 20 );

		$started = $this->start( 'WPVIP\\SSO\\Security\\start_bound_sign_in_from_forced_login' );

		$this->assertStringStartsWith( self::IDP_SSO . '?SAMLRequest=', $started['url'] );
		$this->assertNotNull( outstanding_sign_in_request( $started['id'] ) );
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
		$GLOBALS['__wp_option_rows'][1][ '_transient_vip_sso_authn_req_' . md5( '_old' ) ]['value'] = ( time() - 1 ) . ':' . hash( 'sha256', $nonce );
		$rows = self::rows();

		$this->assert_refused( $this->deliver( self::response( '_old' ), $nonce ), 'unknown_request', 'expired', '_old' );
		$this->assertSame( $rows, self::rows(), 'nothing claimed' );
		$this->assertFalse( record_sign_in_request( '', 'x' ), 'nothing to record without an ID' );
	}

	public function test_a_second_response_to_an_answered_request_is_refused_as_replayed(): void {
		$started = $this->start( 'WPVIP\\SSO\\Security\\start_bound_sign_in_from_login_action' );
		$this->assertNull( $this->deliver( self::response( $started['id'], '_resp-1' ), $started['nonce'] )['status'] );

		$this->assert_refused( $this->deliver( self::response( $started['id'], '_resp-1' ), $started['nonce'] ), 'replayed', 'the same response, cookie kept', $started['id'] );
		$this->assert_refused( $this->deliver( self::response( $started['id'], '_resp-2' ), null ), 'replayed', 'another response to it, cookie gone', $started['id'] );
	}

	/**
	 * Of several copies, one is answered. The claim itself is add_option()
	 * through add_replay_row(), the atomic insert the assertion replay store
	 * uses (ReplayEvictionTest), so concurrent copies race on the database's
	 * unique option_name, not on a read.
	 */
	public function test_only_one_copy_is_answered(): void {
		$started = $this->start( 'WPVIP\\SSO\\Security\\start_bound_sign_in_from_login_action' );

		$copies = [];
		foreach ( [ 1, 2, 3 ] as $copy ) {
			$copies[] = $this->deliver( self::response( $started['id'] ), $started['nonce'] )['status'];
		}

		$this->assertSame( [ null, 400, 400 ], $copies );
		$this->assertSame( [ '_transient_timeout_vip_sso_authn_used_' . md5( $started['id'] ), self::answered_row( $started['id'] ) ], array_values( array_filter( array_keys( self::rows() ), static fn( $k ) => false !== strpos( $k, 'authn_used_' ) ) ), 'timeout row first, then the claim' );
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
		$this->assert_refused( $this->deliver( self::response( $attacker['id'] ), str_repeat( 'c', 64 ) ), 'unbound_request', 'victim holds another nonce', $attacker['id'] );
		$this->assert_refused( $this->deliver( self::response( $attacker['id'] ), hash( 'sha256', $attacker['nonce'] ) ), 'unbound_request', 'the stored hash is not the nonce', $attacker['id'] );
		$this->assertSame( $rows, self::rows(), 'a refusal claims nothing' );

		// The browser that started it still can.
		$this->assertNull( $this->deliver( self::response( $attacker['id'] ), $attacker['nonce'] )['status'] );
	}

	public function test_a_second_tab_keeps_the_first_tabs_binding(): void {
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
		$this->assertNull( $this->deliver( self::response( $first['id'] ), $first['nonce'] )['status'] );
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
		$this->assertCount( 2, self::rows( 1 ), 'the record is on the main site' );
		$this->assertSame( [], self::rows( 2 ) );
		$this->assertSame( '/sub/sso/', $started['cookie']['options']['path'], 'a subdirectory site scopes the cookie to its own /sso/' );

		// The main site's ACS receives it and forwards it: no check, no claim there.
		$GLOBALS['__wp_current_blog'] = 1;
		$GLOBALS['__wp_home_url']     = 'https://example.com';
		$GLOBALS['__saml_target_blog'] = 2;
		$GLOBALS['__wp_cookies_set']  = [];
		$this->assertNull( $this->deliver( self::response( $started['id'] ), null )['status'], 'forwarding is not refused' );
		$this->assertSame( [], $GLOBALS['__wp_cookies_set'], 'and touches no cookie' );
		$this->assertArrayNotHasKey( self::answered_row( $started['id'] ), self::rows( 1 ) );

		// The sub-site consumes it.
		$GLOBALS['__wp_current_blog'] = 2;
		$GLOBALS['__wp_home_url']     = 'https://example.com/sub';
		unset( $GLOBALS['__saml_target_blog'] );
		$this->assertNull( $this->deliver( self::response( $started['id'] ), $started['nonce'] )['status'] );
		$this->assertArrayHasKey( self::answered_row( $started['id'] ), self::rows( 1 ), 'consumed on the main site' );
		$this->assertSame( [], self::rows( 2 ) );

		// Another site of the network sees it answered.
		$GLOBALS['__wp_current_blog'] = 3;
		$this->assert_refused( $this->deliver( self::response( $started['id'] ), $started['nonce'] ), 'replayed', 'network-wide', $started['id'] );
	}

	public function test_the_cookie_path_follows_the_site(): void {
		$this->assertSame( '/sso/', binding_cookie_path() );
		$GLOBALS['__wp_home_url'] = 'https://example.com/en';
		$this->assertSame( '/en/sso/', binding_cookie_path() );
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
}
