<?php
/**
 * A sign-in start past the ceiling is bound by a signed token
 * in the binding cookie instead of option rows (src/sign-in-binding.php,
 * start_cookie_bound_sign_in(), open_sign_in_token(), sign_in_token_problem()).
 *
 * Real php-saml Auth objects build the AuthnRequests. A start reaches the
 * token path by a ceiling count seeded past SIGN_IN_STARTS_PER_WINDOW, as a
 * flood from many addresses would leave it. deliver() runs the verify check
 * and, for a Response it accepted, the claim with a stand-in for the php-saml
 * instance that validated the same document (as tests/SignInBindingTest.php
 * does). Tokens a test makes itself (mint()) follow the format in the plan
 * (0.14.0 plan section 3.3), so the parser is checked against the spec and not
 * only against its own issuer.
 */

use PHPUnit\Framework\TestCase;

use function WPVIP\SSO\Security\accepted_sign_in_request;
use function WPVIP\SSO\Security\claim_sign_in_answer;
use function WPVIP\SSO\Security\held_binding_nonce;
use function WPVIP\SSO\Security\open_sign_in_token;
use function WPVIP\SSO\Security\outstanding_sign_in_request;
use function WPVIP\SSO\Security\refuse_unsolicited_response;
use function WPVIP\SSO\Security\sign_in_reuse_context;

use const WPVIP\SSO\Security\SIGN_IN_BINDING_COOKIE;
use const WPVIP\SSO\Security\SIGN_IN_RATE_GROUP;
use const WPVIP\SSO\Security\SIGN_IN_REQUEST_TTL;
use const WPVIP\SSO\Security\SIGN_IN_STARTS_PER_WINDOW;
use const WPVIP\SSO\Security\SIGN_IN_STARTS_WINDOW;
use const WPVIP\SSO\Store\KIND_SIGN_IN_ANSWER;

require_once dirname( __DIR__ ) . '/src/delegation.php';

class SignInCookieBindingTest extends TestCase {

	private const IDP_SSO = 'https://idp.example.com/sso';
	private const LOGIN   = 'WPVIP\\SSO\\Security\\start_bound_sign_in_from_login_action';
	private const FORCED  = 'WPVIP\\SSO\\Security\\start_bound_sign_in_from_forced_login';
	private const REFUSED = 'The sign-in response could not be accepted. Start the login again, and contact your administrator if this keeps happening.';

	protected function setUp(): void {
		$GLOBALS['wpdb']->reset();
		$GLOBALS['__wp_cron']              = [];
		$GLOBALS['__wp_option_rows']       = [];
		$GLOBALS['__wp_cookies_set']       = [];
		$GLOBALS['__wp_redirects']         = [];
		$GLOBALS['__wp_removed_actions']   = [];
		$GLOBALS['__wp_write_calls']       = [];
		$GLOBALS['__wp_current_user_id']   = 0;
		$GLOBALS['__wp_current_blog']      = 1;
		$GLOBALS['__wp_is_multisite']      = false;
		$GLOBALS['__wp_notoptions']        = [];
		$GLOBALS['__wp_option_names_read'] = [];
		$GLOBALS['__wp_object_cache']      = [];
		$GLOBALS['__wp_cache_gets']        = [];
		$GLOBALS['__wp_cache_incrs']       = [];
		$GLOBALS['__wp_cache_decrs']       = [];
		$GLOBALS['__wp_cache_sets']        = [];
		$GLOBALS['__saml_instance']        = self::auth();
		$_COOKIE                           = [];
		$_POST                             = [];
		$_REQUEST                          = [];
		$_SERVER['REMOTE_ADDR']            = '192.0.2.10';
		putenv( 'VIP_SAML_REJECT_UNSOLICITED=true' );

		// The reuse of an outstanding request is off by default since 0.15.0 (D-R1). This class's
		// cookie-bound starts were written with it on (the row path's reuse comes first); keep that, as an
		// operator's opt-in. The default itself is pinned in RequestsEveryIdpAcceptTest.
		add_filter( 'vip_sso_reuse_sign_in_start', '__return_true' );
	}

	protected function tearDown(): void {
		putenv( 'VIP_SAML_REJECT_UNSOLICITED' );
		unset( $_ENV['VIP_SAML_REJECT_UNSOLICITED'] );
		unset( $GLOBALS['__wp_filters']['wpsimplesaml_force'], $GLOBALS['__wp_filters']['wpsimplesaml_network_activated'], $GLOBALS['__wp_filters']['vip_sso_reuse_sign_in_start'], $GLOBALS['__saml_target_blog'], $GLOBALS['__wp_home_url'], $GLOBALS['__saml_redirect_url'], $GLOBALS['vip_sso_sign_in_verify'], $GLOBALS['__wp_salt'], $GLOBALS['__wp_cache_global_groups'][ SIGN_IN_RATE_GROUP ], $GLOBALS['__wp_setcookie_fails'] );
		$GLOBALS['wpdb']->reset();
		$GLOBALS['__wp_option_rows']       = [];
		$GLOBALS['__wp_cookies_set']       = [];
		$GLOBALS['__wp_redirects']         = [];
		$GLOBALS['__wp_current_user_id']   = 0;
		$GLOBALS['__wp_current_blog']      = 1;
		$GLOBALS['__wp_is_multisite']      = false;
		$GLOBALS['__wp_notoptions']        = [];
		$GLOBALS['__wp_option_names_read'] = [];
		$GLOBALS['__wp_object_cache']      = [];
		$GLOBALS['__saml_instance']        = false;
		$_COOKIE                           = [];
		$_POST                             = [];
		$_REQUEST                          = [];
		unset( $_SERVER['REMOTE_ADDR'], $_SERVER['HTTP_SEC_FETCH_SITE'] );
	}

	// --- helpers ------------------------------------------------------------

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

	/** A real Auth, strict like production; $sp_extra and $security change the SP and security settings. */
	private static function auth( array $sp_extra = [], array $security = [], string $path = '' ): \OneLogin\Saml2\Auth {
		return new \OneLogin\Saml2\Auth( self::settings( $sp_extra, $security, $path ) );
	}

	/** The php-saml settings auth() builds an Auth from. */
	private static function settings( array $sp_extra = [], array $security = [], string $path = '' ): array {
		[ , $cert ] = self::keypair();
		$base       = 'https://example.com/' . ( '' === $path ? '' : $path . '/' );

		return [
			'strict'   => true,
			'sp'       => array_merge( [ 'entityId' => $base, 'assertionConsumerService' => [ 'url' => $base . 'sso/verify/' ] ], $sp_extra ),
			'idp'      => [ 'entityId' => 'https://idp.example.com', 'singleSignOnService' => [ 'url' => self::IDP_SSO ], 'x509cert' => $cert ],
			'security' => $security,
		];
	}

	private static function response( ?string $in_response_to ): string {
		$answers = null === $in_response_to ? '' : ' InResponseTo="' . $in_response_to . '"';

		return base64_encode( '<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_resp" Version="2.0" IssueInstant="' . gmdate( 'Y-m-d\TH:i:s\Z' ) . '"' . $answers . ' Destination="https://example.com/sso/verify/"><saml:Issuer>https://idp.example.com</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status></samlp:Response>' );
	}

	/** Fill the ceiling of this test's options table, in this window and the next. */
	private static function fill_ceiling(): void {
		$GLOBALS['__wp_cache_global_groups'][ SIGN_IN_RATE_GROUP ] = true;
		$table = $GLOBALS['__wp_is_multisite'] ? 'network 1' : 'site';

		foreach ( [ 0, 1 ] as $offset ) {
			$key = hash( 'sha256', 'starts|' . $table . '|ceiling|' . ( (int) floor( time() / SIGN_IN_STARTS_WINDOW ) + $offset ) );

			$GLOBALS['__wp_object_cache'][0][ SIGN_IN_RATE_GROUP ][ $key ] = SIGN_IN_STARTS_PER_WINDOW;
		}
	}

	/**
	 * Run a sign-in start. Returns where it ended: the URL it redirected to, the HTTP status of a refusal page and its
	 * text, the cookies it set, and the ID php-saml built (empty when it built none).
	 *
	 * @return array{url: string, status: ?int, message: string, cookies: array, id: string}
	 */
	private function run_start( string $start = self::LOGIN ): array {
		$sent   = count( $GLOBALS['__wp_cookies_set'] );
		$before = (string) $GLOBALS['__saml_instance']->getLastRequestID();
		$out    = [ 'url' => '', 'status' => null, 'message' => '' ];

		try {
			$start();
			$this->fail( 'the sign-in start neither redirected nor refused' );
		} catch ( RuntimeException $e ) {
			if ( 0 === strpos( $e->getMessage(), 'redirect:' ) ) {
				$out['url'] = substr( $e->getMessage(), 9 );
			} else {
				$out['status']  = $e->getCode();
				$out['message'] = $e->getMessage();
			}
		}

		$built          = (string) $GLOBALS['__saml_instance']->getLastRequestID();
		$out['cookies'] = array_slice( $GLOBALS['__wp_cookies_set'], $sent );
		$out['id']      = $built !== $before ? $built : '';

		return $out;
	}

	/** A start past the ceiling: returns run_start() with the token it set. */
	private function start_past_ceiling( string $start = self::LOGIN ): array {
		self::fill_ceiling();
		$_COOKIE = [];
		$started = $this->run_start( $start );

		$this->assertNull( $started['status'], 'past the ceiling the start is not refused' );
		$this->assertCount( 1, $started['cookies'] );

		$started['token'] = (string) $started['cookies'][0]['value'];

		return $started;
	}

	/**
	 * POST a Response from a browser holding $cookie: the verify check, then, when it accepted, the claim as if
	 * php-saml had validated that document. `reads` counts every option read and statement the verify check made.
	 *
	 * @return array{status: ?int, message: string, events: array, cookies: array, reads: int}
	 */
	private function deliver( string $saml_response, ?string $cookie ): array {
		$_POST   = [ 'SAMLResponse' => $saml_response ];
		$_COOKIE = null === $cookie ? [] : [ SIGN_IN_BINDING_COOKIE => $cookie ];
		$out     = [ 'status' => null, 'message' => '', 'reads' => null ];
		$sent    = count( $GLOBALS['__wp_cookies_set'] );

		$log = self::audit_log_of( function () use ( &$out, $saml_response ) {
			$instance                          = $GLOBALS['__saml_instance'];
			$GLOBALS['__wp_option_names_read'] = [];
			$queries                           = count( $GLOBALS['wpdb']->queries );

			try {
				try {
					refuse_unsolicited_response();
				} finally {
					// The multi-IdP registry (0.18.0) reads three fixed-name options on a
					// refusal to name the IdP in the audit line. None is keyed by anything
					// the request sent, so they cannot grow with attacker input; every
					// other option read and every statement still counts.
					$registry     = [ 'vip_simple_saml_settings', 'sso_idp_metadata', 'vip_sso_idps' ];
					$out['reads'] = count( array_diff( $GLOBALS['__wp_option_names_read'], $registry ) ) + count( $GLOBALS['wpdb']->queries ) - $queries;
				}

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

		$out['events']  = self::events_in( $log );
		$out['cookies'] = array_slice( $GLOBALS['__wp_cookies_set'], $sent );

		return $out;
	}

	/** A stand-in for the php-saml instance after processResponse(): the claim reads only these. */
	private static function validated( string $xml ): object {
		return new class( $xml ) {
			public function __construct( private string $xml ) {}

			public function getLastResponseXML(): string {
				return $this->xml;
			}
		};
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

	private static function events_in( string $log ): array {
		preg_match_all( '/vip-sso audit (\{.*\})/', $log, $m );

		return array_map( static fn( $line ) => json_decode( $line, true ), $m[1] );
	}

	/** Refused with the uniform 400, one audit line with $reason, no cookie touched and no read before the refusal. */
	private function assert_refused( array $result, string $reason, string $why ): void {
		$this->assertSame( 400, $result['status'], $why . ': HTTP 400' );
		$this->assertSame( self::REFUSED, $result['message'], $why . ': the uniform message' );
		$this->assertSame( 'sign_in_response_refused', $result['events'][0]['event'] ?? null, $why );
		$this->assertSame( $reason, $result['events'][0]['reason'] ?? null, $why . ': the reason' );
		$this->assertCount( 1, $result['events'], $why . ': one line' );
		$this->assertSame( [], $result['cookies'], $why . ': the cookie is left as it was' );
		$this->assertSame( 0, $result['reads'], $why . ': no database read before the refusal' );
	}

	private static function b64url( string $bytes ): string {
		return rtrim( strtr( base64_encode( $bytes ), '+/', '-_' ), '=' );
	}

	/**
	 * A token as the plan specifies it, made by the test: `v1.` base64url( issued (N) . expires (N) . SHA-256 of the
	 * labelled context . SHA-256 of the request ID ) `.` base64url( HMAC-SHA-256( `v1.<payload>`, key ) ), the key
	 * being HMAC-SHA-256 of `vip-sso sign-in cookie key v1` under wp_salt( 'auth' ). The plan's payload carried the
	 * request ID itself; red team 0.14.0 VAL-I1 replaced it with its hash. $raw_id mints that earlier form.
	 */
	private static function mint( string $id, int $issued, string $context, ?string $salt = null, ?int $expires = null, bool $raw_id = false ): string {
		$key    = hash_hmac( 'sha256', 'vip-sso sign-in cookie key v1', $salt ?? wp_salt( 'auth' ), true );
		$signed = 'v1.' . self::b64url( pack( 'NN', $issued, $expires ?? $issued + SIGN_IN_REQUEST_TTL ) . hash( 'sha256', "vip-sso sign-in token context v1\n" . $context, true ) . ( $raw_id ? $id : hash( 'sha256', $id, true ) ) );

		return $signed . '.' . self::b64url( hash_hmac( 'sha256', $signed, $key, true ) );
	}

	private static function rows( int $blog = 1 ): array {
		return $GLOBALS['__wp_option_rows'][ $blog ] ?? [];
	}

	// --- the start ----------------------------------------------------------

	/**
	 * Past the ceiling a start is sent to the identity provider with a token in the __Host- cookie: no row, no
	 * option or other database write, no statement, one hourly line, the forwarding window flag in the object cache.
	 * Red on faa6940: the 429 page.
	 *
	 * @dataProvider starts
	 */
	public function test_a_start_past_the_ceiling_is_cookie_bound_and_writes_nothing( string $start, bool $forced ): void {
		if ( $forced ) {
			add_filter( 'wpsimplesaml_force', '__return_true' );
			add_action( 'wp_authenticate', 'HumanMade\\SimpleSaml\\authenticate_with_sso' );
		}

		$GLOBALS['__wp_write_calls'] = [];
		$log                         = self::audit_log_of( function () use ( &$started, $start ) {
			$started = $this->start_past_ceiling( $start );
		} );

		$this->assertStringStartsWith( self::IDP_SSO . '?SAMLRequest=', $started['url'] );
		$this->assertNotSame( '', $started['id'], 'php-saml built the request' );
		$this->assertMatchesRegularExpression( '/\Av1\.[A-Za-z0-9_-]{96}\.[A-Za-z0-9_-]{43}\z/', $started['token'] );
		$this->assertSame( 143, strlen( $started['token'] ), '143 bytes whatever the request ID' );
		$this->assertSame( SIGN_IN_BINDING_COOKIE, $started['cookies'][0]['name'], 'the same __Host- cookie' );
		$this->assertSame( [ 'path' => '/', 'secure' => true, 'httponly' => true, 'samesite' => 'None' ], array_diff_key( $started['cookies'][0]['options'], [ 'expires' => 1 ] ) );
		$this->assertEqualsWithDelta( time() + SIGN_IN_REQUEST_TTL, $started['cookies'][0]['options']['expires'], 2 );
		$this->assertSame( [], self::rows(), 'no row' );
		$this->assertSame( [], $GLOBALS['__wp_write_calls'], 'no write of any kind' );
		$this->assertSame( [], $GLOBALS['wpdb']->queries, 'no statement' );
		$this->assertSame( [ [ 'event' => 'sign_in_start_cookie_bound', 'site_id' => 1 ] ], self::events_in( $log ) );
		$this->assertStringNotContainsString( $started['id'], $log, 'nothing from the token in the line' );

		$flag = $GLOBALS['__wp_object_cache'][0][ SIGN_IN_RATE_GROUP ][ hash( 'sha256', 'cookie_bound_until|site' ) ] ?? null;
		$this->assertEqualsWithDelta( time() + SIGN_IN_REQUEST_TTL, $flag, 2, 'the forwarding window flag, global group' );

		$token = open_sign_in_token( $started['token'] );
		$this->assertSame( hash( 'sha256', $started['id'], true ), $token['id_hash'] );
		$this->assertSame( SIGN_IN_REQUEST_TTL, $token['expires'] - $token['issued'] );
		$this->assertSame( self::mint( $started['id'], $token['issued'], sign_in_reuse_context( $GLOBALS['__saml_instance'] ) ), $started['token'], 'the format of the plan, byte for byte' );
	}

	public static function starts(): array {
		return [
			'the /sso/login action'  => [ self::LOGIN, false ],
			'forced SSO at wp-login' => [ self::FORCED, true ],
		];
	}

	/**
	 * Red team 0.14.0 VAL-I1: the token carries SHA-256 of the request ID, never the ID. Nothing in the cookie value,
	 * raw or decoded, holds the ID, and the token is the same length for a long ID as for a short one. A token in the
	 * plan's first form, the ID in the clear under a valid MAC, does not parse. Red on e16c346: the decoded payload
	 * ended with the request ID, and the clear-ID form was accepted.
	 */
	public function test_the_token_never_carries_the_request_id_in_the_clear(): void {
		$started = $this->start_past_ceiling();
		[ , $payload ] = explode( '.', $started['token'] );
		$decoded = (string) base64_decode( strtr( $payload, '-_', '+/' ) );

		$this->assertStringNotContainsString( $started['id'], $started['token'] );
		$this->assertStringNotContainsString( $started['id'], $decoded, 'not in the decoded payload' );
		$this->assertSame( hash( 'sha256', $started['id'], true ), substr( $decoded, 40 ), 'its SHA-256 instead' );
		$this->assertSame( 72, strlen( $decoded ) );

		$context = sign_in_reuse_context( $GLOBALS['__saml_instance'] );
		$long    = '_' . str_repeat( 'x', 127 );
		$this->assertSame( strlen( $started['token'] ), strlen( self::mint( $long, time(), $context ) ), 'one length for every ID' );
		$this->assertNull( $this->deliver( self::response( $long ), self::mint( $long, time(), $context ) )['status'], 'a 128-character ID binds' );

		$clear = self::mint( $started['id'], time(), $context, null, null, true );
		$this->assertNull( open_sign_in_token( $clear ), 'the clear-ID form does not parse' );
		$this->assert_refused( $this->deliver( self::response( $started['id'] ), $clear ), 'unbound_request', 'the clear-ID form' );
		$this->assertNull( $this->deliver( self::response( $started['id'] ), $started['token'] )['status'], 'the genuine token signs in' );
	}

	/**
	 * Past the ceiling, a start that cannot make its token or cannot set its cookie fails closed to the ceiling's 429
	 * page (human review 0.14.0 Q9, coverage gap): no sign-in context, no key (an empty auth salt), a request ID a
	 * token may not carry, and setcookie() failing (as once headers were sent). Each: the site's text, no cookie, no
	 * row, no write, no forwarding window, and the hourly `sign_in_start_capped` line with `cap` `ceiling`, never the
	 * cookie-bound one. Red on e16c346 for the last two: an empty salt made a key anybody can compute and issued the
	 * token, and a failed setcookie() still opened the window and redirected to the identity provider with no
	 * cookie. The first two were already fail-closed and had no test.
	 *
	 * @dataProvider unmakeable_tokens
	 */
	public function test_a_start_past_the_ceiling_that_cannot_bind_gets_the_ceiling_429( string $case ): void {
		$settings = self::settings();

		switch ( $case ) {
			case 'no context':
				$GLOBALS['__saml_instance'] = new class( $settings ) extends \OneLogin\Saml2\Auth {
					public function getSettings() {
						throw new \RuntimeException( 'no settings for this start' );
					}
				};
				break;
			case 'no key':
				$GLOBALS['__wp_salt']['auth'] = '';
				break;
			case 'no token':
				$GLOBALS['__saml_instance'] = new class( $settings ) extends \OneLogin\Saml2\Auth {
					public function getLastRequestID() {
						return '1 not an NCName';
					}
				};
				break;
			case 'cookie not set':
				$GLOBALS['__wp_setcookie_fails'] = true;
				break;
		}

		self::fill_ceiling();
		$GLOBALS['__wp_write_calls'] = [];
		$log                         = self::audit_log_of( function () use ( &$out ) {
			$out = $this->run_start();
		} );
		unset( $GLOBALS['__wp_setcookie_fails'] );

		$this->assertSame( 429, $out['status'], $case );
		$this->assertStringContainsString( 'Too many sign-ins are starting on this site right now.', $out['message'], $case );
		$this->assertSame( [], $out['cookies'], "$case: no cookie" );
		$this->assertSame( [], $GLOBALS['__wp_redirects'], "$case: not sent to the identity provider" );
		$this->assertSame( [], self::rows(), "$case: no row" );
		$this->assertSame( [], $GLOBALS['__wp_write_calls'], "$case: no write" );
		$this->assertArrayNotHasKey( hash( 'sha256', 'cookie_bound_until|site' ), $GLOBALS['__wp_object_cache'][0][ SIGN_IN_RATE_GROUP ] ?? [], "$case: no forwarding window" );
		$this->assertSame( [ [ 'event' => 'sign_in_start_capped', 'site_id' => 1, 'cap' => 'ceiling' ] ], self::events_in( $log ), "$case: the ceiling line" );
	}

	public static function unmakeable_tokens(): array {
		return [
			'no sign-in context' => [ 'no context' ],
			'no key'             => [ 'no key' ],
			'no token'           => [ 'no token' ],
			'cookie not set'     => [ 'cookie not set' ],
		];
	}

	/** The per-client 429 still applies past the ceiling, and its line is unchanged. */
	public function test_the_client_budget_still_refuses_past_the_ceiling(): void {
		self::fill_ceiling();
		$table = 'site';
		$key   = hash( 'sha256', 'starts|' . $table . '|client|192.0.2.10|' . (int) floor( time() / SIGN_IN_STARTS_WINDOW ) );
		$GLOBALS['__wp_object_cache'][0][ SIGN_IN_RATE_GROUP ][ $key ] = 120;

		$capped = $this->run_start();

		$this->assertSame( 429, $capped['status'] );
		$this->assertStringContainsString( 'from your network', $capped['message'] );
		$this->assertSame( [], $capped['cookies'] );
		$this->assertSame( '', $capped['id'], 'nothing built' );
	}

	// --- verify ---------------------------------------------------------------

	/** The answer to a cookie-bound start is accepted once, claimed, and clears the cookie; no read before the claim. */
	public function test_a_cookie_bound_sign_in_is_accepted_and_claimed_once(): void {
		$started = $this->start_past_ceiling();
		$queries = count( $GLOBALS['wpdb']->queries );

		$result = $this->deliver( self::response( $started['id'] ), $started['token'] );

		$this->assertNull( $result['status'], 'accepted' );
		$this->assertSame( [], $result['events'] );
		$this->assertSame( 0, $result['reads'], 'no option read or statement before the claim' );
		$this->assertNotNull( $GLOBALS['wpdb']->replay_row( KIND_SIGN_IN_ANSWER, $started['id'] ), 'the one-time claim' );
		$this->assertGreaterThan( $queries, count( $GLOBALS['wpdb']->queries ), 'the claim is the first statement' );
		$this->assertCount( 1, $result['cookies'] );
		$this->assertSame( '', $result['cookies'][0]['value'], 'the answer clears the cookie' );

		// The same token and answer again: the claim refuses it.
		$again = $this->deliver( self::response( $started['id'] ), $started['token'] );

		$this->assertSame( 400, $again['status'] );
		$this->assertSame( 'replayed', $again['events'][0]['reason'] ?? null );
	}

	/** A tampered payload or MAC, or any byte that is not exactly the format, is `unbound_request` with no read. */
	public function test_a_tampered_or_malformed_token_is_refused_before_anything_is_read(): void {
		$started = $this->start_past_ceiling();
		[ $v, $payload, $mac ] = explode( '.', $started['token'] );

		$flip = static function ( string $text, int $at ): string {
			$text[ $at ] = 'A' === $text[ $at ] ? 'B' : 'A';
			return $text;
		};

		// The same 32 bytes with a nonzero unused low bit in the last character: decodes, but is not the one encoding.
		$alphabet      = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
		$non_canonical = substr( $mac, 0, 42 ) . $alphabet[ strpos( $alphabet, substr( $mac, -1 ) ) ^ 1 ];
		$this->assertSame( base64_decode( strtr( $mac, '-_', '+/' ) . '=' ), base64_decode( strtr( $non_canonical, '-_', '+/' ) . '=' ), 'control: the same bytes' );

		// A payload naming another request, re-encoded canonically, under the old MAC.
		$raw          = (string) base64_decode( strtr( $payload, '-_', '+/' ) );
		$other_id     = 'ONELOGIN_' . str_repeat( 'f', 40 );
		$swapped      = 'v1.' . self::b64url( substr( $raw, 0, 40 ) . hash( 'sha256', $other_id, true ) ) . '.' . $mac;
		$later_expiry = 'v1.' . self::b64url( pack( 'NN', time(), time() + 86400 ) . substr( $raw, 8 ) ) . '.' . $mac;

		$cases = [
			'payload byte changed'        => [ "$v." . $flip( $payload, 10 ) . ".$mac", $started['id'] ],
			'MAC byte changed'            => [ "$v.$payload." . $flip( $mac, 5 ), $started['id'] ],
			'payload for another request' => [ $swapped, $other_id ],
			'expiry moved'                => [ $later_expiry, $started['id'] ],
			'version v2'                  => [ "v2.$payload.$mac", $started['id'] ],
			'no version'                  => [ "$payload.$mac", $started['id'] ],
			'padding added'               => [ "$v.$payload.$mac=", $started['id'] ],
			'standard base64 alphabet'    => [ "$v." . substr( $payload, 0, 20 ) . '+' . substr( $payload, 21 ) . ".$mac", $started['id'] ],
			'MAC truncated'               => [ "$v.$payload." . substr( $mac, 0, 42 ), $started['id'] ],
			'MAC not canonical'           => [ "$v.$payload.$non_canonical", $started['id'] ],
			'trailing newline'            => [ $started['token'] . "\n", $started['id'] ],
			'extra segment'               => [ $started['token'] . '.x', $started['id'] ],
			'oversize'                    => [ "$v." . str_repeat( 'A', 400 ) . ".$mac", $started['id'] ],
			'empty'                       => [ '', $started['id'] ],
		];

		foreach ( $cases as $label => [ $cookie, $irt ] ) {
			$this->assertNull( open_sign_in_token( $cookie ), "$label: does not parse" );
			$this->assert_refused( $this->deliver( self::response( $irt ), $cookie ), 'unbound_request', $label );
		}

		$this->assertNull( $GLOBALS['wpdb']->replay_row( KIND_SIGN_IN_ANSWER, $started['id'] ), 'nothing claimed' );
		$this->assertNull( $this->deliver( self::response( $started['id'] ), $started['token'] )['status'], 'the genuine token still signs in' );
	}

	/** An expired token is `unknown_request`, with no read. */
	public function test_an_expired_token_is_refused(): void {
		$context = sign_in_reuse_context( $GLOBALS['__saml_instance'] );
		$id      = 'ONELOGIN_' . str_repeat( 'a', 40 );

		$this->assertNotNull( open_sign_in_token( self::mint( $id, time() - SIGN_IN_REQUEST_TTL + 5, $context ) ), 'control: well formed' );
		$this->assertNull( $this->deliver( self::response( $id ), self::mint( $id, time() - SIGN_IN_REQUEST_TTL + 5, $context ) )['status'], 'control: five seconds left' );

		$this->assert_refused( $this->deliver( self::response( $id ), self::mint( $id, time() - SIGN_IN_REQUEST_TTL, $context ) ), 'unknown_request', 'expired now' );
		$this->assert_refused( $this->deliver( self::response( $id ), self::mint( $id, time() - 3600, $context ) ), 'unknown_request', 'expired an hour ago' );

		// A MAC'd token whose life is not SIGN_IN_REQUEST_TTL is not one this plugin issues.
		$this->assert_refused( $this->deliver( self::response( $id ), self::mint( $id, time(), $context, null, time() + 86400 ) ), 'unbound_request', 'a day-long life' );
	}

	/**
	 * The exact-600 rule at its edges (human review 0.14.0, coverage gap): a MAC'd token whose life is 599 or 601
	 * seconds does not parse and is `unbound_request` with no read; exactly SIGN_IN_REQUEST_TTL (600) signs in. Not
	 * a fix: the rule was only proven against a day-long life. Green on 66f77f5 (on e16c346 mint() makes the later
	 * hashed-ID form, which that code cannot open).
	 */
	public function test_a_token_life_of_599_or_601_seconds_is_refused_and_600_accepted(): void {
		$this->assertSame( 600, SIGN_IN_REQUEST_TTL );

		$context = sign_in_reuse_context( $GLOBALS['__saml_instance'] );
		$issued  = time() - 1;

		foreach ( [ 599, 601 ] as $life ) {
			$id    = 'ONELOGIN_' . str_repeat( (string) ( $life % 10 ), 40 );
			$token = self::mint( $id, $issued, $context, null, $issued + $life );

			$this->assertNull( open_sign_in_token( $token ), "$life s: does not parse" );
			$this->assert_refused( $this->deliver( self::response( $id ), $token ), 'unbound_request', "$life s" );
			$this->assertNull( $GLOBALS['wpdb']->replay_row( KIND_SIGN_IN_ANSWER, $id ), "$life s: nothing claimed" );
		}

		$id    = 'ONELOGIN_' . str_repeat( '0', 40 );
		$token = self::mint( $id, $issued, $context, null, $issued + 600 );

		$this->assertSame( 600, open_sign_in_token( $token )['expires'] - open_sign_in_token( $token )['issued'] );
		$this->assertNull( $this->deliver( self::response( $id ), $token )['status'], '600 s: accepted' );
		$this->assertNotNull( $GLOBALS['wpdb']->replay_row( KIND_SIGN_IN_ANSWER, $id ), '600 s: claimed' );
	}

	/** A token for another request is `unbound_request`. */
	public function test_a_response_to_another_request_is_refused(): void {
		$started = $this->start_past_ceiling();

		$this->assert_refused( $this->deliver( self::response( '_minted-elsewhere' ), $started['token'] ), 'unbound_request', 'another InResponseTo' );
		$this->assert_refused( $this->deliver( self::response( $started['id'] . 'x' ), $started['token'] ), 'unbound_request', 'a longer InResponseTo' );
		$this->assertSame( 'unsolicited', $this->deliver( self::response( null ), $started['token'] )['events'][0]['reason'] ?? null, 'no InResponseTo' );
		$this->assertNull( $this->deliver( self::response( $started['id'] ), $started['token'] )['status'], 'the genuine one still signs in' );
	}

	/**
	 * Per-site mode on a subdirectory network: every site shares the host and the one __Host- cookie. Site A's token
	 * is refused on site B (`unknown_request`), even for site A's own Response, and even when the two sites'
	 * settings are byte for byte alike (the blog ID is in the context).
	 */
	public function test_another_sites_token_is_refused(): void {
		$GLOBALS['__wp_is_multisite'] = true;

		$GLOBALS['__wp_current_blog'] = 2;
		$GLOBALS['__saml_instance']   = self::auth( [], [], 'a' );
		$a                            = $this->start_past_ceiling();

		$GLOBALS['__wp_current_blog'] = 3;
		$GLOBALS['__saml_instance']   = self::auth( [], [], 'b' );
		$this->assert_refused( $this->deliver( self::response( $a['id'] ), $a['token'] ), 'unknown_request', 'site B, its own settings' );

		$GLOBALS['__saml_instance'] = self::auth( [], [], 'a' );
		$this->assert_refused( $this->deliver( self::response( $a['id'] ), $a['token'] ), 'unknown_request', 'site B with site A\'s settings' );

		$GLOBALS['__wp_current_blog'] = 2;
		$this->assertNull( $this->deliver( self::response( $a['id'] ), $a['token'] )['status'], 'site A accepts it' );
	}

	/**
	 * A token made before the NameID format or the requested authentication context changed is refused (V2-06): the
	 * context tag covers them.
	 */
	public function test_a_changed_name_id_format_or_authn_context_refuses_the_token(): void {
		foreach ( [
			'NameID format' => self::auth( [ 'NameIDFormat' => 'urn:oasis:names:tc:SAML:2.0:nameid-format:persistent' ] ),
			'authn context' => self::auth( [], [ 'requestedAuthnContext' => false ] ),
		] as $label => $changed ) {
			$GLOBALS['__saml_instance'] = self::auth();
			$started                    = $this->start_past_ceiling();

			$GLOBALS['__saml_instance'] = $changed;
			$this->assert_refused( $this->deliver( self::response( $started['id'] ), $started['token'] ), 'unknown_request', $label );
		}
	}

	/** Rotating the auth salt refuses every token outstanding (`unbound_request`); a token made after it signs in. */
	public function test_a_salt_rotation_refuses_tokens_made_before_it(): void {
		$before = $this->start_past_ceiling();

		$GLOBALS['__wp_salt']['auth'] = 'rotated-' . str_repeat( 'r', 56 );

		$this->assertNull( open_sign_in_token( $before['token'] ) );
		$this->assert_refused( $this->deliver( self::response( $before['id'] ), $before['token'] ), 'unbound_request', 'made before the rotation' );

		$after = $this->start_past_ceiling();
		$this->assertNull( $this->deliver( self::response( $after['id'] ), $after['token'] )['status'], 'made after it' );

		// The key is the salt's, not the auth salt's neighbors: another scheme's salt does not change it.
		$GLOBALS['__wp_salt']['logged_in'] = 'other-' . str_repeat( 'o', 58 );
		$this->assertNotNull( open_sign_in_token( $this->start_past_ceiling()['token'] ) );
	}

	/**
	 * A nonce and a token are never confused. A nonce never parses as a token and a token is never taken for a nonce;
	 * a browser holding a nonce whose record names request A cannot answer a cookie-bound request B, and a browser
	 * holding the token for B cannot answer A.
	 */
	public function test_a_nonce_and_a_token_cannot_be_fed_to_each_other(): void {
		// Request A, below the ceiling: a record and a nonce.
		$row = $this->run_start();
		$this->assertMatchesRegularExpression( '/\A[a-f0-9]{64}\z/', $row['cookies'][0]['value'] );
		$nonce = $row['cookies'][0]['value'];
		$this->assertCount( 4, self::rows() );

		// Request B, past the ceiling, in another browser: a token.
		$tok = $this->start_past_ceiling();

		$this->assertNull( open_sign_in_token( $nonce ), 'a nonce does not parse as a token' );
		$_COOKIE = [ SIGN_IN_BINDING_COOKIE => $tok['token'] ];
		$this->assertSame( '', held_binding_nonce(), 'a token is not a nonce' );
		$_COOKIE = [];

		$this->assert_refused( $this->deliver( self::response( $row['id'] ), $tok['token'] ), 'unbound_request', 'the token for B, the answer to A' );

		$cross = $this->deliver( self::response( $tok['id'] ), $nonce );
		$this->assertSame( 400, $cross['status'], 'the nonce for A, the answer to B' );
		$this->assertSame( 'unbound_request', $cross['events'][0]['reason'] ?? null );

		$this->assertNull( $this->deliver( self::response( $row['id'] ), $nonce )['status'], 'A with its nonce' );
		$this->assertNull( $this->deliver( self::response( $tok['id'] ), $tok['token'] )['status'], 'B with its token' );
	}

	/** A browser holding a token that starts below the ceiling gets a nonce and a record, which replace the token. */
	public function test_a_start_below_the_ceiling_replaces_a_token_with_a_record(): void {
		$tok = $this->start_past_ceiling();

		$GLOBALS['__wp_object_cache'] = [];
		$_COOKIE                      = [ SIGN_IN_BINDING_COOKIE => $tok['token'] ];
		$row                          = $this->run_start();
		$_COOKIE                      = [];

		$nonce = $row['cookies'][0]['value'] ?? '';
		$this->assertMatchesRegularExpression( '/\A[a-f0-9]{64}\z/', $nonce, 'a fresh nonce' );
		$this->assertSame( hash( 'sha256', $row['id'] ), outstanding_sign_in_request( $nonce ) );
		$this->assertNull( $this->deliver( self::response( $row['id'] ), $nonce )['status'] );
	}

	// --- the cross-site keep ----------------------------------------------------

	/**
	 * A start another site caused (`cross-site`, or `same-site` from a sibling host) does not replace a live token: the
	 * 409 page, nothing built or set, and the token's answer is still accepted. The user's own navigation starts a
	 * new sign-in. Red on faa6940: the start got the 429 page past the ceiling, and below it replaced the token.
	 */
	public function test_a_cross_site_or_same_site_start_keeps_a_live_token(): void {
		$tok = $this->start_past_ceiling();

		foreach ( [ 'cross-site', 'same-site' ] as $site ) {
			$_SERVER['HTTP_SEC_FETCH_SITE'] = $site;
			$_COOKIE                        = [ SIGN_IN_BINDING_COOKIE => $tok['token'] ];
			$GLOBALS['__wp_option_names_read'] = [];
			$kept                           = $this->run_start();

			$this->assertSame( 409, $kept['status'], "$site: nothing is started" );
			$this->assertStringContainsString( 'already in progress', $kept['message'] );
			$this->assertSame( [], $kept['cookies'], "$site: the token is left" );
			$this->assertSame( '', $kept['id'], "$site: nothing built" );
			$this->assertSame( [], $GLOBALS['__wp_option_names_read'], "$site: the token is not a read" );
		}

		unset( $_SERVER['HTTP_SEC_FETCH_SITE'] );
		$this->assertNull( $this->deliver( self::response( $tok['id'] ), $tok['token'] )['status'], 'the token still signs in' );

		// An expired token is not kept.
		$context                        = sign_in_reuse_context( $GLOBALS['__saml_instance'] );
		$_SERVER['HTTP_SEC_FETCH_SITE'] = 'cross-site';
		$_COOKIE                        = [ SIGN_IN_BINDING_COOKIE => self::mint( 'ONELOGIN_' . str_repeat( 'b', 40 ), time() - SIGN_IN_REQUEST_TTL, $context ) ];
		$this->assertNull( $this->run_start()['status'], 'an expired token: a new start' );

		// The user's own navigation with a live token starts a new sign-in.
		unset( $_SERVER['HTTP_SEC_FETCH_SITE'] );
		$live                           = $this->start_past_ceiling()['token'];
		$_SERVER['HTTP_SEC_FETCH_SITE'] = 'same-origin';
		$_COOKIE                        = [ SIGN_IN_BINDING_COOKIE => $live ];
		$own                            = $this->run_start();
		$this->assertNull( $own['status'] );
		$this->assertNotSame( '', $own['id'], 'same-origin: a new request' );
	}

	// --- the forwarding site (D3) ----------------------------------------------

	/** Start past the ceiling on sub-site 2 of a subdomain network; return to the main site as the forwarder. */
	private function cookie_bound_on_sub_site(): array {
		$GLOBALS['__wp_is_multisite'] = true;
		$GLOBALS['__wp_current_blog'] = 2;
		$GLOBALS['__wp_home_url']     = 'https://sub.example.com';
		$started                      = $this->start_past_ceiling();
		$this->as_forwarder();

		return $started;
	}

	private function as_forwarder(): void {
		$GLOBALS['__wp_current_blog']  = 1;
		$GLOBALS['__wp_home_url']      = 'https://example.com';
		$GLOBALS['__saml_target_blog'] = 2;
	}

	private function as_consumer(): void {
		$GLOBALS['__wp_current_blog'] = 2;
		$GLOBALS['__wp_home_url']     = 'https://sub.example.com';
		unset( $GLOBALS['__saml_target_blog'] );
	}

	private static function close_window(): void {
		$GLOBALS['__wp_object_cache'][0][ SIGN_IN_RATE_GROUP ][ hash( 'sha256', 'cookie_bound_until|network 1' ) ] = time() - 1;
	}

	/**
	 * Within SIGN_IN_REQUEST_TTL of a cookie-bound start, the forwarder passes a Response that has no index row
	 * (there is none to have), claiming and writing nothing; the consuming site then requires its token. Red on
	 * faa6940: no cookie-bound start exists, and the forwarder refuses `unknown_request`.
	 */
	public function test_in_the_window_the_forwarder_passes_a_cookie_bound_answer_and_the_consumer_requires_the_token(): void {
		$started = $this->cookie_bound_on_sub_site();

		$forwarded = $this->deliver( self::response( $started['id'] ), null );

		$this->assertNull( $forwarded['status'], 'forwarded' );
		$this->assertSame( [], $forwarded['events'] );
		$this->assertSame( [], self::rows( 1 ), 'no row' );
		$this->assertSame( [], $GLOBALS['wpdb']->replay_rows(), 'no claim on the forwarder' );

		$this->as_consumer();
		$this->assert_refused( $this->deliver( self::response( $started['id'] ), null ), 'unbound_request', 'the consumer, no token' );
		$this->assertNull( $this->deliver( self::response( $started['id'] ), $started['token'] )['status'], 'the consumer, its token' );
	}

	/** In the window, a Response with no InResponseTo, an answered one and an expired index row are still refused. */
	public function test_in_the_window_the_forwarder_still_refuses_unsolicited_answered_and_expired(): void {
		$started = $this->cookie_bound_on_sub_site();

		$this->assertSame( 'unsolicited', $this->deliver( self::response( null ), null )['events'][0]['reason'] ?? null );

		// Answered at the consuming site, then sent to the forwarder again.
		$this->as_consumer();
		$this->assertNull( $this->deliver( self::response( $started['id'] ), $started['token'] )['status'] );
		$this->as_forwarder();
		$this->assertSame( 'replayed', $this->deliver( self::response( $started['id'] ), null )['events'][0]['reason'] ?? null );

		// A row-bound request whose index row has expired.
		$id    = '_row-bound-expired';
		$index = '_transient_vip_sso_authn_id_' . hash( 'sha256', $id );
		$GLOBALS['__wp_option_rows'][1][ $index ] = [ 'value' => (string) ( time() - 1 ), 'autoload' => 'off' ];
		$this->assertSame( 'unknown_request', $this->deliver( self::response( $id ), null )['events'][0]['reason'] ?? null );
	}

	/** Outside the window nothing changes: a Response with no index row is refused `unknown_request`. */
	public function test_outside_the_window_the_forwarder_refuses_a_missing_index_row(): void {
		$started = $this->cookie_bound_on_sub_site();
		self::close_window();

		$this->assertSame( 'unknown_request', $this->deliver( self::response( $started['id'] ), null )['events'][0]['reason'] ?? null, 'the window closed' );

		$GLOBALS['__wp_object_cache'] = [];
		$this->assertSame( 'unknown_request', $this->deliver( self::response( $started['id'] ), null )['events'][0]['reason'] ?? null, 'no flag at all' );

		// A flag that is not an end time in the future never opens it: a string of digits in the past, or a
		// string that is not only digits (Chris, 0.14.0 review Q5).
		$GLOBALS['__wp_cache_global_groups'][ SIGN_IN_RATE_GROUP ] = true;
		$future = (string) ( time() + 600 );
		foreach ( [ (string) ( time() - 1 ), ' ' . $future, $future . ' ', '+' . $future, $future . '.0', '0x' . dechex( time() + 600 ), '1e10', '-1', '', str_repeat( '9', 20 ), [ time() + 600 ], (float) ( time() + 600 ), true ] as $flag ) {
			$GLOBALS['__wp_object_cache'][0][ SIGN_IN_RATE_GROUP ][ hash( 'sha256', 'cookie_bound_until|network 1' ) ] = $flag;
			$this->assertSame( 'unknown_request', $this->deliver( self::response( $started['id'] ), null )['events'][0]['reason'] ?? null, 'flag ' . var_export( $flag, true ) );
		}
	}

	/**
	 * Red on f055f10 (Chris, 0.14.0 review Q5): an object cache that returns numbers as strings handed the flag
	 * back as "1795...", which is_int() refused, so the window never opened and sub-site sign-ins on a subdomain
	 * network were refused during a flood. A string of digits is an end time like the int.
	 */
	public function test_a_flag_returned_as_a_string_of_digits_opens_the_window(): void {
		$started = $this->cookie_bound_on_sub_site();
		$GLOBALS['__wp_cache_global_groups'][ SIGN_IN_RATE_GROUP ] = true;
		$GLOBALS['__wp_object_cache'][0][ SIGN_IN_RATE_GROUP ][ hash( 'sha256', 'cookie_bound_until|network 1' ) ] = (string) ( time() + 600 );

		$forwarded = $this->deliver( self::response( $started['id'] ), null );

		$this->assertNull( $forwarded['status'], 'forwarded, as with the int flag' );
		$this->assertSame( [], $forwarded['events'] );
		$this->assertTrue( \WPVIP\SSO\Security\cookie_bound_window_open() );

		$this->as_consumer();
		$this->assert_refused( $this->deliver( self::response( $started['id'] ), null ), 'unbound_request', 'the consumer still requires its token' );
	}
}
