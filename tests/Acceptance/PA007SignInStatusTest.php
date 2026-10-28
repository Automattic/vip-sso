<?php
/**
 * PA-vip-sso-007 acceptance (PresAux QA): every refused sign-in during the
 * /sso/verify action answers 400, not core's default 500, while explicit
 * statuses (403 for a replay or a VIP Support account) stay as they are.
 * Message text: since PA-vip-sso-036 (I-11) every refusal but the plugin's
 * and upstream's fixed, value-free ones shows the uniform refusal on
 * unencrypted responses too; the tests below that asserted the original
 * text were updated to that contract.
 *
 * Written from the ticket's Expected Output and Acceptance Criteria only,
 * not from the implementation. Rename-robust: the die-handler wrapper is
 * whatever src/namespace.php registers on the six wp_die handler filters at
 * priority 1000 (the AC allows a rename), and the verify flag is whatever
 * global screen_sign_in_response() sets before its first early return (the
 * AC names `vip_sso_sign_in_verify` only as an example).
 *
 * The capture handler resolves the HTTP status the way core's
 * _wp_die_process_input() does: an int $args is the status, else an int
 * $title is, else $args['response'], else 500. So "status" here is what the
 * browser would get, not just what the wrapper wrote into an array.
 *
 * Traceability: vault Projects/vip-sso/reports/qa-plan-followups.md.
 */

use PHPUnit\Framework\TestCase;

use function WPVIP\SSO\Security\refused_sign_in_message;
use function WPVIP\SSO\Security\screen_sign_in_response;

class PA007SignInStatusTest extends TestCase {

	private const DIE_FILTERS = [ 'wp_die_handler', 'wp_die_json_handler', 'wp_die_jsonp_handler', 'wp_die_xml_handler', 'wp_die_ajax_handler', 'wp_die_xmlrpc_handler' ];

	/** php-saml's refusal text that reaches upstream's wp_die() on keypair-less sites. */
	private const NOT_SIGNED = 'The Assertion of the Response is not signed and the SP requires it';

	/** Upstream's missing-SAMLResponse text (Expected Output 4). */
	private const NO_RESPONSE = 'Invalid request, did not receive a SAMLResponse to parse.';

	/** @var array<int, array> What the capture handler saw. */
	private $seen = [];

	/** @var string[] Globals the verify flag discovery added; removed in tearDown. */
	private $flag_keys = [];

	/** @var string|false */
	private $previous_log = false;

	/** @var string */
	private $log_file = '';

	protected function setUp(): void {
		$this->seen         = [];
		$this->flag_keys    = [];
		$this->log_file     = (string) tempnam( sys_get_temp_dir(), 'pa007' );
		$this->previous_log = ini_set( 'error_log', $this->log_file );
		unset( $_POST['SAMLResponse'], $GLOBALS['vip_sso_encrypted_sign_in'], $GLOBALS['vip_sso_sign_in_verify'] );
		$GLOBALS['__saml_instance']      = false;
		$GLOBALS['__wp_current_user_id'] = 0;
	}

	protected function tearDown(): void {
		foreach ( $this->flag_keys as $key ) {
			unset( $GLOBALS[ $key ] );
		}
		unset( $_POST['SAMLResponse'], $GLOBALS['vip_sso_encrypted_sign_in'], $GLOBALS['vip_sso_sign_in_verify'] );
		ini_set( 'error_log', (string) $this->previous_log );
		@unlink( $this->log_file ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
	}

	// ------------------------------------------------------------------
	// Helpers
	// ------------------------------------------------------------------

	private static function src( string $file ): string {
		return (string) file_get_contents( dirname( __DIR__, 2 ) . '/' . $file );
	}

	/**
	 * The die-handler wrapper's function name, read from its registration in
	 * src/namespace.php: the one Security\* callback added to the wp_die
	 * handler filters (directly, or through the loop over them).
	 *
	 * @return array{0: string, 1: array<string, int>} [ function name, filter => registrations ]
	 */
	private function wrapper_registration(): array {
		$code      = self::src( 'src/namespace.php' );
		$callbacks = [];
		$per_hook  = array_fill_keys( self::DIE_FILTERS, 0 );

		// Loop form: foreach ( array( 'wp_die_handler', ... ) as $var ) { add_filter( $var, __NAMESPACE__ . '\\Security\\name', 1000 ); }
		// (the list is written array( ... ) in the source, PHPCS's WordPress style, or [ ... ]).
		if ( preg_match_all( '/foreach\s*\(\s*(?:\[|array\()([^\])]*)(?:\]|\))\s*as\s*(\$\w+)\s*\)\s*\{(.*?)\}/s', $code, $loops, PREG_SET_ORDER ) ) {
			foreach ( $loops as $loop ) {
				preg_match_all( "/'(wp_die_\w*handler)'/", $loop[1], $hooks );
				if ( ! $hooks[1] ) {
					continue;
				}
				$var = preg_quote( $loop[2], '/' );
				if ( preg_match_all( '/add_filter\(\s*' . $var . '\s*,\s*__NAMESPACE__\s*\.\s*\'\\\\\\\\Security\\\\\\\\(\w+)\'\s*,\s*(\d+)/', $loop[3], $adds, PREG_SET_ORDER ) ) {
					foreach ( $adds as $add ) {
						$callbacks[ $add[1] ] = (int) $add[2];
						foreach ( $hooks[1] as $hook ) {
							if ( isset( $per_hook[ $hook ] ) ) {
								$per_hook[ $hook ]++;
							}
						}
					}
				}
			}
		}

		// Literal form: add_filter( 'wp_die_handler', __NAMESPACE__ . '\\Security\\name', 1000 );
		if ( preg_match_all( '/add_filter\(\s*\'(wp_die_\w*handler)\'\s*,\s*__NAMESPACE__\s*\.\s*\'\\\\\\\\Security\\\\\\\\(\w+)\'\s*,\s*(\d+)/', $code, $literal, PREG_SET_ORDER ) ) {
			foreach ( $literal as $add ) {
				$callbacks[ $add[2] ] = (int) $add[3];
				if ( isset( $per_hook[ $add[1] ] ) ) {
					$per_hook[ $add[1] ]++;
				}
			}
		}

		$this->assertCount( 1, $callbacks, 'exactly one Security\\* wrapper is registered on the wp_die handler filters, found: ' . implode( ', ', array_keys( $callbacks ) ) );
		$name = (string) array_key_first( $callbacks );
		$this->assertSame( 1000, $callbacks[ $name ], 'the wrapper stays at priority 1000' );
		$this->assertTrue( function_exists( 'WPVIP\\SSO\\Security\\' . $name ), "the registered wrapper Security\\{$name}() exists" );

		return [ $name, $per_hook ];
	}

	/** Apply the registered wrapper to a handler, as core's apply_filters( 'wp_die_handler', ... ) would. */
	private function wrap( callable $handler ) {
		[ $name ] = $this->wrapper_registration();
		return call_user_func( 'WPVIP\\SSO\\Security\\' . $name, $handler );
	}

	/** A stand-in for core's handler that records message, title, args, and the status core would send. */
	private function capture(): callable {
		return function ( $message, $title = '', $args = [] ) {
			if ( is_int( $args ) ) {
				$status = $args;
			} elseif ( is_int( $title ) ) {
				$status = $title;
			} else {
				$parsed = $args;
				if ( is_string( $parsed ) ) {
					parse_str( $parsed, $parsed );
				}
				$status = is_array( $parsed ) && isset( $parsed['response'] ) ? (int) $parsed['response'] : 500;
			}

			$this->seen[] = [
				'message' => $message,
				'title'   => $title,
				'args'    => $args,
				'status'  => $status,
			];
		};
	}

	/**
	 * Run screen_sign_in_response() the way the verify action does and record
	 * which globals it set. The AC: the flag is set as the first statement,
	 * before any early return, so it is set even with no SAMLResponse.
	 *
	 * @return string[] New truthy global keys.
	 */
	private function enter_verify_action( ?string $saml_response = null ): array {
		if ( null === $saml_response ) {
			unset( $_POST['SAMLResponse'] );
		} else {
			$_POST['SAMLResponse'] = $saml_response;
		}

		$before = array_keys( $GLOBALS );
		screen_sign_in_response();
		$added = array_values( array_filter(
			array_diff( array_keys( $GLOBALS ), $before ),
			static fn( $key ) => ! empty( $GLOBALS[ $key ] )
		) );

		$this->flag_keys = array_values( array_unique( array_merge( $this->flag_keys, $added ) ) );

		return $added;
	}

	private function last(): array {
		$this->assertNotEmpty( $this->seen, 'the core handler was called' );
		return $this->seen[ count( $this->seen ) - 1 ];
	}

	// ------------------------------------------------------------------
	// AC1: the verify flag
	// ------------------------------------------------------------------

	public function test_ac1_verify_flag_is_set_even_when_no_saml_response_was_posted(): void {
		$added = $this->enter_verify_action( null );

		$this->assertNotEmpty( $added, 'screen_sign_in_response() sets a request flag before its first early return (empty SAMLResponse)' );
	}

	public function test_ac1_verify_flag_is_set_when_a_response_is_posted_but_no_saml_instance_exists(): void {
		$GLOBALS['__saml_instance'] = false;
		$added = $this->enter_verify_action( base64_encode( 'this is not a saml response' ) );

		$this->assertNotEmpty( $added, 'flag set before the `! $auth` early return' );
	}

	public function test_ac1_verify_flag_comes_from_the_plugin_not_request_input(): void {
		$added = $this->enter_verify_action( null );
		$this->assertNotEmpty( $added, 'a flag was set' );

		foreach ( $added as $key ) {
			$this->assertArrayNotHasKey( $key, $_POST, 'the flag is not a request field' );
			$this->assertArrayNotHasKey( $key, $_GET, 'the flag is not a request field' );
		}
	}

	// ------------------------------------------------------------------
	// AC2: wrapper behavior
	// ------------------------------------------------------------------

	public function test_ac2_eo8_no_flag_returns_core_handler_untouched(): void {
		$handler = $this->capture();

		$this->assertSame( $handler, $this->wrap( $handler ), 'outside the verify action the core handler is returned as is (Expected Output 8)' );
	}

	public function test_ac2_eo8_invalid_sso_settings_die_outside_verify_keeps_500(): void {
		$handler = $this->capture();
		call_user_func( $this->wrap( $handler ), 'Invalid SSO settings. Contact your administrator.' );

		$this->assertSame( 500, $this->last()['status'], 'endpoint() runs before the verify action: still 500' );
	}

	public function test_ac2_eo1_verify_flag_with_string_message_and_no_args_gives_400_and_the_uniform_message(): void {
		$this->enter_verify_action( null );
		$handler = $this->capture();

		call_user_func( $this->wrap( $handler ), self::NOT_SIGNED );

		$seen = $this->last();
		$this->assertSame( 400, $seen['status'], 'refused sign-in answers 400, not 500' );
		$this->assertSame( esc_html( refused_sign_in_message() ), $seen['message'], 'upstream text masked on unencrypted responses too (PA-vip-sso-036)' );
		$this->assertSame( '', $seen['title'], 'title unchanged' );
	}

	public function test_ac2_eo4_missing_saml_response_text_kept_with_400(): void {
		$this->enter_verify_action( null );
		$handler = $this->capture();

		call_user_func( $this->wrap( $handler ), esc_html( self::NO_RESPONSE ) );

		$this->assertSame( 400, $this->last()['status'] );
		$this->assertSame( esc_html( self::NO_RESPONSE ), $this->last()['message'] );
	}

	public function test_ac2_verify_flag_with_empty_args_array_gives_400(): void {
		$this->enter_verify_action( null );
		$handler = $this->capture();

		call_user_func( $this->wrap( $handler ), 'Unparseable response', '', [] );

		$this->assertSame( 400, $this->last()['status'] );
	}

	public function test_ac2_verify_flag_keeps_other_args_keys_while_adding_400(): void {
		$this->enter_verify_action( null );
		$handler = $this->capture();

		call_user_func( $this->wrap( $handler ), 'Unparseable response', 'Sign-in', [ 'back_link' => true, 'link_url' => 'https://example.com/' ] );

		$seen = $this->last();
		$this->assertSame( 400, $seen['status'] );
		$this->assertSame( '', $seen['title'], 'the title of a masked refusal is dropped with its text (PA-vip-sso-036)' );
		$this->assertIsArray( $seen['args'] );
		$this->assertTrue( $seen['args']['back_link'] ?? null, 'existing args are kept' );
		$this->assertSame( 'https://example.com/', $seen['args']['link_url'] ?? null, 'existing args are kept' );
	}

	/** @dataProvider provide_explicit_statuses */
	public function test_ac2_eo5_explicit_response_status_is_kept( int $status ): void {
		$this->enter_verify_action( null );
		$handler = $this->capture();

		call_user_func( $this->wrap( $handler ), 'This sign-in response has already been used. Start the login again.', '', [ 'response' => $status ] );

		$this->assertSame( $status, $this->last()['status'], "explicit {$status} is not rewritten" );
		$this->assertSame( 'This sign-in response has already been used. Start the login again.', $this->last()['message'], 'the plugin\'s fixed replay text is kept' );
	}

	public static function provide_explicit_statuses(): array {
		return [
			'replay 403'  => [ 403 ],
			'support 403' => [ 403 ],
			'explicit 500 (core fatal handler)' => [ 500 ],
			'explicit 401' => [ 401 ],
		];
	}

	public function test_ac2_verify_flag_with_wp_error_message_is_masked_and_gives_400(): void {
		$this->enter_verify_action( null );
		$handler = $this->capture();
		$error   = new WP_Error( 'saml', self::NOT_SIGNED );

		call_user_func( $this->wrap( $handler ), $error );

		$seen = $this->last();
		$this->assertSame( 400, $seen['status'] );
		$text = $seen['message'] instanceof WP_Error ? $seen['message']->get_error_message() : (string) $seen['message'];
		$this->assertSame( esc_html( refused_sign_in_message() ), $text, 'WP_Error text masked (PA-vip-sso-036)' );
	}

	/** @dataProvider provide_non_array_args */
	public function test_ac2_verify_flag_with_non_array_args_gives_400( $args ): void {
		$this->enter_verify_action( null );
		$handler = $this->capture();

		call_user_func( $this->wrap( $handler ), 'Unparseable response', '', $args );

		$this->assertSame( 400, $this->last()['status'], 'AC: "or $args is not an array" sets 400' );
		$this->assertSame( esc_html( refused_sign_in_message() ), $this->last()['message'], 'free text masked (PA-vip-sso-036)' );
	}

	public static function provide_non_array_args(): array {
		return [
			'null'         => [ null ],
			'empty string' => [ '' ],
			'false'        => [ false ],
		];
	}

	/**
	 * Edge beyond the literal AC wording: core's wp_die() treats an int third
	 * argument as the status (wp_die( $msg, '', 403 )), so it is an explicit
	 * status and must survive, per the ticket's "every wp_die() that does not
	 * set its own status" and the NFR "explicit status codes ... preserved".
	 * A wrapper that turns any non-array $args into [ 'response' => 400 ]
	 * would rewrite it to 400.
	 */
	public function test_edge_int_args_shorthand_is_an_explicit_status_and_is_kept(): void {
		$this->enter_verify_action( null );
		$handler = $this->capture();

		call_user_func( $this->wrap( $handler ), 'Refused', '', 403 );

		$this->assertSame( 403, $this->last()['status'], 'wp_die( $msg, \'\', 403 ) is an explicit 403' );
	}

	public function test_ac2_free_text_and_its_title_are_masked_on_the_verify_only_path(): void {
		$this->enter_verify_action( null );
		$handler = $this->capture();
		$message = 'Line <strong>with markup</strong> & unicode: caf' . "\u{00E9}" . ' ' . "\u{202E}" . 'rtl';

		call_user_func( $this->wrap( $handler ), $message, 'Custom title' );

		$this->assertSame( esc_html( refused_sign_in_message() ), $this->last()['message'], 'PA-vip-sso-036: no caller text reaches the client' );
		$this->assertSame( '', $this->last()['title'] );
	}

	// ------------------------------------------------------------------
	// AC2 / EO6: encrypted path exactly as today
	// ------------------------------------------------------------------

	public function test_ac2_eo6_encrypted_flag_still_masks_upstream_text_with_the_uniform_message_and_400(): void {
		$this->enter_verify_action( null );
		$GLOBALS['vip_sso_encrypted_sign_in'] = true;
		$handler = $this->capture();

		call_user_func( $this->wrap( $handler ), 'Error: Could not parse the authentication response: "' . self::NOT_SIGNED . '"' );

		$seen = $this->last();
		$this->assertSame( esc_html( refused_sign_in_message() ), $seen['message'], 'uniform message, unchanged' );
		$this->assertSame( 400, $seen['status'] );
		$this->assertStringContainsString( 'sign_in_response_refused', (string) file_get_contents( $this->log_file ), 'reason still audited' );
	}

	public function test_ac2_eo6_encrypted_flag_alone_behaves_as_today(): void {
		$GLOBALS['vip_sso_encrypted_sign_in'] = true;
		$handler = $this->capture();

		call_user_func( $this->wrap( $handler ), 'Signature validation failed' );

		$this->assertSame( esc_html( refused_sign_in_message() ), $this->last()['message'] );
		$this->assertSame( 400, $this->last()['status'] );
	}

	public function test_ac2_encrypted_uniform_refusal_with_its_own_400_passes_through(): void {
		$this->enter_verify_action( null );
		$GLOBALS['vip_sso_encrypted_sign_in'] = true;
		$handler = $this->capture();

		call_user_func( $this->wrap( $handler ), esc_html( refused_sign_in_message() ), '', [ 'response' => 400 ] );

		$this->assertSame( esc_html( refused_sign_in_message() ), $this->last()['message'] );
		$this->assertSame( 400, $this->last()['status'] );
	}

	// ------------------------------------------------------------------
	// AC3: registration
	// ------------------------------------------------------------------

	public function test_ac3_wrapper_registered_once_on_each_of_the_six_die_filters(): void {
		[ , $per_hook ] = $this->wrapper_registration();

		foreach ( self::DIE_FILTERS as $hook ) {
			$this->assertSame( 1, $per_hook[ $hook ], "{$hook}: exactly one registration of the wrapper (no wrapper registered twice)" );
		}
	}

	public function test_ac3_tests_reference_the_registered_wrapper_name(): void {
		[ $name ] = $this->wrapper_registration();

		if ( 'mask_encrypted_sign_in_errors' === $name ) {
			$this->assertStringContainsString( 'mask_encrypted_sign_in_errors', self::src( 'tests/SecurityTest.php' ) );
			return;
		}

		// Renamed: no stale reference to the old name in src/ or tests/.
		foreach ( array_merge( glob( dirname( __DIR__, 2 ) . '/src/*.php' ), glob( dirname( __DIR__ ) . '/*.php' ) ) as $file ) {
			$this->assertStringNotContainsString( 'mask_encrypted_sign_in_errors', (string) file_get_contents( $file ), basename( $file ) . ' still names the old wrapper after a rename' );
		}
	}

	public function test_ac5_security_test_teardown_resets_the_verify_flag(): void {
		$added = $this->enter_verify_action( null );
		$this->assertNotEmpty( $added );
		$teardown = self::src( 'tests/SecurityTest.php' );

		$this->assertMatchesRegularExpression( '/function tearDown\(\).*?\}/s', $teardown );
		preg_match( '/function tearDown\(\)[^{]*\{(.*?)\n\t\}/s', $teardown, $m );
		foreach ( $added as $key ) {
			$this->assertStringContainsString( $key, $m[1] ?? '', "SecurityTest::tearDown() unsets {$key}" );
		}
		$this->assertStringContainsString( 'vip_sso_encrypted_sign_in', $m[1] ?? '', 'and still unsets the encrypted flag' );
	}

	// ------------------------------------------------------------------
	// AC4: vendor untouched
	// ------------------------------------------------------------------

	public function test_ac4_upstream_action_verify_file_is_unchanged(): void {
		$this->assertSame(
			'8a6b013ff5b74917e13bf5d2ae051f67d2406995b696ec9ef8d3de366028cd28',
			hash_file( 'sha256', dirname( __DIR__, 2 ) . '/vendor/humanmade/wp-simple-saml/inc/namespace.php' ),
			'vendor/humanmade/wp-simple-saml/inc/namespace.php matches the 7e05ba2 install (no vendor edits)'
		);
	}

	// ------------------------------------------------------------------
	// AC7: docs
	// ------------------------------------------------------------------

	public function test_ac7_troubleshooting_section_says_the_error_page_is_http_400(): void {
		$doc = self::src( 'docs/guides/troubleshoot-sign-in.md' );
		// The section whose heading names the error, to the next heading.
		$found = preg_match( '/^#{2,6} [^\n]*' . preg_quote( self::NOT_SIGNED, '/' ) . '[^\n]*$/m', $doc, $h, PREG_OFFSET_CAPTURE );
		$this->assertSame( 1, $found, 'the troubleshooting guide has a section headed with the not-signed error' );
		$at      = $h[0][1] + strlen( $h[0][0] );
		$next    = preg_match( '/\n#{1,6} /', $doc, $m, PREG_OFFSET_CAPTURE, $at ) ? $m[0][1] : strlen( $doc );
		$section = substr( $doc, $at, $next - $at );
		$this->assertMatchesRegularExpression( '/\b400\b/', $section, 'one sentence: the error page is served with HTTP status 400' );
	}

	public function test_ac7_changelog_unreleased_has_the_400_bullet(): void {
		$log = self::src( 'CHANGELOG.md' );
		// The 0.5.0 section, the release this change shipped in. Pinned by version,
		// not position, so a later release heading above it does not break this test.
		preg_match( '/^## 0\.5\.0 .*?(?=^## |\z)/ms', $log, $newest );
		$unreleased = $newest[0];
		$this->assertMatchesRegularExpression( '/Refused sign-ins answer 400, not 500/i', $unreleased );
	}
}
