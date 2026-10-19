<?php
/**
 * Jetpack connection requests under forced SSO (PA-vip-sso-044, review item
 * I-13, design M1 in the PA-043 research).
 *
 * A request WordPress.com signs with a user's Jetpack token authenticates as
 * that user on REST and on Jetpack's XML-RPC methods without reaching the
 * IdP. While SSO is forced, src/jetpack.php refuses it for every user except
 * the connection owner, and guards jetpack.jsonAPI, which a blog-token
 * request can point at any user.
 *
 * Structural proofs only: each test hands `jetpack_signature_check_token`
 * the array Jetpack passes it after a signature has verified, or calls the
 * jsonAPI callback with the argument shape Jetpack's method reads. No token,
 * signature or HMAC is built anywhere. Everything is driven through the
 * hooks as Jetpack\bootstrap() registers them, so on a branch without the
 * module nothing refuses and the tests fail on their assertions.
 */

use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/shims/jetpack-connection-stub.php';

class JetpackTokenTest extends TestCase {

	private const OWNER = 3;
	private const USER  = 5;

	/** @var string */
	private $log_file = '';

	/** @var string|false */
	private $previous_log = false;

	protected function setUp(): void {
		$GLOBALS['__wp_filters'] = [];
		unset( $GLOBALS['vip_sso_jetpack_token_refused'], $_GET['for'] );
		\Automattic\Jetpack\Connection\Manager::$vip_sso_test_owner_id = self::OWNER;

		$this->log_file     = (string) tempnam( sys_get_temp_dir(), 'vip-sso-jp-log' );
		$this->previous_log = ini_set( 'error_log', $this->log_file );

		// The hooks as vip-sso.php registers them when it loads.
		if ( function_exists( 'WPVIP\\SSO\\Jetpack\\bootstrap' ) ) {
			\WPVIP\SSO\Jetpack\bootstrap();
		}
	}

	protected function tearDown(): void {
		$GLOBALS['__wp_filters'] = [];
		unset( $GLOBALS['vip_sso_jetpack_token_refused'], $_GET['for'], $GLOBALS['__wp_options']['sso_enabled'] );
		putenv( 'VIP_SAML_KILL_SWITCH' );
		putenv( 'VIP_SAML_FORCE' );
		putenv( 'VIP_SAML_REFUSE_JETPACK_USER_TOKENS' );
		putenv( 'WPVIP_SSO_REFUSE_JETPACK_USER_TOKENS' );
		\Automattic\Jetpack\Connection\Manager::$vip_sso_test_owner_id = false;

		ini_set( 'error_log', (string) $this->previous_log );
		if ( $this->log_file && file_exists( $this->log_file ) ) {
			unlink( $this->log_file );
		}
	}

	/**
	 * Forced from the settings screen, with only VIP SSO's own force_sso() on
	 * `wpsimplesaml_force`: that is the chain at plugins_loaded 2, before
	 * upstream's admin_bootstrap (plugins_loaded 10) adds its callback.
	 */
	private function force(): void {
		$GLOBALS['__wp_options']['sso_enabled']             = 'force';
		$GLOBALS['__wp_filters']['wpsimplesaml_force'][20] = [ 'WPVIP\\SSO\\Security\\force_sso' ];
	}

	/** What Jetpack passes the filter after a user-token signature verified. */
	private static function user_token( int $user_id ): array {
		return [
			'type'      => 'user',
			'token_key' => 'key-placeholder',
			'user_id'   => $user_id,
		];
	}

	private static function blog_token(): array {
		return [
			'type'      => 'blog',
			'token_key' => 'key-placeholder',
			'user_id'   => 0,
		];
	}

	private static function check( array $verified ) {
		return apply_filters( 'jetpack_signature_check_token', $verified, null, '' );
	}

	/**
	 * The refusal is on in this setup, so a pass asserted next to it is an
	 * exemption, not a site where nothing is refused.
	 */
	private function assertRefused( int $user_id, string $message = '' ): void {
		$this->assertFalse( self::check( self::user_token( $user_id ) ), $message ?: "user $user_id is refused here" );
		unset( $GLOBALS['vip_sso_jetpack_token_refused'] );
		file_put_contents( $this->log_file, '' );
	}

	/** @return array<int, array> Decoded jetpack_token_refused lines. */
	private function refusals(): array {
		$lines = [];
		foreach ( file( $this->log_file ) ?: [] as $line ) {
			if ( preg_match( '/vip-sso audit (\{.*\})/', $line, $m ) ) {
				$event = json_decode( $m[1], true );
				if ( 'jetpack_token_refused' === ( $event['event'] ?? '' ) ) {
					$lines[] = $event;
				}
			}
		}
		return $lines;
	}

	/** Jetpack's jsonAPI callback, counting calls. */
	private static function inner(): object {
		return new class() {
			public $calls = 0;

			public function json_api( $args = [] ) {
				++$this->calls;
				return [ 'served', 'nonce', 'hmac' ];
			}
		};
	}

	/** The jetpack.jsonAPI callback after every filter, as IXR_Server::call() gets it. */
	private static function json_api_callback( object $inner ) {
		$methods = apply_filters(
			'jetpack_xmlrpc_unauthenticated_methods',
			[
				'jetpack.testConnection' => [ $inner, 'json_api' ],
				'jetpack.jsonAPI'        => [ $inner, 'json_api' ],
			],
			[],
			false
		);

		return $methods['jetpack.jsonAPI'];
	}

	/** jsonAPI arguments: [ $json_api_args, $verify_api_user_args ]. */
	private static function json_api_args( $user_args ): array {
		return [ [ 'GET', 'https://public-api.wordpress.com/rest/v1/sites/1', null, null, [], 'en' ], $user_args ];
	}

	// --- user-token verification ---------------------------------------------

	public function test_a_user_token_for_a_user_who_is_not_the_owner_is_refused_while_forced(): void {
		$this->force();

		$this->assertFalse( self::check( self::user_token( self::USER ) ), 'false, so Jetpack treats the request as unsigned' );

		$this->assertSame(
			[ [ 'event' => 'jetpack_token_refused', 'user_id' => self::USER, 'transport' => 'rest' ] ],
			$this->refusals()
		);
	}

	public function test_the_refusal_is_false_never_a_wp_error(): void {
		$this->force();

		$result = self::check( self::user_token( self::USER ) );

		$this->assertFalse( $result );
		$this->assertNotInstanceOf( WP_Error::class, $result, 'a WP_Error would fire Jetpack\'s Error_Handler' );
	}

	public function test_a_refusal_on_jetpack_xml_rpc_is_recorded_as_xmlrpc(): void {
		$this->force();
		$_GET['for'] = 'jetpack';

		$this->assertFalse( self::check( self::user_token( self::USER ) ) );
		$this->assertSame( 'xmlrpc', $this->refusals()[0]['transport'] ?? null );
	}

	public function test_one_audit_line_when_jetpack_verifies_the_same_request_twice(): void {
		$this->force();

		self::check( self::user_token( self::USER ) );
		self::check( self::user_token( self::USER ) );

		$this->assertCount( 1, $this->refusals() );
	}

	public function test_the_audit_line_carries_no_token_or_signature(): void {
		$this->force();

		self::check( self::user_token( self::USER ) );

		$this->assertStringNotContainsString( 'key-placeholder', (string) file_get_contents( $this->log_file ) );
		$this->assertSame( [ 'event', 'user_id', 'transport' ], array_keys( $this->refusals()[0] ?? [] ) );
	}

	public function test_the_connection_owners_user_token_passes_unchanged(): void {
		$this->force();
		$this->assertRefused( self::USER );

		$this->assertSame( self::user_token( self::OWNER ), self::check( self::user_token( self::OWNER ) ) );
		$this->assertSame( [], $this->refusals() );
	}

	public function test_a_blog_token_passes_unchanged(): void {
		$this->force();
		$this->assertRefused( self::USER );

		$this->assertSame( self::blog_token(), self::check( self::blog_token() ) );
		$this->assertSame( [], $this->refusals() );
	}

	public function test_every_user_is_refused_when_the_site_has_no_connection_owner(): void {
		$this->force();
		\Automattic\Jetpack\Connection\Manager::$vip_sso_test_owner_id = false;

		$this->assertFalse( self::check( self::user_token( self::OWNER ) ) );
	}

	public function test_nothing_is_refused_when_sso_is_not_forced(): void {
		$GLOBALS['__wp_filters']['wpsimplesaml_force'][20] = [ 'WPVIP\\SSO\\Security\\force_sso' ];

		$this->assertSame( self::user_token( self::USER ), self::check( self::user_token( self::USER ) ) );
		$this->assertSame( [], $this->refusals() );

		$this->force();
		$this->assertRefused( self::USER, 'and refused once the site is forced' );
	}

	public function test_the_kill_switch_lifts_the_refusal(): void {
		$this->force();
		$this->assertRefused( self::USER );
		putenv( 'VIP_SAML_KILL_SWITCH=true' );

		$this->assertSame( self::user_token( self::USER ), self::check( self::user_token( self::USER ) ) );
	}

	public function test_reopened_alternative_sign_in_lifts_the_refusal(): void {
		$this->force();
		$this->assertRefused( self::USER );
		$GLOBALS['__wp_filters']['vip_sso_allow_alt_auth_when_forced'][10][] = '__return_true';

		$this->assertSame( self::user_token( self::USER ), self::check( self::user_token( self::USER ) ) );
	}

	public function test_the_per_user_filter_keeps_only_the_users_it_names(): void {
		$this->force();
		$seen = [];
		$GLOBALS['__wp_filters']['vip_sso_allow_jetpack_user_token'][10][] = static function ( $allow, $user_id ) use ( &$seen ) {
			$seen[] = $user_id;
			return self::USER === $user_id;
		};

		$this->assertSame( self::user_token( self::USER ), self::check( self::user_token( self::USER ) ), 'kept' );
		$this->assertFalse( self::check( self::user_token( 6 ) ), 'another user is still refused' );
		$this->assertSame( [ self::USER, 6 ], $seen, 'the filter is handed the user ID' );
	}

	// --- opt-in refusal on a site that is not forced (PA-vip-sso-057) -----------

	/** Link mode: VIP SSO's own force callback is on the chain but nothing forces. */
	private function not_forced(): void {
		$GLOBALS['__wp_filters']['wpsimplesaml_force'][20] = [ 'WPVIP\\SSO\\Security\\force_sso' ];
		$this->assertSame( self::user_token( self::USER ), self::check( self::user_token( self::USER ) ), 'guard: not forced, nothing refused' );
	}

	public function test_the_opt_in_refuses_a_user_token_when_sso_is_not_forced(): void {
		$this->not_forced();
		putenv( 'VIP_SAML_REFUSE_JETPACK_USER_TOKENS=true' );

		$this->assertFalse( self::check( self::user_token( self::USER ) ), 'refused exactly as under forcing' );
		$this->assertSame(
			[ [ 'event' => 'jetpack_token_refused', 'user_id' => self::USER, 'transport' => 'rest' ] ],
			$this->refusals()
		);
	}

	public function test_the_opt_in_reads_the_vip_environment_variable_name(): void {
		$this->not_forced();
		putenv( 'WPVIP_SSO_REFUSE_JETPACK_USER_TOKENS=true' );

		$this->assertFalse( self::check( self::user_token( self::USER ) ) );
	}

	public function test_the_opt_in_reads_vip_sso_config(): void {
		$this->assertTrue( \WPVIP\SSO\config_key_map()['VIP_SAML_REFUSE_JETPACK_USER_TOKENS'] === 'refuse_jetpack_user_tokens' );
	}

	public function test_the_opt_in_exempts_the_owner_and_the_blog_token(): void {
		$this->not_forced();
		putenv( 'VIP_SAML_REFUSE_JETPACK_USER_TOKENS=true' );
		$this->assertRefused( self::USER );

		$this->assertSame( self::user_token( self::OWNER ), self::check( self::user_token( self::OWNER ) ) );
		$this->assertSame( self::blog_token(), self::check( self::blog_token() ) );
		$this->assertSame( [], $this->refusals() );
	}

	public function test_the_opt_in_off_or_absent_leaves_an_unforced_site_unchanged(): void {
		$this->not_forced();

		foreach ( [ 'false', '0', 'no', 'off', 'nonsense' ] as $value ) {
			putenv( 'VIP_SAML_REFUSE_JETPACK_USER_TOKENS=' . $value );
			$this->assertSame( self::user_token( self::USER ), self::check( self::user_token( self::USER ) ), "value {$value}" );
		}
		$this->assertSame( [], $this->refusals() );
	}

	public function test_the_opt_in_is_lifted_by_the_kill_switch(): void {
		$this->not_forced();
		putenv( 'VIP_SAML_REFUSE_JETPACK_USER_TOKENS=true' );
		$this->assertRefused( self::USER );
		putenv( 'VIP_SAML_KILL_SWITCH=true' );

		$this->assertSame( self::user_token( self::USER ), self::check( self::user_token( self::USER ) ) );
	}

	public function test_the_opt_in_keeps_the_per_user_filter(): void {
		$this->not_forced();
		putenv( 'VIP_SAML_REFUSE_JETPACK_USER_TOKENS=true' );
		$GLOBALS['__wp_filters']['vip_sso_allow_jetpack_user_token'][10][] = static fn( $allow, $user_id ) => self::USER === $user_id;

		$this->assertSame( self::user_token( self::USER ), self::check( self::user_token( self::USER ) ), 'kept' );
		$this->assertFalse( self::check( self::user_token( 6 ) ), 'another user is refused' );
	}

	public function test_the_opt_in_guards_json_api_on_an_unforced_site(): void {
		$this->not_forced();
		putenv( 'VIP_SAML_REFUSE_JETPACK_USER_TOKENS=true' );
		$inner = self::inner();

		$result = call_user_func( self::json_api_callback( $inner ), self::json_api_args( [ 'internal', self::USER ] ) );

		$this->assertInstanceOf( IXR_Error::class, $result );
		$this->assertSame( 0, $inner->calls );
	}

	public function test_forcing_is_unchanged_with_the_opt_in_on_or_off(): void {
		$this->force();
		$this->assertRefused( self::USER );
		putenv( 'VIP_SAML_REFUSE_JETPACK_USER_TOKENS=true' );
		$this->assertRefused( self::USER );
		putenv( 'VIP_SAML_REFUSE_JETPACK_USER_TOKENS=false' );
		$this->assertRefused( self::USER );
	}

	public function test_reopened_alternative_sign_in_does_not_lift_the_opt_in(): void {
		$this->not_forced();
		putenv( 'VIP_SAML_REFUSE_JETPACK_USER_TOKENS=true' );
		$GLOBALS['__wp_filters']['vip_sso_allow_alt_auth_when_forced'][10][] = '__return_true';

		$this->assertFalse( self::check( self::user_token( self::USER ) ), 'that filter is a forced-SSO opt-out only' );
	}

	// --- forced SSO as it reads at plugins_loaded 2 -----------------------------

	public function test_forced_sso_from_the_constant_is_seen_at_the_first_verification(): void {
		$GLOBALS['__wp_filters']['wpsimplesaml_force'][20] = [ 'WPVIP\\SSO\\Security\\force_sso' ];
		putenv( 'VIP_SAML_FORCE=true' );

		$this->assertFalse( self::check( self::user_token( self::USER ) ) );
	}

	public function test_the_constant_set_to_false_wins_over_the_saved_status_at_the_first_verification(): void {
		$this->force();
		$this->assertRefused( self::USER );
		putenv( 'VIP_SAML_FORCE=false' );

		$this->assertSame( self::user_token( self::USER ), self::check( self::user_token( self::USER ) ) );
	}

	public function test_only_vip_ssos_own_force_callback_decides_at_plugins_loaded_2(): void {
		// Upstream adds its wpsimplesaml_force callback in admin_bootstrap() on
		// plugins_loaded at the default priority, after Jetpack's first
		// verification; force_sso() reads the constant and saved status itself.
		$plugin = (string) file_get_contents( dirname( __DIR__ ) . '/vendor/humanmade/wp-simple-saml/plugin.php' );
		$this->assertMatchesRegularExpression( "/add_action\(\s*'plugins_loaded',\s*__NAMESPACE__\s*\.\s*'\\\\\\\\Admin\\\\\\\\admin_bootstrap'\s*\)/", $plugin );

		$this->force();
		$this->assertFalse( self::check( self::user_token( self::USER ) ) );
	}

	// --- jetpack.jsonAPI --------------------------------------------------------

	public function test_json_api_acting_as_a_refused_user_is_refused_before_jetpack_serves_it(): void {
		$this->force();
		$inner    = self::inner();
		$callback = self::json_api_callback( $inner );

		$result = call_user_func( $callback, self::json_api_args( [ 'internal', self::USER ] ) );

		$this->assertInstanceOf( IXR_Error::class, $result );
		$this->assertSame( 403, $result->code );
		$this->assertSame( 0, $inner->calls, 'json_api() never ran' );
		$this->assertSame(
			[ [ 'event' => 'jetpack_token_refused', 'user_id' => self::USER, 'transport' => 'xmlrpc', 'method' => 'jetpack.jsonAPI' ] ],
			$this->refusals()
		);
	}

	public function test_json_api_with_an_oauth_client_code_for_a_refused_user_is_refused(): void {
		$this->force();
		$inner = self::inner();

		$result = call_user_func( self::json_api_callback( $inner ), self::json_api_args( [ 42, self::USER, 'nonce', str_repeat( 'a', 32 ) ] ) );

		$this->assertInstanceOf( IXR_Error::class, $result );
		$this->assertSame( 0, $inner->calls );
	}

	public function test_json_api_as_the_blog_or_the_owner_is_served(): void {
		$this->force();
		$inner    = self::inner();
		$callback = self::json_api_callback( $inner );

		$this->assertSame( [ 'served', 'nonce', 'hmac' ], call_user_func( $callback, self::json_api_args( [] ) ), 'no user: the blog' );
		$this->assertSame( [ 'served', 'nonce', 'hmac' ], call_user_func( $callback, self::json_api_args( [ 'internal', 0 ] ) ), 'internal 0: the blog' );
		$this->assertSame( [ 'served', 'nonce', 'hmac' ], call_user_func( $callback, self::json_api_args( [ 'internal', self::OWNER ] ) ), 'the owner' );
		$this->assertSame( 3, $inner->calls );
		$this->assertSame( [], $this->refusals() );

		$this->assertInstanceOf( IXR_Error::class, call_user_func( $callback, self::json_api_args( [ 'internal', self::USER ] ) ), 'while another user is refused' );
		$this->assertSame( 3, $inner->calls );
	}

	public function test_json_api_is_served_for_any_user_when_sso_is_not_forced(): void {
		$inner = self::inner();

		$callback = self::json_api_callback( $inner );

		$this->assertSame( [ 'served', 'nonce', 'hmac' ], call_user_func( $callback, self::json_api_args( [ 'internal', self::USER ] ) ) );
		$this->assertSame( 1, $inner->calls );

		$this->force();
		$this->assertInstanceOf( IXR_Error::class, call_user_func( $callback, self::json_api_args( [ 'internal', self::USER ] ) ), 'refused once the site is forced' );
	}

	public function test_json_api_honors_the_per_user_filter(): void {
		$this->force();
		$GLOBALS['__wp_filters']['vip_sso_allow_jetpack_user_token'][10][] = static function ( $allow, $user_id ) {
			return self::USER === $user_id;
		};
		$inner    = self::inner();
		$callback = self::json_api_callback( $inner );

		call_user_func( $callback, self::json_api_args( [ 'internal', self::USER ] ) );
		$this->assertSame( 1, $inner->calls, 'the kept user is served' );

		$this->assertInstanceOf( IXR_Error::class, call_user_func( $callback, self::json_api_args( [ 'internal', 6 ] ) ), 'another user is still refused' );
		$this->assertSame( 1, $inner->calls );
	}

	public function test_the_json_api_guard_is_a_callback_ixr_server_accepts(): void {
		// IXR_Server::call() runs function_exists() on any callback that is
		// not an array, and function_exists() rejects a Closure.
		$inner    = self::inner();
		$callback = self::json_api_callback( $inner );

		$this->assertNotSame( [ $inner, 'json_api' ], $callback, 'jsonAPI is guarded' );
		$this->assertIsArray( $callback );
		$this->assertTrue( is_callable( [ $callback[0], $callback[1] ] ) );
		$this->assertNotInstanceOf( Closure::class, $callback[0] );
	}

	public function test_other_jetpack_methods_are_left_alone(): void {
		$inner   = self::inner();
		$methods = apply_filters( 'jetpack_xmlrpc_unauthenticated_methods', [ 'jetpack.testConnection' => [ $inner, 'json_api' ], 'jetpack.jsonAPI' => [ $inner, 'json_api' ] ], [], false );

		$this->assertSame( [ $inner, 'json_api' ], $methods['jetpack.testConnection'] );
		$this->assertNotSame( [ $inner, 'json_api' ], $methods['jetpack.jsonAPI'], 'jsonAPI is guarded' );
	}

	// --- registration timing ----------------------------------------------------

	public function test_bootstrap_registers_both_filters_last_and_at_once(): void {
		$this->assertSame(
			[ PHP_INT_MAX => [ 'WPVIP\\SSO\\Jetpack\\refuse_user_token' ] ],
			$GLOBALS['__wp_filters']['jetpack_signature_check_token'] ?? null
		);
		$this->assertSame(
			[ PHP_INT_MAX => [ 'WPVIP\\SSO\\Jetpack\\guard_json_api' ] ],
			$GLOBALS['__wp_filters']['jetpack_xmlrpc_unauthenticated_methods'] ?? null
		);
		$this->assertArrayNotHasKey( 'plugins_loaded', $GLOBALS['__wp_filters'], 'registered directly, not deferred to a later hook' );
	}

	public function test_the_filter_is_registered_before_plugins_loaded_2_in_every_install_mode(): void {
		$root = dirname( __DIR__ );

		// Plugin and client-mu-plugin: vip-sso.php calls Jetpack\bootstrap()
		// as a top-level statement, so it runs while the file loads, before
		// WordPress fires plugins_loaded at all.
		$tokens = token_get_all( (string) file_get_contents( $root . '/vip-sso.php' ) );
		$depth  = 0;
		$found  = false;
		$count  = count( $tokens );
		for ( $i = 0; $i < $count; $i++ ) {
			$text = is_array( $tokens[ $i ] ) ? $tokens[ $i ][1] : $tokens[ $i ];
			if ( '{' === $text || ( is_array( $tokens[ $i ] ) && in_array( $tokens[ $i ][0], [ T_CURLY_OPEN, T_DOLLAR_OPEN_CURLY_BRACES ], true ) ) ) {
				++$depth;
			} elseif ( '}' === $text ) {
				--$depth;
			}

			if ( 0 === $depth && is_array( $tokens[ $i ] ) && in_array( $tokens[ $i ][0], [ T_NAME_QUALIFIED, T_STRING ], true ) && 'Jetpack\\bootstrap' === $tokens[ $i ][1] ) {
				$found = true;
			}
		}
		$this->assertTrue( $found, 'vip-sso.php calls Jetpack\\bootstrap() at the top level' );

		// Integrations Center: the platform class requires vip-sso.php on
		// plugins_loaded ahead of Jetpack's priority 2.
		$platform = (string) file_get_contents( $root . '/platform/class-vip-sso-integration.php' );
		$this->assertMatchesRegularExpression( "/add_action\(\s*'plugins_loaded',\s*function\s*\(\)\s*\{.*?require_once \\\$load_path;.*?\},\s*([01])\s*\);/s", $platform );
	}
}
