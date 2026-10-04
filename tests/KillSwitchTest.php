<?php

use PHPUnit\Framework\TestCase;

use function WPVIP\SSO\Security\block_sso_action_when_killed;
use function WPVIP\SSO\Security\block_sso_login_redirect_when_killed;
use function WPVIP\SSO\Security\block_sso_request_when_killed;
use function WPVIP\SSO\Security\custom_sso_for_platform_2fa;
use function WPVIP\SSO\Security\idp_logout_url;
use function WPVIP\SSO\Security\saml_auth;

require_once __DIR__ . '/shims/upstream-instance.php';

/**
 * QA-050-1: the kill switch is absolute. While VIP_SAML_KILL_SWITCH is on,
 * every SSO action (sign-in redirect, ACS and IdP-initiated sign-in, single
 * logout over both bindings, SP metadata, forced SSO's login redirect, and
 * the SP-initiated logout at the IdP) is refused, whatever config or force
 * value a later filter supplies. Each refusal is a 503 with one fixed text
 * and one `kill_switch_blocked` audit line naming the action only. Password
 * login is untouched.
 *
 * SEC-P1: Config\enforce_kill_switch() empties the config only for filters
 * at a lower priority. A filter at PHP_INT_MAX added after VIP SSO runs
 * after it and keeps its config; the request-level refusal is the control,
 * and VIP SSO's own readers (saml_auth(), build_config(), the 2FA answer)
 * check the switch directly. The tests below pin both halves.
 *
 * The e2e case on the kill-switch instance (8093) reproduces the late-filter
 * sign-in QA observed over HTTP: tests/e2e/specs/kill-switch.spec.js.
 */
class KillSwitchTest extends TestCase {

	private const REFUSAL = 'Single sign-on is turned off on this site.';

	/** @var string Audit log of the current test. */
	private $log_file = '';

	/** @var string|false Previous error_log setting. */
	private $previous_log = false;

	protected function setUp(): void {
		putenv( 'VIP_SAML_KILL_SWITCH=1' );
		$GLOBALS['__wp_filters']         = [];
		$GLOBALS['__wp_removed_actions'] = [];
		$GLOBALS['__saml_instance']      = false;
		$this->log_file                  = (string) tempnam( sys_get_temp_dir(), 'vip-sso-ks' );
		$this->previous_log              = ini_set( 'error_log', $this->log_file );
	}

	protected function tearDown(): void {
		putenv( 'VIP_SAML_KILL_SWITCH' );
		unset( $_ENV['VIP_SAML_KILL_SWITCH'] );
		ini_set( 'error_log', (string) $this->previous_log );
		@unlink( $this->log_file ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		$GLOBALS['__wp_filters']         = [];
		$GLOBALS['__wp_removed_actions'] = [];
		$GLOBALS['__saml_instance']      = false;
	}

	/** The audit lines written so far, decoded. */
	private function audit(): array {
		$lines = [];

		foreach ( file( $this->log_file ) ?: [] as $line ) {
			if ( preg_match( '/vip-sso audit (\{.*\})\s*$/', $line, $m ) ) {
				$lines[] = json_decode( $m[1], true );
			}
		}

		return $lines;
	}

	/** A WP request object as parse_request passes it. */
	private static function request( array $query_vars ): object {
		$wp             = new stdClass();
		$wp->query_vars = $query_vars;

		return $wp;
	}

	/** Run $fn, expecting the kill-switch refusal; return its status. */
	private function refusal_status( callable $fn ): int {
		try {
			$fn();
		} catch ( RuntimeException $e ) {
			$this->assertSame( self::REFUSAL, $e->getMessage(), 'one fixed text for every action' );
			return $e->getCode();
		}

		$this->fail( 'the request was not refused' );
	}

	/** A config php-saml would accept, as a late site filter supplies it. */
	private static function late_config(): array {
		return [
			'strict' => true,
			'sp'     => [
				'entityId'                 => 'http://localhost:8093/',
				'assertionConsumerService' => [ 'url' => 'http://localhost:8093/sso/verify' ],
			],
			'idp'    => [
				'entityId'            => 'https://idp.example.test/realm',
				'singleSignOnService' => [ 'url' => 'https://idp.example.test/sso' ],
				'x509cert'            => 'MIIC',
			],
		];
	}

	/** VIP SSO's own wpsimplesaml_config callbacks, registered the way bootstrap() does. */
	private static function register_config_chain(): void {
		$filters = $GLOBALS['__wp_filters'];
		$GLOBALS['__wp_filters'] = [];
		\WPVIP\SSO\bootstrap();
		$registered = $GLOBALS['__wp_filters'];

		$GLOBALS['__wp_filters']                        = $filters;
		$GLOBALS['__wp_filters']['wpsimplesaml_config'] = $registered['wpsimplesaml_config'];
		$GLOBALS['__wp_removed_actions']                = [];
	}

	// --- the request gate ---------------------------------------------------

	public function sso_requests(): array {
		return [
			'/sso/login/'                  => [ 'login', 'login' ],
			'/sso/ (empty means login)'    => [ '', 'login' ],
			'/sso/verify/ (ACS and IdP-initiated)' => [ 'verify', 'verify' ],
			'/sso/sls/'                    => [ 'sls', 'sls' ],
			'/sso/metadata/'               => [ 'metadata', 'metadata' ],
			'/sso/verify/extra/segments'   => [ 'verify/extra/segments', 'verify' ],
			'unknown action'               => [ 'nope', 'other' ],
			'request text never reaches the log' => [ "SENT\u{202E}<script>/x", 'other' ],
			'?sso[]= array'                => [ [ 'verify' ], 'login' ],
		];
	}

	/**
	 * @dataProvider sso_requests
	 */
	public function test_every_sso_request_is_refused_with_one_audit_line( $sso, string $logged ): void {
		$status = $this->refusal_status( fn() => block_sso_request_when_killed( self::request( [ 'sso' => $sso ] ) ) );

		$this->assertSame( 503, $status );
		$this->assertSame( [ [ 'event' => 'kill_switch_blocked', 'action' => $logged ] ], $this->audit(), 'the action name only' );
	}

	public function test_a_request_outside_sso_is_untouched_so_password_login_works(): void {
		block_sso_request_when_killed( self::request( [ 'pagename' => 'wp-login.php' ] ) );
		block_sso_request_when_killed( self::request( [] ) );
		block_sso_request_when_killed( null );

		$this->assertSame( [], $this->audit() );
	}

	public function test_nothing_is_refused_while_the_kill_switch_is_off(): void {
		putenv( 'VIP_SAML_KILL_SWITCH' );

		block_sso_request_when_killed( self::request( [ 'sso' => 'verify' ] ) );
		block_sso_action_when_killed( 'verify' );
		block_sso_login_redirect_when_killed();

		$this->assertSame( [], $this->audit() );
		$this->assertSame( [], $GLOBALS['__wp_removed_actions'] );
	}

	// --- the action hooks ---------------------------------------------------

	public function test_bootstrap_refuses_first_on_parse_request_and_on_every_action_hook(): void {
		$GLOBALS['__wp_filters'] = [];
		\WPVIP\SSO\bootstrap();
		$registered = $GLOBALS['__wp_filters'];
		$GLOBALS['__wp_filters'] = [];

		$this->assertSame( [ 'WPVIP\\SSO\\Security\\block_sso_request_when_killed' ], $registered['parse_request'][ PHP_INT_MIN ] ?? null );
		$this->assertSame( PHP_INT_MIN, min( array_keys( $registered['parse_request'] ) ), 'nothing runs before it' );
		$this->assertContains( 'WPVIP\\SSO\\Security\\block_sso_login_redirect_when_killed', $registered['wp_authenticate'][1] ?? [] );
		$this->assertSame( 2, $GLOBALS['__wp_action_args']['wp_authenticate']['WPVIP\\SSO\\Security\\block_sso_login_redirect_when_killed'] ?? null, 'receives the posted username and password' );
		$this->assertSame( 'WPVIP\\SSO\\Config\\enforce_kill_switch', end( $registered['wpsimplesaml_config'][ PHP_INT_MAX ] ), 'last of VIP SSO\'s own config callbacks' );

		foreach ( [ 'login', 'verify', 'sls', 'metadata' ] as $action ) {
			$hook = $registered[ 'wpsimplesaml_action_' . $action ] ?? [];
			$this->assertSame( PHP_INT_MIN, min( array_keys( $hook ) ), "$action: first in line" );
			$this->assertCount( 1, $hook[ PHP_INT_MIN ] );

			$status = $this->refusal_status( $hook[ PHP_INT_MIN ][0] );
			$this->assertSame( 503, $status, $action );
		}

		$this->assertSame(
			[ 'login', 'verify', 'sls', 'metadata' ],
			array_column( $this->audit(), 'action' )
		);
	}

	// --- QA-050-1: a late config filter cannot bring SSO back ---------------

	public function test_a_late_config_filter_cannot_supply_a_config_while_the_kill_switch_is_on(): void {
		self::register_config_chain();
		add_filter( 'wpsimplesaml_config', fn( $config ) => empty( $config ) ? self::late_config() : $config, 50 );
		add_filter( 'wpsimplesaml_config', fn() => self::late_config(), PHP_INT_MAX - 1 );

		$this->assertSame( [], apply_filters( 'wpsimplesaml_config', [] ), 'kill switch on: empty' );

		// The control: the same late filter does supply its config with the
		// kill switch off, which is what QA's probe signed in with.
		putenv( 'VIP_SAML_KILL_SWITCH' );
		$this->assertSame( self::late_config(), apply_filters( 'wpsimplesaml_config', [] ) );
	}

	/**
	 * PA-vip-sso-018 Expected Output 2: with the kill switch on, a filter at
	 * PHP_INT_MAX - 1 that supplies a full config is audited once, by hook
	 * name only, and every SSO action is still refused (0.5.0 unchanged).
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_a_late_config_while_the_kill_switch_is_on_is_audited_and_still_refused(): void {
		self::register_config_chain();
		add_filter( 'wpsimplesaml_config', fn() => self::late_config(), PHP_INT_MAX - 1 );

		$this->assertSame( [], apply_filters( 'wpsimplesaml_config', [] ), 'kill switch on: empty' );
		$this->assertSame( [], apply_filters( 'wpsimplesaml_config', [] ) );

		$this->assertSame(
			[ [ 'event' => 'config_supplied_after_finalize', 'name' => 'wpsimplesaml_config_late' ] ],
			$this->audit(),
			'one line per request, the hook name only'
		);

		foreach ( [ 'login', 'verify', 'sls', 'metadata' ] as $action ) {
			$this->assertSame( 503, $this->refusal_status( fn() => block_sso_request_when_killed( self::request( [ 'sso' => $action ] ) ) ), "request: $action" );
			$this->assertSame( 503, $this->refusal_status( fn() => block_sso_action_when_killed( $action ) ), "hook: $action" );
		}

		$this->assertFalse( saml_auth(), 'no php-saml instance for VIP SSO callers' );
	}

	/**
	 * SEC-P1: a filter at the same priority as enforce_kill_switch(),
	 * PHP_INT_MAX, added after VIP SSO bootstraps (a theme, a later plugin,
	 * an `init` callback) runs after it, so its config survives the filter
	 * chain. This is the documented best-effort boundary. Every SSO action is
	 * still refused, and every VIP SSO reader still sees no SSO.
	 */
	public function test_a_same_priority_config_filter_added_after_vip_sso_cannot_bring_sso_back(): void {
		self::register_config_chain();
		add_filter( 'wpsimplesaml_config', fn() => self::late_config(), PHP_INT_MAX );
		$GLOBALS['__saml_instance'] = new class() {
			public $called = false;
			public function getSLOurl() {
				return 'https://idp.example.test/slo';
			}
			public function logout() {
				$this->called = true;
				return 'https://idp.example.test/slo?SAMLRequest=x';
			}
		};

		$this->assertSame(
			'WPVIP\\SSO\\Config\\enforce_kill_switch',
			$GLOBALS['__wp_filters']['wpsimplesaml_config'][ PHP_INT_MAX ][1] ?? null,
			'VIP SSO\'s callback sits at PHP_INT_MAX, before the late one'
		);
		$this->assertSame(
			self::late_config(),
			apply_filters( 'wpsimplesaml_config', [] ),
			'best effort only: the later same-priority filter keeps its config (documented)'
		);

		// The control: every SSO action is refused, at the request and on each hook.
		foreach ( [ 'login', 'verify', 'sls', 'metadata' ] as $action ) {
			$this->assertSame( 503, $this->refusal_status( fn() => block_sso_request_when_killed( self::request( [ 'sso' => $action ] ) ) ), "request: $action" );
			$this->assertSame( 503, $this->refusal_status( fn() => block_sso_action_when_killed( $action ) ), "hook: $action" );
		}

		// VIP SSO's own readers check the switch directly.
		$this->assertFalse( saml_auth(), 'no php-saml instance for VIP SSO callers' );
		$this->assertNull( idp_logout_url( [ 'vip_saml' => true, 'vip_saml_name_id' => 'u@example.test' ] ) );
		$this->assertFalse( $GLOBALS['__saml_instance']->called, 'no logout request built' );

		$built = \WPVIP\SSO\Preflight\build_config();
		$this->assertSame( [], $built['config'], 'status surfaces report no config' );
		$this->assertNull( $built['settings'], 'and not valid' );

		$GLOBALS['vip_simple_saml_authenticating'] = true;
		$this->assertFalse( custom_sso_for_platform_2fa( null ), 'no 2FA exemption' );
		unset( $GLOBALS['vip_simple_saml_authenticating'] );

		// Kill switch off: the same instance is used again (control).
		putenv( 'VIP_SAML_KILL_SWITCH' );
		$this->assertSame( $GLOBALS['__saml_instance'], saml_auth() );
	}

	public function test_enforce_kill_switch_passes_any_config_through_when_off(): void {
		putenv( 'VIP_SAML_KILL_SWITCH' );

		$this->assertSame( self::late_config(), \WPVIP\SSO\Config\enforce_kill_switch( self::late_config() ) );
		$this->assertNull( \WPVIP\SSO\Config\enforce_kill_switch( null ) );
	}

	// --- forced SSO's login redirect ----------------------------------------

	public function test_the_forced_login_redirect_is_unhooked_and_a_late_force_filter_is_logged(): void {
		add_filter( 'wpsimplesaml_force', 'WPVIP\\SSO\\Security\\force_sso', 20 );
		add_filter( 'wpsimplesaml_force', '__return_true', 50 );

		$user = 'admin';
		$pass = 'not-a-real-password';
		block_sso_login_redirect_when_killed( $user, $pass );

		$this->assertSame(
			[ [ 'wp_authenticate', 'HumanMade\\SimpleSaml\\authenticate_with_sso', 10 ] ],
			$GLOBALS['__wp_removed_actions'],
			'upstream redirect unhooked; nothing else touched'
		);
		$this->assertSame( [ [ 'event' => 'kill_switch_blocked', 'action' => 'login_redirect' ] ], $this->audit() );
	}

	/**
	 * SEC-P4: wp-login.php runs wp_signon(), and so wp_authenticate, on every
	 * view. An anonymous GET (no username or password) must not write a line,
	 * or anyone could fill the audit log; the redirect is still unhooked.
	 */
	public function test_a_login_form_view_without_credentials_writes_no_kill_switch_line(): void {
		add_filter( 'wpsimplesaml_force', '__return_true', 50 );

		foreach ( [ [ '', '' ], [ 'admin', '' ], [ '', 'not-a-real-password' ], [ null, null ] ] as [ $user, $pass ] ) {
			$GLOBALS['__wp_removed_actions'] = [];
			block_sso_login_redirect_when_killed( $user, $pass );

			$this->assertSame( [ [ 'wp_authenticate', 'HumanMade\\SimpleSaml\\authenticate_with_sso', 10 ] ], $GLOBALS['__wp_removed_actions'], 'the redirect is unhooked on every view' );
		}

		$this->assertSame( [], $this->audit(), 'no line without posted credentials' );

		// A run with no arguments at all (a direct do_action) is a view too.
		block_sso_login_redirect_when_killed();
		$this->assertSame( [], $this->audit() );
	}

	public function test_password_login_is_not_logged_or_refused_when_nothing_forces_sso(): void {
		add_filter( 'wpsimplesaml_force', 'WPVIP\\SSO\\Security\\force_sso', 20 );

		$user = 'admin';
		$pass = 'not-a-real-password';
		block_sso_login_redirect_when_killed( $user, $pass );

		$this->assertSame( [ [ 'wp_authenticate', 'HumanMade\\SimpleSaml\\authenticate_with_sso', 10 ] ], $GLOBALS['__wp_removed_actions'] );
		$this->assertSame( [], $this->audit(), 'an ordinary password login writes no kill switch line' );
	}

	// --- SP-initiated logout at the IdP -------------------------------------

	public function test_no_logout_request_goes_to_the_idp_while_the_kill_switch_is_on(): void {
		$GLOBALS['__saml_instance'] = new class() {
			public $called = false;
			public function getSLOurl() {
				return 'https://idp.example.test/slo';
			}
			public function logout() {
				$this->called = true;
				return 'https://idp.example.test/slo?SAMLRequest=x';
			}
		};

		$this->assertNull( idp_logout_url( [ 'vip_saml' => true, 'vip_saml_name_id' => 'u@example.test' ] ) );
		$this->assertFalse( $GLOBALS['__saml_instance']->called, 'php-saml never built a request' );
		$this->assertSame( [ [ 'event' => 'kill_switch_blocked', 'action' => 'idp_logout' ] ], $this->audit() );
	}

	public function test_a_password_session_logout_writes_no_kill_switch_line(): void {
		$this->assertNull( idp_logout_url( [] ) );
		$this->assertSame( [], $this->audit() );
	}
}
