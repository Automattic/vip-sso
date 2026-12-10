<?php
/**
 * PA-vip-sso-198: a plain GET to /sso/verify, /sso/sls or /sso/login on a
 * site with no SSO configuration answers 400, never 500.
 *
 * Root cause: upstream's endpoint() (template_redirect 9) calls wp_die() with
 * no status when instance() is false, and core answers that with 500, before
 * any wpsimplesaml_action_* hook (and so before the verify-time die handler)
 * runs. Security\refuse_sso_endpoint_when_unconfigured() answers first, at
 * template_redirect 8.
 */

use PHPUnit\Framework\TestCase;

use function WPVIP\SSO\Security\refuse_sso_endpoint_when_unconfigured;

require_once __DIR__ . '/shims/upstream-instance.php';

class UnconfiguredEndpointTest extends TestCase {

	private const TEXT = 'Single sign-on is not configured.';

	private string $log_file = '';
	private $previous_log    = false;

	protected function setUp(): void {
		putenv( 'VIP_SAML_KILL_SWITCH' );
		unset( $_ENV['VIP_SAML_KILL_SWITCH'] );
		$this->log_file     = (string) tempnam( sys_get_temp_dir(), 'vip-sso-unconf' );
		$this->previous_log = ini_set( 'error_log', $this->log_file );
		$this->reset_state();
	}

	protected function tearDown(): void {
		putenv( 'VIP_SAML_KILL_SWITCH' );
		ini_set( 'error_log', (string) $this->previous_log );
		@unlink( $this->log_file ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		$this->reset_state();
		unset( $GLOBALS['wp_query'] );
	}

	private function reset_state(): void {
		$GLOBALS['__wp_filters']         = [];
		$GLOBALS['__saml_instance']      = false;
		$GLOBALS['__wp_object_cache']    = [];
		$GLOBALS['__wp_cache_adds']      = [];
		$GLOBALS['__wp_write_calls']     = [];
		$GLOBALS['__wp_current_blog']    = 1;
		$GLOBALS['__wp_current_user_id'] = 0;
	}

	private function audit(): array {
		$lines = [];

		foreach ( file( $this->log_file ) ?: [] as $line ) {
			if ( preg_match( '/vip-sso audit (\{.*\})\s*$/', $line, $m ) ) {
				$lines[] = json_decode( $m[1], true );
			}
		}

		return $lines;
	}

	private static function request( $sso ): void {
		$GLOBALS['wp_query'] = (object) [ 'query_vars' => [ 'sso' => $sso ] ];
	}

	/** The status and text the request dies with, or null when it returned. */
	private function outcome(): ?array {
		try {
			refuse_sso_endpoint_when_unconfigured();
		} catch ( RuntimeException $e ) {
			return [ $e->getCode(), $e->getMessage() ];
		}

		return null;
	}

	private static function configure(): void {
		$GLOBALS['__saml_instance'] = new \OneLogin\Saml2\Auth( [
			'strict' => true,
			'sp'     => [
				'entityId'                 => 'https://example.com/',
				'assertionConsumerService' => [ 'url' => 'https://example.com/sso/verify' ],
			],
			'idp'    => [
				'entityId'            => 'https://idp.example.org/metadata',
				'singleSignOnService' => [ 'url' => 'https://idp.example.org/sso' ],
				'x509cert'            => 'MIICcert',
			],
		] );
	}

	// --- Not configured: 400 for each endpoint ---

	public function endpoints(): array {
		return [
			'verify'                 => [ 'verify', 'verify' ],
			'verify with segments'   => [ 'verify/extra', 'verify' ],
			'sls'                    => [ 'sls', 'sls' ],
			'login'                  => [ 'login', 'login' ],
			'empty means login'      => [ '', 'login' ],
			'unknown action'         => [ 'nope', 'other' ],
			'request text not logged' => [ "x\u{202E}<script>", 'other' ],
		];
	}

	/** @dataProvider endpoints */
	public function test_an_unconfigured_site_answers_400_with_one_text_and_one_audit_line( string $sso, string $logged ): void {
		self::request( $sso );

		$this->assertSame( [ 400, self::TEXT ], $this->outcome() );
		$this->assertSame( [ [ 'event' => 'sso_endpoint_unconfigured', 'action' => $logged ] ], $this->audit() );
	}

	public function test_the_audit_line_is_written_once_an_hour_for_each_site_and_action(): void {
		self::request( 'verify' );

		for ( $i = 0; $i < 5; $i++ ) {
			$this->assertSame( 400, $this->outcome()[0], 'refused every time' );
		}

		$this->assertCount( 1, $this->audit(), 'one line for five requests' );

		self::request( 'sls' );
		$this->outcome();
		$this->outcome();
		$this->assertSame( [ 'verify', 'sls' ], array_column( $this->audit(), 'action' ), 'another action, another line' );

		$GLOBALS['__wp_current_blog'] = 2;
		self::request( 'verify' );
		$this->outcome();
		$this->assertSame( [ 'verify', 'sls', 'verify' ], array_column( $this->audit(), 'action' ), 'another site, its own hour' );
		$this->assertSame( [], $GLOBALS['__wp_write_calls'], 'nothing is written to the database' );
	}

	// --- Configured, or not this hook's request: unchanged ---

	/** @dataProvider endpoints */
	public function test_a_configured_site_is_left_to_upstream( string $sso ): void {
		self::configure();
		self::request( $sso );

		$this->assertNull( $this->outcome(), 'returns: no output, no die, no audit line' );
		$this->assertSame( [], $this->audit() );
	}

	public function test_metadata_is_left_to_the_metadata_hook(): void {
		foreach ( [ 'metadata', 'metadata/', 'metadata/extra' ] as $sso ) {
			self::request( $sso );
			$this->assertNull( $this->outcome(), $sso );
		}

		$this->assertSame( [], $this->audit() );
	}

	public function test_a_request_outside_the_sso_endpoint_is_left_alone(): void {
		$GLOBALS['wp_query'] = (object) [ 'query_vars' => [] ];
		$this->assertNull( $this->outcome() );

		unset( $GLOBALS['wp_query'] );
		$this->assertNull( $this->outcome() );
		$this->assertSame( [], $this->audit() );
	}

	public function test_the_kill_switch_keeps_its_own_status_and_text(): void {
		putenv( 'VIP_SAML_KILL_SWITCH=1' );
		self::request( 'verify' );

		$this->assertNull( $this->outcome(), 'not answered here; parse_request refuses it with 503 before this hook' );
		$this->assertSame( [], $this->audit() );

		// And the kill switch's own refusal is still 503.
		try {
			\WPVIP\SSO\Security\block_sso_request_when_killed( (object) [ 'query_vars' => [ 'sso' => 'verify' ] ] );
			$this->fail( 'not refused' );
		} catch ( RuntimeException $e ) {
			$this->assertSame( 503, $e->getCode() );
		}
	}

	// --- Wiring ---

	public function test_hooked_one_ahead_of_upstreams_endpoint(): void {
		$root = dirname( __DIR__ );
		$src  = (string) file_get_contents( $root . '/src/namespace.php' );

		$this->assertStringContainsString( "add_action( 'template_redirect', __NAMESPACE__ . '\\\\Security\\\\refuse_sso_endpoint_when_unconfigured', 8 );", $src );
		$this->assertStringContainsString( "add_action( 'template_redirect', __NAMESPACE__ . '\\\\endpoint', 9 );", (string) file_get_contents( $root . '/vendor/humanmade/wp-simple-saml/inc/namespace.php' ) );
	}
}
