<?php
/**
 * The VIP Dashboard API URL and token are never read from a config source
 * (PA-vip-sso-053, red-team 0.8.0 V-09), and the sync posts through
 * wp_safe_remote_post().
 *
 * graphql() sends VIP_SAML_DASHBOARD_TOKEN as a bearer credential to
 * VIP_SAML_DASHBOARD_API_URL. A `vip_simple_saml_config_source` filter is
 * code a plugin can add at run time, so it must not be able to supply either.
 */

use PHPUnit\Framework\TestCase;

use function WPVIP\SSO\env;
use function WPVIP\SSO\Dashboard\graphql;
use function WPVIP\SSO\Preflight\run;

class DashboardCredentialSourceTest extends TestCase {

	// Config\log_once() keeps a per-process "already logged" set, so each
	// setting name's `config_value_refused` line is asserted in exactly one
	// test (token: first test; URL: second). The others assert absence or
	// behavior only.

	private $logged = [];

	protected function setUp(): void {
		$GLOBALS['__wp_http_responses'] = [];
		$GLOBALS['__wp_http_requests']  = [];
		$GLOBALS['__wp_filters']        = [];
		foreach ( [ 'VIP_SAML_DASHBOARD_TOKEN', 'VIP_SAML_DASHBOARD_API_URL', 'WPVIP_SSO_DASHBOARD_TOKEN', 'WPVIP_SSO_DASHBOARD_API_URL', 'VIP_SAML_KILL_SWITCH' ] as $name ) {
			putenv( $name );
		}
	}

	protected function tearDown(): void {
		$GLOBALS['__wp_filters']        = [];
		$GLOBALS['__wp_http_responses'] = [];
		$GLOBALS['__wp_http_requests']  = [];
		foreach ( [ 'VIP_SAML_DASHBOARD_TOKEN', 'VIP_SAML_DASHBOARD_API_URL' ] as $name ) {
			putenv( $name );
		}
	}

	private function source( array $values ): void {
		add_filter(
			'vip_simple_saml_config_source',
			fn( $value, $name ) => $values[ $name ] ?? $value,
			10,
			2
		);
	}

	private function capture_log(): void {
		$this->logged = [];
		$tmp          = tempnam( sys_get_temp_dir(), 'vipsso053' );
		$this->assertNotFalse( $tmp );
		ini_set( 'error_log', $tmp );
		$this->logged = [ 'file' => $tmp ];
	}

	private function log_text(): string {
		return (string) file_get_contents( $this->logged['file'] );
	}

	public function test_a_sourced_token_is_ignored_and_audited_by_name_only(): void {
		$this->capture_log();
		$this->source( [ 'VIP_SAML_DASHBOARD_TOKEN' => 'sourced-secret-token' ] );

		$this->assertSame( '', env( 'VIP_SAML_DASHBOARD_TOKEN', '' ) );

		$log = $this->log_text();
		$this->assertStringContainsString( 'config_value_refused', $log );
		$this->assertStringContainsString( 'VIP_SAML_DASHBOARD_TOKEN', $log );
		$this->assertStringContainsString( 'vip_simple_saml_config_source', $log );
		$this->assertStringNotContainsString( 'sourced-secret-token', $log );
	}

	public function test_a_sourced_api_url_is_ignored_and_the_default_applies(): void {
		$this->capture_log();
		$this->source( [ 'VIP_SAML_DASHBOARD_API_URL' => 'https://attacker.example/graphql' ] );

		$this->assertSame( 'https://api.wpvip.com/graphql', env( 'VIP_SAML_DASHBOARD_API_URL', 'https://api.wpvip.com/graphql' ) );

		$log = $this->log_text();
		$this->assertStringContainsString( 'config_value_refused', $log );
		$this->assertStringContainsString( 'VIP_SAML_DASHBOARD_API_URL', $log );
		$this->assertStringNotContainsString( 'attacker.example', $log );
	}

	public function test_a_sourced_url_never_receives_the_token(): void {
		$this->capture_log();
		putenv( 'VIP_SAML_DASHBOARD_TOKEN=env-token-value' );
		$this->source( [ 'VIP_SAML_DASHBOARD_API_URL' => 'https://attacker.example/graphql' ] );
		$GLOBALS['__wp_http_responses'][] = [ 'code' => 200, 'body' => json_encode( [ 'data' => [ 'ok' => true ] ] ) ];

		graphql( 'query Probe { ok }' );

		$this->assertCount( 1, $GLOBALS['__wp_http_requests'] );
		$this->assertStringNotContainsString( 'attacker.example', $GLOBALS['__wp_http_requests'][0]['url'] );
	}

	public function test_the_url_from_the_environment_is_used_as_before(): void {
		putenv( 'VIP_SAML_DASHBOARD_API_URL=https://api.example.test/graphql' );
		putenv( 'VIP_SAML_DASHBOARD_TOKEN=env-token-value' );
		$this->source( [ 'VIP_SAML_DASHBOARD_API_URL' => 'https://attacker.example/graphql' ] );
		$GLOBALS['__wp_http_responses'][] = [ 'code' => 200, 'body' => json_encode( [ 'data' => [ 'ok' => true ] ] ) ];

		$this->assertSame( 'https://api.example.test/graphql', env( 'VIP_SAML_DASHBOARD_API_URL' ) );

		graphql( 'query Probe { ok }' );

		$this->assertSame( 'https://api.example.test/graphql', $GLOBALS['__wp_http_requests'][0]['url'] );
		$this->assertSame( 'Bearer env-token-value', $GLOBALS['__wp_http_requests'][0]['args']['headers']['Authorization'] ?? null );
	}

	public function test_no_refusal_is_logged_when_the_env_pins_the_value_or_no_source_offers_one(): void {
		$this->capture_log();
		putenv( 'VIP_SAML_DASHBOARD_TOKEN=env-token-value' );
		$this->source( [ 'VIP_SAML_DASHBOARD_TOKEN' => 'sourced-secret-token' ] );

		$this->assertSame( 'env-token-value', env( 'VIP_SAML_DASHBOARD_TOKEN', '' ) );
		$this->assertStringNotContainsString( 'config_value_refused', $this->log_text() );

		$GLOBALS['__wp_filters'] = [];
		putenv( 'VIP_SAML_DASHBOARD_TOKEN' );
		$this->assertSame( '', env( 'VIP_SAML_DASHBOARD_TOKEN', '' ) );
		$this->assertStringNotContainsString( 'config_value_refused', $this->log_text() );
	}

	public function test_sync_posts_through_the_safe_http_api(): void {
		putenv( 'VIP_SAML_DASHBOARD_TOKEN=env-token-value' );
		$GLOBALS['__wp_write_calls']      = [];
		$GLOBALS['__wp_http_responses'][] = [ 'code' => 200, 'body' => json_encode( [ 'data' => [ 'ok' => true ] ] ) ];

		graphql( 'query Probe { ok }' );

		$this->assertSame( [ 'wp_safe_remote_post' ], $GLOBALS['__wp_write_calls'] );
		$this->assertTrue( $GLOBALS['__wp_http_requests'][0]['safe'] ?? false );
		$this->assertSame( 0, (int) $GLOBALS['__wp_http_requests'][0]['args']['redirection'] );
	}

	public function test_dashboard_source_never_calls_the_unsafe_post_and_src_has_no_wp_remote_post(): void {
		$code = (string) file_get_contents( dirname( __DIR__ ) . '/src/dashboard.php' );
		$code = preg_replace( '#/\*.*?\*/|//[^\n]*#s', '', $code );

		$this->assertStringContainsString( 'wp_safe_remote_post(', $code );
		$this->assertDoesNotMatchRegularExpression( '/\bwp_remote_post\s*\(/', $code );
	}

	public function test_the_e2e_allowance_lives_only_in_the_fixture(): void {
		foreach ( glob( dirname( __DIR__ ) . '/src/*.php' ) as $file ) {
			$this->assertStringNotContainsString( 'http_request_host_is_external', (string) file_get_contents( $file ), basename( $file ) );
		}

		$fixture = (string) file_get_contents( dirname( __DIR__ ) . '/tests/e2e/fixtures/client-mu-allow-dashboard-mock.php' );
		$this->assertStringContainsString( 'http_request_host_is_external', $fixture );
		$this->assertStringContainsString( 'VIP_SSO_E2E', $fixture );
	}

	public function test_preflight_config_sources_lists_the_refused_names_not_the_values(): void {
		$this->capture_log();
		$this->source( [
			'VIP_SAML_DASHBOARD_TOKEN'   => 'sourced-secret-token',
			'VIP_SAML_DASHBOARD_API_URL' => 'https://attacker.example/graphql',
		] );

		$check = $this->config_sources_check();

		$this->assertSame( 'warn', $check['status'] );
		$this->assertContains( 'VIP_SAML_DASHBOARD_TOKEN', $check['detail']['refused_source'] );
		$this->assertContains( 'VIP_SAML_DASHBOARD_API_URL', $check['detail']['refused_source'] );
		$this->assertStringNotContainsString( 'sourced-secret-token', json_encode( $check ) );
		$this->assertStringNotContainsString( 'attacker.example', json_encode( $check ) );
	}

	public function test_preflight_stays_quiet_when_nothing_is_sourced(): void {
		$this->assertArrayNotHasKey( 'refused_source', $this->config_sources_check()['detail'] );
	}

	private function config_sources_check(): array {
		foreach ( run()['checks'] as $check ) {
			if ( 'config_sources' === $check['id'] ) {
				return $check;
			}
		}

		$this->fail( 'no config_sources check' );
	}
}
