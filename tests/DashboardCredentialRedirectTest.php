<?php
/**
 * The VIP Dashboard API token must never leave the configured API origin.
 *
 * Dashboard\graphql() sends VIP_SAML_DASHBOARD_TOKEN, an organization-scoped
 * VIP Public API token, as `Authorization: Bearer` on every request, through
 * wp_remote_post() with no `redirection` argument, so WordPress's default of
 * five hops applied. WordPress re-sends request headers to a redirect target
 * even when it is a different origin: demonstrated inside a wp-env container
 * during the VIP DAM review with two servers, the second logging the
 * Authorization header verbatim. That is the same class as the DAM's
 * federation credential finding, found on this plugin in a second pass.
 *
 * The default target is VIP's own API, so reaching it needs something that can
 * shape that API's responses, or an operator pointing VIP_SAML_DASHBOARD_API_URL
 * at a redirector. What leaks is the token itself, which is not bound by this
 * plugin's query-only allow-list: that allow-list constrains what the plugin
 * sends, not what the token can do in someone else's hands.
 */

use PHPUnit\Framework\TestCase;

use function WPVIP\SSO\Dashboard\graphql;

class DashboardCredentialRedirectTest extends TestCase {

	protected function setUp(): void {
		$GLOBALS['__wp_http_responses'] = [];
		$GLOBALS['__wp_http_requests']  = [];
		putenv( 'VIP_SAML_DASHBOARD_TOKEN=secret-token-value' );
		putenv( 'VIP_SAML_DASHBOARD_API_URL' );
		putenv( 'VIP_SAML_KILL_SWITCH' );
	}

	protected function tearDown(): void {
		putenv( 'VIP_SAML_DASHBOARD_TOKEN' );
		$GLOBALS['__wp_http_responses'] = [];
		$GLOBALS['__wp_http_requests']  = [];
	}

	public function test_the_credentialed_request_does_not_follow_redirects(): void {
		$GLOBALS['__wp_http_responses'][] = [ 'code' => 200, 'body' => json_encode( [ 'data' => [ 'ok' => true ] ] ) ];

		graphql( 'query Probe { ok }' );

		$this->assertCount( 1, $GLOBALS['__wp_http_requests'] );
		$args = $GLOBALS['__wp_http_requests'][0]['args'];

		// The header this is about is in fact being sent; otherwise the guard
		// below would be asserting nothing.
		$this->assertSame( 'Bearer secret-token-value', $args['headers']['Authorization'] ?? null );

		$this->assertArrayHasKey( 'redirection', $args, 'Without an explicit value WordPress follows five redirects.' );
		$this->assertSame( 0, (int) $args['redirection'], 'A request carrying the Dashboard token must not follow a redirect.' );
	}

	public function test_a_redirecting_api_is_reported_as_a_refusal_not_an_outage(): void {
		$GLOBALS['__wp_http_responses'][] = [ 'code' => 302, 'body' => '' ];

		$result = graphql( 'query Probe { ok }' );

		$this->assertInstanceOf( WP_Error::class, $result );
		$this->assertSame( 'api_redirected', $result->get_error_code() );
		$this->assertStringNotContainsString( 'secret-token-value', $result->get_error_message() );
	}
}
