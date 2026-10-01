<?php
/**
 * R7 (test plan): secret leakage - the class the SecOps reviewer reached for
 * first on vip-workflows (plaintext API keys, #comment-3386). vip-sso's
 * secrets are VIP_SAML_SP_KEY (env-only, no UI) and VIP_SAML_DASHBOARD_TOKEN
 * (env-only, excluded from config_key_map()). DashboardTest already proves
 * the token is sent as a bearer credential and not stored; this file proves
 * the adjacent leak surfaces are clean: the persisted snapshot, GraphQL error
 * messages, the status payload, and the audit-log emitters in src/.
 */

use PHPUnit\Framework\TestCase;

use function WPVIP\SSO\Dashboard\refresh;
use function WPVIP\SSO\Dashboard\graphql;
use function WPVIP\SSO\Dashboard\status;

use const WPVIP\SSO\Dashboard\SNAPSHOT_OPTION;

class SecretHygieneTest extends TestCase {

	private const TOKEN = 'SEKRET-TOKEN-4d9f2a-do-not-log';

	protected function setUp(): void {
		$GLOBALS['__wp_options']        = [];
		$GLOBALS['__wp_site_options']   = [];
		$GLOBALS['__wp_http_responses'] = [];
		$GLOBALS['__wp_http_requests']  = [];
		$GLOBALS['__wp_is_multisite']   = false;
		foreach ( [ 'SYNC', 'TOKEN', 'ORG_ID', 'APP_ID', 'IDP_ID', 'ROLE_MAP', 'ROLE_SOURCE', 'API_URL' ] as $k ) {
			putenv( 'VIP_SAML_DASHBOARD_' . $k );
			unset( $_ENV[ 'VIP_SAML_DASHBOARD_' . $k ] );
		}
		putenv( 'VIP_SAML_KILL_SWITCH' );
	}

	protected function tearDown(): void {
		$this->setUp();
	}

	private function enable(): void {
		putenv( 'VIP_SAML_DASHBOARD_SYNC=true' );
		putenv( 'VIP_SAML_DASHBOARD_TOKEN=' . self::TOKEN );
		putenv( 'VIP_SAML_DASHBOARD_ORG_ID=42' );
	}

	private function queue_json( array $data, int $code = 200 ): void {
		$GLOBALS['__wp_http_responses'][] = [ 'code' => $code, 'body' => json_encode( $data ) ];
	}

	private function idp_response(): array {
		return [ 'data' => [ 'organization' => [
			'id' => 42, 'name' => 'Example Org', 'enforceSSOAccess' => true,
			'identityProviders' => [ 'nodes' => [ [
				'id' => 7, 'displayName' => 'Okta', 'slug' => 'okta', 'provider' => 'saml',
				'entryPoint' => 'https://idp.example.com/sso', 'issuer' => 'https://idp.example.com/entity',
				'certificate' => 'CERT-ONE', 'secondaryCertificate' => '', 'active' => true,
			] ] ],
		] ] ];
	}

	private function roles_response(): array {
		return [ 'data' => [ 'organization' => [ 'users' => [
			'total' => 1, 'nextCursor' => null,
			'nodes' => [ [ 'emailAddress' => 'a@example.com', 'organizationRoles' => [ 'nodes' => [ [ 'roleId' => 'admin' ] ] ], 'applicationRoles' => [ 'nodes' => [] ] ] ],
		] ] ] ];
	}

	public function test_the_token_is_sent_but_never_lands_in_the_stored_snapshot(): void {
		$this->enable();
		$this->queue_json( $this->idp_response() );
		$this->queue_json( $this->roles_response() );

		$snapshot = refresh();
		$this->assertNotInstanceOf( WP_Error::class, $snapshot );

		// Positive: the token really was used, as a bearer header.
		$sent = $GLOBALS['__wp_http_requests'][0]['args']['headers']['Authorization'] ?? '';
		$this->assertSame( 'Bearer ' . self::TOKEN, $sent );

		// Negative: it appears in neither the returned snapshot nor the option
		// actually persisted to the database.
		$this->assertStringNotContainsString( self::TOKEN, json_encode( $snapshot ) );
		$this->assertStringNotContainsString(
			self::TOKEN,
			json_encode( $GLOBALS['__wp_options'][ SNAPSHOT_OPTION ] ?? [] ),
			'the persisted snapshot option must not carry the token'
		);
	}

	public function test_a_graphql_transport_error_message_carries_no_token(): void {
		$this->enable();
		$this->queue_json( [ 'errors' => [ [ 'message' => 'nope' ] ] ], 500 );

		$err = graphql( 'query { organization { id } }' );

		$this->assertInstanceOf( WP_Error::class, $err );
		$this->assertStringNotContainsString( self::TOKEN, $err->get_error_message() );
		$this->assertStringNotContainsString( self::TOKEN, $err->get_error_code() );
	}

	public function test_the_status_payload_carries_no_token(): void {
		$this->enable();
		$this->assertStringNotContainsString( self::TOKEN, json_encode( status() ) );
	}

	/**
	 * Static guard: no audit-log emitter in src/ interpolates a secret. Every
	 * emitter call starts on one line (error_log(...), log_event(...),
	 * log_once(...), and the SOAP logout refusal path soap_logout_refused(...));
	 * assert none of those lines names a secret-bearing variable or the SP
	 * private key field.
	 */
	public function test_no_log_emitter_references_a_secret(): void {
		$needles = [ '$token', 'privateKey', 'sp_key', 'SP_KEY', 'DASHBOARD_TOKEN', '$key ', '$key)', '$pem', '$secret' ];
		$dir     = dirname( __DIR__ ) . '/src';

		foreach ( glob( $dir . '/*.php' ) as $file ) {
			foreach ( file( $file ) as $n => $line ) {
				if ( ! preg_match( '/\b(error_log|log_event|log_once|soap_logout_refused)\s*\(/', $line ) ) {
					continue;
				}
				foreach ( $needles as $needle ) {
					$this->assertStringNotContainsString(
						$needle,
						$line,
						sprintf( '%s:%d logs a value that looks like a secret', basename( $file ), $n + 1 )
					);
				}
			}
		}
	}
}
