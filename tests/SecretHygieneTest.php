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
	 * Every audit-log emitter call in a PHP file, from its name through its
	 * closing parenthesis, with comments removed: [ line => call text ].
	 * Tokenized, so a call split over several lines is read whole and a
	 * parenthesis inside a string is not counted. A function definition is
	 * not a call and is skipped.
	 */
	private static function emitter_calls( string $file ): array {
		$tokens = array_values(
			array_filter(
				token_get_all( (string) file_get_contents( $file ) ),
				static fn( $t ) => ! ( is_array( $t ) && in_array( $t[0], [ T_COMMENT, T_DOC_COMMENT ], true ) )
			)
		);
		$text   = static fn( $t ) => is_array( $t ) ? $t[1] : $t;
		$blank  = static fn( $t ) => is_array( $t ) && T_WHITESPACE === $t[0];
		$calls  = [];
		$count  = count( $tokens );

		for ( $i = 0; $i < $count; $i++ ) {
			if ( ! is_array( $tokens[ $i ] ) ) {
				continue;
			}
			$name = substr( (string) strrchr( '\\' . $tokens[ $i ][1], '\\' ), 1 );
			if ( ! preg_match( '/\b(error_log|log_event|log_once|soap_logout_refused|refuse_sign_in)\s*\(/', $name . '(' ) ) {
				continue;
			}

			$prev = $i - 1;
			while ( $prev >= 0 && $blank( $tokens[ $prev ] ) ) {
				--$prev;
			}
			if ( $prev >= 0 && is_array( $tokens[ $prev ] ) && T_FUNCTION === $tokens[ $prev ][0] ) {
				continue;
			}

			$j = $i + 1;
			while ( $j < $count && $blank( $tokens[ $j ] ) ) {
				++$j;
			}
			if ( $j >= $count || '(' !== $tokens[ $j ] ) {
				continue;
			}

			$call  = $name;
			$depth = 0;
			for ( ; $j < $count; $j++ ) {
				$call .= $text( $tokens[ $j ] );
				if ( '(' === $tokens[ $j ] ) {
					++$depth;
				} elseif ( ')' === $tokens[ $j ] && 0 === --$depth ) {
					break;
				}
			}
			$calls[ $tokens[ $i ][2] ] = $call;
		}

		return $calls;
	}

	/**
	 * Static guard: no audit-log emitter in src/ interpolates a secret. Every
	 * error_log(), log_event(), log_once(), soap_logout_refused() (the SOAP
	 * logout refusal path), and refuse_sign_in() (the sign-in refusal path)
	 * call is read in full through its closing parenthesis, including calls
	 * whose arguments span several lines;
	 * assert none names a secret-bearing variable or the SP private key field.
	 */
	public function test_no_log_emitter_references_a_secret(): void {
		$needles    = [ '$token', 'privateKey', 'sp_key', 'SP_KEY', 'DASHBOARD_TOKEN', '$key ', '$key)', '$pem', '$secret' ];
		$dir        = dirname( __DIR__ ) . '/src';
		$calls      = 0;
		$multi_line = 0;
		$refusals   = 0;

		foreach ( glob( $dir . '/*.php' ) as $file ) {
			foreach ( self::emitter_calls( $file ) as $line => $call ) {
				++$calls;
				if ( 0 === strpos( $call, 'refuse_sign_in' ) ) {
					++$refusals;
				}
				if ( false !== strpos( $call, "\n" ) ) {
					++$multi_line;
				}
				foreach ( $needles as $needle ) {
					$this->assertStringNotContainsString(
						$needle,
						$call,
						sprintf( '%s:%d logs a value that looks like a secret', basename( $file ), $line )
					);
				}
			}
		}

		$this->assertGreaterThan( 0, $calls, 'emitter calls were found' );
		$this->assertGreaterThan( 0, $multi_line, 'multi-line emitter calls are read in full' );
		$this->assertGreaterThan( 10, $refusals, 'refuse_sign_in call sites are in scope (non-vacuous)' );
	}

	/**
	 * SEC-F4: audit lines carry fixed codes, never library or exception text,
	 * which can quote values a sender chose. No emitter call in src/ passes
	 * an exception message or php-saml's error reason.
	 */
	public function test_no_log_emitter_carries_exception_or_library_text(): void {
		$needles = [ 'getMessage', 'getLastErrorReason', 'getErrorReason' ];
		$calls   = 0;

		foreach ( glob( dirname( __DIR__ ) . '/src/*.php' ) as $file ) {
			foreach ( self::emitter_calls( $file ) as $line => $call ) {
				++$calls;
				foreach ( $needles as $needle ) {
					$this->assertStringNotContainsString(
						$needle,
						$call,
						sprintf( '%s:%d logs message text; log a fixed code instead', basename( $file ), $line )
					);
				}
			}
		}

		$this->assertGreaterThan( 0, $calls, 'emitter calls were found' );
	}

	/**
	 * PA-vip-sso-106: the refused VIP Support password line identifies the
	 * account by ID only. The login is attacker-chosen or personal data and
	 * stays out of the audit log on this event.
	 */
	public function test_the_vip_support_refusal_line_carries_no_login(): void {
		$found = 0;

		foreach ( glob( dirname( __DIR__ ) . '/src/*.php' ) as $file ) {
			foreach ( self::emitter_calls( $file ) as $line => $call ) {
				if ( false === strpos( $call, 'vip_support_login_refused' ) ) {
					continue;
				}
				++$found;
				$this->assertStringNotContainsString( 'user_login', $call, sprintf( '%s:%d logs a login', basename( $file ), $line ) );
			}
		}

		$this->assertGreaterThan( 0, $found, 'the refusal emitter is in scope (non-vacuous)' );
	}

	/** The scanner reads a call split over lines through its closing parenthesis, and skips definitions. */
	public function test_the_emitter_scan_reads_multi_line_calls_whole(): void {
		$file = tempnam( sys_get_temp_dir(), 'vip-sso-hygiene' );
		file_put_contents(
			$file,
			"<?php\nfunction log_event( \$e, \$d ) {}\nlog_event(\n\t'x', // a ( comment\n\t[ 'k' => ')', 'v' => \$value ]\n);\n\\WPVIP\\SSO\\log_once( 'y', [] );\n\$other->error_log ( 'z' );\n"
		);
		$calls = self::emitter_calls( $file );
		unlink( $file );

		$this->assertSame( [ 3, 7, 8 ], array_keys( $calls ) );
		$this->assertStringContainsString( '$value ]', $calls[3], 'the argument on a later line is scanned' );
		$this->assertStringEndsWith( ')', $calls[3] );
		$this->assertStringNotContainsString( 'comment', $calls[3] );
		$this->assertSame( "log_once( 'y', [] )", $calls[7] );
	}
}
