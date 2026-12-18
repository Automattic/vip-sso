<?php
/**
 * R7 (test plan): secret leakage - the class the SecOps reviewer reached for
 * first on vip-workflows (plaintext API keys, #comment-3386). vip-sso's one
 * secret is VIP_SAML_SP_KEY (env-only, no UI). This file proves the leak
 * surfaces are clean: the status payload and the audit-log emitters in src/.
 * (The VIP Dashboard sync token is gone with the sync; the
 * leftover-setting warning that names it is covered by PreflightTest.)
 */

use PHPUnit\Framework\TestCase;

class SecretHygieneTest extends TestCase {

	private const KEY = 'SEKRET-KEY-4d9f2a-do-not-log';

	protected function setUp(): void {
		$GLOBALS['__wp_options']      = [];
		$GLOBALS['__wp_site_options'] = [];
		$GLOBALS['__wp_is_multisite'] = false;
		putenv( 'VIP_SAML_KILL_SWITCH' );
		putenv( 'VIP_SAML_SP_KEY' );
	}

	protected function tearDown(): void {
		$this->setUp();
	}

	public function test_the_status_payload_carries_no_sp_key(): void {
		putenv( 'VIP_SAML_SP_KEY=' . self::KEY );

		$this->assertStringNotContainsString( self::KEY, json_encode( \WPVIP\SSO\Abilities\status() ) );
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
		$needles    = [ '$token', 'privateKey', '$sp_key', 'sealed_key', 'SP_KEY', 'DASHBOARD_TOKEN', '$key ', '$key)', '$pem', '$secret' ];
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
				// Allowlisted, by exact expression: admin-idps.php log_refused() logs an
				// IdP list key (a short public handle such as `brand-b`, not a credential)
				// and only after it matches Idps\KEY_PATTERN, else ''. Only that guarded
				// expression is removed; the rest of the call is still scanned.
				$scanned = 'admin-idps.php' === basename( $file )
					? str_replace( "1 === preg_match( Idps\\KEY_PATTERN, \$key ) ? \$key : ''", '', $call )
					: $call;

				foreach ( $needles as $needle ) {
					$this->assertStringNotContainsString(
						$needle,
						$scanned,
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
	 * The refused VIP Support password line identifies the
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
