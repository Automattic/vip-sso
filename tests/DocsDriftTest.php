<?php
/**
 * Docs that describe the code must keep up with it. Each of these drifted
 * once because nothing checked it:
 *
 *   - every audit event src/ writes has a row in the docs/guides/audit-log.md
 *     events table, so a log line found in Runtime Logs can be looked up,
 *     and every row there is an event src/ still writes, so nobody writes a
 *     detection rule for a line that never comes;
 *   - every e2e spec file has a row in tests/e2e/README.md, every row there
 *     has a spec file, and the spec count there is the real one;
 *   - no tracked text file names a customer, the denylist helper included,
 *     since it holds only hashes of the names (docs/guides/ is also covered,
 *     with more patterns, by PA003DocsAndWiringTest).
 */

use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/shims/docs-denylist.php';

class DocsDriftTest extends TestCase {

	/** Functions whose first argument, when a string literal, is an audit event name. */
	private const EMITTERS = [ 'log_event', 'log_once', 'soap_logout_refused' ];

	private static function root(): string {
		return dirname( __DIR__ );
	}

	/**
	 * Tokens of a PHP file without comments or whitespace, as
	 * StaticGuardsTest::source_without_comments() reads it, so a commented-out
	 * call is not an event.
	 *
	 * @return array<int, array{0:int|string, 1:string}>
	 */
	private static function code_tokens( string $file ): array {
		$tokens = [];
		foreach ( token_get_all( (string) file_get_contents( $file ) ) as $token ) {
			$token = is_array( $token ) ? [ $token[0], $token[1] ] : [ $token, $token ];
			if ( in_array( $token[0], [ T_COMMENT, T_DOC_COMMENT, T_WHITESPACE ], true ) ) {
				continue;
			}
			$tokens[] = $token;
		}
		return $tokens;
	}

	/** The function a name token calls, without any namespace (`\A\B\log_event` is `log_event`). */
	private static function called_name( array $token ): ?string {
		if ( ! in_array( $token[0], [ T_STRING, T_NAME_QUALIFIED, T_NAME_FULLY_QUALIFIED ], true ) ) {
			return null;
		}
		$parts = explode( '\\', $token[1] );
		return end( $parts );
	}

	/**
	 * Every audit event name written by src/*.php, mapped to where it is
	 * written: string-literal first arguments to the EMITTERS, and
	 * `"event":"<name>"` inside an error_log() call. A variable first
	 * argument (the forwards inside log_once() and soap_logout_refused()) is
	 * skipped; its callers are counted instead.
	 *
	 * @return array<string, string[]> event => files that write it
	 */
	private static function emitted_events(): array {
		$events = [];

		foreach ( glob( self::root() . '/src/*.php' ) as $file ) {
			$where  = 'src/' . basename( $file );
			$tokens = self::code_tokens( $file );
			$count  = count( $tokens );

			for ( $i = 0; $i < $count - 2; $i++ ) {
				$name = self::called_name( $tokens[ $i ] );

				if ( null === $name || '(' !== $tokens[ $i + 1 ][0] ) {
					continue;
				}

				$before = $tokens[ $i - 1 ][0] ?? null;
				if ( in_array( $before, [ T_FUNCTION, T_OBJECT_OPERATOR, T_NULLSAFE_OBJECT_OPERATOR, T_DOUBLE_COLON ], true ) ) {
					continue; // A definition or a method, not a call to the function.
				}

				if ( in_array( $name, self::EMITTERS, true ) ) {
					if ( T_CONSTANT_ENCAPSED_STRING === $tokens[ $i + 2 ][0] ) {
						$events[ substr( $tokens[ $i + 2 ][1], 1, -1 ) ][] = $where;
					}
					continue;
				}

				if ( 'error_log' !== $name ) {
					continue;
				}

				// The whole argument list, to the matching parenthesis.
				$text  = '';
				$depth = 0;
				for ( $j = $i + 1; $j < $count; $j++ ) {
					$depth += ( '(' === $tokens[ $j ][0] ) - ( ')' === $tokens[ $j ][0] );
					$text  .= $tokens[ $j ][1];
					if ( 0 === $depth ) {
						break;
					}
				}

				if ( preg_match_all( '/"event":"([A-Za-z0-9_]+)"/', $text, $m ) ) {
					foreach ( $m[1] as $event ) {
						$events[ $event ][] = $where;
					}
				}
			}
		}

		ksort( $events );
		return $events;
	}

	/** Event names in the first column of the "Audit events" table of docs/guides/audit-log.md. */
	private static function documented_events(): array {
		$doc = (string) file_get_contents( self::root() . '/docs/guides/audit-log.md' );

		if ( ! preg_match( '/^## Audit events\n(.*?)(?=^## |\z)/ms', $doc, $section ) ) {
			self::fail( 'docs/guides/audit-log.md has no "## Audit events" section' );
		}

		preg_match_all( '/^\| `([A-Za-z0-9_]+)` \|/m', $section[1], $m );
		return $m[1];
	}

	public function test_every_audit_event_written_by_src_is_in_the_audit_log_events_table(): void {
		$emitted = self::emitted_events();

		// The scan must see both emitter styles, or an empty result would pass.
		$this->assertArrayHasKey( 'login', $emitted, 'scan found no log_event() events' );
		$this->assertArrayHasKey( 'superadmin_revoked', $emitted, 'scan found no error_log() events' );

		$missing = array_diff_key( $emitted, array_flip( self::documented_events() ) );
		$lines   = [];
		foreach ( $missing as $event => $where ) {
			$lines[] = "$event (" . implode( ', ', array_unique( $where ) ) . ')';
		}

		$this->assertSame(
			[],
			$lines,
			"Audit events written by src/ but missing from the events table in docs/guides/audit-log.md:\n  " . implode( "\n  ", $lines )
		);
	}

	public function test_every_row_in_the_audit_log_events_table_is_an_event_src_still_writes(): void {
		$emitted    = self::emitted_events();
		$documented = self::documented_events();

		$this->assertArrayHasKey( 'login', $emitted, 'scan found no log_event() events' );
		$this->assertContains( 'login', $documented, 'no rows read from the events table' );

		$stale = array_values( array_diff( $documented, array_keys( $emitted ) ) );
		$this->assertSame(
			[],
			$stale,
			"Rows in the events table of docs/guides/audit-log.md for events src/ no longer writes:\n  " . implode( "\n  ", $stale )
		);

		$twice = array_values( array_unique( array_diff_assoc( $documented, array_unique( $documented ) ) ) );
		$this->assertSame( [], $twice, 'Events with more than one row in the events table: ' . implode( ', ', $twice ) );
	}

	/**
	 * Every `error` code a sign_in_response_refused or slo_rejected line can
	 * carry: the literal codes in sign_in_refusal_code(), logout_refusal_code(),
	 * and the php-saml name helpers they use, and
	 * the php-saml constant names saml_error_code_name() can return (the first
	 * name for each number, as array_search() picks it).
	 *
	 * @return string[]
	 */
	private static function sign_in_refusal_codes(): array {
		$source = (string) file_get_contents( self::root() . '/src/security.php' );
		$codes  = [];

		foreach ( [ 'sign_in_refusal_code', 'saml_error_code_name', 'saml_exception_code_name', 'logout_refusal_code' ] as $function ) {
			if ( ! preg_match( '/^function ' . $function . '\(.*?^}/ms', $source, $body ) ) {
				self::fail( "src/security.php has no $function()" );
			}
			preg_match_all( "/(?:=>|=|return|\\?\\?|\\?|:)\\s*'([a-z][a-z_]*)'/", $body[0], $m );
			$codes = array_merge( $codes, $m[1] );
		}

		foreach ( [ \OneLogin\Saml2\ValidationError::class, \OneLogin\Saml2\Error::class ] as $class ) {
			$constants = ( new ReflectionClass( $class ) )->getConstants();
			foreach ( array_unique( $constants ) as $value ) {
				$codes[] = strtolower( (string) array_search( $value, $constants, true ) );
			}
		}

		return array_values( array_unique( $codes ) );
	}

	public function test_every_sign_in_refusal_code_is_documented(): void {
		$codes = self::sign_in_refusal_codes();
		$doc   = (string) file_get_contents( self::root() . '/docs/guides/audit-log.md' );

		foreach ( [ 'other', 'saml_other', 'no_saml_response', 'cross_site_host_refused', 'no_signed_assertion', 'sp_certs_not_found' ] as $expected ) {
			$this->assertContains( $expected, $codes, "the scan did not find $expected" );
		}

		if ( ! preg_match( '/^## Sign-in refusal codes\n(.*?)(?=^## |\z)/ms', $doc, $section ) ) {
			self::fail( 'docs/guides/audit-log.md has no "## Sign-in refusal codes" section' );
		}

		$missing = array_values( array_filter( $codes, fn( $code ) => false === strpos( $section[1], '`' . $code . '`' ) ) );
		$this->assertSame( [], $missing, 'Sign-in refusal codes missing from "Sign-in refusal codes" in docs/guides/audit-log.md: ' . implode( ', ', $missing ) );

		// The events-table row lists every code that is not a php-saml name.
		preg_match( '/^\| `sign_in_response_refused` \|.*$/m', $doc, $row );
		$this->assertNotEmpty( $row, 'no sign_in_response_refused row' );
		$fixed    = array_filter( $codes, fn( $code ) => ! defined( \OneLogin\Saml2\ValidationError::class . '::' . strtoupper( $code ) ) && ! defined( \OneLogin\Saml2\Error::class . '::' . strtoupper( $code ) ) );
		$unlisted = array_values( array_filter( $fixed, fn( $code ) => false === strpos( $row[0], '`' . $code . '`' ) ) );
		$this->assertSame( [], $unlisted, 'Fixed sign-in refusal codes missing from the sign_in_response_refused row: ' . implode( ', ', $unlisted ) );
	}

	/** Spec names in the first column of the "| Spec |" table of tests/e2e/README.md. */
	private static function readme_spec_rows( string $readme ): array {
		if ( ! preg_match( '/^\| Spec \|[^\n]*\n\|[-| ]+\|\n((?:\|[^\n]*(?:\n|\z))*)/m', $readme, $table ) ) {
			self::fail( 'tests/e2e/README.md has no "| Spec |" table' );
		}

		preg_match_all( '/^\| `([^`]+)` \|/m', $table[1], $m );
		return $m[1];
	}

	public function test_every_row_in_the_e2e_readme_spec_table_has_a_spec_file(): void {
		$readme = (string) file_get_contents( self::root() . '/tests/e2e/README.md' );
		$rows   = self::readme_spec_rows( $readme );

		$this->assertContains( 'sso-login', $rows, 'no rows read from the spec table' );

		$orphans = [];
		foreach ( $rows as $name ) {
			if ( ! is_file( self::root() . '/tests/e2e/specs/' . $name . '.spec.js' ) ) {
				$orphans[] = $name;
			}
		}

		$this->assertSame(
			[],
			$orphans,
			"Rows in the spec table of tests/e2e/README.md with no tests/e2e/specs/<name>.spec.js:\n  " . implode( "\n  ", $orphans )
		);
	}

	public function test_every_e2e_spec_has_one_row_in_the_e2e_readme_and_the_count_is_right(): void {
		$readme = (string) file_get_contents( self::root() . '/tests/e2e/README.md' );
		$specs  = glob( self::root() . '/tests/e2e/specs/*.spec.js' );

		$this->assertNotEmpty( $specs, 'no spec files found' );

		$problems = [];
		foreach ( $specs as $spec ) {
			$name = basename( $spec, '.spec.js' );
			$rows = preg_match_all( '/^\| `' . preg_quote( $name, '/' ) . '` \|/m', $readme );
			if ( 1 !== $rows ) {
				$problems[] = "$name ($rows rows, expected 1)";
			}
		}

		$this->assertSame(
			[],
			$problems,
			"Spec files without exactly one row in tests/e2e/README.md:\n  " . implode( "\n  ", $problems )
		);

		$this->assertMatchesRegularExpression( '/[^.\n]*\bspec files\b/', $readme, 'tests/e2e/README.md has no sentence counting the spec files' );
		preg_match( '/[^.\n]*\bspec files\b/', $readme, $sentence );
		$this->assertMatchesRegularExpression( '/\d+/', $sentence[0], 'the spec count in tests/e2e/README.md is not in digits: ' . trim( $sentence[0] ) );
		preg_match( '/\d+/', $sentence[0], $number );

		$this->assertSame(
			count( $specs ),
			(int) $number[0],
			'tests/e2e/README.md says ' . $number[0] . ' spec files; tests/e2e/specs/ has ' . count( $specs )
		);
	}

	/** The helper that holds the guard. It holds only hashes, so it is scanned too. */
	private const DENYLIST_HELPER = 'tests/shims/docs-denylist.php';

	/**
	 * Every file git tracks, relative to the repo root, that is text: source,
	 * tests, fixtures, workflows, and docs alike. A file with a NUL byte in its
	 * first 8 KB (an image, a video) is binary and skipped.
	 *
	 * @return string[]
	 */
	private static function tracked_text_files(): array {
		$root   = self::root();
		$listed = shell_exec( 'git -C ' . escapeshellarg( $root ) . ' ls-files -z 2>/dev/null' );
		$files  = [];

		foreach ( explode( "\0", trim( (string) $listed, "\0" ) ) as $path ) {
			if ( '' === $path || ! is_file( $root . '/' . $path ) ) {
				continue;
			}

			$head = (string) file_get_contents( $root . '/' . $path, false, null, 0, 8192 );
			if ( false === strpos( $head, "\0" ) ) {
				$files[] = $path;
			}
		}

		sort( $files );
		return $files;
	}

	public function test_no_tracked_text_file_names_a_customer(): void {
		$files   = self::tracked_text_files();
		$hits    = [];

		// The scan must see every kind of file, or an empty list would pass.
		foreach ( [ 'README.md', 'CHANGELOG.md', 'docs/guides/audit-log.md', 'src/preflight.php', 'tests/e2e/README.md', '.github/workflows/ci.yml', 'integration.json' ] as $expected ) {
			$this->assertContains( $expected, $files, "git ls-files did not list $expected" );
		}
		$this->assertContains( self::DENYLIST_HELPER, $files, 'the denylist helper names no customer, so it is scanned too' );
		$this->assertNotContains( 'docs/guides/images/readme-1-sso-login.png', $files, 'binary files are skipped' );

		foreach ( $files as $path ) {
			// composer.lock holds third-party package metadata, author names included
			// (PA-vip-sso-108: a PHPCS author's name collides with a denylist hash);
			// the packages this plugin requires are named in composer.json, which is scanned.
			if ( 'composer.lock' === $path ) {
				continue;
			}

			$lines = file( self::root() . '/' . $path );
			$this->assertIsArray( $lines, "$path is not readable" );

			foreach ( $lines as $index => $line ) {
				if ( null !== vip_sso_docs_has_customer_name( $line ) ) {
					$hits[] = $path . ':' . ( $index + 1 );
				}
			}
		}

		$this->assertSame(
			[],
			$hits,
			"Customer names in tracked files (the customer name hashes in " . self::DENYLIST_HELPER . "):\n  " . implode( "\n  ", $hits )
		);
	}
}
