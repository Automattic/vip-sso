<?php
/**
 * bin/check-upstream-contract.php pins the php-saml method the VIP layer
 * calls on upstream's Auth instance (PA-vip-sso-158).
 *
 * Auth::getLastResponseXML() has been relied on since PA-vip-sso-150: the
 * Recipient check, replay protection, identity binding and the logout
 * handlers read the message php-saml just validated through it. php-saml is
 * upstream's dependency, so an upstream bump can move it; the contract run
 * must go red when the method is gone.
 */

use PHPUnit\Framework\TestCase;

class UpstreamContractPhpSamlTest extends TestCase {

	private const UPSTREAM = __DIR__ . '/../vendor/humanmade/wp-simple-saml';
	private const PHP_SAML = __DIR__ . '/../vendor/onelogin/php-saml';

	/** How many Auth methods the contract pins: every one src/ calls. */
	private const AUTH_PINNED = 20;

	/**
	 * How many php-saml members the contract pins in all (PA-vip-sso-170):
	 * Auth 20 (16, plus the 3 PA-vip-sso-169 added, plus getAttributes for PA-vip-sso-178/182), Settings 13 (12, plus
	 * the `$_sp` property Security\use_settings_private_key() sets, verify 0.15.0 r1 F-03), LogoutRequest 6,
	 * LogoutResponse 8, Utils 9, IdPMetadataParser 2.
	 */
	private const PINNED = 58;

	/** Members src/ uses beyond Auth, by class: the pins this ticket added. Statics are marked in STATIC_MEMBERS. */
	private const MEMBERS = [
		'Settings'          => [ '__construct', '$_security', '$_sp', 'getIdPData', 'getIdPSLOResponseUrl', 'getSPData', 'getSPMetadata', 'getSPcert', 'getSPkey', 'getSecurityData', 'isDebugActive', 'isStrict', 'validateMetadata' ],
		'LogoutRequest'     => [ '__construct', '$id', 'getNameIdData', 'isValid', 'getErrorException', 'getXML' ],
		'LogoutResponse'    => [ '__construct', 'isValid', 'getErrorException', 'getXML', 'getIssuer', 'getStatus', 'build', 'getResponse' ],
		'Utils'             => [ 'addSign', 'formatCert', 'formatPrivateKey', 'getSelfRoutedURLNoQuery', 'loadXML', 'parseSAML2Time', 'redirect', 'validateBinarySign', 'validateSign' ],
		'IdPMetadataParser' => [ 'parseXML', 'parseFileXML' ],
	];

	/** Pinned members that are static, or properties, by their declaration text. */
	private const DECLARATION = [
		'LogoutRequest::getNameIdData' => 'public static function getNameIdData(',
		'LogoutRequest::$id'           => 'public $id;',
		'Settings::$_security'         => 'private $_security = array();',
		'Settings::$_sp'               => 'private $_sp = array();',
	];

	/** @var string[] Temp directories to remove. */
	private array $copies = [];

	protected function tearDown(): void {
		foreach ( $this->copies as $dir ) {
			$files = new RecursiveIteratorIterator( new RecursiveDirectoryIterator( $dir, FilesystemIterator::SKIP_DOTS ), RecursiveIteratorIterator::CHILD_FIRST );

			foreach ( $files as $file ) {
				$file->isDir() ? rmdir( $file->getPathname() ) : unlink( $file->getPathname() );
			}

			rmdir( $dir );
		}
	}

	/**
	 * A temp copy of upstream's plugin.php and inc/, with php-saml's class
	 * files nested under it.
	 *
	 * @param callable|null $edit Changes the source of one php-saml class file; null leaves php-saml out.
	 * @param string        $file The class file $edit changes (Auth, Settings, ...).
	 */
	private function upstream_copy( ?callable $edit, string $file = 'Auth' ): string {
		$dir = sys_get_temp_dir() . '/vip-sso-158-contract-' . bin2hex( random_bytes( 6 ) );
		mkdir( $dir );
		$this->copies[] = $dir;

		copy( self::UPSTREAM . '/plugin.php', $dir . '/plugin.php' );

		$inc = realpath( self::UPSTREAM . '/inc' );

		foreach ( new RecursiveIteratorIterator( new RecursiveDirectoryIterator( $inc, FilesystemIterator::SKIP_DOTS ), RecursiveIteratorIterator::SELF_FIRST ) as $entry ) {
			$target = $dir . '/inc' . substr( $entry->getPathname(), strlen( $inc ) );

			if ( ! is_dir( dirname( $target ) ) ) {
				mkdir( dirname( $target ), 0777, true );
			}

			$entry->isDir() ? ( is_dir( $target ) || mkdir( $target ) ) : copy( $entry->getPathname(), $target );
		}

		if ( null !== $edit ) {
			mkdir( $dir . '/vendor/onelogin/php-saml/src/Saml2', 0777, true );

			foreach ( glob( self::PHP_SAML . '/src/Saml2/*.php' ) as $class_file ) {
				$source = (string) file_get_contents( $class_file );

				file_put_contents(
					$dir . '/vendor/onelogin/php-saml/src/Saml2/' . basename( $class_file ),
					basename( $class_file ) === $file . '.php' ? $edit( $source ) : $source
				);
			}
		}

		return $dir;
	}

	/** @return array{0: int, 1: string} Exit code and stdout+stderr of the contract check. */
	private static function run_contract( ?string $upstream = null ): array {
		$command = [ PHP_BINARY, dirname( __DIR__ ) . '/bin/check-upstream-contract.php' ];

		if ( null !== $upstream ) {
			$command[] = $upstream;
		}

		$proc = proc_open( $command, [ 1 => [ 'pipe', 'w' ], 2 => [ 'pipe', 'w' ] ], $pipes );
		$out  = stream_get_contents( $pipes[1] ) . stream_get_contents( $pipes[2] );
		fclose( $pipes[1] );
		fclose( $pipes[2] );

		return [ proc_close( $proc ), $out ];
	}

	public function test_the_pinned_method_exists_in_the_vendored_php_saml(): void {
		$this->assertTrue( method_exists( \OneLogin\Saml2\Auth::class, 'getLastResponseXML' ) );
	}

	public function test_the_default_run_checks_the_php_saml_method_and_passes(): void {
		[ $code, $out ] = self::run_contract();

		$this->assertSame( 0, $code, $out );
		$this->assertStringContainsString( self::PINNED . ' php-saml method checks', $out );
	}

	public function test_the_contract_passes_with_an_unchanged_php_saml_nested_under_upstream(): void {
		[ $code, $out ] = self::run_contract( $this->upstream_copy( fn( $source ) => $source ) );

		$this->assertSame( 0, $code, $out );
		$this->assertStringContainsString( self::PINNED . ' php-saml method checks', $out );
	}

	public function test_the_contract_fails_naming_the_method_when_php_saml_renames_it(): void {
		$copy = $this->upstream_copy( fn( $source ) => str_replace( 'function getLastResponseXML(', 'function getLastResponseDocument(', $source ) );

		[ $code, $out ] = self::run_contract( $copy );

		$this->assertSame( 1, $code, $out );
		$this->assertStringContainsString( 'php-saml: OneLogin\\Saml2\\Auth::getLastResponseXML()', $out );
		$this->assertStringContainsString( $copy . '/vendor/onelogin/php-saml/src/Saml2/Auth.php', $out );
	}

	// --- every Auth method the plugin calls (0.12.1 fix batch 2 reconcile) -----

	/** The Auth methods src/ calls on the instance upstream builds: `$auth->name(`. */
	private static function auth_methods_called(): array {
		$called = [];

		foreach ( glob( dirname( __DIR__ ) . '/src/*.php' ) as $file ) {
			preg_match_all( '/\$auth->([A-Za-z_][A-Za-z0-9_]*)\(/', (string) file_get_contents( $file ), $m );
			$called = array_merge( $called, $m[1] );
		}

		$called = array_values( array_unique( $called ) );
		sort( $called );

		return $called;
	}

	public function test_every_auth_method_src_calls_is_pinned_and_exists(): void {
		$called   = self::auth_methods_called();
		$contract = (string) file_get_contents( dirname( __DIR__ ) . '/bin/check-upstream-contract.php' );

		$this->assertContains( 'getLastRequestXML', $called );
		$this->assertContains( 'getLastRequestID', $called );
		$this->assertContains( 'getLastAssertionId', $called );
		$this->assertContains( 'getLastAssertionNotOnOrAfter', $called );
		$this->assertContains( 'getLastErrorException', $called );
		$this->assertCount( self::AUTH_PINNED, $called, 'a new $auth-> call in src/ needs a pin in bin/check-upstream-contract.php (and this count)' );

		foreach ( $called as $method ) {
			$this->assertTrue( method_exists( \OneLogin\Saml2\Auth::class, $method ), $method . ' exists in the vendored php-saml' );
			$this->assertStringContainsString( "'public function {$method}('", $contract, $method . ' is pinned' );
		}
	}

	public static function pinned_methods(): array {
		return array_combine( self::auth_methods_called(), array_map( fn( $m ) => [ $m ], self::auth_methods_called() ) );
	}

	/** @dataProvider pinned_methods */
	public function test_the_contract_fails_naming_each_method_php_saml_renames( string $method ): void {
		$copy = $this->upstream_copy( fn( $source ) => str_replace( "public function {$method}(", "public function {$method}Renamed(", $source ) );

		[ $code, $out ] = self::run_contract( $copy );

		$this->assertSame( 1, $code, $out );
		$this->assertStringContainsString( "php-saml: OneLogin\\Saml2\\Auth::{$method}()", $out );
		$this->assertSame( 1, substr_count( $out, 'php-saml: ' ), 'only the renamed method is reported' );
	}

	/**
	 * An upstream tree with no php-saml of its own is checked against this
	 * project's vendor/, all pins included. (With none there either, a bare
	 * clone gets the "php-saml method checks skipped" note and still passes:
	 * that branch is unchanged, and unreachable from a checkout that can run
	 * this test.)
	 */
	public function test_an_upstream_tree_without_php_saml_is_checked_against_this_projects(): void {
		[ $code, $out ] = self::run_contract( $this->upstream_copy( null ) );

		$this->assertSame( 0, $code, $out );
		$this->assertStringContainsString( self::PINNED . ' php-saml method checks', $out );
		$this->assertStringContainsString( 'php-saml method checks skipped', (string) file_get_contents( dirname( __DIR__ ) . '/bin/check-upstream-contract.php' ), 'the note for a bare clone is still there' );
	}

	public function test_the_contract_fails_when_php_saml_drops_the_method(): void {
		$copy = $this->upstream_copy( fn( $source ) => preg_replace( '/public function getLastResponseXML\(\).*?\n    }\n/s', '', $source, 1 ) );

		[ $code, $out ] = self::run_contract( $copy );

		$this->assertSame( 1, $code, $out );
		$this->assertStringContainsString( 'getLastResponseXML()', $out );
	}

	// --- Settings, LogoutRequest, LogoutResponse, Utils, IdPMetadataParser (PA-vip-sso-170) ---

	/** @return string[] src/*.php sources by file name. */
	private static function src_sources(): array {
		$sources = [];

		foreach ( glob( dirname( __DIR__ ) . '/src/*.php' ) as $file ) {
			$sources[ basename( $file ) ] = (string) file_get_contents( $file );
		}

		return $sources;
	}

	/** @return string[] Members src/ calls statically on a php-saml class: `\OneLogin\Saml2\Class::member(`. */
	private static function static_members_called( string $class ): array {
		$called = [];

		foreach ( self::src_sources() as $source ) {
			preg_match_all( '/OneLogin\\\\Saml2\\\\' . $class . '::([A-Za-z_][A-Za-z0-9_]*)\(/', $source, $m );
			$called = array_merge( $called, $m[1] );
		}

		$called = array_values( array_unique( $called ) );
		sort( $called );

		return $called;
	}

	/** @return string[] Methods src/ calls on a Settings object: `$settings->name(` and `getSettings()->name(`. */
	private static function settings_methods_called(): array {
		$called = [];

		foreach ( self::src_sources() as $source ) {
			preg_match_all( '/(?:\$settings|getSettings\(\))->([A-Za-z_][A-Za-z0-9_]*)\(/', $source, $m );
			$called = array_merge( $called, $m[1] );
		}

		$called = array_values( array_unique( $called ) );
		sort( $called );

		return $called;
	}

	/** @return string[] Members src/security.php uses on a LogoutRequest ($request) or LogoutResponse ($response). */
	private static function logout_members_used( string $variable ): array {
		$source = self::src_sources()['security.php'];
		preg_match_all( '/\$' . $variable . '->([A-Za-z_][A-Za-z0-9_]*)\b/', $source, $m );

		$used = array_values( array_unique( $m[1] ) );
		sort( $used );

		return $used;
	}

	private static function declaration( string $class, string $member ): string {
		$key = $class . '::' . $member;

		if ( isset( self::DECLARATION[ $key ] ) ) {
			return self::DECLARATION[ $key ];
		}

		return ( 'Utils' === $class || 'IdPMetadataParser' === $class ? 'public static function ' : 'public function ' ) . $member . '(';
	}

	public function test_the_pin_counts_add_up(): void {
		$this->assertSame( self::PINNED, self::AUTH_PINNED + array_sum( array_map( 'count', self::MEMBERS ) ) );
	}

	public function test_every_static_member_src_calls_on_utils_and_the_metadata_parser_is_pinned(): void {
		foreach ( [ 'Utils', 'IdPMetadataParser' ] as $class ) {
			$called = self::static_members_called( $class );
			$pinned = self::MEMBERS[ $class ];
			sort( $pinned );

			$this->assertSame( $pinned, $called, "$class: a new static call in src/ needs a pin in bin/check-upstream-contract.php and a MEMBERS entry here" );
		}

		$this->assertSame( [ 'getNameIdData' ], self::static_members_called( 'LogoutRequest' ) );
		$this->assertSame( [], self::static_members_called( 'LogoutResponse' ) );
	}

	public function test_every_method_src_calls_on_settings_is_pinned(): void {
		$called = self::settings_methods_called();
		$pinned = array_values( array_filter( self::MEMBERS['Settings'], fn( $m ) => '__construct' !== $m && '$' !== $m[0] ) );
		sort( $pinned );

		$this->assertSame( $pinned, $called, 'a new $settings-> call in src/ needs a pin in bin/check-upstream-contract.php and a MEMBERS entry here' );
		$this->assertStringContainsString( "ReflectionProperty( \\OneLogin\\Saml2\\Settings::class, '_security' )", self::src_sources()['security.php'], 'the reflection read the $_security pin guards' );
	}

	public function test_every_member_src_uses_on_logout_messages_is_pinned(): void {
		$request  = array_values( array_diff( self::logout_members_used( 'request' ), [ 'getRequest' ] ) );
		$response = self::logout_members_used( 'response' );

		$pinned_request  = array_diff( self::MEMBERS['LogoutRequest'], [ '__construct', 'getNameIdData', '$id' ] );
		$pinned_response = array_diff( self::MEMBERS['LogoutResponse'], [ '__construct' ] );

		$this->assertEqualsCanonicalizing( array_merge( $pinned_request, [ 'id' ] ), $request );
		// isValid() and getErrorException() are called on $message, which is a
		// LogoutRequest or a LogoutResponse, so only the rest is read here.
		$this->assertEqualsCanonicalizing( array_diff( $pinned_response, [ 'isValid', 'getErrorException' ] ), $response );
		$this->assertStringContainsString( '$message->isValid()', self::src_sources()['security.php'] );
	}

	public function test_every_pin_beyond_auth_is_in_the_contract_and_exists_in_the_vendored_php_saml(): void {
		$contract = (string) file_get_contents( dirname( __DIR__ ) . '/bin/check-upstream-contract.php' );

		foreach ( self::MEMBERS as $class => $members ) {
			$fqcn = '\\OneLogin\\Saml2\\' . $class;
			$code = (string) file_get_contents( self::PHP_SAML . '/src/Saml2/' . $class . '.php' );

			foreach ( $members as $member ) {
				$declaration = self::declaration( $class, $member );

				$this->assertStringContainsString( "'{$declaration}'", $contract, "$class::$member is pinned" );
				$this->assertStringContainsString( $declaration, $code, "$class::$member is declared in the vendored php-saml" );
				$this->assertTrue( class_exists( $fqcn ), $class );
			}
		}
	}

	public static function pinned_members_beyond_auth(): array {
		$cases = [];

		foreach ( self::MEMBERS as $class => $members ) {
			foreach ( $members as $member ) {
				$cases[ "$class::$member" ] = [ $class, $member ];
			}
		}

		return $cases;
	}

	/** @dataProvider pinned_members_beyond_auth */
	public function test_the_contract_fails_naming_each_member_php_saml_renames( string $class, string $member ): void {
		$declaration = self::declaration( $class, $member );
		$renamed     = preg_replace( '/(\w)(\(|;|\s*=.*)?$/', '$1Renamed$2', $declaration, 1 );
		$copy        = $this->upstream_copy( fn( $source ) => str_replace( $declaration, $renamed, $source ), $class );

		[ $code, $out ] = self::run_contract( $copy );

		$this->assertSame( 1, $code, $out );
		$this->assertStringContainsString( "php-saml: OneLogin\\Saml2\\{$class}::{$member}", $out );
		$this->assertSame( 1, substr_count( $out, 'php-saml: ' ), 'only the renamed member is reported' );
	}

	public function test_the_contract_pins_the_php_saml_beside_upstream_ahead_of_a_nested_old_copy(): void {
		// The vendored wp-simple-saml carries a dead php-saml 3.0.2 under its
		// own vendor/ (stripped by bin/build.sh); the default run must check
		// the one Composer installs and the autoloader loads.
		$contract = (string) file_get_contents( dirname( __DIR__ ) . '/bin/check-upstream-contract.php' );

		$this->assertLessThan(
			strpos( $contract, "'/vendor/onelogin/php-saml', dirname( __DIR__ )" ),
			strpos( $contract, "'/onelogin/php-saml', rtrim( \$upstream" ),
			'the beside candidate comes first'
		);
	}
}
