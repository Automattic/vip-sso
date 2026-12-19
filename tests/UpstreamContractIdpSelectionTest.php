<?php
/**
 * PA-vip-sso-219 (0.18.0), plan 0.17.0 section 10.3: bin/check-upstream-contract.php pins what the
 * multi-IdP selection rests on in upstream and in php-saml. Each pin is broken in a temp copy and the
 * check must go red naming it; an untouched copy must stay green. A pin that cannot fail pins nothing.
 *
 * The temp copy is upstream's plugin.php and inc/ plus, for the php-saml cases, the Saml2 class files
 * nested under it (the layout UpstreamContractPhpSamlTest uses).
 */

use PHPUnit\Framework\TestCase;

class UpstreamContractIdpSelectionTest extends TestCase {

	private const UPSTREAM = __DIR__ . '/../vendor/humanmade/wp-simple-saml';
	private const PHP_SAML = __DIR__ . '/../vendor/onelogin/php-saml';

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
	 * A temp copy of upstream with one text replacement.
	 *
	 * @param string $file    'inc/namespace.php', 'inc/admin/namespace.php' or 'Response.php' (php-saml, nested).
	 * @param string $search  Text that must be in the file.
	 * @param string $replace Its replacement; null leaves the copy untouched.
	 */
	private function upstream_copy( ?string $file = null, string $search = '', string $replace = '' ): string {
		$dir = sys_get_temp_dir() . '/vip-sso-219-contract-' . bin2hex( random_bytes( 6 ) );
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

		mkdir( $dir . '/vendor/onelogin/php-saml/src/Saml2', 0777, true );

		foreach ( glob( self::PHP_SAML . '/src/Saml2/*.php' ) as $class_file ) {
			copy( $class_file, $dir . '/vendor/onelogin/php-saml/src/Saml2/' . basename( $class_file ) );
		}

		if ( null !== $file ) {
			$path = 'Response.php' === $file ? $dir . '/vendor/onelogin/php-saml/src/Saml2/Response.php' : $dir . '/' . $file;
			$code = (string) file_get_contents( $path );

			$this->assertStringContainsString( $search, $code, "the text this case breaks is in {$file}" );
			file_put_contents( $path, str_replace( $search, $replace, $code ) );
		}

		return $dir;
	}

	/** @return array{0: int, 1: string} Exit code and stdout+stderr of the contract check. */
	private static function run_contract( string $upstream ): array {
		$proc = proc_open( [ PHP_BINARY, dirname( __DIR__ ) . '/bin/check-upstream-contract.php', $upstream ], [ 1 => [ 'pipe', 'w' ], 2 => [ 'pipe', 'w' ] ], $pipes );
		$out  = stream_get_contents( $pipes[1] ) . stream_get_contents( $pipes[2] );
		fclose( $pipes[1] );
		fclose( $pipes[2] );

		return [ proc_close( $proc ), $out ];
	}

	public function test_an_untouched_upstream_passes_and_reports_the_selection_checks(): void {
		[ $code, $out ] = self::run_contract( $this->upstream_copy() );

		$this->assertSame( 0, $code, $out );
		$this->assertMatchesRegularExpression( '/\d+ idp-selection checks/', $out );
		$this->assertStringNotContainsString( 'idp-selection:', $out );
	}

	public static function breakages(): array {
		return [
			'instance() stops caching in a static'      => [ 'inc/namespace.php', 'static $instance;', 'static $cached;', 'instance() no longer has a static $instance' ],
			'instance() stops reading wpsimplesaml_config' => [ 'inc/namespace.php', "apply_filters( 'wpsimplesaml_config'", "apply_filters( 'wpsimplesaml_config_x'", 'wpsimplesaml_config filter' ],
			'instance() stops building one Auth'         => [ 'inc/namespace.php', 'new Auth( $config )', 'new Auth( array() )', 'one php-saml Auth built from that configuration' ],
			'endpoint() stops calling instance() first'  => [ 'inc/namespace.php', 'if ( ! instance() ) {', 'if ( false ) {', 'endpoint() no longer calls instance() before it dispatches' ],
			'process_response() stops reading get_config' => [ 'inc/namespace.php', '$config = Admin\\get_config();', '$config = Admin\\get_config_now();', 'process_response() no longer reads Admin\\get_config()' ],
			'get_config() loses the metadata path seam'  => [ 'inc/admin/namespace.php', "'wpsimplesaml_idp_metadata_xml_path'", "'wpsimplesaml_idp_metadata_file'", 'Admin\\get_config() no longer reads' ],
			'the forward stops rebuilding /sso/verify'   => [ 'inc/namespace.php', "get_site_url( get_blog_id( \$url ), '/sso/verify' )", "get_site_url( get_blog_id( \$url ), '/sso/verify/forward' )", 'cross_site_sso_redirect() no longer has the subsite form' ],
			'php-saml stops refusing a foreign issuer'   => [ 'Response.php', '$trimmedIssuer !== $idPEntityId', '$trimmedIssuer != $idPEntityId', 'Response::isValid() no longer refuses every issuer' ],
			'php-saml reads the Assertion Issuer first'  => [ 'Response.php', "'/samlp:Response/saml:Issuer'", "'/samlp:Response/saml:IssuerOf'", 'Response::getIssuers() no longer reads the Response' ],
			'php-saml stops refusing two Response Issuers' => [ 'Response.php', 'ValidationError::ISSUER_MULTIPLE_IN_RESPONSE', 'ValidationError::ISSUER_NOT_FOUND_IN_ASSERTION', 'no longer refuses two Response Issuers' ],
		];
	}

	/** @dataProvider breakages */
	public function test_the_contract_goes_red_naming_each_broken_pin( string $file, string $search, string $replace, string $message ): void {
		[ $code, $out ] = self::run_contract( $this->upstream_copy( $file, $search, $replace ) );

		$this->assertSame( 1, $code, $out );
		$this->assertStringContainsString( 'idp-selection:', $out );
		$this->assertStringContainsString( $message, $out );
	}
}
