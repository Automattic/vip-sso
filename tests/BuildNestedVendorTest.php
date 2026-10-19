<?php
/**
 * PA-vip-sso-052 (red-team 0.8.0 V-07): the build zip must not carry
 * upstream's nested vendor/ (php-saml 3.0.2, xmlseclibs 3.0.0, CVE-2019-3465).
 * It is dead code, because upstream only loads it when the root autoloader did
 * not already provide \OneLogin\Saml2\Auth, but scanners flag it.
 *
 * bin/build.sh needs `composer install` (network), so this test proves the
 * guard structurally: the strip step sits between composer install and the
 * zip step, the zip listing is checked afterwards, and the upstream guard the
 * strip relies on is still what the comment says. Point
 * VIP_SSO_BUILT_ZIP at a zip from `bash bin/build.sh` to also check a real
 * artifact.
 */

use PHPUnit\Framework\TestCase;

class BuildNestedVendorTest extends TestCase {

	private const NESTED = 'vendor/humanmade/wp-simple-saml/vendor';

	private static function root(): string {
		return dirname( __DIR__ );
	}

	private static function build_script(): string {
		return (string) file_get_contents( self::root() . '/bin/build.sh' );
	}

	public function test_build_strips_the_nested_vendor_after_composer_install_and_before_zipping(): void {
		$script = self::build_script();

		$install = strpos( $script, 'composer install' );
		$strip   = strpos( $script, 'rm -rf "$BUILD_DIR/' . self::NESTED . '"' );
		$zip     = strpos( $script, 'zip -rq' );

		$this->assertNotFalse( $install, 'build.sh runs composer install' );
		$this->assertNotFalse( $strip, 'build.sh removes the nested upstream vendor/ from the build copy' );
		$this->assertNotFalse( $zip, 'build.sh zips the build copy' );
		$this->assertGreaterThan( $install, $strip, 'strip runs after composer install, which is what creates it' );
		$this->assertLessThan( $zip, $strip, 'strip runs before the zip is made' );
	}

	public function test_build_fails_if_the_nested_vendor_survives_in_the_copy_or_the_zip(): void {
		$script = self::build_script();

		$this->assertMatchesRegularExpression(
			'#if \[ -e "\$BUILD_DIR/' . preg_quote( self::NESTED, '#' ) . '" \];\s*then.*?exit 1#s',
			$script,
			'a surviving directory in the build copy is a build failure'
		);

		$list  = strpos( $script, 'unzip -Z1 "$DIST_DIR/$ZIP_NAME"' );
		$check = strpos( $script, '${PKG_NAME}/' . self::NESTED . '/' );
		$zip   = strpos( $script, 'zip -rq' );
		$this->assertNotFalse( $list, 'build.sh lists the finished zip' );
		$this->assertNotFalse( $check, 'build.sh looks for the nested vendor/ in the zip listing' );
		$this->assertGreaterThan( $zip, $list, 'the listing is read from the finished zip' );
		$this->assertGreaterThan( $list, $check );
		$this->assertNotFalse( strpos( $script, 'exit 1', $check ), 'a hit in the zip listing is a build failure' );
	}

	public function test_strip_only_touches_the_scratch_copy_never_the_working_tree(): void {
		foreach ( preg_split( '/\R/', self::build_script() ) as $line ) {
			if ( false !== strpos( $line, 'rm -rf' ) && false !== strpos( $line, 'wp-simple-saml' ) ) {
				$this->assertStringContainsString( '"$BUILD_DIR/', $line );
				$this->assertStringNotContainsString( '$ROOT', $line );
			}
		}
	}

	public function test_plugin_loads_the_root_autoloader_before_upstream_so_the_nested_one_is_never_needed(): void {
		$main     = (string) file_get_contents( self::root() . '/vip-sso.php' );
		$autoload = strpos( $main, "require_once __DIR__ . '/vendor/autoload.php'" );
		$upstream = strpos( $main, "/vendor/humanmade/wp-simple-saml/plugin.php" );
		$this->assertNotFalse( $autoload );
		$this->assertNotFalse( $upstream );
		$this->assertLessThan( $upstream, $autoload, 'root autoloader is required before upstream plugin.php' );

		$plugin = self::root() . '/vendor/humanmade/wp-simple-saml/plugin.php';
		if ( ! is_file( $plugin ) ) {
			$this->markTestSkipped( 'upstream not installed' );
		}
		$source = (string) file_get_contents( $plugin );
		$guard  = strpos( $source, "if ( ! class_exists( '\\\\OneLogin\\\\Saml2\\\\Auth' ) ) {" );
		$this->assertNotFalse( $guard, 'upstream guards its nested autoloader on php-saml being missing' );
		$this->assertNotFalse( strpos( $source, "require_once __DIR__ . '/vendor/autoload.php';", $guard ) );
	}

	public function test_no_vip_sso_source_references_the_nested_vendor(): void {
		$files = array_merge( glob( self::root() . '/src/*.php' ), glob( self::root() . '/platform/*.php' ), [ self::root() . '/vip-sso.php' ] );
		foreach ( $files as $file ) {
			$this->assertStringNotContainsString( 'wp-simple-saml/vendor', (string) file_get_contents( $file ), basename( $file ) . ' must not depend on the nested vendor/' );
		}
	}

	public function test_a_built_zip_has_no_nested_vendor_entries(): void {
		$zip_path = getenv( 'VIP_SSO_BUILT_ZIP' );
		if ( ! is_string( $zip_path ) || '' === $zip_path || ! is_file( $zip_path ) ) {
			$this->markTestSkipped( 'Set VIP_SSO_BUILT_ZIP to a zip from bin/build.sh to check a real artifact.' );
		}
		$zip = new ZipArchive();
		$this->assertTrue( true === $zip->open( $zip_path ) );
		$nested = [];
		$core   = false;
		for ( $i = 0; $i < $zip->numFiles; $i++ ) {
			$name = (string) $zip->getNameIndex( $i );
			if ( 0 === strpos( $name, 'vip-sso/' . self::NESTED . '/' ) || 'vip-sso/' . self::NESTED === rtrim( $name, '/' ) ) {
				$nested[] = $name;
			}
			if ( 'vip-sso/vendor/humanmade/wp-simple-saml/plugin.php' === $name ) {
				$core = true;
			}
		}
		$zip->close();
		$this->assertSame( [], $nested );
		$this->assertTrue( $core, 'upstream plugin.php itself still ships' );
	}
}
