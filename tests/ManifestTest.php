<?php

use PHPUnit\Framework\TestCase;

use function WPVIP\SSO\config_key_map;
use function WPVIP\SSO\env_bool;
use function WPVIP\SSO\env;
use function WPVIP\SSO\Security\allowed_hosts;

/**
 * The version 2 handoff manifest (vip-manifest.yaml) against the code.
 *
 * The platform's generic loader derives VIP_<SLUG>_CONFIG and
 * VIP_<SLUG>_LOADED from the manifest slug, loads
 * vip-integrations/<folder>-<version>/<entry_file>, and writes the Dashboard
 * form's values into the config constant with their types (real booleans,
 * lists). A field the form shows that the plugin never reads is a setting
 * that silently does nothing, which in an SSO plugin is a security bug in
 * waiting, so the two are kept in step here.
 */
class ManifestTest extends TestCase {

	/**
	 * Config keys the plugin reads that the Dashboard form deliberately does
	 * not offer. They stay constants or environment variables. Keep in step
	 * with the comment at the top of vip-manifest.yaml.
	 */
	private const NOT_IN_FORM = array(
		'idp_metadata_xml_path',
		'allow_sha1',
		'allow_missing_audience',
		'allow_unauthenticated_cbc',
		'subject_attribute',
	);

	private static function manifest(): string {
		return (string) file_get_contents( dirname( __DIR__ ) . '/vip-manifest.yaml' );
	}

	/**
	 * A top-level-ish scalar: the first `name: value` line at any indent.
	 */
	private static function scalar( string $name ): string {
		preg_match( '/^\s*' . preg_quote( $name, '/' ) . ':\s*\'?([^\'#\n]+?)\'?\s*$/m', self::manifest(), $m );

		return $m[1] ?? '';
	}

	/**
	 * @return string[]
	 */
	private static function field_keys(): array {
		preg_match_all( '/^\s*-\s*key:\s*([a-z0-9_]+)\s*$/m', self::manifest(), $m );

		return $m[1];
	}

	public function test_manifest_is_version_2(): void {
		$this->assertSame( '2', self::scalar( 'manifest_version' ) );
		$this->assertSame( 'vip-integration-handoff', self::scalar( 'manifest_kind' ) );
	}

	/**
	 * Slug `sso` derives the names the plugin has read and defined since
	 * before the manifest existed, so a copy already in a customer repo is
	 * detected as loaded and is never loaded twice.
	 */
	public function test_slug_derives_the_constants_the_plugin_uses(): void {
		$slug    = self::scalar( 'slug' );
		$derived = 'VIP_' . strtoupper( str_replace( '-', '_', $slug ) );

		$this->assertSame( 'sso', $slug );
		$this->assertSame( 'VIP_SSO_CONFIG', $derived . '_CONFIG' );

		$entry = (string) file_get_contents( dirname( __DIR__ ) . '/vip-sso.php' );
		$this->assertStringContainsString( "define( '" . $derived . "_LOADED', true )", $entry );
		$this->assertStringContainsString( "defined( '" . $derived . "_CONFIG' )", (string) file_get_contents( dirname( __DIR__ ) . '/src/namespace.php' ) );
	}

	public function test_runtime_points_at_the_release_zip_layout(): void {
		$this->assertSame( 'vip-sso', self::scalar( 'folder' ) );
		$this->assertSame( 'vip-sso.php', self::scalar( 'entry_file' ) );
		$this->assertFileExists( dirname( __DIR__ ) . '/' . self::scalar( 'entry_file' ) );
		$this->assertSame( 'WPVIP\\SSO', self::scalar( 'php_namespace' ) );
	}

	public function test_plugin_version_matches_the_plugin(): void {
		// The test bootstrap stubs VERSION, so read the shipped file itself.
		preg_match( "/const VERSION\s*=\s*'([^']+)'/", (string) file_get_contents( dirname( __DIR__ ) . '/vip-sso.php' ), $m );

		$this->assertSame( $m[1] ?? '', self::scalar( 'plugin_version' ) );
	}

	public function test_every_form_field_is_read_by_the_plugin_and_every_key_is_accounted_for(): void {
		$fields = self::field_keys();
		$code   = array_values( config_key_map() );

		$this->assertSame( array_unique( $fields ), $fields, 'a field key appears twice' );
		$this->assertSame( array(), array_values( array_diff( $fields, $code ) ), 'form fields the plugin never reads' );
		$this->assertSame(
			array(),
			array_values( array_diff( $code, $fields, self::NOT_IN_FORM ) ),
			'config keys missing from the form and not listed as deliberately left out'
		);
		$this->assertSame( array(), array_values( array_intersect( self::NOT_IN_FORM, $fields ) ), 'a left-out key is in the form' );
	}

	public function test_kill_switch_is_never_a_config_key(): void {
		$this->assertArrayNotHasKey( 'VIP_SAML_KILL_SWITCH', config_key_map() );
		$this->assertNotContains( 'kill_switch', self::field_keys() );
	}

	/**
	 * The Dashboard's list field arrives as an array, not the CSV string a
	 * constant or environment variable carries.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_allowed_hosts_accepts_a_delivered_list(): void {
		define( 'VIP_SSO_CONFIG', array( 'allowed_hosts' => array( 'a.example.com', ' https://b.example.com/path ', 7, '' ) ) );

		$this->assertSame(
			array( 'existing.example.com', 'a.example.com', 'b.example.com' ),
			array_values( allowed_hosts( array( 'existing.example.com' ) ) )
		);
	}

	/**
	 * A boolean the form saves as false is a decision, not "not set": it must
	 * turn off a setting whose default is on.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_a_delivered_false_turns_off_a_default_on_setting(): void {
		define( 'VIP_SSO_CONFIG', array( 'allow_vip_support' => false, 'network_mode' => true ) );

		$this->assertFalse( env( 'VIP_SAML_ALLOW_VIP_SUPPORT' ) );
		$this->assertFalse( env_bool( 'VIP_SAML_ALLOW_VIP_SUPPORT', true ) );
		$this->assertTrue( env_bool( 'VIP_SAML_NETWORK_MODE', false ) );
	}
}
