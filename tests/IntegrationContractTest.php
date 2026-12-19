<?php

use PHPUnit\Framework\TestCase;

use function WPVIP\SSO\env;
use function WPVIP\SSO\config_key_map;

/**
 * Tests for the Integrations Center contract. The platform-side integration
 * class delivers GOOP config by defining VIP_SAML_* constants in
 * configure(); the plugin's declared config surface must therefore treat
 * constants as authoritative over environment variables, and the handoff
 * manifest must agree with the code about what those constants are.
 */
class IntegrationContractTest extends TestCase {

	protected function tearDown(): void {
		putenv( 'VIP_SAML_TEST_KEY' );
		unset( $_ENV['VIP_SAML_TEST_KEY'] );
	}

	/**
	 * The IC delivery mechanism: a constant defined by the platform class
	 * must beat an env var set in the dashboard. (Constants cannot be
	 * defined per-test-case twice, hence the dedicated test-only name.)
	 */
	public function test_constants_beat_environment_variables(): void {
		putenv( 'VIP_SAML_TEST_KEY=from-env' );
		$this->assertSame( 'from-env', env( 'VIP_SAML_TEST_KEY' ) );

		define( 'VIP_SAML_TEST_KEY', 'from-integration-center' );
		$this->assertSame( 'from-integration-center', env( 'VIP_SAML_TEST_KEY' ) );
	}

	public function test_manifest_is_valid_json_with_required_fields(): void {
		$manifest = json_decode( (string) file_get_contents( dirname( __DIR__ ) . '/integration.json' ), true );

		$this->assertIsArray( $manifest, 'integration.json must be valid JSON' );

		foreach ( [ 'slug', 'name', 'version', 'entry_file', 'detection_constant', 'config', 'telemetry' ] as $field ) {
			$this->assertArrayHasKey( $field, $manifest );
		}

		$this->assertSame( 'vip-sso', $manifest['slug'] );
		$this->assertSame( 'VIP_SSO_LOADED', $manifest['detection_constant'] );
	}

	/**
	 * Every constant the manifest declares must actually be consumed by the
	 * plugin source, and the platform class must map the same set. A key
	 * that drifts between the three surfaces becomes config that silently
	 * does nothing, which in an SSO plugin is a security bug in waiting.
	 */
	public function test_manifest_constants_match_code(): void {
		$manifest  = json_decode( (string) file_get_contents( dirname( __DIR__ ) . '/integration.json' ), true );
		$src       = '';
		foreach ( glob( dirname( __DIR__ ) . '/src/*.php' ) as $file ) {
			$src .= file_get_contents( $file );
		}
		$platform = (string) file_get_contents( dirname( __DIR__ ) . '/platform/class-vip-sso-integration.php' );

		foreach ( $manifest['config']['keys'] as $entry ) {
			if ( null === $entry['constant'] ) {
				continue; // e.g. "version", consumed by the platform class only.
			}

			$this->assertStringContainsString(
				"'" . $entry['constant'] . "'",
				$src,
				"Manifest constant {$entry['constant']} is not referenced in src/"
			);

			$this->assertStringContainsString(
				"'" . $entry['constant'] . "'",
				$platform,
				"Manifest constant {$entry['constant']} is not mapped by the platform class"
			);
		}

		// And the deliberate exclusion stays excluded. Quoted form only: the
		// docblock may (should) mention the constant when explaining why.
		$this->assertStringNotContainsString( "'VIP_SAML_KILL_SWITCH'", $platform, 'Kill switch must never be IC-mapped; it stays env-only' );
	}

	public function test_entry_file_defines_detection_constant(): void {
		$entry = (string) file_get_contents( dirname( __DIR__ ) . '/vip-sso.php' );

		$this->assertStringContainsString( "define( 'VIP_SSO_LOADED', true )", $entry );
	}
	/**
	 * config_key_map() is the fourth copy of the key list (manifest, platform
	 * class, src/ references, and this map). A key added to the manifest but
	 * not here is silently undeliverable through VIP_SSO_CONFIG.
	 */
	public function test_config_key_map_matches_manifest(): void {
		$manifest = json_decode( (string) file_get_contents( dirname( __DIR__ ) . '/integration.json' ), true );
		$expected = [];

		foreach ( $manifest['config']['keys'] as $entry ) {
			if ( null !== $entry['constant'] ) {
				$expected[ $entry['constant'] ] = $entry['key'];
			}
		}

		$this->assertSame( $expected, config_key_map() );
		$this->assertArrayNotHasKey( 'VIP_SAML_KILL_SWITCH', config_key_map() );
	}

	/**
	 * Every VIP_SAML_* name env() reads anywhere in src/ is deliverable
	 * through the single config constant, except the kill switch and the
	 * test-only key.
	 */
	public function test_every_env_name_read_in_src_is_in_the_map(): void {
		$src = '';
		foreach ( glob( dirname( __DIR__ ) . '/src/*.php' ) as $file ) {
			$src .= file_get_contents( $file );
		}
		preg_match_all( "/'(VIP_SAML_[A-Z0-9_]+)'/", $src, $m );
		// The removed VIP Dashboard sync's names appear once, in the preflight
		// check that warns about them. They are deliberately not deliverable.
		$removed = array_keys( \WPVIP\SSO\Preflight\REMOVED_DASHBOARD_SETTINGS );
		// The additional IdP list and the primary's label and domains (0.18.0)
		// are read from VIP_SSO_CONFIG['idps'] and the Dashboard or environment
		// name directly by the registry (src/idps.php), not through the
		// manifest key map. The WPVIP_SSO_IDPS name resolves by the prefix rule.
		$registry = [ 'VIP_SAML_IDPS', 'VIP_SAML_IDP_LABEL', 'VIP_SAML_IDP_EMAIL_DOMAINS' ];
		$names    = array_diff( array_unique( $m[1] ), [ 'VIP_SAML_KILL_SWITCH' ], $removed, $registry );

		$this->assertSame( [], array_intersect( $removed, array_keys( config_key_map() ) ), 'the removed settings are not in the key map' );

		$this->assertSame( [], array_values( array_diff( $names, array_keys( config_key_map() ) ) ) );
	}

	/**
	 * F-6: the manifest's abilities and WP-CLI lists match what the code
	 * registers, so the only machine-readable inventory cannot go stale.
	 */
	public function test_manifest_abilities_and_wp_cli_commands_match_code(): void {
		$root     = dirname( __DIR__ );
		$manifest = json_decode( (string) file_get_contents( $root . '/integration.json' ), true );

		preg_match_all( "/wp_register_ability\\(\\s*'([a-z0-9-]+\\/[a-z0-9-]+)'/", (string) file_get_contents( $root . '/src/abilities.php' ), $abilities );
		$this->assertNotEmpty( $abilities[1], 'found the registrations' );
		$this->assertSame( $abilities[1], array_column( $manifest['abilities'], 'name' ) );

		preg_match_all( '/@subcommand ([a-z0-9-]+)/', (string) file_get_contents( $root . '/src/class-cli.php' ), $commands );
		$this->assertNotEmpty( $commands[1], 'found the subcommands' );
		// Two_Factor_CLI (`wp vip-sso two-factor <command>`) names its commands by method; the hyphenated @subcommand tags on allow_setup and revoke_setup match the method names.
		preg_match_all( '/public function ([a-z_]+)\(/', (string) file_get_contents( $root . '/src/class-two-factor-cli.php' ), $two_factor );
		$this->assertNotEmpty( $two_factor[1], 'found the two-factor subcommands' );

		$this->assertSame(
			array_merge(
				array_map( fn( $c ) => 'wp vip-sso ' . $c, $commands[1] ),
				array_map( fn( $c ) => 'wp vip-sso two-factor ' . str_replace( '_', '-', $c ), $two_factor[1] )
			),
			$manifest['wp_cli']
		);
	}
}
