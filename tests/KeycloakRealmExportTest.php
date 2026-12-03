<?php
/**
 * Verify 0.15.0 r1 F-01: Keycloak stores a client description in
 * CLIENT.DESCRIPTION, VARCHAR(255). A longer one fails the realm import, and
 * Keycloak exits before any e2e spec runs. Every client in every realm export
 * the e2e stack imports stays within the column.
 *
 * PA-vip-sso-192: the one client left at Keycloak's defaults keeps requiring
 * client signatures, and keeps nothing else off, so "works with the IdP's
 * defaults" stays proven for Keycloak (README, "Keycloak client audit").
 */

use PHPUnit\Framework\TestCase;

class KeycloakRealmExportTest extends TestCase {

	/** Keycloak's CLIENT.DESCRIPTION column width. */
	private const DESCRIPTION_MAX = 255;

	/** The client that stays at Keycloak's defaults (entity ID of the 8106 instance). */
	private const DEFAULTS_CLIENT = 'http://localhost:8106/';

	/**
	 * What Keycloak 26.0.8 stores for a SAML client created with no signing attributes (recorded by
	 * shibboleth-defaults.spec.js, verify 0.15.0). "saml.assertion.signature" and "saml.encrypt" are absent
	 * by default, which means off.
	 */
	private const RECORDED_DEFAULTS = array(
		'saml.server.signature'     => 'true',
		'saml.client.signature'     => 'true',
		'saml.signature.algorithm'  => 'RSA_SHA256',
		'saml.force.post.binding'   => 'true',
		'saml.authnstatement'       => 'true',
		'saml_name_id_format'       => 'username',
		'saml_force_name_id_format' => 'false',
	);

	public static function realm_exports(): array {
		$found = [];

		foreach ( glob( dirname( __DIR__ ) . '/tests/e2e/keycloak/*.json' ) ?: [] as $path ) {
			$found[ basename( $path ) ] = [ $path ];
		}

		return $found;
	}

	/** @dataProvider realm_exports */
	public function test_every_client_description_fits_keycloaks_column( string $path ): void {
		$realm = json_decode( (string) file_get_contents( $path ), true );

		$this->assertIsArray( $realm, basename( $path ) . ' is JSON' );
		$this->assertNotEmpty( $realm['clients'] ?? [], basename( $path ) . ' has clients' );

		foreach ( $realm['clients'] as $client ) {
			$description = (string) ( $client['description'] ?? '' );

			$this->assertLessThanOrEqual(
				self::DESCRIPTION_MAX,
				mb_strlen( $description, 'UTF-8' ),
				basename( $path ) . ': client ' . ( $client['clientId'] ?? '?' ) . ' description is longer than Keycloak stores'
			);
		}
	}

	public function test_the_e2e_stack_imports_at_least_the_main_realm(): void {
		$this->assertArrayHasKey( 'realm-export.json', self::realm_exports() );
	}

	/** The defaults client of realm-export.json. */
	private static function defaults_client(): array {
		$realm = json_decode( (string) file_get_contents( dirname( __DIR__ ) . '/tests/e2e/keycloak/realm-export.json' ), true );

		foreach ( $realm['clients'] ?? array() as $client ) {
			if ( self::DEFAULTS_CLIENT === ( $client['clientId'] ?? '' ) ) {
				return $client;
			}
		}

		return array();
	}

	public function test_the_defaults_client_exists(): void {
		$this->assertNotSame( array(), self::defaults_client(), 'realm-export.json has the client ' . self::DEFAULTS_CLIENT );
	}

	public function test_the_defaults_client_keeps_client_signature_required_on(): void {
		$attributes = self::defaults_client()['attributes'] ?? array();

		$this->assertSame( 'true', $attributes['saml.client.signature'] ?? null, 'the defaults client must require signed AuthnRequests' );
	}

	public function test_the_defaults_client_changes_nothing_from_keycloaks_defaults(): void {
		$attributes = self::defaults_client()['attributes'] ?? array();

		foreach ( self::RECORDED_DEFAULTS as $name => $default ) {
			if ( array_key_exists( $name, $attributes ) ) {
				$this->assertSame( $default, $attributes[ $name ], "{$name} is Keycloak's default" );
			}
		}

		$allowed = array_merge( array_keys( self::RECORDED_DEFAULTS ), array( 'saml_assertion_consumer_url_post' ) );
		$this->assertSame( array(), array_values( array_diff( array_keys( $attributes ), $allowed ) ), 'no attribute beyond the recorded defaults and the ACS URL' );

		foreach ( array( 'saml.assertion.signature', 'saml.encrypt' ) as $name ) {
			$this->assertNotSame( 'true', $attributes[ $name ] ?? 'false', "{$name} stays off, as Keycloak creates a client" );
		}
	}

	public function test_the_defaults_client_carries_no_certificate_in_the_export(): void {
		$attributes = self::defaults_client()['attributes'] ?? array();

		// The SP's signing certificate is made per stack; run.sh registers it (defaults-instance.sh).
		$this->assertArrayNotHasKey( 'saml.signing.certificate', $attributes );
	}

	public function test_run_sh_registers_the_signing_certificate_on_the_defaults_client(): void {
		$run = (string) file_get_contents( dirname( __DIR__ ) . '/tests/e2e/run.sh' );

		$this->assertStringContainsString( 'defaults-instance.sh', $run );
		$this->assertStringContainsString( 'register_defaults_client_cert', $run );
	}

	/** @dataProvider realm_exports */
	public function test_the_readme_audit_names_every_client( string $path ): void {
		$readme = (string) file_get_contents( dirname( __DIR__ ) . '/tests/e2e/README.md' );
		$realm  = json_decode( (string) file_get_contents( $path ), true );

		foreach ( $realm['clients'] as $client ) {
			$this->assertStringContainsString( '`' . $client['clientId'] . '`', $readme, basename( $path ) . ': the README audit table has no row for ' . $client['clientId'] );
		}
	}
}
