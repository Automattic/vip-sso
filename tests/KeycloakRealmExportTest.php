<?php
/**
 * Verify 0.15.0 r1 F-01: Keycloak stores a client description in
 * CLIENT.DESCRIPTION, VARCHAR(255). A longer one fails the realm import, and
 * Keycloak exits before any e2e spec runs. Every client in every realm export
 * the e2e stack imports stays within the column.
 */

use PHPUnit\Framework\TestCase;

class KeycloakRealmExportTest extends TestCase {

	/** Keycloak's CLIENT.DESCRIPTION column width. */
	private const DESCRIPTION_MAX = 255;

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
}
