<?php
/**
 * SEC-P5 / QA-050-2: every image the e2e stack runs is pinned by digest, so
 * an upstream base-image update cannot change test results without a repo
 * change. A floating tag (mariadb:lts, keycloak:26.0) re-resolves on every
 * pull; a digest does not. YAML aliases (image: *wp-image) are resolved to
 * their anchor's value before the check. Bump procedure: tests/e2e/README.md.
 */

use PHPUnit\Framework\TestCase;

class E2eImagePinTest extends TestCase {

	private const DIGEST = '/@sha256:[0-9a-f]{64}$/';

	/** @return array<string, string> anchor name => scalar value */
	private function anchors( string $yaml ): array {
		preg_match_all( '/^\s*[\w-]+:\s*&([\w-]+)\s+(\S+)\s*$/m', $yaml, $m, PREG_SET_ORDER );
		$anchors = [];
		foreach ( $m as $match ) {
			$anchors[ $match[1] ] = trim( $match[2], '\'"' );
		}
		return $anchors;
	}

	/** @return array<int, string> line number => resolved image reference */
	private function image_refs( string $yaml ): array {
		$anchors = $this->anchors( $yaml );
		$refs    = [];
		foreach ( preg_split( '/\R/', $yaml ) as $i => $line ) {
			if ( ! preg_match( '/^\s*image:\s*(\S+)\s*(#.*)?$/', $line, $m ) ) {
				continue;
			}
			$value = trim( $m[1], '\'"' );
			if ( '*' === $value[0] ) {
				$name = substr( $value, 1 );
				$this->assertArrayHasKey( $name, $anchors, 'line ' . ( $i + 1 ) . ': image alias *' . $name . ' has no scalar anchor' );
				$value = $anchors[ $name ];
			}
			$refs[ $i + 1 ] = $value;
		}
		return $refs;
	}

	public function test_every_e2e_image_is_pinned_by_digest(): void {
		$yaml = (string) file_get_contents( __DIR__ . '/e2e/docker-compose.yml' );
		$refs = $this->image_refs( $yaml );

		// 8 WordPress + 8 WP-CLI sidecars + dashboard-mock + mysql + keycloak.
		$this->assertGreaterThanOrEqual( 19, count( $refs ), 'expected every e2e service to declare an image' );
		foreach ( $refs as $line => $ref ) {
			$this->assertMatchesRegularExpression( self::DIGEST, $ref, "docker-compose.yml line $line: image $ref is not pinned by digest" );
		}
	}

	public function test_the_checker_rejects_floating_tags(): void {
		$yaml = "x-a: &a wordpress:php8.2-apache\nservices:\n  db:\n    image: mariadb:lts\n  web:\n    image: *a\n  ok:\n    image: mariadb:12.3.3@sha256:" . str_repeat( 'a', 64 ) . "\n";
		$refs = $this->image_refs( $yaml );

		$this->assertSame( [ 4 => 'mariadb:lts', 6 => 'wordpress:php8.2-apache', 8 => 'mariadb:12.3.3@sha256:' . str_repeat( 'a', 64 ) ], $refs );
		$this->assertDoesNotMatchRegularExpression( self::DIGEST, $refs[4] );
		$this->assertDoesNotMatchRegularExpression( self::DIGEST, $refs[6] );
		$this->assertMatchesRegularExpression( self::DIGEST, $refs[8] );
	}
}
