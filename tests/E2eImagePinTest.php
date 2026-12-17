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

	/**
	 * `${NAME:-default}` resolves to its default: the pin the suite runs when
	 * nothing overrides it. An override (WP_IMAGE in CI) is checked on its own
	 * in test_ci_image_overrides_are_pinned_by_digest().
	 */
	private function resolve( string $value ): string {
		return preg_match( '/^\$\{[A-Z0-9_]+:-(.+)\}$/', $value, $m ) ? $m[1] : $value;
	}

	/** @return array<string, string> anchor name => scalar value */
	private function anchors( string $yaml ): array {
		preg_match_all( '/^\s*[\w-]+:\s*&([\w-]+)\s+(\S+)\s*$/m', $yaml, $m, PREG_SET_ORDER );
		$anchors = [];
		foreach ( $m as $match ) {
			$anchors[ $match[1] ] = $this->resolve( trim( $match[2], '\'"' ) );
		}
		return $anchors;
	}

	/**
	 * The CI matrix runs the e2e suite on other WordPress images through
	 * WP_IMAGE. Each one is pinned by digest too; empty means the compose pin.
	 */
	public function test_ci_image_overrides_are_pinned_by_digest(): void {
		$ci = (string) file_get_contents( dirname( __DIR__ ) . '/.github/workflows/ci.yml' );

		preg_match_all( '/^\s*wp-image:\s*\'?([^\'\s]*)\'?\s*$/m', $ci, $m );
		$this->assertNotEmpty( $m[1], 'the e2e job declares its WordPress images' );
		foreach ( $m[1] as $image ) {
			if ( '' === $image ) {
				continue;
			}
			$this->assertMatchesRegularExpression( self::DIGEST, $image, "ci.yml wp-image $image is not pinned by digest" );
		}
	}

	/** @return array<int, string> line number => resolved image reference */
	private function image_refs( string $yaml ): array {
		$anchors = $this->anchors( $yaml );
		$refs    = [];
		foreach ( preg_split( '/\R/', $yaml ) as $i => $line ) {
			if ( ! preg_match( '/^\s*image:\s*(\S+)\s*(#.*)?$/', $line, $m ) ) {
				continue;
			}
			$value = $this->resolve( trim( $m[1], '\'"' ) );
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

		// 8 WordPress + 8 WP-CLI sidecars + mysql + keycloak.
		$this->assertGreaterThanOrEqual( 18, count( $refs ), 'expected every e2e service to declare an image' );
		foreach ( $refs as $line => $ref ) {
			$this->assertMatchesRegularExpression( self::DIGEST, $ref, "docker-compose.yml line $line: image $ref is not pinned by digest" );
		}
	}

	/**
	 * A service that is built (shib-idp, idp-lookalike, wordpress-cache) has no
	 * `image:` line, so its base image is an `x-*-image` anchor passed as a
	 * build argument. Every such anchor is pinned by digest too, and a
	 * Dockerfile takes its base from an ARG, never from a literal tag.
	 */
	public function test_every_build_base_image_anchor_is_pinned_by_digest(): void {
		$compose = (string) file_get_contents( __DIR__ . '/e2e/docker-compose.yml' );
		$found   = [];
		foreach ( $this->anchors( $compose ) as $name => $value ) {
			if ( '-image' === substr( $name, -6 ) ) {
				$found[] = $name;
				$this->assertMatchesRegularExpression( self::DIGEST, $value, "docker-compose.yml anchor &$name ($value) is not pinned by digest" );
			}
		}
		$this->assertContains( 'shib-image', $found, 'the Shibboleth IdP base image anchor is declared' );

		// Whatever its anchor is called (the look-alike stack's &idp-base), every
		// image a build argument names (BASE: *x, CLI: *x) is pinned by digest.
		$anchors = $this->anchors( $compose );
		preg_match_all( '/^\s+[A-Z][A-Z0-9_]*:\s*\*([\w-]+)\s*$/m', $compose, $args );
		$build_args = array_unique( $args[1] );
		foreach ( $build_args as $name ) {
			$this->assertArrayHasKey( $name, $anchors, "build argument alias *$name has no scalar anchor" );
			$this->assertMatchesRegularExpression( self::DIGEST, $anchors[ $name ], "docker-compose.yml build argument *$name ({$anchors[ $name ]}) is not pinned by digest" );
		}
		foreach ( [ 'shib-image', 'idp-base', 'wp-image' ] as $expected ) {
			$this->assertContains( $expected, $build_args, "a build takes its base image from *$expected" );
		}

		foreach ( [ 'shibboleth/Dockerfile', 'cache/Dockerfile', 'lookalike/Dockerfile' ] as $file ) {
			$dockerfile = (string) file_get_contents( __DIR__ . '/e2e/' . $file );
			$this->assertMatchesRegularExpression( '/^FROM \$\{BASE\}\s*$/m', $dockerfile, "$file takes its base image from the BASE build argument" );
			$this->assertDoesNotMatchRegularExpression( '/^FROM (?!\$\{|wpcli)\S+/m', $dockerfile, "$file has no literal FROM image" );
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
