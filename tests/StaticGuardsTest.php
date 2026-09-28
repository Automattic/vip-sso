<?php
/**
 * Static-analysis guards for three vip-workflows finding classes that are
 * best defended structurally rather than case-by-case:
 *
 *   R13 - no raw $wpdb in the VIP layer (their "$wpdb->prepare() across 19
 *         controllers" ask); this plugin must reach the DB only through
 *         option/user APIs, so a future raw query is caught here.
 *   R14 - no include/require whose path comes from request input (the
 *         MU-plugin file-inclusion blast-radius class).
 *   R15 - exactly one Abilities-API registration, read-only; the answer to
 *         "any invocation path that reaches a mutation" is that no mutating
 *         ability exists, and this asserts it stays that way.
 */

use PHPUnit\Framework\TestCase;

class StaticGuardsTest extends TestCase {

	/** Every PHP file in the loaded VIP layer. */
	private function layer_files(): array {
		$root  = dirname( __DIR__ );
		$files = array_merge(
			glob( $root . '/src/*.php' ),
			glob( $root . '/platform/*.php' ),
			[ $root . '/vip-sso.php' ]
		);
		return array_filter( $files, 'is_file' );
	}

	private function source_without_comments( string $file ): string {
		$code = '';
		foreach ( token_get_all( (string) file_get_contents( $file ) ) as $token ) {
			if ( is_array( $token ) && in_array( $token[0], [ T_COMMENT, T_DOC_COMMENT ], true ) ) {
				continue;
			}
			$code .= is_array( $token ) ? $token[1] : $token;
		}
		return $code;
	}

	public function test_the_vip_layer_issues_no_raw_wpdb_queries(): void {
		foreach ( $this->layer_files() as $file ) {
			$this->assertStringNotContainsString(
				'$wpdb',
				$this->source_without_comments( $file ),
				basename( $file ) . ' touches $wpdb directly; the layer must go through WP option/user APIs (R13)'
			);
		}
	}

	public function test_no_include_or_require_path_comes_from_request_input(): void {
		$pattern = '/\b(include|require)(_once)?\b[^;]*\$_(GET|POST|REQUEST|COOKIE|SERVER|FILES)\b/';

		foreach ( $this->layer_files() as $file ) {
			$this->assertSame(
				0,
				preg_match( $pattern, $this->source_without_comments( $file ) ),
				basename( $file ) . ' builds an include path from request input (R14)'
			);
		}
	}

	public function test_exactly_one_read_only_ability_is_registered(): void {
		$code = $this->source_without_comments( dirname( __DIR__ ) . '/src/abilities.php' );

		$this->assertSame(
			1,
			substr_count( $code, 'wp_register_ability(' ),
			'more than one ability is registered; every new one is a new authz surface to review (R15)'
		);
		$this->assertStringContainsString( "'vip-sso/status'", $code, 'the one ability is the read-only status ability' );

		// The registered permission gate is a capability check, not open, and
		// it gates on a manage_* capability (site or network, per install mode).
		$this->assertMatchesRegularExpression( '/current_user_can\(/', $code, 'the ability has a capability gate' );
		$this->assertStringContainsString( 'manage_network_options', $code, 'network-mode installs gate on network admin' );
		$this->assertStringContainsString( 'manage_options', $code, 'single-site installs gate on site admin' );

		// No mutating verbs leaked into the ability id/label surface.
		foreach ( [ 'set_', 'update_', 'delete_', 'enable', 'disable', 'force' ] as $verb ) {
			$this->assertStringNotContainsString(
				"wp_register_ability( 'vip-sso/" . $verb,
				$code,
				'a mutating ability appeared (R15)'
			);
		}
	}

	/**
	 * The wordpress.org slug `vip-sso` is unclaimed. Without this header, anyone
	 * who publishes a plugin under it there would be offered to every install as
	 * an "update" that replaces this auth layer (the MiniOrange lesson: the slug
	 * is the identity scanners and updaters trust).
	 */
	public function test_wordpress_org_updates_are_opted_out(): void {
		$this->assertMatchesRegularExpression( '/^ \* Update URI: false$/m', file_get_contents( dirname( __DIR__ ) . '/vip-sso.php' ) );
	}
}
