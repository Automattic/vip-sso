<?php
/**
 * Static-analysis guards for three vip-workflows finding classes that are
 * best defended structurally rather than case-by-case:
 *
 *   R13 - no raw $wpdb in the VIP layer (their "$wpdb->prepare() across 19
 *         controllers" ask); this plugin must reach the DB only through
 *         option/user APIs, so a future raw query is caught here. One
 *         exception, approved for PA-vip-sso-040: the replay store reads the
 *         `rows_affected` property (no query) in
 *         Security\replay_insert_rows_affected(), and that function must
 *         stay exactly as allowlisted below.
 *   R14 - no include/require whose path comes from request input (the
 *         MU-plugin file-inclusion blast-radius class).
 *   R15 - exactly two Abilities-API registrations, vip-sso/status and
 *         vip-sso/preflight, both read-only and both behind the one shared
 *         permission gate; the answer to "any invocation path that reaches a
 *         mutation" is that no mutating ability exists, and this asserts it
 *         stays that way. A third ability is a new authorization surface:
 *         review it, then change this test on purpose.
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

	/**
	 * The one allowlisted read (R13 exception, PA-vip-sso-040): the replay
	 * store's affected-row count. A property read, never a query. Any edit
	 * to this function, or a second copy, fails the guard.
	 */
	private const ALLOWED_WPDB_READ = "function replay_insert_rows_affected() {\n\tglobal \$wpdb;\n\n\treturn \$wpdb->rows_affected ?? null;\n}";

	public function test_the_vip_layer_issues_no_raw_wpdb_queries(): void {
		$allowed = 0;

		foreach ( $this->layer_files() as $file ) {
			$code     = $this->source_without_comments( $file );
			$allowed += substr_count( $code, self::ALLOWED_WPDB_READ );

			if ( 'security.php' === basename( $file ) && dirname( $file ) === dirname( __DIR__ ) . '/src' ) {
				$code = str_replace( self::ALLOWED_WPDB_READ, '', $code );
			}

			$this->assertStringNotContainsString(
				'$wpdb',
				$code,
				basename( $file ) . ' touches $wpdb directly; the layer must go through WP option/user APIs (R13)'
			);
			$this->assertSame(
				0,
				preg_match( '/\bwpdb\b[\'"]|[\'"]wpdb\b/', $code ),
				basename( $file ) . ' reaches $wpdb through $GLOBALS or a variable name (R13)'
			);
		}

		$this->assertSame( 1, $allowed, 'the one allowlisted $wpdb read (replay_insert_rows_affected) is present exactly once, unchanged (R13)' );
	}

	public function test_the_r13_guard_still_refuses_any_other_wpdb_use_in_security_php(): void {
		$code = str_replace( self::ALLOWED_WPDB_READ, '', $this->source_without_comments( dirname( __DIR__ ) . '/src/security.php' ) );

		foreach ( [ '$wpdb->query( "DELETE" );', '$wpdb->rows_affected;', "\$GLOBALS['wpdb']->get_var( 'x' );", 'global $wpdb;' ] as $smuggled ) {
			$probe = str_replace( self::ALLOWED_WPDB_READ, '', $code . "\n" . $smuggled );
			$this->assertTrue(
				false !== strpos( $probe, '$wpdb' ) || 1 === preg_match( '/\bwpdb\b[\'"]|[\'"]wpdb\b/', $probe ),
				"the guard would catch: {$smuggled}"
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

	public function test_exactly_two_read_only_abilities_are_registered(): void {
		$code = $this->source_without_comments( dirname( __DIR__ ) . '/src/abilities.php' );

		$this->assertSame(
			2,
			substr_count( $code, 'wp_register_ability(' ),
			'an ability was added or removed; every new one is a new authz surface to review (R15)'
		);

		preg_match_all( "/wp_register_ability\\(\\s*'([^']+)'/", $code, $names );
		$this->assertSame( [ 'vip-sso/status', 'vip-sso/preflight' ], $names[1], 'the two abilities are status and preflight' );

		// Each registration, from its name to the end of its argument array.
		$blocks = preg_split( '/(?=wp_register_ability\()/', $code );
		array_shift( $blocks );
		$this->assertCount( 2, $blocks );

		foreach ( $blocks as $block ) {
			$name = $names[1][ array_search( $block, $blocks, true ) ];

			// Both use the one shared gate, never an inline or open callback.
			$this->assertMatchesRegularExpression(
				"/'permission_callback'\\s*=>\\s*__NAMESPACE__ \\. '\\\\\\\\can_read_sso_diagnostics',/",
				$block,
				"$name uses the shared permission gate (R15)"
			);
			$this->assertDoesNotMatchRegularExpression( '/__return_true/', $block, "$name is not open" );
			$this->assertMatchesRegularExpression( "/'show_in_rest'\\s*=>\\s*true/", $block, "$name is exposed over REST" );

			// Label of each ability: no mutating verb in it or in the id.
			preg_match( "/'label'\\s*=>\\s*__\\(\\s*'([^']+)'/", $block, $label );
			$this->assertNotEmpty( $label[1] ?? '', "$name has a label" );
			foreach ( [ 'set', 'update', 'delete', 'enable', 'disable', 'force', 'sync', 'write', 'create', 'remove', 'rotate' ] as $verb ) {
				$this->assertDoesNotMatchRegularExpression( '/\\b' . $verb . '/i', $name, "a mutating verb in the id $name (R15)" );
				$this->assertDoesNotMatchRegularExpression( '/\\b' . $verb . '/i', $label[1] ?? '', "a mutating verb in the label of $name (R15)" );
			}
		}

		// The preflight ability declares itself read-only to core, which then
		// serves its run endpoint over GET only.
		$this->assertMatchesRegularExpression(
			"/'readonly'\\s*=>\\s*true,\\s*'destructive'\\s*=>\\s*false,/",
			$blocks[1],
			'vip-sso/preflight is annotated read-only and non-destructive'
		);

		// The shared gate is a capability check on a manage_* capability
		// (site or network, per install mode), not open.
		preg_match( '/function can_read_sso_diagnostics\\(\\) \\{(.*?)\\n\\}/s', $code, $gate );
		$gate = $gate[1] ?? '';
		$this->assertMatchesRegularExpression( '/current_user_can\\(/', $gate, 'the gate is a capability check' );
		$this->assertStringContainsString( 'manage_network_options', $gate, 'network-mode installs gate on network admin' );
		$this->assertStringContainsString( 'manage_options', $gate, 'single-site installs gate on site admin' );
	}

	/**
	 * Code (comments dropped) of a file's first $lines lines, so a guard named
	 * only in the docblock does not count.
	 */
	private function code_in_first_lines( string $file, int $lines ): string {
		$code = '';
		$line = 1;
		foreach ( token_get_all( (string) file_get_contents( $file ) ) as $token ) {
			$text = is_array( $token ) ? $token[1] : $token;
			if ( $line > $lines ) {
				break;
			}
			$line += substr_count( $text, "\n" );
			if ( is_array( $token ) && in_array( $token[0], [ T_COMMENT, T_DOC_COMMENT ], true ) ) {
				continue;
			}
			$code .= $text;
		}
		return $code;
	}

	/**
	 * I-12: a test fixture is inert unless it runs in its own stack. The e2e
	 * mu-plugin fixtures (which set auth cookies, write files, flip security
	 * switches) return early unless VIP_SSO_E2E is true, which tests/e2e/run.sh
	 * defines; the load-harness seed scripts do the same on VIP_SSO_LOAD, which
	 * tests/load/stack/wp/wp-config.php defines (the standalone Dashboard mock
	 * reads it from its container environment). A new fixture without the
	 * guard fails here, by name.
	 */
	public function test_test_fixtures_are_guarded_to_their_own_stack(): void {
		$root     = dirname( __DIR__ );
		$fixtures = array_merge(
			glob( $root . '/tests/e2e/fixtures/client-mu-*.php' ),
			glob( $root . '/tests/load/seed/*.php' )
		);

		$this->assertGreaterThanOrEqual( 6, count( $fixtures ), 'the fixture directories moved; update this test so the guard check still finds them' );

		$unguarded = [];

		foreach ( $fixtures as $file ) {
			if ( ! preg_match( '/if\s*\(.*?\b(?:VIP_SSO_E2E|VIP_SSO_LOAD)\b.*?\)\s*\{\s*(?:return|exit|die)\b/s', $this->code_in_first_lines( $file, 40 ) ) ) {
				$unguarded[] = str_replace( $root . '/', '', $file );
			}
		}

		$this->assertSame(
			[],
			$unguarded,
			'these fixtures act on any request: return early unless VIP_SSO_E2E (e2e fixtures) or VIP_SSO_LOAD (load seed scripts) is true, within the first 40 lines (I-12)'
		);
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
