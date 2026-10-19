<?php
/**
 * Drift test for the Jetpack names src/jetpack.php relies on (PA-vip-sso-065,
 * research PA-vip-sso-043 R7).
 *
 * VIP SSO refuses Jetpack user-token requests by hooking Jetpack internals by
 * name. If Jetpack renames or drops one, the hook silently never fires and
 * the refusal is gone with no error anywhere. This reads the Jetpack source
 * in VIP's pinned mu-plugins checkout (the one tests/e2e/run.sh clones) and
 * fails, naming the missing hook, when a name src/jetpack.php relies on is no
 * longer in it.
 *
 * Hook names are derived from the `add_filter()` and `add_action()` calls in
 * src/jetpack.php (names starting `jetpack_`), so a hook added there later is
 * covered without editing this file. The few names that are not hooks (the
 * `jetpack.jsonAPI` XML-RPC method key, the Connection Manager class and its
 * owner lookup) are pinned in CONTRACT_NAMES.
 *
 * The checkout is git-ignored. Without it (CI that does not run e2e) every
 * test here skips with the path it looked at. Reads files only; no network.
 */

use PHPUnit\Framework\TestCase;

class JetpackHookDriftTest extends TestCase {

	/** Names src/jetpack.php must keep relying on, so an empty derivation cannot pass. */
	private const BASELINE_HOOKS = [ 'jetpack_signature_check_token', 'jetpack_xmlrpc_unauthenticated_methods' ];

	/** Non-hook names src/jetpack.php depends on. */
	private const XMLRPC_METHOD = 'jetpack.jsonAPI';

	private const MANAGER_CLASS = 'Manager';

	private const OWNER_METHOD = 'get_connection_owner_id';

	/** @var array<string,string>|null Jetpack PHP file path => contents, read once. */
	private static $sources = null;

	/**
	 * The pinned checkout's directory, or null when absent. Same location as
	 * tests/e2e/run.sh (VIP_MU_PLUGINS_DIR), with an override for other layouts
	 * and a fallback from a git worktree to the main checkout it belongs to.
	 */
	private static function mu_plugins_dir(): ?string {
		$candidates = [];

		$override = getenv( 'VIP_SSO_MU_PLUGINS_DIR' );
		if ( is_string( $override ) && '' !== $override ) {
			$candidates[] = $override;
		}

		$root         = dirname( __DIR__ );
		$candidates[] = $root . '/tests/e2e/.vip-mu-plugins';

		// A linked worktree has a `.git` file: "gitdir: <main>/.git/worktrees/<name>".
		if ( is_file( $root . '/.git' ) ) {
			$pointer = (string) file_get_contents( $root . '/.git' );
			if ( preg_match( '/^gitdir:\s*(.+?)\s*$/m', $pointer, $m ) && false !== strpos( $m[1], '/.git/worktrees/' ) ) {
				$candidates[] = substr( $m[1], 0, strpos( $m[1], '/.git/worktrees/' ) ) . '/tests/e2e/.vip-mu-plugins';
			}
		}

		foreach ( $candidates as $dir ) {
			if ( is_dir( $dir ) ) {
				return $dir;
			}
		}

		return null;
	}

	/**
	 * Skip with a clear message when the checkout is absent; otherwise return
	 * the Jetpack source files.
	 *
	 * @return array<string,string>
	 */
	private function jetpack_sources(): array {
		$dir = self::mu_plugins_dir();

		if ( null === $dir ) {
			$this->markTestSkipped( 'VIP mu-plugins checkout not found at tests/e2e/.vip-mu-plugins (run tests/e2e/run.sh once to fetch it, or set VIP_SSO_MU_PLUGINS_DIR); Jetpack hook drift not checked.' );
		}

		$jetpack = $dir . '/jetpack';
		$this->assertDirectoryExists( $jetpack, 'The pinned mu-plugins checkout at ' . $dir . ' has no jetpack/ directory: Jetpack moved, so every hook src/jetpack.php relies on needs re-checking.' );

		if ( null === self::$sources ) {
			self::$sources = [];
			$files         = new RecursiveIteratorIterator(
				new RecursiveCallbackFilterIterator(
					new RecursiveDirectoryIterator( $jetpack, FilesystemIterator::SKIP_DOTS ),
					static function ( SplFileInfo $file ): bool {
						return ! $file->isDir() || ! in_array( $file->getFilename(), [ 'tests', 'node_modules', '.git' ], true );
					}
				)
			);

			foreach ( $files as $file ) {
				if ( 'php' === $file->getExtension() ) {
					self::$sources[ $file->getPathname() ] = (string) file_get_contents( $file->getPathname() );
				}
			}
		}

		$this->assertNotEmpty( self::$sources, 'No PHP files found under ' . $jetpack . '.' );

		return self::$sources;
	}

	/**
	 * The `jetpack_*` hooks src/jetpack.php registers callbacks on.
	 *
	 * @return string[]
	 */
	private static function relied_on_hooks(): array {
		$source = (string) file_get_contents( dirname( __DIR__ ) . '/src/jetpack.php' );
		preg_match_all( '/\badd_(?:filter|action)\s*\(\s*[\'"](jetpack_[A-Za-z0-9_\-]+)[\'"]/', $source, $matches );

		return array_values( array_unique( $matches[1] ) );
	}

	/**
	 * Whether Jetpack still fires the hook: its name is the first argument of
	 * an apply_filters() or do_action() family call somewhere in its source.
	 *
	 * @param array<string,string> $sources Jetpack source files.
	 * @param string               $hook    Hook name.
	 */
	private static function jetpack_fires( array $sources, string $hook ): bool {
		$pattern = '/\b(?:apply_filters|apply_filters_ref_array|apply_filters_deprecated|do_action|do_action_ref_array)\s*\(\s*[\'"]' . preg_quote( $hook, '/' ) . '[\'"]/';

		foreach ( $sources as $contents ) {
			if ( false !== strpos( $contents, $hook ) && 1 === preg_match( $pattern, $contents ) ) {
				return true;
			}
		}

		return false;
	}

	/** This test needs no checkout: the derivation itself must not go quiet. */
	public function test_hook_list_is_derived_from_src_jetpack_php(): void {
		$hooks = self::relied_on_hooks();

		foreach ( self::BASELINE_HOOKS as $name ) {
			$this->assertContains( $name, $hooks, 'src/jetpack.php no longer registers ' . $name . ' (or the derivation regex stopped matching it); update this test with the change.' );
		}
	}

	public function test_every_hook_src_jetpack_php_relies_on_still_exists_in_jetpack(): void {
		$sources = $this->jetpack_sources();
		$missing = [];

		foreach ( self::relied_on_hooks() as $hook ) {
			if ( ! self::jetpack_fires( $sources, $hook ) ) {
				$missing[] = $hook;
			}
		}

		$this->assertSame(
			[],
			$missing,
			'Jetpack in the pinned mu-plugins checkout no longer fires: ' . implode( ', ', $missing ) . '. src/jetpack.php hooks ' . ( count( $missing ) > 1 ? 'them' : 'it' ) . ' by name, so the forced-SSO Jetpack refusal would silently stop working. Re-check the new Jetpack source and update src/jetpack.php.'
		);
	}

	public function test_the_json_api_xmlrpc_method_is_still_registered_by_jetpack(): void {
		$sources = $this->jetpack_sources();
		$pattern = '/\[\s*[\'"]' . preg_quote( self::XMLRPC_METHOD, '/' ) . '[\'"]\s*\]/';
		$found   = false;

		foreach ( $sources as $contents ) {
			if ( false !== strpos( $contents, self::XMLRPC_METHOD ) && 1 === preg_match( $pattern, $contents ) ) {
				$found = true;
				break;
			}
		}

		$this->assertTrue( $found, 'Jetpack in the pinned mu-plugins checkout no longer registers the XML-RPC method ' . self::XMLRPC_METHOD . ', which Json_Api_Guard in src/jetpack.php wraps. Re-check how Jetpack exposes the WordPress.com REST API over XML-RPC.' );
	}

	public function test_connection_manager_still_has_the_owner_lookup(): void {
		$sources = $this->jetpack_sources();
		$found   = false;

		foreach ( $sources as $path => $contents ) {
			if (
				1 === preg_match( '/^\s*namespace\s+Automattic\\\\Jetpack\\\\Connection\s*;/m', $contents )
				&& 1 === preg_match( '/^\s*class\s+' . self::MANAGER_CLASS . '\b/m', $contents )
				&& 1 === preg_match( '/\bpublic\s+function\s+' . self::OWNER_METHOD . '\s*\(/', $contents )
			) {
				$found = true;
				break;
			}
		}

		$this->assertTrue( $found, 'Jetpack in the pinned mu-plugins checkout no longer has a public ' . self::OWNER_METHOD . '() on Automattic\Jetpack\Connection\\' . self::MANAGER_CLASS . ', which Jetpack\connection_owner_id() in src/jetpack.php calls. Without it the connection owner is not exempted.' );
	}
}
