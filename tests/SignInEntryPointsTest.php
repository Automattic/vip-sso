<?php
/**
 * Plan 0.17.0 section 2.1 and 10.3 (PA-vip-sso-219), lesson 0.15.1: a feature wired into only one of the
 * sign-in start paths passed every unit test and failed the first real IdP run. Two pins, so the next
 * entry point is a red test and not a customer's lockout:
 *
 *  1. The callbacks this plugin registers on the sign-in hooks equal the documented set, with their
 *     priorities, as the real bootstrap registers them (lesson 0.12.1: never by hand).
 *  2. The number of `saml_auth()` call sites in src/, file by file, equals the documented count. Each
 *     reads the request's one IdP; a new one must be read against section 3.2 before this list moves.
 *
 * Upstream's own callbacks (cross_site_sso, action_login, authenticate_with_sso, action_verify) are not
 * registered here and are pinned by bin/check-upstream-contract.php.
 *
 * Changing either list is a decision about a sign-in entry point: say which section 2.1 row it is.
 */

use PHPUnit\Framework\TestCase;

class SignInEntryPointsTest extends TestCase {

	private const NS = 'WPVIP\\SSO\\';

	/**
	 * Hook => priority => callbacks (namespace WPVIP\SSO\ dropped), section 2.1 rows E1 to E6, I1 to I6.
	 * The chooser (PA-vip-sso-216) rides `vip_sso_idp_choice_needed`, fired by PA-214's gates (template_redirect 8, wp_authenticate 2) just before they refuse; it adds nothing to the start hooks.
	 */
	private const DOCUMENTED = [
		'wpsimplesaml_action_login'    => [
			1  => [ 'Security\\refuse_response_at_login' ],
			9  => [ 'Delegation\\start_document', 'Security\\start_bound_sign_in_from_login_action', 'SpSigningKey\\sign_upstream_login_start' ],
		],
		'wpsimplesaml_action_verify'   => [
			1             => [ 'Security\\screen_sign_in_response' ],
			2             => [ 'Security\\refuse_unsolicited_response' ],
			9             => [ 'Delegation\\start_document' ],
			PHP_INT_MAX   => [ 'Security\\clear_sign_in_flags' ],
		],
		// The two-factor challenge (0.17.0) is served from /sso/two_factor; the plugin's only
		// callback on it is the kill switch closure (a closure is not named here), so the set
		// is empty and the hook is listed to say it was looked at.
		'wpsimplesaml_action_two_factor' => [],
		'wpsimplesaml_action_sls'      => [ 10 => [ 'Security\\action_sls' ] ],
		'wpsimplesaml_action_metadata' => [ 9 => [ 'SpKey\\serve_managed_metadata' ] ],
		'wp_authenticate'              => [
			1 => [ 'Security\\block_sso_login_redirect_when_killed' ],
			2 => [ 'Security\\refuse_unavailable_idp_at_login' ],
			5 => [ 'Support\\allow_vip_support_login' ],
			9 => [ 'Security\\start_bound_sign_in_from_forced_login', 'SpSigningKey\\sign_upstream_forced_start' ],
		],
		'wp_logout'                    => [ 5 => [ 'Security\\single_logout_at_idp' ] ],
		'login_form_logout'            => [ 10 => [ 'Security\\remember_saml_session_for_logout' ] ],
		'login_form_vip-sso-choose'    => [ 10 => [ 'Login\\render_chooser' ] ],
		'vip_sso_idp_choice_needed'    => [ 10 => [ 'Login\\redirect_to_chooser' ] ],
		'template_redirect'            => [
			8 => [ 'Config\\serve_sp_metadata_without_idp', 'Security\\refuse_sso_endpoint_when_unconfigured', 'Security\\refuse_unavailable_idp', 'no_cache_sso_endpoint' ],
		],
	];

	/** saml_auth() call sites per file (comments and the definition are not call sites). */
	private const SAML_AUTH_CALLS = [
		'audience-binding.php'   => 1,
		'covering-signature.php' => 1,
		'identity.php'           => 5,
		'security.php'           => 8,
		'sign-in-binding.php'    => 4,
		'sp-key.php'             => 1,
		'sp-metadata.php'        => 1,
		'sp-signing-key.php'     => 1,
	];

	/** The registry after the same bootstraps vip-sso.php runs for sign-in, restored afterwards. */
	private static function registered(): array {
		$filters                 = $GLOBALS['__wp_filters'];
		$removed                 = $GLOBALS['__wp_removed_actions'];
		$GLOBALS['__wp_filters'] = [];

		// Not loaded by the shared bootstrap; vip-sso.php requires it.
		require_once dirname( __DIR__ ) . '/src/delegation.php';

		try {
			\WPVIP\SSO\bootstrap();
			\WPVIP\SSO\Delegation\bootstrap();
			\WPVIP\SSO\SpKey\bootstrap();
			\WPVIP\SSO\Login\replace_upstream_link();

			return $GLOBALS['__wp_filters'];
		} finally {
			$GLOBALS['__wp_filters']         = $filters;
			$GLOBALS['__wp_removed_actions'] = $removed;
		}
	}

	/** One hook's callbacks as priority => sorted short names; non-string callbacks are ignored. */
	private static function shape( array $by_priority ): array {
		$out = [];

		foreach ( $by_priority as $priority => $callbacks ) {
			$names = array_map(
				static fn( $cb ) => 0 === strpos( $cb, self::NS ) ? substr( $cb, strlen( self::NS ) ) : $cb,
				array_values( array_filter( $callbacks, 'is_string' ) )
			);

			if ( $names ) {
				sort( $names );
				$out[ $priority ] = $names;
			}
		}

		ksort( $out );

		return $out;
	}

	public function test_the_callbacks_on_the_sign_in_hooks_are_the_documented_set(): void {
		$registered = self::registered();

		foreach ( self::DOCUMENTED as $hook => $expected ) {
			$expected = array_map(
				static function ( $names ) {
					sort( $names );

					return $names;
				},
				$expected
			);
			ksort( $expected );

			$this->assertSame( $expected, self::shape( $registered[ $hook ] ?? [] ), "{$hook}: a callback was added, moved or removed; update plan section 2.1 and this list together" );
		}
	}

	public function test_the_chooser_adds_nothing_to_the_start_hooks(): void {
		$registered = self::registered();

		foreach ( [ 'wpsimplesaml_action_login', 'wp_authenticate' ] as $hook ) {
			foreach ( self::shape( $registered[ $hook ] ) as $names ) {
				$this->assertSame( [], array_filter( $names, static fn( $n ) => 0 === strpos( $n, 'Login\\' ) ), "{$hook}: the chooser takes over through vip_sso_idp_choice_needed, after the gate" );
			}
		}
	}

	public function test_no_other_hook_carries_a_sign_in_action_callback(): void {
		$registered = self::registered();

		foreach ( array_keys( $registered ) as $hook ) {
			if ( 0 === strpos( (string) $hook, 'wpsimplesaml_action_' ) ) {
				$this->assertArrayHasKey( $hook, self::DOCUMENTED, "{$hook} is a sign-in action nobody documented (section 2.1)" );
			}
		}
	}

	/** @return array<string,int> saml_auth() call sites by file under src/. */
	private static function saml_auth_calls(): array {
		$counts = [];

		foreach ( glob( dirname( __DIR__ ) . '/src/*.php' ) as $file ) {
			$tokens = array_values(
				array_filter(
					token_get_all( (string) file_get_contents( $file ) ),
					static fn( $t ) => ! is_array( $t ) || ! in_array( $t[0], [ T_WHITESPACE, T_COMMENT, T_DOC_COMMENT ], true )
				)
			);
			$n      = 0;

			foreach ( $tokens as $i => $token ) {
				$text = is_array( $token ) ? $token[1] : $token;

				if ( 'saml_auth' !== $text && '\\saml_auth' !== substr( $text, -10 ) ) {
					continue;
				}

				$previous = $tokens[ $i - 1 ] ?? null;

				if ( '(' === ( $tokens[ $i + 1 ] ?? null ) && ! ( is_array( $previous ) && T_FUNCTION === $previous[0] ) ) {
					++$n;
				}
			}

			if ( $n ) {
				$counts[ basename( $file ) ] = $n;
			}
		}

		ksort( $counts );

		return $counts;
	}

	public function test_the_saml_auth_call_sites_are_the_documented_ones(): void {
		$expected = self::SAML_AUTH_CALLS;
		ksort( $expected );

		$this->assertSame( $expected, self::saml_auth_calls(), 'a saml_auth() call site was added or removed: read it against plan 0.17.0 section 3.2 (it reads the request\'s one IdP), then update this map' );
	}

	/** The one place a php-saml Auth is built is upstream's instance(); src/ never builds one (section 10.3). */
	public function test_src_never_builds_an_auth_and_only_the_registry_reads_the_idp_option(): void {
		foreach ( glob( dirname( __DIR__ ) . '/src/*.php' ) as $file ) {
			$source = (string) file_get_contents( $file );
			$name   = basename( $file );

			$this->assertDoesNotMatchRegularExpression( '/new\s+\\\\?(OneLogin\\\\Saml2\\\\)?Auth\s*\(/', $source, "{$name} builds a php-saml Auth; only upstream's instance() does" );

			if ( 'idps.php' !== $name ) {
				$this->assertStringNotContainsString( "'vip_sso_idps'", $source, "{$name} names the vip_sso_idps option; use Idps\\OPTION through the registry" );
			}
		}

		$this->assertStringContainsString( "const OPTION         = 'vip_sso_idps';", (string) file_get_contents( dirname( __DIR__ ) . '/src/idps.php' ) );
	}
}
