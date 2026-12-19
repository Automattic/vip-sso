<?php
/**
 * An assertion's email must be the matched account's address,
 * not merely collate equal to it (src/identity.php).
 *
 * The unit harness get_user_by() compares emails the way the database
 * collation does (case, accents, surrounding spaces), so the look-alike cases
 * collapse onto the administrator's row here as they do in MySQL. Every
 * address below is a literal string.
 */

use PHPUnit\Framework\TestCase;

use function WPVIP\SSO\Identity\has_non_ascii;
use function WPVIP\SSO\Identity\normalize_email;
use function WPVIP\SSO\Identity\recheck_swapped_account;
use function WPVIP\SSO\Support\refuse_saml_into_support_account;
use function WPVIP\SSO\Identity\refuse_email_lookalike;
use function WPVIP\SSO\Identity\reset_request_state;
use function WPVIP\SSO\Security\sign_in_die_handler;
use function WPVIP\SSO\Security\sign_in_refusal_code;

class IdentityTest extends TestCase {

	private const ADMIN        = 'admin@corp.example';
	private const ADMIN_ACCENT = 'admín@corp.example';

	protected function setUp(): void {
		reset_request_state();
	}

	protected function tearDown(): void {
		reset_request_state();
		unset( $GLOBALS['vip_sso_encrypted_sign_in'], $GLOBALS['vip_sso_sign_in_verify'] );
		$GLOBALS['__wp_filters']         = [];
		$GLOBALS['__wp_users']           = [];
		$GLOBALS['__wp_user_meta']       = [];
		$GLOBALS['__wp_current_blog']    = 1;
		$GLOBALS['__wp_removed_actions'] = [];
	}

	private function admin(): WP_User {
		$user                                 = new WP_User( 3, self::ADMIN );
		$GLOBALS['__wp_users'][ self::ADMIN ] = $user;

		return $user;
	}

	private function allow_non_ascii(): void {
		add_filter( 'vip_sso_allow_non_ascii_email', '__return_true' );
	}

	/** Run $fn with error_log() pointed at a temp file; return what was logged. */
	private static function audit_log_of( callable $fn ): string {
		$log      = (string) tempnam( sys_get_temp_dir(), 'vipsso' );
		$previous = ini_set( 'error_log', $log );

		try {
			$fn();
		} finally {
			ini_set( 'error_log', (string) $previous );
		}

		$text = (string) file_get_contents( $log );
		unlink( $log );

		return $text;
	}

	/**
	 * VIP SSO's own wpsimplesaml_match_user callbacks, registered the way
	 * bootstrap() does, as the hook's registry.
	 *
	 * @return array<int, string[]> priority => callbacks
	 */
	private static function registered_match_user_callbacks(): array {
		$filters                 = $GLOBALS['__wp_filters'];
		$removed                 = $GLOBALS['__wp_removed_actions'];
		$GLOBALS['__wp_filters'] = [];

		try {
			\WPVIP\SSO\bootstrap();
			$registered = $GLOBALS['__wp_filters']['wpsimplesaml_match_user'] ?? [];
		} finally {
			$GLOBALS['__wp_filters']         = $filters;
			$GLOBALS['__wp_removed_actions'] = $removed;
		}

		ksort( $registered );

		return $registered;
	}

	// --- the comparison rule -------------------------------------------------

	/** @dataProvider provide_normalized_emails */
	public function test_normalize_email_lowercases_ascii_and_trims( $input, string $expected ): void {
		$this->assertSame( $expected, normalize_email( $input ) );
	}

	public static function provide_normalized_emails(): array {
		return [
			'already normal'     => [ 'admin@corp.example', 'admin@corp.example' ],
			'mixed case'         => [ 'Admin@Corp.Example', 'admin@corp.example' ],
			'surrounding spaces' => [ "  admin@corp.example \t\n", 'admin@corp.example' ],
			'inner space kept'   => [ 'ad min@corp.example', 'ad min@corp.example' ],
			'accent is kept'     => [ 'admín@corp.example', 'admín@corp.example' ],
			'non-ASCII capital is not folded' => [ 'ADMÍN@corp.example', 'admÍn@corp.example' ],
			'not a string'       => [ [ 'admin@corp.example' ], '' ],
			'null'               => [ null, '' ],
		];
	}

	public function test_has_non_ascii_is_byte_wise(): void {
		$this->assertFalse( has_non_ascii( 'admin@corp.example' ) );
		$this->assertTrue( has_non_ascii( 'admín@corp.example' ) );
		$this->assertTrue( has_non_ascii( 'admin@corp.exämple' ) );
	}

	// --- a site matcher at priority 10 is re-checked at 18 ----

	private function support_account(): WP_User {
		$user                                          = new WP_User( 11, 'vip-support+u11@automattic.com' );
		$GLOBALS['__wp_users'][ $user->user_email ]    = $user;
		$GLOBALS['__wp_user_meta'][11]['_vip_support_user'] = time();

		return $user;
	}

	/** VIP SSO's early checks (6, 7), a site matcher at 10 returning $swap, and the re-check (18). */
	private function chain_with_site_matcher( ?WP_User $swap ): void {
		$registered = self::registered_match_user_callbacks();

		$GLOBALS['__wp_filters']['wpsimplesaml_match_user'] = [
			6  => $registered[6],
			7  => $registered[7],
			10 => [
				static function () use ( $swap ) {
					return $swap;
				},
			],
			18 => $registered[18],
		];
	}

	public function test_the_recheck_runs_after_the_site_matcher_and_before_the_second_binding_pass(): void {
		$registered = self::registered_match_user_callbacks();

		$this->assertSame( [ 'WPVIP\\SSO\\Identity\\recheck_swapped_account' ], $registered[18] );
		$this->assertSame( [ 'WPVIP\\SSO\\Identity\\enforce_binding' ], $registered[19] );
	}

	public function test_a_site_matcher_returning_a_support_account_is_refused_as_at_priority_6(): void {
		$this->admin();
		$support = $this->support_account();
		$this->chain_with_site_matcher( $support );
		$error = null;

		$log = self::audit_log_of( function () use ( &$error ) {
			try {
				apply_filters( 'wpsimplesaml_match_user', null, self::ADMIN, [], 'name-id' );
			} catch ( RuntimeException $e ) {
				$error = $e;
			}
		} );

		$this->assertInstanceOf( RuntimeException::class, $error, 'the sign-in ends' );
		$this->assertSame( 403, $error->getCode(), 'the VIP Support refusal' );
		$this->assertStringContainsString( '"event":"saml_into_support_refused","user_id":11', $log );
		$this->assertSame( 1, substr_count( $log, 'saml_into_support_refused' ), 'one audit line' );
	}

	public function test_a_site_matcher_returning_an_account_with_another_email_is_accepted(): void {
		// A matcher that selects by employee ID or NameID: the email check (7) is not re-run.
		$this->admin();
		$other = new WP_User( 4, 'jane.doe@corp.example' );
		$this->chain_with_site_matcher( $other );
		$result = null;

		$log = self::audit_log_of( function () use ( &$result ) {
			$result = apply_filters( 'wpsimplesaml_match_user', null, self::ADMIN, [], 'name-id' );
		} );

		$this->assertSame( $other, $result );
		$this->assertSame( '', $log, 'no audit line' );
	}

	public function test_a_matcher_returning_the_account_the_early_checks_cleared_costs_nothing_more(): void {
		$admin = $this->admin();

		// The early checks clear the account upstream finds.
		$this->assertNull( refuse_email_lookalike( null, self::ADMIN, [], 'name-id' ) );

		// If the re-check evaluated it again, this would refuse it.
		$GLOBALS['__wp_user_meta'][3]['_vip_support_user'] = time();
		$result                                             = null;

		$log = self::audit_log_of( function () use ( &$result, $admin ) {
			$result = recheck_swapped_account( $admin, self::ADMIN, [], 'name-id' );
		} );

		$this->assertSame( $admin, $result );
		$this->assertSame( '', $log, 'no second audit line' );
	}

	public function test_an_account_an_earlier_callback_returned_and_the_support_guard_cleared_is_not_rechecked(): void {
		$matched = new WP_User( 6, 'employee-6@corp.example' );

		// The guard (6) tests and records the account; priority 7 does not test its email.
		$this->assertSame( $matched, refuse_saml_into_support_account( $matched, self::ADMIN, [], 'name-id' ) );
		$this->assertSame( $matched, refuse_email_lookalike( $matched, self::ADMIN, [], 'name-id' ) );

		// If the re-check evaluated it again, this would refuse it.
		$GLOBALS['__wp_user_meta'][6]['_vip_support_user'] = time();
		$this->assertSame( $matched, recheck_swapped_account( $matched, self::ADMIN, [], 'name-id' ) );
	}

	// --- (verify 0.9.2 r1 V-02): matcher order cannot skip the re-check ---

	/** The real 6, 7 and 18 callbacks, keyed by priority, each a list as registered. */
	private function vip_support_chain(): array {
		$registered = self::registered_match_user_callbacks();

		return [
			6  => $registered[6],
			7  => $registered[7],
			18 => $registered[18],
		];
	}

	/** @return int|null The refusal code, or null when the chain did not end the sign-in. */
	private function refusal_code_of_chain( array $chain, &$result = null ): ?int {
		ksort( $chain );
		$GLOBALS['__wp_filters']['wpsimplesaml_match_user'] = $chain;

		try {
			$result = apply_filters( 'wpsimplesaml_match_user', null, self::ADMIN, [], 'name-id' );
		} catch ( RuntimeException $e ) {
			return $e->getCode();
		}

		return null;
	}

	public function test_a_priority_6_matcher_registered_after_the_guard_returning_a_support_account_is_refused(): void {
		$this->admin();
		$support    = $this->support_account();
		$chain      = $this->vip_support_chain();
		$chain[6][] = static function () use ( $support ) {
			return $support;
		};
		$code = null;

		$log = self::audit_log_of( function () use ( &$code, $chain ) {
			$code = $this->refusal_code_of_chain( $chain );
		} );

		$this->assertSame( 403, $code, 'refused' );
		$this->assertSame( 1, substr_count( $log, '"event":"saml_into_support_refused","user_id":11' ), 'one audit line' );
	}

	public function test_a_priority_7_matcher_registered_before_vip_returning_a_support_account_is_refused(): void {
		$this->admin();
		$support = $this->support_account();
		$chain   = $this->vip_support_chain();
		array_unshift( $chain[7], static function () use ( $support ) {
			return $support;
		} );
		$code = null;

		$log = self::audit_log_of( function () use ( &$code, $chain ) {
			$code = $this->refusal_code_of_chain( $chain );
		} );

		$this->assertSame( 403, $code, 'refused' );
		$this->assertSame( 1, substr_count( $log, '"event":"saml_into_support_refused","user_id":11' ), 'one audit line' );
	}

	public function test_a_priority_10_matcher_returning_a_support_account_is_still_refused(): void {
		$this->admin();
		$support = $this->support_account();
		$chain   = $this->vip_support_chain();
		$chain[10] = [
			static function () use ( $support ) {
				return $support;
			},
		];

		$this->assertSame( 403, $this->refusal_code_of_chain( $chain ) );
	}

	public function test_a_non_support_account_from_a_late_or_early_matcher_is_accepted(): void {
		$this->admin();
		$other = new WP_User( 4, 'jane.doe@corp.example' );

		foreach ( [ 'p6 after the guard' => [ 6, false ], 'p7 before VIP' => [ 7, true ] ] as $label => [ $priority, $first ] ) {
			reset_request_state();
			$chain    = $this->vip_support_chain();
			$callback = static function () use ( $other ) {
				return $other;
			};
			if ( $first ) {
				array_unshift( $chain[ $priority ], $callback );
			} else {
				$chain[ $priority ][] = $callback;
			}
			$result = null;
			$code   = $this->refusal_code_of_chain( $chain, $result );

			$this->assertNull( $code, $label );
			$this->assertSame( $other, $result, $label );
		}
	}

	public function test_the_account_the_guard_tested_and_cleared_gets_no_second_refusal_or_query(): void {
		$admin = $this->admin();
		$this->assertNull( refuse_saml_into_support_account( null, self::ADMIN, [], 'name-id' ), 'the guard clears the account it looked up' );

		// If the re-check evaluated it again, this would refuse it.
		$GLOBALS['__wp_user_meta'][3]['_vip_support_user'] = time();
		$result                                             = null;

		$log = self::audit_log_of( function () use ( &$result, $admin ) {
			$result = recheck_swapped_account( $admin, self::ADMIN, [], 'name-id' );
		} );

		$this->assertSame( $admin, $result );
		$this->assertSame( '', $log, 'no second audit line' );
	}

	public function test_priority_7_approves_nothing_for_an_account_a_callback_returned(): void {
		$matched = new WP_User( 6, 'employee-6@corp.example' );
		$GLOBALS['__wp_user_meta'][6]['_vip_support_user'] = time();

		$this->assertSame( $matched, refuse_email_lookalike( $matched, self::ADMIN, [], 'name-id' ) );

		$this->expectException( RuntimeException::class );
		$this->expectExceptionCode( 403 );
		recheck_swapped_account( $matched, self::ADMIN, [], 'name-id' );
	}

	public function test_the_recheck_ignores_a_value_that_is_not_an_account(): void {
		$this->assertNull( recheck_swapped_account( null, self::ADMIN, [], '' ) );
		$this->assertFalse( recheck_swapped_account( false, self::ADMIN, [], '' ) );
	}

	// --- the callback --------------------------------------------------------

	public function test_the_harness_lookup_collapses_the_accent_variant_onto_the_admin(): void {
		// Not a product test: proves the unit harness reproduces the database collation.
		$admin = $this->admin();

		$this->assertSame( $admin, get_user_by( 'email', self::ADMIN_ACCENT ), 'accent variant' );
		$this->assertSame( $admin, get_user_by( 'email', 'Admin@Corp.Example' ), 'case variant' );
		$this->assertSame( $admin, get_user_by( 'email', ' admin@corp.example ' ), 'surrounding spaces' );
		$this->assertFalse( get_user_by( 'email', 'someone.else@corp.example' ) );
	}

	public function test_an_accented_look_alike_of_the_admin_is_refused_with_400_and_an_audit_line(): void {
		$admin = $this->admin();
		$error = null;

		$log = self::audit_log_of( function () use ( &$error ) {
			try {
				refuse_email_lookalike( null, self::ADMIN_ACCENT, [], 'name-id' );
			} catch ( RuntimeException $e ) {
				$error = $e;
			}
		} );

		$this->assertInstanceOf( RuntimeException::class, $error, 'the sign-in ends' );
		$this->assertSame( 400, $error->getCode() );
		$this->assertStringContainsString( '"event":"identity_refused","reason":"email_mismatch","user_id":3', $log );
		$this->assertStringNotContainsString( 'corp.example', $log, 'the asserted address is not logged' );
		$this->assertStringNotContainsString( 'adm', $log, 'nor any part of either address' );
		$this->assertSame( 0, $admin->writes, 'the account is untouched' );
	}

	public function test_a_refused_sign_in_applies_no_roles_and_a_matching_one_does(): void {
		$registered = self::registered_match_user_callbacks();
		$admin      = $this->admin();

		add_filter( 'wpsimplesaml_manage_roles', '__return_true' );
		add_filter( 'wpsimplesaml_map_role', function () {
			return [ 'editor' ];
		} );
		// Only the callbacks under test and the role step that follows them:
		// the email check (7), the pass at 19 that records the account the
		// sign-in resolved to (binding itself off: no php-saml instance
		// here), and the writers (20), which act only on that account.
		putenv( 'VIP_SAML_IDENTITY_BINDING=off' );
		$GLOBALS['__wp_filters']['wpsimplesaml_match_user'] = [
			7  => $registered[7],
			19 => $registered[19],
			20 => $registered[20],
		];

		try {
			apply_filters( 'wpsimplesaml_match_user', null, self::ADMIN_ACCENT, [], 'name-id' );
			$this->fail( 'the look-alike should have been refused' );
		} catch ( RuntimeException $e ) {
			$this->assertSame( 400, $e->getCode() );
		}
		$this->assertSame( 0, $admin->writes, 'role re-application never ran' );

		// A new request: the refusal above marked that one refused for good.
		reset_request_state();

		try {
			apply_filters( 'wpsimplesaml_match_user', null, self::ADMIN, [], 'name-id' );
		} finally {
			putenv( 'VIP_SAML_IDENTITY_BINDING' );
		}

		$this->assertGreaterThan( 0, $admin->writes, 'the same chain re-applies roles for the genuine address' );
	}

	/** @dataProvider provide_same_address_variants */
	public function test_the_same_address_in_another_case_or_with_spaces_proceeds( string $asserted ): void {
		$this->admin();

		$this->assertNull( refuse_email_lookalike( null, $asserted, [], 'name-id' ) );
	}

	public static function provide_same_address_variants(): array {
		return [
			'identical'              => [ self::ADMIN ],
			'upper case'             => [ 'ADMIN@CORP.EXAMPLE' ],
			'mixed case'             => [ 'Admin@Corp.Example' ],
			'leading space'          => [ ' admin@corp.example' ],
			'trailing space'         => [ 'admin@corp.example ' ],
			'surrounding whitespace' => [ "\tAdmin@corp.example\n" ],
		];
	}

	public function test_an_account_stored_in_mixed_case_matches_a_lowercase_assertion(): void {
		$GLOBALS['__wp_users']['Jane.Doe@Corp.Example'] = new WP_User( 4, 'Jane.Doe@Corp.Example' );

		$this->assertNull( refuse_email_lookalike( null, 'jane.doe@corp.example', [], '' ) );
	}

	public function test_a_non_ascii_address_that_matches_an_account_is_refused_without_the_opt_in(): void {
		// A stored account whose address really is the accented one, asserted byte for byte.
		$GLOBALS['__wp_users'][ self::ADMIN_ACCENT ] = new WP_User( 5, self::ADMIN_ACCENT );

		$this->expectException( RuntimeException::class );
		$this->expectExceptionCode( 400 );
		refuse_email_lookalike( null, self::ADMIN_ACCENT, [], '' );
	}

	public function test_a_non_ascii_refusal_writes_the_same_audit_line(): void {
		$GLOBALS['__wp_users'][ self::ADMIN_ACCENT ] = new WP_User( 5, self::ADMIN_ACCENT );
		$code                                       = null;

		$log = self::audit_log_of( function () use ( &$code ) {
			try {
				refuse_email_lookalike( null, self::ADMIN_ACCENT, [], '' );
			} catch ( RuntimeException $e ) {
				$code = $e->getCode();
			}
		} );

		$this->assertSame( 400, $code );
		$this->assertStringContainsString( '"event":"identity_refused","reason":"email_mismatch","user_id":5', $log );
	}

	public function test_with_the_opt_in_an_equal_non_ascii_address_proceeds(): void {
		$GLOBALS['__wp_users'][ self::ADMIN_ACCENT ] = new WP_User( 5, self::ADMIN_ACCENT );
		$this->allow_non_ascii();

		$this->assertNull( refuse_email_lookalike( null, self::ADMIN_ACCENT, [], '' ) );
		$this->assertNull( refuse_email_lookalike( null, ' ADMíN@corp.example ', [], '' ), 'lowercasing and trimming still apply' );
	}

	public function test_the_opt_in_does_not_excuse_a_different_address(): void {
		// The ASCII administrator, asserted with an accent: still a look-alike.
		$this->admin();
		$this->allow_non_ascii();

		$this->expectException( RuntimeException::class );
		$this->expectExceptionCode( 400 );
		refuse_email_lookalike( null, self::ADMIN_ACCENT, [], '' );
	}

	/** @dataProvider provide_non_true_opt_ins */
	public function test_only_a_true_opt_in_counts( $value ): void {
		$GLOBALS['__wp_users'][ self::ADMIN_ACCENT ] = new WP_User( 5, self::ADMIN_ACCENT );
		add_filter( 'vip_sso_allow_non_ascii_email', function () use ( $value ) {
			return $value;
		} );

		$this->expectException( RuntimeException::class );
		refuse_email_lookalike( null, self::ADMIN_ACCENT, [], '' );
	}

	public static function provide_non_true_opt_ins(): array {
		return [ 'false' => [ false ], 'null' => [ null ], '1' => [ 1 ], 'string' => [ 'yes' ] ];
	}

	public function test_an_address_that_matches_no_account_passes_through_for_new_account_creation(): void {
		$this->admin();

		$this->assertNull( refuse_email_lookalike( null, 'new.person@corp.example', [], '' ) );
		$this->assertNull( refuse_email_lookalike( null, 'new.pérson@corp.example', [], '' ), 'even non-ASCII: creation is upstream\'s, the database still guards it' );
		$this->assertFalse( refuse_email_lookalike( false, 'new.person@corp.example', [], '' ), 'the incoming value is returned unchanged' );
	}

	public function test_an_empty_or_non_string_email_is_left_to_upstream(): void {
		$this->admin();

		$this->assertNull( refuse_email_lookalike( null, '', [], '' ) );
		$this->assertNull( refuse_email_lookalike( null, false, [], '' ) );
		$this->assertNull( refuse_email_lookalike( null, [ self::ADMIN ], [], '' ) );
		$this->assertNull( refuse_email_lookalike( null ) );
	}

	public function test_a_user_an_earlier_callback_resolved_is_left_alone(): void {
		// Matching by something other than email: the assertion email is not
		// this check's business, even when it is a look-alike of another account.
		$this->admin();
		$resolved = new WP_User( 9, 'jane.new@corp.example' );

		$this->assertSame( $resolved, refuse_email_lookalike( $resolved, self::ADMIN_ACCENT, [], 'employee-42' ) );
	}

	public function test_it_only_guards_the_lookup_it_would_have_done(): void {
		// An earlier callback's WP_User: no lookup at all, so no log line either.
		$this->admin();
		$resolved = new WP_User( 9, 'jane.new@corp.example' );

		$log = self::audit_log_of( function () use ( $resolved ) {
			refuse_email_lookalike( $resolved, self::ADMIN_ACCENT, [], '' );
		} );

		$this->assertSame( '', $log );
	}

	// --- ordering ------------------------------------------------------------

	public function test_the_callback_is_registered_between_the_support_guard_and_role_reapplication(): void {
		$registered = self::registered_match_user_callbacks();

		$this->assertSame( [ 'WPVIP\\SSO\\Security\\reject_replayed_assertion' ], $registered[5] ?? null, 'replay protection first' );
		$this->assertSame( [ 'WPVIP\\SSO\\Support\\refuse_saml_into_support_account' ], $registered[6] ?? null, 'then the support guard' );
		// Same priority, registration order: the look-alike check, then the per-IdP email domain check (0.18.0).
		$this->assertSame( [ 'WPVIP\\SSO\\Identity\\refuse_email_lookalike', 'WPVIP\\SSO\\Identity\\refuse_email_outside_idp' ], $registered[7] ?? null, 'then this check, then the IdP email domain check' );
		$this->assertSame( [ 'WPVIP\\SSO\\Users\\reapply_roles_on_login', 'WPVIP\\SSO\\Users\\sync_profile_names_on_login' ], $registered[20] ?? null, 'roles, then names, after all of them' );
	}

	public function test_a_support_account_look_alike_gets_the_support_403_first(): void {
		$registered = self::registered_match_user_callbacks();
		$support    = new WP_User( 11, 'vip-support+u11@automattic.com' );
		$GLOBALS['__wp_users'][ $support->user_email ] = $support;
		$GLOBALS['__wp_user_meta'][11]['_vip_support_user'] = time();
		$GLOBALS['__wp_filters']['wpsimplesaml_match_user'] = [
			6 => $registered[6],
			7 => $registered[7],
		];

		$this->expectException( RuntimeException::class );
		$this->expectExceptionCode( 403 );
		apply_filters( 'wpsimplesaml_match_user', null, 'VIP-Support+u11@automattic.com', [], '' );
	}

	// --- the refusal ---------------------------------------------------------

	public function test_the_refusal_text_is_in_the_sign_in_refusal_code_list(): void {
		try {
			$this->admin();
			refuse_email_lookalike( null, self::ADMIN_ACCENT, [], '' );
			$this->fail( 'expected a refusal' );
		} catch ( RuntimeException $e ) {
			$this->assertSame( [ 'error' => 'identity_refused' ], sign_in_refusal_code( $e->getMessage() ) );
		}
	}

	public function test_an_encrypted_sign_in_shows_the_uniform_message_and_logs_the_code(): void {
		$GLOBALS['vip_sso_encrypted_sign_in'] = true;
		$this->admin();
		$seen    = [];
		$handler = static function ( $message, $title = '', $args = [] ) use ( &$seen ) {
			$seen = [ $message, $args ];
		};
		$error = null;

		$log = self::audit_log_of( function () use ( $handler, &$error ) {
			try {
				refuse_email_lookalike( null, self::ADMIN_ACCENT, [], '' );
			} catch ( RuntimeException $e ) {
				$error = $e;
				// What wp_die() does with its message: hand it to the wrapped handler.
				call_user_func( sign_in_die_handler( $handler ), $e->getMessage(), '', [ 'response' => $e->getCode() ] );
			}
		} );

		$this->assertSame( esc_html( \WPVIP\SSO\Security\refused_sign_in_message() ), $seen[0] );
		$this->assertSame( 400, $seen[1]['response'] );
		$this->assertStringContainsString( '"event":"identity_refused"', $log, 'the specific line' );
		$this->assertStringContainsString( '"event":"sign_in_response_refused","reason":"validation_failed","error":"identity_refused"', $log, 'and the generic one, by code' );
	}
}
