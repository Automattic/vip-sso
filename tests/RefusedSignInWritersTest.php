<?php
/**
 * No refusal inside the `wpsimplesaml_match_user` chain leaves an account
 * for the priority-20 writers (red-team 0.12.1 PR-04 follow-up).
 *
 * PA-vip-sso-157 made Identity\refuse() mark the sign-in refused, so role
 * re-application and name sync at priority 20 write nothing even when a site
 * `wp_die_handler` returns instead of ending the request. Three other
 * refusals run in the same chain, ahead of priority 20, and did not:
 *
 * - Security\refuse_sign_in(), which the audience and Recipient check calls
 *   at priority 2 (Security\require_assertion_binding());
 * - Security\reject_replayed_assertion() at priority 5;
 * - Support\refuse_saml_into_support_account() at priority 6.
 *
 * After any of them returned, the chain went on: the identity checks could
 * pass, Identity\enforce_binding() recorded the account at 19, and the
 * writers changed roles and names for a sign-in that had been refused. A
 * WP_User an earlier matcher supplied was written to after ANY refusal,
 * Identity\refuse() included, because Users\signing_account() returned it
 * without asking.
 *
 * The harness wp_die() throws; catching it here is the returning handler.
 */

use PHPUnit\Framework\TestCase;

use function WPVIP\SSO\Users\reapply_roles_on_login;
use function WPVIP\SSO\Users\sync_profile_names_on_login;

class RefusedSignInWritersTest extends TestCase {

	private string $log = '';

	/** @var string|false */
	private $previous_log = false;

	protected function setUp(): void {
		$this->log          = (string) tempnam( sys_get_temp_dir(), 'vip-sso-refused' );
		$this->previous_log = ini_set( 'error_log', $this->log );
		$this->reset_state();
	}

	protected function tearDown(): void {
		$this->reset_state();
		ini_set( 'error_log', (string) $this->previous_log );
		unlink( $this->log );
	}

	private function reset_state(): void {
		$GLOBALS['__wp_filters']                = [];
		$GLOBALS['__wp_users']                  = [];
		$GLOBALS['__wp_user_meta']              = [];
		$GLOBALS['__wp_write_calls']            = [];
		$GLOBALS['__wp_update_user_calls']      = [];
		$GLOBALS['__wp_update_user_meta_calls'] = [];
		$GLOBALS['__wp_is_multisite']           = false;
		$GLOBALS['__saml_instance']             = false;

		\WPVIP\SSO\Identity\reset_request_state();
	}

	/** An existing account whose roles and names a sign-in would change. */
	private function account(): WP_User {
		$user               = new WP_User( 7, 'ada@example.com' );
		$user->user_login   = 'ada.l';
		$user->display_name = 'ada@example.com';

		$GLOBALS['__wp_users']['ada@example.com']    = $user;
		$GLOBALS['__wp_user_meta'][7]['first_name'] = '';
		$GLOBALS['__wp_user_meta'][7]['last_name']  = '';

		add_filter( 'wpsimplesaml_manage_roles', '__return_true' );
		add_filter( 'wpsimplesaml_map_role', fn() => [ 'administrator' ] );

		return $user;
	}

	/** Each refusal, run as the chain runs it, with a wp_die() that comes back. */
	public static function refusals(): array {
		return [
			'audience or Recipient, priority 2 (refuse_sign_in)' => [
				// No php-saml instance: the assertion is unreadable and refused.
				static fn( WP_User $user ) => \WPVIP\SSO\Security\require_assertion_binding( null, $user->user_email, [], 'name-id' ),
				400,
			],
			'refuse_sign_in called directly'                     => [
				static fn( WP_User $user ) => \WPVIP\SSO\Security\refuse_sign_in( 'wrong_audience' ),
				400,
			],
			'replay, priority 5'                                 => [
				// No php-saml instance: the replay check cannot verify and fails closed.
				static fn( WP_User $user ) => \WPVIP\SSO\Security\reject_replayed_assertion( null, $user->user_email, [], 'name-id' ),
				403,
			],
			'VIP Support account, priority 6'                    => [
				static function ( WP_User $user ) {
					$support = new WP_User( 9, 'support@example.com' );
					$GLOBALS['__wp_users']['support@example.com']     = $support;
					$GLOBALS['__wp_user_meta'][9]['_vip_support_user'] = '1';

					\WPVIP\SSO\Support\refuse_saml_into_support_account( $support, 'support@example.com', [], 'name-id' );
				},
				403,
			],
			'identity, priorities 7 to 19 (control: PA-vip-sso-157)' => [
				static fn( WP_User $user ) => \WPVIP\SSO\Identity\refuse( 'identity_mismatch', $user->ID ),
				400,
			],
		];
	}

	private function refuse( callable $refusal, WP_User $user, int $status ): void {
		try {
			$refusal( $user );
			$this->fail( 'the refusal must call wp_die()' );
		} catch ( RuntimeException $e ) {
			$this->assertSame( $status, $e->getCode() );
		}
	}

	private function assert_nothing_was_written( WP_User $user ): void {
		$this->assertSame( [], $user->roles_on( 1 ), 'no role' );
		$this->assertSame( 0, $user->writes, 'no role write' );
		$this->assertSame( [ '', '' ], [ $GLOBALS['__wp_user_meta'][7]['first_name'], $GLOBALS['__wp_user_meta'][7]['last_name'] ], 'no name' );
		$this->assertSame( [], $GLOBALS['__wp_write_calls'], 'no user write of any kind' );
	}

	/**
	 * Upstream's own match by email ($user null): the pass at 19 would record
	 * the account once the identity checks let it through.
	 *
	 * @dataProvider refusals
	 */
	public function test_a_refusal_that_came_back_leaves_no_account_resolved_by_email( callable $refusal, int $status ): void {
		$user = $this->account();

		$this->refuse( $refusal, $user, $status );

		// The rest of the chain runs: binding off, so the checks at 8 and 19 pass.
		putenv( 'VIP_SAML_IDENTITY_BINDING=off' );

		try {
			\WPVIP\SSO\Identity\enforce_binding( null, 'ada@example.com', [], 'name-id' );
		} finally {
			putenv( 'VIP_SAML_IDENTITY_BINDING' );
		}

		$this->assertTrue( \WPVIP\SSO\Identity\sign_in_refused() );
		$this->assertNull( \WPVIP\SSO\Identity\resolved_account() );

		$attributes = [ 'firstName' => [ 'Ada' ], 'lastName' => [ 'Lovelace' ] ];

		$this->assertNull( reapply_roles_on_login( null, 'ada@example.com', $attributes, 'name-id' ) );
		$this->assertNull( sync_profile_names_on_login( null, 'ada@example.com', $attributes, 'name-id' ) );

		$this->assert_nothing_was_written( $user );
	}

	/**
	 * An account an earlier matcher supplied never passes through the
	 * recorded account, so the writers ask whether the sign-in was refused.
	 *
	 * @dataProvider refusals
	 */
	public function test_a_refusal_that_came_back_leaves_no_account_a_matcher_supplied( callable $refusal, int $status ): void {
		$user = $this->account();

		$this->refuse( $refusal, $user, $status );

		$attributes = [ 'firstName' => [ 'Ada' ], 'lastName' => [ 'Lovelace' ] ];

		$this->assertSame( $user, reapply_roles_on_login( $user, 'ada@example.com', $attributes, 'name-id' ), 'the filter value is passed through unchanged' );
		$this->assertSame( $user, sync_profile_names_on_login( $user, 'ada@example.com', $attributes, 'name-id' ) );

		$this->assert_nothing_was_written( $user );
	}

	/**
	 * A refusal VIP SSO did not make: a site's own `wpsimplesaml_match_user`
	 * callback calls wp_die() during the verify action, and the site's
	 * `wp_die_handler` returns. The die handler wrapper marks the sign-in
	 * refused, so the writers stand down for the account the matcher returned.
	 */
	public function test_a_wp_die_from_a_site_matcher_that_came_back_stops_the_writers(): void {
		$user = $this->account();
		$seen = [];

		$GLOBALS['vip_sso_sign_in_verify'] = true;

		try {
			// The site's handler records the die and returns.
			$returning = static function ( $message, $title = '', $args = [] ) use ( &$seen ) {
				$seen[] = [ $message, $args ];
			};

			// The site's matcher at priority 10: wp_die(), as core runs it
			// through the wrapped handler, then the account it matched.
			$matcher = static function () use ( $user, $returning ) {
				call_user_func( \WPVIP\SSO\Security\sign_in_die_handler( $returning ), 'This account is not allowed here.', '', [ 'response' => 403 ] );

				return $user;
			};

			$matched = $matcher();
		} finally {
			unset( $GLOBALS['vip_sso_sign_in_verify'] );
		}

		$this->assertCount( 1, $seen, 'the site handler ran and returned' );
		$this->assertSame( 403, $seen[0][1]['response'], 'the status the matcher chose is kept' );
		$this->assertTrue( \WPVIP\SSO\Identity\sign_in_refused(), 'the die marked the sign-in refused' );
		$this->assertNull( \WPVIP\SSO\Identity\resolved_account() );

		$attributes = [ 'firstName' => [ 'Ada' ], 'lastName' => [ 'Lovelace' ] ];

		$this->assertSame( $matched, reapply_roles_on_login( $matched, 'ada@example.com', $attributes, 'name-id' ), 'the filter value is passed through unchanged' );
		$this->assertSame( $matched, sync_profile_names_on_login( $matched, 'ada@example.com', $attributes, 'name-id' ) );

		$this->assert_nothing_was_written( $user );
	}

	/** Outside the verify action the wrapper is not in place and marks nothing. */
	public function test_a_wp_die_outside_sign_in_processing_marks_nothing(): void {
		unset( $GLOBALS['vip_sso_sign_in_verify'], $GLOBALS['vip_sso_encrypted_sign_in'] );

		$returning = static function () {};

		$this->assertSame( $returning, \WPVIP\SSO\Security\sign_in_die_handler( $returning ) );
		call_user_func( \WPVIP\SSO\Security\sign_in_die_handler( $returning ), 'Unrelated.' );

		$this->assertFalse( \WPVIP\SSO\Identity\sign_in_refused() );
	}

	/** Control: the same sign-in, not refused, writes both. */
	public function test_a_sign_in_that_was_not_refused_is_written_as_before(): void {
		$user = $this->account();
		vip_sso_test_register_core_user_name_filters();

		$attributes = [ 'firstName' => [ 'Ada' ], 'lastName' => [ 'Lovelace' ] ];

		reapply_roles_on_login( $user, 'ada@example.com', $attributes, 'name-id' );
		sync_profile_names_on_login( $user, 'ada@example.com', $attributes, 'name-id' );

		$this->assertFalse( \WPVIP\SSO\Identity\sign_in_refused() );
		$this->assertSame( [ 'administrator' ], $user->roles_on( 1 ) );
		$this->assertSame( 'Ada', $GLOBALS['__wp_user_meta'][7]['first_name'] );
	}
}
