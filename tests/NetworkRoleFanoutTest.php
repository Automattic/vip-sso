<?php
/**
 * Network-wide roles on large multisite networks (load test S3).
 *
 * Applying the mapped role on every site inside the sign-in request cost
 * about 4 ms per site: 4 to 6 s at 1,000 sites, and past the 60 s limit at
 * 5,000, where the request was killed with roles half-applied. Every
 * sign-in also switched to every site even when nothing had changed (0.7 s
 * at 5,000). Now: an unchanged target is skipped; a changed one is applied
 * inline for a time budget and finished on cron from a recorded cursor.
 *
 * A zero inline budget processes exactly one site per call, which makes the
 * deferral path deterministic here.
 */

use PHPUnit\Framework\TestCase;

use function WPVIP\SSO\Users\apply_network_roles;
use function WPVIP\SSO\Users\bump_sites_version;
use function WPVIP\SSO\Users\invalidate_network_roles;
use function WPVIP\SSO\Users\run_network_roles_job;

use const WPVIP\SSO\Users\FANOUT_DONE_META;
use const WPVIP\SSO\Users\FANOUT_HOOK;
use const WPVIP\SSO\Users\FANOUT_PENDING_META;

class NetworkRoleFanoutTest extends TestCase {

	private WP_User $user;

	protected function setUp(): void {
		$GLOBALS['__wp_filters']      = [];
		$GLOBALS['__wp_users']        = [];
		$GLOBALS['__wp_user_meta']    = [];
		$GLOBALS['__wp_site_options'] = [];
		$GLOBALS['__wp_cron']         = [];
		$GLOBALS['__wp_current_blog'] = 1;
		$GLOBALS['__wp_blog_stack']   = [];
		$GLOBALS['__wp_is_multisite'] = true;
		$GLOBALS['__wp_switch_count'] = 0;
		$GLOBALS['__wp_sites']        = range( 1, 5 );
		unset( $GLOBALS['vip_sso_applying_network_roles'] );

		$this->user = new WP_User( 7, 'staff@example.com' );
		$GLOBALS['__wp_users']['staff@example.com'] = $this->user;
	}

	protected function tearDown(): void {
		$this->setUp();
		$GLOBALS['__wp_sites'] = [];
		$GLOBALS['__wp_is_multisite'] = false;
	}

	private function inline_budget( float $seconds ): void {
		add_filter( 'vip_sso_network_roles_inline_seconds', fn() => $seconds );
	}

	private function editor_on_every_site(): bool {
		foreach ( $GLOBALS['__wp_sites'] as $site ) {
			if ( [ 'editor' ] !== $this->user->roles_on( $site ) ) {
				return false;
			}
		}
		return true;
	}

	public function test_a_small_network_is_done_inline_and_recorded(): void {
		apply_network_roles( $this->user, [ 'editor' ] );

		$this->assertTrue( $this->editor_on_every_site() );
		$this->assertNotSame( '', get_user_meta( 7, FANOUT_DONE_META, true ) );
		$this->assertSame( '', get_user_meta( 7, FANOUT_PENDING_META, true ) );
		$this->assertArrayNotHasKey( FANOUT_HOOK, $GLOBALS['__wp_cron'] );
	}

	public function test_an_unchanged_target_skips_the_loop(): void {
		apply_network_roles( $this->user, [ 'editor' ] );
		$GLOBALS['__wp_switch_count'] = 0;

		apply_network_roles( $this->user, [ 'editor' ] );

		$this->assertSame( 0, $GLOBALS['__wp_switch_count'], 'no switch_to_blog when nothing changed' );
	}

	public function test_changed_roles_are_applied_again(): void {
		apply_network_roles( $this->user, [ 'editor' ] );
		apply_network_roles( $this->user, [ 'author' ] );

		foreach ( $GLOBALS['__wp_sites'] as $site ) {
			$this->assertSame( [ 'author' ], $this->user->roles_on( $site ) );
		}
	}

	public function test_a_new_site_triggers_a_new_fan_out(): void {
		apply_network_roles( $this->user, [ 'editor' ] );
		$GLOBALS['__wp_sites'][] = 6;
		bump_sites_version();

		apply_network_roles( $this->user, [ 'editor' ] );

		$this->assertSame( [ 'editor' ], $this->user->roles_on( 6 ) );
	}

	public function test_an_outside_role_change_is_reverted_at_the_next_sign_in(): void {
		apply_network_roles( $this->user, [ 'editor' ] );

		// A subsite admin promotes the user; WordPress fires set_user_role.
		$this->user->for_site( 3 );
		$this->user->set_role( 'administrator' );
		invalidate_network_roles( 7 );

		apply_network_roles( $this->user, [ 'editor' ] );

		$this->assertSame( [ 'editor' ], $this->user->roles_on( 3 ), 'the IdP stays authoritative' );
	}

	public function test_the_fan_outs_own_writes_do_not_invalidate_it(): void {
		$GLOBALS['vip_sso_applying_network_roles'] = true;
		update_user_meta( 7, FANOUT_DONE_META, 'sig' );

		invalidate_network_roles( 7 );

		$this->assertSame( 'sig', get_user_meta( 7, FANOUT_DONE_META, true ) );
	}

	public function test_a_large_network_is_deferred_recorded_and_finished_on_cron(): void {
		$this->inline_budget( 0.0 ); // one site per call

		apply_network_roles( $this->user, [ 'editor' ] );

		$pending = get_user_meta( 7, FANOUT_PENDING_META, true );
		$this->assertSame( 1, $pending['offset'], 'the half-applied state is recorded' );
		$this->assertSame( '', get_user_meta( 7, FANOUT_DONE_META, true ) );
		$this->assertArrayHasKey( FANOUT_HOOK, $GLOBALS['__wp_cron'], 'and a job is booked to finish it' );
		$this->assertFalse( $this->editor_on_every_site() );

		run_network_roles_job( 7 );

		$this->assertTrue( $this->editor_on_every_site() );
		$this->assertSame( '', get_user_meta( 7, FANOUT_PENDING_META, true ) );
		$this->assertNotSame( '', get_user_meta( 7, FANOUT_DONE_META, true ) );
	}

	public function test_a_second_sign_in_resumes_rather_than_restarts(): void {
		$this->inline_budget( 0.0 );

		apply_network_roles( $this->user, [ 'editor' ] );
		apply_network_roles( $this->user, [ 'editor' ] );

		$this->assertSame( 2, get_user_meta( 7, FANOUT_PENDING_META, true )['offset'] );
	}

	public function test_a_changed_target_while_pending_starts_over(): void {
		$this->inline_budget( 0.0 );

		apply_network_roles( $this->user, [ 'editor' ] );
		apply_network_roles( $this->user, [ 'author' ] );

		$pending = get_user_meta( 7, FANOUT_PENDING_META, true );
		$this->assertSame( 1, $pending['offset'] );
		$this->assertSame( [ 'author' ], $pending['roles'] );
	}

	public function test_a_job_for_a_deleted_user_clears_itself(): void {
		update_user_meta( 99, FANOUT_PENDING_META, [ 'signature' => 's', 'roles' => [ 'editor' ], 'offset' => 2 ] );

		run_network_roles_job( 99 );

		$this->assertSame( '', get_user_meta( 99, FANOUT_PENDING_META, true ) );
	}
}
