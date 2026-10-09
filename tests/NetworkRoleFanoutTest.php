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

use function WPVIP\SSO\Users\apply_mapped_network_roles;
use function WPVIP\SSO\Users\apply_network_roles;
use function WPVIP\SSO\Users\continue_network_roles;
use function WPVIP\SSO\Users\revoke_superadmin_on_explicit_empty;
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
		$GLOBALS['__wp_super_admins'] = [];
		unset( $GLOBALS['vip_sso_applying_network_roles'], $GLOBALS['__on_set_role'], $GLOBALS['__meta_race'] );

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

	private function administrator_anywhere_but( int $site ): array {
		$found = [];
		foreach ( $GLOBALS['__wp_sites'] as $id ) {
			if ( $id !== $site && in_array( 'administrator', $this->user->roles_on( $id ), true ) ) {
				$found[] = $id;
			}
		}
		return $found;
	}

	/**
	 * Security review 2026-09-28: a queued network fan-out outlived the
	 * sign-in that moved the user to per-site roles, and cron then made them
	 * administrator again on every site it hadn't reached.
	 */
	public function test_a_per_site_sign_in_cancels_a_queued_network_fan_out(): void {
		$this->inline_budget( 0.0 );
		apply_network_roles( $this->user, [ 'administrator' ] ); // site 1 done, 2-5 queued

		apply_mapped_network_roles( $this->user, [ 'sites' => [ 5 => [ 'subscriber' ] ] ] );
		run_network_roles_job( 7 );

		$this->assertSame( '', get_user_meta( 7, FANOUT_PENDING_META, true ), 'the queued target is gone' );
		$this->assertSame( [], $this->administrator_anywhere_but( 1 ), 'cron granted nothing after the demotion' );
	}

	public function test_an_explicit_empty_mapping_cancels_a_queued_network_fan_out(): void {
		$this->inline_budget( 0.0 );
		add_filter( 'wpsimplesaml_network_activated', '__return_true' );
		apply_network_roles( $this->user, [ 'administrator' ] );

		revoke_superadmin_on_explicit_empty( $this->user, [ 'groups' => [ 'unmapped' ] ] );
		run_network_roles_job( 7 );

		$this->assertSame( [], $this->administrator_anywhere_but( 1 ) );
	}

	public function test_an_absent_group_attribute_leaves_the_queued_fan_out_alone(): void {
		$this->inline_budget( 0.0 );
		add_filter( 'wpsimplesaml_network_activated', '__return_true' );
		apply_network_roles( $this->user, [ 'editor' ] );

		revoke_superadmin_on_explicit_empty( $this->user, [] ); // IdP didn't say: lockout guard

		$this->assertIsArray( get_user_meta( 7, FANOUT_PENDING_META, true ) );
	}

	/**
	 * Security review 2026-09-28: a cron job still applying the old target
	 * finished after a newer sign-in had queued a demotion, deleted the new
	 * queue and marked the old roles done.
	 */
	public function test_a_stale_job_stops_when_a_newer_sign_in_claims_the_target(): void {
		$this->inline_budget( 0.0 );
		apply_network_roles( $this->user, [ 'administrator' ] );
		$stale = get_user_meta( 7, FANOUT_PENDING_META, true ); // what the running job holds

		apply_network_roles( $this->user, [ 'subscriber' ] ); // demotion signs in mid-job
		$claimed = get_user_meta( 7, FANOUT_PENDING_META, true );

		$this->assertFalse( continue_network_roles( $this->user, $stale, 20.0 ), 'the stale job reports not done' );
		$this->assertSame( $claimed, get_user_meta( 7, FANOUT_PENDING_META, true ), 'and leaves the newer target untouched' );
		$this->assertSame( '', get_user_meta( 7, FANOUT_DONE_META, true ), 'without marking the old roles done' );

		run_network_roles_job( 7 );
		foreach ( $GLOBALS['__wp_sites'] as $site ) {
			$this->assertSame( [ 'subscriber' ], $this->user->roles_on( $site ), "site $site ends on the newer roles" );
		}
	}

	/**
	 * Adversarial verify 2026-09-28: the job's last ownership check passes,
	 * then a demotion claims a new target before the job writes. The job
	 * must not delete or overwrite that claim (compare-and-delete).
	 */
	public function test_a_claim_after_the_last_check_survives_the_old_jobs_write(): void {
		$this->inline_budget( 0.0 );
		apply_network_roles( $this->user, [ 'administrator' ] ); // site 1 done, job holds 2-5
		$job     = get_user_meta( 7, FANOUT_PENDING_META, true );
		$claimed = null;

		// After the last site is written (so after the job's last ownership
		// check), the demotion lands at the job's next touch of the record.
		$GLOBALS['__on_set_role'] = function ( $site ) use ( &$claimed ) {
			if ( 5 !== $site ) {
				return;
			}
			$GLOBALS['__on_set_role'] = null;
			$GLOBALS['__meta_race']   = [ FANOUT_PENDING_META, function () use ( &$claimed ) {
				apply_network_roles( $this->user, [ 'subscriber' ] ); // claims, applies site 1, queues 2-5
				$claimed = get_user_meta( 7, FANOUT_PENDING_META, true );
			} ];
		};

		$this->assertFalse( continue_network_roles( $this->user, $job, 20.0 ) );
		$this->assertIsArray( $claimed );
		$this->assertSame( $claimed, get_user_meta( 7, FANOUT_PENDING_META, true ), 'the newer target is intact' );
		$this->assertSame( '', get_user_meta( 7, FANOUT_DONE_META, true ), 'the old roles are not marked done' );

		run_network_roles_job( 7 );
		foreach ( $GLOBALS['__wp_sites'] as $site ) {
			$this->assertSame( [ 'subscriber' ], $this->user->roles_on( $site ), "site $site ends demoted" );
		}
	}

	/**
	 * Run $fn with PHP's error_log() captured to a temp file; return only the
	 * superadmin_* audit lines (cancelling a queued fan-out writes its own).
	 */
	private function superadmin_audit_lines( callable $fn ): array {
		$file     = tempnam( sys_get_temp_dir(), 'vip-sso-log' );
		$previous = ini_set( 'error_log', $file );
		try {
			$fn();
		} finally {
			ini_set( 'error_log', (string) $previous );
		}
		$lines = file( $file, FILE_IGNORE_NEW_LINES ) ?: [];
		unlink( $file );
		return array_values( array_filter( $lines, fn( $line ) => str_contains( $line, 'vip-sso audit {"event":"superadmin_' ) ) );
	}

	/**
	 * Security review 2026-10-08 (L-6): the revocation lived only in the
	 * network shape, so a Super Admin whose groups now map to per-site roles
	 * kept Super Admin.
	 */
	public function test_a_sites_mapping_revokes_super_admin_once_and_audits_it(): void {
		$GLOBALS['__wp_super_admins'][7] = true;

		$lines = $this->superadmin_audit_lines( function () {
			apply_mapped_network_roles( $this->user, [ 'sites' => [ 2 => [ 'editor' ] ] ] );
		} );

		$this->assertFalse( is_super_admin( 7 ), 'the sites shape does not grant superadmin, so it is revoked' );
		$this->assertSame( [ 'editor' ], $this->user->roles_on( 2 ), 'the per-site role is still applied' );
		$this->assertCount( 1, $lines );
		$this->assertStringContainsString( '"event":"superadmin_revoked","user_id":7,"reason":"mapped roles no longer grant superadmin"', $lines[0] );
	}

	public function test_a_flat_per_site_mapping_revokes_super_admin_too(): void {
		$GLOBALS['__wp_super_admins'][7] = true;

		$lines = $this->superadmin_audit_lines( function () {
			apply_mapped_network_roles( $this->user, [ [ 'editor' ] ] ); // nested numeric list: per-site definitions
		} );

		$this->assertFalse( is_super_admin( 7 ) );
		$this->assertCount( 1, $lines );
	}

	public function test_network_without_superadmin_plus_sites_revokes_once_not_twice(): void {
		$GLOBALS['__wp_super_admins'][7] = true;

		$lines = $this->superadmin_audit_lines( function () {
			apply_mapped_network_roles( $this->user, [ 'network' => [ 'editor' ], 'sites' => [ 2 => [ 'author' ] ] ] );
		} );

		$this->assertFalse( is_super_admin( 7 ) );
		$this->assertCount( 1, $lines, 'one audit line, not one per branch' );
		$this->assertStringContainsString( '"event":"superadmin_revoked"', $lines[0] );
	}

	public function test_the_network_shape_still_revokes_with_its_one_audit_line(): void {
		$GLOBALS['__wp_super_admins'][7] = true;

		$lines = $this->superadmin_audit_lines( function () {
			apply_mapped_network_roles( $this->user, [ 'network' => [ 'editor' ] ] );
		} );

		$this->assertFalse( is_super_admin( 7 ) );
		$this->assertCount( 1, $lines );
		$this->assertStringContainsString( '"reason":"mapped roles no longer grant superadmin"', $lines[0] );
	}

	public function test_a_mapping_that_grants_superadmin_alongside_sites_keeps_it_silently(): void {
		$GLOBALS['__wp_super_admins'][7] = true;

		$lines = $this->superadmin_audit_lines( function () {
			apply_mapped_network_roles( $this->user, [ 'network' => [ 'superadmin' ], 'sites' => [ 2 => [ 'editor' ] ] ] );
		} );

		$this->assertTrue( is_super_admin( 7 ), 'granted by the network part, so the sites part does not revoke it' );
		$this->assertSame( [], $lines, 'no revocation line, and no grant line for an existing super admin' );
	}

	public function test_a_non_super_admin_with_a_sites_mapping_is_untouched(): void {
		$lines = $this->superadmin_audit_lines( function () {
			apply_mapped_network_roles( $this->user, [ 'sites' => [ 2 => [ 'editor' ] ] ] );
		} );

		$this->assertFalse( is_super_admin( 7 ) );
		$this->assertSame( [ 'editor' ], $this->user->roles_on( 2 ) );
		$this->assertSame( [], $lines );
	}

	public static function unrecognized_role_maps(): array {
		return [
			'associative, neither network nor sites' => [ [ 'groups' => [ 'editor' ] ] ],
			'sites is a string'                      => [ [ 'sites' => 'editor' ] ],
			'sites is a number'                      => [ [ 'sites' => 5 ] ],
		];
	}

	/**
	 * Deliberate (PA-vip-sso-022): a role map of a shape VIP SSO does not
	 * recognize is a configuration mistake. Revoking on it would strip Super
	 * Admin from every administrator who signs in after a typo, a lockout, so
	 * Super Admin is retained. The queued network-role target is still
	 * cancelled, as it was before.
	 *
	 * @dataProvider unrecognized_role_maps
	 */
	public function test_an_unrecognized_or_malformed_map_keeps_super_admin(array $roles): void {
		$this->inline_budget( 0.0 );
		apply_network_roles( $this->user, [ 'administrator' ] ); // site 1 done, 2-5 queued
		$GLOBALS['__wp_super_admins'][7] = true;

		$lines = $this->superadmin_audit_lines( function () use ( $roles ) {
			apply_mapped_network_roles( $this->user, $roles );
		} );

		$this->assertTrue( is_super_admin( 7 ), 'a map we cannot read revokes nothing' );
		$this->assertSame( [], $lines, 'and writes no superadmin audit line' );
		$this->assertSame( '', get_user_meta( 7, FANOUT_PENDING_META, true ), 'the queued network-role target is cancelled' );
	}
}
