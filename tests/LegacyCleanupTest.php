<?php
/**
 * PA-vip-sso-137: the removed VIP Dashboard sync leaves nothing behind.
 * Activation and uninstall delete its two options (site and network) and
 * unschedule its cron event, and nothing in the plugin schedules it again.
 */

use PHPUnit\Framework\TestCase;

use WPVIP\SSO\LegacyCleanup;

class LegacyCleanupTest extends TestCase {

	private const SNAPSHOT = 'vip_simple_saml_dashboard_snapshot';
	private const ROLES    = 'vip_simple_saml_dashboard_roles';
	private const HOOK     = 'vip_simple_saml_dashboard_sync';

	/** @var mixed */
	private $saved_wpdb;

	/** @var string */
	private string $log = '';

	/** @var string|false */
	private $previous_log = false;

	protected function setUp(): void {
		$this->saved_wpdb = $GLOBALS['wpdb'] ?? null;

		$GLOBALS['wpdb']              = new VIP_SSO_Test_Store_Wpdb();
		$GLOBALS['__wp_is_multisite'] = false;
		$GLOBALS['__wp_current_blog'] = 1;
		$GLOBALS['__wp_blog_stack']   = [];
		$GLOBALS['__wp_options']      = [];
		$GLOBALS['__wp_site_options'] = [];
		$GLOBALS['__wp_cron']         = [];
		$GLOBALS['__wp_filters']      = [];

		$this->log          = (string) tempnam( sys_get_temp_dir(), 'vipsso-cleanup' );
		$this->previous_log = ini_set( 'error_log', $this->log );
	}

	protected function tearDown(): void {
		$GLOBALS['wpdb'] = $this->saved_wpdb;

		if ( false !== $this->previous_log ) {
			ini_set( 'error_log', $this->previous_log );
		}

		@unlink( $this->log ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
	}

	/** Everything the removed sync wrote: both options at both scopes, and the hourly event. */
	private function leave_the_sync_data_behind(): void {
		$GLOBALS['__wp_options'][ self::SNAPSHOT ]      = [ 'organization_id' => 42, 'idp' => [ 'idp_entity_id' => 'https://idp.example/' ] ];
		$GLOBALS['__wp_options'][ self::ROLES ]         = [ 'a@example.com' => [ 'org:admin' ] ];
		$GLOBALS['__wp_site_options'][ self::SNAPSHOT ] = [ 'organization_id' => 42 ];
		$GLOBALS['__wp_site_options'][ self::ROLES ]    = [ 'b@example.com' => [ 'org:member' ] ];
		$GLOBALS['__wp_options']['sso_enabled']         = 'yes';
		$GLOBALS['__wp_cron'][ self::HOOK ]             = time() + HOUR_IN_SECONDS;
		$GLOBALS['__wp_cron']['vip_sso_unrelated']      = time() + 60;
	}

	private function assert_the_sync_data_is_gone(): void {
		$this->assertArrayNotHasKey( self::SNAPSHOT, $GLOBALS['__wp_options'] );
		$this->assertArrayNotHasKey( self::ROLES, $GLOBALS['__wp_options'] );
		$this->assertArrayNotHasKey( self::SNAPSHOT, $GLOBALS['__wp_site_options'] );
		$this->assertArrayNotHasKey( self::ROLES, $GLOBALS['__wp_site_options'] );
		$this->assertFalse( wp_next_scheduled( self::HOOK ), 'the sync event is unscheduled' );
		$this->assertSame( 'yes', $GLOBALS['__wp_options']['sso_enabled'], 'other options are untouched' );
		$this->assertNotFalse( wp_next_scheduled( 'vip_sso_unrelated' ), 'other cron events are untouched' );
	}

	public function test_the_constants_name_what_the_removed_sync_stored(): void {
		$this->assertSame( self::SNAPSHOT, LegacyCleanup\SNAPSHOT_OPTION );
		$this->assertSame( self::ROLES, LegacyCleanup\ROLES_OPTION );
		$this->assertSame( self::HOOK, LegacyCleanup\CRON_HOOK );
	}

	public function test_the_cleanup_removes_both_options_at_both_scopes_and_the_event(): void {
		$this->leave_the_sync_data_behind();

		LegacyCleanup\remove_dashboard_sync_data();

		$this->assert_the_sync_data_is_gone();
	}

	public function test_the_cleanup_is_safe_when_nothing_is_there_and_when_run_twice(): void {
		LegacyCleanup\remove_dashboard_sync_data();
		$this->leave_the_sync_data_behind();
		LegacyCleanup\remove_dashboard_sync_data();
		LegacyCleanup\remove_dashboard_sync_data();

		$this->assert_the_sync_data_is_gone();
	}

	public function test_activation_runs_the_cleanup(): void {
		$this->leave_the_sync_data_behind();

		\WPVIP\SSO\activate();

		$this->assert_the_sync_data_is_gone();
	}

	/**
	 * uninstall.php runs in WordPress's uninstall context, so it runs here in
	 * a separate process with the guard constant defined.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_uninstall_runs_the_cleanup(): void {
		$GLOBALS['wpdb'] = new VIP_SSO_Test_Store_Wpdb();
		$this->leave_the_sync_data_behind();
		define( 'WP_UNINSTALL_PLUGIN', 'vip-sso/vip-sso.php' );

		require dirname( __DIR__ ) . '/uninstall.php';

		$this->assert_the_sync_data_is_gone();
	}
}
