<?php
/**
 * uninstall.php with two copies of the plugin loaded, and on a network
 * (red-team 0.11.0 F-09).
 *
 * WordPress runs uninstall.php when an inactive `plugins/` copy is deleted.
 * With a second copy running (a `client-mu-plugins` one), the plugin's
 * functions are already defined from that copy's files, and loading this
 * copy's src/store.php stopped the request with "Cannot redeclare". The
 * cron events were also cleared on one site only.
 *
 * uninstall.php runs in WordPress's uninstall context, so every test that
 * runs it is in a separate process with the guard constant defined. The
 * bootstrap has loaded this tree's src/ files by then: they are "the copy
 * that is running".
 */

use PHPUnit\Framework\TestCase;

class UninstallTest extends TestCase {

	private const HOOKS = [
		'vip_sso_install_tables',
		'vip_sso_purge_replay_records',
		'vip_sso_index_name_ids',
		'vip_sso_apply_network_roles',
		'vip_simple_saml_dashboard_sync',
		'vip_sso_census',
	];

	/** Hooks no `*_HOOK` constant in src/ defines any more; uninstall still clears a leftover event. */
	private const REMOVED_HOOKS = [
		'vip_sso_index_name_ids',
	];

	/** @var string[] Temp directories to remove. */
	private array $copies = [];

	private string $log   = '';
	private $previous_log = false;

	protected function setUp(): void {
		$GLOBALS['wpdb']                   = new VIP_SSO_Test_Store_Wpdb();
		$GLOBALS['__wp_is_multisite']      = false;
		$GLOBALS['__wp_current_blog']      = 1;
		$GLOBALS['__wp_blog_stack']        = [];
		$GLOBALS['__wp_sites']             = [];
		$GLOBALS['__wp_options']           = [];
		$GLOBALS['__wp_site_options']      = [];
		$GLOBALS['__wp_cron']              = [];
		$GLOBALS['__wp_filters']           = [];
		$GLOBALS['__wp_unscheduled_hooks'] = [];
		$GLOBALS['__wp_write_calls']       = [];

		$this->log          = (string) tempnam( sys_get_temp_dir(), 'vipsso-uninstall' );
		$this->previous_log = ini_set( 'error_log', $this->log );
	}

	protected function tearDown(): void {
		ini_set( 'error_log', (string) $this->previous_log );
		@unlink( $this->log ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged

		foreach ( $this->copies as $dir ) {
			foreach ( [ '/src/store.php', '/src/legacy-cleanup.php', '/src/idps.php', '/uninstall.php' ] as $file ) {
				@unlink( $dir . $file ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
			}

			@rmdir( $dir . '/src' ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
			@rmdir( $dir ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		}
	}

	/** A second copy of the plugin's uninstall files in its own directory, as a `plugins/` copy beside a running one. */
	private function second_copy(): string {
		$root = dirname( __DIR__ );
		$dir  = sys_get_temp_dir() . '/vip-sso-158-' . bin2hex( random_bytes( 6 ) );

		mkdir( $dir . '/src', 0777, true );
		$this->copies[] = $dir;

		foreach ( [ '/uninstall.php', '/src/store.php', '/src/legacy-cleanup.php', '/src/idps.php' ] as $file ) {
			copy( $root . $file, $dir . $file );
		}

		return $dir;
	}

	/** Hooks unscheduled, grouped by site: [ site => [ hook, ... ] ]. */
	private static function unscheduled_by_site(): array {
		$by_site = [];

		foreach ( $GLOBALS['__wp_unscheduled_hooks'] as [ $site, $hook ] ) {
			$by_site[ $site ][] = $hook;
		}

		return $by_site;
	}

	// --- two copies -----------------------------------------------------------

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_deleting_a_second_copy_does_not_fatal_and_leaves_the_running_copys_data(): void {
		$GLOBALS['__wp_options'][ \WPVIP\SSO\Store\VERSION_OPTION ]            = '3';
		$GLOBALS['__wp_options']['vip_simple_saml_dashboard_snapshot']       = [ 'organization_id' => 42 ];
		$GLOBALS['__wp_cron']['vip_sso_purge_replay_records']                = time() + HOUR_IN_SECONDS;

		define( 'WP_UNINSTALL_PLUGIN', 'vip-sso/vip-sso.php' );

		// On 382f3a3 this line ends the process: Cannot redeclare WPVIP\SSO\Store\replay_table().
		require $this->second_copy() . '/uninstall.php';

		$this->assertSame( [], $GLOBALS['wpdb']->queries, 'the tables the running copy uses are not dropped' );
		$this->assertSame( '3', $GLOBALS['__wp_options'][ \WPVIP\SSO\Store\VERSION_OPTION ], 'nor its schema marker' );
		$this->assertArrayHasKey( 'vip_simple_saml_dashboard_snapshot', $GLOBALS['__wp_options'] );
		$this->assertArrayHasKey( 'vip_sso_purge_replay_records', $GLOBALS['__wp_cron'], 'nor its cron events' );
		$this->assertSame( [], $GLOBALS['__wp_unscheduled_hooks'] );
		$this->assertSame( [], $GLOBALS['__wp_write_calls'], 'nothing is written at all' );
	}

	/**
	 * The copy's own files already loaded (same paths) is not "another
	 * copy": the uninstall runs in full.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_the_plugins_own_files_already_loaded_do_not_stop_the_uninstall(): void {
		$GLOBALS['__wp_options'][ \WPVIP\SSO\Store\VERSION_OPTION ] = '3';
		$GLOBALS['wpdb']->tables                                    = [ 'wp_vip_sso_replay' => true, 'wp_vip_sso_name_id' => true ];

		define( 'WP_UNINSTALL_PLUGIN', 'vip-sso/vip-sso.php' );

		require dirname( __DIR__ ) . '/uninstall.php';

		$this->assertArrayNotHasKey( \WPVIP\SSO\Store\VERSION_OPTION, $GLOBALS['__wp_options'] );
		$this->assertNotSame( [], $GLOBALS['wpdb']->queries, 'the store dropped its tables' );
		$this->assertSame( [ 1 => self::HOOKS ], self::unscheduled_by_site() );
	}

	// --- cron events on a network ---------------------------------------------

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_cron_events_are_cleared_on_every_site_of_a_network(): void {
		$GLOBALS['__wp_is_multisite'] = true;
		$GLOBALS['__wp_sites']        = [ 1, 2, 3, 7 ];
		$GLOBALS['__wp_current_blog'] = 3;

		define( 'WP_UNINSTALL_PLUGIN', 'vip-sso/vip-sso.php' );

		require dirname( __DIR__ ) . '/uninstall.php';

		$by_site = self::unscheduled_by_site();
		ksort( $by_site );

		$this->assertSame( [ 1, 2, 3, 7 ], array_keys( $by_site ) );

		foreach ( $by_site as $site => $hooks ) {
			$this->assertSame( self::HOOKS, $hooks, "site {$site}: every hook, once" );
		}

		$this->assertSame( 3, $GLOBALS['__wp_current_blog'], 'back on the site the delete ran on' );
		$this->assertSame( [], $GLOBALS['__wp_blog_stack'], 'every switch was restored' );
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_the_network_loop_is_bounded(): void {
		$GLOBALS['__wp_is_multisite'] = true;
		$GLOBALS['__wp_sites']        = range( 1, 10250 );
		$GLOBALS['__wp_current_blog'] = 10250;

		define( 'WP_UNINSTALL_PLUGIN', 'vip-sso/vip-sso.php' );

		require dirname( __DIR__ ) . '/uninstall.php';

		$sites = array_keys( self::unscheduled_by_site() );

		$this->assertSame( 200, \WPVIP\SSO\UNINSTALL_SITES_PAGE );
		$this->assertSame( 50, \WPVIP\SSO\UNINSTALL_SITES_MAX_PAGES );
		$this->assertCount( 10001, $sites, 'the site the delete ran on, then 50 pages of 200' );
		$this->assertContains( 10250, $sites, 'the current site is always cleared' );
		$this->assertContains( 10000, $sites );
		$this->assertNotContains( 10001, $sites, 'past the cap' );
		$this->assertSame( [], $GLOBALS['__wp_blog_stack'] );
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_a_single_site_clears_its_own_events_and_switches_nowhere(): void {
		$GLOBALS['__wp_switch_count'] = 0;

		define( 'WP_UNINSTALL_PLUGIN', 'vip-sso/vip-sso.php' );

		require dirname( __DIR__ ) . '/uninstall.php';

		$this->assertSame( [ 1 => self::HOOKS ], self::unscheduled_by_site() );
		$this->assertSame( 0, $GLOBALS['__wp_switch_count'] );
	}

	// --- the bound-IdP registry (verify 0.18.0 r2 R2-07) ------------------------

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_a_single_site_uninstall_deletes_the_bound_idp_registry(): void {
		$GLOBALS['__wp_options'] = [
			'vip_sso_idp_bound' => [ 'https://b.example.test/entity' => [ 'key' => 'brand-b', 'at' => 5 ] ],
			'someone_elses'     => 1,
		];

		define( 'WP_UNINSTALL_PLUGIN', 'vip-sso/vip-sso.php' );

		require dirname( __DIR__ ) . '/uninstall.php';

		$this->assertSame( [ 'someone_elses' => 1 ], $GLOBALS['__wp_options'], 'the registry is gone, nothing else is' );
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_a_network_uninstall_deletes_the_bound_idp_registry_option_and_site_option(): void {
		$GLOBALS['__wp_is_multisite'] = true;
		$GLOBALS['__wp_sites']        = [ 1, 2 ];
		$GLOBALS['__wp_options']      = [ 'vip_sso_idp_bound' => [ 'e' => [ 'key' => 'k', 'at' => 5 ] ] ];
		$GLOBALS['__wp_site_options'] = [ 'vip_sso_idp_bound' => [ 'e' => [ 'key' => 'k', 'at' => 5 ] ], 'someone_elses' => 1 ];

		define( 'WP_UNINSTALL_PLUGIN', 'vip-sso/vip-sso.php' );

		require dirname( __DIR__ ) . '/uninstall.php';

		$this->assertArrayNotHasKey( 'vip_sso_idp_bound', $GLOBALS['__wp_options'] );
		$this->assertSame( [ 'someone_elses' => 1 ], $GLOBALS['__wp_site_options'] );
	}

	// --- the cached administrator count -------------------------

	/**
	 * Red on fa22985: the transient behind the Network Settings notice outlived the plugin.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_a_single_site_uninstall_deletes_the_census_transient(): void {
		$GLOBALS['__wp_transients']      = [ 'vip_sso_unbound_admins' => [ 'count' => 2 ], 'someone_elses' => 1 ];
		$GLOBALS['__wp_site_transients'] = [ 'someone_elses' => 1 ];

		define( 'WP_UNINSTALL_PLUGIN', 'vip-sso/vip-sso.php' );

		require dirname( __DIR__ ) . '/uninstall.php';

		$this->assertSame( [ 'someone_elses' => 1 ], $GLOBALS['__wp_transients'], 'the plugin\'s transient is gone, nothing else is' );
		$this->assertSame( 1, count( array_keys( $GLOBALS['__wp_write_calls'], 'delete_transient', true ) ) );
		$this->assertNotContains( 'delete_site_transient', $GLOBALS['__wp_write_calls'], 'a single site has no site transient to delete' );
	}

	/**
	 * Per-site mode keeps a transient on each site and network mode keeps a site transient: both go, on every
	 * site the cron events are cleared on.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_a_network_uninstall_deletes_the_census_transient_on_every_site_and_the_site_transient(): void {
		$GLOBALS['__wp_is_multisite']    = true;
		$GLOBALS['__wp_sites']           = [ 1, 2, 3, 7 ];
		$GLOBALS['__wp_current_blog']    = 3;
		$GLOBALS['__wp_transients']      = [ 'vip_sso_unbound_admins' => [ 'count' => 2 ] ];
		$GLOBALS['__wp_site_transients'] = [ 'vip_sso_unbound_admins' => [ 'count' => 5 ], 'someone_elses' => 1 ];

		define( 'WP_UNINSTALL_PLUGIN', 'vip-sso/vip-sso.php' );

		require dirname( __DIR__ ) . '/uninstall.php';

		$this->assertSame( [], $GLOBALS['__wp_transients'] );
		$this->assertSame( [ 'someone_elses' => 1 ], $GLOBALS['__wp_site_transients'] );
		$this->assertSame( 4, count( array_keys( $GLOBALS['__wp_write_calls'], 'delete_transient', true ) ), 'once on each of the four sites' );
		$this->assertSame( 1, count( array_keys( $GLOBALS['__wp_write_calls'], 'delete_site_transient', true ) ) );
		$this->assertSame( [], $GLOBALS['__wp_blog_stack'] );
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_a_second_copys_uninstall_leaves_the_census_transient(): void {
		$GLOBALS['__wp_transients'] = [ 'vip_sso_unbound_admins' => [ 'count' => 2 ] ];

		define( 'WP_UNINSTALL_PLUGIN', 'vip-sso/vip-sso.php' );

		require $this->second_copy() . '/uninstall.php';

		$this->assertSame( [ 'vip_sso_unbound_admins' => [ 'count' => 2 ] ], $GLOBALS['__wp_transients'], 'the running copy\'s data stays' );
	}

	/**
	 * The census options: each site's options and the
	 * network's site options go, with the job's events.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_a_network_uninstall_deletes_the_census_options_everywhere_and_the_job(): void {
		$GLOBALS['__wp_is_multisite'] = true;
		$GLOBALS['__wp_sites']        = [ 1, 2, 3 ];
		$GLOBALS['__wp_current_blog'] = 2;
		$GLOBALS['__wp_options']      = [ 'vip_sso_census' => [ 'v' => 1 ], 'vip_sso_census_progress' => [ 'v' => 1 ], 'someone_elses' => 1 ];
		$GLOBALS['__wp_site_options'] = [ 'vip_sso_census' => [ 'v' => 1 ], 'vip_sso_census_progress' => [ 'v' => 1 ], 'vip_sso_census_generation' => str_repeat( 'a', 32 ), 'someone_elses' => 1 ];
		$GLOBALS['__wp_cron']         = [ 'vip_sso_census' => time() ];

		define( 'WP_UNINSTALL_PLUGIN', 'vip-sso/vip-sso.php' );

		require dirname( __DIR__ ) . '/uninstall.php';

		$this->assertSame( [ 'someone_elses' => 1 ], $GLOBALS['__wp_options'] );
		$this->assertSame( [ 'someone_elses' => 1 ], $GLOBALS['__wp_site_options'] );
		$this->assertArrayNotHasKey( 'vip_sso_census', $GLOBALS['__wp_cron'] );

		$cleared = array_keys( array_filter( self::unscheduled_by_site(), static fn( $hooks ) => in_array( 'vip_sso_census', $hooks, true ) ) );
		sort( $cleared );
		$this->assertSame( [ 1, 2, 3 ], $cleared, 'the job is cleared on every site' );

	}

	/**
	 * The managed SP encryption keypair: the option goes with the plugin, on a single site...
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_a_single_site_uninstall_deletes_the_managed_sp_keypair(): void {
		$GLOBALS['__wp_option_rows']  = [ 1 => [ 'vip_sso_sp_keypair' => [ 'value' => [ 'v' => 1 ], 'autoload' => false ] ] ];
		$GLOBALS['__wp_options']      = [ 'someone_elses' => 1 ];

		define( 'WP_UNINSTALL_PLUGIN', 'vip-sso/vip-sso.php' );

		require dirname( __DIR__ ) . '/uninstall.php';

		$this->assertArrayNotHasKey( 'vip_sso_sp_keypair', $GLOBALS['__wp_option_rows'][1] ?? [] );
		$this->assertSame( [ 'someone_elses' => 1 ], $GLOBALS['__wp_options'] );
	}

	/**
	 * ...and on a network: the network's site option and every site's own option (per-site mode).
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_a_network_uninstall_deletes_the_managed_sp_keypair_everywhere(): void {
		$GLOBALS['__wp_is_multisite'] = true;
		$GLOBALS['__wp_sites']        = [ 1, 2, 3 ];
		$GLOBALS['__wp_current_blog'] = 2;
		$GLOBALS['__wp_option_rows']  = [
			1 => [ 'vip_sso_sp_keypair' => [ 'value' => [ 'v' => 1 ], 'autoload' => false ] ],
			2 => [ 'vip_sso_sp_keypair' => [ 'value' => [ 'v' => 1 ], 'autoload' => false ] ],
			3 => [ 'vip_sso_sp_keypair' => [ 'value' => [ 'v' => 1 ], 'autoload' => false ] ],
		];
		$GLOBALS['__wp_site_options'] = [ 'vip_sso_sp_keypair' => [ 'v' => 1 ], 'someone_elses' => 1 ];

		define( 'WP_UNINSTALL_PLUGIN', 'vip-sso/vip-sso.php' );

		require dirname( __DIR__ ) . '/uninstall.php';

		foreach ( [ 1, 2, 3 ] as $site ) {
			$this->assertArrayNotHasKey( 'vip_sso_sp_keypair', $GLOBALS['__wp_option_rows'][ $site ] ?? [], 'site ' . $site );
		}

		$this->assertSame( [ 'someone_elses' => 1 ], $GLOBALS['__wp_site_options'] );
	}

	/**
	 * The opt-in two-factor step's user meta (0.17.0) goes with the plugin, for every user, and nothing else does.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_uninstall_deletes_the_two_factor_user_meta_for_every_user_and_only_that(): void {
		$GLOBALS['__wp_user_meta'] = [
			3 => [ '_vip_sso_2fa_challenge' => [ 'site' => 1 ], '_vip_sso_2fa_setup_flash' => [ 'expires' => 1 ], '_vip_sso_2fa_confirm_flash' => [ 'expires' => 1 ], '_vip_sso_2fa_setup_pass' => [ 'site' => 1 ], '_vip_sso_2fa_trust' => [ 'provider' => 'Two_Factor_Totp', 'sites' => [ 3 ], 'since' => 1 ], 'nickname' => 'three' ],
			4 => [ '_vip_sso_2fa_setup_pass' => [ 'site' => 2 ], '_two_factor_totp_key' => 'KEPT' ],
			5 => [ '_vip_sso_2fa_challenge' => [ 'site' => 1 ] ],
		];

		define( 'WP_UNINSTALL_PLUGIN', 'vip-sso/vip-sso.php' );

		require dirname( __DIR__ ) . '/uninstall.php';

		$this->assertSame(
			[
				3 => [ 'nickname' => 'three' ],
				4 => [ '_two_factor_totp_key' => 'KEPT' ],
				5 => [],
			],
			$GLOBALS['__wp_user_meta'],
			'every 2FA key gone everywhere; Two Factor\'s own meta and other keys stay'
		);
	}

	/**
	 * A network: user meta is one table, so one pass covers every site and no site is switched to for it.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_a_network_uninstall_deletes_the_two_factor_user_meta_once(): void {
		$GLOBALS['__wp_is_multisite'] = true;
		$GLOBALS['__wp_sites']        = [ 1, 2, 3 ];
		$GLOBALS['__wp_user_meta']    = [ 7 => [ '_vip_sso_2fa_challenge' => [ 'site' => 3 ], '_vip_sso_2fa_setup_pass' => [ 'site' => 2 ], '_vip_sso_2fa_trust' => [ 'provider' => 'Two_Factor_Totp', 'sites' => [ 3 ], 'since' => 1 ] ] ];

		define( 'WP_UNINSTALL_PLUGIN', 'vip-sso/vip-sso.php' );

		require dirname( __DIR__ ) . '/uninstall.php';

		$this->assertSame( [ 7 => [] ], $GLOBALS['__wp_user_meta'] );
		$this->assertSame( count( \WPVIP\SSO\UNINSTALL_USER_META_KEYS ), count( array_keys( $GLOBALS['__wp_write_calls'], 'delete_metadata', true ) ), 'one delete_metadata() per key, not per site' );
	}

	/** The key names in uninstall.php are the ones the two-factor files write (names fixed by the 0.17.0 plan, section 4). */
	public function test_the_two_factor_meta_key_names_in_uninstall_are_pinned(): void {
		$source = (string) file_get_contents( dirname( __DIR__ ) . '/uninstall.php' );

		$this->assertStringContainsString( "const UNINSTALL_USER_META_KEYS = array( '_vip_sso_2fa_challenge', '_vip_sso_2fa_setup_pass', '_vip_sso_2fa_trust', '_vip_sso_2fa_setup_flash', '_vip_sso_2fa_confirm_flash' );", $source );
		$this->assertStringContainsString( "delete_metadata( 'user', 0, \$key, '', true );", $source );

		foreach ( [ '/src/two-factor.php' => '_vip_sso_2fa_challenge', '/src/two-factor-setup.php' => '_vip_sso_2fa_setup_pass' ] as $file => $key ) {
			$path = dirname( __DIR__ ) . $file;

			if ( is_readable( $path ) ) {
				$this->assertStringContainsString( "'" . $key . "'", (string) file_get_contents( $path ), "{$file} writes {$key}" );
			}
		}
	}

	/**
	 * The additional identity provider list (0.18.0): a single site's option goes, through the Idps helper.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_a_single_site_uninstall_deletes_the_idps_option(): void {
		$GLOBALS['__wp_option_rows'] = [ 1 => [ 'vip_sso_idps' => [ 'value' => [ 'version' => 1, 'idps' => [] ], 'autoload' => false ] ] ];
		$GLOBALS['__wp_options']     = [ 'someone_elses' => 1 ];

		define( 'WP_UNINSTALL_PLUGIN', 'vip-sso/vip-sso.php' );

		require dirname( __DIR__ ) . '/uninstall.php';

		$this->assertArrayNotHasKey( 'vip_sso_idps', $GLOBALS['__wp_option_rows'][1] ?? [] );
		$this->assertArrayNotHasKey( 'vip_sso_idps', $GLOBALS['__wp_options'] );
		$this->assertSame( [ 'someone_elses' => 1 ], $GLOBALS['__wp_options'] );
	}

	/**
	 * ...and on a network: the network's site option (network mode) and every site's own option (per-site mode).
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_a_network_uninstall_deletes_the_idps_option_everywhere(): void {
		$GLOBALS['__wp_is_multisite'] = true;
		$GLOBALS['__wp_sites']        = [ 1, 2, 3 ];
		$GLOBALS['__wp_current_blog'] = 2;
		$GLOBALS['__wp_option_rows']  = [
			1 => [ 'vip_sso_idps' => [ 'value' => [ 'version' => 1 ], 'autoload' => false ] ],
			2 => [ 'vip_sso_idps' => [ 'value' => [ 'version' => 1 ], 'autoload' => false ] ],
			3 => [ 'vip_sso_idps' => [ 'value' => [ 'version' => 1 ], 'autoload' => false ] ],
		];
		$GLOBALS['__wp_site_options'] = [ 'vip_sso_idps' => [ 'version' => 1 ], 'someone_elses' => 1 ];

		define( 'WP_UNINSTALL_PLUGIN', 'vip-sso/vip-sso.php' );

		require dirname( __DIR__ ) . '/uninstall.php';

		foreach ( [ 1, 2, 3 ] as $site ) {
			$this->assertArrayNotHasKey( 'vip_sso_idps', $GLOBALS['__wp_option_rows'][ $site ] ?? [], 'site ' . $site );
		}

		$this->assertSame( [ 'someone_elses' => 1 ], $GLOBALS['__wp_site_options'] );
	}

	/** uninstall.php names no option itself: the one source is the registry's constant (the static guard allows the literal only in src/idps.php). */
	public function test_uninstall_names_the_idps_option_only_through_the_registry(): void {
		$this->assertSame( 'vip_sso_idps', \WPVIP\SSO\Idps\OPTION );
		$this->assertStringNotContainsString( 'vip_sso_idps', (string) file_get_contents( dirname( __DIR__ ) . '/uninstall.php' ) );
	}

	/** The option name in the store is the one this test and uninstall mean. */
	public function test_the_managed_sp_keypair_option_name_is_pinned(): void {
		$this->assertSame( 'vip_sso_sp_keypair', \WPVIP\SSO\Store\SP_KEYPAIR_OPTION );
	}

	/**
	 * The rewrite self-heal marker: a single site's option goes.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_a_single_site_uninstall_deletes_the_rewrite_heal_marker(): void {
		$GLOBALS['__wp_options'] = [ 'vip_sso_rewrite_healed' => '0.15.2', 'someone_elses' => 1 ];

		define( 'WP_UNINSTALL_PLUGIN', 'vip-sso/vip-sso.php' );

		require dirname( __DIR__ ) . '/uninstall.php';

		$this->assertSame( [ 'someone_elses' => 1 ], $GLOBALS['__wp_options'] );
	}

	/**
	 * PA-vip-sso-220: the per-site "required since" option goes with the plugin (a single site)...
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_a_single_site_uninstall_deletes_the_two_factor_required_since_option(): void {
		$GLOBALS['__wp_options'] = [ 'vip_sso_2fa_required_since' => 1700000000, 'vip_sso_2fa_requirement_fp' => 'refuse', 'someone_elses' => 1 ];

		define( 'WP_UNINSTALL_PLUGIN', 'vip-sso/vip-sso.php' );

		require dirname( __DIR__ ) . '/uninstall.php';

		$this->assertSame( [ 'someone_elses' => 1 ], $GLOBALS['__wp_options'] );
	}

	/**
	 * ...and on every site of a network.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_a_network_uninstall_deletes_the_two_factor_required_since_option_on_every_site(): void {
		$GLOBALS['__wp_is_multisite'] = true;
		$GLOBALS['__wp_sites']        = [ 1, 2, 3 ];
		$GLOBALS['__wp_current_blog'] = 2;
		$GLOBALS['__wp_option_rows']  = [];

		foreach ( [ 1, 2, 3 ] as $site ) {
			$GLOBALS['__wp_option_rows'][ $site ] = [
				'vip_sso_2fa_required_since' => [ 'value' => 1700000000, 'autoload' => false ],
				'vip_sso_2fa_requirement_fp' => [ 'value' => 'refuse', 'autoload' => true ],
				'someone_elses'              => [ 'value' => 1, 'autoload' => true ],
			];
		}

		define( 'WP_UNINSTALL_PLUGIN', 'vip-sso/vip-sso.php' );

		require dirname( __DIR__ ) . '/uninstall.php';

		foreach ( [ 1, 2, 3 ] as $site ) {
			$this->assertArrayNotHasKey( 'vip_sso_2fa_required_since', $GLOBALS['__wp_option_rows'][ $site ], 'site ' . $site );
			$this->assertArrayNotHasKey( 'vip_sso_2fa_requirement_fp', $GLOBALS['__wp_option_rows'][ $site ], 'site ' . $site );
			$this->assertArrayHasKey( 'someone_elses', $GLOBALS['__wp_option_rows'][ $site ], 'site ' . $site );
		}
	}

	/** The option and meta names in uninstall are the ones the two-factor files use. */
	public function test_the_trust_names_in_uninstall_are_the_ones_the_code_uses(): void {
		$this->assertSame( 'vip_sso_2fa_required_since', \WPVIP\SSO\TwoFactor\REQUIRED_SINCE_OPTION );
		$this->assertSame( '_vip_sso_2fa_trust', \WPVIP\SSO\TwoFactor\TRUST_META );
		$this->assertStringContainsString( "const UNINSTALL_REQUIRED_SINCE_OPTION = 'vip_sso_2fa_required_since';", (string) file_get_contents( dirname( __DIR__ ) . '/uninstall.php' ) );
		$this->assertSame( 'vip_sso_2fa_requirement_fp', \WPVIP\SSO\TwoFactor\REQUIREMENT_FINGERPRINT_OPTION );
		$this->assertStringContainsString( "const UNINSTALL_REQUIREMENT_FP_OPTION = 'vip_sso_2fa_requirement_fp';", (string) file_get_contents( dirname( __DIR__ ) . '/uninstall.php' ) );
	}

	/**
	 * ...and on a network the marker goes on every site the uninstall walks,
	 * the one it runs on and every other.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_a_network_uninstall_deletes_the_rewrite_heal_marker_on_every_site(): void {
		$GLOBALS['__wp_is_multisite'] = true;
		$GLOBALS['__wp_sites']        = [ 1, 2, 3 ];
		$GLOBALS['__wp_current_blog'] = 2;
		$GLOBALS['__wp_option_rows']  = [];

		foreach ( [ 1, 2, 3 ] as $site ) {
			$GLOBALS['__wp_option_rows'][ $site ] = [
				'vip_sso_rewrite_healed' => [ 'value' => '0.15.2', 'autoload' => false ],
				'someone_elses'          => [ 'value' => 1, 'autoload' => true ],
			];
		}

		define( 'WP_UNINSTALL_PLUGIN', 'vip-sso/vip-sso.php' );

		require dirname( __DIR__ ) . '/uninstall.php';

		foreach ( [ 1, 2, 3 ] as $site ) {
			$this->assertArrayNotHasKey( 'vip_sso_rewrite_healed', $GLOBALS['__wp_option_rows'][ $site ], 'site ' . $site );
			$this->assertArrayHasKey( 'someone_elses', $GLOBALS['__wp_option_rows'][ $site ], 'site ' . $site );
		}
	}

	/** uninstall.php cannot load src/namespace.php for the constant, so the name is written out; the two must agree. */
	public function test_the_rewrite_heal_option_name_in_uninstall_is_the_one_src_uses(): void {
		$source = (string) file_get_contents( dirname( __DIR__ ) . '/uninstall.php' );

		$this->assertStringContainsString( "const UNINSTALL_REWRITE_HEALED_OPTION = '" . \WPVIP\SSO\REWRITE_HEALED_OPTION . "';", $source );
	}

	/** uninstall.php cannot load src/users.php for the constant, so the name is written out; the two must agree. */
	public function test_the_main_default_role_mirror_name_in_uninstall_is_the_one_src_uses(): void {
		$source = (string) file_get_contents( dirname( __DIR__ ) . '/uninstall.php' );

		$this->assertStringContainsString( "const UNINSTALL_MAIN_DEFAULT_ROLE_OPTION = '" . \WPVIP\SSO\Users\MAIN_DEFAULT_ROLE_OPTION . "';", $source );
		$this->assertStringContainsString( 'delete_site_option( UNINSTALL_MAIN_DEFAULT_ROLE_OPTION );', $source );
	}

	/** uninstall.php cannot load src/census.php for the constants, so the names are written out; the two must agree. */
	public function test_the_census_option_names_in_uninstall_are_the_ones_src_uses(): void {
		$source = (string) file_get_contents( dirname( __DIR__ ) . '/uninstall.php' );

		$this->assertStringContainsString( "const UNINSTALL_CENSUS_OPTIONS = array( '" . \WPVIP\SSO\Census\SNAPSHOT_OPTION . "', '" . \WPVIP\SSO\Census\PROGRESS_OPTION . "', '" . \WPVIP\SSO\Census\GENERATION_OPTION . "' );", $source );
	}

	/** The 0.13.x notice cache is retired in src (0.14.0: the notice reads the census snapshot); uninstall still deletes it by its 0.13.x name. */
	public function test_uninstall_still_names_the_retired_0_13_notice_transient(): void {
		$source = (string) file_get_contents( dirname( __DIR__ ) . '/uninstall.php' );

		$this->assertStringContainsString( "const UNINSTALL_CENSUS_TRANSIENT = 'vip_sso_unbound_admins';", $source );
		$this->assertFalse( defined( 'WPVIP\\SSO\\Identity\\CENSUS_NOTICE_TRANSIENT' ), 'nothing in src reads or writes the 0.13.x cache' );
	}

	// --- the hook list cannot drift ---------------------------------------------

	/**
	 * uninstall.php cannot load the files that define the hook constants, so
	 * it names the hooks itself. Every `*_HOOK` constant in src/ must be in
	 * its list.
	 */
	public function test_every_cron_hook_the_plugin_defines_is_in_the_uninstall_list(): void {
		$root    = dirname( __DIR__ );
		$defined = [];

		foreach ( glob( $root . '/src/*.php' ) as $file ) {
			preg_match_all( '/^const\s+\w*_HOOK\s*=\s*\'([^\']+)\';/m', (string) file_get_contents( $file ), $found );

			$defined = array_merge( $defined, $found[1] );
		}

		$defined = array_merge( $defined, self::REMOVED_HOOKS );
		sort( $defined );
		$listed = self::HOOKS;
		sort( $listed );

		$this->assertSame( $listed, $defined, 'this test knows every hook src/ defines, plus the removed ones uninstall still clears' );

		preg_match( '/const UNINSTALL_CRON_HOOKS = array\((.*?)\);/s', (string) file_get_contents( $root . '/uninstall.php' ), $list );
		preg_match_all( '/^\s*\'([^\']+)\',/m', $list[1] ?? '', $in_uninstall );

		$uninstall = $in_uninstall[1];
		sort( $uninstall );

		$this->assertSame( $defined, $uninstall, 'uninstall.php clears every hook src/ defines' );
	}

	public function test_uninstall_loads_nothing_before_it_knows_no_other_copy_is_running(): void {
		$source = (string) file_get_contents( dirname( __DIR__ ) . '/uninstall.php' );

		$guard   = strpos( $source, 'Another copy of the plugin is running' );
		$require = strpos( $source, "require_once __DIR__ . '/src/store.php';" );

		$this->assertIsInt( $guard );
		$this->assertIsInt( $require );
		$this->assertLessThan( $require, $guard, 'the two-copies check comes before the first require' );
	}
}
