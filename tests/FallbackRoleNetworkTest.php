<?php
/**
 * PA-vip-sso-204 (red-team 0.15.3 CH-01 and VAL-01): the role a user gets when
 * no group matches. In network mode it comes from the main site, never from
 * the site the sign-in completes on, and a role taken from a `default_role`
 * option or the network Default role field never grants Super Admin.
 *
 * Regression tests for chain/poc-01-subsite-default-role-network-fanout.php
 * and validate/poc-01-fallback-superadmin-keyword.php: both fail on 775917e.
 */

use PHPUnit\Framework\TestCase;

use function WPVIP\SSO\Preflight\check_role_map;
use function WPVIP\SSO\Users\apply_mapped_roles;
use function WPVIP\SSO\Users\default_role_start;
use function WPVIP\SSO\Users\mapping_grants_admin;
use function WPVIP\SSO\Users\on_user_created;
use function WPVIP\SSO\Users\sync_main_default_role;

use const WPVIP\SSO\Users\MAIN_DEFAULT_ROLE_OPTION;

class FallbackRoleNetworkTest extends TestCase {

	private const NO_MATCH = [ 'groups' => [ 'Marketing' ] ];

	protected function setUp(): void {
		$this->reset();
	}

	protected function tearDown(): void {
		$this->reset();
		$GLOBALS['__wp_sites']        = [];
		$GLOBALS['__wp_is_multisite'] = false;
	}

	private function reset(): void {
		putenv( 'VIP_SAML_DEFAULT_ROLE' );
		unset( $_ENV['VIP_SAML_DEFAULT_ROLE'], $GLOBALS['vip_sso_applying_network_roles'] );
		$GLOBALS['__wp_filters']       = [];
		$GLOBALS['__wp_users']         = [];
		$GLOBALS['__wp_user_meta']     = [];
		$GLOBALS['__wp_site_options']  = [];
		$GLOBALS['__wp_options']       = [];
		$GLOBALS['__wp_option_rows']   = [];
		$GLOBALS['__wp_cron']          = [];
		$GLOBALS['__wp_current_blog']  = 1;
		$GLOBALS['__wp_blog_stack']    = [];
		$GLOBALS['__wp_is_multisite']  = true;
		$GLOBALS['__wp_switch_count']  = 0;
		$GLOBALS['__wp_sites']         = [ 1, 2, 3, 9 ];
		$GLOBALS['__wp_super_admins']  = [];
	}

	/** Network mode, role management on, a map that does not match the user, no Default role field. */
	private function network_mode( array $settings = [] ): void {
		add_filter( 'wpsimplesaml_network_activated', '__return_true' );
		add_filter( 'wpsimplesaml_manage_roles', 'WPVIP\\SSO\\Users\\manage_roles', 20, 2 );
		add_filter( 'wpsimplesaml_map_role', 'WPVIP\\SSO\\Users\\map_roles', 20, 4 );

		$GLOBALS['__wp_site_options'][ \WPVIP\SSO\OPTION_NAME ] = array_merge(
			[
				'role_attribute' => 'groups',
				'role_map'       => [ 'CMS-Admins' => 'administrator' ],
				'default_role'   => '',
			],
			$settings
		);
	}

	private function default_roles( array $by_blog ): void {
		foreach ( $by_blog as $blog => $role ) {
			$GLOBALS['__wp_option_rows'][ $blog ]['default_role']['value'] = $role;
		}
	}

	private function user(): WP_User {
		$user = new WP_User( 42, 'staff@example.com' );
		$GLOBALS['__wp_users']['staff@example.com'] = $user;

		return $user;
	}

	private function roles_everywhere( WP_User $user ): array {
		$out = [];

		foreach ( $GLOBALS['__wp_sites'] as $site ) {
			$out[ $site ] = $user->roles_on( $site );
		}

		return $out;
	}

	// --- CH-01 ------------------------------------------------------------

	public function test_an_existing_user_gets_the_main_sites_default_role_whichever_site_completes_the_sign_in(): void {
		$this->network_mode();
		$this->default_roles( [ 1 => 'subscriber', 9 => 'editor' ] );

		foreach ( [ 1, 9 ] as $completing ) {
			$GLOBALS['__wp_user_meta'] = [];
			$user                      = $this->user();

			$GLOBALS['__wp_current_blog'] = $completing;
			apply_mapped_roles( $user, self::NO_MATCH );
			$GLOBALS['__wp_current_blog'] = 1;

			$this->assertSame( [ 1 => [ 'subscriber' ], 2 => [ 'subscriber' ], 3 => [ 'subscriber' ], 9 => [ 'subscriber' ] ], $this->roles_everywhere( $user ), "completing on site {$completing}" );
		}
	}

	public function test_the_main_sites_role_is_used_when_it_is_the_higher_one(): void {
		$this->network_mode();
		$this->default_roles( [ 1 => 'editor', 9 => 'subscriber' ] );
		$user = $this->user();

		$GLOBALS['__wp_current_blog'] = 9;
		apply_mapped_roles( $user, self::NO_MATCH );
		$GLOBALS['__wp_current_blog'] = 1;

		$this->assertSame( [ 1 => [ 'editor' ], 2 => [ 'editor' ], 3 => [ 'editor' ], 9 => [ 'editor' ] ], $this->roles_everywhere( $user ) );
	}

	public function test_a_new_account_gets_the_main_sites_default_role_whichever_site_creates_it(): void {
		$this->network_mode();
		$this->default_roles( [ 1 => 'subscriber', 9 => 'editor' ] );
		$user = $this->user();

		$GLOBALS['__wp_current_blog'] = 9;
		on_user_created( $user, self::NO_MATCH );
		$GLOBALS['__wp_current_blog'] = 1;

		$this->assertSame( [ 1 => [ 'subscriber' ], 2 => [ 'subscriber' ], 3 => [ 'subscriber' ], 9 => [ 'subscriber' ] ], $this->roles_everywhere( $user ) );
	}

	public function test_mapping_grants_admin_agrees_with_what_is_applied(): void {
		$this->network_mode();
		$this->default_roles( [ 1 => 'subscriber', 9 => 'administrator' ] );
		$GLOBALS['__wp_roles']['administrator'] = [ 'manage_options' => true, 'read' => true ];
		$user = $this->user();

		$GLOBALS['__wp_current_blog'] = 9;
		$grants                       = mapping_grants_admin( $user, self::NO_MATCH );
		apply_mapped_roles( $user, self::NO_MATCH );
		$GLOBALS['__wp_current_blog'] = 1;

		$this->assertFalse( $grants, 'site 9 default administrator is not the fallback' );
		$this->assertSame( [ 'subscriber' ], $user->roles_on( 9 ) );
	}

	public function test_mapping_grants_admin_sees_an_administrator_main_site_default_from_a_subsite(): void {
		$this->network_mode();
		$this->default_roles( [ 1 => 'administrator', 9 => 'subscriber' ] );
		$GLOBALS['__wp_roles']['administrator'] = [ 'manage_options' => true, 'read' => true ];

		$GLOBALS['__wp_current_blog'] = 9;

		$this->assertTrue( mapping_grants_admin( $this->user(), self::NO_MATCH ) );
	}

	public function test_preflight_reads_the_main_sites_default_role_on_any_site(): void {
		$this->network_mode();
		$this->default_roles( [ 1 => 'subscriber', 9 => 'administrator' ] );
		$GLOBALS['__wp_roles']['administrator'] = [ 'manage_options' => true, 'read' => true ];
		$GLOBALS['__wp_site_options'][ MAIN_DEFAULT_ROLE_OPTION ] = 'subscriber';

		foreach ( [ 1, 9 ] as $site ) {
			$GLOBALS['__wp_current_blog'] = $site;
			$check                        = check_role_map();

			$this->assertSame( 'subscriber', $check['detail']['default_role'], "preflight on site {$site}" );
			$this->assertFalse( $check['detail']['default_privileged'], "preflight on site {$site}" );
		}
	}

	public function test_preflight_on_a_subsite_with_no_mirror_switches_and_writes_nothing(): void {
		$this->network_mode();
		$this->default_roles( [ 1 => 'subscriber', 9 => 'administrator' ] );
		$GLOBALS['__wp_roles']['administrator'] = [ 'manage_options' => true, 'read' => true ];
		$GLOBALS['__wp_current_blog']           = 9;

		$check = check_role_map();

		$this->assertSame( 0, $GLOBALS['__wp_switch_count'] );
		$this->assertArrayNotHasKey( MAIN_DEFAULT_ROLE_OPTION, $GLOBALS['__wp_site_options'] );
		$this->assertFalse( $check['detail']['default_privileged'], 'the sub-site administrator default is not read' );
	}

	public function test_preflight_on_a_subsite_with_no_mirror_reports_the_default_role_as_unknown(): void {
		$this->network_mode();
		$this->default_roles( [ 1 => 'subscriber', 9 => 'administrator' ] );
		$GLOBALS['__wp_current_blog'] = 9;
		$GLOBALS['__wp_write_calls']  = [];

		$check = check_role_map();

		$this->assertSame( 'unknown until the next main-site sign-in', $check['detail']['default_role'] );
		$this->assertFalse( $check['detail']['default_role_known'] );
		$this->assertSame( 'warn', $check['status'], 'unknown is not a pass' );
		$this->assertStringContainsString( 'not known yet', $check['message'] );
		$this->assertSame( 0, $GLOBALS['__wp_switch_count'] );
		$this->assertSame( [], $GLOBALS['__wp_write_calls'] ?? [], 'no writes' );
		$this->assertArrayNotHasKey( MAIN_DEFAULT_ROLE_OPTION, $GLOBALS['__wp_site_options'] );
	}

	public function test_preflight_knows_the_default_role_when_a_mirror_the_main_site_or_a_field_decides_it(): void {
		$this->network_mode();
		$this->default_roles( [ 1 => 'subscriber', 9 => 'administrator' ] );

		$GLOBALS['__wp_current_blog'] = 1;
		$this->assertArrayNotHasKey( 'default_role_known', check_role_map()['detail'], 'main site' );

		$GLOBALS['__wp_current_blog']                             = 9;
		$GLOBALS['__wp_site_options'][ MAIN_DEFAULT_ROLE_OPTION ] = 'subscriber';
		$check = check_role_map();
		$this->assertSame( 'subscriber', $check['detail']['default_role'], 'mirror' );
		$this->assertArrayNotHasKey( 'default_role_known', $check['detail'] );

		$GLOBALS['__wp_site_options'] = [];
		putenv( 'VIP_SAML_DEFAULT_ROLE=contributor' );
		$check = check_role_map();
		$this->assertSame( 'contributor', $check['detail']['default_role'], 'operator setting' );
		$this->assertArrayNotHasKey( 'default_role_known', $check['detail'] );
	}

	public function test_the_network_default_role_field_and_the_operator_setting_still_win(): void {
		$this->network_mode( [ 'default_role' => 'author' ] );
		$this->default_roles( [ 1 => 'subscriber', 9 => 'editor' ] );
		$user = $this->user();

		$GLOBALS['__wp_current_blog'] = 9;
		apply_mapped_roles( $user, self::NO_MATCH );
		$this->assertSame( [ 'author' ], $user->roles_on( 3 ), 'network field' );

		putenv( 'VIP_SAML_DEFAULT_ROLE=contributor' );
		$GLOBALS['__wp_user_meta'] = [];
		apply_mapped_roles( $user, self::NO_MATCH );
		$this->assertSame( [ 'contributor' ], $user->roles_on( 3 ), 'VIP_SAML_DEFAULT_ROLE' );
	}

	// --- the read: no blog switch on the sign-in path ----------------------

	public function test_a_subsite_sign_in_costs_no_more_switches_than_a_main_site_sign_in_once_mirrored(): void {
		$this->network_mode();
		$this->default_roles( [ 1 => 'subscriber', 9 => 'editor' ] );
		$GLOBALS['__wp_site_options'][ MAIN_DEFAULT_ROLE_OPTION ] = 'subscriber';
		$switches = [];

		foreach ( [ 1, 9 ] as $completing ) {
			$GLOBALS['__wp_user_meta']    = [];
			$GLOBALS['__wp_current_blog'] = $completing;
			$GLOBALS['__wp_switch_count'] = 0;

			apply_mapped_roles( $this->user(), self::NO_MATCH );
			$switches[ $completing ] = $GLOBALS['__wp_switch_count'];
		}

		$this->assertSame( $switches[1], $switches[9], 'the fallback read adds no switch of its own' );
	}

	public function test_default_role_start_itself_switches_nowhere_with_a_mirror(): void {
		$this->network_mode();
		$this->default_roles( [ 1 => 'subscriber', 9 => 'editor' ] );
		$GLOBALS['__wp_site_options'][ MAIN_DEFAULT_ROLE_OPTION ] = 'subscriber';
		$GLOBALS['__wp_current_blog']                             = 9;

		$this->assertSame( 'subscriber', default_role_start() );
		$this->assertSame( 0, $GLOBALS['__wp_switch_count'] );
	}

	public function test_a_network_with_no_mirror_pays_one_switch_once_and_fills_it(): void {
		$this->network_mode();
		$this->default_roles( [ 1 => 'subscriber', 9 => 'editor' ] );
		$GLOBALS['__wp_current_blog'] = 9;

		$this->assertSame( 'subscriber', default_role_start() );
		$this->assertSame( 1, $GLOBALS['__wp_switch_count'] );
		$this->assertSame( 'subscriber', $GLOBALS['__wp_site_options'][ MAIN_DEFAULT_ROLE_OPTION ] );

		$this->assertSame( 'subscriber', default_role_start() );
		$this->assertSame( 1, $GLOBALS['__wp_switch_count'], 'the second read is the mirror' );
	}

	public function test_a_changed_main_default_role_reaches_the_mirror(): void {
		$this->network_mode();
		$this->default_roles( [ 1 => 'subscriber' ] );
		default_role_start();

		$this->default_roles( [ 1 => 'author' ] );
		sync_main_default_role();
		$this->assertSame( 'author', $GLOBALS['__wp_site_options'][ MAIN_DEFAULT_ROLE_OPTION ] );

		// A sub-site's own change never touches it.
		$this->default_roles( [ 9 => 'administrator' ] );
		$GLOBALS['__wp_current_blog'] = 9;
		sync_main_default_role();
		$this->assertSame( 'author', $GLOBALS['__wp_site_options'][ MAIN_DEFAULT_ROLE_OPTION ] );
	}

	public function test_the_sync_is_registered_on_the_default_role_option_hooks(): void {
		\WPVIP\SSO\bootstrap();

		foreach ( [ 'add_option_default_role', 'update_option_default_role', 'delete_option_default_role' ] as $hook ) {
			$this->assertNotFalse( has_action( $hook, 'WPVIP\\SSO\\Users\\sync_main_default_role' ), $hook );
		}
	}

	// --- unchanged outside network mode -----------------------------------

	public function test_per_site_mode_keeps_each_sites_own_default_role(): void {
		$GLOBALS['__wp_options'] = [];
		add_filter( 'wpsimplesaml_network_activated', '__return_false' );

		foreach ( [ 1 => 'subscriber', 9 => 'editor' ] as $blog => $role ) {
			$GLOBALS['__wp_current_blog'] = $blog;
			$this->default_roles( [ $blog => $role ] );

			$this->assertSame( $role, default_role_start(), "site {$blog}" );
		}

		$this->assertArrayNotHasKey( MAIN_DEFAULT_ROLE_OPTION, $GLOBALS['__wp_site_options'] );
		$this->assertSame( 0, $GLOBALS['__wp_switch_count'] );
	}

	public function test_a_single_site_keeps_its_own_default_role(): void {
		$GLOBALS['__wp_is_multisite'] = false;
		add_filter( 'wpsimplesaml_network_activated', '__return_true' );
		$this->default_roles( [ 1 => 'author' ] );

		$this->assertSame( 'author', default_role_start() );
		$this->assertArrayNotHasKey( MAIN_DEFAULT_ROLE_OPTION, $GLOBALS['__wp_site_options'] );
	}

	// --- VAL-01 -----------------------------------------------------------

	public function test_a_default_role_option_of_superadmin_never_grants_super_admin(): void {
		$this->network_mode();
		$this->default_roles( [ 1 => 'subscriber', 9 => 'superadmin' ] );

		foreach ( [ 1, 9 ] as $completing ) {
			$GLOBALS['__wp_user_meta']    = [];
			$GLOBALS['__wp_super_admins'] = [];
			$user                         = $this->user();

			$GLOBALS['__wp_current_blog'] = $completing;
			apply_mapped_roles( $user, self::NO_MATCH );
			$GLOBALS['__wp_current_blog'] = 1;

			$this->assertFalse( is_super_admin( 42 ), "completing on site {$completing}" );
		}
	}

	public function test_a_main_site_default_role_of_superadmin_grants_nothing(): void {
		$this->network_mode();
		$this->default_roles( [ 1 => 'superadmin', 9 => 'subscriber' ] );
		$user = $this->user();

		apply_mapped_roles( $user, self::NO_MATCH );

		$this->assertFalse( is_super_admin( 42 ) );
		$this->assertSame( [], $user->roles_on( 2 ), 'and no role is invented' );
	}

	public function test_the_network_default_role_field_never_grants_super_admin(): void {
		$this->network_mode( [ 'default_role' => ' SuperAdmin ' ] );
		$this->default_roles( [ 1 => 'subscriber' ] );
		$user = $this->user();

		apply_mapped_roles( $user, self::NO_MATCH );

		$this->assertFalse( is_super_admin( 42 ) );
	}

	public function test_superadmin_in_a_list_fallback_is_dropped_but_the_other_roles_stay(): void {
		$this->assertSame( [ 'editor' ], \WPVIP\SSO\Users\without_superadmin_keyword( [ 'superadmin', 'editor' ] ) );
		$this->assertSame( '', \WPVIP\SSO\Users\without_superadmin_keyword( 'superadmin' ) );
		$this->assertSame( 'editor', \WPVIP\SSO\Users\without_superadmin_keyword( 'editor' ) );
	}

	public function test_only_the_operators_setting_or_a_network_mapping_can_grant_super_admin(): void {
		$this->network_mode();
		$this->default_roles( [ 1 => 'subscriber' ] );
		putenv( 'VIP_SAML_DEFAULT_ROLE=superadmin' );

		apply_mapped_roles( $this->user(), self::NO_MATCH );
		$this->assertTrue( is_super_admin( 42 ), 'VIP_SAML_DEFAULT_ROLE is the operator' );

		putenv( 'VIP_SAML_DEFAULT_ROLE' );
		$GLOBALS['__wp_super_admins'] = [];
		$GLOBALS['__wp_user_meta']    = [];
		$GLOBALS['__wp_site_options'][ \WPVIP\SSO\OPTION_NAME ]['role_map'] = [ 'Owners' => [ 'network' => [ 'superadmin' ] ] ];

		apply_mapped_roles( $this->user(), [ 'groups' => [ 'Owners' ] ] );
		$this->assertTrue( is_super_admin( 42 ), 'an explicit network mapping' );
	}
}
