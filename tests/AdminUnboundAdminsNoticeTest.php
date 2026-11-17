<?php
/**
 * PA-vip-sso-154: the settings screen says when administrator-level accounts
 * are not bound and so cannot sign in with SSO.
 *
 * The notice is a count read from Identity\binding_census(), the same read the
 * preflight identity_binding check uses. It shows only on the screen that
 * carries the VIP SSO section, only to someone who may change the settings,
 * only while binding is strict and SSO is configured, and never names an
 * account.
 */

use PHPUnit\Framework\TestCase;

use function WPVIP\SSO\Admin\unbound_admins_notice;
use function WPVIP\SSO\Identity\binding_census;
use function WPVIP\SSO\Identity\reset_request_state;
use function WPVIP\SSO\Identity\write_binding;
use function WPVIP\SSO\Preflight\check_identity_binding;
use function WPVIP\SSO\Security\name_id_hash;

// Core functions the notice calls that the shared harness does not define.
if ( ! function_exists( 'current_user_can' ) ) {
	function current_user_can( $cap ) {
		return in_array( $cap, $GLOBALS['__wp_user_caps'] ?? [], true );
	}
}

if ( ! function_exists( 'get_current_screen' ) ) {
	function get_current_screen() {
		return $GLOBALS['__current_screen'] ?? null;
	}
}

if ( ! function_exists( '_n' ) ) {
	function _n( $single, $plural, $number, $domain = 'default' ) {
		return 1 === (int) $number ? $single : $plural;
	}
}

if ( ! function_exists( 'number_format_i18n' ) ) {
	function number_format_i18n( $number ) {
		return number_format( (float) $number );
	}
}

require_once dirname( __DIR__ ) . '/src/admin.php';

class AdminUnboundAdminsNoticeTest extends TestCase {

	private const ENV = 'VIP_SAML_IDENTITY_BINDING';

	/** @var string */
	private $log_file = '';

	/** @var string|false */
	private $previous_log = false;

	/** @var mixed */
	private static $default_roles;

	public static function setUpBeforeClass(): void {
		self::$default_roles = $GLOBALS['__wp_roles'];
	}

	protected function setUp(): void {
		// Vendor php-saml deprecations on newer PHP, as NetworkSettingsEmptyTest.
		error_reporting( error_reporting() & ~E_DEPRECATED );

		// The binds write audit lines; keep them out of the test output.
		$this->log_file     = (string) tempnam( sys_get_temp_dir(), 'vip-sso-log' );
		$this->previous_log = ini_set( 'error_log', $this->log_file );

		$this->reset_state();

		// SSO is configured: any non-empty config, which is all preflight's
		// no-config skip looks at.
		add_filter(
			'wpsimplesaml_config',
			static function () {
				return [ 'idp' => [ 'entityId' => 'https://idp.example.test/' ] ];
			}
		);

		$GLOBALS['__wp_user_caps'] = [ 'manage_options' ];
		$GLOBALS['__current_screen'] = (object) [ 'id' => 'options-general' ];
	}

	protected function tearDown(): void {
		$this->reset_state();
		ini_set( 'error_log', (string) $this->previous_log );

		if ( $this->log_file && file_exists( $this->log_file ) ) {
			unlink( $this->log_file );
		}
	}

	private function reset_state(): void {
		foreach ( [ self::ENV, 'VIP_SAML_KILL_SWITCH', 'VIP_SAML_NETWORK_MODE' ] as $name ) {
			putenv( $name );
			unset( $_ENV[ $name ] );
		}

		$GLOBALS['__vip_env']             = [];
		$GLOBALS['__wp_filters']          = [];
		$GLOBALS['__wp_options']          = [];
		$GLOBALS['__wp_site_options']     = [];
		$GLOBALS['__wp_current_blog']     = 1;
		$GLOBALS['__wp_users']            = [];
		$GLOBALS['__wp_user_meta']        = [];
		$GLOBALS['__wp_super_admins']     = [];
		$GLOBALS['__wp_is_multisite']     = false;
		$GLOBALS['__wp_write_calls']      = [];
		$GLOBALS['__wp_user_queries']     = [];
		$GLOBALS['__wp_meta_cache_calls'] = [];
		$GLOBALS['__wp_user_caps']        = [];
		$GLOBALS['__wp_roles']            = self::$default_roles ?: $GLOBALS['__wp_roles'];
		$GLOBALS['__current_screen']      = null;
		$GLOBALS['__wp_sites']            = [];
		$GLOBALS['__wp_transients']       = [];
		$GLOBALS['__wp_transient_ttls']   = [];
		$GLOBALS['__wp_site_transients']  = [];
		$GLOBALS['wpdb']->reset();
		unset( $GLOBALS['wp_filter'] );
		reset_request_state();
	}

	private function user( int $id, string $login, array $roles = [ 'administrator' ] ): WP_User {
		$email                           = $login . '@example.test';
		$user                            = new WP_User( $id, $email );
		$user->roles                     = $roles;
		$user->user_login                = $login;
		$GLOBALS['__wp_users'][ $email ] = $user;

		return $user;
	}

	private function bind( int $id ): void {
		$this->assertTrue( write_binding( $id, name_id_hash( 'name-id-' . $id, 'urn:oasis:names:tc:SAML:2.0:nameid-format:persistent' ), 'operator' ) );
	}

	private function network_mode(): void {
		$GLOBALS['__wp_is_multisite']  = true;
		$GLOBALS['__wp_user_caps']     = [ 'manage_network_options' ];
		$GLOBALS['__current_screen']   = (object) [ 'id' => 'settings-network' ];
		add_filter( 'wpsimplesaml_network_activated', '__return_true' );
	}

	private function notice(): string {
		ob_start();
		unbound_admins_notice();

		return (string) ob_get_clean();
	}

	public function test_it_is_hooked_on_the_site_and_network_admin_notices(): void {
		\WPVIP\SSO\Admin\admin_bootstrap();

		$callback = 'WPVIP\\SSO\\Admin\\unbound_admins_notice';

		$this->assertNotFalse( has_filter( 'admin_notices', $callback ) );
		$this->assertNotFalse( has_filter( 'network_admin_notices', $callback ) );
	}

	public function test_an_unbound_administrator_gets_a_warning_with_the_count_the_commands_and_a_plain_text_guide_reference(): void {
		$this->user( 1, 'alpha' );
		$this->user( 2, 'bravo' );
		$this->user( 3, 'charlie', [ 'editor' ] );

		$html = $this->notice();

		$this->assertStringContainsString( 'class="notice notice-warning"', $html, 'WordPress admin notice styles' );
		$this->assertStringContainsString( 'role="region"', $html );
		$this->assertMatchesRegularExpression( '/aria-labelledby="(vip-sso-unbound-admins-title)".*<p id="\1">/s', $html, 'the region is named by its own sentence' );
		$this->assertStringContainsString( '<strong>Warning:</strong>', $html, 'the severity is text, not color alone' );
		$this->assertStringContainsString( '2 administrator-level accounts cannot sign in with SSO until an operator binds them.', $html );
		$this->assertStringContainsString( '<code>wp vip-sso bind &lt;user&gt; --next-sign-in</code>', $html );
		$this->assertStringContainsString( '<code>wp vip-sso bind &lt;user&gt; --name-id=&lt;value&gt;</code>', $html );
		$this->assertStringContainsString( '<p>Read "Bind existing administrators before enabling SSO" in the VIP SSO roll-out guide (docs/guides/roll-out.md).</p>', $html );
		$this->assertStringNotContainsString( '<a ', $html, 'the plugin has no published docs URL, so the guide is named, not linked' );
		$this->assertStringNotContainsString( 'href=', $html );
		$this->assertFalse( defined( 'WPVIP\\SSO\\Admin\\ROLL_OUT_GUIDE_URL' ), 'no invented docs URL' );
	}

	public function test_one_account_reads_in_the_singular(): void {
		$this->user( 1, 'alpha' );

		$html = $this->notice();

		$this->assertStringContainsString( '1 administrator-level account cannot sign in with SSO until an operator binds it.', $html );
		$this->assertStringNotContainsString( 'accounts cannot', $html );
	}

	public function test_the_notice_carries_no_login_email_or_id(): void {
		$this->user( 4242, 'secret-login' );
		$this->user( 7, '<script>x</script>' );

		$html = $this->notice();

		$this->assertStringNotContainsString( 'secret-login', $html );
		$this->assertStringNotContainsString( 'example.test', $html );
		$this->assertStringNotContainsString( '4242', $html );
		$this->assertStringNotContainsString( '<script>', $html );
		$this->assertStringContainsString( '2 administrator-level accounts', $html );
	}

	public function test_bound_and_approved_accounts_are_not_counted(): void {
		$this->user( 1, 'alpha' );
		$this->user( 2, 'bravo' );
		$this->user( 3, 'charlie' );
		$this->bind( 1 );
		$GLOBALS['__wp_user_meta'][2]['_vip_saml_bind_next'] = time() + 600; // approved for the next sign-in

		$this->assertStringContainsString( '1 administrator-level account cannot', $this->notice() );
	}

	public function test_it_is_gone_when_every_administrator_is_bound_or_approved(): void {
		$this->user( 1, 'alpha' );
		$this->user( 2, 'bravo' );
		$this->bind( 1 );
		$GLOBALS['__wp_user_meta'][2]['_vip_saml_bind_next'] = time() + 600;

		$this->assertSame( '', $this->notice() );
	}

	public function test_it_is_gone_when_there_are_no_administrators(): void {
		$this->user( 3, 'charlie', [ 'editor' ] );

		$this->assertSame( '', $this->notice() );
	}

	public function test_it_is_gone_after_a_bind(): void {
		$this->user( 1, 'alpha' );

		$this->assertNotSame( '', $this->notice() );

		$this->bind( 1 );
		reset_request_state();

		$this->assertSame( '', $this->notice() );
	}

	/**
	 * @dataProvider relaxed_modes
	 */
	public function test_it_is_gone_unless_binding_is_strict( string $mode ): void {
		$this->user( 1, 'alpha' );
		putenv( self::ENV . '=' . $mode );

		$this->assertSame( '', $this->notice() );

		putenv( self::ENV . '=strict' );
		reset_request_state();

		$this->assertNotSame( '', $this->notice(), 'explicit strict shows it' );
	}

	public static function relaxed_modes(): array {
		return [
			'first-login' => [ 'first-login' ],
			'off'         => [ 'off' ],
		];
	}

	public function test_it_is_gone_when_sso_is_not_configured(): void {
		$GLOBALS['__wp_filters'] = [];
		$this->user( 1, 'alpha' );

		$this->assertSame( '', $this->notice() );
		$this->assertSame( [], $GLOBALS['__wp_user_queries'], 'no account query runs without a config' );
	}

	public function test_it_is_gone_while_the_kill_switch_is_on(): void {
		$this->user( 1, 'alpha' );
		putenv( 'VIP_SAML_KILL_SWITCH=1' );

		$this->assertSame( '', $this->notice() );
	}

	public function test_a_user_who_cannot_manage_the_settings_sees_nothing_and_costs_no_query(): void {
		$this->user( 1, 'alpha' );
		$GLOBALS['__wp_user_caps'] = [ 'edit_posts' ];

		$this->assertSame( '', $this->notice() );
		$this->assertSame( [], $GLOBALS['__wp_user_queries'] );
	}

	/**
	 * @dataProvider other_screens
	 */
	public function test_it_shows_only_on_the_screen_that_carries_the_section( ?string $screen ): void {
		$this->user( 1, 'alpha' );
		$GLOBALS['__current_screen'] = null === $screen ? null : (object) [ 'id' => $screen ];

		$this->assertSame( '', $this->notice() );
		$this->assertSame( [], $GLOBALS['__wp_user_queries'], 'other screens cost no query' );
	}

	public static function other_screens(): array {
		return [
			'dashboard'          => [ 'dashboard' ],
			'users'              => [ 'users' ],
			'plugins'            => [ 'plugins' ],
			'settings-network on a site that is not in network mode' => [ 'settings-network' ],
			'no screen'          => [ null ],
		];
	}

	public function test_network_mode_shows_it_on_network_settings_to_a_network_manager(): void {
		$this->network_mode();
		$this->user( 1, 'alpha' );

		$this->assertStringContainsString( '1 administrator-level account across this network cannot sign in with SSO until an operator binds it.', $this->notice() );
	}

	// --- red-team 0.12.1 PR-02: the count is what sign-in refuses -----------

	/** An unbound account whose only administrator role is on another site of the network. */
	private function other_site_admin( int $id, int $site, string $role = 'administrator' ): WP_User {
		$user = $this->user( $id, 'site' . $site . 'admin' . $id, [] );

		$GLOBALS['__wp_user_meta'][ $id ][ "wp_{$site}_capabilities" ] = [ $role => true ];

		return $user;
	}

	public function test_network_mode_counts_the_administrators_of_every_site_and_says_so(): void {
		$this->network_mode();
		$accounts = [
			2  => $this->user( 2, 'mainadmin' ),
			21 => $this->other_site_admin( 21, 5 ),
			22 => $this->other_site_admin( 22, 6 ),
			23 => $this->other_site_admin( 23, 7 ),
		];
		$this->user( 30, 'editorhere', [ 'editor' ] );
		$GLOBALS['__wp_user_meta'][30]['wp_5_capabilities'] = [ 'editor' => true ];

		foreach ( $accounts as $id => $account ) {
			$this->assertTrue( \WPVIP\SSO\Identity\is_privileged( $account ), "sign-in treats account {$id} as administrator-level" );
		}

		$census = binding_census();

		$this->assertSame( [ 2, 21, 22, 23 ], $census['unbound'], 'every account sign-in refuses, and only those' );
		$this->assertSame( 'network', $census['accounts']['scope'] );
		$this->assertFalse( $census['accounts']['truncated'] );
		$this->assertStringContainsString( '4 administrator-level accounts across this network cannot sign in with SSO until an operator binds them.', $this->notice() );

		$check = check_identity_binding( [ 'idp' => [ 'entityId' => 'https://idp.example.test/' ] ] );
		$this->assertSame( 4, $check['detail']['unbound_count'], 'preflight counts the same accounts' );
		$this->assertSame( 'network', $check['detail']['scope'] );
	}

	public function test_network_mode_counts_an_administrator_of_several_sites_once_and_drops_bound_ones(): void {
		$this->network_mode();
		$this->other_site_admin( 21, 5 );
		$GLOBALS['__wp_user_meta'][21]['wp_6_capabilities'] = [ 'administrator' => true ];
		$this->other_site_admin( 22, 6 );
		$this->bind( 22 );

		$census = binding_census();

		$this->assertSame( [ 21, 22 ], $census['accounts']['ids'] );
		$this->assertSame( 2, $census['accounts']['total'] );
		$this->assertSame( [ 21 ], $census['unbound'] );
	}

	public function test_the_network_wide_count_is_bounded_and_says_when_it_is_truncated(): void {
		$this->network_mode();

		foreach ( [ 21, 22, 23, 24, 25 ] as $id ) {
			$this->other_site_admin( $id, 5 );
		}

		$census = binding_census( 2 );

		$this->assertCount( 2, $census['accounts']['ids'], 'at most the cap is loaded' );
		$this->assertSame( [], array_diff( $census['accounts']['ids'], [ 21, 22, 23, 24, 25 ] ) );
		$this->assertTrue( $census['accounts']['more'], 'more exist than were read' );
		$this->assertSame( 2, $census['accounts']['total'], 'the number read: past the cap the network count says "more", it does not count (V3-03)' );
		$this->assertTrue( $census['accounts']['truncated'] );
		$this->assertCount( 1, $GLOBALS['wpdb']->queries, 'and no second statement' );

		$GLOBALS['wpdb']->reset();
		$check = check_identity_binding( [ 'idp' => [ 'entityId' => 'https://idp.example.test/' ] ], 2 );

		$this->assertSame( 'warn', $check['status'] );
		$this->assertTrue( $check['detail']['truncated'] );
		$this->assertTrue( $check['detail']['more_accounts'] );
		$this->assertStringContainsString( 'More administrator-level accounts may exist on the sites examined than the 2 that were read; wp vip-sso bindings lists what it can reach.', $check['message'] );
		$this->assertStringNotContainsString( 'Only 2 of 2', $check['message'] );
		$this->assertStringNotContainsString( 'could not be read', $check['message'], 'the read worked; it stopped at its cap' );
	}

	public function test_a_count_that_reached_every_account_has_no_more_flag_in_preflight(): void {
		$this->network_mode();
		$this->other_site_admin( 21, 5 );

		$census = binding_census();
		$check  = check_identity_binding( [ 'idp' => [ 'entityId' => 'https://idp.example.test/' ] ] );

		$this->assertFalse( $census['accounts']['more'] );
		$this->assertArrayNotHasKey( 'more_accounts', $check['detail'], 'the report is unchanged when nothing was cut' );
	}

	public function test_the_network_wide_count_is_one_store_statement_one_super_admin_query_and_no_site_switch(): void {
		$this->network_mode();
		$this->other_site_admin( 21, 5 );
		$this->user( 9, 'root', [] );
		$GLOBALS['__wp_super_admins'][9] = true;
		$GLOBALS['__wp_switch_count']    = 0;

		$census = binding_census();

		$this->assertSame( [ 9, 21 ], $census['unbound'], 'a Super Admin with no role anywhere is counted too' );

		$statements = $GLOBALS['wpdb']->queries;
		$this->assertCount( 1, $statements, 'one statement for every site' );
		$this->assertStringStartsWith( "SELECT user_id FROM `wp_usermeta` FORCE INDEX (meta_key) WHERE meta_key IN ('wp_capabilities', 'wp_5_capabilities', ", $statements[0], 'exact capabilities keys of the network\'s sites, read through the meta_key index, which the statement names' );
		$this->assertStringNotContainsString( 'meta_key LIKE', $statements[0] );
		$this->assertStringNotContainsString( 'meta_key REGEXP', $statements[0] );
		$this->assertStringEndsWith( "b:1;' LIMIT " . ( \WPVIP\SSO\Identity\MAX_EXAMINED + 1 ), $statements[0], 'capped, one more row to see whether more exist; no ORDER BY' );

		$this->assertCount( 1, $GLOBALS['__wp_user_queries'], 'no WP_User_Query for the roles; one for the Super Admins' );
		$this->assertFalse( $GLOBALS['__wp_user_queries'][0]['count_total'], 'the Super Admin query reads no FOUND_ROWS()' );
		$this->assertSame( 0, $GLOBALS['__wp_user_queries'][0]['blog_id'], 'nor is it scoped to members of the current site' );
		$this->assertSame( 0, $GLOBALS['__wp_switch_count'], 'no switch_to_blog()' );
	}

	public function test_a_network_with_more_sites_than_the_cap_is_truncated_and_says_so(): void {
		$this->network_mode();
		$cap                   = \WPVIP\SSO\Store\ROLE_HOLDER_SITES;
		$GLOBALS['__wp_sites'] = range( 1, $cap + 3 );
		$this->other_site_admin( 21, 5 );
		$this->other_site_admin( 22, $cap + 2 ); // past the cap: not examined

		$census = binding_census();

		$this->assertSame( [ 21 ], $census['unbound'], 'only the examined sites are counted' );
		$this->assertTrue( $census['accounts']['sites_truncated'] );
		$this->assertTrue( $census['accounts']['truncated'], 'and the count is marked truncated' );
		$this->assertStringNotContainsString( "'wp_" . ( $cap + 1 ) . "_capabilities'", $GLOBALS['wpdb']->queries[0], 'the statement is bounded to the cap' );

		$html = $this->notice();
		$this->assertStringContainsString( '1 administrator-level account across this network cannot', $html );
		$this->assertStringContainsString( '<p>This network has more sites than the first ' . $cap . ' that were examined, so administrator-level accounts of the other sites are not counted.</p>', $html );

		$check = check_identity_binding( [ 'idp' => [ 'entityId' => 'https://idp.example.test/' ] ] );
		$this->assertSame( 'warn', $check['status'] );
		$this->assertTrue( $check['detail']['sites_truncated'] );
		$this->assertTrue( $check['detail']['truncated'] );
		$this->assertStringContainsString( 'This network has more sites than the first ' . $cap . ' that were examined, so administrator-level accounts of the other sites are not counted.', $check['message'] );
		$this->assertStringNotContainsString( 'Only 1 of 1', $check['message'] );
	}

	public function test_a_network_at_the_cap_is_not_truncated(): void {
		$this->network_mode();
		$GLOBALS['__wp_sites'] = range( 1, \WPVIP\SSO\Store\ROLE_HOLDER_SITES );
		$this->other_site_admin( 21, \WPVIP\SSO\Store\ROLE_HOLDER_SITES );

		$census = binding_census();

		$this->assertSame( [ 21 ], $census['unbound'], 'the last site within the cap is examined' );
		$this->assertFalse( $census['accounts']['sites_truncated'] );
		$this->assertFalse( $census['accounts']['truncated'] );
	}

	public function test_a_failed_network_read_is_never_a_clean_zero(): void {
		$this->network_mode();
		$this->user( 2, 'mainadmin' );
		$this->other_site_admin( 21, 5 );
		$GLOBALS['wpdb']->fault       = 'false';
		$GLOBALS['wpdb']->fault_match = '/^SELECT user_id FROM `wp_usermeta` FORCE INDEX/';

		$census = binding_census();

		$this->assertSame( [ 2 ], $census['unbound'], 'the current site is still counted, through WP_User_Query' );
		$this->assertSame( 'site', $census['accounts']['scope'] );
		$this->assertTrue( $census['accounts']['truncated'], 'and the count says it is incomplete' );
		$this->assertStringContainsString( 'More administrator-level accounts may exist than were examined.', $this->notice() );

		$check = check_identity_binding( [ 'idp' => [ 'entityId' => 'https://idp.example.test/' ] ] );
		$this->assertStringContainsString( 'The administrator-level accounts of the network could not be read', $check['message'] );
	}

	public function test_per_site_mode_on_a_multisite_still_counts_the_current_site_and_its_wording_is_unchanged(): void {
		$GLOBALS['__wp_is_multisite'] = true;
		add_filter( 'wpsimplesaml_network_activated', '__return_false' );
		$this->user( 2, 'siteadmin' );
		$this->other_site_admin( 21, 5 );

		$census = binding_census();

		$this->assertSame( [ 2 ], $census['unbound'] );
		$this->assertSame( 'site', $census['accounts']['scope'] );
		$this->assertSame( [ 'administrator' ], $GLOBALS['__wp_user_queries'][0]['role__in'] );

		$html = $this->notice();
		$this->assertStringContainsString( '1 administrator-level account cannot sign in with SSO until an operator binds it.', $html );
		$this->assertStringNotContainsString( 'across this network', $html );
	}

	public function test_network_mode_needs_the_network_capability_and_not_a_site_one(): void {
		$this->network_mode();
		$this->user( 1, 'alpha' );
		$GLOBALS['__wp_user_caps'] = [ 'manage_options' ];

		$this->assertSame( '', $this->notice() );
	}

	public function test_network_mode_keeps_it_off_the_site_general_screen_that_has_no_section(): void {
		$this->network_mode();
		$this->user( 1, 'alpha' );
		$GLOBALS['__current_screen'] = (object) [ 'id' => 'options-general' ];

		$this->assertSame( '', $this->notice() );
	}

	public function test_a_super_admin_without_an_administrator_role_is_counted(): void {
		$this->network_mode();
		$this->user( 1, 'alpha' );
		$this->user( 9, 'rootuser', [] );
		$GLOBALS['__wp_super_admins'][9] = true;

		$this->assertStringContainsString( '2 administrator-level accounts', $this->notice() );
	}

	public function test_the_count_is_the_one_preflight_reports(): void {
		$this->user( 1, 'alpha' );
		$this->user( 2, 'bravo' );
		$this->user( 3, 'charlie' );
		$this->user( 4, 'delta' );
		$this->bind( 1 );
		$GLOBALS['__wp_user_meta'][2]['_vip_saml_bind_next'] = time() + 600;

		$check = check_identity_binding( [ 'idp' => [ 'entityId' => 'https://idp.example.test/' ] ] );

		$this->assertSame( 2, $check['detail']['unbound_count'] );
		$this->assertStringContainsString( '2 administrator-level accounts', $this->notice() );
		$this->assertSame( $check['detail']['unbound_ids'], binding_census()['unbound'], 'the same accounts, from the one shared read' );
	}

	public function test_the_count_costs_the_preflight_queries_and_no_more(): void {
		$this->user( 1, 'alpha' );
		$this->user( 2, 'bravo' );

		$GLOBALS['__wp_user_queries']     = [];
		$GLOBALS['__wp_meta_cache_calls'] = [];

		$this->notice();

		$this->assertCount( 1, $GLOBALS['__wp_user_queries'], 'single site: one capped role query' );
		$this->assertCount( 1, $GLOBALS['__wp_meta_cache_calls'], 'one usermeta read for up to 500 accounts' );

		$check_queries = [ count( $GLOBALS['__wp_user_queries'] ), count( $GLOBALS['__wp_meta_cache_calls'] ) ];

		$GLOBALS['__wp_user_queries']     = [];
		$GLOBALS['__wp_meta_cache_calls'] = [];
		reset_request_state();

		check_identity_binding( [ 'idp' => [ 'entityId' => 'https://idp.example.test/' ] ] );

		$this->assertSame( $check_queries, [ count( $GLOBALS['__wp_user_queries'] ), count( $GLOBALS['__wp_meta_cache_calls'] ) ], 'the notice makes the queries preflight makes' );
	}

	public function test_a_multisite_main_site_adds_only_the_super_admin_query(): void {
		$this->network_mode();
		$this->user( 1, 'alpha' );
		$this->user( 9, 'rootuser', [] );
		$GLOBALS['__wp_super_admins'][9] = true;
		$GLOBALS['__wp_user_queries']    = [];

		$this->notice();

		$this->assertCount( 1, $GLOBALS['wpdb']->queries, 'the role read: one store statement over the network\'s capabilities keys' );
		$this->assertCount( 1, $GLOBALS['__wp_user_queries'], 'plus the Super Admin login query' );
		$this->assertCount( 1, $GLOBALS['__wp_meta_cache_calls'] );
	}

	public function test_the_count_is_read_in_chunks_of_500_and_flags_a_truncated_read(): void {
		for ( $i = 1; $i <= 3; $i++ ) {
			$this->user( $i, 'admin' . $i );
		}

		$census = binding_census( 2 );

		$this->assertTrue( $census['accounts']['truncated'] );
		$this->assertSame( [ 1, 2 ], $census['unbound'], 'only the examined accounts are counted' );
	}

	/**
	 * The page view writes one thing, the short cache of its own count (a
	 * transient; verify 0.12.1 r3 V3-03), and only when it had to count. No
	 * meta, no option of the plugin's, no audit line.
	 */
	public function test_a_notice_page_view_writes_only_its_cached_count_and_only_once(): void {
		$this->user( 1, 'alpha' );
		$GLOBALS['__wp_write_calls'] = [];

		$this->notice();

		$this->assertSame( [ 'set_transient' ], $GLOBALS['__wp_write_calls'], 'the cached count, and no meta, option or log write' );

		$GLOBALS['__wp_write_calls'] = [];
		$this->notice();

		$this->assertSame( [], $GLOBALS['__wp_write_calls'], 'a later view inside the cache lifetime writes nothing' );
	}

	// --- verify 0.12.1 r3 V3-03: the notice reads the census through a short cache ---

	private const CACHE_KEY = 'vip_sso_unbound_admins';

	/** Census statements since the last reset: WP_User_Query calls, store statements, usermeta reads. */
	private function census_cost(): array {
		return [ count( $GLOBALS['__wp_user_queries'] ), count( $GLOBALS['wpdb']->queries ), count( $GLOBALS['__wp_meta_cache_calls'] ) ];
	}

	private function reset_cost(): void {
		$GLOBALS['__wp_user_queries']     = [];
		$GLOBALS['__wp_meta_cache_calls'] = [];
		$GLOBALS['wpdb']->reset();
		reset_request_state();
	}

	public function test_a_cache_miss_counts_once_and_stores_the_count_for_five_minutes(): void {
		$this->user( 1, 'alpha' );
		$this->user( 2, 'bravo' );

		$this->assertFalse( get_transient( self::CACHE_KEY ), 'nothing cached yet' );

		$html = $this->notice();

		$this->assertStringContainsString( '2 administrator-level accounts cannot', $html );
		$this->assertSame( [ 1, 0, 1 ], $this->census_cost(), 'a miss runs the census: one role query, one usermeta read' );
		$this->assertSame(
			[ 'count' => 2, 'scope' => 'site', 'sites_truncated' => false, 'accounts_truncated' => false ],
			get_transient( self::CACHE_KEY )
		);
		$this->assertSame( 300, \WPVIP\SSO\Identity\CENSUS_NOTICE_TTL );
		$this->assertSame( 300, $GLOBALS['__wp_transient_ttls'][ self::CACHE_KEY ], 'five minutes' );
		$this->assertSame( [], $GLOBALS['__wp_site_transients'], 'a single site keeps it in its own transient' );
	}

	public function test_a_cache_hit_runs_no_census_statement_and_shows_the_same_notice(): void {
		$this->user( 1, 'alpha' );
		$this->user( 2, 'bravo' );

		$first = $this->notice();
		$this->reset_cost();

		$second = $this->notice();

		$this->assertSame( $first, $second );
		$this->assertSame( [ 0, 0, 0 ], $this->census_cost(), 'a hit: no role query, no store statement, no usermeta read' );
	}

	public function test_network_settings_caches_in_a_site_transient_and_a_hit_runs_no_census_statement(): void {
		$this->network_mode();
		$this->user( 2, 'mainadmin' );
		$this->other_site_admin( 21, 5 );
		$this->user( 9, 'root', [] );
		$GLOBALS['__wp_super_admins'][9] = true;

		$first = $this->notice();

		$this->assertStringContainsString( '3 administrator-level accounts across this network cannot', $first );
		$this->assertSame( [ 1, 1, 1 ], $this->census_cost(), 'first load: one census (Super Admin query, one store statement, one usermeta read)' );
		$this->assertSame(
			[ 'count' => 3, 'scope' => 'network', 'sites_truncated' => false, 'accounts_truncated' => false ],
			get_site_transient( self::CACHE_KEY )
		);
		$this->assertSame( 300, $GLOBALS['__wp_site_transients'][ self::CACHE_KEY ]['ttl'] );
		$this->assertSame( [], $GLOBALS['__wp_transients'], 'one count for the network, not one per site' );

		$this->reset_cost();

		$this->assertSame( $first, $this->notice() );
		$this->assertSame( [ 0, 0, 0 ], $this->census_cost(), 'later loads: 0 census statements' );
	}

	public function test_a_cached_zero_shows_nothing_and_runs_no_census_statement(): void {
		$this->user( 1, 'alpha' );
		$this->bind( 1 );

		$this->assertSame( '', $this->notice() );
		$this->assertSame( 0, get_transient( self::CACHE_KEY )['count'], 'zero is cached too' );

		$this->reset_cost();

		$this->assertSame( '', $this->notice() );
		$this->assertSame( [ 0, 0, 0 ], $this->census_cost() );
	}

	public function test_the_cache_holds_no_account_id_login_or_email(): void {
		$this->network_mode();
		$this->user( 4242, 'secret-login' );
		$this->other_site_admin( 5151, 5 );
		$this->user( 6161, 'rootsecret', [] );
		$GLOBALS['__wp_super_admins'][6161] = true;

		$this->notice();

		$cached = get_site_transient( self::CACHE_KEY );
		$stored = serialize( $GLOBALS['__wp_site_transients'] ) . serialize( $GLOBALS['__wp_transients'] );

		$this->assertSame( [ 'count', 'scope', 'sites_truncated', 'accounts_truncated' ], array_keys( $cached ), 'the count, the scope and the two truncation flags, nothing else' );
		$this->assertSame( 3, $cached['count'] );

		foreach ( [ '4242', '5151', '6161', 'secret-login', 'rootsecret', 'site5admin', 'example.test' ] as $secret ) {
			$this->assertStringNotContainsString( $secret, $stored, "nothing that names an account is stored ({$secret})" );
		}

		foreach ( $cached as $value ) {
			$this->assertTrue( is_int( $value ) || is_bool( $value ) || in_array( $value, [ 'site', 'network' ], true ), 'scalars only: no list of accounts' );
		}
	}

	public function test_a_bind_invalidates_the_cache_so_the_next_load_counts_again(): void {
		$this->user( 1, 'alpha' );
		$this->user( 2, 'bravo' );

		$this->assertStringContainsString( '2 administrator-level accounts cannot', $this->notice() );
		$this->assertIsArray( get_transient( self::CACHE_KEY ) );

		$this->bind( 1 ); // wp vip-sso bind <user> --name-id

		$this->assertFalse( get_transient( self::CACHE_KEY ), 'a binding written deletes the cached count' );

		$this->reset_cost();

		$this->assertStringContainsString( '1 administrator-level account cannot', $this->notice(), 'right on the next load, not five minutes later' );
		$this->assertSame( [ 1, 0, 1 ], $this->census_cost(), 'which counted again' );
	}

	public function test_an_approval_invalidates_the_cache(): void {
		$this->user( 1, 'alpha' );
		$this->user( 2, 'bravo' );
		$this->notice();

		\WPVIP\SSO\Identity\approve_next_sign_in( 2, 15 ); // wp vip-sso bind <user> --next-sign-in

		$this->assertFalse( get_transient( self::CACHE_KEY ) );
		$this->assertStringContainsString( '1 administrator-level account cannot', $this->notice() );
	}

	public function test_an_unbind_invalidates_the_cache(): void {
		$this->user( 1, 'alpha' );
		$this->user( 2, 'bravo' );
		$this->bind( 1 );
		$this->assertStringContainsString( '1 administrator-level account cannot', $this->notice() );

		$this->assertTrue( \WPVIP\SSO\Identity\clear_binding( 1 ) ); // wp vip-sso unbind

		$this->assertFalse( get_transient( self::CACHE_KEY ), 'a binding removed deletes the cached count' );
		$this->assertStringContainsString( '2 administrator-level accounts cannot', $this->notice() );
	}

	public function test_withdrawing_an_approval_invalidates_the_cache(): void {
		$this->user( 1, 'alpha' );
		\WPVIP\SSO\Identity\approve_next_sign_in( 1, 15 );
		$this->assertSame( '', $this->notice(), 'approved: not counted' );
		$this->assertSame( 0, get_transient( self::CACHE_KEY )['count'] );

		$this->assertTrue( \WPVIP\SSO\Identity\clear_binding( 1 ), 'the approval is removed' );

		$this->assertFalse( get_transient( self::CACHE_KEY ) );
		$this->assertStringContainsString( '1 administrator-level account cannot', $this->notice() );
	}

	public function test_an_approval_used_up_by_a_sign_in_invalidates_the_cache(): void {
		$this->user( 1, 'alpha' );
		\WPVIP\SSO\Identity\approve_next_sign_in( 1, 15 );
		$this->notice();
		$this->assertIsArray( get_transient( self::CACHE_KEY ) );

		$expired = false;
		$this->assertTrue( \WPVIP\SSO\Identity\claim_approval( 1, $expired ) );

		$this->assertFalse( get_transient( self::CACHE_KEY ) );
	}

	public function test_on_a_network_a_binding_change_clears_the_network_count_and_this_sites(): void {
		$this->network_mode();
		$this->user( 2, 'mainadmin' );
		$this->other_site_admin( 21, 5 );
		$this->notice();
		$GLOBALS['__wp_transients'][ self::CACHE_KEY ] = [ 'count' => 9, 'scope' => 'site', 'sites_truncated' => false, 'accounts_truncated' => false ]; // left from per-site mode

		$this->bind( 21 );

		$this->assertFalse( get_site_transient( self::CACHE_KEY ), 'the network count' );
		$this->assertFalse( get_transient( self::CACHE_KEY ), 'and the current site\'s' );
		$this->assertStringContainsString( '1 administrator-level account across this network cannot', $this->notice() );
	}

	/**
	 * What the cache does not follow: a change that is not a binding. A new
	 * administrator shows when the cache expires, five minutes later at most
	 * (documented in docs/guides/settings.md).
	 */
	public function test_a_new_administrator_shows_when_the_cache_expires_not_before(): void {
		$this->user( 1, 'alpha' );
		$this->assertStringContainsString( '1 administrator-level account cannot', $this->notice() );

		$this->user( 2, 'bravo' );

		$this->assertStringContainsString( '1 administrator-level account cannot', $this->notice(), 'inside the five minutes: the cached count' );

		delete_transient( self::CACHE_KEY ); // the transient expired

		$this->assertStringContainsString( '2 administrator-level accounts cannot', $this->notice() );
	}

	/** @dataProvider malformed_cache_values */
	public function test_a_cached_value_of_another_shape_is_ignored_and_counted_again( $value ): void {
		$this->user( 1, 'alpha' );
		$GLOBALS['__wp_transients'][ self::CACHE_KEY ] = $value;

		$this->assertStringContainsString( '1 administrator-level account cannot', $this->notice() );
		$this->assertSame( [ 'count' => 1, 'scope' => 'site', 'sites_truncated' => false, 'accounts_truncated' => false ], get_transient( self::CACHE_KEY ), 'and replaced by a real count' );
	}

	public static function malformed_cache_values(): array {
		$good = [ 'count' => 7, 'scope' => 'site', 'sites_truncated' => false, 'accounts_truncated' => false ];

		return [
			'a bare number'      => [ 7 ],
			'a string'           => [ '7' ],
			'a count as string'  => [ [ 'count' => '7' ] + $good ],
			'a negative count'   => [ [ 'count' => -1 ] + $good ],
			'an unknown scope'   => [ [ 'scope' => 'everything' ] + $good ],
			'a flag as a number' => [ [ 'sites_truncated' => 1 ] + $good ],
			'a missing key'      => [ array_diff_key( $good, [ 'accounts_truncated' => 1 ] ) ],
			'an extra key'       => [ $good + [ 'ids' => [ 1, 2 ] ] ],
		];
	}

	/**
	 * The cache is written only by a settings screen request from someone
	 * who may change the settings: every earlier return leaves it alone.
	 *
	 * @dataProvider requests_that_must_not_write_the_cache
	 */
	public function test_nothing_is_cached_unless_the_notice_is_shown_to_a_capable_user_on_its_screen( array $caps, ?string $screen ): void {
		$this->user( 1, 'alpha' );
		$GLOBALS['__wp_user_caps']   = $caps;
		$GLOBALS['__current_screen'] = null === $screen ? null : (object) [ 'id' => $screen ];
		$GLOBALS['__wp_write_calls'] = [];

		$this->assertSame( '', $this->notice() );
		$this->assertSame( [], $GLOBALS['__wp_transients'] );
		$this->assertSame( [], $GLOBALS['__wp_site_transients'] );
		$this->assertSame( [], $GLOBALS['__wp_write_calls'] );
		$this->assertSame( [ 0, 0, 0 ], $this->census_cost() );
	}

	public static function requests_that_must_not_write_the_cache(): array {
		return [
			'no capability (an anonymous or front-end request has none)' => [ [], 'options-general' ],
			'an editor on the settings screen'                           => [ [ 'edit_posts' ], 'options-general' ],
			'an administrator on another screen'                         => [ [ 'manage_options' ], 'dashboard' ],
			'no screen at all (not an admin page)'                       => [ [ 'manage_options' ], null ],
		];
	}

	public function test_preflight_never_reads_or_writes_the_cache(): void {
		$this->user( 1, 'alpha' );
		$this->user( 2, 'bravo' );
		$stale = [ 'count' => 0, 'scope' => 'site', 'sites_truncated' => false, 'accounts_truncated' => false ];
		$GLOBALS['__wp_transients'][ self::CACHE_KEY ] = $stale;
		$GLOBALS['__wp_write_calls']                   = [];

		$check = check_identity_binding( [ 'idp' => [ 'entityId' => 'https://idp.example.test/' ] ] );

		$this->assertSame( 2, $check['detail']['unbound_count'], 'counted now, whatever is cached' );
		$this->assertSame( [ 1, 0, 1 ], $this->census_cost() );
		$this->assertSame( $stale, get_transient( self::CACHE_KEY ), 'and the cache is left as it was' );
		$this->assertSame( [], $GLOBALS['__wp_write_calls'] );
	}

	public function test_the_bindings_command_never_reads_or_writes_the_cache(): void {
		$source = (string) file_get_contents( dirname( __DIR__ ) . '/src/class-cli.php' );

		$this->assertStringContainsString( '$accounts = Identity\\admin_level_accounts();', $source, '`wp vip-sso bindings` counts through the uncached read' );

		foreach ( [ 'class-cli.php', 'preflight.php', 'abilities.php' ] as $file ) {
			$code = (string) file_get_contents( dirname( __DIR__ ) . '/src/' . $file );

			$this->assertStringNotContainsString( 'unbound_admins_count', $code, "$file does not go through the notice's cache" );
			$this->assertStringNotContainsString( 'CENSUS_NOTICE_TRANSIENT', $code );
			$this->assertStringNotContainsString( 'get_transient(', $code );
		}

		// And the only writer of the cache is the notice's own helper.
		$writers = [];

		foreach ( glob( dirname( __DIR__ ) . '/src/*.php' ) as $file ) {
			if ( preg_match( '/set_(site_)?transient\(\s*\$key,\s*\$found/', (string) file_get_contents( $file ) ) ) {
				$writers[] = basename( $file );
			}
		}

		$this->assertSame( [ 'admin.php' ], $writers );
	}

	// --- verify 0.12.1 r3 V3-04: both truncation sentences when both are true ---

	public function test_sites_left_out_and_accounts_left_out_are_both_said(): void {
		$this->network_mode();
		$cap                   = \WPVIP\SSO\Store\ROLE_HOLDER_SITES;
		$GLOBALS['__wp_sites'] = range( 1, $cap + 3 );

		foreach ( [ 21, 22, 23 ] as $id ) {
			$this->other_site_admin( $id, 5 );
		}

		// A census that reads fewer accounts than exist AND leaves sites out,
		// as at 25,000 administrators on 201 sites (verify r3, scenario D);
		// here with a cap of 2 so three accounts are enough.
		$found = \WPVIP\SSO\Admin\unbound_admins_count( true, 2 );

		$this->assertSame( [ 'count' => 2, 'scope' => 'network', 'sites_truncated' => true, 'accounts_truncated' => true ], $found );
		$this->assertSame( $found, get_site_transient( self::CACHE_KEY ) );

		$html = $this->notice();

		$this->assertStringContainsString( '<p>This network has more sites than the first ' . $cap . ' that were examined, so administrator-level accounts of the other sites are not counted.</p>', $html );
		$this->assertStringContainsString( '<p>More administrator-level accounts may exist than were examined.</p>', $html, 'no longer dropped when sites are left out too' );
	}

	public function test_the_notice_computes_both_truncation_flags_from_the_census(): void {
		$this->network_mode();
		$cap                   = \WPVIP\SSO\Store\ROLE_HOLDER_SITES;
		$GLOBALS['__wp_sites'] = range( 1, $cap + 3 );
		$this->other_site_admin( 21, 5 );

		$this->notice();
		$this->assertSame( [ 'count' => 1, 'scope' => 'network', 'sites_truncated' => true, 'accounts_truncated' => false ], get_site_transient( self::CACHE_KEY ), 'sites only: one sentence, as before' );
		$html = $this->notice();
		$this->assertStringContainsString( 'This network has more sites than the first', $html );
		$this->assertStringNotContainsString( 'More administrator-level accounts may exist than were examined.', $html );
	}

}
