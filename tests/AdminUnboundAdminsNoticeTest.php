<?php
/**
 * PA-vip-sso-154 and PA-vip-sso-173: the settings screen says when
 * administrator-level accounts are not bound and so cannot sign in with SSO.
 *
 * The notice reads the census snapshot (Census\snapshot()) and counts nothing:
 * no role_holders() statement and no account query on any request (0.14.0
 * plan 3.2). It shows only on the screen that carries the VIP SSO section,
 * only to someone who may change the settings, only while binding is strict
 * and SSO is configured, and never names an account. The live read the CLI
 * uses (Census\count_live()) is covered at the end.
 */

use PHPUnit\Framework\TestCase;

use function WPVIP\SSO\Admin\unbound_admins_notice;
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

	/** Generation tokens in Census\generation()'s form (32 hex characters). */
	private const TOKEN_A = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
	private const TOKEN_B = 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';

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
		$GLOBALS['__wp_cron']             = [];
		$GLOBALS['wpdb']->reset();
		unset( $GLOBALS['wp_filter'] );
		reset_request_state();
	}

	private function user( int $id, string $login, array $roles = [ 'administrator' ] ): WP_User {
		$email                           = $login . '@example.test';
		$user                            = new WP_User( $id, $email );
		$user->roles                     = $roles;
		// The capabilities row WordPress keeps for these roles: the census reads it (0.14.0).
		if ( $roles ) {
			$GLOBALS['__wp_user_meta'][ $id ][ \WPVIP\SSO\Store\capabilities_key( get_current_blog_id() ) ] = array_fill_keys( $roles, true );
		}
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

	/**
	 * Store a census snapshot the way Census writes one: a site option in
	 * network mode, an option otherwise, with the generation token it was
	 * counted under. `stale` moves the token on, as a bump does.
	 */
	private function store_snapshot( array $over = [], bool $stale = false ): void {
		$snapshot = $over + [
			'v'              => 1,
			'unbound'        => 2,
			'total'          => 3,
			'scope'          => 'site',
			'sites_examined' => 1,
			'sites_total'    => 1,
			'complete'       => true,
			'more'           => false,
			'read_error'     => '',
			'computed_at'    => time(),
			'generation'     => self::TOKEN_A,
		];
		$token    = $stale ? self::TOKEN_B : self::TOKEN_A;

		if ( \WPVIP\SSO\Identity\counts_network_wide() ) {
			$GLOBALS['__wp_site_options']['vip_sso_census'] = $snapshot;
		} else {
			$GLOBALS['__wp_options']['vip_sso_census'] = $snapshot;
		}

		// The token is network-wide on any multisite (per-site snapshots go stale together).
		if ( is_multisite() ) {
			$GLOBALS['__wp_site_options']['vip_sso_census_generation'] = $token;
		} else {
			$GLOBALS['__wp_options']['vip_sso_census_generation'] = $token;
		}
	}

	/** Statements the census would run: store statements, account queries, usermeta reads. */
	private function census_cost(): array {
		return [ count( $GLOBALS['wpdb']->queries ), count( $GLOBALS['__wp_user_queries'] ), count( $GLOBALS['__wp_meta_cache_calls'] ) ];
	}

	private function reset_cost(): void {
		$GLOBALS['wpdb']->reset();
		$GLOBALS['__wp_user_queries']     = [];
		$GLOBALS['__wp_meta_cache_calls'] = [];
		$GLOBALS['__wp_write_calls']      = [];
	}

	public function test_it_is_hooked_on_the_site_and_network_admin_notices(): void {
		\WPVIP\SSO\Admin\admin_bootstrap();

		$callback = 'WPVIP\\SSO\\Admin\\unbound_admins_notice';

		$this->assertNotFalse( has_filter( 'admin_notices', $callback ) );
		$this->assertNotFalse( has_filter( 'network_admin_notices', $callback ) );
	}

	public function test_an_unbound_count_gets_a_warning_with_the_count_the_commands_and_a_plain_text_guide_reference(): void {
		$this->store_snapshot( [ 'unbound' => 2 ] );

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
		$this->assertStringNotContainsString( 'Updating', $html, 'a current snapshot is not an update in progress' );
		$this->assertFalse( defined( 'WPVIP\\SSO\\Admin\\ROLL_OUT_GUIDE_URL' ), 'no invented docs URL' );
	}

	public function test_one_account_reads_in_the_singular(): void {
		$this->store_snapshot( [ 'unbound' => 1 ] );

		$html = $this->notice();

		$this->assertStringContainsString( '1 administrator-level account cannot sign in with SSO until an operator binds it.', $html );
		$this->assertStringNotContainsString( 'accounts cannot', $html );
	}

	public function test_the_notice_carries_no_login_email_or_id(): void {
		$this->user( 4242, 'secret-login' );
		$this->user( 7, '<script>x</script>' );
		$this->store_snapshot( [ 'unbound' => 2 ] );

		$html = $this->notice();

		$this->assertStringNotContainsString( 'secret-login', $html );
		$this->assertStringNotContainsString( 'example.test', $html );
		$this->assertStringNotContainsString( '4242', $html );
		$this->assertStringNotContainsString( '<script>', $html );
		$this->assertStringContainsString( '2 administrator-level accounts', $html );
	}

	public function test_it_is_gone_when_the_snapshot_counts_none(): void {
		$this->store_snapshot( [ 'unbound' => 0, 'total' => 5 ] );

		$this->assertSame( '', $this->notice() );
	}

	/**
	 * @dataProvider relaxed_modes
	 */
	public function test_it_is_gone_unless_binding_is_strict( string $mode ): void {
		$this->store_snapshot();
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
		$this->store_snapshot();

		$this->assertSame( '', $this->notice() );
		$this->assertSame( [], $GLOBALS['__wp_cron'], 'and books nothing' );
	}

	public function test_it_is_gone_while_the_kill_switch_is_on(): void {
		$this->store_snapshot();
		putenv( 'VIP_SAML_KILL_SWITCH=1' );

		$this->assertSame( '', $this->notice() );
	}

	public function test_a_user_who_cannot_manage_the_settings_sees_nothing_and_costs_nothing(): void {
		$this->store_snapshot();
		$GLOBALS['__wp_user_caps'] = [ 'edit_posts' ];
		$this->reset_cost();

		$this->assertSame( '', $this->notice() );
		$this->assertSame( [ 0, 0, 0 ], $this->census_cost() );
		$this->assertSame( [], $GLOBALS['__wp_write_calls'] );
		$this->assertSame( [], $GLOBALS['__wp_cron'], 'no capability, no booking' );
	}

	/**
	 * @dataProvider other_screens
	 */
	public function test_it_shows_only_on_the_screen_that_carries_the_section( ?string $screen ): void {
		$GLOBALS['__current_screen'] = null === $screen ? null : (object) [ 'id' => $screen ];
		$this->reset_cost();

		$this->assertSame( '', $this->notice() );
		$this->assertSame( [ 0, 0, 0 ], $this->census_cost() );
		$this->assertSame( [], $GLOBALS['__wp_cron'], 'another screen books nothing' );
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
		$this->store_snapshot( [ 'unbound' => 1, 'scope' => 'network', 'sites_examined' => 9, 'sites_total' => 9 ] );

		$this->assertStringContainsString( '1 administrator-level account across this network cannot sign in with SSO until an operator binds it.', $this->notice() );
	}

	public function test_per_site_mode_on_a_multisite_says_nothing_about_the_network(): void {
		$GLOBALS['__wp_is_multisite'] = true;
		add_filter( 'wpsimplesaml_network_activated', '__return_false' );
		$this->store_snapshot( [ 'unbound' => 1 ] );

		$html = $this->notice();

		$this->assertStringContainsString( '1 administrator-level account cannot sign in with SSO until an operator binds it.', $html );
		$this->assertStringNotContainsString( 'across this network', $html );
	}

	public function test_network_mode_needs_the_network_capability_and_not_a_site_one(): void {
		$this->network_mode();
		$this->store_snapshot( [ 'scope' => 'network' ] );
		$GLOBALS['__wp_user_caps'] = [ 'manage_options' ];

		$this->assertSame( '', $this->notice() );
	}

	public function test_network_mode_keeps_it_off_the_site_general_screen_that_has_no_section(): void {
		$this->network_mode();
		$this->store_snapshot( [ 'scope' => 'network' ] );
		$GLOBALS['__current_screen'] = (object) [ 'id' => 'options-general' ];

		$this->assertSame( '', $this->notice() );
	}

	// --- PA-vip-sso-173: the notice reads the snapshot and counts nothing -------

	/**
	 * Red on faa6940: the notice there ran one role_holders() statement (or
	 * one WP_User_Query) and a usermeta read per cache miss.
	 *
	 * @dataProvider notice_states
	 */
	public function test_no_census_statement_runs_on_the_notice_request( string $state, bool $network ): void {
		if ( $network ) {
			$this->network_mode();
		}

		$this->user( 1, 'alpha' );
		$this->user( 2, 'bravo' );

		if ( 'none' !== $state ) {
			$this->store_snapshot( [ 'unbound' => 2, 'complete' => 'incomplete' !== $state, 'sites_examined' => 40, 'sites_total' => 90, 'scope' => $network ? 'network' : 'site' ], 'stale' === $state );
		}

		$this->reset_cost();
		$this->notice();

		$this->assertSame( [ 0, 0, 0 ], $this->census_cost(), "state {$state}: no store statement, no account query, no usermeta read" );
	}

	public static function notice_states(): array {
		return [
			'single site, no snapshot'    => [ 'none', false ],
			'single site, current'        => [ 'current', false ],
			'single site, stale'          => [ 'stale', false ],
			'single site, incomplete'     => [ 'incomplete', false ],
			'network, no snapshot'        => [ 'none', true ],
			'network, current'            => [ 'current', true ],
			'network, stale'              => [ 'stale', true ],
			'network, incomplete'         => [ 'incomplete', true ],
		];
	}

	public function test_with_no_snapshot_it_says_the_accounts_are_being_counted_and_names_the_command(): void {
		$this->user( 1, 'alpha' );

		$html = $this->notice();

		$this->assertStringContainsString( 'VIP SSO is counting administrator-level accounts that are not bound.', $html );
		$this->assertStringContainsString( 'Run <code>wp vip-sso preflight</code> for the count now.', $html );
		$this->assertStringNotContainsString( 'cannot sign in', $html, 'no count to state yet' );
		$this->assertStringNotContainsString( 'alpha', $html );
	}

	/** WCAG 2.2 AA: a named region, the state in text, not color; no link to a made-up URL, no live-region noise. */
	public function test_the_counting_notice_keeps_the_notice_pattern_and_names_its_state_in_text(): void {
		$html = $this->notice();

		$this->assertStringContainsString( 'class="notice notice-info"', $html );
		$this->assertStringContainsString( 'role="region"', $html );
		$this->assertMatchesRegularExpression( '/aria-labelledby="(vip-sso-unbound-admins-title)".*<p id="\1">/s', $html, 'named by its own sentence, as the warning is' );
		$this->assertStringContainsString( '<strong>Note:</strong>', $html, 'the kind is text, not color alone' );
		$this->assertStringNotContainsString( 'href=', $html );
		$this->assertStringNotContainsString( 'aria-live', $html );
		$this->assertSame( 1, substr_count( $html, 'id="vip-sso-unbound-admins"' ), 'one region, one id' );
	}

	public function test_a_stale_snapshot_shows_the_old_count_and_updating(): void {
		$this->store_snapshot( [ 'unbound' => 3 ], true );

		$html = $this->notice();

		$this->assertStringContainsString( '3 administrator-level accounts cannot sign in', $html, 'the old count' );
		$this->assertStringContainsString( '<p>Updating.</p>', $html );
	}

	/**
	 * A snapshot whose read failed (PA-vip-sso-172's `read_error`) is stale, and
	 * the job does not book itself again after it: the screen books the retry
	 * for a transient failure and says so; a permanent one under the current
	 * token books nothing (it would fail the same way). Either way the notice
	 * says the number may be low, not "so far" (assembly 0.14.0).
	 */
	public function test_a_snapshot_whose_read_failed_says_the_number_may_be_low_and_retries_only_a_transient_failure(): void {
		$this->store_snapshot( [ 'unbound' => 2, 'complete' => false, 'read_error' => 'transient', 'sites_examined' => 0, 'sites_total' => 1 ] );

		$html = $this->notice();

		$this->assertStringContainsString( 'The last count could not read every administrator-level account, so this number may be low.', $html );
		$this->assertStringNotContainsString( 'examined so far', $html );
		$this->assertStringContainsString( '<p>Updating.</p>', $html );
		$this->assertArrayHasKey( 'vip_sso_census', $GLOBALS['__wp_cron'], 'the screen books the retry' );

		$GLOBALS['__wp_cron']        = [];
		$GLOBALS['__wp_write_calls'] = [];
		$this->store_snapshot( [ 'unbound' => 2, 'complete' => false, 'read_error' => 'permanent', 'sites_examined' => 0, 'sites_total' => 1 ] );

		$html = $this->notice();

		$this->assertStringContainsString( 'so this number may be low.', $html );
		$this->assertStringNotContainsString( 'Updating.', $html, 'nothing is updating' );
		$this->assertSame( [], $GLOBALS['__wp_cron'], 'a permanent failure books no run under the same token' );
		$this->assertSame( [], $GLOBALS['__wp_write_calls'] );

		$this->store_snapshot( [ 'unbound' => 2, 'complete' => false, 'read_error' => 'permanent' ], true );
		$this->notice();

		$this->assertArrayHasKey( 'vip_sso_census', $GLOBALS['__wp_cron'], 'a bump since the failure books one' );
	}

	public function test_a_snapshot_past_its_maximum_age_is_stale_too(): void {
		$this->store_snapshot( [ 'unbound' => 1, 'computed_at' => time() - \WPVIP\SSO\Census\CENSUS_MAX_AGE - 5 ] );

		$this->assertStringContainsString( '<p>Updating.</p>', $this->notice() );
	}

	/**
	 * Red on f055f10 (verify 0.14.0 r1 V1-10): a stale snapshot that counted
	 * none was silent, while the ability warned for the same snapshot. After
	 * the first unbound administrator is promoted the screen said nothing
	 * until the job ran. It now says the last count found none and "Updating."
	 */
	public function test_a_stale_snapshot_that_counted_none_says_updating_and_books_a_job(): void {
		$this->store_snapshot( [ 'unbound' => 0 ], true );

		$html = $this->notice();

		$this->assertStringContainsString( 'id="vip-sso-unbound-admins"', $html );
		$this->assertStringContainsString( 'notice-info', $html, 'not a warning: nothing is known to be unbound yet' );
		$this->assertStringContainsString( '<strong>Note:</strong> The last count found no administrator-level account that is not bound.', $html );
		$this->assertStringContainsString( 'Run <code>wp vip-sso preflight</code> for the count now.', $html );
		$this->assertStringContainsString( '<p>Updating.</p>', $html );
		$this->assertStringNotContainsString( 'cannot sign in with SSO', $html );
		$this->assertSame( 1, substr_count( $html, 'id="vip-sso-unbound-admins"' ) );
		$this->assertArrayHasKey( 'vip_sso_census', $GLOBALS['__wp_cron'] );

		$this->store_snapshot( [ 'unbound' => 0, 'computed_at' => time() - \WPVIP\SSO\Census\CENSUS_MAX_AGE - 5 ] );
		$this->assertStringContainsString( '<p>Updating.</p>', $this->notice(), 'past its maximum age too' );
	}

	/**
	 * Red on cf2f29d (SecUnit decision, 0.14.0: fail loud): a snapshot that
	 * counted no unbound account but did not finish, or whose read failed,
	 * rendered nothing on the screen, and the ability could pass on it. Both
	 * now say the count is not complete; the ability warns.
	 *
	 * @dataProvider unfinished_zero_counts
	 */
	public function test_an_unfinished_or_failed_count_of_zero_is_never_silent( array $over, bool $network ): void {
		if ( $network ) {
			$this->network_mode();
			$over += [ 'scope' => 'network' ];
		}
		$this->store_snapshot( $over + [ 'unbound' => 0, 'total' => 0 ] );

		$html = $this->notice();

		$this->assertStringContainsString( 'id="vip-sso-unbound-admins"', $html );
		$this->assertStringContainsString( 'notice-warning', $html );
		$this->assertStringContainsString( '<strong>Warning:</strong> VIP SSO could not finish counting administrator-level accounts that are not bound.', $html );
		$this->assertStringContainsString( 'Run <code>wp vip-sso preflight</code> for a live count.', $html );
		$this->assertStringNotContainsString( 'cannot sign in with SSO', $html, 'no count is claimed' );

		$check = check_identity_binding( [ 'idp' => [ 'entityId' => 'https://idp.example.test/' ] ], \WPVIP\SSO\Identity\MAX_EXAMINED, 'snapshot' );

		$this->assertSame( 'warn', $check['status'], 'not a pass' );
		$this->assertStringContainsString( 'VIP SSO could not finish counting administrator-level accounts that are not bound. Run `wp vip-sso preflight` for a live count.', $check['message'] );
		$this->assertStringNotContainsString( 'Every administrator-level account is bound', $check['message'] );
	}

	public static function unfinished_zero_counts(): array {
		return [
			'a job still paging a network'      => [ [ 'complete' => false, 'sites_examined' => 1200, 'sites_total' => 5000 ], true ],
			'incomplete with no site total'     => [ [ 'complete' => false, 'sites_examined' => 0, 'sites_total' => 0 ], false ],
			'stopped at the row cap'            => [ [ 'more' => true ], false ],
			'a transient read failure'          => [ [ 'complete' => false, 'read_error' => 'transient', 'sites_examined' => 0, 'sites_total' => 1 ], false ],
			'a permanent read failure'          => [ [ 'complete' => false, 'read_error' => 'permanent', 'sites_examined' => 0, 'sites_total' => 1 ], false ],
			'a failed read across the network'  => [ [ 'complete' => false, 'read_error' => 'transient', 'sites_examined' => 3, 'sites_total' => 40 ], true ],
		];
	}

	public function test_a_complete_count_of_zero_stays_silent_and_the_ability_passes(): void {
		$this->store_snapshot( [ 'unbound' => 0, 'total' => 2 ] );

		$this->assertSame( '', $this->notice() );

		$check = check_identity_binding( [ 'idp' => [ 'entityId' => 'https://idp.example.test/' ] ], \WPVIP\SSO\Identity\MAX_EXAMINED, 'snapshot' );

		$this->assertSame( 'pass', $check['status'] );
		$this->assertStringNotContainsString( 'could not finish counting', $check['message'] );
	}

	public function test_an_incomplete_snapshot_keeps_the_existing_sentences_and_says_how_far_it_got(): void {
		$this->network_mode();
		$this->store_snapshot( [ 'unbound' => 4, 'scope' => 'network', 'complete' => false, 'more' => true, 'sites_examined' => 1200, 'sites_total' => 5000 ] );

		$html = $this->notice();

		$this->assertStringContainsString( '4 administrator-level accounts across this network cannot sign in', $html );
		$this->assertStringContainsString( '<p>More administrator-level accounts may exist than were examined.</p>', $html );
		$this->assertStringContainsString( '<p>1,200 of 5,000 sites examined so far.</p>', $html );
		$this->assertStringNotContainsString( 'Updating', $html );
	}

	public function test_a_complete_snapshot_has_no_progress_sentence_and_no_more_sentence(): void {
		$this->network_mode();
		$this->store_snapshot( [ 'unbound' => 1, 'scope' => 'network', 'sites_examined' => 300, 'sites_total' => 300 ] );

		$html = $this->notice();

		$this->assertStringNotContainsString( 'sites examined so far', $html );
		$this->assertStringNotContainsString( 'More administrator-level accounts may exist', $html );
	}

	/** Red on faa6940: a network past ROLE_HOLDER_SITES said the other sites were not counted. */
	public function test_the_two_hundred_site_sentence_is_gone(): void {
		$this->network_mode();
		$this->store_snapshot( [ 'unbound' => 2, 'scope' => 'network', 'complete' => false, 'more' => true, 'sites_examined' => 200, 'sites_total' => 900 ] );

		$html = $this->notice();

		$this->assertStringNotContainsString( 'more sites than the first', $html );
		$this->assertStringNotContainsString( 'are not counted', $html );
	}

	public function test_a_snapshot_of_another_shape_reads_as_no_snapshot(): void {
		$GLOBALS['__wp_options']['vip_sso_census'] = 'garbage';

		$this->assertStringContainsString( 'VIP SSO is counting', $this->notice() );
	}

	public function test_a_current_snapshot_costs_no_write_and_books_nothing(): void {
		$this->store_snapshot( [ 'unbound' => 1 ] );
		$this->reset_cost();

		$this->notice();

		$this->assertSame( [], $GLOBALS['__wp_write_calls'], 'no option, transient, meta or cron write' );
		$this->assertSame( [], $GLOBALS['__wp_cron'] );
	}

	public function test_no_snapshot_books_the_job_once_and_a_booked_job_is_not_booked_again(): void {
		$this->notice();

		$this->assertArrayHasKey( 'vip_sso_census', $GLOBALS['__wp_cron'] );
		$this->assertSame( [ 'wp_schedule_single_event' ], $GLOBALS['__wp_write_calls'] );

		$GLOBALS['__wp_write_calls'] = [];
		$this->notice();

		$this->assertSame( [], $GLOBALS['__wp_write_calls'], 'the second load finds it booked and writes nothing' );
	}

	public function test_a_stale_snapshot_books_the_job(): void {
		$this->store_snapshot( [ 'unbound' => 1 ], true );

		$this->notice();

		$this->assertArrayHasKey( 'vip_sso_census', $GLOBALS['__wp_cron'] );
	}

	public function test_the_notice_writes_no_transient_and_the_old_cache_is_gone(): void {
		$this->store_snapshot( [ 'unbound' => 1 ] );
		$this->notice();

		$this->assertSame( [], $GLOBALS['__wp_transients'] );
		$this->assertSame( [], $GLOBALS['__wp_site_transients'] );
		$this->assertFalse( function_exists( 'WPVIP\\SSO\\Admin\\unbound_admins_count' ), 'the 5-minute cache and its reader are removed' );

		$source = (string) file_get_contents( dirname( __DIR__ ) . '/src/admin.php' );

		$this->assertStringNotContainsString( 'binding_census', $source, 'the notice never counts' );
		$this->assertStringNotContainsString( 'count_live', $source );
		$this->assertStringNotContainsString( 'role_holders', $source );
	}

	public function test_the_snapshot_and_the_ability_report_the_same_count(): void {
		$this->store_snapshot( [ 'unbound' => 3, 'total' => 5 ] );

		$check = check_identity_binding( [ 'idp' => [ 'entityId' => 'https://idp.example.test/' ] ], \WPVIP\SSO\Identity\MAX_EXAMINED, 'snapshot' );

		$this->assertSame( 3, $check['detail']['unbound_count'] );
		$this->assertStringContainsString( '3 administrator-level accounts', $this->notice() );
	}

	// --- the live read the CLI uses (Census\count_live()) ---

	/** The CLI's live count, as preflight and `bindings` run it. */
	private function live( int $cap = \WPVIP\SSO\Identity\MAX_EXAMINED ): array {
		return \WPVIP\SSO\Census\count_live( \WPVIP\SSO\Census\CENSUS_CLI_SECONDS, $cap );
	}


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

		$census = $this->live();

		$this->assertSame( [ 2, 21, 22, 23 ], $census['unbound'], 'every account sign-in refuses, and only those' );
		$this->assertSame( 'network', $census['accounts']['scope'] );
		$this->assertFalse( $census['accounts']['truncated'] );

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

		$census = $this->live();

		$this->assertSame( [ 21, 22 ], $census['accounts']['ids'] );
		$this->assertSame( 2, $census['accounts']['total'] );
		$this->assertSame( [ 21 ], $census['unbound'] );
	}

	public function test_the_network_wide_count_is_bounded_and_says_when_it_is_truncated(): void {
		$this->network_mode();

		foreach ( [ 21, 22, 23, 24, 25 ] as $id ) {
			$this->other_site_admin( $id, 5 );
		}

		$census = $this->live( 2 );

		$this->assertCount( 2, $census['accounts']['ids'], 'at most the cap is loaded' );
		$this->assertSame( [], array_diff( $census['accounts']['ids'], [ 21, 22, 23, 24, 25 ] ) );
		$this->assertTrue( $census['accounts']['more'], 'more exist than were read' );
		$this->assertSame( 2, $census['accounts']['total'], 'the number read: past the cap the network count says "more", it does not count (V3-03)' );
		$this->assertTrue( $census['accounts']['truncated'] );
		// The main site's page (no match there) and the page that reached the cap; no third statement after it.
		$this->assertCount( 2, $GLOBALS['wpdb']->queries, 'and no statement past the cap' );

		$GLOBALS['wpdb']->reset();
		$check = check_identity_binding( [ 'idp' => [ 'entityId' => 'https://idp.example.test/' ] ], 2 );

		$this->assertSame( 'warn', $check['status'] );
		$this->assertTrue( $check['detail']['truncated'] );
		$this->assertTrue( $check['detail']['more_accounts'] );
		$this->assertStringContainsString( 'More administrator-level accounts may exist on the sites examined than the 2 that were read; wp vip-sso bindings lists what it can reach.', $check['message'] );
		$this->assertStringNotContainsString( 'could not be read', $check['message'], 'the read worked; it stopped at its cap' );
	}

	public function test_a_count_that_reached_every_account_has_no_more_flag_in_preflight(): void {
		$this->network_mode();
		$this->other_site_admin( 21, 5 );

		$census = $this->live();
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

		$census = $this->live();

		$this->assertSame( [ 9, 21 ], $census['unbound'], 'a Super Admin with no role anywhere is counted too' );

		$statements = $GLOBALS['wpdb']->queries;
		// 0.14.0 (PA-vip-sso-172): the main site alone first (V4-02), then one statement per page of up to 200 other sites.
		$this->assertCount( 2, $statements, 'one statement for the main site, one for the page of the other sites' );
		$this->assertStringStartsWith( "SELECT user_id FROM `wp_usermeta` FORCE INDEX (meta_key) WHERE meta_key IN ('wp_capabilities', 'wp_capabilities', ", $statements[0], 'the main site alone, read through the meta_key index, which the statement names' );
		$this->assertStringStartsWith( "SELECT user_id FROM `wp_usermeta` FORCE INDEX (meta_key) WHERE meta_key IN ('wp_5_capabilities', ", $statements[1], 'exact capabilities keys of the other sites' );
		$this->assertStringNotContainsString( "'wp_capabilities'", $statements[1], 'the main site is not read twice' );

		foreach ( $statements as $statement ) {
			$this->assertStringNotContainsString( 'meta_key LIKE', $statement );
			$this->assertStringNotContainsString( 'meta_key REGEXP', $statement );
			$this->assertStringNotContainsString( 'ORDER BY', $statement );
			$this->assertMatchesRegularExpression( '/ LIMIT \d+$/', $statement, 'capped, one more row to see whether more exist' );
		}

		$this->assertStringEndsWith( ' LIMIT ' . ( \WPVIP\SSO\Identity\MAX_EXAMINED + 1 ), $statements[0], 'the whole row cap is left for the first page' );

		$this->assertCount( 1, $GLOBALS['__wp_user_queries'], 'no WP_User_Query for the roles; one for the Super Admins' );
		$this->assertFalse( $GLOBALS['__wp_user_queries'][0]['count_total'], 'the Super Admin query reads no FOUND_ROWS()' );
		$this->assertSame( 0, $GLOBALS['__wp_user_queries'][0]['blog_id'], 'nor is it scoped to members of the current site' );
		$this->assertSame( 0, $GLOBALS['__wp_switch_count'], 'no switch_to_blog()' );
	}

	public function test_a_failed_network_read_is_never_a_clean_zero(): void {
		$this->network_mode();
		$this->user( 2, 'mainadmin' );
		$this->other_site_admin( 21, 5 );
		$GLOBALS['wpdb']->fault       = 'false';
		$GLOBALS['wpdb']->fault_match = '/^SELECT user_id FROM `wp_usermeta` FORCE INDEX/';

		$census = $this->live();

		// 0.14.0 (PA-vip-sso-172): the walk stops at the failed page; there is no fallback count.
		$this->assertSame( 'network', $census['accounts']['scope'] );
		$this->assertFalse( $census['accounts']['complete'], 'the count says it is incomplete' );
		$this->assertTrue( $census['accounts']['truncated'] );
		$this->assertSame( 'transient', $census['accounts']['read_error'] );

		$check = check_identity_binding( [ 'idp' => [ 'entityId' => 'https://idp.example.test/' ] ] );
		$this->assertSame( 'warn', $check['status'], 'never a pass' );
		$this->assertStringContainsString( 'The administrator-level accounts of the network could not be read', $check['message'] );
		$this->assertStringNotContainsString( 'There are no administrator-level accounts to bind.', $check['message'], 'never a clean zero' );
	}

	public function test_per_site_mode_on_a_multisite_still_counts_the_current_site(): void {
		$GLOBALS['__wp_is_multisite'] = true;
		add_filter( 'wpsimplesaml_network_activated', '__return_false' );
		$this->user( 2, 'siteadmin' );
		$this->other_site_admin( 21, 5 );

		$census = $this->live();

		$this->assertSame( [ 2 ], $census['unbound'] );
		$this->assertSame( 'site', $census['accounts']['scope'] );

		$statements = $GLOBALS['wpdb']->queries;
		$this->assertCount( 1, $statements, 'the current site only' );
		$this->assertStringContainsString( "IN ('wp_capabilities', 'wp_capabilities'", $statements[0] );
		$this->assertStringNotContainsString( 'wp_5_capabilities', $statements[0], 'no other site is read' );
	}

	public function test_a_super_admin_without_an_administrator_role_is_counted(): void {
		$this->network_mode();
		$this->user( 1, 'alpha' );
		$this->user( 9, 'rootuser', [] );
		$GLOBALS['__wp_super_admins'][9] = true;

		$this->assertSame( [ 1, 9 ], $this->live()['unbound'] );
	}

	public function test_the_count_is_read_in_chunks_of_500_and_flags_a_truncated_read(): void {
		for ( $i = 1; $i <= 3; $i++ ) {
			$this->user( $i, 'admin' . $i );
		}

		$census = $this->live( 2 );

		$this->assertTrue( $census['accounts']['truncated'] );
		$this->assertSame( [ 1, 2 ], $census['unbound'], 'only the examined accounts are counted' );
	}

	public function test_a_live_preflight_count_costs_the_account_queries_and_the_notice_costs_none(): void {
		$this->user( 1, 'alpha' );
		$this->user( 2, 'bravo' );

		$this->reset_cost();
		check_identity_binding( [ 'idp' => [ 'entityId' => 'https://idp.example.test/' ] ] );

		$this->assertCount( 1, $GLOBALS['wpdb']->queries, 'single site: one capped role_holders() statement' );
		$this->assertSame( [], $GLOBALS['__wp_user_queries'], 'and no WP_User_Query' );
		$this->assertCount( 1, $GLOBALS['__wp_meta_cache_calls'], 'one usermeta read for up to 500 accounts' );

		$this->store_snapshot();
		reset_request_state();
		$this->reset_cost();
		$this->notice();

		$this->assertSame( [ 0, 0, 0 ], $this->census_cost() );
	}

	public function test_a_live_preflight_count_writes_no_snapshot_and_no_cache_and_does_not_read_one(): void {
		$this->user( 1, 'alpha' );
		$this->store_snapshot( [ 'unbound' => 0 ] );
		$before                      = $GLOBALS['__wp_options'];
		$GLOBALS['__wp_write_calls'] = [];

		$check = check_identity_binding( [ 'idp' => [ 'entityId' => 'https://idp.example.test/' ] ] );

		$this->assertSame( 1, $check['detail']['unbound_count'], 'counted now, whatever the snapshot says' );
		$this->assertSame( 'live', $check['detail']['census_source'] );
		$this->assertIsInt( $check['detail']['computed_at'] );
		$this->assertSame( $before, $GLOBALS['__wp_options'], 'the snapshot is left as it was' );
		$this->assertSame( [], $GLOBALS['__wp_write_calls'] );
		$this->assertSame( [], $GLOBALS['__wp_transients'] );
	}

	public function test_the_bindings_command_counts_live_through_the_budgeted_read(): void {
		$cli = (string) file_get_contents( dirname( __DIR__ ) . '/src/class-cli.php' );

		$this->assertStringContainsString( 'Census\\count_live( Census\\CENSUS_CLI_SECONDS )', $cli );
		$this->assertSame( 120, \WPVIP\SSO\Census\CENSUS_CLI_SECONDS );

		foreach ( [ 'class-cli.php', 'preflight.php', 'abilities.php' ] as $file ) {
			$code = (string) file_get_contents( dirname( __DIR__ ) . '/src/' . $file );

			$this->assertStringNotContainsString( 'unbound_admins_count', $code, "$file does not go through the notice's cache" );
			$this->assertStringNotContainsString( 'CENSUS_NOTICE_TRANSIENT', $code );
			$this->assertStringNotContainsString( 'get_transient(', $code );
		}

		$this->assertSame( [], array_filter( glob( dirname( __DIR__ ) . '/src/*.php' ), static fn( $f ) => (bool) preg_match( '/set_(site_)?transient\(\s*\$key,\s*\$found/', (string) file_get_contents( $f ) ) ), 'the notice cache has no writer left' );
	}

}
