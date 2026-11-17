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

		$this->assertStringContainsString( '1 administrator-level account cannot', $this->notice() );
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

		$this->assertCount( 2, $GLOBALS['__wp_user_queries'], 'role query plus the Super Admin login query' );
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

	public function test_a_notice_is_a_read_only_page_view(): void {
		$this->user( 1, 'alpha' );
		$GLOBALS['__wp_write_calls'] = [];

		$this->notice();

		$this->assertSame( [], $GLOBALS['__wp_write_calls'], 'no meta, option or log write' );
	}
}
