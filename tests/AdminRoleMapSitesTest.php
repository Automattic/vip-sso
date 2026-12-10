<?php

use PHPUnit\Framework\TestCase;

use function WPVIP\SSO\Admin\parse_role_map_site_ids;
use function WPVIP\SSO\Admin\role_map_row;
use function WPVIP\SSO\Admin\role_map_row_scope;
use function WPVIP\SSO\Admin\sanitize_settings;
use function WPVIP\SSO\Preflight\role_map_unavailable_sites;

// Core functions the sanitizer and the row renderer call that the shared
// harness does not define. Same names and globals the other admin tests use.
if ( ! function_exists( 'get_editable_roles' ) ) {
	function get_editable_roles() {
		return [
			'administrator' => [ 'name' => 'Administrator' ],
			'editor'        => [ 'name' => 'Editor' ],
			'author'        => [ 'name' => 'Author' ],
			'contributor'   => [ 'name' => 'Contributor' ],
			'subscriber'    => [ 'name' => 'Subscriber' ],
		];
	}
}

if ( ! function_exists( 'translate_user_role' ) ) {
	function translate_user_role( $name ) {
		return $name;
	}
}

if ( ! function_exists( 'sanitize_text_field' ) ) {
	function sanitize_text_field( $value ) {
		return trim( strip_tags( (string) $value ) );
	}
}

if ( ! function_exists( 'esc_url_raw' ) ) {
	function esc_url_raw( $url ) {
		return (string) $url;
	}
}

if ( ! function_exists( 'add_settings_error' ) ) {
	function add_settings_error( $setting, $code, $message, $type = 'error' ) {
		$GLOBALS['__settings_errors'][] = compact( 'setting', 'code', 'message', 'type' );
	}
}

if ( ! function_exists( 'current_user_can' ) ) {
	function current_user_can( $cap ) {
		return in_array( $cap, $GLOBALS['__wp_user_caps'] ?? [], true );
	}
}

if ( ! function_exists( '_n' ) ) {
	function _n( $single, $plural, $number, $domain = 'default' ) {
		return 1 === (int) $number ? $single : $plural;
	}
}

if ( ! function_exists( 'esc_attr__' ) ) {
	function esc_attr__( $text, $domain = 'default' ) {
		return esc_attr( $text );
	}
}

if ( ! function_exists( 'disabled' ) ) {
	function disabled( $disabled, $current = true, $display = true ) {
		$out = (string) $disabled === (string) $current ? " disabled='disabled'" : '';
		if ( $display ) {
			echo $out;
		}
		return $out;
	}
}

if ( ! function_exists( 'selected' ) ) {
	function selected( $selected, $current = true, $display = true ) {
		$out = (string) $selected === (string) $current ? " selected='selected'" : '';
		if ( $display ) {
			echo $out;
		}
		return $out;
	}
}

if ( ! defined( 'MINUTE_IN_SECONDS' ) ) {
	define( 'MINUTE_IN_SECONDS', 60 );
}

// get_site(): live unless a test lists the network's sites in
// $GLOBALS['__wp_site_objects'] (id => object, or null for none). With no
// list it answers every ID with a live site of network 1, so tests that
// never heard of this function behave as they did.
if ( ! function_exists( 'get_site' ) ) {
	function get_site( $site_id = null ) {
		$site_id = (int) $site_id;

		if ( ! isset( $GLOBALS['__wp_site_objects'] ) ) {
			return (object) [ 'blog_id' => $site_id, 'domain' => 'site' . $site_id . '.example.test', 'path' => '/', 'network_id' => 1, 'deleted' => 0 ];
		}

		return $GLOBALS['__wp_site_objects'][ $site_id ] ?? null;
	}
}

require_once dirname( __DIR__ ) . '/src/admin.php';

/**
 * PA-vip-sso-203: a role mapping row limited to chosen sites, from the
 * settings table. The sanitizer is a privilege boundary (it writes role
 * grants), so the refusals are the point of most of these tests.
 */
class AdminRoleMapSitesTest extends TestCase {

	protected function setUp(): void {
		$GLOBALS['__settings_errors']  = [];
		$GLOBALS['__wp_filters']       = [];
		$GLOBALS['__wp_options']       = [];
		$GLOBALS['__wp_site_options']  = [];
		$GLOBALS['__wp_is_multisite']  = true;
		$GLOBALS['__wp_user_caps']     = [ 'manage_network_options' ];
		$GLOBALS['__wp_site_objects']  = [
			1 => $this->site( 1, 'example.test', '/' ),
			2 => $this->site( 2, 'two.example.test', '/' ),
			5 => $this->site( 5, 'five.example.test', '/' ),
			7 => $this->site( 7, 'gone.example.test', '/', 1, 1 ),
			9 => $this->site( 9, 'other-network.example.test', '/', 2 ),
		];

		add_filter( 'wpsimplesaml_network_activated', '__return_true' );

		// The audit lines go to a file, not to the test output.
		$this->log = tempnam( sys_get_temp_dir(), 'vipsso-203-' );
		$this->was = ini_set( 'error_log', $this->log );
	}

	/** @var string */
	private $log = '';

	/** @var string|false */
	private $was = false;

	protected function tearDown(): void {
		$GLOBALS['__settings_errors']  = [];
		$GLOBALS['__wp_filters']       = [];
		$GLOBALS['__wp_options']       = [];
		$GLOBALS['__wp_site_options']  = [];
		$GLOBALS['__wp_is_multisite']  = false;
		$GLOBALS['__wp_user_caps']     = [];
		$GLOBALS['__wp_blogs_of_user'] = [];
		$GLOBALS['__wp_users']         = [];
		$GLOBALS['__wp_sites']         = [];
		unset( $GLOBALS['__wp_site_objects'], $GLOBALS['__wp_current_blog'] );
		$GLOBALS['__wp_current_blog'] = 1;
		putenv( 'VIP_SAML_ROLE_MAP' );
		ini_set( 'error_log', (string) $this->was );
		@unlink( $this->log );
	}

	/** Sign-in as the plugin wires it: manage roles on, the role map filter at its priority. */
	private function wire_sign_in(): void {
		add_filter( 'wpsimplesaml_manage_roles', '__return_true' );
		add_filter( 'wpsimplesaml_map_role', '\\WPVIP\\SSO\\Users\\map_roles', 20 );
	}

	private function site( int $id, string $domain, string $path, int $network = 1, int $deleted = 0 ): object {
		return (object) [ 'blog_id' => $id, 'domain' => $domain, 'path' => $path, 'network_id' => $network, 'deleted' => $deleted ];
	}

	private function per_site_mode(): void {
		$GLOBALS['__wp_filters'] = [];
	}

	private function messages(): array {
		return array_column( $GLOBALS['__settings_errors'], 'message' );
	}

	private function post( array $groups, array $roles, array $sites ): array {
		return [
			'role_map_groups' => $groups,
			'role_map_roles'  => $roles,
			'role_map_sites'  => $sites,
		];
	}

	// --- sanitize: accepted ---------------------------------------------------

	public function test_a_row_with_chosen_sites_stores_the_constants_sites_shape(): void {
		$clean = sanitize_settings( $this->post( [ 'CMS-Editors' ], [ 'editor' ], [ '5, 2' ] ) );

		$this->assertSame( [ 'CMS-Editors' => [ 'sites' => [ 2 => [ 'editor' ], 5 => [ 'editor' ] ] ] ], $clean['role_map'] );
		$this->assertSame( [], $this->messages() );
	}

	public function test_the_stored_shape_encodes_to_the_json_the_constant_takes(): void {
		$clean = sanitize_settings( $this->post( [ 'CMS-Editors' ], [ 'editor' ], [ '2,5' ] ) );

		$this->assertSame( '{"CMS-Editors":{"sites":{"2":["editor"],"5":["editor"]}}}', json_encode( $clean['role_map'] ) );
	}

	public function test_all_sites_stores_the_plain_role_as_before(): void {
		$clean = sanitize_settings( $this->post( [ 'A', 'B', 'C' ], [ 'editor', 'author', 'subscriber' ], [ '', '  ', '2' ] ) );

		$this->assertSame( 'editor', $clean['role_map']['A'] );
		$this->assertSame( 'author', $clean['role_map']['B'] );
		$this->assertSame( [ 'sites' => [ 2 => [ 'subscriber' ] ] ], $clean['role_map']['C'] );
	}

	public function test_a_post_without_a_sites_column_is_the_old_post(): void {
		$clean = sanitize_settings( [ 'role_map_groups' => [ 'A' ], 'role_map_roles' => [ 'editor' ] ] );

		$this->assertSame( [ 'A' => 'editor' ], $clean['role_map'] );
		$this->assertSame( [], $this->messages() );
	}

	public function test_duplicate_site_ids_collapse(): void {
		$clean = sanitize_settings( $this->post( [ 'A' ], [ 'editor' ], [ '2,2 2' ] ) );

		$this->assertSame( [ 'sites' => [ 2 => [ 'editor' ] ] ], $clean['role_map']['A'] );
	}

	// --- sanitize: refused ----------------------------------------------------

	public function test_a_site_that_does_not_exist_is_refused_and_the_row_is_not_widened(): void {
		$clean = sanitize_settings( $this->post( [ 'A' ], [ 'editor' ], [ '2,404' ] ) );

		$this->assertArrayNotHasKey( 'A', $clean['role_map'], 'no fallback to the plain role, which is every site' );
		$this->assertCount( 1, $this->messages() );
		$this->assertStringContainsString( 'was not saved', $this->messages()[0] );
		$this->assertStringContainsString( '404', $this->messages()[0] );
	}

	public function test_a_site_of_another_network_is_refused(): void {
		$clean = sanitize_settings( $this->post( [ 'A' ], [ 'editor' ], [ '9' ] ) );

		$this->assertSame( [], $clean['role_map'] );
		$this->assertStringContainsString( 'not a site of this network', $this->messages()[0] );
	}

	public function test_a_deleted_site_is_refused(): void {
		$clean = sanitize_settings( $this->post( [ 'A' ], [ 'editor' ], [ '7' ] ) );

		$this->assertSame( [], $clean['role_map'] );
	}

	/** @dataProvider non_numeric_values */
	public function test_a_value_that_is_not_a_list_of_whole_site_ids_is_refused( $value ): void {
		$clean = sanitize_settings( $this->post( [ 'A' ], [ 'editor' ], [ $value ] ) );

		$this->assertSame( [], $clean['role_map'] );
		$this->assertCount( 1, $this->messages() );
		$this->assertStringContainsString( 'site IDs', $this->messages()[0] );
	}

	public static function non_numeric_values(): array {
		return [
			'word'            => [ 'abc' ],
			'sql'             => [ '2; DROP TABLE wp_blogs' ],
			'negative'        => [ '-2' ],
			'zero'            => [ '0' ],
			'decimal'         => [ '2.5' ],
			'hex'             => [ '0x2' ],
			'leading zero'    => [ '02' ],
			'one good, one bad' => [ '2,x' ],
			'too many digits' => [ '99999999999' ],
			'array value'     => [ [ '2' ] ],
			'integer value'   => [ 2 ],
		];
	}

	public function test_a_sites_row_is_refused_outside_network_mode(): void {
		$this->per_site_mode();

		$clean = sanitize_settings( $this->post( [ 'A' ], [ 'editor' ], [ '2' ] ) );

		$this->assertSame( [], $clean['role_map'], 'not saved as a plain role either' );
		$this->assertStringContainsString( 'network administrators, in network mode only', $this->messages()[0] );
	}

	public function test_a_sites_row_is_refused_on_a_single_site(): void {
		$GLOBALS['__wp_is_multisite'] = false;

		$clean = sanitize_settings( $this->post( [ 'A' ], [ 'editor' ], [ '2' ] ) );

		$this->assertSame( [], $clean['role_map'] );
	}

	public function test_a_sites_row_is_refused_without_manage_network_options(): void {
		$GLOBALS['__wp_user_caps'] = [ 'manage_options' ];

		$clean = sanitize_settings( $this->post( [ 'A' ], [ 'editor' ], [ '2' ] ) );

		$this->assertSame( [], $clean['role_map'] );
		$this->assertStringContainsString( 'network administrators', $this->messages()[0] );
	}

	public function test_a_role_that_does_not_exist_is_refused_with_sites_as_without(): void {
		$clean = sanitize_settings( $this->post( [ 'A' ], [ 'not-a-role' ], [ '2' ] ) );

		$this->assertSame( [], $clean['role_map'] );
		$this->assertStringContainsString( 'not a role you can assign', $this->messages()[0] );
	}

	public function test_superadmin_cannot_be_scoped_to_a_site(): void {
		$clean = sanitize_settings( $this->post( [ 'A' ], [ 'superadmin' ], [ '2' ] ) );

		$this->assertSame( [], $clean['role_map'] );
	}

	public function test_a_row_is_limited_to_one_hundred_sites(): void {
		$GLOBALS['__wp_site_objects'] = [];
		foreach ( range( 1, 101 ) as $id ) {
			$GLOBALS['__wp_site_objects'][ $id ] = $this->site( $id, "s$id.example.test", '/' );
		}

		$ok  = sanitize_settings( $this->post( [ 'A' ], [ 'editor' ], [ implode( ',', range( 1, 100 ) ) ] ) );
		$bad = sanitize_settings( $this->post( [ 'B' ], [ 'editor' ], [ implode( ',', range( 1, 101 ) ) ] ) );

		$this->assertCount( 100, $ok['role_map']['A']['sites'] );
		$this->assertArrayNotHasKey( 'B', $bad['role_map'] );
		$this->assertStringContainsString( 'at most 100', end( $GLOBALS['__settings_errors'] )['message'] );
	}

	public function test_a_refused_edit_keeps_what_the_group_already_had(): void {
		$GLOBALS['__wp_site_options']['vip_simple_saml_settings'] = [ 'role_map' => [ 'A' => [ 'sites' => [ 2 => [ 'editor' ] ] ] ] ];

		$clean = sanitize_settings( $this->post( [ 'A' ], [ 'editor' ], [ '2,404' ] ) );

		$this->assertSame( [ 'sites' => [ 2 => [ 'editor' ] ] ], $clean['role_map']['A'] );
		$this->assertCount( 1, $this->messages(), 'and the admin is told it was not saved' );
	}

	public function test_a_site_deleted_after_the_row_was_saved_does_not_drop_the_row(): void {
		$GLOBALS['__wp_site_options']['vip_simple_saml_settings'] = [ 'role_map' => [ 'A' => [ 'sites' => [ 2 => [ 'editor' ], 7 => [ 'editor' ] ] ] ] ];

		$clean = sanitize_settings( $this->post( [ 'A' ], [ 'editor' ], [ '2,7' ] ) );

		$this->assertSame( [ 2, 7 ], array_keys( $clean['role_map']['A']['sites'] ) );
		$this->assertSame( [], $this->messages() );

		// A deleted site that was never in the row is still refused.
		$other = sanitize_settings( $this->post( [ 'B' ], [ 'editor' ], [ '7' ] ) );
		$this->assertArrayNotHasKey( 'B', $other['role_map'] );
	}

	public function test_the_table_does_not_widen_a_locked_map(): void {
		putenv( 'VIP_SAML_ROLE_MAP={"X":"editor"}' );
		$GLOBALS['__wp_site_options']['vip_simple_saml_settings'] = [ 'role_map' => [ 'Old' => 'author' ] ];

		$clean = sanitize_settings( $this->post( [ 'A' ], [ 'editor' ], [ '2' ] ) );

		$this->assertSame( [ 'Old' => 'author' ], $clean['role_map'] );
	}

	// --- round trip: save, load, render, save, load ---------------------------

	public function test_a_second_pass_over_its_own_output_keeps_a_scoped_row(): void {
		// update_option() -> add_option() sanitizes twice on a first save.
		$once  = sanitize_settings( $this->post( [ 'A', 'B' ], [ 'editor', 'author' ], [ '2,5', '' ] ) );
		$twice = sanitize_settings( $once );

		$this->assertSame( $once, $twice );
		$this->assertSame( [], $this->messages() );
	}

	public function test_the_second_pass_still_checks_the_sites(): void {
		$twice = sanitize_settings( [ 'role_map' => [ 'A' => [ 'sites' => [ 404 => [ 'editor' ] ] ], 'B' => [ 'sites' => [ 2 => [ 'not-a-role' ] ] ] ] ] );

		$this->assertSame( [], $twice['role_map'] );
		$this->assertCount( 2, $this->messages() );
	}

	public function test_save_load_render_save_load(): void {
		$saved = sanitize_settings( $this->post( [ 'CMS-Editors', 'CMS-Writers' ], [ 'editor', 'author' ], [ '2,5', '' ] ) )['role_map'];
		$GLOBALS['__wp_site_options']['vip_simple_saml_settings'] = [ 'role_map' => $saved ];

		$roles = [ 'editor' => 'Editor', 'author' => 'Author' ];
		$post  = [ 'role_map_groups' => [], 'role_map_roles' => [], 'role_map_sites' => [] ];

		foreach ( array_values( $saved ) as $i => $value ) {
			$html = role_map_row( $i + 1, (string) array_keys( $saved )[ $i ], $value, $roles, false, true );
			$this->assertStringContainsString( 'name="vip_simple_saml_settings[role_map_sites][]"', $html );

			// What a browser would post back from the rendered row.
			preg_match( '/class="vip-sso-role-map-group"[^>]*value="([^"]*)"/', $html, $group );
			preg_match( '/<option value="([^"]+)"\s+selected=\'selected\'/', $html, $role );
			preg_match( '/class="vip-sso-role-map-sites"[^>]*value="([^"]*)"/', $html, $sites );

			$post['role_map_groups'][] = $group[1];
			$post['role_map_roles'][]  = $role[1];
			$post['role_map_sites'][]  = $sites[1];
		}

		$this->assertSame( [ '2,5', '' ], $post['role_map_sites'] );
		$this->assertSame( $saved, sanitize_settings( $post )['role_map'], 'render then save changes nothing' );
	}

	public function test_a_deleted_site_in_a_stored_row_renders_as_not_found_and_is_kept_on_save(): void {
		$stored = [ 'A' => [ 'sites' => [ 2 => [ 'editor' ], 7 => [ 'editor' ] ] ] ];
		$GLOBALS['__wp_site_options']['vip_simple_saml_settings'] = [ 'role_map' => $stored ];

		$html = role_map_row( 1, 'A', $stored['A'], [ 'editor' => 'Editor' ], false, true );

		$this->assertStringContainsString( 'site 7 (not found)', html_entity_decode( $html ) );
		$this->assertSame( $stored, sanitize_settings( $this->post( [ 'A' ], [ 'editor' ], [ '2,7' ] ) )['role_map'] );
	}

	// --- row scope: what the table can express --------------------------------

	/** @dataProvider scopes */
	public function test_which_stored_values_the_table_can_express( $value, $expected ): void {
		$this->assertSame( $expected, role_map_row_scope( $value ) );
	}

	public static function scopes(): array {
		return [
			'plain role'            => [ 'editor', null ],
			'role list'             => [ [ 'editor', 'author' ], null ],
			'one role, two sites'   => [ [ 'sites' => [ 5 => [ 'editor' ], 2 => [ 'editor' ] ] ], [ 'role' => 'editor', 'sites' => [ 2, 5 ] ] ],
			'role as a string'      => [ [ 'sites' => [ 2 => 'editor' ] ], [ 'role' => 'editor', 'sites' => [ 2 ] ] ],
			'different roles'       => [ [ 'sites' => [ 2 => [ 'editor' ], 3 => [ 'author' ] ] ], null ],
			'two roles on a site'   => [ [ 'sites' => [ 2 => [ 'editor', 'author' ] ] ], null ],
			'network and sites'     => [ [ 'network' => [ 'editor' ], 'sites' => [ 2 => [ 'editor' ] ] ], null ],
			'network only'          => [ [ 'network' => [ 'editor' ] ], null ],
			'empty sites'           => [ [ 'sites' => [] ], null ],
			'bare site ids'         => [ [ 2 => [ 'editor' ] ], null ],
			'sites is a string'     => [ [ 'sites' => 'editor' ], null ],
		];
	}

	public function test_parse_site_ids(): void {
		$this->assertSame( [], parse_role_map_site_ids( null ) );
		$this->assertSame( [], parse_role_map_site_ids( '  ' ) );
		$this->assertSame( [ 2, 10 ], parse_role_map_site_ids( "10 ,\n2" ) );
		$this->assertNull( parse_role_map_site_ids( '2,a' ) );
		$this->assertNull( parse_role_map_site_ids( [ 2 ] ) );
	}

	public function test_a_code_managed_value_is_kept_on_save_and_not_widened(): void {
		$stored = [ 'Admins' => [ 'network' => [ 'administrator' ] ], 'Mixed' => [ 'sites' => [ 2 => [ 'editor' ], 5 => [ 'author' ] ] ] ];
		$GLOBALS['__wp_site_options']['vip_simple_saml_settings'] = [ 'role_map' => $stored ];

		$html = role_map_row( 1, 'Admins', $stored['Admins'], [ 'editor' => 'Editor' ], false, true );
		$this->assertStringContainsString( 'value="__stored__"', $html );
		$this->assertStringContainsString( 'Set in code', $html );

		$clean = sanitize_settings( $this->post( [ 'Admins', 'Mixed', 'New' ], [ '__stored__', '__stored__', 'editor' ], [ '', '', '' ] ) );

		$this->assertSame( $stored['Admins'], $clean['role_map']['Admins'] );
		$this->assertSame( $stored['Mixed'], $clean['role_map']['Mixed'] );
		$this->assertSame( 'editor', $clean['role_map']['New'] );
	}

	public function test_the_keep_stored_placeholder_grants_nothing_for_a_group_with_no_stored_value(): void {
		$clean = sanitize_settings( $this->post( [ 'Forged' ], [ '__stored__' ], [ '' ] ) );

		$this->assertSame( [], $clean['role_map'] );
		$this->assertStringContainsString( 'no WordPress role was selected', $this->messages()[0] );
	}

	// --- rendering ------------------------------------------------------------

	public function test_per_site_mode_renders_no_sites_control(): void {
		$this->per_site_mode();

		$html = role_map_row( 1, 'A', 'editor', [ 'editor' => 'Editor' ], false, false );

		$this->assertStringNotContainsString( 'role_map_sites', $html );
		$this->assertStringNotContainsString( 'vip-sso-role-map-sites', $html );
		$this->assertFalse( \WPVIP\SSO\Admin\role_map_sites_enabled() );
	}

	public function test_a_locked_table_shows_the_scope_read_only(): void {
		$html = role_map_row( 1, 'A', [ 'sites' => [ 2 => [ 'editor' ], 5 => [ 'editor' ] ] ], [ 'editor' => 'Editor' ], true, true );

		$this->assertStringNotContainsString( 'role_map_sites', $html, 'nothing to post' );
		$this->assertStringContainsString( 'two.example.test (ID 2)', $html );
		$this->assertStringContainsString( 'five.example.test (ID 5)', $html );
		$this->assertStringContainsString( "selected='selected'", $html, 'the role shows' );
		$this->assertStringContainsString( "disabled='disabled'", $html );

		$all = role_map_row( 1, 'B', 'editor', [ 'editor' => 'Editor' ], true, true );
		$this->assertStringContainsString( 'All sites', $all );
	}

	public function test_the_sites_input_has_a_label_and_a_help_reference(): void {
		$html = role_map_row( 3, 'A', 'editor', [ 'editor' => 'Editor' ], false, true );

		$this->assertMatchesRegularExpression( '/<label[^>]*for="vip-sso-role-map-sites-3"[^>]*>Sites, row 3/', $html );
		$this->assertStringContainsString( 'id="vip-sso-role-map-sites-3"', $html );
		$this->assertStringContainsString( 'aria-describedby="vip-sso-role-map-sites-description"', $html );
		$this->assertStringContainsString( 'data-colname="Sites"', $html );
	}

	public function test_the_page_never_lists_the_network(): void {
		$GLOBALS['__wp_site_objects'] = [];
		foreach ( range( 1, 1500 ) as $id ) {
			$GLOBALS['__wp_site_objects'][ $id ] = $this->site( $id, "s$id.example.test", '/' );
		}

		$html = role_map_row( 1, 'A', [ 'sites' => [ 2 => [ 'editor' ] ] ], [ 'editor' => 'Editor' ], false, true );

		$this->assertStringNotContainsString( 's3.example.test', $html );
		$this->assertStringNotContainsString( 's1500.example.test', $html );
	}

	// --- sign-in: the same code path as the constant --------------------------

	public function test_sign_in_applies_a_scoped_row_to_the_chosen_sites_only(): void {
		$saved = sanitize_settings( $this->post( [ 'CMS-Editors' ], [ 'editor' ], [ '2' ] ) )['role_map'];
		$GLOBALS['__wp_site_options']['vip_simple_saml_settings'] = [ 'role_map' => $saved, 'role_attribute' => 'groups' ];
		$GLOBALS['__wp_blogs_of_user'][5]                         = [ 5 => true ];

		$user = new WP_User( 5, 'staff@example.com' );
		$GLOBALS['__wp_users']['staff@example.com'] = $user;
		$this->wire_sign_in();

		vip_sso_test_roles_sign_in( 'staff@example.com', [ 'groups' => [ 'CMS-Editors' ] ], 'name-id' );

		$this->assertSame( [ 'editor' ], $user->roles_on( 2 ), 'Editor on the chosen site' );
		$this->assertSame( [], $user->roles_on( 1 ), 'nothing on the main site' );
		$this->assertSame( [], $user->roles_on( 5 ), 'nothing on a site that is not chosen' );
	}

	public function test_sign_in_gives_the_same_result_for_the_screen_and_the_constant(): void {
		$GLOBALS['__wp_filters'] = [];
		add_filter( 'wpsimplesaml_network_activated', '__return_true' );
		$this->wire_sign_in();

		$saved = sanitize_settings( $this->post( [ 'CMS-Editors' ], [ 'editor' ], [ '2,5' ] ) )['role_map'];

		$from_screen = new WP_User( 5, 'a@example.com' );
		$GLOBALS['__wp_users']['a@example.com']                   = $from_screen;
		$GLOBALS['__wp_site_options']['vip_simple_saml_settings'] = [ 'role_map' => $saved, 'role_attribute' => 'groups' ];
		vip_sso_test_roles_sign_in( 'a@example.com', [ 'groups' => [ 'CMS-Editors' ] ], 'n1' );

		$GLOBALS['__wp_site_options']['vip_simple_saml_settings'] = [ 'role_map' => [], 'role_attribute' => 'groups' ];
		putenv( 'VIP_SAML_ROLE_MAP={"CMS-Editors":{"sites":{"2":["editor"],"5":["editor"]}}}' );
		$from_constant = new WP_User( 6, 'b@example.com' );
		$GLOBALS['__wp_users']['b@example.com'] = $from_constant;
		vip_sso_test_roles_sign_in( 'b@example.com', [ 'groups' => [ 'CMS-Editors' ] ], 'n2' );

		foreach ( [ 1, 2, 5 ] as $site ) {
			$this->assertSame( $from_constant->roles_on( $site ), $from_screen->roles_on( $site ), "site $site" );
		}
		$this->assertSame( [ 'editor' ], $from_screen->roles_on( 5 ) );
	}

	public function test_sign_in_skips_a_deleted_site_and_still_applies_the_others(): void {
		$GLOBALS['__wp_site_options']['vip_simple_saml_settings'] = [ 'role_attribute' => 'groups', 'role_map' => [ 'CMS-Editors' => [ 'sites' => [ 2 => [ 'editor' ], 7 => [ 'editor' ], 9 => [ 'editor' ] ] ] ] ];
		$user = new WP_User( 5, 'staff@example.com' );
		$GLOBALS['__wp_users']['staff@example.com'] = $user;
		$this->wire_sign_in();

		vip_sso_test_roles_sign_in( 'staff@example.com', [ 'groups' => [ 'CMS-Editors' ] ], 'name-id' );

		$this->assertSame( [ 'editor' ], $user->roles_on( 2 ) );
		$this->assertSame( [], $user->roles_on( 7 ), 'deleted: skipped, not a fatal' );
		$this->assertSame( [], $user->roles_on( 9 ), 'another network: skipped' );
	}

	// --- preflight ------------------------------------------------------------

	public function test_preflight_names_sites_that_are_gone(): void {
		$map = [
			'A' => [ 'sites' => [ 2 => [ 'editor' ], 7 => [ 'editor' ] ] ],
			'B' => [ 'sites' => [ 9 => [ 'editor' ], 404 => [ 'editor' ] ] ],
			'C' => 'editor',
			'D' => [ 'network' => [ 'editor' ] ],
		];

		$this->assertSame( [ 'A' => [ 7 ], 'B' => [ 9, 404 ] ], role_map_unavailable_sites( $map ) );
		$this->assertSame( [], role_map_unavailable_sites( [ 'A' => [ 'sites' => [ 2 => [ 'editor' ] ] ] ] ) );
	}

	public function test_preflight_site_lookup_is_bounded_and_switches_no_blog(): void {
		$GLOBALS['__wp_switch_count'] = 0;
		$map                          = [ 'A' => [ 'sites' => array_fill_keys( range( 1000, 1400 ), [ 'editor' ] ) ] ];

		$gone = role_map_unavailable_sites( $map );

		$this->assertLessThanOrEqual( \WPVIP\SSO\Preflight\ROLE_MAP_SITES_EXAMINED, count( $gone['A'] ) );
		$this->assertSame( 0, $GLOBALS['__wp_switch_count'], 'the blog-switch budget is untouched' );
	}
}
