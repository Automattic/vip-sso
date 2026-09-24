<?php

use PHPUnit\Framework\TestCase;

use function WPVIP\SSO\Admin\sanitize_settings;

// src/admin.php is not loaded by the bootstrap (its screens are covered by
// the e2e suite). The sanitizer is plain data in, data out, so it is loaded
// here on its own with the few WP functions it calls.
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

// Settings errors: captured, so a test can assert what the admin is told.
if ( ! function_exists( 'add_settings_error' ) ) {
	function add_settings_error( $setting, $code, $message, $type = 'error' ) {
		$GLOBALS['__settings_errors'][] = compact( 'setting', 'code', 'message', 'type' );
	}
}

if ( ! function_exists( 'is_network_admin' ) ) {
	function is_network_admin() {
		return ! empty( $GLOBALS['__wp_is_network_admin'] );
	}
}

if ( ! defined( 'MINUTE_IN_SECONDS' ) ) {
	define( 'MINUTE_IN_SECONDS', 60 );
}

require_once dirname( __DIR__ ) . '/src/admin.php';

/**
 * The settings sanitizer, which WordPress may run more than once per save.
 */
class AdminSanitizeTest extends TestCase {

	protected function setUp(): void {
		$GLOBALS['__settings_errors'] = [];
	}

	protected function tearDown(): void {
		$GLOBALS['__wp_options']          = [];
		$GLOBALS['__wp_filters']          = [];
		$GLOBALS['__settings_errors']     = [];
		$GLOBALS['__wp_is_network_admin'] = false;
		$GLOBALS['__wp_site_transients']  = [];
	}

	private function error_messages(): array {
		return array_column( $GLOBALS['__settings_errors'], 'message' );
	}

	private function posted(): array {
		return [
			'role_attribute'  => 'groups',
			'default_role'    => 'contributor',
			'role_map_groups' => [ 'CMS-Reviewers', '', 'CMS-Editors', 'CMS-Bogus' ],
			'role_map_roles'  => [ 'author', 'editor', 'editor', 'not-a-role' ],
		];
	}

	public function test_row_pairs_become_a_group_to_role_map(): void {
		$clean = sanitize_settings( $this->posted() );

		$this->assertSame( [ 'CMS-Reviewers' => 'author', 'CMS-Editors' => 'editor' ], $clean['role_map'] );
		$this->assertSame( 'contributor', $clean['default_role'] );
	}

	public function test_a_second_pass_over_its_own_output_keeps_the_map(): void {
		// update_option() -> add_option() on a first save: sanitize(sanitize(x)).
		$once  = sanitize_settings( $this->posted() );
		$twice = sanitize_settings( $once );

		$this->assertSame( $once, $twice );
	}

	public function test_the_already_converted_shape_is_still_validated(): void {
		$clean = sanitize_settings( [
			'role_map' => [
				'CMS-Editors' => 'editor',
				'CMS-Bogus'   => 'not-a-role',
				'CMS-Nested'  => [ 'network' => [ 'superadmin' ] ],
				''            => 'editor',
			],
		] );

		$this->assertSame( [ 'CMS-Editors' => 'editor' ], $clean['role_map'] );
	}

	public function test_a_row_with_an_unassignable_role_is_reported_not_silently_dropped(): void {
		$clean = sanitize_settings( [
			'role_map_groups' => [ 'Good', 'Sneaky-Group' ],
			'role_map_roles'  => [ 'editor', 'superadmin' ],
		] );

		$this->assertSame( [ 'Good' => 'editor' ], $clean['role_map'] );
		$this->assertCount( 1, $GLOBALS['__settings_errors'] );
		$error = $GLOBALS['__settings_errors'][0];
		$this->assertSame( 'error', $error['type'] );
		$this->assertSame( 'vip_simple_saml_settings', $error['setting'] );
		$this->assertStringContainsString( 'Sneaky-Group', $error['message'] );
		$this->assertStringContainsString( 'superadmin', $error['message'] );
		$this->assertStringContainsString( 'not saved', $error['message'] );
	}

	public function test_blank_group_rows_are_dropped_silently(): void {
		// The spare row the table always renders, and a mapping removed by
		// clearing its group (the no-JavaScript way to remove one).
		$clean = sanitize_settings( [
			'role_map_groups' => [ '', '  ', 'CMS-Editors' ],
			'role_map_roles'  => [ '', 'administrator', 'editor' ],
		] );

		$this->assertSame( [ 'CMS-Editors' => 'editor' ], $clean['role_map'] );
		$this->assertSame( [], $GLOBALS['__settings_errors'] );
	}

	public function test_each_dropped_row_gets_its_own_uniquely_coded_error(): void {
		sanitize_settings( $this->posted() );
		sanitize_settings( [
			'role_map_groups' => [ 'A', 'B' ],
			'role_map_roles'  => [ 'nope', 'nada' ],
		] );

		$codes = array_column( $GLOBALS['__settings_errors'], 'code' );
		$this->assertCount( 3, $codes );
		$this->assertSame( array_values( array_unique( array_slice( $codes, 1 ) ) ), array_slice( $codes, 1 ), 'codes are notice ids, so they must not repeat within a save' );
	}

	public function test_a_duplicate_group_is_reported_and_the_last_row_wins(): void {
		$clean = sanitize_settings( [
			'role_map_groups' => [ 'CMS-Editors', 'CMS-Editors' ],
			'role_map_roles'  => [ 'administrator', 'editor' ],
		] );

		$this->assertSame( [ 'CMS-Editors' => 'editor' ], $clean['role_map'] );
		$this->assertCount( 1, $GLOBALS['__settings_errors'] );
		$this->assertStringContainsString( 'more than once', $this->error_messages()[0] );
	}

	public function test_group_names_are_escaped_in_the_message(): void {
		sanitize_settings( [
			'role_map_groups' => [ 'A&B "quoted"' ],
			'role_map_roles'  => [ 'nope' ],
		] );

		$this->assertStringContainsString( 'A&amp;B', $this->error_messages()[0] );
	}

	public function test_the_second_pass_on_a_first_save_adds_no_errors(): void {
		$once = sanitize_settings( $this->posted() );
		$GLOBALS['__settings_errors'] = [];

		sanitize_settings( $once );

		$this->assertSame( [], $GLOBALS['__settings_errors'] );
	}

	public function test_network_settings_errors_wait_in_a_transient_for_the_next_screen(): void {
		$GLOBALS['__wp_is_network_admin'] = true;

		sanitize_settings( [
			'role_map_groups' => [ 'Sneaky-Group' ],
			'role_map_roles'  => [ 'superadmin' ],
		] );

		$this->assertSame( [], $GLOBALS['__settings_errors'], 'Network Settings never shows settings errors' );
		$pending = get_site_transient( \WPVIP\SSO\Admin\network_errors_key() );
		$this->assertIsArray( $pending );
		$this->assertCount( 1, $pending );
		$this->assertStringContainsString( 'Sneaky-Group', reset( $pending ) );
	}

	public function test_a_group_with_no_role_selected_is_ignored_and_reported(): void {
		// A new row starts on "Select a role" (value ""), so a group typed
		// without picking a role maps to nothing, rather than to the first
		// role in the list (Administrator).
		$clean = sanitize_settings( [
			'role_map_groups' => [ 'CMS-Forgot-Role', 'CMS-Editors', '' ],
			'role_map_roles'  => [ '', 'editor', '' ],
		] );

		$this->assertSame( [ 'CMS-Editors' => 'editor' ], $clean['role_map'] );
		$this->assertCount( 1, $GLOBALS['__settings_errors'] );
		$this->assertStringContainsString( 'CMS-Forgot-Role', $this->error_messages()[0] );
		$this->assertStringContainsString( 'no WordPress role was selected', $this->error_messages()[0] );
	}

	public function test_a_group_with_no_role_posted_at_all_is_ignored_and_reported(): void {
		// More groups than roles (a crafted or truncated POST).
		$clean = sanitize_settings( [
			'role_map_groups' => [ 'CMS-Editors', 'CMS-Orphan' ],
			'role_map_roles'  => [ 'editor' ],
		] );

		$this->assertSame( [ 'CMS-Editors' => 'editor' ], $clean['role_map'] );
		$this->assertCount( 1, $GLOBALS['__settings_errors'] );
		$this->assertStringContainsString( 'CMS-Orphan', $this->error_messages()[0] );
	}
}
