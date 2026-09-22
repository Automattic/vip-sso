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

require_once dirname( __DIR__ ) . '/src/admin.php';

/**
 * The settings sanitizer, which WordPress may run more than once per save.
 */
class AdminSanitizeTest extends TestCase {

	protected function tearDown(): void {
		$GLOBALS['__wp_options'] = [];
		$GLOBALS['__wp_filters'] = [];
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
}
