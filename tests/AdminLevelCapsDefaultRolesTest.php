<?php
/**
 * PA-vip-sso-102: ADMIN_LEVEL_CAPS grew by eight capabilities. Default roles
 * must not change: only Administrator (and Super Admin) hold them.
 *
 * @package WPVIP\SSO
 */

use PHPUnit\Framework\TestCase;

use function WPVIP\SSO\Preflight\grants_admin;

use const WPVIP\SSO\Preflight\ADMIN_LEVEL_CAPS;

class AdminLevelCapsDefaultRolesTest extends TestCase {

	private array $saved_roles = [];

	protected function setUp(): void {
		$this->saved_roles = $GLOBALS['__wp_roles'];

		// WordPress core's default non-administrator roles, as populate_roles_*()
		// in wp-admin/includes/schema.php defines them (editor, author,
		// contributor, subscriber). Editors hold unfiltered_html on single sites.
		$GLOBALS['__wp_roles'] = [
			'administrator' => [ 'manage_options' => true, 'edit_users' => true, 'edit_files' => true, 'update_core' => true, 'delete_plugins' => true, 'switch_themes' => true, 'edit_theme_options' => true, 'delete_users' => true, 'read' => true ],
			'editor'        => array_fill_keys( [ 'moderate_comments', 'manage_categories', 'manage_links', 'upload_files', 'unfiltered_html', 'edit_posts', 'edit_others_posts', 'edit_published_posts', 'publish_posts', 'edit_pages', 'edit_others_pages', 'edit_published_pages', 'publish_pages', 'delete_pages', 'delete_others_pages', 'delete_published_pages', 'delete_posts', 'delete_others_posts', 'delete_published_posts', 'delete_private_posts', 'edit_private_posts', 'read_private_posts', 'delete_private_pages', 'edit_private_pages', 'read_private_pages', 'read' ], true ),
			'author'        => array_fill_keys( [ 'upload_files', 'edit_posts', 'edit_published_posts', 'publish_posts', 'delete_posts', 'delete_published_posts', 'read' ], true ),
			'contributor'   => array_fill_keys( [ 'edit_posts', 'delete_posts', 'read' ], true ),
			'subscriber'    => [ 'read' => true ],
		];
	}

	protected function tearDown(): void {
		$GLOBALS['__wp_roles'] = $this->saved_roles;
	}

	public function test_the_new_capabilities_are_listed_and_unfiltered_html_is_not(): void {
		foreach ( [ 'edit_files', 'update_core', 'delete_plugins', 'switch_themes', 'edit_theme_options', 'delete_users', 'manage_sites', 'create_sites' ] as $cap ) {
			$this->assertContains( $cap, ADMIN_LEVEL_CAPS, $cap );
		}

		$this->assertNotContains( 'unfiltered_html', ADMIN_LEVEL_CAPS );
	}

	public function test_no_default_role_but_administrator_is_administrator_level(): void {
		$this->assertTrue( grants_admin( [ 'administrator' ] ) );

		foreach ( [ 'editor', 'author', 'contributor', 'subscriber' ] as $role ) {
			$this->assertFalse( grants_admin( [ $role ] ), $role );
		}
	}

	/** @dataProvider provide_new_caps */
	public function test_a_custom_role_with_one_new_capability_is_administrator_level( string $cap ): void {
		$GLOBALS['__wp_roles']['custom'] = [ 'read' => true, $cap => true ];

		$this->assertTrue( grants_admin( [ 'custom' ] ), $cap );
	}

	public static function provide_new_caps(): array {
		$caps = [ 'edit_files', 'update_core', 'delete_plugins', 'switch_themes', 'edit_theme_options', 'delete_users', 'manage_sites', 'create_sites' ];

		return array_combine( $caps, array_map( static fn( $c ) => [ $c ], $caps ) );
	}
}
