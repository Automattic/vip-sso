<?php

use PHPUnit\Framework\TestCase;

use function WPVIP\SSO\Admin\add_users_network_description;
use function WPVIP\SSO\Admin\role_management_description;

require_once dirname( __DIR__ ) . '/src/admin.php';

/**
 * PA-vip-sso-196: in network mode the Multisite access checkbox does not
 * limit a plain role mapping or the default role, which apply to every site
 * (src/users.php apply_network_roles()). The Multisite access and SSO Role
 * Management descriptions say so and point to the Role mapping table.
 */
class AdminNetworkMembershipTextTest extends TestCase {

	private function admin_source(): string {
		return (string) file_get_contents( dirname( __DIR__ ) . '/src/admin.php' );
	}

	public function test_multisite_access_text_states_network_wide_scope(): void {
		$text = add_users_network_description();

		$this->assertStringContainsString( 'apply to every site in the network', $text );
		$this->assertStringContainsString( 'whatever this checkbox says', $text );
		$this->assertStringContainsString( 'only controls sites where no role is mapped', $text );
		// PA-vip-sso-203: the Sites column of the table does it, no constant needed.
		$this->assertStringNotContainsString( 'VIP_SAML_ROLE_MAP', $text );
		$this->assertStringContainsString( 'Sites column of the Role mapping table', $text );
		$this->assertStringContainsString( 'docs/guides/role-mapping.md', $text );
	}

	public function test_multisite_access_text_is_translatable_and_escaped_on_output(): void {
		$source = $this->admin_source();

		$this->assertMatchesRegularExpression( "/return __\\( 'With role management on,[^']*', 'vip-sso' \\);/", $source );
		$this->assertStringContainsString( 'esc_html( add_users_network_description() )', $source );
		$this->assertStringContainsString( 'id="vip-sso-add-users-to-site-network"', $source );
		$this->assertStringContainsString( '<?php if ( is_network_mode() ) : ?>', $source );
	}

	public function test_role_management_text_links_to_the_role_map_table(): void {
		$html = role_management_description();

		$this->assertStringContainsString( '<a href="#vip-sso-role-map">Role mapping</a>', $html );
		$this->assertStringContainsString( 'default role', $html );
		$this->assertStringContainsString( 'docs/guides/role-mapping.md', $html );
		$this->assertStringContainsString( 'Multisite role mapping', $html );
	}

	public function test_the_anchor_target_exists_on_the_same_screen(): void {
		$source = $this->admin_source();

		$this->assertStringContainsString( 'id="vip-sso-role-map"', $source );
		$this->assertStringContainsString( 'href="#vip-sso-role-map"', $source );
	}

	public function test_role_management_field_is_wrapped_with_description(): void {
		$source = $this->admin_source();

		$this->assertStringContainsString( "render_role_management_field( \$role_management, \$args )", $source );
		$this->assertStringContainsString( 'id="sso_role_management-description"', $source );
	}

	public function test_docs_carry_the_same_note(): void {
		$root = dirname( __DIR__ ) . '/docs/guides/';

		foreach ( array( 'multisite.md', 'role-mapping.md' ) as $file ) {
			$doc = (string) file_get_contents( $root . $file );

			$this->assertStringContainsString( 'Site membership in network mode', $doc, $file );
			$this->assertStringContainsString( 'apply to every site in the network', $doc, $file );
		}
	}
}
