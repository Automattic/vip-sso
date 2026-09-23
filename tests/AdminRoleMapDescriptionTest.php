<?php

use PHPUnit\Framework\TestCase;

use function WPVIP\SSO\Admin\role_map_description;

// src/admin.php is not loaded by the bootstrap; it only defines functions,
// so loading it on its own is safe (AdminSanitizeTest does the same).
require_once dirname( __DIR__ ) . '/src/admin.php';

/**
 * The Role mapping field's help text has to describe what the site does:
 * roles are re-applied on every SSO sign-in while role management is on
 * (src/users.php reapply_roles_on_login()), not only on the first login,
 * and not at all when VIP_SAML_MANAGE_ROLES turns role management off.
 */
class AdminRoleMapDescriptionTest extends TestCase {

	protected function tearDown(): void {
		putenv( 'VIP_SAML_MANAGE_ROLES' );
	}

	public function test_describes_every_sign_in_not_first_login(): void {
		$text = role_map_description();

		$this->assertStringNotContainsString( 'first login', $text );
		$this->assertStringContainsString( 'every SSO sign-in', $text );
	}

	public function test_same_text_when_role_management_is_forced_on(): void {
		putenv( 'VIP_SAML_MANAGE_ROLES=true' );

		$this->assertStringContainsString( 'every SSO sign-in', role_map_description() );
	}

	public function test_says_mappings_are_not_applied_when_role_management_is_off(): void {
		putenv( 'VIP_SAML_MANAGE_ROLES=false' );
		$text = role_map_description();

		$this->assertStringContainsString( 'VIP_SAML_MANAGE_ROLES', $text );
		$this->assertStringContainsString( 'not applied', $text );
		$this->assertStringNotContainsString( 'every SSO sign-in', $text );
	}
}
