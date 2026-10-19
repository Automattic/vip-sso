<?php

use PHPUnit\Framework\TestCase;

/**
 * Load safety for src/preflight.php, which composer loads through its "files"
 * autoload without src/dashboard.php. A file-scope expression there must not
 * reference a constant from a file outside that list.
 */
class PreflightLoadSafetyTest extends TestCase {

	public function test_network_options_read_literal_matches_dashboard_roles_option(): void {
		require_once dirname( __DIR__ ) . '/src/dashboard.php';

		$this->assertContains( \WPVIP\SSO\Dashboard\ROLES_OPTION, \WPVIP\SSO\Preflight\NETWORK_OPTIONS_READ );
		$this->assertSame( 'vip_simple_saml_dashboard_roles', \WPVIP\SSO\Dashboard\ROLES_OPTION );
	}
}
