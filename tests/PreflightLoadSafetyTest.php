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

	/**
	 * The class, not one constant (I-6): a fresh PHP process that requires
	 * only vendor/autoload.php must load every autoload "files" entry without
	 * a fatal. A file-scope reference to anything outside that list fails here.
	 */
	public function test_vendor_autoload_alone_loads_in_a_fresh_process(): void {
		$autoload = dirname( __DIR__ ) . '/vendor/autoload.php';
		$this->assertFileExists( $autoload );

		$output = [];
		$status = 1;
		exec( escapeshellarg( PHP_BINARY ) . ' -r ' . escapeshellarg( 'require ' . var_export( $autoload, true ) . ';' ) . ' 2>&1', $output, $status );

		$this->assertSame( 0, $status, "vendor/autoload.php alone must load cleanly:\n" . implode( "\n", $output ) );
	}
}
