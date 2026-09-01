<?php

use PHPUnit\Framework\TestCase;

use function WPVIP\SimpleSaml\Security\allowed_hosts;
use function WPVIP\SimpleSaml\Security\force_sso;

class SecurityTest extends TestCase {

	protected function tearDown(): void {
		putenv( 'VIP_SAML_ALLOWED_HOSTS' );
		unset( $_ENV['VIP_SAML_ALLOWED_HOSTS'] );
		putenv( 'VIP_SAML_KILL_SWITCH' );
		unset( $_ENV['VIP_SAML_KILL_SWITCH'] );
	}

	public function test_no_extra_hosts_configured_passes_through(): void {
		$this->assertSame( [ 'existing.example.com' ], allowed_hosts( [ 'existing.example.com' ] ) );
	}

	public function test_bare_hostnames_are_merged_in(): void {
		putenv( 'VIP_SAML_ALLOWED_HOSTS=site-a.example.com, site-b.example.com' );

		$result = allowed_hosts( [ 'existing.example.com' ] );

		$this->assertSame( [ 'existing.example.com', 'site-a.example.com', 'site-b.example.com' ], array_values( $result ) );
	}

	public function test_full_urls_are_normalized_to_bare_hosts(): void {
		putenv( 'VIP_SAML_ALLOWED_HOSTS=https://site-a.example.com/some/path' );

		$result = allowed_hosts( [] );

		$this->assertSame( [ 'site-a.example.com' ], array_values( $result ) );
	}

	public function test_kill_switch_does_not_affect_allowed_hosts(): void {
		// allowed_hosts() has no kill-switch check of its own - it's a pure
		// allowlist filter, not a force/enable decision. Documenting that
		// explicitly here so a future change doesn't assume otherwise.
		putenv( 'VIP_SAML_KILL_SWITCH=true' );
		putenv( 'VIP_SAML_ALLOWED_HOSTS=site-a.example.com' );

		$this->assertSame( [ 'site-a.example.com' ], array_values( allowed_hosts( [] ) ) );
	}
}
