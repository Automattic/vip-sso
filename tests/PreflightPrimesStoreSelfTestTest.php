<?php
/**
 * Preflight primes the store self-test option with its other network options
 * (PA-vip-sso-135, verify 0.11.0 r2 V2-02).
 *
 * Store\status() reads vip_sso_store_self_test with get_site_option(). It was
 * not in the primed set, so on a multisite main site without a persistent
 * object cache it was a 28th uncached sitemeta query against a ceiling of 27.
 * The option joins the one wp_prime_network_option_caches() call instead.
 */

use PHPUnit\Framework\TestCase;

class PreflightPrimesStoreSelfTestTest extends TestCase {

	/** PA-vip-sso-201: these cases turn multisite and network mode on and left both on for the next class. */
	protected function tearDown(): void {
		$GLOBALS['__wp_is_multisite']        = false;
		$GLOBALS['__wp_filters']             = [];
		$GLOBALS['__wp_prime_network_calls'] = [];
	}

	public function test_self_test_option_is_in_the_primed_set(): void {
		$this->assertContains( \WPVIP\SSO\Store\SELF_TEST_OPTION, \WPVIP\SSO\Preflight\NETWORK_OPTIONS_READ );
		$this->assertSame( 'vip_sso_store_self_test', \WPVIP\SSO\Store\SELF_TEST_OPTION );
	}

	/** Verify 0.15.0 r1 F-02: the sp_keypair check's network option was a 29th query on a multisite main site. */
	public function test_the_managed_keypair_option_is_in_the_primed_set(): void {
		$this->assertContains( \WPVIP\SSO\Store\SP_KEYPAIR_OPTION, \WPVIP\SSO\Preflight\network_options_to_prime() );
		$this->assertSame( 'vip_sso_sp_keypair', \WPVIP\SSO\Store\SP_KEYPAIR_OPTION );

		$GLOBALS['__wp_prime_network_calls'] = [];
		$GLOBALS['__wp_is_multisite']        = true;
		add_filter( 'wpsimplesaml_network_activated', 'WPVIP\\SSO\\network_mode', 10 );
		\WPVIP\SSO\Preflight\prime_network_options();

		$this->assertContains( 'vip_sso_sp_keypair', $GLOBALS['__wp_prime_network_calls'][0][1], 'one query carries it' );
	}

	public function test_primed_set_has_no_duplicates(): void {
		$set = \WPVIP\SSO\Preflight\NETWORK_OPTIONS_READ;

		$this->assertSame( $set, array_values( array_unique( $set ) ) );
	}

	public function test_network_mode_prime_call_carries_the_option(): void {
		$GLOBALS['__wp_prime_network_calls'] = [];
		$GLOBALS['__wp_is_multisite']        = true;

		add_filter( 'wpsimplesaml_network_activated', 'WPVIP\\SSO\\network_mode', 10 );

		\WPVIP\SSO\Preflight\prime_network_options();

		$this->assertCount( 1, $GLOBALS['__wp_prime_network_calls'], 'one query for every network option' );
		$this->assertContains( 'vip_sso_store_self_test', $GLOBALS['__wp_prime_network_calls'][0][1] );
	}
}
