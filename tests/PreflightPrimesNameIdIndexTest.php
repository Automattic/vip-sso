<?php
/**
 * Preflight primes the NameID index option with its other network options
 * (PA-vip-sso-123, verify 0.9.6 r2 R2-02).
 *
 * PA-vip-sso-119 stopped reading vip_sso_name_id_index at init on WP-CLI, so
 * name_id_index_complete() in the preflight run became an uncached sitemeta
 * read: 27 queries on a multisite main site against a budget of 26. The
 * option joins the one wp_prime_network_option_caches() call instead.
 */

use PHPUnit\Framework\TestCase;

class PreflightPrimesNameIdIndexTest extends TestCase {

	public function test_name_id_index_option_is_in_the_primed_set(): void {
		$this->assertContains( \WPVIP\SSO\Security\NAME_ID_INDEX_OPTION, \WPVIP\SSO\Preflight\NETWORK_OPTIONS_READ );
		$this->assertSame( 'vip_sso_name_id_index', \WPVIP\SSO\Security\NAME_ID_INDEX_OPTION );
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
		$this->assertContains( 'vip_sso_name_id_index', $GLOBALS['__wp_prime_network_calls'][0][1] );
	}
}
