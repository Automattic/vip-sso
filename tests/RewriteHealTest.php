<?php
/**
 * PA-vip-sso-193: /sso/* routes work right after network activation.
 *
 * Upstream's rewrites() flushes once per site behind `wpsimplesaml_rr_flushed`
 * and never checks that the rule exists. heal_missing_sso_rewrite() keys on
 * the rule being missing from the stored rules and flushes at most once per
 * site per plugin version. Core and VIP's flush are shimmed: a flush is
 * counted, never performed.
 */

use PHPUnit\Framework\TestCase;

use function WPVIP\SSO\heal_missing_sso_rewrite;
use function WPVIP\SSO\sso_rewrite_rule_present;

use const WPVIP\SSO\REWRITE_HEALED_OPTION;
use const WPVIP\SSO\VERSION;

if ( ! function_exists( 'flush_rewrite_rules' ) ) {
	function flush_rewrite_rules( $hard = true ) {
		$GLOBALS['__wp_rewrite_flushes'][] = (bool) $hard;
	}
}

class RewriteHealTest extends TestCase {

	/** @var string */
	private string $log = '';

	/** @var string|false */
	private $previous_log = false;

	/** The rule add_rewrite_endpoint( 'sso', EP_ROOT, true ) stores. */
	private const SSO_RULE = 'sso(/(.*))?/?$';

	protected function setUp(): void {
		$GLOBALS['__wp_options']         = [];
		$GLOBALS['__wp_option_rows']     = [];
		$GLOBALS['__wp_rewrite_flushes'] = [];
		$GLOBALS['__wp_rri_flushes']     = 0;
		$GLOBALS['__wp_filters']['rri_flush_rules'] = [
			10 => [
				static function () {
					$GLOBALS['__wp_rri_flushes']++;
				},
			],
		];
		$this->log          = (string) tempnam( sys_get_temp_dir(), 'vip-sso-193' );
		$this->previous_log = ini_set( 'error_log', $this->log );
	}

	protected function tearDown(): void {
		ini_set( 'error_log', (string) $this->previous_log );
		unlink( $this->log );
		unset( $GLOBALS['__wp_filters']['rri_flush_rules'] );
		wp_installing( false );
	}

	private function store_rules( array $extra = [] ): void {
		$GLOBALS['__wp_options']['rewrite_rules'] = array_merge( [ '^wp-json/?$' => 'index.php?rest_route=/' ], $extra );
	}

	public function test_missing_rule_flushes_once_even_when_upstream_option_is_set(): void {
		$GLOBALS['__wp_options']['wpsimplesaml_rr_flushed'] = true;
		$this->store_rules();

		heal_missing_sso_rewrite();

		$this->assertSame( [ false ], $GLOBALS['__wp_rewrite_flushes'] );
		$this->assertSame( 1, $GLOBALS['__wp_rri_flushes'], 'the VIP flush hook upstream uses fires too' );
		$this->assertSame( VERSION, $GLOBALS['__wp_options'][ REWRITE_HEALED_OPTION ] );
		$this->assertStringContainsString( '"event":"sso_rewrite_healed"', (string) file_get_contents( $this->log ) );
	}

	public function test_flush_that_does_not_stick_cannot_loop(): void {
		$this->store_rules();

		for ( $request = 0; $request < 5; $request++ ) {
			heal_missing_sso_rewrite(); // The stored rules never gain the rule.
		}

		$this->assertCount( 1, $GLOBALS['__wp_rewrite_flushes'], 'one flush per site per plugin version' );
		$this->assertSame( 1, $GLOBALS['__wp_rri_flushes'] );
	}

	public function test_a_new_plugin_version_may_heal_again(): void {
		$this->store_rules();
		$GLOBALS['__wp_options'][ REWRITE_HEALED_OPTION ] = '0.0.1';

		heal_missing_sso_rewrite();

		$this->assertCount( 1, $GLOBALS['__wp_rewrite_flushes'] );
		$this->assertSame( VERSION, $GLOBALS['__wp_options'][ REWRITE_HEALED_OPTION ] );
	}

	public function test_present_rule_does_nothing(): void {
		$this->store_rules( [ self::SSO_RULE => 'index.php?&sso=$matches[2]' ] );

		heal_missing_sso_rewrite();

		$this->assertTrue( sso_rewrite_rule_present() );
		$this->assertSame( [], $GLOBALS['__wp_rewrite_flushes'] );
		$this->assertArrayNotHasKey( REWRITE_HEALED_OPTION, $GLOBALS['__wp_options'], 'a healthy site is not written to' );
	}

	/**
	 * @dataProvider nothing_to_judge
	 */
	public function test_no_stored_rules_means_no_flush( $stored ): void {
		if ( null !== $stored ) {
			$GLOBALS['__wp_options']['rewrite_rules'] = $stored;
		}

		heal_missing_sso_rewrite();

		$this->assertNull( sso_rewrite_rule_present() );
		$this->assertSame( [], $GLOBALS['__wp_rewrite_flushes'] );
	}

	public static function nothing_to_judge(): array {
		return [
			'never stored'      => [ null ],
			'plain permalinks'  => [ '' ],
			'empty array'       => [ [] ],
		];
	}

	public function test_no_flush_while_installing(): void {
		$this->store_rules();
		wp_installing( true );

		heal_missing_sso_rewrite();

		$this->assertSame( [], $GLOBALS['__wp_rewrite_flushes'] );
	}

	public function test_a_rule_that_only_resembles_sso_is_not_the_endpoint(): void {
		$this->store_rules( [ 'ssorted/?$' => 'index.php?x=1', '^sso-page/?$' => 'index.php?y=1' ] );

		$this->assertFalse( sso_rewrite_rule_present() );
	}

	/**
	 * Network activation: nothing runs for the network at once. Each site
	 * heals on its own next request, and a site that already has the rule is
	 * left alone.
	 */
	public function test_network_activation_heals_each_site_lazily(): void {
		$GLOBALS['__wp_is_multisite'] = true;
		$this->store_rules();

		$this->assertSame( [], $GLOBALS['__wp_rewrite_flushes'], 'activation itself flushes nothing' );

		heal_missing_sso_rewrite(); // The main site's first request.
		$this->assertCount( 1, $GLOBALS['__wp_rewrite_flushes'] );

		// A subsite whose stored rules already include the endpoint.
		unset( $GLOBALS['__wp_options'][ REWRITE_HEALED_OPTION ] );
		$this->store_rules( [ self::SSO_RULE => 'index.php?&sso=$matches[2]' ] );
		heal_missing_sso_rewrite();
		$this->assertCount( 1, $GLOBALS['__wp_rewrite_flushes'] );

		// A subsite that lacks it heals on its own request.
		$this->store_rules();
		heal_missing_sso_rewrite();
		$this->assertCount( 2, $GLOBALS['__wp_rewrite_flushes'] );

		$GLOBALS['__wp_is_multisite'] = false;
	}

	public function test_bootstrap_runs_the_heal_after_upstream_rewrites(): void {
		$filters                 = $GLOBALS['__wp_filters'];
		$GLOBALS['__wp_filters'] = [];

		try {
			\WPVIP\SSO\bootstrap();
			$init = $GLOBALS['__wp_filters']['init'] ?? [];
		} finally {
			$GLOBALS['__wp_filters'] = $filters;
		}

		$this->assertContains( 'WPVIP\\SSO\\heal_missing_sso_rewrite', $init[20] ?? [], 'init priority 20, after upstream rewrites() at 10' );
	}
}
