<?php
/**
 * PA-vip-sso-173: the readers of the administrator census (0.14.0 plan 3.2).
 *
 * `wp vip-sso preflight` counts live with a budget; the `vip-sso/preflight`
 * ability reads the snapshot and counts nothing; the wording says what
 * happened when a read failed or ran out of time. The settings notice has its
 * own file (AdminUnboundAdminsNoticeTest); the CLI's failed-read wording is in
 * IdentityCliTest. Each case below fails on faa6940.
 */

use PHPUnit\Framework\TestCase;

use function WPVIP\SSO\Identity\reset_request_state;
use function WPVIP\SSO\Preflight\check_identity_binding;
use function WPVIP\SSO\Preflight\identity_binding_census_warns;

require_once __DIR__ . '/shims/abilities-recorder.php';
require_once dirname( __DIR__ ) . '/src/abilities.php';

class CensusReadersTest extends TestCase {

	private const CONFIG = [ 'idp' => [ 'entityId' => 'https://idp.example.test/' ] ];

	/** Generation tokens in Census\generation()'s form (32 hex characters). */
	private const TOKEN_A = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
	private const TOKEN_B = 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';

	/** @var mixed */
	private static $default_roles;

	public static function setUpBeforeClass(): void {
		self::$default_roles = $GLOBALS['__wp_roles'];
	}

	protected function setUp(): void {
		error_reporting( error_reporting() & ~E_DEPRECATED );
		$this->reset_state();
		add_filter(
			'wpsimplesaml_config',
			static function () {
				return self::CONFIG;
			}
		);
	}

	protected function tearDown(): void {
		$this->reset_state();
	}

	private function reset_state(): void {
		foreach ( [ 'VIP_SAML_IDENTITY_BINDING', 'VIP_SAML_KILL_SWITCH', 'VIP_SAML_NETWORK_MODE' ] as $name ) {
			putenv( $name );
		}

		$GLOBALS['__vip_env']             = [];
		$GLOBALS['__wp_filters']          = [];
		$GLOBALS['__wp_options']          = [];
		$GLOBALS['__wp_site_options']     = [];
		$GLOBALS['__wp_users']            = [];
		$GLOBALS['__wp_user_meta']        = [];
		$GLOBALS['__wp_super_admins']     = [];
		$GLOBALS['__wp_is_multisite']     = false;
		$GLOBALS['__wp_write_calls']      = [];
		$GLOBALS['__wp_user_queries']     = [];
		$GLOBALS['__wp_meta_cache_calls'] = [];
		$GLOBALS['__wp_cron']             = [];
		$GLOBALS['__wp_roles']            = self::$default_roles ?: $GLOBALS['__wp_roles'];
		$GLOBALS['wpdb']->reset();
		unset( $GLOBALS['wp_filter'] );
		reset_request_state();
	}

	private function admin( int $id ): void {
		$user                                           = new WP_User( $id, "a{$id}@example.test" );
		$user->roles                                    = [ 'administrator' ];
		// The capabilities row WordPress keeps for these roles: the census reads it (0.14.0).
		if ( [ 'administrator' ] ) {
			$GLOBALS['__wp_user_meta'][ $id ][ \WPVIP\SSO\Store\capabilities_key( get_current_blog_id() ) ] = array_fill_keys( [ 'administrator' ], true );
		}
		$user->user_login                               = "admin{$id}";
		$GLOBALS['__wp_users'][ "a{$id}@example.test" ] = $user;
	}

	private function store_snapshot( array $over = [], bool $stale = false ): void {
		$snapshot = $over + [
			'v'              => 1,
			'unbound'        => 2,
			'total'          => 5,
			'scope'          => 'site',
			'sites_examined' => 1,
			'sites_total'    => 1,
			'complete'       => true,
			'more'           => false,
			'read_error'     => '',
			'computed_at'    => 1700000000,
			'generation'     => self::TOKEN_A,
		];
		$token    = $stale ? self::TOKEN_B : self::TOKEN_A;

		// The census store: site options in network mode; the token is a site option on any multisite.
		if ( \WPVIP\SSO\Identity\counts_network_wide() ) {
			$GLOBALS['__wp_site_options']['vip_sso_census'] = $snapshot;
		} else {
			$GLOBALS['__wp_options']['vip_sso_census'] = $snapshot;
		}

		if ( is_multisite() ) {
			$GLOBALS['__wp_site_options']['vip_sso_census_generation'] = $token;
		} else {
			$GLOBALS['__wp_options']['vip_sso_census_generation'] = $token;
		}
	}

	/** A snapshot is current only inside CENSUS_MAX_AGE; these tests use a fresh time. */
	private function fresh( array $over = [] ): array {
		return $over + [ 'computed_at' => time() ];
	}

	private function snapshot_check( array $config = self::CONFIG ): array {
		return check_identity_binding( $config, \WPVIP\SSO\Identity\MAX_EXAMINED, 'snapshot' );
	}

	// --- the snapshot read (the ability) ---------------------------------------

	public function test_the_snapshot_read_counts_nothing_and_writes_nothing_when_current(): void {
		$this->admin( 1 );
		$this->store_snapshot( $this->fresh( [ 'unbound' => 2, 'total' => 5 ] ) );
		$GLOBALS['wpdb']->reset();
		$GLOBALS['__wp_write_calls'] = [];

		$check = $this->snapshot_check();

		$this->assertSame( [], $GLOBALS['wpdb']->queries, 'no store statement' );
		$this->assertSame( [], $GLOBALS['__wp_user_queries'], 'no account query' );
		$this->assertSame( [], $GLOBALS['__wp_meta_cache_calls'], 'no usermeta read' );
		$this->assertSame( [], $GLOBALS['__wp_write_calls'] );
		$this->assertSame( 'warn', $check['status'] );
		$this->assertSame( 'snapshot', $check['detail']['census_source'] );
		$this->assertSame( 2, $check['detail']['unbound_count'] );
		$this->assertSame( 5, $check['detail']['total_admin_level'] );
		$this->assertSame( false, $check['detail']['stale'] );
		$this->assertSame( $GLOBALS['__wp_options']['vip_sso_census']['computed_at'], $check['detail']['computed_at'] );
		$this->assertStringContainsString( '2 administrator-level account(s) are not bound to an SSO identity', $check['message'] );
		$this->assertArrayNotHasKey( 'unbound_ids', $check['detail'], 'the snapshot holds numbers only' );
	}

	public function test_a_current_snapshot_with_none_unbound_passes_and_names_the_count(): void {
		$this->store_snapshot( $this->fresh( [ 'unbound' => 0, 'total' => 4 ] ) );

		$check = $this->snapshot_check();

		$this->assertSame( 'pass', $check['status'] );
		$this->assertSame( 'Every administrator-level account is bound or approved for its next sign-in (4 counted).', $check['message'] );
	}

	public function test_a_current_snapshot_of_no_administrators_passes_and_says_so(): void {
		$this->store_snapshot( $this->fresh( [ 'unbound' => 0, 'total' => 0 ] ) );

		$check = $this->snapshot_check();

		$this->assertSame( 'pass', $check['status'] );
		$this->assertSame( 'There are no administrator-level accounts to bind.', $check['message'] );
	}

	/**
	 * Red on faa6940: the ability counted live, however large the network. Books nothing (SecUnit, 0.14.0 fix batch
	 * 1; red on e16c346, which booked the census job from the ability).
	 */
	public function test_no_snapshot_is_a_skip_that_says_no_count_is_stored_and_books_nothing(): void {
		$this->admin( 1 );
		$GLOBALS['wpdb']->reset();

		$check = $this->snapshot_check();

		$this->assertSame( 'skip', $check['status'] );
		$this->assertSame( 'No count of administrator-level accounts that are not bound is stored yet. Opening the SSO settings screen starts one; run `wp vip-sso preflight` for the count now.', $check['message'] );
		$this->assertSame( 'snapshot', $check['detail']['census_source'] );
		$this->assertNull( $check['detail']['computed_at'] );
		$this->assertSame( [], $GLOBALS['wpdb']->queries );
		$this->assertSame( [], $GLOBALS['__wp_user_queries'] );
		$this->assertSame( [], $GLOBALS['__wp_cron'], 'no census job booked' );
	}

	public function test_no_snapshot_still_reports_another_warning_as_a_warning(): void {
		putenv( 'VIP_SAML_NAMEID_FORMAT=urn:oasis:names:tc:SAML:2.0:nameid-format:transient' );

		try {
			$check = $this->snapshot_check();
		} finally {
			putenv( 'VIP_SAML_NAMEID_FORMAT' );
		}

		$this->assertSame( 'warn', $check['status'] );
		$this->assertStringContainsString( 'requests a transient NameID', $check['message'] );
		$this->assertStringContainsString( 'No count of administrator-level accounts that are not bound is stored yet.', $check['message'] );
	}

	/** Red on e16c346: the ability booked the census job. */
	public function test_a_stale_snapshot_shows_the_old_count_says_it_is_out_of_date_and_books_nothing(): void {
		$this->store_snapshot( $this->fresh( [ 'unbound' => 3 ] ), true );

		$check = $this->snapshot_check();

		$this->assertSame( 'warn', $check['status'] );
		$this->assertTrue( $check['detail']['stale'] );
		$this->assertSame( 3, $check['detail']['unbound_count'] );
		$this->assertStringContainsString( 'The count is out of date; this is the previous one. Opening the SSO settings screen updates it', $check['message'] );
		$this->assertSame( [], $GLOBALS['__wp_cron'], 'no census job booked' );
	}

	/**
	 * A snapshot whose read failed: never a pass, says the numbers may be low, and says it is out of date only for a
	 * transient failure (assembly 0.14.0). The ability books no retry itself (fix batch 1): the settings screen does.
	 */
	public function test_a_snapshot_whose_read_failed_warns_and_retries_only_a_transient_failure(): void {
		$this->store_snapshot( $this->fresh( [ 'unbound' => 0, 'total' => 0, 'complete' => false, 'read_error' => 'transient', 'sites_examined' => 0, 'sites_total' => 0 ] ) );

		$check = $this->snapshot_check();

		$this->assertSame( 'warn', $check['status'], 'a failed read that counted none is not a pass' );
		$this->assertSame( 'transient', $check['detail']['read_error'] );
		$this->assertStringContainsString( 'The last count could not read every administrator-level account, so these numbers may be low.', $check['message'] );
		$this->assertStringContainsString( 'The count is out of date', $check['message'] );
		$this->assertSame( [], $GLOBALS['__wp_cron'], 'no census job booked' );

		$this->store_snapshot( $this->fresh( [ 'unbound' => 0, 'total' => 0, 'complete' => false, 'read_error' => 'permanent', 'sites_examined' => 0, 'sites_total' => 0 ] ) );

		$check = $this->snapshot_check();

		$this->assertSame( 'warn', $check['status'] );
		$this->assertStringNotContainsString( 'out of date', $check['message'], 'the job would fail the same way' );
		$this->assertSame( [], $GLOBALS['__wp_cron'] );
	}

	public function test_needs_recount_skips_only_a_permanent_failure_under_the_current_token_and_age(): void {
		$this->store_snapshot( $this->fresh() );
		$current = \WPVIP\SSO\Census\snapshot();

		$this->assertFalse( \WPVIP\SSO\Census\needs_recount( $current ), 'current' );
		$this->assertTrue( \WPVIP\SSO\Census\needs_recount( [ 'read_error' => 'transient' ] + $current ) );
		$this->assertFalse( \WPVIP\SSO\Census\needs_recount( [ 'read_error' => 'permanent' ] + $current ) );
		$this->assertTrue( \WPVIP\SSO\Census\needs_recount( [ 'read_error' => 'permanent', 'generation' => self::TOKEN_B ] + $current ), 'a bump since' );
		$this->assertTrue( \WPVIP\SSO\Census\needs_recount( [ 'read_error' => 'permanent', 'computed_at' => time() - \WPVIP\SSO\Census\CENSUS_MAX_AGE - 1 ] + $current ), 'past the age' );
	}

	public function test_a_stale_snapshot_that_counted_none_is_not_a_pass(): void {
		$this->store_snapshot( $this->fresh( [ 'unbound' => 0, 'total' => 4 ] ), true );

		$this->assertSame( 'warn', $this->snapshot_check()['status'] );
	}

	public function test_an_incomplete_snapshot_says_how_far_it_got_and_is_not_a_pass(): void {
		// A network snapshot is read in network mode only (Census\snapshot() checks the scope).
		$GLOBALS['__wp_is_multisite'] = true;
		add_filter( 'wpsimplesaml_network_activated', '__return_true' );
		$this->store_snapshot( $this->fresh( [ 'unbound' => 0, 'total' => 4, 'complete' => false, 'more' => true, 'sites_examined' => 40, 'sites_total' => 90, 'scope' => 'network' ] ) );

		$check = $this->snapshot_check();

		$this->assertSame( 'warn', $check['status'] );
		$this->assertTrue( $check['detail']['truncated'] );
		$this->assertSame( 'network', $check['detail']['scope'] );
		$this->assertStringContainsString( 'More administrator-level accounts may exist than were examined.', $check['message'] );
		$this->assertStringContainsString( '40 of 90 sites examined so far.', $check['message'] );
	}

	public function test_first_login_mode_keeps_its_own_warning_on_the_snapshot_read(): void {
		putenv( 'VIP_SAML_IDENTITY_BINDING=first-login' );
		$this->store_snapshot( $this->fresh( [ 'unbound' => 1 ] ) );

		$check = $this->snapshot_check();

		$this->assertSame( 'first-login', $check['detail']['mode'] );
		$this->assertStringContainsString( 'Identity binding is first-login and 1 administrator-level account(s) are not bound', $check['message'] );
	}

	public function test_the_off_mode_reads_no_snapshot_and_books_nothing(): void {
		putenv( 'VIP_SAML_IDENTITY_BINDING=off' );

		$check = $this->snapshot_check();

		$this->assertSame( 'warn', $check['status'] );
		$this->assertArrayNotHasKey( 'census_source', $check['detail'] );
		$this->assertSame( [], $GLOBALS['__wp_cron'] );
	}

	// --- the ability --------------------------------------------------------------

	private function ability_check( ?array $input = null ): array {
		$report = \WPVIP\SSO\Abilities\preflight( $input ?? [] );

		return array_values( array_filter( $report['checks'], static fn( $c ) => 'identity_binding' === $c['id'] ) )[0];
	}

	/** Red on faa6940: the ability's identity_binding was a live count with no source. */
	public function test_the_ability_reads_the_snapshot_and_says_so(): void {
		$this->admin( 1 );
		$this->admin( 2 );
		$this->store_snapshot( $this->fresh( [ 'unbound' => 7, 'total' => 9 ] ) );
		$GLOBALS['wpdb']->reset();
		$GLOBALS['__wp_user_queries']     = [];
		$GLOBALS['__wp_meta_cache_calls'] = [];

		$check = $this->ability_check();

		$this->assertSame( 'snapshot', $check['detail']['census_source'] );
		$this->assertSame( 7, $check['detail']['unbound_count'], 'the snapshot, not the two accounts here' );
		$this->assertIsInt( $check['detail']['computed_at'] );
		$this->assertSame( [], array_filter( $GLOBALS['wpdb']->queries, static fn( $q ) => false !== stripos( (string) $q, 'capabilities' ) ), 'no role_holders() statement' );
		$this->assertSame( [], $GLOBALS['__wp_user_queries'] );
		$this->assertSame( [], $GLOBALS['__wp_meta_cache_calls'] );
	}

	/**
	 * The vip-sso/preflight ability is read-only (SecUnit, 0.14.0 fix batch 1): with no snapshot, a stale one, or a
	 * failed one, the whole ability call books no census job and writes nothing. Only the settings screen books
	 * (Admin\unbound_admins_notice()). Red on e16c346: the ability called Census\ensure_booked().
	 *
	 * @dataProvider snapshots_that_want_a_count
	 */
	public function test_the_ability_never_books_the_census_job_or_writes( ?array $stored, bool $stale ): void {
		$this->admin( 1 );

		if ( null !== $stored ) {
			$this->store_snapshot( $this->fresh( $stored ), $stale );
		}

		$GLOBALS['__wp_cron']        = [];
		$GLOBALS['__wp_write_calls'] = [];

		$check = $this->ability_check();

		$this->assertSame( 'snapshot', $check['detail']['census_source'] );
		$this->assertSame( [], $GLOBALS['__wp_cron'], 'no census job booked' );
		$this->assertSame( [], $GLOBALS['__wp_write_calls'], 'no write of any kind' );
		$this->assertStringContainsString( 'wp vip-sso preflight', $check['message'] );
	}

	public static function snapshots_that_want_a_count(): array {
		return [
			'no snapshot'        => [ null, false ],
			'stale snapshot'     => [ [ 'unbound' => 3 ], true ],
			'transient failure'  => [ [ 'unbound' => 0, 'total' => 0, 'complete' => false, 'read_error' => 'transient', 'sites_examined' => 0, 'sites_total' => 0 ], false ],
		];
	}

	/** The source holds no ensure_booked() call: the read-only ability cannot reach one through preflight. */
	public function test_preflight_and_the_abilities_never_call_ensure_booked(): void {
		foreach ( [ 'preflight.php', 'abilities.php' ] as $file ) {
			$this->assertStringNotContainsString( 'ensure_booked', (string) file_get_contents( dirname( __DIR__ ) . '/src/' . $file ), $file );
		}
	}

	public function test_the_cli_report_counts_live_and_says_so(): void {
		$this->admin( 1 );
		$this->store_snapshot( $this->fresh( [ 'unbound' => 7 ] ) );

		$report = \WPVIP\SSO\Preflight\run();
		$check  = array_values( array_filter( $report['checks'], static fn( $c ) => 'identity_binding' === $c['id'] ) )[0];

		$this->assertSame( 'live', $check['detail']['census_source'] );
		$this->assertSame( 1, $check['detail']['unbound_count'], 'counted now, whatever the snapshot holds' );
	}

	public function test_the_ability_passes_the_snapshot_source_and_nothing_the_caller_sends_chooses_it(): void {
		$source = (string) file_get_contents( dirname( __DIR__ ) . '/src/abilities.php' );
		$this->assertStringContainsString( "'census'           => 'snapshot',", $source );

		$schema = \WPVIP\SSO\Abilities\preflight_output_schema();
		$this->assertArrayNotHasKey( 'census', $schema['properties'], 'the output schema has no census input' );

		$this->store_snapshot( $this->fresh( [ 'unbound' => 4 ] ) );
		$check = $this->ability_check( [ 'census' => 'live', 'expiry_warn_days' => 30 ] );

		$this->assertSame( 'snapshot', $check['detail']['census_source'], 'an input named census is not read' );
	}

	// --- the wording --------------------------------------------------------------

	private function accounts( array $over = [] ): array {
		return $over + [
			'ids'            => [ 1, 2, 3 ],
			'total'          => 3,
			'truncated'      => false,
			'scope'          => 'network',
			'more'           => false,
			'sites_examined' => 10,
			'sites_total'    => 10,
			'complete'       => true,
			'read_error'     => '',
		];
	}

	public function test_a_complete_read_has_no_warning(): void {
		$this->assertSame( [], identity_binding_census_warns( $this->accounts() ) );
	}

	/** Red on faa6940: no budget, so no sentence. */
	public function test_past_the_budget_the_check_warns_with_the_sites_examined(): void {
		$warns = identity_binding_census_warns( $this->accounts( [ 'complete' => false, 'sites_examined' => 640, 'sites_total' => 5000 ] ) );

		$this->assertSame( [ 'The count reached its 120-second budget with 640 of 5000 sites examined, so administrator-level accounts of the other sites are not counted.' ], $warns );
	}

	public function test_the_200_site_sentence_is_gone_from_the_check(): void {
		$warns = identity_binding_census_warns( $this->accounts( [ 'sites_total' => 900, 'sites_examined' => 900 ] ) );

		$this->assertSame( [], $warns );
		$this->assertStringNotContainsString( 'more sites than the first', (string) file_get_contents( dirname( __DIR__ ) . '/src/preflight.php' ) );
	}

	public function test_a_count_that_stopped_at_its_row_cap_says_more_may_exist(): void {
		$warns = identity_binding_census_warns( $this->accounts( [ 'more' => true, 'truncated' => true ] ) );

		$this->assertSame( [ 'More administrator-level accounts may exist on the sites examined than the 3 that were read; wp vip-sso bindings lists what it can reach.' ], $warns );
	}

	/**
	 * Red on faa6940 (V4-04): the same sentence, with "run the check again", whatever the cause.
	 * Census\count_live() stops at the failed page with no fallback count, and a
	 * failed read is incomplete too: one sentence, not the budget one as well.
	 */
	public function test_a_transient_failure_keeps_run_the_check_again(): void {
		$warns = identity_binding_census_warns( $this->accounts( [ 'truncated' => true, 'complete' => false, 'sites_examined' => 1, 'sites_total' => 10, 'read_error' => 'transient' ] ) );

		$this->assertSame( [ 'The administrator-level accounts of the network could not be read in full (1 of 10 sites examined), so the count is incomplete; run the check again.' ], $warns );

		$site = identity_binding_census_warns( $this->accounts( [ 'scope' => 'site', 'truncated' => true, 'complete' => false, 'sites_examined' => 0, 'sites_total' => 0, 'read_error' => 'transient' ] ) );

		$this->assertSame( [ 'The administrator-level accounts of this site could not be read, so the count is incomplete; run the check again.' ], $site, 'a site count does not speak of the network' );
	}

	public function test_a_permanent_failure_drops_run_the_check_again_and_says_why(): void {
		$warns = identity_binding_census_warns( $this->accounts( [ 'scope' => 'site', 'truncated' => true, 'complete' => false, 'read_error' => 'permanent' ] ) );

		$this->assertCount( 1, $warns );
		$this->assertStringContainsString( 'could not be read, so the count is incomplete.', $warns[0] );
		$this->assertStringContainsString( 'no index named meta_key', $warns[0] );
		$this->assertStringNotContainsString( 'run the check again', $warns[0] );
	}

	public function test_a_failed_read_through_the_check_uses_the_transient_wording(): void {
		$GLOBALS['__wp_is_multisite'] = true;
		add_filter( 'wpsimplesaml_network_activated', '__return_true' );
		$this->admin( 2 );
		$GLOBALS['wpdb']->fault       = 'false';
		$GLOBALS['wpdb']->fault_match = '/^SELECT user_id FROM `wp_usermeta` FORCE INDEX/';

		$check = check_identity_binding( self::CONFIG );

		$this->assertSame( 'warn', $check['status'] );
		$this->assertStringContainsString( 'The administrator-level accounts of the network could not be read in full (0 of 1 sites examined), so the count is incomplete; run the check again.', $check['message'] );
		$this->assertStringNotContainsString( 'second budget', $check['message'], 'a failed read is not a budget that ran out' );
	}

	public function test_an_incomplete_live_count_names_the_sites_in_its_warning(): void {
		$warns = identity_binding_census_warns( $this->accounts( [ 'complete' => false, 'sites_examined' => 3, 'sites_total' => 8 ] ) );

		$this->assertCount( 1, $warns );
		$this->assertStringContainsString( '3 of 8 sites examined', $warns[0] );
	}

	public function test_the_cli_budget_is_two_minutes_and_the_checks_use_it(): void {
		$this->assertSame( 120, \WPVIP\SSO\Census\CENSUS_CLI_SECONDS );

		$source = (string) file_get_contents( dirname( __DIR__ ) . '/src/preflight.php' );
		$this->assertStringContainsString( 'count_live( CENSUS_CLI_SECONDS, $cap )', $source );
		$this->assertStringNotContainsString( 'binding_census(', $source, 'no second counting path' );
	}
}
