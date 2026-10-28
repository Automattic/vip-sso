<?php
/**
 * R2 (test plan): the replay store, under eviction, concurrency, multisite
 * and scheduling.
 *
 * reject_replayed_assertion() used to record accepted assertion IDs in a site
 * transient, which on VIP lives only in the object cache. This test
 * characterised the residual: an eviction inside the validity window
 * reopened the replay. The load harness (tests/load S5) then measured it at
 * scale: 0 of 50 records survived memory pressure, all 50 old responses
 * were accepted again, and posting one response 8 times at once was accepted
 * more than once for 62 to 97 of 100 responses (read-then-write race).
 *
 * The store is now a row in the plugin's replay table (PA-vip-sso-126,
 * 0.11.0), claimed by one `INSERT IGNORE`: durable (the object cache holds
 * nothing the check depends on) and atomic (the primary key decides which
 * concurrent call inserted). The AuthnRequest and outgoing LogoutRequest
 * records are not claims and stay in the main site's options; they and the
 * claims are purged by the same hourly job.
 *
 * The happy path (accepted once, refused after), retention and empty-ID
 * fail-closed are covered in SecurityTest and ReplayClaimTest.
 */

use PHPUnit\Framework\TestCase;

use function WPVIP\SSO\Security\is_replayed_assertion;
use function WPVIP\SSO\Security\purge_expired_replay_records;
use function WPVIP\SSO\Security\record_sign_in_request;
use function WPVIP\SSO\Security\schedule_name_id_index_when_idle;
use function WPVIP\SSO\Security\schedule_replay_purge;
use function WPVIP\SSO\install_store;
use function WPVIP\SSO\schedule_store_install_when_missing;

use const WPVIP\SSO\Security\NAME_ID_INDEX_HOOK;
use const WPVIP\SSO\Security\REPLAY_PURGE_HOOK;
use const WPVIP\SSO\Store\KIND_ASSERTION;

class ReplayEvictionTest extends TestCase {

	protected function setUp(): void {
		$GLOBALS['wpdb']->reset();
		$GLOBALS['__wp_switch_count']    = 0;
		$GLOBALS['__wp_site_transients'] = [];
		$GLOBALS['__wp_option_rows']     = [];
		$GLOBALS['__wp_options']         = [];
		$GLOBALS['__wp_expired_purges']  = [];
		$GLOBALS['__wp_is_multisite']    = false;
		$GLOBALS['__wp_current_blog']    = 1;
		$GLOBALS['__wp_blog_stack']      = [];
		$GLOBALS['__wp_cron']            = [];
		$GLOBALS['__wp_filters']         = [];
		$GLOBALS['__wp_option_reads']    = 0;
		$GLOBALS['__wp_cron_blog']       = [];
		$GLOBALS['__wp_site_options']    = [];
		$GLOBALS['__wp_is_admin']        = false;
		$GLOBALS['__wp_doing_cron']      = false;
		putenv( 'VIP_SAML_NETWORK_MODE' );
	}

	protected function tearDown(): void {
		$this->setUp();
	}

	private function id(): string {
		return '_assertion-' . bin2hex( random_bytes( 6 ) );
	}

	public function test_object_cache_eviction_no_longer_reopens_the_replay(): void {
		$id      = $this->id();
		$expires = time() + 300;

		$this->assertFalse( is_replayed_assertion( $id, $expires ) );
		$this->assertTrue( is_replayed_assertion( $id, $expires ) );

		// Everything the object cache held is gone.
		$GLOBALS['__wp_site_transients'] = [];

		$this->assertTrue(
			is_replayed_assertion( $id, $expires ),
			'the record is a database row now; losing the cache must not reopen the replay'
		);
	}

	public function test_the_decision_is_the_insert_itself_not_an_earlier_read(): void {
		// Another request inserted the claim between this request's start and
		// its insert (the race the old read-then-write lost). Only the
		// insert's own result may decide.
		$id    = $this->id();
		$wpdb  = $GLOBALS['wpdb'];
		$fired = 0;

		$wpdb->before_insert = function () use ( $wpdb, $id, &$fired ) {
			++$fired;
			$wpdb->before_insert = null;
			$wpdb->seed_replay( KIND_ASSERTION, $id, time() + 300 );
		};

		$this->assertTrue( is_replayed_assertion( $id, time() + 300 ) );
		$this->assertSame( 1, $fired, 'the competing copy won between the call and its INSERT' );
	}

	public function test_a_claim_is_one_table_row_and_no_option_rows(): void {
		is_replayed_assertion( $this->id(), time() + 300 );

		$this->assertCount( 1, $GLOBALS['wpdb']->replay_rows() );
		$this->assertSame( [], $GLOBALS['__wp_option_rows'], 'zero _transient_vip_sso_seen_ rows, zero timeout rows' );
	}

	public function test_on_multisite_every_site_shares_one_network_wide_claim(): void {
		$GLOBALS['__wp_is_multisite'] = true;
		$id                           = $this->id();

		$GLOBALS['__wp_current_blog'] = 3;
		$this->assertFalse( is_replayed_assertion( $id, time() + 300 ) );
		$this->assertSame( 3, $GLOBALS['__wp_current_blog'], 'the current site is restored' );
		$this->assertSame( 0, $GLOBALS['__wp_switch_count'], 'the table is network-wide: no site switch at all' );
		$this->assertArrayNotHasKey( 3, $GLOBALS['__wp_option_rows'], 'nothing is written to the subsite' );

		// The same response posted to another site of the network is a replay.
		$GLOBALS['__wp_current_blog'] = 7;
		$this->assertTrue( is_replayed_assertion( $id, time() + 300 ) );
	}

	public function test_expired_claims_are_purged_and_live_ones_kept(): void {
		$old  = $this->id();
		$live = $this->id();
		is_replayed_assertion( $old, time() + 300 );
		is_replayed_assertion( $live, time() + 300 );
		$GLOBALS['wpdb']->seed_replay( KIND_ASSERTION, $old, time() - 1 );

		purge_expired_replay_records();

		$this->assertNull( $GLOBALS['wpdb']->replay_row( KIND_ASSERTION, $old ) );
		$this->assertNotNull( $GLOBALS['wpdb']->replay_row( KIND_ASSERTION, $live ) );
		$this->assertTrue( $GLOBALS['wpdb']->purged >= 1 );
		$this->assertSame( [ true ], $GLOBALS['__wp_expired_purges'], 'the option records are still swept, forced to the database even with a persistent object cache' );
	}

	public function test_the_purge_also_sweeps_expired_option_records_and_keeps_live_ones(): void {
		record_sign_in_request( 'ONELOGIN_' . bin2hex( random_bytes( 20 ) ), $live = hash( 'sha256', bin2hex( random_bytes( 32 ) ) ) );
		record_sign_in_request( 'ONELOGIN_' . bin2hex( random_bytes( 20 ) ), $old = hash( 'sha256', bin2hex( random_bytes( 32 ) ) ) );
		$GLOBALS['__wp_option_rows'][1][ '_transient_timeout_vip_sso_authn_req_' . $old ]['value'] = (string) ( time() - 1 );

		purge_expired_replay_records();

		$this->assertArrayNotHasKey( '_transient_vip_sso_authn_req_' . $old, $GLOBALS['__wp_option_rows'][1] );
		$this->assertArrayHasKey( '_transient_vip_sso_authn_req_' . $live, $GLOBALS['__wp_option_rows'][1] );
	}

	public function test_the_purge_is_scheduled_on_the_main_site_only(): void {
		$GLOBALS['__wp_current_blog'] = 4;
		schedule_replay_purge();
		$this->assertArrayNotHasKey( REPLAY_PURGE_HOOK, $GLOBALS['__wp_cron'] );

		$GLOBALS['__wp_current_blog'] = 1;
		schedule_replay_purge();
		$this->assertArrayHasKey( REPLAY_PURGE_HOOK, $GLOBALS['__wp_cron'] );
	}

	// PA-vip-sso-113 (ASR-04), reworked by PA-vip-sso-119 (red-team V96-01, verify V1-05).

	public function test_nothing_is_scheduled_until_a_record_is_written(): void {
		$GLOBALS['__wp_option_reads'] = 0;

		$this->assertArrayNotHasKey( REPLAY_PURGE_HOOK, $GLOBALS['__wp_cron'], 'a site that never writes a record books nothing' );
		$this->assertSame( 0, $GLOBALS['__wp_option_reads'] );
	}

	public function test_the_first_record_written_schedules_the_purge_without_an_identity_provider_here(): void {
		$this->assertFalse( is_replayed_assertion( $this->id(), time() + 300 ) );

		$this->assertArrayHasKey( REPLAY_PURGE_HOOK, $GLOBALS['__wp_cron'] );
	}

	public function test_a_won_claim_on_the_main_site_also_keeps_the_name_id_index_scheduled(): void {
		$this->assertFalse( is_replayed_assertion( $this->id(), time() + 300 ) );

		$this->assertArrayHasKey( NAME_ID_INDEX_HOOK, $GLOBALS['__wp_cron'] );
	}

	public function test_a_claim_won_on_a_subsite_schedules_nothing_and_reads_no_cron_option(): void {
		$GLOBALS['__wp_is_multisite'] = true;
		$GLOBALS['__wp_current_blog'] = 4;
		$GLOBALS['__wp_option_reads'] = 0;

		$this->assertFalse( is_replayed_assertion( $this->id(), time() + 300 ) );

		$this->assertSame( [], $GLOBALS['__wp_cron'], 'the main site books the purge when a record is written there or its own claim is won' );
		$this->assertSame( 0, $GLOBALS['__wp_option_reads'] );
	}

	public function test_a_claim_the_store_cannot_take_schedules_no_purge(): void {
		$GLOBALS['wpdb']->set_mode( 'query_failed' );
		$previous              = ini_set( 'error_log', '/dev/null' );

		try {
			$this->assertTrue( is_replayed_assertion( $this->id(), time() + 300 ) );
		} finally {
			ini_set( 'error_log', (string) $previous );
		}

		$this->assertArrayNotHasKey( REPLAY_PURGE_HOOK, $GLOBALS['__wp_cron'], 'nothing was written, so nothing to purge' );
	}

	public function test_a_refused_duplicate_write_does_not_reschedule(): void {
		$id = $this->id();
		is_replayed_assertion( $id, time() + 300 );
		$GLOBALS['__wp_cron'][ REPLAY_PURGE_HOOK ] = 123;

		$this->assertTrue( is_replayed_assertion( $id, time() + 300 ) );

		$this->assertSame( 123, $GLOBALS['__wp_cron'][ REPLAY_PURGE_HOOK ] );
	}

	public function test_init_no_longer_asks_whether_to_schedule_the_purge(): void {
		$source = (string) file_get_contents( dirname( __DIR__ ) . '/src/namespace.php' );

		$this->assertDoesNotMatchRegularExpression( "/add_action\\(\\s*'init',[^;]*schedule_replay_purge/", $source, 'V1-05: no per-request scheduling check' );
	}

	public function test_an_event_that_is_already_scheduled_is_left_alone(): void {
		$GLOBALS['__wp_cron'][ REPLAY_PURGE_HOOK ] = 123;
		$GLOBALS['__wp_option_reads']              = 0;

		schedule_replay_purge();

		$this->assertSame( 123, $GLOBALS['__wp_cron'][ REPLAY_PURGE_HOOK ], 'not cleared, not rescheduled' );
		$this->assertSame( 0, $GLOBALS['__wp_option_reads'], 'and no configuration read: a scheduled site pays nothing' );
	}

	// PA-vip-sso-119 (V96-01): per-site mode, the IdP is configured on a sub-site only.

	private function per_site_network_with_idp_on_blog_two(): void {
		$GLOBALS['__wp_is_multisite'] = true;
		putenv( 'VIP_SAML_NETWORK_MODE=false' );
		// Upstream's per-site settings read (Admin\get_config_from_db()): the CURRENT site's option.
		add_filter(
			'wpsimplesaml_idp_metadata_xml',
			static function ( $default ) {
				$value = get_option( 'sso_idp_metadata' );
				return $value ? $value : $default;
			}
		);
		$GLOBALS['__wp_option_rows'][2]['sso_idp_metadata'] = [ 'value' => '<md:EntityDescriptor/>', 'autoload' => 'no' ];
	}

	public function test_per_site_mode_a_subsite_record_schedules_the_purge_on_the_main_site(): void {
		$this->per_site_network_with_idp_on_blog_two();
		$GLOBALS['__wp_current_blog'] = 2;
		unset( $GLOBALS['__wp_cron_blog'] );

		for ( $i = 0; $i < 3; $i++ ) {
			record_sign_in_request( 'ONELOGIN_' . bin2hex( random_bytes( 20 ) ), hash( 'sha256', bin2hex( random_bytes( 32 ) ) ) );
		}

		$GLOBALS['__wp_current_blog'] = 1;
		$this->assertArrayHasKey( REPLAY_PURGE_HOOK, $GLOBALS['__wp_cron'], 'scheduled although blog 1 has no identity provider' );
		$this->assertSame( 1, $GLOBALS['__wp_cron_blog'][ REPLAY_PURGE_HOOK ], 'in the main site\'s cron table, where the rows are' );
		putenv( 'VIP_SAML_NETWORK_MODE' );
	}

	public function test_per_site_mode_the_scheduled_purge_removes_what_the_subsite_wrote(): void {
		$this->per_site_network_with_idp_on_blog_two();
		$GLOBALS['__wp_current_blog'] = 2;
		record_sign_in_request( 'ONELOGIN_' . bin2hex( random_bytes( 20 ) ), hash( 'sha256', bin2hex( random_bytes( 32 ) ) ) );
		$GLOBALS['__wp_current_blog'] = 1;
		foreach ( $GLOBALS['__wp_option_rows'][1] as $name => &$row ) {
			if ( 0 === strpos( $name, '_transient_timeout_vip_sso_' ) ) {
				$row['value'] = (string) ( time() - 3600 );
			}
		}
		unset( $row );

		$this->assertArrayHasKey( REPLAY_PURGE_HOOK, $GLOBALS['__wp_cron'] );
		purge_expired_replay_records();

		$this->assertSame( [], array_filter( array_keys( $GLOBALS['__wp_option_rows'][1] ), static fn( $n ) => false !== strpos( $n, 'vip_sso_' ) ) );
		putenv( 'VIP_SAML_NETWORK_MODE' );
	}

	public function test_per_site_mode_a_subsite_record_starts_the_name_id_index_on_the_main_site(): void {
		$this->per_site_network_with_idp_on_blog_two();
		$GLOBALS['__wp_current_blog'] = 2;
		unset( $GLOBALS['__wp_cron_blog'] );

		record_sign_in_request( 'ONELOGIN_' . bin2hex( random_bytes( 20 ) ), hash( 'sha256', bin2hex( random_bytes( 32 ) ) ) );

		$this->assertArrayHasKey( NAME_ID_INDEX_HOOK, $GLOBALS['__wp_cron'] );
		$this->assertSame( 1, $GLOBALS['__wp_cron_blog'][ NAME_ID_INDEX_HOOK ] );
		putenv( 'VIP_SAML_NETWORK_MODE' );
	}

	public function test_no_site_writes_no_record_and_nothing_is_scheduled_on_the_network(): void {
		$this->per_site_network_with_idp_on_blog_two();
		$GLOBALS['__wp_option_reads'] = 0;

		foreach ( [ 1, 2 ] as $blog ) {
			$GLOBALS['__wp_current_blog'] = $blog;
			schedule_name_id_index_when_idle();
		}

		$this->assertSame( [], $GLOBALS['__wp_cron'] );
		$this->assertSame( 0, $GLOBALS['__wp_option_reads'], 'front-end requests read nothing for scheduling' );
		putenv( 'VIP_SAML_NETWORK_MODE' );
	}

	// PA-vip-sso-133 (verify 0.11.0 V1-04, red-team F-01): the purge is booked whenever the
	// tables exist, whichever site wins claims. Three shapes, one rule.

	/** Claims won on a sub-site only: sign-ins consumed there, no option record (reject-unsolicited off). */
	private function win_claims_on_blog( int $blog, int $count = 5 ): void {
		$GLOBALS['__wp_current_blog'] = $blog;
		for ( $i = 0; $i < $count; $i++ ) {
			$this->assertFalse( is_replayed_assertion( $this->id(), time() + 300 ) );
		}
		$GLOBALS['__wp_current_blog'] = 1;
	}

	private function assert_purge_booked_on_the_main_site( string $why ): void {
		$this->assertArrayHasKey( REPLAY_PURGE_HOOK, $GLOBALS['__wp_cron'], $why );
		$this->assertSame( 1, $GLOBALS['__wp_cron_blog'][ REPLAY_PURGE_HOOK ], 'in the main site\'s cron table, where the rows are' );
	}

	private function forget_the_purge_event(): void {
		unset( $GLOBALS['__wp_cron'][ REPLAY_PURGE_HOOK ], $GLOBALS['__wp_cron_blog'][ REPLAY_PURGE_HOOK ] );
	}

	public function test_shape_per_site_idp_on_a_subsite_only_the_installer_books_the_purge(): void {
		$this->per_site_network_with_idp_on_blog_two();
		$this->win_claims_on_blog( 2 );
		$this->assertArrayNotHasKey( REPLAY_PURGE_HOOK, $GLOBALS['__wp_cron'], 'a sub-site claim alone books nothing (the poc-01 state)' );

		$result = install_store( 'activation', true );

		$this->assertTrue( $result['ok'] );
		$this->assert_purge_booked_on_the_main_site( 'install success books it, with no claim won on the main site' );
		putenv( 'VIP_SAML_NETWORK_MODE' );
	}

	public function test_shape_per_site_activation_on_the_subsite_books_the_purge_on_the_main_site(): void {
		$this->per_site_network_with_idp_on_blog_two();
		$GLOBALS['__wp_current_blog'] = 2; // register_activation_hook() fires on the site that activates.

		\WPVIP\SSO\activate();

		$this->assertSame( 2, $GLOBALS['__wp_current_blog'], 'the current site is restored' );
		$this->assert_purge_booked_on_the_main_site( 'activation on blog 2 still books on blog 1' );
		putenv( 'VIP_SAML_NETWORK_MODE' );
	}

	public function test_shape_per_site_a_lost_event_is_rebooked_by_the_main_site_init_with_no_query(): void {
		$this->per_site_network_with_idp_on_blog_two();
		install_store( 'activation', true );
		$this->win_claims_on_blog( 2 );
		$this->forget_the_purge_event(); // A cron table cleared by a deploy or a flush.
		$GLOBALS['wpdb']->queries = [];

		schedule_store_install_when_missing();

		$this->assert_purge_booked_on_the_main_site( 'the marker is current, so the main site init books it' );
		$this->assertSame( [], $GLOBALS['wpdb']->queries, 'autoloaded options only: no query' );
		putenv( 'VIP_SAML_NETWORK_MODE' );
	}

	public function test_shape_network_mode_signins_only_on_subsites_the_installer_and_init_book_the_purge(): void {
		$GLOBALS['__wp_is_multisite'] = true; // Network mode is the multisite default.
		$this->win_claims_on_blog( 3 );
		$this->assertArrayNotHasKey( REPLAY_PURGE_HOOK, $GLOBALS['__wp_cron'] );

		$this->assertTrue( install_store( 'cron', true )['ok'] );
		$this->assert_purge_booked_on_the_main_site( 'install success' );

		$this->forget_the_purge_event();
		schedule_store_install_when_missing();
		$this->assert_purge_booked_on_the_main_site( 'main site init, marker current' );
	}

	public function test_shape_single_site_the_installer_init_and_a_won_claim_all_book_the_purge(): void {
		$this->assertTrue( install_store( 'activation', true )['ok'] );
		$this->assertArrayHasKey( REPLAY_PURGE_HOOK, $GLOBALS['__wp_cron'], 'install success' );

		unset( $GLOBALS['__wp_cron'][ REPLAY_PURGE_HOOK ] );
		schedule_store_install_when_missing();
		$this->assertArrayHasKey( REPLAY_PURGE_HOOK, $GLOBALS['__wp_cron'], 'init, marker current' );

		unset( $GLOBALS['__wp_cron'][ REPLAY_PURGE_HOOK ] );
		is_replayed_assertion( $this->id(), time() + 300 );
		$this->assertArrayHasKey( REPLAY_PURGE_HOOK, $GLOBALS['__wp_cron'], 'a won claim (unchanged)' );
	}

	public function test_a_failed_install_books_no_purge(): void {
		$result = install_store( 'cron', true, fn() => array( 'ok' => false, 'reason' => 'create_failed' ) );

		$this->assertFalse( $result['ok'] );
		$this->assertArrayNotHasKey( REPLAY_PURGE_HOOK, $GLOBALS['__wp_cron'], 'no tables, nothing to purge' );
	}

	public function test_init_books_no_purge_until_the_tables_are_recorded_as_installed(): void {
		schedule_store_install_when_missing();

		$this->assertArrayNotHasKey( REPLAY_PURGE_HOOK, $GLOBALS['__wp_cron'], 'marker missing: the install is scheduled instead' );
	}

	public function test_cost_a_subsite_request_pays_nothing_for_the_purge(): void {
		$this->per_site_network_with_idp_on_blog_two();
		install_store( 'activation', true );
		$this->forget_the_purge_event();

		foreach ( [ 2, 3, 9 ] as $blog ) {
			$GLOBALS['__wp_current_blog'] = $blog;
			$GLOBALS['__wp_option_reads'] = 0;
			$GLOBALS['__wp_switch_count'] = 0;
			$GLOBALS['wpdb']->queries     = [];

			schedule_store_install_when_missing();

			$this->assertSame( 0, $GLOBALS['__wp_option_reads'], "blog $blog: no option read" );
			$this->assertSame( 0, $GLOBALS['__wp_switch_count'], "blog $blog: no site switch" );
			$this->assertSame( [], $GLOBALS['wpdb']->queries, "blog $blog: no query" );
			$this->assertArrayNotHasKey( REPLAY_PURGE_HOOK, $GLOBALS['__wp_cron'], "blog $blog: books nothing" );
		}
		putenv( 'VIP_SAML_NETWORK_MODE' );
	}

	public function test_cost_the_main_site_pays_no_query_whether_or_not_it_has_an_identity_provider(): void {
		// Blog 1 has no identity provider here, and nothing is read to find that out.
		$this->per_site_network_with_idp_on_blog_two();
		install_store( 'activation', true );
		$this->forget_the_purge_event();
		$GLOBALS['__wp_current_blog'] = 1;
		$GLOBALS['wpdb']->queries     = [];
		$GLOBALS['__wp_switch_count'] = 0;

		schedule_store_install_when_missing();
		schedule_store_install_when_missing();

		$this->assertSame( [], $GLOBALS['wpdb']->queries, 'no query, booked or already scheduled' );
		$this->assertSame( 0, $GLOBALS['__wp_switch_count'] );
		$this->assert_purge_booked_on_the_main_site( 'booked' );
		putenv( 'VIP_SAML_NETWORK_MODE' );
	}

	public function test_the_docblock_names_the_booking_places_and_not_the_old_claim(): void {
		$source = (string) file_get_contents( dirname( __DIR__ ) . '/src/security.php' );

		$this->assertStringContainsString( 'the table installer, once the tables exist', $source );
		$this->assertStringContainsString( 'schedule_store_install_when_missing()', $source );
		$this->assertStringNotContainsString( 'never from `init`', $source );
	}

	public function test_an_empty_assertion_id_still_fails_closed(): void {
		$this->assertTrue( is_replayed_assertion( '', time() + 300 ), 'no ID means fail closed, never a free pass' );
		$this->assertSame( [], $GLOBALS['__wp_option_rows'], 'and writes nothing' );
		$this->assertSame( [], $GLOBALS['wpdb']->queries, 'and asks the store nothing' );
	}
}
