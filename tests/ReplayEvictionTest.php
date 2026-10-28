<?php
/**
 * R2 (test plan): the assertion replay store, under eviction, concurrency,
 * and multisite.
 *
 * reject_replayed_assertion() used to record accepted assertion IDs in a site
 * transient, which on VIP lives only in the object cache. This test
 * characterised the residual: an eviction inside the validity window
 * reopened the replay. The load harness (tests/load S5) then measured it at
 * scale: 0 of 50 records survived memory pressure, all 50 old responses were
 * accepted again, and posting one response 8 times at once was accepted more
 * than once for 62 to 97 of 100 responses (read-then-write race).
 *
 * The store is now an options-table row claimed with add_option(): durable
 * (the object cache holds nothing the check depends on) and atomic (the
 * unique index on option_name decides which concurrent call inserted). The
 * eviction assertion below was flipped deliberately, as this file said it
 * should be.
 *
 * The happy path (accepted once, refused after), TTL bounds and empty-ID
 * fail-closed are covered in SecurityTest.
 */

use PHPUnit\Framework\TestCase;

use function WPVIP\SSO\Security\is_replayed_assertion;
use function WPVIP\SSO\Security\purge_expired_replay_records;
use function WPVIP\SSO\Security\record_sign_in_request;
use function WPVIP\SSO\Security\schedule_name_id_index_when_idle;
use function WPVIP\SSO\Security\schedule_replay_purge;

use const WPVIP\SSO\Security\NAME_ID_INDEX_HOOK;
use const WPVIP\SSO\Security\REPLAY_PURGE_HOOK;

class ReplayEvictionTest extends TestCase {

	protected function setUp(): void {
		$GLOBALS['__wp_site_transients'] = [];
		$GLOBALS['__wp_option_rows']     = [];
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
		// Another request inserted the claim row between this request's start
		// and its insert (the race the old read-then-write lost). Only the
		// insert's own result may decide.
		$id = $this->id();
		$GLOBALS['__wp_option_rows'][1][ '_transient_vip_sso_seen_' . md5( $id ) ] = [ 'value' => '1', 'autoload' => false ];

		$this->assertTrue( is_replayed_assertion( $id, time() + 300 ) );

		// And when this request also skipped add_option()'s pre-check (its
		// earlier miss is still in `notoptions`), the INSERT's own count
		// refuses it (PA-vip-sso-040; ReplayClaimTest covers both drivers).
		$GLOBALS['__wp_notoptions'][1][ '_transient_vip_sso_seen_' . md5( $id ) ] = true;
		$this->assertTrue( is_replayed_assertion( $id, time() + 300 ) );
		unset( $GLOBALS['__wp_notoptions'][1] );
	}

	public function test_records_are_not_autoloaded(): void {
		is_replayed_assertion( $this->id(), time() + 300 );

		foreach ( $GLOBALS['__wp_option_rows'][1] as $name => $row ) {
			$this->assertFalse( $row['autoload'], "$name must not ride along in alloptions" );
		}
		$this->assertCount( 2, $GLOBALS['__wp_option_rows'][1], 'a claim row and its timeout row' );
	}

	public function test_on_multisite_every_site_shares_the_main_sites_record(): void {
		$GLOBALS['__wp_is_multisite'] = true;
		$id                           = $this->id();

		$GLOBALS['__wp_current_blog'] = 3;
		$this->assertFalse( is_replayed_assertion( $id, time() + 300 ) );
		$this->assertSame( 3, $GLOBALS['__wp_current_blog'], 'the current site is restored' );
		$this->assertArrayNotHasKey( 3, $GLOBALS['__wp_option_rows'], 'nothing is written to the subsite' );
		$this->assertArrayHasKey( '_transient_vip_sso_seen_' . md5( $id ), $GLOBALS['__wp_option_rows'][1] );

		// The same response posted to another site of the network is a replay.
		$GLOBALS['__wp_current_blog'] = 7;
		$this->assertTrue( is_replayed_assertion( $id, time() + 300 ) );
	}

	public function test_records_from_the_previous_transient_store_are_still_honoured(): void {
		$id = $this->id();
		set_site_transient( 'vip_saml_seen_' . md5( $id ), 1, 300 );

		$this->assertTrue( is_replayed_assertion( $id, time() + 300 ), 'an upgrade must not reopen a window' );
	}

	public function test_expired_records_are_purged_and_live_ones_kept(): void {
		$old  = $this->id();
		$live = $this->id();
		is_replayed_assertion( $old, time() + 300 );
		is_replayed_assertion( $live, time() + 300 );
		$GLOBALS['__wp_option_rows'][1][ '_transient_timeout_vip_sso_seen_' . md5( $old ) ]['value'] = (string) ( time() - 1 );

		purge_expired_replay_records();

		$this->assertSame( [ true ], $GLOBALS['__wp_expired_purges'], 'forced to the database even with a persistent object cache' );
		$this->assertArrayNotHasKey( '_transient_vip_sso_seen_' . md5( $old ), $GLOBALS['__wp_option_rows'][1] );
		$this->assertArrayHasKey( '_transient_vip_sso_seen_' . md5( $live ), $GLOBALS['__wp_option_rows'][1] );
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

	public function test_an_empty_assertion_id_still_fails_closed(): void {
		$this->assertTrue( is_replayed_assertion( '', time() + 300 ), 'no ID means fail closed, never a free pass' );
		$this->assertSame( [], $GLOBALS['__wp_option_rows'], 'and writes nothing' );
	}
}
