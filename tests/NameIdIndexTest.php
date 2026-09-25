<?php
/**
 * The NameID -> account lookup behind back-channel (SOAP) logout.
 *
 * It used to match NAME_ID_META_KEY by value, and core does not index
 * usermeta.meta_value: every logout read every indexed user's row (0.92 s at
 * 1M users; load test S4 collapsed at 5 logouts/s). The hash is now also the
 * meta key of its own row, which the meta_key index finds directly. Users
 * indexed before that get the key from a batched migration; until it
 * finishes, the old lookup stays as a fallback so no session is missed.
 */

use PHPUnit\Framework\TestCase;

use function WPVIP\SSO\Security\find_user_by_name_id;
use function WPVIP\SSO\Security\index_name_id;
use function WPVIP\SSO\Security\migrate_name_id_index;
use function WPVIP\SSO\Security\name_id_hash;
use function WPVIP\SSO\Security\name_id_index_complete;
use function WPVIP\SSO\Security\schedule_name_id_index;
use function WPVIP\SSO\Security\run_name_id_index_step;

use const WPVIP\SSO\Security\NAME_ID_INDEX_HOOK;
use const WPVIP\SSO\Security\NAME_ID_INDEX_OPTION;

class NameIdIndexTest extends TestCase {

	private const EMAIL_FORMAT = 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress';

	protected function setUp(): void {
		$GLOBALS['__wp_users']            = [];
		$GLOBALS['__wp_user_meta']        = [];
		$GLOBALS['__wp_site_options']     = [];
		$GLOBALS['__wp_cron']             = [];
		$GLOBALS['__wp_meta_value_scans'] = 0;
		$GLOBALS['__wp_current_blog']     = 1;
		$GLOBALS['__wp_current_user_id']  = 0;
		unset( $GLOBALS['vip_simple_saml_authenticating'] );
	}

	protected function tearDown(): void {
		$GLOBALS['__saml_instance'] = false;
		$this->setUp();
	}

	private function user( int $id, string $email ): WP_User {
		$user = new WP_User( $id, $email );
		$GLOBALS['__wp_users'][ $email ] = $user;
		return $user;
	}

	/** Sign-in context: php-saml holds this NameID, and it is a SAML session. */
	private function signing_in_as( string $name_id ): void {
		$GLOBALS['__saml_instance'] = new class( $name_id ) {
			private $n;
			public function __construct( $n ) { $this->n = $n; }
			public function getNameId() { return $this->n; }
			public function getNameIdFormat() { return 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress'; }
		};
		$GLOBALS['vip_simple_saml_authenticating'] = true;
	}

	private function complete(): void {
		$GLOBALS['__wp_site_options'][ NAME_ID_INDEX_OPTION ] = [ 'cursor' => 0, 'done' => true ];
	}

	public function test_a_sign_in_writes_the_indexed_key(): void {
		$this->signing_in_as( 'opaque-7' );
		index_name_id( 'cookie', 0, 0, 7 );

		$hash = name_id_hash( 'opaque-7', self::EMAIL_FORMAT );
		$this->assertSame( $hash, get_user_meta( 7, '_vip_saml_name_id_hash', true ) );
		$this->assertSame( '1', get_user_meta( 7, '_vip_saml_nid_' . $hash, true ) );
	}

	public function test_a_changed_name_id_drops_the_old_key(): void {
		$this->signing_in_as( 'old-id' );
		index_name_id( 'cookie', 0, 0, 7 );
		$this->signing_in_as( 'new-id' );
		index_name_id( 'cookie', 0, 0, 7 );

		$this->assertArrayNotHasKey( '_vip_saml_nid_' . name_id_hash( 'old-id', self::EMAIL_FORMAT ), $GLOBALS['__wp_user_meta'][7] );
		$this->assertArrayHasKey( '_vip_saml_nid_' . name_id_hash( 'new-id', self::EMAIL_FORMAT ), $GLOBALS['__wp_user_meta'][7] );
	}

	public function test_once_migrated_the_lookup_never_scans_by_value(): void {
		$this->complete();
		$this->user( 7, 'jane@example.com' );
		$this->signing_in_as( 'opaque-7' );
		index_name_id( 'cookie', 0, 0, 7 );

		$this->assertSame( 7, find_user_by_name_id( 'opaque-7' )->ID );
		$this->assertFalse( find_user_by_name_id( 'nobody-at-all' ), 'an unknown NameID is a miss' );
		$this->assertSame( 0, $GLOBALS['__wp_meta_value_scans'], 'no by-value lookup, found or not' );
	}

	public function test_during_the_migration_an_unmigrated_user_is_still_found(): void {
		$this->user( 9, 'old@example.com' );
		// Indexed by an earlier version: only the by-value row exists.
		update_user_meta( 9, '_vip_saml_name_id_hash', name_id_hash( 'opaque-9', self::EMAIL_FORMAT ) );

		$this->assertSame( 9, find_user_by_name_id( 'opaque-9' )->ID );
	}

	public function test_the_migration_adds_the_key_and_finishes(): void {
		foreach ( [ 3, 1500, 2600 ] as $id ) {
			$this->user( $id, "u{$id}@example.com" );
			update_user_meta( $id, '_vip_saml_name_id_hash', name_id_hash( "opaque-{$id}", self::EMAIL_FORMAT ) );
		}
		$this->user( 2700, 'never-signed-in@example.com' );

		$this->assertTrue( migrate_name_id_index( 60.0 ) );
		$this->assertTrue( name_id_index_complete() );

		foreach ( [ 3, 1500, 2600 ] as $id ) {
			$this->assertSame( '1', get_user_meta( $id, '_vip_saml_nid_' . name_id_hash( "opaque-{$id}", self::EMAIL_FORMAT ), true ) );
		}
		$this->assertArrayNotHasKey( 2700, $GLOBALS['__wp_user_meta'], 'a user who never signed in gets nothing' );

		$GLOBALS['__wp_meta_value_scans'] = 0;
		$this->assertSame( 1500, find_user_by_name_id( 'opaque-1500' )->ID );
		$this->assertSame( 0, $GLOBALS['__wp_meta_value_scans'] );
	}

	public function test_an_out_of_budget_pass_leaves_the_cursor_and_a_later_step_finishes(): void {
		foreach ( [ 1, 1200, 2400 ] as $id ) {
			$this->user( $id, "u{$id}@example.com" );
			update_user_meta( $id, '_vip_saml_name_id_hash', name_id_hash( "opaque-{$id}", self::EMAIL_FORMAT ) );
		}

		$this->assertFalse( migrate_name_id_index( 0.0 ), 'no time: not finished' );
		$this->assertFalse( name_id_index_complete() );

		run_name_id_index_step();
		$this->assertTrue( name_id_index_complete(), 'a normal step finishes a small table' );
		$this->assertArrayNotHasKey( NAME_ID_INDEX_HOOK, $GLOBALS['__wp_cron'], 'and books no further step' );
	}

	public function test_the_migration_is_started_on_the_main_site_only(): void {
		$GLOBALS['__wp_current_blog'] = 2;
		schedule_name_id_index();
		$this->assertArrayNotHasKey( NAME_ID_INDEX_HOOK, $GLOBALS['__wp_cron'] );

		$GLOBALS['__wp_current_blog'] = 1;
		schedule_name_id_index();
		$this->assertArrayHasKey( NAME_ID_INDEX_HOOK, $GLOBALS['__wp_cron'] );

		$GLOBALS['__wp_cron'] = [];
		$this->complete();
		schedule_name_id_index();
		$this->assertArrayNotHasKey( NAME_ID_INDEX_HOOK, $GLOBALS['__wp_cron'], 'nothing to do once complete' );
	}
}
