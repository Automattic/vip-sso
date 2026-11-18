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

use function WPVIP\SSO\Identity\write_binding;
use function WPVIP\SSO\Security\find_user_by_name_id;
use function WPVIP\SSO\Security\index_name_id;
use function WPVIP\SSO\Security\migrate_name_id_index;
use function WPVIP\SSO\Security\name_id_hash;
use function WPVIP\SSO\Security\name_id_index_complete;
use function WPVIP\SSO\Security\schedule_name_id_index;
use function WPVIP\SSO\Security\schedule_name_id_index_when_idle;
use function WPVIP\SSO\Security\run_name_id_index_step;

use const WPVIP\SSO\Security\NAME_ID_INDEX_HOOK;
use const WPVIP\SSO\Security\NAME_ID_INDEX_OPTION;

class NameIdIndexTest extends TestCase {

	private const EMAIL_FORMAT       = 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress';
	private const PERSISTENT_FORMAT  = 'urn:oasis:names:tc:SAML:2.0:nameid-format:persistent';
	private const UNSPECIFIED_FORMAT = 'urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified';

	protected function setUp(): void {
		$GLOBALS['wpdb']->reset(); // PA-vip-sso-127: NameID claims start empty.
		$GLOBALS['__wp_users']            = [];
		$GLOBALS['__wp_user_meta']        = [];
		$GLOBALS['__wp_site_options']     = [];
		$GLOBALS['__wp_cron']             = [];
		$GLOBALS['__wp_is_admin']         = false;
		$GLOBALS['__wp_doing_cron']       = false;
		$GLOBALS['__wp_filters']          = [];
		$GLOBALS['__wp_meta_value_scans'] = 0;
		$GLOBALS['__wp_current_blog']     = 1;
		$GLOBALS['__wp_current_user_id']  = 0;
		$GLOBALS['__wp_write_calls']      = [];
		unset( $GLOBALS['vip_simple_saml_authenticating'] );
		putenv( 'VIP_SAML_IDENTITY_BINDING' );
		putenv( 'VIP_SAML_NAMEID_FORMAT' );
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

	/**
	 * The 0.6.0 behavior: VIP_SAML_IDENTITY_BINDING=off, where index_name_id()
	 * writes the stored hash of every sign-in. The tests below that assert
	 * that run under it; strict (the default) has its own tests at the end.
	 */
	private function binding_off(): void {
		putenv( 'VIP_SAML_IDENTITY_BINDING=off' );
	}

	private function complete(): void {
		$GLOBALS['__wp_site_options'][ NAME_ID_INDEX_OPTION ] = [ 'cursor' => 0, 'done' => true ];
	}

	public function test_a_sign_in_writes_the_indexed_key(): void {
		$this->binding_off();
		$this->signing_in_as( 'opaque-7' );
		index_name_id( 'cookie', 0, 0, 7 );

		$hash = name_id_hash( 'opaque-7', self::EMAIL_FORMAT );
		$this->assertSame( $hash, get_user_meta( 7, '_vip_saml_name_id_hash', true ) );
		$this->assertSame( '1', get_user_meta( 7, '_vip_saml_nid_' . $hash, true ) );
	}

	public function test_a_changed_name_id_drops_the_old_key(): void {
		$this->binding_off();
		$this->signing_in_as( 'old-id' );
		index_name_id( 'cookie', 0, 0, 7 );
		$this->signing_in_as( 'new-id' );
		index_name_id( 'cookie', 0, 0, 7 );

		$this->assertArrayNotHasKey( '_vip_saml_nid_' . name_id_hash( 'old-id', self::EMAIL_FORMAT ), $GLOBALS['__wp_user_meta'][7] );
		$this->assertArrayHasKey( '_vip_saml_nid_' . name_id_hash( 'new-id', self::EMAIL_FORMAT ), $GLOBALS['__wp_user_meta'][7] );
	}

	public function test_once_migrated_the_lookup_never_scans_by_value(): void {
		$this->binding_off();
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
		add_filter( 'wpsimplesaml_idp_metadata_xml', static fn() => '<EntityDescriptor/>' );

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

	// PA-vip-sso-113 (ASR-04), reworked by PA-vip-sso-119 (red-team V96-01, verify V1-05).

	public function test_a_front_end_request_reads_and_schedules_nothing(): void {
		$GLOBALS['__wp_option_reads'] = 0;

		schedule_name_id_index_when_idle();

		$this->assertArrayNotHasKey( NAME_ID_INDEX_HOOK, $GLOBALS['__wp_cron'] );
		$this->assertSame( 0, $GLOBALS['__wp_option_reads'], 'no per-request scheduling check on an unconfigured site' );
	}

	public function test_an_admin_or_cron_request_starts_it_without_an_identity_provider_here(): void {
		$GLOBALS['__wp_is_admin'] = true;
		schedule_name_id_index_when_idle();
		$this->assertArrayHasKey( NAME_ID_INDEX_HOOK, $GLOBALS['__wp_cron'] );

		$GLOBALS['__wp_cron']       = [];
		$GLOBALS['__wp_is_admin']   = false;
		$GLOBALS['__wp_doing_cron'] = true;
		schedule_name_id_index_when_idle();
		$this->assertArrayHasKey( NAME_ID_INDEX_HOOK, $GLOBALS['__wp_cron'] );
		$GLOBALS['__wp_doing_cron'] = false;
	}

	public function test_init_asks_through_the_request_gated_entry_point(): void {
		$source = (string) file_get_contents( dirname( __DIR__ ) . '/src/namespace.php' );

		$this->assertStringContainsString( "'init', __NAMESPACE__ . '\\\\Security\\\\schedule_name_id_index_when_idle'", $source );
	}

	public function test_an_unfinished_migration_continues_without_a_configuration(): void {
		$GLOBALS['__wp_site_options'][ NAME_ID_INDEX_OPTION ] = [ 'cursor' => 40 ];

		schedule_name_id_index();

		$this->assertArrayHasKey( NAME_ID_INDEX_HOOK, $GLOBALS['__wp_cron'], 'a stored cursor means rows are left to index' );
	}

	// --- strict (the default): index_name_id() never moves a binding -------------

	private function meta_writes(): array {
		return array_values( array_filter(
			$GLOBALS['__wp_write_calls'],
			static fn( $call ) => in_array( $call, [ 'add_user_meta', 'update_user_meta', 'delete_user_meta' ], true )
		) );
	}

	public function test_strict_an_account_bound_to_this_name_id_with_its_index_row_is_not_written(): void {
		$hash = name_id_hash( 'opaque-7', self::EMAIL_FORMAT );
		write_binding( 7, $hash, 'first_login' );
		$GLOBALS['__wp_write_calls'] = [];

		$this->signing_in_as( 'opaque-7' );
		index_name_id( 'cookie', 0, 0, 7 );

		$this->assertSame( [], $this->meta_writes(), 'the sign-in that passed the check writes nothing more' );
		$this->assertSame( $hash, get_user_meta( 7, '_vip_saml_name_id_hash', true ) );
	}

	/**
	 * PA-vip-sso-160: the missing index row is no longer written at
	 * `set_logged_in_cookie`, outside the account lock. The sign-in check
	 * itself adds it (Identity\refresh_bound_account()), under the lock.
	 */
	public function test_strict_a_binding_from_before_the_indexed_key_gets_its_index_row_once(): void {
		$hash = name_id_hash( 'opaque-7', self::EMAIL_FORMAT );
		update_user_meta( 7, '_vip_saml_name_id_hash', $hash );
		$GLOBALS['__wp_write_calls'] = [];
		$no_certs                    = [ 'signers' => [], 'rotation' => [], 'configured' => [] ];

		$this->signing_in_as( 'opaque-7' );
		index_name_id( 'cookie', 0, 0, 7 );
		$this->assertSame( [], $this->meta_writes(), 'the cookie callback writes nothing outside off mode' );

		\WPVIP\SSO\Identity\refresh_bound_account( 7, \WPVIP\SSO\Identity\stored_binding( 7 ), '', $no_certs );

		$this->assertSame( '1', get_user_meta( 7, '_vip_saml_nid_' . $hash, true ), 'read back as legacy' );
		$this->assertSame( [ 'add_user_meta' ], $this->meta_writes() );
		$this->assertSame( [], $GLOBALS['wpdb']->replay_rows( \WPVIP\SSO\Store\KIND_BINDING_LOCK ), 'written under the account lock, which is given back' );
		$this->assertCount( 2, $GLOBALS['wpdb']->queries, 'one lock insert, one release' );

		$GLOBALS['__wp_write_calls'] = [];
		$GLOBALS['wpdb']->queries    = [];
		\WPVIP\SSO\Identity\refresh_bound_account( 7, \WPVIP\SSO\Identity\stored_binding( 7 ), '', $no_certs );
		index_name_id( 'cookie', 0, 0, 7 );
		$this->assertSame( [], $this->meta_writes(), 'and not again' );
		$this->assertSame( [], $GLOBALS['wpdb']->queries, 'nor a lock' );
	}

	public function test_strict_a_different_name_id_neither_replaces_the_binding_nor_drops_its_index_key(): void {
		$old = name_id_hash( 'old-id', self::EMAIL_FORMAT );
		$new = name_id_hash( 'new-id', self::EMAIL_FORMAT );
		write_binding( 7, $old, 'first_login' );
		$before                      = $GLOBALS['__wp_user_meta'][7];
		$GLOBALS['__wp_write_calls'] = [];

		$this->signing_in_as( 'new-id' );
		index_name_id( 'cookie', 0, 0, 7 );

		$this->assertSame( $before, $GLOBALS['__wp_user_meta'][7], 'binding and index row are exactly as they were' );
		$this->assertArrayNotHasKey( '_vip_saml_nid_' . $new, $GLOBALS['__wp_user_meta'][7] );
		$this->assertSame( [], $this->meta_writes() );
	}

	public function test_strict_an_unbound_account_is_not_indexed_here(): void {
		$this->signing_in_as( 'opaque-7' );
		index_name_id( 'cookie', 0, 0, 7 );

		$this->assertArrayNotHasKey( 7, $GLOBALS['__wp_user_meta'], 'binding is the sign-in check\'s job' );
		$this->assertSame( [], $this->meta_writes() );
	}

	public function test_strict_a_transient_name_id_is_never_indexed(): void {
		$GLOBALS['__saml_instance'] = new class() {
			public function getNameId() { return 'session-1'; }
			public function getNameIdFormat() { return 'urn:oasis:names:tc:SAML:2.0:nameid-format:transient'; }
		};
		$GLOBALS['vip_simple_saml_authenticating'] = true;
		write_binding( 7, name_id_hash( 'session-1', 'urn:oasis:names:tc:SAML:2.0:nameid-format:transient' ), 'first_login' );
		$GLOBALS['__wp_write_calls'] = [];

		index_name_id( 'cookie', 0, 0, 7 );

		$this->assertSame( [], $this->meta_writes() );
	}

	public function test_first_login_behaves_like_strict_here(): void {
		putenv( 'VIP_SAML_IDENTITY_BINDING=first-login' );
		write_binding( 7, name_id_hash( 'old-id', self::EMAIL_FORMAT ), 'first_login' );
		$before = $GLOBALS['__wp_user_meta'][7];

		$this->signing_in_as( 'new-id' );
		index_name_id( 'cookie', 0, 0, 7 );

		$this->assertSame( $before, $GLOBALS['__wp_user_meta'][7] );
	}

	public function test_off_re_points_the_binding_exactly_as_0_6_0_did(): void {
		$this->binding_off();
		$old = name_id_hash( 'old-id', self::EMAIL_FORMAT );
		$new = name_id_hash( 'new-id', self::EMAIL_FORMAT );
		$this->signing_in_as( 'old-id' );
		index_name_id( 'cookie', 0, 0, 7 );
		$this->signing_in_as( 'new-id' );
		index_name_id( 'cookie', 0, 0, 7 );

		$this->assertSame( $new, get_user_meta( 7, '_vip_saml_name_id_hash', true ) );
		$this->assertArrayNotHasKey( '_vip_saml_nid_' . $old, $GLOBALS['__wp_user_meta'][7] );
		$this->assertSame( '1', get_user_meta( 7, '_vip_saml_nid_' . $new, true ), 'with the 0.6.0 row value' );
	}

	// --- logout lookup under the Format the LogoutRequest names (PA-vip-sso-027) ---

	/** An account the sign-in check bound (operator, created, first login: all write the same index row). */
	private function bound_user( int $id, string $email, string $name_id, string $format, string $source = 'first_login' ): WP_User {
		$user = $this->user( $id, $email );
		write_binding( $id, name_id_hash( $name_id, $format ), $source );
		return $user;
	}

	public function test_a_persistent_name_id_is_found_under_its_own_format(): void {
		$this->complete();
		$this->bound_user( 7, 'jane@example.com', 'opaque-p7', self::PERSISTENT_FORMAT );

		$this->assertSame( 7, find_user_by_name_id( 'opaque-p7', self::PERSISTENT_FORMAT )->ID );
	}

	public function test_the_same_value_under_a_different_format_finds_nobody(): void {
		$this->complete();
		$this->bound_user( 7, 'jane@example.com', 'opaque-p7', self::PERSISTENT_FORMAT );

		$this->assertFalse( find_user_by_name_id( 'opaque-p7', self::EMAIL_FORMAT ), 'email format' );
		$this->assertFalse( find_user_by_name_id( 'opaque-p7', self::UNSPECIFIED_FORMAT ), 'unspecified format' );
		$this->assertFalse( find_user_by_name_id( 'opaque-p7', 'urn:oasis:names:tc:SAML:2.0:nameid-format:transient' ), 'transient format' );
	}

	public function test_a_request_with_a_format_is_not_matched_by_the_configured_or_email_formats(): void {
		$this->complete();
		putenv( 'VIP_SAML_NAMEID_FORMAT=' . self::PERSISTENT_FORMAT );
		$this->bound_user( 7, 'jane@example.com', 'opaque-p7', self::EMAIL_FORMAT );

		$this->assertFalse( find_user_by_name_id( 'opaque-p7', self::PERSISTENT_FORMAT ), 'the account is bound under email; a persistent request is another identity' );
		$this->assertSame( 7, find_user_by_name_id( 'opaque-p7', self::EMAIL_FORMAT )->ID );
	}

	public function test_an_email_format_account_is_found_as_before_with_or_without_the_format(): void {
		$this->complete();
		$this->bound_user( 7, 'jane@example.com', 'jane@example.com', self::EMAIL_FORMAT );

		$this->assertSame( 7, find_user_by_name_id( 'jane@example.com' )->ID, 'no format given' );
		$this->assertSame( 7, find_user_by_name_id( 'jane@example.com', self::EMAIL_FORMAT )->ID );
		$this->assertSame( 7, find_user_by_name_id( 'jane@example.com', '' )->ID, 'an empty Format attribute is no Format' );
	}

	public function test_a_request_without_a_format_tries_the_configured_format(): void {
		$this->complete();
		putenv( 'VIP_SAML_NAMEID_FORMAT=' . self::PERSISTENT_FORMAT );
		$this->bound_user( 7, 'jane@example.com', 'opaque-p7', self::PERSISTENT_FORMAT );

		$this->assertSame( 7, find_user_by_name_id( 'opaque-p7' )->ID );
		$this->assertSame( 7, find_user_by_name_id( 'opaque-p7', null )->ID );
	}

	public function test_a_request_without_a_format_finds_an_account_bound_without_one_or_as_unspecified(): void {
		$this->complete();
		$this->bound_user( 7, 'a@example.com', 'opaque-none', '' );
		$this->bound_user( 8, 'b@example.com', 'opaque-unspec', self::UNSPECIFIED_FORMAT );

		$this->assertSame( 7, find_user_by_name_id( 'opaque-none' )->ID, 'bound with --format=none' );
		$this->assertSame( 8, find_user_by_name_id( 'opaque-unspec' )->ID, 'an omitted Format means unspecified' );
	}

	public function test_a_request_without_a_format_still_needs_an_exact_hash_match(): void {
		$this->complete();
		$this->bound_user( 7, 'jane@example.com', 'opaque-p7', self::PERSISTENT_FORMAT );

		$this->assertFalse( find_user_by_name_id( 'opaque-p7' ), 'persistent is not among the formats a Format-less request can mean' );
		$this->assertFalse( find_user_by_name_id( 'OPAQUE-P7', null ) );
		$this->assertFalse( find_user_by_name_id( 'opaque-p7 ' ) );
	}

	public function test_the_index_row_value_does_not_matter_to_the_lookup(): void {
		$this->complete();
		$this->user( 7, 'a@example.com' );
		$this->user( 8, 'b@example.com' );
		update_user_meta( 7, '_vip_saml_nid_' . name_id_hash( 'p7', self::PERSISTENT_FORMAT ), '1' );
		update_user_meta( 8, '_vip_saml_nid_' . name_id_hash( 'p8', self::PERSISTENT_FORMAT ), 'operator:1790000000' );

		$this->assertSame( 7, find_user_by_name_id( 'p7', self::PERSISTENT_FORMAT )->ID, 'legacy value' );
		$this->assertSame( 8, find_user_by_name_id( 'p8', self::PERSISTENT_FORMAT )->ID, 'provenance value' );
	}

	public function test_a_value_that_is_an_email_or_login_is_not_a_match_under_a_format_it_is_not_for(): void {
		$this->complete();
		$this->user( 5, 'jane@example.com' );

		$this->assertSame( 5, find_user_by_name_id( 'jane@example.com', self::EMAIL_FORMAT )->ID, 'an address under the email format' );
		$this->assertSame( 5, find_user_by_name_id( 'jane@example.com' )->ID, 'and with no Format' );
		$this->assertFalse( find_user_by_name_id( 'jane@example.com', self::PERSISTENT_FORMAT ), 'a persistent identifier is never an address' );
		$this->assertFalse( find_user_by_name_id( 'jane@example.com', 'urn:oasis:names:tc:SAML:2.0:nameid-format:transient' ) );
	}

	public function test_a_lookup_is_one_indexed_row_per_format_and_never_a_scan(): void {
		$this->complete();
		$this->bound_user( 7, 'jane@example.com', 'opaque-p7', self::PERSISTENT_FORMAT );

		$GLOBALS['__wp_get_users_calls'] = 0;
		find_user_by_name_id( 'opaque-p7', self::PERSISTENT_FORMAT );
		$this->assertSame( 1, $GLOBALS['__wp_get_users_calls'], 'a named Format is one lookup' );

		$GLOBALS['__wp_get_users_calls'] = 0;
		find_user_by_name_id( 'nobody', self::PERSISTENT_FORMAT );
		$this->assertSame( 1, $GLOBALS['__wp_get_users_calls'], 'and one when nobody matches' );

		$GLOBALS['__wp_get_users_calls'] = 0;
		find_user_by_name_id( 'nobody' );
		$this->assertLessThanOrEqual( 3, $GLOBALS['__wp_get_users_calls'], 'no Format: email, absent and unspecified' );

		putenv( 'VIP_SAML_NAMEID_FORMAT=' . self::PERSISTENT_FORMAT );
		$GLOBALS['__wp_get_users_calls'] = 0;
		find_user_by_name_id( 'nobody' );
		$this->assertLessThanOrEqual( 4, $GLOBALS['__wp_get_users_calls'], 'plus the configured format' );
		$this->assertSame( 0, $GLOBALS['__wp_meta_value_scans'], 'no by-value lookup anywhere' );
	}

	public function test_during_the_migration_a_persistent_account_is_found_by_its_own_format_only(): void {
		$this->user( 9, 'old@example.com' );
		update_user_meta( 9, '_vip_saml_name_id_hash', name_id_hash( 'opaque-9', self::PERSISTENT_FORMAT ) );

		$this->assertSame( 9, find_user_by_name_id( 'opaque-9', self::PERSISTENT_FORMAT )->ID );
		$this->assertFalse( find_user_by_name_id( 'opaque-9', self::EMAIL_FORMAT ) );
		$this->assertFalse( find_user_by_name_id( 'opaque-9' ) );
	}
}
