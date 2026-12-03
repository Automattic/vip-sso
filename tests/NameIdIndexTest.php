<?php
/**
 * The NameID -> account lookup behind back-channel (SOAP) logout.
 *
 * It used to match NAME_ID_META_KEY by value, and core does not index
 * usermeta.meta_value: every logout read every indexed user's row (0.92 s at
 * 1M users; load test S4 collapsed at 5 logouts/s). The hash is now also the
 * meta key of its own row, which the meta_key index finds directly. There is
 * no migration and no by-value fallback (PA-vip-sso-162): every binding is
 * written with its indexed row.
 */

use PHPUnit\Framework\TestCase;

use function WPVIP\SSO\Identity\write_binding;
use function WPVIP\SSO\Security\find_user_by_name_id;
use function WPVIP\SSO\Security\index_name_id;
use function WPVIP\SSO\Security\name_id_hash;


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

	public function test_the_lookup_never_scans_by_value(): void {
		$this->binding_off();
		$this->user( 7, 'jane@example.com' );
		$this->signing_in_as( 'opaque-7' );
		index_name_id( 'cookie', 0, 0, 7 );

		$this->assertSame( 7, find_user_by_name_id( 'opaque-7' )->ID );
		$this->assertFalse( find_user_by_name_id( 'nobody-at-all' ), 'an unknown NameID is a miss' );
		$this->assertSame( 0, $GLOBALS['__wp_meta_value_scans'], 'no by-value lookup, found or not' );
	}

	public function test_an_account_with_only_the_by_value_row_is_not_found(): void {
		$this->user( 9, 'old@example.com' );
		update_user_meta( 9, '_vip_saml_name_id_hash', name_id_hash( 'opaque-9', self::EMAIL_FORMAT ) );

		$this->assertFalse( find_user_by_name_id( 'opaque-9' ), 'no migration and no by-value fallback' );
		$this->assertSame( 0, $GLOBALS['__wp_meta_value_scans'] );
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
		// PA-vip-sso-167: a binding row with no index row may have no claim behind it, so the claim is taken (one
		// existing store statement) before the index row is written. It was two statements: the lock and its release.
		$this->assertCount( 3, $GLOBALS['wpdb']->queries, 'one lock insert, the claim, one release' );
		$this->assertSame( 7, (int) ( \WPVIP\SSO\Store\name_id_owner( '', $hash )['user_id'] ?? 0 ), 'and the NameID is now claimed for the account' );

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
		$this->bound_user( 7, 'jane@example.com', 'opaque-p7', self::PERSISTENT_FORMAT );

		$this->assertSame( 7, find_user_by_name_id( 'opaque-p7', self::PERSISTENT_FORMAT )->ID );
	}

	public function test_the_same_value_under_a_different_format_finds_nobody(): void {
		$this->bound_user( 7, 'jane@example.com', 'opaque-p7', self::PERSISTENT_FORMAT );

		$this->assertFalse( find_user_by_name_id( 'opaque-p7', self::EMAIL_FORMAT ), 'email format' );
		$this->assertFalse( find_user_by_name_id( 'opaque-p7', self::UNSPECIFIED_FORMAT ), 'unspecified format' );
		$this->assertFalse( find_user_by_name_id( 'opaque-p7', 'urn:oasis:names:tc:SAML:2.0:nameid-format:transient' ), 'transient format' );
	}

	public function test_a_request_with_a_format_is_not_matched_by_the_configured_or_email_formats(): void {
		putenv( 'VIP_SAML_NAMEID_FORMAT=' . self::PERSISTENT_FORMAT );
		$this->bound_user( 7, 'jane@example.com', 'opaque-p7', self::EMAIL_FORMAT );

		$this->assertFalse( find_user_by_name_id( 'opaque-p7', self::PERSISTENT_FORMAT ), 'the account is bound under email; a persistent request is another identity' );
		$this->assertSame( 7, find_user_by_name_id( 'opaque-p7', self::EMAIL_FORMAT )->ID );
	}

	public function test_an_email_format_account_is_found_as_before_with_or_without_the_format(): void {
		$this->bound_user( 7, 'jane@example.com', 'jane@example.com', self::EMAIL_FORMAT );

		$this->assertSame( 7, find_user_by_name_id( 'jane@example.com' )->ID, 'no format given' );
		$this->assertSame( 7, find_user_by_name_id( 'jane@example.com', self::EMAIL_FORMAT )->ID );
		$this->assertSame( 7, find_user_by_name_id( 'jane@example.com', '' )->ID, 'an empty Format attribute is no Format' );
	}

	public function test_a_request_without_a_format_tries_the_configured_format(): void {
		putenv( 'VIP_SAML_NAMEID_FORMAT=' . self::PERSISTENT_FORMAT );
		$this->bound_user( 7, 'jane@example.com', 'opaque-p7', self::PERSISTENT_FORMAT );

		$this->assertSame( 7, find_user_by_name_id( 'opaque-p7' )->ID );
		$this->assertSame( 7, find_user_by_name_id( 'opaque-p7', null )->ID );
	}

	public function test_a_request_without_a_format_finds_an_account_bound_without_one_or_as_unspecified(): void {
		$this->bound_user( 7, 'a@example.com', 'opaque-none', '' );
		$this->bound_user( 8, 'b@example.com', 'opaque-unspec', self::UNSPECIFIED_FORMAT );

		$this->assertSame( 7, find_user_by_name_id( 'opaque-none' )->ID, 'bound with --format=none' );
		$this->assertSame( 8, find_user_by_name_id( 'opaque-unspec' )->ID, 'an omitted Format means unspecified' );
	}

	public function test_a_request_without_a_format_still_needs_an_exact_hash_match(): void {
		$this->bound_user( 7, 'jane@example.com', 'opaque-p7', self::PERSISTENT_FORMAT );

		$this->assertFalse( find_user_by_name_id( 'opaque-p7' ), 'persistent is not among the formats a Format-less request can mean' );
		$this->assertFalse( find_user_by_name_id( 'OPAQUE-P7', null ) );
		$this->assertFalse( find_user_by_name_id( 'opaque-p7 ' ) );
	}

	public function test_the_index_row_value_does_not_matter_to_the_lookup(): void {
		$this->user( 7, 'a@example.com' );
		$this->user( 8, 'b@example.com' );
		update_user_meta( 7, '_vip_saml_nid_' . name_id_hash( 'p7', self::PERSISTENT_FORMAT ), '1' );
		update_user_meta( 8, '_vip_saml_nid_' . name_id_hash( 'p8', self::PERSISTENT_FORMAT ), 'operator:1790000000' );

		$this->assertSame( 7, find_user_by_name_id( 'p7', self::PERSISTENT_FORMAT )->ID, 'legacy value' );
		$this->assertSame( 8, find_user_by_name_id( 'p8', self::PERSISTENT_FORMAT )->ID, 'provenance value' );
	}

	public function test_a_value_that_is_an_email_or_login_is_not_a_match_under_a_format_it_is_not_for(): void {
		$this->user( 5, 'jane@example.com' );

		$this->assertSame( 5, find_user_by_name_id( 'jane@example.com', self::EMAIL_FORMAT )->ID, 'an address under the email format' );
		$this->assertSame( 5, find_user_by_name_id( 'jane@example.com' )->ID, 'and with no Format' );
		$this->assertFalse( find_user_by_name_id( 'jane@example.com', self::PERSISTENT_FORMAT ), 'a persistent identifier is never an address' );
		$this->assertFalse( find_user_by_name_id( 'jane@example.com', 'urn:oasis:names:tc:SAML:2.0:nameid-format:transient' ) );
	}

	// --- red team 0.15.0 V-06: the email and login fallback ------------------------

	public function test_the_email_fallback_refuses_a_collation_variant_of_the_address(): void {
		$this->user( 5, 'jane@example.com' );

		$this->assertFalse( find_user_by_name_id( 'jané@example.com', self::EMAIL_FORMAT ), 'an accent the collation folds' );
		$this->assertSame( 5, find_user_by_name_id( 'Jane@Example.com', self::EMAIL_FORMAT )->ID, 'a case-only variant passes, as at sign-in' );
	}

	public function test_the_login_fallback_never_reaches_a_bound_account(): void {
		$bound              = $this->user( 6, 'six@example.com' );
		$bound->user_login  = 'jdoe';
		update_user_meta( 6, '_vip_saml_name_id_hash', name_id_hash( 'opaque-6', self::PERSISTENT_FORMAT ) );

		$this->assertFalse( find_user_by_name_id( 'jdoe' ), 'a public login is not the identity of a bound account' );
		$this->assertFalse( find_user_by_name_id( 'jdoe', 'urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified' ) );

		$unbound             = $this->user( 7, 'seven@example.com' );
		$unbound->user_login = 'jroe';

		$this->assertSame( 7, find_user_by_name_id( 'jroe' )->ID, 'an account that never bound is still found, as before' );
	}

	public function test_the_email_fallback_finds_a_bound_account_only_by_its_binding(): void {
		$this->user( 8, 'eight@example.com' );
		update_user_meta( 8, '_vip_saml_name_id_hash', name_id_hash( 'eight@example.com', self::EMAIL_FORMAT ) );

		$this->assertSame( 8, find_user_by_name_id( 'eight@example.com', self::EMAIL_FORMAT )->ID, 'bound to this email NameID before the index existed' );
		$this->assertSame( 8, find_user_by_name_id( 'eight@example.com' )->ID, 'no Format: the email Format is one it can mean' );

		$this->user( 9, 'nine@example.com' );
		update_user_meta( 9, '_vip_saml_name_id_hash', name_id_hash( 'nine@example.com', 'urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified' ) );

		$this->assertFalse( find_user_by_name_id( 'nine@example.com', self::EMAIL_FORMAT ), 'bound under another Format: another identity' );
	}

	public function test_a_lookup_is_one_indexed_row_per_format_and_never_a_scan(): void {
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

	public function test_a_persistent_account_with_only_the_by_value_row_is_not_found_under_any_format(): void {
		$this->user( 9, 'old@example.com' );
		update_user_meta( 9, '_vip_saml_name_id_hash', name_id_hash( 'opaque-9', self::PERSISTENT_FORMAT ) );

		$this->assertFalse( find_user_by_name_id( 'opaque-9', self::PERSISTENT_FORMAT ) );
		$this->assertFalse( find_user_by_name_id( 'opaque-9', self::EMAIL_FORMAT ) );
		$this->assertFalse( find_user_by_name_id( 'opaque-9' ) );
	}
}
