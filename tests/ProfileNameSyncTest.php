<?php

use PHPUnit\Framework\TestCase;

use function WPVIP\SSO\Users\sync_profile_names_on_login;

/**
 * PA-vip-sso-153: first and last name follow the IdP at each sign-in, and the
 * display name follows them only while it is still a default.
 */
class ProfileNameSyncTest extends TestCase {

	protected function setUp(): void {
		$this->reset();
	}

	protected function tearDown(): void {
		$this->reset();
	}

	private function reset(): void {
		$GLOBALS['__wp_filters']           = [];
		$GLOBALS['__wp_users']             = [];
		$GLOBALS['__wp_user_meta']         = [];
		$GLOBALS['__wp_write_calls']       = [];
		$GLOBALS['__wp_update_user_calls'] = [];
		$GLOBALS['__wp_update_user_meta_calls'] = [];

		\WPVIP\SSO\Identity\reset_request_state();

		// Storage behaves like core: &, < and > encoded, slashes stripped.
		vip_sso_test_register_core_user_name_filters();
	}

	/** An account as the sign-in loads it. */
	private function account( string $display, string $first = '', string $last = '', int $id = 7 ): WP_User {
		$user               = new WP_User( $id, 'ada@example.com' );
		$user->user_login   = 'ada.l';
		$user->display_name = $display;

		$GLOBALS['__wp_users']['ada@example.com']       = $user;
		$GLOBALS['__wp_user_meta'][ $id ]['first_name'] = $first;
		$GLOBALS['__wp_user_meta'][ $id ]['last_name']  = $last;

		return $user;
	}

	/** Run the sync and return the audit lines it wrote. */
	private function sign_in( WP_User $user, array $attributes, string $name_id = 'name-id-1' ): array {
		$log      = tempnam( sys_get_temp_dir(), 'vip-sso-audit' );
		$previous = ini_set( 'error_log', $log );

		try {
			// As a sign-in: the identity checks resolve the account at 19, the sync acts on it at 20.
			vip_sso_test_resolve_signing_account( $user->user_email );
			$result = sync_profile_names_on_login( null, $user->user_email, $attributes, $name_id );
		} finally {
			ini_set( 'error_log', (string) $previous );
		}

		$this->assertNull( $result, 'Pass-through: never resolves or overrides the user' );

		$lines = array_filter( explode( "\n", (string) file_get_contents( $log ) ) );
		unlink( $log );

		return array_values(
			array_map(
				fn( $line ) => json_decode( substr( $line, strpos( $line, 'vip-sso audit ' ) + 14 ), true ),
				$lines
			)
		);
	}

	private function names( int $id = 7 ): array {
		return array(
			$GLOBALS['__wp_user_meta'][ $id ]['first_name'] ?? '',
			$GLOBALS['__wp_user_meta'][ $id ]['last_name'] ?? '',
		);
	}

	public function test_account_created_without_names_gets_them_and_a_display_name(): void {
		$user = $this->account( 'ada@example.com' );

		$events = $this->sign_in( $user, array( 'firstName' => array( 'Ada' ), 'lastName' => array( 'Lovelace' ) ) );

		$this->assertSame( array( 'Ada', 'Lovelace' ), $this->names() );
		$this->assertSame( 'Ada Lovelace', $user->display_name );
		$this->assertSame(
			array( array( 'event' => 'profile_updated', 'user_id' => 7, 'fields' => array( 'first_name', 'last_name', 'display_name' ) ) ),
			$events,
			'One audit line, field names only'
		);
		$this->assertStringNotContainsString( 'Lovelace', (string) json_encode( $events ), 'Values are never logged' );
	}

	/**
	 * @dataProvider default_display_names
	 */
	public function test_each_default_display_name_follows_the_names( string $display, string $first, string $last ): void {
		$user = $this->account( $display, $first, $last );

		$this->sign_in( $user, array( 'firstName' => array( 'Ada' ), 'lastName' => array( 'Lovelace' ) ), 'name-id-1' );

		$this->assertSame( 'Ada Lovelace', $user->display_name );
	}

	public static function default_display_names(): array {
		return array(
			'user_login'         => array( 'ada.l', '', '' ),
			'user_email'         => array( 'ada@example.com', '', '' ),
			'the NameID'         => array( 'name-id-1', '', '' ),
			'previous First Last' => array( 'Ada Byron', 'Ada', 'Byron' ),
		);
	}

	public function test_hand_edited_display_name_is_kept_while_names_update(): void {
		$user = $this->account( 'Countess of Lovelace', 'Ada', 'Byron' );

		$events = $this->sign_in( $user, array( 'firstName' => array( 'Ada' ), 'lastName' => array( 'Lovelace' ) ) );

		$this->assertSame( 'Countess of Lovelace', $user->display_name );
		$this->assertSame( array( 'Ada', 'Lovelace' ), $this->names() );
		$this->assertSame( array( 'last_name' ), $events[0]['fields'] );
	}

	public function test_one_name_changing_keeps_the_other_and_rebuilds_a_default_display_name(): void {
		$user = $this->account( 'Ada Byron', 'Ada', 'Byron' );

		$this->sign_in( $user, array( 'firstName' => array( 'Ada' ), 'lastName' => array( 'Lovelace' ) ) );

		$this->assertSame( array( 'Ada', 'Lovelace' ), $this->names() );
		$this->assertSame( 'Ada Lovelace', $user->display_name );
	}

	/**
	 * @dataProvider unusable_attributes
	 */
	public function test_missing_or_empty_attributes_never_blank_a_field( array $attributes ): void {
		$user = $this->account( 'Ada Lovelace', 'Ada', 'Lovelace' );

		$events = $this->sign_in( $user, $attributes );

		$this->assertSame( array( 'Ada', 'Lovelace' ), $this->names() );
		$this->assertSame( 'Ada Lovelace', $user->display_name );
		$this->assertSame( array(), $events );
		$this->assertSame( array(), $GLOBALS['__wp_update_user_calls'] );
	}

	public static function unusable_attributes(): array {
		return array(
			'no attributes'        => array( array() ),
			'empty strings'        => array( array( 'firstName' => array( '' ), 'lastName' => array( '' ) ) ),
			'empty lists'          => array( array( 'firstName' => array(), 'lastName' => array() ) ),
			'whitespace only'      => array( array( 'firstName' => array( '   ' ), 'lastName' => array( "\t" ) ) ),
			'markup only'          => array( array( 'firstName' => array( '<b></b>' ) ) ),
			'not a string'         => array( array( 'firstName' => array( array( 'Ada' ) ), 'lastName' => array( 5 ) ) ),
			'a different attribute' => array( array( 'givenName' => array( 'Grace' ) ) ),
		);
	}

	public function test_a_sign_in_that_changes_nothing_writes_nothing(): void {
		$user = $this->account( 'Ada Lovelace', 'Ada', 'Lovelace' );

		$events = $this->sign_in( $user, array( 'firstName' => array( 'Ada' ), 'lastName' => array( 'Lovelace' ) ) );

		$this->assertSame( array(), $events, 'No audit line' );
		$this->assertSame( array(), $GLOBALS['__wp_write_calls'], 'No write of any kind' );
		$this->assertSame( array(), $GLOBALS['__wp_update_user_calls'] );
	}

	/**
	 * V1-03: a name core rewrites when it stores it settles after one
	 * sign-in. The second sign-in with the same attributes writes nothing
	 * and logs nothing.
	 *
	 * @dataProvider names_core_rewrites
	 */
	public function test_a_name_core_rewrites_settles_after_one_sign_in( string $incoming, string $slashed, string $stored ): void {
		$user       = $this->account( 'ada@example.com' );
		$attributes = array( 'firstName' => array( $incoming ), 'lastName' => array( 'Lovelace' ) );

		$first = $this->sign_in( $user, $attributes );

		$this->assertSame( array( 'first_name', 'last_name', 'display_name' ), $first[0]['fields'] );
		$this->assertSame( array( 7, 'first_name', addslashes( $stored ) ), $GLOBALS['__wp_update_user_meta_calls'][0], 'update_user_meta() gets the stored form, slashed' );
		$this->assertSame( array( 'ID', 'display_name' ), array_keys( $GLOBALS['__wp_update_user_calls'][0] ), 'wp_update_user() gets the display name only' );
		$this->assertSame( $stored, $this->names()[0], 'Stored as core stores it' );
		$this->assertSame( $stored . ' Lovelace', $user->display_name );

		$GLOBALS['__wp_write_calls']       = [];
		$GLOBALS['__wp_update_user_calls'] = [];

		$second = $this->sign_in( $user, $attributes );

		$this->assertSame( array(), $second, 'No audit line on the next sign-in' );
		$this->assertSame( array(), $GLOBALS['__wp_write_calls'], 'No write of any kind' );
		$this->assertSame( array(), $GLOBALS['__wp_update_user_calls'] );
		$this->assertSame( $stored, $this->names()[0] );
		$this->assertSame( $stored . ' Lovelace', $user->display_name );
	}

	public static function names_core_rewrites(): array {
		return array(
			'ampersand'               => array( 'Tom & Co', 'Tom & Co', 'Tom &amp; Co' ),
			'apostrophe'              => array( "O'Brien", "O\\'Brien", "O'Brien" ),
			'double quote'            => array( 'Ada "Countess"', 'Ada \\"Countess\\"', 'Ada "Countess"' ),
			'backslash'               => array( 'Back\\slash', 'Back\\\\slash', 'Back\\slash' ),
			'greater than'            => array( 'A > B', 'A > B', 'A &gt; B' ),
			'markup, tags stripped'   => array( '<b>Ada</b> <script>x</script>', 'Ada x', 'Ada x' ),
			'markup, bracket left'    => array( '"><img src=x onerror=y>Ada', '\\">Ada', '"&gt;Ada' ),
			'an entity from the IdP'  => array( 'Tom &amp; Co', 'Tom &amp; Co', 'Tom &amp; Co' ),
		);
	}

	public function test_a_display_name_core_rewrote_still_counts_as_the_default(): void {
		// Stored by core from "Tom & Co" / "Byron" at an earlier sign-in.
		$user = $this->account( 'Tom &amp; Co Byron', 'Tom &amp; Co', 'Byron' );

		$events = $this->sign_in( $user, array( 'firstName' => array( 'Tom & Co' ), 'lastName' => array( 'Lovelace' ) ) );

		$this->assertSame( array( 'last_name', 'display_name' ), $events[0]['fields'], 'The unchanged first name is not rewritten' );
		$this->assertSame( array( 'Tom &amp; Co', 'Lovelace' ), $this->names() );
		$this->assertSame( 'Tom &amp; Co Lovelace', $user->display_name, 'Not encoded a second time' );
	}

	public function test_a_default_display_name_core_rewrote_from_the_name_id_follows_the_names(): void {
		$user = $this->account( 'r&d-team' );

		$this->sign_in( $user, array( 'firstName' => array( 'Ada' ), 'lastName' => array( 'Lovelace' ) ), 'r&d-team' );
		$this->assertSame( 'Ada Lovelace', $user->display_name, 'Raw NameID' );

		$user = $this->account( 'r&amp;d-team' );

		$this->sign_in( $user, array( 'firstName' => array( 'Ada' ), 'lastName' => array( 'Lovelace' ) ), 'r&d-team' );
		$this->assertSame( 'Ada Lovelace', $user->display_name, 'NameID as core stored it' );
	}

	public function test_a_name_the_storage_filters_empty_never_blanks_a_field(): void {
		add_filter( 'pre_user_first_name', fn() => '', 99 );
		$user = $this->account( 'Ada Lovelace', 'Ada', 'Lovelace' );

		$events = $this->sign_in( $user, array( 'firstName' => array( 'Grace' ), 'lastName' => array( 'Lovelace' ) ) );

		$this->assertSame( array(), $events );
		$this->assertSame( array( 'Ada', 'Lovelace' ), $this->names() );
		$this->assertSame( array(), $GLOBALS['__wp_update_user_calls'] );
	}

	public function test_values_are_sanitized_and_capped(): void {
		$user = $this->account( 'ada@example.com' );

		$this->sign_in(
			$user,
			array(
				'firstName' => array( '<b>Ada</b> ' ),
				'lastName'  => array( str_repeat( 'é', 150 ) ),
			)
		);

		$this->assertSame( 'Ada', $this->names()[0] );
		$this->assertSame( str_repeat( 'é', 100 ), $this->names()[1] );
	}

	public function test_a_plain_string_attribute_value_is_read(): void {
		$user = $this->account( 'ada@example.com' );

		$this->sign_in( $user, array( 'firstName' => 'Ada', 'lastName' => 'Lovelace' ) );

		$this->assertSame( array( 'Ada', 'Lovelace' ), $this->names() );
	}

	public function test_configured_attribute_names_are_used(): void {
		add_filter(
			'wpsimplesaml_attribute_mapping',
			function ( $map ) {
				return array_merge( $map, array( 'first_name' => 'urn:given', 'last_name' => 'urn:family' ) );
			}
		);
		$user = $this->account( 'ada@example.com' );

		$this->sign_in( $user, array( 'urn:given' => array( 'Ada' ), 'urn:family' => array( 'Lovelace' ), 'firstName' => array( 'Wrong' ) ) );

		$this->assertSame( array( 'Ada', 'Lovelace' ), $this->names() );
	}

	public function test_the_filter_turns_it_off(): void {
		add_filter( 'vip_sso_sync_profile_names', '__return_false' );
		$user = $this->account( 'ada@example.com' );

		$events = $this->sign_in( $user, array( 'firstName' => array( 'Ada' ), 'lastName' => array( 'Lovelace' ) ) );

		$this->assertSame( array(), $events );
		$this->assertSame( array( '', '' ), $this->names() );
		$this->assertSame( 'ada@example.com', $user->display_name );
	}

	public function test_a_vip_support_account_is_never_touched(): void {
		$user = $this->account( 'ada@example.com' );
		$GLOBALS['__wp_user_meta'][7]['_vip_support_user'] = 1;

		$events = $this->sign_in( $user, array( 'firstName' => array( 'Ada' ), 'lastName' => array( 'Lovelace' ) ) );

		$this->assertSame( array(), $events );
		$this->assertSame( array( '', '' ), $this->names() );
		$this->assertSame( array(), $GLOBALS['__wp_update_user_calls'] );
	}

	// --- verify 0.12.1 r2 V2-05: a name update does not rewrite the user row ---

	public function test_a_name_only_change_goes_through_user_meta_and_never_wp_update_user(): void {
		$user = $this->account( 'Countess of Lovelace', 'Ada', 'Byron' );

		$events = $this->sign_in( $user, array( 'firstName' => array( 'Ada' ), 'lastName' => array( "O'Brien & Co" ) ) );

		$this->assertSame( array(), $GLOBALS['__wp_update_user_calls'], 'the user row is not rewritten' );
		$this->assertCount( 1, $GLOBALS['__wp_write_calls'], 'one write, the meta row' );
		$this->assertSame( array( array( 7, 'last_name', "O\\'Brien &amp; Co" ) ), $GLOBALS['__wp_update_user_meta_calls'], 'the changed field only, in stored form, slashed' );
		$this->assertSame( array( 'Ada', "O'Brien &amp; Co" ), $this->names() );
		$this->assertSame( array( array( 'event' => 'profile_updated', 'user_id' => 7, 'fields' => array( 'last_name' ) ) ), $events, 'profile_updated is unchanged' );
	}

	public function test_a_display_name_change_calls_wp_update_user_with_that_field_only(): void {
		$user = $this->account( 'ada@example.com' );

		$events = $this->sign_in( $user, array( 'firstName' => array( 'Ada' ), 'lastName' => array( 'Lovelace' ) ) );

		$this->assertSame( array( array( 'ID' => 7, 'display_name' => 'Ada Lovelace' ) ), $GLOBALS['__wp_update_user_calls'] );
		$this->assertSame( array( array( 7, 'first_name', 'Ada' ), array( 7, 'last_name', 'Lovelace' ) ), $GLOBALS['__wp_update_user_meta_calls'] );
		$this->assertSame( array( 'first_name', 'last_name', 'display_name' ), $events[0]['fields'] );
	}

	public function test_the_name_writer_uses_no_sql_of_its_own(): void {
		$source = (string) file_get_contents( dirname( __DIR__ ) . '/src/users.php' );

		$this->assertStringNotContainsString( '$wpdb', $source, 'R13: no raw SQL outside src/store.php' );
		$this->assertMatchesRegularExpression( "/wp_update_user\\(\\s*array\\(\\s*'ID'\\s*=> \\\$account->ID,\\s*'display_name' => wp_slash\\( \\\$data\\['display_name'\\] \\),\\s*\\)\\s*\\)/", $source, 'the one wp_update_user() call carries the ID and display_name only' );
	}

	// --- red-team 0.12.1 PR-04: only a resolved account is written to ---------

	public function test_an_account_the_identity_checks_did_not_resolve_is_not_written_to(): void {
		$user = $this->account( 'ada@example.com' );

		// The email names an existing account, but nothing resolved it for this sign-in.
		$result = sync_profile_names_on_login( null, 'ada@example.com', array( 'firstName' => array( 'Ada' ), 'lastName' => array( 'Lovelace' ) ), 'name-id-1' );

		$this->assertNull( $result );
		$this->assertSame( array( '', '' ), $this->names(), 'no lookup by email, so no write' );
		$this->assertSame( 'ada@example.com', $user->display_name );
		$this->assertSame( array(), $GLOBALS['__wp_write_calls'] );
	}

	public function test_a_matcher_that_returned_false_writes_to_no_account(): void {
		$user = $this->account( 'ada@example.com' );
		vip_sso_test_resolve_signing_account( 'ada@example.com' );

		$result = sync_profile_names_on_login( false, 'ada@example.com', array( 'firstName' => array( 'Ada' ) ), 'name-id-1' );

		$this->assertFalse( $result, 'pass-through: upstream creates an account' );
		$this->assertSame( array(), $GLOBALS['__wp_write_calls'] );
	}

	public function test_a_refused_sign_in_whose_wp_die_returned_writes_nothing(): void {
		$user = $this->account( 'ada@example.com' );

		// An identity refusal on a site whose wp_die_handler returns: the
		// harness wp_die() throws, which is caught here as that handler would.
		$log      = tempnam( sys_get_temp_dir(), 'vip-sso-audit' );
		$previous = ini_set( 'error_log', $log );

		try {
			\WPVIP\SSO\Identity\refuse( 'identity_mismatch', 7 );
		} catch ( RuntimeException $e ) {
			$this->assertSame( 400, $e->getCode() );
		} finally {
			ini_set( 'error_log', (string) $previous );
			unlink( $log );
		}

		// Whatever runs afterwards cannot make the account writable again.
		\WPVIP\SSO\Identity\note_resolved_account( null, 'ada@example.com' );
		\WPVIP\SSO\Identity\note_resolved_account( $user, 'ada@example.com' );
		$this->assertNull( \WPVIP\SSO\Identity\resolved_account() );

		sync_profile_names_on_login( null, 'ada@example.com', array( 'firstName' => array( 'Ada' ), 'lastName' => array( 'Lovelace' ) ), 'name-id-1' );

		$this->assertSame( array( '', '' ), $this->names() );
		$this->assertSame( array(), $GLOBALS['__wp_write_calls'] );
	}

	public function test_no_account_is_a_noop(): void {
		$result = sync_profile_names_on_login( null, 'new@example.com', array( 'firstName' => array( 'Ada' ) ), 'name-id-1' );

		$this->assertNull( $result );
		$this->assertSame( array(), $GLOBALS['__wp_update_user_calls'] );
	}

	public function test_a_user_an_earlier_matcher_resolved_is_the_one_updated(): void {
		$other = $this->account( 'ada@example.com', '', '', 7 );
		$mine  = new WP_User( 9, 'matched@example.com' );
		$mine->display_name = 'matched@example.com';
		$GLOBALS['__wp_users']['matched@example.com'] = $mine;

		$result = sync_profile_names_on_login( $mine, 'ada@example.com', array( 'firstName' => array( 'Ada' ) ), 'name-id-1' );

		$this->assertSame( $mine, $result );
		$this->assertSame( 'Ada', $GLOBALS['__wp_user_meta'][9]['first_name'] );
		$this->assertSame( 'ada@example.com', $other->display_name );
	}

	public function test_it_is_registered_on_the_match_user_filter_at_priority_20(): void {
		$source = (string) file_get_contents( dirname( __DIR__ ) . '/src/namespace.php' );

		$this->assertMatchesRegularExpression(
			"/add_filter\( 'wpsimplesaml_match_user', __NAMESPACE__ \. '\\\\\\\\Users\\\\\\\\sync_profile_names_on_login', 20, 4 \);/",
			$source
		);
	}
}
