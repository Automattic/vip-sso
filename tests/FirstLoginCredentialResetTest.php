<?php
/**
 * An SSO sign-in of an account that carries no takeover mark ends what the
 * account held before it (PA-vip-sso-234): sessions, a pending
 * two-factor challenge and enrollment, the password, application passwords, a
 * pending email change, the Jetpack user connection and the WooCommerce
 * customer session, then writes the mark. Keyed on the mark, so every path is
 * covered: direct and deferred first-login binds, the settled repair, the
 * transient NameID, binding mode off, and a bind whose reset never finished.
 * Accounts SSO created, operator binds and consumed approvals carry the mark
 * and are never reset. A step that fails refuses the sign-in and leaves no mark.
 *
 * The sign-in is driven through `wpsimplesaml_match_user` as bootstrap()
 * registers it: both registered passes (the deferred write at 19) and the
 * priority 19 callback alone (the direct write).
 */

use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/shims/identity-clock.php';
require_once __DIR__ . '/shims/jetpack-connection-stub.php';

use function WPVIP\SSO\Identity\approve_next_sign_in;
use function WPVIP\SSO\Identity\bind_created_account;
use function WPVIP\SSO\Identity\reset_request_state;
use function WPVIP\SSO\Identity\write_binding;
use function WPVIP\SSO\Security\name_id_hash;

class FirstLoginCredentialResetTest extends TestCase {

	private const FORMAT = 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress';
	private const KEY    = '_vip_saml_name_id_hash';
	private const EMAIL  = 'editor@corp.example';
	private const USER   = 4;

	private $saved_wpdb;

	protected function setUp(): void {
		$this->saved_wpdb = $GLOBALS['wpdb'] ?? null;
		$GLOBALS['wpdb']  = new VIP_SSO_Test_Store_Wpdb();
		$this->reset_state();
	}

	protected function tearDown(): void {
		$this->reset_state();
		$GLOBALS['wpdb'] = $this->saved_wpdb;
	}

	private function reset_state(): void {
		unset( $GLOBALS['__identity_clock_offset'], $GLOBALS['__meta_race'], $GLOBALS['__after_add_user_meta'], $GLOBALS['__before_add_user_meta'], $GLOBALS['vip_simple_saml_authenticating'], $GLOBALS['__wp_cookie_cleared'] );
		putenv( 'VIP_SAML_IDENTITY_BINDING' );
		putenv( 'WPVIP_SSO_IDENTITY_BINDING' );
		$GLOBALS['__vip_env']                = [];
		$GLOBALS['__wp_filters']             = [];
		$GLOBALS['__wp_current_blog']        = 1;
		$GLOBALS['__wp_current_user_id']     = 0;
		$GLOBALS['__wp_users']               = [];
		$GLOBALS['__wp_user_meta']           = [];
		$GLOBALS['__wp_super_admins']        = [];
		$GLOBALS['__wp_is_multisite']        = false;
		$GLOBALS['__wp_write_calls']         = [];
		$GLOBALS['__wp_sessions']            = [];
		$GLOBALS['__wp_destroyed_all']       = [];
		$GLOBALS['__wp_password_sets']       = [];
		$GLOBALS['__wp_app_passwords_deleted'] = [];
		$GLOBALS['__saml_instance']          = false;
		$GLOBALS['__reset_fail']             = [];
		$GLOBALS['__meta_delete_blocked']    = [];
		$GLOBALS['__wc_sessions_deleted']    = [];
		\Automattic\Jetpack\Connection\Manager::reset();
		reset_request_state();
	}

	private function account(): WP_User {
		$user                            = new WP_User( self::USER, self::EMAIL );
		$user->roles                     = [ 'subscriber' ];
		$GLOBALS['__wp_users'][ self::EMAIL ] = $user;

		return $user;
	}

	/** What a stranger who registered the address holds: a session, a pending challenge. */
	private function stranger_holds_the_account(): void {
		$GLOBALS['__wp_sessions'][ self::USER ]                   = [ 'stranger-token' => [ 'login' => time() ] ];
		$GLOBALS['__wp_user_meta'][ self::USER ]['_vip_sso_2fa_challenge'] = [ 'site' => 1 ];
	}

	private function asserting( string $value, string $format = 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress' ): void {
		$GLOBALS['__saml_instance'] = new class( $value, $format ) {
			public function __construct( private $value, private $format ) {}
			public function getNameId() { return $this->value; }
			public function getNameIdFormat() { return $this->format; }
		};
	}

	/** The callbacks of a hook as bootstrap() registers them, by priority. */
	private static function registered( string $hook ): array {
		$filters                 = $GLOBALS['__wp_filters'];
		$removed                 = $GLOBALS['__wp_removed_actions'];
		$GLOBALS['__wp_filters'] = [];

		try {
			\WPVIP\SSO\bootstrap();
			$registered = $GLOBALS['__wp_filters'][ $hook ] ?? [];
		} finally {
			$GLOBALS['__wp_filters']         = $filters;
			$GLOBALS['__wp_removed_actions'] = $removed;
		}

		ksort( $registered );

		return $registered;
	}

	/** Both passes (8 defers the write, 19 writes it), as a real sign-in runs them. */
	private function sign_in_deferred( string $name_id = 'opaque-editor', ?callable $matcher = null ): string {
		$registered                                         = self::registered( 'wpsimplesaml_match_user' );
		$GLOBALS['__wp_filters']['wpsimplesaml_match_user'] = array_intersect_key( $registered, array_flip( [ 6, 7, 8, 18, 19, 20 ] ) );

		// A customer matcher at the default priority: it can swap the account, or return false.
		if ( null !== $matcher ) {
			add_filter( 'wpsimplesaml_match_user', $matcher, 10 );
		}

		return $this->drive( fn() => apply_filters( 'wpsimplesaml_match_user', null, self::EMAIL, [], $name_id ), $name_id );
	}

	/** The priority 19 callback alone: it writes at once. */
	private function sign_in_direct( string $name_id = 'opaque-editor' ): string {
		return $this->drive( fn() => \WPVIP\SSO\Identity\enforce_binding( null, self::EMAIL, [], $name_id ), $name_id );
	}

	private function drive( callable $sign_in, string $name_id, string $format = 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress' ): string {
		reset_request_state();
		$this->asserting( $name_id, $format );
		$log      = (string) tempnam( sys_get_temp_dir(), 'vipsso' );
		$previous = ini_set( 'error_log', $log );

		try {
			$sign_in();
		} catch ( RuntimeException $e ) {
			$GLOBALS['__first_login_refusal'] = $e;
		} finally {
			ini_set( 'error_log', (string) $previous );
		}

		$text = (string) file_get_contents( $log );
		unlink( $log );

		return $text;
	}

	private function marked( int $id = self::USER ): bool {
		return (int) ( $GLOBALS['__wp_user_meta'][ $id ]['_vip_sso_takeover'] ?? 0 ) > 0;
	}

	private function assert_reset( string $log, string $source = 'first_login' ): void {
		$this->assertSame( [], $GLOBALS['__wp_sessions'][ self::USER ] ?? [], 'every session of the account is gone' );
		$this->assertContains( self::USER, $GLOBALS['__wp_destroyed_all'], 'through destroy_all()' );
		$this->assertArrayNotHasKey( '_vip_sso_2fa_challenge', $GLOBALS['__wp_user_meta'][ self::USER ] ?? [], 'a pending two-factor challenge is ended' );
		$this->assertCount( 1, $GLOBALS['__wp_password_sets'], 'the password is replaced once' );
		$this->assertSame( self::USER, $GLOBALS['__wp_password_sets'][0][0] );
		$this->assertNotSame( '', $GLOBALS['__wp_password_sets'][0][1] );
		$this->assertSame( [ self::USER ], $GLOBALS['__wp_app_passwords_deleted'], 'application passwords are deleted' );
		$this->assertTrue( $this->marked(), 'the mark is written' );
		$this->assertCount( 1, $this->lines( $log, 'identity_credentials_reset' ) );
		$this->assertStringContainsString( '"event":"identity_credentials_reset","user_id":' . self::USER . ',"source":"' . $source . '","steps":["sessions","challenge","two_factor","password","app_passwords","pending_email"', $log );
		$this->assertStringNotContainsString( $GLOBALS['__wp_password_sets'][0][1], $log, 'the new password is never logged' );
		$this->assertSame( [], $this->lines( $log, 'identity_credentials_reset_failed' ) );
	}

	private function assert_untouched( string $log ): void {
		$this->assertSame( [ 'stranger-token' ], array_keys( $GLOBALS['__wp_sessions'][ self::USER ] ?? [] ), 'the session stays' );
		$this->assertSame( [], $GLOBALS['__wp_destroyed_all'] );
		$this->assertArrayHasKey( '_vip_sso_2fa_challenge', $GLOBALS['__wp_user_meta'][ self::USER ] ?? [], 'the challenge stays' );
		$this->assertSame( [], $GLOBALS['__wp_password_sets'] );
		$this->assertSame( [], $GLOBALS['__wp_app_passwords_deleted'] );
		$this->assertSame( [], $this->lines( $log, 'identity_credentials_reset' ) );
	}

	private function lines( string $log, string $event ): array {
		return array_values( array_filter( explode( "\n", $log ), static fn( $line ) => false !== strpos( $line, '"event":"' . $event . '"' ) ) );
	}

	private function bound_to(): ?string {
		return $GLOBALS['__wp_user_meta'][ self::USER ][ self::KEY ] ?? null;
	}

	/** The sign-in was refused (identity_refused with this detail, no session issued). */
	private function assert_refused_for_reset( string $log ): void {
		$this->assertInstanceOf( RuntimeException::class, $GLOBALS['__first_login_refusal'], 'the sign-in is refused' );
		$this->assertCount( 1, $this->lines( $log, 'identity_refused' ) );
		$this->assertStringContainsString( '"detail":"credentials_reset_failed"', $log );
	}

	/** What a stranger who registered the address on a shop may also hold. */
	private function stranger_holds_more(): void {
		$meta                                     = &$GLOBALS['__wp_user_meta'][ self::USER ];
		$meta['_two_factor_enabled_providers']    = [ 'Two_Factor_Totp' ];
		$meta['_two_factor_provider']             = 'Two_Factor_Totp';
		$meta['_two_factor_totp_key']             = 'strangers-placeholder-key';
		$meta['_two_factor_backup_codes']         = [ 'placeholder-hash' ];
		$meta['_two_factor_fido_u2f_registered_key'] = [ 'placeholder-key' ];
		$meta['_vip_two_factor_phone']            = '+15550100';
		$meta['_new_email']                       = [ 'hash' => 'placeholder', 'newemail' => 'stranger@elsewhere.example' ];
		$meta['_woocommerce_persistent_cart_1']   = [ 'cart' => [ 'placeholder' ] ];
		$meta['_woocommerce_persistent_cart_2']   = [ 'cart' => [ 'placeholder' ] ];
		unset( $meta );
		\Automattic\Jetpack\Connection\Manager::$user_tokens = [ self::USER => 'placeholder-token' ];
	}

	// --- every path resets once --------------------------------------------------------

	public function test_a_first_login_on_the_direct_path_ends_the_accounts_earlier_credentials(): void {
		$this->account();
		$this->stranger_holds_the_account();

		$log = $this->sign_in_direct();

		$this->assertSame( name_id_hash( 'opaque-editor', self::FORMAT ), $this->bound_to(), 'the account is bound' );
		$this->assert_reset( $log, 'first_login' );
		$this->assertStringNotContainsString( '"path"', $log, 'the direct path adds no path field' );
	}

	public function test_a_first_login_on_the_deferred_path_ends_the_accounts_earlier_credentials(): void {
		$this->account();
		$this->stranger_holds_the_account();

		$log = $this->sign_in_deferred();

		$this->assertSame( name_id_hash( 'opaque-editor', self::FORMAT ), $this->bound_to(), 'the account is bound' );
		$this->assert_reset( $log, 'first_login' );
		$this->assertStringContainsString( '"path":"deferred"', $log, 'the deferred path is noted apart from the source' );
	}

	public function test_the_reset_follows_the_binding_line_and_issues_no_cookie(): void {
		$this->account();
		$this->stranger_holds_the_account();

		$log = $this->sign_in_direct();

		$this->assertLessThan( strpos( $log, 'identity_credentials_reset' ), strpos( $log, '"event":"identity_bound"' ), 'the reset line follows the bind' );
		$this->assertArrayNotHasKey( '__wp_cookie_cleared', $GLOBALS, 'no cookie is cleared or set: the SSO session core issues next is the one that survives' );
		$this->assertArrayNotHasKey( 'vip_simple_saml_authenticating', $GLOBALS );
	}

	public function test_a_session_created_after_the_reset_survives_it(): void {
		$this->account();
		$this->stranger_holds_the_account();

		$this->sign_in_deferred();

		// Upstream issues the cookie after the filter returns; the session it creates is a new token.
		\WP_Session_Tokens::get_instance( self::USER )->update( 'sso-token', [ 'login' => time(), 'vip_saml' => true, 'vip_saml_site' => 1 ] );

		$this->assertSame( [ 'sso-token' ], array_keys( $GLOBALS['__wp_sessions'][ self::USER ] ), 'only the SSO session' );
	}

	public function test_the_settled_repair_of_an_unmarked_bound_account_resets(): void {
		// A bound row with no claim row behind it (what an unbind leaves for a late request): the sign-in settles it.
		$this->account();
		$GLOBALS['__wp_user_meta'][ self::USER ][ self::KEY ] = name_id_hash( 'opaque-editor', self::FORMAT );
		$this->stranger_holds_the_account();

		$log = $this->sign_in_direct();

		$this->assertStringContainsString( '"event":"identity_bound","user_id":' . self::USER . ',"source":"first_login","settled":true', $log, 'the settled repair ran' );
		$this->assert_reset( $log, 'settled' );
	}

	/** PoC-01: a transient NameID binds nothing and used to reset nothing, on any sign-in. */
	public function test_a_transient_name_id_resets_once_and_binds_nothing(): void {
		$this->account();
		$this->stranger_holds_the_account();
		$transient = 'urn:oasis:names:tc:SAML:2.0:nameid-format:transient';

		reset_request_state();
		$this->asserting( '_' . bin2hex( 'one' ), $transient );
		$first = $this->drive( fn() => \WPVIP\SSO\Identity\enforce_binding( null, self::EMAIL, [], '' ), '_' . bin2hex( 'one' ), $transient );

		$this->assertNull( $this->bound_to(), 'nothing is bound' );
		$this->assert_reset( $first, 'transient' );

		// The second sign-in: marked, so untouched.
		$GLOBALS['__wp_password_sets'] = $GLOBALS['__wp_app_passwords_deleted'] = $GLOBALS['__wp_destroyed_all'] = [];
		$this->stranger_holds_the_account();
		$second = $this->drive( fn() => \WPVIP\SSO\Identity\enforce_binding( null, self::EMAIL, [], '' ), '_' . bin2hex( 'two' ), $transient );

		$this->assert_untouched( $second );
	}

	public function test_binding_mode_off_resets_once_and_still_binds_nothing(): void {
		putenv( 'VIP_SAML_IDENTITY_BINDING=off' );
		$this->account();
		$this->stranger_holds_the_account();

		$log = $this->sign_in_deferred();

		$this->assertNull( $this->bound_to(), 'off binds nothing' );
		$this->assert_reset( $log, 'off' );

		$GLOBALS['__wp_password_sets'] = $GLOBALS['__wp_app_passwords_deleted'] = $GLOBALS['__wp_destroyed_all'] = [];
		$this->stranger_holds_the_account();

		$this->assert_untouched( $this->sign_in_deferred() );
	}

	// --- the mark ----------------------------------------------------------------------

	public function test_a_marked_account_signing_in_again_touches_nothing(): void {
		$this->account();
		$this->sign_in_direct();
		$this->assertTrue( $this->marked() );
		$this->stranger_holds_the_account();
		$GLOBALS['__wp_password_sets'] = $GLOBALS['__wp_app_passwords_deleted'] = $GLOBALS['__wp_destroyed_all'] = [];

		$this->assert_untouched( $this->sign_in_direct() );
	}

	public function test_a_marked_account_on_the_deferred_path_touches_nothing(): void {
		$this->account();
		$this->sign_in_deferred();
		$this->stranger_holds_the_account();
		$GLOBALS['__wp_password_sets'] = $GLOBALS['__wp_app_passwords_deleted'] = $GLOBALS['__wp_destroyed_all'] = [];

		$this->assert_untouched( $this->sign_in_deferred() );
	}

	/** PR-09: a late duplicate of the same sign-in, after the mark is written, resets nothing a second time. */
	public function test_a_late_duplicate_request_does_not_reset_twice(): void {
		$this->account();
		$this->stranger_holds_the_account();
		$this->sign_in_direct();
		$GLOBALS['__wp_sessions'][ self::USER ] = [ 'sso-token' => [ 'login' => time(), 'vip_saml' => true, 'vip_saml_site' => 1 ] ];
		$GLOBALS['__wp_password_sets']          = [];

		$log = $this->sign_in_direct();

		$this->assertSame( [], $this->lines( $log, 'identity_credentials_reset' ) );
		$this->assertSame( [ 'sso-token' ], array_keys( $GLOBALS['__wp_sessions'][ self::USER ] ), 'the SSO session the first request made stays' );
		$this->assertSame( [], $GLOBALS['__wp_password_sets'] );
	}

	/** An account SSO created carries the mark from creation, in every mode: never reset. */
	public function test_an_account_sso_created_touches_nothing_at_creation_or_the_second_sign_in(): void {
		$new = $this->account();
		$this->stranger_holds_the_account();
		reset_request_state();
		$this->asserting( 'opaque-editor' );

		bind_created_account( $new, [] );
		$log = $this->drive( fn() => \WPVIP\SSO\Identity\enforce_binding( null, self::EMAIL, [], 'opaque-editor' ), 'opaque-editor' );

		$this->assertSame( 'created', \WPVIP\SSO\Identity\stored_binding( self::USER )['source'] );
		$this->assertTrue( $this->marked() );
		$this->assert_untouched( $log );
	}

	/** PoC-04: unbinding an SSO-created account and signing in again used to reset it. */
	public function test_an_sso_created_account_is_not_reset_after_an_unbind(): void {
		$new = $this->account();
		reset_request_state();
		$this->asserting( 'opaque-editor' );
		bind_created_account( $new, [] );
		\WPVIP\SSO\Identity\clear_binding( self::USER, true );
		$this->assertNull( $this->bound_to(), 'unbound' );
		$this->stranger_holds_the_account();

		$log = $this->sign_in_direct();

		$this->assertSame( 'first_login', \WPVIP\SSO\Identity\stored_binding( self::USER )['source'], 'rebound by the first sign-in' );
		$this->assert_untouched( $log );
	}

	public function test_an_sso_created_account_is_marked_in_binding_mode_off_too(): void {
		putenv( 'VIP_SAML_IDENTITY_BINDING=off' );
		$new = $this->account();
		$this->stranger_holds_the_account();
		reset_request_state();
		$this->asserting( 'opaque-editor' );

		bind_created_account( $new, [] );

		$this->assertTrue( $this->marked() );
		$this->assert_untouched( $this->sign_in_deferred() );
	}

	public function test_an_operator_bind_sets_the_mark_and_resets_nothing(): void {
		$this->account();
		$this->stranger_holds_the_account();

		$this->assertTrue( write_binding( self::USER, name_id_hash( 'opaque-editor', self::FORMAT ), 'operator' ) );
		$this->assertTrue( $this->marked(), 'marked at the bind' );
		$log = $this->sign_in_direct();

		$this->assert_untouched( $log );
	}

	public function test_an_approved_bind_sets_the_mark_and_resets_nothing(): void {
		$this->account();
		$this->stranger_holds_the_account();
		$GLOBALS['__wp_user_meta'][ self::USER ]['_vip_saml_bind_next'] = time() + 600;

		$log = $this->sign_in_direct();

		$this->assertSame( 'approved', \WPVIP\SSO\Identity\stored_binding( self::USER )['source'] );
		$this->assertTrue( $this->marked() );
		$this->assert_untouched( $log );
	}

	/** PoC-03: the bind landed and the reset never ran (the request died between them): the next sign-in resets. */
	public function test_an_interrupted_reset_is_done_at_the_next_sign_in(): void {
		$this->account();
		$this->stranger_holds_the_account();
		$this->assertTrue( write_binding( self::USER, name_id_hash( 'opaque-editor', self::FORMAT ), 'first_login' ) );
		$this->assertFalse( $this->marked(), 'a first-login bind alone leaves no mark' );

		$log = $this->sign_in_direct();

		$this->assert_reset( $log, 'bound' );
	}

	// --- failure: refuse, no mark, retried ---------------------------------------------------

	public static function failing_steps(): array {
		return [
			'sessions'      => [ 'sessions' ],
			'two factor'    => [ 'two_factor' ],
			'password'      => [ 'password' ],
			'app passwords' => [ 'app_passwords' ],
			'pending email' => [ 'pending_email' ],
			'jetpack'       => [ 'jetpack' ],
			'woocommerce'   => [ 'woocommerce' ],
		];
	}

	/**
	 * @dataProvider failing_steps
	 */
	public function test_a_failed_step_refuses_the_sign_in_leaves_no_mark_and_the_next_sign_in_retries( string $step ): void {
		$this->account();
		$this->stranger_holds_the_account();
		$this->stranger_holds_more();

		if ( 'two_factor' === $step ) {
			$GLOBALS['__meta_delete_blocked'] = [ '_two_factor_totp_key' ];
		} elseif ( 'pending_email' === $step ) {
			$GLOBALS['__meta_delete_blocked'] = [ '_new_email' ];
		} elseif ( 'woocommerce' === $step ) {
			$GLOBALS['__meta_delete_blocked'] = [ '_woocommerce_persistent_cart_2' ];
		} else {
			$GLOBALS['__reset_fail'] = [ $step => true ];
		}

		$GLOBALS['__first_login_refusal'] = null;
		$log                              = $this->sign_in_direct();

		$this->assert_refused_for_reset( $log );
		$this->assertCount( 1, $this->lines( $log, 'identity_credentials_reset_failed' ) );
		$this->assertStringContainsString( '"event":"identity_credentials_reset_failed","user_id":' . self::USER . ',"step":"' . $step . '"}', $log );
		$this->assertSame( [], $this->lines( $log, 'identity_credentials_reset' ), 'no success line' );
		$this->assertFalse( $this->marked(), 'no mark' );

		// The next sign-in, with the fault gone, finishes the reset.
		$GLOBALS['__reset_fail']          = [];
		$GLOBALS['__meta_delete_blocked'] = [];
		$GLOBALS['__first_login_refusal'] = null;
		$retry                            = $this->sign_in_direct();

		$this->assertNull( $GLOBALS['__first_login_refusal'], 'accepted' );
		$this->assertTrue( $this->marked() );
		$this->assertCount( 1, $this->lines( $retry, 'identity_credentials_reset' ) );
		$this->assertStringContainsString( '"source":"bound"', $retry );
	}

	// --- what the reset clears -----------------------------------------------------------------

	public function test_two_factor_enrollment_a_pending_email_change_and_the_jetpack_link_are_removed(): void {
		$this->account();
		$this->stranger_holds_the_account();
		$this->stranger_holds_more();

		$log = $this->sign_in_direct();

		foreach ( [ '_two_factor_enabled_providers', '_two_factor_provider', '_two_factor_totp_key', '_two_factor_backup_codes', '_two_factor_fido_u2f_registered_key', '_vip_two_factor_phone', '_new_email' ] as $key ) {
			$this->assertSame( [], get_user_meta( self::USER, $key, false ), $key . ' is removed' );
		}

		$this->assertSame( [ self::USER ], \Automattic\Jetpack\Connection\Manager::$disconnected, 'the account\'s own Jetpack user connection is disconnected' );
		$this->assertArrayNotHasKey( self::USER, \Automattic\Jetpack\Connection\Manager::$user_tokens );
		$this->assertStringContainsString( '"steps":["sessions","challenge","two_factor","password","app_passwords","pending_email","jetpack","woocommerce"]', $log );
	}

	/** PoC-02 shape: the Jetpack link the stranger made no longer survives the first sign-in. */
	public function test_the_jetpack_link_does_not_survive(): void {
		$this->account();
		$this->stranger_holds_the_account();
		\Automattic\Jetpack\Connection\Manager::$user_tokens = [ self::USER => 'placeholder-token' ];

		$this->sign_in_direct();

		$this->assertSame( [], \Automattic\Jetpack\Connection\Manager::$user_tokens );
	}

	public function test_the_jetpack_connection_owner_is_left_alone_logged_and_not_a_failure(): void {
		$this->account();
		$this->stranger_holds_the_account();
		\Automattic\Jetpack\Connection\Manager::$owner_id    = self::USER;
		\Automattic\Jetpack\Connection\Manager::$user_tokens = [ self::USER => 'owner-placeholder-token' ];

		$GLOBALS['__first_login_refusal'] = null;
		$log                              = $this->sign_in_direct();

		$this->assertNull( $GLOBALS['__first_login_refusal'], 'not refused' );
		$this->assertSame( [], \Automattic\Jetpack\Connection\Manager::$disconnected );
		$this->assertArrayHasKey( self::USER, \Automattic\Jetpack\Connection\Manager::$user_tokens );
		$this->assertStringContainsString( '"skipped":["jetpack_owner"]', $log );
		$this->assertTrue( $this->marked(), 'the rest of the reset completed' );
	}

	public function test_an_account_without_a_jetpack_link_skips_that_step_silently(): void {
		$this->account();
		$this->stranger_holds_the_account();

		$log = $this->sign_in_direct();

		$this->assertSame( [], \Automattic\Jetpack\Connection\Manager::$disconnected );
		$this->assertStringNotContainsString( '"jetpack"', $log );
		$this->assertStringNotContainsString( 'skipped', $log );
	}

	public function test_the_woocommerce_session_and_saved_cart_on_every_site_are_removed(): void {
		$GLOBALS['__wp_is_multisite'] = true;
		$this->account();
		$this->stranger_holds_the_account();
		$this->stranger_holds_more();

		$log = $this->sign_in_direct();

		$this->assertSame( [ (string) self::USER ], $GLOBALS['__wc_sessions_deleted'], 'the customer session row, through WooCommerce\'s own handler' );
		$this->assertSame( [], get_user_meta( self::USER, '_woocommerce_persistent_cart_1', false ) );
		$this->assertSame( [], get_user_meta( self::USER, '_woocommerce_persistent_cart_2', false ), 'every site\'s saved cart' );
		$this->assertStringContainsString( '"woocommerce"]', $log );
	}

	/** Q15: sessions are per user (network wide); the mark is per user, so a neighbor is untouched. */
	public function test_on_a_multisite_the_reset_is_per_user_and_the_mark_is_per_user(): void {
		$GLOBALS['__wp_is_multisite']           = true;
		$GLOBALS['__wp_current_blog']           = 2;
		$GLOBALS['__wp_blogs_of_user'][ self::USER ] = [ 1 => true, 2 => true ];
		$this->account();
		$this->stranger_holds_the_account();
		$GLOBALS['__wp_sessions'][ 5 ] = [ 'neighbor-token' => [ 'login' => time() ] ];

		$log = $this->sign_in_direct();

		$this->assert_reset( $log, 'first_login' );
		$this->assertContains( self::USER, $GLOBALS['__wp_destroyed_all'], 'destroy_all() is per user, so it ends the account\'s sessions on every site' );
		$this->assertSame( [ 'neighbor-token' ], array_keys( $GLOBALS['__wp_sessions'][5] ), 'another account keeps its session' );
		$this->assertFalse( $this->marked( 5 ), 'and carries no mark' );
		$this->assertTrue( $this->marked(), 'the mark is on the user, not on a site' );

		// Signing in on the other site: the mark is on the user, so nothing more.
		$GLOBALS['__wp_current_blog']  = 1;
		$GLOBALS['__wp_destroyed_all'] = [];
		$this->stranger_holds_the_account();
		$this->assertSame( [], $this->lines( $this->sign_in_direct(), 'identity_credentials_reset' ) );
	}

	// --- the deferred outcomes (Q3) ------------------------------------------------------------

	public function test_a_customer_matcher_that_swaps_the_account_resets_the_swapped_in_account_only(): void {
		$this->account();
		$this->stranger_holds_the_account();
		$other        = new WP_User( 7, 'other@corp.example' );
		$other->roles = [ 'subscriber' ];
		$GLOBALS['__wp_sessions'][7] = [ 'other-stranger' => [ 'login' => time() ] ];

		$log = $this->sign_in_deferred( 'opaque-editor', static fn() => $other );

		$this->assertNull( $this->bound_to(), 'the email-matched account is not bound' );
		$this->assertFalse( $this->marked(), 'nor marked' );
		$this->assertSame( [ 'stranger-token' ], array_keys( $GLOBALS['__wp_sessions'][ self::USER ] ), 'nor reset' );
		$this->assertSame( [], $GLOBALS['__wp_sessions'][7] ?? [], 'the account the sign-in will use is reset' );
		$this->assertTrue( $this->marked( 7 ) );
		$this->assertCount( 1, $this->lines( $log, 'identity_credentials_reset' ) );
		$this->assertStringContainsString( '"user_id":7,"source":"first_login"', $log );
	}

	public function test_a_matcher_that_returns_false_resets_and_marks_nothing(): void {
		$this->account();
		$this->stranger_holds_the_account();

		$log = $this->sign_in_deferred( 'opaque-editor', static fn() => false );

		$this->assertNull( $this->bound_to(), 'upstream will create a new account; the email-matched one is left alone' );
		$this->assertFalse( $this->marked() );
		$this->assert_untouched( $log );
	}

	// --- bind write failures --------------------------------------------------------------------

	public function test_a_failed_bind_write_resets_nothing_and_refuses(): void {
		$this->account();
		$this->stranger_holds_the_account();
		// Another account already holds this NameID, so the write is refused (binding_duplicate).
		$this->assertTrue( write_binding( 9, name_id_hash( 'opaque-editor', self::FORMAT ), 'operator' ) );
		$GLOBALS['__first_login_refusal'] = null;

		$log = $this->sign_in_direct();

		$this->assertInstanceOf( RuntimeException::class, $GLOBALS['__first_login_refusal'], 'refused as today' );
		$this->assertNull( $this->bound_to() );
		$this->assertFalse( $this->marked() );
		$this->assert_untouched( $log );
	}

	public function test_a_failed_bind_write_on_the_deferred_path_resets_nothing(): void {
		$this->account();
		$this->stranger_holds_the_account();
		$this->assertTrue( write_binding( 9, name_id_hash( 'opaque-editor', self::FORMAT ), 'operator' ) );
		$GLOBALS['__first_login_refusal'] = null;

		$log = $this->sign_in_deferred();

		$this->assertInstanceOf( RuntimeException::class, $GLOBALS['__first_login_refusal'] );
		$this->assertFalse( $this->marked() );
		$this->assert_untouched( $log );
	}
}

// WooCommerce stand-in: the session handler's delete_session() is the one call the reset makes (WC 11.4.1,
// includes/class-wc-session-handler.php). Records the customer ID it was given.
if ( ! class_exists( 'WC_Session_Handler', false ) ) {
	class WC_Session_Handler {
		public function delete_session( $customer_id ) {
			$GLOBALS['__wc_sessions_deleted'][] = (string) $customer_id;
		}
	}
}
