<?php
/**
 * PA-vip-sso-178: a stable subject for transient NameIDs (0.15.0 plan 3.2).
 *
 * An identity provider whose NameID changes at every sign-in (Shibboleth's
 * default, Georgia Tech's case: duplicate VIP Dashboard users, PLTFRM-2573)
 * binds on the first stable attribute of the validated assertion instead:
 * pairwise-id, subject-id, eduPersonTargetedID, Entra's object ID, or the one
 * attribute VIP_SAML_SUBJECT_ATTRIBUTE names. A present, non-transient NameID
 * always wins (D-B2), so no existing binding changes.
 *
 * The properties pinned here are the security ones: an attribute value can
 * never hash to a NameID's hash (own namespace), eduPersonPrincipalName is not
 * a default, an ambiguous attribute refuses with no fall-through, strict mode
 * still refuses an administrator with no stable subject, every binding write
 * stays under the account lock, and a logout lookup by NameID never finds an
 * attribute-bound account. Every value below is a literal string; the
 * assertion is php-saml's instance as the shim holds it.
 */

use PHPUnit\Framework\TestCase;

use function WPVIP\SSO\Identity\approve_next_sign_in;
use function WPVIP\SSO\Identity\asserted_name_id;
use function WPVIP\SSO\Identity\asserted_subject;
use function WPVIP\SSO\Identity\binding_rows;
use function WPVIP\SSO\Identity\canonical_subject_value;
use function WPVIP\SSO\Identity\reset_request_state;
use function WPVIP\SSO\Identity\stored_binding;
use function WPVIP\SSO\Identity\subject_attribute_names;
use function WPVIP\SSO\Identity\write_binding;
use function WPVIP\SSO\Security\find_user_by_name_id;
use function WPVIP\SSO\Security\name_id_hash;
use function WPVIP\SSO\Security\subject_hash;
use function WPVIP\SSO\Store\lock_account;
use function WPVIP\SSO\Store\unlock_account;

use const WPVIP\SSO\Identity\SUBJECT_ATTRIBUTES;
use const WPVIP\SSO\Store\CLAIMED;

require_once __DIR__ . '/shims/wp-cli-recorder.php';
require_once dirname( __DIR__ ) . '/src/class-cli.php';

/** The CLI with a terminal, so unbind confirms without a prompt. */
class SubjectBindingCliCommand extends \WPVIP\SSO\CLI {

	protected function stdin_is_tty() {
		return true;
	}
}

class SubjectBindingTest extends TestCase {

	private const NAME       = 'VIP_SAML_SUBJECT_ATTRIBUTE';
	private const MODE       = 'VIP_SAML_IDENTITY_BINDING';
	private const EMAIL      = 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress';
	private const PERSISTENT = 'urn:oasis:names:tc:SAML:2.0:nameid-format:persistent';
	private const TRANSIENT  = 'urn:oasis:names:tc:SAML:2.0:nameid-format:transient';
	private const PAIRWISE   = 'urn:oasis:names:tc:SAML:attribute:pairwise-id';
	private const SUBJECT_ID = 'urn:oasis:names:tc:SAML:attribute:subject-id';
	private const EPTID      = 'urn:oid:1.3.6.1.4.1.5923.1.1.1.10';
	private const ENTRA_OID  = 'http://schemas.microsoft.com/identity/claims/objectidentifier';
	private const EPPN       = 'urn:oid:1.3.6.1.4.1.5923.1.1.1.6';
	private const KEY        = '_vip_saml_name_id_hash';
	private const MESSAGE    = 'This sign-in could not be matched to an account.';
	private const ADMIN      = 'boss@corp.example';
	private const GT_USER    = 'person@gatech.example';

	/** @var array The harness's default role definitions. */
	private static array $default_roles = [];

	public static function setUpBeforeClass(): void {
		self::$default_roles = $GLOBALS['__wp_roles'];
	}

	/** @var mixed The `$wpdb` before the test. */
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
		foreach ( [ self::NAME, 'WPVIP_SSO_SUBJECT_ATTRIBUTE', self::MODE, 'WPVIP_SSO_IDENTITY_BINDING' ] as $name ) {
			putenv( $name );
			unset( $_ENV[ $name ] );
		}

		unset( $GLOBALS['__meta_race'], $GLOBALS['__after_add_user_meta'], $GLOBALS['__before_add_user_meta'], $GLOBALS['__wp_cli_confirm_answer'], $GLOBALS['vip_simple_saml_authenticating'] );
		$GLOBALS['__vip_env']             = [];
		$GLOBALS['__wp_filters']          = [];
		$GLOBALS['__wp_current_blog']     = 1;
		$GLOBALS['__wp_current_user_id']  = 0;
		$GLOBALS['__wp_users']            = [];
		$GLOBALS['__wp_user_meta']        = [];
		$GLOBALS['__wp_super_admins']     = [];
		$GLOBALS['__wp_is_multisite']     = false;
		$GLOBALS['__wp_write_calls']      = [];
		$GLOBALS['__wp_meta_value_scans'] = 0;
		$GLOBALS['__wp_roles']            = self::$default_roles ?: $GLOBALS['__wp_roles'];
		$GLOBALS['__saml_instance']       = false;
		$GLOBALS['__wp_cli_output']       = [];
		reset_request_state();
	}

	private function user( int $id, string $email, array $roles = [] ): WP_User {
		$user                            = new WP_User( $id, $email );
		$user->roles                     = $roles;
		$user->user_login                = 'login' . $id;
		$GLOBALS['__wp_users'][ $email ] = $user;

		if ( $roles ) {
			$GLOBALS['__wp_user_meta'][ $id ][ \WPVIP\SSO\Store\capabilities_key( get_current_blog_id() ) ] = array_fill_keys( $roles, true );
		}

		return $user;
	}

	private function administrator( int $id = 3 ): WP_User {
		return $this->user( $id, self::ADMIN, [ 'administrator' ] );
	}

	/** php-saml's instance after a response: the NameID, its Format and the attributes. */
	private function asserting( string $value, ?string $format, array $attributes = [] ): void {
		$GLOBALS['__saml_instance'] = new class( $value, $format, $attributes ) {
			public function __construct( private $value, private $format, private $attributes ) {}
			public function getNameId() { return $this->value; }
			public function getNameIdFormat() { return $this->format; }
			public function getAttributes() { return $this->attributes; }
		};
	}

	/** Shibboleth's default: a different transient NameID on every sign-in, plus a stable pairwise-id. */
	private static function shib( string $pairwise = 'k3j2h1g@gatech.example', string $transient = 'tmp-1' ): array {
		return [ $transient, self::TRANSIENT, [ self::PAIRWISE => [ $pairwise ] ] ];
	}

	private static function audit_log_of( callable $fn ): string {
		$log      = (string) tempnam( sys_get_temp_dir(), 'vipsso' );
		$previous = ini_set( 'error_log', $log );

		try {
			$fn();
		} finally {
			ini_set( 'error_log', (string) $previous );
		}

		$text = (string) file_get_contents( $log );
		unlink( $log );

		return $text;
	}

	private static function lines_for( string $log, string $event ): array {
		return array_values( array_filter( explode( "\n", $log ), static fn( $line ) => false !== strpos( $line, '"event":"' . $event . '"' ) ) );
	}

	/** The hooks bootstrap() registers on one hook, as the sign-in sees them. */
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

	private function install_chain(): void {
		$GLOBALS['__wp_filters']['wpsimplesaml_match_user'] = array_intersect_key( self::registered( 'wpsimplesaml_match_user' ), array_flip( [ 6, 7, 8, 18, 19, 20 ] ) );
	}

	private function install_creation_chain(): void {
		$GLOBALS['__wp_filters']['wpsimplesaml_user_created'] = array_intersect_key( self::registered( 'wpsimplesaml_user_created' ), array_flip( [ 10, 11 ] ) );
	}

	/**
	 * One sign-in request: a fresh request state, php-saml holding this
	 * assertion, the match filter applied.
	 *
	 * @return array{0: mixed, 1: ?RuntimeException, 2: string}
	 */
	private function sign_in( string $email, string $value, ?string $format, array $attributes = [] ): array {
		reset_request_state();
		$this->asserting( $value, $format, $attributes );
		$result = null;
		$error  = null;

		$log = self::audit_log_of( function () use ( $email, $value, &$result, &$error ) {
			try {
				$result = apply_filters( 'wpsimplesaml_match_user', null, $email, [], $value );
			} catch ( RuntimeException $e ) {
				$error = $e;
			}
		} );

		return [ $result, $error, $log ];
	}

	/** What upstream does when no account holds the address: match finds nothing, the row is made, the created hook runs. */
	private function sign_in_as_new_user( int $id, string $email, string $value, ?string $format, array $attributes, array $roles = [ 'subscriber' ] ): array {
		reset_request_state();
		$this->asserting( $value, $format, $attributes );
		$error = null;
		$user  = new WP_User( $id, $email );

		$log = self::audit_log_of( function () use ( $id, $email, $value, $roles, &$error, &$user ) {
			try {
				apply_filters( 'wpsimplesaml_match_user', null, $email, [], $value );
				$user->roles                     = $roles;
				$GLOBALS['__wp_users'][ $email ] = $user;
				add_filter( 'wpsimplesaml_map_role', static fn() => $roles );

				$callbacks = $GLOBALS['__wp_filters']['wpsimplesaml_user_created'] ?? [];
				ksort( $callbacks );

				foreach ( $callbacks as $group ) {
					foreach ( $group as $callback ) {
						$callback( $user, [] );
					}
				}
			} catch ( RuntimeException $e ) {
				$error = $e;
			}
		} );

		return [ $user, $error, $log ];
	}

	private function assert_refused( ?RuntimeException $error, string $log, string $reason, int $user_id, ?string $detail = null, string $mode = 'strict' ): void {
		$this->assertInstanceOf( RuntimeException::class, $error, 'the sign-in ends' );
		$this->assertSame( 400, $error->getCode() );
		$this->assertSame( self::MESSAGE, $error->getMessage(), 'one text for every refusal' );
		$this->assertStringContainsString(
			'"event":"identity_refused","reason":"' . $reason . '","user_id":' . $user_id . ',"mode":"' . $mode . '"' . ( null === $detail ? '}' : ',"detail":"' . $detail . '"}' ),
			$log
		);
	}

	private function assert_passed( ?RuntimeException $error, string $log ): void {
		$this->assertNull( $error, 'the sign-in goes on: ' . ( $error ? $error->getMessage() : '' ) );
		$this->assertSame( [], self::lines_for( $log, 'identity_refused' ) );
	}

	private function bound_to( int $user_id ): ?string {
		return $GLOBALS['__wp_user_meta'][ $user_id ][ self::KEY ] ?? null;
	}

	private function writes(): array {
		return array_values( array_filter(
			$GLOBALS['__wp_write_calls'],
			static fn( $call ) => in_array( $call, [ 'add_user_meta', 'update_user_meta', 'delete_user_meta' ], true )
		) );
	}

	// --- the subject read: precedence ---------------------------------------------

	public function test_a_persistent_name_id_wins_over_every_attribute_and_keeps_its_hash(): void {
		$this->asserting( 'opaque-1', self::PERSISTENT, [ self::PAIRWISE => [ 'k3j2h1g@gatech.example' ], self::EPTID => [ 'targeted' ] ] );

		$subject = asserted_subject();

		$this->assertSame( name_id_hash( 'opaque-1', self::PERSISTENT ), $subject['hash'], 'unchanged, so every existing binding still matches' );
		$this->assertSame( asserted_name_id()['hash'], $subject['hash'] );
		$this->assertSame( '', $subject['attribute'] );
		$this->assertFalse( $subject['transient'] );
		$this->assertFalse( $subject['ambiguous'] );
	}

	public function test_an_email_or_unspecified_or_no_format_name_id_also_wins(): void {
		foreach ( [ self::EMAIL, 'urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified', '', null ] as $format ) {
			$this->asserting( 'person@corp.example', $format, [ self::PAIRWISE => [ 'k3j2h1g@gatech.example' ] ] );

			$this->assertSame( name_id_hash( 'person@corp.example', (string) $format ), asserted_subject()['hash'] );
			$this->assertSame( '', asserted_subject()['attribute'] );
		}
	}

	public function test_a_transient_name_id_falls_back_to_pairwise_id(): void {
		$this->asserting( ...self::shib() );

		$subject = asserted_subject();

		$this->assertSame( subject_hash( self::PAIRWISE, 'k3j2h1g@gatech.example' ), $subject['hash'] );
		$this->assertSame( self::PAIRWISE, $subject['attribute'] );
		$this->assertFalse( $subject['transient'], 'something durable stands in for it' );
		$this->assertFalse( $subject['ambiguous'] );
	}

	public function test_an_absent_name_id_falls_back_too(): void {
		$this->asserting( '', null, [ self::SUBJECT_ID => [ 'abc123@example.edu' ] ] );

		$this->assertSame( subject_hash( self::SUBJECT_ID, 'abc123@example.edu' ), asserted_subject()['hash'] );
	}

	public function test_the_default_precedence_is_pairwise_subject_eptid_then_entra_object_id(): void {
		$this->assertSame( [ self::PAIRWISE, self::SUBJECT_ID, self::EPTID, self::ENTRA_OID ], SUBJECT_ATTRIBUTES );
		$this->assertNotContains( self::EPPN, SUBJECT_ATTRIBUTES, 'eduPersonPrincipalName can be reassigned: never a default' );

		$all = [
			self::PAIRWISE   => [ 'p1@example.edu' ],
			self::SUBJECT_ID => [ 's1@example.edu' ],
			self::EPTID      => [ 'targeted-1' ],
			self::ENTRA_OID  => [ '00000000-0000-0000-0000-0000000000aa' ],
			self::EPPN       => [ 'person@example.edu' ],
		];

		foreach ( [ self::PAIRWISE, self::SUBJECT_ID, self::EPTID, self::ENTRA_OID ] as $expected ) {
			$this->asserting( 'tmp-1', self::TRANSIENT, $all );

			$subject = asserted_subject();

			$this->assertSame( $expected, $subject['attribute'], "the first present attribute is $expected" );
			$this->assertSame( subject_hash( $expected, canonical_subject_value( $expected, $all[ $expected ][0] ) ), $subject['hash'] );

			unset( $all[ $expected ] );
		}
	}

	public function test_eduperson_principal_name_alone_is_not_a_subject(): void {
		$this->asserting( 'tmp-1', self::TRANSIENT, [ self::EPPN => [ 'person@example.edu' ] ] );

		$subject = asserted_subject();

		$this->assertTrue( $subject['transient'], 'nothing stable: as in 0.14.0' );
		$this->assertSame( '', $subject['attribute'] );
		$this->assertSame( name_id_hash( 'tmp-1', self::TRANSIENT ), $subject['hash'] );
	}

	public function test_attribute_names_are_compared_exactly(): void {
		$this->asserting( 'tmp-1', self::TRANSIENT, [ strtoupper( self::PAIRWISE ) => [ 'k@example.edu' ], 'pairwise-id' => [ 'k@example.edu' ], self::PAIRWISE . ' ' => [ 'k@example.edu' ] ] );

		$this->assertTrue( asserted_subject()['transient'] );
	}

	public function test_a_transient_name_id_with_no_attribute_is_transient_as_before(): void {
		$this->asserting( 'tmp-1', self::TRANSIENT, [] );

		$subject = asserted_subject();

		$this->assertTrue( $subject['transient'] );
		$this->assertSame( name_id_hash( 'tmp-1', self::TRANSIENT ), $subject['hash'] );
	}

	public function test_no_name_id_and_no_attribute_has_no_hash(): void {
		$this->asserting( '', null, [] );

		$this->assertSame( '', asserted_subject()['hash'] );
		$this->assertFalse( asserted_subject()['transient'] );
	}

	// --- the subject read: values -------------------------------------------------

	public function test_two_values_refuse_with_no_fall_through(): void {
		$this->asserting( 'tmp-1', self::TRANSIENT, [
			self::PAIRWISE   => [ 'a@example.edu', 'b@example.edu' ],
			self::SUBJECT_ID => [ 'good@example.edu' ],
		] );

		$subject = asserted_subject();

		$this->assertTrue( $subject['ambiguous'], 'the choice must be deterministic: the second attribute is not tried' );
		$this->assertNotSame( subject_hash( self::SUBJECT_ID, 'good@example.edu' ), $subject['hash'] );
	}

	public function test_two_identical_values_are_ambiguous_too(): void {
		$this->asserting( 'tmp-1', self::TRANSIENT, [ self::EPTID => [ 'same', 'same' ] ] );

		$this->assertTrue( asserted_subject()['ambiguous'] );
	}

	public function test_a_value_over_1024_bytes_refuses_and_1024_is_accepted(): void {
		$this->asserting( 'tmp-1', self::TRANSIENT, [ self::EPTID => [ str_repeat( 'a', 1025 ) ], self::ENTRA_OID => [ 'fallback' ] ] );
		$this->assertTrue( asserted_subject()['ambiguous'], 'no fall-through past an over-long value' );

		$this->asserting( 'tmp-1', self::TRANSIENT, [ self::EPTID => [ str_repeat( 'a', 1024 ) ] ] );
		$this->assertFalse( asserted_subject()['ambiguous'] );
		$this->assertSame( self::EPTID, asserted_subject()['attribute'] );
	}

	public function test_zero_values_fall_through(): void {
		$this->asserting( 'tmp-1', self::TRANSIENT, [ self::PAIRWISE => [], self::SUBJECT_ID => [ '' ], self::EPTID => [ 'targeted-1' ] ] );

		$subject = asserted_subject();

		$this->assertFalse( $subject['ambiguous'] );
		$this->assertSame( self::EPTID, $subject['attribute'] );
	}

	/** @dataProvider provide_profile_values */
	public function test_pairwise_and_subject_id_values_must_match_the_profile_syntax( string $value, ?string $canonical ): void {
		foreach ( [ self::PAIRWISE, self::SUBJECT_ID ] as $attribute ) {
			$this->assertSame( $canonical, canonical_subject_value( $attribute, $value ), $attribute );
		}
	}

	public static function provide_profile_values(): array {
		return [
			'plain'                     => [ 'k3j2h1g@gatech.example', 'k3j2h1g@gatech.example' ],
			'scope is case-insensitive' => [ 'K3j2h1G@GaTech.Example', 'K3j2h1G@gatech.example' ],
			'equals and dash allowed'   => [ 'a=b-c@example.edu', 'a=b-c@example.edu' ],
			'no scope'                  => [ 'k3j2h1g', null ],
			'empty unique part'         => [ '@example.edu', null ],
			'empty scope'               => [ 'k3j2h1g@', null ],
			'two at signs'              => [ 'a@b@example.edu', null ],
			'unique starts with dash'   => [ '-a@example.edu', null ],
			'unique ends with dash'     => [ 'a-@example.edu', null ],
			'unique too long'           => [ str_repeat( 'a', 128 ) . '@example.edu', null ],
			'unique at the limit'       => [ str_repeat( 'a', 127 ) . '@example.edu', str_repeat( 'a', 127 ) . '@example.edu' ],
			'underscore'                => [ 'a_b@example.edu', null ],
			'space'                     => [ 'a b@example.edu', null ],
			'scope label with dash end' => [ 'a@example-.edu', null ],
			'trailing newline'          => [ "a@example.edu\n", null ],
			'non ascii'                 => [ "a\u{e9}@example.edu", null ],
		];
	}

	public function test_a_malformed_pairwise_id_is_absent_and_the_next_attribute_applies(): void {
		$this->asserting( 'tmp-1', self::TRANSIENT, [ self::PAIRWISE => [ 'no-scope-here' ], self::SUBJECT_ID => [ 'abc@example.edu' ] ] );

		$this->assertSame( self::SUBJECT_ID, asserted_subject()['attribute'] );

		$this->asserting( 'tmp-1', self::TRANSIENT, [ self::PAIRWISE => [ 'no-scope-here' ] ] );

		$this->assertTrue( asserted_subject()['transient'], 'and with nothing else it is transient' );
	}

	public function test_the_scope_case_does_not_change_the_subject(): void {
		$this->asserting( 'tmp-1', self::TRANSIENT, [ self::PAIRWISE => [ 'k3j2h1g@GATECH.example' ] ] );
		$first = asserted_subject()['hash'];
		$this->asserting( 'tmp-2', self::TRANSIENT, [ self::PAIRWISE => [ 'k3j2h1g@gatech.example' ] ] );

		$this->assertSame( $first, asserted_subject()['hash'] );

		$this->asserting( 'tmp-3', self::TRANSIENT, [ self::PAIRWISE => [ 'K3J2H1G@gatech.example' ] ] );
		$this->assertNotSame( $first, asserted_subject()['hash'], 'the unique part is case-sensitive' );
	}

	public function test_other_attributes_are_bound_exactly_as_sent(): void {
		$this->assertSame( ' Mixed Case ', canonical_subject_value( self::EPTID, ' Mixed Case ' ) );
		$this->assertNull( canonical_subject_value( self::EPTID, '' ) );
		$this->assertNull( canonical_subject_value( self::EPTID, str_repeat( 'a', 1025 ) ) );
	}

	// --- hash namespacing ---------------------------------------------------------

	public function test_a_subject_hash_never_equals_a_name_id_hash(): void {
		$values  = [ 'k3j2h1g@gatech.example', 'abc', '', '|', "\0", 'a|b', self::PAIRWISE ];
		$formats = [ '', self::EMAIL, self::PERSISTENT, self::TRANSIENT, 'attr:' . self::PAIRWISE, 'subject:' . self::PAIRWISE, self::PAIRWISE, "\0subject\0" . self::PAIRWISE, "\0subject\0" . self::PAIRWISE . "\0", 'attr:', 'urn:x|y' ];

		foreach ( $values as $value ) {
			$subject = subject_hash( self::PAIRWISE, $value );

			foreach ( $formats as $format ) {
				$this->assertNotSame( $subject, name_id_hash( $value, $format ), 'attribute value vs NameID with format ' . json_encode( $format ) );
				$this->assertNotSame( $subject, name_id_hash( self::PAIRWISE . "\0" . $value, $format ) );
				$this->assertNotSame( $subject, name_id_hash( $value, $format . self::PAIRWISE ) );
			}
		}
	}

	public function test_the_same_value_under_another_attribute_is_another_subject(): void {
		$this->assertNotSame( subject_hash( self::PAIRWISE, 'a@example.edu' ), subject_hash( self::SUBJECT_ID, 'a@example.edu' ) );
		$this->assertNotSame( subject_hash( 'ab', 'c' ), subject_hash( 'a', 'bc' ), 'the name and value cannot be shifted into each other' );
	}

	public function test_the_namespace_is_a_nul_prefix_no_xml_name_id_can_carry(): void {
		$source = (string) file_get_contents( dirname( __DIR__ ) . '/src/security.php' );

		$this->assertStringContainsString( '"\0subject\0" . $attribute . "\0" . $value', $source );
		$this->assertSame( hash( 'sha256', "\0subject\0" . self::PAIRWISE . "\0v" ), subject_hash( self::PAIRWISE, 'v' ) );
	}

	public function test_an_attribute_value_equal_to_a_name_id_does_not_match_that_name_ids_binding(): void {
		$this->install_chain();
		$this->user( 5, self::GT_USER, [ 'editor' ] );
		write_binding( 5, name_id_hash( 'k3j2h1g@gatech.example', self::PERSISTENT ), 'operator' );

		[ , $error, $log ] = $this->sign_in( self::GT_USER, 'tmp-1', self::TRANSIENT, [ self::PAIRWISE => [ 'k3j2h1g@gatech.example' ] ] );

		$this->assert_refused( $error, $log, 'identity_mismatch', 5 );
	}

	public function test_a_name_id_equal_to_an_attribute_value_does_not_match_the_attribute_binding(): void {
		$this->install_chain();
		$this->user( 5, self::GT_USER, [ 'editor' ] );
		write_binding( 5, subject_hash( self::PAIRWISE, 'k3j2h1g@gatech.example' ), 'operator' );

		foreach ( [ self::PERSISTENT, self::EMAIL, '', 'attr:' . self::PAIRWISE ] as $format ) {
			[ , $error, $log ] = $this->sign_in( self::GT_USER, 'k3j2h1g@gatech.example', $format );

			$this->assert_refused( $error, $log, 'identity_mismatch', 5 );
		}
	}

	// --- the operator override ----------------------------------------------------

	public function test_the_override_replaces_the_list(): void {
		putenv( self::NAME . '=' . self::EPPN );

		$this->assertSame( [ self::EPPN ], subject_attribute_names() );

		$this->asserting( 'tmp-1', self::TRANSIENT, [ self::PAIRWISE => [ 'k@example.edu' ], self::EPPN => [ 'person@example.edu' ] ] );

		$subject = asserted_subject();

		$this->assertSame( self::EPPN, $subject['attribute'], 'the named attribute, not the list' );
		$this->assertSame( subject_hash( self::EPPN, 'person@example.edu' ), $subject['hash'] );

		$this->asserting( 'tmp-1', self::TRANSIENT, [ self::PAIRWISE => [ 'k@example.edu' ] ] );
		$this->assertTrue( asserted_subject()['transient'], 'the list is replaced, not extended' );
	}

	public function test_the_override_never_applies_over_a_present_name_id(): void {
		putenv( self::NAME . '=' . self::EPPN );
		$this->asserting( 'opaque-1', self::PERSISTENT, [ self::EPPN => [ 'person@example.edu' ] ] );

		$this->assertSame( name_id_hash( 'opaque-1', self::PERSISTENT ), asserted_subject()['hash'] );
	}

	public function test_the_override_is_read_from_the_dashboard_variable_name_too(): void {
		putenv( 'WPVIP_SSO_SUBJECT_ATTRIBUTE=' . self::EPPN );

		$this->assertSame( [ self::EPPN ], subject_attribute_names() );
	}

	public function test_an_unset_or_blank_override_is_the_default_list(): void {
		$this->assertSame( SUBJECT_ATTRIBUTES, subject_attribute_names() );

		putenv( self::NAME . '=  ' );

		$this->assertSame( SUBJECT_ATTRIBUTES, subject_attribute_names() );
	}

	public function test_a_config_source_cannot_supply_the_override(): void {
		$asked = [];
		add_filter(
			'vip_simple_saml_config_source',
			static function ( $value, $name ) use ( &$asked ) {
				$asked[] = $name;

				return 'VIP_SAML_SUBJECT_ATTRIBUTE' === $name ? 'urn:oid:1.3.6.1.4.1.5923.1.1.1.6' : $value;
			},
			10,
			2
		);

		$this->assertNull( \WPVIP\SSO\env( self::NAME ), 'the filter is never asked for it' );
		$this->assertNotContains( self::NAME, $asked );
		$this->assertSame( SUBJECT_ATTRIBUTES, subject_attribute_names() );
	}

	public function test_the_setting_is_deliverable_through_vip_sso_config_and_the_manifest(): void {
		$this->assertSame( 'subject_attribute', \WPVIP\SSO\config_key_map()[ self::NAME ] );

		$manifest = json_decode( (string) file_get_contents( dirname( __DIR__ ) . '/integration.json' ), true );

		$this->assertContains( self::NAME, array_column( $manifest['config']['keys'], 'constant' ) );
	}

	/**
	 * A name that cannot be used turns the fallback off (the operator named
	 * one attribute; never silently another), once, naming the setting only.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_an_unusable_override_turns_the_fallback_off_and_leaves_one_audit_line(): void {
		putenv( self::NAME . '=' . str_repeat( 'a', 513 ) );
		$names = [];

		$log = self::audit_log_of( function () use ( &$names ) {
			$names[] = subject_attribute_names();
			$names[] = subject_attribute_names();
		} );

		$this->assertSame( [ [], [] ], $names );
		$lines = self::lines_for( $log, 'config_value_ignored' );
		$this->assertCount( 1, $lines );
		$this->assertStringContainsString( 'VIP_SAML_SUBJECT_ATTRIBUTE', $lines[0] );
		$this->assertStringNotContainsString( 'aaaaaaaa', $lines[0], 'never the value' );
	}

	// --- sign-in: the Georgia Tech case --------------------------------------------

	public function test_a_transient_idp_binds_and_matches_on_pairwise_id_without_changing_its_name_id(): void {
		$this->install_chain();
		$user = $this->user( 5, self::GT_USER, [ 'editor' ] );

		[ , $error, $log ] = $this->sign_in( self::GT_USER, ...self::shib( 'k3j2h1g@gatech.example', 'tmp-1' ) );

		$this->assert_passed( $error, $log );
		$hash = subject_hash( self::PAIRWISE, 'k3j2h1g@gatech.example' );
		$this->assertSame( $hash, $this->bound_to( 5 ), 'bound to the subject, not to the per-sign-in NameID' );
		$this->assertSame( 'first_login', stored_binding( 5 )['source'] );
		$this->assertTrue( stored_binding( 5 )['indexed'] );
		$this->assertCount( 1, self::lines_for( $log, 'identity_bound' ) );

		foreach ( [ 'tmp-2', 'tmp-3', 'completely-different' ] as $transient ) {
			[ , $error, $log ] = $this->sign_in( self::GT_USER, ...self::shib( 'k3j2h1g@gatech.example', $transient ) );

			$this->assert_passed( $error, $log );
			$this->assertSame( $hash, $this->bound_to( 5 ), 'the same account every time: no duplicate' );
		}

		$this->assertSame( 0, $user->writes );
	}

	public function test_another_pairwise_id_cannot_sign_in_to_the_bound_account(): void {
		$this->install_chain();
		$this->user( 5, self::GT_USER, [ 'editor' ] );
		$this->sign_in( self::GT_USER, ...self::shib( 'k3j2h1g@gatech.example' ) );

		[ , $error, $log ] = $this->sign_in( self::GT_USER, ...self::shib( 'zzzzzzz@gatech.example' ) );

		$this->assert_refused( $error, $log, 'identity_mismatch', 5 );
		$this->assertSame( subject_hash( self::PAIRWISE, 'k3j2h1g@gatech.example' ), $this->bound_to( 5 ), 'the binding is untouched' );
	}

	public function test_a_bound_account_with_a_transient_name_id_and_no_attribute_is_still_refused(): void {
		$this->install_chain();
		$this->user( 5, self::GT_USER, [ 'editor' ] );
		$this->sign_in( self::GT_USER, ...self::shib() );

		[ , $error, $log ] = $this->sign_in( self::GT_USER, 'tmp-9', self::TRANSIENT, [] );

		$this->assert_refused( $error, $log, 'identity_mismatch', 5, 'name_id_format' );
	}

	public function test_a_persistent_binding_is_never_displaced_by_a_transient_sign_in_with_an_attribute(): void {
		$this->install_chain();
		$this->user( 5, self::GT_USER, [ 'editor' ] );
		$bound = name_id_hash( 'opaque-5', self::PERSISTENT );
		write_binding( 5, $bound, 'operator' );

		[ , $error, $log ] = $this->sign_in( self::GT_USER, ...self::shib() );

		$this->assert_refused( $error, $log, 'identity_mismatch', 5 );
		$this->assertSame( $bound, $this->bound_to( 5 ), 'D-B2: nothing rebinds an existing account' );

		[ , $error, $log ] = $this->sign_in( self::GT_USER, 'opaque-5', self::PERSISTENT, [ self::PAIRWISE => [ 'k3j2h1g@gatech.example' ] ] );

		$this->assert_passed( $error, $log );
		$this->assertSame( $bound, $this->bound_to( 5 ), 'a persistent NameID still wins, and still matches' );
	}

	public function test_one_subject_maps_to_one_account(): void {
		$this->install_chain();
		$this->user( 5, self::GT_USER, [ 'editor' ] );
		$this->user( 6, 'other@gatech.example', [ 'editor' ] );
		$this->sign_in( self::GT_USER, ...self::shib( 'k3j2h1g@gatech.example', 'tmp-1' ) );

		[ , $error, $log ] = $this->sign_in( 'other@gatech.example', ...self::shib( 'k3j2h1g@gatech.example', 'tmp-2' ) );

		$this->assert_refused( $error, $log, 'identity_mismatch', 6, 'binding_duplicate' );
		$this->assertNull( $this->bound_to( 6 ) );
	}

	public function test_a_new_account_is_bound_at_creation_and_its_second_sign_in_passes(): void {
		$this->install_chain();
		$this->install_creation_chain();
		add_filter( 'wpsimplesaml_manage_roles', '__return_true' );

		[ , $error, $log ] = $this->sign_in_as_new_user( 20, 'new.person@gatech.example', ...self::shib( 'newone@gatech.example', 'tmp-1' ) );

		$this->assert_passed( $error, $log );
		$this->assertSame( subject_hash( self::PAIRWISE, 'newone@gatech.example' ), $this->bound_to( 20 ) );
		$this->assertSame( 'created', stored_binding( 20 )['source'] );

		[ , $error, $log ] = $this->sign_in( 'new.person@gatech.example', ...self::shib( 'newone@gatech.example', 'tmp-2' ) );

		$this->assert_passed( $error, $log );
	}

	public function test_an_operator_approval_binds_the_subject_of_the_next_sign_in(): void {
		$this->install_chain();
		$this->administrator();
		$this->assertGreaterThan( 0, approve_next_sign_in( 3, 15 ) );

		[ , $error, $log ] = $this->sign_in( self::ADMIN, ...self::shib( 'admin1@gatech.example', 'tmp-1' ) );

		$this->assert_passed( $error, $log );
		$this->assertSame( subject_hash( self::PAIRWISE, 'admin1@gatech.example' ), $this->bound_to( 3 ) );
		$this->assertSame( 'approved', stored_binding( 3 )['source'] );

		[ , $error, $log ] = $this->sign_in( self::ADMIN, ...self::shib( 'admin1@gatech.example', 'tmp-2' ) );

		$this->assert_passed( $error, $log );
	}

	// --- strict mode ---------------------------------------------------------------

	public function test_strict_still_needs_an_operator_bind_for_an_administrator_with_a_stable_subject(): void {
		$this->install_chain();
		$this->administrator();

		[ , $error, $log ] = $this->sign_in( self::ADMIN, ...self::shib() );

		$this->assert_refused( $error, $log, 'unbound_privileged', 3 );
		$this->assertNull( $this->bound_to( 3 ) );
		$this->assertSame( [], $this->writes() );
	}

	public function test_an_administrator_bound_by_the_operator_to_the_subject_signs_in_with_each_new_transient_name_id(): void {
		$this->install_chain();
		$this->administrator();
		write_binding( 3, subject_hash( self::PAIRWISE, 'admin1@gatech.example' ), 'operator' );

		foreach ( [ 'tmp-1', 'tmp-2' ] as $transient ) {
			[ , $error, $log ] = $this->sign_in( self::ADMIN, ...self::shib( 'admin1@gatech.example', $transient ) );

			$this->assert_passed( $error, $log );
		}
	}

	public function test_strict_refuses_an_administrator_with_a_transient_name_id_and_no_stable_subject(): void {
		$this->install_chain();
		$this->administrator();

		foreach ( [
			'no attribute'                    => [],
			'eduPersonPrincipalName only'     => [ self::EPPN => [ 'boss@example.edu' ] ],
			'malformed pairwise-id only'      => [ self::PAIRWISE => [ 'not-a-subject' ] ],
			'empty values only'               => [ self::PAIRWISE => [ '' ], self::EPTID => [] ],
		] as $label => $attributes ) {
			[ , $error, $log ] = $this->sign_in( self::ADMIN, 'tmp-1', self::TRANSIENT, $attributes );

			$this->assert_refused( $error, $log, 'identity_unbindable', 3, 'transient' );
			$this->assertNull( $this->bound_to( 3 ), $label );
		}

		putenv( self::MODE . '=first-login' );
		[ , $error, $log ] = $this->sign_in( self::ADMIN, 'tmp-1', self::TRANSIENT, [ self::EPPN => [ 'boss@example.edu' ] ] );

		$this->assert_refused( $error, $log, 'identity_unbindable', 3, 'transient', 'first-login' );
		$this->assertSame( [], $this->writes() );
	}

	public function test_an_ambiguous_subject_refuses_every_account_and_writes_nothing(): void {
		$this->install_chain();
		$this->administrator();
		$this->user( 5, self::GT_USER, [ 'editor' ] );
		$attributes = [ self::PAIRWISE => [ 'a@example.edu', 'b@example.edu' ] ];

		[ , $error, $log ] = $this->sign_in( self::ADMIN, 'tmp-1', self::TRANSIENT, $attributes );
		$this->assert_refused( $error, $log, 'identity_unbindable', 3, 'subject_ambiguous' );

		[ , $error, $log ] = $this->sign_in( self::GT_USER, 'tmp-1', self::TRANSIENT, $attributes );
		$this->assert_refused( $error, $log, 'identity_unbindable', 5, 'subject_ambiguous' );

		[ , $error, $log ] = $this->sign_in( self::GT_USER, '', null, $attributes );
		$this->assert_refused( $error, $log, 'identity_unbindable', 5, 'subject_ambiguous' );

		$this->assertSame( [], $this->writes() );
		$this->assertSame( [], $GLOBALS['wpdb']->name_id );
	}

	public function test_an_ambiguous_subject_for_a_new_account_is_refused_after_creation_and_unbound(): void {
		$this->install_chain();
		$this->install_creation_chain();
		add_filter( 'wpsimplesaml_manage_roles', '__return_true' );

		[ , $error, $log ] = $this->sign_in_as_new_user( 20, 'new.person@gatech.example', 'tmp-1', self::TRANSIENT, [ self::EPTID => [ 'a', 'b' ] ] );

		$this->assert_refused( $error, $log, 'identity_unbindable', 20, 'subject_ambiguous' );
		$this->assertNull( $this->bound_to( 20 ) );
	}

	public function test_the_ambiguity_refusal_is_one_of_the_closed_detail_values(): void {
		$this->assertContains( 'subject_ambiguous', \WPVIP\SSO\Identity\REFUSAL_DETAILS );
	}

	public function test_a_persistent_name_id_with_an_ambiguous_attribute_is_unaffected(): void {
		$this->install_chain();
		$this->user( 5, self::GT_USER, [ 'editor' ] );

		[ , $error, $log ] = $this->sign_in( self::GT_USER, 'opaque-5', self::PERSISTENT, [ self::PAIRWISE => [ 'a@example.edu', 'b@example.edu' ] ] );

		$this->assert_passed( $error, $log );
		$this->assertSame( name_id_hash( 'opaque-5', self::PERSISTENT ), $this->bound_to( 5 ) );
	}

	public function test_binding_off_is_unchanged(): void {
		$this->install_chain();
		$this->administrator();
		putenv( self::MODE . '=off' );

		[ , $error, $log ] = $this->sign_in( self::ADMIN, 'tmp-1', self::TRANSIENT, [] );

		$this->assert_passed( $error, $log );
	}

	// --- the account lock ------------------------------------------------------------

	public function test_a_subject_first_login_is_refused_binding_busy_while_another_request_holds_the_lock(): void {
		$this->install_chain();
		$this->user( 5, self::GT_USER, [ 'editor' ] );
		$lock = lock_account( 5 );
		$this->assertSame( CLAIMED, $lock['state'] );

		[ , $error, $log ] = $this->sign_in( self::GT_USER, ...self::shib() );

		$this->assert_refused( $error, $log, 'identity_mismatch', 5, 'binding_busy' );
		$this->assertNull( $this->bound_to( 5 ) );
		$this->assertSame( [], $this->writes(), 'a refused request writes no user meta' );
		$this->assertSame( [], $GLOBALS['wpdb']->name_id, 'and takes no claim' );

		unlock_account( 5, $lock['token'] );
		[ , $error, $log ] = $this->sign_in( self::GT_USER, ...self::shib() );

		$this->assert_passed( $error, $log );
		$this->assertSame( subject_hash( self::PAIRWISE, 'k3j2h1g@gatech.example' ), $this->bound_to( 5 ) );
	}

	public function test_the_subject_code_writes_nothing_itself(): void {
		$this->asserting( ...self::shib() );
		$GLOBALS['__wp_write_calls'] = [];

		asserted_subject();
		subject_attribute_names();
		canonical_subject_value( self::PAIRWISE, 'k3j2h1g@gatech.example' );

		$this->assertSame( [], $GLOBALS['__wp_write_calls'] );
		$this->assertSame( [], $GLOBALS['wpdb']->name_id );
	}

	// --- the logout index split ------------------------------------------------------

	public function test_a_logout_lookup_by_name_id_never_finds_an_attribute_bound_account(): void {
		$this->install_chain();
		$this->user( 5, self::GT_USER, [ 'editor' ] );
		$this->sign_in( self::GT_USER, ...self::shib( 'k3j2h1g@gatech.example', 'tmp-1' ) );
		$hash = subject_hash( self::PAIRWISE, 'k3j2h1g@gatech.example' );

		$this->assertSame( $hash, $this->bound_to( 5 ), 'the binding row keeps meaning "binding"' );
		$this->assertArrayHasKey( '_vip_saml_nid_' . $hash, $GLOBALS['__wp_user_meta'][5], 'the index row is its own key, under the subject hash' );

		foreach ( [ 'tmp-1', 'k3j2h1g@gatech.example' ] as $value ) {
			foreach ( [ null, '', self::PERSISTENT, self::TRANSIENT, self::EMAIL, 'urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified', 'attr:' . self::PAIRWISE, self::PAIRWISE ] as $format ) {
				$this->assertFalse( find_user_by_name_id( $value, $format ), 'no NameID (' . $value . ', ' . json_encode( $format ) . ') reaches the account' );
			}
		}
	}

	public function test_a_logout_lookup_still_finds_a_name_id_bound_account(): void {
		$this->user( 5, self::GT_USER, [ 'editor' ] );
		write_binding( 5, name_id_hash( 'opaque-5', self::PERSISTENT ), 'operator' );

		$this->assertSame( 5, find_user_by_name_id( 'opaque-5', self::PERSISTENT )->ID );
	}

	// --- the CLI ---------------------------------------------------------------------

	private function run_command( callable $command ): array {
		$GLOBALS['__wp_cli_output'] = [];
		$error                      = null;
		$log                        = (string) tempnam( sys_get_temp_dir(), 'vipsso' );
		$previous                   = ini_set( 'error_log', $log );

		try {
			$command();
		} catch ( WP_CLI_Recorder_Exit $e ) {
			$error = $e->getMessage();
		} finally {
			ini_set( 'error_log', (string) $previous );
		}

		$logged = (string) file_get_contents( $log );
		unlink( $log );

		return [
			'out'   => $GLOBALS['__wp_cli_output'],
			'log'   => $logged,
			'error' => $error,
		];
	}

	private function bind( array $args, array $assoc = [] ): array {
		return $this->run_command( fn() => ( new SubjectBindingCliCommand() )->bind( $args, $assoc ) );
	}

	private function unbind( array $args, array $assoc = [] ): array {
		return $this->run_command( fn() => ( new SubjectBindingCliCommand() )->unbind( $args, $assoc ) );
	}

	private function bindings( array $assoc = [] ): array {
		return $this->run_command( fn() => ( new SubjectBindingCliCommand() )->bindings( [], $assoc ) );
	}

	public function test_bind_with_subject_attribute_writes_the_hash_a_sign_in_reads(): void {
		$this->install_chain();
		$this->administrator();

		$run = $this->bind( [ '3' ], [ 'name-id' => 'Admin1@GATECH.example', 'subject-attribute' => self::PAIRWISE ] );

		$this->assertNull( $run['error'] );
		$this->assertSame( [ subject_hash( self::PAIRWISE, 'Admin1@gatech.example' ) ], binding_rows( 3 ), 'the scope is canonical, the unique part exact' );
		$this->assertSame( 'operator', stored_binding( 3 )['source'] );

		[ , $error, $log ] = $this->sign_in( self::ADMIN, ...self::shib( 'Admin1@gatech.example', 'tmp-7' ) );

		$this->assert_passed( $error, $log );
	}

	public function test_bind_with_subject_attribute_does_not_bind_as_a_name_id(): void {
		$this->administrator();

		$this->bind( [ '3' ], [ 'name-id' => 'admin1@gatech.example', 'subject-attribute' => self::PAIRWISE ] );

		$this->assertNotSame( name_id_hash( 'admin1@gatech.example', self::EMAIL ), $this->bound_to( 3 ) );
		$this->assertFalse( find_user_by_name_id( 'admin1@gatech.example', self::EMAIL ) );
	}

	public function test_bind_from_standard_input_form_reads_a_subject_value_like_the_flag(): void {
		$this->administrator();

		$cli = new class() extends SubjectBindingCliCommand {
			protected function stdin_stream() {
				$stream = fopen( 'php://memory', 'r+' );
				fwrite( $stream, "admin1@gatech.example\n" );
				rewind( $stream );

				return $stream;
			}
		};
		$run = $this->run_command( fn() => $cli->bind( [ '3' ], [ 'name-id' => '-', 'subject-attribute' => self::PAIRWISE ] ) );

		$this->assertNull( $run['error'] );
		$this->assertSame( [ subject_hash( self::PAIRWISE, 'admin1@gatech.example' ) ], binding_rows( 3 ) );
	}

	public function test_bind_refuses_what_a_sign_in_could_never_match(): void {
		$this->administrator();

		$cases = [
			'attribute not read as a subject' => [ [ 'name-id' => 'x', 'subject-attribute' => self::EPPN ], 'not one VIP SSO reads' ],
			'a made-up attribute'             => [ [ 'name-id' => 'x', 'subject-attribute' => 'urn:example:nope' ], 'not one VIP SSO reads' ],
			'empty attribute'                 => [ [ 'name-id' => 'x', 'subject-attribute' => '' ], 'Invalid --subject-attribute' ],
			'attribute without a value'       => [ [ 'name-id' => 'x', 'subject-attribute' => true ], 'Invalid --subject-attribute' ],
			'profile syntax'                  => [ [ 'name-id' => 'no-scope', 'subject-attribute' => self::PAIRWISE ], 'unique@scope' ],
			'with --format'                   => [ [ 'name-id' => 'a@example.edu', 'subject-attribute' => self::PAIRWISE, 'format' => self::PERSISTENT ], '--format does not apply' ],
			'without --name-id'               => [ [ 'next-sign-in' => true, 'subject-attribute' => self::PAIRWISE ], 'only with --name-id' ],
			'control character in the value'  => [ [ 'name-id' => "a@example.edu\0", 'subject-attribute' => self::PAIRWISE ], 'Invalid --name-id' ],
		];

		foreach ( $cases as $label => [ $assoc, $message ] ) {
			$run = $this->bind( [ '3' ], $assoc );

			$this->assertNotNull( $run['error'], $label );
			$this->assertStringContainsString( $message, (string) $run['error'], $label );
			$this->assertSame( [], binding_rows( 3 ), "$label: nothing was bound" );
			$this->assertSame( 0, \WPVIP\SSO\Identity\pending_approval( 3 ), "$label: nothing was approved" );
		}
	}

	public function test_bind_accepts_the_override_attribute(): void {
		$this->administrator();
		putenv( self::NAME . '=' . self::EPPN );

		$run = $this->bind( [ '3' ], [ 'name-id' => 'Boss@Example.edu', 'subject-attribute' => self::EPPN ] );

		$this->assertNull( $run['error'] );
		$this->assertSame( [ subject_hash( self::EPPN, 'Boss@Example.edu' ) ], binding_rows( 3 ) );

		$run = $this->bind( [ '3' ], [ 'name-id' => 'a@example.edu', 'subject-attribute' => self::PAIRWISE, 'replace' => true ] );

		$this->assertStringContainsString( 'not one VIP SSO reads', (string) $run['error'], 'the override replaced the list for the CLI too' );
	}

	public function test_bind_refuses_a_subject_another_account_holds(): void {
		$this->administrator();
		$this->user( 5, self::GT_USER, [ 'editor' ] );
		$this->bind( [ '5' ], [ 'name-id' => 'k3j2h1g@gatech.example', 'subject-attribute' => self::PAIRWISE ] );

		$run = $this->bind( [ '3' ], [ 'name-id' => 'k3j2h1g@gatech.example', 'subject-attribute' => self::PAIRWISE ] );

		$this->assertStringContainsString( 'already bound', (string) $run['error'] );
		$this->assertSame( [], binding_rows( 3 ) );
	}

	public function test_unbind_removes_an_attribute_binding_its_index_row_and_its_claim(): void {
		$this->install_chain();
		$this->administrator();
		$this->bind( [ '3' ], [ 'name-id' => 'admin1@gatech.example', 'subject-attribute' => self::PAIRWISE ] );
		$hash = subject_hash( self::PAIRWISE, 'admin1@gatech.example' );
		$this->assertArrayHasKey( '_vip_saml_nid_' . $hash, $GLOBALS['__wp_user_meta'][3] );
		$this->assertNotSame( [], $GLOBALS['wpdb']->name_id );

		$run = $this->unbind( [ '3' ], [ 'yes' => true ] );

		$this->assertNull( $run['error'] );
		$this->assertSame( [], binding_rows( 3 ) );
		$this->assertArrayNotHasKey( '_vip_saml_nid_' . $hash, $GLOBALS['__wp_user_meta'][3] ?? [] );
		$this->assertSame( [], $GLOBALS['wpdb']->name_id, 'the identity can be bound again' );
		$this->assertStringContainsString( '"event":"identity_unbound"', $run['log'] );

		[ , $error, $log ] = $this->sign_in( self::ADMIN, ...self::shib( 'admin1@gatech.example' ) );

		$this->assert_refused( $error, $log, 'unbound_privileged', 3 );
	}

	public function test_bindings_lists_an_attribute_bound_administrator_as_bound_and_prints_no_subject(): void {
		$this->administrator();
		$this->bind( [ '3' ], [ 'name-id' => 'admin1@gatech.example', 'subject-attribute' => self::PAIRWISE ] );

		$run = $this->bindings( [ 'status' => 'bound', 'format' => 'json' ] );

		$this->assertNull( $run['error'] );
		$rows = [];

		foreach ( $run['out'] as $entry ) {
			if ( 'items' === $entry[0] ) {
				$rows = $entry[2];
			}
		}

		$this->assertCount( 1, $rows );
		$this->assertSame( 3, $rows[0]['ID'] );
		$this->assertSame( 'bound', $rows[0]['status'] );
		$this->assertSame( 'operator', $rows[0]['source'] );

		$all = (string) json_encode( $run['out'] );

		foreach ( [ 'admin1@gatech.example', 'admin1', subject_hash( self::PAIRWISE, 'admin1@gatech.example' ) ] as $needle ) {
			$this->assertStringNotContainsString( $needle, $all );
		}

		$unbound = $this->bindings( [ 'status' => 'unbound', 'format' => 'count' ] );

		$this->assertSame( '0', (string) end( $unbound['out'] )[1] );
	}
}
