<?php
/**
 * More than one identity provider on one scope (plan 0.17.0 sections 4.3, 6.1
 * and 10.1; PA-vip-sso-215): identity scoped by IdP, claim scopes, an unrecorded
 * binding counting as the primary's, approvals by IdP key, the logout lookup
 * arm, email-domain authority and the binding commands.
 *
 * The primary is IdP A (its entity ID from VIP_SAML_IDP_ENTITY_ID, every
 * domain no other IdP lists) and `brand-b` is an additional IdP that lists
 * one domain. A sign-in is the state php-saml leaves after it verified a
 * response: the NameID it read and the Settings it verified with. Every
 * NameID, address and entity ID is a literal string, and nothing here is
 * signed, tampered with or sent anywhere.
 *
 * What these tests do not cover is the config seam that makes env() answer an
 * additional IdP's values (PA-vip-sso-214): the NameID Format and subject
 * attribute cases below run through it once it is merged.
 */

use PHPUnit\Framework\TestCase;

use WPVIP\SSO\Idps;

use function WPVIP\SSO\Identity\approve_next_sign_in;
use function WPVIP\SSO\Identity\approved_accounts;
use function WPVIP\SSO\Identity\bind_created_account;
use function WPVIP\SSO\Identity\binding_held_by_other;
use function WPVIP\SSO\Identity\bound_idp;
use function WPVIP\SSO\Identity\bound_to_other_idp;
use function WPVIP\SSO\Identity\bound_under_idp;
use function WPVIP\SSO\Identity\claim_scope;
use function WPVIP\SSO\Identity\claimable_approval;
use function WPVIP\SSO\Identity\email_domain;
use function WPVIP\SSO\Identity\enforce_binding;
use function WPVIP\SSO\Identity\idp_differs;
use function WPVIP\SSO\Identity\idp_for_domain;
use function WPVIP\SSO\Identity\idp_key_for;
use function WPVIP\SSO\Identity\idp_scoped;
use function WPVIP\SSO\Identity\last_write_failure;
use function WPVIP\SSO\Identity\pending_approval;
use function WPVIP\SSO\Identity\per_site_mode;
use function WPVIP\SSO\Identity\reset_request_state;
use function WPVIP\SSO\Identity\stored_binding;
use function WPVIP\SSO\Identity\unrecorded_binding_is_for;
use function WPVIP\SSO\Identity\write_binding;
use function WPVIP\SSO\Security\find_user_by_name_id;
use function WPVIP\SSO\Security\name_id_hash;
use function WPVIP\SSO\Security\name_id_idp_scope_query;

require_once __DIR__ . '/shims/wp-cli-recorder.php';
require_once dirname( __DIR__ ) . '/src/class-cli.php';

class IdentityMultiIdpTest extends TestCase {

	private const EMAIL_FORMAT = 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress';
	private const PERSISTENT   = 'urn:oasis:names:tc:SAML:2.0:nameid-format:persistent';
	private const IDP_A        = 'https://idp-a.corp.example/realm';
	private const KEY_B        = 'brand-b';
	private const DOMAIN_A     = 'corp.example';
	private const DOMAIN_B     = 'brand-b.example.test';
	private const VICTIM       = 'root@corp.example';
	private const STAFF_B      = 'staff@brand-b.example.test';
	private const MESSAGE      = 'This sign-in could not be matched to an account.';

	/** @var array The harness's default role definitions. */
	private static array $default_roles = [];

	/** @var mixed The `$wpdb` before the test; the store's stand-in is installed for its length. */
	private $saved_wpdb;

	public static function setUpBeforeClass(): void {
		self::$default_roles = $GLOBALS['__wp_roles'];
	}

	protected function setUp(): void {
		$this->saved_wpdb = $GLOBALS['wpdb'] ?? null;
		$GLOBALS['wpdb']  = new VIP_SSO_Test_Store_Wpdb();
		$this->reset_state();
		putenv( 'VIP_SAML_IDP_ENTITY_ID=' . self::IDP_A );
	}

	protected function tearDown(): void {
		$this->reset_state();
		$GLOBALS['wpdb'] = $this->saved_wpdb;
	}

	private function reset_state(): void {
		foreach ( [ 'VIP_SAML_IDENTITY_BINDING', 'VIP_SAML_IDP_ENTITY_ID', 'VIP_SAML_IDP_EMAIL_DOMAINS' ] as $name ) {
			putenv( $name );
			unset( $_ENV[ $name ] );
		}

		unset( $GLOBALS['__meta_race'], $GLOBALS['__after_add_user_meta'], $GLOBALS['vip_simple_saml_authenticating'], $GLOBALS['__wp_cli_confirm_answer'] );
		$GLOBALS['__vip_env']             = [];
		$GLOBALS['__wp_filters']          = [];
		$GLOBALS['__wp_current_blog']     = 1;
		$GLOBALS['__wp_current_user_id']  = 0;
		$GLOBALS['__wp_sessions']         = [];
		$GLOBALS['__wp_users']            = [];
		$GLOBALS['__wp_user_meta']        = [];
		$GLOBALS['__wp_super_admins']     = [];
		$GLOBALS['__wp_is_multisite']     = false;
		$GLOBALS['__wp_write_calls']      = [];
		$GLOBALS['__wp_options']          = [];
		$GLOBALS['__wp_site_options']     = [];
		$GLOBALS['__wp_roles']            = self::$default_roles ?: $GLOBALS['__wp_roles'];
		$GLOBALS['__saml_instance']       = false;
		$GLOBALS['__wp_cli_output']       = [];
		reset_request_state();
		approved_accounts( 0, true );
		Idps\reset_request_state();
	}

	// --- harness ------------------------------------------------------------------

	private static function entity_b(): string {
		return VIP_SSO_Test_Idps::entity_id( self::KEY_B );
	}

	/** Add `brand-b` (domain DOMAIN_B) and any further raw entries, and read the list again. */
	private function with_b( array $over = [], array ...$more ): void {
		VIP_SSO_Test_Idps::store( array_merge( [ VIP_SSO_Test_Idps::entry( self::KEY_B, array_merge( [ 'email_domains' => [ self::DOMAIN_B ] ], $over ) ) ], $more ) );
		Idps\reset_request_state();
	}

	/** A multisite whose sites each have their own SSO config (VIP_SAML_NETWORK_MODE=false). */
	private function per_site_network(): void {
		$GLOBALS['__wp_is_multisite'] = true;
		$GLOBALS['__vip_env']         = [ 'WPVIP_SSO_NETWORK_MODE' => 'false' ];
		add_filter( 'wpsimplesaml_network_activated', '\\WPVIP\\SSO\\network_mode', 10 );
		Idps\reset_request_state();
	}

	/** A real php-saml Settings for one IdP: its entityId and a throwaway certificate. */
	private static function settings( string $idp ): \OneLogin\Saml2\Settings {
		return new \OneLogin\Saml2\Settings( [
			'strict' => false,
			'sp'     => [
				'entityId'                 => 'https://sp.corp.example/',
				'assertionConsumerService' => [ 'url' => 'https://sp.corp.example/sso/verify/' ],
				'singleLogoutService'      => [ 'url' => 'https://sp.corp.example/sso/sls' ],
			],
			'idp'    => [
				'entityId'            => $idp,
				'singleSignOnService' => [ 'url' => $idp . '/sso' ],
				'x509cert'            => VIP_SSO_Test_Idps::cert( 1 ),
			],
		], false );
	}

	/** php-saml's Auth after it verified a response under $idp's configuration. */
	private function verified_by( string $idp, string $value, ?string $format = self::EMAIL_FORMAT ) {
		$GLOBALS['__saml_instance'] = new class( self::settings( $idp ), $value, $format ) {
			public function __construct( private $settings, private $value, private $format ) {}
			public function getNameId() { return $this->value; }
			public function getNameIdFormat() { return $this->format; }
			public function getSettings() { return $this->settings; }
			public function getLastRequestXML() { return ''; }
			public function getLastResponseXML() { return ''; }
		};

		return $GLOBALS['__saml_instance'];
	}

	/** An account the harness can find by email, ID and login. */
	private function user( int $id, string $email, array $roles = [] ): WP_User {
		$user        = new WP_User( $id, $email );
		$user->roles = $roles;

		if ( $roles ) {
			$GLOBALS['__wp_user_meta'][ $id ][ \WPVIP\SSO\Store\capabilities_key( get_current_blog_id() ) ] = array_fill_keys( $roles, true );
		}

		$user->user_login                = 'login' . $id;
		$GLOBALS['__wp_users'][ $email ] = $user;

		return $user;
	}

	/** Meta write calls since the last reset. */
	private function writes(): array {
		return array_values( array_filter(
			$GLOBALS['__wp_write_calls'],
			static fn( $call ) => in_array( $call, [ 'add_user_meta', 'update_user_meta', 'delete_user_meta' ], true )
		) );
	}

	/** Run $fn with error_log() pointed at a temp file; return what was logged. */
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

	/** The decoded audit lines of one event. */
	private static function events( string $log, string $event ): array {
		$found = [];

		foreach ( explode( "\n", $log ) as $line ) {
			$at = strpos( $line, 'vip-sso audit ' );

			if ( false !== $at ) {
				$data = json_decode( substr( $line, $at + strlen( 'vip-sso audit ' ) ), true );

				if ( is_array( $data ) && ( $data['event'] ?? '' ) === $event ) {
					$found[] = $data;
				}
			}
		}

		return $found;
	}

	/** Run the binding check; return [ refusal code or 0, audit log ]. */
	private function sign_in( string $email ): array {
		reset_request_state();
		$code = 0;
		$log  = self::audit_log_of( function () use ( $email, &$code ) {
			try {
				enforce_binding( null, $email, [], $email );
			} catch ( RuntimeException $e ) {
				$this->assertSame( self::MESSAGE, $e->getMessage(), 'the one message every identity refusal shares' );
				$code = $e->getCode();
			}
		} );

		return [ $code, $log ];
	}

	/** VIP SSO's own wpsimplesaml_match_user callbacks, registered the way bootstrap() does. */
	private static function registered_match_user_callbacks(): array {
		$filters                 = $GLOBALS['__wp_filters'];
		$removed                 = $GLOBALS['__wp_removed_actions'];
		$GLOBALS['__wp_filters'] = [];

		try {
			\WPVIP\SSO\bootstrap();
			$registered = $GLOBALS['__wp_filters']['wpsimplesaml_match_user'] ?? [];
		} finally {
			$GLOBALS['__wp_filters']         = $filters;
			$GLOBALS['__wp_removed_actions'] = $removed;
		}

		ksort( $registered );

		return $registered;
	}

	/**
	 * Run the real priority 7 callbacks (and, with a matcher, 10 and 18) on an asserted address.
	 *
	 * @return array{0: int, 1: string, 2: mixed} Refusal code or 0, audit log, the chain's result.
	 */
	private function chain( string $email, ?WP_User $swap = null ): array {
		$registered = self::registered_match_user_callbacks();
		$chain      = [ 7 => $registered[7] ];

		if ( null !== $swap ) {
			$chain[10] = [ static fn() => $swap ];
			$chain[18] = $registered[18];
		}

		ksort( $chain );
		$GLOBALS['__wp_filters']['wpsimplesaml_match_user'] = $chain;
		approved_accounts( 0, true );

		$code   = 0;
		$result = null;
		$log    = self::audit_log_of( function () use ( $email, &$code, &$result ) {
			try {
				$result = apply_filters( 'wpsimplesaml_match_user', null, $email, [], 'name-id' );
			} catch ( RuntimeException $e ) {
				$this->assertSame( self::MESSAGE, $e->getMessage() );
				$code = $e->getCode();
			}
		} );

		return [ $code, $log, $result ];
	}

	/** The `idp_domain` refusal the log holds, or null. */
	private static function domain_refusal( string $log ): ?array {
		foreach ( self::events( $log, 'identity_refused' ) as $line ) {
			if ( 'idp_domain' === $line['reason'] ) {
				return $line;
			}
		}

		return null;
	}

	// --- scope: one IdP, several, per site ------------------------------------------

	public function test_one_idp_is_not_scoped_and_a_second_one_scopes_every_binding(): void {
		$this->assertFalse( idp_scoped(), 'the primary alone: nothing to tell apart, every existing test is the proof' );

		$this->with_b();

		$this->assertTrue( idp_scoped() );
		$this->assertFalse( per_site_mode() );
	}

	public function test_per_site_mode_is_scoped_with_or_without_a_second_idp(): void {
		$this->per_site_network();

		$this->assertTrue( per_site_mode() );
		$this->assertTrue( idp_scoped() );
	}

	/**
	 * Each caller of the old idp_scoped() is either a binding caller (it reads whether bindings are per IdP) or
	 * names a site administrator's control of the config. Pinned by the tokens the function body holds, so a
	 * caller cannot move to the other side by an edit nobody reads.
	 */
	public function test_every_caller_is_classified_per_site_or_per_idp(): void {
		$per_site = [ 'operator_named_certs' ];
		$per_idp  = [
			'bound_to_other_idp'    => 'idp_differs(',
			'refresh_decision'      => 'idp_differs(',
			'binding_held_by_other' => 'idp_differs(',
			'apply_refresh'         => 'idp_scoped()',
			'claim_scope'           => 'idp_scoped()',
			'claimable_approval'    => 'idp_scoped()',
		];

		foreach ( $per_site as $name ) {
			$source = self::body_of( 'WPVIP\\SSO\\Identity\\' . $name );
			$this->assertStringContainsString( 'per_site_mode()', $source, $name );
			$this->assertStringNotContainsString( 'idp_scoped()', $source, $name . ': a second IdP must not change what a site administrator may paste' );
		}

		foreach ( $per_idp as $name => $token ) {
			$this->assertStringContainsString( $token, self::body_of( 'WPVIP\\SSO\\Identity\\' . $name ), $name );
		}

		$this->assertStringContainsString( 'idp_scoped()', self::body_of( 'WPVIP\\SSO\\Identity\\enforce_binding' ) . self::body_of( 'WPVIP\\SSO\\Identity\\settle_failed_write' ) );
	}

	private static function body_of( string $function ): string {
		$reflection = new ReflectionFunction( $function );
		$lines      = file( (string) $reflection->getFileName() );

		return implode( '', array_slice( $lines, $reflection->getStartLine() - 1, $reflection->getEndLine() - $reflection->getStartLine() + 1 ) );
	}

	// --- claim scope and the key of an entity ID ------------------------------------

	public function test_claim_scope_is_empty_for_the_primary_and_the_entity_id_for_an_additional_idp(): void {
		$this->with_b();

		$this->assertSame( '', claim_scope( self::IDP_A ), 'every claim made before the second IdP was added is still the primary\'s' );
		$this->assertSame( '', claim_scope( '' ) );
		$this->assertSame( self::entity_b(), claim_scope( self::entity_b() ) );
		$this->assertSame( 'https://gone.example.test/entity', claim_scope( 'https://gone.example.test/entity' ), 'an IdP no longer loaded keeps its own scope' );
	}

	public function test_claim_scope_with_a_metadata_primary_treats_every_unlisted_entity_as_the_primary(): void {
		putenv( 'VIP_SAML_IDP_ENTITY_ID' );
		$this->with_b();

		$this->assertSame( '', Idps\primary()['entity_id'] );
		$this->assertSame( '', claim_scope( 'https://idp-from-metadata.example.test/entity' ) );
		$this->assertSame( self::entity_b(), claim_scope( self::entity_b() ) );
	}

	public function test_claim_scope_is_unchanged_with_one_idp_and_per_site(): void {
		$this->assertSame( '', claim_scope( self::IDP_A ), 'one IdP: none' );

		$this->per_site_network();

		$this->assertSame( self::IDP_A, claim_scope( self::IDP_A ), 'per site: the entity ID, as 0.8.0' );
		$this->assertSame( '', claim_scope( '' ) );
	}

	public function test_idp_key_for_names_the_loaded_idp_or_nothing(): void {
		$this->with_b();

		$this->assertSame( 'primary', idp_key_for( self::IDP_A ) );
		$this->assertSame( 'primary', idp_key_for( '' ) );
		$this->assertSame( self::KEY_B, idp_key_for( self::entity_b() ) );
		$this->assertSame( '', idp_key_for( 'https://gone.example.test/entity' ), 'an IdP that is not loaded is not the primary' );
	}

	// --- binding ----------------------------------------------------------------------

	public function test_an_unrecorded_binding_is_the_primarys_and_the_primary_signs_in_and_records_itself(): void {
		$this->with_b();
		$this->user( 8, 'author@corp.example', [ 'author' ] );
		write_binding( 8, name_id_hash( 'author@corp.example', self::EMAIL_FORMAT ), 'first_login' );

		$this->assertTrue( unrecorded_binding_is_for( self::IDP_A ) );
		$this->assertFalse( unrecorded_binding_is_for( self::entity_b() ) );
		$this->assertFalse( bound_to_other_idp( 8, self::IDP_A ) );
		$this->assertTrue( bound_to_other_idp( 8, self::entity_b() ) );

		$this->verified_by( self::IDP_A, 'author@corp.example' );
		$this->assertSame( 0, $this->sign_in( 'author@corp.example' )[0] );
		$this->assertSame( self::IDP_A, bound_idp( 8 ), 'recorded at the first sign-in after the second IdP exists' );
	}

	public function test_an_additional_idp_cannot_finish_a_binding_the_primary_started(): void {
		$this->with_b();
		$this->user( 8, 'author@corp.example', [ 'author' ] );
		write_binding( 8, name_id_hash( 'author@corp.example', self::EMAIL_FORMAT ), 'first_login' );
		$GLOBALS['__wp_write_calls'] = [];

		$this->verified_by( self::entity_b(), 'author@corp.example' );
		[ $code, $log ] = $this->sign_in( 'author@corp.example' );

		$this->assertSame( 400, $code );
		$refused = self::events( $log, 'identity_refused' )[0];
		$this->assertSame( 'identity_mismatch', $refused['reason'] );
		$this->assertSame( 'idp', $refused['mismatch'] );
		$this->assertSame( self::KEY_B, $refused['idp'], 'the audit line names the IdP by key, never by entity ID' );
		$this->assertStringNotContainsString( 'idp-brand-b.example.test', $log );
		$this->assertSame( [], $this->writes(), 'no IdP, index or binding row written' );
		$this->assertSame( '', bound_idp( 8 ) );
	}

	public function test_an_administrator_bound_before_the_second_idp_still_signs_in_through_the_primary(): void {
		$this->with_b();
		$this->user( 7, self::VICTIM, [ 'administrator' ] );
		write_binding( 7, name_id_hash( self::VICTIM, self::EMAIL_FORMAT ), 'operator' );

		$this->verified_by( self::IDP_A, self::VICTIM );
		$this->assertSame( 0, $this->sign_in( self::VICTIM )[0], 'no idp_unrecorded refusal: that rule is per site only' );
		$this->assertSame( self::IDP_A, bound_idp( 7 ) );

		$this->verified_by( self::entity_b(), self::VICTIM );
		$this->assertSame( 400, $this->sign_in( self::VICTIM )[0] );
	}

	public function test_an_account_bound_under_one_idp_is_refused_for_the_other_either_way(): void {
		$this->with_b();
		$this->user( 8, 'author@corp.example', [ 'author' ] );
		$this->user( 9, 'author@brand-b.example.test', [ 'author' ] );
		write_binding( 8, name_id_hash( 'author@corp.example', self::EMAIL_FORMAT ), 'first_login', false, self::IDP_A );
		write_binding( 9, name_id_hash( 'author@brand-b.example.test', self::EMAIL_FORMAT ), 'first_login', false, self::entity_b() );
		$GLOBALS['__wp_write_calls'] = [];

		$this->verified_by( self::entity_b(), 'author@corp.example' );
		[ $code, $log ] = $this->sign_in( 'author@corp.example' );
		$this->assertSame( 400, $code, 'the same NameID asserted by B does not reach the account bound through A' );
		$this->assertSame( 'idp', self::events( $log, 'identity_refused' )[0]['mismatch'] );

		$this->verified_by( self::IDP_A, 'author@brand-b.example.test' );
		$this->assertSame( 400, $this->sign_in( 'author@brand-b.example.test' )[0] );

		$this->assertSame( [], $this->writes() );
	}

	public function test_a_transient_name_id_from_an_additional_idp_does_not_reach_an_unrecorded_binding(): void {
		$this->with_b();
		$this->user( 8, 'author@corp.example', [ 'author' ] );
		write_binding( 8, name_id_hash( 'author@corp.example', self::EMAIL_FORMAT ), 'first_login' );

		$this->verified_by( self::entity_b(), '_t-1a2b3c', 'urn:oasis:names:tc:SAML:2.0:nameid-format:transient' );
		[ $code, $log ] = $this->sign_in( 'author@corp.example' );

		$this->assertSame( 400, $code );
		$this->assertSame( 'idp', self::events( $log, 'identity_refused' )[0]['mismatch'] );
	}

	public function test_one_name_id_is_one_identity_per_idp_not_one_per_site(): void {
		$this->with_b();
		$this->user( 8, 'one@corp.example' );
		$this->user( 9, 'two@brand-b.example.test' );
		$this->user( 10, 'three@brand-b.example.test' );
		$hash = name_id_hash( 'shared-persistent-id', self::PERSISTENT );

		$this->assertTrue( write_binding( 8, $hash, 'operator', false, self::IDP_A ) );
		$this->assertSame( 0, binding_held_by_other( 9, $hash, self::entity_b() ), 'the same value under another IdP is another identity' );
		$this->assertTrue( write_binding( 9, $hash, 'operator', false, self::entity_b() ) );

		$this->assertFalse( write_binding( 10, $hash, 'operator', false, self::entity_b() ), 'under the same IdP it is one account' );
		$this->assertSame( 'duplicate', last_write_failure() );
		$this->assertSame( 9, binding_held_by_other( 10, $hash, self::entity_b() ) );
	}

	public function test_a_holder_with_no_idp_recorded_holds_the_name_id_for_the_primary_only(): void {
		$this->with_b();
		$this->user( 8, 'one@corp.example' );
		$hash = name_id_hash( 'older-binding', self::PERSISTENT );
		write_binding( 8, $hash, 'operator' );

		$this->assertSame( 8, binding_held_by_other( 9, $hash, self::IDP_A ) );
		$this->assertSame( 0, binding_held_by_other( 9, $hash, self::entity_b() ) );
	}

	public function test_a_created_account_is_bound_with_the_creating_idps_claim_scope(): void {
		$this->with_b();
		$user = $this->user( 9, 'new@brand-b.example.test', [ 'subscriber' ] );
		$this->verified_by( self::entity_b(), 'new@brand-b.example.test' );

		self::audit_log_of( function () use ( $user ) {
			bind_created_account( $user );
		} );

		$hash = name_id_hash( 'new@brand-b.example.test', self::EMAIL_FORMAT );
		$this->assertSame( 'created', stored_binding( 9 )['source'] );
		$this->assertSame( self::entity_b(), bound_idp( 9 ) );

		$under_b = \WPVIP\SSO\Store\name_id_owner( self::entity_b(), $hash );
		$primary = \WPVIP\SSO\Store\name_id_owner( '', $hash );
		$this->assertSame( 9, is_array( $under_b ) ? (int) $under_b['user_id'] : 0, 'the claim is under the additional IdP\'s entity ID' );
		$this->assertSame( 0, is_array( $primary ) ? (int) $primary['user_id'] : 0, 'and not under the primary\'s empty scope' );
	}

	// --- approvals by IdP -------------------------------------------------------------

	public function test_an_approval_naming_an_additional_idp_moves_the_account_and_only_that_idp_can_use_it(): void {
		$this->with_b();
		$this->user( 7, self::VICTIM, [ 'administrator' ] );
		write_binding( 7, name_id_hash( self::VICTIM, self::EMAIL_FORMAT ), 'operator', false, self::IDP_A );
		self::audit_log_of( static function () {
			approve_next_sign_in( 7, 10, VIP_SSO_Test_Idps::entity_id( 'brand-b' ) );
		} );
		$GLOBALS['__wp_write_calls'] = [];

		$this->assertFalse( claimable_approval( 7, self::IDP_A ) );
		$this->assertTrue( claimable_approval( 7, self::entity_b() ) );

		$this->assertGreaterThan( 0, pending_approval( 7 ) );

		$this->verified_by( self::entity_b(), self::VICTIM );
		$this->assertSame( 0, $this->sign_in( self::VICTIM )[0], 'the operator\'s move' );
		$this->assertSame( self::entity_b(), bound_idp( 7 ) );
		$this->assertSame( 'approved', stored_binding( 7 )['source'] );
		$this->assertSame( 0, pending_approval( 7 ) );

		$this->verified_by( self::IDP_A, self::VICTIM );
		$this->assertSame( 400, $this->sign_in( self::VICTIM )[0], 'and A no longer reaches it' );
	}

	public function test_an_approval_for_the_primary_cannot_be_claimed_by_an_additional_idp(): void {
		$this->with_b();
		$this->user( 7, self::VICTIM, [ 'administrator' ] );
		write_binding( 7, name_id_hash( self::VICTIM, self::EMAIL_FORMAT ), 'operator' );
		self::audit_log_of( static function () {
			approve_next_sign_in( 7, 10, 'https://idp-a.corp.example/realm' );
		} );
		$GLOBALS['__wp_write_calls'] = [];

		$this->verified_by( self::entity_b(), self::VICTIM );
		[ $code, $log ] = $this->sign_in( self::VICTIM );

		$this->assertSame( 400, $code );
		$this->assertSame( 'idp', self::events( $log, 'identity_refused' )[0]['mismatch'] );
		$this->assertSame( [], $this->writes(), 'the approval stays for its own sign-in' );
		$this->assertGreaterThan( 0, pending_approval( 7 ) );

		$this->verified_by( self::IDP_A, self::VICTIM );
		$this->assertSame( 0, $this->sign_in( self::VICTIM )[0] );
		$this->assertSame( self::IDP_A, bound_idp( 7 ) );
		$this->assertSame( 0, pending_approval( 7 ) );
		$this->assertArrayNotHasKey( '_vip_saml_bind_next_idp', $GLOBALS['__wp_user_meta'][7] );
	}

	public function test_an_approval_that_names_no_idp_is_the_primarys_with_several_and_nobodys_per_site(): void {
		$this->with_b();
		$this->user( 7, self::VICTIM, [ 'administrator' ] );
		update_user_meta( 7, '_vip_saml_bind_next', time() + 600 ); // as before the second IdP existed

		$this->assertTrue( claimable_approval( 7, self::IDP_A ) );
		$this->assertFalse( claimable_approval( 7, self::entity_b() ) );

		$this->reset_state();
		$this->per_site_network();
		update_user_meta( 7, '_vip_saml_bind_next', time() + 600 );

		$this->assertFalse( claimable_approval( 7, self::IDP_A ), 'per site it fails closed, as 0.8.0' );
	}

	// --- the logout lookup arm --------------------------------------------------------

	public function test_the_scoped_lookup_drops_the_not_exists_arm_for_an_additional_idp_only(): void {
		$this->with_b();

		$primary    = json_encode( name_id_idp_scope_query( '_vip_saml_nid_x', self::IDP_A ) );
		$additional = json_encode( name_id_idp_scope_query( '_vip_saml_nid_x', self::entity_b() ) );

		$this->assertStringContainsString( 'NOT EXISTS', (string) $primary, 'an unrecorded binding is the primary\'s' );
		$this->assertStringNotContainsString( 'NOT EXISTS', (string) $additional );
		$this->assertStringContainsString( 'BINARY', (string) $additional, 'still compared as bytes' );

		$this->reset_state();
		$this->per_site_network();

		$this->assertStringContainsString( 'NOT EXISTS', (string) json_encode( name_id_idp_scope_query( '_vip_saml_nid_x', self::entity_b() ) ), 'per site: as 0.8.0' );
	}

	public function test_a_logout_lookup_finds_an_unrecorded_binding_for_the_primary_and_not_for_an_additional_idp(): void {
		$this->with_b();
		$this->user( 8, 'author@corp.example', [ 'author' ] );
		write_binding( 8, name_id_hash( 'author@corp.example', self::EMAIL_FORMAT ), 'first_login' );

		$found = find_user_by_name_id( 'author@corp.example', self::EMAIL_FORMAT, self::IDP_A );
		$this->assertSame( 8, $found ? (int) $found->ID : 0 );
		$this->assertFalse( find_user_by_name_id( 'author@corp.example', self::EMAIL_FORMAT, self::entity_b() ), 'by index and by address alike' );
	}

	public function test_sessions_end_by_the_idp_the_account_is_bound_under(): void {
		$this->with_b();
		$this->user( 8, 'one@corp.example' );
		$this->user( 9, 'two@brand-b.example.test' );
		write_binding( 8, name_id_hash( 'one', self::PERSISTENT ), 'operator' );
		write_binding( 9, name_id_hash( 'two', self::PERSISTENT ), 'operator', false, self::entity_b() );

		$this->assertTrue( bound_under_idp( 8, self::IDP_A ), 'unrecorded is the primary\'s' );
		$this->assertFalse( bound_under_idp( 8, self::entity_b() ) );
		$this->assertTrue( bound_under_idp( 9, self::entity_b() ) );
		$this->assertFalse( bound_under_idp( 9, self::IDP_A ) );
		$this->assertFalse( bound_under_idp( 9, '' ) );
	}

	public function test_idp_differs_is_false_with_one_idp(): void {
		$this->assertFalse( idp_differs( 'https://other.example.test/entity', self::IDP_A ) );
		$this->assertFalse( idp_differs( '', self::IDP_A ) );
	}

	// --- email-domain authority -------------------------------------------------------

	public function test_the_hook_runs_right_after_the_lookalike_check_at_priority_7(): void {
		$this->assertSame(
			[ 'WPVIP\\SSO\\Identity\\refuse_email_lookalike', 'WPVIP\\SSO\\Identity\\refuse_email_outside_idp' ],
			self::registered_match_user_callbacks()[7]
		);
	}

	public function test_an_additional_idp_signs_in_for_its_own_domain_and_not_for_another(): void {
		$this->with_b();
		$this->verified_by( self::entity_b(), self::STAFF_B );

		[ $code, , $result ] = $this->chain( self::STAFF_B );
		$this->assertSame( 0, $code );
		$this->assertNull( $result, 'no account yet: the new-user flow goes on' );

		[ $code, $log ] = $this->chain( self::VICTIM );
		$this->assertSame( 400, $code );
		$refused = self::domain_refusal( $log );
		$this->assertSame( [ 'event' => 'identity_refused', 'reason' => 'idp_domain', 'user_id' => 0, 'mode' => 'strict', 'idp' => self::KEY_B ], $refused );
		$this->assertStringNotContainsString( self::VICTIM, $log, 'no address in the line' );
		$this->assertStringNotContainsString( 'corp.example', $log );
	}

	public function test_the_primary_signs_in_for_every_domain_no_other_idp_lists(): void {
		$this->with_b();
		$this->verified_by( self::IDP_A, self::VICTIM );

		$this->assertSame( 0, $this->chain( self::VICTIM )[0] );
		$this->assertSame( 0, $this->chain( 'someone@unlisted.example.test' )[0] );

		[ $code, $log ] = $this->chain( self::STAFF_B );
		$this->assertSame( 400, $code, 'the primary\'s `*` is the residual: it is not authoritative for B\'s domain' );
		$this->assertSame( 'primary', self::domain_refusal( $log )['idp'] );
	}

	public function test_a_primary_with_listed_domains_and_no_star_signs_in_for_those_only(): void {
		putenv( 'VIP_SAML_IDP_EMAIL_DOMAINS=' . self::DOMAIN_A );
		$this->with_b();
		$this->verified_by( self::IDP_A, self::VICTIM );

		$this->assertSame( 0, $this->chain( self::VICTIM )[0] );
		$this->assertSame( 400, $this->chain( 'someone@unlisted.example.test' )[0] );
		$this->assertSame( '', idp_for_domain( 'unlisted.example.test' ) );
	}

	public function test_overlapping_domains_load_neither_idp_and_the_residual_stays_the_primarys(): void {
		self::audit_log_of( function () {
			$this->with_b( [ 'email_domains' => [ 'shared.example.test' ] ], VIP_SSO_Test_Idps::entry( 'brand-c', [ 'email_domains' => [ 'shared.example.test' ] ] ) );

			$this->assertSame( [ 'primary' ], array_keys( Idps\all() ) );
			$this->assertSame( 'domain_overlap', Idps\rejected()[ self::KEY_B ] );
			$this->assertSame( 'domain_overlap', Idps\rejected()['brand-c'] );
			$this->assertSame( 'primary', idp_for_domain( 'shared.example.test' ) );
			$this->assertFalse( idp_scoped(), 'nothing loaded to tell apart' );
		} );
	}

	public function test_a_domain_the_primary_lists_cannot_be_listed_by_an_additional_idp(): void {
		putenv( 'VIP_SAML_IDP_EMAIL_DOMAINS=' . self::DOMAIN_A . ',*' );

		self::audit_log_of( function () {
			$this->with_b( [ 'email_domains' => [ self::DOMAIN_A ] ] );

			$this->assertSame( [ 'primary' ], array_keys( Idps\all() ) );
			$this->assertSame( 'domain_overlap', Idps\rejected()[ self::KEY_B ] );
		} );
	}

	public function test_the_domain_is_read_by_the_rule_the_database_would_apply(): void {
		$this->with_b();
		$this->verified_by( self::entity_b(), self::STAFF_B );

		$this->assertSame( 0, $this->chain( 'Staff@BRAND-B.example.test ' )[0], 'case and trailing space are the same address to the database' );

		$this->verified_by( self::IDP_A, self::VICTIM );
		$this->assertSame( 400, $this->chain( 'staff@brand-b.example.test.' )[0], 'a trailing dot is still B\'s domain, so the primary is refused' );
		$this->assertSame( 400, $this->chain( 'x@y@brand-b.example.test' )[0], 'the domain is after the last @' );
	}

	/** @dataProvider provide_domains */
	public function test_email_domain( string $email, string $expected ): void {
		$this->assertSame( $expected, email_domain( $email ) );
	}

	public static function provide_domains(): array {
		return [
			'plain'                   => [ 'a@example.test', 'example.test' ],
			'upper case'              => [ 'A@Example.TEST', 'example.test' ],
			'trailing space and dot'  => [ "a@example.test. \t", 'example.test' ],
			'last at sign'            => [ 'a@b@example.test', 'example.test' ],
			'no at sign'              => [ 'example.test', '' ],
			'empty domain'            => [ 'a@', '' ],
			'space inside'            => [ 'a@exa mple.test', '' ],
			'comma inside'            => [ 'a@one.test,two.test', '' ],
			'underscore'              => [ 'a@ex_ample.test', '' ],
			'leading hyphen label'    => [ 'a@-example.test', '' ],
			'label too long'          => [ 'a@' . str_repeat( 'a', 64 ) . '.test', '' ],
		];
	}

	public function test_a_non_ascii_domain_is_judged_as_its_ascii_form(): void {
		if ( ! function_exists( 'idn_to_ascii' ) || ! defined( 'INTL_IDNA_VARIANT_UTS46' ) ) {
			$this->markTestSkipped( 'The intl extension is not loaded: a non-ASCII domain then has no authority at all.' );
		}

		$this->assertSame( 'xn--bcher-kva.example', email_domain( 'a@bücher.example' ) );
		$this->assertSame( self::DOMAIN_B, email_domain( "a@\u{FF42}\u{FF52}\u{FF41}\u{FF4E}\u{FF44}-\u{FF42}.example.test" ), 'a full-width look-alike maps to the ASCII name' );

		$this->with_b();

		// Cyrillic "a" in B's name: not B's domain, so B does not vouch for it. The primary's residual `*` does.
		$lookalike = "staff@brand-b.ex\u{0430}mple.test";
		$this->verified_by( self::entity_b(), $lookalike );
		$this->assertSame( 400, $this->chain( $lookalike )[0] );
		$this->verified_by( self::IDP_A, $lookalike );
		$this->assertSame( 0, $this->chain( $lookalike )[0] );

		// Full-width letters of B's own name are B's domain, so the primary cannot assert it.
		$fullwidth = "staff@\u{FF42}\u{FF52}\u{FF41}\u{FF4E}\u{FF44}-\u{FF42}.example.test";
		$this->assertSame( 400, $this->chain( $fullwidth )[0] );
		$this->verified_by( self::entity_b(), $fullwidth );
		$this->assertSame( 0, $this->chain( $fullwidth )[0] );
	}

	public function test_an_address_with_no_domain_is_vouched_for_by_the_primary_only(): void {
		$this->with_b();
		$this->verified_by( self::entity_b(), 'opaque-id', self::PERSISTENT );
		$this->assertSame( 400, $this->chain( '' )[0] );

		$this->verified_by( self::IDP_A, 'opaque-id', self::PERSISTENT );
		$this->assertSame( 0, $this->chain( '' )[0] );
	}

	public function test_a_name_id_standing_in_for_the_email_goes_through_the_same_check(): void {
		$this->with_b();

		$this->verified_by( self::entity_b(), self::VICTIM, self::EMAIL_FORMAT );
		[ $code, $log ] = $this->chain( '' );
		$this->assertSame( 400, $code, 'B asserts A\'s address as the NameID' );
		$this->assertSame( 'idp_domain', self::domain_refusal( $log )['reason'] );

		$this->verified_by( self::entity_b(), self::STAFF_B, self::EMAIL_FORMAT );
		$this->assertSame( 0, $this->chain( '' )[0] );
	}

	public function test_an_existing_account_in_another_idps_domain_is_not_taken_by_email(): void {
		$this->with_b();
		$this->user( 7, self::VICTIM, [ 'administrator' ] );
		$this->verified_by( self::entity_b(), self::VICTIM );

		[ $code, $log, $result ] = $this->chain( self::VICTIM );

		$this->assertSame( 400, $code, 'an unbound or binding-less account is not reachable through another IdP' );
		$this->assertNull( $result );
		$this->assertSame( 0, self::domain_refusal( $log )['user_id'], 'refused before any account is matched' );
	}

	public function test_the_account_a_site_matcher_chose_must_be_in_the_verifying_idps_domains(): void {
		$this->with_b();
		$swapped = $this->user( 7, self::VICTIM, [ 'administrator' ] );
		$this->verified_by( self::entity_b(), self::STAFF_B );

		[ $code, $log ] = $this->chain( self::STAFF_B, $swapped );

		$this->assertSame( 400, $code );
		$refused = self::domain_refusal( $log );
		$this->assertSame( 7, $refused['user_id'] );
		$this->assertStringNotContainsString( self::VICTIM, $log );

		$own = $this->user( 8, self::STAFF_B, [ 'author' ] );
		approved_accounts( 0, true );
		[ $code, , $result ] = $this->chain( self::STAFF_B, $own );
		$this->assertSame( 0, $code );
		$this->assertSame( $own, $result );
	}

	public function test_with_one_idp_the_check_does_nothing(): void {
		$this->verified_by( self::IDP_A, self::VICTIM );

		$this->assertSame( 0, $this->chain( self::VICTIM )[0] );
		$this->assertSame( 0, $this->chain( self::STAFF_B )[0] );
		$this->assertSame( 0, $this->chain( '' )[0] );
	}

	// --- the binding commands ---------------------------------------------------------

	/** Run a command; return what it printed and whether it ended in error(). */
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

		unlink( $log );

		return [
			'out'   => $GLOBALS['__wp_cli_output'],
			'error' => $error,
		];
	}

	private function bind( array $args, array $assoc ): array {
		return $this->run_command( fn() => ( new \WPVIP\SSO\CLI() )->bind( $args, $assoc ) );
	}

	public function test_bind_next_sign_in_with_idp_approves_for_that_idp_only(): void {
		$this->with_b();
		$this->user( 7, self::VICTIM, [ 'administrator' ] );
		write_binding( 7, name_id_hash( self::VICTIM, self::EMAIL_FORMAT ), 'operator', false, self::IDP_A );
		$this->verified_by( self::IDP_A, self::VICTIM );

		$run = $this->bind( [ '7' ], [ 'replace' => true, 'next-sign-in' => true, 'idp' => self::KEY_B ] );

		$this->assertNull( $run['error'] );
		$this->assertSame( self::entity_b(), get_user_meta( 7, '_vip_saml_bind_next_idp', true ) );
		$this->assertTrue( claimable_approval( 7, self::entity_b() ) );
		$this->assertFalse( claimable_approval( 7, self::IDP_A ) );
	}

	public function test_bind_next_sign_in_without_idp_approves_for_the_primary(): void {
		$this->with_b();
		$this->user( 7, self::VICTIM, [ 'administrator' ] );
		$this->verified_by( self::IDP_A, self::VICTIM );

		$run = $this->bind( [ '7' ], [ 'next-sign-in' => true ] );

		$this->assertNull( $run['error'] );
		$this->assertSame( self::IDP_A, get_user_meta( 7, '_vip_saml_bind_next_idp', true ) );
		$this->assertFalse( claimable_approval( 7, self::entity_b() ) );
	}

	public function test_bind_refuses_an_idp_key_that_is_not_loaded_and_writes_nothing(): void {
		$this->with_b();
		$this->user( 7, self::VICTIM, [ 'administrator' ] );
		$this->verified_by( self::IDP_A, self::VICTIM );

		foreach ( [ 'nope', 'BRAND-B', '../x', '' ] as $key ) {
			$run = $this->bind( [ '7' ], [ 'next-sign-in' => true, 'idp' => $key ] );

			$this->assertSame( 'Invalid --idp. Use one of: primary, brand-b.', $run['error'], var_export( $key, true ) );
		}

		$this->assertSame( [], $this->writes() );
	}

	public function test_bind_name_id_with_idp_records_the_binding_under_that_idp(): void {
		$this->with_b( [ 'nameid_format' => self::PERSISTENT ] );
		$this->user( 8, self::STAFF_B, [ 'author' ] );
		$this->verified_by( self::IDP_A, 'unused' );

		$run = $this->bind( [ '8' ], [ 'name-id' => 'b-persistent-id', 'idp' => self::KEY_B, 'format' => self::PERSISTENT ] );

		$this->assertNull( $run['error'] );
		$this->assertSame( self::entity_b(), bound_idp( 8 ) );
		$this->assertSame( name_id_hash( 'b-persistent-id', self::PERSISTENT ), stored_binding( 8 )['hash'] );

		$owner = \WPVIP\SSO\Store\name_id_owner( self::entity_b(), name_id_hash( 'b-persistent-id', self::PERSISTENT ) );
		$this->assertSame( 8, is_array( $owner ) ? (int) $owner['user_id'] : 0, 'the claim is under that IdP\'s scope' );
	}

	/** Needs the env() seam of PA-vip-sso-214: an additional IdP's own NameID Format is the default. */
	public function test_bind_name_id_with_idp_defaults_to_that_idps_name_id_format(): void {
		$this->with_b( [ 'nameid_format' => self::PERSISTENT ] );
		$this->user( 8, self::STAFF_B, [ 'author' ] );
		$this->verified_by( self::IDP_A, 'unused' );

		$run = $this->bind( [ '8' ], [ 'name-id' => 'b-persistent-id', 'idp' => self::KEY_B ] );

		$this->assertNull( $run['error'] );
		$this->assertSame( name_id_hash( 'b-persistent-id', self::PERSISTENT ), stored_binding( 8 )['hash'], 'B\'s Format, not the primary\'s email default' );
	}

	private function bindings( array $assoc ): array {
		return $this->run_command( fn() => ( new \WPVIP\SSO\CLI() )->bindings( [], $assoc ) );
	}

	private static function ids_of( array $run ): array {
		foreach ( $run['out'] as $line ) {
			if ( 'items' === $line[0] ) {
				return array_map( 'intval', array_column( $line[2], 'ID' ) );
			}
		}

		return [];
	}

	public function test_bindings_filters_by_idp_and_counts_an_unrecorded_binding_as_the_primarys(): void {
		$this->with_b();
		$this->user( 11, 'recorded@corp.example', [ 'administrator' ] );
		$this->user( 12, 'second@brand-b.example.test', [ 'administrator' ] );
		$this->user( 13, 'older@corp.example', [ 'administrator' ] );
		write_binding( 11, name_id_hash( 'a', self::PERSISTENT ), 'operator', false, self::IDP_A );
		write_binding( 12, name_id_hash( 'b', self::PERSISTENT ), 'operator', false, self::entity_b() );
		write_binding( 13, name_id_hash( 'c', self::PERSISTENT ), 'operator' );

		$this->assertSame( [ 12 ], self::ids_of( $this->bindings( [ 'status' => 'all', 'idp' => self::KEY_B ] ) ) );
		$this->assertSame( [ 11, 13 ], self::ids_of( $this->bindings( [ 'status' => 'all', 'idp' => 'primary' ] ) ) );
		$this->assertSame( [ 11, 12, 13 ], self::ids_of( $this->bindings( [ 'status' => 'all' ] ) ), 'no filter, no change' );
		$this->assertSame( 'Invalid --idp. Use one of: primary, brand-b.', $this->bindings( [ 'idp' => 'nope' ] )['error'] );
	}

	/** Docs bug 5: --idp filters by key, so the idp column prints the key. */
	public function test_the_bindings_idp_column_prints_the_key_and_the_entity_id_has_its_own_column(): void {
		$this->with_b();
		$this->user( 11, 'recorded@corp.example', [ 'administrator' ] );
		$this->user( 12, 'second@brand-b.example.test', [ 'administrator' ] );
		$this->user( 13, 'older@corp.example', [ 'administrator' ] );
		$this->user( 14, 'gone@corp.example', [ 'administrator' ] );
		write_binding( 11, name_id_hash( 'a', self::PERSISTENT ), 'operator', false, self::IDP_A );
		write_binding( 12, name_id_hash( 'b', self::PERSISTENT ), 'operator', false, self::entity_b() );
		write_binding( 13, name_id_hash( 'c', self::PERSISTENT ), 'operator' );
		write_binding( 14, name_id_hash( 'd', self::PERSISTENT ), 'operator', false, 'https://gone.example.test/entity' );

		$run = $this->bindings( [ 'status' => 'all', 'format' => 'json' ] );
		$rows = [];

		foreach ( $run['out'] as $line ) {
			if ( 'items' === $line[0] ) {
				$rows = array_column( $line[2], null, 'ID' );
			}
		}

		$this->assertSame( 'primary', $rows[11]['idp'] );
		$this->assertSame( self::KEY_B, $rows[12]['idp'], 'the key, so it can be passed back to --idp' );
		$this->assertSame( '-', $rows[13]['idp'] );
		$this->assertSame( '-', $rows[13]['entity_id'] );
		$this->assertSame( 'removed', $rows[14]['idp'], 'no loaded IdP has it and the registry never saw it' );
		$this->assertSame( \WPVIP\SSO\Preflight\redact_userinfo( self::entity_b() ), $rows[12]['entity_id'] );
		$this->assertSame( \WPVIP\SSO\Preflight\redact_userinfo( 'https://gone.example.test/entity' ), $rows[14]['entity_id'] );
	}
}
