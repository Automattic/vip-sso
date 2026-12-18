<?php
/**
 * (red-team 0.8.0 V-01): an account's binding records the
 * identity provider whose configuration verified the sign-in, and with
 * per-site SSO configs on a multisite (VIP_SAML_NETWORK_MODE=false) a sign-in
 * or a logout message verified by another site's IdP does not reach it.
 *
 * Two IdP configurations, A (site 1) and B (site 2), each a real php-saml
 * Settings object with its own throwaway keypair. A sign-in is the state
 * php-saml leaves after it verified a response: the NameID it read and the
 * Settings it verified with. A SOAP logout is a LogoutRequest genuinely
 * signed with that IdP's own key and processed by process_soap_logout() under
 * that IdP's Settings, so nothing here is forged or tampered with. Every
 * NameID, address and entityId is a literal string.
 *
 * The first test is the red-team PoC
 * (reports/redteam-0.8.0-poc/validate/poc-01-binding-without-issuer.php) as
 * a regression test.
 */

use PHPUnit\Framework\TestCase;

use function WPVIP\SSO\Identity\approve_next_sign_in;
use function WPVIP\SSO\Identity\bind_created_account;
use function WPVIP\SSO\Identity\bound_idp;
use function WPVIP\SSO\Identity\enforce_binding;
use function WPVIP\SSO\Identity\idp_scoped;
use function WPVIP\SSO\Identity\pending_approval;
use function WPVIP\SSO\Identity\reset_request_state;
use function WPVIP\SSO\Identity\stored_binding;
use function WPVIP\SSO\Identity\verified_idp;
use function WPVIP\SSO\Identity\write_binding;
use function WPVIP\SSO\Preflight\check_identity_binding;
use function WPVIP\SSO\Security\end_sessions_named_in;
use function WPVIP\SSO\Security\find_user_by_name_id;
use function WPVIP\SSO\Security\index_name_id;
use function WPVIP\SSO\Security\name_id_hash;
use function WPVIP\SSO\Security\process_soap_logout;
use function WPVIP\SSO\Security\soap_envelope;

require_once __DIR__ . '/shims/wp-cli-recorder.php';
require_once dirname( __DIR__ ) . '/src/class-cli.php';

class IdentityIdpScopeTest extends TestCase {

	private const EMAIL_FORMAT = 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress';
	private const PERSISTENT   = 'urn:oasis:names:tc:SAML:2.0:nameid-format:persistent';
	private const TRANSIENT    = 'urn:oasis:names:tc:SAML:2.0:nameid-format:transient';
	private const IDP_A        = 'https://idp-a.corp.example/realm';
	private const IDP_B        = 'https://idp-b.other.example';
	private const IDP_META     = '_vip_saml_name_id_idp';
	private const KEY          = '_vip_saml_name_id_hash';
	private const VICTIM       = 'root@corp.example';
	private const MESSAGE      = 'This sign-in could not be matched to an account.';

	/** @var array<string, array{0: string, 1: string}> Keypair per IdP entityId. */
	private static array $keys = [];

	/** @var array The harness's default role definitions. */
	private static array $default_roles = [];

	public static function setUpBeforeClass(): void {
		self::$default_roles = $GLOBALS['__wp_roles'];

		foreach ( [ self::IDP_A, self::IDP_B ] as $idp ) {
			$pkey = openssl_pkey_new( [ 'private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA ] );
			$x509 = openssl_csr_sign( openssl_csr_new( [ 'CN' => 'unit-test-idp' ], $pkey ), null, $pkey, 1 );
			openssl_x509_export( $x509, $cert );
			openssl_pkey_export( $pkey, $key );
			self::$keys[ $idp ] = [ $key, $cert ];
		}
	}

	protected function setUp(): void {
		$this->reset_state();
	}

	protected function tearDown(): void {
		$this->reset_state();
	}

	private function reset_state(): void {
		$GLOBALS['wpdb']->reset(); // NameID claims start empty.
		putenv( 'VIP_SAML_IDENTITY_BINDING' );
		unset( $_ENV['VIP_SAML_IDENTITY_BINDING'], $GLOBALS['__meta_race'], $GLOBALS['__after_add_user_meta'], $GLOBALS['vip_simple_saml_authenticating'], $GLOBALS['__wp_cookie_cleared'] );
		$GLOBALS['__vip_env']             = [];
		$GLOBALS['__wp_filters']          = [];
		$GLOBALS['__wp_current_blog']     = 1;
		$GLOBALS['__wp_current_user_id']  = 0;
		$GLOBALS['__wp_session_token']    = '';
		$GLOBALS['__wp_sessions']         = [];
		$GLOBALS['__wp_users']            = [];
		$GLOBALS['__wp_user_meta']        = [];
		$GLOBALS['__wp_super_admins']     = [];
		$GLOBALS['__wp_is_multisite']     = false;
		$GLOBALS['__wp_write_calls']      = [];
		$GLOBALS['__wp_meta_value_scans'] = 0;
		$GLOBALS['__wp_user_queries']     = [];
		$GLOBALS['__wp_meta_cache_calls'] = [];
		$GLOBALS['__wp_option_rows']      = [];
		$GLOBALS['wpdb']->reset();
		$GLOBALS['__wp_site_transients']  = [];
		$GLOBALS['__wp_site_options']     = [];
		$GLOBALS['__wp_roles']            = self::$default_roles ?: $GLOBALS['__wp_roles'];
		$GLOBALS['__saml_instance']       = false;
		$GLOBALS['__wp_cli_output']       = [];
		reset_request_state();
	}

	// --- harness ------------------------------------------------------------------

	/** A multisite whose sites each have their own SSO config (VIP_SAML_NETWORK_MODE=false). */
	private function per_site_network(): void {
		$GLOBALS['__wp_is_multisite'] = true;
		$GLOBALS['__vip_env']         = [ 'WPVIP_SSO_NETWORK_MODE' => 'false' ];
		add_filter( 'wpsimplesaml_network_activated', '\\WPVIP\\SSO\\network_mode', 10 );
	}

	/** A multisite with one SSO config for the network (the default). */
	private function network_mode(): void {
		$GLOBALS['__wp_is_multisite'] = true;
		add_filter( 'wpsimplesaml_network_activated', '\\WPVIP\\SSO\\network_mode', 10 );
	}

	/** A real php-saml Settings for one IdP: its entityId and its own certificate. */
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
				'x509cert'            => self::$keys[ $idp ][1],
			],
		], false );
	}

	/**
	 * php-saml's Auth on the site whose config is $idp, after it verified a
	 * response (or, with $request_xml, a redirect-binding LogoutRequest).
	 */
	private function verified_by( string $idp, string $value, ?string $format = self::EMAIL_FORMAT, string $request_xml = '' ) {
		$GLOBALS['__saml_instance'] = new class( self::settings( $idp ), $value, $format, $request_xml ) {
			public function __construct( private $settings, private $value, private $format, private $request_xml ) {}
			public function getNameId() { return $this->value; }
			public function getNameIdFormat() { return $this->format; }
			public function getSettings() { return $this->settings; }
			public function getLastRequestXML() { return $this->request_xml; }
			public function getLastResponseXML() { return ''; }
		};

		return $GLOBALS['__saml_instance'];
	}

	/** An account the harness can find by email. */
	private function user( int $id, string $email, array $roles = [], bool $super = false ): WP_User {
		$user                            = new WP_User( $id, $email );
		$user->roles                     = $roles;
		// The capabilities row WordPress keeps for these roles: the census reads it (0.14.0).
		if ( $roles ) {
			$GLOBALS['__wp_user_meta'][ $id ][ \WPVIP\SSO\Store\capabilities_key( get_current_blog_id() ) ] = array_fill_keys( $roles, true );
		}
		$user->user_login                = 'login' . $id;
		$GLOBALS['__wp_users'][ $email ] = $user;

		if ( $super ) {
			$GLOBALS['__wp_super_admins'][ $id ] = true;
		}

		return $user;
	}

	/** The Super Admin of the PoC, bound by an operator under IdP A, with two open sessions. */
	private function victim_bound_under_a(): WP_User {
		$victim = $this->user( 7, self::VICTIM, [ 'administrator' ], true );
		$this->assertTrue( write_binding( 7, name_id_hash( self::VICTIM, self::EMAIL_FORMAT ), 'operator', false, self::IDP_A ) );
		$GLOBALS['__wp_sessions'][7] = [ 'tok-a' => [ 'vip_saml' => true ], 'tok-b' => [ 'vip_saml' => true ] ];
		$GLOBALS['__wp_write_calls'] = [];

		return $victim;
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

	/** Run the sign-in check; return [ refusal code or 0, audit log ]. */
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

	/** A LogoutRequest naming $name_id, signed with $idp's own key, in a SOAP envelope. */
	private static function soap_logout_from( string $idp, string $name_id, ?string $format = self::EMAIL_FORMAT ): string {
		[ $key, $cert ] = self::$keys[ $idp ];
		$attr           = null === $format ? '' : ' Format="' . $format . '"';
		$xml            = '<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_req-' . bin2hex( random_bytes( 8 ) ) . '" Version="2.0" IssueInstant="' . gmdate( 'Y-m-d\TH:i:s\Z' ) . '"><saml:Issuer>' . $idp . '</saml:Issuer><saml:NameID' . $attr . '>' . $name_id . '</saml:NameID></samlp:LogoutRequest>';

		return soap_envelope( \OneLogin\Saml2\Utils::addSign( $xml, $key, $cert ) );
	}

	/** process_soap_logout() on the site whose config is $idp. */
	private function soap_logout_on( string $idp, string $envelope ): array {
		$auth   = new class( self::settings( $idp ) ) {
			public function __construct( private $settings ) {}
			public function getSettings() { return $this->settings; }
		};
		$result = [];
		$log    = self::audit_log_of( function () use ( $auth, $envelope, &$result ) {
			$result = process_soap_logout( $auth, $envelope );
		} );

		return [ $result, $log ];
	}

	// --- V-01 regression: sign-in -------------------------------------------------

	public function test_poc_an_account_bound_under_idp_a_is_refused_for_idp_b_on_another_site(): void {
		$this->per_site_network();
		$this->victim_bound_under_a();
		$before = $GLOBALS['__wp_user_meta'][7];

		// Site 2 trusts IdP B, which asserts the victim's email as an email-format NameID.
		$GLOBALS['__wp_current_blog'] = 2;
		$this->verified_by( self::IDP_B, self::VICTIM );
		[ $code, $log ] = $this->sign_in( self::VICTIM );

		$this->assertSame( 400, $code, 'refused before signon(): no session cookie is issued' );
		$this->assertSame(
			[ [ 'event' => 'identity_refused', 'reason' => 'identity_mismatch', 'user_id' => 7, 'mode' => 'strict', 'mismatch' => 'idp' ] ],
			self::events( $log, 'identity_refused' )
		);
		$this->assertSame( [], $this->writes(), 'no binding, IdP or index row written' );
		$this->assertSame( $before, $GLOBALS['__wp_user_meta'][7] );
		$this->assertStringNotContainsString( self::VICTIM, $log );
		$this->assertStringNotContainsString( 'idp-b', $log, 'no entityId in the audit line' );
	}

	public function test_the_idp_that_bound_the_account_still_signs_in_with_no_write(): void {
		$this->per_site_network();
		$this->victim_bound_under_a();

		$this->verified_by( self::IDP_A, self::VICTIM );
		[ $code ] = $this->sign_in( self::VICTIM );

		$this->assertSame( 0, $code );
		$this->assertSame( [], $this->writes() );
	}

	public function test_a_non_administrator_bound_under_idp_a_is_refused_for_idp_b(): void {
		$this->per_site_network();
		$this->user( 8, 'author@corp.example', [ 'author' ] );
		write_binding( 8, name_id_hash( 'author@corp.example', self::EMAIL_FORMAT ), 'first_login', false, self::IDP_A );
		$GLOBALS['__wp_write_calls'] = [];

		$this->verified_by( self::IDP_B, 'author@corp.example' );
		[ $code, $log ] = $this->sign_in( 'author@corp.example' );

		$this->assertSame( 400, $code );
		$this->assertSame( 'idp', self::events( $log, 'identity_refused' )[0]['mismatch'] );
		$this->assertSame( [], $this->writes() );
	}

	public function test_a_transient_name_id_from_idp_b_does_not_reach_an_account_bound_under_idp_a(): void {
		$this->per_site_network();
		$this->user( 8, 'author@corp.example', [ 'author' ] );
		write_binding( 8, name_id_hash( 'author@corp.example', self::EMAIL_FORMAT ), 'first_login', false, self::IDP_A );

		$this->verified_by( self::IDP_B, '_t-1a2b3c', self::TRANSIENT );
		[ $code, $log ] = $this->sign_in( 'author@corp.example' );

		$this->assertSame( 400, $code );
		$this->assertSame( 'idp', self::events( $log, 'identity_refused' )[0]['mismatch'] );

		// (red team VAL-01): the account holds a binding, so a transient NameID is refused from its
		// own IdP too. Before the fix batch it signed in here with no NameID comparison.
		$this->verified_by( self::IDP_A, '_t-4d5e6f', self::TRANSIENT );
		[ $code, $log ] = $this->sign_in( 'author@corp.example' );
		$this->assertSame( 400, $code );
		$this->assertSame( 'identity_mismatch', self::events( $log, 'identity_refused' )[0]['reason'] );
		$this->assertSame( 'name_id_format', self::events( $log, 'identity_refused' )[0]['detail'] );
	}

	public function test_the_bound_idp_is_the_verifying_configuration_not_the_message_issuer(): void {
		// An Auth whose last message names IdP A as its Issuer, verified under IdP B's config.
		$auth = new class( self::settings( self::IDP_B ) ) {
			public function __construct( private $settings ) {}
			public function getSettings() { return $this->settings; }
			public function getLastAssertionIssuer() { return 'https://idp-a.corp.example/realm'; }
		};

		$this->assertSame( self::IDP_B, verified_idp( $auth ) );
		$this->assertSame( self::IDP_B, verified_idp( self::settings( self::IDP_B ) ), 'a Settings object directly' );
		$this->assertSame( '', verified_idp( new stdClass() ), 'nothing to read' );
		$this->assertSame( '', verified_idp( false ) );
	}

	public function test_an_unbound_account_binds_with_the_verifying_idp(): void {
		$this->per_site_network();
		$this->user( 8, 'author@corp.example', [ 'author' ] );

		$GLOBALS['__wp_current_blog'] = 2;
		$this->verified_by( self::IDP_B, 'author@corp.example' );
		$this->assertSame( 0, $this->sign_in( 'author@corp.example' )[0] );
		$this->assertSame( self::IDP_B, stored_binding( 8 )['idp'] );
		$this->assertSame( 'first_login', stored_binding( 8 )['source'] );

		// Now bound under B: IdP A cannot sign in to it.
		$this->verified_by( self::IDP_A, 'author@corp.example' );
		$this->assertSame( 400, $this->sign_in( 'author@corp.example' )[0] );
	}

	public function test_an_account_sso_creates_records_the_idp_that_created_it(): void {
		$this->per_site_network();
		$user = $this->user( 9, 'new@corp.example', [ 'subscriber' ] );
		$this->verified_by( self::IDP_B, 'new@corp.example' );

		self::audit_log_of( function () use ( $user ) {
			bind_created_account( $user );
		} );

		$this->assertSame( 'created', stored_binding( 9 )['source'] );
		$this->assertSame( self::IDP_B, bound_idp( 9 ) );
	}

	public function test_an_operator_approval_moves_the_binding_to_the_approved_sign_ins_idp(): void {
		$this->per_site_network();
		$this->victim_bound_under_a();
		// Given on site 2, whose configured IdP is B.
		self::audit_log_of( static function () {
			approve_next_sign_in( 7, 10, 'https://idp-b.other.example' );
		} );

		$this->verified_by( self::IDP_B, self::VICTIM );
		$this->assertSame( 0, $this->sign_in( self::VICTIM )[0], 'the documented way to move an account' );
		$this->assertSame( self::IDP_B, bound_idp( 7 ) );
		$this->assertSame( 'approved', stored_binding( 7 )['source'] );

		$this->verified_by( self::IDP_A, self::VICTIM );
		$this->assertSame( 400, $this->sign_in( self::VICTIM )[0], 'and the old IdP no longer reaches it' );
	}

	public function test_an_approval_given_for_idp_a_cannot_be_claimed_by_idp_b(): void {
		$this->per_site_network();
		$this->user( 7, self::VICTIM, [ 'administrator' ], true );
		write_binding( 7, name_id_hash( self::VICTIM, self::EMAIL_FORMAT ), 'operator' );
		self::audit_log_of( static function () {
			approve_next_sign_in( 7, 10, 'https://idp-a.corp.example/realm' );
		} );
		$GLOBALS['__wp_write_calls'] = [];

		$this->verified_by( self::IDP_B, self::VICTIM );
		[ $code, $log ] = $this->sign_in( self::VICTIM );

		$this->assertSame( 400, $code, 'the approval window is not a window for another site\'s IdP' );
		$this->assertSame( 'idp_unrecorded', self::events( $log, 'identity_refused' )[0]['detail'] );
		$this->assertSame( [], $this->writes(), 'the approval stays for its own sign-in' );
		$this->assertGreaterThan( 0, pending_approval( 7 ) );

		$this->verified_by( self::IDP_A, self::VICTIM );
		$this->assertSame( 0, $this->sign_in( self::VICTIM )[0] );
		$this->assertSame( self::IDP_A, bound_idp( 7 ), 'the legacy administrator is rebound under A' );
		$this->assertSame( 0, pending_approval( 7 ) );
		$this->assertArrayNotHasKey( '_vip_saml_bind_next_idp', $GLOBALS['__wp_user_meta'][7] );
	}

	public function test_per_site_mode_does_not_honor_an_approval_that_names_no_idp(): void {
		$this->per_site_network();
		$this->user( 7, self::VICTIM, [ 'administrator' ], true );
		write_binding( 7, name_id_hash( self::VICTIM, self::EMAIL_FORMAT ), 'operator' );
		update_user_meta( 7, '_vip_saml_bind_next', time() + 600 ); // as 0.7.1 wrote it

		$this->verified_by( self::IDP_B, self::VICTIM );
		$this->assertSame( 400, $this->sign_in( self::VICTIM )[0] );
		$this->assertSame( '', bound_idp( 7 ) );
	}

	public function test_network_mode_honors_an_approval_from_any_site(): void {
		$this->network_mode();
		$this->victim_bound_under_a();
		update_user_meta( 7, '_vip_saml_bind_next', time() + 600 );

		$this->verified_by( self::IDP_A, 'new-name-id@corp.example' );
		$this->assertSame( 0, $this->sign_in( self::VICTIM )[0], 'as 0.7.1' );
		$this->assertSame( 'approved', stored_binding( 7 )['source'] );
	}

	public function test_a_concurrent_request_that_recorded_another_idp_first_wins(): void {
		$this->per_site_network();
		$this->user( 8, 'author@corp.example', [ 'author' ] );
		$this->verified_by( self::IDP_B, 'author@corp.example' );

		// Right after this request's binding row lands, a request verified by
		// IdP A (same NameID) records its IdP first.
		$GLOBALS['__after_add_user_meta'] = [ self::KEY, static function () {
			add_user_meta( 8, '_vip_saml_name_id_idp', 'https://idp-a.corp.example/realm', true );
		} ];

		[ $code, $log ] = $this->sign_in( 'author@corp.example' );

		$this->assertSame( 400, $code, 'fail closed: this request did not win the IdP row' );
		$this->assertSame( 'idp', self::events( $log, 'identity_refused' )[0]['mismatch'] );
		$this->assertSame( self::IDP_A, bound_idp( 8 ) );
	}

	// --- legacy bindings (written before 0.8.0, no IdP recorded) ---------------------

	public function test_per_site_mode_refuses_an_administrator_bound_before_the_idp_was_recorded(): void {
		$this->per_site_network();
		$this->user( 7, self::VICTIM, [ 'administrator' ], true );
		write_binding( 7, name_id_hash( self::VICTIM, self::EMAIL_FORMAT ), 'operator' );
		$GLOBALS['__wp_write_calls'] = [];

		$this->verified_by( self::IDP_A, self::VICTIM );
		[ $code, $log ] = $this->sign_in( self::VICTIM );

		$this->assertSame( 400, $code, 'which IdP bound it is unknown, so an administrator fails closed' );
		$this->assertSame(
			[ [ 'event' => 'identity_refused', 'reason' => 'identity_mismatch', 'user_id' => 7, 'mode' => 'strict', 'detail' => 'idp_unrecorded', 'mismatch' => 'idp' ] ],
			self::events( $log, 'identity_refused' )
		);
		$this->assertSame( [], $this->writes() );
	}

	public function test_per_site_mode_records_the_signing_sites_idp_for_a_non_administrator_bound_before(): void {
		$this->per_site_network();
		$this->user( 8, 'author@corp.example', [ 'author' ] );
		write_binding( 8, name_id_hash( 'author@corp.example', self::EMAIL_FORMAT ), 'first_login' );

		$GLOBALS['__wp_current_blog'] = 2;
		$this->verified_by( self::IDP_B, 'author@corp.example' );
		$this->assertSame( 0, $this->sign_in( 'author@corp.example' )[0] );
		$this->assertSame( self::IDP_B, bound_idp( 8 ) );

		$GLOBALS['__wp_write_calls'] = [];
		$this->verified_by( self::IDP_A, 'author@corp.example' );
		$this->assertSame( 400, $this->sign_in( 'author@corp.example' )[0], 'from then on, scoped to B' );
		$this->assertSame( [], $this->writes() );
	}

	public function test_network_mode_records_the_idp_with_a_binding_from_before_and_signs_in(): void {
		$this->network_mode();
		$this->user( 7, self::VICTIM, [ 'administrator' ], true );
		write_binding( 7, name_id_hash( self::VICTIM, self::EMAIL_FORMAT ), 'operator' );

		$this->verified_by( self::IDP_A, self::VICTIM );
		$this->assertSame( 0, $this->sign_in( self::VICTIM )[0] );
		$this->assertSame( self::IDP_A, bound_idp( 7 ) );

		$GLOBALS['__wp_write_calls'] = [];
		$this->assertSame( 0, $this->sign_in( self::VICTIM )[0] );
		$this->assertSame( [], $this->writes(), 'no write once recorded' );
	}

	// --- network mode and single site: one IdP, unchanged ---------------------------

	public function test_network_mode_never_compares_the_idp(): void {
		$this->network_mode();
		$this->victim_bound_under_a();

		// The network's one IdP changed its entityId (an IdP migration).
		$this->verified_by( self::IDP_B, self::VICTIM );
		[ $code, $log ] = $this->sign_in( self::VICTIM );

		$this->assertSame( 0, $code, 'as 0.7.1: the NameID decides' );
		$this->assertSame( [], self::events( $log, 'identity_refused' ) );
		$this->assertSame( self::IDP_B, bound_idp( 7 ), 'the record follows the one IdP' );
		$this->assertFalse( idp_scoped() );

		// A different NameID is still refused, as 0.7.1.
		$this->verified_by( self::IDP_B, 'someone-else@corp.example' );
		$this->assertSame( 400, $this->sign_in( self::VICTIM )[0] );
	}

	public function test_single_site_is_not_idp_scoped(): void {
		$this->victim_bound_under_a();
		$this->verified_by( self::IDP_B, self::VICTIM );

		$this->assertFalse( idp_scoped() );
		$this->assertSame( 0, $this->sign_in( self::VICTIM )[0] );
	}

	// --- logout --------------------------------------------------------------------

	public function test_poc_a_soap_logout_signed_by_idp_b_ends_no_session_of_an_account_bound_under_idp_a(): void {
		$this->per_site_network();
		$this->victim_bound_under_a();

		$GLOBALS['__wp_current_blog'] = 2;
		[ $result, $log ] = $this->soap_logout_on( self::IDP_B, self::soap_logout_from( self::IDP_B, self::VICTIM ) );

		$this->assertSame( 200, $result[0], 'the answer for a NameID that names nobody: a LogoutResponse' );
		$this->assertStringContainsString( 'LogoutResponse', $result[1] );
		$this->assertCount( 2, $GLOBALS['__wp_sessions'][7], 'no session of the victim ends' );
		$this->assertSame( [], self::events( $log, 'slo_sessions_ended' ) );
	}

	public function test_a_soap_logout_signed_by_the_bound_idp_still_ends_every_session(): void {
		$this->per_site_network();
		$this->victim_bound_under_a();

		[ $result, $log ] = $this->soap_logout_on( self::IDP_A, self::soap_logout_from( self::IDP_A, self::VICTIM ) );

		$this->assertSame( 200, $result[0] );
		$this->assertSame( [], $GLOBALS['__wp_sessions'][7] );
		$this->assertSame( [ [ 'event' => 'slo_sessions_ended', 'user_id' => 7 ] ], self::events( $log, 'slo_sessions_ended' ) );
	}

	public function test_network_mode_soap_logout_is_unscoped_as_before(): void {
		$this->network_mode();
		$this->victim_bound_under_a();

		[ $result ] = $this->soap_logout_on( self::IDP_B, self::soap_logout_from( self::IDP_B, self::VICTIM ) );

		$this->assertSame( 200, $result[0] );
		$this->assertSame( [], $GLOBALS['__wp_sessions'][7], 'one IdP: the NameID decides, as 0.7.1' );
	}

	public function test_a_redirect_logout_verified_by_idp_b_ends_no_session_of_an_account_bound_under_idp_a(): void {
		$this->per_site_network();
		$this->victim_bound_under_a();
		// The victim's own browser, carrying a session that recorded this NameID.
		$GLOBALS['__wp_current_user_id']  = 7;
		$GLOBALS['__wp_session_token']    = 'tok-a';
		$GLOBALS['vip_sso_cookie_tokens'][ $GLOBALS['__wp_current_user_id'] ]['tok-a'] = true; // The cookie core validated for this request (RT-P-01).
		$GLOBALS['__wp_sessions'][7]['tok-a'] = [ 'vip_saml' => true, 'vip_saml_name_id' => self::VICTIM, 'vip_saml_name_id_format' => self::EMAIL_FORMAT ];
		$xml = '<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_r1" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><saml:Issuer>' . self::IDP_B . '</saml:Issuer><saml:NameID Format="' . self::EMAIL_FORMAT . '">' . self::VICTIM . '</saml:NameID></samlp:LogoutRequest>';

		$log = self::audit_log_of( function () use ( $xml ) {
			end_sessions_named_in( $this->verified_by( self::IDP_B, self::VICTIM, self::EMAIL_FORMAT, $xml ) );
		} );

		$this->assertCount( 2, $GLOBALS['__wp_sessions'][7], 'neither the index lookup nor this browser\'s own record ends it' );
		$this->assertArrayNotHasKey( '__wp_cookie_cleared', $GLOBALS );
		$this->assertSame( [], self::events( $log, 'slo_sessions_ended' ) );

		end_sessions_named_in( $this->verified_by( self::IDP_A, self::VICTIM, self::EMAIL_FORMAT, $xml ) );
		$this->assertSame( [], $GLOBALS['__wp_sessions'][7], 'the bound IdP ends them' );
	}

	// --- (red-team 0.9.2 C-02): which sessions a verified logout ends ----

	private const PW_ADMIN = 'superadmin@network.example';

	/** An account no SAML sign-in ever bound, with a password session and SAML sessions from sites 2, 3 and a pre-0.9.1 one. */
	private function unbound_super_admin(): WP_User {
		$user                        = $this->user( 9, self::PW_ADMIN, [ 'administrator' ], true );
		$GLOBALS['__wp_sessions'][9] = [
			'pw'       => [ 'login' => 1 ],
			'saml-2'   => [ 'vip_saml' => true, 'vip_saml_site' => 2 ],
			'saml-2b'  => [ 'vip_saml' => true, 'vip_saml_site' => 2 ],
			'saml-3'   => [ 'vip_saml' => true, 'vip_saml_site' => 3 ],
			'saml-old' => [ 'vip_saml' => true ],
		];

		return $user;
	}

	private static function redirect_logout_xml( string $idp, string $name_id ): string {
		return '<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_r88" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><saml:Issuer>' . $idp . '</saml:Issuer><saml:NameID Format="' . self::EMAIL_FORMAT . '">' . $name_id . '</saml:NameID></samlp:LogoutRequest>';
	}

	public function test_c02_soap_logout_from_a_site_idp_ends_only_that_sites_saml_sessions_of_an_unbound_account(): void {
		$this->per_site_network();
		$this->unbound_super_admin();
		$GLOBALS['__wp_current_blog'] = 2;

		[ $result, $log ] = $this->soap_logout_on( self::IDP_B, self::soap_logout_from( self::IDP_B, self::PW_ADMIN ) );

		$this->assertSame( 200, $result[0] );
		$this->assertSame( [ 'pw', 'saml-3', 'saml-old' ], array_keys( $GLOBALS['__wp_sessions'][9] ), 'the password session, site 3 and the unflagged one survive' );
		$this->assertSame(
			[ [ 'event' => 'slo_sessions_ended', 'user_id' => 9, 'scope' => 'site', 'count' => 2 ] ],
			self::events( $log, 'slo_sessions_ended' ),
			'count and user id only, no address'
		);
		$this->assertStringNotContainsString( self::PW_ADMIN, $log );
	}

	public function test_c02_soap_logout_leaves_a_password_only_account_alone_when_it_has_no_saml_session_on_the_site(): void {
		$this->per_site_network();
		$this->unbound_super_admin();
		$GLOBALS['__wp_current_blog'] = 4;

		[ , $log ] = $this->soap_logout_on( self::IDP_B, self::soap_logout_from( self::IDP_B, self::PW_ADMIN ) );

		$this->assertCount( 5, $GLOBALS['__wp_sessions'][9] );
		$this->assertSame( 0, self::events( $log, 'slo_sessions_ended' )[0]['count'] );
	}

	public function test_c02_redirect_logout_ends_only_that_sites_saml_sessions_of_an_unbound_account(): void {
		$this->per_site_network();
		$this->unbound_super_admin();
		$GLOBALS['__wp_current_blog'] = 2;
		// The Super Admin's own browser, on a password session.
		$GLOBALS['__wp_current_user_id'] = 9;
		$GLOBALS['__wp_session_token']   = 'pw';
		$GLOBALS['vip_sso_cookie_tokens'][ $GLOBALS['__wp_current_user_id'] ]['pw'] = true; // The cookie core validated for this request (RT-P-01).
		$xml                             = self::redirect_logout_xml( self::IDP_B, self::PW_ADMIN );

		$log = self::audit_log_of( function () use ( $xml ) {
			end_sessions_named_in( $this->verified_by( self::IDP_B, self::PW_ADMIN, self::EMAIL_FORMAT, $xml ) );
		} );

		$this->assertSame( [ 'pw', 'saml-3', 'saml-old' ], array_keys( $GLOBALS['__wp_sessions'][9] ) );
		$this->assertSame( 2, self::events( $log, 'slo_sessions_ended' )[0]['count'] );
		$this->assertArrayNotHasKey( '__wp_cookie_cleared', $GLOBALS, 'the surviving password session keeps its cookie' );
	}

	public function test_c02_redirect_logout_clears_the_cookie_of_a_saml_session_it_ended(): void {
		$this->per_site_network();
		$this->unbound_super_admin();
		$GLOBALS['__wp_current_blog']    = 2;
		$GLOBALS['__wp_current_user_id'] = 9;
		$GLOBALS['__wp_session_token']   = 'saml-2';
		$GLOBALS['vip_sso_cookie_tokens'][ $GLOBALS['__wp_current_user_id'] ]['saml-2'] = true; // The cookie core validated for this request (RT-P-01).
		$xml                             = self::redirect_logout_xml( self::IDP_B, self::PW_ADMIN );

		self::audit_log_of( function () use ( $xml ) {
			end_sessions_named_in( $this->verified_by( self::IDP_B, self::PW_ADMIN, self::EMAIL_FORMAT, $xml ) );
		} );

		$this->assertArrayNotHasKey( 'saml-2', $GLOBALS['__wp_sessions'][9] );
		$this->assertTrue( $GLOBALS['__wp_cookie_cleared'] );
	}

	public function test_c02_an_account_bound_under_the_verifying_idp_still_loses_every_session_by_soap_and_redirect(): void {
		$this->per_site_network();
		$this->victim_bound_under_a();

		[ , $log ] = $this->soap_logout_on( self::IDP_A, self::soap_logout_from( self::IDP_A, self::VICTIM ) );
		$this->assertSame( [], $GLOBALS['__wp_sessions'][7] );
		$this->assertSame( [ [ 'event' => 'slo_sessions_ended', 'user_id' => 7 ] ], self::events( $log, 'slo_sessions_ended' ), 'line unchanged' );

		$GLOBALS['__wp_sessions'][7] = [ 'pw' => [ 'login' => 1 ], 'saml' => [ 'vip_saml' => true, 'vip_saml_site' => 3 ] ];
		$xml                         = self::redirect_logout_xml( self::IDP_A, self::VICTIM );
		self::audit_log_of( function () use ( $xml ) {
			end_sessions_named_in( $this->verified_by( self::IDP_A, self::VICTIM, self::EMAIL_FORMAT, $xml ) );
		} );
		$this->assertSame( [], $GLOBALS['__wp_sessions'][7] );
	}

	public function test_c02_network_mode_and_single_site_logout_end_every_session_of_an_unbound_account(): void {
		foreach ( [ 'network', 'single' ] as $mode ) {
			$this->reset_state();
			'network' === $mode ? $this->network_mode() : null;
			$this->unbound_super_admin();
			$GLOBALS['__wp_current_blog'] = 2;

			[ , $log ] = $this->soap_logout_on( self::IDP_B, self::soap_logout_from( self::IDP_B, self::PW_ADMIN ) );

			$this->assertSame( [], $GLOBALS['__wp_sessions'][9], $mode );
			$this->assertSame( [ [ 'event' => 'slo_sessions_ended', 'user_id' => 9 ] ], self::events( $log, 'slo_sessions_ended' ), $mode );

			$GLOBALS['__wp_sessions'][9] = [ 'pw' => [ 'login' => 1 ], 'saml' => [ 'vip_saml' => true, 'vip_saml_site' => 3 ] ];
			$xml                         = self::redirect_logout_xml( self::IDP_B, self::PW_ADMIN );
			self::audit_log_of( function () use ( $xml ) {
				end_sessions_named_in( $this->verified_by( self::IDP_B, self::PW_ADMIN, self::EMAIL_FORMAT, $xml ) );
			} );
			$this->assertSame( [], $GLOBALS['__wp_sessions'][9], $mode . ' redirect' );
		}
	}

	public function test_c02_an_account_bound_under_another_idp_is_still_scoped_out_of_the_lookup(): void {
		$this->per_site_network();
		$this->victim_bound_under_a();
		$GLOBALS['__wp_current_blog'] = 2;

		$this->soap_logout_on( self::IDP_B, self::soap_logout_from( self::IDP_B, self::VICTIM ) );

		$this->assertCount( 2, $GLOBALS['__wp_sessions'][7] );
	}

	public function test_the_scoped_lookup_finds_the_account_bound_under_the_verifying_idp_when_two_share_a_name_id(): void {
		$this->per_site_network();
		$this->user( 20, 'a@corp.example' );
		$this->user( 21, 'b@other.example' );
		$hash = name_id_hash( 'opaque-1', self::PERSISTENT );
		write_binding( 20, $hash, 'first_login', false, self::IDP_A );
		write_binding( 21, $hash, 'first_login', false, self::IDP_B );
		$calls = $GLOBALS['__wp_get_users_calls'];

		$this->assertSame( 20, find_user_by_name_id( 'opaque-1', self::PERSISTENT, self::IDP_A )->ID );
		$this->assertSame( 21, find_user_by_name_id( 'opaque-1', self::PERSISTENT, self::IDP_B )->ID );
		$this->assertFalse( find_user_by_name_id( 'opaque-1', self::PERSISTENT, 'https://idp-c.example' ) );
		$this->assertFalse( find_user_by_name_id( 'opaque-1', self::PERSISTENT, 'HTTPS://IDP-A.CORP.EXAMPLE/realm' ), 'compared as bytes, not under a collation' );
		$this->assertSame( 4, $GLOBALS['__wp_get_users_calls'] - $calls, 'one query per lookup, as unscoped' );
		$this->assertSame( 0, $GLOBALS['__wp_meta_value_scans'] );
	}

	public function test_the_scoped_lookup_still_finds_a_binding_with_no_idp_recorded(): void {
		$this->per_site_network();
		$this->user( 20, 'a@corp.example' );
		write_binding( 20, name_id_hash( 'opaque-1', self::PERSISTENT ), 'first_login' );

		$this->assertSame( 20, find_user_by_name_id( 'opaque-1', self::PERSISTENT, self::IDP_B )->ID, 'a pre-0.8.0 binding is still signed out by its IdP' );
	}

	public function test_the_email_fallback_is_scoped_too(): void {
		$this->per_site_network();
		$this->user( 7, self::VICTIM, [ 'administrator' ] );
		// Bound under A with a persistent NameID: no email-format index row exists.
		write_binding( 7, name_id_hash( 'opaque-7', self::PERSISTENT ), 'operator', false, self::IDP_A );

		$this->assertFalse( find_user_by_name_id( self::VICTIM, self::EMAIL_FORMAT, self::IDP_B ) );

		// Through 0f8e73b the email fallback also found this account under IdP A and unscoped. It is bound to
		// another NameID, so its address is not its identity: red team 0.15.0 V-06 ends none of its sessions.
		$this->assertFalse( find_user_by_name_id( self::VICTIM, self::EMAIL_FORMAT, self::IDP_A ) );
		$this->assertFalse( find_user_by_name_id( self::VICTIM, self::EMAIL_FORMAT ) );
	}

	public function test_the_email_fallback_still_finds_an_account_bound_to_that_email_name_id_under_its_idp(): void {
		$this->per_site_network();
		$this->user( 7, self::VICTIM, [ 'administrator' ] );
		// Bound to the email NameID itself, with no index row (bound before the index existed).
		update_user_meta( 7, '_vip_saml_name_id_hash', name_id_hash( self::VICTIM, self::EMAIL_FORMAT ) );
		update_user_meta( 7, '_vip_saml_name_id_idp', self::IDP_A );

		$this->assertSame( 7, find_user_by_name_id( self::VICTIM, self::EMAIL_FORMAT, self::IDP_A )->ID );
		$this->assertFalse( find_user_by_name_id( self::VICTIM, self::EMAIL_FORMAT, self::IDP_B ), 'still scoped' );
	}

	// --- binding mode off ---------------------------------------------------------------

	public function test_with_binding_off_the_index_row_records_the_idp_it_follows(): void {
		$this->per_site_network();
		$GLOBALS['__vip_env']['WPVIP_SSO_IDENTITY_BINDING'] = 'off';
		$this->user( 8, 'author@corp.example', [ 'author' ] );
		$GLOBALS['vip_simple_saml_authenticating'] = true;
		$this->verified_by( self::IDP_B, 'author@corp.example' );

		self::audit_log_of( static function () {
			index_name_id( '', 0, 0, 8 );
		} );

		$this->assertSame( self::IDP_B, bound_idp( 8 ) );
		$this->assertFalse( find_user_by_name_id( 'author@corp.example', self::EMAIL_FORMAT, self::IDP_A ) );
	}

	// --- clearing ---------------------------------------------------------------------

	public function test_unbinding_and_replacing_clear_the_recorded_idp(): void {
		$this->per_site_network();
		$this->victim_bound_under_a();

		write_binding( 7, name_id_hash( self::VICTIM, self::EMAIL_FORMAT ), 'operator', true, self::IDP_B );
		$this->assertSame( self::IDP_B, bound_idp( 7 ), 'replace records the new IdP' );

		\WPVIP\SSO\Identity\clear_binding( 7 );
		$this->assertArrayNotHasKey( self::IDP_META, $GLOBALS['__wp_user_meta'][7] );
	}

	// --- preflight ---------------------------------------------------------------------

	public function test_preflight_warns_about_administrators_with_no_idp_recorded_in_per_site_mode(): void {
		$this->per_site_network();
		$this->user( 7, self::VICTIM, [ 'administrator' ] );
		$this->user( 8, 'admin2@corp.example', [ 'administrator' ] );
		write_binding( 7, name_id_hash( self::VICTIM, self::EMAIL_FORMAT ), 'operator' );
		write_binding( 8, name_id_hash( 'admin2@corp.example', self::EMAIL_FORMAT ), 'operator', false, self::IDP_A );

		$check = check_identity_binding( [] );

		$this->assertSame( 'warn', $check['status'] );
		$this->assertSame( 1, $check['detail']['idp_unrecorded_count'] );
		$this->assertStringContainsString( '1 administrator-level account(s) were bound before 0.8.0 and record no identity provider', $check['message'] );
		$this->assertStringContainsString( 'IDs: 7.', $check['message'] );
	}

	public function test_preflight_is_unchanged_in_network_mode(): void {
		$this->network_mode();
		$this->user( 7, self::VICTIM, [ 'administrator' ] );
		write_binding( 7, name_id_hash( self::VICTIM, self::EMAIL_FORMAT ), 'operator' );

		$check = check_identity_binding( [] );

		$this->assertSame( 'pass', $check['status'] );
		$this->assertArrayNotHasKey( 'idp_unrecorded_count', $check['detail'] );
	}

	/** Store one additional IdP (brand-b) for the current site, and forget what the registry memoized. */
	private function with_additional_idp(): string {
		VIP_SSO_Test_Idps::store( [ VIP_SSO_Test_Idps::entry( 'brand-b' ) ] );
		\WPVIP\SSO\Idps\reset_request_state();

		return VIP_SSO_Test_Idps::entity_id( 'brand-b' );
	}

	private function without_additional_idp(): void {
		unset( $GLOBALS['__wp_options']['vip_sso_idps'] );
		\WPVIP\SSO\Idps\reset_request_state();
	}

	/** Item 2 of the 0.18.0 fix batch: a second IdP on one config does not make an unrecorded binding "no IdP": it is the primary's. */
	public function test_preflight_does_not_warn_about_an_unrecorded_binding_when_a_second_idp_shares_the_config(): void {
		try {
			$this->with_additional_idp();
			$this->user( 7, self::VICTIM, [ 'administrator' ] );
			write_binding( 7, name_id_hash( self::VICTIM, self::EMAIL_FORMAT ), 'operator' );

			$check = check_identity_binding( [] );

			$this->assertArrayNotHasKey( 'idp_unrecorded_count', $check['detail'] );
			$this->assertStringNotContainsString( 'record no identity provider', $check['message'] );
			$this->assertSame( 0, $check['detail']['idp_unloaded_count'] );
		} finally {
			$this->without_additional_idp();
		}
	}

	/** The idp_unloaded_count path: accounts bound to an IdP this site no longer loads. */
	public function test_preflight_counts_and_names_administrators_bound_to_an_idp_that_is_not_loaded(): void {
		try {
			$loaded = $this->with_additional_idp();

			$this->user( 7, self::VICTIM, [ 'administrator' ] );
			$this->user( 8, 'admin2@corp.example', [ 'administrator' ] );
			$this->user( 9, 'admin3@corp.example', [ 'administrator' ] );
			$this->user( 10, 'admin4@corp.example', [ 'administrator' ] );
			write_binding( 7, name_id_hash( self::VICTIM, self::EMAIL_FORMAT ), 'operator', false, self::IDP_B ); // Not loaded.
			write_binding( 8, name_id_hash( 'admin2@corp.example', self::EMAIL_FORMAT ), 'operator', false, $loaded ); // Loaded additional IdP.
			write_binding( 9, name_id_hash( 'admin3@corp.example', self::EMAIL_FORMAT ), 'operator' ); // The primary's (none recorded).
			write_binding( 10, name_id_hash( 'admin4@corp.example', self::EMAIL_FORMAT ), 'operator', false, 'https://removed.example/entity' ); // Not loaded.

			$check = check_identity_binding( [] );

			$this->assertSame( 'warn', $check['status'] );
			$this->assertSame( 2, $check['detail']['idp_unloaded_count'] );
			$this->assertStringContainsString( '2 administrator-level account(s) are bound to an identity provider this site no longer loads', $check['message'] );
			$this->assertStringContainsString( 'IDs: 7, 10.', $check['message'] );
			$this->assertStringContainsString( 'wp vip-sso bind <user> --replace --next-sign-in --idp=<key>', $check['message'], 'Docs bug 4: without --idp the bind targets the primary.' );
			$this->assertMatchesRegularExpression( '/Loaded keys: primary, [a-z0-9-]+\./', $check['message'] );
			$this->assertStringNotContainsString( self::IDP_B, $check['message'], 'IDs only, never an entity ID' );
		} finally {
			$this->without_additional_idp();
		}
	}

	/** A rejected stored entry also turns the count on, and a site with no additional IdP at all adds nothing. */
	public function test_the_unloaded_count_is_reported_for_a_rejected_entry_and_absent_without_any_idp_list(): void {
		try {
			$this->user( 7, self::VICTIM, [ 'administrator' ] );
			write_binding( 7, name_id_hash( self::VICTIM, self::EMAIL_FORMAT ), 'operator' );

			$this->assertArrayNotHasKey( 'idp_unloaded_count', check_identity_binding( [] )['detail'], 'no list: the report is unchanged' );

			VIP_SSO_Test_Idps::store( [ array( 'key' => 'NOPE' ) ] );
			\WPVIP\SSO\Idps\reset_request_state();

			$this->assertSame( 0, check_identity_binding( [] )['detail']['idp_unloaded_count'] );
		} finally {
			$this->without_additional_idp();
		}
	}

	// --- CLI ---------------------------------------------------------------------------

	/** Run a CLI command; return what it printed and whether it ended in error(). */
	private function run_command( callable $command ): array {
		$GLOBALS['__wp_cli_output'] = [];
		$error                      = null;

		self::audit_log_of( function () use ( $command, &$error ) {
			try {
				$command();
			} catch ( WP_CLI_Recorder_Exit $e ) {
				$error = $e->getMessage();
			}
		} );

		return [ 'out' => $GLOBALS['__wp_cli_output'], 'error' => $error, 'text' => (string) json_encode( $GLOBALS['__wp_cli_output'] ) ];
	}

	public function test_cli_bind_records_this_sites_idp_and_says_so(): void {
		$this->per_site_network();
		$this->user( 12, 'admin@corp.example', [ 'administrator' ] );
		// The site's configured IdP, as upstream's instance builds it on this site.
		$this->verified_by( self::IDP_A, '' );

		$run = $this->run_command( static function () {
			( new \WPVIP\SSO\CLI() )->bind( [ '12' ], [ 'name-id' => 'admin@corp.example' ] );
		} );

		$this->assertNull( $run['error'] );
		$this->assertSame( self::IDP_A, bound_idp( 12 ) );
		$this->assertStringContainsString( 'Identity provider: https:\/\/idp-a.corp.example\/realm.', $run['text'] );

		// What the CLI recorded is what a sign-in through A checks.
		$this->verified_by( self::IDP_A, 'admin@corp.example' );
		$this->assertSame( 0, $this->sign_in( 'admin@corp.example' )[0] );
		$this->verified_by( self::IDP_B, 'admin@corp.example' );
		$this->assertSame( 400, $this->sign_in( 'admin@corp.example' )[0] );
	}

	public function test_cli_bind_next_sign_in_scopes_the_approval_to_this_sites_idp(): void {
		$this->per_site_network();
		$this->user( 12, 'admin@corp.example', [ 'administrator' ] );
		$this->verified_by( self::IDP_A, '' );

		$run = $this->run_command( static function () {
			( new \WPVIP\SSO\CLI() )->bind( [ '12' ], [ 'next-sign-in' => true ] );
		} );

		$this->assertNull( $run['error'] );
		$this->assertSame( self::IDP_A, $GLOBALS['__wp_user_meta'][12]['_vip_saml_bind_next_idp'] );

		$this->verified_by( self::IDP_B, 'admin@corp.example' );
		$this->assertSame( 400, $this->sign_in( 'admin@corp.example' )[0] );
		$this->verified_by( self::IDP_A, 'admin@corp.example' );
		$this->assertSame( 0, $this->sign_in( 'admin@corp.example' )[0] );
		$this->assertSame( self::IDP_A, bound_idp( 12 ) );
	}

	public function test_cli_bind_refuses_in_per_site_mode_when_the_site_has_no_idp(): void {
		$this->per_site_network();
		$this->user( 12, 'admin@corp.example', [ 'administrator' ] );

		foreach ( [ [ 'name-id' => 'admin@corp.example' ], [ 'next-sign-in' => true ] ] as $options ) {
			$run = $this->run_command( static function () use ( $options ) {
				( new \WPVIP\SSO\CLI() )->bind( [ '12' ], $options );
			} );

			$this->assertStringContainsString( 'no identity provider configured', (string) $run['error'] );
			$this->assertSame( 'none', stored_binding( 12 )['state'], 'nothing written' );
			$this->assertSame( 0, pending_approval( 12 ), 'no approval given' );
		}
	}

	/** Verify 0.18.0 r2 R2-02: a primary whose entity ID nothing can name still owns the accounts recorded under entity IDs nobody claims. */
	public function test_cli_bindings_idp_primary_includes_the_accounts_of_an_unnameable_primary(): void {
		$this->per_site_network();
		$this->user( 10, 'a1@corp.example', [ 'administrator' ] );
		$this->user( 11, 'a2@corp.example', [ 'administrator' ] );
		write_binding( 10, name_id_hash( 'a1@corp.example', self::EMAIL_FORMAT ), 'operator', false, 'https://filter-primary.corp.example/realm' );
		write_binding( 11, name_id_hash( 'a2@corp.example', self::EMAIL_FORMAT ), 'operator' );

		$run = $this->run_command( static function () {
			( new \WPVIP\SSO\CLI() )->bindings( [], [ 'status' => 'all', 'idp' => 'primary', 'format' => 'json' ] );
		} );

		$this->assertSame( [ 10, 11 ], array_map( 'intval', array_column( $run['out'][0][2], 'ID' ) ) );
	}

	public function test_cli_bindings_shows_the_bound_idp_and_unbind_clears_it(): void {
		$this->per_site_network();
		$this->user( 10, 'a1@corp.example', [ 'administrator' ] );
		$this->user( 11, 'a2@corp.example', [ 'administrator' ] );
		write_binding( 10, name_id_hash( 'a1@corp.example', self::EMAIL_FORMAT ), 'operator', false, 'https://user:secret@idp-a.corp.example/realm?tenant=x' );
		write_binding( 11, name_id_hash( 'a2@corp.example', self::EMAIL_FORMAT ), 'operator' );

		$run = $this->run_command( static function () {
			( new \WPVIP\SSO\CLI() )->bindings( [], [ 'status' => 'all', 'format' => 'json' ] );
		} );

		$rows = array_column( $run['out'][0][2], null, 'ID' );
		$this->assertSame( 'https://[redacted]', $rows[10]['entity_id'], 'userinfo never printed' );
		$this->assertSame( '-', $rows[11]['entity_id'], 'none recorded' );
		$this->assertSame( '-', $rows[11]['idp'], 'none recorded' );
		$this->assertSame( 'primary', $rows[10]['idp'], 'the key --idp filters by, not the entity ID' );
		$this->assertStringNotContainsString( 'secret', $run['text'] );

		$this->run_command( static function () {
			( new \WPVIP\SSO\CLI() )->unbind( [ '10' ], [ 'yes' => true ] );
		} );
		$this->assertSame( '', bound_idp( 10 ) );
	}
}
