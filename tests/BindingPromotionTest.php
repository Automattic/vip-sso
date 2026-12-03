<?php
/**
 * Red team 0.15.0 V-01: strict mode judges "administrator-level" on the roles
 * an account will hold after this sign-in's role mapping, not only on the
 * roles it holds before. The binding checks run at 8 and 19; role mapping
 * writes at 20. On 0f8e73b an unbound editor that the role map promotes left
 * the sign-in as an unbound administrator (transient NameID) or as an
 * administrator bound `first_login` with no operator bind (persistent NameID).
 *
 * PoC: reports/redteam-0.15.0-poc/chain/poc-01-promotion-past-binding-gate.php.
 */

use PHPUnit\Framework\TestCase;

use function WPVIP\SSO\Identity\reset_request_state;
use function WPVIP\SSO\Users\mapping_grants_admin;

class BindingPromotionTest extends TestCase {

	private const TRANSIENT  = 'urn:oasis:names:tc:SAML:2.0:nameid-format:transient';
	private const PERSISTENT = 'urn:oasis:names:tc:SAML:2.0:nameid-format:persistent';
	private const EMAIL      = 'editor@corp.example';
	private const KEY        = '_vip_saml_name_id_hash';

	private $saved_wpdb;

	protected function setUp(): void {
		$this->saved_wpdb = $GLOBALS['wpdb'] ?? null;
		$GLOBALS['wpdb']  = new VIP_SSO_Test_Store_Wpdb();
		$this->clear_env();
		$GLOBALS['__vip_env']         = [];
		$GLOBALS['__wp_filters']      = [];
		$GLOBALS['__wp_users']        = [];
		$GLOBALS['__wp_user_meta']    = [];
		$GLOBALS['__wp_is_multisite'] = false;
		$GLOBALS['__wp_write_calls']  = [];
		$GLOBALS['__wp_current_blog'] = 1;
		$GLOBALS['__wp_super_admins'] = [];
		reset_request_state();
	}

	protected function tearDown(): void {
		$this->clear_env();
		$GLOBALS['wpdb']              = $this->saved_wpdb;
		$GLOBALS['__wp_is_multisite'] = false;
		$GLOBALS['__wp_super_admins'] = [];
		$GLOBALS['__wp_filters']      = [];
		reset_request_state();
	}

	private function clear_env(): void {
		foreach ( [ 'VIP_SAML_IDENTITY_BINDING', 'VIP_SAML_ROLE_MAP', 'VIP_SAML_MANAGE_ROLES', 'VIP_SAML_SUBJECT_ATTRIBUTE', 'VIP_SAML_DEFAULT_ROLE' ] as $n ) {
			putenv( $n );
		}
	}

	/** The identity and role callbacks bootstrap() registers: support 6, email 7, binding 8/18/19, roles 20. */
	private function chain( bool $network = false ): void {
		$GLOBALS['__wp_filters'] = [];
		\WPVIP\SSO\bootstrap();
		$all                     = $GLOBALS['__wp_filters']['wpsimplesaml_match_user'] ?? [];
		$GLOBALS['__wp_filters'] = [
			'wpsimplesaml_match_user'   => array_intersect_key( $all, array_flip( [ 6, 7, 8, 18, 19, 20 ] ) ),
			'wpsimplesaml_manage_roles' => [ 20 => [ 'WPVIP\\SSO\\Users\\manage_roles' ] ],
			'wpsimplesaml_map_role'     => [ 20 => [ 'WPVIP\\SSO\\Users\\map_roles' ] ],
		];

		if ( $network ) {
			$GLOBALS['__wp_is_multisite'] = true;
			add_filter( 'wpsimplesaml_network_activated', '__return_true' );
		}
	}

	private function editor(): WP_User {
		$u             = new WP_User( 7, self::EMAIL );
		$u->roles      = [ 'editor' ];
		$u->user_login = 'login7';
		$GLOBALS['__wp_users'][ self::EMAIL ] = $u;
		$GLOBALS['__wp_user_meta'][7][ \WPVIP\SSO\Store\capabilities_key( 1 ) ] = [ 'editor' => true ];
		return $u;
	}

	private function sign_in( string $value, string $format, array $attributes ) {
		reset_request_state();
		$GLOBALS['__saml_instance'] = new class( $value, $format, $attributes ) {
			public function __construct( private $v, private $f, private $a ) {}
			public function getNameId() { return $this->v; }
			public function getNameIdFormat() { return $this->f; }
			public function getAttributes() { return $this->a; }
			public function getSettings() { return null; }
		};

		try {
			apply_filters( 'wpsimplesaml_match_user', null, self::EMAIL, $attributes, $value );
		} catch ( RuntimeException $e ) {
			return $e;
		}

		return null;
	}

	private function binding(): ?array {
		$rows = $GLOBALS['__wp_user_meta'][7][ self::KEY ] ?? null;
		return null === $rows ? null : (array) $rows;
	}

	private function attrs(): array {
		return [ 'email' => [ self::EMAIL ], 'groups' => [ 'wp-admins' ] ];
	}

	// (a) transient NameID, no subject attribute: refused, roles unchanged, nothing written.
	public function test_strict_transient_name_id_promoted_editor_is_refused(): void {
		putenv( 'VIP_SAML_ROLE_MAP={"wp-admins":"administrator"}' );
		$this->chain();
		$u = $this->editor();

		$error = $this->sign_in( 'tmp-8f3a', self::TRANSIENT, $this->attrs() );

		$this->assertInstanceOf( RuntimeException::class, $error, 'refused identity_unbindable/transient' );
		$this->assertSame( 400, $error->getCode() );
		$this->assertSame( [ 'editor' ], $u->roles, 'no role written' );
		$this->assertNull( $this->binding() );
	}

	// (b) persistent NameID: refused unbound_privileged, no binding row, roles unchanged.
	public function test_strict_persistent_name_id_promoted_editor_is_refused_and_not_bound(): void {
		putenv( 'VIP_SAML_ROLE_MAP={"wp-admins":"administrator"}' );
		$this->chain();
		$u = $this->editor();

		$error = $this->sign_in( 'p-1234', self::PERSISTENT, $this->attrs() );

		$this->assertInstanceOf( RuntimeException::class, $error );
		$this->assertSame( [ 'editor' ], $u->roles );
		$this->assertNull( $this->binding(), 'no first_login binding without an operator' );
	}

	// (c) network mode: a Super Admin grant is administrator-level.
	public function test_strict_network_mode_super_admin_grant_is_refused(): void {
		putenv( 'VIP_SAML_ROLE_MAP={"wp-admins":{"network":["superadmin"]}}' );
		$this->chain( true );
		$u = $this->editor();

		$error = $this->sign_in( 'p-1234', self::PERSISTENT, $this->attrs() );

		$this->assertInstanceOf( RuntimeException::class, $error );
		$this->assertFalse( is_super_admin( 7 ), 'Super Admin not granted' );
		$this->assertNull( $this->binding() );
	}

	public function test_strict_network_mode_per_site_administrator_grant_is_refused(): void {
		putenv( 'VIP_SAML_ROLE_MAP={"wp-admins":{"sites":{"2":["administrator"]}}}' );
		$this->chain( true );
		$u = $this->editor();

		$error = $this->sign_in( 'tmp-1', self::TRANSIENT, $this->attrs() );

		$this->assertInstanceOf( RuntimeException::class, $error );
		$this->assertSame( [], $u->roles_on( 2 ) );
		$this->assertNull( $this->binding() );
	}

	// (d) controls: an already-bound editor is promoted as today; an unmapped sign-in binds as today.
	public function test_an_already_bound_editor_promoted_by_the_map_still_signs_in(): void {
		$this->chain();
		$u = $this->editor();

		$this->assertNull( $this->sign_in( 'p-1234', self::PERSISTENT, [ 'email' => [ self::EMAIL ], 'groups' => [ 'other' ] ] ), 'first sign-in binds first_login' );
		$this->assertNotNull( $this->binding() );

		putenv( 'VIP_SAML_ROLE_MAP={"wp-admins":"administrator"}' );
		$error = $this->sign_in( 'p-1234', self::PERSISTENT, $this->attrs() );

		$this->assertNull( $error, 'bound to this NameID: passes' );
		$this->assertContains( 'administrator', $u->roles );
	}

	public function test_first_login_mode_still_binds_a_promoted_persistent_editor(): void {
		putenv( 'VIP_SAML_IDENTITY_BINDING=first-login' );
		putenv( 'VIP_SAML_ROLE_MAP={"wp-admins":"administrator"}' );
		$this->chain();
		$u = $this->editor();

		$this->assertNull( $this->sign_in( 'p-1234', self::PERSISTENT, $this->attrs() ) );
		$this->assertContains( 'administrator', $u->roles );
		$this->assertNotNull( $this->binding() );
	}

	public function test_a_map_that_grants_no_admin_role_binds_as_before(): void {
		putenv( 'VIP_SAML_ROLE_MAP={"wp-admins":"author"}' );
		$this->chain();
		$u = $this->editor();

		$this->assertNull( $this->sign_in( 'p-1234', self::PERSISTENT, $this->attrs() ) );
		$this->assertSame( [ 'author' ], $u->roles );
		$this->assertNotNull( $this->binding() );
	}

	// The predicate mirrors apply_mapped_roles() branch by branch, writing nothing.
	public function test_mapping_grants_admin_reads_every_shape_and_writes_nothing(): void {
		$u = $this->editor();

		$cases = [
			// [ role map, network mode, expected ]
			[ '{"wp-admins":"administrator"}', false, true ],
			[ '{"wp-admins":"author"}', false, false ],
			[ '{"wp-admins":["superadmin"]}', false, false ], // superadmin is not granted outside network mode
			[ '{"wp-admins":{"network":["administrator"]}}', false, true ],
			[ '{"wp-admins":{"foo":"administrator"}}', false, false ], // unrecognized: changes nothing
			[ '{"wp-admins":{"network":["superadmin"]}}', true, true ],
			[ '{"wp-admins":{"network":["editor"]}}', true, false ],
			[ '{"wp-admins":{"sites":{"3":["administrator"]}}}', true, true ],
			[ '{"wp-admins":{"network":["administrator"],"sites":{"3":["editor"]}}}', true, false ], // sites wins
		];

		foreach ( $cases as [ $map, $network, $expected ] ) {
			putenv( 'VIP_SAML_ROLE_MAP=' . $map );
			$this->chain( $network );
			$this->assertSame( $expected, mapping_grants_admin( $u, $this->attrs() ), $map . ( $network ? ' (network)' : '' ) );
			$GLOBALS['__wp_is_multisite'] = false;
		}

		$this->assertSame( 0, $u->writes, 'no role written' );
		$this->assertFalse( is_super_admin( 7 ) );

		putenv( 'VIP_SAML_ROLE_MAP' );
		putenv( 'VIP_SAML_MANAGE_ROLES=false' );
		$this->chain();
		$this->assertFalse( mapping_grants_admin( $u, $this->attrs() ), 'role management off: nothing would be written' );
	}
}
