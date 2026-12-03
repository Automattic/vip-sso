<?php
/**
 * PA-vip-sso-184, G2 (plan 0.15.0 section 3.7, decision D3): a sign-in whose
 * IdP dropped the group list for overage (Entra, more than 150 groups, sends
 * `http://schemas.microsoft.com/claims/groups.link` and no groups claim) is
 * refused, not demoted to the default role. Uniform 400, audit
 * `sign_in_response_refused` / `group_overage`, no role change, no account,
 * no session.
 *
 * Every test here fails on af8d148, where the callback does not exist.
 * Attribute names and addresses are literals; no network, no real IdP.
 */

use PHPUnit\Framework\TestCase;

use function WPVIP\SSO\Users\reapply_roles_on_login;
use function WPVIP\SSO\Users\refuse_group_overage;

class GroupOverageTest extends TestCase {

	private const LINK  = 'http://schemas.microsoft.com/claims/groups.link';
	private const ROLE  = 'http://schemas.microsoft.com/ws/2008/06/identity/claims/role';
	private const GROUP = 'http://schemas.microsoft.com/ws/2008/06/identity/claims/groups';

	private string $log = '';

	/** @var string|false */
	private $previous_log = false;

	protected function setUp(): void {
		$this->log          = (string) tempnam( sys_get_temp_dir(), 'vip-sso-overage' );
		$this->previous_log = ini_set( 'error_log', $this->log );
		$this->reset_state();
	}

	protected function tearDown(): void {
		$this->reset_state();
		ini_set( 'error_log', (string) $this->previous_log );
		unlink( $this->log );
	}

	private function reset_state(): void {
		foreach ( [ 'VIP_SAML_ROLE_ATTRIBUTE', 'VIP_SAML_MANAGE_ROLES', 'VIP_SAML_ROLE_MAP' ] as $name ) {
			putenv( $name );
			unset( $_ENV[ $name ] );
		}

		$GLOBALS['__vip_env']              = [];
		$GLOBALS['__wp_filters']           = [];
		$GLOBALS['__wp_options']           = [];
		$GLOBALS['__wp_users']             = [];
		$GLOBALS['__wp_user_meta']         = [];
		$GLOBALS['__wp_write_calls']       = [];
		$GLOBALS['__wp_update_user_calls'] = [];
		$GLOBALS['__wp_is_multisite']      = false;
		$GLOBALS['__saml_instance']        = false;

		\WPVIP\SSO\Identity\reset_request_state();
	}

	/** An existing account the chain would otherwise re-role. */
	private function account(): WP_User {
		$user               = new WP_User( 7, 'ada@example.com' );
		$user->user_login   = 'ada.l';
		$user->display_name = 'ada@example.com';

		$GLOBALS['__wp_users']['ada@example.com']    = $user;
		$GLOBALS['__wp_user_meta'][7]['first_name'] = '';
		$GLOBALS['__wp_user_meta'][7]['last_name']  = '';

		return $user;
	}

	private function manage_roles(): void {
		add_filter( 'wpsimplesaml_manage_roles', '__return_true' );
		add_filter( 'wpsimplesaml_map_role', fn() => [ 'administrator' ] );
	}

	/** Audit lines written since setUp, decoded. */
	private function audit(): array {
		preg_match_all( '/vip-sso audit (\{.*\})$/m', (string) file_get_contents( $this->log ), $m );

		return array_map( fn( $line ) => json_decode( $line, true ), $m[1] );
	}

	/** Run the callback as the chain does; the harness wp_die() throws, so catch the refusal. */
	private function refused( $user, array $attributes ): ?RuntimeException {
		try {
			refuse_group_overage( $user, 'ada@example.com', $attributes, 'ada@example.com' );
		} catch ( RuntimeException $e ) {
			return $e;
		}

		return null;
	}

	// --- the refusal ------------------------------------------------------

	public function test_overage_with_no_groups_claim_is_refused_with_the_uniform_400_and_one_audit_line(): void {
		$this->manage_roles();

		$e = $this->refused( $this->account(), [ self::LINK => [ 'https://graph.example/getMemberObjects' ] ] );

		$this->assertNotNull( $e, 'the sign-in must be refused' );
		$this->assertSame( 400, $e->getCode() );
		$this->assertSame( \WPVIP\SSO\Security\refused_sign_in_message(), $e->getMessage(), 'the same message every refusal shows' );
		$this->assertSame( [ [ 'event' => 'sign_in_response_refused', 'reason' => 'group_overage' ] ], $this->audit() );
	}

	public function test_a_refused_overage_changes_no_role_and_resolves_no_account(): void {
		$this->manage_roles();
		$user = $this->account();

		$this->assertNotNull( $this->refused( $user, [ self::LINK => [ 'x' ] ] ) );

		$this->assertTrue( \WPVIP\SSO\Identity\sign_in_refused(), 'the writers see a refused sign-in' );
		$this->assertNull( \WPVIP\SSO\Identity\resolved_account(), 'no account is let through' );

		// The role writer at priority 20, run as the chain runs it after a refusal that came back.
		reapply_roles_on_login( $user, $user->user_email, [ self::LINK => [ 'x' ] ], 'ada@example.com' );

		$this->assertSame( [], $user->roles_on( 1 ), 'no role' );
		$this->assertSame( 0, $user->writes, 'no role write' );
		$this->assertSame( [], $GLOBALS['__wp_write_calls'], 'no write of any kind' );
	}

	public function test_a_new_user_with_overage_is_refused_before_any_account_exists(): void {
		$this->manage_roles();

		$e = $this->refused( null, [ self::LINK => [ 'x' ] ] );

		$this->assertNotNull( $e );
		$this->assertSame( 400, $e->getCode() );
		$this->assertSame( [], $GLOBALS['__wp_users'], 'nothing was created' );
	}

	public function test_the_overage_value_is_never_logged(): void {
		$this->manage_roles();

		$this->refused( $this->account(), [ self::LINK => [ 'https://graph.example/secret-looking-path' ] ] );

		$this->assertStringNotContainsString( 'secret-looking-path', (string) file_get_contents( $this->log ) );
	}

	// --- when it does nothing ---------------------------------------------

	public function test_a_response_with_the_groups_claim_wins_over_the_overage_claim(): void {
		$this->manage_roles();
		$user = $this->account();

		$this->assertNull( $this->refused( $user, [ self::LINK => [ 'x' ], 'groups' => [ 'g1' ] ] ) );
		$this->assertSame( $user, refuse_group_overage( $user, '', [ self::LINK => [ 'x' ], 'groups' => [ 'g1' ] ] ) );
		$this->assertSame( [], $this->audit() );
	}

	public function test_an_explicit_empty_group_list_is_still_the_group_attribute(): void {
		$this->manage_roles();

		$this->assertNull( $this->refused( $this->account(), [ self::LINK => [ 'x' ], 'groups' => [] ] ) );
	}

	/**
	 * Through 0f8e73b this list also held the app-role claim (self::ROLE), which
	 * pinned the hole red team 0.15.0 V-03 found: an app-role claim is not a
	 * group list, so it no longer prevents the overage refusal unless the
	 * operator named it (test_an_operator_named_group_attribute_that_is_present_prevents_the_refusal).
	 */
	public function test_a_group_list_alias_the_response_carries_counts_as_the_group_attribute(): void {
		$this->manage_roles();

		foreach ( [ 'groups', self::GROUP, 'urn:oid:1.3.6.1.4.1.5923.1.5.1.1', 'memberOf' ] as $alias ) {
			$this->assertNull( $this->refused( $this->account(), [ self::LINK => [ 'x' ], $alias => [ 'v' ] ] ), $alias );
		}
	}

	/** Red team 0.15.0 V-03: overage plus an app-role claim, no role attribute named. */
	public function test_an_app_role_claim_does_not_stand_in_for_the_dropped_group_list(): void {
		$this->manage_roles();

		foreach ( [ self::ROLE, 'Role', 'urn:oid:1.3.6.1.4.1.5923.1.1.1.7' ] as $alias ) {
			$e = $this->refused( $this->account(), [ self::LINK => [ 'x' ], $alias => [ 'Reader' ] ] );

			$this->assertNotNull( $e, $alias . ' is not a group list' );
			$this->assertSame( 400, $e->getCode() );
		}

		$this->assertSame( array_fill( 0, 3, [ 'event' => 'sign_in_response_refused', 'reason' => 'group_overage' ] ), $this->audit() );
	}

	public function test_network_mode_overage_with_an_app_role_claim_keeps_super_admin(): void {
		$GLOBALS['__wp_is_multisite']    = true;
		$GLOBALS['__wp_super_admins'][7] = true;
		add_filter( 'wpsimplesaml_network_activated', '__return_true' );
		add_filter( 'wpsimplesaml_manage_roles', '__return_true' );
		putenv( 'VIP_SAML_ROLE_MAP={"00000000-0000-0000-0000-00000000a11d":{"network":["superadmin"]}}' );
		add_filter( 'wpsimplesaml_map_role', 'WPVIP\\SSO\\Users\\map_roles', 20, 4 );
		$user       = $this->account();
		$attributes = [ self::LINK => [ 'x' ], self::ROLE => [ 'Reader' ] ];

		$this->assertNotNull( $this->refused( $user, $attributes ), 'refused before role application at 20' );
		$this->assertTrue( is_super_admin( 7 ) );

		unset( $GLOBALS['__wp_super_admins'][7] );
	}

	public function test_a_user_with_no_groups_and_no_overage_claim_is_not_refused(): void {
		$this->manage_roles();

		$this->assertNull( $this->refused( $this->account(), [ 'email' => [ 'ada@example.com' ] ] ), 'Entra omits groups for a user with none: default role, as before' );
		$this->assertSame( [], $this->audit() );
	}

	public function test_with_role_management_off_the_overage_claim_changes_nothing(): void {
		// No wpsimplesaml_manage_roles filter and no role map: nothing is managed.
		$this->assertNull( $this->refused( $this->account(), [ self::LINK => [ 'x' ] ] ) );
		$this->assertSame( [], $this->audit() );
	}

	public function test_an_empty_attribute_set_is_ignored(): void {
		$this->manage_roles();

		$this->assertNull( $this->refused( $this->account(), [] ) );
	}

	// --- the operator's group attribute -------------------------------------

	public function test_an_operator_named_group_attribute_that_is_present_prevents_the_refusal(): void {
		$this->manage_roles();
		putenv( 'VIP_SAML_ROLE_ATTRIBUTE=' . self::ROLE );

		$this->assertNull( $this->refused( $this->account(), [ self::LINK => [ 'x' ], self::ROLE => [ 'admin' ] ] ), 'app roles configured: groups.link alone is no overage' );
	}

	public function test_an_operator_named_group_attribute_that_is_absent_is_refused_with_overage(): void {
		$this->manage_roles();
		putenv( 'VIP_SAML_ROLE_ATTRIBUTE=custom-groups' );

		$e = $this->refused( $this->account(), [ self::LINK => [ 'x' ], 'groups' => [ 'g1' ] ] );

		$this->assertNotNull( $e, 'the named attribute is the group attribute; an alias is not a second choice' );
	}

	// --- the filter -----------------------------------------------------------

	public function test_the_filter_adds_another_overage_attribute(): void {
		$this->manage_roles();
		add_filter( 'vip_sso_group_overage_attributes', fn( $names ) => array_merge( $names, [ 'custom-overage' ] ) );

		$this->assertNotNull( $this->refused( $this->account(), [ 'custom-overage' => [ '1' ] ] ) );
		$this->assertNotNull( $this->refused( $this->account(), [ self::LINK => [ '1' ] ] ), 'the default stays' );
	}

	public function test_a_filter_that_returns_junk_falls_back_to_the_default_list(): void {
		$this->manage_roles();
		add_filter( 'vip_sso_group_overage_attributes', fn() => 'not-a-list' );

		$this->assertNotNull( $this->refused( $this->account(), [ self::LINK => [ '1' ] ] ) );
	}

	// --- registration ---------------------------------------------------------

	public function test_it_runs_after_binding_early_and_before_the_deferred_binding_write_and_role_application(): void {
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

		$at = null;

		foreach ( $registered as $priority => $callbacks ) {
			if ( in_array( 'WPVIP\\SSO\\Users\\refuse_group_overage', $callbacks, true ) ) {
				$at = $priority;
			}
		}

		$this->assertSame( 9, $at );
		$this->assertContains( 'WPVIP\\SSO\\Identity\\enforce_binding_early', $registered[8] );
		$this->assertContains( 'WPVIP\\SSO\\Identity\\enforce_binding', $registered[19] );
		$this->assertContains( 'WPVIP\\SSO\\Users\\reapply_roles_on_login', $registered[20] );
	}
}
