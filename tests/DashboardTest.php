<?php

use PHPUnit\Framework\TestCase;

use function WPVIP\SSO\env;
use function WPVIP\SSO\env_source;
use function WPVIP\SSO\value_source;
use function WPVIP\SSO\Dashboard\config_source;
use function WPVIP\SSO\Dashboard\mapped_roles;
use function WPVIP\SSO\Dashboard\refresh;
use function WPVIP\SSO\Dashboard\schedule;
use function WPVIP\SSO\Dashboard\snapshot;
use function WPVIP\SSO\Dashboard\status;
use function WPVIP\SSO\Dashboard\store_snapshot;
use function WPVIP\SSO\Dashboard\supplies;
use function WPVIP\SSO\Dashboard\supplies_idp;
use function WPVIP\SSO\Dashboard\roles_index;
use function WPVIP\SSO\Users\map_roles;

use const WPVIP\SSO\Dashboard\CRON_HOOK;
use const WPVIP\SSO\Dashboard\ROLES_OPTION;
use const WPVIP\SSO\Dashboard\SNAPSHOT_OPTION;

/**
 * The VIP Dashboard config source (src/dashboard.php).
 *
 * The three properties worth protecting with tests are the three the module's
 * header promises: it never opens a socket on a login path, it never issues a
 * mutation, and it sits below env/constants but above the settings screens.
 */
class DashboardTest extends TestCase {

	protected function setUp(): void {
		$GLOBALS['__wp_options']         = [];
		$GLOBALS['__wp_site_options']    = [];
		$GLOBALS['__wp_filters']         = [];
		$GLOBALS['__wp_http_responses']  = [];
		$GLOBALS['__wp_http_requests']   = [];
		$GLOBALS['__wp_cron']            = [];
		$GLOBALS['__wp_is_multisite']    = false;

		foreach ( [ 'SYNC', 'TOKEN', 'ORG_ID', 'APP_ID', 'IDP_ID', 'ROLE_MAP', 'ROLE_SOURCE', 'API_URL' ] as $key ) {
			putenv( 'VIP_SAML_DASHBOARD_' . $key );
			unset( $_ENV[ 'VIP_SAML_DASHBOARD_' . $key ] );
		}

		putenv( 'VIP_SAML_KILL_SWITCH' );
		putenv( 'VIP_SAML_IDP_ENTITY_ID' );
		putenv( 'VIP_SAML_IDP_SSO_URL' );
		putenv( 'VIP_SAML_IDP_CERT' );
		unset( $_ENV['VIP_SAML_KILL_SWITCH'], $_ENV['VIP_SAML_IDP_ENTITY_ID'] );
	}

	protected function tearDown(): void {
		$this->setUp();
	}

	/** Turn on syncing with the minimum viable configuration. */
	private function enable(): void {
		putenv( 'VIP_SAML_DASHBOARD_SYNC=true' );
		putenv( 'VIP_SAML_DASHBOARD_TOKEN=secret-token-value' );
		putenv( 'VIP_SAML_DASHBOARD_ORG_ID=42' );
	}

	private function queue_json( array $data, int $code = 200 ): void {
		$GLOBALS['__wp_http_responses'][] = [ 'code' => $code, 'body' => json_encode( $data ) ];
	}

	private function idp_response( array $overrides = [] ): array {
		return [
			'data' => [
				'organization' => array_merge( [
					'id'                => 42,
					'name'              => 'Example Org',
					'enforceSSOAccess'  => true,
					'identityProviders' => [
						'nodes' => [
							[
								'id'                   => 7,
								'displayName'          => 'Okta',
								'slug'                 => 'okta',
								'provider'             => 'saml',
								'entryPoint'           => 'https://idp.example.com/sso',
								'issuer'               => 'https://idp.example.com/entity',
								'certificate'          => 'CERT-ONE',
								'secondaryCertificate' => 'CERT-TWO',
								'active'               => true,
							],
						],
					],
				], $overrides ),
			],
		];
	}

	private function roles_response( array $nodes, $cursor = null ): array {
		return [
			'data' => [
				'organization' => [
					'users' => [
						'total'      => count( $nodes ),
						'nextCursor' => $cursor,
						'nodes'      => $nodes,
					],
				],
			],
		];
	}

	private function user_node( string $email, array $org_roles = [], array $app_roles = [] ): array {
		return [
			'emailAddress'      => $email,
			'organizationRoles' => [ 'nodes' => array_map( fn( $r ) => [ 'roleId' => $r ], $org_roles ) ],
			'applicationRoles'  => [ 'nodes' => $app_roles ],
		];
	}

	// --- Rule 3: precedence ------------------------------------------------

	public function test_inert_with_no_snapshot(): void {
		$this->assertNull( config_source( null, 'VIP_SAML_IDP_ENTITY_ID' ) );
		$this->assertSame( [], mapped_roles( [], [], 0, null ) );
	}

	public function test_supplies_idp_values_from_the_snapshot(): void {
		store_snapshot( [ 'idp' => [
			'idp_entity_id' => 'https://idp.example.com/entity',
			'idp_sso_url'   => 'https://idp.example.com/sso',
			'idp_cert'      => 'CERT-ONE',
			'force'         => true,
		] ] );

		$this->assertSame( 'https://idp.example.com/entity', config_source( null, 'VIP_SAML_IDP_ENTITY_ID' ) );
		$this->assertSame( 'https://idp.example.com/sso', config_source( null, 'VIP_SAML_IDP_SSO_URL' ) );
		$this->assertSame( 'CERT-ONE', config_source( null, 'VIP_SAML_IDP_CERT' ) );
		$this->assertTrue( config_source( null, 'VIP_SAML_FORCE' ) );
	}

	public function test_env_wins_over_the_dashboard(): void {
		store_snapshot( [ 'idp' => [ 'idp_entity_id' => 'from-dashboard' ] ] );
		add_filter( 'vip_simple_saml_config_source', 'WPVIP\\SSO\\Dashboard\\config_source', 10 );

		$this->assertSame( 'from-dashboard', env( 'VIP_SAML_IDP_ENTITY_ID' ) );

		putenv( 'VIP_SAML_IDP_ENTITY_ID=from-env' );

		$this->assertSame( 'from-env', env( 'VIP_SAML_IDP_ENTITY_ID' ) );
	}

	public function test_dashboard_wins_over_the_settings_screen_default(): void {
		store_snapshot( [ 'idp' => [ 'idp_entity_id' => 'from-dashboard' ] ] );
		add_filter( 'vip_simple_saml_config_source', 'WPVIP\\SSO\\Dashboard\\config_source', 10 );

		// The UI layer reaches env() as the $default argument.
		$this->assertSame( 'from-dashboard', env( 'VIP_SAML_IDP_ENTITY_ID', 'from-settings-screen' ) );
	}

	// --- Naming the snapshot as the source (PA-vip-sso-029) -----------------

	private function store_idp_snapshot(): void {
		store_snapshot( [ 'idp' => [
			'idp_entity_id' => 'https://idp.example.com/entity',
			'idp_sso_url'   => 'https://idp.example.com/sso',
			'idp_cert'      => 'CERT-ONE',
			'force'         => true,
		] ] );
		add_filter( 'vip_simple_saml_config_source', 'WPVIP\\SSO\\Dashboard\\config_source', 10, 2 );
	}

	public function test_a_snapshot_value_is_named_as_such_while_env_source_stays_null(): void {
		$this->store_idp_snapshot();

		$this->assertTrue( supplies( 'VIP_SAML_IDP_CERT' ) );
		$this->assertNull( env_source( 'VIP_SAML_IDP_CERT' ), 'callers read null as not pinned in code or the environment' );
		$this->assertSame( 'VIP Dashboard snapshot', value_source( 'VIP_SAML_IDP_CERT' ) );
		$this->assertSame( 'VIP Dashboard snapshot', value_source( 'VIP_SAML_FORCE' ) );
	}

	public function test_the_snapshot_is_named_while_the_sync_is_off(): void {
		$this->store_idp_snapshot();

		$this->assertFalse( \WPVIP\SSO\Dashboard\is_enabled(), 'fixture: sync is off' );
		$this->assertSame( 'VIP Dashboard snapshot', value_source( 'VIP_SAML_IDP_ENTITY_ID' ) );
	}

	public function test_code_and_the_environment_are_named_ahead_of_the_snapshot(): void {
		$this->store_idp_snapshot();
		putenv( 'VIP_SAML_IDP_ENTITY_ID=from-env' );

		$this->assertFalse( supplies( 'VIP_SAML_IDP_ENTITY_ID' ) );
		$this->assertSame( 'VIP_SAML_IDP_ENTITY_ID', value_source( 'VIP_SAML_IDP_ENTITY_ID' ) );
	}

	public function test_a_setting_the_snapshot_does_not_supply_has_no_source(): void {
		$this->store_idp_snapshot();

		$this->assertFalse( supplies( 'VIP_SAML_ROLE_MAP' ) );
		$this->assertNull( value_source( 'VIP_SAML_ROLE_MAP' ) );
		$this->assertNull( value_source( 'VIP_SAML_IDP_CERT_NEW' ), 'declared, but this snapshot has no value' );
	}

	public function test_nothing_is_named_without_a_snapshot_or_while_the_kill_switch_is_on(): void {
		add_filter( 'vip_simple_saml_config_source', 'WPVIP\\SSO\\Dashboard\\config_source', 10, 2 );

		$this->assertNull( value_source( 'VIP_SAML_IDP_CERT' ), 'no snapshot' );

		$this->store_idp_snapshot();
		putenv( 'VIP_SAML_KILL_SWITCH=true' );

		$this->assertNull( value_source( 'VIP_SAML_IDP_CERT' ), 'kill switch' );
	}

	public function test_the_snapshot_supplies_the_idp_only_when_it_is_complete_and_the_snapshot_is_the_source(): void {
		$this->assertFalse( supplies_idp(), 'nothing stored' );

		$this->store_idp_snapshot();
		$this->assertTrue( supplies_idp() );

		putenv( 'VIP_SAML_IDP_ENTITY_ID=from-env' );
		$this->assertTrue( supplies_idp(), 'the snapshot still supplies the other two' );

		putenv( 'VIP_SAML_IDP_SSO_URL=from-env' );
		putenv( 'VIP_SAML_IDP_CERT=from-env' );
		$this->assertFalse( supplies_idp(), 'code or the environment supplies all three' );

		foreach ( [ 'ENTITY_ID', 'SSO_URL', 'CERT' ] as $key ) {
			putenv( 'VIP_SAML_IDP_' . $key );
		}

		store_snapshot( [ 'idp' => [ 'idp_entity_id' => 'x', 'idp_sso_url' => 'https://idp.example.com/sso' ] ] );
		$this->assertFalse( supplies_idp(), 'no certificate, so pasted metadata is still what is used' );
	}

	public function test_force_is_sourced_only_when_the_organization_enforces_sso(): void {
		// enforceSSOAccess=false is the absence of a policy about wp-admin,
		// not an instruction to un-force SSO an administrator switched on.
		store_snapshot( [ 'idp' => [ 'force' => false ] ] );
		$this->assertNull( config_source( null, 'VIP_SAML_FORCE' ) );

		store_snapshot( [ 'idp' => [ 'force' => true ] ] );
		$this->assertTrue( config_source( null, 'VIP_SAML_FORCE' ) );
	}

	public function test_forced_sso_from_the_ui_survives_a_non_enforcing_org(): void {
		store_snapshot( [ 'idp' => [ 'force' => false ] ] );
		add_filter( 'vip_simple_saml_config_source', 'WPVIP\\SSO\\Dashboard\\config_source', 10 );

		// true here stands in for the settings screen's force toggle, which
		// reaches env() as the $default argument.
		$this->assertTrue( env( 'VIP_SAML_FORCE', true ) );
	}

	public function test_only_declared_keys_are_sourced(): void {
		store_snapshot( [ 'idp' => [ 'idp_entity_id' => 'x' ] ] );

		$this->assertNull( config_source( null, 'VIP_SAML_SP_KEY' ) );
		$this->assertNull( config_source( null, 'VIP_SAML_ROLE_MAP' ) );
	}

	public function test_kill_switch_is_never_sourced(): void {
		store_snapshot( [ 'idp' => [ 'idp_entity_id' => 'x' ] ] );
		add_filter( 'vip_simple_saml_config_source', function () {
			return 'true'; // A source that would happily assert the kill switch.
		}, 10 );

		$this->assertNull( env( 'VIP_SAML_KILL_SWITCH' ) );
	}

	public function test_kill_switch_disables_the_source(): void {
		putenv( 'VIP_SAML_KILL_SWITCH=true' );
		store_snapshot( [ 'idp' => [ 'idp_entity_id' => 'x' ] ] );

		$this->assertNull( config_source( null, 'VIP_SAML_IDP_ENTITY_ID' ) );
	}

	public function test_does_not_source_its_own_configuration(): void {
		// Guards the reentrancy loop: env() applies the filter, the filter
		// resolves its own settings through env().
		$this->assertNull( config_source( null, 'VIP_SAML_DASHBOARD_TOKEN' ) );

		add_filter( 'vip_simple_saml_config_source', 'WPVIP\\SSO\\Dashboard\\config_source', 10 );
		store_snapshot( [ 'idp' => [ 'idp_entity_id' => 'x' ] ] );

		$this->assertSame( 'x', env( 'VIP_SAML_IDP_ENTITY_ID' ) );
	}

	// --- Role mapping ------------------------------------------------------

	public function test_roles_fill_in_when_the_group_map_matched_nothing(): void {
		$this->enable();
		store_snapshot( [ 'roles' => [ 'someone@example.com' => [ 'org:admin' ] ] ] );

		$user = new WP_User( 5, 'someone@example.com' );

		$this->assertSame( [ 'administrator' ], mapped_roles( [], [], 5, $user ) );
	}

	public function test_group_map_keeps_precedence_in_fallback_mode(): void {
		$this->enable();
		store_snapshot( [ 'roles' => [ 'someone@example.com' => [ 'org:admin' ] ] ] );

		$user = new WP_User( 5, 'someone@example.com' );

		$this->assertSame( [ 'author' ], mapped_roles( [ 'author' ], [], 5, $user ) );
	}

	public function test_authoritative_mode_overrides_the_group_map(): void {
		$this->enable();
		putenv( 'VIP_SAML_DASHBOARD_ROLE_SOURCE=authoritative' );
		store_snapshot( [ 'roles' => [ 'someone@example.com' => [ 'org:admin' ] ] ] );

		$user = new WP_User( 5, 'someone@example.com' );

		$this->assertSame( [ 'administrator' ], mapped_roles( [ 'author' ], [], 5, $user ) );
	}

	public function test_unknown_user_changes_nothing_even_when_authoritative(): void {
		$this->enable();
		putenv( 'VIP_SAML_DASHBOARD_ROLE_SOURCE=authoritative' );
		store_snapshot( [ 'roles' => [ 'someone@example.com' => [ 'org:admin' ] ] ] );

		$user = new WP_User( 6, 'stranger@example.com' );

		// Absence of a VIP role record must never be read as "demote them".
		$this->assertSame( [ 'author' ], mapped_roles( [ 'author' ], [], 6, $user ) );
	}

	public function test_email_from_a_string_attribute_is_not_truncated(): void {
		$this->enable();
		// $attributes['email'][0] on a plain string yields "s", not the
		// address. Upstream hands this over both ways.
		store_snapshot( [ 'roles' => [ 'someone@example.com' => [ 'org:admin' ] ] ] );

		$this->assertSame( [ 'administrator' ], mapped_roles( [], [ 'email' => 'someone@example.com' ], 0, null ) );
		$this->assertSame( [ 'administrator' ], mapped_roles( [], [ 'email' => [ 'someone@example.com' ] ], 0, null ) );
	}

	public function test_email_lookup_is_case_insensitive(): void {
		$this->enable();
		store_snapshot( [ 'roles' => [ 'someone@example.com' => [ 'app:write' ] ] ] );

		$user = new WP_User( 5, 'SomeOne@Example.COM' );

		$this->assertSame( [ 'editor' ], mapped_roles( [], [], 5, $user ) );
	}

	public function test_role_map_is_overridable(): void {
		$this->enable();
		putenv( 'VIP_SAML_DASHBOARD_ROLE_MAP={"org:member":"contributor"}' );
		store_snapshot( [ 'roles' => [ 'someone@example.com' => [ 'org:member' ] ] ] );

		$user = new WP_User( 5, 'someone@example.com' );

		$this->assertSame( [ 'contributor' ], mapped_roles( [], [], 5, $user ) );
	}

	public function test_org_and_app_admin_do_not_collide(): void {
		$this->enable();
		putenv( 'VIP_SAML_DASHBOARD_ROLE_MAP={"app:admin":"editor"}' );
		store_snapshot( [ 'roles' => [ 'someone@example.com' => [ 'app:admin' ] ] ] );

		$user = new WP_User( 5, 'someone@example.com' );

		// app:admin remapped; org:admin untouched by that override.
		$this->assertSame( [ 'editor' ], mapped_roles( [], [], 5, $user ) );
	}

	public function test_kill_switch_disables_role_contribution(): void {
		$this->enable();
		putenv( 'VIP_SAML_KILL_SWITCH=true' );
		putenv( 'VIP_SAML_DASHBOARD_ROLE_SOURCE=authoritative' );
		store_snapshot( [ 'roles' => [ 'someone@example.com' => [ 'org:admin' ] ] ] );

		$user = new WP_User( 5, 'someone@example.com' );

		$this->assertSame( [ 'author' ], mapped_roles( [ 'author' ], [], 5, $user ) );
	}

	// --- Rule 1: no network I/O on a read path -----------------------------

	public function test_read_paths_never_make_a_request(): void {
		$this->enable();
		store_snapshot( [
			'idp'   => [ 'idp_entity_id' => 'x' ],
			'roles' => [ 'someone@example.com' => [ 'org:admin' ] ],
		] );

		config_source( null, 'VIP_SAML_IDP_ENTITY_ID' );
		config_source( null, 'VIP_SAML_FORCE' );
		mapped_roles( [], [], 5, new WP_User( 5, 'someone@example.com' ) );
		status();

		// wp_remote_post() records every call; an empty log is the assertion.
		$this->assertSame( [], $GLOBALS['__wp_http_requests'] );
	}

	// --- Rule 2: read-only -------------------------------------------------

	public function test_module_contains_no_mutations(): void {
		// Comments stripped first: the module's header names the mutations it
		// refuses to call, and prose explaining a rule must not trip the test
		// enforcing it. Only executable code is examined.
		$code = '';

		foreach ( token_get_all( (string) file_get_contents( dirname( __DIR__ ) . '/src/dashboard.php' ) ) as $token ) {
			if ( is_array( $token ) && in_array( $token[0], [ T_COMMENT, T_DOC_COMMENT ], true ) ) {
				continue;
			}

			$code .= is_array( $token ) ? $token[1] : $token;
		}

		foreach ( [ 'setUserOrganizationRole', 'setUserApplicationRoles', 'saveIdentityProvider', 'deleteIdentityProvider', 'enableEnforceSSOAccess', 'disableEnforceSSOAccess' ] as $mutation ) {
			$this->assertStringNotContainsString( $mutation, $code, "src/dashboard.php must never call the $mutation mutation" );
		}
	}

	/**
	 * @dataProvider non_query_documents
	 */
	public function test_graphql_accepts_queries_only( string $document ): void {
		$this->enable();

		$result = \WPVIP\SSO\Dashboard\graphql( $document );

		$this->assertInstanceOf( WP_Error::class, $result );
		$this->assertSame( 'read_only', $result->get_error_code() );
		$this->assertSame( [], $GLOBALS['__wp_http_requests'] );
	}

	public static function non_query_documents(): array {
		return [
			'named mutation'     => [ 'mutation Foo { setUserOrganizationRole { user { id } } }' ],
			'bare mutation'      => [ 'mutation { deleteIdentityProvider(input: {id: 1}) { deleted } }' ],
			'leading whitespace' => [ "\n\t  mutation Foo { setUserApplicationRoles { applicationRoles { id } } }" ],
			'anonymous shorthand'=> [ '{ organization(id: 1) { name } }' ],
			'subscription'       => [ 'subscription Foo { somethingHappened }' ],
		];
	}

	public function test_graphql_accepts_a_named_query(): void {
		$this->enable();
		$this->queue_json( [ 'data' => [ 'organization' => [ 'name' => 'Example Org' ] ] ] );

		$result = \WPVIP\SSO\Dashboard\graphql( 'query Foo { organization(id: 42) { name } }' );

		$this->assertSame( [ 'organization' => [ 'name' => 'Example Org' ] ], $result );
	}

	public function test_own_keys_are_all_deliverable_config_keys(): void {
		// own_keys() is a second list of the same constants config_key_map()
		// declares; a name that drifts between them silently stops guarding
		// against reentrancy.
		$this->assertSame(
			[],
			array_diff( \WPVIP\SSO\Dashboard\own_keys(), array_keys( \WPVIP\SSO\config_key_map() ) )
		);
	}

	// --- refresh() ---------------------------------------------------------

	public function test_refresh_builds_a_snapshot(): void {
		$this->enable();
		putenv( 'VIP_SAML_DASHBOARD_APP_ID=99' );

		$this->queue_json( $this->idp_response() );
		$this->queue_json( $this->roles_response( [
			$this->user_node( 'Admin@Example.com', [ 'admin' ] ),
			$this->user_node( 'writer@example.com', [ 'member' ], [ [ 'appId' => 99, 'roleId' => 'write' ] ] ),
			$this->user_node( 'other@example.com', [], [ [ 'appId' => 1234, 'roleId' => 'admin' ] ] ),
		] ) );

		$snapshot = refresh();

		$this->assertNotInstanceOf( WP_Error::class, $snapshot );
		$this->assertSame( 'https://idp.example.com/entity', $snapshot['idp']['idp_entity_id'] );
		$this->assertSame( 'https://idp.example.com/sso', $snapshot['idp']['idp_sso_url'] );
		$this->assertSame( 'CERT-ONE', $snapshot['idp']['idp_cert'] );
		$this->assertSame( 'CERT-TWO', $snapshot['idp']['idp_cert_new'] );
		$this->assertTrue( $snapshot['idp']['force'] );

		// Emails are indexed lowercased; roles namespaced by scope.
		$this->assertSame( [ 'org:admin' ], $snapshot['roles']['admin@example.com'] );
		$this->assertSame( [ 'org:member', 'app:write' ], $snapshot['roles']['writer@example.com'] );

		// A role for a different app says nothing about this site.
		$this->assertArrayNotHasKey( 'other@example.com', $snapshot['roles'] );

		// Stored as two options: the IdP half, and the role index on its own.
		$stored = $snapshot;
		unset( $stored['roles'] );
		$stored['roles_count'] = count( $snapshot['roles'] );
		$this->assertSame( $stored, snapshot() );
		$this->assertSame( $snapshot['roles'], roles_index() );
	}

	public function test_refresh_pages_through_members(): void {
		$this->enable();

		$this->queue_json( $this->idp_response() );
		$this->queue_json( $this->roles_response( [ $this->user_node( 'one@example.com', [ 'admin' ] ) ], 'cursor-1' ) );
		$this->queue_json( $this->roles_response( [ $this->user_node( 'two@example.com', [ 'viewer' ] ) ] ) );

		$snapshot = refresh();

		$this->assertSame( [ 'one@example.com', 'two@example.com' ], array_keys( $snapshot['roles'] ) );
		$this->assertFalse( $snapshot['roles_truncated'] );
		$this->assertCount( 3, $GLOBALS['__wp_http_requests'] );

		$second = json_decode( $GLOBALS['__wp_http_requests'][2]['args']['body'], true );
		$this->assertSame( 'cursor-1', $second['variables']['after'] );
	}

	public function test_refresh_omits_app_id_when_unset(): void {
		$this->enable();

		$this->queue_json( $this->idp_response() );
		$this->queue_json( $this->roles_response( [] ) );

		refresh();

		$roles_request = json_decode( $GLOBALS['__wp_http_requests'][1]['args']['body'], true );

		// appId: 0 would filter to an app that cannot exist.
		$this->assertArrayNotHasKey( 'appId', $roles_request['variables'] );
	}

	public function test_refresh_excludes_application_roles_when_app_id_is_unset(): void {
		// With no VIP_SAML_DASHBOARD_APP_ID, the query above already returns
		// applicationRoles for every app the user can reach in the org, not
		// just this site's. Security regression test: those roles must never
		// reach the index unscoped - an admin/write role on an unrelated app
		// said nothing about this site and must not grant one here.
		$this->enable();

		$this->queue_json( $this->idp_response() );
		$this->queue_json( $this->roles_response( [
			$this->user_node( 'org-member@example.com', [ 'member' ] ),
			$this->user_node( 'unrelated-app-admin@example.com', [], [ [ 'appId' => 1234, 'roleId' => 'admin' ] ] ),
		] ) );

		$snapshot = refresh();

		$this->assertSame( [ 'org:member' ], $snapshot['roles']['org-member@example.com'] );
		$this->assertArrayNotHasKey( 'unrelated-app-admin@example.com', $snapshot['roles'] );
	}

	public function test_refresh_leaves_the_previous_snapshot_on_failure(): void {
		$this->enable();
		store_snapshot( [ 'idp' => [ 'idp_entity_id' => 'last-known-good' ], 'roles' => [] ] );

		$GLOBALS['__wp_http_responses'][] = [ 'code' => 503, 'body' => '' ];

		$result = refresh();

		$this->assertInstanceOf( WP_Error::class, $result );
		$this->assertSame( 'http_503', $result->get_error_code() );
		$this->assertSame( 'last-known-good', snapshot()['idp']['idp_entity_id'] );
	}

	public function test_refresh_surfaces_graphql_errors(): void {
		$this->enable();
		$this->queue_json( [ 'errors' => [ [ 'message' => 'Unauthorized: No proxy detected!' ] ] ] );

		$result = refresh();

		$this->assertInstanceOf( WP_Error::class, $result );
		$this->assertSame( 'graphql_error', $result->get_error_code() );
	}

	public function test_refresh_refuses_an_ambiguous_identity_provider(): void {
		$this->enable();

		$response = $this->idp_response();
		$response['data']['organization']['identityProviders']['nodes'][] = [
			'id'          => 8,
			'displayName' => 'Entra',
			'slug'        => 'entra',
			'provider'    => 'saml',
			'entryPoint'  => 'https://other.example.com/sso',
			'issuer'      => 'https://other.example.com/entity',
			'certificate' => 'CERT-THREE',
			'active'      => true,
		];

		$this->queue_json( $response );

		$result = refresh();

		$this->assertInstanceOf( WP_Error::class, $result );
		$this->assertSame( 'ambiguous_identity_provider', $result->get_error_code() );
	}

	public function test_explicit_idp_id_resolves_ambiguity(): void {
		$this->enable();
		putenv( 'VIP_SAML_DASHBOARD_IDP_ID=entra' );

		$response = $this->idp_response();
		$response['data']['organization']['identityProviders']['nodes'][] = [
			'id'          => 8,
			'displayName' => 'Entra',
			'slug'        => 'entra',
			'provider'    => 'saml',
			'entryPoint'  => 'https://other.example.com/sso',
			'issuer'      => 'https://other.example.com/entity',
			'certificate' => 'CERT-THREE',
			'active'      => true,
		];

		$this->queue_json( $response );
		$this->queue_json( $this->roles_response( [] ) );

		$snapshot = refresh();

		$this->assertSame( 'https://other.example.com/entity', $snapshot['idp']['idp_entity_id'] );
	}

	public function test_inactive_providers_are_ignored(): void {
		$this->enable();

		$response = $this->idp_response();
		$response['data']['organization']['identityProviders']['nodes'][0]['active'] = false;

		$this->queue_json( $response );

		$result = refresh();

		$this->assertInstanceOf( WP_Error::class, $result );
		$this->assertSame( 'no_identity_provider', $result->get_error_code() );
	}

	public function test_refresh_requires_configuration(): void {
		$result = refresh();

		$this->assertInstanceOf( WP_Error::class, $result );
		$this->assertSame( 'not_configured', $result->get_error_code() );
		$this->assertSame( [], $GLOBALS['__wp_http_requests'] );
	}

	public function test_refresh_respects_the_kill_switch(): void {
		$this->enable();
		putenv( 'VIP_SAML_KILL_SWITCH=true' );

		$result = refresh();

		$this->assertInstanceOf( WP_Error::class, $result );
		$this->assertSame( 'kill_switch', $result->get_error_code() );
		$this->assertSame( [], $GLOBALS['__wp_http_requests'] );
	}

	// --- Secrets -----------------------------------------------------------

	public function test_token_is_sent_as_a_bearer_credential_and_never_stored(): void {
		$this->enable();

		$this->queue_json( $this->idp_response() );
		$this->queue_json( $this->roles_response( [ $this->user_node( 'one@example.com', [ 'admin' ] ) ] ) );

		$snapshot = refresh();

		$this->assertSame(
			'Bearer secret-token-value',
			$GLOBALS['__wp_http_requests'][0]['args']['headers']['Authorization']
		);

		$this->assertStringNotContainsString( 'secret-token-value', json_encode( $snapshot ) );
		$this->assertStringNotContainsString( 'secret-token-value', json_encode( status() ) );
		$this->assertStringNotContainsString( 'secret-token-value', json_encode( $GLOBALS['__wp_options'] ) );
	}

	// --- status() ----------------------------------------------------------

	public function test_status_reports_the_snapshot(): void {
		$this->enable();
		store_snapshot( [
			'idp'             => [ 'idp_name' => 'Okta', 'idp_entity_id' => 'https://idp.example.com/entity', 'force' => true ],
			'roles'           => [ 'a@example.com' => [ 'org:admin' ], 'b@example.com' => [ 'org:viewer' ] ],
			'roles_truncated' => false,
			'organization_id' => 42,
			'application_id'  => 0,
			'fetched_at'      => time() - 60,
		] );

		$status = status();

		$this->assertTrue( $status['enabled'] );
		$this->assertSame( 42, $status['organization_id'] );
		$this->assertSame( 'Okta', $status['idp_name'] );
		$this->assertTrue( $status['enforce_sso'] );
		$this->assertSame( 2, $status['users_indexed'] );
		$this->assertFalse( $status['roles_truncated'] );
		$this->assertEqualsWithDelta( 60, $status['age_seconds'], 5 );
	}

	public function test_the_role_index_is_stored_apart_from_the_snapshot(): void {
		store_snapshot( [
			'idp'   => [ 'idp_entity_id' => 'x' ],
			'roles' => [ 'a@example.com' => [ 'org:admin' ], 'b@example.com' => [ 'org:member' ] ],
		] );

		$this->assertArrayNotHasKey( 'roles', snapshot(), 'the per-request read carries no per-member data' );
		$this->assertSame( 2, snapshot()['roles_count'] );
		$this->assertSame( [ 'org:admin' ], roles_index()['a@example.com'] );
		$this->assertSame( 2, status()['users_indexed'], 'status() counts without loading the index' );
	}

	public function test_a_snapshot_written_before_the_split_still_maps_roles(): void {
		// The shape an older version stored: one option, roles inside it.
		$GLOBALS['__wp_options']['vip_simple_saml_dashboard_snapshot'] = [
			'idp'   => [ 'idp_entity_id' => 'x' ],
			'roles' => [ 'someone@example.com' => [ 'org:admin' ] ],
		];

		$this->assertSame( [ 'org:admin' ], roles_index()['someone@example.com'] );
		$this->assertSame( 1, status()['users_indexed'] );
	}

	public function test_a_sync_that_empties_the_index_clears_the_old_one(): void {
		store_snapshot( [ 'roles' => [ 'someone@example.com' => [ 'org:admin' ] ] ] );
		store_snapshot( [ 'roles' => [] ] );

		$this->assertSame( [], roles_index() );
		$this->assertSame( 0, status()['users_indexed'] );
	}

	// --- Sync off: the stored role index stops applying (PA-vip-sso-032) ---

	/**
	 * Audit lines written while $run runs, one string per line.
	 */
	private static function audit_lines( callable $run ): array {
		$log      = tempnam( sys_get_temp_dir(), 'vip-sso-log' );
		$previous = ini_set( 'error_log', $log );
		try {
			$run();
		} finally {
			ini_set( 'error_log', (string) $previous );
		}
		$lines = file( $log, FILE_IGNORE_NEW_LINES ) ?: [];
		unlink( $log );

		return array_values( array_filter( $lines, fn( $l ) => false !== strpos( $l, 'vip-sso audit ' ) ) );
	}

	/** The sync ran while ex-admin@example.com was an org admin. */
	private function store_index_with_an_org_admin(): void {
		store_snapshot( [
			'idp'        => [ 'idp_entity_id' => 'https://idp.example.test', 'idp_sso_url' => 'https://idp.example.test/sso', 'idp_cert' => 'CERT' ],
			'roles'      => [ 'ex-admin@example.com' => [ 'org:admin' ] ],
			'fetched_at' => time(),
		] );
	}

	public function test_the_role_index_grants_nothing_once_sync_is_off_and_the_snapshot_is_deleted(): void {
		// Red-team 0.6.2 V-01: the documented disable steps (sync off, delete
		// the snapshot) left the role index granting administrator.
		putenv( 'VIP_SAML_DEFAULT_ROLE=subscriber' );
		add_filter( 'vip_simple_saml_mapped_roles', 'WPVIP\\SSO\\Dashboard\\mapped_roles', 10, 4 );
		$this->store_index_with_an_org_admin();
		unset( $GLOBALS['__wp_options'][ SNAPSHOT_OPTION ] );

		$this->assertArrayHasKey( ROLES_OPTION, $GLOBALS['__wp_options'], 'fixture: the role index survives' );
		$this->assertFalse( \WPVIP\SSO\Dashboard\is_enabled(), 'fixture: sync is off' );

		$user             = new WP_User( 42, 'ex-admin@example.com' );
		$user->user_email = 'ex-admin@example.com';
		$attrs            = [ 'email' => [ 'ex-admin@example.com' ], 'groups' => [ 'nothing-mapped' ] ];

		try {
			$this->assertSame( 'subscriber', map_roles( 'subscriber', $attrs, 42, $user ), 'the fallback role applies, not administrator' );
		} finally {
			putenv( 'VIP_SAML_DEFAULT_ROLE' );
		}
	}

	public function test_the_role_index_is_ignored_while_sync_is_off_even_with_the_snapshot_kept(): void {
		$this->store_index_with_an_org_admin();
		$user = new WP_User( 5, 'ex-admin@example.com' );

		$this->assertSame( [], mapped_roles( [], [], 5, $user ) );
		$this->assertSame( [], mapped_roles( [], [ 'email' => 'ex-admin@example.com' ], 0, null ) );
	}

	public function test_the_role_index_is_ignored_in_authoritative_mode_while_sync_is_off(): void {
		putenv( 'VIP_SAML_DASHBOARD_ROLE_SOURCE=authoritative' );
		$this->store_index_with_an_org_admin();

		$this->assertSame( [ 'author' ], mapped_roles( [ 'author' ], [], 5, new WP_User( 5, 'ex-admin@example.com' ) ), 'the group map stands' );
	}

	public function test_the_role_index_is_ignored_when_sync_is_on_but_incomplete(): void {
		// The opt-in alone is not a working sync: no token, nothing refreshes.
		putenv( 'VIP_SAML_DASHBOARD_SYNC=true' );
		putenv( 'VIP_SAML_DASHBOARD_ORG_ID=42' );
		$this->store_index_with_an_org_admin();

		$this->assertSame( [], mapped_roles( [], [], 5, new WP_User( 5, 'ex-admin@example.com' ) ) );
	}

	public function test_a_pre_split_snapshot_grants_nothing_while_sync_is_off(): void {
		$GLOBALS['__wp_options'][ SNAPSHOT_OPTION ] = [
			'idp'   => [ 'idp_entity_id' => 'x' ],
			'roles' => [ 'ex-admin@example.com' => [ 'org:admin' ] ],
		];

		$this->assertSame( [], mapped_roles( [], [], 5, new WP_User( 5, 'ex-admin@example.com' ) ) );
	}

	public function test_an_ignored_stale_index_writes_one_audit_line_with_the_user_id_only(): void {
		$this->store_index_with_an_org_admin();

		$lines = self::audit_lines( function () {
			mapped_roles( [], [ 'email' => 'ex-admin@example.com' ], 7, new WP_User( 7, 'ex-admin@example.com' ) );
		} );

		$this->assertCount( 1, $lines );
		$this->assertStringContainsString( 'vip-sso audit {"event":"dashboard_roles_ignored","reason":"sync_off","user_id":7}', $lines[0] );
		$this->assertStringNotContainsString( 'example.com', $lines[0], 'no email in the audit line' );
	}

	public function test_no_audit_line_when_the_stale_index_has_nothing_for_the_user(): void {
		$this->store_index_with_an_org_admin();

		$lines = self::audit_lines( function () {
			mapped_roles( [], [], 8, new WP_User( 8, 'stranger@example.com' ) );
			mapped_roles( [ 'author' ], [], 5, new WP_User( 5, 'ex-admin@example.com' ) ); // fallback mode: group map won, index never consulted.
		} );

		$this->assertSame( [], $lines );
	}

	public function test_sync_on_still_applies_the_index_and_writes_no_ignored_line(): void {
		$this->enable();
		$this->store_index_with_an_org_admin();

		$roles = null;
		$lines = self::audit_lines( function () use ( &$roles ) {
			$roles = mapped_roles( [], [], 5, new WP_User( 5, 'ex-admin@example.com' ) );
		} );

		$this->assertSame( [ 'administrator' ], $roles );
		$this->assertSame( [], $lines );
	}

	public function test_sync_off_leaves_the_idp_half_of_the_snapshot_in_use(): void {
		$this->store_index_with_an_org_admin();

		$this->assertFalse( \WPVIP\SSO\Dashboard\is_enabled(), 'fixture: sync is off' );
		$this->assertSame( 'https://idp.example.test', config_source( null, 'VIP_SAML_IDP_ENTITY_ID' ) );
		$this->assertSame( 'CERT', config_source( null, 'VIP_SAML_IDP_CERT' ) );
	}

	public function test_the_disable_steps_delete_both_options(): void {
		$doc = (string) file_get_contents( dirname( __DIR__ ) . '/docs/guides/vip-dashboard-sync.md' );
		$at  = strpos( $doc, '## Disable VIP Dashboard sync' );
		$this->assertNotFalse( $at, 'the guide has a disable section' );
		$section = substr( $doc, $at );
		$next    = strpos( $section, "\n## ", 4 );
		$section = false === $next ? $section : substr( $section, 0, $next );

		foreach ( [ 'wp option delete', 'wp site option delete' ] as $command ) {
			foreach ( [ SNAPSHOT_OPTION, ROLES_OPTION ] as $option ) {
				$this->assertStringContainsString( $command . ' ' . $option, $section );
			}
		}
	}

	// PA-vip-sso-113 (ASR-04): syncing is its own opt-in and is how an IdP
	// arrives from the Dashboard, so the gate is is_enabled(), not "an IdP
	// is already configured" (which would never become true).

	public function test_nothing_is_scheduled_on_a_site_with_no_configuration(): void {
		schedule();
		$this->assertArrayNotHasKey( CRON_HOOK, $GLOBALS['__wp_cron'] );
	}

	public function test_the_refresh_is_scheduled_once_syncing_is_configured(): void {
		$this->enable();
		schedule();
		$this->assertArrayHasKey( CRON_HOOK, $GLOBALS['__wp_cron'] );
	}
}
