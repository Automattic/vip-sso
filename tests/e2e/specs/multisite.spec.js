// @ts-check
const { test, expect } = require( '@playwright/test' );
const { loginViaKeycloak, setUserGroups, wp } = require( './helpers' );

const BASE = 'http://localhost:8094';
const CLI = 'cli-multisite';
const NET_ADMIN = 'network-admin-user';
const NET_ADMIN_LOGIN = 'network-admin-user@example.test';

/**
 * Real WordPress multisite (network-converted by run.sh), network mode, a
 * role map with the network/superadmin syntax. This is the code path the
 * review called the riskiest in the repo (grant/revoke_super_admin,
 * per-site set_role loops) and until this file it was covered only by the
 * hand-shimmed unit tests.
 */
test.describe( 'Multisite network mode', () => {
	test( 'a CMS-Super member becomes a network super admin on first login', async ( { page, request } ) => {
		await setUserGroups( request, NET_ADMIN, [ 'CMS-Super' ] );
		// Force the first-login (creation) path, which now routes through the
		// same role application as later logins.
		try { wp( CLI, `user delete ${ NET_ADMIN_LOGIN } --network --yes` ); } catch ( e ) { /* not present yet */ }

		await loginViaKeycloak( page, BASE, NET_ADMIN );

		// The Network Admin item lives in the hover-only "My Sites" submenu, so
		// presence in the DOM is the assertion, not visibility; super-admin
		// list below is the authoritative one.
		await expect( page.locator( '#wp-admin-bar-network-admin' ), 'Network Admin menu is super-admin-only' ).toHaveCount( 1 );
		expect( wp( CLI, 'super-admin list' ) ).toContain( NET_ADMIN_LOGIN );
	} );

	test( 'a CMS-Editors member gets editor network-wide, and is not a super admin', async ( { page, request } ) => {
		await setUserGroups( request, 'editor-user', [ 'CMS-Editors' ] );

		await loginViaKeycloak( page, BASE, 'editor-user' );

		await expect( page.locator( '#wp-admin-bar-network-admin' ) ).toHaveCount( 0 );
		expect( wp( CLI, 'user get editor-user@example.test --field=roles' ).trim() ).toBe( 'editor' );
		expect( wp( CLI, 'super-admin list' ) ).not.toContain( 'editor-user@example.test' );
	} );

	test( 'leaving the superadmin group revokes it on the next login, on the same account', async ( { page, request } ) => {
		await setUserGroups( request, NET_ADMIN, [ 'CMS-Super' ] );
		await loginViaKeycloak( page, BASE, NET_ADMIN );
		expect( wp( CLI, 'super-admin list' ) ).toContain( NET_ADMIN_LOGIN );
		const idBefore = wp( CLI, `user get ${ NET_ADMIN_LOGIN } --field=ID` ).trim();

		await setUserGroups( request, NET_ADMIN, [ 'CMS-Editors' ] );
		await page.context().clearCookies();
		await loginViaKeycloak( page, BASE, NET_ADMIN );

		expect( wp( CLI, 'super-admin list' ), 'superadmin revoked' ).not.toContain( NET_ADMIN_LOGIN );
		expect( wp( CLI, `user get ${ NET_ADMIN_LOGIN } --field=roles` ).trim() ).toBe( 'editor' );
		expect( wp( CLI, `user get ${ NET_ADMIN_LOGIN } --field=ID` ).trim(), 'same account, not re-provisioned' ).toBe( idBefore );

		await setUserGroups( request, NET_ADMIN, [ 'CMS-Super' ] ); // leave the realm as the fixture defines it
	} );
} );

/**
 * (red-team 0.8.0 V-01): a binding records the entityId of the
 * IdP configuration that verified the sign-in, and with per-site SSO configs
 * the logout lookup only finds an account bound under the verifying IdP.
 *
 * A second Keycloak realm and a per-site instance would be needed to sign in
 * through two IdPs for real; the unit suite (tests/IdentityIdpScopeTest.php)
 * covers that flow with two real php-saml configurations and genuinely signed
 * logout requests. What only a real database can show is checked here: the
 * entityId a real sign-in records (php-saml's own Settings), and the scoped
 * lookup's meta query on MySQL, whose usermeta collation would otherwise fold
 * entityIds that differ in case. The lookup runs in one WP-CLI process with
 * per-site mode forced by a filter, on throwaway accounts it deletes.
 */
test.describe( 'Multisite: bindings record their identity provider', () => {
	const IDP_ENTITY_ID = 'http://localhost:8091/realms/vip-e2e';

	/** Run PHP in `wp eval` and parse the one line it prints after "JSON:". */
	function evalJson( php ) {
		const out = wp( CLI, `eval '${ php }'` );
		const line = out.split( '\n' ).find( ( l ) => l.startsWith( 'JSON:' ) );
		expect( line, `eval printed a JSON line (got: ${ out })` ).toBeTruthy();
		return JSON.parse( line.slice( 'JSON:'.length ) );
	}

	test( 'a network-mode sign-in records the verifying IdP entityId with the binding', async ( { page, request } ) => {
		await setUserGroups( request, 'editor-user', [ 'CMS-Editors' ] );
		await loginViaKeycloak( page, BASE, 'editor-user' );

		const recorded = wp( CLI, 'user meta get editor-user@example.test _vip_saml_name_id_idp' ).trim();
		expect( recorded ).toBe( IDP_ENTITY_ID );
		expect( wp( CLI, 'user meta get editor-user@example.test _vip_saml_name_id_hash' ).trim() ).toMatch( /^[0-9a-f]{64}$/ );
	} );

	test( 'with per-site configs the logout lookup finds only the account bound under the verifying IdP, in one query', () => {
		const result = evalJson( [
			'require_once ABSPATH . "wp-admin/includes/user.php"; require_once ABSPATH . "wp-admin/includes/ms.php";',
			'global $wpdb; $tag = wp_generate_password( 8, false );',
			'$ids = array(); foreach ( array( "a", "b", "c" ) as $n ) { $ids[ $n ] = wp_insert_user( array( "user_login" => "pa046-" . $n . "-" . $tag, "user_email" => "pa046-" . $n . "-" . $tag . "@example.test", "user_pass" => wp_generate_password( 24 ) ) ); }',
			'$p = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent"; $shared = "pa046-shared-" . $tag; $old = "pa046-old-" . $tag;',
			'add_filter( "wpsimplesaml_network_activated", "__return_false", 99 );',
			'\\WPVIP\\SSO\\Identity\\write_binding( $ids["a"], \\WPVIP\\SSO\\Security\\name_id_hash( $shared, $p ), "operator", false, "https://idp-a.example/realm" );',
			'\\WPVIP\\SSO\\Identity\\write_binding( $ids["b"], \\WPVIP\\SSO\\Security\\name_id_hash( $shared, $p ), "operator", false, "https://idp-b.example" );',
			'\\WPVIP\\SSO\\Identity\\write_binding( $ids["c"], \\WPVIP\\SSO\\Security\\name_id_hash( $old, $p ), "operator" );',
			'$f = function ( $v, $idp ) use ( $p ) { wp_cache_flush(); global $wpdb; $q = $wpdb->num_queries; $u = \\WPVIP\\SSO\\Security\\find_user_by_name_id( $v, $p, $idp ); return array( "id" => $u ? (int) $u->ID : 0, "queries" => $wpdb->num_queries - $q ); };',
			'$r = array( "ids" => $ids, "a" => $f( $shared, "https://idp-a.example/realm" ), "b" => $f( $shared, "https://idp-b.example" ), "case" => $f( $shared, "HTTPS://IDP-A.EXAMPLE/realm" ), "other" => $f( $shared, "https://idp-c.example" ), "legacy" => $f( $old, "https://idp-b.example" ) );',
			'remove_all_filters( "wpsimplesaml_network_activated", 99 );',
			'$r["unscoped"] = $f( $shared, "https://idp-b.example" );',
			'foreach ( $ids as $id ) { wpmu_delete_user( $id ); }',
			'echo "JSON:" . wp_json_encode( $r );',
		].join( ' ' ) );

		expect( result.a.id, 'IdP A finds the account bound under A' ).toBe( result.ids.a );
		expect( result.b.id, 'IdP B finds the account bound under B, though both share the NameID' ).toBe( result.ids.b );
		expect( result.case.id, 'entityIds are compared as bytes, not under the usermeta collation' ).toBe( 0 );
		expect( result.other.id, 'an IdP no account is bound under finds nobody' ).toBe( 0 );
		expect( result.legacy.id, 'a binding with no IdP recorded is still found' ).toBe( result.ids.c );
		expect( result.unscoped.id, 'network mode: unscoped, the first account with the NameID, as 0.7.1' ).toBeGreaterThan( 0 );
		// 0.18.0 (red team PR-01): in network mode idp_scoped() reads the bound-IdP registry
		// (sitemeta vip_sso_idp_bound), one query on the cold cache this test measures.
		// Per-site mode answers from per_site_mode() first and never reads it.
		expect( result.unscoped.queries, 'the unscoped lookup costs the scoped one plus the registry read' ).toBe( result.b.queries + 1 );
	} );
} );
