// @ts-check
const { test, expect } = require( '@playwright/test' );
const { loginViaKeycloak, loginLocally, setUserGroups, wp, wpResult, auditEvents } = require( './helpers' );

const BASE = 'http://localhost:8097';
const CLI = 'cli-dashboard';
const MOCK = 'http://localhost:8099';
const SNAPSHOT = 'vip_simple_saml_dashboard_snapshot';
const ROLES_INDEX = 'vip_simple_saml_dashboard_roles';
const SERVICE = 'wordpress-dashboard';
const TOKEN = 'e2e-dashboard-token';

/** Replace the per-request env overrides (fixtures/client-mu-env-override.php); {} clears them. */
function setEnvOverrides( overrides ) {
	if ( Object.keys( overrides ).length === 0 ) {
		try { wp( CLI, 'option delete e2e_env_overrides' ); } catch ( e ) { /* already absent */ }
		return;
	}
	wp( CLI, `option update e2e_env_overrides '${ JSON.stringify( overrides ) }' --format=json` );
}

async function mockMode( request, mode ) {
	expect( ( await request.get( `${ MOCK }/__control/mode?set=${ mode }` ) ).ok() ).toBe( true );
}

async function mockRequests( request ) {
	return ( await request.get( `${ MOCK }/__control/requests` ) ).json();
}

function roles( login ) {
	return wp( CLI, `user get ${ login } --field=roles` ).trim().split( /,\s*/ ).sort();
}

/**
 * src/dashboard.php for real: an instance with no IdP configuration of its
 * own follows a (mock) VIP Public API. The sync is the only network I/O;
 * everything a login reads comes from the stored snapshot. Tests run in
 * order: the error cases first (nothing synced yet), then a good sync, then
 * logins against it, then an API outage after it.
 */
test.describe( 'VIP Dashboard config source', () => {
	test.beforeAll( async ( { request } ) => {
		// Pristine state, also on a re-run against a --keep stack.
		setEnvOverrides( {} );
		try { wp( CLI, `option delete ${ SNAPSHOT }` ); } catch ( e ) { /* never synced */ }
		expect( ( await request.get( `${ MOCK }/__control/reset` ) ).ok() ).toBe( true );
	} );

	test.afterAll( async ( { request } ) => {
		setEnvOverrides( {} );
		await request.get( `${ MOCK }/__control/reset` );
	} );

	test( 'before any sync the site has no IdP, and status says the sync is on but never ran', () => {
		const out = wp( CLI, 'vip-sso status' );
		expect( out ).toMatch( /config_present\s+no/ );
		expect( out ).toMatch( /dashboard_sync\s+on/ );
		expect( out ).toMatch( /dashboard_org_id\s+4242/ );
		expect( out ).toMatch( /dashboard_app_id\s+77/ );
		expect( out ).toMatch( /dashboard_last_sync\s+never/ );
	} );

	test( 'sync refuses with not_configured when the opt-in is off, and with kill_switch under the kill switch', () => {
		setEnvOverrides( { VIP_SAML_DASHBOARD_SYNC: 'false' } );
		let result = wpResult( CLI, 'vip-sso sync' );
		expect( result.code ).not.toBe( 0 );
		expect( result.out ).toContain( '(not_configured)' );

		setEnvOverrides( { VIP_SAML_KILL_SWITCH: 'true' } );
		result = wpResult( CLI, 'vip-sso sync' );
		expect( result.code ).not.toBe( 0 );
		expect( result.out ).toContain( '(kill_switch)' );

		setEnvOverrides( {} );
		expect( wpResult( CLI, `option get ${ SNAPSHOT }` ).code, 'no snapshot was written' ).not.toBe( 0 );
	} );

	test( 'a redirecting API is refused as api_redirected and the token is never forwarded', async ( { request } ) => {
		await request.get( `${ MOCK }/__control/reset` );
		await mockMode( request, '302' );

		const result = wpResult( CLI, 'vip-sso sync' );
		expect( result.code ).not.toBe( 0 );
		expect( result.out ).toContain( '(api_redirected)' );
		expect( result.out ).not.toContain( TOKEN );

		const seen = await mockRequests( request );
		expect( seen.map( ( r ) => r.path ), 'one request, to the API endpoint only' ).toEqual( [ '/graphql' ] );
		expect( seen[ 0 ].headers.authorization ).toBe( `Bearer ${ TOKEN }` );
		expect( seen.some( ( r ) => r.path === '/captured-redirect' ), 'the redirect target never saw a request' ).toBe( false );
		expect( wpResult( CLI, `option get ${ SNAPSHOT }` ).code, 'no snapshot was written' ).not.toBe( 0 );

		await mockMode( request, 'ok' );
	} );

	test( 'wp vip-sso sync succeeds and the snapshot supplies the IdP', async ( { request } ) => {
		await request.get( `${ MOCK }/__control/reset` );

		const out = wp( CLI, 'vip-sso sync' );
		expect( out ).toContain( 'Success: Synced organization 4242: identity provider "Keycloak e2e", 3 member(s) indexed.' );

		// Read-only, named queries, the token as a bearer credential, and the
		// role query paged through the mock's cursor.
		const seen = await mockRequests( request );
		expect( seen.map( ( r ) => r.operation ) ).toEqual( [ 'VipSamlDashboardConfig', 'VipSamlDashboardRoles', 'VipSamlDashboardRoles' ] );
		expect( seen[ 2 ].variables.after ).toBe( 'page-2' );
		expect( seen[ 1 ].variables.appId ).toBe( 77 );
		for ( const r of seen ) {
			expect( r.headers.authorization ).toBe( `Bearer ${ TOKEN }` );
			expect( r.headers[ 'user-agent' ] ).toMatch( /^vip-sso\// );
		}

		// Two options: the IdP half read on every request, and the member
		// index read only at sign-in (so ordinary requests never load it).
		const snapshot = wp( CLI, `option get ${ SNAPSHOT } --format=json` );
		const roles = wp( CLI, 'option get vip_simple_saml_dashboard_roles --format=json' );
		expect( snapshot, 'the token is never stored' ).not.toContain( TOKEN );
		expect( roles, 'the token is never stored' ).not.toContain( TOKEN );
		expect( roles ).toContain( 'dash-member-user@example.test' ); // lower-cased index key
		expect( snapshot, 'no per-member data in the per-request option' ).not.toContain( 'dash-member-user@example.test' );
		expect( snapshot ).toContain( '"roles_count":3' );

		const status = wp( CLI, 'vip-sso status' );
		expect( status ).toMatch( /config_present\s+yes/ );
		expect( status ).toMatch( /config_valid\s+yes/ );
		expect( status ).toMatch( /idp_entity_id\s+http:\/\/localhost:8091\/realms\/vip-e2e/ );
		expect( status ).toMatch( /idp_sso_url\s+http:\/\/localhost:8091\/realms\/vip-e2e\/protocol\/saml/ );
		expect( status ).toMatch( /force_sso\s+no/ );
		expect( status ).toMatch( /dashboard_sync\s+on/ );
		expect( status ).toMatch( /dashboard_org_id\s+4242/ );
		expect( status ).toMatch( /dashboard_app_id\s+77/ );
		expect( status ).toMatch( /dashboard_idp\s+Keycloak e2e/ );
		expect( status ).toMatch( /dashboard_enforce_sso\s+no/ );
		expect( status ).toMatch( /dashboard_users_indexed\s+3/ );
		expect( status ).toMatch( /dashboard_last_sync\s+\d{4}-\d{2}-\d{2}T/ );
		expect( status ).toMatch( /dashboard_next_sync\s+\d{4}-\d{2}-\d{2}T/ );
		expect( status ).toContain( 'SAML configuration is structurally valid' );

		const metadata = await request.get( `${ BASE }/sso/metadata/` );
		expect( metadata.ok(), 'SP metadata builds from the synced IdP' ).toBe( true );
	} );

	test( 'organization-wide SSO enforcement in the Dashboard turns forced SSO on, and off again', async ( { request } ) => {
		await mockMode( request, 'enforce' );
		wp( CLI, 'vip-sso sync' );
		let status = wp( CLI, 'vip-sso status' );
		expect( status ).toMatch( /dashboard_enforce_sso\s+yes/ );
		expect( status ).toMatch( /force_sso\s+yes/ );

		await mockMode( request, 'ok' );
		wp( CLI, 'vip-sso sync' );
		status = wp( CLI, 'vip-sso status' );
		expect( status ).toMatch( /dashboard_enforce_sso\s+no/ );
		expect( status ).toMatch( /force_sso\s+no/ );
	} );

	test( 'the settings screen shows the VIP Dashboard row with the synced state', async ( { page } ) => {
		await loginLocally( page, BASE );
		await page.goto( `${ BASE }/wp-admin/options-general.php` );

		const row = page.locator( 'tr', { has: page.locator( 'th', { hasText: /^VIP Dashboard$/ } ) } );
		await expect( row ).toBeVisible();
		await expect( row ).toContainText( "This site follows your VIP organization's identity provider" );
		await expect( row ).toContainText( 'Identity provider: Keycloak e2e' );
		await expect( row ).toContainText( 'Organization enforces SSO: no' );
		await expect( row ).toContainText( 'Members indexed: 3' );
		await expect( row ).toContainText( 'Logins do not depend on this sync' );

		// Dashboard-sourced IdP values are listed as managed, not editable.
		const overrides = page.locator( 'tr', { has: page.locator( 'th', { hasText: 'Environment overrides' } ) } );
		await expect( overrides.locator( 'code', { hasText: 'VIP_SAML_IDP_SSO_URL' } ) ).toBeVisible();
		await expect( overrides.locator( 'code', { hasText: 'VIP_SAML_DASHBOARD_TOKEN' } ) ).toBeVisible();
		await expect( page.locator( 'body' ) ).not.toContainText( TOKEN );
	} );

	test( 'a real login through the synced IdP: no IdP group match, so the Dashboard role applies (org:member -> author)', async ( { page, request } ) => {
		await setUserGroups( request, 'dash-member-user', [] );
		try { wp( CLI, 'user delete dash-member-user@example.test --yes' ); } catch ( e ) { /* first run */ }

		await loginViaKeycloak( page, BASE, 'dash-member-user' );
		await expect( page.locator( '#wpadminbar' ) ).toBeVisible();
		expect( roles( 'dash-member-user@example.test' ) ).toEqual( [ 'author' ] );
	} );

	test( 'fallback (default): an IdP group match keeps precedence over the Dashboard role', async ( { page, request } ) => {
		await setUserGroups( request, 'dash-grouped-user', [ 'CMS-Editors' ] );

		await loginViaKeycloak( page, BASE, 'dash-grouped-user' );
		// Dashboard says org:admin; the group map says editor, and wins.
		expect( roles( 'dash-grouped-user@example.test' ) ).toEqual( [ 'editor' ] );
	} );

	test( 'authoritative: the Dashboard role replaces the group-mapped one, and fallback restores it', async ( { page, request } ) => {
		await setUserGroups( request, 'dash-grouped-user', [ 'CMS-Editors' ] );
		setEnvOverrides( { VIP_SAML_DASHBOARD_ROLE_SOURCE: 'authoritative' } );
		try {
			await loginViaKeycloak( page, BASE, 'dash-grouped-user' );
			expect( roles( 'dash-grouped-user@example.test' ) ).toEqual( [ 'administrator' ] );
		} finally {
			setEnvOverrides( {} );
		}

		await page.context().clearCookies();
		await loginViaKeycloak( page, BASE, 'dash-grouped-user' );
		expect( roles( 'dash-grouped-user@example.test' ), 'roles re-sync on the next login' ).toEqual( [ 'editor' ] );
	} );

	test( "application roles count only for this site's app", async ( { page, request } ) => {
		await setUserGroups( request, 'dash-app-user', [] );

		await loginViaKeycloak( page, BASE, 'dash-app-user' );
		// org:viewer -> subscriber, app:write on app 77 -> editor; app:admin
		// on app 99 is someone else's application and grants nothing.
		expect( roles( 'dash-app-user@example.test' ) ).toEqual( [ 'editor', 'subscriber' ] );
	} );

	test( 'a user the Dashboard does not know lands on the default role', async ( { page, request } ) => {
		await setUserGroups( request, 'dash-nobody-user', [] );

		await loginViaKeycloak( page, BASE, 'dash-nobody-user' );
		expect( roles( 'dash-nobody-user@example.test' ) ).toEqual( [ 'subscriber' ] );
	} );

	test( 'sync off: a stored role index is ignored at sign-in, and dashboard_roles_ignored is logged (PA-vip-sso-032)', async ( { page, request } ) => {
		const login = 'dash-grouped-user';
		const email = 'dash-grouped-user@example.test';

		// Sync once with it on, so the role index is stored and says org:admin.
		wp( CLI, 'vip-sso sync' );
		const index = JSON.parse( wp( CLI, `option get ${ ROLES_INDEX } --format=json` ) );
		expect( index[ email ], 'the stored index lists the org admin' ).toContain( 'org:admin' );

		// No IdP group match, and a fresh account: the role comes from the map or the default only.
		await setUserGroups( request, login, [] );
		try { wp( CLI, `user delete ${ email } --yes` ); } catch ( e ) { /* first run */ }

		const before = auditEvents( SERVICE ).length;
		// Turn the sync off the way a customer does (per request, through the env-override fixture).
		setEnvOverrides( { VIP_SAML_DASHBOARD_SYNC: 'false' } );
		try {
			expect( wp( CLI, 'vip-sso status' ), 'sync is off' ).toMatch( /dashboard_sync\s+off/ );
			expect( wp( CLI, `option get ${ ROLES_INDEX } --format=json` ), 'the stale index is still stored' ).toContain( email );

			await loginViaKeycloak( page, BASE, login );
			await expect( page.locator( '#wpadminbar' ) ).toBeVisible();
			expect( roles( email ), 'the stale org:admin index grants nothing' ).toEqual( [ 'subscriber' ] );

			await new Promise( ( resolve ) => setTimeout( resolve, 1000 ) ); // let the log driver catch up
			const ignored = auditEvents( SERVICE ).slice( before ).filter( ( e ) => e.event === 'dashboard_roles_ignored' );
			expect( ignored.length ).toBeGreaterThanOrEqual( 1 );
			expect( ignored[ 0 ].reason ).toBe( 'sync_off' );
			expect( ignored[ 0 ].user_id ).toBe( parseInt( wp( CLI, `user get ${ email } --field=ID` ).trim(), 10 ) );
			expect( JSON.stringify( ignored ), 'the line carries no email' ).not.toContain( email );
		} finally {
			setEnvOverrides( {} );
			await page.context().clearCookies();
			try { wp( CLI, `user delete ${ email } --yes` ); } catch ( e ) { /* already gone */ }
		}
	} );

	test( 'an API outage fails the sync (http_500), keeps the snapshot, and logins keep working', async ( { page, request } ) => {
		const before = wp( CLI, `option get ${ SNAPSHOT } --format=json` );
		await mockMode( request, '500' );
		try {
			const result = wpResult( CLI, 'vip-sso sync' );
			expect( result.code ).not.toBe( 0 );
			expect( result.out ).toContain( '(http_500)' );
			expect( wp( CLI, `option get ${ SNAPSHOT } --format=json` ), 'last-known-good snapshot untouched' ).toBe( before );
			expect( wp( CLI, 'vip-sso status' ) ).toMatch( /dashboard_users_indexed\s+3/ );

			// The API is down right now; authentication does not notice.
			await setUserGroups( request, 'dash-member-user', [] );
			await loginViaKeycloak( page, BASE, 'dash-member-user' );
			await expect( page.locator( '#wpadminbar' ) ).toBeVisible();
			expect( roles( 'dash-member-user@example.test' ) ).toEqual( [ 'author' ] );
		} finally {
			await mockMode( request, 'ok' );
		}
	} );
} );
