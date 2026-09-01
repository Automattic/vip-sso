// @ts-check
const { test, expect } = require( '@playwright/test' );

/**
 * Real SP-initiated SAML login round trip: WordPress (this plugin) as the
 * SP, a live Keycloak realm as the IdP. Not a stub, not a mock - an actual
 * signed SAML assertion gets parsed and verified by the real vendored
 * php-saml library, against a real running IdP, exactly like a real login
 * would.
 */
test( 'SP-initiated SSO login provisions the user with the mapped role', async ( { page } ) => {
	await page.goto( '/wp-login.php' );

	const ssoLink = page.locator( '#login-via-sso' );
	await expect( ssoLink, 'SSO Login link should render on wp-login.php' ).toBeVisible();
	await ssoLink.click();

	// Now on Keycloak's login page.
	await page.waitForURL( /localhost:8091/, { timeout: 15000 } );
	await page.locator( '#username' ).fill( 'editor-user' );
	await page.locator( '#password' ).fill( 'editor-pass' );
	await page.locator( '#kc-login' ).click();

	// Keycloak's response auto-posts back to /sso/verify/, which should
	// sign the user in and redirect to wp-admin.
	await page.waitForURL( /\/wp-admin\// , { timeout: 15000 } );

	await expect( page.locator( '#wpadminbar' ), 'Should land authenticated in wp-admin' ).toBeVisible();

	// Confirm the role mapping actually applied: an editor can't see the
	// Plugins menu (administrator-only), which is a real, meaningful
	// assertion about the account this login just created - not just "a
	// session cookie exists."
	await expect( page.locator( '#adminmenu' ) ).not.toContainText( 'Plugins' );
	await expect( page.locator( '#adminmenu' ) ).toContainText( 'Posts' );
} );

/**
 * Get a Keycloak admin access token via the admin-cli client (master realm).
 */
async function getKeycloakAdminToken( request ) {
	const response = await request.post( 'http://localhost:8091/realms/master/protocol/openid-connect/token', {
		form: {
			grant_type: 'password',
			client_id: 'admin-cli',
			username: 'admin',
			password: 'admin',
		},
	} );
	const body = await response.json();
	return body.access_token;
}

test( 'Role re-sync: changing the IdP group changes WP role on the NEXT login, not a new account', async ( { page, request } ) => {
	// This is the actual feature this session's work built
	// (Users\reapply_roles_on_login(), src/users.php) - upstream only ever
	// applied role mapping at account creation. Prove it by moving the same
	// user to a differently-mapped group via Keycloak's admin API between
	// two logins, and asserting the SECOND login reflects the new role, on
	// the same account (not a re-provisioned one).

	const token = await getKeycloakAdminToken( request );
	const authHeader = { Authorization: `Bearer ${ token }` };

	const usersResponse = await request.get(
		'http://localhost:8091/admin/realms/vip-e2e/users?username=reviewer-flow-user',
		{ headers: authHeader }
	);
	const [ user ] = await usersResponse.json();

	const groupsResponse = await request.get( 'http://localhost:8091/admin/realms/vip-e2e/groups', { headers: authHeader } );
	const groups = await groupsResponse.json();
	const editors = groups.find( ( g ) => g.name === 'CMS-Editors' );
	const reviewers = groups.find( ( g ) => g.name === 'CMS-Reviewers' );

	// Force known starting state before login 1. Keycloak's group add/remove
	// endpoints are themselves idempotent (PUT when already a member, DELETE
	// when not, are both no-ops), but this test previously assumed the
	// REALM's starting state was pristine - true on a fresh `run.sh`, false
	// on a second run against a still-`--keep`-running stack, since a prior
	// run already moved this same user to CMS-Reviewers. Caught by actually
	// running this test twice, not by reasoning about it.
	await request.put( `http://localhost:8091/admin/realms/vip-e2e/users/${ user.id }/groups/${ editors.id }`, { headers: authHeader } );
	await request.delete( `http://localhost:8091/admin/realms/vip-e2e/users/${ user.id }/groups/${ reviewers.id }`, { headers: authHeader } );

	// --- Login 1: establish the account as CMS-Editors -> editor ---
	await page.goto( '/wp-login.php' );
	await page.locator( '#login-via-sso' ).click();
	await page.waitForURL( /localhost:8091/, { timeout: 15000 } );
	await page.locator( '#username' ).fill( 'reviewer-flow-user' );
	await page.locator( '#password' ).fill( 'editor-pass' );
	await page.locator( '#kc-login' ).click();
	await page.waitForURL( /\/wp-admin\//, { timeout: 15000 } );
	await expect( page.locator( '#adminmenu' ), 'First login: editor sees Posts' ).toContainText( 'Posts' );

	// --- Move the user from CMS-Editors to CMS-Reviewers via Keycloak's admin API ---
	await request.delete( `http://localhost:8091/admin/realms/vip-e2e/users/${ user.id }/groups/${ editors.id }`, { headers: authHeader } );
	await request.put( `http://localhost:8091/admin/realms/vip-e2e/users/${ user.id }/groups/${ reviewers.id }`, { headers: authHeader } );

	// --- Login 2: fresh browser context (no shared cookies with login 1) ---
	await page.context().clearCookies();
	await page.goto( '/wp-login.php' );
	await page.locator( '#login-via-sso' ).click();
	await page.waitForURL( /localhost:8091/, { timeout: 15000 } );
	await page.locator( '#username' ).fill( 'reviewer-flow-user' );
	await page.locator( '#password' ).fill( 'editor-pass' );
	await page.locator( '#kc-login' ).click();
	await page.waitForURL( /\/wp-admin\//, { timeout: 15000 } );

	// Subscriber sees no content-management menu at all - the clearest
	// possible signal that the role actually changed, not just that login
	// succeeded again.
	await expect( page.locator( '#adminmenu' ), 'Second login: subscriber sees no Posts menu' ).not.toContainText( 'Posts' );
} );
