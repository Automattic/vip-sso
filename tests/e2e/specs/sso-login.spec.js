// @ts-check
const { test, expect } = require( '@playwright/test' );
const { loginViaKeycloak, setUserGroups } = require( './helpers' );

const BASE = 'http://localhost:8090';

/**
 * Real SP-initiated SAML round trip: WordPress (this plugin) as the SP, a
 * live Keycloak realm as the IdP. The vendored php-saml verifies a real
 * signed assertion.
 */
test( 'SP-initiated SSO login provisions the user with the mapped role', async ( { page, request } ) => {
	await setUserGroups( request, 'editor-user', [ 'CMS-Editors' ] );

	await page.goto( `${ BASE }/wp-login.php` );
	await expect( page.locator( '#login-via-sso' ), 'SSO Login link renders on wp-login.php' ).toBeVisible();

	await loginViaKeycloak( page, BASE, 'editor-user' );

	await expect( page.locator( '#wpadminbar' ), 'lands authenticated in wp-admin' ).toBeVisible();
	// Role mapping applied: an editor sees Posts but not the admin-only Plugins menu.
	await expect( page.locator( '#adminmenu' ) ).not.toContainText( 'Plugins' );
	await expect( page.locator( '#adminmenu' ) ).toContainText( 'Posts' );
} );

/**
 * Role re-sync (Users\reapply_roles_on_login): moving the same user to a
 * differently-mapped IdP group changes the WP role on the next login, on
 * the same account. Group state is pinned first so the test is idempotent
 * against a --keep stack.
 */
test( 'Role re-sync: changing the IdP group changes WP role on the NEXT login, not a new account', async ( { page, request } ) => {
	await setUserGroups( request, 'reviewer-flow-user', [ 'CMS-Editors' ] );
	await loginViaKeycloak( page, BASE, 'reviewer-flow-user' );
	await expect( page.locator( '#adminmenu' ), 'First login: editor sees Posts' ).toContainText( 'Posts' );

	await setUserGroups( request, 'reviewer-flow-user', [ 'CMS-Reviewers' ] );
	await page.context().clearCookies();
	await loginViaKeycloak( page, BASE, 'reviewer-flow-user' );

	await expect( page.locator( '#adminmenu' ), 'Second login: subscriber sees no Posts menu' ).not.toContainText( 'Posts' );
} );
