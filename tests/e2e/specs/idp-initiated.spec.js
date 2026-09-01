// @ts-check
const { test, expect } = require( '@playwright/test' );
const { KC, setUserGroups } = require( './helpers' );

const BASE = 'http://localhost:8090';

/**
 * IdP-initiated SSO: the user starts at the IdP (a portal tile, not
 * wp-login.php), and Keycloak posts an unsolicited response with no
 * InResponseTo and no RelayState. Every other spec is SP-initiated. The
 * realm's 8090 client sets saml_idp_initiated_sso_url_name=vip-e2e-default.
 */
test( 'IdP-initiated login (unsolicited response) signs the user in and lands on wp-admin', async ( { page, request } ) => {
	await setUserGroups( request, 'editor-user', [ 'CMS-Editors' ] );
	await page.context().clearCookies();

	await page.goto( `${ KC }/realms/vip-e2e/protocol/saml/clients/vip-e2e-default` );
	if ( await page.locator( '#username' ).count() ) {
		await page.locator( '#username' ).fill( 'editor-user' );
		await page.locator( '#password' ).fill( 'editor-pass' );
		await page.locator( '#kc-login' ).click();
	}

	// No RelayState: upstream's get_redirection_url() falls back to admin_url().
	await page.waitForURL( /localhost:8090\/wp-admin\//, { timeout: 15000 } );
	await expect( page.locator( '#wpadminbar' ) ).toBeVisible();
	await expect( page.locator( '#adminmenu' ) ).toContainText( 'Posts' );
} );
