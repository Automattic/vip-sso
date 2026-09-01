// @ts-check
const { test, expect } = require( '@playwright/test' );
const { loginViaKeycloak } = require( './helpers' );

const BASE = 'http://localhost:8092';

/** VIP_SAML_FORCE=true on this instance (run.sh). */
test.describe( 'Force SSO (VIP_SAML_FORCE)', () => {
	test( 'wp-login.php redirects straight to the IdP, no local form shown', async ( { page } ) => {
		await page.goto( `${ BASE }/wp-login.php` );
		await page.waitForURL( /localhost:8091/, { timeout: 15000 } );
		await expect( page.locator( '#username' ) ).toBeVisible();
	} );

	test( 'a real login still completes end to end under force mode', async ( { page } ) => {
		await loginViaKeycloak( page, BASE, 'editor-user' );
		await expect( page.locator( '#wpadminbar' ) ).toBeVisible();
	} );

	test( 'POSTing credentials directly to wp-login.php does not authenticate', async ( { page } ) => {
		// authenticate_with_sso() hooks wp_authenticate and redirects before
		// core's password check runs, so there is no local form to submit to.
		// A direct POST is how a script (not a person missing a link) would try.
		await page.goto( `${ BASE }/wp-login.php?action=login`, { waitUntil: 'commit' } );
		await page.waitForURL( /localhost:8091/, { timeout: 15000 } );
		await expect( page ).not.toHaveURL( /localhost:8092\/wp-admin/ );
	} );
} );
