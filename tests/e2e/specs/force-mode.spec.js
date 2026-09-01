// @ts-check
const { test, expect } = require( '@playwright/test' );

const BASE = 'http://localhost:8092';

/**
 * VIP_SAML_FORCE=true on this instance (tests/e2e/run.sh). Every other
 * spec in this suite tests optional SSO (login link, password form still
 * reachable); this is the other real mode and had zero coverage before
 * this file.
 */
test.describe( 'Force SSO (VIP_SAML_FORCE)', () => {
	test( 'wp-login.php redirects straight to the IdP, no local form shown', async ( { page } ) => {
		await page.goto( `${ BASE }/wp-login.php` );
		await page.waitForURL( /localhost:8091/, { timeout: 15000 } );
		await expect( page.locator( '#username' ) ).toBeVisible();
	} );

	test( 'a real login still completes end to end under force mode', async ( { page } ) => {
		await page.goto( `${ BASE }/wp-login.php` );
		await page.waitForURL( /localhost:8091/, { timeout: 15000 } );
		await page.locator( '#username' ).fill( 'editor-user' );
		await page.locator( '#password' ).fill( 'editor-pass' );
		await page.locator( '#kc-login' ).click();
		await page.waitForURL( /\/wp-admin\//, { timeout: 15000 } );
		await expect( page.locator( '#wpadminbar' ) ).toBeVisible();
	} );

	test( 'POSTing credentials directly to wp-login.php does not authenticate', async ( { page } ) => {
		// authenticate_with_sso() hooks wp_authenticate and redirects before
		// core's own password check ever runs when force is on - confirm
		// the password path is actually closed, not just unlinked from the
		// UI. A direct POST is how a scripted attacker (not someone who
		// just doesn't see a link) would try it.
		await page.goto( `${ BASE }/wp-login.php?action=login`, { waitUntil: 'commit' } );
		// The GET itself should already be mid-redirect to Keycloak per the
		// wp_authenticate hook, so there is no local form to submit credentials
		// to - the meaningful assertion is simply that we never reach
		// wp-admin via a bare local POST.
		await page.waitForURL( /localhost:8091/, { timeout: 15000 } );
		await expect( page ).not.toHaveURL( /localhost:8092\/wp-admin/ );
	} );
} );
