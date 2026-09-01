// @ts-check
const { test, expect } = require( '@playwright/test' );
const { loginLocally } = require( './helpers' );

const BASE = 'http://localhost:8093';

/** VIP_SAML_KILL_SWITCH=true on this instance (run.sh): the "no in-band break-glass" story. */
test.describe( 'Kill switch (VIP_SAML_KILL_SWITCH)', () => {
	test( 'no SSO login link renders on wp-login.php', async ( { page } ) => {
		await page.goto( `${ BASE }/wp-login.php` );
		await expect( page.locator( '#login-via-sso' ) ).toHaveCount( 0 );
	} );

	test( 'the SSO endpoint does not redirect to the IdP - config is fully empty', async ( { page } ) => {
		// finalize() returns [] on the kill switch; instance() is then false
		// and action_login() bails instead of redirecting.
		await page.goto( `${ BASE }/sso/login/` );
		await expect( page ).not.toHaveURL( /localhost:8091/ );
	} );

	test( 'local password login still works - kill switch is a fallback, not a lockout', async ( { page } ) => {
		await loginLocally( page, BASE );
		await expect( page.locator( '#wpadminbar' ) ).toBeVisible();
	} );

	test( 'the kill-switch admin banner renders for a logged-in administrator', async ( { page } ) => {
		await loginLocally( page, BASE );
		await expect( page.getByText( 'VIP SSO kill switch is ON.' ) ).toBeVisible();
	} );
} );
