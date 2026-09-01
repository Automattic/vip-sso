// @ts-check
const { test, expect } = require( '@playwright/test' );

const BASE = 'http://localhost:8093';

/**
 * VIP_SAML_KILL_SWITCH=true on this instance (tests/e2e/run.sh). This is
 * the single most important safety mechanism in the whole design - the
 * "no in-band break-glass" story DESIGN.md leads with - and it had zero
 * e2e coverage before this file.
 */
test.describe( 'Kill switch (VIP_SAML_KILL_SWITCH)', () => {
	test( 'no SSO login link renders on wp-login.php', async ( { page } ) => {
		await page.goto( `${ BASE }/wp-login.php` );
		await expect( page.locator( '#login-via-sso' ) ).toHaveCount( 0 );
	} );

	test( 'the SSO endpoint does not redirect to the IdP - config is fully empty', async ( { page } ) => {
		// force_sso()/finalize() both short-circuit to empty/false on the kill
		// switch; instance() then returns false, so action_login() should
		// bail rather than attempt a redirect to Keycloak.
		await page.goto( `${ BASE }/sso/login/` );
		await expect( page ).not.toHaveURL( /localhost:8091/ );
	} );

	test( 'local password login still works - kill switch is a fallback, not a lockout', async ( { page } ) => {
		await page.goto( `${ BASE }/wp-login.php` );
		await page.locator( '#user_login' ).fill( 'admin' );
		await page.locator( '#user_pass' ).fill( 'admin' );
		await page.locator( '#wp-submit' ).click();
		await page.waitForURL( /\/wp-admin\// );
		await expect( page.locator( '#wpadminbar' ) ).toBeVisible();
	} );

	test( 'the kill-switch admin banner renders for a logged-in administrator', async ( { page } ) => {
		await page.goto( `${ BASE }/wp-login.php` );
		await page.locator( '#user_login' ).fill( 'admin' );
		await page.locator( '#user_pass' ).fill( 'admin' );
		await page.locator( '#wp-submit' ).click();
		await page.waitForURL( /\/wp-admin\// );

		await expect( page.getByText( 'VIP SSO kill switch is ON.' ) ).toBeVisible();
	} );
} );
