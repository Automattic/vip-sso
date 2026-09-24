// @ts-check
const { test, expect } = require( '@playwright/test' );
const { loginViaKeycloak, loginLocally, setUserGroups, wp, configureUiInstance } = require( './helpers' );

const BASE = 'http://localhost:8095';
const CLI = 'cli-uiconfig';

/**
 * Forced SSO chosen on the screen (upstream's "SSO Status" field set to
 * "Force Redirect") rather than by VIP_SAML_FORCE: the instance with no
 * VIP_SAML_* constants, so the UI value is what Security\force_sso() sees.
 * force-mode.spec.js covers the constant; this covers the other source.
 */
test.describe( 'Force Redirect chosen in the settings screen', () => {
	test.beforeAll( async ( { request } ) => {
		await configureUiInstance( request ); // SSO Status: "Display log-in link"
	} );

	test.afterAll( () => {
		wp( CLI, 'option update sso_enabled link' ); // whatever happened above
	} );

	test( 'switching SSO Status to Force Redirect forces SSO, and switching back restores the login form', async ( { page, browser, request } ) => {
		await loginLocally( page, BASE );
		await page.goto( `${ BASE }/wp-admin/options-general.php` );
		await page.locator( '#sso_enabled' ).selectOption( 'force' );
		await page.locator( '#submit' ).click();
		await page.waitForURL( /options-general\.php/ );
		await expect( page.locator( '#sso_enabled' ) ).toHaveValue( 'force' );

		expect( wp( CLI, 'vip-sso status' ) ).toMatch( /force_sso\s+yes/ );

		// Signed out, wp-login.php no longer offers a form: it sends you to the IdP.
		const bounce = await request.get( `${ BASE }/wp-login.php` );
		expect( bounce.url() ).toMatch( /^http:\/\/localhost:8091\/realms\/vip-e2e\// );

		// And a real login completes that way.
		await setUserGroups( request, 'ui-unmapped-user', [] );
		const fresh = await browser.newContext();
		const other = await fresh.newPage();
		await loginViaKeycloak( other, BASE, 'ui-unmapped-user' );
		await expect( other.locator( '#wpadminbar' ) ).toBeVisible();
		await fresh.close();

		// Revert through the same screen, on the still-signed-in admin session.
		await page.goto( `${ BASE }/wp-admin/options-general.php` );
		await page.locator( '#sso_enabled' ).selectOption( 'link' );
		await page.locator( '#submit' ).click();
		await page.waitForURL( /options-general\.php/ );

		expect( wp( CLI, 'vip-sso status' ) ).toMatch( /force_sso\s+no/ );
		const form = await request.get( `${ BASE }/wp-login.php`, { maxRedirects: 0 } );
		expect( form.status() ).toBe( 200 );
		expect( await form.text() ).toContain( 'id="login-via-sso"' );
	} );
} );
