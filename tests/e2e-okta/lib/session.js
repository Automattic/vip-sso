// @ts-check
// Small helpers shared by the PA-vip-sso-155 specs: a fresh browser context per
// sign-in (so Okta shows its form), the local administrator login, and axe.
const path = require( 'path' );
const { expect } = require( './pw' );

/**
 * Run fn with a page in a brand new browser context (no Okta session, no
 * WordPress cookies), and close the context afterwards.
 *
 * @template T
 * @param {import('@playwright/test').Browser} browser
 * @param {(page: import('@playwright/test').Page) => Promise<T>} fn
 * @return {Promise<T>}
 */
async function inFreshContext( browser, fn ) {
	const context = await browser.newContext();
	try {
		return await fn( await context.newPage() );
	} finally {
		await context.close();
	}
}

/**
 * Sign in with the local administrator the instance is installed with
 * (run.sh creates e2e-admin; fixture credentials, not an Okta account).
 * The Okta single site leaves SSO optional, so the password form works.
 */
async function loginLocally( page, base, user = 'e2e-admin', pass = 'e2e-admin-pass' ) {
	await page.goto( `${ base }/wp-login.php` );
	await page.locator( '#user_login' ).fill( user );
	await page.locator( '#user_pass' ).fill( pass );
	await page.locator( '#wp-submit' ).click();
	await page.waitForURL( /\/wp-admin\//, { timeout: 20000 } );
	await expect( page.locator( '#wpadminbar' ) ).toBeVisible();
}

/** AxeBuilder from the copy tests/e2e installs. */
function axeBuilder() {
	return require( require.resolve( '@axe-core/playwright', { paths: [ path.join( __dirname, '..', '..', 'e2e', 'node_modules' ) ] } ) ).default;
}

module.exports = { inFreshContext, loginLocally, axeBuilder };
