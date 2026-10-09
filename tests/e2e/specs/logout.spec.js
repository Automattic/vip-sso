// @ts-check
const { test, expect } = require( '@playwright/test' );
const { KC, loginViaKeycloak } = require( './helpers' );

const BASE = 'http://localhost:8090';

/**
 * SP-initiated single logout. Logging out of WordPress sends the IdP a
 * LogoutRequest (Security\single_logout_at_idp on wp_logout, ahead of
 * upstream's go_home), the IdP ends its session and answers at /sso/sls,
 * and the user lands on the home page. Proof that the IdP session is gone:
 * starting SSO again shows Keycloak's login form instead of signing in
 * silently.
 */
test( 'logging out of WordPress also ends the IdP session, and lands on the home page', async ( { page } ) => {
	await loginViaKeycloak( page, BASE, 'editor-user' );

	const visited = [];
	page.on( 'request', ( r ) => visited.push( r.url() ) );

	const href = await page.locator( '#wp-admin-bar-logout a' ).getAttribute( 'href' );
	expect( href ).toContain( 'action=logout' );
	await page.goto( href );

	await expect( page ).toHaveURL( new RegExp( `^${ BASE }/?$` ) );
	expect( visited.some( ( u ) => u.startsWith( `${ KC }/realms/vip-e2e/protocol/saml` ) && u.includes( 'SAMLRequest=' ) ), 'a LogoutRequest went to the IdP' ).toBe( true );
	expect( visited.some( ( u ) => u.startsWith( `${ BASE }/sso/sls` ) && u.includes( 'SAMLResponse=' ) ), 'the IdP answered at /sso/sls' ).toBe( true );

	// WordPress session gone.
	await page.goto( `${ BASE }/wp-admin/` );
	await expect( page ).toHaveURL( /wp-login\.php/ );

	// IdP session gone: SSO asks for credentials again instead of silently signing in.
	await page.locator( '#login-via-sso' ).click();
	await page.waitForURL( /localhost:8091/, { timeout: 15000 } );
	await expect( page.locator( '#username' ), 'Keycloak login form shown' ).toBeVisible();
} );

/**
 * PA-vip-sso-035 (red-team V-04). The IdP's signed LogoutResponse answers a
 * request this site sent, not a browser. User A signs out but never follows
 * the response (its URL is held at the IdP's redirect); user B, signed in
 * in another browser, opens it. It is accepted (genuine, answers a request
 * the site sent, first use) and lands on home as before, but B stays signed
 * in. A's own session already ended at the sign-out itself.
 */
test( 'a logout response kept by one user does not sign out another user who opens it', async ( { browser } ) => {
	const contextA = await browser.newContext();
	const contextB = await browser.newContext();

	try {
		const pageA = await contextA.newPage();
		await loginViaKeycloak( pageA, BASE, 'editor-user' );

		// Sign out with A's cookies, following each redirect by hand: WordPress
		// to Keycloak, then Keycloak's answer, which is kept instead of opened.
		const href = await pageA.locator( '#wp-admin-bar-logout a' ).getAttribute( 'href' );
		expect( href ).toContain( 'action=logout' );
		let kept = null;
		let next = href;
		for ( let hops = 0; next && hops < 6; hops++ ) {
			if ( next.startsWith( `${ BASE }/sso/sls` ) ) {
				kept = next;
				break;
			}
			const response = await contextA.request.get( next, { maxRedirects: 0 } );
			next = response.headers().location ? new URL( response.headers().location, next ).href : null;
		}
		expect( kept, 'the IdP answered with a LogoutResponse URL for /sso/sls' ).toContain( 'SAMLResponse=' );

		// A is signed out of WordPress without ever opening the response.
		await pageA.goto( `${ BASE }/wp-admin/` );
		await expect( pageA ).toHaveURL( /wp-login\.php/ );

		// B signs in elsewhere and opens A's response.
		const pageB = await contextB.newPage();
		await loginViaKeycloak( pageB, BASE, 'reviewer-flow-user' );
		await expect( pageB.locator( '#wpadminbar' ) ).toBeVisible();

		await pageB.goto( kept );
		await expect( pageB, 'accepted and landed on home as before' ).toHaveURL( new RegExp( `^${ BASE }/?$` ) );

		await pageB.goto( `${ BASE }/wp-admin/` );
		await expect( pageB, 'B is still signed in' ).toHaveURL( /\/wp-admin\/$/ );
		await expect( pageB.locator( '#wpadminbar' ) ).toBeVisible();

		// The response was used once: a second opening is refused.
		const again = await pageB.request.get( kept, { maxRedirects: 0 } );
		expect( again.status(), 'claimed once' ).toBe( 400 );
	} finally {
		await contextA.close();
		await contextB.close();
	}
} );
