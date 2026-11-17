// @ts-check
const { test, expect } = require( '@playwright/test' );
const { KC, loginViaKeycloak, setClientAttributes, setUserGroups } = require( './helpers' );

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
 * in: the response ends a session only of the user who signed out.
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

/**
 * PA-vip-sso-035, SecUnit ruling. On the subdomain multisite (8094, plugin
 * network-activated) the main site is the network's only SP, so the IdP
 * answers a sign-out started on sub.localhost at the main site's /sso/sls.
 * Host-only cookies (COOKIE_DOMAIN '') let the same browser hold a separate
 * main-site session of the same user; it ends with every other session of
 * that user when the subsite sends the LogoutRequest, as an IdP logout would
 * (PA-vip-sso-151), so the response lands signed out. Keycloak's 8094 client has no logout
 * URL in the realm export, so it is set for this test and restored.
 */
test( 'signing out on a subsite on another host also ends the same user\'s main-site session in that browser', async ( { page, request } ) => {
	const MAIN = 'http://localhost:8094';
	const SUB = 'http://sub.localhost:8094';
	const previous = await setClientAttributes( request, `${ MAIN }/`, { saml_single_logout_service_url_redirect: `${ MAIN }/sso/sls` } );

	try {
		await setUserGroups( request, 'editor-user', [ 'CMS-Editors' ] );
		await page.context().clearCookies();

		// Signed in on the subsite (forwarded from the main-site ACS), then on the main site.
		await page.goto( `${ SUB }/wp-login.php` );
		await page.locator( '#login-via-sso' ).click();
		await page.waitForURL( /localhost:8091/, { timeout: 15000 } );
		await page.locator( '#username' ).fill( 'editor-user' );
		await page.locator( '#password' ).fill( 'editor-pass' );
		await page.locator( '#kc-login' ).click();
		await page.waitForURL( /sub\.localhost:8094\/wp-admin\//, { timeout: 20000 } );
		await loginViaKeycloak( page, MAIN, 'editor-user' );
		await expect( page.locator( '#wpadminbar' ), 'signed in on the main site too' ).toBeVisible();
		const cookieHosts = ( await page.context().cookies() ).filter( ( c ) => c.name.startsWith( 'wordpress_logged_in_' ) ).map( ( c ) => c.domain );
		expect( cookieHosts.sort(), 'two host-only sessions' ).toEqual( [ 'localhost', 'sub.localhost' ] );

		// Sign out on the subsite.
		await page.goto( `${ SUB }/wp-admin/` );
		const visited = [];
		page.on( 'request', ( r ) => visited.push( r.url() ) );
		const href = await page.locator( '#wp-admin-bar-logout a' ).getAttribute( 'href' );
		await page.goto( href );
		await expect( page ).toHaveURL( new RegExp( `^${ MAIN }/?$` ) );
		expect( visited.some( ( u ) => u.startsWith( `${ MAIN }/sso/sls` ) && u.includes( 'SAMLResponse=' ) ), 'the IdP answered at the main site' ).toBe( true );

		await page.goto( `${ SUB }/wp-admin/` );
		await expect( page, 'signed out of the subsite' ).toHaveURL( /wp-login\.php/ );
		await page.goto( `${ MAIN }/wp-admin/` );
		await expect( page, 'and of the main site' ).toHaveURL( /wp-login\.php/ );
	} finally {
		await setClientAttributes( request, `${ MAIN }/`, { saml_single_logout_service_url_redirect: previous.saml_single_logout_service_url_redirect ?? '' } );
	}
} );

/**
 * PA-vip-sso-158 (0.12.0 follow-up): the other direction over the default
 * HTTP-Redirect binding, mirroring the POST case in
 * slo-post-binding-multisite.spec.js. A sign-out started on the MAIN site of
 * the 8094 network ends the same user's subsite session too, before the
 * browser leaves for the IdP (PA-vip-sso-151), the IdP answers at the main
 * site's /sso/sls with the LogoutResponse in the query string (Redirect, not
 * POST), and the Keycloak session is gone. The Keycloak client's logout URL
 * is set for this test and restored, as above.
 */
test( 'signing out on the main site over the Redirect binding also ends the same user\'s subsite session on another host', async ( { page, request } ) => {
	const MAIN = 'http://localhost:8094';
	const SUB = 'http://sub.localhost:8094';
	const previous = await setClientAttributes( request, `${ MAIN }/`, { saml_single_logout_service_url_redirect: `${ MAIN }/sso/sls` } );

	try {
		await setUserGroups( request, 'editor-user', [ 'CMS-Editors' ] );
		await page.context().clearCookies();

		// Signed in on the subsite (forwarded from the main-site ACS), then on the main site.
		await page.goto( `${ SUB }/wp-login.php` );
		await page.locator( '#login-via-sso' ).click();
		await page.waitForURL( /localhost:8091/, { timeout: 15000 } );
		await page.locator( '#username' ).fill( 'editor-user' );
		await page.locator( '#password' ).fill( 'editor-pass' );
		await page.locator( '#kc-login' ).click();
		await page.waitForURL( /sub\.localhost:8094\/wp-admin\//, { timeout: 20000 } );
		await loginViaKeycloak( page, MAIN, 'editor-user' );
		await expect( page.locator( '#wpadminbar' ), 'signed in on the main site too' ).toBeVisible();
		const cookieHosts = ( await page.context().cookies() ).filter( ( c ) => c.name.startsWith( 'wordpress_logged_in_' ) ).map( ( c ) => c.domain );
		expect( cookieHosts.sort(), 'two host-only sessions' ).toEqual( [ 'localhost', 'sub.localhost' ] );

		// Sign out on the main site.
		await page.goto( `${ MAIN }/wp-admin/` );
		const requests = [];
		page.on( 'request', ( r ) => requests.push( { url: r.url(), method: r.method() } ) );
		const href = await page.locator( '#wp-admin-bar-logout a' ).getAttribute( 'href' );
		expect( href ).toContain( 'action=logout' );
		await page.goto( href );
		await expect( page, 'landed on the main-site home page' ).toHaveURL( new RegExp( `^${ MAIN }/?$` ), { timeout: 20000 } );
		await expect( page.locator( '.wp-die-message' ), 'no error page' ).toHaveCount( 0 );

		const answers = requests.filter( ( r ) => r.url.startsWith( `${ MAIN }/sso/sls` ) );
		expect( answers.some( ( r ) => 'GET' === r.method && r.url.includes( 'SAMLResponse=' ) ), 'the IdP answered at the main site, in the query string' ).toBe( true );
		expect( answers.some( ( r ) => 'POST' === r.method ), 'and nothing was POSTed: this is the Redirect binding' ).toBe( false );
		expect( requests.some( ( r ) => r.url.startsWith( `${ SUB }/sso/sls` ) ), 'the subsite is not an SP: no logout message goes there' ).toBe( false );

		await page.goto( `${ MAIN }/wp-admin/` );
		await expect( page, 'signed out of the main site' ).toHaveURL( /wp-login\.php/ );
		// Ended before the browser left for the IdP, as an IdP logout would (PA-vip-sso-151).
		await page.goto( `${ SUB }/wp-admin/` );
		await expect( page, 'and of the subsite' ).toHaveURL( /wp-login\.php/ );

		// The Keycloak session is gone: starting SSO again shows its login form.
		await page.goto( `${ MAIN }/wp-login.php` );
		await page.locator( '#login-via-sso' ).click();
		await page.waitForURL( /localhost:8091/, { timeout: 15000 } );
		await expect( page.locator( '#username' ), 'Keycloak session gone: login form shown' ).toBeVisible();
	} finally {
		await setClientAttributes( request, `${ MAIN }/`, { saml_single_logout_service_url_redirect: previous.saml_single_logout_service_url_redirect ?? '' } );
	}
} );
