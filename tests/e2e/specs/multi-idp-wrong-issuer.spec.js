// @ts-check
const { test, expect } = require( '@playwright/test' );
const { KC } = require( './helpers' );
const {
	BASE, REALM_A, REALM_B, ENTITY_A, A_DOMAIN, IDP_META, NAMES, HAS,
	ensureClient, removeClient, createKcUser, removeKcUser, entryB, setIdps, clearIdps, setFlag, removeFlag,
	userId, userMeta, removeWpUser, sessionCount, eventsDuring, startUrl, signIn, expectRefused,
} = require( './multi-idp' );

/**
 * 0.18.0 (plan 6.1 control 1 and 10.2; PA-vip-sso-219): "signed by someone else, claims A's issuer".
 *
 * The look-alike container hosts a fifth IdP, `spoof` (spoof.localhost:8220, lookalike/lib/lookalike.php),
 * whose entity ID is realm A's and whose signing key is its own. wordpress-multiidp (8107) trusts A as
 * its primary and B as `brand-b`, so there are two IdPs and the response's Issuer picks the trust root.
 * A real browser sign-in starts at the site; the request that goes to A's Keycloak URL is redirected, in
 * the browser, to the spoof IdP with the same query, so the site's own AuthnRequest (its ID, its
 * RelayState) is answered by an IdP that is not A. The response asserts a victim's address and the
 * administrator group, and carries A's Issuer. The site must pick A as the trust root from the Issuer
 * and refuse the response at the signature: 400, no session, no change to the victim's account.
 *
 * Genuinely signed, never tampered bytes (lesson 2026-10-01): the spoof IdP signs what it issues with a
 * real key. The cross-checks are that the captured response does carry A's Issuer and a signature, so
 * the refusal cannot be a malformed message, and that a real A sign-in on the same site works.
 */

const VICTIM = 'mi-victim';
const VICTIM_EMAIL = `mi-victim@${ A_DOMAIN }`;
const SPOOF_SSO = 'http://spoof.localhost:8220/simplesaml/module.php/saml/idp/singleSignOnService';

test.describe.configure( { mode: 'serial' } );
test.skip( ! HAS.registry || ! HAS.pipeline, 'the registry (PA-213) or the pipeline (PA-214) is not in src/ yet' );

test.describe( 'Multi-IdP: a response signed by another key under A\'s issuer is refused', () => {
	test.beforeAll( async ( { request } ) => {
		await ensureClient( request, REALM_A, BASE );
		await ensureClient( request, REALM_B, BASE );
		await createKcUser( request, REALM_A, VICTIM, VICTIM_EMAIL );
		removeWpUser( VICTIM_EMAIL );
		setIdps( [ await entryB( request ) ] );
	} );

	test.afterAll( async ( { request } ) => {
		clearIdps();
		removeFlag( 'e2e-multiidp-force' );
		removeWpUser( VICTIM_EMAIL );
		await removeKcUser( request, REALM_A, VICTIM );
		await removeClient( request, REALM_A, BASE );
		await removeClient( request, REALM_B, BASE );
	} );

	test( 'control: a real A sign-in on the same site works and binds the victim to A', async ( { browser } ) => {
		const ctx = await browser.newContext();
		try {
			await signIn( await ctx.newPage(), startUrl( 'primary' ), VICTIM );
			expect( userMeta( userId( VICTIM_EMAIL ), IDP_META ) ).toBe( ENTITY_A );
		} finally {
			await ctx.close();
		}
	} );

	test( 'the spoof IdP answers the site\'s own request with A\'s issuer and its own key: refused, no session, victim unchanged', async ( { browser } ) => {
		const id = userId( VICTIM_EMAIL );
		const roles = wpRoles( id );
		const sessions = sessionCount( id );
		const ctx = await browser.newContext();
		try {
			const page = await ctx.newPage();
			// Playwright routes only the first request of a redirect chain, so intercept the site's own start,
			// read its redirect to A's Keycloak, and send the browser to the spoof IdP instead, query intact.
			await page.route( ( url ) => url.href.startsWith( `${ BASE }/sso/login/` ), async ( route ) => {
				const res = await route.fetch( { maxRedirects: 0 } );
				const query = new URL( res.headers().location ).search;
				return route.fulfill( { status: 302, headers: { location: `${ SPOOF_SSO }${ query }` } } );
			} );

			let posted = '';
			page.on( 'request', ( r ) => {
				if ( r.url().startsWith( `${ BASE }/sso/verify` ) && 'POST' === r.method() ) {
					posted = Buffer.from( new URLSearchParams( r.postData() || '' ).get( 'SAMLResponse' ) || '', 'base64' ).toString( 'utf8' );
				}
			} );

			let response;
			const events = await eventsDuring( async () => {
				const acs = page.waitForResponse( ( r ) => r.url().startsWith( `${ BASE }/sso/verify` ) && 'POST' === r.request().method(), { timeout: 40000 } );
				await page.goto( startUrl( 'primary' ) );
				await page.waitForURL( /spoof\.localhost:8220/, { timeout: 15000 } );
				await page.locator( 'input[name="username"]' ).fill( 'spoof-user' );
				await page.locator( 'input[name="password"]' ).fill( 'lookalike-pass' );
				await page.locator( 'input[name="password"]' ).press( 'Enter' );
				response = await acs;
			} );

			// The attack reached the site as built: A's Issuer, a signature, the victim's address.
			expect( posted, 'the posted response carries A\'s entity ID as its Issuer' ).toContain( ENTITY_A );
			expect( posted, 'the posted response is signed' ).toContain( 'SignatureValue' );

			await expectRefused( page, response );
			expect( events.filter( ( e ) => 'login' === e.event ), 'no login line' ).toEqual( [] );
			expect( JSON.stringify( events ), 'no audit line carries the address' ).not.toContain( VICTIM_EMAIL );
			expect( userId( VICTIM_EMAIL ), 'no second account' ).toBe( id );
			expect( wpRoles( id ), 'the victim did not become an administrator' ).toBe( roles );
			expect( sessionCount( id ), 'no session was added' ).toBe( sessions );
		} finally {
			await ctx.close();
		}
	} );

	test( 'the same attack with SSO forced is refused the same way', async ( { browser } ) => {
		setFlag( 'e2e-multiidp-force' );
		const ctx = await browser.newContext();
		try {
			const page = await ctx.newPage();
			// Playwright routes only the first request of a redirect chain, so intercept the site's own start,
			// read its redirect to A's Keycloak, and send the browser to the spoof IdP instead, query intact.
			await page.route( ( url ) => url.href.startsWith( `${ BASE }/sso/login/` ), async ( route ) => {
				const res = await route.fetch( { maxRedirects: 0 } );
				const query = new URL( res.headers().location ).search;
				return route.fulfill( { status: 302, headers: { location: `${ SPOOF_SSO }${ query }` } } );
			} );
			const acs = page.waitForResponse( ( r ) => r.url().startsWith( `${ BASE }/sso/verify` ) && 'POST' === r.request().method(), { timeout: 40000 } );
			await page.goto( startUrl( 'primary' ) );
			await page.waitForURL( /spoof\.localhost:8220/, { timeout: 15000 } );
			await page.locator( 'input[name="username"]' ).fill( 'spoof-user' );
			await page.locator( 'input[name="password"]' ).fill( 'lookalike-pass' );
			await page.locator( 'input[name="password"]' ).press( 'Enter' );
			await expectRefused( page, await acs );
		} finally {
			await ctx.close();
			removeFlag( 'e2e-multiidp-force' );
		}
	} );
} );

/** The victim's roles, as WP-CLI prints them. */
function wpRoles( id ) {
	const { wp } = require( './helpers' );
	return wp( 'cli-multiidp', `user get ${ id } --field=roles` ).trim().split( '\n' ).pop();
}
