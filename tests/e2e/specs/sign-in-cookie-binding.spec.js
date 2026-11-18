// @ts-check
const crypto = require( 'crypto' );
const { test, expect } = require( '@playwright/test' );
const { setUserGroups, wpResult, auditEvents } = require( './helpers' );
const {
	BASE, SECOND, WEB, CLI, COOKIE, TOKEN_FORM, NONCE_FORM,
	startRows, clearStartState, hasPersistentCache, spendCeiling, answerRows, samlRequestOf,
	configureCacheSites, restoreCacheSites,
} = require( './cache-instance' );

/**
 * PA-vip-sso-175 for PA-vip-sso-174 (0.14.0, plan 3.3 and 11): the signed-cookie binding past the
 * sign-in start ceiling, end to end against a real Keycloak.
 *
 * Runs on the cache instance (8103: a subdirectory multisite in per-site mode, memcached through VIP's
 * drop-in, VIP_SAML_REJECT_UNSOLICITED a constant; tests/e2e/cache-instance.sh), because the ceiling
 * counts in the object cache. Fixture: `spendCeiling()` writes the options table's count of row-writing
 * starts at the ceiling with `wp eval` (6,000 real starts in one window is not something this stack can
 * do reliably), so the next start is past it. Site A is the main site (realm vip-e2e, with a Keycloak
 * client made from its SP metadata), site B is /second/ (realm vip-e2e-b, no client: a Response is only
 * posted to its ACS). The two share the host and so the browser's one `__Host-` cookie.
 *
 *  - accept: a start past the ceiling is a 302 to Keycloak with a `v1.<payload>.<mac>` cookie of 143
 *    bytes that does not hold the request ID (red team 0.14.0 VAL-I1), writes no option row, and the Keycloak sign-in completes: signed in, the cookie cleared, one
 *    row of kind 4 (the claim, as on the row path), one `sign_in_start_cookie_bound` line, none refused.
 *  - replay refused: the genuine Response, held and then posted by the starting browser, signs in once;
 *    the same Response from a signed-out browser that still holds the token is refused `replayed` and
 *    writes no row.
 *  - tampered token refused: a changed payload, a changed MAC, a token with no MAC, an oversize cookie and
 *    a 64-hex nonce in the token's place are each refused with the uniform 400, a binding reason
 *    (`unbound_request` or `unknown_request`, which php-saml's refusals never carry), nobody signed in and
 *    no row written; none of them used the request up, because the genuine cookie then signs in.
 *  - cross-site start keeps: with a live token a `cross-site` start and (0.14.0) a `same-site` start get the
 *    409 page and change nothing; the browser's own start makes a new request (nothing stored to resend).
 *  - subdirectory sibling refused: site A's token, with site A's genuine Response, posted to site B's ACS is
 *    refused with a binding reason (the context in the MAC'd payload is site A's); site A then accepts it.
 *
 * Not live here, because they need a clock or a key this stack does not give the test: an expired token
 * (the 600 s expiry is in the MAC'd payload) and a token from before a salt change; the unit tests have both
 * (SignInCookieBindingTest), and "no database read before validation" is their statement count. The
 * context tag is the only part of the payload the sibling case reaches.
 *
 * Written, not run, by the test engineer (verify runs the suite once). Every test makes its own
 * contexts and starts from a cleared count, so the order does not matter beyond the serial mode.
 */
test.describe.configure( { mode: 'serial' } );

const REFUSED = 'The sign-in response could not be accepted.';
/** The two reasons the request binding refuses with (src/sign-in-binding.php); php-saml's refusals carry others. */
const BINDING_REASONS = [ 'unbound_request', 'unknown_request' ];
const SAML_USER = 'editor-user';
const SAML_EMAIL = `${ SAML_USER }@example.test`;
const sleep = ( ms ) => new Promise( ( resolve ) => setTimeout( resolve, ms ) );

const signedIn = async ( context ) => ( await context.cookies() ).some( ( c ) => c.name.startsWith( 'wordpress_logged_in_' ) );
const bindingCookie = async ( context, base = BASE ) => ( await context.cookies( base ) ).find( ( c ) => c.name === COOKIE );
const refusals = ( events ) => events.filter( ( e ) => 'sign_in_response_refused' === e.event );

/** One character of a base64url string replaced by another that is not the same, at an index that carries data bits. */
const swapChar = ( text, index ) => `${ text.slice( 0, index ) }${ 'A' === text[ index ] ? 'B' : 'A' }${ text.slice( index + 1 ) }`;

/** Put the binding cookie into a context the way the browser holds it. */
const holdCookie = ( context, value ) => context.addCookies( [ { name: COOKIE, value, domain: 'localhost', path: '/', secure: true, httpOnly: true, sameSite: 'None' } ] );

/** Fill Keycloak's form when it shows (a fresh context has no IdP session). */
async function keycloakLogin( page ) {
	await page.waitForURL( /localhost:8091/, { timeout: 15000 } );
	if ( await page.locator( '#username' ).count() ) {
		await page.locator( '#username' ).fill( SAML_USER );
		await page.locator( '#password' ).fill( 'editor-pass' );
		await page.locator( '#kc-login' ).click();
	}
}

/** POST a captured Response to an ACS from whatever page this is, as an auto-submitting page would. */
async function postFrom( page, action, fields ) {
	await page.goto( 'about:blank' );
	const inputs = Object.entries( fields ).map( ( [ k, v ] ) => {
		const esc = String( v ).replace( /&/g, '&amp;' ).replace( /"/g, '&quot;' );
		return `<input type="hidden" name="${ k }" value="${ esc }">`;
	} ).join( '' );
	await page.setContent( `<form method="post" action="${ action }">${ inputs }</form>` );
	const [ response ] = await Promise.all( [
		page.waitForResponse( ( r ) => r.url().startsWith( action ) && r.request().method() === 'POST' ),
		page.evaluate( () => document.forms[ 0 ].submit() ),
	] );
	return response;
}

/**
 * A sign-in started past the ceiling, with the identity provider's genuine Response held instead of posted:
 * the context holds the signed cookie, `captured` is the form the browser would have posted and `acs` the URL
 * it would have posted it to.
 *
 * @param {import('@playwright/test').Browser} browser
 */
async function startPastCeiling( browser ) {
	spendCeiling();
	const context = await browser.newContext();
	const page = await context.newPage();
	let captured = null;
	let acs = '';
	await page.route( `${ BASE }/sso/verify**`, async ( route ) => {
		if ( 'POST' === route.request().method() && ! captured ) {
			captured = Object.fromEntries( new URLSearchParams( route.request().postData() || '' ) );
			acs = route.request().url();
			await route.abort();
			return;
		}
		await route.continue();
	} );
	await page.goto( `${ BASE }/wp-login.php` );
	await page.locator( '#login-via-sso' ).click();
	await keycloakLogin( page );
	await expect.poll( () => captured, { timeout: 15000 } ).toBeTruthy();
	await page.unroute( `${ BASE }/sso/verify**` );

	const cookie = await bindingCookie( context );
	expect( cookie, 'the starting browser holds the binding cookie' ).toBeTruthy();
	expect( cookie.value, 'past the ceiling it is a signed token, not a row nonce' ).toMatch( TOKEN_FORM );

	return { context, page, captured: /** @type {Record<string, string>} */ ( captured ), acs, token: cookie.value };
}

test.describe( 'PA-175 (0.14.0): the signed-cookie binding past the sign-in start ceiling', () => {
	/** @type {any} */
	let sites;

	test.beforeAll( async ( { request } ) => {
		expect( hasPersistentCache(), 'the cache instance has a persistent object cache: wp_using_ext_object_cache() is false, so the memcached extension or VIP\'s drop-in did not load (tests/e2e/cache/Dockerfile, fixtures/object-cache-vip-memcached.php)' ).toBe( true );
		await setUserGroups( request, SAML_USER, [ 'CMS-Editors' ] );
		sites = await configureCacheSites( request );
		wpResult( CLI, `user delete ${ SAML_EMAIL } --network --yes` ); // a fresh first sign-in, not what an earlier run left
		clearStartState();
	} );

	test.afterAll( async ( { request } ) => {
		for ( const step of [
			() => restoreCacheSites( request, sites ),
			() => wpResult( CLI, `user delete ${ SAML_EMAIL } --network --yes` ),
			() => clearStartState(),
		] ) {
			try { await step(); } catch ( e ) { console.warn( `cookie binding cleanup: ${ e.message }` ); }
		}
	} );

	test( 'accept: a start past the ceiling gets a signed cookie and writes no row, and the Keycloak sign-in completes', async ( { browser } ) => {
		clearStartState();
		spendCeiling();
		const rows = startRows();
		const answers = answerRows();
		const before = auditEvents( WEB ).length;
		const context = await browser.newContext();

		try {
			const page = await context.newPage();
			await page.goto( `${ BASE }/wp-login.php` );
			await page.locator( '#login-via-sso' ).click();
			await page.waitForURL( /localhost:8091/, { timeout: 15000 } );

			const cookie = await bindingCookie( context );
			expect( cookie, 'the start set the binding cookie' ).toBeTruthy();
			expect( cookie.value, 'a signed token' ).toMatch( TOKEN_FORM );
			expect( cookie.value.length, '143 bytes' ).toBe( 143 );
			expect( cookie.value, 'never a row nonce' ).not.toMatch( NONCE_FORM );
			expect( cookie.httpOnly ).toBe( true );
			expect( cookie.secure ).toBe( true );
			expect( cookie.path, 'Path=/, as __Host- requires' ).toBe( '/' );
			expect( cookie.domain, 'host-only' ).toBe( 'localhost' );
			expect( startRows(), 'no option row past the ceiling' ).toBe( rows );

			await keycloakLogin( page );
			await page.waitForURL( /localhost:8103\/wp-admin\//, { timeout: 15000 } );
			await expect( page.locator( '#wpadminbar' ), 'signed in' ).toBeVisible();
			expect( await signedIn( context ) ).toBe( true );
			expect( await bindingCookie( context ), 'cleared once answered' ).toBeUndefined();
			expect( answerRows(), 'the one-time claim is the same row as on the row path' ).toBe( answers + 1 );
			expect( startRows(), 'still no option row' ).toBe( rows );

			await sleep( 1000 );
			const events = auditEvents( WEB ).slice( before );
			expect( refusals( events ), 'not refused' ).toEqual( [] );
			expect( events.filter( ( e ) => 'sign_in_start_cookie_bound' === e.event ), 'one line for the start' ).toHaveLength( 1 );
			expect( JSON.stringify( events ), 'no token data in any line' ).not.toContain( cookie.value );
			expect( events.some( ( e ) => 'login' === e.event ), 'the sign-in is audited' ).toBe( true );
		} finally {
			await context.close();
			clearStartState();
		}
	} );

	test( 'replay refused: the Response signs in once; the same Response from another browser holding the token is refused and writes no row', async ( { browser } ) => {
		clearStartState();
		const { context, page, captured, acs, token } = await startPastCeiling( browser );
		const second = await browser.newContext();

		try {
			const answers = answerRows();
			const accepted = await postFrom( page, acs, captured );
			expect( accepted.status(), 'the starting browser signs in' ).toBe( 302 );
			await page.waitForURL( /localhost:8103\/wp-admin\//, { timeout: 15000 } );
			expect( await signedIn( context ) ).toBe( true );
			expect( answerRows(), 'one row for the one answer' ).toBe( answers + 1 );

			// A signed-out browser that still holds the token (a copy of the cookie before it was cleared).
			await holdCookie( second, token );
			const from = auditEvents( WEB ).length;
			const replay = await postFrom( await second.newPage(), acs, captured );

			expect( replay.status() ).toBe( 400 );
			expect( await replay.text() ).toContain( REFUSED );
			expect( await signedIn( second ), 'nobody is signed in' ).toBe( false );
			expect( answerRows(), 'the replay wrote nothing' ).toBe( answers + 1 );
			await sleep( 1000 );
			const lines = refusals( auditEvents( WEB ).slice( from ) );
			expect( lines ).toHaveLength( 1 );
			expect( lines[ 0 ].reason ).toBe( 'replayed' );
			expect( lines[ 0 ].request, 'the request is named by a short hash, never by the token' ).toMatch( /^[0-9a-f]{12}$/ );
			expect( JSON.stringify( lines ), 'no token data in the line' ).not.toContain( token );
		} finally {
			await context.close();
			await second.close();
			clearStartState();
		}
	} );

	test( 'tampered token refused: payload, MAC, no MAC, oversize and a nonce in its place each get the uniform 400, a binding reason and no row; the genuine cookie then signs in', async ( { browser } ) => {
		clearStartState();
		const { context, page, captured, acs, token } = await startPastCeiling( browser );

		try {
			const [ version, payload, mac ] = token.split( '.' );
			expect( [ version, payload.length > 8, mac.length > 8 ], 'the token has the three parts the plan names' ).toEqual( [ 'v1', true, true ] );
			const answers = answerRows();
			const rows = startRows();
			// Malformed, oversize or bad-MAC tokens are `unbound_request` (the 174 contract); a nonce in the token's place may be either.
			const forms = /** @type {Array<[string, string, string[]]>} */ ( [
				[ 'a changed payload', [ version, swapChar( payload, 2 ), mac ].join( '.' ), [ 'unbound_request' ] ],
				[ 'a changed MAC', [ version, payload, swapChar( mac, 0 ) ].join( '.' ), [ 'unbound_request' ] ],
				[ 'no MAC', [ version, payload ].join( '.' ), [ 'unbound_request' ] ],
				[ 'an oversize cookie', `${ version }.${ 'A'.repeat( 3000 ) }.${ mac }`, [ 'unbound_request' ] ],
				[ 'a row nonce where a token is expected', crypto.randomBytes( 32 ).toString( 'hex' ), BINDING_REASONS ],
			] );

			for ( const [ label, value, reasons ] of forms ) {
				await holdCookie( context, value );
				const from = auditEvents( WEB ).length;
				const refused = await postFrom( page, acs, captured );

				expect( refused.status(), `${ label }: refused` ).toBe( 400 );
				expect( await refused.text(), `${ label }: the uniform message` ).toContain( REFUSED );
				expect( await signedIn( context ), `${ label }: nobody is signed in` ).toBe( false );
				expect( answerRows(), `${ label }: no row written` ).toBe( answers );
				expect( startRows(), `${ label }: no option row written` ).toBe( rows );
				await sleep( 700 );
				const lines = refusals( auditEvents( WEB ).slice( from ) );
				expect( lines, `${ label }: one refusal line` ).toHaveLength( 1 );
				expect( reasons, `${ label }: refused by the request binding, before php-saml` ).toContain( lines[ 0 ].reason );
				expect( JSON.stringify( lines ), `${ label }: no cookie data in the line` ).not.toContain( value.slice( 0, 40 ) );
			}

			// None of the refusals used the request up: the genuine cookie, with the same Response, signs in.
			await holdCookie( context, token );
			const accepted = await postFrom( page, acs, captured );
			expect( accepted.status() ).toBe( 302 );
			await page.waitForURL( /localhost:8103\/wp-admin\//, { timeout: 15000 } );
			expect( await signedIn( context ) ).toBe( true );
			expect( answerRows(), 'one row, for the genuine answer' ).toBe( answers + 1 );
		} finally {
			await context.close();
			clearStartState();
		}
	} );

	test( 'cross-site start keeps: with a live token a cross-site and a same-site start get the 409 page and change nothing; the browser\'s own start makes a new request', async ( { browser } ) => {
		clearStartState();
		spendCeiling();
		const context = await browser.newContext();

		try {
			const own = { headers: { 'Sec-Fetch-Site': 'same-origin' }, maxRedirects: 0 };
			const first = await context.request.get( `${ BASE }/sso/login/`, own );
			expect( first.status(), 'a start past the ceiling' ).toBe( 302 );
			const cookie = await bindingCookie( context );
			expect( cookie && cookie.value, 'holding a signed token' ).toMatch( TOKEN_FORM );
			const token = /** @type {string} */ ( cookie && cookie.value );
			const rows = startRows();

			for ( const site of [ 'cross-site', 'same-site' ] ) {
				const kept = await context.request.get( `${ BASE }/sso/login/`, { headers: { 'Sec-Fetch-Site': site }, maxRedirects: 0 } );
				expect( kept.status(), `a ${ site } start is kept out` ).toBe( 409 );
				expect( await kept.text() ).toContain( 'A sign-in is already in progress in this browser.' );
				expect( kept.headers().location, 'the request is shown to nobody' ).toBeUndefined();
				expect( ( kept.headers()[ 'set-cookie' ] || '' ).includes( COOKIE ), 'the cookie is not touched' ).toBe( false );
				expect( ( await bindingCookie( context ) ).value, 'the token is the same' ).toBe( token );
				expect( startRows(), 'no row' ).toBe( rows );
			}

			// The browser's own second click: nothing was stored to resend, so it is a new request with a new token.
			const again = await context.request.get( `${ BASE }/sso/login/`, own );
			expect( again.status() ).toBe( 302 );
			expect( samlRequestOf( again.headers().location ), 'a new AuthnRequest' ).not.toBe( samlRequestOf( first.headers().location ) );
			const next = await bindingCookie( context );
			expect( next.value, 'a new token' ).toMatch( TOKEN_FORM );
			expect( next.value ).not.toBe( token );
			expect( startRows(), 'still no row' ).toBe( rows );
		} finally {
			await context.close();
			clearStartState();
		}
	} );

	test( 'subdirectory sibling refused: site A\'s token with site A\'s genuine Response is refused at site B\'s ACS; site A then accepts it', async ( { browser } ) => {
		clearStartState();
		const { context, page, captured, acs } = await startPastCeiling( browser );

		try {
			const siteB = acs.replace( `${ BASE }/`, `${ SECOND }/` );
			expect( siteB, 'the same ACS path on the sibling site' ).not.toBe( acs );
			const answers = answerRows();
			const from = auditEvents( WEB ).length;
			// Without RelayState: with it, per-site mode ends the post earlier as a forward (`forward_in_per_site_mode`), before the token is read.
			const refused = await postFrom( page, siteB, { SAMLResponse: captured.SAMLResponse } );

			expect( refused.status(), 'refused at site B' ).toBe( 400 );
			expect( await refused.text() ).toContain( REFUSED );
			expect( await signedIn( context ), 'nobody is signed in' ).toBe( false );
			expect( answerRows(), 'nothing claimed' ).toBe( answers );
			await sleep( 1000 );
			const lines = refusals( auditEvents( WEB ).slice( from ) );
			expect( lines, 'one refusal line' ).toHaveLength( 1 );
			expect( lines[ 0 ].reason, 'refused by the request binding as another site\'s context (`unknown_request`), not by php-saml' ).toBe( 'unknown_request' );

			// The refusal claimed nothing: site A accepts its own answer.
			const accepted = await postFrom( page, acs, captured );
			expect( accepted.status() ).toBe( 302 );
			await page.waitForURL( /localhost:8103\/wp-admin\//, { timeout: 15000 } );
			expect( await signedIn( context ) ).toBe( true );
			expect( answerRows() ).toBe( answers + 1 );
		} finally {
			await context.close();
			clearStartState();
		}
	} );
} );
