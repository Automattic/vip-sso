// @ts-check
const { test, expect } = require( '@playwright/test' );

const BASE = 'http://localhost:8090';
const COPIES = 8;

/**
 * Replay protection under concurrency, against a real Keycloak response.
 *
 * The first replay store read the record and then wrote it, so copies of one
 * response that arrived together all read "not seen": the load harness had
 * 62 to 97 of 100 responses accepted more than once (tests/load S5). The
 * store now claims the assertion ID with an insert decided by the options
 * table's unique index, so exactly one copy may sign in.
 *
 * The genuine response is captured by aborting the browser's own POST to
 * /sso/verify, so WordPress has never seen it when the copies go out
 * together, each from its own browser context (no shared cookies).
 */
async function captureUnusedSamlResponse( page, username, password = 'editor-pass' ) {
	let captured = null;
	await page.route( '**/sso/verify*', async ( route ) => {
		if ( route.request().method() === 'POST' && ! captured ) {
			captured = { url: route.request().url(), body: route.request().postData() };
			await route.abort();
			return;
		}
		await route.continue();
	} );

	await page.goto( `${ BASE }/wp-login.php` );
	const link = page.locator( '#login-via-sso' );
	if ( await link.count() ) {
		await link.click();
	}
	await page.waitForURL( /localhost:8091/, { timeout: 15000 } );
	if ( await page.locator( '#username' ).count() ) {
		await page.locator( '#username' ).fill( username );
		await page.locator( '#password' ).fill( password );
		await page.locator( '#kc-login' ).click();
	}
	await expect.poll( () => captured, { timeout: 15000 } ).not.toBeNull();

	const params = new URLSearchParams( captured.body );
	return { url: captured.url, samlResponse: params.get( 'SAMLResponse' ), relayState: params.get( 'RelayState' ) || '' };
}

test( `one real response posted ${ COPIES } times at once signs in exactly once`, async ( { page, browser } ) => {
	const { url, samlResponse, relayState } = await captureUnusedSamlResponse( page, 'editor-user' );
	expect( samlResponse, 'captured a SAMLResponse' ).toBeTruthy();

	const contexts = await Promise.all( Array.from( { length: COPIES }, () => browser.newContext() ) );
	const responses = await Promise.all( contexts.map( ( ctx ) => ctx.request.post( url, {
		form: { SAMLResponse: samlResponse, RelayState: relayState },
		maxRedirects: 0,
	} ) ) );

	let signedIn = 0;
	let refused = 0;
	for ( const [ i, res ] of responses.entries() ) {
		const cookies = await contexts[ i ].cookies();
		if ( cookies.some( ( c ) => c.name.startsWith( 'wordpress_logged_in_' ) ) ) {
			signedIn++;
		} else if ( res.status() === 403 && ( await res.text() ).includes( 'already been used' ) ) {
			refused++;
		}
	}

	expect( signedIn, 'exactly one copy signs in' ).toBe( 1 );
	expect( refused, 'every other copy is refused by replay protection' ).toBe( COPIES - 1 );

	await Promise.all( contexts.map( ( ctx ) => ctx.close() ) );
} );
