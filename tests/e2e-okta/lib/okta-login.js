// @ts-check
// Sign-in helpers for the Okta Identity Engine widget, driven by accessible
// labels (Username, Password, Next, Verify). The password never goes through
// locator.fill(): its step title and call log carry the value. It is set in
// the page with an evaluate argument, which neither prints. trace, video and
// screenshot are also off for the whole suite (playwright.config.js).
const { expect } = require( './pw' );

const orgHost = () => String( process.env.OKTA_ORG_HOST || '' ).toLowerCase();
const atOkta = ( url ) => url.hostname.toLowerCase() === orgHost();

/** Set a password-like value without letting Playwright log it. */
async function fillSecret( locator, secret ) {
	await locator.evaluate( ( el, value ) => {
		const setter = Object.getOwnPropertyDescriptor( window.HTMLInputElement.prototype, 'value' ).set;
		setter.call( el, value );
		el.dispatchEvent( new Event( 'input', { bubbles: true } ) );
		el.dispatchEvent( new Event( 'change', { bubbles: true } ) );
		el.dispatchEvent( new Event( 'blur', { bubbles: true } ) );
	}, secret );
}

/**
 * On an Okta page: complete the widget if it shows a form, or do nothing if
 * Okta already has a session and sends the browser straight back.
 */
async function completeAtOkta( page, user ) {
	const username = page.getByLabel( /^\s*username\b/i );
	const password = page.getByLabel( /^\s*password\b/i );
	const shown = await Promise.race( [
		username.waitFor( { state: 'visible', timeout: 30000 } ).then( () => true ),
		page.waitForURL( ( u ) => ! atOkta( u ), { timeout: 30000 } ).then( () => false ),
	] );
	if ( ! shown ) {
		return;
	}
	await username.fill( user.login );
	if ( ! ( await password.isVisible() ) ) {
		await page.getByRole( 'button', { name: /^next$/i } ).click(); // identifier-first: Username, Next, then Password
	}
	await password.waitFor( { state: 'visible', timeout: 15000 } );
	await fillSecret( password, user.password );
	await page.getByRole( 'button', { name: /^(verify|sign in)$/i } ).click();
}

/** Open wp-login.php on `base` and start the SSO sign-in (optional SSO or forced). */
async function startSignIn( page, base ) {
	await page.goto( `${ base }/wp-login.php` );
	const link = page.locator( '#login-via-sso' );
	if ( await link.count() ) {
		await link.click();
	}
	await page.waitForURL( atOkta, { timeout: 20000 } );
}

/**
 * Sign in to Okta itself (the org's own sign-in page, no SAML request), the
 * way a user reaches the Okta dashboard. Returns true when the browser is on
 * an Okta page that is not a sign-in screen afterward, false when Okta asks for
 * more than the password (an org-level policy on the Okta Dashboard app).
 */
async function signInToOktaDirect( page, user ) {
	await page.goto( `https://${ orgHost() }/` );
	await completeAtOkta( page, user );
	try {
		await page.waitForURL( ( u ) => atOkta( u ) && ! /\/(login|signin|oauth2|idp\/idx)\b/i.test( u.pathname ), { timeout: 30000 } );
	} catch {
		return false;
	}
	return ! ( await page.getByLabel( /^\s*(username|password)\b/i ).first().isVisible() );
}

/** A full SP-initiated sign-in that ends in wp-admin. */
async function loginViaOkta( page, base, user ) {
	await startSignIn( page, base );
	await completeAtOkta( page, user );
	await page.waitForURL( /\/wp-admin\//, { timeout: 30000 } );
}

/**
 * Sign-in that stops at the ACS POST and returns that response (an accepted
 * sign-in redirects on; a refused one is HTTP 400). Listens before the
 * navigation so a fast post-back is not missed.
 */
async function signInToAcs( page, base, user ) {
	const acs = page.waitForResponse( ( r ) => r.url().startsWith( `${ base }/sso/verify` ) && 'POST' === r.request().method(), { timeout: 45000 } );
	await startSignIn( page, base );
	await completeAtOkta( page, user );
	return acs;
}

/** Record every POST to an ACS path made by this page, to read the SAMLResponse afterwards. */
function watchAcs( page ) {
	const posts = [];
	page.on( 'request', ( r ) => {
		if ( 'POST' === r.method() && r.url().includes( '/sso/verify' ) ) {
			posts.push( r );
		}
	} );
	return posts;
}

/** The raw SAMLResponse form field of the last captured POST. */
function samlResponseField( posts ) {
	const last = posts[ posts.length - 1 ];
	return new URLSearchParams( last.postData() || '' ).get( 'SAMLResponse' ) || '';
}

/** The decoded SAMLResponse XML of the last captured POST. */
function decodedResponse( posts ) {
	return Buffer.from( samlResponseField( posts ), 'base64' ).toString( 'utf8' );
}

async function hasSession( context ) {
	return ( await context.cookies() ).some( ( c ) => c.name.startsWith( 'wordpress_logged_in_' ) );
}

/** A refused sign-in: HTTP 400, the given message on the wp-die page, no WordPress session. */
async function expectRefusedAt( page, response, message ) {
	expect( response.status(), 'the ACS answers 400' ).toBe( 400 );
	await expect( page.locator( '.wp-die-message' ) ).toContainText( message );
	expect( await hasSession( page.context() ), 'no auth cookie' ).toBe( false );
}

module.exports = { orgHost, atOkta, fillSecret, completeAtOkta, startSignIn, signInToOktaDirect, loginViaOkta, signInToAcs, watchAcs, samlResponseField, decodedResponse, hasSession, expectRefusedAt };
