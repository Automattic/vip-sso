// @ts-check
const zlib = require( 'zlib' );
const { expect } = require( '@playwright/test' );

/**
 * Shared pieces of the Shibboleth IdP specs (PA-vip-sso-188): the instance's
 * addresses, the static users the IdP's htpasswd file holds, and what a spec
 * needs to drive and read a sign-in through the TAP Shibboleth IdP image.
 * The instance is described in tests/e2e/shibboleth-instance.sh and the
 * README ("The Shibboleth IdP instance").
 */

const WP = 'http://localhost:8104';
const IDP = 'https://localhost:8105';
const IDP_ENTITY_ID = `${ IDP }/idp/shibboleth`;
const SERVICE = 'cli-shib';
const WEB = 'wordpress-shib';
/** A test password for static users that exist only inside the throwaway IdP (shibboleth-instance.sh). */
const PASSWORD = 'shib-e2e-pass';
const SCOPE = 'e2e.example.test';
const PAIRWISE_ATTRIBUTE = 'urn:oasis:names:tc:SAML:attribute:pairwise-id';

/** The mail value the IdP releases for a username (attribute-resolver.xml). */
const mailOf = ( user ) => `${ user }@${ SCOPE }`;
/** The pairwise-id value the IdP releases for a username (attribute-resolver.xml): unique@scope. */
const pairwiseOf = ( user ) => `pw-${ user }@${ SCOPE }`;

/** The ID of an AuthnRequest document. */
const requestId = ( xml ) => ( xml.match( /<[\w:]*AuthnRequest[^>]*\sID="([^"]+)"/ ) || [] )[ 1 ];

/**
 * Listen, on a page, for the two messages a sign-in is made of: the
 * AuthnRequest the browser carries to the IdP (HTTP-Redirect: SAMLRequest in
 * the query, deflated) and the Response the IdP posts to the ACS. Returns
 * getters; decoding happens on read, so a refused sign-in still yields the
 * Response.
 *
 * @param {import('@playwright/test').Page} page
 */
function captureMessages( page ) {
	/** @type {string[]} */
	const requests = [];
	/** @type {string[]} */
	const responses = [];
	/** @type {string[]} */
	const requestUrls = [];
	page.on( 'request', ( request ) => {
		const url = request.url();
		if ( url.startsWith( `${ IDP }/idp/profile/SAML2/Redirect/SSO` ) ) {
			const value = new URL( url ).searchParams.get( 'SAMLRequest' );
			if ( value ) {
				requestUrls.push( url );
				requests.push( zlib.inflateRawSync( Buffer.from( value, 'base64' ) ).toString( 'utf8' ) );
			}
		}
		if ( url.startsWith( `${ WP }/sso/verify` ) && 'POST' === request.method() ) {
			const value = new URLSearchParams( request.postData() || '' ).get( 'SAMLResponse' );
			if ( value ) {
				responses.push( Buffer.from( value, 'base64' ).toString( 'utf8' ) );
			}
		}
	} );
	return { requests: () => requests.slice(), requestUrls: () => requestUrls.slice(), responses: () => responses.slice() };
}

/**
 * Start a sign-in from wp-login.php (the SSO link), drive the IdP's pages
 * until the browser is back on WordPress, and stop there. The IdP's pages are
 * the stock ones: the login form (`#username`, `#password`, a button named
 * `_eventId_proceed`) and, the IdP's auto-submitting
 * storage pages and, if it ever shows it, the attribute release consent page (all
 * with the same button name). Which pages appeared is returned
 * so a spec can record it; none is asserted here.
 *
 * @param {import('@playwright/test').Page} page
 * @param {string} user
 * @param {{ start?: boolean, timeoutMs?: number }} [options] start: false when the page already is on the IdP; timeoutMs: how long to drive the IdP's pages (default 60 s).
 * @return {Promise<string[]>} the IdP pages seen, in order: 'login', 'interstitial', 'consent'.
 */
async function signInThroughIdp( page, user, options = {} ) {
	const seen = [];
	if ( false !== options.start ) {
		await page.goto( `${ WP }/wp-login.php` );
		await page.locator( '#login-via-sso' ).click();
	}
	let sawIdp = page.url().startsWith( IDP );
	const deadline = Date.now() + ( options.timeoutMs || 60000 );
	while ( Date.now() < deadline ) {
		const url = page.url();
		sawIdp = sawIdp || url.startsWith( IDP );
		if ( sawIdp && url.startsWith( WP ) ) {
			break;
		}
		if ( url.startsWith( IDP ) ) {
			try {
				if ( await page.locator( '#username' ).count() ) {
					seen.push( 'login' );
					await page.locator( '#username' ).fill( user );
					await page.locator( '#password' ).fill( PASSWORD );
					await page.locator( '[name="_eventId_proceed"]' ).first().click();
				} else if ( await page.locator( '[name="_shib_idp_consentOptions"], [name="_eventId_AttributeReleaseRejected"]' ).count() ) {
					seen.push( 'consent' );
					await page.locator( '[name="_eventId_proceed"]' ).first().click();
				} else if ( await page.locator( '[name="_eventId_proceed"]' ).count() ) {
					// The IdP's own auto-submitting pages (client storage read and write): a button and a script.
					if ( 'interstitial' !== seen[ seen.length - 1 ] ) {
						seen.push( 'interstitial' );
					}
					await page.locator( '[name="_eventId_proceed"]' ).first().click();
				}
			} catch ( e ) {
				// The page navigated under the locator (the IdP's auto-submitting POST page); look again.
			}
		}
		await page.waitForTimeout( 400 );
	}
	expect( page.url().startsWith( WP ), `back on WordPress, not at ${ page.url() }` ).toBe( true );
	return seen;
}

/**
 * A browser context for the IdP's own certificate: Playwright's `use` options
 * do not reach browser.newContext(), so every context here asks for it.
 *
 * @param {import('@playwright/test').Browser} browser
 */
const newContext = ( browser ) => browser.newContext( { ignoreHTTPSErrors: true } );

/** @param {import('@playwright/test').BrowserContext} context */
async function loggedIn( context ) {
	return ( await context.cookies() ).some( ( c ) => c.name.startsWith( 'wordpress_logged_in_' ) );
}

/** Every Algorithm URI of an XML document, in order. */
function algorithms( xml ) {
	return Array.from( xml.matchAll( /Algorithm="([^"]+)"/g ), ( m ) => m[ 1 ] );
}

module.exports = {
	WP, IDP, IDP_ENTITY_ID, SERVICE, WEB, PASSWORD, SCOPE, PAIRWISE_ATTRIBUTE,
	mailOf, pairwiseOf, newContext, requestId, captureMessages, signInThroughIdp, loggedIn, algorithms,
};
