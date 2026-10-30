// @ts-check
// SP-initiated logout against Okta, shared by the logout specs (PA-vip-sso-149).
// Same flow as the single-site logout case in 01-single-site.spec.js:
// admin bar Log Out -> LogoutRequest to the app's Okta SLO URL (redirect) ->
// Okta POSTs a LogoutResponse to <sls origin>/sso/sls -> the site's home page.
const { expect } = require( './pw' );
const { atOkta } = require( './okta-login' );

/** Okta cookies in this context only (the org host, any okta.com / oktapreview.com name). */
async function clearOktaCookies( context ) {
	const keep = ( await context.cookies() ).filter( ( c ) => ! /(^|\.)okta(preview)?\.com$/i.test( c.domain.replace( /^\./, '' ) ) );
	await context.clearCookies();
	if ( keep.length ) {
		await context.addCookies( keep );
	}
}

/**
 * Log out from the admin bar of the page's current wp-admin screen and check
 * the round trip.
 *
 * @param {import('@playwright/test').Page} page      Signed in, on a wp-admin screen of `site`.
 * @param {{ site: string, slsOrigin: string, sloUrl: string, home: string }} o
 *   site       origin of the site the user logs out from
 *   slsOrigin  origin whose /sso/sls Okta must answer (the main site for a subsite)
 *   sloUrl     the Okta app's SLO URL from the state file
 *   home       URL the browser must end on (trailing slash optional)
 */
async function logoutRoundTrip( page, o ) {
	const visited = [];
	const answers = [];
	const onRequest = ( r ) => {
		visited.push( r.url() );
		// The LogoutResponse is in the query string (redirect) or in the form body (POST).
		if ( r.url().startsWith( `${ o.slsOrigin }/sso/sls` ) && ( r.url().includes( 'SAMLResponse=' ) || ( r.postData() || '' ).includes( 'SAMLResponse=' ) ) ) {
			answers.push( r.method() );
		}
	};
	page.on( 'request', onRequest );
	try {
		const href = await page.locator( '#wp-admin-bar-logout a' ).getAttribute( 'href' );
		expect( href, 'the admin bar has a Log Out link' ).toContain( 'action=logout' );
		await page.goto( /** @type {string} */ ( href ) );
		const homeOrigin = new URL( o.home ).origin;
		await page.waitForURL( ( u ) => u.origin === homeOrigin && ! u.pathname.includes( '/sso/sls' ) && ! u.pathname.includes( 'wp-login' ), { timeout: 25000 } );
	} finally {
		page.off( 'request', onRequest );
	}

	expect( visited.some( ( u ) => u.startsWith( o.sloUrl ) && u.includes( 'SAMLRequest=' ) ), `a LogoutRequest went to this app's Okta SLO URL` ).toBe( true );
	expect( answers, `Okta POSTed its LogoutResponse to ${ o.slsOrigin }/sso/sls` ).toContain( 'POST' );
	expect( answers, 'and sent none in a query string' ).not.toContain( 'GET' );
	await expect( page, 'landed on the home page' ).toHaveURL( new RegExp( `^${ o.home.replace( /\/+$/, '' ).replace( /[.*+?^${}()|[\]\\]/g, '\\$&' ) }/?$` ) );
	await expect( page.locator( '.wp-die-message' ), 'no error page' ).toHaveCount( 0 );
	return { visited, answers };
}

/** The WordPress session of `site` is gone: wp-admin sends the browser to wp-login.php. */
async function expectSessionGone( page, site ) {
	await page.goto( `${ site }/wp-admin/` );
	await expect( page, `the session on ${ site } is gone` ).toHaveURL( /wp-login\.php/ );
}

/** Starting a sign-in reaches Okta's form again, so the Okta session ended too. */
async function expectOktaFormAgain( page, site ) {
	await page.goto( `${ site }/wp-login.php` );
	const link = page.locator( '#login-via-sso' );
	if ( await link.count() ) {
		await link.click();
	}
	await page.waitForURL( atOkta, { timeout: 20000 } );
	await expect( page.getByLabel( /^\s*username\b/i ), 'Okta shows its sign-in form again: the Okta session ended' ).toBeVisible();
}

module.exports = { clearOktaCookies, logoutRoundTrip, expectSessionGone, expectOktaFormAgain };
