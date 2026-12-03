// @ts-check
const { test, expect } = require( '@playwright/test' );
const L = require( './lookalike-idp' );

const inst = L.INSTANCES.entra;
const LOGIN = 'entra-slo-user@example.test';
const ENTRA_SLO_ISSUER = `https://login.microsoftonline.com/${ L.ENTRA_TENANT }/`;

/**
 * PA-vip-sso-186, for PA-vip-sso-187: the shape of Entra's single logout answer, from the
 * Entra-like IdP (8210; lookalike/web/entra-slo.php). Entra supports SP-initiated logout over
 * HTTP-Redirect only. Its LogoutResponse carries the Issuer
 * https://login.microsoftonline.com/<tenant>/, not the sign-in Issuer
 * https://sts.windows.net/<tenant>/, and Microsoft's sample has no Destination (Microsoft
 * Learn, "Single sign-out SAML protocol"; the Entra plan flags both, and whether the answer
 * is signed, as unverified against a live tenant). The look-alike answers both ways, the
 * `slo` mode: signed (default) or unsigned.
 *
 * This spec records what the plugin does with that shape TODAY, so ticket 187 starts from a
 * measured baseline: the WordPress session has already ended when the answer arrives, and
 * the answer is refused with a 400 (signed: `wrong_issuer`; unsigned: `unsigned`). Ticket
 * 187 (decision D4) changes the signed case to accepted for an operator-configured issuer
 * alias, and must update the signed test below in the same commit; the unsigned case is
 * never accepted, so its test stays as it is.
 */
test.describe.configure( { mode: 'serial' } );

test.afterAll( async ( { request } ) => {
	await L.resetMode( request, inst );
} );

/** Sign in, log out of WordPress, and return everything the browser sent and got. */
async function signInAndLogOut( browser ) {
	const context = await browser.newContext();
	const page = await context.newPage();
	const urls = [];
	page.on( 'request', ( r ) => urls.push( r.url() ) );

	const flow = await L.signIn( page, inst, 'entra-slo-user' );
	await L.expectSignedIn( page, flow.acs );

	const href = await page.locator( '#wp-admin-bar-logout a' ).getAttribute( 'href' );
	expect( href ).toContain( 'action=logout' );
	const final = await page.goto( href );
	return { context, page, urls, final };
}

/** The first request URL a browser sent that starts with a prefix. */
const sent = ( urls, prefix ) => urls.find( ( u ) => u.startsWith( prefix ) );

test( 'the Entra-like logout answer has a different issuer, no Destination, and answers the request the site sent', async ( { browser, request } ) => {
	await L.setMode( request, inst, { slo: 'signed' } );
	L.deleteUser( inst, LOGIN );
	const { context, urls } = await signInAndLogOut( browser );

	const logoutRequestUrl = sent( urls, `${ L.idpOrigin( inst ) }/lookalike/entra-slo.php` );
	expect( logoutRequestUrl, 'the site sent a LogoutRequest to the IdP logout URL' ).toContain( 'SAMLRequest=' );
	const requestXml = L.inflateRedirect( new URL( logoutRequestUrl ).searchParams.get( 'SAMLRequest' ) || '' );
	const requestId = ( /<(?:\w+:)?LogoutRequest[^>]*\sID="([^"]+)"/.exec( requestXml ) || [] )[ 1 ];
	expect( requestId, 'the LogoutRequest has an ID' ).toBeTruthy();

	const answerUrl = sent( urls, `${ inst.base }/sso/sls?` );
	expect( answerUrl, 'the IdP answered with a redirect to /sso/sls' ).toContain( 'SAMLResponse=' );
	const answer = new URL( answerUrl );
	const answerXml = L.inflateRedirect( answer.searchParams.get( 'SAMLResponse' ) || '' );

	expect( L.issuerOf( answerXml ), 'the logout issuer is not the sign-in issuer' ).toBe( ENTRA_SLO_ISSUER );
	expect( L.issuerOf( answerXml ) ).not.toBe( inst.entityId );
	expect( answerXml, 'no Destination attribute' ).not.toMatch( /<(?:\w+:)?LogoutResponse[^>]*\sDestination=/ );
	expect( answerXml, 'answers the request the site sent' ).toContain( `InResponseTo="${ requestId }"` );
	expect( answer.searchParams.get( 'Signature' ), 'signed over HTTP-Redirect (signed mode)' ).toBeTruthy();
	expect( answer.searchParams.get( 'SigAlg' ) ).toContain( 'rsa-sha256' );
	await context.close();
} );

test( 'today a signed Entra-like logout answer is refused with a 400 after the WordPress session has ended (wrong_issuer)', async ( { browser, request } ) => {
	await L.setMode( request, inst, { slo: 'signed' } );
	const seen = L.auditEvents( inst.service ).length;
	const { context, page, final } = await signInAndLogOut( browser );

	expect( final && final.status(), 'the answer is refused' ).toBe( 400 );
	const lines = await L.auditSince( inst, seen );
	const rejected = lines.filter( ( e ) => e.event === 'slo_response_rejected' );
	expect( rejected.map( ( e ) => e.reason ), 'refused for its issuer, nothing else' ).toEqual( [ 'wrong_issuer' ] );

	// The session ended before the answer came back, so the user is signed out regardless.
	await page.goto( `${ inst.base }/wp-admin/` );
	await expect( page ).toHaveURL( /wp-login\.php/ );
	expect( await L.loggedIn( context ) ).toBe( false );
	await context.close();
} );

test( 'an unsigned Entra-like logout answer is refused as unsigned, whatever its issuer', async ( { browser, request } ) => {
	await L.setMode( request, inst, { slo: 'unsigned' } );
	const seen = L.auditEvents( inst.service ).length;
	const { context, page, final, urls } = await signInAndLogOut( browser );

	const answerUrl = sent( urls, `${ inst.base }/sso/sls?` );
	expect( answerUrl, 'the IdP answered' ).toContain( 'SAMLResponse=' );
	expect( new URL( answerUrl ).searchParams.get( 'Signature' ), 'unsigned: no Signature parameter' ).toBeNull();

	expect( final && final.status() ).toBe( 400 );
	const lines = await L.auditSince( inst, seen );
	expect( lines.filter( ( e ) => e.event === 'slo_response_rejected' ).map( ( e ) => e.reason ) ).toEqual( [ 'unsigned' ] );

	await page.goto( `${ inst.base }/wp-admin/` );
	await expect( page ).toHaveURL( /wp-login\.php/ );
	await context.close();
} );
