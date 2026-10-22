// @ts-check
const { test, expect } = require( '@playwright/test' );
const { KC, loginViaKeycloak, setUserGroups, wp, auditEvents } = require( './helpers' );

const BASE = 'http://localhost:8090';
const FORCED = 'http://localhost:8092';
const MAIN = 'http://localhost:8094';
const SUB = 'http://sub.localhost:8094';
const REFUSED = 'The sign-in response could not be accepted.';
const COOKIE = '__Host-vip_sso_sign_in';

/**
 * VIP_SAML_REJECT_UNSOLICITED (PA-vip-sso-031) against a real Keycloak.
 * The setting is turned on per instance through the e2e env-override
 * fixture (an option the fixture puts into the process environment), and
 * off again at the end, so the rest of the suite sees the default.
 *
 * Proves: SP-initiated sign-in from the login link, from forced SSO, and
 * across the multisite forward still works with the setting on; an
 * IdP-initiated Response is refused with it on and accepted with it off;
 * and a Response minted in one browser context and POSTed from another (the
 * login CSRF) is refused while the browser that started it can still use it.
 * PA-vip-sso-033: the binding cookie is __Host- prefixed (Path=/, no
 * Domain), a planted unprefixed cookie with the right nonce does not bind,
 * and the Path=/ cookie still reaches the sub-site across the multisite
 * forward.
 */
test.describe.configure( { mode: 'serial' } );

/** Turn the setting on or off for one site of an instance. */
function setReject( cli, on, url = '' ) {
	const site = url ? `--url=${ url } ` : '';
	if ( on ) {
		wp( cli, `${ site }option update e2e_env_overrides '${ JSON.stringify( { VIP_SAML_REJECT_UNSOLICITED: 'true' } ) }' --format=json` );
	} else {
		try { wp( cli, `${ site }option delete e2e_env_overrides` ); } catch ( e ) { /* already absent */ }
	}
}

const signedIn = async ( context ) => ( await context.cookies() ).some( ( c ) => c.name.startsWith( 'wordpress_logged_in_' ) );

/** Fill Keycloak's form when it shows (a fresh context has no IdP session). */
async function keycloakLogin( page, user = 'editor-user' ) {
	await page.waitForURL( /localhost:8091/, { timeout: 15000 } );
	if ( await page.locator( '#username' ).count() ) {
		await page.locator( '#username' ).fill( user );
		await page.locator( '#password' ).fill( 'editor-pass' );
		await page.locator( '#kc-login' ).click();
	}
}

/** POST a captured Response to an ACS from whatever page this is, as an auto-submitting CSRF page would. */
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

test.beforeAll( async ( { request } ) => {
	await setUserGroups( request, 'editor-user', [ 'CMS-Editors' ] );
} );

test.afterAll( () => {
	setReject( 'cli', false );
	setReject( 'cli-forced', false );
	setReject( 'cli-multisite', false, `${ MAIN }/` );
	setReject( 'cli-multisite', false, `${ SUB }/` );
} );

test( 'setting on: a sign-in from the login link signs in, bound by an HttpOnly cookie', async ( { page } ) => {
	setReject( 'cli', true );
	const before = auditEvents( 'wordpress' ).length;
	const set = [];
	page.on( 'response', async ( r ) => {
		if ( r.url().startsWith( `${ BASE }/sso/login` ) ) {
			set.push( ( await r.headerValue( 'set-cookie' ) ) || '' );
		}
	} );

	await loginViaKeycloak( page, BASE, 'editor-user' );

	await expect( page.locator( '#wpadminbar' ) ).toBeVisible();
	const header = set.join( '\n' );
	expect( header, 'the sign-in start sets the binding cookie' ).toContain( `${ COOKIE }=` );
	expect( header ).toMatch( /HttpOnly/i );
	expect( header ).toMatch( /Secure/i );
	expect( header ).toMatch( /SameSite=None/i );
	expect( header, 'Path=/, as __Host- requires' ).toMatch( /path=\/(;|\s|$)/i );
	expect( header, 'no Domain, as __Host- requires' ).not.toMatch( /domain=/i );
	expect( ( await page.context().cookies() ).some( ( c ) => c.name === COOKIE ), 'cleared once answered' ).toBe( false );
	expect( auditEvents( 'wordpress' ).slice( before ).filter( ( e ) => e.event === 'sign_in_response_refused' ) ).toEqual( [] );
} );

test( 'setting on: forced SSO from wp-login.php signs in', async ( { page } ) => {
	setReject( 'cli-forced', true );
	const before = auditEvents( 'wordpress-forced' ).length;

	await loginViaKeycloak( page, FORCED, 'editor-user' );

	await expect( page.locator( '#wpadminbar' ) ).toBeVisible();
	expect( auditEvents( 'wordpress-forced' ).slice( before ).filter( ( e ) => e.event === 'sign_in_response_refused' ) ).toEqual( [] );
} );

test( 'setting on: an IdP-initiated sign-in is refused with 400 and nobody is signed in', async ( { page } ) => {
	setReject( 'cli', true );
	await page.context().clearCookies();
	const before = auditEvents( 'wordpress' ).length;

	const verify = page.waitForResponse( ( r ) => r.url().startsWith( `${ BASE }/sso/verify` ) && r.request().method() === 'POST', { timeout: 20000 } );
	await page.goto( `${ KC }/realms/vip-e2e/protocol/saml/clients/vip-e2e-default` );
	await keycloakLogin( page );
	const response = await verify;

	expect( response.status() ).toBe( 400 );
	expect( await response.text() ).toContain( REFUSED );
	expect( await signedIn( page.context() ) ).toBe( false );
	expect( auditEvents( 'wordpress' ).slice( before ).filter( ( e ) => e.event === 'sign_in_response_refused' ) ).toEqual( [ { event: 'sign_in_response_refused', reason: 'unsolicited' } ] );
	expect( auditEvents( 'wordpress' ).slice( before ).some( ( e ) => e.event === 'login' ), 'no sign-in happened' ).toBe( false );
} );

test( 'setting off: the same IdP-initiated sign-in is accepted', async ( { page } ) => {
	setReject( 'cli', false );
	await page.context().clearCookies();

	await page.goto( `${ KC }/realms/vip-e2e/protocol/saml/clients/vip-e2e-default` );
	await keycloakLogin( page );

	await page.waitForURL( /localhost:8090\/wp-admin\//, { timeout: 15000 } );
	await expect( page.locator( '#wpadminbar' ) ).toBeVisible();
} );

test( 'setting on: a Response minted in one browser and posted from another is refused; the first browser can still use it', async ( { browser } ) => {
	setReject( 'cli', true );
	const attacker = await browser.newContext();
	const victim = await browser.newContext();

	try {
		// The attacker starts a sign-in and keeps the Response instead of posting it.
		const page = await attacker.newPage();
		let captured = null;
		let acs = '';
		await page.route( `${ BASE }/sso/verify**`, async ( route ) => {
			if ( route.request().method() === 'POST' && ! captured ) {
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
		expect( captured.SAMLResponse ).toBeTruthy();

		// The browser accepted the __Host- cookie: host-only, Path=/, Secure, HttpOnly.
		const binding = ( await attacker.cookies( BASE ) ).find( ( c ) => c.name === COOKIE );
		expect( binding, 'the starting browser holds the __Host- cookie' ).toBeTruthy();
		expect( binding.path ).toBe( '/' );
		expect( binding.secure ).toBe( true );
		expect( binding.httpOnly ).toBe( true );
		expect( binding.domain ).toBe( 'localhost' );

		// The victim's browser auto-posts it.
		const before = auditEvents( 'wordpress' ).length;
		const vpage = await victim.newPage();
		const refused = await postFrom( vpage, acs, captured );

		expect( refused.status() ).toBe( 400 );
		expect( await refused.text() ).toContain( REFUSED );
		expect( await signedIn( victim ), 'the victim is not signed in as the attacker' ).toBe( false );
		const refusals = auditEvents( 'wordpress' ).slice( before ).filter( ( e ) => e.event === 'sign_in_response_refused' );
		expect( refusals ).toHaveLength( 1 );
		expect( refusals[ 0 ].reason ).toBe( 'unbound_request' );
		expect( refusals[ 0 ].request ).toMatch( /^[0-9a-f]{12}$/ );

		// V-02: what a sibling host could plant (an unprefixed cookie carrying
		// the attacker's own nonce) is ignored.
		await victim.addCookies( [ { name: 'vip_sso_sign_in', value: binding.value, domain: 'localhost', path: '/', secure: true, httpOnly: true, sameSite: 'None' } ] );
		const planted = await postFrom( vpage, acs, captured );
		expect( planted.status() ).toBe( 400 );
		const plantedRefusals = auditEvents( 'wordpress' ).slice( before ).filter( ( e ) => e.event === 'sign_in_response_refused' );
		expect( plantedRefusals ).toHaveLength( 2 );
		expect( plantedRefusals[ 1 ].reason ).toBe( 'unbound_request' );
		expect( await signedIn( victim ) ).toBe( false );

		// The refusal claimed nothing: the browser that started it signs in.
		const accepted = await postFrom( page, acs, captured );
		expect( accepted.status() ).toBe( 302 );
		await page.waitForURL( /localhost:8090\/wp-admin\//, { timeout: 15000 } );
		expect( await signedIn( attacker ) ).toBe( true );
	} finally {
		await attacker.close();
		await victim.close();
	}
} );

test( 'setting on, subdomain multisite: a sub-site sign-in is forwarded by the main-site ACS and consumed on the sub-site', async ( { page } ) => {
	setReject( 'cli-multisite', true, `${ MAIN }/` );
	setReject( 'cli-multisite', true, `${ SUB }/` );
	await page.context().clearCookies();
	const before = auditEvents( 'wordpress-multisite' ).length;
	const verifyPosts = [];
	page.on( 'response', async ( r ) => {
		if ( r.request().method() === 'POST' && r.url().includes( '/sso/verify' ) ) {
			verifyPosts.push( { url: r.url(), status: r.status(), cookie: ( await r.headerValue( 'set-cookie' ) ) || '' } );
		}
	} );

	// The sub-site, not the main site, starts the sign-in and binds the browser.
	const start = page.waitForResponse( ( r ) => r.url().startsWith( `${ SUB }/sso/login` ) );
	await page.goto( `${ SUB }/wp-login.php` );
	await page.locator( '#login-via-sso' ).click();
	const subCookie = ( await ( await start ).headerValue( 'set-cookie' ) ) || '';
	expect( subCookie, 'bound on the sub-site' ).toContain( `${ COOKIE }=` );
	expect( subCookie, 'host-wide on the sub-site too' ).toMatch( /path=\/(;|\s|$)/i );
	await keycloakLogin( page );
	await page.waitForURL( /sub\.localhost:8094\/wp-admin\//, { timeout: 20000 } );

	await expect( page.locator( '#wpadminbar' ) ).toBeVisible();
	const main = verifyPosts.filter( ( p ) => p.url.startsWith( `${ MAIN }/sso/verify` ) );
	const sub = verifyPosts.filter( ( p ) => p.url.startsWith( `${ SUB }/sso/verify` ) );
	expect( main.some( ( p ) => 200 === p.status && ! p.cookie.includes( COOKIE ) ), 'the main-site ACS forwarded it without checking' ).toBe( true );
	expect( sub.some( ( p ) => 302 === p.status && p.cookie.includes( `${ COOKIE }=` ) ), 'the sub-site checked and consumed it, clearing the cookie' ).toBe( true );
	expect( ( await page.context().cookies( SUB ) ).some( ( c ) => c.name === COOKIE ) ).toBe( false );
	expect( auditEvents( 'wordpress-multisite' ).slice( before ).filter( ( e ) => e.event === 'sign_in_response_refused' ) ).toEqual( [] );
} );

test( 'setting on, subdomain multisite: the main site refuses a Response for no live sign-in instead of forwarding it (PA-vip-sso-095)', async ( { browser } ) => {
	// A real Response for a sign-in this network never recorded: start it with
	// the setting off (no record is written), keep the Response, then turn the
	// setting on and post it to the main-site ACS, with the RelayState that
	// would make the main site forward it to the sub-site.
	setReject( 'cli-multisite', false, `${ MAIN }/` );
	setReject( 'cli-multisite', false, `${ SUB }/` );
	const context = await browser.newContext();

	try {
		const page = await context.newPage();
		let captured = null;
		let acs = '';
		await page.route( `${ MAIN }/sso/verify**`, async ( route ) => {
			if ( route.request().method() === 'POST' && ! captured ) {
				captured = Object.fromEntries( new URLSearchParams( route.request().postData() || '' ) );
				acs = route.request().url();
				await route.abort();
				return;
			}
			await route.continue();
		} );
		await page.goto( `${ SUB }/wp-login.php` );
		await page.locator( '#login-via-sso' ).click();
		await keycloakLogin( page );
		await expect.poll( () => captured, { timeout: 15000 } ).toBeTruthy();
		await page.unroute( `${ MAIN }/sso/verify**` );
		expect( captured.SAMLResponse ).toBeTruthy();
		expect( captured.RelayState, 'the sender chooses forwarding through RelayState' ).toBeTruthy();

		setReject( 'cli-multisite', true, `${ MAIN }/` );
		setReject( 'cli-multisite', true, `${ SUB }/` );
		const before = auditEvents( 'wordpress-multisite' ).length;
		const refused = await postFrom( page, acs, captured );

		expect( refused.status() ).toBe( 400 );
		expect( await refused.text() ).toContain( REFUSED );
		expect( await refused.text() ).not.toContain( 'id="sso_form"' );
		const refusals = auditEvents( 'wordpress-multisite' ).slice( before ).filter( ( e ) => e.event === 'sign_in_response_refused' );
		expect( refusals ).toHaveLength( 1 );
		expect( refusals[ 0 ].reason ).toBe( 'unknown_request' );
		expect( await signedIn( context ) ).toBe( false );
	} finally {
		setReject( 'cli-multisite', false, `${ MAIN }/` );
		setReject( 'cli-multisite', false, `${ SUB }/` );
		await context.close();
	}
} );
