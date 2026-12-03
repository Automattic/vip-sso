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
 * PA-vip-sso-163: the answer is claimed after php-saml validated the
 * Response. An unsigned Response naming the browser's own outstanding
 * request writes no row to the replay table and does not use the request
 * up; the genuine Response then signs in and writes one row; the genuine
 * Response again, from a browser still holding the cookie, is refused as
 * `replayed`. Row counts are read from the table.
 */
test.describe.configure( { mode: 'serial' } );

const KIND_SIGN_IN_ANSWER = 4;

/**
 * Rows of the sign-in answer kind in {base_prefix}vip_sso_replay. Counted
 * through `wp eval` here, in test code: the plugin's own code reaches the
 * database only through src/store.php (R13).
 */
function answerRows( service ) {
	const php = [
		'global $wpdb;',
		'$replay = $wpdb->base_prefix . "vip_sso_replay";',
		`echo "ROWS:" . (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$replay} WHERE kind = %d", ${ KIND_SIGN_IN_ANSWER } ) );`,
	].join( ' ' );
	const out = wp( service, `eval '${ php }'` );
	const line = out.split( '\n' ).find( ( l ) => l.startsWith( 'ROWS:' ) );
	expect( line, `eval printed a row count (got: ${ out })` ).toBeTruthy();
	return Number( line.slice( 'ROWS:'.length ) );
}

/** Turn the setting on or off for one site of an instance. */
function setReject( cli, on, url = '' ) {
	const site = url ? `--url=${ url } ` : '';
	if ( on ) {
		wp( cli, `${ site }option update e2e_env_overrides '${ JSON.stringify( { VIP_SAML_REJECT_UNSOLICITED: 'true' } ) }' --format=json` );
	} else {
		try { wp( cli, `${ site }option delete e2e_env_overrides` ); } catch ( e ) { /* already absent */ }
	}
}

/** Turn the reuse of an outstanding sign-in request on or off (off is the default since 0.15.0, PA-vip-sso-181). */
function setReuse( cli, on, url = '' ) {
	const site = url ? `--url=${ url } ` : '';
	if ( on ) {
		wp( cli, `${ site }option update e2e_reuse_sign_in_start 1` );
	} else {
		try { wp( cli, `${ site }option delete e2e_reuse_sign_in_start` ); } catch ( e ) { /* already absent */ }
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

test( 'setting on: an unsigned Response for the browser\'s own request writes no replay row; the genuine one then signs in once (PA-vip-sso-163)', async ( { browser } ) => {
	setReject( 'cli', true );
	const starter = await browser.newContext();
	const second = await browser.newContext();

	try {
		// Start a sign-in and keep the identity provider's genuine Response.
		const page = await starter.newPage();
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

		const binding = ( await starter.cookies( BASE ) ).find( ( c ) => c.name === COOKIE );
		expect( binding, 'the starting browser holds the binding cookie' ).toBeTruthy();

		// The request it answers, from the Response root (readable whether or
		// not the assertion is encrypted).
		const xml = Buffer.from( captured.SAMLResponse, 'base64' ).toString( 'utf8' );
		const named = xml.match( /<(?:[\w-]+:)?Response\b[^>]*\bInResponseTo="([^"]+)"/ );
		expect( named, 'the genuine Response names the request' ).toBeTruthy();

		// Nothing signed, no assertion: what anyone who started a sign-in can post.
		const unsigned = Buffer.from(
			`<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_e2e-unsigned" Version="2.0" IssueInstant="${ new Date().toISOString() }" InResponseTo="${ named[ 1 ] }"/>`,
			'utf8'
		).toString( 'base64' );

		const rowsBefore = answerRows( 'cli' );
		const before = auditEvents( 'wordpress' ).length;
		const invalid = await postFrom( page, acs, { ...captured, SAMLResponse: unsigned } );

		expect( invalid.status(), 'php-saml refuses it' ).toBe( 400 );
		expect( await signedIn( starter ) ).toBe( false );
		expect( answerRows( 'cli' ), 'no replay row for a Response that was not validated' ).toBe( rowsBefore );
		const bindingReasons = auditEvents( 'wordpress' ).slice( before )
			.filter( ( e ) => e.event === 'sign_in_response_refused' )
			.map( ( e ) => e.reason )
			.filter( ( reason ) => [ 'unsolicited', 'unbound_request', 'unknown_request', 'replayed' ].includes( reason ) );
		expect( bindingReasons, 'the request binding refused nothing: the check passed and php-saml refused' ).toEqual( [] );
		expect( ( await starter.cookies( BASE ) ).some( ( c ) => c.name === COOKIE ), 'the browser keeps its binding cookie' ).toBe( true );

		// The request was not used up: the genuine Response signs in, once.
		const accepted = await postFrom( page, acs, captured );
		expect( accepted.status() ).toBe( 302 );
		await page.waitForURL( /localhost:8090\/wp-admin\//, { timeout: 15000 } );
		expect( await signedIn( starter ) ).toBe( true );
		expect( answerRows( 'cli' ), 'one row for the one validated answer' ).toBe( rowsBefore + 1 );
		expect( ( await starter.cookies( BASE ) ).some( ( c ) => c.name === COOKIE ), 'cleared once answered' ).toBe( false );

		// The same Response again, from a signed-out browser that still holds
		// the cookie: validated, then refused at the claim.
		await second.addCookies( [ { name: COOKIE, value: binding.value, domain: 'localhost', path: '/', secure: true, httpOnly: true, sameSite: 'None' } ] );
		const replayFrom = auditEvents( 'wordpress' ).length;
		const replay = await postFrom( await second.newPage(), acs, captured );

		expect( replay.status() ).toBe( 400 );
		expect( await replay.text() ).toContain( REFUSED );
		expect( await signedIn( second ) ).toBe( false );
		const refusals = auditEvents( 'wordpress' ).slice( replayFrom ).filter( ( e ) => e.event === 'sign_in_response_refused' );
		expect( refusals ).toHaveLength( 1 );
		expect( refusals[ 0 ].reason ).toBe( 'replayed' );
		expect( refusals[ 0 ].request ).toMatch( /^[0-9a-f]{12}$/ );
		expect( answerRows( 'cli' ), 'still the one row' ).toBe( rowsBefore + 1 );
	} finally {
		await starter.close();
		await second.close();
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

/**
 * PA-vip-sso-163 (0.13.0, plan 3.3, red-team 0.11.0 F-05): the sign-in answer is
 * claimed after php-saml has validated the response, not before. With the setting
 * on, an anonymous client that started a sign-in used to be able to write a row
 * of kind 4 (KIND_SIGN_IN_ANSWER) into the replay table with an unsigned or forged
 * response, and a forged response that carries the victim's request ID burned the
 * victim's sign-in. Counts are read from the table in test code (the plugin's own
 * code reaches the database only through src/store.php, R13).
 *
 * The invalid response here is the genuine one with a flipped signature byte: it
 * passes every check made at verify priority 2 (live cookie, live record, the
 * request ID it names) and fails php-saml's validation, which is exactly the case
 * the claim used to run before. Red on 0.12.1: one kind 4 row from the invalid
 * response, and the genuine response then refused as a replay.
 *
 * Read against the code at the 0.13.0 assembly: the claim is
 * `Security\claim_sign_in_answer()` on `wpsimplesaml_match_user` priority 3
 * (src/sign-in-binding.php); php-saml's refusal of the invalid response is one
 * `sign_in_response_refused` line with `reason` `upstream_refusal` (or
 * `validation_failed` for an encrypted response), never one of the four binding
 * reasons. This spec observes only the table rows, the status codes and the
 * audit reasons, never the hook. The rows are counted by answerRows() above.
 */

/** Flip one character inside the signature value: well-formed XML with a forged signature (malformed-response.spec.js does the same). */
function tamperSignature( samlResponseB64 ) {
	const xml = Buffer.from( samlResponseB64, 'base64' ).toString( 'utf8' );
	const tampered = xml.replace(
		/(<(?:[a-zA-Z]+:)?SignatureValue[^>]*>\s*)([A-Za-z0-9+/=]{20})/,
		( match, tag, sigStart ) => tag + ( sigStart[ 0 ] === 'A' ? 'B' : 'A' ) + sigStart.slice( 1 )
	);
	if ( tampered === xml ) {
		throw new Error( 'tamperSignature: no SignatureValue found to tamper' );
	}
	return Buffer.from( tampered, 'utf8' ).toString( 'base64' );
}

/**
 * Start a sign-in in a new browser context, log in at Keycloak and keep the Response instead of posting it.
 * The context holds the live __Host- binding cookie; the plugin holds the live request record.
 */
async function startAndHold( browser ) {
	const context = await browser.newContext();
	const page = await context.newPage();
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
	expect( ( await context.cookies( BASE ) ).some( ( c ) => c.name === COOKIE ), 'the starting browser holds the binding cookie' ).toBe( true );
	return { context, page, captured, acs };
}

test( 'PA-163, setting on: an invalid response for a live sign-in writes no answer row, and the genuine response then signs in', async ( { browser } ) => {
	setReject( 'cli', true );
	const { context, page, captured, acs } = await startAndHold( browser );
	let stranger = null;

	try {
		const rows = answerRows( 'cli' );
		const before = auditEvents( 'wordpress' ).length;

		// The same Response with a flipped signature byte, from the browser that started the sign-in.
		const invalid = await postFrom( page, acs, { ...captured, SAMLResponse: tamperSignature( captured.SAMLResponse ) } );

		expect( invalid.status(), 'refused with the uniform 400' ).toBe( 400 );
		expect( await invalid.text() ).toContain( REFUSED );
		const refusals = auditEvents( 'wordpress' ).slice( before ).filter( ( e ) => e.event === 'sign_in_response_refused' );
		expect( refusals, 'one refusal line' ).toHaveLength( 1 );
		expect( [ 'replayed', 'unbound_request', 'unknown_request', 'unsolicited' ], 'refused by php-saml, not by a claim or a binding check' ).not.toContain( refusals[ 0 ].reason );
		expect( answerRows( 'cli' ), 'an invalid response writes no replay row (0.12.1 writes one at priority 2)' ).toBe( rows );
		expect( await signedIn( context ) ).toBe( false );

		// Nothing was burned: the genuine Response signs the same browser in, and writes its one row.
		const genuine = await postFrom( page, acs, captured );
		expect( genuine.status(), 'the genuine response is accepted (0.12.1 answers replayed)' ).toBe( 302 );
		await page.waitForURL( /localhost:8090\/wp-admin\//, { timeout: 15000 } );
		expect( await signedIn( context ) ).toBe( true );
		expect( answerRows( 'cli' ), 'one row for the one answer' ).toBe( rows + 1 );

		// The same Response again, from a browser with no cookie: refused, nobody signed in, no new row.
		stranger = await browser.newContext();
		const replay = await postFrom( await stranger.newPage(), acs, captured );
		expect( replay.status(), 'a replay is refused' ).toBeGreaterThanOrEqual( 400 );
		expect( await signedIn( stranger ) ).toBe( false );
		expect( answerRows( 'cli' ), 'a refusal claims nothing' ).toBe( rows + 1 );
	} finally {
		await context.close();
		if ( stranger ) {
			await stranger.close();
		}
	}
} );

/**
 * PA-vip-sso-167, item 8 (red team 0.13.0 PR-01 / VAL-07): another site cannot end a sign-in in progress.
 * Vector A: a forged Response that names some other request. 0.13.0 before the fix batch cleared the binding
 * cookie on that refusal, and the genuine Response was then refused.
 */
test( 'PA-167, setting on: a forged response naming another request leaves the cookie, and the genuine response then signs in', async ( { browser } ) => {
	setReject( 'cli', true );
	const { context, page, captured, acs } = await startAndHold( browser );

	try {
		const forged = Buffer.from(
			`<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_e2e-forged" Version="2.0" IssueInstant="${ new Date().toISOString() }" InResponseTo="_e2e_made_up_request"/>`,
			'utf8'
		).toString( 'base64' );
		const rowsBefore = answerRows( 'cli' );
		const before = auditEvents( 'wordpress' ).length;

		// What a page on any site can make this browser post: the cookie rides along (SameSite=None).
		const refused = await postFrom( page, acs, { ...captured, SAMLResponse: forged } );

		expect( refused.status() ).toBe( 400 );
		expect( ( ( await refused.headerValue( 'set-cookie' ) ) || '' ).includes( COOKIE ), 'the refusal sends no binding cookie' ).toBe( false );
		const refusals = auditEvents( 'wordpress' ).slice( before ).filter( ( e ) => e.event === 'sign_in_response_refused' );
		expect( refusals.map( ( e ) => e.reason ) ).toEqual( [ 'unbound_request' ] );
		expect( ( await context.cookies( BASE ) ).some( ( c ) => c.name === COOKIE ), 'the browser keeps its binding cookie' ).toBe( true );
		expect( answerRows( 'cli' ), 'nothing claimed' ).toBe( rowsBefore );
		expect( await signedIn( context ) ).toBe( false );

		// The sign-in in progress is not ended: the identity provider's answer signs in.
		const accepted = await postFrom( page, acs, captured );
		expect( accepted.status() ).toBe( 302 );
		await page.waitForURL( /localhost:8090\/wp-admin\//, { timeout: 15000 } );
		expect( await signedIn( context ) ).toBe( true );
		expect( ( await context.cookies( BASE ) ).some( ( c ) => c.name === COOKIE ), 'cleared once answered' ).toBe( false );
	} finally {
		await context.close();
	}
} );

/**
 * Vector B: a cross-site GET of /sso/login (an image, a link). 0.13.0 before the fix batch replaced the browser's
 * outstanding request, and the genuine Response was then refused. The request is sent from the browser context's
 * own request API so it carries the context's cookies; the Sec-Fetch-Site header is what a browser adds itself.
 */
test( 'PA-167, setting on: a cross-site GET of /sso/login starts nothing while a sign-in is outstanding, and the genuine response then signs in', async ( { browser } ) => {
	setReject( 'cli', true );
	const { context, page, captured, acs } = await startAndHold( browser );

	try {
		const kept = await context.request.get( `${ BASE }/sso/login/`, { headers: { 'Sec-Fetch-Site': 'cross-site' }, maxRedirects: 0 } );

		expect( kept.status(), 'nothing is started' ).toBe( 409 );
		expect( await kept.text() ).toContain( 'A sign-in is already in progress in this browser.' );
		expect( await kept.text(), 'a link to start again from this site' ).toContain( '/sso/login/?redirect_to=' );
		expect( kept.headers().location, 'the browser is not sent to the identity provider' ).toBeUndefined();
		expect( ( kept.headers()[ 'set-cookie' ] || '' ).includes( COOKIE ), 'the binding cookie is not touched' ).toBe( false );

		const accepted = await postFrom( page, acs, captured );
		expect( accepted.status(), 'the outstanding request is still the browser\'s own' ).toBe( 302 );
		await page.waitForURL( /localhost:8090\/wp-admin\//, { timeout: 15000 } );
		expect( await signedIn( context ) ).toBe( true );
	} finally {
		await context.close();
	}
} );

/**
 * Since 0.13.1 (PA-vip-sso-169, VAL-06) the user's own start with a request still outstanding and time to spare
 * sends that same request again instead of replacing it, so the Response the identity provider already sent for it
 * still signs in. Before 0.13.1 the newer start won and that Response was refused as `unbound_request`.
 */
test( 'PA-167 and PA-169, setting on and the reuse filter on: the user\'s own navigation to /sso/login sends the outstanding request again, and its response then signs in', async ( { browser } ) => {
	setReject( 'cli', true );
	setReuse( 'cli', true );
	const { context, page, captured, acs } = await startAndHold( browser );

	try {
		const sent = [];
		for ( const headers of [ { 'Sec-Fetch-Site': 'same-origin' }, { 'Sec-Fetch-Site': 'none' } ] ) {
			const again = await context.request.get( `${ BASE }/sso/login/`, { headers, maxRedirects: 0 } );

			expect( again.status(), JSON.stringify( headers ) ).toBe( 302 );
			expect( again.headers().location, 'to the identity provider' ).toContain( 'localhost:8091' );
			expect( ( again.headers()[ 'set-cookie' ] || '' ).includes( COOKIE ), 'no new binding cookie' ).toBe( false );
			sent.push( new URL( again.headers().location ).searchParams.get( 'SAMLRequest' ) );
		}
		expect( sent[ 0 ], 'an AuthnRequest' ).toBeTruthy();
		expect( sent[ 1 ], 'the same one both times' ).toBe( sent[ 0 ] );

		const before = auditEvents( 'wordpress' ).length;
		const accepted = await postFrom( page, acs, captured );
		expect( accepted.status(), 'the outstanding request is still the one the response answers' ).toBe( 302 );
		await page.waitForURL( /localhost:8090\/wp-admin\//, { timeout: 15000 } );
		expect( await signedIn( context ) ).toBe( true );
		expect( auditEvents( 'wordpress' ).slice( before ).filter( ( e ) => e.event === 'sign_in_response_refused' ), 'not refused' ).toEqual( [] );
	} finally {
		setReuse( 'cli', false );
		await context.close();
	}
} );

/**
 * Last in the file on purpose: the file is serial, and this is the one case whose two requests race, so nothing
 * waits on its outcome (verify 0.13.0 r2 V2-01).
 *
 * What matters is that the answer is used once: one `login` line and one answer row. The other copy has two right
 * outcomes. Read before the first copy has set the session, it is refused by the claim (`replayed`). Sent after,
 * the browser is already signed in and is redirected with a 302 before the response is read.
 */
test( 'PA-163, setting on: two copies of a genuine response posted at once sign in exactly once and write exactly one answer row', async ( { browser } ) => {
	setReject( 'cli', true );
	const { context, page, captured, acs } = await startAndHold( browser );

	try {
		const rows = answerRows( 'cli' );
		const before = auditEvents( 'wordpress' ).length;
		const second = await context.newPage();
		const [ a, b ] = await Promise.all( [ postFrom( page, acs, captured ), postFrom( second, acs, captured ) ] );

		const statuses = [ a.status(), b.status() ];
		const accepted = statuses.filter( ( s ) => 302 === s );
		const refused = statuses.filter( ( s ) => s >= 400 );
		const events = auditEvents( 'wordpress' ).slice( before );

		expect( events.filter( ( e ) => e.event === 'login' ), 'exactly one sign-in' ).toHaveLength( 1 );
		expect( answerRows( 'cli' ), 'one answer row, not two' ).toBe( rows + 1 );
		expect( accepted.length, `at least one copy is accepted (${ statuses.join( ', ' ) })` ).toBeGreaterThanOrEqual( 1 );
		expect( accepted.length + refused.length, `each copy is accepted, redirected as signed in, or refused (${ statuses.join( ', ' ) })` ).toBe( 2 );
		expect(
			events.filter( ( e ) => e.event === 'sign_in_response_refused' ).map( ( e ) => e.reason ),
			'a copy that was read after the answer was used is refused by the claim; one redirected as signed in is not read'
		).toEqual( refused.map( () => 'replayed' ) );
		for ( const response of [ a, b ] ) {
			if ( 302 === response.status() ) {
				expect( await response.headerValue( 'location' ), 'the sign-in, or the signed-in redirect' ).toContain( '/wp-admin/' );
			}
		}
		expect( await signedIn( context ) ).toBe( true );
	} finally {
		await context.close();
	}
} );
