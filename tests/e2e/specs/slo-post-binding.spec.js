// @ts-check
const { test, expect } = require( '@playwright/test' );
const zlib = require( 'zlib' );
const { KC, loginViaKeycloak, setClientAttributes, setUserGroups, auditEvents } = require( './helpers' );

const A = 'http://localhost:8090';
const B = 'http://localhost:8092';
const SERVICE = 'wordpress'; // the web container behind 8090 (audit lines)
const SLS = `${ A }/sso/sls`;
const REFUSED = 'Could not process the logout message.';

/**
 * PA-vip-sso-144: single logout over the HTTP-POST binding (PA-vip-sso-143),
 * against Keycloak 26's real client. Keycloak sends its logout messages by
 * POST when the client has a POST logout URL, no Redirect one, and "Force
 * POST binding" on; those are the client attributes switched here and
 * restored in `finally`:
 *   saml_single_logout_service_url_post     the site's /sso/sls
 *   saml_single_logout_service_url_redirect cleared, so the POST URL is the only one
 *   saml.force.post.binding                 true
 * Keycloak signs the documents it sends (saml.server.signature is on in the
 * realm export), so a captured message carries a real enveloped signature.
 *
 * Capture: the browser's auto-submitting form is intercepted at /sso/sls and
 * aborted, so the genuine message is held, unused, and can be replayed by
 * hand with `request.post` under a chosen session.
 */
test.describe.configure( { mode: 'serial' } );

const POST_ATTRS = {
	saml_single_logout_service_url_post: SLS,
	saml_single_logout_service_url_redirect: '',
	'saml.force.post.binding': 'true',
};

/** Switch client A to POST logout for the duration of `fn`. */
async function withPostLogout( request, fn ) {
	const previous = await setClientAttributes( request, `${ A }/`, POST_ATTRS );
	try {
		await fn();
	} finally {
		await setClientAttributes( request, `${ A }/`, {
			saml_single_logout_service_url_post: previous.saml_single_logout_service_url_post ?? '',
			saml_single_logout_service_url_redirect: previous.saml_single_logout_service_url_redirect ?? `${ A }/sso/sls`,
			'saml.force.post.binding': previous[ 'saml.force.post.binding' ] ?? 'false',
		} );
	}
}

/**
 * Run `trigger`, hold the first POST the browser makes to /sso/sls (aborting
 * it, so the site never sees it) and return its form fields.
 */
async function capturePost( page, trigger ) {
	let captured = null;
	await page.route( SLS, async ( route ) => {
		if ( 'POST' === route.request().method() && ! captured ) {
			captured = new URLSearchParams( route.request().postData() || '' );
			await route.abort();
		} else {
			await route.continue();
		}
	} );
	try {
		await trigger().catch( () => {} ); // the aborted navigation rejects
		await expect.poll( () => captured, { message: 'Keycloak POSTed a message to /sso/sls', timeout: 20000 } ).not.toBeNull();
	} finally {
		await page.unroute( SLS );
	}
	return captured;
}

/** The decoded XML of a captured field (POST binding: base64 only). */
const decode = ( value ) => Buffer.from( value, 'base64' ).toString( 'utf8' );
const encode = ( xml ) => Buffer.from( xml, 'utf8' ).toString( 'base64' );

/** The message with its enveloped ds:Signature removed. */
const stripSignature = ( xml ) => {
	const out = xml.replace( /<(\w+:)?Signature[\s>][\s\S]*?<\/(\w+:)?Signature>/, '' );
	expect( out, 'a signature was present and removed' ).not.toBe( xml );
	return out;
};

/** One byte changed inside the signed content (a digit of IssueInstant), still well-formed. */
const tamper = ( xml ) => {
	const out = xml.replace( /(IssueInstant="[^"]*?)(\d)(\.\d+Z|Z)"/, ( m, head, digit, tail ) => `${ head }${ ( Number( digit ) + 1 ) % 10 }${ tail }"` );
	expect( out, 'one byte changed' ).not.toBe( xml );
	expect( out.length, 'same length' ).toBe( xml.length );
	return out;
};

const post = ( ctxRequest, fields, query = '' ) => ctxRequest.post( `${ SLS }${ query }`, { form: fields, maxRedirects: 0 } );

/** Audit lines for refused logout messages written since `before`. */
async function refusalsSince( before ) {
	await new Promise( ( resolve ) => setTimeout( resolve, 1000 ) ); // let the log driver catch up
	return auditEvents( SERVICE ).slice( before ).filter( ( e ) => /^slo_(request_|response_)?rejected$/.test( e.event ) );
}

/** A refusal: 400, the uniform message, and the audit reason. */
async function expectRefused( response, before, reason, label ) {
	expect( response.status(), `${ label }: 400` ).toBe( 400 );
	expect( await response.text(), `${ label }: uniform message` ).toContain( REFUSED );
	const lines = await refusalsSince( before );
	expect( lines, `${ label }: audited as ${ reason }` ).toEqual( [ expect.objectContaining( { reason } ) ] );
}

test( 'SP-initiated logout completes over the POST binding: LogoutResponse POSTed, home, no error, both sessions gone', async ( { page, request } ) => {
	await setUserGroups( request, 'editor-user', [ 'CMS-Editors' ] );
	await page.context().clearCookies();

	await withPostLogout( request, async () => {
		await loginViaKeycloak( page, A, 'editor-user' );

		const answers = [];
		const visited = [];
		page.on( 'request', ( r ) => {
			visited.push( r.url() );
			if ( r.url().startsWith( SLS ) ) {
				answers.push( { method: r.method(), query: r.url().includes( 'SAMLResponse=' ), body: ( r.postData() || '' ).includes( 'SAMLResponse=' ) } );
			}
		} );

		const href = await page.locator( '#wp-admin-bar-logout a' ).getAttribute( 'href' );
		expect( href ).toContain( 'action=logout' );
		await page.goto( href );
		await page.waitForURL( ( u ) => u.href.startsWith( A ) && ! u.href.includes( '/sso/sls' ), { timeout: 20000 } );

		expect( visited.some( ( u ) => u.startsWith( `${ KC }/realms/vip-e2e/protocol/saml` ) ), 'a LogoutRequest went to the IdP' ).toBe( true );
		expect( answers.some( ( a ) => 'POST' === a.method && a.body ), 'the LogoutResponse was POSTed to /sso/sls' ).toBe( true );
		expect( answers.some( ( a ) => a.query ), 'and not sent in a query string' ).toBe( false );

		await expect( page, 'landed on the home page' ).toHaveURL( new RegExp( `^${ A }/?$` ) );
		await expect( page.locator( '.wp-die-message' ), 'no error page' ).toHaveCount( 0 );

		await page.goto( `${ A }/wp-admin/` );
		await expect( page, 'WordPress session gone' ).toHaveURL( /wp-login\.php/ );

		await page.locator( '#login-via-sso' ).click();
		await page.waitForURL( /localhost:8091/, { timeout: 15000 } );
		await expect( page.locator( '#username' ), 'Keycloak session gone: login form shown' ).toBeVisible();
	} );
} );

test( 'a logout at another SP makes Keycloak POST a signed LogoutRequest here and the session ends', async ( { page, request } ) => {
	await setUserGroups( request, 'editor-user', [ 'CMS-Editors' ] );
	await page.context().clearCookies();

	await withPostLogout( request, async () => {
		await loginViaKeycloak( page, A, 'editor-user' );
		await loginViaKeycloak( page, B, 'editor-user' ); // same Keycloak session

		const posts = [];
		page.on( 'request', ( r ) => {
			if ( r.url().startsWith( SLS ) && 'POST' === r.method() && ( r.postData() || '' ).includes( 'SAMLRequest=' ) ) {
				posts.push( r.url() );
			}
		} );

		const href = await page.locator( '#wp-admin-bar-logout a' ).getAttribute( 'href' );
		await page.goto( href );
		await expect( page ).toHaveURL( new RegExp( `^${ B }/?$` ), { timeout: 20000 } );
		expect( posts.length, 'Keycloak front-channelled a POST LogoutRequest to 8090' ).toBeGreaterThan( 0 );

		await page.goto( `${ A }/wp-admin/` );
		await expect( page, '8090 session ended by the POSTed request' ).toHaveURL( /wp-login\.php/ );
	} );
} );

test( 'refusals of a captured POST LogoutResponse each give 400 and end and consume nothing', async ( { browser, request } ) => {
	await setUserGroups( request, 'editor-user', [ 'CMS-Editors' ] );
	await setUserGroups( request, 'reviewer-flow-user', [ 'CMS-Editors' ] );
	const ctxA = await browser.newContext();
	const ctxB = await browser.newContext();

	try {
		await withPostLogout( request, async () => {
			const pageA = await ctxA.newPage();

			// 1. A genuine LogoutResponse: A signs out, the response is held.
			await loginViaKeycloak( pageA, A, 'editor-user' );
			const href = await pageA.locator( '#wp-admin-bar-logout a' ).getAttribute( 'href' );
			const genuine = await capturePost( pageA, () => pageA.goto( href ) );
			const response = genuine.get( 'SAMLResponse' ) || '';
			expect( response.length, 'captured a SAMLResponse' ).toBeGreaterThan( 0 );
			const xml = decode( response );
			expect( xml ).toContain( 'LogoutResponse' );
			expect( xml, 'Keycloak signed it' ).toMatch( /<(\w+:)?Signature[\s>]/ );

			// 2. A signed LogoutResponse this site never asked for: a LogoutRequest
			// of our own makes Keycloak answer with an InResponseTo we invented.
			await loginViaKeycloak( pageA, A, 'editor-user' );
			const requestXml = `<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_never-sent-${ Date.now() }" Version="2.0" IssueInstant="${ new Date().toISOString() }" Destination="${ KC }/realms/vip-e2e/protocol/saml"><saml:Issuer>${ A }/</saml:Issuer><saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">editor-user@example.test</saml:NameID></samlp:LogoutRequest>`;
			const unknown = await capturePost( pageA, () => pageA.goto( `${ KC }/realms/vip-e2e/protocol/saml?SAMLRequest=${ encodeURIComponent( zlib.deflateRawSync( Buffer.from( requestXml ) ).toString( 'base64' ) ) }` ) );
			const unknownResponse = unknown.get( 'SAMLResponse' ) || '';
			expect( decode( unknownResponse ), 'answers the invented request ID' ).toContain( '_never-sent-' );

			// 3. B, another signed-in user, is the one the messages are thrown at.
			const pageB = await ctxB.newPage();
			await loginViaKeycloak( pageB, A, 'reviewer-flow-user' );
			await expect( pageB.locator( '#wpadminbar' ) ).toBeVisible();
			const stillSignedIn = async ( why ) => {
				await pageB.goto( `${ A }/wp-admin/` );
				await expect( pageB.locator( '#wpadminbar' ), why ).toBeVisible();
			};

			let before = auditEvents( SERVICE ).length;
			await expectRefused( await post( ctxB.request, { SAMLResponse: encode( stripSignature( xml ) ) } ), before, 'unsigned', 'unsigned (signature stripped)' );
			await stillSignedIn( 'unsigned: B untouched' );

			before = auditEvents( SERVICE ).length;
			await expectRefused( await post( ctxB.request, { SAMLResponse: encode( tamper( xml ) ) } ), before, 'invalid_signature', 'tampered (one byte)' );

			before = auditEvents( SERVICE ).length;
			await expectRefused( await post( ctxB.request, { SAMLResponse: response, SAMLRequest: response } ), before, 'ambiguous_message', 'both messages in one body' );

			before = auditEvents( SERVICE ).length;
			await expectRefused( await post( ctxB.request, { SAMLResponse: response }, `?SAMLResponse=${ encodeURIComponent( response ) }` ), before, 'ambiguous_message', 'message in query and body' );

			before = auditEvents( SERVICE ).length;
			const refused = await post( ctxB.request, { SAMLResponse: unknownResponse } );
			expect( refused.status(), 'unknown InResponseTo: 400' ).toBe( 400 );
			expect( await refused.text(), 'unknown InResponseTo: uniform message' ).toContain( REFUSED );
			expect( await refusalsSince( before ), 'unknown InResponseTo: audited, signature was genuine' ).toEqual( [ expect.objectContaining( { reason: 'unknown_request' } ) ] );
			await stillSignedIn( 'no refusal ended B\'s session' );

			// 4. Nothing above was marked used: the genuine response is accepted
			// (home, as before, B stays signed in: V-04), once.
			const accepted = await post( ctxB.request, { SAMLResponse: response } );
			expect( [ 301, 302, 303 ], 'genuine response accepted' ).toContain( accepted.status() );
			expect( new URL( accepted.headers().location, A ).pathname, 'landed on home' ).toBe( '/' );
			await stillSignedIn( 'accepted response did not end B\'s session' );

			before = auditEvents( SERVICE ).length;
			await expectRefused( await post( ctxB.request, { SAMLResponse: response } ), before, 'replayed', 'replayed' );
		} );
	} finally {
		await ctxA.close();
		await ctxB.close();
	}
} );

test( 'refusals of a captured POST LogoutRequest each give 400 and end nothing, then the genuine one ends the session once', async ( { page, request } ) => {
	await setUserGroups( request, 'editor-user', [ 'CMS-Editors' ] );
	await page.context().clearCookies();

	await withPostLogout( request, async () => {
		await loginViaKeycloak( page, A, 'editor-user' );
		await loginViaKeycloak( page, B, 'editor-user' ); // same Keycloak session

		// Keycloak's POST LogoutRequest for A, held when B signs out.
		const href = await page.locator( '#wp-admin-bar-logout a' ).getAttribute( 'href' );
		const genuine = await capturePost( page, () => page.goto( href ) );
		const message = genuine.get( 'SAMLRequest' ) || '';
		expect( message.length, 'captured a SAMLRequest' ).toBeGreaterThan( 0 );
		const xml = decode( message );
		expect( xml ).toContain( 'LogoutRequest' );
		expect( xml, 'Keycloak signed it' ).toMatch( /<(\w+:)?Signature[\s>]/ );

		const alive = async ( why ) => {
			await page.goto( `${ A }/wp-admin/` );
			await expect( page.locator( '#wpadminbar' ), why ).toBeVisible();
		};
		const ctx = page.request; // carries A's WordPress session

		let before = auditEvents( SERVICE ).length;
		await expectRefused( await post( ctx, { SAMLRequest: encode( stripSignature( xml ) ) } ), before, 'unsigned', 'unsigned (signature stripped)' );
		await alive( 'unsigned: session untouched' );

		before = auditEvents( SERVICE ).length;
		await expectRefused( await post( ctx, { SAMLRequest: encode( tamper( xml ) ) } ), before, 'invalid_signature', 'tampered (one byte)' );
		await alive( 'tampered: session untouched' );

		before = auditEvents( SERVICE ).length;
		await expectRefused( await post( ctx, { SAMLRequest: message, SAMLResponse: message } ), before, 'ambiguous_message', 'both messages in one body' );

		before = auditEvents( SERVICE ).length;
		await expectRefused( await post( ctx, { SAMLRequest: message }, `?SAMLRequest=${ encodeURIComponent( message ) }` ), before, 'ambiguous_message', 'message in query and body' );
		await alive( 'ambiguous: session untouched' );

		// Nothing was marked used: the genuine request is accepted and ends the session.
		const accepted = await post( ctx, { SAMLRequest: message } );
		expect( [ 200, 301, 302, 303 ], 'genuine request accepted' ).toContain( accepted.status() );
		await page.goto( `${ A }/wp-admin/` );
		await expect( page, 'the genuine request ended the session' ).toHaveURL( /wp-login\.php/ );

		// Once only.
		before = auditEvents( SERVICE ).length;
		await expectRefused( await post( ctx, { SAMLRequest: message } ), before, 'replayed', 'replayed' );
	} );
} );
