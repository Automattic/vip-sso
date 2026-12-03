// @ts-check
const { test, expect } = require( '@playwright/test' );
const { loginViaKeycloak, setClientAttributes, wpResult, auditEvents, STRICT_SIGNATURE } = require( './helpers' );

const BASE = 'http://localhost:8090';
const FORCED = 'http://localhost:8092'; // no SP keypair
const NOT_SIGNED = 'The Assertion of the Response is not signed and the SP requires it';
const UNIFORM = 'The sign-in response could not be accepted.';

/**
 * What happens when the SAMLResponse is not a real, freshly signed, valid
 * one. Captures a genuine signed response from Keycloak, then sends broken
 * variants at /sso/verify/ and confirms each is rejected.
 */

/**
 * Drive a real login, collecting the SAMLResponse POST via a plain request
 * listener registered before navigation (page.waitForRequest() races the
 * redirect chain). The real POST target is /sso/verify without a trailing
 * slash.
 */
async function captureRealSamlResponse( page, username ) {
	const requests = [];
	page.on( 'request', ( req ) => {
		if ( req.url().includes( '/sso/verify' ) && req.method() === 'POST' ) {
			requests.push( req );
		}
	} );

	await loginViaKeycloak( page, BASE, username );

	if ( requests.length === 0 ) {
		throw new Error( 'captureRealSamlResponse: login reached wp-admin but no /sso/verify POST was observed' );
	}

	const last = requests[ requests.length - 1 ];
	const params = new URLSearchParams( last.postData() );
	return {
		// The exact ACS URL the IdP posted to. php-saml checks the response's
		// Destination against the request URL, so an attack posted anywhere
		// else (even /sso/verify/ with a trailing slash) is refused for the
		// wrong reason and proves nothing about the check under test.
		url: last.url(),
		samlResponse: params.get( 'SAMLResponse' ),
		relayState: params.get( 'RelayState' ),
	};
}

/**
 * Flip one character inside the signature value: a well-formed document
 * with a forged/corrupted signature, not malformed XML. Tolerates any
 * namespace prefix (Keycloak emits dsig:) and whitespace after the tag.
 */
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

/** The human-readable reason from a wp_die() page. */
function wpDieMessage( body ) {
	const m = body.match( /<div class="wp-die-message">([\s\S]*?)<\/div>/ );
	return m ? m[ 1 ].replace( /<[^>]+>/g, '' ).trim() : '';
}

test.describe( 'Malformed / tampered SAML responses are rejected', () => {
	test( 'a response with a tampered signature is rejected', async ( { page, browser } ) => {
		const { url, samlResponse, relayState } = await captureRealSamlResponse( page, 'editor-user' );
		const tampered = tamperSignature( samlResponse );

		// Fresh context: the `request` fixture shares cookies with the page
		// that just legitimately logged in.
		const attacker = await browser.newContext();
		const before = auditEvents( 'wordpress' ).length;
		const verifyResponse = await attacker.request.post( url, {
			form: { SAMLResponse: tampered, RelayState: relayState || '' },
		} );

		// A rejection renders WordPress's own wp_die() page with HTTP 400
		// (caused by the request, not a server fault) and sets no login cookie.
		expect( verifyResponse.status(), 'a refused sign-in is a client error, not a 5xx' ).toBe( 400 );
		const body = await verifyResponse.text();
		expect( body, 'must render a real wp_die() error page' ).toContain( 'wp-die-message' );
		// PA-vip-sso-036: the browser gets the uniform message; the reason,
		// php-saml's code, is only in the audit line.
		expect( wpDieMessage( body ) ).toContain( UNIFORM );
		expect( body, 'no php-saml text in the browser' ).not.toMatch( /Could not parse|Signature validation|SAML Response/i );
		await new Promise( ( resolve ) => setTimeout( resolve, 1000 ) ); // let the log driver catch up
		const refused = auditEvents( 'wordpress' ).slice( before ).filter( ( e ) => e.event === 'sign_in_response_refused' );
		expect( refused.map( ( e ) => e.error ).join( ' ' ), 'refused for the signature, not for some unrelated check' ).toMatch( /signature/ );
		const cookies = await attacker.cookies();
		expect( cookies.some( ( c ) => c.name.startsWith( 'wordpress_logged_in_' ) ), 'must not be logged in' ).toBe( false );
		await attacker.close();
	} );

	test( 'completely garbage SAMLResponse is rejected gracefully, not a fatal error', async ( { request } ) => {
		const response = await request.post( `${ BASE }/sso/verify/`, {
			form: { SAMLResponse: Buffer.from( 'this is not a saml response' ).toString( 'base64' ) },
		} );
		expect( response.status(), 'a refused sign-in is a client error, not a 5xx' ).toBe( 400 );
		const body = await response.text();
		expect( body, 'garbage input must produce a handled wp_die() page, not a crash' ).toContain( 'wp-die-message' );
		expect( body, 'must not leak a raw PHP stack trace' ).not.toContain( 'Fatal error' );
		expect( wpDieMessage( body ), 'PA-vip-sso-036: the uniform message' ).toContain( UNIFORM );
		expect( body, 'no php-saml text' ).not.toContain( 'Could not parse' );
	} );

	test( 'an XML request for a refused response gets the uniform message too (PA-vip-sso-036)', async ( { request } ) => {
		const response = await request.post( `${ BASE }/sso/verify/`, {
			form: { SAMLResponse: Buffer.from( 'this is not a saml response' ).toString( 'base64' ) },
			headers: { accept: 'text/xml' },
		} );
		expect( response.status(), 'the XML die handler answers 400' ).toBe( 400 );
		const body = await response.text();
		expect( body ).toContain( '<status>400</status>' );
		expect( body ).toContain( UNIFORM );
		expect( body, 'no php-saml text' ).not.toContain( 'Could not parse' );
	} );

	test( 'a POST with no SAMLResponse is refused with 400 and upstream\'s reason', async ( { request } ) => {
		const response = await request.post( `${ BASE }/sso/verify/`, {
			form: { RelayState: '' },
		} );
		expect( response.status(), 'a refused sign-in is a client error, not a 5xx' ).toBe( 400 );
		expect( wpDieMessage( await response.text() ) ).toBe( 'Invalid request, did not receive a SAMLResponse to parse.' );
	} );

	/**
	 * wp_die() picks its XML handler for an Accept: text/xml request
	 * (wp_is_xml_request()), which also skips wp_die_handler. The handler
	 * sends the status header and writes it into <data><status>.
	 */
	test( 'an XML request with no SAMLResponse is refused with 400 too', async ( { request } ) => {
		const response = await request.post( `${ BASE }/sso/verify/`, {
			form: { RelayState: '' },
			headers: { accept: 'text/xml' },
		} );
		expect( response.status(), 'the XML die handler answers 400 too' ).toBe( 400 );
		const body = await response.text();
		expect( body ).toContain( '<status>400</status>' );
		expect( body ).toContain( 'Invalid request, did not receive a SAMLResponse to parse.' );
		expect( body, 'must not leak a raw PHP stack trace' ).not.toContain( 'Fatal error' );
	} );

	/**
	 * wp_die() picks its JSON handler for an Accept: application/json
	 * request, which skips wp_die_handler; the plugin filters that one too.
	 * Same refusal as assertion-signing-default.spec.js (response-only
	 * signing on the forced site, no SP keypair, strict mode: since 0.15.0 the
	 * default accepts a Response-only signature), with the browser's own ACS
	 * POST rewritten to ask for JSON.
	 */
	test( 'a JSON request for a response-only-signed sign-in is also refused with 400 in the strict mode', async ( { page, request } ) => {
		const previous = await setClientAttributes( request, `${ FORCED }/`, { 'saml.assertion.signature': 'false' } );
		const login = 'editor-user@example.test';

		try {
			const existed = wpResult( 'cli-forced', `user get ${ login } --field=ID` ).code === 0;

			// One route sets the strict mode on every request and the JSON Accept header on the ACS POST only.
			await page.context().route( `${ FORCED }/**`, ( route ) => {
				const headers = { ...route.request().headers(), 'x-e2e-dashboard-env': Object.entries( STRICT_SIGNATURE ).map( ( [ k, v ] ) => `${ k }=${ v }` ).join( ';' ) };
				if ( route.request().url().startsWith( `${ FORCED }/sso/verify` ) ) {
					headers.accept = 'application/json';
				}
				return route.continue( { headers } );
			} );
			const acs = page.waitForResponse( ( r ) => r.url().startsWith( `${ FORCED }/sso/verify` ) && r.request().method() === 'POST', { timeout: 30000 } );
			await page.goto( `${ FORCED }/wp-login.php` );
			const link = page.locator( '#login-via-sso' );
			if ( await link.count() ) {
				await link.click();
			}
			await page.waitForURL( /localhost:8091/, { timeout: 15000 } );
			await page.locator( '#username' ).fill( 'editor-user' );
			await page.locator( '#password' ).fill( 'editor-pass' );
			await page.locator( '#kc-login' ).click();
			const response = await acs;

			expect( response.status(), 'the JSON die handler answers 400 too' ).toBe( 400 );
			const json = await response.json();
			expect( json.message, 'PA-vip-sso-036: the uniform message' ).toContain( UNIFORM );
			expect( JSON.stringify( json ), 'no php-saml text in the JSON body' ).not.toContain( NOT_SIGNED );
			expect( json.data && json.data.status ).toBe( 400 );
			const cookies = await page.context().cookies();
			expect( cookies.some( ( c ) => c.name.startsWith( 'wordpress_logged_in_' ) ), 'must not be logged in' ).toBe( false );
			expect( wpResult( 'cli-forced', `user get ${ login } --field=ID` ).code === 0, 'no WordPress user created' ).toBe( existed );
		} finally {
			await setClientAttributes( request, `${ FORCED }/`, previous );
		}
	} );

	/**
	 * php-saml and upstream keep no record of accepted assertions, so
	 * within the assertion's validity window a replay to the exact ACS URL
	 * passes every php-saml check. Security\reject_replayed_assertion() is
	 * what refuses it; the reason text proves it was that check and not an
	 * incidental one.
	 */
	test( 'a used response cannot be replayed to authenticate a second session', async ( { page, browser } ) => {
		const { url, samlResponse, relayState } = await captureRealSamlResponse( page, 'editor-user' );

		const freshContext = await browser.newContext();
		const replayResponse = await freshContext.request.post( url, {
			form: { SAMLResponse: samlResponse, RelayState: relayState || '' },
		} );

		const replayBody = await replayResponse.text();
		expect( replayResponse.status(), 'replay is refused with 403' ).toBe( 403 );
		expect( wpDieMessage( replayBody ), 'refused by the plugin\'s assertion-ID tracking' ).toContain( 'already been used' );
		const cookies = await freshContext.cookies();
		expect( cookies.some( ( c ) => c.name.startsWith( 'wordpress_logged_in_' ) ), 'a consumed SAMLResponse must not authenticate a second time' ).toBe( false );

		await freshContext.close();
	} );
} );
