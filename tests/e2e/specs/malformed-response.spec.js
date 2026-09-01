// @ts-check
const { test, expect } = require( '@playwright/test' );
const { loginViaKeycloak } = require( './helpers' );

const BASE = 'http://localhost:8090';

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
		const verifyResponse = await attacker.request.post( url, {
			form: { SAMLResponse: tampered, RelayState: relayState || '' },
		} );

		// A rejection renders WordPress's own wp_die() page (HTTP 500 is
		// wp_die()'s convention, not a bug signal) and sets no login cookie.
		const body = await verifyResponse.text();
		expect( body, 'must render a real wp_die() error page' ).toContain( 'wp-die-message' );
		expect( wpDieMessage( body ), 'refused for the signature, not for some unrelated check' ).toMatch( /signature/i );
		const cookies = await attacker.cookies();
		expect( cookies.some( ( c ) => c.name.startsWith( 'wordpress_logged_in_' ) ), 'must not be logged in' ).toBe( false );
		await attacker.close();
	} );

	test( 'completely garbage SAMLResponse is rejected gracefully, not a fatal error', async ( { request } ) => {
		const response = await request.post( `${ BASE }/sso/verify/`, {
			form: { SAMLResponse: Buffer.from( 'this is not a saml response' ).toString( 'base64' ) },
		} );
		const body = await response.text();
		expect( body, 'garbage input must produce a handled wp_die() page, not a crash' ).toContain( 'wp-die-message' );
		expect( body, 'must not leak a raw PHP stack trace' ).not.toContain( 'Fatal error' );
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
