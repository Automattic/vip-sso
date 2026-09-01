// @ts-check
const { test, expect } = require( '@playwright/test' );

/**
 * This is the category the rest of the suite doesn't touch, and the one
 * that matters most for an SSO plugin: what happens when the SAMLResponse
 * isn't a real, freshly-signed, valid one. Every other test in this suite
 * only ever sends the real thing. This file captures a genuine signed
 * response from Keycloak, then sends deliberately broken variants at
 * /sso/verify/ and confirms each one is rejected - not just that
 * unmodified logins work, which is the failure mode of a suite that only
 * tests the happy path.
 */

/**
 * Drive a real, completing SSO login, capturing the raw SAMLResponse POST
 * body along the way via a plain event listener registered up front - not
 * page.waitForRequest()'s one-shot Promise, which hung its full timeout
 * across several rewrites of this function despite the login visibly
 * completing (confirmed via a hung test's page snapshot landing on the
 * wp-admin dashboard) - some race between the Promise's registration and
 * Keycloak's redirect chain that moving the registration earlier didn't
 * fix either. A plain `page.on('request', ...)` collecting into an array,
 * read only after the flow finishes via the same URL-based wait
 * force-mode.spec.js already relies on successfully, has no such race:
 * nothing is awaited against the listener itself.
 */
async function captureRealSamlResponse( page, username ) {
	const requests = [];
	page.on( 'request', ( req ) => {
		// No trailing slash: the real POST target is /sso/verify (confirmed
		// by logging the actual request URL) - WordPress's rewrite endpoint
		// accepts both forms, but a strict '/sso/verify/' substring match
		// against the real, slash-less URL never matched, which is why this
		// capture silently returned zero requests through several rewrites.
		if ( req.url().includes( '/sso/verify' ) && req.method() === 'POST' ) {
			requests.push( req );
		}
	} );

	await page.goto( 'http://localhost:8090/wp-login.php' );
	await page.locator( '#login-via-sso' ).click();
	await page.waitForURL( /localhost:8091/, { timeout: 15000 } );
	await page.locator( '#username' ).fill( username );
	await page.locator( '#password' ).fill( 'editor-pass' );
	await page.locator( '#kc-login' ).click();
	await page.waitForURL( /\/wp-admin\//, { timeout: 15000 } );

	if ( requests.length === 0 ) {
		throw new Error( 'captureRealSamlResponse: login reached wp-admin but no /sso/verify/ POST was observed - check the listener is registered before navigation.' );
	}

	const body = requests[ requests.length - 1 ].postData();
	const params = new URLSearchParams( body );
	return {
		samlResponse: params.get( 'SAMLResponse' ),
		relayState: params.get( 'RelayState' ),
	};
}

function tamperSignature( samlResponseB64 ) {
	const xml = Buffer.from( samlResponseB64, 'base64' ).toString( 'utf8' );
	// Flip one character inside the signature value - anywhere in a base64
	// signature block invalidates it without necessarily breaking XML
	// well-formedness, which is the realistic tamper case (a well-formed
	// but forged/corrupted signature), not a malformed-XML case.
	// Any namespace prefix (Keycloak emits dsig:, other IdPs ds:), and
	// tolerate whitespace after the opening tag - Keycloak puts the base64
	// on its own line. Both found by dumping a real response, not assumed.
	const tampered = xml.replace(
		/(<(?:[a-zA-Z]+:)?SignatureValue[^>]*>\s*)([A-Za-z0-9+/=]{20})/,
		( match, tag, sigStart ) => {
			const flipped = sigStart[ 0 ] === 'A' ? 'B' : 'A';
			return tag + flipped + sigStart.slice( 1 );
		}
	);
	if ( tampered === xml ) {
		throw new Error( 'tamperSignature: no SignatureValue found to tamper - capture helper may have changed shape' );
	}
	return Buffer.from( tampered, 'utf8' ).toString( 'base64' );
}

test.describe( 'Malformed / tampered SAML responses are rejected', () => {
	test( 'a response with a tampered signature is rejected', async ( { page, browser } ) => {
		const { samlResponse, relayState } = await captureRealSamlResponse( page, 'editor-user' );
		const tampered = tamperSignature( samlResponse );

		// Fresh context for the attack: the `request` fixture shares cookies
		// with `page`, which just legitimately logged in to capture the
		// response - asserting "not logged in" against that context checks
		// the wrong thing (found when this test failed for exactly that reason).
		const attacker = await browser.newContext();
		const verifyResponse = await attacker.request.post( 'http://localhost:8090/sso/verify/', {
			form: { SAMLResponse: tampered, RelayState: relayState || '' },
		} );

		// A rejected response must render WordPress's own graceful wp_die()
		// error page (this codebase's real handled-failure path - see
		// action_verify()'s is_wp_error() branch), not an unhandled crash,
		// and it must not authenticate. wp_die() pages are 500 by
		// WordPress's own convention (no explicit response code passed) -
		// that status alone isn't the signal of a bug; a *blank* or
		// non-wp_die-shaped body would be.
		const body = await verifyResponse.text();
		expect( body, 'must render a real wp_die() error page' ).toContain( 'wp-die-message' );
		const cookies = await attacker.cookies();
		expect( cookies.some( ( c ) => c.name.startsWith( 'wordpress_logged_in_' ) ), 'must not be logged in' ).toBe( false );
		await attacker.close();
	} );

	test( 'completely garbage SAMLResponse is rejected gracefully, not a fatal error', async ( { request } ) => {
		const response = await request.post( 'http://localhost:8090/sso/verify/', {
			form: { SAMLResponse: Buffer.from( 'this is not a saml response' ).toString( 'base64' ) },
		} );
		// Same convention as above: 500 is wp_die()'s normal status, not
		// itself a failure signal. The real assertion is that this is a
		// clean, handled wp_die() page - not a raw PHP stack trace or a
		// blank response, which is what an actually-uncaught exception
		// would produce.
		const body = await response.text();
		expect( body, 'garbage input must produce a handled wp_die() page, not a crash' ).toContain( 'wp-die-message' );
		expect( body, 'must not leak a raw PHP stack trace' ).not.toContain( 'Fatal error' );
	} );

	test( 'a used response cannot be replayed to authenticate a second session', async ( { page, browser } ) => {
		const { samlResponse, relayState } = await captureRealSamlResponse( page, 'editor-user' );

		// Now replay the exact same, already-consumed response in a fresh,
		// unauthenticated context.
		const freshContext = await browser.newContext();
		const freshRequest = freshContext.request;
		const replayResponse = await freshRequest.post( 'http://localhost:8090/sso/verify/', {
			form: { SAMLResponse: samlResponse, RelayState: relayState || '' },
		} );

		const cookies = await freshContext.cookies();
		const replaySucceeded = cookies.some( ( c ) => c.name.startsWith( 'wordpress_logged_in_' ) );
		const replayBody = await replayResponse.text();
		expect( replayBody, 'replay must be a handled rejection, not a crash' ).toContain( 'wp-die-message' );

		// Documented finding, either way - see tests/e2e/README.md. php-saml's
		// default replay protection (if any, without additional application-level
		// tracking of consumed assertion IDs) is what this actually measures;
		// asserting the concrete outcome here is more honest than assuming one.
		test.info().annotations.push( {
			type: 'replay-protection-finding',
			description: replaySucceeded
				? 'REPLAY SUCCEEDED: an already-used SAMLResponse re-authenticated a second session.'
				: 'Replay correctly rejected.',
		} );
		expect( replaySucceeded, 'a consumed SAMLResponse must not authenticate a second time' ).toBe( false );

		await freshContext.close();
	} );
} );
