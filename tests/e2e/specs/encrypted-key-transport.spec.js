// @ts-check
const { test, expect } = require( '@playwright/test' );
const { loginViaKeycloak } = require( './helpers' );

const BASE = 'http://localhost:8096'; // SP keypair + encrypted assertions (see encrypted-assertions.spec.js)
const UNIFORM = 'The sign-in response could not be accepted.';

/**
 * RSA-1.5 key transport turns every decryption attempt into a padding
 * oracle (Bleichenbacher): an attacker replays a captured EncryptedKey with
 * altered bytes and learns from the response whether the padding was
 * valid. xmlseclibs 3.1 honours whatever key transport the message names,
 * so the screen refuses anything but RSA-OAEP before decrypting, and every
 * refusal reads the same so the response says nothing about how far
 * decryption got.
 */
async function capturedEncryptedResponse( page ) {
	const posts = [];
	page.on( 'request', ( r ) => {
		if ( r.method() === 'POST' && r.url().includes( '/sso/verify' ) ) {
			posts.push( r );
		}
	} );
	await page.context().clearCookies();
	await loginViaKeycloak( page, BASE, 'editor-user' );
	await page.context().clearCookies();
	const params = new URLSearchParams( posts[ posts.length - 1 ].postData() );
	return Buffer.from( params.get( 'SAMLResponse' ), 'base64' ).toString( 'utf8' );
}

const post = ( request, xml ) => request.post( `${ BASE }/sso/verify`, { form: { SAMLResponse: Buffer.from( xml ).toString( 'base64' ) }, maxRedirects: 0 } );

test( 'Keycloak encrypts with RSA-OAEP, the only key transport accepted', async ( { page } ) => {
	const xml = await capturedEncryptedResponse( page );
	const transport = xml.match( /EncryptedKey[^>]*>\s*<[^>]*EncryptionMethod[^>]*Algorithm="([^"]+)"/ );

	expect( transport, 'the real IdP response has an EncryptedKey' ).not.toBeNull();
	expect( transport[ 1 ] ).toMatch( /rsa-oaep/ );
} );

test( 'an RSA-1.5 EncryptedKey is refused before decryption, with the uniform refusal', async ( { page, request } ) => {
	const xml = await capturedEncryptedResponse( page );
	const rsa15 = xml.replace( /(EncryptedKey[^>]*>\s*<[^>]*EncryptionMethod[^>]*Algorithm=")[^"]+(")/, '$1http://www.w3.org/2001/04/xmlenc#rsa-1_5$2' );
	expect( rsa15 ).toContain( 'xmlenc#rsa-1_5' );

	const res = await post( request, rsa15 );

	expect( res.status() ).toBe( 400 );
	expect( await res.text() ).toContain( UNIFORM );
} );

test( 'corrupted ciphertext gets the same refusal as a bad key transport', async ( { page, request } ) => {
	const xml = await capturedEncryptedResponse( page );
	const values = [ ...xml.matchAll( /<(?:\w+:)?CipherValue>([^<]+)<\/(?:\w+:)?CipherValue>/g ) ];
	const data = values[ values.length - 1 ]; // EncryptedData's own, after the EncryptedKey's
	const bytes = Buffer.from( data[ 1 ].replace( /\s+/g, '' ), 'base64' );
	bytes.fill( 0x42, bytes.length - 32, bytes.length - 16 );
	const tampered = xml.replace( data[ 1 ], bytes.toString( 'base64' ) );

	const rsa15 = xml.replace( /(EncryptedKey[^>]*>\s*<[^>]*EncryptionMethod[^>]*Algorithm=")[^"]+(")/, '$1http://www.w3.org/2001/04/xmlenc#rsa-1_5$2' );
	const [ a, b ] = [ await post( request, tampered ), await post( request, rsa15 ) ];

	expect( a.status() ).toBe( 400 );
	expect( b.status() ).toBe( 400 );

	// Compare the page production serves. This local stack also appends a
	// Query Monitor footer with a call stack (the refusing line differs),
	// because VIP's 000-debug/debug-mode.php grants view_query_monitor to
	// everyone when is_local_env(); in production only Automattic-proxied
	// requests with the a8c-debug and vip-go-cb cookies get it.
	const served = ( html ) => html.replace( /<style>\s*#query-monitor[\s\S]*$/, '' ).replace( /\s+/g, ' ' ).trim();
	expect( served( await a.text() ), 'identical pages: nothing says how far decryption got' ).toBe( served( await b.text() ) );
	expect( served( await a.text() ) ).toContain( UNIFORM );
} );

/**
 * Adversarial verification 2026-09-28. A response that decrypts and then
 * fails later (here: a genuine one replayed) must look the same as one
 * refused before decrypting, in every format an attacker can pick with an
 * Accept header. JSON and XML skip core's wp_die_handler, and used to get
 * php-saml's detailed error with status 500.
 */
for ( const [ label, accept ] of [ [ 'HTML', 'text/html' ], [ 'JSON', 'application/json' ], [ 'XML', 'text/xml' ] ] ) {
	test( `${ label }: a decrypted-then-refused response and a pre-decrypt refusal are indistinguishable`, async ( { page, request } ) => {
		const xml = await capturedEncryptedResponse( page ); // already consumed by the sign-in
		const rsa15 = xml.replace( /(EncryptedKey[^>]*>\s*<[^>]*EncryptionMethod[^>]*Algorithm=")[^"]+(")/, '$1http://www.w3.org/2001/04/xmlenc#rsa-1_5$2' );
		const send = ( body ) => request.post( `${ BASE }/sso/verify`, { form: { SAMLResponse: Buffer.from( body ).toString( 'base64' ) }, headers: { Accept: accept }, maxRedirects: 0 } );

		const [ replayed, refused ] = [ await send( xml ), await send( rsa15 ) ];
		const served = ( text ) => text.replace( /<style>\s*#query-monitor[\s\S]*$/, '' ).replace( /\s+/g, ' ' ).trim();

		expect( replayed.status() ).toBe( 400 );
		expect( refused.status() ).toBe( 400 );
		const [ a, b ] = [ served( await replayed.text() ), served( await refused.text() ) ];
		expect( a ).toBe( b );
		expect( a ).toContain( UNIFORM );
		expect( a ).not.toMatch( /already been used|Signature|decrypt|php-saml|Reference/i );
	} );
}

test( 'redirect-binding logout with a forged signature is refused before php-saml parses it', async ( { request } ) => {
	const params = new URLSearchParams( {
		SAMLRequest: 'fVJNj9MwEP0r1tydxEmT0Kh0tbCshHYFrIeFbYFbNLgA',
		SigAlg: 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256',
		Signature: Buffer.from( 'forged' ).toString( 'base64' ),
	} );
	const res = await request.get( `${ BASE }/sso/sls?${ params }`, { maxRedirects: 0 } );

	expect( res.status() ).toBe( 400 );
	const text = await res.text();
	expect( text ).toContain( 'Could not process the logout message.' );
	expect( text ).not.toMatch( /Signature validation failed|decrypt/i );
} );

/**
 * VIP_SAML_REQUIRE_AES_GCM (here as the WPVIP_SSO_ Dashboard variable, per
 * request via the e2e-dashboard-env fixture). Keycloak 26.0 always encrypts
 * SAML content with AES-128-CBC (XMLEncryptionUtil hard-codes it; there is
 * no client setting), so with the switch on its assertion must be refused,
 * and with it off (the default) the same IdP keeps working. The GCM path is
 * covered by SecurityTest's round trip through the screen.
 */
test( 'require AES-GCM: Keycloak\'s CBC assertion is refused with the switch on, accepted with it off', async ( { page, request } ) => {
	const cbc = await capturedEncryptedResponse( page ); // signed in: the default accepts CBC
	const data = cbc.match( /<(?:\w+:)?EncryptedData\b[\s\S]*?<(?:\w+:)?EncryptionMethod[^>]*Algorithm="([^"]+)"/ );
	expect( data && data[ 1 ] ).toBe( 'http://www.w3.org/2001/04/xmlenc#aes128-cbc' );

	const refused = await request.post( `${ BASE }/sso/verify`, {
		form: { SAMLResponse: Buffer.from( cbc ).toString( 'base64' ) },
		headers: { 'X-E2E-Dashboard-Env': 'WPVIP_SSO_REQUIRE_AES_GCM=true' },
		maxRedirects: 0,
	} );
	expect( refused.status() ).toBe( 400 );
	expect( await refused.text() ).toContain( UNIFORM );
} );
